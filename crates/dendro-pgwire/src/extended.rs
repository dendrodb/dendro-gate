//! 扩展查询协议：Parse/Bind/Describe/Execute/Close/Flush/Sync
//! （SPEC 06 §2.2 P/B/D/E/C/H/S 行；SPEC 10 §2 映射约定）。
//!
//! 状态：
//! - `prepared`: name → PrepareMeta（Parse 时由引擎返回并缓存）
//! - `portals`:  name → Portal（Bind 产物；portal 与 statement 同列集，SPEC 10 §2）
//! - `in_error`: PG 语义的“出错跳过”模式——ErrorResponse 发出后，
//!   到 Sync 之前的 P/B/D/E/C/H 一律忽略，Sync 时只发 ReadyForQuery。
//!
//! Execute 支持 max_rows 分片（wire 级 PortalSuspended）：首次 Execute 全量
//! 执行并把结果缓存进 Portal，后续 Execute 从缓存续发 DataRow，引擎只执行
//! 一次。注意这是 wire 级挂起，不是引擎流式（大结果集仍整表物化）。

use std::collections::HashMap;
use std::io;

use dendro_ir::wire::{to_text, ColType, ColumnMeta, Output, OutputSink, SqlValue, WireResult};
use dendro_ir::wire::{PrepareMeta, WireSession};
use dendro_ir::wire::SqlError;

use crate::codec::{BeMessage, FeMessage, PgStream};
use crate::error::{self, codes};
use crate::param;
use crate::simple_query;

/// 协议层识别的 PG 类型 OID（SPEC 06 §2.3）；其余宽松处理为无 hint
fn oid_to_col_type(oid: u32) -> Option<ColType> {
    Some(match oid {
        16 => ColType::Bool,
        20 => ColType::Int64,
        23 => ColType::Int32,
        25 => ColType::Utf8,
        17 => ColType::Bytes,
        701 => ColType::Float64,
        1082 => ColType::Date32,
        1114 => ColType::TimestampMs,
        _ => return None, // 宽松：未知 oid 不给 hint（含 0 = unspecified）
    })
}

/// Bind 建立的 portal（Execute 时消费；可重复执行）
struct Portal {
    stmt: String,
    params: Vec<SqlValue>,
    result_formats: Vec<i16>,
    /// 首次 Execute 缓存的结果；None = 尚未执行。
    /// 续传（max_rows 挂起后再次 Execute）不再调用引擎。
    result: Option<PortalResult>,
    /// Rows 已发送到的行下标（续传位置）
    next_row: usize,
}

/// portal 缓存的结果；Rows 预渲染为文本行，避免每次续传重复转换
enum PortalResult {
    Command(String),
    Rows {
        /// 列型已按 Parse 时的描述对齐（binary 编码依赖它）
        columns: Vec<ColumnMeta>,
        text_rows: Vec<Vec<Option<String>>>,
        /// 引擎 Output 不带 tag；协议层按 PG 口径生成 "SELECT {total}"
        tag: String,
    },
}

/// 扩展协议状态（每连接一份）
#[derive(Default)]
pub struct ExtendedState {
    prepared: HashMap<String, PrepareMeta>,
    portals: HashMap<String, Portal>,
    pub(crate) in_error: bool,
}

impl ExtendedState {
    fn unknown_statement(name: &str) -> SqlError {
        SqlError::new(
            codes::INVALID_STATEMENT_NAME,
            format!("prepared statement \"{name}\" does not exist"),
        )
    }
    fn unknown_portal(name: &str) -> SqlError {
        SqlError::new(
            codes::INVALID_STATEMENT_NAME,
            format!("portal \"{name}\" does not exist"),
        )
    }
}


/// Streaming Execute sink for PG extended protocol (no RowDescription; caller
/// already described or client knows result format).
struct PgExecuteSink<'a> {
    pg: &'a mut PgStream,
    columns: Vec<ColumnMeta>,
    formats: Vec<i16>,
    override_columns: Option<Vec<ColumnMeta>>,
    rows: usize,
    last_tag: String,
}

impl<'a> PgExecuteSink<'a> {
    fn sink_err(e: io::Error) -> SqlError {
        SqlError::io(format!("sink: {e}"))
    }
}

impl OutputSink for PgExecuteSink<'_> {
    fn command(&mut self, tag: &str, _affected: u64) -> WireResult<()> {
        self.last_tag = tag.to_string();
        self.pg.send(&BeMessage::CommandComplete(tag.to_string()));
        self.pg.flush().map_err(Self::sink_err)
    }

    fn begin_rows(&mut self, columns: &[ColumnMeta]) -> WireResult<()> {
        let mut columns = columns.to_vec();
        if let Some(over) = &self.override_columns {
            if over.len() == columns.len() {
                columns = over.clone();
            }
        }
        self.columns = columns;
        self.rows = 0;
        Ok(())
    }

    fn row(&mut self, row: &[SqlValue]) -> WireResult<()> {
        let text_row: Vec<Option<String>> = row
            .iter()
            .map(|v| {
                if v.is_null() {
                    None
                } else {
                    Some(to_text(v.clone()))
                }
            })
            .collect();
        self.pg
            .send(&simple_query::data_row(&self.columns, &text_row, &self.formats));
        self.rows += 1;
        self.pg.flush().map_err(Self::sink_err)
    }

    fn end_rows(&mut self) -> WireResult<()> {
        let tag = format!("SELECT {}", self.rows);
        self.last_tag = tag.clone();
        self.pg.send(&BeMessage::CommandComplete(tag));
        self.pg.flush().map_err(Self::sink_err)
    }
}

/// 单条消息处理结果：Continue 正常，Close 表示客户端请求断开（Terminate）
pub(crate) enum Flow {
    Continue,
    Close,
}

pub(crate) fn handle_message(
    pg: &mut PgStream,
    sess: &mut dyn WireSession,
    cancel_reg: &crate::cancel::CancelRegistration,
    statement_timeout: Option<std::time::Duration>,
    st: &mut ExtendedState,
    msg: FeMessage,
) -> io::Result<Flow> {
    // 出错跳过模式：直到 Sync 之前只吞掉消息（SPEC 06 §2.2）
    if st.in_error {
        return Ok(match msg {
            FeMessage::Sync => {
                st.in_error = false;
                pg.send(&BeMessage::ReadyForQuery(sess.txn_status()));
                pg.flush()?;
                Flow::Continue
            }
            FeMessage::Terminate => Flow::Close,
            _ => Flow::Continue, // P/B/D/E/C/H/Q? 全部忽略
        });
    }

    match msg {
        FeMessage::Parse {
            name,
            sql,
            param_oids,
        } => {
            if let Some(message) = simple_query::unsupported_statement(&sql) {
                st.in_error = true;
                pg.send(&error::error_response(&dendro_ir::wire::SqlError::new(
                    error::codes::FEATURE_NOT_SUPPORTED,
                    message,
                )));
                return Ok(Flow::Continue);
            }
            // 参数类型 hint：只认 SPEC 06 §2.3 的 OID，未知宽松跳过
            let hint: Vec<ColType> = param_oids
                .iter()
                .filter_map(|o| oid_to_col_type(*o))
                .collect();
            match sess.prepare(&name, &sql, &hint) {
                Ok(meta) => {
                    // UNNAMED 语句重复 Parse 覆盖旧的（SPEC 10 §2）；具名同理
                    st.prepared.insert(name, meta);
                    pg.send(&BeMessage::ParseComplete);
                }
                Err(e) => {
                    st.in_error = true;
                    pg.send(&error::error_response(&e));
                }
            }
        }
        FeMessage::Bind {
            portal,
            stmt,
            param_formats,
            params,
            result_formats,
        } => {
            let types = st.prepared.get(&stmt).map(|m| m.param_types.clone());
            let Some(types) = types else {
                st.in_error = true;
                pg.send(&error::error_response(&ExtendedState::unknown_statement(
                    &stmt,
                )));
                return Ok(Flow::Continue);
            };
            // 参数格式：0=text / 1=binary；未指定列按 hint 类型（缺省 text）
            let mut vals = Vec::with_capacity(params.len());
            let mut decode_err = None;
            for (i, raw) in params.iter().enumerate() {
                let ty = types.get(i).copied().unwrap_or(ColType::Utf8);
                match param::decode_param(
                    simple_query::fmt_for(&param_formats, i),
                    ty,
                    raw.as_deref(),
                ) {
                    Ok(v) => vals.push(v),
                    Err(e) => {
                        decode_err = Some(e);
                        break;
                    }
                }
            }
            match decode_err {
                Some(e) => {
                    st.in_error = true;
                    pg.send(&error::error_response(&e));
                }
                None => {
                    st.portals.insert(
                        portal,
                        Portal {
                            stmt,
                            params: vals,
                            result_formats,
                            result: None,
                            next_row: 0,
                        },
                    );
                    pg.send(&BeMessage::BindComplete);
                }
            }
        }
        FeMessage::Describe { kind, name } => match kind {
            b'S' => match st.prepared.get(&name) {
                Some(meta) => {
                    pg.send(&BeMessage::ParameterDescription(
                        meta.param_types.iter().map(|t| t.pg_oid()).collect(),
                    ));
                    // Describe 'S' 结果固定 text 格式（客户端 Bind 时再协商）
                    pg.send(&simple_query::row_description(&meta.result_columns, &[]));
                }
                None => {
                    // SPEC 10 §2：Describe 未知名 → 26000
                    st.in_error = true;
                    pg.send(&error::error_response(&ExtendedState::unknown_statement(
                        &name,
                    )));
                }
            },
            b'P' => {
                let described = st.portals.get(&name).and_then(|p| {
                    st.prepared
                        .get(&p.stmt)
                        .map(|m| (m.result_columns.clone(), p.result_formats.clone()))
                });
                match described {
                    Some((cols, formats)) => {
                        pg.send(&simple_query::row_description(&cols, &formats));
                    }
                    None => {
                        st.in_error = true;
                        pg.send(&error::error_response(&ExtendedState::unknown_portal(
                            &name,
                        )));
                    }
                }
            }
            other => {
                st.in_error = true;
                pg.send(&error::error_response(&SqlError::new(
                    codes::PROTOCOL_VIOLATION,
                    format!("invalid Describe kind: {}", char::from(other)),
                )));
            }
        },
        FeMessage::Execute { portal, max_rows } => {
            let Some(portal_snapshot) = st.portals.get(&portal).map(|p| {
                (
                    p.stmt.clone(),
                    p.params.clone(),
                    p.result_formats.clone(),
                    p.result.is_none(),
                )
            }) else {
                st.in_error = true;
                pg.send(&error::error_response(&ExtendedState::unknown_portal(
                    &portal,
                )));
                return Ok(Flow::Continue);
            };
            let (stmt_name, params, result_formats, first_execute) = portal_snapshot;
            // Streaming path: unlimited Execute (`max_rows <= 0`) with no cached
            // portal result streams rows directly with backpressure. Explicit
            // max_rows > 0 (cursor/PortalSuspended resumes) keeps the bounded
            // portal cache path below.
            if first_execute && max_rows <= 0 {
                let override_columns = st
                    .prepared
                    .get(&stmt_name)
                    .map(|m| m.result_columns.clone());
                let result = {
                    let mut sink = PgExecuteSink {
                        pg,
                        columns: Vec::new(),
                        formats: result_formats,
                        override_columns,
                        rows: 0,
                        last_tag: String::new(),
                    };
                    let res = crate::cancel::run(cancel_reg, statement_timeout, || {
                        sess.exec_prepared_stream(&stmt_name, &params, &mut sink)
                    });
                    match res {
                        Ok(()) => Ok(sink.last_tag.clone()),
                        Err(e) => Err(e),
                    }
                };
                match result {
                    Ok(tag) => {
                        if let Some(p) = st.portals.get_mut(&portal) {
                            p.result = Some(PortalResult::Command(tag));
                        }
                        return Ok(Flow::Continue);
                    }
                    Err(e) => {
                        st.in_error = true;
                        if e.state == "58030" && e.message.starts_with("sink:") {
                            return Err(io::Error::new(io::ErrorKind::BrokenPipe, e.message));
                        }
                        pg.send(&error::error_response(&e));
                        return Ok(Flow::Continue);
                    }
                }
            }
            let Some(p) = st.portals.get_mut(&portal) else {
                st.in_error = true;
                pg.send(&error::error_response(&ExtendedState::unknown_portal(
                    &portal,
                )));
                return Ok(Flow::Continue);
            };

            // 首次 Execute：调用引擎并缓存结果；后续续传不再触碰引擎。
            // CancelRequest / statement_timeout 只作用于这条路（挂起后的续发是
            // 纯发送，不会被取消）。
            if p.result.is_none() {
                match crate::cancel::run(cancel_reg, statement_timeout, || {
                    sess.exec_prepared(&p.stmt, &p.params)
                }) {
                    Ok(Output::Command { tag, .. }) => {
                        // Command 无行可分片：立即 CommandComplete，不发 PortalSuspended
                        pg.send(&BeMessage::CommandComplete(tag.clone()));
                        p.result = Some(PortalResult::Command(tag));
                        return Ok(Flow::Continue);
                    }
                    Ok(Output::Rows(rs)) => {
                        // 列型对齐：以 Parse 时的描述口径为准（执行期按数据推断会窄化，
                        // 如 i64 值 1 落成 Int32 → binary 编码 4B，客户端按 int8 解必炸）
                        let mut columns = rs.columns.clone();
                        if let Some(meta) = st.prepared.get(&p.stmt) {
                            if meta.result_columns.len() == columns.len() {
                                columns = meta.result_columns.clone();
                            }
                        }
                        let text_rows = rs.text_rows();
                        let tag = format!("SELECT {}", text_rows.len());
                        p.next_row = 0;
                        p.result = Some(PortalResult::Rows {
                            columns,
                            text_rows,
                            tag,
                        });
                    }
                    Err(e) => {
                        st.in_error = true;
                        pg.send(&error::error_response(&e));
                        return Ok(Flow::Continue);
                    }
                }
            }

            match p.result.as_ref().expect("result cached above") {
                PortalResult::Command(tag) => {
                    // 已完成 portal 重复 Execute：PG 语义为再回一次 CommandComplete
                    pg.send(&BeMessage::CommandComplete(tag.clone()));
                }
                PortalResult::Rows {
                    columns,
                    text_rows,
                    tag,
                } => {
                    let remaining = text_rows.len() - p.next_row;
                    // max_rows <= 0 = 不限制；>0 = 本次最多发 max_rows 行
                    let limit = if max_rows > 0 {
                        (max_rows as usize).min(remaining)
                    } else {
                        remaining
                    };
                    let end = p.next_row + limit;
                    for row in &text_rows[p.next_row..end] {
                        pg.send(&simple_query::data_row(columns, row, &p.result_formats));
                    }
                    p.next_row = end;
                    if p.next_row < text_rows.len() {
                        pg.send(&BeMessage::PortalSuspended);
                    } else {
                        pg.send(&BeMessage::CommandComplete(tag.clone()));
                    }
                }
            }
        }
        FeMessage::Close { kind, name } => {
            match kind {
                b'S' => {
                    // SPEC 10 §2：close_prepared 未知名静默
                    sess.close_prepared(&name);
                    st.prepared.remove(&name);
                }
                b'P' => {
                    st.portals.remove(&name);
                }
                _ => {} // 其他 kind 容错：仍然 CloseComplete
            }
            pg.send(&BeMessage::CloseComplete);
        }
        FeMessage::Flush => {
            pg.flush()?;
        }
        FeMessage::Sync => {
            // 事务边界结算点：发 ReadyForQuery（txn 状态由引擎给出，SPEC 10 §5）
            pg.send(&BeMessage::ReadyForQuery(sess.txn_status()));
            pg.flush()?;
        }
        FeMessage::Terminate => return Ok(Flow::Close),
        FeMessage::PasswordMessage(_) => {
            // established 后不应再出现认证消息 → 致命协议错误
            pg.send(&error::fatal_response(
                codes::PROTOCOL_VIOLATION,
                "unexpected PasswordMessage in established state",
            ));
            pg.flush()?;
            return Ok(Flow::Close);
        }
        FeMessage::Copy { tag } => {
            // SPEC 06 §2.2：CopyIn/Out → 0A000 feature_not_supported
            let _ = tag;
            pg.send(&error::error_response(&SqlError::not_supported(
                "COPY sub-protocol is not supported",
            )));
        }
        FeMessage::Query(sql) => {
            // 防御路径（lib.rs 直接路由 'Q'，正常不会到这里）
            simple_query::handle_query(pg, sess, cancel_reg, statement_timeout, &sql)?;
        }
    }
    Ok(Flow::Continue)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_oids_map_to_col_types() {
        assert_eq!(oid_to_col_type(16), Some(ColType::Bool));
        assert_eq!(oid_to_col_type(20), Some(ColType::Int64));
        assert_eq!(oid_to_col_type(23), Some(ColType::Int32));
        assert_eq!(oid_to_col_type(25), Some(ColType::Utf8));
        assert_eq!(oid_to_col_type(17), Some(ColType::Bytes));
        assert_eq!(oid_to_col_type(701), Some(ColType::Float64));
        assert_eq!(oid_to_col_type(1082), Some(ColType::Date32));
        assert_eq!(oid_to_col_type(1114), Some(ColType::TimestampMs));
        assert_eq!(oid_to_col_type(0), None); // unspecified
        assert_eq!(oid_to_col_type(9999), None); // 宽松：未知不报 08P01
    }
}
