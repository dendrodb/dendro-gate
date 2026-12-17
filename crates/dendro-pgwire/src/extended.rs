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

use dendro_ir::wire::{
    to_text, ColType, ColumnMeta, CursorPage, CursorStart, Output, OutputSink, SqlValue,
    WireResult,
};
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
    /// Pull cursor backed by the session (PG portal streaming; no page cache).
    Streaming {
        columns: Vec<ColumnMeta>,
        formats: Vec<i16>,
        rows_sent: usize,
    },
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


/// Streaming sink for cursor fetch pages (no RowDescription; rows only).
struct PgCursorSink<'a> {
    pg: &'a mut PgStream,
    columns: Vec<ColumnMeta>,
    formats: Vec<i16>,
    emitted: usize,
}

impl<'a> PgCursorSink<'a> {
    fn sink_err(e: io::Error) -> SqlError {
        SqlError::io(format!("sink: {e}"))
    }
}

impl OutputSink for PgCursorSink<'_> {
    fn command(&mut self, _tag: &str, _affected: u64) -> WireResult<()> {
        Ok(())
    }
    fn begin_rows(&mut self, _columns: &[ColumnMeta]) -> WireResult<()> {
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
        self.emitted += 1;
        self.pg.flush().map_err(Self::sink_err)
    }
    fn end_rows(&mut self) -> WireResult<()> {
        Ok(())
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
            let Some((stmt_name, params, result_formats)) = st.portals.get(&portal).map(|p| {
                (p.stmt.clone(), p.params.clone(), p.result_formats.clone())
            }) else {
                st.in_error = true;
                pg.send(&error::error_response(&ExtendedState::unknown_portal(
                    &portal,
                )));
                return Ok(Flow::Continue);
            };

            // First Execute: prefer pull-based session cursor (true streaming,
            // no page cache). Fall back to materialized exec_prepared only for
            // sessions that do not implement open_prepared_cursor.
            let first_execute = st
                .portals
                .get(&portal)
                .is_some_and(|p| p.result.is_none());
            if first_execute {
                let opened = crate::cancel::run(cancel_reg, statement_timeout, || {
                    sess.open_prepared_cursor(&portal, &stmt_name, &params)
                });
                match opened {
                    Ok(Some(CursorStart::Command { tag, .. })) => {
                        pg.send(&BeMessage::CommandComplete(tag.clone()));
                        if let Some(p) = st.portals.get_mut(&portal) {
                            p.result = Some(PortalResult::Command(tag));
                        }
                        return Ok(Flow::Continue);
                    }
                    Ok(Some(CursorStart::Rows { mut columns })) => {
                        if let Some(meta) = st.prepared.get(&stmt_name) {
                            if meta.result_columns.len() == columns.len() {
                                columns = meta.result_columns.clone();
                            }
                        }
                        if let Some(p) = st.portals.get_mut(&portal) {
                            p.result = Some(PortalResult::Streaming {
                                columns,
                                formats: result_formats.clone(),
                                rows_sent: 0,
                            });
                        }
                    }
                    Ok(None) => {
                        // Legacy fallback: materialize once and cache rows.
                        let fallback = crate::cancel::run(cancel_reg, statement_timeout, || {
                            sess.exec_prepared(&stmt_name, &params)
                        });
                        match fallback {
                            Ok(Output::Command { tag, .. }) => {
                                pg.send(&BeMessage::CommandComplete(tag.clone()));
                                if let Some(p) = st.portals.get_mut(&portal) {
                                    p.result = Some(PortalResult::Command(tag));
                                }
                                return Ok(Flow::Continue);
                            }
                            Ok(Output::Rows(rs)) => {
                                let mut columns = rs.columns.clone();
                                if let Some(meta) = st.prepared.get(&stmt_name) {
                                    if meta.result_columns.len() == columns.len() {
                                        columns = meta.result_columns.clone();
                                    }
                                }
                                let text_rows = rs.text_rows();
                                let tag = format!("SELECT {}", text_rows.len());
                                if let Some(p) = st.portals.get_mut(&portal) {
                                    p.next_row = 0;
                                    p.result = Some(PortalResult::Rows {
                                        columns,
                                        text_rows,
                                        tag,
                                    });
                                }
                            }
                            Err(e) => {
                                st.in_error = true;
                                pg.send(&error::error_response(&e));
                                return Ok(Flow::Continue);
                            }
                        }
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

            // Streaming cursor fetch (first page or resumed max_rows>0 portal).
            let streaming = st.portals.get(&portal).and_then(|p| match &p.result {
                Some(PortalResult::Streaming {
                    columns,
                    formats,
                    rows_sent,
                }) => Some((columns.clone(), formats.clone(), *rows_sent)),
                _ => None,
            });
            if let Some((columns, formats, rows_sent_before)) = streaming {
                let limit = if max_rows > 0 {
                    max_rows as usize
                } else {
                    usize::MAX
                };
                let fetched = {
                    let mut sink = PgCursorSink {
                        pg,
                        columns: columns.clone(),
                        formats: formats.clone(),
                        emitted: 0,
                    };
                    let res = crate::cancel::run(cancel_reg, statement_timeout, || {
                        sess.fetch_cursor(&portal, limit, &mut sink)
                    });
                    (res, sink.emitted)
                };
                let (res, emitted) = fetched;
                match res {
                    Ok(CursorPage::Suspended) => {
                        pg.send(&BeMessage::PortalSuspended);
                        if let Some(p) = st.portals.get_mut(&portal) {
                            p.result = Some(PortalResult::Streaming {
                                columns,
                                formats,
                                rows_sent: rows_sent_before + emitted,
                            });
                        }
                    }
                    Ok(CursorPage::Completed) => {
                        let total = rows_sent_before + emitted;
                        let tag = format!("SELECT {total}");
                        pg.send(&BeMessage::CommandComplete(tag.clone()));
                        if let Some(p) = st.portals.get_mut(&portal) {
                            p.result = Some(PortalResult::Command(tag));
                        }
                    }
                    Err(e) => {
                        st.in_error = true;
                        let _ = sess.close_cursor(&portal);
                        if let Some(p) = st.portals.get_mut(&portal) {
                            p.result = None;
                        }
                        if e.state == "58030" && e.message.starts_with("sink:") {
                            return Err(io::Error::new(io::ErrorKind::BrokenPipe, e.message));
                        }
                        pg.send(&error::error_response(&e));
                    }
                }
                return Ok(Flow::Continue);
            }

            let Some(p) = st.portals.get_mut(&portal) else {
                st.in_error = true;
                pg.send(&error::error_response(&ExtendedState::unknown_portal(
                    &portal,
                )));
                return Ok(Flow::Continue);
            };

            match p.result.as_ref().expect("result cached above") {
                PortalResult::Command(tag) => {
                    pg.send(&BeMessage::CommandComplete(tag.clone()));
                }
                PortalResult::Streaming { .. } => unreachable!("handled above"),
                PortalResult::Rows {
                    columns,
                    text_rows,
                    tag,
                } => {
                    let remaining = text_rows.len() - p.next_row;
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
                    let active_cursor = st.portals.get(&name).is_some_and(|p| {
                        matches!(p.result, Some(PortalResult::Streaming { .. }))
                    });
                    if active_cursor {
                        let _ = sess.close_cursor(&name);
                    }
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
