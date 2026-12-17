//! 简单查询协议（'Q'，SPEC 06 §2.2 Query 行）。
//!
//! 整个查询串交给 `sess.exec()`（SPEC 10 §6：多语句切分由引擎负责，
//! wire 层不自行按 `;` 切）。每个 Output 发一组响应：
//! - `Output::Rows` → RowDescription + DataRow×N + CommandComplete("SELECT N")
//!   （引擎不带 tag，协议层按 PG 口径生成 "SELECT {total_rows}"）
//! - `Output::Command` → CommandComplete(tag)
//! - 空 Vec → EmptyQueryResponse
//! - 错误 → ErrorResponse 后照常 ReadyForQuery（连接保持，SPEC 10 §5）。

use std::io;

use dendro_ir::wire::{to_text, ColType, ColumnMeta, OutputSink, SqlError, SqlValue, WireResult};

use crate::codec::{BeMessage, PgStream, RowField};
use crate::error;
use crate::param;

/// RowDescription 的 typlen（任务规格固定表；-2 = 变长）
pub(crate) fn typlen(ty: ColType) -> i16 {
    match ty {
        ColType::Bool => 1,
        ColType::Int32 => 4,
        ColType::Int64 => 8,
        ColType::Float64 => 8,
        ColType::Utf8 | ColType::Bytes => -2,
        ColType::Date32 => 4,
        ColType::TimestampMs => 8,
    }
}

/// 第 i 列的 format code：空/单元素列表应用到全部列，否则按位取
pub(crate) fn fmt_for(formats: &[i16], i: usize) -> i16 {
    match formats.len() {
        0 => 0,
        1 => formats[0],
        _ => formats.get(i).copied().unwrap_or(formats[0]),
    }
}

pub(crate) fn row_description(cols: &[ColumnMeta], formats: &[i16]) -> BeMessage {
    BeMessage::RowDescription(
        cols.iter()
            .enumerate()
            .map(|(i, c)| RowField {
                name: c.name.clone(),
                type_oid: c.ty.pg_oid(),
                typlen: typlen(c.ty),
                typmod: -1,
                format: fmt_for(formats, i),
            })
            .collect(),
    )
}

/// 把一行文本单元格编码为 DataRow 消息（按列 format）
pub(crate) fn data_row(cols: &[ColumnMeta], row: &[Option<String>], formats: &[i16]) -> BeMessage {
    let cells = row
        .iter()
        .enumerate()
        .map(|(i, cell)| {
            let ty = cols.get(i).map(|c| c.ty).unwrap_or(ColType::Utf8);
            param::encode_cell(ty, cell.as_deref(), fmt_for(formats, i))
        })
        .collect();
    BeMessage::DataRow(cells)
}

/// 语句级不支持检测（COPY/LISTEN/UNLISTEN/NOTIFY）。返回错误文案。
///
/// 只做首关键字判断：这些语句在 v1 没有 wire 级实现，显式回 0A000 比让
/// 引擎报未知语法或协议失步更符合客户端预期。
pub(crate) fn unsupported_statement(sql: &str) -> Option<&'static str> {
    let keyword = sql
        .trim_start()
        .split(|c: char| c.is_whitespace() || c == ';')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    match keyword.as_str() {
        "COPY" => Some("COPY is not supported by this gateway"),
        "LISTEN" | "UNLISTEN" | "NOTIFY" => {
            Some("LISTEN/NOTIFY is not supported by this gateway")
        }
        _ => None,
    }
}

/// Streaming simple-query sink: writes each row/command to the PG stream
/// immediately. Flushing per row blocks on a slow client socket, propagating
/// backpressure to the engine/upstream client.
struct PgQuerySink<'a> {
    pg: &'a mut PgStream,
    columns: Vec<ColumnMeta>,
    rows: usize,
}

impl<'a> PgQuerySink<'a> {
    fn sink_err(e: io::Error) -> SqlError {
        SqlError::io(format!("sink: {e}"))
    }
}

impl OutputSink for PgQuerySink<'_> {
    fn command(&mut self, tag: &str, _affected: u64) -> WireResult<()> {
        self.pg.send(&BeMessage::CommandComplete(tag.to_string()));
        self.pg.flush().map_err(Self::sink_err)
    }

    fn begin_rows(&mut self, columns: &[ColumnMeta]) -> WireResult<()> {
        self.columns = columns.to_vec();
        self.rows = 0;
        self.pg.send(&row_description(&self.columns, &[]));
        self.pg.flush().map_err(Self::sink_err)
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
            .send(&data_row(&self.columns, &text_row, &[]));
        self.rows += 1;
        self.pg.flush().map_err(Self::sink_err)
    }

    fn end_rows(&mut self) -> WireResult<()> {
        self.pg
            .send(&BeMessage::CommandComplete(format!("SELECT {}", self.rows)));
        self.pg.flush().map_err(Self::sink_err)
    }
}

/// 处理一条 'Q'：执行 → 每语句响应 → ReadyForQuery → flush
///
/// 执行经 [`crate::cancel::run`] 包装：CancelRequest 命中的语句统一报
/// `57014`（message 按原因区分 user request / statement timeout），
/// token 随即被消费，下一条语句不受影响。`statement_timeout` 为每连接
/// 生效值（None/0 = 禁用）。
pub(crate) fn handle_query(
    pg: &mut PgStream,
    sess: &mut dyn dendro_ir::wire::WireSession,
    cancel_reg: &crate::cancel::CancelRegistration,
    statement_timeout: Option<std::time::Duration>,
    sql: &str,
) -> io::Result<()> {
    if let Some(message) = unsupported_statement(sql) {
        pg.send(&error::error_response(&dendro_ir::wire::SqlError::new(
            crate::error::codes::FEATURE_NOT_SUPPORTED,
            message,
        )));
        pg.send(&BeMessage::ReadyForQuery(sess.txn_status()));
        return pg.flush();
    }
    let result = {
        let mut sink = PgQuerySink {
            pg,
            columns: Vec::new(),
            rows: 0,
        };
        crate::cancel::run(cancel_reg, statement_timeout, || {
            sess.exec_stream(sql, &mut sink)
        })
    };
    match result {
        Ok(0) => {
            // 空串/纯注释（SPEC 10 §1：exec_stream 返回 0）
            pg.send(&BeMessage::EmptyQueryResponse);
        }
        Ok(_) => {}
        Err(e) => {
            // ErrorResponse 后连接保持，最后仍 ReadyForQuery（SPEC 10 §5）
            // sink 写失败（客户端断开/背压阻塞后被关闭）用 58030 sink 前缀区分。
            if e.state == "58030" && e.message.starts_with("sink:") {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, e.message));
            }
            pg.send(&error::error_response(&e));
        }
    }
    pg.send(&BeMessage::ReadyForQuery(sess.txn_status()));
    pg.flush()
}
