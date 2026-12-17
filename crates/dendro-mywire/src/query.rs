//! 命令分发与结果集编码 — SPEC 06 §3「命令 / COM_QUERY / 预编译语句」。
//!
//! 命令矩阵：COM_QUIT / COM_INIT_DB / COM_QUERY / COM_FIELD_LIST / COM_STATISTICS /
//! COM_PING / COM_RESET_CONNECTION；预编译语句 COM_STMT_PREPARE / EXECUTE /
//! CLOSE / RESET / SEND_LONG_DATA / FETCH；其余未知命令 → ERR 1047 "08S01"。
//!
//! COM_QUERY：整段 SQL 交给 `sess.exec()`（多语句切分在引擎内，SPEC 10 §6；
//! CLIENT_MULTI_STATEMENTS 下客户端也是逐条发 COM_QUERY）。多个 Output 时
//! 除最后一个外置 SERVER_MORE_RESULTS_EXISTS，让客户端继续读。
//!
//! 预编译语句：每连接一张 [`PreparedTable`]（stmt_id 从 1 起），
//! PREPARE 转发 `sess.prepare`，EXECUTE 解析 binary 参数后调
//! `sess.exec_prepared` 一次；结果行按 binary protocol 编码（见
//! [`crate::prepared`]）。基线范围见 crate 文档与 TODO「剩余缺口」。
//!
//! 服务端游标（MySQL 8.0 `sql_prepare.cc::mysqld_stmt_execute/fetch`）：
//! EXECUTE 的 flags 含 `CURSOR_TYPE_READ_ONLY (0x01)` 且输出为 Rows 时，
//! 行包全部缓存进语句，只回元数据 + EOF(`SERVER_STATUS_CURSOR_EXISTS`)；
//! COM_STMT_FETCH (0x1c) 每次回至多 num_rows 行 + EOF（仍有行 →
//! CURSOR_EXISTS，取尽 → LAST_ROW_SENT）。Command 输出照常回 OK，无游标。

use crate::codec::{
    eof_packet, err_packet, ok_packet, write_lenenc_int, write_lenenc_str, Reader, WireIo,
    SERVER_MORE_RESULTS_EXISTS, SERVER_STATUS_AUTOCOMMIT, SERVER_STATUS_CURSOR_EXISTS,
    SERVER_STATUS_IN_TRANS, SERVER_STATUS_LAST_ROW_SENT,
};
use crate::column_def::column_def_bytes;
use crate::prepared::{
    encode_binary_row, encode_binary_rows, read_execute_params, LongDataError, ParamError,
    PreparedStmt, PreparedTable, CURSOR_TYPE_READ_ONLY,
};
use crate::MyConfig;
use dendro_ir::wire::{to_text, CursorPage, CursorStart, OutputSink, WireResult, WireSession};
use dendro_ir::wire::{ColType, ColumnMeta, Output};
use dendro_ir::wire::SqlError;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Instant;

// 命令字节
const COM_QUIT: u8 = 0x01;
const COM_INIT_DB: u8 = 0x02;
const COM_QUERY: u8 = 0x03;
const COM_FIELD_LIST: u8 = 0x04;
const COM_STATISTICS: u8 = 0x09;
const COM_PING: u8 = 0x0e;
const COM_STMT_PREPARE: u8 = 0x16;
const COM_STMT_EXECUTE: u8 = 0x17;
const COM_STMT_SEND_LONG_DATA: u8 = 0x18;
const COM_STMT_CLOSE: u8 = 0x19;
const COM_STMT_RESET: u8 = 0x1a;
const COM_STMT_FETCH: u8 = 0x1c;
const COM_CHANGE_USER: u8 = 0x11;
const COM_RESET_CONNECTION: u8 = 0x1f;

const NULL_CELL: u8 = 0xFB;

/// ERR 1243 (ER_UNKNOWN_STMT_HANDLER)
const ER_UNKNOWN_STMT_HANDLER: u16 = 1243;
/// ERR 1235 (ER_NOT_SUPPORTED_YET)
const ER_NOT_SUPPORTED_YET: u16 = 1235;
/// ERR 1210 (ER_WRONG_ARGUMENTS)：SEND_LONG_DATA 的 param_id 越界
const ER_WRONG_ARGUMENTS: u16 = 1210;
/// ERR 1064 (ER_PARSE_ERROR)：协议层参数包畸形时复用
const ER_PARSE_ERROR: u16 = 1064;

/// 全局命令计数（COM_STATISTICS 用）
static QUESTIONS: AtomicU64 = AtomicU64::new(0);

/// 分发一个命令包（payload 含命令字节）。返回 `true` = 继续命令循环，
/// `false` = 关闭连接（COM_QUIT / 空包）。
///
/// `stmts` 是每连接预编译语句表，由调用方在命令循环外持有。
pub fn dispatch<T: Read + Write>(
    io: &mut WireIo<T>,
    sess: &mut dyn WireSession,
    payload: &[u8],
    cfg: &MyConfig,
    stmts: &mut PreparedTable,
) -> io::Result<bool> {
    let Some(&cmd) = payload.first() else {
        io.write_packet(&err_packet(1047, "08S01", "empty command packet"))?;
        return Ok(false);
    };
    QUESTIONS.fetch_add(1, Ordering::Relaxed);
    let body = &payload[1..];
    match cmd {
        COM_QUIT => return Ok(false),
        COM_INIT_DB => {
            // v1 单库：一律接受（不校验库名）
            io.write_packet(&ok_packet(0, 0, status(sess, false), None))?;
        }
        COM_QUERY => com_query(io, sess, body, cfg)?,
        COM_FIELD_LIST => field_list(io, sess, body)?,
        COM_STATISTICS => {
            let text = statistics_text();
            io.write_packet(text.as_bytes())?; // 原始字符串（非 OK/ERR 包）
        }
        COM_PING => {
            io.write_packet(&ok_packet(0, 0, status(sess, false), None))?;
        }
        COM_STMT_PREPARE => stmt_prepare(io, sess, body, stmts)?,
        COM_STMT_EXECUTE => stmt_execute(io, sess, body, stmts)?,
        COM_STMT_CLOSE => {
            // 无响应；未知 id 也静默（协议规定）
            if let Ok(id) = Reader::new(body).u32_le() {
                if let Some(stmt) = stmts.remove(id) {
                    if let Some(cur) = &stmt.session_cursor {
                        let _ = sess.close_cursor(&cur.id);
                    }
                    sess.close_prepared(&stmt.name);
                }
            }
        }
        COM_STMT_RESET => stmt_reset(io, sess, body, stmts)?,
        COM_STMT_SEND_LONG_DATA => stmt_send_long_data(io, body, stmts)?,
        COM_STMT_FETCH => stmt_fetch(io, sess, body, stmts)?,
        COM_CHANGE_USER => {
            // 需要以原握手 scramble 重新认证；v1 未实现，显式拒绝。
            io.write_packet(&err_packet(1235, "42000", "COM_CHANGE_USER is not supported"))?;
        }
        COM_RESET_CONNECTION => {
            // 会话重置：关闭全部预编译语句并交还引擎清空会话状态。
            for (_, stmt) in stmts.take_all() {
                if let Some(cur) = &stmt.session_cursor {
                    let _ = sess.close_cursor(&cur.id);
                }
                sess.close_prepared(&stmt.name);
            }
            sess.reset();
            io.write_packet(&ok_packet(0, 0, status(sess, false), None))?;
        }
        _ => {
            io.write_packet(&err_packet(1047, "08S01", "unknown command"))?;
        }
    }
    Ok(true)
}

/// 会话当前 status flags：AUTOCOMMIT 基线 + 事务态（SPEC 10 §5）+ 多结果集提示
fn status(sess: &dyn WireSession, more: bool) -> u16 {
    let mut s = SERVER_STATUS_AUTOCOMMIT;
    if sess.txn_status() == b'T' {
        s |= SERVER_STATUS_IN_TRANS;
    }
    if more {
        s |= SERVER_MORE_RESULTS_EXISTS;
    }
    s
}

enum PendingEnd {
    Rows,
    Command { affected: u64, tag: String },
}

fn sink_io<T>(result: io::Result<T>) -> WireResult<T> {
    result.map_err(|e| dendro_ir::wire::SqlError::io(format!("sink: {e}")))
}

/// Streaming text result sink (COM_QUERY). Rows are written and flushed one
/// at a time; the terminating EOF/OK is deferred until the next output begins
/// or the stream finishes, so MULTI_RESULTS status flags stay correct.
struct MyTextSink<'a, T: Read + Write> {
    io: &'a mut WireIo<T>,
    base_status: u16,
    columns: Vec<ColumnMeta>,
    pending: Option<PendingEnd>,
}

impl<'a, T: Read + Write> MyTextSink<'a, T> {
    fn new(io: &'a mut WireIo<T>, base_status: u16) -> Self {
        Self {
            io,
            base_status,
            columns: Vec::new(),
            pending: None,
        }
    }

    fn flush_pending(&mut self, more: bool) -> WireResult<()> {
        let Some(pending) = self.pending.take() else {
            return Ok(());
        };
        let mut st = self.base_status;
        if more {
            st |= SERVER_MORE_RESULTS_EXISTS;
        }
        match pending {
            PendingEnd::Rows => {
                sink_io(self.io.write_packet(&eof_packet(st)))?;
            }
            PendingEnd::Command { affected, tag } => {
                sink_io(self.io.write_packet(&ok_packet(affected, 0, st, Some(&tag))))?;
            }
        }
        sink_io(self.io.flush())
    }

    fn finish(&mut self, final_status: u16) -> WireResult<()> {
        let Some(pending) = self.pending.take() else {
            return Ok(());
        };
        match pending {
            PendingEnd::Rows => {
                sink_io(self.io.write_packet(&eof_packet(final_status)))?;
            }
            PendingEnd::Command { affected, tag } => {
                sink_io(self.io.write_packet(&ok_packet(
                    affected,
                    0,
                    final_status,
                    Some(&tag),
                )))?;
            }
        }
        sink_io(self.io.flush())
    }
}

impl<T: Read + Write> OutputSink for MyTextSink<'_, T> {
    fn command(&mut self, tag: &str, affected: u64) -> WireResult<()> {
        self.flush_pending(true)?;
        self.pending = Some(PendingEnd::Command {
            affected,
            tag: tag.to_string(),
        });
        Ok(())
    }

    fn begin_rows(&mut self, columns: &[ColumnMeta]) -> WireResult<()> {
        self.flush_pending(true)?;
        let mut buf = Vec::with_capacity(9);
        write_lenenc_int(&mut buf, columns.len() as u64);
        sink_io(self.io.write_packet(&buf))?;
        for col in columns {
            sink_io(self.io.write_packet(&column_def_bytes(col)))?;
        }
        sink_io(self.io.write_packet(&eof_packet(self.base_status)))?;
        sink_io(self.io.flush())?;
        self.columns = columns.to_vec();
        self.pending = None;
        Ok(())
    }

    fn row(&mut self, row: &[dendro_ir::wire::SqlValue]) -> WireResult<()> {
        let mut buf = Vec::new();
        for value in row {
            if value.is_null() {
                buf.push(NULL_CELL);
            } else {
                let text = to_text(value.clone());
                write_lenenc_str(&mut buf, text.as_bytes());
            }
        }
        sink_io(self.io.write_packet(&buf))?;
        sink_io(self.io.flush())
    }

    fn end_rows(&mut self) -> WireResult<()> {
        self.pending = Some(PendingEnd::Rows);
        Ok(())
    }
}

/// Streaming binary result sink (COM_STMT_EXECUTE non-cursor).
struct MyBinarySink<'a, T: Read + Write> {
    io: &'a mut WireIo<T>,
    base_status: u16,
    columns: Vec<ColumnMeta>,
    pending: Option<PendingEnd>,
}

impl<'a, T: Read + Write> MyBinarySink<'a, T> {
    fn new(io: &'a mut WireIo<T>, base_status: u16) -> Self {
        Self {
            io,
            base_status,
            columns: Vec::new(),
            pending: None,
        }
    }

    fn flush_pending(&mut self, more: bool) -> WireResult<()> {
        let Some(pending) = self.pending.take() else {
            return Ok(());
        };
        let mut st = self.base_status;
        if more {
            st |= SERVER_MORE_RESULTS_EXISTS;
        }
        match pending {
            PendingEnd::Rows => sink_io(self.io.write_packet(&eof_packet(st)))?,
            PendingEnd::Command { affected, tag } => {
                sink_io(self.io.write_packet(&ok_packet(affected, 0, st, Some(&tag))))?
            }
        }
        sink_io(self.io.flush())
    }

    fn finish(&mut self, final_status: u16) -> WireResult<()> {
        let Some(pending) = self.pending.take() else {
            return Ok(());
        };
        match pending {
            PendingEnd::Rows => sink_io(self.io.write_packet(&eof_packet(final_status)))?,
            PendingEnd::Command { affected, tag } => sink_io(self.io.write_packet(&ok_packet(
                affected,
                0,
                final_status,
                Some(&tag),
            )))?,
        }
        sink_io(self.io.flush())
    }
}

impl<T: Read + Write> OutputSink for MyBinarySink<'_, T> {
    fn command(&mut self, tag: &str, affected: u64) -> WireResult<()> {
        self.flush_pending(true)?;
        self.pending = Some(PendingEnd::Command {
            affected,
            tag: tag.to_string(),
        });
        Ok(())
    }

    fn begin_rows(&mut self, columns: &[ColumnMeta]) -> WireResult<()> {
        self.flush_pending(true)?;
        let mut buf = Vec::with_capacity(9);
        write_lenenc_int(&mut buf, columns.len() as u64);
        sink_io(self.io.write_packet(&buf))?;
        for col in columns {
            sink_io(self.io.write_packet(&column_def_bytes(col)))?;
        }
        sink_io(self.io.write_packet(&eof_packet(self.base_status)))?;
        sink_io(self.io.flush())?;
        self.columns = columns.to_vec();
        self.pending = None;
        Ok(())
    }

    fn row(&mut self, row: &[dendro_ir::wire::SqlValue]) -> WireResult<()> {
        let encoded = encode_binary_row(&self.columns, row)
            .map_err(|msg| dendro_ir::wire::SqlError::new("0A000", msg))?;
        sink_io(self.io.write_packet(&encoded))?;
        sink_io(self.io.flush())
    }

    fn end_rows(&mut self) -> WireResult<()> {
        self.pending = Some(PendingEnd::Rows);
        Ok(())
    }
}

/// Streaming sink for COM_STMT_FETCH pages backed by a session cursor.
struct MyCursorSink<'a, T: Read + Write> {
    io: &'a mut WireIo<T>,
    columns: Vec<ColumnMeta>,
    emitted: usize,
}

impl<T: Read + Write> OutputSink for MyCursorSink<'_, T> {
    fn command(&mut self, _tag: &str, _affected: u64) -> WireResult<()> {
        Ok(())
    }
    fn begin_rows(&mut self, _columns: &[ColumnMeta]) -> WireResult<()> {
        Ok(())
    }
    fn row(&mut self, row: &[dendro_ir::wire::SqlValue]) -> WireResult<()> {
        let encoded = encode_binary_row(&self.columns, row)
            .map_err(|msg| dendro_ir::wire::SqlError::new("0A000", msg))?;
        sink_io(self.io.write_packet(&encoded))?;
        sink_io(self.io.flush())?;
        self.emitted += 1;
        Ok(())
    }
    fn end_rows(&mut self) -> WireResult<()> {
        Ok(())
    }
}

fn com_query<T: Read + Write>(
    io: &mut WireIo<T>,
    sess: &mut dyn WireSession,
    body: &[u8],
    cfg: &MyConfig,
) -> io::Result<()> {
    let sql = String::from_utf8_lossy(body);
    // 客户端库（mysql rust/JDBC）连接初始化常查 @@ 系统变量 —— 协议层的自有
    // 变量（max_allowed_packet/socket/version 等）直接应答，不经引擎
    let trimmed = sql.trim();
    if let Some(name) = trimmed
        .strip_prefix("SELECT @@")
        .or_else(|| trimmed.strip_prefix("select @@"))
    {
        let name = name.trim();
        if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            if let Some((ty, value)) = sysvar_value(cfg, name) {
                write_sysvar_row(io, sess, name, ty, &value)?;
                return Ok(());
            }
        }
    }
    let base_status = status(sess, false);
    let result = {
        let mut sink = MyTextSink::new(io, base_status);
        let streamed = sess.exec_stream(&sql, &mut sink);
        match streamed {
            Ok(count) => sink.finish(status(sess, false)).map(|_| count),
            Err(e) => Err(e),
        }
    };
    match result {
        Ok(0) => {
            // 空串/纯注释 → OK（affected 0）
            io.write_packet(&ok_packet(0, 0, status(sess, false), None))?;
        }
        Ok(_) => {}
        Err(e) => {
            if e.state == "58030" && e.message.starts_with("sink:") {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, e.message));
            }
            io.write_packet(&err_from(&e))?;
        }
    }
    Ok(())
}

/// COM_STMT_PREPARE：SQL = 剩余 payload；成功回 COM_STMT_PREPARE_OK，
/// 随后参数定义 + EOF、结果列定义 + EOF（各自非空时）。
fn stmt_prepare<T: Read + Write>(
    io: &mut WireIo<T>,
    sess: &mut dyn WireSession,
    body: &[u8],
    stmts: &mut PreparedTable,
) -> io::Result<()> {
    let sql = String::from_utf8_lossy(body).into_owned();
    let id = stmts.alloc_id();
    // MySQL 协议本身不给语句命名：生成连接内唯一名交给引擎
    let name = format!("__mysql_stmt_{id}");
    let meta = match sess.prepare(&name, &sql, &[]) {
        Ok(meta) => meta,
        Err(e) => {
            io.write_packet(&err_from(&e))?;
            return Ok(());
        }
    };
    let num_params = meta.param_types.len();
    let num_columns = meta.result_columns.len();
    stmts.insert(
        id,
        PreparedStmt::new(name, meta.param_types.clone(), meta.result_columns.clone()),
    );

    // COM_STMT_PREPARE_OK:
    // 0x00 | stmt_id(4) | num_columns(2) | num_params(2) | reserved(1)=0 | warnings(2)=0
    let mut p = Vec::with_capacity(12);
    p.push(0x00);
    p.extend_from_slice(&id.to_le_bytes());
    p.extend_from_slice(&(num_columns as u16).to_le_bytes());
    p.extend_from_slice(&(num_params as u16).to_le_bytes());
    p.push(0); // reserved_1
    p.extend_from_slice(&0u16.to_le_bytes()); // warning_count
    io.write_packet(&p)?;

    if num_params > 0 {
        for ty in &meta.param_types {
            // 参数定义无名字，MySQL 惯例用 "?"
            io.write_packet(&column_def_bytes(&ColumnMeta {
                name: "?".into(),
                ty: *ty,
            }))?;
        }
        io.write_packet(&eof_packet(status(sess, false)))?;
    }
    if num_columns > 0 {
        for col in &meta.result_columns {
            io.write_packet(&column_def_bytes(col))?;
        }
        io.write_packet(&eof_packet(status(sess, false)))?;
    }
    Ok(())
}

/// COM_STMT_EXECUTE：
/// `stmt_id(4) | flags(1) | iteration_count(4) | [null_bitmap | new_bound | types | values]`。
/// 经 COM_STMT_SEND_LONG_DATA 送过长数据的参数仍占 bitmap/type 槽位，
/// 但 values 区不含它的字节（规则见 [`read_execute_params`]）。
/// 每次执行只调用一次 `sess.exec_prepared`。
///
/// `flags & CURSOR_TYPE_READ_ONLY` 且输出为 Rows：行包缓存进语句，只回
/// 元数据 + EOF(CURSOR_EXISTS)，不开流式结果（见 [`stmt_fetch`]）。
/// Command 输出无论有无游标位都回 OK，不建立游标。
fn stmt_execute<T: Read + Write>(
    io: &mut WireIo<T>,
    sess: &mut dyn WireSession,
    body: &[u8],
    stmts: &mut PreparedTable,
) -> io::Result<()> {
    let mut r = Reader::new(body);
    let stmt_id = match r.u32_le() {
        Ok(v) => v,
        Err(_) => return malformed_execute(io),
    };
    // flags：bit0 = CURSOR_TYPE_READ_ONLY；其余位（FOR_UPDATE/SCROLLABLE）
    // 基线不实现，按无游标处理。iteration_count 恒为 1，忽略。
    let Ok(flags) = r.u8() else {
        return malformed_execute(io);
    };
    if r.u32_le().is_err() {
        return malformed_execute(io);
    }
    let cursor_requested = flags & CURSOR_TYPE_READ_ONLY != 0;
    let Some(stmt) = stmts.get_mut(stmt_id) else {
        return unknown_stmt(io, stmt_id, "mysqld_stmt_execute");
    };
    // 再次 EXECUTE 先关闭旧游标：之后 FETCH 必须建立在新游标上（成败皆然）。
    stmt.close_cursor();
    let params = match read_execute_params(&mut r, stmt) {
        Ok(p) => p,
        Err(ParamError::Malformed) => return malformed_execute(io),
        Err(ParamError::Unsupported(msg)) => {
            io.write_packet(&err_packet(ER_NOT_SUPPORTED_YET, "42000", &msg))?;
            return Ok(());
        }
    };
    let name = stmt.name.clone();
    let previous_session_cursor = stmts
        .get_mut(stmt_id)
        .and_then(|s| s.session_cursor.take())
        .map(|c| c.id);
    if let Some(id) = previous_session_cursor {
        let _ = sess.close_cursor(&id);
    }
    if cursor_requested {
        let cursor_id = format!("__mysql_cursor_{stmt_id}");
        match sess.open_prepared_cursor(&cursor_id, &name, &params) {
            Ok(Some(CursorStart::Command { tag, affected })) => {
                io.write_packet(&ok_packet(affected, 0, status(sess, false), Some(&tag)))?;
                return Ok(());
            }
            Ok(Some(CursorStart::Rows { columns })) => {
                write_binary_metadata(io, sess, &columns, SERVER_STATUS_CURSOR_EXISTS)?;
                if let Some(stmt) = stmts.get_mut(stmt_id) {
                    stmt.open_session_cursor(cursor_id, columns);
                }
                return Ok(());
            }
            Ok(None) => {
                // Fallback: session does not support pull cursors; materialize
                // one pageable row cache in the protocol layer.
                match sess.exec_prepared(&name, &params) {
                    Ok(Output::Command { tag, affected }) => {
                        io.write_packet(&ok_packet(
                            affected,
                            0,
                            status(sess, false),
                            Some(&tag),
                        ))?;
                    }
                    Ok(Output::Rows(rs)) => {
                        let rows = match encode_binary_rows(&rs) {
                            Ok(rows) => rows,
                            Err(msg) => {
                                io.write_packet(&err_packet(
                                    ER_NOT_SUPPORTED_YET,
                                    "42000",
                                    &msg,
                                ))?;
                                return Ok(());
                            }
                        };
                        if let Some(stmt) = stmts.get_mut(stmt_id) {
                            stmt.open_cursor(rows);
                        }
                        write_binary_metadata(
                            io,
                            sess,
                            &rs.columns,
                            SERVER_STATUS_CURSOR_EXISTS,
                        )?;
                    }
                    Err(e) => io.write_packet(&err_from(&e))?,
                }
                return Ok(());
            }
            Err(e) => {
                io.write_packet(&err_from(&e))?;
                return Ok(());
            }
        }
    }

    // Non-cursor path streams binary rows with backpressure.
    let base_status = status(sess, false);
    let result = {
        let mut sink = MyBinarySink::new(io, base_status);
        let streamed = sess.exec_prepared_stream(&name, &params, &mut sink);
        match streamed {
            Ok(()) => sink.finish(status(sess, false)),
            Err(e) => Err(e),
        }
    };
    if let Err(e) = result {
        if e.state == "58030" && e.message.starts_with("sink:") {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, e.message));
        }
        io.write_packet(&err_from(&e))?;
    }
    Ok(())
}

/// COM_STMT_FETCH：`stmt_id(4) | num_rows(4)`。
///
/// 无打开游标 → ERR 1243 "HY000"（见下方差异说明），其余情况回至多
/// `num_rows` 个 binary row 包 + EOF：
/// - 缓存仍有未发行 → EOF `SERVER_STATUS_CURSOR_EXISTS`；
/// - 本页取尽缓存（含「取过末尾后再 FETCH」）→ EOF
///   `SERVER_STATUS_LAST_ROW_SENT`，行数为 0。
///
/// 状态位在原 [`status`]（AUTOCOMMIT / IN_TRANS）之上按上述规则叠加。
///
/// 与 MySQL 服务端的已知差异（有意）：
/// 1. 无游标时 MySQL 回 ER_STMT_HAS_NO_OPEN_CURSOR (1421)；本项目按 wire
///    契约统一用 1243（与未知 stmt_id 同码），消息区分两种情况。
/// 2. MySQL 取尽后关闭游标，客户端库在本地用 LAST_ROW_SENT 拦下重复 FETCH
///    （libmariadb `stmt_cursor_fetch`）；本实现保留「已到末尾」状态，
///    再次 FETCH 仍回空结果 + LAST_ROW_SENT，便于客户端按同一循环收尾。
fn stmt_fetch<T: Read + Write>(
    io: &mut WireIo<T>,
    sess: &mut dyn WireSession,
    body: &[u8],
    stmts: &mut PreparedTable,
) -> io::Result<()> {
    let mut r = Reader::new(body);
    let (Ok(stmt_id), Ok(num_rows)) = (r.u32_le(), r.u32_le()) else {
        io.write_packet(&err_packet(
            ER_PARSE_ERROR,
            "42000",
            "malformed COM_STMT_FETCH payload",
        ))?;
        return Ok(());
    };
    let session_cursor = stmts
        .get(stmt_id)
        .and_then(|stmt| stmt.session_cursor.clone());
    if let Some(cur) = session_cursor {
        if cur.complete {
            let st = status(sess, false) | SERVER_STATUS_LAST_ROW_SENT;
            io.write_packet(&eof_packet(st))?;
            return Ok(());
        }
        let result = {
            let mut sink = MyCursorSink {
                io,
                columns: cur.columns.clone(),
                emitted: 0,
            };
            let r = sess.fetch_cursor(&cur.id, num_rows as usize, &mut sink);
            (r, sink.emitted)
        };
        match result {
            (Ok(CursorPage::Suspended), _) => {
                let st = status(sess, false) | SERVER_STATUS_CURSOR_EXISTS;
                io.write_packet(&eof_packet(st))?;
            }
            (Ok(CursorPage::Completed), _) => {
                if let Some(stmt) = stmts.get_mut(stmt_id) {
                    if let Some(c) = stmt.session_cursor.as_mut() {
                        c.complete = true;
                    }
                }
                let st = status(sess, false) | SERVER_STATUS_LAST_ROW_SENT;
                io.write_packet(&eof_packet(st))?;
            }
            (Err(e), _) => {
                let _ = sess.close_cursor(&cur.id);
                if let Some(stmt) = stmts.get_mut(stmt_id) {
                    stmt.session_cursor = None;
                }
                if e.state == "58030" && e.message.starts_with("sink:") {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, e.message));
                }
                io.write_packet(&err_from(&e))?;
            }
        }
        return Ok(());
    }
    let Some(stmt) = stmts.get_mut(stmt_id) else {
        return unknown_stmt(io, stmt_id, "mysqld_stmt_fetch");
    };
    let Some((rows, exhausted)) = stmt.fetch(num_rows as usize) else {
        io.write_packet(&err_packet(
            ER_UNKNOWN_STMT_HANDLER,
            "HY000",
            &format!(
                "No open cursor for prepared statement handler ({stmt_id}) \
                 given to mysqld_stmt_fetch"
            ),
        ))?;
        return Ok(());
    };
    for row in rows {
        io.write_packet(row)?;
    }
    let mut st = status(sess, false);
    st |= if exhausted {
        SERVER_STATUS_LAST_ROW_SENT
    } else {
        SERVER_STATUS_CURSOR_EXISTS
    };
    io.write_packet(&eof_packet(st))
}

/// COM_STMT_SEND_LONG_DATA：`stmt_id(4) | param_id(2) | data`。
/// 把 data 追加到该参数的长数据缓冲；重复发送按包序拼接。成功时
/// **不回任何包**（协议规定：客户端不读响应），错误见下。
///
/// - 未知 stmt_id → ERR 1243 "HY000"（本项目 wire 契约要求；见下方差异说明）
/// - param_id 超出 PREPARE 参数个数 → ERR 1210 "HY000"
/// - 包不足 6 字节 → ERR 1064 "42000"
///
/// 与 MySQL 服务端的已知差异（有意）：MySQL 对 SEND_LONG_DATA 的未知
/// stmt_id 走 `silent_error`（不发包），param_id 越界只把语句标记为错误、
/// 推迟到下一次 EXECUTE 才报 1210——因为该命令没有应答位，提前发 ERR 会
/// 与后续命令的响应错位。本实现按项目契约在命令处直接回 ERR；调用方
/// （驱动）不应在 SEND_LONG_DATA 后读到任何包，未知 id/越界属于调用方错误。
fn stmt_send_long_data<T: Read + Write>(
    io: &mut WireIo<T>,
    body: &[u8],
    stmts: &mut PreparedTable,
) -> io::Result<()> {
    let mut r = Reader::new(body);
    let Ok(stmt_id) = r.u32_le() else {
        return malformed_long_data(io);
    };
    let Ok(param_id) = r.u16_le() else {
        return malformed_long_data(io);
    };
    // 6 字节定长头之后全部是 data 段（长度上限由 max_allowed_packet 读侧保证）
    let data = r.rest();
    let Some(stmt) = stmts.get_mut(stmt_id) else {
        return unknown_stmt(io, stmt_id, "mysqld_stmt_send_long_data");
    };
    match stmt.append_long_data(param_id, data) {
        Ok(()) => Ok(()),
        Err(LongDataError::ParamOutOfRange) => io.write_packet(&err_packet(
            ER_WRONG_ARGUMENTS,
            "HY000",
            "Incorrect arguments to mysqld_stmt_send_long_data",
        )),
    }
}

fn malformed_long_data<T: Read + Write>(io: &mut WireIo<T>) -> io::Result<()> {
    io.write_packet(&err_packet(
        ER_PARSE_ERROR,
        "42000",
        "malformed COM_STMT_SEND_LONG_DATA payload",
    ))
}

/// COM_STMT_RESET：保留语句，清绑定类型与长数据缓冲，回 OK。
fn stmt_reset<T: Read + Write>(
    io: &mut WireIo<T>,
    sess: &mut dyn WireSession,
    body: &[u8],
    stmts: &mut PreparedTable,
) -> io::Result<()> {
    let Ok(stmt_id) = Reader::new(body).u32_le() else {
        io.write_packet(&err_packet(
            ER_PARSE_ERROR,
            "42000",
            "malformed COM_STMT_RESET",
        ))?;
        return Ok(());
    };
    let Some(stmt) = stmts.get_mut(stmt_id) else {
        return unknown_stmt(io, stmt_id, "mysqld_stmt_reset");
    };
    if let Some(cur) = stmt.session_cursor.take() {
        let _ = sess.close_cursor(&cur.id);
    }
    stmt.reset();
    io.write_packet(&ok_packet(0, 0, status(sess, false), None))
}

fn malformed_execute<T: Read + Write>(io: &mut WireIo<T>) -> io::Result<()> {
    io.write_packet(&err_packet(
        ER_PARSE_ERROR,
        "42000",
        "malformed COM_STMT_EXECUTE payload",
    ))
}

/// ERR 1243 "HY000"：客户端用了当前连接不存在的 stmt_id。
fn unknown_stmt<T: Read + Write>(io: &mut WireIo<T>, id: u32, cmd: &str) -> io::Result<()> {
    io.write_packet(&err_packet(
        ER_UNKNOWN_STMT_HANDLER,
        "HY000",
        &format!("Unknown prepared statement handler ({id}) given to {cmd}"),
    ))
}

/// binary 结果集的元数据段：column_count lenenc → ColumnDefinition41×N →
/// EOF（status 叠加 `extra`，游标 EXECUTE 用 SERVER_STATUS_CURSOR_EXISTS）。
fn write_binary_metadata<T: Read + Write>(
    io: &mut WireIo<T>,
    sess: &dyn WireSession,
    columns: &[ColumnMeta],
    extra: u16,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(9);
    write_lenenc_int(&mut buf, columns.len() as u64);
    io.write_packet(&buf)?;
    for col in columns {
        io.write_packet(&column_def_bytes(col))?;
    }
    io.write_packet(&eof_packet(status(sess, false) | extra))
}

/// 协议层自有系统变量（名称不含 @@ 前缀）。未收录的交引擎处理。
fn sysvar_value(cfg: &MyConfig, name: &str) -> Option<(ColType, String)> {
    Some(match name.to_ascii_lowercase().as_str() {
        "max_allowed_packet" => (ColType::Int64, cfg.max_allowed_packet.to_string()),
        "socket" => (ColType::Utf8, String::new()), // v1 仅 TCP，无 unix socket
        "version" => (ColType::Utf8, cfg.server_version.clone()),
        "version_comment" => (ColType::Utf8, "dendro".into()),
        _ => return None,
    })
}

/// 单行单列系统变量结果集（协议层自有配置直接应答用）
fn write_sysvar_row<T: Read + Write>(
    io: &mut WireIo<T>,
    sess: &dyn WireSession,
    name: &str,
    ty: ColType,
    value: &str,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(4);
    write_lenenc_int(&mut buf, 1);
    io.write_packet(&buf)?;
    io.write_packet(&column_def_bytes(&ColumnMeta {
        name: name.into(),
        ty,
    }))?;
    io.write_packet(&eof_packet(status(sess, false)))?;
    let mut row = Vec::with_capacity(value.len() + 9);
    write_lenenc_str(&mut row, value.as_bytes());
    io.write_packet(&row)?;
    io.write_packet(&eof_packet(status(sess, false)))
}

/// COM_FIELD_LIST：按表名列出 ColumnDefinition41×N + EOF；
/// 表不存在 → ERR 1146 "42S02"（ER_NO_SUCH_TABLE）。
/// 列元数据来自 `SELECT * FROM \`t\` LIMIT 0` 的 Rows 输出。
fn field_list<T: Read + Write>(
    io: &mut WireIo<T>,
    sess: &mut dyn WireSession,
    body: &[u8],
) -> io::Result<()> {
    let mut r = Reader::new(body);
    let table = match r.nul_terminated() {
        Ok(t) => String::from_utf8_lossy(t).into_owned(),
        Err(_) => {
            io.write_packet(&err_packet(
                1047,
                "08S01",
                "malformed COM_FIELD_LIST payload",
            ))?;
            return Ok(());
        }
    };
    let table = table.trim_matches('`');
    let sql = format!("SELECT * FROM `{}` LIMIT 0", table.replace('`', "``"));
    match sess.exec(&sql) {
        Ok(outs) => {
            let Some(rs) = outs.into_iter().find_map(|o| match o {
                Output::Rows(rs) => Some(rs),
                _ => None,
            }) else {
                io.write_packet(&err_packet(1105, "HY000", "table metadata unavailable"))?;
                return Ok(());
            };
            for col in &rs.columns {
                io.write_packet(&column_def_bytes(col))?;
            }
            io.write_packet(&eof_packet(status(sess, false)))?;
        }
        Err(e) => io.write_packet(&err_from(&e))?, // 42P01 → 1146/42S02
    }
    Ok(())
}

/// COM_STATISTICS：一行 Tab 分隔的统计文本（Uptime\tThreads\tQuestions\t...）
fn statistics_text() -> String {
    static START: OnceLock<Instant> = OnceLock::new();
    let uptime = START.get_or_init(Instant::now).elapsed().as_secs();
    let q = QUESTIONS.load(Ordering::Relaxed);
    let qps = if uptime == 0 {
        q as f64
    } else {
        q as f64 / uptime as f64
    };
    format!(
        "Uptime\t{}\tThreads\t1\tQuestions\t{}\tSlow queries\t0\tOpens\t0\t\
         Flush tables\t1\tOpen tables\t0\tQueries per second avg\t{qps:.3}",
        uptime, q
    )
}

/// SqlError → MySQL (ER code, SQLSTATE)。SQLSTATE 与 PG 层共用一套内部码
/// （SPEC 06 §3「错误包」：code + '#' + SQLSTATE + message），此处翻译为
/// MySQL 客户端认识的码值/状态；未收录的 state 兜底 ER_UNKNOWN_ERROR。
pub fn map_state(state: &str) -> (u16, &'static str) {
    match state {
        "42P01" => (1146, "42S02"), // ER_NO_SUCH_TABLE
        "42P07" => (1050, "42S01"), // ER_TABLE_EXISTS_ERROR
        "42703" => (1054, "42S22"), // ER_BAD_FIELD_ERROR
        "42601" => (1064, "42000"), // ER_PARSE_ERROR
        "23505" => (1062, "23000"), // ER_DUP_ENTRY
        "40001" => (1213, "40001"), // ER_LOCK_DEADLOCK
        "22012" => (1365, "22012"), // ER_DIVISION_BY_ZERO
        "22P02" => (1366, "HY000"), // ER_TRUNCATED_WRONG_VALUE
        "42804" => (1241, "21000"), // ER_CANT_AGGREGATE_2COLLATIONS 家族
        "0A000" => (1235, "42000"), // ER_NOT_SUPPORTED_YET
        "3D000" => (1049, "42000"), // ER_BAD_DB_ERROR
        "42000" => (1044, "42000"), // ER_DBACCESS_DENIED_ERROR 兜位
        "58030" => (2013, "08S01"), // CR_SERVER_LOST（IO 类）
        "57014" => (1317, "70100"), // ER_QUERY_INTERRUPTED
        // completion_unknown（WAL 毒化，P0-D）：MySQL 无对应错误码，
        // code 用 ER_UNKNOWN_ERROR，但 sql_state 原样携带 40003——客户端
        // 可据此区分"结果未知"与普通错误（语义见 SPEC 02 §3.5）
        "40003" => (1105, "40003"),
        _ => (1105, "HY000"), // ER_UNKNOWN_ERROR（XX000 等）
    }
}

/// SqlError → ERR 包字节
pub fn err_from(e: &SqlError) -> Vec<u8> {
    let (code, state) = map_state(e.state);
    err_packet(code, state, &e.message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_mapping_covers_core_errors() {
        // SPEC 06 §3：表不存在 → 1146 / 42S02
        assert_eq!(map_state("42P01"), (1146, "42S02"));
        assert_eq!(
            map_state("40003"),
            (1105, "40003"),
            "completion_unknown 的 sql_state 必须透传"
        );
        assert_eq!(map_state("42601"), (1064, "42000"));
        assert_eq!(map_state("23505"), (1062, "23000"));
        assert_eq!(map_state("3D000"), (1049, "42000"));
        assert_eq!(map_state("XX000"), (1105, "HY000"));
    }

    #[test]
    fn err_packet_carries_state_and_message() {
        let e = SqlError::undefined_table("no such rel");
        let p = err_from(&e);
        assert_eq!(p[0], crate::codec::ERR_HEADER);
        assert_eq!(&p[1..3], &1146u16.to_le_bytes());
        assert_eq!(p[3], b'#');
        assert_eq!(&p[4..9], b"42S02");
        assert_eq!(&p[9..], b"no such rel");
    }
}
