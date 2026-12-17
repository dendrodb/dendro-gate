//! MySQL 服务端游标（CURSOR_TYPE_READ_ONLY + COM_STMT_FETCH）协议级测试。
//!
//! mock `WireSession` 固定返回 5 行（n = 1..=5）；直接驱动 `query::dispatch`
//! （跳过握手），解码 binary row 断言值，检查 EOF status flags。
//!
//! 状态位（MySQL `mysql_com.h` / `mariadb_com.h`）：
//! SERVER_STATUS_CURSOR_EXISTS = 0x0040，SERVER_STATUS_LAST_ROW_SENT = 0x0080。

use std::collections::HashMap;
use std::io::Cursor;

use dendro_mywire::codec::{Reader, WireIo};
use dendro_mywire::column_def::MYSQL_TYPE_LONG;
use dendro_mywire::prepared::PreparedTable;
use dendro_mywire::query;
use dendro_mywire::MyConfig;
use dendro_ir::wire::{
    ColType, ColumnMeta, Output, PrepareMeta, RecordSet, SqlValue, WireResult, WireSession,
};

const COM_STMT_PREPARE: u8 = 0x16;
const COM_STMT_EXECUTE: u8 = 0x17;
const COM_STMT_CLOSE: u8 = 0x19;
const COM_STMT_RESET: u8 = 0x1a;
const COM_STMT_FETCH: u8 = 0x1c;

const CURSOR_TYPE_READ_ONLY: u8 = 0x01;

const SERVER_STATUS_AUTOCOMMIT: u16 = 0x0002;
const SERVER_STATUS_CURSOR_EXISTS: u16 = 0x0040;
const SERVER_STATUS_LAST_ROW_SENT: u16 = 0x0080;

/// SELECT 返回 n = 1..=5；INSERT 返回 Command；记录 exec_prepared 调用次数。
#[derive(Default)]
struct Mock {
    sql_of: HashMap<String, String>,
    exec_calls: usize,
}

impl Mock {
    fn is_insert(&self, name: &str) -> bool {
        self.sql_of
            .get(name)
            .map(|sql| sql.trim_start().to_ascii_uppercase().starts_with("INSERT"))
            .unwrap_or(false)
    }
}

impl WireSession for Mock {
    fn exec(&mut self, _sql: &str) -> WireResult<Vec<Output>> {
        Ok(Vec::new())
    }

    fn prepare(&mut self, name: &str, sql: &str, _hint: &[ColType]) -> WireResult<PrepareMeta> {
        self.sql_of.insert(name.to_string(), sql.to_string());
        if self.is_insert(name) {
            Ok(PrepareMeta {
                param_types: Vec::new(),
                result_columns: Vec::new(),
            })
        } else {
            Ok(PrepareMeta {
                param_types: Vec::new(),
                result_columns: vec![ColumnMeta {
                    name: "n".into(),
                    ty: ColType::Int32,
                }],
            })
        }
    }

    fn exec_prepared(&mut self, name: &str, _params: &[SqlValue]) -> WireResult<Output> {
        self.exec_calls += 1;
        if self.is_insert(name) {
            Ok(Output::Command {
                tag: "INSERT 0 1".into(),
                affected: 1,
            })
        } else {
            Ok(Output::Rows(RecordSet {
                columns: vec![ColumnMeta {
                    name: "n".into(),
                    ty: ColType::Int32,
                }],
                rows: (1..=5).map(|n| vec![SqlValue::Int32(n)]).collect(),
            }))
        }
    }

    fn close_prepared(&mut self, name: &str) {
        self.sql_of.remove(name);
    }
}

/// 一条连接（mock session + 语句表）；`cmd` 返回本次响应拆帧后的 payload。
struct Conn {
    mock: Mock,
    table: PreparedTable,
}

impl Conn {
    fn new() -> Self {
        Self {
            mock: Mock::default(),
            table: PreparedTable::new(),
        }
    }

    fn cmd(&mut self, payload: &[u8]) -> Vec<Vec<u8>> {
        let mut io = WireIo::new(Cursor::new(Vec::new()));
        let cont = query::dispatch(
            &mut io,
            &mut self.mock,
            payload,
            &MyConfig::default(),
            &mut self.table,
        )
        .expect("dispatch");
        assert!(cont, "dispatch should keep the connection open");
        io.flush().expect("flush");
        let bytes = io.into_inner().into_inner();
        let mut packets = Vec::new();
        let mut pos = 0;
        while pos < bytes.len() {
            let len = bytes[pos] as usize
                | ((bytes[pos + 1] as usize) << 8)
                | ((bytes[pos + 2] as usize) << 16);
            let end = pos + 4 + len;
            assert!(end <= bytes.len(), "truncated response frame");
            packets.push(bytes[pos + 4..end].to_vec());
            pos = end;
        }
        packets
    }
}

fn prepare_payload(sql: &str) -> Vec<u8> {
    let mut p = vec![COM_STMT_PREPARE];
    p.extend_from_slice(sql.as_bytes());
    p
}

/// 零参数的 EXECUTE：stmt_id(4) | flags(1) | iteration_count=1(4)。
fn execute_payload(stmt_id: u32, flags: u8) -> Vec<u8> {
    let mut p = vec![COM_STMT_EXECUTE];
    p.extend_from_slice(&stmt_id.to_le_bytes());
    p.push(flags);
    p.extend_from_slice(&1u32.to_le_bytes());
    p
}

fn fetch_payload(stmt_id: u32, num_rows: u32) -> Vec<u8> {
    let mut p = vec![COM_STMT_FETCH];
    p.extend_from_slice(&stmt_id.to_le_bytes());
    p.extend_from_slice(&num_rows.to_le_bytes());
    p
}

fn reset_payload(stmt_id: u32) -> Vec<u8> {
    let mut p = vec![COM_STMT_RESET];
    p.extend_from_slice(&stmt_id.to_le_bytes());
    p
}

fn close_payload(stmt_id: u32) -> Vec<u8> {
    let mut p = vec![COM_STMT_CLOSE];
    p.extend_from_slice(&stmt_id.to_le_bytes());
    p
}

fn err_code(packet: &[u8]) -> u16 {
    assert_eq!(packet[0], 0xFF, "expected ERR packet");
    u16::from_le_bytes([packet[1], packet[2]])
}

fn err_state(packet: &[u8]) -> &str {
    assert_eq!(packet[3], b'#');
    std::str::from_utf8(&packet[4..9]).unwrap()
}

/// EOF 包：0xFE | warnings(2) | status(2)
fn eof_status(packet: &[u8]) -> u16 {
    assert_eq!(packet[0], 0xFE, "expected EOF packet");
    assert_eq!(packet.len(), 5, "PROTOCOL_41 EOF: warnings + status");
    u16::from_le_bytes([packet[3], packet[4]])
}

/// 解析 ColumnDefinition41，返回 (列名, 类型码)。
fn parse_column_def(packet: &[u8]) -> (String, u8) {
    let mut r = Reader::new(packet);
    assert_eq!(r.lenenc_bytes().unwrap(), b"def");
    for _ in 0..3 {
        r.lenenc_bytes().unwrap(); // schema / table / org_table
    }
    let name = String::from_utf8(r.lenenc_bytes().unwrap().to_vec()).unwrap();
    r.lenenc_bytes().unwrap(); // org_name
    assert_eq!(r.lenenc_int().unwrap(), 0x0C);
    r.u16_le().unwrap(); // charset
    r.u32_le().unwrap(); // column length
    let ty = r.u8().unwrap();
    r.u16_le().unwrap(); // flags
    r.u8().unwrap(); // decimals
    r.take(2).unwrap(); // filler
    assert!(r.is_empty());
    (name, ty)
}

/// binary row：0x00 | NULL bitmap | i32（单列）。
fn decode_int32_row(packet: &[u8], ncols: usize) -> Vec<Option<i32>> {
    assert_eq!(packet[0], 0x00, "binary row header");
    let bitmap_len = ncols.div_ceil(8);
    let nulls = &packet[1..1 + bitmap_len];
    let mut pos = 1 + bitmap_len;
    let mut out = Vec::with_capacity(ncols);
    for i in 0..ncols {
        if nulls[i / 8] & (1 << (i % 8)) != 0 {
            out.push(None);
        } else {
            let v = i32::from_le_bytes(packet[pos..pos + 4].try_into().unwrap());
            pos += 4;
            out.push(Some(v));
        }
    }
    assert_eq!(pos, packet.len(), "row packet fully consumed");
    out
}

fn open_cursor(c: &mut Conn) {
    c.cmd(&prepare_payload("SELECT n FROM t"));
    let packets = c.cmd(&execute_payload(1, CURSOR_TYPE_READ_ONLY));
    // count + coldef + EOF(CURSOR_EXISTS)
    assert_eq!(packets.len(), 3, "cursor execute must not stream rows");
}

#[test]
fn execute_with_cursor_returns_metadata_only() {
    let mut c = Conn::new();
    c.cmd(&prepare_payload("SELECT n FROM t"));

    let packets = c.cmd(&execute_payload(1, CURSOR_TYPE_READ_ONLY));
    assert_eq!(
        c.mock.exec_calls, 1,
        "exec_prepared must be called exactly once"
    );
    assert_eq!(packets.len(), 3, "count + coldef + EOF; no row packets");
    assert_eq!(packets[0], vec![1], "column_count lenenc");
    assert_eq!(parse_column_def(&packets[1]), ("n".into(), MYSQL_TYPE_LONG));

    let st = eof_status(&packets[2]);
    assert_eq!(
        st & SERVER_STATUS_CURSOR_EXISTS,
        SERVER_STATUS_CURSOR_EXISTS
    );
    assert_eq!(st & SERVER_STATUS_LAST_ROW_SENT, 0);
    assert_eq!(st & SERVER_STATUS_AUTOCOMMIT, SERVER_STATUS_AUTOCOMMIT);
}

#[test]
fn fetch_pages_rows_and_signals_last_row_sent() {
    let mut c = Conn::new();
    open_cursor(&mut c);

    // fetch(2) → 2 行 + CURSOR_EXISTS
    let packets = c.cmd(&fetch_payload(1, 2));
    assert_eq!(packets.len(), 3, "2 rows + EOF");
    assert_eq!(decode_int32_row(&packets[0], 1), vec![Some(1)]);
    assert_eq!(decode_int32_row(&packets[1], 1), vec![Some(2)]);
    let st = eof_status(&packets[2]);
    assert_eq!(
        st & SERVER_STATUS_CURSOR_EXISTS,
        SERVER_STATUS_CURSOR_EXISTS
    );
    assert_eq!(st & SERVER_STATUS_LAST_ROW_SENT, 0);

    // fetch(2) → 2 行 + CURSOR_EXISTS
    let packets = c.cmd(&fetch_payload(1, 2));
    assert_eq!(packets.len(), 3);
    assert_eq!(decode_int32_row(&packets[0], 1), vec![Some(3)]);
    assert_eq!(decode_int32_row(&packets[1], 1), vec![Some(4)]);
    let st = eof_status(&packets[2]);
    assert_eq!(
        st & SERVER_STATUS_CURSOR_EXISTS,
        SERVER_STATUS_CURSOR_EXISTS
    );
    assert_eq!(st & SERVER_STATUS_LAST_ROW_SENT, 0);

    // fetch(2) → 仅剩 1 行 + LAST_ROW_SENT
    let packets = c.cmd(&fetch_payload(1, 2));
    assert_eq!(packets.len(), 2, "1 row + EOF");
    assert_eq!(decode_int32_row(&packets[0], 1), vec![Some(5)]);
    let st = eof_status(&packets[1]);
    assert_eq!(
        st & SERVER_STATUS_LAST_ROW_SENT,
        SERVER_STATUS_LAST_ROW_SENT
    );
    assert_eq!(st & SERVER_STATUS_CURSOR_EXISTS, 0);

    // 取尽后再 fetch → 0 行 + LAST_ROW_SENT
    let packets = c.cmd(&fetch_payload(1, 2));
    assert_eq!(packets.len(), 1, "EOF only");
    let st = eof_status(&packets[0]);
    assert_eq!(
        st & SERVER_STATUS_LAST_ROW_SENT,
        SERVER_STATUS_LAST_ROW_SENT
    );
    assert_eq!(st & SERVER_STATUS_CURSOR_EXISTS, 0);

    // FETCH 不再调用引擎：整个游标生命周期只执行一次
    assert_eq!(c.mock.exec_calls, 1);
}

#[test]
fn reset_clears_cursor_then_fetch_is_1243() {
    let mut c = Conn::new();
    open_cursor(&mut c);

    let packets = c.cmd(&reset_payload(1));
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0][0], 0x00, "OK packet");

    let packets = c.cmd(&fetch_payload(1, 2));
    assert_eq!(packets.len(), 1);
    assert_eq!(err_code(&packets[0]), 1243);
    assert_eq!(err_state(&packets[0]), "HY000");
}

#[test]
fn close_clears_cursor_then_fetch_is_1243() {
    let mut c = Conn::new();
    open_cursor(&mut c);

    assert!(
        c.cmd(&close_payload(1)).is_empty(),
        "COM_STMT_CLOSE is silent"
    );

    let packets = c.cmd(&fetch_payload(1, 2));
    assert_eq!(packets.len(), 1);
    assert_eq!(err_code(&packets[0]), 1243);
    assert_eq!(err_state(&packets[0]), "HY000");
}

#[test]
fn non_cursor_execute_still_streams_all_rows() {
    let mut c = Conn::new();
    c.cmd(&prepare_payload("SELECT n FROM t"));

    let packets = c.cmd(&execute_payload(1, 0));
    assert_eq!(c.mock.exec_calls, 1);
    // count + coldef + EOF + 5 rows + EOF
    assert_eq!(packets.len(), 9);
    assert_eq!(packets[0], vec![1]);
    assert_eq!(parse_column_def(&packets[1]).0, "n");
    assert_eq!(eof_status(&packets[2]) & SERVER_STATUS_CURSOR_EXISTS, 0);
    for (i, p) in packets[3..8].iter().enumerate() {
        assert_eq!(decode_int32_row(p, 1), vec![Some((i + 1) as i32)]);
    }
    let st = eof_status(&packets[8]);
    assert_eq!(st & SERVER_STATUS_CURSOR_EXISTS, 0);
    assert_eq!(st & SERVER_STATUS_LAST_ROW_SENT, 0);

    // 未请求游标 → FETCH 报无游标（1243）
    let packets = c.cmd(&fetch_payload(1, 2));
    assert_eq!(err_code(&packets[0]), 1243);
}

#[test]
fn command_output_ignores_cursor_flag_and_sends_ok() {
    let mut c = Conn::new();
    c.cmd(&prepare_payload("INSERT INTO t VALUES (1)"));

    // 命令型输出：即使带游标位也回普通 OK，不建立游标
    let packets = c.cmd(&execute_payload(1, CURSOR_TYPE_READ_ONLY));
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0][0], 0x00, "OK packet");
    assert!(
        packets[0].windows(10).any(|w| w == b"INSERT 0 1"),
        "tag as info"
    );

    let packets = c.cmd(&fetch_payload(1, 2));
    assert_eq!(err_code(&packets[0]), 1243);
}

#[test]
fn re_execute_then_fetch_uses_the_new_cursor() {
    let mut c = Conn::new();
    open_cursor(&mut c);
    // 先取 2 行，游标停在位置 2
    let _ = c.cmd(&fetch_payload(1, 2));

    // 再次带游标 EXECUTE：旧游标关闭、重新缓存 5 行，FETCH 从第 1 行开始
    let packets = c.cmd(&execute_payload(1, CURSOR_TYPE_READ_ONLY));
    assert_eq!(packets.len(), 3, "metadata only");
    assert_eq!(c.mock.exec_calls, 2);

    let packets = c.cmd(&fetch_payload(1, 2));
    assert_eq!(decode_int32_row(&packets[0], 1), vec![Some(1)]);
    assert_eq!(decode_int32_row(&packets[1], 1), vec![Some(2)]);

    // 不带游标位重新执行 → 旧游标作废
    let packets = c.cmd(&execute_payload(1, 0));
    assert_eq!(packets.len(), 9, "all rows streamed");
    let packets = c.cmd(&fetch_payload(1, 2));
    assert_eq!(err_code(&packets[0]), 1243);
}

#[test]
fn malformed_fetch_payload_is_1064() {
    let mut c = Conn::new();
    let packets = c.cmd(&[COM_STMT_FETCH, 1, 0, 0, 0]); // 缺 num_rows
    assert_eq!(packets.len(), 1);
    assert_eq!(err_code(&packets[0]), 1064);
    assert_eq!(err_state(&packets[0]), "42000");
}

#[test]
fn unknown_stmt_fetch_is_1243() {
    let mut c = Conn::new();
    let packets = c.cmd(&fetch_payload(99, 2));
    assert_eq!(packets.len(), 1);
    assert_eq!(err_code(&packets[0]), 1243);
    assert_eq!(err_state(&packets[0]), "HY000");
}

struct CursorMock {
    exec_calls: usize,
    open_calls: usize,
    fetch_calls: usize,
    close_calls: usize,
    active: Option<String>,
    next: usize,
}

impl WireSession for CursorMock {
    fn exec(&mut self, _sql: &str) -> WireResult<Vec<Output>> {
        Ok(Vec::new())
    }
    fn prepare(&mut self, _name: &str, _sql: &str, _hint: &[ColType]) -> WireResult<PrepareMeta> {
        Ok(PrepareMeta {
            param_types: vec![],
            result_columns: vec![ColumnMeta {
                name: "n".into(),
                ty: ColType::Int32,
            }],
        })
    }
    fn exec_prepared(&mut self, _name: &str, _params: &[SqlValue]) -> WireResult<Output> {
        self.exec_calls += 1;
        Ok(Output::Rows(RecordSet {
            columns: vec![ColumnMeta {
                name: "n".into(),
                ty: ColType::Int32,
            }],
            rows: (1..=5).map(|n| vec![SqlValue::Int32(n)]).collect(),
        }))
    }
    fn close_prepared(&mut self, _name: &str) {}
    fn open_prepared_cursor(
        &mut self,
        cursor: &str,
        _name: &str,
        _params: &[SqlValue],
    ) -> WireResult<Option<dendro_ir::wire::CursorStart>> {
        self.open_calls += 1;
        self.active = Some(cursor.to_string());
        self.next = 0;
        Ok(Some(dendro_ir::wire::CursorStart::Rows {
            columns: vec![ColumnMeta {
                name: "n".into(),
                ty: ColType::Int32,
            }],
        }))
    }
    fn fetch_cursor(
        &mut self,
        cursor: &str,
        max_rows: usize,
        sink: &mut dyn dendro_ir::wire::OutputSink,
    ) -> WireResult<dendro_ir::wire::CursorPage> {
        self.fetch_calls += 1;
        if self.active.as_deref() != Some(cursor) {
            return Err(dendro_ir::wire::SqlError::new("26000", "no cursor"));
        }
        let mut emitted = 0usize;
        while emitted < max_rows && self.next < 5 {
            sink.row(&[SqlValue::Int32((self.next + 1) as i32)])?;
            self.next += 1;
            emitted += 1;
        }
        if self.next >= 5 {
            self.active = None;
            Ok(dendro_ir::wire::CursorPage::Completed)
        } else {
            Ok(dendro_ir::wire::CursorPage::Suspended)
        }
    }
    fn close_cursor(&mut self, cursor: &str) -> WireResult<()> {
        self.close_calls += 1;
        if self.active.as_deref() == Some(cursor) {
            self.active = None;
        }
        Ok(())
    }
}

fn cursor_cmd(mock: &mut CursorMock, table: &mut PreparedTable, payload: &[u8]) -> Vec<Vec<u8>> {
    let mut io = WireIo::new(Cursor::new(Vec::new()));
    let cont = query::dispatch(&mut io, mock, payload, &MyConfig::default(), table)
        .expect("dispatch");
    assert!(cont);
    io.flush().expect("flush");
    let bytes = io.into_inner().into_inner();
    let mut packets = Vec::new();
    let mut pos = 0;
    while pos < bytes.len() {
        let len = bytes[pos] as usize
            | ((bytes[pos + 1] as usize) << 8)
            | ((bytes[pos + 2] as usize) << 16);
        let end = pos + 4 + len;
        packets.push(bytes[pos + 4..end].to_vec());
        pos = end;
    }
    packets
}

#[test]
fn stmt_fetch_streams_through_session_cursor_without_full_cache() {
    let mut mock = CursorMock {
        exec_calls: 0,
        open_calls: 0,
        fetch_calls: 0,
        close_calls: 0,
        active: None,
        next: 0,
    };
    let mut table = PreparedTable::new();
    let prep = cursor_cmd(&mut mock, &mut table, &prepare_payload("SELECT n"));
    assert_eq!(prep[0][0], 0x00);
    let stmt_id = u32::from_le_bytes(prep[0][1..5].try_into().unwrap());

    let exec = cursor_cmd(&mut mock, &mut table, &execute_payload(stmt_id, CURSOR_TYPE_READ_ONLY));
    assert_eq!(exec[0], vec![1], "column count packet");
    let eof = exec.last().expect("eof");
    let st = eof_status(eof);
    assert_ne!(st & SERVER_STATUS_CURSOR_EXISTS, 0);
    assert_eq!(mock.exec_calls, 0, "cursor streaming must not materialize via exec_prepared");
    assert_eq!(mock.open_calls, 1);

    let fetch1 = cursor_cmd(&mut mock, &mut table, &fetch_payload(stmt_id, 2));
    assert_eq!(decode_int32_row(&fetch1[0], 1), vec![Some(1)]);
    assert_eq!(decode_int32_row(&fetch1[1], 1), vec![Some(2)]);
    let st1 = eof_status(&fetch1[2]);
    assert_ne!(st1 & SERVER_STATUS_CURSOR_EXISTS, 0);
    assert_eq!(st1 & SERVER_STATUS_LAST_ROW_SENT, 0);

    let fetch2 = cursor_cmd(&mut mock, &mut table, &fetch_payload(stmt_id, 2));
    assert_eq!(decode_int32_row(&fetch2[0], 1), vec![Some(3)]);
    assert_eq!(decode_int32_row(&fetch2[1], 1), vec![Some(4)]);
    assert_ne!(eof_status(&fetch2[2]) & SERVER_STATUS_CURSOR_EXISTS, 0);

    let fetch3 = cursor_cmd(&mut mock, &mut table, &fetch_payload(stmt_id, 2));
    assert_eq!(decode_int32_row(&fetch3[0], 1), vec![Some(5)]);
    let st3 = eof_status(&fetch3[1]);
    assert_ne!(st3 & SERVER_STATUS_LAST_ROW_SENT, 0);
    assert_eq!(mock.fetch_calls, 3);

    // Closing statement cleans up the protocol-side cursor handle.
    let _ = cursor_cmd(&mut mock, &mut table, &close_payload(stmt_id));
    assert_eq!(mock.close_calls, 1, "statement close releases the cursor handle");
}
