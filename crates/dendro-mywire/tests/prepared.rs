//! MySQL server-side prepared statements（COM_STMT_*）协议级测试。
//!
//! 直接驱动 `query::dispatch`（跳过握手），用 `WireIo` + `Cursor` 收发帧；
//! 客户端侧解析 COM_STMT_PREPARE_OK / ColumnDefinition41 / binary row，
//! 断言 packet 布局与参数传递。

use std::collections::HashMap;
use std::io::Cursor;

use dendro_mywire::codec::{Reader, WireIo};
use dendro_mywire::column_def::{MYSQL_TYPE_LONG, MYSQL_TYPE_VAR_STRING};
use dendro_mywire::prepared::PreparedTable;
use dendro_mywire::query;
use dendro_mywire::MyConfig;
use dendro_sql::wire::{
    ColType, ColumnMeta, Output, PrepareMeta, RecordSet, SqlValue, WireResult, WireSession,
};

const COM_STMT_PREPARE: u8 = 0x16;
const COM_STMT_EXECUTE: u8 = 0x17;
const COM_STMT_CLOSE: u8 = 0x19;
const COM_STMT_RESET: u8 = 0x1a;

/// 按 SQL 前缀给 SELECT / INSERT 两套元数据与执行结果。
#[derive(Default)]
struct Mock {
    sql_of: HashMap<String, String>,
    last_params: Vec<SqlValue>,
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
        if sql.trim_start().to_ascii_uppercase().starts_with("INSERT") {
            Ok(PrepareMeta {
                param_types: vec![ColType::Utf8],
                result_columns: Vec::new(),
            })
        } else {
            Ok(PrepareMeta {
                param_types: vec![ColType::Int32],
                result_columns: vec![ColumnMeta {
                    name: "n".into(),
                    ty: ColType::Int32,
                }],
            })
        }
    }

    fn exec_prepared(&mut self, name: &str, params: &[SqlValue]) -> WireResult<Output> {
        self.last_params = params.to_vec();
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
                rows: vec![params.to_vec()],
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

fn exec_payload(
    stmt_id: u32,
    null_bitmap: &[u8],
    new_bound: u8,
    types: &[(u8, u8)],
    values: &[u8],
) -> Vec<u8> {
    let mut p = vec![COM_STMT_EXECUTE];
    p.extend_from_slice(&stmt_id.to_le_bytes());
    p.push(0); // flags
    p.extend_from_slice(&1u32.to_le_bytes()); // iteration_count
    p.extend_from_slice(null_bitmap);
    p.push(new_bound);
    for (ty, flags) in types {
        p.push(*ty);
        p.push(*flags);
    }
    p.extend_from_slice(values);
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

/// 极简 binary row 解码器：只处理 Int32 列 + NULL bitmap。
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

#[test]
fn prepare_select_reports_params_columns_and_definitions() {
    let mut c = Conn::new();
    let packets = c.cmd(&prepare_payload("SELECT n FROM t WHERE n = ?"));
    assert_eq!(
        packets.len(),
        5,
        "PREPARE_OK + param def + EOF + col def + EOF"
    );

    // COM_STMT_PREPARE_OK: 0x00 | id(4) | columns(2) | params(2) | reserved(1) | warnings(2)
    let ok = &packets[0];
    assert_eq!(ok[0], 0x00);
    assert_eq!(
        u32::from_le_bytes(ok[1..5].try_into().unwrap()),
        1,
        "stmt_id"
    );
    assert_eq!(
        u16::from_le_bytes(ok[5..7].try_into().unwrap()),
        1,
        "num_columns"
    );
    assert_eq!(
        u16::from_le_bytes(ok[7..9].try_into().unwrap()),
        1,
        "num_params"
    );
    assert_eq!(ok[9], 0, "reserved_1");
    assert_eq!(
        u16::from_le_bytes(ok[10..12].try_into().unwrap()),
        0,
        "warnings"
    );
    assert_eq!(ok.len(), 12);

    // 先参数定义（名字 "?"，LONG），再结果列定义（name=n，LONG）
    assert_eq!(parse_column_def(&packets[1]), ("?".into(), MYSQL_TYPE_LONG));
    assert_eq!(packets[2][0], 0xFE, "EOF after parameter definitions");
    assert_eq!(parse_column_def(&packets[3]), ("n".into(), MYSQL_TYPE_LONG));
    assert_eq!(packets[4][0], 0xFE, "EOF after column definitions");
}

#[test]
fn execute_int32_param_yields_binary_row() {
    let mut c = Conn::new();
    c.cmd(&prepare_payload("SELECT n FROM t WHERE n = ?"));

    let mut values = Vec::new();
    values.extend_from_slice(&42i32.to_le_bytes());
    let packets = c.cmd(&exec_payload(1, &[0], 1, &[(MYSQL_TYPE_LONG, 0)], &values));

    assert_eq!(c.mock.last_params, vec![SqlValue::Int32(42)]);
    assert_eq!(packets.len(), 5, "count + coldef + EOF + row + EOF");
    assert_eq!(packets[0], vec![1], "column_count lenenc");
    assert_eq!(parse_column_def(&packets[1]).0, "n");
    assert_eq!(packets[2][0], 0xFE);
    assert_eq!(decode_int32_row(&packets[3], 1), vec![Some(42)]);
    assert_eq!(packets[4][0], 0xFE);

    // new_params_bound_flag=0：复用上次类型，只带值
    let mut values = Vec::new();
    values.extend_from_slice(&43i32.to_le_bytes());
    let packets = c.cmd(&exec_payload(1, &[0], 0, &[], &values));
    assert_eq!(c.mock.last_params, vec![SqlValue::Int32(43)]);
    assert_eq!(decode_int32_row(&packets[3], 1), vec![Some(43)]);
}

#[test]
fn null_param_uses_bitmap_and_null_result() {
    let mut c = Conn::new();
    c.cmd(&prepare_payload("SELECT n FROM t WHERE n = ?"));

    // NULL bitmap bit0=1；类型仍需给出，值不出现
    let packets = c.cmd(&exec_payload(1, &[1], 1, &[(MYSQL_TYPE_LONG, 0)], &[]));
    assert_eq!(c.mock.last_params, vec![SqlValue::Null]);
    assert_eq!(decode_int32_row(&packets[3], 1), vec![None]);
}

#[test]
fn unknown_stmt_id_is_err_1243() {
    let mut c = Conn::new();
    let packets = c.cmd(&exec_payload(99, &[], 0, &[], &[]));
    assert_eq!(packets.len(), 1);
    assert_eq!(err_code(&packets[0]), 1243);
    assert_eq!(err_state(&packets[0]), "HY000");
}

#[test]
fn close_is_silent_then_execute_is_1243() {
    let mut c = Conn::new();
    c.cmd(&prepare_payload("SELECT n FROM t WHERE n = ?"));

    assert!(
        c.cmd(&close_payload(1)).is_empty(),
        "COM_STMT_CLOSE is silent"
    );

    let packets = c.cmd(&exec_payload(1, &[], 0, &[], &[]));
    assert_eq!(err_code(&packets[0]), 1243);
}

#[test]
fn reset_keeps_statement_and_requires_rebinding() {
    let mut c = Conn::new();
    c.cmd(&prepare_payload("SELECT n FROM t WHERE n = ?"));
    let packets = c.cmd(&[COM_STMT_RESET, 1, 0, 0, 0]);
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0][0], 0x00, "OK packet");

    // 绑定类型被清空：flag=0 不得静默猜测
    let packets = c.cmd(&exec_payload(1, &[0], 0, &[], &[1, 0, 0, 0]));
    assert_eq!(err_code(&packets[0]), 1235);

    // 重新给类型后仍可执行（语句未被删除）
    let packets = c.cmd(&exec_payload(
        1,
        &[0],
        1,
        &[(MYSQL_TYPE_LONG, 0)],
        &[7, 0, 0, 0],
    ));
    assert_eq!(decode_int32_row(&packets[3], 1), vec![Some(7)]);
}

#[test]
fn command_output_maps_to_ok_packet() {
    let mut c = Conn::new();
    let packets = c.cmd(&prepare_payload("INSERT INTO t VALUES (?)"));
    assert_eq!(
        packets.len(),
        3,
        "PREPARE_OK + param def + EOF (no result columns)"
    );
    assert_eq!(parse_column_def(&packets[1]).1, MYSQL_TYPE_VAR_STRING);

    let mut values = Vec::new();
    values.push(1);
    values.push(b'x');
    let packets = c.cmd(&exec_payload(
        1,
        &[0],
        1,
        &[(MYSQL_TYPE_VAR_STRING, 0)],
        &values,
    ));
    assert_eq!(c.mock.last_params, vec![SqlValue::Utf8("x".into())]);
    assert_eq!(packets.len(), 1);
    let ok = &packets[0];
    assert_eq!(ok[0], 0x00, "OK packet");
    assert_eq!(ok[1], 1, "affected rows lenenc");
    assert!(ok.windows(10).any(|w| w == b"INSERT 0 1"), "tag as info");
}

#[test]
fn send_long_data_is_explicitly_unsupported() {
    let mut c = Conn::new();
    c.cmd(&prepare_payload("INSERT INTO t VALUES (?)"));
    let packets = c.cmd(&[0x18, 1, 0, 0, 0, 0, 0, b'x']);
    assert_eq!(err_code(&packets[0]), 1235);
    assert_eq!(err_state(&packets[0]), "42000");
}
