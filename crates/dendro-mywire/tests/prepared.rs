//! MySQL server-side prepared statements（COM_STMT_*）协议级测试。
//!
//! 直接驱动 `query::dispatch`（跳过握手），用 `WireIo` + `Cursor` 收发帧；
//! 客户端侧解析 COM_STMT_PREPARE_OK / ColumnDefinition41 / binary row，
//! 断言 packet 布局与参数传递。

use std::collections::HashMap;
use std::io::Cursor;

use dendro_mywire::codec::{Reader, WireIo};
use dendro_mywire::column_def::{MYSQL_TYPE_BLOB, MYSQL_TYPE_LONG, MYSQL_TYPE_VAR_STRING};
use dendro_mywire::prepared::PreparedTable;
use dendro_mywire::query;
use dendro_mywire::MyConfig;
use dendro_sql::wire::{
    ColType, ColumnMeta, Output, PrepareMeta, RecordSet, SqlValue, WireResult, WireSession,
};

const COM_STMT_PREPARE: u8 = 0x16;
const COM_STMT_EXECUTE: u8 = 0x17;
const COM_STMT_SEND_LONG_DATA: u8 = 0x18;
const COM_STMT_CLOSE: u8 = 0x19;
const COM_STMT_RESET: u8 = 0x1a;

/// 按 SQL 前缀给 SELECT / INSERT / UPDATE 三套元数据与执行结果。
#[derive(Default)]
struct Mock {
    sql_of: HashMap<String, String>,
    last_params: Vec<SqlValue>,
}

impl Mock {
    fn starts_with(&self, name: &str, kw: &str) -> bool {
        self.sql_of
            .get(name)
            .map(|sql| sql.trim_start().to_ascii_uppercase().starts_with(kw))
            .unwrap_or(false)
    }

    fn is_insert(&self, name: &str) -> bool {
        self.starts_with(name, "INSERT")
    }

    fn is_update(&self, name: &str) -> bool {
        self.starts_with(name, "UPDATE")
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
                param_types: vec![ColType::Utf8],
                result_columns: Vec::new(),
            })
        } else if self.is_update(name) {
            // 两个参数：一个字符串（走长数据）+ 一个整数（内联）
            Ok(PrepareMeta {
                param_types: vec![ColType::Utf8, ColType::Int32],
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
        } else if self.is_update(name) {
            Ok(Output::Command {
                tag: "UPDATE 0 1".into(),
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

fn long_data_payload(stmt_id: u32, param_id: u16, data: &[u8]) -> Vec<u8> {
    let mut p = vec![COM_STMT_SEND_LONG_DATA];
    p.extend_from_slice(&stmt_id.to_le_bytes());
    p.extend_from_slice(&param_id.to_le_bytes());
    p.extend_from_slice(data);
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
fn reset_connection_drops_statements_and_ids() {
    let mut c = Conn::new();
    let prep = c.cmd(&prepare_payload("SELECT ?"));
    let ok = &prep[0];
    assert_eq!(ok[0], 0x00, "COM_STMT_PREPARE_OK");
    let stmt_id = u32::from_le_bytes([ok[1], ok[2], ok[3], ok[4]]);
    assert_eq!(c.table.len(), 1);

    let ack = c.cmd(&[0x1f]); // COM_RESET_CONNECTION
    assert_eq!(ack.len(), 1);
    assert_eq!(ack[0][0], 0x00, "OK packet");
    assert!(c.table.is_empty(), "prepared statements closed by reset");
    assert!(c.mock.sql_of.is_empty(), "engine saw close_prepared");

    let packets = c.cmd(&exec_payload(stmt_id, &[0], 0, &[], &[]));
    assert_eq!(err_code(&packets[0]), 1243, "unknown statement after reset");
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
fn send_long_data_chunks_are_assembled_by_execute() {
    let mut c = Conn::new();
    c.cmd(&prepare_payload("INSERT INTO t VALUES (?)"));

    // 分三包发送，逐包追加；成功时不回任何包
    assert!(
        c.cmd(&long_data_payload(1, 0, b"hello")).is_empty(),
        "SEND_LONG_DATA sends no response"
    );
    assert!(c.cmd(&long_data_payload(1, 0, b" ")).is_empty());
    assert!(c.cmd(&long_data_payload(1, 0, b"world")).is_empty());

    // EXECUTE：bitmap/type 槽位照常，values 区没有该参数的字节
    let packets = c.cmd(&exec_payload(
        1,
        &[0],
        1,
        &[(MYSQL_TYPE_VAR_STRING, 0)],
        &[],
    ));
    assert_eq!(
        c.mock.last_params,
        vec![SqlValue::Utf8("hello world".into())],
        "chunks must be concatenated in packet order"
    );
    assert_eq!(packets.len(), 1, "OK packet only");
    assert_eq!(packets[0][0], 0x00);

    // new_params_bound_flag=0 也能配合长数据：类型复用上次绑定，值区仍省略
    assert!(c.cmd(&long_data_payload(1, 0, b"again")).is_empty());
    let packets = c.cmd(&exec_payload(1, &[0], 0, &[], &[]));
    assert_eq!(c.mock.last_params, vec![SqlValue::Utf8("again".into())]);
    assert_eq!(packets.len(), 1);
}

#[test]
fn long_data_and_inline_param_share_the_value_section() {
    let mut c = Conn::new();
    c.cmd(&prepare_payload("UPDATE t SET a = ? WHERE b = ?"));
    assert!(c.cmd(&long_data_payload(1, 0, b"long text")).is_empty());

    // 参数 0 走长数据（值区省略），参数 1 内联 Int32=7。
    // 若实现把参数 0 也当成内联，参数 1 的字节会被错位解析。
    let packets = c.cmd(&exec_payload(
        1,
        &[0],
        1,
        &[(MYSQL_TYPE_VAR_STRING, 0), (MYSQL_TYPE_LONG, 0)],
        &7i32.to_le_bytes(),
    ));
    assert_eq!(
        c.mock.last_params,
        vec![SqlValue::Utf8("long text".into()), SqlValue::Int32(7)]
    );
    assert_eq!(packets.len(), 1, "OK packet only");
    assert_eq!(packets[0][0], 0x00);
}

#[test]
fn long_data_blob_param_decodes_to_bytes() {
    let mut c = Conn::new();
    c.cmd(&prepare_payload("INSERT INTO t VALUES (?)"));
    assert!(c.cmd(&long_data_payload(1, 0, &[0x00, 0xFF])).is_empty());
    assert!(c.cmd(&long_data_payload(1, 0, &[0x10])).is_empty());

    let packets = c.cmd(&exec_payload(1, &[0], 1, &[(MYSQL_TYPE_BLOB, 0)], &[]));
    assert_eq!(
        c.mock.last_params,
        vec![SqlValue::Bytes(vec![0x00, 0xFF, 0x10])]
    );
    assert_eq!(packets.len(), 1);
}

#[test]
fn long_data_with_incompatible_type_is_1235_without_partial_results() {
    let mut c = Conn::new();
    c.cmd(&prepare_payload("SELECT n FROM t WHERE n = ?")); // Int32 参数
    assert!(c.cmd(&long_data_payload(1, 0, b"42")).is_empty());

    // 长数据 + 数值 wire 类型 → 1235，且 ERR 是唯一响应包（没有列定义/行）
    let packets = c.cmd(&exec_payload(1, &[0], 1, &[(MYSQL_TYPE_LONG, 0)], &[]));
    assert_eq!(packets.len(), 1, "ERR must be the only response packet");
    assert_eq!(err_code(&packets[0]), 1235);
    assert_eq!(err_state(&packets[0]), "42000");

    // 缓冲已被本次 EXECUTE 消费：再执行一次不带值 → 1064（不会静默复用旧字节）
    let packets = c.cmd(&exec_payload(1, &[0], 0, &[], &[]));
    assert_eq!(err_code(&packets[0]), 1064);
}

#[test]
fn execute_consumes_long_data_once() {
    let mut c = Conn::new();
    c.cmd(&prepare_payload("INSERT INTO t VALUES (?)"));
    assert!(c.cmd(&long_data_payload(1, 0, b"abc")).is_empty());

    let packets = c.cmd(&exec_payload(
        1,
        &[0],
        1,
        &[(MYSQL_TYPE_VAR_STRING, 0)],
        &[],
    ));
    assert_eq!(c.mock.last_params, vec![SqlValue::Utf8("abc".into())]);
    assert_eq!(packets.len(), 1);

    // MySQL 在 EXECUTE 后清空长数据：第二次不带值即为畸形参数包
    let packets = c.cmd(&exec_payload(1, &[0], 0, &[], &[]));
    assert_eq!(err_code(&packets[0]), 1064);
}

#[test]
fn unknown_stmt_id_for_long_data_is_1243() {
    let mut c = Conn::new();
    let packets = c.cmd(&long_data_payload(99, 0, b"x"));
    assert_eq!(packets.len(), 1);
    assert_eq!(err_code(&packets[0]), 1243);
    assert_eq!(err_state(&packets[0]), "HY000");
}

#[test]
fn long_data_param_out_of_range_is_1210() {
    let mut c = Conn::new();
    c.cmd(&prepare_payload("INSERT INTO t VALUES (?)")); // 只有参数 0

    let packets = c.cmd(&long_data_payload(1, 3, b"x"));
    assert_eq!(packets.len(), 1);
    assert_eq!(err_code(&packets[0]), 1210);
    assert_eq!(err_state(&packets[0]), "HY000");

    // 越界数据没有落进参数 0：随后内联执行取到的仍是包里的值
    let packets = c.cmd(&exec_payload(
        1,
        &[0],
        1,
        &[(MYSQL_TYPE_VAR_STRING, 0)],
        &[3, b'a', b'b', b'c'],
    ));
    assert_eq!(c.mock.last_params, vec![SqlValue::Utf8("abc".into())]);
    assert_eq!(packets.len(), 1);
}

#[test]
fn reset_clears_long_data_buffers() {
    let mut c = Conn::new();
    c.cmd(&prepare_payload("INSERT INTO t VALUES (?)"));
    assert!(c.cmd(&long_data_payload(1, 0, b"aaa")).is_empty());

    let packets = c.cmd(&[COM_STMT_RESET, 1, 0, 0, 0]);
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0][0], 0x00, "OK packet");

    // RESET 后缓冲已清：内联值生效（未被旧长数据顶替）
    let packets = c.cmd(&exec_payload(
        1,
        &[0],
        1,
        &[(MYSQL_TYPE_VAR_STRING, 0)],
        &[3, b'b', b'b', b'b'],
    ));
    assert_eq!(c.mock.last_params, vec![SqlValue::Utf8("bbb".into())]);
    assert_eq!(packets.len(), 1);
}

#[test]
fn close_drops_long_data_with_the_statement() {
    let mut c = Conn::new();
    c.cmd(&prepare_payload("INSERT INTO t VALUES (?)"));
    assert!(c.cmd(&long_data_payload(1, 0, b"x")).is_empty());

    assert!(
        c.cmd(&close_payload(1)).is_empty(),
        "COM_STMT_CLOSE is silent"
    );
    // 语句连同长数据缓冲一起丢弃：后续命令都按未知 id 处理
    let packets = c.cmd(&long_data_payload(1, 0, b"y"));
    assert_eq!(err_code(&packets[0]), 1243);
    let packets = c.cmd(&exec_payload(
        1,
        &[0],
        1,
        &[(MYSQL_TYPE_VAR_STRING, 0)],
        &[],
    ));
    assert_eq!(err_code(&packets[0]), 1243);
}

#[test]
fn zero_length_long_data_chunk_marks_the_parameter() {
    let mut c = Conn::new();
    c.cmd(&prepare_payload("INSERT INTO t VALUES (?)"));
    // 空 chunk 也算「该参数有长数据」：EXECUTE 值区省略、值为空串
    assert!(c.cmd(&long_data_payload(1, 0, b"")).is_empty());

    let packets = c.cmd(&exec_payload(
        1,
        &[0],
        1,
        &[(MYSQL_TYPE_VAR_STRING, 0)],
        &[],
    ));
    assert_eq!(c.mock.last_params, vec![SqlValue::Utf8(String::new())]);
    assert_eq!(packets.len(), 1);
}

#[test]
fn tiny_medium_long_blob_params_decode_as_bytes() {
    use dendro_mywire::column_def::{
        MYSQL_TYPE_LONG_BLOB, MYSQL_TYPE_MEDIUM_BLOB, MYSQL_TYPE_TINY_BLOB,
    };
    use dendro_mywire::prepared::{read_execute_params, PreparedStmt};
    use dendro_mywire::codec::Reader;
    use dendro_sql::wire::{ColType, SqlValue};

    for ty in [MYSQL_TYPE_TINY_BLOB, MYSQL_TYPE_MEDIUM_BLOB, MYSQL_TYPE_LONG_BLOB] {
        let mut stmt = PreparedStmt::new("s".into(), vec![ColType::Utf8], vec![]);
        // bitmap(0), new_bound=1, type pair, lenenc value [1,2,3]
        let buf = [0u8, 1, ty, 0, 3, 1, 2, 3];
        let mut r = Reader::new(&buf);
        let values = read_execute_params(&mut r, &mut stmt).expect("decode blob variant");
        assert_eq!(values, vec![SqlValue::Bytes(vec![1, 2, 3])]);
    }

    // Long-data path uses the buffer for the same variants.
    for ty in [MYSQL_TYPE_TINY_BLOB, MYSQL_TYPE_MEDIUM_BLOB, MYSQL_TYPE_LONG_BLOB] {
        let mut stmt = PreparedStmt::new("s".into(), vec![ColType::Utf8], vec![]);
        stmt.append_long_data(0, b"abc").unwrap();
        // bitmap(0), new_bound=1, type pair; value bytes omitted for long data
        let buf = [0u8, 1, ty, 0];
        let mut r = Reader::new(&buf);
        let values = read_execute_params(&mut r, &mut stmt).expect("decode long data blob variant");
        assert_eq!(values, vec![SqlValue::Bytes(b"abc".to_vec())]);
    }
}

#[test]
fn decimal_params_decode_as_text() {
    use dendro_mywire::column_def::{MYSQL_TYPE_DECIMAL, MYSQL_TYPE_NEWDECIMAL};
    use dendro_mywire::prepared::{read_execute_params, PreparedStmt};
    use dendro_mywire::codec::Reader;
    use dendro_sql::wire::{ColType, SqlValue};

    for ty in [MYSQL_TYPE_DECIMAL, MYSQL_TYPE_NEWDECIMAL] {
        let mut stmt = PreparedStmt::new("s".into(), vec![ColType::Utf8], vec![]);
        // bitmap(0), new_bound=1, type pair, lenenc "123.45"
        let mut buf = vec![0u8, 1, ty, 0, 6];
        buf.extend_from_slice(b"123.45");
        let mut r = Reader::new(&buf);
        let values = read_execute_params(&mut r, &mut stmt).expect("decode decimal");
        assert_eq!(values, vec![SqlValue::Utf8("123.45".into())]);
    }
}
