//! 每连接预编译语句表 + MySQL binary protocol 参数解码 / 结果行编码
//! （SPEC 06 §3「COM_STMT_PREPARE / COM_STMT_EXECUTE」）。
//!
//! 范围（usable baseline）：
//! - 状态：`stmt_id(u32)` → `{ name, param_types, result_columns, bound_types }`；
//!   `bound_types` 记住上次 EXECUTE 传来的 MySQL 参数类型，供
//!   `new_params_bound_flag == 0` 的重复执行解析参数值（值本身每次 EXECUTE
//!   都会重发，类型可省略——与 libmysql 的行为一致）。
//! - 参数：TINY/SHORT/LONG/LONGLONG/FLOAT/DOUBLE/STRING(BLOB)/DATE(DATETIME/
//!   TIMESTAMP) 解码为 [`SqlValue`]；NULL bitmap 优先。
//! - 结果行：上述核心 [`ColType`] 的 binary row 编码。
//!
//! 不支持：`MYSQL_TYPE_NEWDECIMAL`（DECIMAL 语义）、BIT/GEOMETRY/JSON 等
//! 扩展类型 → 由调用方回 ERR 1235 "42000"（ER_NOT_SUPPORTED_YET），
//! 绝不写半截行污染结果流。`COM_STMT_SEND_LONG_DATA` 同样显式 1235（见
//! `query.rs`），因为长期参数缓冲需要与 EXECUTE 的参数跳过规则配套，
//! 基线不做半成品实现。

use std::collections::HashMap;

use dendro_sql::wire::{days_from_civil, ColType, ColumnMeta, RecordSet, SqlValue};

use crate::codec::write_lenenc_str;
use crate::codec::Reader;
use crate::column_def::{
    MYSQL_TYPE_BLOB, MYSQL_TYPE_DATE, MYSQL_TYPE_DATETIME, MYSQL_TYPE_DOUBLE, MYSQL_TYPE_FLOAT,
    MYSQL_TYPE_LONG, MYSQL_TYPE_LONGLONG, MYSQL_TYPE_NEWDECIMAL, MYSQL_TYPE_NULL, MYSQL_TYPE_SHORT,
    MYSQL_TYPE_STRING, MYSQL_TYPE_TIMESTAMP, MYSQL_TYPE_TINY, MYSQL_TYPE_VAR_STRING,
};

/// EXECUTE 包中的一个参数类型对：MySQL type code + unsigned flag（0x80）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundParam {
    pub ty: u8,
    pub unsigned: bool,
}

/// 一条服务端预编译语句的协议侧状态。
#[derive(Debug, Clone)]
pub struct PreparedStmt {
    /// 交给 `WireSession` 的名字（SQL 由引擎持有）。
    pub name: String,
    /// 引擎在 PREPARE 时声明的参数类型（决定 PREPARE_OK 的 num_params 与参数定义）。
    pub param_types: Vec<ColType>,
    /// PREPARE 时声明的结果列（决定 PREPARE_OK 的 num_columns 与列定义）。
    pub result_columns: Vec<ColumnMeta>,
    /// 最近一次 EXECUTE 绑定的 wire 类型；`new_params_bound_flag == 0` 时复用。
    pub bound_types: Vec<BoundParam>,
}

impl PreparedStmt {
    pub fn new(name: String, param_types: Vec<ColType>, result_columns: Vec<ColumnMeta>) -> Self {
        Self {
            name,
            param_types,
            result_columns,
            bound_types: Vec::new(),
        }
    }

    /// COM_STMT_RESET：保留语句，清空绑定类型（下次 EXECUTE 必须重新给类型）。
    pub fn reset(&mut self) {
        self.bound_types.clear();
    }
}

/// 每连接语句表。`stmt_id` 从 1 起分配；CLOSE 后 id 不复用（与 MySQL 一致）。
#[derive(Debug, Default)]
pub struct PreparedTable {
    next_id: u32,
    stmts: HashMap<u32, PreparedStmt>,
}

impl PreparedTable {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            stmts: HashMap::new(),
        }
    }

    /// 预留一个新 id（1 起）。调用方在 PREPARE 成功后才 `insert`。
    pub fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    pub fn insert(&mut self, id: u32, stmt: PreparedStmt) {
        self.stmts.insert(id, stmt);
    }

    pub fn get(&self, id: u32) -> Option<&PreparedStmt> {
        self.stmts.get(&id)
    }

    pub fn get_mut(&mut self, id: u32) -> Option<&mut PreparedStmt> {
        self.stmts.get_mut(&id)
    }

    pub fn remove(&mut self, id: u32) -> Option<PreparedStmt> {
        self.stmts.remove(&id)
    }

    pub fn len(&self) -> usize {
        self.stmts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.stmts.is_empty()
    }
}

/// EXECUTE 参数解码失败原因。
#[derive(Debug, PartialEq, Eq)]
pub enum ParamError {
    /// 包被截断 / 长度字段非法。
    Malformed,
    /// 类型或取值超出基线支持范围（→ ERR 1235）。
    Unsupported(String),
}

/// 解析 COM_STMT_EXECUTE 的参数区（NULL bitmap 起，直到包尾）：
/// `null_bitmap((n+7)/8) | new_params_bound_flag(1) | [type 对×n] | values`。
///
/// `n` 来自 PREPARE 时声明的参数个数。`new_params_bound_flag == 0` 时
/// 复用 `stmt.bound_types`（第一次执行前必须为 1，否则报 unsupported）。
pub fn read_execute_params(
    r: &mut Reader<'_>,
    stmt: &mut PreparedStmt,
) -> Result<Vec<SqlValue>, ParamError> {
    let n = stmt.param_types.len();
    if n == 0 {
        return Ok(Vec::new());
    }
    let bitmap_len = n.div_ceil(8);
    let bitmap = r.take(bitmap_len).map_err(|_| ParamError::Malformed)?;
    let new_bound = r.u8().map_err(|_| ParamError::Malformed)?;
    if new_bound != 0 {
        let mut types = Vec::with_capacity(n);
        for _ in 0..n {
            let ty = r.u8().map_err(|_| ParamError::Malformed)?;
            let flags = r.u8().map_err(|_| ParamError::Malformed)?;
            types.push(BoundParam {
                ty,
                unsigned: flags & 0x80 != 0,
            });
        }
        stmt.bound_types = types;
    } else if stmt.bound_types.len() != n {
        return Err(ParamError::Unsupported(
            "no parameter types bound (new_params_bound_flag=0 before any typed EXECUTE)".into(),
        ));
    }

    let mut out = Vec::with_capacity(n);
    for (i, bt) in stmt.bound_types.clone().into_iter().enumerate() {
        let is_null = bitmap[i / 8] & (1 << (i % 8)) != 0;
        if is_null {
            out.push(SqlValue::Null);
            continue;
        }
        out.push(decode_value(r, bt, stmt.param_types.get(i).copied())?);
    }
    Ok(out)
}

fn decode_value(
    r: &mut Reader<'_>,
    bt: BoundParam,
    hint: Option<ColType>,
) -> Result<SqlValue, ParamError> {
    let malformed = |_| ParamError::Malformed;
    Ok(match bt.ty {
        MYSQL_TYPE_NULL => SqlValue::Null,
        MYSQL_TYPE_TINY => {
            let raw = r.u8().map_err(malformed)?;
            if hint == Some(ColType::Bool) {
                // 引擎声明为 Bool（BOOL ≡ TINYINT(1)）时按布尔值交付
                SqlValue::Bool(raw != 0)
            } else if bt.unsigned {
                SqlValue::Int32(raw as i32)
            } else {
                SqlValue::Int32(raw as i8 as i32)
            }
        }
        MYSQL_TYPE_SHORT => {
            let raw = r.take(2).map_err(malformed)?;
            let b = [raw[0], raw[1]];
            SqlValue::Int32(if bt.unsigned {
                u16::from_le_bytes(b) as i32
            } else {
                i16::from_le_bytes(b) as i32
            })
        }
        MYSQL_TYPE_LONG => {
            let raw = r.take(4).map_err(malformed)?;
            let b = [raw[0], raw[1], raw[2], raw[3]];
            if bt.unsigned {
                SqlValue::Int64(u32::from_le_bytes(b) as i64)
            } else {
                SqlValue::Int32(i32::from_le_bytes(b))
            }
        }
        MYSQL_TYPE_LONGLONG => {
            let raw = r.take(8).map_err(malformed)?;
            let b: [u8; 8] = raw.try_into().map_err(|_| ParamError::Malformed)?;
            if bt.unsigned {
                match i64::try_from(u64::from_le_bytes(b)) {
                    Ok(v) => SqlValue::Int64(v),
                    Err(_) => {
                        return Err(ParamError::Unsupported(
                            "unsigned BIGINT parameter exceeds i64 range".into(),
                        ))
                    }
                }
            } else {
                SqlValue::Int64(i64::from_le_bytes(b))
            }
        }
        MYSQL_TYPE_FLOAT => {
            let raw = r.take(4).map_err(malformed)?;
            let b: [u8; 4] = raw.try_into().map_err(|_| ParamError::Malformed)?;
            SqlValue::Float64(f32::from_le_bytes(b) as f64)
        }
        MYSQL_TYPE_DOUBLE => {
            let raw = r.take(8).map_err(malformed)?;
            let b: [u8; 8] = raw.try_into().map_err(|_| ParamError::Malformed)?;
            SqlValue::Float64(f64::from_le_bytes(b))
        }
        MYSQL_TYPE_STRING | MYSQL_TYPE_VAR_STRING => {
            let raw = r.lenenc_bytes().map_err(malformed)?;
            SqlValue::Utf8(String::from_utf8_lossy(raw).into_owned())
        }
        MYSQL_TYPE_BLOB => {
            let raw = r.lenenc_bytes().map_err(malformed)?;
            SqlValue::Bytes(raw.to_vec())
        }
        MYSQL_TYPE_DATE => match read_date(r)? {
            Some(days) => SqlValue::Date32(days),
            None => SqlValue::Null, // MySQL '0000-00-00' 无 SqlValue 表示，落 Null
        },
        MYSQL_TYPE_DATETIME | MYSQL_TYPE_TIMESTAMP => match read_datetime(r)? {
            Some(ms) => SqlValue::TimestampMs(ms),
            None => SqlValue::Null,
        },
        MYSQL_TYPE_NEWDECIMAL => {
            return Err(ParamError::Unsupported(
                "DECIMAL parameters are not supported yet (send as STRING)".into(),
            ))
        }
        other => {
            return Err(ParamError::Unsupported(format!(
                "parameter wire type 0x{other:02x} is not supported"
            )))
        }
    })
}

/// binary DATE：len(1) [=4] + year u16 + month u8 + day u8。len=0 = 零日期。
fn read_date(r: &mut Reader<'_>) -> Result<Option<i32>, ParamError> {
    match r.u8().map_err(|_| ParamError::Malformed)? {
        0 => Ok(None),
        4 => {
            let y = r.u16_le().map_err(|_| ParamError::Malformed)?;
            let mo = r.u8().map_err(|_| ParamError::Malformed)?;
            let d = r.u8().map_err(|_| ParamError::Malformed)?;
            if mo == 0 || d == 0 {
                return Ok(None);
            }
            Ok(Some(days_from_civil(y as i64, mo as u32, d as u32) as i32))
        }
        _ => Err(ParamError::Malformed),
    }
}

/// binary DATETIME/TIMESTAMP：len=0 零值 / 4 仅日期 / 7 秒精度 / 11 微秒精度。
fn read_datetime(r: &mut Reader<'_>) -> Result<Option<i64>, ParamError> {
    let len = r.u8().map_err(|_| ParamError::Malformed)?;
    if len == 0 {
        return Ok(None);
    }
    if !matches!(len, 4 | 7 | 11) {
        return Err(ParamError::Malformed);
    }
    let y = r.u16_le().map_err(|_| ParamError::Malformed)?;
    let mo = r.u8().map_err(|_| ParamError::Malformed)?;
    let d = r.u8().map_err(|_| ParamError::Malformed)?;
    let (mut hh, mut mi, mut ss) = (0u8, 0u8, 0u8);
    let mut micros = 0u32;
    if len >= 7 {
        hh = r.u8().map_err(|_| ParamError::Malformed)?;
        mi = r.u8().map_err(|_| ParamError::Malformed)?;
        ss = r.u8().map_err(|_| ParamError::Malformed)?;
    }
    if len == 11 {
        micros = r.u32_le().map_err(|_| ParamError::Malformed)?;
    }
    if mo == 0 || d == 0 {
        return Ok(None);
    }
    let days = days_from_civil(y as i64, mo as u32, d as u32);
    Ok(Some(
        days * 86_400_000
            + hh as i64 * 3_600_000
            + mi as i64 * 60_000
            + ss as i64 * 1000
            + (micros / 1000) as i64,
    ))
}

/// 结果集 → binary row 包（每包已含 0x00 头与 NULL bitmap）。
///
/// 先完整编码再返回，调用方可在写任何响应帧之前把错误转成 ERR 1235，
/// 避免“列定义已发出、行才失败”的半截结果流。
pub fn encode_binary_rows(rs: &RecordSet) -> Result<Vec<Vec<u8>>, String> {
    let n = rs.columns.len();
    let bitmap_len = n.div_ceil(8);
    let mut rows = Vec::with_capacity(rs.rows.len());
    for row in &rs.rows {
        if row.len() != n {
            return Err(format!(
                "row has {} values but result has {} columns",
                row.len(),
                n
            ));
        }
        let mut b = vec![0u8; 1 + bitmap_len];
        for (i, (v, col)) in row.iter().zip(&rs.columns).enumerate() {
            if v.is_null() {
                b[1 + i / 8] |= 1 << (i % 8);
                continue;
            }
            encode_value(&mut b, col.ty, v)?;
        }
        rows.push(b);
    }
    Ok(rows)
}

fn encode_value(b: &mut Vec<u8>, ty: ColType, v: &SqlValue) -> Result<(), String> {
    match ty {
        ColType::Bool => match v {
            SqlValue::Bool(x) => b.push(*x as u8),
            SqlValue::Int32(x) => b.push((*x != 0) as u8),
            SqlValue::Int64(x) => b.push((*x != 0) as u8),
            other => return Err(mismatch(ty, other)),
        },
        ColType::Int32 => {
            let x: i32 = match v {
                SqlValue::Int32(x) => *x,
                SqlValue::Bool(x) => *x as i32,
                SqlValue::Int64(x) => (*x).try_into().map_err(|_| mismatch(ty, v))?,
                other => return Err(mismatch(ty, other)),
            };
            b.extend_from_slice(&x.to_le_bytes());
        }
        ColType::Int64 => {
            let x: i64 = match v {
                SqlValue::Int64(x) => *x,
                SqlValue::Int32(x) => *x as i64,
                SqlValue::Bool(x) => *x as i64,
                other => return Err(mismatch(ty, other)),
            };
            b.extend_from_slice(&x.to_le_bytes());
        }
        ColType::Float64 => {
            let x: f64 = match v {
                SqlValue::Float64(x) => *x,
                SqlValue::Int32(x) => *x as f64,
                SqlValue::Int64(x) => *x as f64,
                SqlValue::Bool(x) => *x as i32 as f64,
                other => return Err(mismatch(ty, other)),
            };
            b.extend_from_slice(&x.to_le_bytes());
        }
        ColType::Utf8 => match v {
            SqlValue::Utf8(s) => write_lenenc_str(b, s.as_bytes()),
            SqlValue::Bytes(bs) => {
                let s = std::str::from_utf8(bs).map_err(|_| mismatch(ty, v))?;
                write_lenenc_str(b, s.as_bytes());
            }
            other => return Err(mismatch(ty, other)),
        },
        ColType::Bytes => match v {
            SqlValue::Bytes(bs) => write_lenenc_str(b, bs),
            SqlValue::Utf8(s) => write_lenenc_str(b, s.as_bytes()),
            other => return Err(mismatch(ty, other)),
        },
        ColType::Date32 => {
            let days = match v {
                SqlValue::Date32(d) => *d as i64,
                SqlValue::TimestampMs(ms) => ms.div_euclid(86_400_000),
                other => return Err(mismatch(ty, other)),
            };
            encode_date(b, days)?;
        }
        ColType::TimestampMs => {
            let ms = match v {
                SqlValue::TimestampMs(ms) => *ms,
                SqlValue::Date32(d) => *d as i64 * 86_400_000,
                other => return Err(mismatch(ty, other)),
            };
            encode_datetime(b, ms)?;
        }
    }
    Ok(())
}

fn mismatch(ty: ColType, v: &SqlValue) -> String {
    format!(
        "cannot encode {} value as {} column in binary result row",
        v.type_name(),
        ty.type_name()
    )
}

/// binary DATE：len=4 + year/month/day；年份超出 MySQL 支持范围 → 不支持。
fn encode_date(b: &mut Vec<u8>, days: i64) -> Result<(), String> {
    let (y, m, d) = civil_from_days(days);
    if !(0..=9999).contains(&y) {
        return Err(format!("date year {y} is outside MySQL range 0..=9999"));
    }
    b.push(4);
    b.extend_from_slice(&(y as u16).to_le_bytes());
    b.push(m as u8);
    b.push(d as u8);
    Ok(())
}

/// binary DATETIME：len=7（秒精度）或 len=11（带微秒）。
fn encode_datetime(b: &mut Vec<u8>, ms: i64) -> Result<(), String> {
    let days = ms.div_euclid(86_400_000);
    let rem = ms.rem_euclid(86_400_000);
    let (y, m, d) = civil_from_days(days);
    if !(0..=9999).contains(&y) {
        return Err(format!(
            "timestamp year {y} is outside MySQL range 0..=9999"
        ));
    }
    let hh = (rem / 3_600_000) as u8;
    let mi = ((rem % 3_600_000) / 60_000) as u8;
    let ss = ((rem % 60_000) / 1000) as u8;
    let micros = ((rem % 1000) * 1000) as u32;
    if micros == 0 {
        b.push(7);
        b.extend_from_slice(&(y as u16).to_le_bytes());
        b.extend_from_slice(&[m as u8, d as u8, hh, mi, ss]);
    } else {
        b.push(11);
        b.extend_from_slice(&(y as u16).to_le_bytes());
        b.extend_from_slice(&[m as u8, d as u8, hh, mi, ss]);
        b.extend_from_slice(&micros.to_le_bytes());
    }
    Ok(())
}

/// 自 1970-01-01 的天数 → (年, 月, 日)。与 `dendro_sql::wire::format_date`
/// 内部算法一致（该函数未公开逆向转换，协议层保留一份私有实现）。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table_with_stmt(param_types: Vec<ColType>, columns: Vec<ColumnMeta>) -> PreparedTable {
        let mut t = PreparedTable::new();
        t.insert(1, PreparedStmt::new("p".into(), param_types, columns));
        t
    }

    #[test]
    fn ids_start_at_one_and_close_does_not_reuse() {
        let mut t = PreparedTable::new();
        assert_eq!(t.alloc_id(), 1);
        t.insert(1, PreparedStmt::new("p".into(), vec![], vec![]));
        assert_eq!(t.alloc_id(), 2);
        assert_eq!(t.remove(1).map(|s| s.name), Some("p".into()));
        assert_eq!(t.alloc_id(), 3);
    }

    #[test]
    fn decodes_int32_param_and_reuses_bound_types() {
        let mut t = table_with_stmt(vec![ColType::Int32], vec![]);
        let stmt = t.get_mut(1).unwrap();
        // bitmap=0, new=1, LONG/0, 42
        let buf = [0u8, 1, MYSQL_TYPE_LONG, 0, 42, 0, 0, 0];
        let mut r = Reader::new(&buf);
        assert_eq!(
            read_execute_params(&mut r, stmt),
            Ok(vec![SqlValue::Int32(42)])
        );

        // 第二次：new=0，只带值
        let buf = [0u8, 0, 7, 0, 0, 0];
        let mut r = Reader::new(&buf);
        assert_eq!(
            read_execute_params(&mut r, stmt),
            Ok(vec![SqlValue::Int32(7)])
        );
    }

    #[test]
    fn null_bitmap_overrides_value() {
        let mut t = table_with_stmt(vec![ColType::Int32], vec![]);
        let stmt = t.get_mut(1).unwrap();
        let buf = [1u8, 1, MYSQL_TYPE_LONG, 0, 42, 0, 0, 0];
        let mut r = Reader::new(&buf);
        assert_eq!(read_execute_params(&mut r, stmt), Ok(vec![SqlValue::Null]));
    }

    #[test]
    fn decodes_datetime_and_unsigned() {
        let mut t = table_with_stmt(vec![ColType::TimestampMs], vec![]);
        let stmt = t.get_mut(1).unwrap();
        // bitmap=0,new=1,DATETIME,0, len=7, 2020-01-02 03:04:05
        let buf = [0u8, 1, MYSQL_TYPE_DATETIME, 0, 7, 0xE4, 0x07, 1, 2, 3, 4, 5];
        let mut r = Reader::new(&buf);
        let expected = SqlValue::TimestampMs(
            days_from_civil(2020, 1, 2) * 86_400_000 + 3 * 3_600_000 + 4 * 60_000 + 5_000,
        );
        assert_eq!(read_execute_params(&mut r, stmt), Ok(vec![expected]));
    }

    #[test]
    fn rejects_unsupported_wire_type() {
        let mut t = table_with_stmt(vec![ColType::Int32], vec![]);
        let stmt = t.get_mut(1).unwrap();
        let buf = [0u8, 1, 0xF6, 0]; // NEWDECIMAL，无值
        let mut r = Reader::new(&buf);
        assert!(matches!(
            read_execute_params(&mut r, stmt),
            Err(ParamError::Unsupported(_))
        ));
    }

    #[test]
    fn encodes_core_binary_types() {
        let rs = RecordSet {
            columns: vec![
                ColumnMeta {
                    name: "b".into(),
                    ty: ColType::Bool,
                },
                ColumnMeta {
                    name: "i".into(),
                    ty: ColType::Int32,
                },
                ColumnMeta {
                    name: "l".into(),
                    ty: ColType::Int64,
                },
                ColumnMeta {
                    name: "d".into(),
                    ty: ColType::Float64,
                },
                ColumnMeta {
                    name: "s".into(),
                    ty: ColType::Utf8,
                },
                ColumnMeta {
                    name: "x".into(),
                    ty: ColType::Bytes,
                },
                ColumnMeta {
                    name: "dt".into(),
                    ty: ColType::Date32,
                },
                ColumnMeta {
                    name: "ts".into(),
                    ty: ColType::TimestampMs,
                },
            ],
            rows: vec![vec![
                SqlValue::Bool(true),
                SqlValue::Int32(7),
                SqlValue::Int64(-9),
                SqlValue::Float64(1.5),
                SqlValue::Utf8("hi".into()),
                SqlValue::Bytes(vec![0, 255]),
                SqlValue::Date32(0),
                SqlValue::TimestampMs(1000),
            ]],
        };
        let rows = encode_binary_rows(&rs).unwrap();
        assert_eq!(rows.len(), 1);
        let p = &rows[0];
        // 8 列 → 1 字节 bitmap；空 bitmap + 各值
        assert_eq!(p[0], 0x00);
        assert_eq!(p[1], 0x00);
        assert_eq!(
            &p[2..],
            &{
                let mut e = Vec::new();
                e.push(1);
                e.extend_from_slice(&7i32.to_le_bytes());
                e.extend_from_slice(&(-9i64).to_le_bytes());
                e.extend_from_slice(&1.5f64.to_le_bytes());
                e.extend_from_slice(&[2, b'h', b'i']);
                e.extend_from_slice(&[2, 0, 255]);
                e.extend_from_slice(&[4, 0xB2, 0x07, 1, 1]); // 1970-01-01
                e.extend_from_slice(&[7, 0xB2, 0x07, 1, 1, 0, 0, 1]); // 1970-01-01 00:00:01
                e
            }[..]
        );
    }

    #[test]
    fn null_columns_set_bitmap() {
        let rs = RecordSet {
            columns: vec![
                ColumnMeta {
                    name: "a".into(),
                    ty: ColType::Int32,
                },
                ColumnMeta {
                    name: "b".into(),
                    ty: ColType::Int32,
                },
            ],
            rows: vec![vec![SqlValue::Null, SqlValue::Int32(3)]],
        };
        let rows = encode_binary_rows(&rs).unwrap();
        assert_eq!(rows[0][0], 0x00);
        assert_eq!(rows[0][1], 0x01);
        assert_eq!(&rows[0][2..], &3i32.to_le_bytes());
    }

    #[test]
    fn mismatched_row_width_is_error() {
        let rs = RecordSet {
            columns: vec![ColumnMeta {
                name: "a".into(),
                ty: ColType::Int32,
            }],
            rows: vec![vec![SqlValue::Int32(1), SqlValue::Int32(2)]],
        };
        assert!(encode_binary_rows(&rs).is_err());
    }
}
