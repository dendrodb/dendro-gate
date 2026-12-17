//! 每连接预编译语句表 + MySQL binary protocol 参数解码 / 结果行编码
//! （SPEC 06 §3「COM_STMT_PREPARE / COM_STMT_EXECUTE / COM_STMT_SEND_LONG_DATA」）。
//!
//! 范围（usable baseline）：
//! - 状态：`stmt_id(u32)` → `{ name, param_types, result_columns, bound_types,
//!   long_data }`；`bound_types` 记住上次 EXECUTE 传来的 MySQL 参数类型，供
//!   `new_params_bound_flag == 0` 的重复执行解析参数值（值本身每次 EXECUTE
//!   都会重发，类型可省略——与 libmysql 的行为一致）。
//! - 参数：TINY/SHORT/LONG/LONGLONG/FLOAT/DOUBLE/STRING(BLOB)/DATE(DATETIME/
//!   TIMESTAMP) 解码为 [`SqlValue`]；NULL bitmap 优先。
//! - 长数据（COM_STMT_SEND_LONG_DATA）：按语句、按参数累积字节；EXECUTE 时
//!   该参数仍占 NULL bitmap / type 数组槽位，但 values 区**不含**它的字节，
//!   值取自缓冲（规则与 MySQL 8.0 服务端一致，详见 [`read_execute_params`]）。
//! - 结果行：上述核心 [`ColType`] 的 binary row 编码。
//!
//! 服务端游标（`CURSOR_TYPE_READ_ONLY` + `COM_STMT_FETCH`）：EXECUTE 时把
//! 结果行**一次性**编码并缓存进语句（只调用一次 `exec_prepared`），响应仅
//! 元数据（列数 + ColumnDefinition41×N + 带 `SERVER_STATUS_CURSOR_EXISTS`
//! 的 EOF）；FETCH 按页从缓存续发 binary row，末页 EOF 置
//! `SERVER_STATUS_LAST_ROW_SENT`。RESET/CLOSE/再次 EXECUTE 均丢弃缓存。
//!
//! DECIMAL/NEWDECIMAL 参数按 MySQL binary 协议（lenenc 字符串）解码为 Utf8，
//! 保留文本精度；结果的 DECIMAL 列类型仍不在基线。BIT/GEOMETRY/JSON 等
//! 扩展类型 → 由调用方回 ERR 1235 "42000"（ER_NOT_SUPPORTED_YET），
//! 绝不写半截行污染结果流。长数据只接受 STRING/VAR_STRING/BLOB 三种 wire
//! 类型（MySQL 的 `is_param_long_data_type` 还含 TINY/MEDIUM/LONG_BLOB），
//! 其余类型 → 同样的 1235，且在任何响应帧之前返回。

use std::collections::HashMap;

use dendro_ir::wire::{days_from_civil, ColType, ColumnMeta, RecordSet, SqlValue};

use crate::codec::write_lenenc_str;
use crate::codec::Reader;
use crate::column_def::{
    MYSQL_TYPE_BLOB, MYSQL_TYPE_DATE, MYSQL_TYPE_DATETIME, MYSQL_TYPE_DECIMAL, MYSQL_TYPE_DOUBLE,
    MYSQL_TYPE_FLOAT,
    MYSQL_TYPE_LONG_BLOB, MYSQL_TYPE_MEDIUM_BLOB, MYSQL_TYPE_TINY_BLOB,
    MYSQL_TYPE_LONG, MYSQL_TYPE_LONGLONG, MYSQL_TYPE_NEWDECIMAL, MYSQL_TYPE_NULL, MYSQL_TYPE_SHORT,
    MYSQL_TYPE_STRING, MYSQL_TYPE_TIMESTAMP, MYSQL_TYPE_TINY, MYSQL_TYPE_VAR_STRING,
};

/// EXECUTE 包中的一个参数类型对：MySQL type code + unsigned flag（0x80）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundParam {
    pub ty: u8,
    pub unsigned: bool,
}

/// COM_STMT_EXECUTE 的 flags 字节：请求只读服务端游标
/// （`mysql_com.h: CURSOR_TYPE_READ_ONLY`）。
pub const CURSOR_TYPE_READ_ONLY: u8 = 0x01;

/// 服务端游标缓存：EXECUTE 时一次性编码全部 binary row 包，FETCH 按页切片。
///
/// 游标只缓存**已编码的行包**（0x00 头 + NULL bitmap + 值），FETCH 时原样
/// 写回，因此引擎只执行一次、也不存在「列定义已发、行编码才失败」的窗口。
#[derive(Debug, Clone)]
struct StmtCursor {
    rows: Vec<Vec<u8>>,
    /// 下一行下标（0 起）；等于 `rows.len()` 表示已取尽。
    pos: usize,
}

/// Session-backed streaming cursor state for a prepared statement.
#[derive(Debug, Clone)]
pub struct SessionCursorState {
    pub id: String,
    pub columns: Vec<ColumnMeta>,
    pub complete: bool,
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
    /// `COM_STMT_SEND_LONG_DATA` 累积的参数字节：键 = 参数下标（0 起），
    /// 值 = 逐包追加的全部字节（可以是空 Vec——空 chunk 也算「该参数有长数据」）。
    /// 键存在 → 下次 EXECUTE 的 values 区跳过该参数的字节，值取自这里；
    /// 键不存在 → 值照常在 EXECUTE 包内。EXECUTE（成败均然）/ RESET / CLOSE
    /// 都会清空（MySQL `reset_stmt_parameters` 语义）。
    long_data: HashMap<u16, Vec<u8>>,
    /// 打开的服务端游标（legacy cached fallback path）；
    /// EXECUTE / RESET / CLOSE 清空。
    cursor: Option<StmtCursor>,
    /// Session-backed streaming cursor (COM_STMT_FETCH pulls from WireSession).
    pub session_cursor: Option<SessionCursorState>,
}

/// `COM_STMT_SEND_LONG_DATA` 追加失败原因。
#[derive(Debug, PartialEq, Eq)]
pub enum LongDataError {
    /// param_id 超出 PREPARE 声明的参数个数（→ ERR 1210 ER_WRONG_ARGUMENTS）。
    ParamOutOfRange,
}

impl PreparedStmt {
    pub fn new(name: String, param_types: Vec<ColType>, result_columns: Vec<ColumnMeta>) -> Self {
        Self {
            name,
            param_types,
            result_columns,
            bound_types: Vec::new(),
            long_data: HashMap::new(),
            cursor: None,
            session_cursor: None,
        }
    }

    /// COM_STMT_SEND_LONG_DATA：把 data 追加到 param_id 的长数据缓冲。
    /// 空 data 也会建立键（参数仍算「有长数据」，EXECUTE 时值为空串/空 blob）。
    pub fn append_long_data(&mut self, param_id: u16, data: &[u8]) -> Result<(), LongDataError> {
        if usize::from(param_id) >= self.param_types.len() {
            return Err(LongDataError::ParamOutOfRange);
        }
        self.long_data
            .entry(param_id)
            .or_default()
            .extend_from_slice(data);
        Ok(())
    }

    /// 取出并清空长数据缓冲。EXECUTE 进入参数区时调用一次——MySQL 在每次
    /// 执行后（无论成功还是参数错误）都 `reset_stmt_parameters`，这里同语义：
    /// 缓冲只服务「下一次」EXECUTE，不跨执行复用。
    pub fn take_long_data(&mut self) -> HashMap<u16, Vec<u8>> {
        std::mem::take(&mut self.long_data)
    }

    /// COM_STMT_RESET：保留语句，清空绑定类型、长数据缓冲与游标
    /// （下次 EXECUTE 必须重新给类型；MySQL `mysqld_stmt_reset` 同语义）。
    pub fn reset(&mut self) {
        self.bound_types.clear();
        self.long_data.clear();
        self.cursor = None;
        self.session_cursor = None;
    }

    pub fn open_session_cursor(&mut self, id: String, columns: Vec<ColumnMeta>) {
        self.cursor = None;
        self.session_cursor = Some(SessionCursorState {
            id,
            columns,
            complete: false,
        });
    }

    /// 打开服务端游标：缓存本次 EXECUTE 已编码的全部 binary row 包。
    /// 已有游标被替换（MySQL 再次 EXECUTE 会先关闭旧游标）。
    pub fn open_cursor(&mut self, rows: Vec<Vec<u8>>) {
        self.cursor = Some(StmtCursor { rows, pos: 0 });
    }

    /// 关闭游标（EXECUTE 开始时、以及 RESET 时调用）。之后 FETCH → 无游标。
    pub fn close_cursor(&mut self) {
        self.cursor = None;
    }

    pub fn has_cursor(&self) -> bool {
        self.cursor.is_some()
    }

    /// 从游标取至多 `num_rows` 个已编码行包。
    ///
    /// 返回 `(行包切片, 是否已到末尾)`；`true` → 调用方在 EOF 置
    /// `SERVER_STATUS_LAST_ROW_SENT`，否则置 `SERVER_STATUS_CURSOR_EXISTS`。
    /// 无打开游标 → `None`（调用方回 ERR 1243）。
    ///
    /// 取尽后游标仍保留在「已到末尾」状态：再次 FETCH 返回空切片 + `true`
    /// （与 MySQL 只在客户端本地拦下重复 FETCH 不同，见 query.rs 差异说明）。
    pub fn fetch(&mut self, num_rows: usize) -> Option<(&[Vec<u8>], bool)> {
        let cur = self.cursor.as_mut()?;
        let remaining = cur.rows.len() - cur.pos;
        let start = cur.pos;
        cur.pos += num_rows.min(remaining);
        let exhausted = cur.pos == cur.rows.len();
        Some((&cur.rows[start..cur.pos], exhausted))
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

    /// 取走全部语句（COM_RESET_CONNECTION）；id 计数保留，不复用旧 id。
    pub fn take_all(&mut self) -> Vec<(u32, PreparedStmt)> {
        std::mem::take(&mut self.stmts).into_iter().collect()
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
///
/// 长数据（COM_STMT_SEND_LONG_DATA）参数规则——对齐 MySQL 8.0 服务端
/// （`protocol_classic.cc::parse_query_bind_params` + `sql_prepare.cc::
/// insert_parameters`）：
/// 1. NULL bitmap 长度恒为 `(n+7)/8`，type 数组恒为 `n` 对——长数据参数
///    **照样占槽位**（bitmap 位通常为 0，类型正常下发）；
/// 2. 长数据参数的**值区字节被省略**，解码时不从包里消费任何字节，值取自
///    缓冲；因此它后面的参数值仍能正确对齐；
/// 3. 缓冲在进入本函数时即被取出（无论解析成败，等价于 MySQL 执行后
///    `reset_stmt_parameters`）；
/// 4. 长数据优先于 NULL 位：MySQL `insert_parameters` 先判 `LONG_DATA_VALUE`
///    再判 `null_bit`，两者同时出现时用长数据值（正常客户端不会同时发）。
pub fn read_execute_params(
    r: &mut Reader<'_>,
    stmt: &mut PreparedStmt,
) -> Result<Vec<SqlValue>, ParamError> {
    let n = stmt.param_types.len();
    // 先取走缓冲：本次 EXECUTE 用完后即清空，失败路径也不允许残留。
    let long_data = stmt.take_long_data();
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
        let hint = stmt.param_types.get(i).copied();
        if let Some(bytes) = long_data.get(&(i as u16)) {
            // 长数据参数：bitmap/type 槽位已在上面消耗，值区没有它的字节。
            out.push(decode_long_data(bytes, bt)?);
            continue;
        }
        let is_null = bitmap[i / 8] & (1 << (i % 8)) != 0;
        if is_null {
            out.push(SqlValue::Null);
            continue;
        }
        out.push(decode_value(r, bt, hint)?);
    }
    Ok(out)
}

/// 长数据字节 → [`SqlValue`]：按 EXECUTE type 数组里的 wire 类型解释。
///
/// MySQL 只允许 blob/string 族（`TINY_BLOB..STRING`）作为长数据参数类型
/// （`is_param_long_data_type`），因为长数据本质是一段字节流、由服务端按
/// 参数类型转换。基线支持的三种：
/// - `MYSQL_TYPE_STRING` / `MYSQL_TYPE_VAR_STRING` → `Utf8`（非法 UTF-8 用
///   lossy，与内联值一致）；
/// - `MYSQL_TYPE_BLOB` / `TINY_BLOB` / `MEDIUM_BLOB` / `LONG_BLOB` → `Bytes`。
///
/// 其余类型（数值/日期/DECIMAL 等）视为「类型与字节不兼容」，
/// 返回 [`ParamError::Unsupported`]（→ ERR 1235），调用方保证此时尚未写出
/// 任何结果帧，不会产生半截结果流。
fn decode_long_data(bytes: &[u8], bt: BoundParam) -> Result<SqlValue, ParamError> {
    Ok(match bt.ty {
        MYSQL_TYPE_STRING | MYSQL_TYPE_VAR_STRING => {
            SqlValue::Utf8(String::from_utf8_lossy(bytes).into_owned())
        }
        MYSQL_TYPE_BLOB | MYSQL_TYPE_TINY_BLOB | MYSQL_TYPE_MEDIUM_BLOB | MYSQL_TYPE_LONG_BLOB => {
            SqlValue::Bytes(bytes.to_vec())
        }
        other => {
            return Err(ParamError::Unsupported(format!(
                "COM_STMT_SEND_LONG_DATA requires a STRING/BLOB parameter type, \
                 got wire type 0x{other:02x}"
            )))
        }
    })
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
        MYSQL_TYPE_BLOB | MYSQL_TYPE_TINY_BLOB | MYSQL_TYPE_MEDIUM_BLOB | MYSQL_TYPE_LONG_BLOB => {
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
        MYSQL_TYPE_DECIMAL | MYSQL_TYPE_NEWDECIMAL => {
            let raw = r.lenenc_bytes().map_err(malformed)?;
            SqlValue::Utf8(String::from_utf8_lossy(raw).into_owned())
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
    rs.rows
        .iter()
        .map(|row| encode_binary_row(&rs.columns, row))
        .collect()
}

/// 单行 binary 结果包（含 0x00 头、NULL bitmap 与列值），用于流式结果传输。
pub fn encode_binary_row(columns: &[ColumnMeta], row: &[SqlValue]) -> Result<Vec<u8>, String> {
    let n = columns.len();
    if row.len() != n {
        return Err(format!(
            "row has {} values but result has {} columns",
            row.len(),
            n
        ));
    }
    let bitmap_len = n.div_ceil(8);
    let mut b = vec![0u8; 1 + bitmap_len];
    for (i, (v, col)) in row.iter().zip(columns).enumerate() {
        if v.is_null() {
            b[1 + i / 8] |= 1 << (i % 8);
            continue;
        }
        encode_value(&mut b, col.ty, v)?;
    }
    Ok(b)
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

/// 自 1970-01-01 的天数 → (年, 月, 日)。与 `dendro_ir::wire::format_date`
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
    fn long_data_appends_per_param_and_range_checks() {
        let mut stmt = PreparedStmt::new("p".into(), vec![ColType::Utf8, ColType::Bytes], vec![]);
        assert_eq!(stmt.append_long_data(0, b"ab"), Ok(()));
        assert_eq!(stmt.append_long_data(0, b"cd"), Ok(()));
        assert_eq!(stmt.append_long_data(1, b""), Ok(()));
        assert_eq!(
            stmt.append_long_data(2, b"x"),
            Err(LongDataError::ParamOutOfRange)
        );
        assert_eq!(
            stmt.long_data.get(&0).map(Vec::as_slice),
            Some(&b"abcd"[..])
        );
        assert_eq!(
            stmt.long_data.get(&1).map(Vec::as_slice),
            Some(&b""[..]),
            "空 chunk 也要建立键（参数算有长数据）"
        );

        let taken = stmt.take_long_data();
        assert_eq!(taken.len(), 2);
        assert!(stmt.long_data.is_empty(), "take 同时清空语句缓冲");
    }

    #[test]
    fn take_all_drains_statements_without_reusing_ids() {
        let mut t = PreparedTable::new();
        let a = t.alloc_id();
        t.insert(a, PreparedStmt::new("a".into(), vec![], vec![]));
        let b = t.alloc_id();
        t.insert(b, PreparedStmt::new("b".into(), vec![], vec![]));
        let taken = t.take_all();
        assert_eq!(taken.len(), 2);
        assert!(t.is_empty());
        assert_eq!(t.alloc_id(), 3, "reset keeps the id counter");
    }

    #[test]
    fn reset_clears_bound_types_long_data_and_cursor() {
        let mut stmt = PreparedStmt::new("p".into(), vec![ColType::Utf8], vec![]);
        stmt.bound_types = vec![BoundParam {
            ty: MYSQL_TYPE_VAR_STRING,
            unsigned: false,
        }];
        stmt.append_long_data(0, b"x").unwrap();
        stmt.open_cursor(vec![vec![0u8, 0u8, 1, 0, 0, 0]]);
        stmt.reset();
        assert!(stmt.bound_types.is_empty());
        assert!(stmt.long_data.is_empty());
        assert!(!stmt.has_cursor());
        assert_eq!(stmt.fetch(1), None);
    }

    #[test]
    fn cursor_pages_rows_and_reports_exhaustion() {
        let mut stmt = PreparedStmt::new("p".into(), vec![], vec![]);
        let row = |v: i32| {
            let mut b = vec![0u8, 0u8];
            b.extend_from_slice(&v.to_le_bytes());
            b
        };
        stmt.open_cursor((1..=5).map(row).collect());
        assert!(stmt.has_cursor());

        let (rows, exhausted) = stmt.fetch(2).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(!exhausted);
        let (rows, exhausted) = stmt.fetch(2).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(!exhausted);
        let (rows, exhausted) = stmt.fetch(2).unwrap();
        assert_eq!(rows.len(), 1, "只剩最后一行");
        assert!(exhausted);

        // 取尽后继续 FETCH：空切片 + 仍是「末尾」
        let (rows, exhausted) = stmt.fetch(2).unwrap();
        assert!(rows.is_empty());
        assert!(exhausted);
    }

    #[test]
    fn execute_uses_long_data_and_omits_value_bytes() {
        let mut t = table_with_stmt(vec![ColType::Utf8, ColType::Int32], vec![]);
        let stmt = t.get_mut(1).unwrap();
        stmt.append_long_data(0, b"hello ").unwrap();
        stmt.append_long_data(0, b"world").unwrap();
        // bitmap=0, new=1, types=[VAR_STRING, LONG]；values 区只有第二个参数
        let mut buf = vec![0u8, 1, MYSQL_TYPE_VAR_STRING, 0, MYSQL_TYPE_LONG, 0];
        buf.extend_from_slice(&42i32.to_le_bytes());
        let mut r = Reader::new(&buf);
        assert_eq!(
            read_execute_params(&mut r, stmt),
            Ok(vec![
                SqlValue::Utf8("hello world".into()),
                SqlValue::Int32(42)
            ])
        );
        assert!(r.is_empty(), "长数据参数不消费 values 字节");
        assert!(stmt.long_data.is_empty(), "EXECUTE 后缓冲清空");
    }

    #[test]
    fn empty_long_data_chunk_yields_empty_value() {
        let mut t = table_with_stmt(vec![ColType::Utf8], vec![]);
        let stmt = t.get_mut(1).unwrap();
        stmt.append_long_data(0, b"").unwrap();
        let buf = [0u8, 1, MYSQL_TYPE_VAR_STRING, 0];
        let mut r = Reader::new(&buf);
        assert_eq!(
            read_execute_params(&mut r, stmt),
            Ok(vec![SqlValue::Utf8(String::new())])
        );
    }

    #[test]
    fn long_data_takes_precedence_over_null_bit() {
        // MySQL insert_parameters 先判 LONG_DATA_VALUE 再判 null_bit
        let mut t = table_with_stmt(vec![ColType::Bytes], vec![]);
        let stmt = t.get_mut(1).unwrap();
        stmt.append_long_data(0, &[0, 255]).unwrap();
        let buf = [1u8, 1, MYSQL_TYPE_BLOB, 0]; // bitmap bit0=1，无值字节
        let mut r = Reader::new(&buf);
        assert_eq!(
            read_execute_params(&mut r, stmt),
            Ok(vec![SqlValue::Bytes(vec![0, 255])])
        );
    }

    #[test]
    fn long_data_with_numeric_type_is_unsupported_and_consumed() {
        let mut t = table_with_stmt(vec![ColType::Int32], vec![]);
        let stmt = t.get_mut(1).unwrap();
        stmt.append_long_data(0, b"42").unwrap();
        let buf = [0u8, 1, MYSQL_TYPE_LONG, 0]; // 无值字节
        let mut r = Reader::new(&buf);
        assert!(matches!(
            read_execute_params(&mut r, stmt),
            Err(ParamError::Unsupported(_))
        ));
        assert!(stmt.long_data.is_empty(), "失败路径同样消费缓冲");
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
        let buf = [0u8, 1, 0x10, 0]; // BIT + flags，未支持的 wire 类型
        let mut r = Reader::new(&buf);
        assert!(matches!(
            read_execute_params(&mut r, stmt),
            Err(ParamError::Unsupported(_))
        ));
    }

    #[test]
    fn newdecimal_parameter_decodes_as_text() {
        let mut t = table_with_stmt(vec![ColType::Int32], vec![]);
        let stmt = t.get_mut(1).unwrap();
        let buf = [0u8, 1, 0xF6, 0, 3, b'1', b'2', b'3'];
        let mut r = Reader::new(&buf);
        assert_eq!(
            read_execute_params(&mut r, stmt),
            Ok(vec![SqlValue::Utf8("123".into())])
        );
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
