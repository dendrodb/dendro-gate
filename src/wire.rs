//! Wire 层契约（C1：wire 从 dendro monorepo 迁入 `-sql` 的下沉层）。
//!
//! 本模块**不依赖 dendro-core**，保住 dendro-sql「IO-free、纯度、
//! 不依赖 dendro-core」硬约束。协议层（`dendro-pgwire` / `dendro-mywire`
//! wire member crate）只做「字节 ↔ 结果集」、无业务逻辑，通过
//! [`WireSession`] 与**引擎**解耦：
//!
//! ```text
//! dendro-pgwire / dendro-mywire  (member crate; 纯协议; 依赖 dendro-sql, 不依赖 dendro-core)
//!        │  Box<dyn WireSession>
//!        ▼
//! WireSession 实现方:
//!   - dendro-core::Session            (re-export + impl; 现有引擎; S0b/WS9)
//!   - dendro-db-engine 后端适配器      (frontend 模式 / 模式2)
//!   - 模式1 网关适配器                 (dendro-parse→dendro-ir→emit_target_sql→目标库)
//! ```
//!
//! # 与 dendro-core 的关系
//! 类型**形状逐一对齐** `dendro_core::{types, engine}`（`ColType`/`SqlValue`/
//! `ColumnMeta`/`RecordSet`/`Output`/`PrepareMeta`/`ConnGuard`/`ConnSession`），
//! 差异仅：`RecordSet` 的 Arrow 批改为**纯行** `rows`（S0b 的统一由适配层负责）；
//! trait 名 `WireSession` 与 dendro-core 一致。复用 [`crate::SqlDialect`]
//! （`Pg|MySql|Sqlite`）与 [`crate::SqlError`]（已带 **SQLSTATE**，PG/MySQL 协议层共用）。

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use crate::dialect::SqlDialect;
use crate::error::SqlError;

/// 结果 `Result` 别名（wire 层错误用 dendro-sql `SqlError`，自带 SQLSTATE）。
pub type WireResult<T> = Result<T, SqlError>;

// ---------------------------------------------------------------------------
// 列类型 / 值 / 行集（与 dendro_core::types 对齐）
// ---------------------------------------------------------------------------

/// 物理列类型（wire 编码输入；方言渲染在各 wire member 侧）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ColType {
    Bool,
    Int32,
    Int64,
    Float64,
    Utf8,
    Bytes,
    Date32,
    TimestampMs,
}

impl ColType {
    pub fn type_name(self) -> &'static str {
        match self {
            ColType::Bool => "boolean",
            ColType::Int32 => "integer",
            ColType::Int64 => "bigint",
            ColType::Float64 => "double precision",
            ColType::Utf8 => "text",
            ColType::Bytes => "bytea",
            ColType::Date32 => "date",
            ColType::TimestampMs => "timestamp without time zone",
        }
    }

    pub fn pg_oid(self) -> u32 {
        match self {
            ColType::Bool => 16,
            ColType::Int32 => 23,
            ColType::Int64 => 20,
            ColType::Float64 => 701,
            ColType::Utf8 => 25,
            ColType::Bytes => 17,
            ColType::Date32 => 1082,
            ColType::TimestampMs => 1114,
        }
    }
}

/// 一个 SQL 值（行集元素；**保持方言中性**，渲染在 wire 层）。
#[derive(Debug, Clone, PartialEq)]
pub enum SqlValue {
    Null,
    Bool(bool),
    Int32(i32),
    Int64(i64),
    Float64(f64),
    Utf8(String),
    Bytes(Vec<u8>),
    /// 自 1970-01-01 的天数
    Date32(i32),
    /// 自 Unix epoch 的毫秒数
    TimestampMs(i64),
}

impl SqlValue {
    pub fn is_null(&self) -> bool {
        matches!(self, SqlValue::Null)
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            SqlValue::Null => "unknown",
            SqlValue::Bool(_) => "boolean",
            SqlValue::Int32(_) => "int4",
            SqlValue::Int64(_) => "int8",
            SqlValue::Float64(_) => "float8",
            SqlValue::Utf8(_) => "text",
            SqlValue::Bytes(_) => "bytea",
            SqlValue::Date32(_) => "date",
            SqlValue::TimestampMs(_) => "timestamp",
        }
    }
}

/// 列元数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnMeta {
    pub name: String,
    pub ty: ColType,
}

/// 行集（**纯 Rust，无 Arrow**；dendro-core 的 Arrow 版由适配层互转）。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RecordSet {
    pub columns: Vec<ColumnMeta>,
    pub rows: Vec<Vec<SqlValue>>,
}

impl RecordSet {
    pub fn empty(columns: Vec<ColumnMeta>) -> Self {
        Self {
            columns,
            rows: vec![],
        }
    }

    pub fn total_rows(&self) -> usize {
        self.rows.len()
    }

    /// 文本行（协议 text 格式），None=列内 NULL。
    pub fn text_rows(&self) -> Vec<Vec<Option<String>>> {
        self.rows
            .iter()
            .map(|r| {
                r.iter()
                    .map(|c| {
                        if c.is_null() {
                            None
                        } else {
                            Some(to_text(c.clone()))
                        }
                    })
                    .collect()
            })
            .collect()
    }
}

/// 值 → 协议文本（对齐 `dendro_core::sql::expr::to_text`）。
pub fn to_text(v: SqlValue) -> String {
    match v {
        SqlValue::Null => String::new(),
        SqlValue::Bool(b) => b.to_string(),
        SqlValue::Int32(i) => i.to_string(),
        SqlValue::Int64(i) => i.to_string(),
        SqlValue::Float64(f) => format_f64(f),
        SqlValue::Utf8(s) => s,
        SqlValue::Bytes(b) => b.iter().map(|x| *x as char).collect(),
        SqlValue::Date32(d) => format_date(d),
        SqlValue::TimestampMs(t) => format_ts_ms(t),
    }
}

/// `exec` / `exec_prepared` 的输出。
#[derive(Debug, Clone, PartialEq)]
pub enum Output {
    /// DDL/DML：tag 形如 `"INSERT 0 3"` / `"CREATE TABLE"`。
    Command { tag: String, affected: u64 },
    Rows(RecordSet),
}

/// 预编译语句元数据（`prepare` 返回；对齐 `dendro_core::engine::PrepareMeta`）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrepareMeta {
    pub param_types: Vec<ColType>,
    pub result_columns: Vec<ColumnMeta>,
}

// ---------------------------------------------------------------------------
// 数值/日期/时间戳格式化（对齐 dendro_core::types）
// ---------------------------------------------------------------------------

pub fn format_f64(v: f64) -> String {
    if v == v.trunc() && v.abs() < 1e15 {
        format!("{v:.0}")
    } else {
        format!("{v}")
    }
}

pub fn format_date(days: i32) -> String {
    let (y, m, d) = civil_from_days(days as i64);
    format!("{y:04}-{m:02}-{d:02}")
}

pub fn format_ts_ms(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    let rem = ms.rem_euclid(86_400_000);
    let (y, m, d) = civil_from_days(days);
    let hh = rem / 3_600_000;
    let mm = (rem % 3_600_000) / 60_000;
    let ss = (rem % 60_000) / 1000;
    let ms2 = rem % 1000;
    if ms2 == 0 {
        format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}")
    } else {
        format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}.{ms2:03}")
    }
}

/// 自 1970-01-01 的天数 → (年, 月, 日)。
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

/// (年, 月, 日) → 自 1970-01-01 的天数（对齐 `dendro_core::types::days_from_civil`）。
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

// ---------------------------------------------------------------------------
// 连接数守卫（对齐 dendro_core::engine::{ConnGuard,ConnSession}）
// ---------------------------------------------------------------------------

/// 连接数守卫：PG/MySQL 两协议可共享一个计数器；accept 时 enter、连接结束 exit。
#[derive(Debug)]
pub struct ConnGuard {
    cur: AtomicUsize,
    max: usize,
    /// 因超限被拒绝的连接次数（可观测）。
    pub rejected: AtomicU64,
}

impl ConnGuard {
    pub fn new(max: usize) -> Self {
        Self {
            cur: AtomicUsize::new(0),
            max,
            rejected: AtomicU64::new(0),
        }
    }

    /// 进入连接。超限 → 53300 too_many_connections（计数器 +1）。
    pub fn enter(&self) -> WireResult<()> {
        if self.max == 0 {
            return Ok(());
        }
        match self.cur.fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| {
            (c < self.max).then_some(c + 1)
        }) {
            Ok(_) => Ok(()),
            Err(_) => {
                self.rejected.fetch_add(1, Ordering::Relaxed);
                Err(SqlError::new(
                    "53300",
                    format!("too many connections (max {})", self.max),
                ))
            }
        }
    }

    pub fn exit(&self) {
        let _ = self.cur.fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| {
            (c > 0).then_some(c - 1)
        });
    }

    pub fn active(&self) -> usize {
        self.cur.load(Ordering::Acquire)
    }

    pub fn max(&self) -> usize {
        self.max
    }
}

/// 连接生命周期守卫（恐慌安全）：Drop（含 panic 展开）必然 `exit()`。
#[derive(Debug)]
pub struct ConnSession {
    guard: Arc<ConnGuard>,
}

impl ConnSession {
    pub fn enter(guard: &Arc<ConnGuard>) -> WireResult<Self> {
        guard.enter()?;
        Ok(Self {
            guard: guard.clone(),
        })
    }
}

impl Drop for ConnSession {
    fn drop(&mut self) {
        self.guard.exit();
    }
}

// ---------------------------------------------------------------------------
// WireSession（从 dendro-core::engine::WireSession 下沉；形状对齐）
// ---------------------------------------------------------------------------

/// wire 层与引擎的唯一接缝。**Send**。
///
/// SQL 解析/改写/发射**在实现方内部**（C2=B：`dendro-parse→dendro-ir`；
/// 模式1 `emit_target_sql`→目标库；模式2 输出 IR）。
pub trait WireSession: Send {
    /// 执行一条（可能含多语句的）SQL 字符串，返回输出序列。
    fn exec(&mut self, sql: &str) -> WireResult<Vec<Output>>;

    /// 方言声明（**传输适配器唯一赋值点**，连接建立时一次）：
    /// pgwire=`Pg` / mywire=`MySql` / dendro-sqlite=`Sqlite`（embed/C ABI 同语义）。
    /// 默认 no-op 供 mock。
    fn set_dialect(&mut self, _d: SqlDialect) {}

    /// 会话用户（pgwire startup 后注入）。默认 no-op。
    fn set_user(&mut self, _user: &str) {}

    /// 取消令牌（语句取消）。默认返回 dummy 供 mock。
    fn cancel_token(&self) -> Arc<AtomicBool> {
        Arc::new(AtomicBool::new(false))
    }

    /// 预编译。
    fn prepare(&mut self, name: &str, sql: &str, hint: &[ColType]) -> WireResult<PrepareMeta>;

    /// 执行预编译。
    fn exec_prepared(&mut self, name: &str, params: &[SqlValue]) -> WireResult<Output>;

    /// 关闭预编译。
    fn close_prepared(&mut self, name: &str);

    /// 重置会话状态（COM_RESET_CONNECTION）：关闭预编译后调用。
    /// 实现方应清空变量/临时表并回滚未提交事务；默认 no-op 供 mock。
    fn reset(&mut self) {}

    /// ReadyForQuery 事务状态：`b'I'` 空闲 / `b'T'` 事务中 / `b'E'` 失败事务。
    fn txn_status(&self) -> u8 {
        b'I'
    }
}

// ---------------------------------------------------------------------------
// 测试：mock WireSession 证明 trait 可实现 + 默认方法 + 工具函数（不依赖 dendro-core）
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MockSession {
        dialect: Option<SqlDialect>,
        user: Option<String>,
        prepared: Vec<String>,
    }

    impl WireSession for MockSession {
        fn exec(&mut self, sql: &str) -> WireResult<Vec<Output>> {
            Ok(vec![Output::Command {
                tag: format!("MOCK ({sql})"),
                affected: 0,
            }])
        }

        fn set_dialect(&mut self, d: SqlDialect) {
            self.dialect = Some(d);
        }

        fn set_user(&mut self, user: &str) {
            self.user = Some(user.to_string());
        }

        fn prepare(&mut self, name: &str, _sql: &str, _hint: &[ColType]) -> WireResult<PrepareMeta> {
            self.prepared.push(name.to_string());
            Ok(PrepareMeta::default())
        }

        fn exec_prepared(&mut self, _name: &str, _params: &[SqlValue]) -> WireResult<Output> {
            Ok(Output::Rows(RecordSet::default()))
        }

        fn close_prepared(&mut self, name: &str) {
            self.prepared.retain(|n| n != name);
        }
    }

    #[test]
    fn mock_session_works_and_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<MockSession>();

        let mut s = MockSession::default();
        s.set_dialect(SqlDialect::Pg);
        s.set_user("alice");
        assert_eq!(s.dialect, Some(SqlDialect::Pg));
        assert_eq!(s.user.as_deref(), Some("alice"));
        assert!(!s.cancel_token().load(Ordering::SeqCst));
        assert_eq!(s.txn_status(), b'I');

        let out = s.exec("SELECT 1").unwrap();
        assert_eq!(out.len(), 1);
        s.prepare("p", "SELECT $1", &[ColType::Int64]).unwrap();
        assert_eq!(s.prepared, vec!["p".to_string()]);
        s.close_prepared("p");
        assert!(s.prepared.is_empty());
    }

    #[test]
    fn recordset_text_rows_and_totals() {
        let rs = RecordSet {
            columns: vec![ColumnMeta {
                name: "n".into(),
                ty: ColType::Int64,
            }],
            rows: vec![vec![SqlValue::Int64(1)], vec![SqlValue::Null]],
        };
        assert_eq!(rs.total_rows(), 2);
        let rows = rs.text_rows();
        assert_eq!(rows[0][0].as_deref(), Some("1"));
        assert!(rows[1][0].is_none());
    }

    #[test]
    fn format_and_civil_roundtrip() {
        assert_eq!(format_f64(2.0), "2");
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(format_date(0), "1970-01-01");
        assert_eq!(format_ts_ms(0), "1970-01-01 00:00:00");
    }

    #[test]
    fn conn_guard_enforces_limit_and_releases() {
        let g = Arc::new(ConnGuard::new(1));
        let s1 = ConnSession::enter(&g).unwrap();
        assert_eq!(g.active(), 1);
        assert!(g.enter().is_err());
        drop(s1);
        assert_eq!(g.active(), 0);
        assert!(g.enter().is_ok());
    }

    #[test]
    fn sql_dialect_and_sql_error_reused() {
        assert_ne!(SqlDialect::Pg, SqlDialect::MySql);
        assert_ne!(SqlDialect::Sqlite, SqlDialect::Pg);
        let e = SqlError::undefined_table("no such table");
        assert_eq!(e.state, "42P01");
    }
}
