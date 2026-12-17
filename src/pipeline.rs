//! 网关构建块入口（C2=B + C4 + S4）：解析 → 元数据改写 → 中立方言 IR →
//! （网关模式）目标方言 SQL / （frontend 模式）IR 给 dendro-db-engine。
//!
//! gate 仅处理有 wire 协议的方言（PG / MySQL）；统一 IR 解析/lowering
//! 逻辑全部位于 dendro-parse，未支持构造显式 `Unsupported`（0A000）。
//!
//! 纪律：`FailClosed`——lowering/legalize/emission 任一不愿表示即返回错误，
//! 有损由 `MigrationPolicy` 显式决定（默认 `Error`），不静默近似。

use dendro_ir::legalize::{MigrationPolicy, MigrationReport};
use dendro_ir::{Module, ValueId};

use crate::catalog::MetaProvider;
use crate::dialect::SqlDialect;
use crate::emit::emit_target_sql;
use crate::error::{Result, SqlError};

/// 输出形态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// 模式1 网关：IR → 目标库 SQL（wire 目标 `pg-16` / `mysql-8.0`）。
    Gateway { target: String },
    /// 模式2 内嵌/frontend：直接输出中立方言 IR（给 dendro-db-engine）。
    Frontend,
}

/// 准备结果。
///
/// - **同方言 Gateway（直接还原）**：`direct=true`，`sql=Some(方言 AST 重建)`，
///   `module/root=None`（不经过 std lower，避免跨方言转换损失）。
/// - **跨方言 Gateway**：`direct=false`，`module/root` + `sql/report`（legalize 产物）。
/// - **Frontend**：`module/root` + `sql=None`。
#[derive(Debug)]
pub struct Prepared {
    pub module: Option<Module>,
    pub root: Option<ValueId>,
    pub sql: Option<String>,
    pub report: Option<MigrationReport>,
    pub direct: bool,
}

/// 无元数据版本（等价于 `prepare(..., None, ...)`）。
pub fn prepare(
    sql: &str,
    source: SqlDialect,
    mode: Mode,
    policy: MigrationPolicy,
) -> Result<Prepared> {
    prepare_with_meta(sql, source, None, mode, policy)
}

/// 完整入口。
pub fn prepare_with_meta(
    sql: &str,
    source: SqlDialect,
    meta: Option<&dyn MetaProvider>,
    mode: Mode,
    policy: MigrationPolicy,
) -> Result<Prepared> {
    match mode {
        Mode::Frontend => {
            let (module, root) = lower(sql, source, meta)?;
            Ok(Prepared {
                module: Some(module),
                root: Some(root),
                sql: None,
                report: None,
                direct: false,
            })
        }
        Mode::Gateway { target } => {
            // 操作单位是 **IR**：同方言直接由新 IR→SQL 发射器重建（保留
            // std.comment/trivia 与方言节点，不做 legalize/元数据改写）；跨方言走
            // capability/legalize/emit 路径。
            let same_dialect = target_dialect(&target) == source_name(source);
            if same_dialect {
                let (module, root) = lower(sql, source, None)?;
                let dialect = match source {
                    SqlDialect::Pg => dendro_ir::channel::Dialect::Pg,
                    SqlDialect::MySql => dendro_ir::channel::Dialect::Mysql,
                };
                let emitted = dendro_parse::emit_ir::emit_sql(&module, root, dialect)
                    .map_err(|msg| SqlError::new("0A000", msg))?;
                return Ok(Prepared {
                    module: Some(module),
                    root: Some(root),
                    sql: Some(emitted),
                    report: None,
                    direct: true,
                });
            }
            let (module, root) = lower(sql, source, meta)?;
            let out = emit_target_sql(&module, root, &target, policy).map_err(|e| {
                SqlError::new("0A000", format!("cannot emit for target `{target}`: {e}"))
            })?;
            Ok(Prepared {
                module: Some(module),
                root: Some(root),
                sql: Some(out.sql),
                report: Some(out.report),
                direct: false,
            })
        }
    }
}

fn source_name(source: SqlDialect) -> &'static str {
    match source {
        SqlDialect::Pg => "pg",
        SqlDialect::MySql => "mysql",
    }
}

fn target_dialect(target: &str) -> &str {
    target
        .split(['-', '_'])
        .next()
        .unwrap_or(target)
}


fn lower(
    sql: &str,
    source: SqlDialect,
    meta: Option<&dyn MetaProvider>,
) -> Result<(Module, ValueId)> {
    let _ = meta;
    match source {
        SqlDialect::Pg => dendro_parse::lowering::pg::parse_pg_to_ssa(sql)
            .map_err(|msg| SqlError::new("0A000", msg)),
        SqlDialect::MySql => dendro_parse::lowering::my::parse_my_to_ssa(sql)
            .map_err(|msg| SqlError::new("0A000", msg)),
    }
}
