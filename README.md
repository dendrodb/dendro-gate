# dendro-gate（原 dendro-sql）

> 仓库名已改为 `dendro-gate`；crate 名暂保留 `dendro-sql`，待后续统一。

Dendro SQL 网关前端——parse 包装 / 逻辑计划 IR / 纯重写链 / RowPolicy 注入 / 访问模式门（25006）/ 影子语义校验 / Catalog IR。IO-free、引擎无关。

依赖：[dendro-ir](https://github.com/dendrodb/dendro-ir)（SSA 核心）与 [dendro-parse](https://github.com/dendrodb/dendro-parse)（grammar 自有化解析器），git 依赖钉 rev。

需求与设计：docs/（REQ-sql-frontend-standalone / DESIGN-catalog-statement-ir §8 ADR）。

Phase-1 SQL 可重构（PG/MySQL/SQLite/SLT(Duck)）：同方言 Gateway 由 IR 经
`src/emit_ir.rs` 重构 SQL，保留 `std.comment` / `mysql.optimizer_hint` /
`duckdb.trivia` trivia；DuckDB 语法经 dendro-peg parse-tree API → dendro-parse
bridge → `duckdb.*` dialect IR（`dendro-ir@684b653`）重构；9 份语料报告
`silent_loss=0`，DuckDB smoke 156/156、SQLite-superset smoke 45/45；目标方言
oracle 语义验证 DuckDB 16/16 + SQLite 5/5。详见
[docs/E2E-RECONSTRUCT.md](docs/E2E-RECONSTRUCT.md)，重跑
`scripts/e2e_corpora.sh` 与 `scripts/oracle_semantics.py`。
