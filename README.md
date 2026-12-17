# dendro-gate（wire core: PG / MySQL）

> crate 名暂保留 `dendro-sql`，待后续统一。

本仓仅处理有 **wire 协议**的方言（PostgreSQL / MySQL，client/server）：

- `src/wire.rs`：`WireSession` / `WireResult` / 列类型与行集 / 会话连接守卫等 wire 契约；
- `src/error.rs`：带 SQLSTATE 的 `SqlError`（PG/MySQL 协议层共用）；
- `src/dialect.rs`：wire 方言标识 `SqlDialect::{Pg, MySql}`；
- `crates/dendro-pgwire` / `crates/dendro-mywire`：pgwire / mywire 协议实现与驱动冒烟。

SQL 文本解析、AST/trivia、lowering、统一 IR、IR→SQL 还原、全量 e2e 语料门禁、
目标方言 oracle 与生成器回归全部在 **dendro-parse**（IR 定义在 **dendro-ir**）。
本仓不含第三方 SQL 解析器依赖，也不处理 SQLite / SLT(Duck) / DuckDB 等
无 wire 协议的直连方言。

验证：

```sh
bash -c 'ulimit -v 8388608; CARGO_BUILD_JOBS=1 cargo test --workspace --offline --no-fail-fast'
```
