# dendro-gate（wire core: PG / MySQL）

> crate 名暂保留 `dendro-sql`，待后续统一。

本仓仅处理有 **wire 协议**的方言（PostgreSQL / MySQL，client/server）：

- `src/wire.rs`：`WireSession` / `WireResult` / 列类型与行集 / 会话连接守卫等 wire 契约；
- `src/error.rs`：带 SQLSTATE 的 `SqlError`（PG/MySQL 协议层共用）；
- `src/dialect.rs`：wire 方言标识 `SqlDialect::{Pg, MySql}`；
- `crates/dendro-pgwire` / `crates/dendro-mywire`：pgwire / mywire 协议实现与驱动冒烟；
- `crates/dendro-session`：参考内存会话运行时 `dendro-session`（catalog、DDL/DML/查询、
  事务快照、预编译、取消轮询；实现 `WireSession`，直接解释 IR 表达式 SSA）；
  命名为 `session` 而非过宽的 `engine` 或 `frontend`；
- `crates/dendro-gateway`：可部署网关装配（`dendro-gate` CLI、监听生命周期、TLS/认证、
  服务组合与可注入 `SessionFactory`）。部署与 Windows 说明见
  [docs/GATEWAY.md](docs/GATEWAY.md)。

```sh
cargo build --release -p dendro-gateway --bin dendro-gate
./target/release/dendro-gate --host 127.0.0.1 --pg-port 5432 --mysql-port 13306
```

`dendro-parse::statement` 提供 PG/MySQL/SQLite/DuckDB（含 DuckDB 扩展：EXCLUDE/
PIVOT/QUALIFY 等，及 CTE/子查询/集合运算/窗口）共用的 Statement AST，表达式与
列类型落在 `dendro-ir` SSA；解析逻辑不在 gate 内，gateway 直接解释该 IR 表达式树
并执行 wire 会话。

SQL 文本解析、AST/trivia、lowering、统一 IR、IR→SQL 还原、全量 e2e 语料门禁、
目标方言 oracle 与生成器回归全部在 **dendro-parse**（IR 定义在 **dendro-ir**）。
本仓不含第三方 SQL 解析器依赖，也不处理 SQLite / SLT(Duck) / DuckDB 等
无 wire 协议的直连方言。

验证：

```sh
bash -c 'ulimit -v 8388608; CARGO_BUILD_JOBS=1 cargo test --workspace --offline --no-fail-fast' # Ubuntu/Windows 均可；测试使用回环 TCP
```
