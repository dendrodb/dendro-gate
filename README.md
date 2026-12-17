# dendro-gateway（PG / MySQL wire gateway）

> wire contract 已上移至 `dendro-ir::wire`（`spec/wire.allium`）；仓库根是
> `dendro-gateway` product package（lib + CLI），同时作为 workspace 根管理
> 协议/会话依赖，不再维护独立 `dendro-sql` crate。

本仓只处理有 **wire 协议**的方言（PostgreSQL / MySQL，client/server）；wire 类型/`WireSession`/`SqlError`/`ConnGuard` 契约属于 IR 层 `dendro-ir::wire`：

- 仓库根 `dendro-gateway`：可部署网关装配（`dendro-gateway` CLI、监听生命周期、
  TLS/认证、服务组合与可注入 `SessionFactory`）；依赖协议 crates 与参考会话；
- `crates/dendro-pgwire` / `crates/dendro-mywire`：双向 wire 协议实现——server 端
  （握手/认证/查询/预编译/取消/取消超时）与 client 端（上游连接/认证/查询/扩展或
  prepared/取消）；
- `crates/dendro-session`：参考内存会话运行时 `dendro-session`（catalog、DDL/DML/查询、
  事务快照、预编译、取消轮询；实现 `WireSession`，直接解释 IR 表达式 SSA），并提供
  认证抽象 `AuthProvider`/`StaticPasswordAuth`、后端连接池 `ConnectionPool` 与同方言
  代理会话 `ProxySession`；
- **流式/背压**：`dendro_ir::wire::OutputSink` 与 `WireSession::{exec_stream,
  exec_prepared_stream}` 按行推送结果；PG/MySQL wire 客户端与服务端、ProxySession
  均按行转发并在下游阻塞时向上游传播背压（不再整表物化后再发送）；
- **Proxy 模式**：`--pg-backend` / `--mysql-backend` 将对应监听代理到同方言上游
  数据库（使用会话连接池与上游认证），跨数据库类型的 SQL 改写/翻译暂不支持，
  proxy 会话对不匹配方言显式返回 `0A000`。部署与 Windows 说明见
  [docs/GATEWAY.md](docs/GATEWAY.md)。

```sh
cargo build --release -p dendro-gateway --bin dendro-gateway
./target/release/dendro-gateway --host 127.0.0.1 --pg-port 5432 --mysql-port 13306
```

`dendro-parse::statement` 提供 PG/MySQL/SQLite/DuckDB（含 DuckDB 扩展：EXCLUDE/
PIVOT/QUALIFY 等，及 CTE/子查询/集合运算/窗口；DuckDB 非查询语句族映射为结构化
`Stmt::Command` 信封，DML 扩展含 INSERT BY NAME/ON CONFLICT/RETURNING、UPDATE
FROM/元组赋值、DELETE USING，表达式与内嵌查询均落入 IR）共用的 Statement AST，
表达式与列类型落在 `dendro-ir` SSA；解析逻辑不在 gate 内，gateway 直接解释该 IR
表达式树并执行 wire 会话。参考会话仅执行 PG/MySQL 核心子集，`Stmt::Command` 与
参考会话未实现的扩展在执行期显式返回 `0A000`。

SQL 文本解析、AST/trivia、lowering、统一 IR、IR→SQL 还原、全量 e2e 语料门禁、
目标方言 oracle 与生成器回归全部在 **dendro-parse**（IR 定义在 **dendro-ir**）。
本仓不含第三方 SQL 解析器依赖，也不处理 SQLite / SLT(Duck) / DuckDB 等
无 wire 协议的直连方言。

验证：

```sh
bash -c 'ulimit -v 8388608; CARGO_BUILD_JOBS=1 cargo test --workspace --offline --no-fail-fast' # Ubuntu/Windows 均可；测试使用回环 TCP
```
