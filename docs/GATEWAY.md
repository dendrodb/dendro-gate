# Deployable gateway (PG / MySQL)

> 状态：2026-12-17。仓库根即可执行网关 package `dendro-gateway`
> （lib `dendro_gateway` + bin `dendro-gateway`），同时作为 workspace 根管理
> `crates/dendro-pgwire`、`crates/dendro-mywire`、`crates/dendro-session`。
> wire-only 契约已上移至 `dendro-ir::wire`（与 `spec/wire.allium` 同仓）；
> SQL 解析/归一化在 `dendro-parse::statement`；参考执行运行时在独立 crate
> `dendro-session`（in-memory，可替换）。不再维护独立 `dendro-sql` crate。

## 组件

```
dendro-ir::wire             wire types / WireSession trait / ConnGuard / SqlError（IR 契约层）
dendro-parse::statement     PG/MySQL/SQLite/DuckDB(含扩展) -> IR 对齐 Statement AST（纯前端）
dendro-gateway（仓库根）     服务装配（监听/TLS/认证/生命周期）+ dendro-gateway CLI
crates/dendro-pgwire | -mywire  PG v3 / MySQL v10 协议（gateway 依赖；rustls 可选 TLS）
crates/dendro-session       参考内存会话运行时（gateway 依赖；catalog/DDL/DML/查询/事务/预编译）
```

`dendro-parse::statement::parse_statements(sql, Dialect::{Pg,Mysql,Sqlite,Duckdb})`
将四方言解析为同一 Statement AST（`Script { dialect, module, statements, params, subqueries }`）：
语句结构保留为 AST 字段（含 CTE、子查询、集合运算、窗口/命名窗口、DuckDB
star 修饰与 PIVOT/UNPIVOT），**所有 SQL 表达式与列类型都是 `Script.module` 中的
`dendro-ir` SSA 值**（`std.literal`/`std.field`/`std.compare`/`std.arith`/
`std.logic`/`std.cast`/`std.case`/`std.function`/`std.array_literal` 等标准通道
op；无自定义平行表达式树），并由 `dendro_ir::verify` 校验。SQLite 直连与 DuckDB
共用 SQLite 兼容前端；DuckDB 扩展由 PEG parse tree 补充（EXCLUDE/REPLACE/RENAME、
PIVOT/UNPIVOT、QUALIFY、GROUP/ORDER BY ALL、FROM-first、DISTINCT ON、LIMIT
PERCENT、TRY_CAST、INTERVAL/list/struct/map、CTE/子查询/集合运算/窗口等）。
DuckDB 非查询语句族（ATTACH/COPY/MERGE、CREATE MACRO/TYPE/SEQUENCE、ALTER、
SHOW/DESCRIBE/EXPLAIN 等）映射为结构化 `Stmt::Command` 信封（有序
Keyword/Identifier/Literal/Operator/Expression/Query 部件，不做 raw SQL 回放）；
INSERT BY NAME/OR REPLACE/OR IGNORE/ON CONFLICT、UPDATE FROM/元组赋值、DELETE
USING 与 NATURAL/SEMI/ANTI/ASOF/POSITIONAL 连接均有显式 AST 字段；语法错误为
`42601`。SQLite 直连与 DuckDB 共用同一 SQLite 兼容前端，DuckDB 扩展由 DuckDB
PEG parse tree 补充：`EXCLUDE/EXCEPT`、`REPLACE`、`RENAME`、`PIVOT`/`UNPIVOT`、
`QUALIFY`、`GROUP BY ALL`/`ORDER BY ALL`、FROM-first、`DISTINCT ON`、
`LIMIT … PERCENT`、`TRY_CAST`、`INTERVAL`/list/struct/map、窗口函数与命名窗口、
CTE（含递归）、子查询（标量/EXISTS/IN/FROM 派生表）、集合运算
（UNION/INTERSECT/EXCEPT，含 ALL/BY NAME）均映射到 Statement AST。参考会话
`dendro_session::MemorySession` 直接解释该 IR 表达式树，仅执行 PG/MySQL 核心子集；
`Stmt::Command`、非 wire 表引用及参考会话未实现的 DML 扩展在执行期显式返回
`0A000`，不会静默降级。没有第三方 SQL parser 依赖。

## Proxy 模式（同方言）

`dendro-pgwire::client` 与 `dendro-mywire::client` 提供上游 wire client 语义：
PG 支持 startup/cleartext/MD5/SCRAM-SHA-256、Simple Query、扩展协议
Parse/Bind/Execute/Close、CancelRequest；MySQL 支持 v10 握手、native password
（含 AuthSwitch）、caching_sha2_password fast-auth 与明文 RSA 公钥 full-auth
（TLS 通道也可 full-auth）、COM_QUERY、服务端 prepared（COM_STMT_PREPARE/EXECUTE/CLOSE）、
COM_RESET_CONNECTION 与 `KILL QUERY` 取消。两端均可选 TLS（rustls client config，
CLI 通过 `--pg-backend-tls-ca` / `--mysql-backend-tls-ca` 提供根证书）。

`dendro-session` 提供：

- `auth::{AuthProvider, AuthRequest, StaticPasswordAuth}`：可插拔认证抽象，并可
  适配 `dendro-pgwire::PasswordAuthenticator` / `dendro-mywire::auth::CredentialStore`；
- `ConnectionPool` / `PoolConfig`：按前端会话借出/归还上游连接（Drop 时 `reset`，
  失败则丢弃），支持最大连接数、空闲容量与获取超时（`53300`）；
- `ProxySession`：`WireSession` 转发到上游；方言不匹配直接返回 `0A000`（不做跨库
  SQL 改写/翻译）；支持取消令牌向 PG CancelRequest / MySQL `KILL QUERY` 传播。

取消传播：PG 前端 CancelRequest / statement_timeout 置位 ProxySession 令牌，
watcher 向上游发送 CancelRequest；MySQL 前端连接注册连接 id，`KILL QUERY <id>`
在 mywire 服务端拦截并置位目标会话令牌，再由 ProxySession 向上游发 `KILL QUERY`。

**流式/背压**：`dendro_ir::wire::OutputSink` 定义增量输出接口
（`command`/`begin_rows`/`row`/`end_rows`），`WireSession::{exec_stream,
exec_prepared_stream}` 默认兼容物化实现，PG/MySQL 客户端、wire 服务端与
`ProxySession` 覆盖为逐行转发。下游 socket 写阻塞时上游客户端停止读 socket，
自然把背压传回上游数据库；Simple Query / MySQL COM_QUERY / 非游标 prepared
均为有界内存逐行 flush。显式 PG `max_rows>0` Portal 续传与 MySQL
`CURSOR_TYPE_READ_ONLY` 服务端游标仍按协议语义缓存页以支持多次 FETCH。

CLI/配置：

```sh
dendro-gateway --pg-port 5432 --pg-backend 127.0.0.1:5433 \
  --pg-backend-user postgres --pg-backend-password secret --pg-backend-database app
dendro-gateway --mysql-port 13306 --mysql-backend 127.0.0.1:3307 \
  --mysql-backend-user root --mysql-backend-password secret --mysql-backend-database app
```

配置结构体字段 `GatewayConfig::{pg_backend, mysql_backend, pool,
pg_authenticator, mysql_credential_store}`；没有 backend 配置时沿用内置
`MemorySession`。环境变量前缀 `DENDRO_GATE_PG_BACKEND*` /
`DENDRO_GATE_MYSQL_BACKEND*` / `DENDRO_GATE_POOL_*`。

## 构建与启动

```sh
cargo build --release -p dendro-gateway --bin dendro-gateway
./target/release/dendro-gateway --host 127.0.0.1 --pg-port 5432 --mysql-port 13306
# Windows:
target\release\dendro-gateway.exe --host 127.0.0.1 --pg-port 5432 --mysql-port 13306
```

CLI（同时支持同名环境变量）：

| 选项 | 环境变量 | 默认 | 说明 |
|---|---|---|---|
| `--host` | `DENDRO_GATE_HOST` | `127.0.0.1` | 监听地址 |
| `--pg-port` | `DENDRO_GATE_PG_PORT` | `5432` | `0` 关闭 PG 监听 |
| `--mysql-port` | `DENDRO_GATE_MYSQL_PORT` | `13306` | `0` 关闭 MySQL 监听 |
| `--pg-password` / `--mysql-password` / `--password` | `DENDRO_GATE_{PG,MYSQL}_PASSWORD` | 无（trust） | PG cleartext / MySQL native password |
| `--tls-cert` / `--tls-key` | `DENDRO_GATE_TLS_{CERT,KEY}` | 无 | must be supplied together; PEM cert chain + private key |
| `--max-connections` | — | `1000` | PG+MySQL 共享并发连接上限；`0` 不限 |
| `--statement-timeout-ms` | — | `0` | PG 默认语句超时（startup 参数可覆盖） |
| `--server-version` | — | `8.0.36-dendro` | MySQL handshake 版本串 |
| `--pg-backend` | `DENDRO_GATE_PG_BACKEND` | 无 | 同方言 PG 上游 `host:port`（启用连接池代理） |
| `--pg-backend-user` / `--pg-backend-password` / `--pg-backend-database` | `DENDRO_GATE_PG_BACKEND_{USER,PASSWORD,DATABASE}` | `postgres` / 空 / 空 | PG 上游凭据 |
| `--pg-backend-tls-ca` | `DENDRO_GATE_PG_BACKEND_TLS_CA` | 无 | PG 上游 TLS 根证书；配置后要求 TLS |
| `--mysql-backend` | `DENDRO_GATE_MYSQL_BACKEND` | 无 | 同方言 MySQL 上游 `host:port` |
| `--mysql-backend-user` / `--mysql-backend-password` / `--mysql-backend-database` | `DENDRO_GATE_MYSQL_BACKEND_{USER,PASSWORD,DATABASE}` | `root` / 空 / 空 | MySQL 上游凭据 |
| `--mysql-backend-tls-ca` | `DENDRO_GATE_MYSQL_BACKEND_TLS_CA` | 无 | MySQL 上游 TLS 根证书；配置后要求 TLS |
| `--pool-max-connections` / `--pool-idle-capacity` / `--pool-acquire-timeout-ms` | `DENDRO_GATE_POOL_{MAX_CONNECTIONS,IDLE_CAPACITY,ACQUIRE_TIMEOUT_MS}` | `16` / 同上限 / `30000` | 每监听上游连接池策略；timeout `0` 无限等待 |

所有监听 socket、TLS PEM 与参数在打印 ready 行之前校验；任一端口冲突会直接
退出。`--pg-port 0 --mysql-port 0` 视为配置错误。

## 生命周期与 Windows 兼容

- 监听循环使用 `std::net::TcpListener` + `std::thread`（阻塞连接线程、非阻塞
  accept 轮询），无 tokio、无 Unix 域 socket、无平台专属路径/信号 API。
- `ctrlc` crate 处理 Ctrl-C（Unix/Windows 同一入口），置位共享原子标志；
  `serve_listener_with_shutdown` / `RunningGateway::wait` 在 10ms 内停止
  accept 并关闭监听 fd；CLI 随后退出进程（已建立连接不阻塞退出；嵌入方可
  在 `wait()` 前自行管理连接生命周期）。
- 测试全部使用回环 TCP `socket_pair()`（`crates/*/tests/common/mod.rs`），
  不再使用 `std::os::unix::net::UnixStream`。
- CI 矩阵：`ubuntu-latest` + `windows-latest` 全量 `cargo test --locked --workspace`；
  本地可额外做 `cargo check --workspace --target x86_64-pc-windows-gnu`。
- 嵌入方可调用 `start_with_factory(config, factory, shutdown)` 注入自定义
  `WireSession` 工厂；`start_with_shutdown` 使用 `dendro-session` 的
  `MemoryDatabase`/`MemorySession` 参考实现。

### 命名说明：为什么是 `dendro-session`

这是一个数据库系统：`engine` 容易被理解为完整存储/查询/优化引擎；`frontend`
已是 `dendro-parse` 的解析/归一化职责；`query` 又小于实际范围（还包含 DDL、
DML、事务与预编译）。`dendro-session` 准确描述按连接/会话持有的参考执行运行时，
gateway 只做服务端装配与 wire 协议组合。

## 参考会话运行时能力边界

支持（归一化后执行）：

- DDL：`CREATE TABLE`（列类型映射 bool/int/float/text/bytes/date/timestamp；
  `PRIMARY KEY`、`UNIQUE`、`NOT NULL`、`DEFAULT`、MySQL `AUTO_INCREMENT`）、
  `DROP TABLE [IF EXISTS]`、`TRUNCATE [TABLE]`；
- DML：`INSERT ... VALUES / DEFAULT VALUES / INSERT ... SELECT`、`UPDATE`、
  `DELETE`，支持 `RETURNING`；PK/UNIQUE/NOT NULL 约束检查；
- 查询：投影/别名/通配符、`FROM` 表与 `JOIN`（INNER/LEFT/RIGHT/FULL/CROSS,
  `ON`）、`WHERE`、`GROUP BY`/`HAVING`、`COUNT/SUM/AVG/MIN/MAX`、`DISTINCT`、
  `ORDER BY`、`LIMIT/OFFSET`；基础表达式/算术/比较/布尔三值逻辑/`IS NULL`/
  `IN`/`BETWEEN`/`LIKE`/`CASE`/`CAST` 与常用标量函数；
- 事务：每会话快照（`BEGIN`/`COMMIT`/`ROLLBACK`）；错误后 PG 风格 abort
  (`25P02`) 直到回滚；
- 预编译：PG extended query / MySQL COM_STMT_* 经 `WireSession::{prepare,exec_prepared}`；
  参数占位符、类型推断与结果列描述；
- 取消：查询/行循环轮询 `cancel_token()`，命中返回 `57014`；PG CancelRequest / timeout
  由 wire 层注入；
- 错误：SQLSTATE 语义错误（42601/42P01/42703/42P07/23505/23502/0A000/57014 等），
  默认不静默降级。

明确未承诺（失败关闭或后续工作）：

- 存储仅在内存中，进程重启即清空；无持久化/WAL/索引/查询优化器；
- CHECK/FOREIGN KEY/复杂 DDL、CTE/子查询/集合运算/窗口/存储过程/COPY/LISTEN 等
  归一化阶段显式 `0A000` 或语句不支持；
- 大结果集流式/背压、真正的分布式取消、mTLS/SNI/证书热轮换（ADR-003 v1 范围外）；
- 服务端认证仅 trust / PG cleartext / MySQL native password（且提供 `AuthProvider`
  适配钩子）；上游客户端支持 PG cleartext/MD5/SCRAM-SHA-256 与 MySQL
  native/caching_sha2（fast-auth + 明文 RSA full-auth + TLS full-auth）；OIDC 未接。
