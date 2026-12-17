# Wire 兼容矩阵（PG / MySQL）

> 基线：dendro-gateway（`dendro-ir::wire` contract, wire crates `dendro-pgwire`/`dendro-mywire`），2026-12-17。
> 测试即证据；未列“完成”的项不作为兼容承诺。

## PostgreSQL

| 能力 | 状态 | 证据 |
|---|---|---|
| startup / 明文认证（trust/cleartext） | 完成 | `tests/wire_contract.rs`、`pg_gateway` e2e |
| SCRAM-SHA-256（含机制校验 28000） | 完成 | `tests/pg_scram_gateway.rs`（网关） |
| SSLRequest → TLS（rustls 可选） | 完成 | `tests/tls.rs` |
| Simple Query（文本结果） | 完成 | `tests/transaction_status.rs`、`wire_contract.rs` |
| Extended Parse/Bind/Describe/Execute/Close/Flush/Sync | 完成 | `tests/portal_suspend.rs`、`wire_contract.rs` |
| Bind 参数（text/binary，按 OID） | 完成 | `tests/pg_extended`/`wire_contract`（gate 侧） |
| PortalSuspended / max_rows 续传 | 完成（wire 级） | `tests/portal_suspend.rs` |
| 事务状态 ReadyForQuery I/T/E | 完成（状态由 WireSession 提供） | `tests/transaction_status.rs` |
| CancelRequest（pid+secret、in-flight） | 完成 | `tests/cancel.rs` |
| statement_timeout（57014 区分文案） | 完成 | `tests/timeout.rs` |
| COPY / LISTEN / NOTIFY | 显式 0A000 拒绝 | `tests/unsupported_statements.rs` |
| 解码器/状态机 fuzz | 完成（不 panic） | `tests/fuzz_decoders.rs`、`stateful_fuzz.rs` |
| psql/libpq 简单查询 + `\bind` + 明文认证 + `sslmode=verify-full` | 完成（无 psql 时跳过） | `tests/psql_smoke.rs` |
| 参考会话 WireSession（CRUD/事务/预编译/取消） | 完成 | `crates/dendro-session/tests/session.rs` |
| 真实网关 CLI psql CRUD/`\bind` 冒烟 | 完成（psql 存在时） | `docs/GATEWAY.md` 手工验收记录 |
| JDBC 冒烟 | 未完成 | 待补 |
| mTLS / SNI / 证书热轮换 | v1 范围外 | ADR-003（`dendro-ir/docs/ADR-003-wire-v1-scope.md`） |

## MySQL

| 能力 | 状态 | 证据 |
|---|---|---|
| Handshake v10 + mysql_native_password（含 AuthSwitch） | 完成 | `tests/e2e.rs` |
| TLS（CLIENT_SSL + SSLRequest 原地升级） | 完成 | `tests/tls.rs` |
| COM_QUERY 文本结果集 / 多语句状态位 | 完成 | `tests/e2e.rs` |
| COM_PING / COM_INIT_DB / COM_STATISTICS / COM_FIELD_LIST | 完成 | `tests/e2e.rs`（部分） |
| COM_STMT_PREPARE/EXECUTE/CLOSE/RESET | 完成（baseline） | `tests/prepared.rs` |
| COM_STMT_SEND_LONG_DATA | 完成（STRING/BLOB 族） | `tests/prepared.rs` |
| COM_STMT_FETCH 游标 | 完成（baseline） | `tests/cursor.rs` |
| 事务状态 status flags（IN_TRANS/AUTOCOMMIT） | 完成 | `tests/transaction_status.rs` |
| 类型：int/float/string/blob 变体/date/datetime/timestamp/decimal 参数 | 完成（见限制） | `tests/prepared.rs`、`e2e.rs` |
| 解码器/状态机 fuzz | 完成（不 panic） | `tests/fuzz_codec.rs`、`stateful_fuzz.rs` |
| DECIMAL 结果列、unsigned BIGINT、FOR_UPDATE/SCROLLABLE 游标 | v1 范围外/显式拒绝 | ADR-003；TODO SQ21/SQ24 |
| PyMySQL 握手/认证/查询 + TLS 冒烟 | 完成（无 pymysql 时跳过） | `tests/mysql_driver_smoke.rs` |
| 参考会话 WireSession（MySQL 方言 prepared/CRUD） | 完成 | `crates/dendro-session/tests/session.rs` |
| mysql-client/PyMySQL 对参考引擎冒烟 | 未完成 | 现有 PyMySQL 冒烟走 mock |
| COM_RESET_CONNECTION | 完成（关闭语句 + 交还引擎 reset） | `tests/e2e.rs::reset_connection_acknowledges_and_resets_session` |
| COM_CHANGE_USER | 显式 1235 拒绝（v1 需重握手） | `tests/e2e.rs::change_user_is_explicitly_unsupported` |

## 结论

- 协议编解码、认证/TLS、扩展查询、prepared/游标/长数据、取消/超时、事务状态与 fuzz 已有基线；
- 参考内存会话 `dendro_session::MemorySession` 已提供并接入 `dendro-gateway` CLI；产品级仍缺
  持久化/优化器引擎、JDBC/mysql client 驱动级冒烟，以及 Windows 实机测试证据
  （CI 矩阵已配置）。
