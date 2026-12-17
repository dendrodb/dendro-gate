# ARCH-TODO — dendro-gateway

> **硬约束**：本仓仅 PG/MySQL wire；不支持且禁止新增 SQLite / DuckDB 相关支持（见 `AGENTS.md`，`tests/scope_guard.rs` + CI 强制）。嵌入式入口在 `dendro-embed`。

> 仓库名 `dendro-gateway`；wire-only 契约已上移至 `dendro-ir::wire`；仓库根为 `dendro-gateway` package，同时作为 workspace 根管理 `crates/` 依赖。

- 基线：`main` @ `13fd549`（2026-12-11）
- 一般问题见 [TODO.md](TODO.md)

- [x] **SA1 wire 与 engine 的边界（2026-12-17 参考闭环）**
  - 边界：`dendro-ir::wire` = wire-only 契约（与 `spec/wire.allium` 同仓）；`dendro-pgwire`/`dendro-mywire` = 协议编解码；
    `dendro-parse::statement` = PG/MySQL/SQLite/DuckDB（含 DuckDB 扩展 + CTE/子查询/
    集合运算/窗口）归一化 Statement AST，表达式对齐 `dendro-ir` SSA（纯前端，无 IO）；
    `dendro-session` = 参考 `WireSession` 内存会话运行时（catalog/DDL/DML/查询/事务/预编译）；
    `dendro-gateway` = 服务装配（可经
    `start_with_factory` 注入其它引擎）。
  - 验收：gate workspace 全量测试 + psql CRUD/\bind 冒烟 + Windows CI；版本矩阵
    仍按 SQ11 跟踪。

- [x] **SA2 流式执行与背压**（2026-12-17）
  - `dendro-ir::wire::OutputSink` + `WireSession::{exec_stream,exec_prepared_stream}`
    默认兼容旧实现；PG/MySQL 客户端与服务端、`ProxySession` 覆盖为逐行
    读写并 flush，下游阻塞通过 socket 写回压传回上游（有界 prefetch）。
  - `tests/streaming.rs`：PG/MySQL 增量流式到达、PG 背压有界预取测试；
  - 2026-12-17 拉取式游标：IR `open_prepared_cursor/fetch_cursor/close_cursor`
    贯通 PG PortalSuspended（Portal 逐页 fetch）与 MySQL COM_STMT_FETCH，
    客户端停止读取即可保持上游 wire 背压；旧物化页缓存仅作 fallback。

- [ ] **SA3 TLS 终止与身份边界**
  - 现状（2026-12-12）：wire 层可选 TLS 已落地（rustls + ring，PG/MySQL 共用
    同一版本）——PG 配置 `PgConfig.tls` 时 SSLRequest 回 `'S'` 并在同一流上原位
    升级，否则保持 `'N'`；MySQL 配置 `MyConfig.tls` 时 greeting 宣告 CLIENT_SSL，
    32B SSLRequest 后无文本应答字节、直接原位升级，否则保持 ERR 1043。
    PEM→`ServerConfig` helper 见 `dendro-pgwire::tls` 与 `dendro-mywire::tls`。
    当前是单向 TLS、单证书。
  - 范围（2026-12-12，dendro-ir ADR-003）：v1 仅服务端认证；SNI 多证书、
    客户端证书（mTLS）、证书热轮换明确在 v1 范围外，不再是未决项。
  - 未决：TLS 终止位置（gateway vs caller）；SNI 多证书/证书热轮换仍按 v1 范围外。
  - 2026-12-17 认证补齐：PG 服务端支持 trust/cleartext/MD5/SCRAM-SHA-256/
    mTLS `cert`（CN 或 `cert_user_map`）/SASL `OAUTHBEARER`（`OAuthValidator`
    钩子，对应 PG validator 扩展点；内置静态 validator 供测试）；
    上游 PG 客户端支持 OAuth bearer token；mTLS client helper 已提供。
  - 进展（2026-12-17）：CLI 支持 `--tls-cert/--tls-key` 与 `--pg-password`/
    `--mysql-password`；测试改为跨平台回环 TCP；psql 已对真实网关 CLI 做 CRUD/
    \bind 冒烟。仍需真实 psql TLS/mysql client/JDBC TLS 冒烟与配置文档验证。

- [ ] **SA4 多租户与资源治理**
  - 现状：`ConnGuard` 仅连接数；配额/审计/metrics/SLO 未闭环。
  - 方向：session/tenant 上下文贯穿 wire→frontend→engine；资源计量与限流。
  - 验收：租户隔离/审计/计量测试。

- [ ] **SA5 协议兼容性架构**
  - 现状：PG/MySQL 各自 wire crate，共享 `WireSession`；方言/错误/类型映射分散。
  - 方向：统一能力表与兼容矩阵；错误码/类型映射单一事实源。
  - 进展（2026-12-12）：PG/MySQL 各有 wire e2e 基线；MySQL 服务端预编译
    语句基线已落地（PREPARE/EXECUTE/CLOSE/RESET + 核心类型 binary 参数/结果，
    见 TODO SQ17），COM_STMT_SEND_LONG_DATA 长数据参数已落地（见 TODO SQ20），
    服务端游标（CURSOR_TYPE_READ_ONLY + COM_STMT_FETCH）已落地（见 TODO SQ21），
    MySQL 可选 TLS 已落地（见 TODO SQ19）；剩余缺口为 DECIMAL 语义、
    unsigned 全宽度、长数据/结果类型的扩展覆盖（TINY/MEDIUM/LONG_BLOB、
    GEOMETRY/JSON）与驱动级冒烟。
  - 验收：兼容矩阵 CI + 驱动冒烟（psql/JDBC/mysql client）。

- [x] **SA6 命名与职责命名学**
  - 现状：gate 已收口为 wire-only core + `dendro-gateway` 装配 + `dendro-session` 参考运行时；
    “wire+frontend gateway” 改为 “wire + server assembly + pluggable engine”。
  - 决策（用户确认）：统一为 `dendro-gateway`（仓库/workspace/package/CLI/二进制）；
    边界职责保持 wire-only contract + server assembly + pluggable engine。
  - 完成：remote/文档/CLI/二进制名与 Cargo 配置更新。

- [ ] **SA7 取消与超时的引擎契约**
  - 现状（2026-12-12）：wire 层 PG CancelRequest（TODO SQ22）与
    `statement_timeout`（TODO SQ5）均已闭环——pid+secret 校验、仅执行中的语句
    可取消、token 一次性消费、空闲取消为 no-op、连接结束/错误/panic 由 RAII
    注销、错误统一映射 57014。`statement_timeout` 支持配置默认值 + startup 参数
    （毫秒，0 禁用）按连接覆盖；每条语句挂看门狗，到期走与 CancelRequest 相同的
    注册表校验（secret/in_flight/generation）置位 token；57014 的 message 区分
    `canceling statement due to user request` / `... due to statement timeout`。
    但这只保证「取消/超时被正确投递」；真正中断执行依赖引擎
    （生产 `WireSession` 实现，在本仓之外）轮询 `cancel_token()`，本仓目前只有 mock。
  - 仍未决：`idle_in_transaction_session_timeout` 未实现；取消令牌没有正式
    deadline 语义（引擎只能看到 token，无法区分原因，也不需要区分——wire 层
    按注册表原因改写 message）；多实例 gateway 需要 pid→后端节点路由才能跨实例
    取消。
  - 方向：在 `WireSession` 契约（或会话工厂注入）里定义语句 deadline 与
    取消轮询点；引擎执行循环按批轮询 token 并检查 deadline；多实例 gateway
    需要 pid→后端节点路由才能跨实例取消；idle-in-transaction 计时器放在
    wire 侧事务状态机上（`txn_status` 已可见）。
  - 验收：真实引擎长查询被 psql Ctrl-C / JDBC `Statement.cancel()` 中断；
    statement_timeout 到期返回 57014 且引擎提前停下；空闲取消与断开后迟到取消
    的回归测试（wire 侧 `tests/cancel.rs` / `tests/timeout.rs` 已覆盖 wire 层）。

- [x] **SA8 — Phase-1 SQL e2e 可重构门禁与 IR emitter**（2026-12-17）
  - 统一 IR→SQL 发射（`src/emit_ir.rs`）、PG/MySQL/SLT 源进入 pipeline、同方言
    Gateway 从 IR 重构并保留 `std.comment`/`mysql.optimizer_hint`；关系算子
    bridge/passes 迁移完成。
  - 9 份语料报告 `silent_loss=0`；`tests/e2e_reports.rs` 强制分类守恒；遗留
    显式 Unsupported/parse 边界见 `docs/E2E-RECONSTRUCT.md` §5。
  - 与 SA1 的执行/引擎边界、SQ11 的版本矩阵保持独立，不把语法可重构等同于执行语义。

- [x] **SA9 — SLT(Duck)/DuckDB parse-tree bridge 与统一 IR/emit**（2026-12-17）
  - 架构：dendro-peg 暴露 parse-tree（tokens/nodes/root，不改 vendor grammar）
    → dendro-parse `duckdb.*` lowering（SQLite 兼容走 `std.*` 语义路径，DuckDB
    扩展走 `duckdb.rule/token/option/trivia` 方言节点）
    → dendro-gateway `emit_ir.rs` 结构遍历 emitter（非原始 SQL 回放）。
  - 结果：DuckDB smoke 156/156、SQLite-superset smoke 45/45、slt_oracle 227/274
    supported/47 explicit parse boundary、全语料 silent_loss=0；目标 CLI oracle
    DuckDB 16/16 + SQLite 5/5；详见 `docs/E2E-RECONSTRUCT.md`。
  - 遗留：PG/MySQL 实时执行 oracle 不在本阶段；vendored DuckDB 语法之外的
    新语法保持显式 parse_error。

- [x] **SA10 — 边界收口：gate 仅 wire，直连方言解析/e2e 归 parse**（2026-12-17）
  - gate `SqlDialect` 仅保留 Pg/MySql；删除 DuckDB/SQLite profile/pipeline/
    emitter/e2e/oracle/报告；wire 协议 crate 依赖面不变。
  - dendro-parse 提供统一 `parse_ir(sql, Dialect, E2eStrategy)`、编码风格 IR
    `std.encoding_style`、fallback `std.syntax_node`/`syntax_token`、单步 strip
    nanopass、全量 e2e 与 oracle 报告；Allium 规范化见 `spec/parse-e2e.allium`
    与 `dendro-ir/spec/e2e-restore.allium`。

- [x] **SA11 — gate wire-only 最终收口**（2026-12-17）
  - gate 仅保留 `wire.rs`/`error.rs`/最小 `SqlDialect::{Pg,MySql}` 与 pgwire/mywire；
    删除全部 SQL 文本解析、sqlparser profile、计划/重写/策略/发射/校验前端与测试；
    `Cargo.toml` 无任何 SQL parser 依赖。
  - 解析/IR/e2e/oracle 全在 dendro-parse（IR 定义在 dendro-ir）；gate workspace
    24 套件 163 通过零失败。

- [x] **SA12 — 可部署网关与 Windows 兼容**（2026-12-17）
  - `crates/dendro-session`：`MemoryDatabase`/`MemorySession` 参考会话运行时；
    `dendro-gateway`（仓库根 package）：`GatewayConfig`/`start_with_factory`/`start_with_shutdown` 服务装配、
    `dendro-gateway` CLI（参数/环境变量、TLS、认证、连接上限、语句超时、Ctrl-C）。
  - `serve_listener_with_shutdown`（PG/MySQL）：跨平台非阻塞 accept 轮询；
    wire 测试全部改用回环 TCP `socket_pair`，无 `UnixStream`/Unix-only 测试依赖；
    CI 增加 `windows-latest` 矩阵；`spec/gateway.allium` 通过 check/analyse。

- [x] **SA13 — SQL proxy 能力（2026-12-17）**
  - `dendro-pgwire`/`dendro-mywire` 同时具备 server 与 client wire 语义；client 提供
    上游握手/认证/查询/prepared/取消，session 提供连接池与 `AuthProvider` 抽象，
    gateway 增加 per-listener 同方言 backend 配置。跨方言 SQL 改写/翻译明确不做。
