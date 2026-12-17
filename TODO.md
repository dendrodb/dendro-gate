# TODO — dendro-gateway（PG/MySQL wire gateway）

> **硬约束**：本仓仅 PG/MySQL wire；不支持且禁止新增 SQLite / DuckDB 相关支持（见 `AGENTS.md`，`tests/scope_guard.rs` + CI 强制）。嵌入式入口在 `dendro-embed`。

> 仓库名 `dendro-gateway`；wire-only 契约已上移至 `dendro-ir::wire`，仓库根为 `dendro-gateway` package + workspace 根（不再有 `dendro-sql` crate）。

- 基线：`main` @ `13fd549`（2026-12-11 review）
- 边界：`dendro-ir::wire` = wire-only 契约；`dendro-pgwire`/`dendro-mywire` = wire protocol；
  `dendro-parse::statement` = PG/MySQL/SQLite/DuckDB（扩展+CTE/子查询/集合运算/窗口）
  归一化 Statement AST, 表达式对齐 `dendro-ir` SSA（解析逻辑不在本仓）；
  `dendro-gateway` = 可部署服务装配；`dendro-session` = 参考内存会话运行时；spec 见
  `dendro-ir/spec/wire.allium`、`spec/gateway.allium`
- 架构问题见 [ARCH-TODO.md](ARCH-TODO.md)

## P0 — 端到端可用

- [x] **SQ1 引擎适配：实现 WireSession（参考内存引擎，2026-12-17）**
  - 完成：`crates/dendro-session` 增加 `MemorySession`（catalog/DDL/DML/查询
    SELECT/事务 BEGIN-COMMIT-ROLLBACK/预编译/取消轮询/约束检查）与 `dendro-gateway`
    CLI/服务装配；解析/归一化在 `dendro-parse::statement`（四方言共用，表达式为
    `dendro-ir` SSA）；
    psql 手工冒烟覆盖 `CREATE TABLE`/多行 `INSERT ... RETURNING`/`SELECT`/
    `UPDATE`/扩展协议 `\bind`/Ctrl-C 优雅退出；`crates/dendro-session/tests/session.rs` 与 `tests/server.rs`
    覆盖 7 组引擎/服务测试，wire 全量测试经回环 TCP 通过。
  - 边界：`dendro-session` 为 in-memory 参考会话运行时（无持久化/索引/优化器），复杂 SQL 显式 0A000；
    可经 `start_with_factory` 注入其它 `WireSession`。JDBC/Connector 驱动冒烟仍待补。

- [x] **SQ2 TLS 升级（可选，rustls/ring）**
  - 完成（2026-12-12）：`PgConfig.tls: Option<Arc<rustls::ServerConfig>>`（默认 None）；
    配置后 SSLRequest 回 `'S'` 并用 `PgStream::upgrade_tls` 原位升级 TLS，
    随后 StartupMessage/认证/Query 走 TLS；未配置时保持原 `'N'` 行为。
    `dendro_pgwire::tls::server_config_from_pem{,_files}` 从 PEM 构建配置。
    测试见 `crates/dendro-pgwire/tests/tls.rs`（SSLRequest→TLS→startup→简单 Query
    取回一行；握手垃圾字节失败不 panic；PEM 文件 helper）。
  - 已知缺口（**不宣称客户端兼容**）：只验证了 rustls 客户端 over UnixStream，
    未做 psql/libpq/JDBC 冒烟；无客户端证书（mTLS）、SNI 多证书选择、证书热轮换；
    GSSENC 仍回 `'N'`；TLS 与 SCRAM/OIDC 组合未做（见 ARCH-TODO SA3）。
  - 验收（剩余）：真实驱动 TLS 冒烟 + 证书轮换/多租户 SNI 方案。

- [x] **SQ3 PortalSuspended / 流式结果**
  - 完成（2026-12-17）：`dendro-ir::wire::OutputSink` + `exec_stream`/
    `exec_prepared_stream` 契约；PG/MySQL wire client/server 与 ProxySession
    逐行流式转发并传播背压；Simple Query / MySQL COM_QUERY / 非游标 prepared
    不再整表物化；`tests/streaming.rs` 验证增量到达与有界 prefetch 背压。
  - 2026-12-17 追加：IR 拉取式游标契约 `open_prepared_cursor/fetch_cursor/
    close_cursor`；PG PortalSuspended 与 MySQL COM_STMT_FETCH 默认走 session
    cursor 逐页流式（不缓存整页集），仅在 session 不支持游标时回退旧缓存路径。

- [x] **SQ4 事务状态与 command tag 贯通（参考引擎）**
  - 完成：`MemorySession` 实现 I/T/E 状态（含 PG abort 态 25P02 直到 ROLLBACK）、
    BEGIN/COMMIT/ROLLBACK 快照语义；INSERT/UPDATE/DELETE/DDL command tag 与
    affected 正确；`tests/engine.rs` 覆盖提交/回滚/abort。
  - 验收（剩余）：真实持久化引擎事务并发/隔离级别。

- [ ] **SQ5 取消与超时贯通引擎**
  - 进度（2026-12-12）：wire 层 `statement_timeout` 已落地——
    `PgConfig.statement_timeout: Option<Duration>`（默认 None）；startup 参数
    `statement_timeout`（PostgreSQL 口径：毫秒，`0` 禁用）按连接覆盖配置默认值，
    非法值 FATAL 22023。每条 `exec`/`exec_prepared` 开始时挂看门狗，到期经与
    CancelRequest **同一注册表路径**（校验 secret/in_flight/generation）置位会话
    token；引擎照常轮询 `cancel_token()` 停下。wire 层把超时映射为 57014
    `canceling statement due to statement timeout`，用户取消仍为
    `... due to user request`。令牌/超时状态在完成、错误、panic 时清理
    （generation 保证迟到的看门狗不会误伤下一条语句）。测试见
    `crates/dendro-pgwire/tests/timeout.rs`（6 例）与 `cancel.rs` 单元测试。
  - 现状：PG CancelRequest 与 statement_timeout 的 wire 层均已闭环；
    参考引擎 `MemorySession` 在语句/查询/连接行循环轮询 `cancel_token()`，
    `crates/dendro-session/tests/session.rs` 验证 57014。`dendro-gateway` 服务装配支持 Ctrl-C 优雅停止。
  - 剩余：引擎侧 deadline 语义（长 JOIN 细分轮询点可继续补强）；
    `idle_in_transaction_session_timeout`；多实例 gateway 的 pid→后端节点路由
    （跨节点取消）；`pg_stat_activity` 可见性。
  - 验收：psql Ctrl-C / JDBC cancel 中断真实引擎长查询；statement_timeout 到期
    返回 57014（message 区分），且引擎能在超时后提前停下而不是白跑完。

- [ ] **SQ6 COPY / LISTEN-NOTIFY 范围决策**
  - 现状：未实现。需明确产品是否支持；若不支持，返回明确 unsupported。
  - 验收：范围 ADR + 错误行为测试。

- [x] **SQ23 SQL proxy：wire client + session pool + auth 抽象（2026-12-17）**
  - 完成：`dendro-pgwire` / `dendro-mywire` 增加 client 语义与认证钩子
    （PG cleartext/MD5/SCRAM-SHA-256 + Simple/Extended/Cancel；MySQL v10 +
    native password/AuthSwitch + COM_QUERY/prepared/reset/KILL）；
    `dendro-session` 增加 `AuthProvider`/`StaticPasswordAuth`、
    `ConnectionPool`（max/idle/acquire_timeout、归还 reset、失败丢弃）与
    `ProxySession`（同方言转发，不匹配 0A000）；`dendro-gateway` 增加
    `pg_backend`/`mysql_backend`/pool/认证配置与 CLI 参数。
  - 测试：`tests/proxy.rs`（PG/MySQL 端到端代理 + 前后端认证 + prepared）、
    `crates/dendro-session/tests/pool.rs`（池复用/超时/统计/跨方言拒绝/认证适配）。
  - 范围：不处理跨数据库类型 SQL 改写/翻译；显式 `0A000`。
  - 验收：同方言代理查询/DDL/DML/prepared/事务/认证通过；全量测试与 Windows 检查通过。

## P1 — 前端与协议完整性

- [x] **SQ7 WS1：dendro-parse AST → Plan IR lowering**（2026-12-17 收口）
  - 完成：pin 已对齐 dendro-ir `684b653` / dendro-parse `e3d9463`（含传递依赖
    dendro-peg `27dbd1b` parse-tree API）；关系算子
    IR 桥（`ssa_bridge`/`ssa_passes`）与三方 lowering 打通；同方言 Gateway
    改为从 IR 经 `emit_ir.rs` 重构 SQL（保留注释/MySQL hint）；PG/MySQL/SLT
    源进入统一 pipeline；G0/golden/奇偶基线与全量测试零回归。
  - 2026-12-17 DuckDB/SLT(Duck) 补齐：DuckDB profile 源进入 pipeline，DuckDB
    parse-tree bridge 降到 `duckdb.*` 方言 IR，`emit_ir.rs` 结构化还原 SQL；
    `slt_duck_duckdb_smoke` 156/156、`slt_duck_sqlite_superset_smoke` 45/45、
    `slt_oracle` 227/274 supported（47 parse_error 为截断快照/非 vendor 语法）；
    oracle 语义验证 DuckDB 16/16 + SQLite 5/5。
  - 遗留边界：PG/MySQL 仅核心子集可重构，其余显式 `Unsupported`/0A000；
    SLT(Duck) 残余 47 parse_error 归类见 `docs/E2E-RECONSTRUCT.md` §6 与
    `reports/e2e/*.json`。
  - 验收：SQLite/PG/MySQL/SLT 端到端语料报告 `silent_loss=0`；既有门禁零漂移。

- [ ] **SQ8 WS4–WS8：validate enforce、PG/MySQL/SQLite 发射、统计进优化器**
  - 现状：HANDOFF 中 WS4/WS5/WS6/WS8 未完成；WS2/WS3 已完成。
  - 验收：各 WS 的 oracle/回归测试与能力表。

- [ ] **SQ9 协议完整性**
  - 范围：ParameterStatus 全量、Describe 参数 OID、SQLSTATE/diagnostic 字段、
    binary 结果矩阵、错误后 Sync 恢复（已有，补回归）。
  - 验收：psql/JDBC 兼容矩阵。

- [ ] **SQ10 连接治理与运维**
  - 现状：`ConnGuard` 已有；审计、限流、metrics、SLO 未闭环。
  - 验收：每租户限流/审计/指标导出；压测与长稳。

- [ ] **SQ11 版本与 conformance**
  - 现状：dendro-ir/dendro-parse 均以 git rev 钉住；无 AST/IR/wire 版本矩阵。
  - [x] 2026-12-17 pin/迁移对齐：dendro-ir `684b653`（含 `std.comment`/
    `std.neg`/`std.pos` + `duckdb.*` 方言 op/能力表）、dendro-parse `e3d9463`
    （含 DuckDB parse-tree bridge，传递 dendro-peg `27dbd1b`）；gate
    bridge/passes/emitter/pipeline 全部迁移，关系算子迁移对拍与 9 份语料
    e2e 报告通过（`silent_loss=0`），DuckDB/SQLite oracle 语义报告全通过。
  - [ ] 剩余：AST/IR/wire 显式版本字段、升级 SOP、三方 conformance CI 矩阵。
  - 验收：升级 SOP + 三方 conformance CI + 关系算子迁移对拍（迁移对拍已
    达成，CI/版本字段待补）。

## 新方向（2026-12-11）

- [x] **SQ12 Level 1：SQL→IR→SQL canonical 一致**（2026-12-17 升级收口）
  - 目标已升级为 Phase-1 IR 可重构：空白/大小写/格式可规范化，但注释、
    MySQL `/*+ */` 提示、词法变体与方言构造必须结构化编码进 IR；禁止存
    原始 SQL 回放；不支持构造失败关闭。
  - 完成：`std.comment`/`mysql.optimizer_hint` + `emit_ir.rs`；PG/MySQL/
    SQLite/SLT(Duck smoke) 9 份语料报告 `silent_loss=0`；根/内部注释与
    hint 保留测试；`docs/E2E-RECONSTRUCT.md`。
  - 2026-12-17 DuckDB 扩展：`duckdb.rule`/`token`/`trivia`/`option` 等 14 个
    方言 op 承接 parse-tree 结构化 IR；DuckDB 156 smoke/45 superset smoke 全
    支持；oracle 语义对比报告 `reports/oracle/*.json`（DuckDB 16/16、SQLite
    5/5）。
  - 残留显式边界：PG/MySQL 支持子集外返回 `Unsupported`/parse_error；SLT(Duck)
    47 条 parse_error 为截断快照或非 vendor 语法；不承诺字节级原样。
  - 验收：canonical roundtrip 测试 + 改写结构等价（IR 忽略 span 相等）满足。

- [x] **SQ15 Phase-1 SQL e2e 语料门禁**
  - 交付：`examples/e2e_corpora.rs` + `scripts/e2e_corpora.sh`；报告含
    `total/supported/emitted/explicit_unsupported/parse_error/silent_loss`；
    `tests/e2e_reports.rs` 校验分类守恒与失败关闭；SLT(Duck) smoke 纳入同口径
    （DuckDB 专有语法显式分类，0 silent loss）。
  - 结果：9 份报告全 `silent_loss=0`；SLT(Duck) 报告改为 `duckdb` 方言并达到
    156/156、45/45、227/274 supported；详见 `docs/E2E-RECONSTRUCT.md` §3。

- [x] **SQ16 SLT(Duck) parse-tree bridge、duckdb 方言 IR 与目标 oracle**
  - 交付：dendro-ir `ops/duckdb.td` + `Dialect::Duckdb` + `capabilities/
    duckdb-2.0.1.toml`（regen --check 字节一致）；dendro-peg `parse_sql_tree`/
    `parse_sql_tree_sqlite` API（不改 vendor grammar）；dendro-parse
    `dialect::duckdb` trivia 扫描 + `lowering::duckdb` parse-tree→IR；
    gate `emit_ir.rs` tree walker + `SqlDialect::DuckDb` pipeline。
  - 验证：`tests/duckdb_lowering.rs`、`tests/duckdb_e2e.rs`（正例/注释 hint/
    std.* 兼容/负例/跨方言拒绝）、`scripts/oracle_semantics.py`（DuckDB
    16/16 + SQLite 5/5）、reports/e2e 全 silent_loss=0。

- [ ] **SQ13 wire 参考实现对齐**
  - 参考：`~/src.db/materialize/src/pgwire`、`~/src.db/readonly.refer/postgresql`、
    `~/src.db/readonly.refer/doltgresql`、`~/src.db/readonly.refer/neon`、
    `~/src.db/readonly.refer/turso/postgres`、`~/src.db/dendro.bak/crates/dendro-pgwire`。
  - 用途：补齐 TLS/PortalSuspended/cancel/事务状态/错误诊断的协议细节与测试用例；
    不直接复制实现。

- [x] **SQ14 仓名决策（dendro-gateway）**
  - 决策（用户确认）：仓库、workspace、package 与 CLI 统一为 `dendro-gateway`；
    GitHub 仓 `dendrodb/dendro-gateway`，本地目录 `dendro-gateway`。
  - 完成：remote/文档/CLI/二进制名与 Cargo 配置更新。

- [x] **SQ15 wire 契约测试：SSLRequest / CancelRequest**
  - 完成（2026-12-12）：`crates/dendro-pgwire/tests/wire_contract.rs` 覆盖
    SSLRequest→`N` 后继续 startup、CancelRequest 关闭且不发 ReadyForQuery。
  - 对应 `dendro-ir/spec/wire.allium` 的 TLS/Cancel 边界。

- [x] **SQ16 MySQL wire e2e 基线**
  - 完成（2026-12-12）：`crates/dendro-mywire/tests/e2e.rs` 覆盖 handshake、
    native password 成功/失败、COM_QUERY 文本结果集、PING、PREPARE 引擎错误映射、
    查询错误 ERR 映射。（原「prepared 显式 1047」由 SQ17 的服务端预编译取代。）

- [x] **SQ17 MySQL server-side prepared statements（基线）**
  - 完成（2026-12-12）：`crates/dendro-mywire/src/prepared.rs` + `query.rs`。
    每连接 stmt 表（id 从 1 起）、COM_STMT_PREPARE/EXECUTE/CLOSE/RESET；
    EXECUTE 解码核心类型 binary 参数（TINY/SHORT/LONG/LONGLONG/FLOAT/DOUBLE/
    STRING/BLOB/DATE/DATETIME/TIMESTAMP，NULL bitmap 优先），结果按 binary
    row（0x00 + NULL bitmap + 值）编码；不支持类型回 ERR 1235 "42000"，
    未知 stmt_id 回 ERR 1243 "HY000"。测试见
    `crates/dendro-mywire/tests/prepared.rs`（基线 8 例；长数据用例见 SQ20）。
  - 已知缺口（**不宣称完整 MySQL 兼容**）：DECIMAL/NEWDECIMAL 参数；unsigned
    BIGINT 超出 i64 范围；BLOB/文本 charset 区分；TINY/MEDIUM/LONG_BLOB、
    GEOMETRY/JSON 长数据类型。（`COM_STMT_SEND_LONG_DATA` 已由 SQ20 补齐，
    服务端游标 `COM_STMT_FETCH` 已由 SQ21 补齐；TLS 见 SQ19。）
  - 验收（剩余）：真实引擎 `WireSession` 下 JDBC/Connector 冒烟（依赖 SQ1）。

- [x] **SQ18 wire fuzz 基线**
  - 完成（2026-12-12）：PG `fuzz_decoders`（随机/变异 startup、消息）与 MySQL
    `fuzz_codec`（Reader/lenenc/handshake/read_packet）各 2000–3000 例，断言不 panic。

- [x] **SQ19 MySQL wire 可选 TLS（rustls/ring）**
  - 完成（2026-12-12）：`MyConfig.tls: Option<Arc<rustls::ServerConfig>>`（默认 None）；
    配置后 greeting 宣告 `CLIENT_SSL`，客户端 32B SSLRequest 后**无文本应答字节**
    （MySQL 语义），`WireIo::upgrade_tls` 在同一流上原位升级为 rustls 服务端，
    随后 HandshakeResponse41/认证/命令循环均走 TLS；未配置时保持 ERR 1043。
    `dendro_mywire::tls::server_config_from_pem{,_files}` 从 PEM 构建配置；
    底层流用 `Inner<T>`（明文/TLS）枚举原位切换，`handle_connection<T: Read+Write>`
    签名与 `TcpStream` 调用方不变（不要求 `T: Send + 'static`）。
    测试见 `crates/dendro-mywire/tests/tls.rs`（trust / native password over TLS +
    COM_QUERY 取回一行；明文 greeting 不含 CLIENT_SSL；无 TLS 时 SSLRequest 仍
    ERR 1043；握手垃圾字节失败不 panic）。
  - 已知缺口（**不宣称客户端兼容**）：只验证了 rustls 客户端 over UnixStream；
    mysql client / Connector/J / Go driver 的 `ssl-mode=REQUIRED` 冒烟未做；
    无客户端证书（mTLS）、SNI 多证书、证书热轮换（与 ARCH-TODO SA3 一致）。
  - 验收（剩余）：真实 MySQL 驱动 TLS 冒烟 + 证书轮换/多租户方案。

- [x] **SQ20 MySQL COM_STMT_SEND_LONG_DATA（长数据参数）**
  - 完成（2026-12-12）：`crates/dendro-mywire/src/prepared.rs` 给每条语句加
    参数级长数据缓冲（`HashMap<param_id, Vec<u8>>`）；`query.rs` 处理
    `COM_STMT_SEND_LONG_DATA`（0x18，`stmt_id(4)|param_id(2)|data`）：
    逐包追加、成功**不回包**；未知 stmt_id → ERR 1243 "HY000"，param_id
    越界 → ERR 1210 "HY000"，包不足 6 字节 → ERR 1064 "42000"。
  - EXECUTE 规则（对照 MySQL 8.0 `protocol_classic.cc::
    parse_query_bind_params` 与 `sql_prepare.cc::insert_parameters`）：
    长数据参数**仍占 NULL bitmap 与 type 数组槽位**，只是 values 区省略其
    字节；值从缓冲取（EXECUTE 的 wire 类型决定解释：STRING/VAR_STRING →
    Utf8，BLOB → Bytes）。长数据优先于 NULL 位（`insert_parameters` 先判
    `LONG_DATA_VALUE`）；进入 EXECUTE 参数解析即取出缓冲（对齐
    `reset_stmt_parameters`，成败皆然），RESET/CLOSE 同样清空；同一条长
    数据不会被第二次 EXECUTE 复用。长数据 + 非字符串类型 → ERR 1235
    "42000"，且 ERR 是唯一响应包（无半截结果流）。
  - 与 MySQL 服务端的已知差异（有意）：MySQL 对 SEND_LONG_DATA 的未知
    stmt_id 走 `silent_error`（不发包）、param_id 越界推迟到 EXECUTE 才报
    1210；本实现按项目 wire 契约在命令处直接回 ERR。
  - 测试：`crates/dendro-mywire/tests/prepared.rs` 新增 10 例（分片拼接、
    长数据 + 内联混合、BLOB、空 chunk、1235/1064、1243、1210、RESET/CLOSE
    清空、执行后清空），`prepared.rs` 内 6 个单元测试（追加/范围检查/
    take 清空/优先级/不兼容类型）。
  - 已知缺口（**不宣称完整 MySQL 兼容**）：TINY/MEDIUM/LONG_BLOB 长数据类型
    仍 1235（MySQL 接受这三种）；GEOMETRY/JSON/BIT 等扩展类型仍不支持；
    长数据累积无 max_allowed_packet 上限（与 MySQL 服务端一致，连接级内存
    配额见 ARCH-TODO SA4）；DECIMAL/NEWDECIMAL 参数；unsigned BIGINT 超 i64；
    驱动级冒烟依赖 SQ1。（服务端游标已由 SQ21 补齐。）

- [x] **SQ21 MySQL 服务端游标（COM_STMT_FETCH）**
  - 完成（2026-12-12）：`crates/dendro-mywire/src/prepared.rs` 给语句加
    游标缓存（EXECUTE 时一次性编码的全部 binary row 包 + 读位置）；
    `query.rs` 处理 EXECUTE 的 flags 与 `COM_STMT_FETCH`（0x1c，
    `stmt_id(4)|num_rows(4)`）。
  - 协议常量（对齐 MySQL `mysql_com.h` / `mariadb_com.h`）：
    EXECUTE flags `CURSOR_TYPE_READ_ONLY = 0x01`；
    `SERVER_STATUS_CURSOR_EXISTS = 0x0040`、
    `SERVER_STATUS_LAST_ROW_SENT = 0x0080`（`codec.rs`）。
  - EXECUTE（带游标位且输出为 Rows）：只调用一次 `sess.exec_prepared`，
    行包缓存进语句；响应仅为 column_count + ColumnDefinition41×N +
    EOF（status 叠加 CURSOR_EXISTS），**不发任何行包**。Command 输出无论
    有无游标位都回普通 OK，不建立游标。flags 的
    FOR_UPDATE(0x02)/SCROLLABLE(0x04) 未实现，按无游标处理。
  - FETCH：回至多 num_rows 个 binary row；EOF 在基础 status
    （AUTOCOMMIT/IN_TRANS）上叠加——仍有未发行 → CURSOR_EXISTS，
    本页取尽（含取尽后再 FETCH）→ LAST_ROW_SENT，行数为 0。取尽后
    游标保留「已到末尾」状态，重复 FETCH 仍回空 + LAST_ROW_SENT。
    `exec_prepared` 在游标生命周期内只被调用一次。
  - 错误码：未知 stmt_id → ERR 1243 "HY000"；语句存在但无打开游标
    （未请求游标 / RESET 后 / CLOSE 后）→ 同为 1243 "HY000"（消息区分）；
    FETCH 包不足 8 字节 → ERR 1064 "42000"。
  - 与 MySQL 服务端的已知差异（有意）：(1) 无游标时 MySQL 回
    ER_STMT_HAS_NO_OPEN_CURSOR (1421)，本项目按 wire 契约统一 1243；
    (2) MySQL 取尽后关闭游标、客户端库本地拦下重复 FETCH，本实现保留
    末尾状态并重复回 LAST_ROW_SENT（对驱动循环兼容）。
  - RESET 清游标 + 绑定类型 + 长数据缓冲；再次 EXECUTE 先关闭旧游标；
    CLOSE 随语句丢弃。
  - 测试：`crates/dendro-mywire/tests/cursor.rs` 9 例（元数据无行、
    fetch(2)×2 + 1 + 重复取尽、RESET/CLOSE 后 1243、非游标全量流式、
    Command + 游标位回 OK、重新 EXECUTE 重置游标、畸形包 1064、
    未知 id 1243），`prepared.rs` 内 2 个单元测试（分页/末尾、RESET 清游标）。
  - 已知缺口（**不宣称完整 MySQL 兼容**）：CURSOR_TYPE_FOR_UPDATE /
    SCROLLABLE；2026-12-17 起默认走 IR session cursor 逐页流式，legacy 缓存仅作
    不支持游标 session 的兼容回退；
    BLOB 变体（TINY/MEDIUM/LONG_BLOB）；DECIMAL/NEWDECIMAL；
    unsigned BIGINT 超 i64；引擎 `WireSession` 实现与驱动冒烟（SQ1）。

- [x] **SQ22 PG CancelRequest 端到端（wire 层）**
  - 完成（2026-12-12）：`crates/dendro-pgwire/src/cancel.rs`（新）、
    `startup.rs`、`lib.rs`、`simple_query.rs`、`extended.rs`。
  - 协议流：客户端 B 新建连接发 `CancelRequest{pid, secret}`（长度 16）→
    startup 校验 `pid` 存在 + `secret` 匹配 + 目标连接 `in_flight` →
    置位目标会话 `WireSession::cancel_token()` → 取消方连接静默关闭
    （不发任何消息）→ A 的 `exec`/`exec_prepared` 观察到令牌后停下，
    wire 层回 `ErrorResponse` **57014**（ERROR），简单查询随后照常
    `ReadyForQuery('I')`；扩展协议在 Sync 时冲刷错误并回 `ReadyForQuery`。
  - 安全：secret 不匹配 / pid 不存在 / 连接空闲 → 静默忽略，无副作用。
    secret 由 OS 随机种子的 `RandomState` 混合纳秒时间与自增序号生成
    （32 位，与 PG 一致），不再是可预测的时间戳。
  - 令牌生命周期：注册项 `pid → {secret, token, in_flight}`；每次执行
    结束消费 token（swap 回 false），下一条语句不受影响；空闲取消为 no-op，
    不会误伤下一条语句。`in_flight` 与 token 在同一注册表锁下变更，
    避免「取消晚到」污染。连接结束（EOF/Terminate/`?` 错误/panic 展开）
    由 `CancelRegistration` 的 `Drop` 注销。
  - 错误映射：取消被接受时，无论引擎返回 57014 还是其它错误、甚至返回
    成功结果，wire 层统一改写成 57014（结果丢弃）；引擎未轮询也不会
    让取消「看起来成功」。
  - 测试：`crates/dendro-pgwire/tests/cancel.rs` 5 例（正确 secret 取消中断
    + 下一条语句正常、错误 secret 忽略、空闲取消 no-op、断开后迟到取消不
    panic/不影响其它连接、扩展协议 Execute 取消 + Sync 恢复），
    `cancel.rs` 内 4 个单元测试（注销/secret/执行中生效/空闲不泄漏）。
  - 已知缺口（归入 SQ5 / ARCH-TODO SA7）：生产 `WireSession` 引擎实现
    （dendro-core，本仓外）仍需轮询 `cancel_token`；
    `idle_in_transaction_session_timeout` 未实现（`statement_timeout` 已由
    SQ5 在 wire 层补齐）；无 `pg_stat_activity` 可见性；多实例 gateway 的取消
    路由（pid→后端）未定。

- [x] **SQ23 MySQL BLOB 变体参数**
  - 完成（2026-12-12）：TINY/MEDIUM/LONG_BLOB 作为内联参数与长数据参数均解码为 Bytes；
    测试覆盖三种类型。

- [x] **SQ24 MySQL DECIMAL 参数**
  - 完成（2026-12-12）：DECIMAL/NEWDECIMAL 参数按 lenenc 文本解码为 Utf8（保留精度）。

- [x] **SQ25 事务状态 wire e2e**
  - 完成（2026-12-12）：PG ReadyForQuery 与 MySQL OK status flags 随 WireSession
    txn_status 在 BEGIN/COMMIT 间切换（`transaction_status.rs` 各 1 例）。

- [x] **SQ26 COPY/LISTEN/NOTIFY 显式拒绝**
  - 完成（2026-12-12）：simple Query 与 extended Parse 均在任何引擎调用前返回 0A000；
    E2E 断言 exec/prepare 零调用。

- [x] **SQ27 wire 状态机 fuzz**
  - 完成（2026-12-12）：PG/MySQL 各 200 组随机合法帧序列驱动 `handle_connection`，
    断言服务端线程不 panic（协议错误导致的关闭/IO 错误可接受）。

- [x] **SQ28 wire 兼容矩阵文档**
  - 完成（2026-12-12）：`docs/WIRE-CONFORMANCE.md` 汇总 PG/MySQL 能力、测试证据与剩余缺口。

- [x] **SQ17 架构纠偏：gate wire-only，解析/e2e 全部迁回 parse**（2026-12-17）
  - `SqlDialect` 收窄为 `Pg | MySql`；移除 gate 内 DuckDB/SQLite profile、
    pipeline source、`emit_ir.rs`（迁入 dendro-parse）、sqlite_frontend re-export
    及 gate 侧 e2e/oracle 资产/报告/脚本。
  - 同方言 Gateway 改调用 `dendro_parse::emit_ir::emit_sql`；`parse_sql_tree`
    统一为 `(sql, DialectProfile)` enum API（dendro-peg@549d667）。
  - 全量 e2e（9 语料 14,631 行 byte2byte）与 oracle 报告迁入 dendro-parse；
    gate 全量测试（wire PG/MySQL frontend + pgwire/mywire）零失败。

- [x] **SQ18 gate 彻底收口为 wire-only（移除残留 SQL 前端/sqlparser）**（2026-12-17）
  - 删除 gate 内所有 SQL 文本解析/前端/规划/校验/重写/发射模块与测试：
    `src/{parse,dialect(sqlparser profile),access,agg,catalog,canonical,emit,host,meta,optimize,pipeline,plan,policy,privs,scan,ssa_bridge,ssa_passes,stmtir,text_util,unparse,validate}.rs` 及根 `tests/`；`Cargo.toml` 删除
    `sqlparser`/`dendro-ir`/`dendro-parse`/`serde*` 依赖，仅保留 `thiserror`；
    `src/dialect.rs` 仅保留 wire 方言标识 `SqlDialect::{Pg,MySql}`。
  - 保留 `src/wire.rs` / `src/error.rs` / pgwire/mywire crates；`cargo test --workspace`
    24 套件 163 通过 / 0 失败。SQL 解析/lowering/e2e/emit 仍全部在 dendro-parse。
