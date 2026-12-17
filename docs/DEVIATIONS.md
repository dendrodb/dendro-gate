# DEVIATIONS / 迁移偏差账（dendro-sql）

> 记录与上游 `coreseekdev/dendro` 的**有意差异**与**未完成项**；每项给出原因 + 后续归属。
> 格式参照 `dendro-parse/docs/DEVIATIONS.md` 的“不许静默偏离”纪律。

## D-1 wire 迁入 `-sql`（C1，2026-11-29）

**背景**：用户定案把 `coreseekdev/dendro` 的 wire 协议迁入 `dendro-sql`；要求
`dendro-sql` 对外提供 PG | MySQL wire，SQLite 走嵌入式 `dendro-parse`（无 wire）。

**已做（S0a + S0b 可验证部分）**
- `dendro-sql/src/wire.rs`：`WireSession` + 结果类型下沉；形状**逐一对齐**
  `dendro_core::{types,engine}`（`ColType`/`SqlValue`/`ColumnMeta`/`RecordSet`/
  `Output`/`PrepareMeta`/`ConnGuard`/`ConnSession`），复用自有
  `SqlDialect`（唯一分派点）/`SqlError`（SQLSTATE）。
- `crates/dendro-pgwire`、`crates/dendro-mywire` 从 monorepo **搬入** dendro-sql
  workspace（`members`），**依赖 `dendro-sql`，不依赖 `dendro-core`**。

**与上游的有意差异（不静默）**
1. **`RecordSet` 无 Arrow**：上游 `dendro_core::types::RecordSet` 用
   `batches: Vec<arrow::RecordBatch>` + `direct_rows`；本仓为纯行 `rows: Vec<Vec<SqlValue>>`，
   并提供等价的 `total_rows()` / `text_rows()`。**Arrow 互转由适配层（dendro-core / dendro-db-engine）
   负责**，wire member 不引入 Arrow。
2. **`serve` 便利入口移除**：`dendro-pgwire` / `dendro-mywire` 不再有
   `serve(addr, Arc<Database>, …)`；改为 `SessionFactory = Arc<dyn Fn() -> Box<dyn WireSession>>`
   （`serve_with` / `serve_listener`）。生产侧在 dendro-core/dendro-server 适配 `Database::new_session`。
   这是为**去掉 `dendro-core` 依赖**、保住 `-p dendro-sql` 纯度。
3. **`PrepareMeta` 命名**：上游 `engine::PrepareMeta`；本仓 `wire::PrepareMeta`（同形）。
4. **`ConnGuard`/`ConnSession` 复制下沉**：实现逐字对齐上游（计数/上限/`rejected`/RAII Drop）；
   待 monorepo 改为 `pub use dendro_sql::wire::{ConnGuard, ConnSession}` 后收敛为单一类型。

**未完成 / 后续（S0b 剩余 + WS9）**
- [ ] monorepo `dendro-core`：`pub use dendro_sql::wire::WireSession` + 保留
      `impl WireSession for Session`；`ConnGuard`/`ConnSession`/wire 类型统一（单一类型身份）。
- [ ] `dendro-server` 改依赖 dendro-sql wire member + 用 `SessionFactory` 适配 `Database`。
- [ ] 删除 monorepo 原 `crates/dendro-pgwire` / `crates/dendro-mywire`（原子迁移；
      **不碰用户 WIP**）。
- [ ] `dendro-pgwire/tests/tokio_pg.rs` 依赖 `Database::open`，**未搬入**（需引擎适配后再补）。
- [ ] 纯度 CI：`cargo tree -p dendro-sql` 仍须无 engine/objstore/metrics；wire member 豁免。
- [ ] WS9 monorepo cutover。

## D-2 验证口径

- `cargo test -p dendro-sql`：**182 绿**（原 177 + wire 5）。
- `cargo test -p dendro-pgwire`：**34 绿**；`-p dendro-mywire`：**15 绿**（src 单测）。
- 未在 monorepo 完整 workspace 下验证（避免动 WIP），S0b 剩余项标注如上。

## D-15 网关复用 parse 的元数据 provider（不再自建）

- 新增 `dendro_sql::meta`：原样 re-export `dendro_parse::meta::*`
  （File YAML/TOML / CompositeCatalog / introspect 查询与行解码）。
- 端到端测试 `tests/meta_provider.rs`：introspect base + 文件 ext → Composite
  → `dendro_parse::lowering::sqlite::parse_sqlite_to_ssa_with_meta` 消除 DISTINCT。
- 结论：SQLite 嵌入式与网关**同一份 provider 代码**；dendro-sql 仅做入口与编排。

## D-17 安全收口 WS2：受保护表钩子 + temp 遮蔽拒绝

- 新增 `stmtir::AccessGateContext { protected: &dyn Fn(&TableName) -> bool }` 与
  `check_ir_access_with(ir, mode, policy, Option<&ctx>)`；`check_ir_access` 兼容不变。
- 规则（**不分读写模式**都强制）：**会话 temp（创建或引用）与受保护表同名 → 42501 拒绝**，
  防 temp 遮蔽绕过 RowPolicy/审计。CREATE 经 plan 的 `Create/Ddl{object}` 识别。
- 测试 `stmtir::access_gate_tests` 3 条（readwrite 创建拒绝、注册 temp 引用拒绝、
  非受保护 temp 放行）。全量绿。
- 仍待：`SessionLocal 永不放宽 RowPolicy` 的网关策略接线（policy provider 已在
  `policy.rs`，本钩子只负责遮蔽拒绝）。

## D-18 required_privs 覆盖面补全（WS3，2026-11-30）

- 新增/修正：
  - **可写 CTE**：`Query.with` 的 CTE 体递归；`SetExpr::{Insert,Update,Delete,Merge}`
    交给语句语义（INSERT 目标 2、DELETE 8、MERGE 14 …）。
  - **表达式子查询**：EXISTS / IN (SELECT) / 标量子查询经 sqlparser `Visit` 兜底
    收集（SELELCT/WHERE/GROUP/HAVING/ORDER/ON 内）。
  - **MERGE**：目标 `INSERT|UPDATE|DELETE`=14、USING 源 SELECT。
  - **COPY TO**：源表/查询 SELECT；**COPY FROM**：目标表 INSERT。
  - **UPDATE … FROM / DELETE … USING**：源表 SELECT；selection 子查询收集。
  - **CREATE TABLE AS SELECT**：源表 SELECT。
- **行为变更**：`tests/golden/classification.ir` 有意更新 5 行（COPY TO t:1 / MERGE s:1,t:14 /
  COPY FROM t:2 / 可写 CTE s:1,t:2,w:1 / EXISTS CTE s:8,t:1,w:1），逐行人工审阅。
- 已知未修（诚实记录）：CTE **别名**仍被当作表引用（`w:1` 假阳性，先前即存在）；
  DDL 权限位（CREATE/ALTER/DROP）仍不产出（所有权面归执行器）。

## D-19 跨方言类型兼容 `compatible(src, target)`（WS6 部分，2026-11-30）

- `dendro-ir::compat`：`Exact | Lossy(原因) | No(原因)`；`dendro_sql` re-export。
- DESIGN §5 有损案例显式：timestamptz→MySQL/SQLite、jsonb→MySQL、numeric→SQLite、
  bytea→SQLite(64KB)、enum→SQLite/命名 enum→MySQL、uuid/interval、128bit→No、
  array→MySQL/SQLite No、未知目标/Other→No（fail-closed）。
- 测试：dendro-ir 3 条 + dendro-sql meta_provider 1 条。
- 待：把 `compatible` 接进 `emit_target_sql` 的列类型诊断（当前仅类型层可调用）。

## D-20 网关构建块入口 `pipeline::{prepare, prepare_with_meta}`（2026-11-30）

- 一个入口串起 C2=B + C4 + S4：
  `sql → (SQLite lowering + meta 改写) → 中立方言 IR → [Gateway] legalize+emit 目标 SQL / [Frontend] 输出 IR`。
- `Mode::{Gateway{target}, Frontend}`；`Prepared{module, root, sql, report}`。
- 当前源方言仅 **SQLite**；PG/MySQL 待上游 P1/P2，显式 `0A000`（不回落 sqlparser）。
- `MigrationPolicy` 默认 `on_incompatible=Error`（有损/不兼容显式报错，不静默）。
- 测试 `tests/pipeline.rs` 3 条：frontend 仅 IR（DISTINCT 已消）、gateway 出 `sqlite-3.50`
  SQL 且无 DISTINCT、PG/DML 显式拒绝。

## D-26 pipeline 同方言直接还原（MLIR 语义）

- `Mode::Gateway{target}` 且目标方言 == 源方言：`direct=true`，**操作单位是 IR**——
  先 lower 到 SSA，再从 IR 发射（不做跨方言 legalize、不施加元数据改写）。
- 跨方言（如 sqlite→pg-16）：`direct=false`，走 `lower(meta) → legalize → emit`。
- `Prepared` 变为 `{module: Option, root: Option, sql, report, direct}`。
- 测试 pipeline 6 条：跨方言 emit（pg-16，DISTINCT 已消）、同方言直接还原（DISTINCT 保留、
  module=None）、Frontend、CASE/CAST、不支持源/DML 显式 0A000。

## D-27 IR 单位 e2e（SQL→IR→SQL→IR）

- `tests/ir_roundtrip.rs`：12 个 SELECT 形状走 `lower → emit(sqlite-3.50) → lower`，
  两次 IR 经 `ssa_to_plan` 解码必须相等（`SELECT/WHERE/ORDER/LIMIT/GROUP/HAVING/DISTINCT/
  JOIN/CASE/CAST/算术/IN`）。
- 明确：AST unparse 仅供解析层调试/方言辅助；**pipeline 与改写以 IR 为操作单位**。

## D-28 语料驱动 IR 单位 e2e（SQL→IR→SQL→IR）

- `tests/corpus/ir_select.txt`：turso SQLite 语料的 SELECT/WITH 子集 **775** 条。
- `tests/ir_roundtrip.rs::ir_select_corpus_roundtrips`：lower → emit(sqlite-3.50) →
  lower → `ssa_to_plan` **必须相等**；不支持形状冻结在 `tests/corpus/ir_select.gaps`
  （**checked=317 / gaps=458**；`UPDATE_IR_GAPS=1` 重生成，gap 集变化即失败）。
- 已知：部分语料仍触发 slt 解析器 panic（进 gap 记录，如 engine.rs:235），后续修。

## D-30 发射：setop 根直接渲染复合链（避免派生表包裹导致重解析失败）

- `unparse::plan_to_sql`：融合链尾为 `Plan::SetOp` 时直接输出
  `left {UNION[ ALL]|EXCEPT|INTERSECT} right` + 外层 ORDER/LIMIT，不再包
  `SELECT * FROM (…)`（该形态此前 IR 重解析失败）。
- 语料 IR e2e：checked 317 → **319**，gaps 458 → **456**；union 形状加入 12 形状集。

## D-32 发射：根 CTE 链扁平化为单个 WITH 列表；IR 语料 checked=340

- `plan_to_sql`：根/链尾为 `Plan::Cte` 时按声明序扁平化 `WITH a AS (...), b AS (...) body`
  （此前嵌套 `WITH` 非法/重解析失败）。
- caps `std.cte=native` + CTE lowering 接入后：IR 语料 checked **319 → 340**（gaps 456 → 435）。
- 12 形状集加入 CTE（from-table 形态；常量 `SELECT 1` 仍受 `Plan::Values` 发射限制）。

## D-33 发射：无 FROM 常量查询（Values 之上的 Project）

- `plan_to_sql`：`from` 为 `Plan::Values` 且有投影时省略 `FROM`（输出 `SELECT 1`），
  不再报 “Values 无 FROM 常量输入”；**裸 Values（无投影）仍显式 Unsupported**。
- IR 语料 checked **340 → 410**（gaps 435 → 365）；12 形状集加 `SELECT 1` / `SELECT 1+2` /
  `SELECT 1 UNION SELECT 2`。

## D-34 关系算子 IR / trivia 迁移与统一 emit（2026-12-17）

- 升级 pin：dendro-ir `e4bd121`（55 std ops，含 `std.comment`/`std.neg`/
  `std.pos`；verifier/caps 更新），dendro-parse `e6047eb`（trivia 侧车 +
  关系算子 lowering + keyword helper）。
- `src/ssa_bridge.rs` / `src/ssa_passes.rs` 迁移到 `std.field`/`std.arith`/
  `std.compare`/`std.logic`/`std.concat`/`std.not`/`std.neg`/`std.pos`/
  `std.bool_literal`/region `std.cte`/`std.setop.kind`/`std.cast.target_type`；
  解码兼容旧 op 供历史 IR 使用。
- 新增 `src/emit_ir.rs`：纯 IR→SQL 方言发射器（PG/MySQL/SQLite），支持
  `std.comment`/`mysql.optimizer_hint`、CTE、setop、JOIN、聚合、函数一元/
  比较/逻辑、MySQL upsert、`CONVERT ... USING`；关键字感知标识符引号。
- `pipeline.rs`：PG/MySQL/SLT 源统一进入 lowering；同方言 Gateway 走
  `emit_ir_sql`（保留 trivia，`direct=true`），跨方言保留 legalize 路径。
- 测试：gate 全量套件（含 `ir_e2e_reconstruct.rs`、`pipeline.rs` same-dialect
  comments/hints）零失败；dendro-parse/slt 侧对应测试全绿。

## D-35 语料 e2e 分类门禁（2026-12-17）

- `examples/e2e_corpora.rs` + `scripts/e2e_corpora.sh` 对 9 个语料跑
  `prepare(Gateway same-dialect) → emit_ir → prepare(Frontend)`，忽略 span
  逐项比较 IR；报告 `reports/e2e/*.json` 含
  `total/supported/emitted/explicit_unsupported/parse_error/silent_loss`。
- 结果全部 `silent_loss=0`（PG 1785/2516、MySQL 667/4557、SQLite 2234/2397、
  SLT oracle 274、SLT DuckDB smoke 156、SLT SQLite superset smoke 45）；
  具体计数见 `docs/E2E-RECONSTRUCT.md` §3。
- `tests/e2e_reports.rs` 在测试中强制分类守恒与 `silent_loss==0`。
- 遗留显式 Unsupported/解析边界列于 `docs/E2E-RECONSTRUCT.md` §5；本阶段
  只承诺支持子集的可重构与 trivia 保留，不承诺全部 SQL 语义执行或字节原样。

## D-36 SLT(Duck) 同口径纳入

- SLT(Duck) 语料通过 SQLite 方言 lowering/emit 走同一 e2e 门禁；
  DuckDB 专有语法（PIVOT/QUALIFY/STRUCT/MAP 等）在 SQLite lowering 中显式
  `Unsupported`，若超出 SQLite parser 则为 parse_error，均不静默丢失。
- dendro-peg 的 DuckDB/SQLite superset 语法基线独立保持零回归（见其
  `reports/e2e_slt_duck.json` 与 `docs/SLT-DUCK-E2E.md`）；本仓不依赖
  dendro-peg 运行期路径，避免把识别器与 IR producer 耦合。

## D-37 SLT(Duck) parse-tree bridge / DuckDB dialect ops（2026-12-17）

- dendro-ir `@684b653`：`ops/duckdb.td` 14 个 `duckdb.*` op；`Dialect::Duckdb`
  通道；verifier 校验 tree/trivia/option 属性与 option 类型保持；
  `capabilities/duckdb-2.0.1.toml` 全 native；`regen-ops` 增加方言属性生成。
- dendro-peg `@27dbd1b`：runtime/generated parser 暴露 `parse_sql_tree(_sqlite)`
  与 `ParseTree { normalized_sql, tokens, nodes, root }`；既有 accept/reject
  行为与生成器字节门禁不变。
- dendro-parse `@e3d9463`：`dialect::duckdb`（profile parse + trivia 扫描 +
  keyword helper）与 `lowering::duckdb`（SQLite 语义优先，DuckDB parse tree →
  `duckdb.rule/token/option` IR，注释 → `duckdb.trivia` anchored before_token）。
- dendro-gate：pin 同步；`SqlDialect::DuckDb` + pipeline；`emit_ir.rs` 新增
  duckdb tree walker（token 序 + trivia anchor，注释/换行正确）；修复 setop
  operand 重复 emit WITH 的既有 emitter 缺陷；`scripts/e2e_corpora.sh` 的
  SLT(Duck) 三条报告改用 duckdb 方言。
- 结果：`slt_duck_duckdb_smoke` 156/156、`slt_duck_sqlite_superset_smoke`
  45/45、`slt_oracle` 227/274（47 parse_error：截断快照/非 vendor 语法）；
  9 份 e2e 报告 silent_loss=0。
- 目标 oracle：`scripts/oracle_semantics.py` + `tests/oracle/*.json` 在真实
  目标 CLI 对比原 SQL 与 emitted SQL：DuckDB v2.0.1 **16/16**、SQLite 3.50.4
  **5/5**，报告 `reports/oracle/*_semantics.json`；`tests/oracle_reports.rs`
  锁零失败。

## D-38 gate 边界收口与全量 e2e 还原迁回 parse（2026-12-17）

- `dendro-gate` 仅处理 wire 方言 PG/MySQL：移除 `SqlDialect::{Sqlite,DuckDb}`、
  `DuckDbProfile`/`SqliteProfile`、pipeline 直连方言分支、`src/emit_ir.rs`、
  `src/sqlite_frontend.rs`、gate 侧 e2e/oracle 脚本/测试/报告；同方言 Gateway
  调用 `dendro_parse::emit_ir::emit_sql`。既有 gate 全量测试（wire/frontend）
  零失败；G0 分类语料移除唯一 sqlite `PRAGMA` 行并同步 golden。
- `dendro-peg` tree API 统一为 `parse_sql_tree(sql, DialectProfile)` /
  `parse_sql_tree_bytes(sql, DialectProfile)`（删除每 profile 独立函数）。
- `dendro-parse` 负责全部解析/lowering/emit/e2e：新增 `E2eStrategy` enum、
  `std.encoding_style` chunk 化 byte2byte、`std.syntax_node`/`syntax_token`
  fallback、`parse_ir` 与全量语料门禁；14,631 行语料 byte2byte 0 silent_loss/
  0 explicit_unsupported。

## D-39 gate wire-only 最终收口（2026-12-17）

- 按 `解析相关的逻辑全部在 parse 中，gate 仅处理 wire 格式`：删除 gate 剩余
  SQL 文本解析/sqlparser 前端（`src/parse.rs`、`dialect.rs` 的 sqlparser
  profile、`access/agg/catalog/canonical/emit/host/meta/optimize/pipeline/
  plan/policy/privs/scan/ssa_bridge/ssa_passes/stmtir/text_util/unparse/validate`
  及根 tests/goldens/corpus）；`Cargo.toml` 删除 sqlparser/dendro-ir/
  dendro-parse/serde 依赖，仅保留 `thiserror`。
- 保留 wire core：`src/wire.rs`、`src/error.rs`、最小 `SqlDialect::{Pg,MySql}`
  与 `crates/dendro-pgwire`/`dendro-mywire`。旧前端逻辑可从 git 历史恢复；
  当前解析/lowering/emit/e2e 已由 dendro-parse + dendro-ir 承担。
- 验证：`cargo test --workspace --offline` 24 套件 163 通过 / 0 失败。
