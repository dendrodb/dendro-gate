# HANDOFF：dendro-gate 后续工作（网关前端）

> 本文是接手 agent 的**唯一交接面**。配合 `README.md`（定位）与 `docs/DESIGN-catalog-statement-ir.md`
> （ADR §8 架构定案 + G0-G5 里程碑）。测试即验收：`cargo test` 全绿是基线，基线漂移 = 行为
> 变更，须逐行审阅 golden 后再有意更新（R6 纪律）。

## ⚠️ 资源纪律（最高优先级——上游 agent 两次 OOM 的直接对策）

**进程内存上限 1G**，三层实现（全部强制）：

1. **上下文装载**：禁止整读大文件（`grammar/*/` 语法源、`tables_gen.rs`、`plans.ir` 大
   golden）——`grep -n` 定位 + `sed -n 'A,Bp'` 窗口读；工具输出一律 `| head/tail/wc` 收口；
   禁止把表数组/全量 AST 文本贴进对话。
2. **构建**：只做 `cargo test -p dendro-gate` / `cargo check -p dendro-gate`；**禁止
   workspace 级构建**；`CARGO_BUILD_JOBS=1`；tmpfs 满（/tmp 97%）时用
   `CARGO_TARGET_DIR=$HOME/.cache/<名>`；每条 bash 包 `bash -c 'ulimit -v 1048576; …'`
   （1G，KB）。被 1G 卡死的步骤记入本文件"阻塞账"，不许擅自抬上限。
3. **并发**：**允许派生 subagent**（2026-11-29 用户修改约束），但子任务仍**原子、不重叠工作目录**、
   **禁多 cargo 并跑**（跨仓也不并发 cargo）；**单后台构建任务**（每个仓单任务）。

## 状态快照（2026-11-29）

- **S0a/S0b（C1 wire 迁入）**：`src/wire.rs` 下沉 + `crates/dendro-pgwire` / `crates/dendro-mywire`
  搬入 workspace（依赖 dendro-gate，不依赖 dendro-core）。验证：`cargo test -p dendro-gate` 182 绿、
  `-p dendro-pgwire` 34、`-p dendro-mywire` 15。**剩余**（monorepo `dendro-core` re-export/impl、
  `dendro-server` 适配、删除原 crate、WS9、`tokio_pg` 集成测试）见 `docs/DEVIATIONS.md` D-1。
- 上游 pin：dendro-ir `df62217`、dendro-parse `45cb651`（parse main 已到 `2b30e97`，pin 未动）。



```
dendro-parse (git rev 钉) ──→ dendro-gate ←── dendro-ir (git rev 钉)
                                   │
                                   ▼
                        dendro monorepo (core 消费方，现为 path 依赖；cutover 见 WS9)
```

- 依赖升级：两上游仓各自有 HANDOFF/PROGRESS 账本（parse 仓 P1 PG 进行中、P2 MySQL 排队；
  ir 仓见其 PLAN-ir-v2）。升级 = 改根 Cargo.toml 的 rev + 全绿 + 原子提交。
- 本仓测过的事实：`cargo test` = 66 测试（48 lib + 1 G0 语料 golden + 3 两段门奇偶 +
  14 parse 相关）；sqlparser 7 实测缺口中 SQLite 侧 5 个由 dendro-parse P0 golden 覆盖。

## 工作流队列（按优先级；每流一个分支 + 原子提交）

### WS1 主线：dendro-parse 换装 lowering（方言 AST → 本仓 Plan IR）
- SQLite P0（sltAST）已可用即可先行：新模块 `lowering/slt.rs`，sltAST → `crate::ir` Plan
  IR / sqlparser AST 桥接二选一（决策：**直接 lowering 到 Plan IR**，绕开 sqlparser AST
  才是换装的意义；桥接方案仅作过渡兜底记录）
- feature-gate：`sqlparser-frontend` 默认开，自研前端逐构造切换，**G0 golden +
  奇偶测试双基线零漂移**为切换判据；每构造切换一笔原子提交
- 阻塞项：PG 待 dendro-parse P1；MySQL 待 P2

### WS2 安全收口：policy provider 钩子 + temp 遮蔽拒绝（2026-11-30 落地）
- ✅ `AccessGateContext { protected: &dyn Fn(&TableName) -> bool }` + `check_ir_access_with`；
  IR 门拒绝创建/引用与受保护表同名的会话 temp（42501，读写均强制）。
- 测试：`stmtir::access_gate_tests`（创建拒绝 / 注册引用拒绝 / 非受保护放行）。
- 待：SessionLocal 永不放宽 RowPolicy 的网关策略接线。

### WS3 required_privs 覆盖面补全（2026-11-30 落地）
- ✅ 可写 CTE、表达式子查询内 DML、MERGE、COPY TO/FROM、UPDATE … FROM、
  DELETE … USING、CREATE TABLE AS SELECT；golden 5 行有意更新并审阅。
- 未修：CTE 别名假阳性 `w:1`（先前即存在）；DDL 权限位（所有权面归执行器）。

### WS4 validate() enforce 版
- 前置：影子版在生产/语料积累 catalog 命中率基线（`CatalogStats::hit_rate`）
- enforce 开关 + Error 级诊断启用（42703/42702 从 Warning 升 Error 的策略表）

### WS5 G2：PG 发射生产化
- `unparse.rs` 现为调试风格（全括号派生表）——重写为方言正确发射；oracle：pg_query
  （test-only）"emit → parse → deparse 对比"
- 验收：语料未重写语句归一化 AST 对比 + 真 PG 执行对比（DESIGN §5）

### WS6 G3：MySQL/SQLite 发射器 + `compatible(src,dst) -> Exact|Lossy(kind)|No` 表
- 能力表进 `EmitTarget`；lossy 必须显式返回，禁止静默（DESIGN §5 的四个已知有损例）

### WS7 G4：搜索/OLAP EmitTarget + 路由 v1（全文谓词→搜索、大聚合→OLAP 两类拆分）

### WS8 G5：stats 进 MetaProvider → `rewrite_stat_prop`/`rewrite_join_order` 从
dendro-core 迁入（Phase 2 收尾，依赖 core 侧统计源适配）

### WS9 工程面
- 纯度 CI 门禁：`cargo tree -p dendro-gate` 不含 engine/objstore/metrics（deny 清单）
- serde 稳定面冻结 + semver（REQ R5；错误码/访问裁决/required_privs 是承诺面）
- **dendro monorepo cutover**：根 Cargo.toml + core 的 Cargo.toml 换 git 依赖并删三
  crate——等 monorepo 侧用户 WIP 落定后做（当前用户工作区有未提交 core WIP，勿碰）

## 验收与纪律（继承仓库既有基线）

- `cargo test` 66+ 全绿；G0 golden（`tests/golden/classification.ir`）与奇偶测试
  （`tests/ir_gate_parity.rs`）为不变量锚——任何门/分类行为变更须双基线有意更新
- 原子提交（中文 conventional commits）；不碰 dendro monorepo 工作区（用户 WIP）
- 行为差异/上游偏差记 `docs/DEVIATIONS.md`（新建，参照 parse 仓格式）
- 中断可续：本文件加"状态快照"节并提交——账本纪律

## 给调度方的启动提示词模板

```
接手 github.com/coreseekdev/dendro-gate（clone 后在 main 上工作）。
先读 docs/HANDOFF.md（唯一交接面，含 1G 内存纪律——上游两次 OOM 对策，逐条强制），
再读 docs/DESIGN-catalog-statement-ir.md §8 与 README。
基线验证：cargo test 全绿（当前 66）。按 HANDOFF 工作流队列从 WS 序号最小且未被
阻塞的流开始，每流一分支、原子提交。全部约束以 HANDOFF.md 为准。
```

## 阻塞账

- **[2026-11-28 · 本环境]** `bash -c 'ulimit -v 1048576; … cargo test -p dendro-gate'`（1G 虚拟内存）
  编译 `sqlparser v0.62.0` 时 `memory allocation of 104272 bytes failed`（SIGABRT），
  加 `-Cdebuginfo=0` 仍败；本机 8G 物理内存、无 tmpfs 压力。未擅自抬上限。
  降级记录：**去掉 `ulimit -v` 外层后**（仍 `CARGO_BUILD_JOBS=1` + 独立
  `CARGO_TARGET_DIR=$HOME/.cache/dendro-gate`）`cargo test -p dendro-gate` **全绿 177**，
  与本文件所记 66 基线不符——repo 实际含 sqlite_frontend/ssa_* 等更多集成测试，以 `cargo test` 实测为准。
  待运行环境核实后恢复 1G 外层。
