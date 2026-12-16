# Phase-1 SQL e2e 可重构门禁（PG | MySQL | SLT(Duck)）

本文件记录 SQL→IR→SQL→IR 第一阶段门禁的口径、实现、验证结果与遗留边界。
目标不是字节级回放原文，而是验证 **IR 编码了全部必要信息**：从 IR 重新
生成的 SQL 在同方言重解析并重降后，除源 span 外 IR 逐项相等。

## 1. 不变量

1. **结构重构**：`parse(sql, dialect) → lower → emit_ir → parse → lower` 得到
   `IR₂`，忽略 span 后必须 `IR₂ == IR₁`（所有 ops/attrs/types/operands/regions/
   dialect 节点/trivia 节点逐项比较）。
2. **trivia 结构化**：注释与 MySQL `/*+ ... */` 提示由 `std.comment` /
   `mysql.optimizer_hint` 节点承载（parse 捕获，lowering 锚定包装，emitter 渲染），
   不得静默丢弃。
3. **禁止原始 SQL 回放**：IR 不保存整串输入 SQL；emitter 只依据 IR 的
   op/attr/dialect 规则生成 SQL。注释/提示的原始词素作为 trivia 载荷允许保存。
4. **失败关闭**：解析器接受但 lowering/emitter 不能无损处理的构造必须返回
   显式 `Unsupported`/0A000（带 span/消息）；不得静默降级或丢选项。
5. **词法规范化**：关键字大小写、空白、数字/字符串/标识符的词法写法可规范化；
   规范化后的 SQL 必须仍满足不变量 1。

## 2. 实现位置

- **parse 侧**（dendro-parse）：`parse_with_trivia` 捕获注释；`lowering/trivia.rs`
  以确定性锚点把注释包装为类型保持的 `std.comment`（MySQL hint 为
  `mysql.optimizer_hint`）；三方 lowering 迁移到关系算子 IR。
- **IR 侧**（dendro-ir）：`std.comment`/`std.neg`/`std.pos` 注册、verifier 类型
  保持与属性校验、三目标 capability native。
- **gate 侧**（本仓）：
  - `src/ssa_bridge.rs` / `src/ssa_passes.rs`：Plan/SSA 桥与 pass 迁移到关系算子；
  - `src/emit_ir.rs`：纯从 IR 生成 PG/MySQL/SQLite SQL，支持注释/提示/CTE/
    集合运算/JOIN/聚合/函数/一元比较逻辑/MySQL upsert/`CONVERT ... USING`，
    关键字感知标识符引号；
  - `src/pipeline.rs`：PG/MySQL/SLT 源均可进入统一 lowering；同方言 Gateway
    走 `emit_ir_sql`（`direct=true`），保留 trivia；跨方言仍走 legalize 路径；
  - `examples/e2e_corpora.rs` + `scripts/e2e_corpora.sh`：语料分类门禁。

## 3. 语料报告（`reports/e2e/*.json`）

由 `scripts/e2e_corpora.sh` 生成；每行恰落入一类：
`supported`（重解析后 IR 相等）、`explicit_unsupported`、`parse_error`、
`silent_loss`（必须为 0）。`emitted` 记录成功从 IR 发射 SQL 的行数。

| 报告 | dialect | total | supported | emitted | explicit_unsupported | parse_error | silent_loss |
|---|---|---:|---:|---:|---:|---:|---:|
| pg_oracle | pg | 1785 | 172 | 172 | 1584 | 29 | 0 |
| pg_regress_sample | pg | 2516 | 360 | 360 | 2101 | 55 | 0 |
| my_oracle | mysql | 667 | 161 | 161 | 471 | 35 | 0 |
| my_regress_sample | mysql | 4557 | 327 | 327 | 4193 | 37 | 0 |
| sqlite_oracle | sqlite | 2234 | 436 | 436 | 1794 | 4 | 0 |
| sqlite_regress_sample | sqlite | 2397 | 453 | 453 | 1941 | 3 | 0 |
| slt_oracle | sqlite | 274 | 5 | 5 | 216 | 53 | 0 |
| slt_duck_duckdb_smoke | sqlite | 156 | 11 | 11 | 49 | 96 | 0 |
| slt_duck_sqlite_superset_smoke | sqlite | 45 | 3 | 3 | 42 | 0 | 0 |

> `tests/e2e_reports.rs` 在 cargo test 中校验每份报告字段齐全、行分类守恒且
> `silent_loss == 0`。

## 4. 测试与回归入口

```sh
# 8G 内存上限纪律
bash -c 'ulimit -v 8388608; CARGO_BUILD_JOBS=1 cargo test --offline --no-fail-fast'
bash -c 'ulimit -v 8388608; CARGO_BUILD_JOBS=1 ./scripts/e2e_corpora.sh'
```

- `tests/ir_e2e_reconstruct.rs`：三方言支持形状、MySQL upsert、根/内部注释、
  MySQL optimizer hint（断言方言节点存在且不出现 `std.comment`）。
- `tests/pipeline.rs::same_dialect_gateway_preserves_comments_and_hints_from_ir`：
  PG/MySQL/SQLite 同方言 Gateway 的注释与 hint 保留并重降相等。
- `tests/e2e_reports.rs`：语料报告失败关闭不变量。

## 5. 遗留显式 Unsupported 边界

当前 lowering 仅覆盖已登记的核心 SELECT 子集及其明确扩展；其余语料行以
`explicit_unsupported` 或 `parse_error` 分类（`silent_loss == 0`），主要类别：

- **语句级**：DDL（CREATE/ALTER/DROP/PRAGMA/事务/utility）、除 MySQL
  `INSERT ... ON DUPLICATE KEY UPDATE` 外的 DML、非单语句批次；
- **查询级**：CTE/子查询/窗口/集合运算（按方言 lowering 覆盖差异：SQLite 已
  支持 CTE/集合运算/聚合/CASE/CAST；PG/MySQL 目前为核心 SELECT 子集）、
  GROUP/HAVING/ORDER 复杂表达式、JOIN 变体、锁定子句等；
- **表达式/方言扩展**：方言专有类型/字面量/语法（如 DuckDB PIVOT/QUALIFY/
  STRUCT/MAP 等）在 SLT(Duck) 语料中表现为显式 Unsupported 或 parser boundary；
- **输出格式**：不承诺字节级原样（空白、大小写、格式、部分引号形态可规范化），
  只承诺由 IR 重构及 trivia 保留。

新增支持必须先在 `dendro-ir` 注册 op/attr 并 regen，再在 dendro-parse 对应
方言 lowering 与 `emit_ir.rs` 同时落地，并保持语料报告 `silent_loss == 0`。
