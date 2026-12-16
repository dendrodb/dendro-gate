# Phase-1 SQL e2e 可重构门禁（PG | MySQL | SQLite | SLT(Duck)）

本文件记录 SQL→IR→SQL→IR 第一阶段门禁的口径、实现、验证结果与遗留边界。
目标不是字节级回放原文，而是验证 **IR 编码了全部必要信息**：从 IR 重新
生成的 SQL 在同方言重解析并重降后，除源 span 外 IR 逐项相等。

## 1. 不变量

1. **结构重构**：`parse(sql, dialect, profile) → lower → emit_ir → parse → lower`
   得到 `IR₂`，忽略 span 后必须 `IR₂ == IR₁`（所有 ops/attrs/types/operands/
   regions/dialect 节点/trivia 节点逐项比较）。
2. **trivia 结构化**：注释/提示由 `std.comment` / `mysql.optimizer_hint` /
   `duckdb.trivia` 承载；不得静默丢弃。
3. **禁止原始 SQL 回放**：IR 不保存整串输入 SQL；emitter 只依据 IR 的
   op/attr/dialect 规则生成 SQL。注释/提示的原始词素、literal 载荷可作为
   结构化 trivia/attr payload。
4. **失败关闭**：解析器接受但 lowering/emitter 不能无损处理的构造必须返回
   显式 `Unsupported`/0A000（带 span/消息）；不得静默降级或丢选项。
5. **词法规范化**：关键字大小写、空白、数字/字符串/标识符写法可规范化；
   规范化后的 SQL 必须仍满足不变量 1。

## 2. 实现位置

- **parse 侧**（dendro-parse）：
  - PG/MySQL/SQLite：trivia 侧车 + 语义 lowering 到 `std.*`/方言 op；
  - SLT(Duck)/DuckDB：`dialect::duckdb` + `lowering::duckdb`。SQLite 兼容 SQL
    优先走语义 SQLite lowering（保持 `std.*`）；其余 SQL 用 **dendro-peg 生成
    PEG parser 的 parse-tree API**（`dendro-peg@27dbd1b`）：
    * 每条 grammar rule → `duckdb.rule`（`rule` 属性为 grammar 规则名）；
    * 每个 token → `duckdb.token`（`kind`+`text` token 词素）；
    * 识别到的 DuckDB 扩展 → 类型保持的 `duckdb.option` feature 标记
      （`qualify`/`pivot`/`unpivot`/`star_exclude`/`group_by_all`/`from_first`/
      `limit_percent`/`fetch`/`try_cast`/`interval`/`struct_literal`/`map_literal`/
      `list_literal`/`lambda`/`asof_join`/`positional_join`/`sample`/`at_clause`/
      `table_function`/`values`/`named_argument`/`parameter` 等）；
    * 注释/提示 → `duckdb.trivia`（`kind`/`text`/`before_token` 锚定 token 序号，
      嵌套 block comment 合一，`/*+ ... */` 为 `hint_block`）；
    * SQLite 专有但 DuckDB profile 不接受的语法回退到 sqlite profile 的 parse
      tree bridge；仍无法解析时显式 `DuckDB parse error`/`SQLite parse error`。
- **IR 侧**（dendro-ir `@684b653`）：`ops/duckdb.td` 注册 14 个 `duckdb.*` op
  （结构化树 `rule`/`token`/`trivia` + 语义扩展 `qualify`/`pivot`/`unpivot`/
  `star`/`option`/`try_cast`/`interval`/`list_literal`/`struct_literal`/
  `map_literal`/`lambda`）；`Dialect::Duckdb` 通道；verifier 校验属性与
  `duckdb.option` 类型保持；`capabilities/duckdb-2.0.1.toml` 全覆盖 native；
  `regen-ops` 生成器支持方言属性声明。
- **gate 侧**：`src/ssa_bridge.rs` / `src/ssa_passes.rs` 关系算子迁移；
  `src/emit_ir.rs` 纯 IR→SQL（stdlib + duckdb tree walker，按 token 顺序与
  `duckdb.trivia` anchor 重建 SQL）；`src/pipeline.rs` 支持 PG/MySQL/SQLite/
  DuckDB 源，同方言 Gateway 走 `emit_ir_sql`（`direct=true`）；`examples/
  e2e_corpora.rs` + `scripts/e2e_corpora.sh` 语料分类门禁。

## 3. 语料报告（`reports/e2e/*.json`）

每行恰落入一类：`supported`、`explicit_unsupported`、`parse_error`、
`silent_loss`（必须为 0）；`emitted` 记录成功从 IR 发射 SQL 的行数。

| 报告 | dialect | total | supported | emitted | explicit_unsupported | parse_error | silent_loss |
|---|---|---:|---:|---:|---:|---:|---:|
| pg_oracle | pg | 1785 | 172 | 172 | 1584 | 29 | 0 |
| pg_regress_sample | pg | 2516 | 360 | 360 | 2101 | 55 | 0 |
| my_oracle | mysql | 667 | 161 | 161 | 471 | 35 | 0 |
| my_regress_sample | mysql | 4557 | 327 | 327 | 4193 | 37 | 0 |
| sqlite_oracle | sqlite | 2234 | 436 | 436 | 1794 | 4 | 0 |
| sqlite_regress_sample | sqlite | 2397 | 453 | 453 | 1941 | 3 | 0 |
| slt_oracle | duckdb | 274 | 227 | 227 | 0 | 47 | 0 |
| slt_duck_duckdb_smoke | duckdb | 156 | 156 | 156 | 0 | 0 | 0 |
| slt_duck_sqlite_superset_smoke | duckdb | 45 | 45 | 45 | 0 | 0 | 0 |

> `tests/e2e_reports.rs` 在 cargo test 中校验每份报告字段齐全、行分类守恒、
> `silent_loss == 0` 且 SLT(Duck) 报告使用 `duckdb` 方言。

## 4. 目标方言 oracle 语义验证

`scripts/oracle_semantics.py` 将 `tests/oracle/<dialect>_semantics.json` 中每条
查询经 Gate 的 IR→SQL 发射后，在真实目标 CLI 中分别执行「setup + 原始 SQL」
与「setup + emitted SQL」，比较 stdout 与退出码：

| oracle | 二进制 | 结果报告 |
|---|---|---|
| DuckDB v2.0.1 | `~/.cache/duckdb-2.0.1/duckdb` | `reports/oracle/duckdb_semantics.json` **16/16 passed** |
| SQLite 3.50.4 | `~/.cache/sqlite-tools-3500400/sqlite3` | `reports/oracle/sqlite_semantics.json` **5/5 passed** |

DuckDB 语料覆盖 filter/order/limit、QUALIFY window、GROUP BY ALL、EXCLUDE/
REPLACE star、FROM-first、PIVOT/UNPIVOT、struct/map/list/lambda、TRY_CAST/
INTERVAL、JOIN USING、UNION ALL、递归 CTE、UPDATE RETURNING、注释/hint、FETCH
等；SQLite 语料覆盖 select/aggregate/CTE/UNION/CASE/CAST/注释。
`tests/oracle_reports.rs` 在 cargo test 中校验报告全通过。

## 5. 测试与回归入口

```sh
# 8G 内存上限纪律
bash -c 'ulimit -v 8388608; CARGO_BUILD_JOBS=1 cargo test --offline --no-fail-fast'
bash -c 'ulimit -v 8388608; CARGO_BUILD_JOBS=1 ./scripts/e2e_corpora.sh'
bash -c 'ulimit -v 8388608; CARGO_BUILD_JOBS=1 python3 -I scripts/oracle_semantics.py --dialect duckdb'
bash -c 'ulimit -v 8388608; CARGO_BUILD_JOBS=1 python3 -I scripts/oracle_semantics.py --dialect sqlite'
```

- `tests/ir_e2e_reconstruct.rs`：PG/MySQL/SQLite 支持形状、MySQL upsert、
  根/内部注释、hint、CONVERT USING、词法变体、Unsupported 带 span 负例。
- `tests/duckdb_e2e.rs`：DuckDB 扩展/DDL/DML/utility 重构、注释/hint/选项、
  SQLite-compatible 走 `std.*`、非法语法失败关闭、跨方言目标显式拒绝。
- `tests/pipeline.rs`：same-dialect Gateway 保留注释/hint。
- `tests/e2e_reports.rs` / `tests/oracle_reports.rs`：报告守恒/零静默丢失/
  oracle 全通过。

## 6. 遗留显式边界

当前 `silent_loss == 0`；所有未支持/未接受构造都显式分类：

- **PG/MySQL/SQLite 语料**：lowering 支持子集仍为核心 SELECT 及其已登记
  扩展（SQLite 含 GROUP/HAVING/聚合/CASE/CAST/集合运算/CTE；MySQL 含
  ON DUPLICATE KEY UPDATE）；DDL、一般 DML、子查询/窗口等返回带 span 的
  `Unsupported`/0A000 或 parse_error。PG/MySQL 没有实时数据库服务器执行 oracle
  （以现有 parser oracle/regress 对齐基线 + 结构 IR 等价为准）。
- **SLT(Duck) `slt_oracle` 的 47 条 parse_error**：
  * 约 11 条是 committed `slt_oracle.json` 快照本身超过约 80 字符被截断的
    `INSERT/CREATE`（原有快照事实，非新桥接遗漏）；
  * `CREATE/USE/MERGE/DROP BRANCH`、`DECLARE/CLOSE CURSOR`、`GRANT/REVOKE`、
    `FOR SYSTEM_TIME AS OF`、`WITH MATERIALIZED` 等不在 vendored DuckDB
    v2.0.1 PEG 语法/SQLite profile 内的 dendro 方言/管理语法，显式 parse_error。
- **DuckDB 专有语法**：vendored DuckDB v2.0.1 语法接受的 156/156 smoke 与
  45/45 SQLite-superset smoke 均可经 parse-tree bridge 重构；vendored 语法之外
  的 DuckDB 新版本语法保持显式 parse_error，绝不静默降级。
- **输出格式**：不承诺字节级原样（空白、大小写、格式、部分引号形态可规范化），
  只承诺由 IR 重构及 trivia/结构化树保留。

新增支持必须先在 `dendro-ir` 注册 op/attr 并 regen，再在 dendro-parse lowering
与 `emit_ir.rs` 同时落地，并保持语料报告 `silent_loss == 0` 与 oracle reports
全通过。
