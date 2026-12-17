# E2E 还原与 dendro-gateway 边界

Phase-1 SQL e2e 还原（byte2byte/structural/result 策略、`std.encoding_style`
编码风格 IR、fallback 语法树、全量语料报告、目标方言 oracle）已全部迁到
**dendro-parse 直连库**：

- 规范与结果：`dendro-parse/docs/E2E-RESTORE.md`
- 全量报告：`dendro-parse/reports/e2e/*.json`（9 语料 14,631 行，byte2byte
  parser-accepted 行 `explicit_unsupported=0` / `silent_loss=0`）
- oracle：`dendro-parse/reports/oracle/{duckdb,sqlite}_semantics.json`
- Allium：`dendro-ir/spec/e2e-restore.allium`、
  `dendro-parse/spec/parse-e2e.allium`

**gate 边界**：本仓仅处理有 wire 协议的方言（PostgreSQL / MySQL，pgwire/
mywire）；SQLite / SLT(Duck) / DuckDB 没有 wire 格式，不在 gate 中解析、
lowering、发射或做 e2e 门禁。gate 的 `SqlDialect` 只包含 `Pg | MySql`，
同方言 Gateway 使用 `dendro_parse::emit_ir::emit_sql` 做 IR→SQL 还原。
