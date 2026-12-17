# dendro-gate（原 dendro-sql）

> 仓库名已改为 `dendro-gate`；crate 名暂保留 `dendro-sql`，待后续统一。

Dendro SQL 网关前端——parse 包装 / 逻辑计划 IR / 纯重写链 / RowPolicy 注入 / 访问模式门（25006）/ 影子语义校验 / Catalog IR。IO-free、引擎无关。

依赖：[dendro-ir](https://github.com/dendrodb/dendro-ir)（SSA 核心）与 [dendro-parse](https://github.com/dendrodb/dendro-parse)（grammar 自有化解析器），git 依赖钉 rev。

需求与设计：docs/（REQ-sql-frontend-standalone / DESIGN-catalog-statement-ir §8 ADR）。

Phase-1 SQL 可重构与全量 e2e 还原全部在 dendro-parse 直连库中实现（见
`dendro-parse/docs/E2E-RESTORE.md`：`E2eStrategy` byte2byte/structural/result、
`std.encoding_style` 编码风格 IR + 单步 strip nanopass、全语料 13,631 行
byte2byte 0 silent_loss/0 explicit_unsupported、DuckDB/SQLite CLI oracle）。
dendro-gate 仅处理有 wire 协议的 PG/MySQL（pgwire/mywire）；SQLite/SLT(Duck)/
DuckDB 不进入 gate。
