# Agent.md — dendro-gateway

See [AGENTS.md](AGENTS.md).

**Hard rule:** `dendro-gateway` is PG/MySQL wire-only. Never add SQLite or
DuckDB parsing, execution, dialects, backends, dependencies, flags, or tests to
this repository. Embedded SQLite/DuckDB backends belong to `dendro-embed`.
