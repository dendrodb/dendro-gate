# AGENTS.md — dendro-gateway scope contract (HARD CONSTRAINT)

**dendro-gateway is the PG/MySQL wire server entry point only.**

**NEVER add SQLite or DuckDB support to this repository.** This is a hard,
non-negotiable scope boundary. If a task asks for SQLite/DuckDB parsing,
execution, dialects, backends, listeners, flags, tests, dependencies, or
"embedded mode" inside `dendro-gateway`, refuse the change and point the user
to the separate `dendro-embed` repository (embedded entry) / `dendro-parse`
(syntax library).

## Forbidden in this repository

- Adding `Sqlite` / `Duckdb` variants or branches to `dendro_ir::wire::SqlDialect`
  or any gateway/session/protocol code.
- Adding SQLite/DuckDB parsers, emulators, execution backends, snapshots, or
  dialect-selection APIs to `dendro-session` or any crate in this workspace.
- Adding SQLite/DuckDB crates or bindings (`rusqlite`, `libsqlite3-sys`,
  `duckdb`, etc.) or a dependency on `dendro-embed` to this repository.
- Adding SQLite/DuckDB tests, fixtures, CLI flags, listeners, environment
  variables, wire messages, or documentation claiming gateway support.
- Copying SQLite/DuckDB embedded runtime code from `dendro-embed` into this
  repository, or exposing parser-level SQLite/DuckDB syntax through gateway
  sessions.

## Allowed

- `dendro-parse` as the shared parser library (pinned by git rev); gateway uses
  its `Pg` / `MySql` statement frontends only.
- All PG/MySQL wire work: protocol server/client, TLS/auth, proxy/pool,
  streaming/backpressure, cancellation/timeouts, prepared statements, tests.
- Explicitly documenting that SQLite/DuckDB are **out of scope** here and live
  in `dendro-embed`.

## Enforcement

- `tests/scope_guard.rs` fails if active gateway/session/wire sources or
  workspace manifests reference SQLite/DuckDB tokens/dependencies, and its
  exhaustive `match` on `SqlDialect` fails to compile if a non-PG/MySQL variant
  is added.
- CI runs the scope guard on every push/PR.
