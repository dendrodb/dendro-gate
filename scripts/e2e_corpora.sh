#!/usr/bin/env bash
# Stage-1 SQL e2e corpus gate: SQL -> IR1 -> SQL' -> IR2 for all active corpora.
# Generates reports/e2e/*.json and fails on any silent information loss.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-reports/e2e}"
mkdir -p "$OUT"
cargo build --offline --example e2e_corpora --quiet
run() {
  local dialect="$1" corpus="$2" name="$3"
  echo "== $dialect $name"
  ./target/debug/examples/e2e_corpora "$dialect" "$corpus" "$OUT/${name}.json"
}
run pg ../dendro-parse/tests/corpus/pg_oracle.json pg_oracle
run pg ../dendro-parse/tests/corpus/pg_regress_sample.json pg_regress_sample
run mysql ../dendro-parse/tests/corpus/my_oracle.json my_oracle
run mysql ../dendro-parse/tests/corpus/my_regress_sample.json my_regress_sample
run sqlite ../dendro-parse/tests/corpus/sqlite_oracle.json sqlite_oracle
run sqlite ../dendro-parse/tests/corpus/sqlite_regress_sample.json sqlite_regress_sample
# SLT(Duck): DuckDB profile bridge (SQLite-compatible SQL uses semantic
# lowering/std.*; DuckDB syntax goes through the generated PEG parse tree ->
# duckdb.* dialect IR; SQLite-specific lines fall back to sqlite profile tree).
run duckdb ../dendro-parse/tests/corpus/slt_oracle.json slt_oracle
run duckdb ../dendro-peg/tests/duckdb_feature_smoke.txt slt_duck_duckdb_smoke
run duckdb ../dendro-peg/tests/sqlite_superset_smoke.txt slt_duck_sqlite_superset_smoke
