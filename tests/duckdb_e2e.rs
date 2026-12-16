//! SLT(Duck) / DuckDB e2e reconstructibility: SQL -> IR1 -> SQL' -> IR2,
//! ignoring source spans.  DuckDB syntax is carried by duckdb.* dialect IR
//! (rule/token tree + feature option markers + trivia) and emitted from that
//! structure, never from a raw-SQL replay attribute.

use dendro_ir::legalize::MigrationPolicy;
use dendro_ir::Module;
use dendro_sql::{prepare, Mode, SqlDialect};

fn without_spans(module: &Module) -> Module {
    let mut copy = module.clone();
    for op in &mut copy.ops {
        op.span = None;
    }
    copy
}

fn roundtrip(sql: &str) -> String {
    let p1 = prepare(
        sql,
        SqlDialect::DuckDb,
        Mode::Gateway {
            target: "duckdb-2.0.1".into(),
        },
        MigrationPolicy::default(),
    )
    .unwrap_or_else(|e| panic!("lower `{sql}`: {e}"));
    assert!(p1.direct, "same-dialect gateway must be direct");
    let emitted = p1.sql.clone().expect("emitted sql");
    let module1 = p1.module.expect("ir module");
    let p2 = prepare(
        &emitted,
        SqlDialect::DuckDb,
        Mode::Frontend,
        MigrationPolicy::default(),
    )
    .unwrap_or_else(|e| {
        panic!("reparse emitted SQL failed: {e}\noriginal: {sql}\nemitted: {emitted}")
    });
    let module2 = p2.module.expect("re-lowered module");
    assert_eq!(
        without_spans(&module1),
        without_spans(&module2),
        "IR mismatch after DuckDB e2e roundtrip\noriginal: {sql}\nemitted: {emitted}"
    );
    emitted
}

#[test]
fn duckdb_syntax_reconstructs_from_dialect_ir() {
    for sql in [
        "SELECT a, b FROM t WHERE a > 1 ORDER BY b LIMIT 5",
        "SELECT * EXCLUDE (a, b) FROM t",
        "SELECT * REPLACE (a + 1 AS a) FROM t",
        "SELECT * RENAME (a AS b) FROM t",
        "SELECT a, sum(b) FROM t GROUP BY a QUALIFY row_number() OVER (PARTITION BY a ORDER BY b) = 1",
        "SELECT a, sum(b) FROM t GROUP BY ALL ORDER BY ALL",
        "FROM t SELECT a, b WHERE a > 1",
        "SELECT * FROM t LIMIT 10 PERCENT",
        "SELECT * FROM t FETCH FIRST 5 ROWS ONLY",
        "SELECT * FROM tbl PIVOT (sum(x) FOR y IN ('a', 'b'))",
        "SELECT * FROM tbl UNPIVOT (v FOR k IN (a, b))",
        "SELECT TRY_CAST('x' AS INT)",
        "SELECT {'a': 1, 'b': 2}",
        "SELECT MAP {'a': 1, 'b': 2}",
        "SELECT [1, 2, 3][1:2]",
        "SELECT list_transform([1,2,3], x -> x + 1)",
        "SELECT INTERVAL 1 DAY",
        "SELECT * FROM t JOIN u USING (a, b)",
        "SELECT * FROM t ASOF JOIN u ON t.a = u.a AND t.ts >= u.ts",
        "SELECT * FROM t POSITIONAL JOIN u",
        "SELECT DISTINCT ON (a) a, b FROM t ORDER BY a, b",
        "SELECT 1 UNION BY NAME SELECT 1",
        "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 5) SELECT * FROM r",
        "CREATE TABLE t (a INT, b VARCHAR)",
        "INSERT INTO t VALUES (1, 'x') RETURNING *",
        "UPDATE t SET a = 1 WHERE b = 'x' RETURNING *",
        "DELETE FROM t USING u WHERE t.id = u.id RETURNING *",
        "CREATE VIEW v AS SELECT * FROM t",
        "EXPLAIN SELECT * FROM t",
        "PRAGMA version",
        "SET threads = 4",
        "COPY t TO 'out.csv' (FORMAT CSV, HEADER true)",
    ] {
        let emitted = roundtrip(sql);
        assert!(!emitted.is_empty(), "{sql}");
    }
}

#[test]
fn duckdb_comments_hints_and_options_stay_in_dialect_ir() {
    let sql = "-- lead\nSELECT /*+ HASH_JOIN */ * EXCLUDE (c) /* mid */ FROM t /* tail */";
    let emitted = roundtrip(sql);
    assert!(emitted.contains("-- lead"), "{emitted}");
    assert!(emitted.contains("/*+ HASH_JOIN */"), "{emitted}");
    assert!(emitted.contains("/* mid */"), "{emitted}");
    assert!(emitted.contains("/* tail */"), "{emitted}");
    let p = prepare(
        sql,
        SqlDialect::DuckDb,
        Mode::Frontend,
        MigrationPolicy::default(),
    )
    .expect("frontend");
    let module = p.module.expect("module");
    let trivia: Vec<_> = module
        .ops
        .iter()
        .filter(|op| op.name == "duckdb.trivia")
        .collect();
    assert_eq!(trivia.len(), 4);
    assert!(trivia
        .iter()
        .any(|op| op.attrs.get("kind") == Some(&dendro_ir::Attr::Str("hint_block".into()))));
    // no raw SQL replay attribute anywhere
    assert!(!module
        .ops
        .iter()
        .any(|op| op.attrs.keys().any(|k| k.contains("raw_sql"))));
}

#[test]
fn duckdb_sqlite_compatible_queries_keep_standard_ir() {
    let p = prepare(
        "SELECT a + 1 FROM t WHERE a = 2",
        SqlDialect::DuckDb,
        Mode::Frontend,
        MigrationPolicy::default(),
    )
    .expect("frontend");
    let module = p.module.expect("module");
    assert!(module.ops.iter().any(|op| op.name == "std.scan"));
    assert!(!module.ops.iter().any(|op| op.name.starts_with("duckdb.")));
}

#[test]
fn duckdb_negative_cases_fail_closed_with_parse_error() {
    for sql in ["SELECT * FROM", "PIVOT tbl ON", "SELECT [1, 2"] {
        let err = prepare(
            sql,
            SqlDialect::DuckDb,
            Mode::Frontend,
            MigrationPolicy::default(),
        )
        .expect_err("invalid DuckDB syntax must fail");
        assert_eq!(err.state, "0A000", "{sql}: {err:?}");
        assert!(
            err.message.contains("parse error") || err.message.contains("unsupported"),
            "{sql}: {err:?}"
        );
    }
}

#[test]
fn duckdb_cross_dialect_unsupported_target_fails_explicitly() {
    for target in ["pg-16", "mysql-8.0", "sqlite-3.50"] {
        let err = prepare(
            "SELECT * EXCLUDE (a) FROM t",
            SqlDialect::DuckDb,
            Mode::Gateway {
                target: target.to_string(),
            },
            MigrationPolicy::default(),
        )
        .expect_err("DuckDB dialect syntax cannot be silently emitted to another target");
        assert_eq!(err.state, "0A000", "{target}: {err:?}");
    }
}
