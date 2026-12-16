//! Stage-1 SQL e2e reconstructibility gate for the supported lowering subset.
//!
//! SQL → IR₁ → SQL' → IR₂ must preserve the complete IR (ops/attrs/types/
//! operands/regions), ignoring only source spans.  Comments are encoded as
//! `std.comment` wrappers in IR₁ and rendered back to SQL from IR₁.

use dendro_ir::{Module, ValueId};
use dendro_ir::channel::Dialect;
use dendro_sql::emit_ir::emit_sql;
use dendro_parse::lowering::my::parse_my_to_ssa;
use dendro_parse::lowering::pg::parse_pg_to_ssa;
use dendro_parse::lowering::sqlite::parse_sqlite_to_ssa;

fn without_spans(module: &Module) -> Module {
    let mut copy = module.clone();
    for op in &mut copy.ops {
        op.span = None;
    }
    copy
}

fn check_roundtrip(
    label: &str,
    sql: &str,
    dialect: Dialect,
    lower: fn(&str) -> Result<(Module, ValueId), String>,
) -> String {
    let (module1, root1) = lower(sql)
        .unwrap_or_else(|err| panic!("{label}: initial lowering failed for `{sql}`: {err}"));
    let emitted = emit_sql(&module1, root1, dialect)
        .unwrap_or_else(|err| panic!("{label}: emit failed for `{sql}`: {err}"));
    let (module2, _root2) = lower(&emitted).unwrap_or_else(|err| {
        panic!("{label}: re-lowering emitted SQL failed: {err}\noriginal: {sql}\nemitted: {emitted}")
    });
    assert_eq!(
        without_spans(&module1),
        without_spans(&module2),
        "{label}: IR changed after roundtrip\noriginal: {sql}\nemitted: {emitted}"
    );
    emitted
}

fn pg(sql: &str) -> Result<(Module, ValueId), String> {
    parse_pg_to_ssa(sql)
}
fn my(sql: &str) -> Result<(Module, ValueId), String> {
    parse_my_to_ssa(sql)
}
fn slt(sql: &str) -> Result<(Module, ValueId), String> {
    parse_sqlite_to_ssa(sql)
}

#[test]
fn pg_supported_select_shapes_reconstruct_from_ir() {
    for sql in [
        "SELECT 1",
        "SELECT a, b + 1 AS x FROM t WHERE id = 1 AND name IS NOT NULL ORDER BY id DESC LIMIT 5",
        "SELECT * FROM t WHERE a IN (1, 2, 3) AND b BETWEEN 1 AND 10 AND c LIKE 'x%' ORDER BY a",
        "SELECT a FROM t WHERE NOT (a = 1 OR b <> 2)",
        "SELECT DISTINCT a FROM t ORDER BY a LIMIT 2 OFFSET 1",
        "SELECT a.id FROM a JOIN b ON a.id = b.id WHERE a.x = 1",
        "SELECT abs(a) FROM t",
    ] {
        check_roundtrip("pg", sql, Dialect::Pg, pg);
    }
}

#[test]
fn mysql_supported_select_and_upsert_reconstruct_from_ir() {
    for sql in [
        "SELECT 1",
        "SELECT a, b + 1 AS x FROM t WHERE id = 1 AND name IS NOT NULL ORDER BY id DESC LIMIT 5",
        "SELECT * FROM t WHERE a IN (1, 2, 3) AND b BETWEEN 1 AND 10 AND c LIKE 'x%' ORDER BY a",
        "SELECT a FROM t WHERE NOT (a = 1 OR b <> 2)",
        "SELECT DISTINCT a FROM t ORDER BY a LIMIT 2 OFFSET 1",
        "SELECT a.id FROM a JOIN b ON a.id = b.id WHERE a.x = 1",
        "SELECT abs(a) FROM t",
        "INSERT INTO t (a) VALUES (1) ON DUPLICATE KEY UPDATE a = a + 1",
    ] {
        check_roundtrip("my", sql, Dialect::Mysql, my);
    }
}

#[test]
fn sqlite_supported_select_shapes_reconstruct_from_ir() {
    for sql in [
        "SELECT 1",
        "SELECT a, b + 1 AS x FROM t WHERE id = 1 AND name IS NOT NULL ORDER BY id DESC LIMIT 5",
        "SELECT * FROM t WHERE a IN (1, 2, 3) AND b BETWEEN 1 AND 10 AND c LIKE 'x%' ORDER BY a",
        "SELECT a FROM t WHERE NOT (a = 1 OR b <> 2)",
        "SELECT DISTINCT a FROM t ORDER BY a LIMIT 2 OFFSET 1",
        "SELECT a.id FROM a JOIN b ON a.id = b.id WHERE a.x = 1",
        "SELECT abs(a) FROM t",
        "SELECT k, count(*) FROM t GROUP BY k HAVING count(*) > 1",
        "SELECT CASE WHEN x > 0 THEN 1 ELSE 0 END FROM t",
        "SELECT CAST(x AS varchar(10)) FROM t",
        "SELECT 1 UNION ALL SELECT 2",
        "WITH w AS (SELECT id FROM t) SELECT * FROM w",
    ] {
        check_roundtrip("slt", sql, Dialect::Sqlite, slt);
    }
}

#[test]
fn root_comments_reconstruct_through_ir_for_all_dialects() {
    let pg_sql = "/* lead */ SELECT a, b + 1 AS x FROM t WHERE id = 1 ORDER BY id DESC LIMIT 5 -- tail\n";
    check_roundtrip("pg", pg_sql, Dialect::Pg, pg);

    let my_sql = "# lead\nSELECT a, b + 1 AS x FROM t WHERE id = 1 ORDER BY id DESC LIMIT 5 /* tail */";
    let my_emitted = check_roundtrip("my", my_sql, Dialect::Mysql, my);
    assert!(my_emitted.contains("# lead"), "{my_emitted}");
    assert!(my_emitted.contains("/* tail */"), "{my_emitted}");

    let slt_sql = "/* lead */ SELECT a, b + 1 AS x FROM t WHERE id = 1 ORDER BY id DESC LIMIT 5 -- tail\n;";
    let slt_emitted = check_roundtrip("slt", slt_sql, Dialect::Sqlite, slt);
    assert!(slt_emitted.contains("/* lead */"), "{slt_emitted}");
    assert!(slt_emitted.contains("-- tail"), "{slt_emitted}");
}

#[test]
fn mysql_optimizer_hints_are_dialect_ir_nodes_and_reconstruct() {
    let sql = "SELECT /*+ USE_INDEX(t) */ a FROM t WHERE /*+ hash_join */ id = 1";
    let emitted = check_roundtrip("my", sql, Dialect::Mysql, my);
    assert!(emitted.contains("/*+ USE_INDEX(t) */"), "{emitted}");
    assert!(emitted.contains("/*+ hash_join */"), "{emitted}");
    // The lowering encodes the hint in the mysql dialect channel, not as a
    // generic std.comment op.
    let (module, _root) = my(sql).expect("lower");
    assert!(
        module.ops.iter().any(|op| op.name == "mysql.optimizer_hint"),
        "expected mysql.optimizer_hint op"
    );
    assert!(
        !module.ops.iter().any(|op| op.name == "std.comment"),
        "optimizer hints must use the mysql dialect channel"
    );
}

#[test]
fn internal_comments_are_anchored_and_reconstruct_through_ir() {
    let pg_sql = "SELECT /* before-a */ a, b /* between */ + 1 FROM t WHERE /* pred */ id = 1 ORDER BY id";
    let pg_emitted = check_roundtrip("pg", pg_sql, Dialect::Pg, pg);
    assert!(pg_emitted.contains("/* before-a */"), "{pg_emitted}");
    assert!(pg_emitted.contains("/* between */"), "{pg_emitted}");
    assert!(pg_emitted.contains("/* pred */"), "{pg_emitted}");

    let my_sql = "SELECT /* before-a */ a, b /* between */ + 1 FROM t WHERE /* pred */ id = 1 ORDER BY id";
    let my_emitted = check_roundtrip("my", my_sql, Dialect::Mysql, my);
    assert!(my_emitted.contains("/* before-a */"), "{my_emitted}");
    assert!(my_emitted.contains("/* between */"), "{my_emitted}");
    assert!(my_emitted.contains("/* pred */"), "{my_emitted}");

    let slt_sql = "SELECT /* before-a */ a, b /* between */ + 1 FROM t WHERE /* pred */ id = 1 ORDER BY id";
    let slt_emitted = check_roundtrip("slt", slt_sql, Dialect::Sqlite, slt);
    assert!(slt_emitted.contains("/* before-a */"), "{slt_emitted}");
    assert!(slt_emitted.contains("/* between */"), "{slt_emitted}");
    assert!(slt_emitted.contains("/* pred */"), "{slt_emitted}");
}

#[test]
fn mysql_convert_using_and_lexical_variants_reconstruct_from_ir() {
    let emitted = check_roundtrip(
        "my",
        "SELECT CONVERT(a USING utf8mb4) FROM t",
        Dialect::Mysql,
        my,
    );
    assert!(emitted.contains("CONVERT(a USING utf8mb4)"), "{emitted}");

    // Keywords/whitespace/case normalize to the same IR while identifiers keep
    // their spelling; reconstruction only needs structural equality.
    let (upper, _) = my("SELECT a FROM t WHERE id = 1 ORDER BY id LIMIT 2").expect("lower");
    let (lower, _) = my("select a from t where id=1 order by id limit 2").expect("lower");
    assert_eq!(without_spans(&upper), without_spans(&lower));
}

#[test]
fn nested_block_comments_and_line_comments_reconstruct_with_kind() {
    let sql = "SELECT /* outer /* inner */ */ a, -- line\n b FROM t";
    let emitted = check_roundtrip("pg", sql, Dialect::Pg, pg);
    assert!(emitted.contains("/* outer /* inner */ */"), "{emitted}");
    assert!(emitted.contains("-- line"), "{emitted}");
    let (module, _) = pg(sql).expect("lower");
    let comments: Vec<_> = module
        .ops
        .iter()
        .filter(|op| op.name == "std.comment")
        .map(|op| op.attrs.get("kind").cloned())
        .collect();
    assert_eq!(comments.len(), 2, "expected two structured comments");
}

#[test]
fn unsupported_forms_fail_explicitly_with_source_span() {
    let pg_err = parse_pg_to_ssa("SELECT a FROM t GROUP BY a").unwrap_err();
    assert!(pg_err.starts_with("unsupported PG SQL"), "{pg_err}");
    assert!(pg_err.contains(" at "), "error must carry a span: {pg_err}");

    let slt_err = parse_sqlite_to_ssa("CREATE TABLE t(a int)").unwrap_err();
    assert!(slt_err.starts_with("unsupported SQLite"), "{slt_err}");
    assert!(slt_err.contains(" at "), "error must carry a span: {slt_err}");

    let my_err = parse_my_to_ssa("DELETE FROM t").unwrap_err();
    assert!(my_err.starts_with("unsupported MySQL SQL"), "{my_err}");
    assert!(my_err.contains(" at "), "error must carry a span: {my_err}");
}
