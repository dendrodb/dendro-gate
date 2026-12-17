//! Wire-dialect gateway pipeline: deno-parse lowering -> IR -> target SQL / IR.

use dendro_ir::legalize::MigrationPolicy;
use dendro_sql::meta::{table_from_introspection, IntrospectColumn, IntrospectDialect, IntrospectIndex};
use dendro_sql::{prepare_with_meta, InMemoryCatalog, Mode, SqlDialect, TableName};

fn catalog() -> InMemoryCatalog {
    let cols = vec![
        IntrospectColumn {
            name: "id".into(),
            raw_type: "INTEGER".into(),
            nullable: false,
            default: None,
            primary_key: true,
            generated: false,
            collation: None,
        },
        IntrospectColumn {
            name: "name".into(),
            raw_type: "TEXT".into(),
            nullable: true,
            default: None,
            primary_key: false,
            generated: false,
            collation: None,
        },
    ];
    let idx = vec![IntrospectIndex {
        name: "users_name".into(),
        columns: vec!["name".into()],
        unique: false,
        method: "btree".into(),
    }];
    let mut cat = InMemoryCatalog::new(true);
    cat.put_table(table_from_introspection(
        TableName::simple("users"),
        IntrospectDialect::Sqlite,
        &cols,
        &idx,
    ));
    cat
}

#[test]
fn frontend_mode_returns_ir_only() {
    let cat = catalog();
    let p = prepare_with_meta(
        "SELECT id FROM users",
        SqlDialect::Pg,
        Some(&cat),
        Mode::Frontend,
        MigrationPolicy::default(),
    )
    .expect("frontend prepare");
    assert!(p.sql.is_none());
    assert!(p.report.is_none());
    assert!(!p.direct);
    assert!(p.module.is_some());
}

#[test]
fn gateway_mode_emits_target_sql() {
    let p = prepare_with_meta(
        "SELECT id FROM users",
        SqlDialect::Pg,
        None,
        Mode::Gateway { target: "mysql-8.0".into() },
        MigrationPolicy::default(),
    )
    .expect("gateway prepare");
    let sql = p.sql.expect("emitted sql");
    assert!(sql.to_ascii_uppercase().contains("SELECT"), "{sql}");
    assert!(p.report.is_some());
    assert!(!p.direct, "cross-dialect conversion");
}

#[test]
fn unsupported_source_and_dml_are_explicit() {
    for dialect in [SqlDialect::Pg, SqlDialect::MySql] {
        let p = prepare_with_meta(
            "SELECT 1",
            dialect,
            None,
            Mode::Frontend,
            MigrationPolicy::default(),
        )
        .unwrap_or_else(|e| panic!("{dialect:?} frontend should lower: {e}"));
        assert!(p.module.is_some());
    }
    assert_eq!(
        prepare_with_meta(
            "SELECT a FROM t GROUP BY a",
            SqlDialect::Pg,
            None,
            Mode::Frontend,
            MigrationPolicy::default(),
        )
        .unwrap_err()
        .state,
        "0A000"
    );
}

#[test]
fn same_dialect_gateway_restores_directly() {
    let p = prepare_with_meta(
        "SELECT DISTINCT id FROM users",
        SqlDialect::Pg,
        None,
        Mode::Gateway { target: "pg-16".into() },
        MigrationPolicy::default(),
    )
    .expect("same-dialect gateway");
    assert!(p.direct, "same-dialect flag");
    assert!(p.module.is_some(), "IR is the unit of operation");
    let sql = p.sql.unwrap();
    assert!(sql.to_ascii_uppercase().contains("DISTINCT"), "{sql}");
}

#[test]
fn same_dialect_gateway_preserves_comments_and_hints_from_ir() {
    use dendro_ir::{verify, Module};
    use dendro_sql::prepare;
    let cases = [
        (
            SqlDialect::Pg,
            "pg-16",
            "/* lead */ SELECT a FROM t -- tail\n",
            &["/* lead */", "-- tail"][..],
        ),
        (
            SqlDialect::MySql,
            "mysql-8.0",
            "# lead\nSELECT /*+ USE_INDEX(t) */ a FROM t",
            &["# lead", "/*+ USE_INDEX(t) */"][..],
        ),
    ];
    let without_spans = |module: &Module| {
        let mut copy = module.clone();
        for op in &mut copy.ops {
            op.span = None;
        }
        copy
    };
    for (dialect, target, sql, needles) in cases {
        let p1 = prepare(
            sql,
            dialect,
            Mode::Gateway { target: target.into() },
            MigrationPolicy::default(),
        )
        .unwrap_or_else(|e| panic!("{dialect:?} gateway: {e}"));
        let emitted = p1.sql.expect("emitted sql");
        for needle in needles {
            assert!(emitted.contains(needle), "{dialect:?} emitted without {needle:?}: {emitted}");
        }
        let module1 = p1.module.expect("module");
        verify(&module1).expect("gateway module verifies");
        let p2 = prepare(
            &emitted,
            dialect,
            Mode::Frontend,
            MigrationPolicy::default(),
        )
        .unwrap_or_else(|e| panic!("{dialect:?} re-lower: {e}\n{emitted}"));
        let module2 = p2.module.expect("re-lowered module");
        assert_eq!(
            without_spans(&module1),
            without_spans(&module2),
            "{dialect:?} comment/hint IR drift for {sql:?} -> {emitted:?}"
        );
    }
}
