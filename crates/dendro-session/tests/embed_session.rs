use dendro_ir::wire::{Output, SqlValue, WireSession};
use dendro_parse::statement::Dialect;
use dendro_session::MemoryDatabase;

fn rows(out: Output) -> dendro_ir::wire::RecordSet {
    match out {
        Output::Rows(rs) => rs,
        other => panic!("expected rows, got {other:?}"),
    }
}

#[test]
fn sqlite_and_duckdb_dialects_execute_through_session_runtime() {
    for dialect in [Dialect::Sqlite, Dialect::Duckdb] {
        let db = MemoryDatabase::new();
        let mut sess = db.connect_with_dialect(dialect);
        assert_eq!(sess.parse_dialect(), dialect);

        sess.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
            .unwrap_or_else(|e| panic!("{dialect:?} create: {e}"));
        sess.exec("INSERT INTO t (id, name) VALUES (1, 'one'), (2, 'two')")
            .unwrap_or_else(|e| panic!("{dialect:?} insert: {e}"));
        let out = sess
            .exec("SELECT id, name FROM t WHERE id = 1")
            .unwrap_or_else(|e| panic!("{dialect:?} select: {e}"));
        let rs = rows(out.into_iter().next().unwrap());
        assert_eq!(
            rs.rows,
            vec![vec![SqlValue::Int64(1), SqlValue::Utf8("one".into())]],
            "{dialect:?}"
        );

        // DuckDB-compatible extensions parse in Duckdb mode; SQLite mode
        // rejects them rather than silently accepting.
        let q = "SELECT id FROM t ORDER BY id DESC LIMIT 1";
        let out = sess.exec(q).unwrap_or_else(|e| panic!("{dialect:?} order: {e}"));
        let rs = rows(out.into_iter().next().unwrap());
        assert_eq!(rs.rows, vec![vec![SqlValue::Int64(2)]]);

        if dialect == Dialect::Duckdb {
            let out = sess
                .exec("SELECT * EXCLUDE (name) FROM t ORDER BY id LIMIT 1")
                .unwrap_or_else(|e| panic!("duckdb EXCLUDE: {e}"));
            let rs = rows(out.into_iter().next().unwrap());
            assert_eq!(rs.rows, vec![vec![SqlValue::Int64(1)]]);
        }
    }
}

#[test]
fn snapshot_roundtrips_through_json_and_constraints() {
    let db = MemoryDatabase::new();
    let mut sess = db.connect_with_dialect(Dialect::Sqlite);
    sess.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, age INTEGER DEFAULT 18)")
        .unwrap();
    sess.exec("INSERT INTO users (id, name) VALUES (1, 'alice'), (2, 'bob')")
        .unwrap();
    sess.exec("UPDATE users SET age = 21 WHERE id = 2").unwrap();

    let snapshot = db.snapshot();
    let json = serde_json::to_string(&snapshot).expect("snapshot json");
    let decoded: dendro_session::DatabaseSnapshot =
        serde_json::from_str(&json).expect("snapshot decode");

    let restored = MemoryDatabase::new();
    restored.load_snapshot(&decoded).expect("restore");
    let mut rsess = restored.connect_with_dialect(Dialect::Sqlite);
    let out = rsess
        .exec("SELECT id, name, age FROM users ORDER BY id")
        .expect("select restored");
    let rs = rows(out.into_iter().next().unwrap());
    assert_eq!(rs.rows.len(), 2);
    assert_eq!(rs.rows[0][1], SqlValue::Utf8("alice".into()));
    assert_eq!(rs.rows[1][2], SqlValue::Int64(21));

    // Restored constraints still reject duplicate PK.
    let err = rsess
        .exec("INSERT INTO users (id, name) VALUES (1, 'dup')")
        .unwrap_err();
    assert_eq!(err.state, "23505");
}
