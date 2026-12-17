use dendro_gateway::{start_with_shutdown, GatewayConfig, GatewaySession, MemoryDatabase};
use dendro_sql::wire::{ColType, Output, RecordSet, SqlValue, WireSession};
use dendro_sql::SqlDialect;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

fn rows(output: Output) -> RecordSet {
    match output {
        Output::Rows(rs) => rs,
        other => panic!("expected rows, got {other:?}"),
    }
}

fn one_row(output: Output) -> Vec<SqlValue> {
    let rs = rows(output);
    assert_eq!(rs.rows.len(), 1, "expected one row, got {:?}", rs.rows);
    rs.rows.into_iter().next().unwrap()
}

fn affected(output: Output) -> u64 {
    match output {
        Output::Command { affected, .. } => affected,
        other => panic!("expected command, got {other:?}"),
    }
}

#[test]
fn pg_crud_dml_returning_and_errors() {
    let mut sess = GatewaySession::memory();
    assert_eq!(sess.txn_status(), b'I');
    let mut out = sess
        .exec(
            "CREATE TABLE users (id INT PRIMARY KEY, name TEXT NOT NULL, age INT DEFAULT 18)",
        )
        .unwrap();
    assert_eq!(affected(out.remove(0)), 0);

    let out = sess
        .exec("INSERT INTO users (id, name) VALUES (1, 'alice'), (2, 'bob') RETURNING id, name, age")
        .unwrap();
    let rs = rows(out.into_iter().next().unwrap());
    assert_eq!(rs.columns.len(), 3);
    assert_eq!(rs.rows.len(), 2);
    assert_eq!(rs.rows[0], vec![SqlValue::Int32(1), SqlValue::Utf8("alice".into()), SqlValue::Int32(18)]);
    assert_eq!(rs.rows[1][1], SqlValue::Utf8("bob".into()));

    let out = sess
        .exec("SELECT id, name, age FROM users WHERE age >= 18 ORDER BY id DESC LIMIT 1")
        .unwrap();
    let rs = rows(out.into_iter().next().unwrap());
    assert_eq!(rs.rows.len(), 1);
    assert_eq!(rs.rows[0][0], SqlValue::Int32(2));

    let out = sess.exec("UPDATE users SET age = age + 1 WHERE id = 1 RETURNING age").unwrap();
    assert_eq!(one_row(out.into_iter().next().unwrap()), vec![SqlValue::Int32(19)]);

    let out = sess.exec("DELETE FROM users WHERE id = 2").unwrap();
    assert_eq!(affected(out.into_iter().next().unwrap()), 1);
    let rs = rows(sess.exec("SELECT id FROM users").unwrap().remove(0));
    assert_eq!(rs.rows, vec![vec![SqlValue::Int32(1)]]);

    // constraint + analysis errors carry SQLSTATE
    assert_eq!(
        sess.exec("INSERT INTO users (id, name) VALUES (1, 'dup')").unwrap_err().state,
        "23505"
    );
    assert_eq!(
        sess.exec("INSERT INTO users (id, name) VALUES (3, NULL)").unwrap_err().state,
        "23502"
    );
    assert_eq!(sess.exec("SELECT * FROM missing").unwrap_err().state, "42P01");
    assert_eq!(sess.exec("SELECT missing FROM users").unwrap_err().state, "42703");
    assert_eq!(sess.exec("SELEC 1").unwrap_err().state, "42601");
    assert_eq!(
        sess.exec("SELECT * FROM users UNION SELECT * FROM users").unwrap_err().state,
        "0A000"
    );
    assert_eq!(sess.exec("DROP TABLE missing").unwrap_err().state, "42P01");
}

#[test]
fn prepared_statements_parameters_and_meta() {
    let mut sess = GatewaySession::memory();
    sess.exec("CREATE TABLE t (id INT PRIMARY KEY, name TEXT NOT NULL)").unwrap();
    sess.exec("INSERT INTO t VALUES (1, 'one'), (2, 'two')").unwrap();

    let meta = sess.prepare("q", "SELECT name FROM t WHERE id = $1", &[ColType::Int32]).unwrap();
    assert_eq!(meta.param_types, vec![ColType::Int32]);
    assert_eq!(meta.result_columns.len(), 1);
    assert_eq!(meta.result_columns[0].ty, ColType::Utf8);
    let out = sess.exec_prepared("q", &[SqlValue::Int32(2)]).unwrap();
    assert_eq!(one_row(out), vec![SqlValue::Utf8("two".into())]);

    let meta = sess.prepare("expr", "SELECT $1::int + 1 AS v", &[]).unwrap();
    assert_eq!(meta.param_types, vec![ColType::Int32]);
    assert_eq!(meta.result_columns[0].ty, ColType::Int32);
    let out = sess.exec_prepared("expr", &[SqlValue::Int32(41)]).unwrap();
    assert_eq!(one_row(out), vec![SqlValue::Int32(42)]);

    assert_eq!(
        sess.exec_prepared("q", &[]).unwrap_err().state,
        "08P01"
    );
    assert_eq!(
        sess.exec_prepared("unknown", &[]).unwrap_err().state,
        "26000"
    );
    sess.close_prepared("q");
    assert_eq!(
        sess.exec_prepared("q", &[SqlValue::Int32(1)]).unwrap_err().state,
        "26000"
    );
}

#[test]
fn mysql_dialect_crud_and_prepared() {
    let mut sess = GatewaySession::memory();
    sess.set_dialect(SqlDialect::MySql);
    sess.exec("CREATE TABLE `t` (`id` INT PRIMARY KEY, `name` VARCHAR(20) NOT NULL)")
        .unwrap();
    let meta = sess
        .prepare("ins", "INSERT INTO t (id, name) VALUES (?, ?)", &[])
        .unwrap();
    assert_eq!(meta.param_types.len(), 2);
    sess.exec_prepared(
        "ins",
        &[SqlValue::Int32(1), SqlValue::Utf8("alice".into())],
    )
    .unwrap();
    let rs = rows(
        sess.exec("SELECT `id`, `name` FROM `t` WHERE `id` = 1 LIMIT 1")
            .unwrap()
            .remove(0),
    );
    assert_eq!(rs.rows, vec![vec![SqlValue::Int32(1), SqlValue::Utf8("alice".into())]]);
    let out = sess.exec("UPDATE t SET name = 'bob' WHERE id = 1").unwrap();
    assert_eq!(affected(out.into_iter().next().unwrap()), 1);
    let out = sess.exec("DELETE FROM t WHERE id = 1").unwrap();
    assert_eq!(affected(out.into_iter().next().unwrap()), 1);
}

#[test]
fn joins_group_order_distinct_and_expressions() {
    let mut sess = GatewaySession::memory();
    sess.exec("CREATE TABLE a (id INT PRIMARY KEY, label TEXT)").unwrap();
    sess.exec("CREATE TABLE b (id INT PRIMARY KEY, a_id INT, amount INT)").unwrap();
    sess.exec("INSERT INTO a VALUES (1, 'x'), (2, 'y'), (3, 'x')").unwrap();
    sess.exec("INSERT INTO b VALUES (10, 1, 5), (11, 1, 7), (12, 2, 3), (13, 4, 9)")
        .unwrap();

    let rs = rows(
        sess.exec(
            "SELECT a.label, b.amount FROM a JOIN b ON a.id = b.a_id WHERE a.id = 1 ORDER BY b.amount",
        )
        .unwrap()
        .remove(0),
    );
    assert_eq!(rs.rows.len(), 2);
    assert_eq!(rs.rows[0][1], SqlValue::Int32(5));

    let rs = rows(
        sess.exec(
            "SELECT label, COUNT(*) AS c, SUM(amount) AS total FROM a LEFT JOIN b ON a.id = b.a_id GROUP BY label ORDER BY label",
        )
        .unwrap()
        .remove(0),
    );
    assert_eq!(rs.rows.len(), 2);
    assert_eq!(rs.rows[0][0], SqlValue::Utf8("x".into()));
    assert_eq!(rs.rows[0][1], SqlValue::Int64(3));
    assert_eq!(rs.rows[0][2], SqlValue::Int64(12));
    assert_eq!(rs.rows[1][1], SqlValue::Int64(1));

    let rs = rows(
        sess.exec("SELECT DISTINCT label FROM a ORDER BY label").unwrap().remove(0),
    );
    assert_eq!(rs.rows.len(), 2);

    let rs = rows(
        sess.exec(
            "SELECT id FROM a WHERE id IN (1, 3) AND label LIKE '%x%' ORDER BY id OFFSET 1 LIMIT 1",
        )
        .unwrap()
        .remove(0),
    );
    assert_eq!(rs.rows, vec![vec![SqlValue::Int32(3)]]);

    let rs = rows(
        sess.exec("SELECT CASE WHEN 1 < 2 THEN 'yes' ELSE 'no' END AS v")
            .unwrap()
            .remove(0),
    );
    assert_eq!(rs.rows, vec![vec![SqlValue::Utf8("yes".into())]]);
}

#[test]
fn transaction_status_rollback_commit_and_abort() {
    let db = MemoryDatabase::new();
    let mut a = db.connect();
    a.exec("CREATE TABLE t (id INT PRIMARY KEY, v TEXT)").unwrap();

    a.exec("BEGIN").unwrap();
    assert_eq!(a.txn_status(), b'T');
    a.exec("INSERT INTO t VALUES (1, 'one')").unwrap();
    assert_eq!(rows(a.exec("SELECT count(*) FROM t").unwrap().remove(0)).rows, vec![vec![SqlValue::Int64(1)]]);
    a.exec("ROLLBACK").unwrap();
    assert_eq!(a.txn_status(), b'I');
    assert_eq!(rows(a.exec("SELECT count(*) FROM t").unwrap().remove(0)).rows, vec![vec![SqlValue::Int64(0)]]);

    a.exec("BEGIN").unwrap();
    a.exec("INSERT INTO t VALUES (2, 'two')").unwrap();
    a.exec("COMMIT").unwrap();
    assert_eq!(a.txn_status(), b'I');
    let mut b = db.connect();
    assert_eq!(rows(b.exec("SELECT count(*) FROM t").unwrap().remove(0)).rows, vec![vec![SqlValue::Int64(1)]]);

    // Aborted transaction (PG semantics): commands rejected until ROLLBACK.
    a.exec("BEGIN").unwrap();
    assert!(a.exec("INSERT INTO t VALUES (2, 'dup')").is_err());
    assert_eq!(a.txn_status(), b'E');
    assert_eq!(a.exec("SELECT 1").unwrap_err().state, "25P02");
    a.exec("ROLLBACK").unwrap();
    assert_eq!(a.txn_status(), b'I');
}

#[test]
fn cancel_token_is_observed() {
    let mut sess = GatewaySession::memory();
    let token = sess.cancel_token();
    token.store(true, std::sync::atomic::Ordering::Release);
    assert_eq!(sess.exec("SELECT 1").unwrap_err().state, "57014");
    token.store(false, std::sync::atomic::Ordering::Release);
    assert_eq!(sess.exec("SELECT 1").unwrap().len(), 1);
}

#[test]
fn gateway_server_starts_and_stops_cross_platform() {
    let config = GatewayConfig {
        host: "127.0.0.1".to_string(),
        pg_port: 0,
        mysql_port: 0,
        ..GatewayConfig::default()
    };
    assert!(start_with_shutdown(&config, Arc::new(AtomicBool::new(false))).is_err());

    let config = GatewayConfig {
        host: "127.0.0.1".to_string(),
        pg_port: 0, // replaced below with an ephemeral listener port
        mysql_port: 0,
        ..GatewayConfig::default()
    };
    assert!(start_with_shutdown(&config, Arc::new(AtomicBool::new(false))).is_err());

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let config = GatewayConfig {
        host: "127.0.0.1".to_string(),
        pg_port: port,
        mysql_port: 0,
        ..GatewayConfig::default()
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let running = start_with_shutdown(&config, shutdown).expect("start");
    let (pg_addr, mysql_addr) = running.addresses();
    assert!(pg_addr.is_some());
    assert!(mysql_addr.is_none());
    let _stream = std::net::TcpStream::connect(pg_addr.unwrap()).expect("connect");
    running.request_shutdown();
    running.wait().expect("clean shutdown");
}
