//! End-to-end proxy tests: frontend PG/MySQL wire -> gateway -> connection
//! pool -> same-dialect upstream server (in-memory reference sessions).

use std::net::TcpListener;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use dendro_gateway::{start_with_shutdown, GatewayConfig};
use dendro_ir::wire::{
    ColType, Output, PrepareMeta, SqlDialect, SqlError, SqlValue, WireResult, WireSession,
};
use dendro_mywire::client::{MyClient, MyClientConfig};
use dendro_mywire::MyConfig;
use dendro_pgwire::client::{PgClient, PgClientConfig};
use dendro_pgwire::PgConfig;
use dendro_session::{MemoryDatabase, PoolConfig, StaticPasswordAuth};

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("addr").port()
}

fn expect_rows(out: Output) -> dendro_ir::wire::RecordSet {
    match out {
        Output::Rows(rs) => rs,
        other => panic!("expected rows, got {other:?}"),
    }
}

#[test]
fn pg_proxy_forwards_queries_auth_and_prepared_statements() {
    let upstream_db = MemoryDatabase::new();
    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_shutdown = Arc::new(AtomicBool::new(false));
    let up_sh = upstream_shutdown.clone();
    let up_factory = upstream_db.factory();
    let upstream_thread = thread::spawn(move || {
        dendro_pgwire::serve_listener_with_shutdown(
            upstream_listener,
            PgConfig {
                password: Some("up-secret".into()),
                ..PgConfig::trust()
            },
            up_factory,
            up_sh,
        )
    });

    let gateway_port = free_port();
    let mut backend = PgClientConfig::new(upstream_addr.to_string(), "alice");
    backend.password = Some("up-secret".into());
    backend.database = Some("app".into());
    let config = GatewayConfig {
        host: "127.0.0.1".into(),
        pg_port: gateway_port,
        mysql_port: 0,
        pg_authenticator: Some(Arc::new(StaticPasswordAuth::shared_password(
            "front-secret",
        ))),
        pg_backend: Some(backend),
        pool: PoolConfig {
            max_connections: 2,
            idle_capacity: 2,
            acquire_timeout: Some(Duration::from_secs(5)),
        },
        ..GatewayConfig::default()
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let running = start_with_shutdown(&config, shutdown).expect("start gateway");
    let (pg_addr, _) = running.addresses();
    let frontend_addr = pg_addr.expect("pg listener");

    // Frontend auth is enforced by the wire layer.
    let mut bad = PgClientConfig::new(frontend_addr.to_string(), "alice");
    bad.password = Some("wrong".into());
    let err = PgClient::connect(bad).err().expect("wrong password rejected");
    assert_eq!(err.state, "28P01");

    let mut frontend = PgClientConfig::new(frontend_addr.to_string(), "alice");
    frontend.password = Some("front-secret".into());
    frontend.database = Some("app".into());
    let mut client = PgClient::connect(frontend).expect("connect frontend");

    let outs = client
        .exec("CREATE TABLE pt (id INT PRIMARY KEY, name TEXT NOT NULL)")
        .expect("create");
    assert_eq!(outs.len(), 1);
    client
        .exec("INSERT INTO pt VALUES (1, 'one'), (2, 'two')")
        .expect("insert");
    let rs = expect_rows(client.exec("SELECT name FROM pt WHERE id = 1").expect("select").remove(0));
    assert_eq!(rs.rows, vec![vec![SqlValue::Utf8("one".into())]]);

    let meta = client
        .prepare("q1", "SELECT name FROM pt WHERE id = $1", &[ColType::Int32])
        .expect("prepare");
    assert_eq!(meta.param_types, vec![ColType::Int32]);
    assert_eq!(meta.result_columns.len(), 1);
    let rs = expect_rows(
        client
            .exec_prepared("q1", &[SqlValue::Int32(2)])
            .expect("execute prepared"),
    );
    assert_eq!(rs.rows, vec![vec![SqlValue::Utf8("two".into())]]);

    // Transaction status crosses the proxy wire path.
    client.exec("BEGIN").expect("begin");
    assert_eq!(client.txn_status(), b'T');
    client.exec("COMMIT").expect("commit");
    assert_eq!(client.txn_status(), b'I');

    client.close();
    drop(client);
    running.request_shutdown();
    running.wait().expect("gateway shutdown");
    upstream_shutdown.store(true, std::sync::atomic::Ordering::Release);
    upstream_thread.join().expect("upstream join").expect("upstream shutdown");
}

#[test]
fn mysql_proxy_forwards_queries_auth_and_prepared_statements() {
    let upstream_db = MemoryDatabase::new();
    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_shutdown = Arc::new(AtomicBool::new(false));
    let up_sh = upstream_shutdown.clone();
    let up_factory = upstream_db.factory();
    let upstream_thread = thread::spawn(move || {
        dendro_mywire::serve_listener_with_shutdown(
            upstream_listener,
            MyConfig {
                password: Some("up-secret".into()),
                ..MyConfig::default()
            },
            up_factory,
            up_sh,
        )
    });

    let gateway_port = free_port();
    let mut backend = MyClientConfig::new(upstream_addr.to_string(), "root");
    backend.password = Some("up-secret".into());
    backend.database = Some("app".into());
    let config = GatewayConfig {
        host: "127.0.0.1".into(),
        pg_port: 0,
        mysql_port: gateway_port,
        mysql_credential_store: Some(Arc::new(StaticPasswordAuth::shared_password(
            "front-secret",
        ))),
        mysql_backend: Some(backend),
        pool: PoolConfig {
            max_connections: 2,
            idle_capacity: 2,
            acquire_timeout: Some(Duration::from_secs(5)),
        },
        ..GatewayConfig::default()
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let running = start_with_shutdown(&config, shutdown).expect("start gateway");
    let (_, my_addr) = running.addresses();
    let frontend_addr = my_addr.expect("mysql listener");

    let mut bad = MyClientConfig::new(frontend_addr.to_string(), "root");
    bad.password = Some("wrong".into());
    let err = MyClient::connect(bad).err().expect("wrong password rejected");
    assert_eq!(err.state, "28P01");

    let mut frontend = MyClientConfig::new(frontend_addr.to_string(), "root");
    frontend.password = Some("front-secret".into());
    frontend.database = Some("app".into());
    let mut client = MyClient::connect(frontend).expect("connect frontend");

    client
        .exec("CREATE TABLE mt (id INT PRIMARY KEY, name VARCHAR(20) NOT NULL)")
        .expect("create");
    client
        .exec("INSERT INTO mt VALUES (1, 'one'), (2, 'two')")
        .expect("insert");
    let rs = expect_rows(client.exec("SELECT name FROM mt WHERE id = 1").expect("select").remove(0));
    assert_eq!(rs.rows, vec![vec![SqlValue::Utf8("one".into())]]);

    let meta = client
        .prepare("q1", "SELECT name FROM mt WHERE id = ?", &[])
        .expect("prepare");
    assert_eq!(meta.result_columns.len(), 1);
    let rs = expect_rows(
        client
            .exec_prepared("q1", &[SqlValue::Int32(2)])
            .expect("execute prepared"),
    );
    assert_eq!(rs.rows, vec![vec![SqlValue::Utf8("two".into())]]);

    client.close();
    drop(client);
    running.request_shutdown();
    running.wait().expect("gateway shutdown");
    upstream_shutdown.store(true, std::sync::atomic::Ordering::Release);
    upstream_thread.join().expect("upstream join").expect("upstream shutdown");
}

/// Upstream mock session that runs a cancellable slow statement.
struct SlowSession {
    cancel: Arc<AtomicBool>,
}

impl WireSession for SlowSession {
    fn exec(&mut self, sql: &str) -> WireResult<Vec<Output>> {
        if sql.trim().eq_ignore_ascii_case("SELECT slow") {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while std::time::Instant::now() < deadline {
                if self.cancel.load(std::sync::atomic::Ordering::Acquire) {
                    return Err(SqlError::new(
                        "57014",
                        "canceling statement due to user request",
                    ));
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
        Ok(vec![Output::Command {
            tag: "SELECT 0".into(),
            affected: 0,
        }])
    }

    fn set_dialect(&mut self, _d: SqlDialect) {}
    fn set_user(&mut self, _user: &str) {}
    fn cancel_token(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel)
    }
    fn prepare(&mut self, _name: &str, _sql: &str, _hint: &[ColType]) -> WireResult<PrepareMeta> {
        Ok(PrepareMeta::default())
    }
    fn exec_prepared(&mut self, _name: &str, _params: &[SqlValue]) -> WireResult<Output> {
        Ok(Output::Command {
            tag: "OK".into(),
            affected: 0,
        })
    }
    fn close_prepared(&mut self, _name: &str) {}
}

#[test]
fn pg_proxy_propagates_cancel_to_upstream() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_shutdown = Arc::new(AtomicBool::new(false));
    let up_sh = upstream_shutdown.clone();
    let factory: dendro_pgwire::SessionFactory = Arc::new(|| {
        Box::new(SlowSession {
            cancel: Arc::new(AtomicBool::new(false)),
        }) as Box<dyn WireSession>
    });
    let upstream_thread = thread::spawn(move || {
        dendro_pgwire::serve_listener_with_shutdown(
            upstream_listener,
            PgConfig::trust(),
            factory,
            up_sh,
        )
    });

    let gateway_port = free_port();
    let config = GatewayConfig {
        host: "127.0.0.1".into(),
        pg_port: gateway_port,
        mysql_port: 0,
        pg_backend: Some(PgClientConfig::new(upstream_addr.to_string(), "alice")),
        ..GatewayConfig::default()
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let running = start_with_shutdown(&config, shutdown).expect("start gateway");
    let frontend_addr = running.addresses().0.expect("pg listener");

    let mut client = PgClient::connect(PgClientConfig::new(frontend_addr.to_string(), "alice"))
        .expect("connect frontend");
    let cancel_handle = client.cancel_handle();
    let cancel_thread = thread::spawn(move || {
        thread::sleep(Duration::from_millis(80));
        cancel_handle.cancel().expect("send cancel");
    });
    let err = client.exec("SELECT slow").err().expect("cancel must fail query");
    assert_eq!(err.state, "57014");
    cancel_thread.join().expect("cancel thread");

    client.close();
    drop(client);
    running.request_shutdown();
    running.wait().expect("gateway shutdown");
    upstream_shutdown.store(true, std::sync::atomic::Ordering::Release);
    upstream_thread.join().expect("upstream join").expect("upstream shutdown");
}

#[test]
fn mysql_proxy_propagates_kill_query_cancel_to_upstream() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_shutdown = Arc::new(AtomicBool::new(false));
    let up_sh = upstream_shutdown.clone();
    let factory: dendro_mywire::SessionFactory = Arc::new(|| {
        Box::new(SlowSession {
            cancel: Arc::new(AtomicBool::new(false)),
        }) as Box<dyn WireSession>
    });
    let upstream_thread = thread::spawn(move || {
        dendro_mywire::serve_listener_with_shutdown(
            upstream_listener,
            MyConfig::default(),
            factory,
            up_sh,
        )
    });

    let gateway_port = free_port();
    let config = GatewayConfig {
        host: "127.0.0.1".into(),
        pg_port: 0,
        mysql_port: gateway_port,
        mysql_backend: Some(MyClientConfig::new(upstream_addr.to_string(), "root")),
        ..GatewayConfig::default()
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let running = start_with_shutdown(&config, shutdown).expect("start gateway");
    let frontend_addr = running.addresses().1.expect("mysql listener");

    let mut client =
        MyClient::connect(MyClientConfig::new(frontend_addr.to_string(), "root"))
            .expect("connect frontend");
    let cancel_handle = client.cancel_handle();
    let cancel_thread = thread::spawn(move || {
        thread::sleep(Duration::from_millis(80));
        cancel_handle.cancel().expect("send KILL QUERY");
    });
    let err = client.exec("SELECT slow").err().expect("cancel must fail query");
    assert_eq!(err.state, "57014");
    cancel_thread.join().expect("cancel thread");

    client.close();
    drop(client);
    running.request_shutdown();
    running.wait().expect("gateway shutdown");
    upstream_shutdown.store(true, std::sync::atomic::Ordering::Release);
    upstream_thread.join().expect("upstream join").expect("upstream shutdown");
}
