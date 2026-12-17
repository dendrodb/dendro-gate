use std::io;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use dendro_ir::wire::{SqlDialect, WireSession};
use dendro_pgwire::client::PgClientConfig;
use dendro_pgwire::PgConfig;
use dendro_session::auth::{AuthProvider, AuthRequest, StaticPasswordAuth};
use dendro_session::{
    BackendConfig, ConnectionPool, MemoryDatabase, PoolConfig, ProxySession,
};

fn start_pg_upstream() -> (String, Arc<AtomicBool>, thread::JoinHandle<io::Result<()>>) {
    let db = MemoryDatabase::new();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let addr = listener.local_addr().unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let sh = shutdown.clone();
    let factory = db.factory();
    let handle = thread::spawn(move || {
        dendro_pgwire::serve_listener_with_shutdown(
            listener,
            PgConfig::trust(),
            factory,
            sh,
        )
    });
    (addr.to_string(), shutdown, handle)
}

#[test]
fn pool_reuses_returns_times_out_and_reports_stats() {
    let (addr, shutdown, handle) = start_pg_upstream();
    let pool = Arc::new(ConnectionPool::new(
        BackendConfig::Pg(PgClientConfig::new(addr, "alice")),
        PoolConfig {
            max_connections: 1,
            idle_capacity: 1,
            acquire_timeout: Some(Duration::from_millis(120)),
        },
    ));

    let mut conn = pool.checkout().expect("first checkout");
    conn.session_mut()
        .exec("CREATE TABLE pool_t (id INT PRIMARY KEY)")
        .expect("create");
    let stats = pool.stats();
    assert_eq!(stats.active, 1);
    assert_eq!(stats.idle, 0);
    assert_eq!(stats.created, 1);

    // Pool at max: a second checkout waits and times out with SQLSTATE 53300.
    let err = match pool.checkout() {
        Ok(_) => panic!("checkout should time out"),
        Err(err) => err,
    };
    assert_eq!(err.state, "53300");
    assert_eq!(pool.stats().timeouts, 1);

    // Return: reset + idle; next checkout reuses the same backend connection.
    drop(conn);
    let stats = pool.stats();
    assert_eq!(stats.active, 0);
    assert_eq!(stats.idle, 1);
    assert_eq!(stats.created, 1);

    let mut reused = pool.checkout().expect("reused checkout");
    assert_eq!(pool.stats().created, 1);
    reused
        .session_mut()
        .exec("INSERT INTO pool_t VALUES (1)")
        .expect("insert on reused connection");
    drop(reused);
    pool.close();
    assert!(pool.checkout().is_err());

    shutdown.store(true, Ordering::Release);
    handle.join().expect("join").expect("upstream shutdown");
}

#[test]
fn proxy_rejects_cross_dialect_without_connect_and_honors_cancel_token() {
    let pool = Arc::new(ConnectionPool::new(
        BackendConfig::Pg(PgClientConfig::new("127.0.0.1:1", "alice")),
        PoolConfig::default(),
    ));
    let mut session = ProxySession::new(pool);
    session.set_dialect(SqlDialect::MySql);
    let err = session.exec("SELECT 1").err().expect("cross dialect rejected");
    assert_eq!(err.state, "0A000");

    session.set_dialect(SqlDialect::Pg);
    session
        .cancel_token()
        .store(true, Ordering::Release);
    let err = session.exec("SELECT 1").err().expect("cancel rejected");
    assert_eq!(err.state, "57014");
}

#[test]
fn auth_provider_abstraction_adapts_to_wire_hooks() {
    let auth = StaticPasswordAuth::shared_password("secret");
    let req = AuthRequest {
        user: "alice",
        database: Some("app"),
        credential: Some("secret"),
        mechanism: "cleartext",
    };
    assert!(auth.authenticate(&req).is_ok());
    let bad = AuthRequest {
        credential: Some("wrong"),
        ..req
    };
    assert_eq!(auth.authenticate(&bad).unwrap_err().state, "28P01");

    use dendro_pgwire::PasswordAuthenticator;
    assert!(auth.verify("alice", Some("app"), "secret"));
    assert!(!auth.verify("alice", Some("app"), "wrong"));
    assert_eq!(auth.password_for("alice", Some("app")).as_deref(), Some("secret"));

    let trust = StaticPasswordAuth::trust();
    assert!(trust
        .authenticate(&AuthRequest {
            user: "any",
            database: None,
            credential: None,
            mechanism: "trust",
        })
        .is_ok());

}
