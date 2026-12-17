//! Upstream TLS proxy tests (PG and MySQL) using embedded test certificates.

use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use dendro_gateway::{start_with_shutdown, GatewayConfig};
use dendro_ir::wire::{Output, SqlValue, WireSession};
use dendro_mywire::client::{MyClient, MyClientConfig, MyClientTls};
use dendro_mywire::MyConfig;
use dendro_pgwire::client::{PgClient, PgClientConfig, PgClientTls};
use dendro_pgwire::PgConfig;
use dendro_session::MemoryDatabase;

const CA_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIBpTCCAUugAwIBAgIUOljbCDBOCX/G0azg0QSM17SO1CgwCgYIKoZIzj0EAwIw
IDEeMBwGA1UEAwwVZGVuZHJvLXBnd2lyZS10ZXN0LWNhMB4XDTI2MTIxMTE5NTg0
MVoXDTQ2MTIwNjE5NTg0MVowIDEeMBwGA1UEAwwVZGVuZHJvLXBnd2lyZS10ZXN0
LWNhMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEHpl9QLnOlrGMMch5DR/trOcL
RKT1ElzpE78qmCENOkBPfcLgcyNh8x4e0vC3+J6LvaY3SvG2O40JrUkC6z+jxKNj
MGEwHQYDVR0OBBYEFLrYIt4wgBobFKLNuu0RTx84Jh9gMB8GA1UdIwQYMBaAFLrY
It4wgBobFKLNuu0RTx84Jh9gMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQD
AgEGMAoGCCqGSM49BAMCA0gAMEUCIQDXyXhfIm9sHwJmaRyOpC3kGLTS6VZ/8OEp
rrL3qIvQ0gIgTy3NdnJ+tu3OgScroWctaxmplhFnMDsVRwR3N/RdKc8=
-----END CERTIFICATE-----
"#;

const SERVER_CERT_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIBxjCCAWygAwIBAgIUHQGqDI3l5jlvo1J/4V3bmYl0M4gwCgYIKoZIzj0EAwIw
IDEeMBwGA1UEAwwVZGVuZHJvLXBnd2lyZS10ZXN0LWNhMB4XDTI2MTIxMTE5NTg0
MVoXDTQ2MTIwNjE5NTg0MVowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAEnPedkwTHC5EiM9stwX/iv8M+9MU6FgYzq/vpKd60
D+nMU/NysyimWIh1B4wXPzBrXbaQVrOOI2R/ZZbL02g/aaOBjzCBjDAJBgNVHRME
AjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAaBgNVHREE
EzARgglsb2NhbGhvc3SHBH8AAAEwHQYDVR0OBBYEFMEzhBgOgp7JE9AqrIgNnEyv
aP9MMB8GA1UdIwQYMBaAFLrYIt4wgBobFKLNuu0RTx84Jh9gMAoGCCqGSM49BAMC
A0gAMEUCICASxGknttTxGsAGuaEvy4fgMeMXBuKzmz6wOARa/hlLAiEAluGht7iY
RaKFHpMfb5AwG2H16ZSOmixekFEHxYqJf5Y=
-----END CERTIFICATE-----
"#;

const SERVER_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgKxTcyAUH8mpw/q4X
zJ4varB4Hgcig0jW9zYzLScw+buhRANCAASc952TBMcLkSIz2y3Bf+K/wz70xToW
BjOr++kp3rQP6cxT83KzKKZYiHUHjBc/MGtdtpBWs44jZH9llsvTaD9p
-----END PRIVATE KEY-----
"#;

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("addr").port()
}

#[test]
fn pg_proxy_supports_tls_upstream() {
    let db = MemoryDatabase::new();
    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_shutdown = Arc::new(AtomicBool::new(false));
    let up_sh = upstream_shutdown.clone();
    let factory = db.factory();
    let server_tls = dendro_pgwire::tls::server_config_from_pem(
        SERVER_CERT_PEM.as_bytes(),
        SERVER_KEY_PEM.as_bytes(),
    )
    .expect("server tls");
    let upstream_thread = thread::spawn(move || {
        dendro_pgwire::serve_listener_with_shutdown(
            upstream_listener,
            PgConfig {
                password: Some("up-secret".into()),
                tls: Some(server_tls),
                ..PgConfig::trust()
            },
            factory,
            up_sh,
        )
    });

    let client_tls = dendro_pgwire::tls::client_config_from_pem(CA_PEM.as_bytes()).expect("ca");
    let mut backend = PgClientConfig::new(upstream_addr.to_string(), "alice");
    backend.password = Some("up-secret".into());
    backend.tls = Some(PgClientTls {
        config: client_tls,
        required: true,
    });
    let config = GatewayConfig {
        host: "127.0.0.1".into(),
        pg_port: free_port(),
        mysql_port: 0,
        pg_backend: Some(backend),
        ..GatewayConfig::default()
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let running = start_with_shutdown(&config, shutdown).expect("start gateway");
    let frontend_addr = running.addresses().0.expect("pg listener");

    let mut client =
        PgClient::connect(PgClientConfig::new(frontend_addr.to_string(), "alice"))
            .expect("connect frontend");
    client.exec("CREATE TABLE tls_t (id INT PRIMARY KEY, v TEXT)").expect("create");
    client.exec("INSERT INTO tls_t VALUES (1, 'secure')").expect("insert");
    let outs = client.exec("SELECT v FROM tls_t WHERE id = 1").expect("select");
    match outs.into_iter().next() {
        Some(Output::Rows(rs)) => assert_eq!(rs.rows, vec![vec![SqlValue::Utf8("secure".into())]]),
        other => panic!("expected rows, got {other:?}"),
    }
    client.close();
    drop(client);
    running.request_shutdown();
    running.wait().expect("gateway shutdown");
    upstream_shutdown.store(true, Ordering::Release);
    upstream_thread.join().expect("join").expect("upstream shutdown");
}

#[test]
fn mysql_proxy_supports_tls_upstream() {
    let db = MemoryDatabase::new();
    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_shutdown = Arc::new(AtomicBool::new(false));
    let up_sh = upstream_shutdown.clone();
    let factory = db.factory();
    let server_tls = dendro_mywire::tls::server_config_from_pem(
        SERVER_CERT_PEM.as_bytes(),
        SERVER_KEY_PEM.as_bytes(),
    )
    .expect("server tls");
    let upstream_thread = thread::spawn(move || {
        dendro_mywire::serve_listener_with_shutdown(
            upstream_listener,
            MyConfig {
                password: Some("up-secret".into()),
                tls: Some(server_tls),
                ..MyConfig::default()
            },
            factory,
            up_sh,
        )
    });

    let client_tls = dendro_mywire::tls::client_config_from_pem(CA_PEM.as_bytes()).expect("ca");
    let mut backend = MyClientConfig::new(upstream_addr.to_string(), "root");
    backend.password = Some("up-secret".into());
    backend.tls = Some(MyClientTls {
        config: client_tls,
        required: true,
    });
    let config = GatewayConfig {
        host: "127.0.0.1".into(),
        pg_port: 0,
        mysql_port: free_port(),
        mysql_backend: Some(backend),
        ..GatewayConfig::default()
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let running = start_with_shutdown(&config, shutdown).expect("start gateway");
    let frontend_addr = running.addresses().1.expect("mysql listener");

    let mut client =
        MyClient::connect(MyClientConfig::new(frontend_addr.to_string(), "root"))
            .expect("connect frontend");
    client
        .exec("CREATE TABLE tls_mt (id INT PRIMARY KEY, v VARCHAR(20))")
        .expect("create");
    client
        .exec("INSERT INTO tls_mt VALUES (1, 'secure')")
        .expect("insert");
    let outs = client.exec("SELECT v FROM tls_mt WHERE id = 1").expect("select");
    match outs.into_iter().next() {
        Some(Output::Rows(rs)) => assert_eq!(rs.rows, vec![vec![SqlValue::Utf8("secure".into())]]),
        other => panic!("expected rows, got {other:?}"),
    }
    client.close();
    drop(client);
    running.request_shutdown();
    running.wait().expect("gateway shutdown");
    upstream_shutdown.store(true, Ordering::Release);
    upstream_thread.join().expect("join").expect("upstream shutdown");
}
