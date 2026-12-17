use dendro_gateway::{start_with_shutdown, GatewayConfig};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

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
