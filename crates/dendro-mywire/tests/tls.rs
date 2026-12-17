//! Optional TLS for the MySQL wire server (TODO SQ19).
//!
//! 覆盖路径：rustls 客户端 → 读 greeting（含 CLIENT_SSL）→ 32B SSLRequest →
//! 同连接原位 TLS 升级（无文本应答字节）→ HandshakeResponse41（trust /
//! native password）→ OK → COM_QUERY → 文本结果集一行。
//!
//! **不覆盖**（不宣称客户端兼容）：mysql client/Connector/J 冒烟、客户端证书
//! （mTLS）、SNI 多证书选择、证书热轮换。

use std::io::{Read, Write};
use std::net::Shutdown;
use std::net::TcpStream;
mod common;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use dendro_mywire::auth::scramble_token;
use dendro_mywire::codec::{
    CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION, CLIENT_SSL, DEFAULT_MAX_ALLOWED_PACKET,
};
use dendro_mywire::rustls;
use dendro_mywire::tls::server_config_from_pem;
use dendro_mywire::{handle_connection, MyConfig};
use dendro_ir::wire::{
    ColType, ColumnMeta, Output, PrepareMeta, RecordSet, SqlValue, WireResult, WireSession,
};

/// 测试根 CA（自签；与 dendro-pgwire/tests/tls.rs 同一份测试证书）。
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

/// leaf 证书（CN/SAN = localhost, 127.0.0.1，由 CA 签发）。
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

/// leaf 私钥（PKCS#8，仅测试用）。
const SERVER_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgKxTcyAUH8mpw/q4X
zJ4varB4Hgcig0jW9zYzLScw+buhRANCAASc952TBMcLkSIz2y3Bf+K/wz70xToW
BjOr++kp3rQP6cxT83KzKKZYiHUHjBc/MGtdtpBWs44jZH9llsvTaD9p
-----END PRIVATE KEY-----
"#;

/// 最简单 mock：任何查询回一行 `x int4 = 1`（文本协议编码为 "1"）。
struct Mock;

impl WireSession for Mock {
    fn exec(&mut self, _sql: &str) -> WireResult<Vec<Output>> {
        Ok(vec![Output::Rows(RecordSet {
            columns: vec![ColumnMeta {
                name: "x".into(),
                ty: ColType::Int32,
            }],
            rows: vec![vec![SqlValue::Int32(1)]],
        })])
    }
    fn prepare(&mut self, _name: &str, _sql: &str, _hint: &[ColType]) -> WireResult<PrepareMeta> {
        Err(dendro_ir::wire::SqlError::new("08S01", "not used"))
    }
    fn exec_prepared(&mut self, _name: &str, _params: &[SqlValue]) -> WireResult<Output> {
        Err(dendro_ir::wire::SqlError::new("08S01", "not used"))
    }
    fn close_prepared(&mut self, _name: &str) {}
}

fn tls_server_config() -> Arc<rustls::ServerConfig> {
    server_config_from_pem(SERVER_CERT_PEM.as_bytes(), SERVER_KEY_PEM.as_bytes())
        .expect("valid embedded cert/key")
}

fn tls_client_config() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut CA_PEM.as_bytes()) {
        roots.add(cert.expect("CA pem")).expect("add root");
    }
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth(),
    )
}

fn tls_client(raw: TcpStream) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
    let name = rustls::pki_types::ServerName::try_from("localhost".to_string()).expect("name");
    let conn = rustls::ClientConnection::new(tls_client_config(), name).expect("client conn");
    rustls::StreamOwned::new(conn, raw)
}

fn read_packet<R: Read>(r: &mut R) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr).expect("packet header");
    let len = hdr[0] as usize | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).expect("packet payload");
    (hdr[3], payload)
}

fn write_packet<W: Write>(w: &mut W, seq: u8, payload: &[u8]) {
    let mut frame = Vec::with_capacity(payload.len() + 4);
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes()[..3]);
    frame.push(seq);
    frame.extend_from_slice(payload);
    w.write_all(&frame).expect("write packet");
}

/// greeting 中宣告的 capability（低 16 位 / 高 16 位分别编码）。
fn greeting_caps(greeting: &[u8]) -> u32 {
    let ver_end = greeting
        .iter()
        .position(|b| *b == 0)
        .expect("server version");
    let mut pos = ver_end + 1 + 4 + 8 + 1; // conn id + scramble part1 + filler
    let lo = u16::from_le_bytes([greeting[pos], greeting[pos + 1]]) as u32;
    pos += 2 + 1 + 2; // capabilities low + charset + status
    let hi = u16::from_le_bytes([greeting[pos], greeting[pos + 1]]) as u32;
    lo | (hi << 16)
}

fn greeting_scramble(greeting: &[u8]) -> [u8; 20] {
    let ver_end = greeting
        .iter()
        .position(|b| *b == 0)
        .expect("server version");
    let mut pos = ver_end + 1 + 4; // conn id
    let part1: [u8; 8] = greeting[pos..pos + 8].try_into().expect("part1");
    pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10; // filler/caps/charset/status/caps/authlen/reserved
    let part2: [u8; 12] = greeting[pos..pos + 12].try_into().expect("part2");
    let mut scramble = [0u8; 20];
    scramble[..8].copy_from_slice(&part1);
    scramble[8..].copy_from_slice(&part2);
    scramble
}

/// 32B SSLRequest：caps + max_packet + charset + 23B reserved。
fn ssl_request() -> Vec<u8> {
    let caps = CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_SSL;
    let mut p = Vec::with_capacity(32);
    p.extend_from_slice(&caps.to_le_bytes());
    p.extend_from_slice(&(DEFAULT_MAX_ALLOWED_PACKET as u32).to_le_bytes());
    p.push(45);
    p.extend_from_slice(&[0u8; 23]);
    p
}

/// HandshakeResponse41（SECURE_CONNECTION 1B 长度前缀的 auth token）。
fn handshake_response(token: &[u8], with_ssl: bool) -> Vec<u8> {
    let mut caps = CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION;
    if with_ssl {
        caps |= CLIENT_SSL;
    }
    let mut p = Vec::new();
    p.extend_from_slice(&caps.to_le_bytes());
    p.extend_from_slice(&(DEFAULT_MAX_ALLOWED_PACKET as u32).to_le_bytes());
    p.push(45); // utf8mb4_general_ci
    p.extend_from_slice(&[0u8; 23]);
    p.extend_from_slice(b"root");
    p.push(0);
    p.push(token.len() as u8);
    p.extend_from_slice(token);
    p
}

fn spawn(cfg: MyConfig) -> (TcpStream, thread::JoinHandle<std::io::Result<()>>) {
    let (client, server) = common::socket_pair().expect("pair");
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    let worker = thread::spawn(move || handle_connection(server, Box::new(Mock), cfg));
    (client, worker)
}

fn read_lenenc_bytes<'a>(p: &'a [u8], pos: &mut usize) -> &'a [u8] {
    let first = p[*pos];
    *pos += 1;
    let n = match first {
        0xFC => {
            let v = u16::from_le_bytes([p[*pos], p[*pos + 1]]) as usize;
            *pos += 2;
            v
        }
        0xFD => {
            let v =
                p[*pos] as usize | ((p[*pos + 1] as usize) << 8) | ((p[*pos + 2] as usize) << 16);
            *pos += 3;
            v
        }
        v => v as usize,
    };
    let s = &p[*pos..*pos + n];
    *pos += n;
    s
}

/// ColumnDefinition41 的 name 字段（catalog/schema/table/org_table/name）。
fn column_name(column: &[u8]) -> Vec<u8> {
    let mut pos = 0;
    let mut name = Vec::new();
    for i in 0..5 {
        let s = read_lenenc_bytes(column, &mut pos);
        if i == 4 {
            name = s.to_vec();
        }
    }
    name
}

/// 文本行首列值（mock 只回 Int32 单列）。
fn row_value(row: &[u8]) -> Vec<u8> {
    let mut pos = 0;
    read_lenenc_bytes(row, &mut pos).to_vec()
}

#[test]
fn ssl_request_upgrades_to_tls_and_serves_query() {
    let cfg = MyConfig {
        tls: Some(tls_server_config()),
        ..Default::default()
    };
    let (mut raw, worker) = spawn(cfg);

    // 1. greeting 宣告 CLIENT_SSL（seq 0）
    let (seq, greeting) = read_packet(&mut raw);
    assert_eq!(seq, 0);
    let caps = greeting_caps(&greeting);
    assert_ne!(
        caps & CLIENT_SSL,
        0,
        "TLS-configured greeting advertises CLIENT_SSL"
    );

    // 2. 32B SSLRequest（seq 1）；MySQL 升级没有文本应答字节
    write_packet(&mut raw, 1, &ssl_request());

    // 3. TLS 握手 + HandshakeResponse41（seq 2，trust = 空 token）
    let mut tls = tls_client(raw);
    write_packet(&mut tls, 2, &handshake_response(&[], true));
    let (seq, ok) = read_packet(&mut tls);
    assert_eq!(seq, 3, "server OK continues client seq + 1");
    assert_eq!(ok[0], 0x00, "AuthenticationOk over TLS");

    // 4. COM_QUERY 走同一 TLS 连接
    write_packet(
        &mut tls,
        0,
        &[0x03, b's', b'e', b'l', b'e', b'c', b't', b' ', b'1'],
    );
    let (seq, column_count) = read_packet(&mut tls);
    assert_eq!(seq, 1);
    assert_eq!(column_count, vec![1], "one column");
    let (_, column) = read_packet(&mut tls);
    assert_eq!(column[0], 0x03, "ColumnDefinition41");
    assert_eq!(column_name(&column), b"x");
    let (_, eof) = read_packet(&mut tls);
    assert_eq!(eof[0], 0xFE, "EOF after columns");
    let (_, row) = read_packet(&mut tls);
    assert_eq!(row[0], 0x01, "lenenc row length 1");
    assert_eq!(row_value(&row), b"1", "text value of mock Int32(1)");
    let (_, eof) = read_packet(&mut tls);
    assert_eq!(eof[0], 0xFE, "EOF after rows");

    // 5. COM_QUIT → 服务端线程干净结束
    write_packet(&mut tls, 0, &[0x01]);
    let result = worker.join().expect("worker must not panic");
    assert!(result.is_ok(), "clean TLS session: {result:?}");
}

#[test]
fn native_password_over_tls_is_accepted() {
    let cfg = MyConfig {
        password: Some("secret".into()),
        tls: Some(tls_server_config()),
        ..Default::default()
    };
    let (mut raw, worker) = spawn(cfg);

    let (_, greeting) = read_packet(&mut raw);
    let scramble = greeting_scramble(&greeting);
    let token = scramble_token("secret", &scramble);
    write_packet(&mut raw, 1, &ssl_request());

    let mut tls = tls_client(raw);
    write_packet(&mut tls, 2, &handshake_response(&token, true));
    let (_, ok) = read_packet(&mut tls);
    assert_eq!(ok[0], 0x00, "native password accepted over TLS");

    write_packet(&mut tls, 0, &[0x01]);
    let result = worker.join().expect("worker must not panic");
    assert!(result.is_ok(), "clean TLS session: {result:?}");
}

#[test]
fn plaintext_handshake_does_not_advertise_ssl() {
    let (mut raw, worker) = spawn(MyConfig::default());
    let (seq, greeting) = read_packet(&mut raw);
    assert_eq!(seq, 0);
    let caps = greeting_caps(&greeting);
    assert_eq!(caps & CLIENT_SSL, 0, "no CLIENT_SSL without TLS config");

    write_packet(&mut raw, 1, &handshake_response(&[], false));
    let (seq, ok) = read_packet(&mut raw);
    assert_eq!(seq, 2);
    assert_eq!(ok[0], 0x00, "plaintext handshake still works");

    write_packet(&mut raw, 0, &[0x01]);
    worker
        .join()
        .expect("worker")
        .expect("clean plaintext session");
}

#[test]
fn ssl_request_without_tls_config_still_errors_1043() {
    let (mut raw, worker) = spawn(MyConfig::default());
    let (_, greeting) = read_packet(&mut raw);
    assert_eq!(greeting_caps(&greeting) & CLIENT_SSL, 0);

    write_packet(&mut raw, 1, &ssl_request());
    let (seq, err) = read_packet(&mut raw);
    assert_eq!(seq, 2);
    assert_eq!(err[0], 0xFF, "ERR packet");
    assert_eq!(u16::from_le_bytes([err[1], err[2]]), 1043);
    assert_eq!(&err[4..9], b"08S01");

    worker
        .join()
        .expect("worker")
        .expect("ERR then clean close");
}

#[test]
fn bad_tls_handshake_closes_without_panic() {
    let cfg = MyConfig {
        tls: Some(tls_server_config()),
        ..Default::default()
    };
    let (mut raw, worker) = spawn(cfg);

    let _ = read_packet(&mut raw); // greeting
    write_packet(&mut raw, 1, &ssl_request());

    // 不是 ClientHello 的垃圾字节 → rustls 必须报错退出（不能 panic）
    raw.write_all(&[0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0x02, 0x03])
        .expect("garbage");
    raw.shutdown(Shutdown::Write).expect("shutdown write");
    let _ = raw.read_to_end(&mut Vec::new());

    let result = worker.join().expect("server thread must not panic");
    assert!(
        result.is_err(),
        "TLS handshake failure must surface as an error, got {result:?}"
    );
}

#[test]
fn default_config_has_no_tls() {
    assert!(MyConfig::default().tls.is_none());
}

#[test]
fn pem_helper_rejects_empty_input() {
    assert!(server_config_from_pem(b"", b"").is_err());
    assert!(server_config_from_pem(SERVER_CERT_PEM.as_bytes(), b"not a key").is_err());
}
