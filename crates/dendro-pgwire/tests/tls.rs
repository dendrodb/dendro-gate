//! Optional TLS for the PostgreSQL wire server (TODO SQ2).
//!
//! 覆盖路径：rustls 客户端 → SSLRequest 回 'S' → TLS 握手 → startup/认证 →
//! 简单 Query → DataRow。客户端与服务端都用本仓的 rustls（ring 后端）。
//!
//! **不覆盖**（不宣称客户端兼容）：libpq/psql/JDBC 冒烟、客户端证书（mTLS）、
//! SNI 多证书选择、证书热轮换。

use std::io::{Read, Write};
use std::net::Shutdown;
mod common;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use dendro_pgwire::tls::{server_config_from_pem, server_config_from_pem_files};
use dendro_pgwire::PgConfig;
use dendro_ir::wire::{
    ColType, ColumnMeta, Output, PrepareMeta, RecordSet, SqlValue, WireResult, WireSession,
};

const PROTOCOL_3: i32 = 196608;
const SSL_REQUEST: i32 = 80877103;

/// 测试根 CA（自签，SAN 覆盖 leaf；有效期 20 年）。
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

/// 最简单的 mock：任何查询都回一行 `x int4 = 1`。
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
        Ok(PrepareMeta {
            param_types: vec![],
            result_columns: vec![ColumnMeta {
                name: "x".into(),
                ty: ColType::Int32,
            }],
        })
    }
    fn exec_prepared(&mut self, _name: &str, _params: &[SqlValue]) -> WireResult<Output> {
        Ok(Output::Rows(RecordSet {
            columns: vec![ColumnMeta {
                name: "x".into(),
                ty: ColType::Int32,
            }],
            rows: vec![vec![SqlValue::Int32(1)]],
        }))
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

fn startup_frame(user: &str, database: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend(PROTOCOL_3.to_be_bytes());
    for (key, value) in [("user", user), ("database", database)] {
        payload.extend(key.as_bytes());
        payload.push(0);
        payload.extend(value.as_bytes());
        payload.push(0);
    }
    payload.push(0);
    let mut frame = ((payload.len() + 4) as i32).to_be_bytes().to_vec();
    frame.extend(payload);
    frame
}

fn ssl_request_frame() -> Vec<u8> {
    let mut frame = 8i32.to_be_bytes().to_vec();
    frame.extend(SSL_REQUEST.to_be_bytes());
    frame
}

fn fe(tag: u8, payload: Vec<u8>) -> Vec<u8> {
    let mut frame = vec![tag];
    frame.extend(((payload.len() + 4) as i32).to_be_bytes());
    frame.extend(payload);
    frame
}

fn read_frame<R: Read>(r: &mut R) -> (u8, Vec<u8>) {
    let mut head = [0u8; 5];
    r.read_exact(&mut head).expect("frame header");
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    let mut payload = vec![0u8; len - 4];
    r.read_exact(&mut payload).expect("frame payload");
    (head[0], payload)
}

fn read_until_ready<R: Read>(r: &mut R) -> Vec<(u8, Vec<u8>)> {
    let mut msgs = Vec::new();
    loop {
        let (tag, payload) = read_frame(r);
        msgs.push((tag, payload));
        if tag == b'Z' {
            return msgs;
        }
    }
}

/// 单列表 DataRow 的文本值（Mock 只回 Int32 单列）。
fn data_row_value(payload: &[u8]) -> String {
    let ncols = i16::from_be_bytes([payload[0], payload[1]]);
    assert_eq!(ncols, 1);
    let len = i32::from_be_bytes([payload[2], payload[3], payload[4], payload[5]]);
    assert!(len >= 0);
    String::from_utf8(payload[6..6 + len as usize].to_vec()).expect("utf8 cell")
}

#[test]
fn ssl_request_upgrades_to_tls_and_serves_query() {
    let (mut raw, server) = common::socket_pair().expect("pair");
    raw.set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");

    let mut cfg = PgConfig::trust();
    cfg.tls = Some(tls_server_config());
    let worker =
        thread::spawn(move || dendro_pgwire::handle_connection(server, Box::new(Mock), cfg));

    // 1. SSLRequest → 原始 'S'（TLS 之前，无长度前缀）
    raw.write_all(&ssl_request_frame()).expect("ssl request");
    let mut answer = [0u8; 1];
    raw.read_exact(&mut answer).expect("ssl answer");
    assert_eq!(&answer, b"S", "TLS-enabled server accepts SSLRequest");

    // 2. TLS 握手 + startup/认证
    let name = rustls::pki_types::ServerName::try_from("localhost".to_string()).expect("name");
    let conn = rustls::ClientConnection::new(tls_client_config(), name).expect("client conn");
    let mut tls = rustls::StreamOwned::new(conn, raw);
    tls.write_all(&startup_frame("alice", "app"))
        .expect("startup over tls");
    tls.flush().expect("flush startup");

    let startup = read_until_ready(&mut tls);
    let tags: Vec<u8> = startup.iter().map(|(tag, _)| *tag).collect();
    assert_eq!(
        tags.first(),
        Some(&b'R'),
        "AuthenticationOk first: {tags:?}"
    );
    assert!(tags.contains(&b'S'), "ParameterStatus: {tags:?}");
    assert!(tags.contains(&b'K'), "BackendKeyData: {tags:?}");
    assert_eq!(tags.last(), Some(&b'Z'), "ReadyForQuery: {tags:?}");
    let auth_ok = startup.iter().find(|(tag, _)| *tag == b'R').unwrap();
    assert_eq!(auth_ok.1, [0, 0, 0, 0], "trust auth: AuthenticationOk");

    // 3. 简单查询走同一 TLS 连接
    tls.write_all(&fe(b'Q', b"SELECT 1\0".to_vec()))
        .expect("query over tls");
    tls.flush().expect("flush query");
    let query = read_until_ready(&mut tls);
    let tags: Vec<u8> = query.iter().map(|(tag, _)| *tag).collect();
    assert_eq!(
        tags,
        vec![b'T', b'D', b'C', b'Z'],
        "RowDescription/DataRow/CommandComplete/ReadyForQuery"
    );
    let row = query.iter().find(|(tag, _)| *tag == b'D').unwrap();
    assert_eq!(data_row_value(&row.1), "1");

    // 4. 正常 Terminate → 服务端线程干净结束
    tls.write_all(&fe(b'X', vec![])).expect("terminate");
    tls.flush().expect("flush terminate");
    let result = worker.join().expect("worker must not panic");
    assert!(result.is_ok(), "clean TLS session: {result:?}");
}

#[test]
fn tls_handshake_failure_closes_without_panic() {
    let (mut raw, server) = common::socket_pair().expect("pair");
    raw.set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");

    let mut cfg = PgConfig::trust();
    cfg.tls = Some(tls_server_config());
    let worker =
        thread::spawn(move || dendro_pgwire::handle_connection(server, Box::new(Mock), cfg));

    raw.write_all(&ssl_request_frame()).expect("ssl request");
    let mut answer = [0u8; 1];
    raw.read_exact(&mut answer).expect("ssl answer");
    assert_eq!(&answer, b"S");

    // 不是 ClientHello 的垃圾字节，随后半关闭写端 → rustls 必须报错并退出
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
fn pem_file_helper_builds_config_and_rejects_empty_input() {
    let dir = std::env::temp_dir().join(format!(
        "dendro-pgwire-tls-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let cert = dir.join("server.crt");
    let key = dir.join("server.key");
    std::fs::write(&cert, SERVER_CERT_PEM).expect("write cert");
    std::fs::write(&key, SERVER_KEY_PEM).expect("write key");

    let cfg = server_config_from_pem_files(&cert, &key).expect("file helper");
    let _ = Arc::strong_count(&cfg);
    let _ = std::fs::remove_dir_all(&dir);

    assert!(server_config_from_pem(b"", b"").is_err());
    assert!(server_config_from_pem(SERVER_CERT_PEM.as_bytes(), b"not a key").is_err());
}

#[test]
fn default_config_has_no_tls() {
    assert!(PgConfig::default().tls.is_none());
    assert!(PgConfig::trust().tls.is_none());
}
