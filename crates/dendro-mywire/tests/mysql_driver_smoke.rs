//! 真实驱动冒烟：PyMySQL 完成 handshake/mysql_native_password + COM_QUERY。
//!
//! 无 pymysql 的环境跳过（CI 用 venv 安装后启用）。

use std::process::{Command, Stdio};

use dendro_mywire::tls::server_config_from_pem;
use dendro_mywire::{MyConfig, MyServer};
use dendro_ir::wire::{
    ColType, ColumnMeta, Output, PrepareMeta, RecordSet, SqlValue, WireResult, WireSession,
};
use dendro_ir::wire::SqlError;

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

struct Mock;

impl WireSession for Mock {
    fn exec(&mut self, sql: &str) -> WireResult<Vec<Output>> {
        if sql.trim().to_ascii_lowercase().starts_with("select 1") {
            Ok(vec![Output::Rows(RecordSet {
                columns: vec![ColumnMeta {
                    name: "1".into(),
                    ty: ColType::Int32,
                }],
                rows: vec![vec![SqlValue::Int32(1)]],
            })])
        } else {
            Ok(vec![Output::Command {
                tag: "OK".into(),
                affected: 0,
            }])
        }
    }
    fn prepare(&mut self, _name: &str, _sql: &str, _hint: &[ColType]) -> WireResult<PrepareMeta> {
        Err(SqlError::new("08S01", "not used"))
    }
    fn exec_prepared(&mut self, _name: &str, _params: &[SqlValue]) -> WireResult<Output> {
        Err(SqlError::new("08S01", "not used"))
    }
    fn close_prepared(&mut self, _name: &str) {}
}

const PY: &str = r#"
import sys
import pymysql
port = int(sys.argv[1])
conn = pymysql.connect(
    host='127.0.0.1', port=port, user='root', password='secret',
    database='app', charset='utf8mb4', connect_timeout=5,
)
cur = conn.cursor()
cur.execute('SELECT 1')
print('ROW', cur.fetchone()[0])
cur.execute('SELECT 1 AS x')
print('ROWS', cur.fetchall())
conn.close()
"#;

fn have_pymysql() -> bool {
    Command::new("python3")
        .args(["-c", "import pymysql"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[test]
fn pymysql_connects_and_queries() {
    if !have_pymysql() {
        eprintln!("pymysql not installed; skipping driver smoke");
        return;
    }
    let cfg = MyConfig {
        password: Some("secret".into()),
        ..MyConfig::default()
    };
    let server = MyServer::bind("127.0.0.1:0", cfg, std::sync::Arc::new(|| {
        Box::new(Mock) as Box<dyn WireSession>
    }))
    .expect("bind");
    let port = server.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        let _ = server.run();
    });

    let out = Command::new("python3")
        .args(["-c", PY, &port.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run python3");
    assert!(
        out.status.success(),
        "pymysql failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("ROW 1"), "unexpected output: {stdout}");
    assert!(stdout.contains("ROWS ((1,),)"), "unexpected rows: {stdout}");
}

const PY_TLS: &str = r#"
import sys
import pymysql
port = int(sys.argv[1])
ca = sys.argv[2]
conn = pymysql.connect(
    host='127.0.0.1', port=port, user='root', password='secret',
    database='app', charset='utf8mb4', connect_timeout=5,
    ssl={'ca': ca, 'check_hostname': True},
)
cur = conn.cursor()
cur.execute('SELECT 1')
print('ROW', cur.fetchone()[0])
conn.close()
"#;

/// PyMySQL `ssl={'ca': ...}`：CLIENT_SSL 升级后握手与查询。
#[test]
fn pymysql_connects_over_tls() {
    if !have_pymysql() {
        eprintln!("pymysql not installed; skipping driver smoke");
        return;
    }
    let dir = std::env::temp_dir().join(format!("dendro-my-tls-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tls dir");
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, CA_PEM).expect("ca");
    let cfg = MyConfig {
        password: Some("secret".into()),
        tls: Some(server_config_from_pem(
            SERVER_CERT_PEM.as_bytes(),
            SERVER_KEY_PEM.as_bytes(),
        )
        .expect("server tls")),
        ..MyConfig::default()
    };
    let server = MyServer::bind("127.0.0.1:0", cfg, std::sync::Arc::new(|| {
        Box::new(Mock) as Box<dyn WireSession>
    }))
    .expect("bind");
    let port = server.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        let _ = server.run();
    });

    let out = Command::new("python3")
        .args(["-c", PY_TLS, &port.to_string(), ca.to_str().expect("utf8")])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run python3");
    assert!(
        out.status.success(),
        "pymysql tls failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("ROW 1"));
}
