//! PG server auth methods aligned with PostgreSQL: md5, SCRAM-SHA-256,
//! SASL OAUTHBEARER, and mTLS client-certificate (`cert`) authentication.

use std::net::TcpListener;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::thread;

use dendro_ir::wire::{
    ColType, ColumnMeta, Output, PrepareMeta, RecordSet, SqlValue, WireResult, WireSession,
};
use dendro_pgwire::client::{PgClient, PgClientConfig};
use dendro_pgwire::{
    OAuthValidator, PgAuthMethod, PgConfig, StaticOAuthValidator, StaticPasswordStore,
};

const CA_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIDHTCCAgWgAwIBAgIUJxsLvK5ylgpStqGdFKldBkW4ljMwDQYJKoZIhvcNAQEL
BQAwHjEcMBoGA1UEAwwTZGVuZHJvLWF1dGgtdGVzdC1jYTAeFw0yNjEyMTcwODM2
MjVaFw0zNjEyMTQwODM2MjVaMB4xHDAaBgNVBAMME2RlbmRyby1hdXRoLXRlc3Qt
Y2EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQChfK3/lhAXhnBG1RFA
TUx3jGQvVhyvI1niC2WoTSqcbMpQOwEemtnCte6gMr23NNREFoMlFLAHTVz3Oyo0
6oFis/BfPf/Z4CN3/ewIJdfJVkV1N8yL+gMIEeUO/WrE4fO3JYRmlSzCw222xbZu
XTTgOD8GPymXQyENMfH1jTE0O3DpgRYcKRRZuk77n50vzi/t0j9Ue1nRKNPHjFFj
XyT1LCjvXbKJ0Zec61/UdSWELEFikby7Pjj6zbwKcDRbyeHbyLeNXrKxH7xQ/qBt
MajDGENqL5X+b/Efi4n+ZFpZ6uYDJCE0nWqQtv6+GVZWtiq9dlWChK7SrwXX/V/i
uz/vAgMBAAGjUzBRMB0GA1UdDgQWBBST2nyViC2VC601TxQnSSK0Lo6ZnDAfBgNV
HSMEGDAWgBST2nyViC2VC601TxQnSSK0Lo6ZnDAPBgNVHRMBAf8EBTADAQH/MA0G
CSqGSIb3DQEBCwUAA4IBAQBFURa2gGeQcpuj++t1vj7mOzpM+iYdMQ5s7ld28ljK
Jb6wB2qC1lDDqsA4uzV8h9zk1wN80HPZkwbRgmSmaA2eA4Ex/4z+35RMCiFk8m1P
JgGabuepZ0wt5iPKUKbB3ROohzFvVTdq6eO5M5Zx4y6fqMdvg1LDFpPIdS1A/htT
CcvHsYO185I3kcAiV46B7+ko9xaSXIvv77/tAbXWdFvw9jL7F64F5aU3lEYPqtaq
kabXBHFJrnsWx0s5mcmjqHld0E1cEo8W8KbuqXbEgIFAKtdwwEjO2KGp9x/qqIuS
gSJ0hsSem19kzeQTHSwrckhAjBCqzrkloAkLGdoCdYvr
-----END CERTIFICATE-----"#;
const SERVER_CERT_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIDMzCCAhugAwIBAgIUE/6+e47YqKD5G7IjguiBdc//HJ4wDQYJKoZIhvcNAQEL
BQAwHjEcMBoGA1UEAwwTZGVuZHJvLWF1dGgtdGVzdC1jYTAeFw0yNjEyMTcwODM2
MjVaFw0zNjEyMTQwODM2MjVaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDCCASIwDQYJ
KoZIhvcNAQEBBQADggEPADCCAQoCggEBAKBW6LhKVc4XYjx0U4b7A+Lxks33+5gY
36YOZhByQJEm2fl4Mjr7a05mkWnlgqFGyqguj/5IulhTO5kz404cQSftusmYh5kJ
jspFKWJf8bKmB4pUMAhjdFzQyDcUIWdGiLw1aDwRkXadov6v/A4RnHEfQEzm/bQt
6q1HlR21UZ+fYXRbdBDmNPGu/MqfateK06TCdoiJBoU3ItsiCQka1LULOJh4hKqd
dVtXFANMXhEh4Ms3VV5siYaDwIBgDKXevt8FpHP6DoGEqYeroHOEvh77LoUK9++V
Y2r2cv5lS9LkB/tdzZPRegAuKMELP4Ut0at6tw8M08y63/AmiX7/PH8CAwEAAaNz
MHEwGgYDVR0RBBMwEYIJbG9jYWxob3N0hwR/AAABMBMGA1UdJQQMMAoGCCsGAQUF
BwMBMB0GA1UdDgQWBBQ9deypjNb6v3e5UUVPtiBui2z3dTAfBgNVHSMEGDAWgBST
2nyViC2VC601TxQnSSK0Lo6ZnDANBgkqhkiG9w0BAQsFAAOCAQEAQYeLPwztpfQr
7swYPNqgFQFtQcMVQMqgZWzkpkQSAU7/iP9NgU/zXbsTIOefjRLA3VLf/29ArVak
ftFvC3T6ibYSDy6Y1UD+jWleMdw/8K/4Zg/MCubHnnD0Kueq8uiIMz9lWMemfPbo
wrXEAOWagPBWj4R2Jx68T+f71jaUQ1IyGb2+iceSqK+ZCMU+cickfgLUQ+XCxPCi
qorxWz/im1yEC6ayfA0sW8y9IpwZ5Q36nCjqX7QLYkEns4Fy4xHC6O4kIrrQduE4
PTMQGFRpj5+WTQwu9dEO8KFsEBBTCxQM6eh4dmzSvbMIdLtg4iPoREOfoF4Y9PSI
KEke7gT7BA==
-----END CERTIFICATE-----"#;
const SERVER_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCgVui4SlXOF2I8
dFOG+wPi8ZLN9/uYGN+mDmYQckCRJtn5eDI6+2tOZpFp5YKhRsqoLo/+SLpYUzuZ
M+NOHEEn7brJmIeZCY7KRSliX/GypgeKVDAIY3Rc0Mg3FCFnRoi8NWg8EZF2naL+
r/wOEZxxH0BM5v20LeqtR5UdtVGfn2F0W3QQ5jTxrvzKn2rXitOkwnaIiQaFNyLb
IgkJGtS1CziYeISqnXVbVxQDTF4RIeDLN1VebImGg8CAYAyl3r7fBaRz+g6BhKmH
q6BzhL4e+y6FCvfvlWNq9nL+ZUvS5Af7Xc2T0XoALijBCz+FLdGrercPDNPMut/w
Jol+/zx/AgMBAAECggEARRgekigKYNTH0vhn9C9gZeAnHJYD9++kFOl4hxbNBx/g
Z7Ypoywr+i2N9T3fdINOmnnyOCh8EMrRUHxBNCxN0ZiK2QvfRw4M19JE+q0QuST9
89jCmCLPhp274axNlrUZAE3dfKEvd5eHoUwSCLgDG+ZVLa6O3qG40vIZaqNzqJ50
9W4GL2zaAU03pCz7NpE7KYgd30anr6/v7i8WCCWfQ/fqhmA0SsVJqWtPW6tjsRO0
YYzcRYHS6nbuV2XLFkDq39GrcXtsutZRDXLjKaJl3W4iKiV2Pyhym0TB7v2zTskC
IffxybVLj4T/OlYz3DAA1V41ZBvJaN+KPXU4FT6mXQKBgQDgiw+wYPbF1zOaXY6f
7n6T+q3Ir2yFImMmXKeELx9WCKopVUxQYLn7RSwqwRBT1IT9th2LERwETp4bAfux
wmAjSvOWU4EMsZ5J/TwxBx8gdekRIkFMspdyN0fMibhUAyZmWchAkScStgthVr9k
f5aV7DbtK5OgnxMrA4IM8MkwNQKBgQC2zUSkn4FW8dfQHTWQgZa0eVLrA1D0Nthb
47xCMBF2vtecrX/NO4nZvVx7vVEk0JAXttJH2Cu+5hb6acOdp3IR86u0HP44OG7s
qWfBp0amo/sgO/QcVSN0Ni9wdIsCUCOVH0UMtlAphksE88fmOOS9ni2ozwbFluog
ikuzxM44YwKBgAfq/2+hy7HoR8qOuAPNvirrsQsdnH8JWmO06rdPjhRTk+SHPHyt
HIHOy6LqUfAS02m67UnFHa7NMugS5tQ63XcBIpvPcAKJlOJZCrFT5fYYElLnWVQi
DBMb/e0pghV8UvNTASu9spoHT1lsXK1njmDVBo7QdZE5asyegAyCxSVtAoGBAIpG
CMdRk/9VXj6g6ZSOQZXwM8VrM8AXAF+5ivyx6XPd9bAhGQwAHkzizOMYmBl13Zji
hHstzCFRYE441GwbbdCgdd//ElkqbtV7au1z/6ArZ9jBIOyRhgjwt7+jmEa+obu5
9HwiJ87RM0virvG5VWUNElKfjurFNgI5OfwYQTkrAoGBAKP5ef+IfSBEcdrEpdjM
lQlQrQtWUkwy6Z6/61yg/1wDZHiyEGyWot9EufoDExM71e2eQ0U5QalBIzvTmqFz
159ie0JrtR44HdNw0pM7kkXrnSH2Ss6NRj/8UUhNXIb6mOxz2oY1Yu6f+srA5rrg
xnM9XqmfClFBEZTpbQPnLcK4
-----END PRIVATE KEY-----"#;
const CLIENT_CERT_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIDEzCCAfugAwIBAgIUE/6+e47YqKD5G7IjguiBdc//HJ8wDQYJKoZIhvcNAQEL
BQAwHjEcMBoGA1UEAwwTZGVuZHJvLWF1dGgtdGVzdC1jYTAeFw0yNjEyMTcwODM2
MjVaFw0zNjEyMTQwODM2MjVaMBAxDjAMBgNVBAMMBWFsaWNlMIIBIjANBgkqhkiG
9w0BAQEFAAOCAQ8AMIIBCgKCAQEA5CuMdaQsxcNZHwOzBEHdNmr4mVe3OpOm7Wze
SIt/2NAcrCUAKHmOFWL0C6p/8QwM3g4dz4PCrXPCp2FUIURGCKYkp2k0SqHqUiUN
umdrCZsq6BC1WHaYPy/K4QCSPBTWUGMHhkQejAgfCMGPZoISYY2UfUGRewKmEl22
B/eWvNz+tuVVP2bWi7Tm2mppiNXAMszFmLGXMy88AHyOx+CN7oMV2rF4lagDX4xv
1XvWZcjxrI7LAnKFzbaz+j/N+0gaHxdtWkXRjOc1HV7gyxCbVjaMrt/vzcls9Gjo
7QCoB8rGEJWlDWgHNZKXJfzRaijGrLztFwlM0y/hu04o3K0CVwIDAQABo1cwVTAT
BgNVHSUEDDAKBggrBgEFBQcDAjAdBgNVHQ4EFgQUa9oznGu9U5a7+dTzrCy049p0
FOEwHwYDVR0jBBgwFoAUk9p8lYgtlQutNU8UJ0kitC6OmZwwDQYJKoZIhvcNAQEL
BQADggEBAFG+ngQRqNxDPyo83fqxaaTtUv2bxU5TVO2rNL7B6itmbfAUQeREy9Bs
BSlfggG3NtlxMg9z5uCkqJYgOu/T0cdERcpI0foYVfMv65VqMRaQsoIagmkiThCQ
ak0fATt+S4DiautQKq+uv2oHYwHhWoUinrfvCOnISdmp3Qnk3RcF9RwrgRNYDqIr
wtPOJYvXjJxYWvCdlH0aNNZSC1+yKMKyklgYNsiMztwTF6SfBptzumgYP1AdGCdr
86FNKfnh96r3mf3b7FyZsSYtWJP01+RytIdJ2yU+I/ict1eKtbHmIOJqA17/5egl
ZPOt9gymo/O81qjDUB5uLAtTA0C2QBQ=
-----END CERTIFICATE-----"#;
const CLIENT_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDkK4x1pCzFw1kf
A7MEQd02aviZV7c6k6btbN5Ii3/Y0BysJQAoeY4VYvQLqn/xDAzeDh3Pg8Ktc8Kn
YVQhREYIpiSnaTRKoepSJQ26Z2sJmyroELVYdpg/L8rhAJI8FNZQYweGRB6MCB8I
wY9mghJhjZR9QZF7AqYSXbYH95a83P625VU/ZtaLtObaammI1cAyzMWYsZczLzwA
fI7H4I3ugxXasXiVqANfjG/Ve9ZlyPGsjssCcoXNtrP6P837SBofF21aRdGM5zUd
XuDLEJtWNoyu3+/NyWz0aOjtAKgHysYQlaUNaAc1kpcl/NFqKMasvO0XCUzTL+G7
TijcrQJXAgMBAAECggEATHG+tGdVzMg/IqH1pzZ96855Db8Sl2CCq8cuzfVW1wga
ox4eaHEZRlcJ1qLADL1xzi/CkxTc84n2LGfybNbX8+veGeyoZVzMCct6RvqBJQ3E
mU2HxGSva3QSr8GmPNTqXLJhAf3ukhHie+eFqN1pVR+/IRwHpsPjagHVi+PKr+lk
xMWgN54RJ9QIxrsJr18RhuLWNjI3eV4mFGBggfwgP5pmLJTMSzGWqpDYIpVSwCyy
2eU+CH7csAj4yhBOKv0YIzM+Q/fSHasZF+MKb/JxRIgXqYeaZbh5zWDuBBOq6pn+
NC0dY23Be9brC6TmH5RXQjlwgw7QU19psCeXAo6yaQKBgQD0LfT3bJ+mHv++l7Oz
acHG3gQDJdEwzcBO4gttX083kzx1dNjzZyWGNOELWbLnTC9wDDtg4mWcgPEilGqH
CgUTnalr3j9xvXp5ZjTgpAdvrgAdABblaLgwDmNMiIWQ4P/Gt4whfPodg0PdxHb+
CuRUA9KRGGAwyPu1RBbgkR8CWwKBgQDvNzEoEmMZFZCfQbOX9FOoTPTpYNW5Wx6N
82cU59fiVuhmXtbF1+snnyZvXkIyagTr/FyyMYdaherPMN1OvS1lblPcTQyWbXxB
HqMxlmHTAE4UKa5sccn4ltkFjtebG09Lznng1MATcOUd7ERupKVEcrE4jorZfLwV
bqemwYCItQKBgG0slxiBUqg9t+8JeOlA4cj+vyCBKhT+CXu7iYxvTsX0aNXDVrUN
azOkNPKUOm88GwGoFmxtDS16YVYqsa6LBlYM6hE2n3tFUpsw3XeLH2AJljdhMNuF
hMTHyhIQAFgUoYfBzT+z10iWxiNDkkhnqkr+IomJMojdc91KAkiJ2il9AoGBAJxT
aSBSw8gEu7oXaZIH7ROzFuncik7TKSiCw/55dC9JtB4SJDCuZdJCww9Mfd4MQqMl
DD6290lE8qnruPRX1G7QpqT1BSDY87ZqmyMwr0UAkgXDJ2VfByoZCkIDkwqd0jgr
+qHe5pbN1Cy11hKoLgiJGx9mp35xcUhgQ9dJ5QFxAoGBAKCvVcTniuiAoA4Q8Q3o
qdIgAkNy44F1KJ+4gl1X6pFNnHw/j4x92VlLl5NLLjMAA9fDsuOT5+6TJlEFBi9u
suxF5yFbwnZyu5XSFdYIDOQvWR2YO886FTMU5YzT9aLKT6B9NewlqwVlrD0OB8bW
ymElMLLDgEOzHXuSPnCDg0Vy
-----END PRIVATE KEY-----"#;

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

fn spawn_pg(cfg: PgConfig) -> (u16, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let shutdown = Arc::new(AtomicBool::new(false));
    let sh = shutdown.clone();
    let factory: dendro_pgwire::SessionFactory = Arc::new(|| Box::new(Mock));
    let handle = thread::spawn(move || {
        let _ = dendro_pgwire::serve_listener_with_shutdown(listener, cfg, factory, sh);
    });
    (port, shutdown, handle)
}

fn stop(port_shutdown_handle: (u16, Arc<AtomicBool>, thread::JoinHandle<()>)) {
    let (_, shutdown, handle) = port_shutdown_handle;
    shutdown.store(true, std::sync::atomic::Ordering::Release);
    handle.join().expect("join");
}

#[test]
fn md5_scram_and_oauth_auth_roundtrip() {
    // MD5
    let srv = spawn_pg(PgConfig {
        auth_method: Some(PgAuthMethod::Md5),
        password_store: Some(Arc::new(StaticPasswordStore::new("secret"))),
        ..PgConfig::trust()
    });
    let cfg = PgClientConfig::new(format!("127.0.0.1:{}", srv.0), "alice").with_password("secret");
    let mut client = PgClient::connect(cfg.clone()).expect("md5 auth");
    assert!(client.exec("SELECT 1").is_ok());
    client.close();
    let bad = PgClientConfig::new(format!("127.0.0.1:{}", srv.0), "alice").with_password("wrong");
    assert_eq!(PgClient::connect(bad).err().unwrap().state, "28P01");
    stop(srv);

    // SCRAM-SHA-256
    let srv = spawn_pg(PgConfig {
        auth_method: Some(PgAuthMethod::ScramSha256),
        password_store: Some(Arc::new(StaticPasswordStore::new("secret"))),
        ..PgConfig::trust()
    });
    let cfg = PgClientConfig::new(format!("127.0.0.1:{}", srv.0), "alice").with_password("secret");
    let mut client = PgClient::connect(cfg.clone()).expect("scram auth");
    assert!(client.exec("SELECT 1").is_ok());
    client.close();
    let bad = PgClientConfig::new(format!("127.0.0.1:{}", srv.0), "alice").with_password("wrong");
    assert_eq!(PgClient::connect(bad).err().unwrap().state, "28P01");
    stop(srv);

    // OAuth OAUTHBEARER
    let validator: Arc<dyn OAuthValidator> = Arc::new(StaticOAuthValidator::new("bearer-tok"));
    let srv = spawn_pg(PgConfig {
        auth_method: Some(PgAuthMethod::OAuth),
        oauth_validator: Some(validator),
        ..PgConfig::trust()
    });
    let cfg = PgClientConfig::new(format!("127.0.0.1:{}", srv.0), "alice")
        .with_oauth_token("bearer-tok");
    let mut client = PgClient::connect(cfg).expect("oauth auth");
    assert!(client.exec("SELECT 1").is_ok());
    client.close();
    let bad = PgClientConfig::new(format!("127.0.0.1:{}", srv.0), "alice")
        .with_oauth_token("wrong-tok");
    assert!(PgClient::connect(bad).is_err());
    stop(srv);
}

#[test]
fn cert_mtls_authentication_matches_client_certificate_cn() {
    let server_tls = dendro_pgwire::tls::server_config_from_pem_mtls(
        SERVER_CERT_PEM.as_bytes(),
        SERVER_KEY_PEM.as_bytes(),
        CA_PEM.as_bytes(),
    )
    .expect("mtls server config");
    let srv = spawn_pg(PgConfig {
        auth_method: Some(PgAuthMethod::Cert),
        tls: Some(server_tls),
        ..PgConfig::trust()
    });
    let client_tls = dendro_pgwire::tls::client_config_from_pem_with_client_cert(
        CA_PEM.as_bytes(),
        CLIENT_CERT_PEM.as_bytes(),
        CLIENT_KEY_PEM.as_bytes(),
    )
    .expect("mtls client config");
    let cfg = PgClientConfig::new(format!("127.0.0.1:{}", srv.0), "alice").with_tls(client_tls, true);
    let mut client = PgClient::connect(cfg).expect("cert auth");
    assert!(client.exec("SELECT 1").is_ok());
    client.close();

    // Certificate CN mismatch must fail closed.
    let client_tls = dendro_pgwire::tls::client_config_from_pem_with_client_cert(
        CA_PEM.as_bytes(),
        CLIENT_CERT_PEM.as_bytes(),
        CLIENT_KEY_PEM.as_bytes(),
    )
    .expect("mtls client config");
    let cfg = PgClientConfig::new(format!("127.0.0.1:{}", srv.0), "bob").with_tls(client_tls, true);
    assert!(PgClient::connect(cfg).is_err());
    stop(srv);
}
