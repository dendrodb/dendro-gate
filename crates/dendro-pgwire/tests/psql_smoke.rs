//! 真实驱动冒烟：libpq/psql 对 pgwire 服务端完成 startup + simple query。
//!
//! 无 psql 的环境（如精简 CI 镜像未装 postgresql-client）跳过，不视为失败。

use std::io::Write;
use std::net::TcpListener;
use std::process::{Command, Stdio};

use dendro_pgwire::{serve_listener, PgConfig};
use dendro_sql::wire::{
    ColType, ColumnMeta, Output, PrepareMeta, RecordSet, SqlValue, WireResult, WireSession,
};
use dendro_sql::SqlError;

#[derive(Default)]
struct Mock {
    last_sql: String,
}

impl WireSession for Mock {
    fn exec(&mut self, sql: &str) -> WireResult<Vec<Output>> {
        let lower = sql.trim().to_ascii_lowercase();
        if lower.starts_with("select 1") {
            Ok(vec![Output::Rows(RecordSet {
                columns: vec![ColumnMeta {
                    name: "?column?".into(),
                    ty: ColType::Int32,
                }],
                rows: vec![vec![SqlValue::Int32(1)]],
            })])
        } else if lower.starts_with("select") {
            Ok(vec![Output::Rows(RecordSet {
                columns: vec![ColumnMeta {
                    name: "x".into(),
                    ty: ColType::Int32,
                }],
                rows: vec![vec![SqlValue::Int32(42)]],
            })])
        } else {
            Ok(vec![Output::Command {
                tag: "OK".into(),
                affected: 0,
            }])
        }
    }
    fn prepare(&mut self, _name: &str, sql: &str, _hint: &[ColType]) -> WireResult<PrepareMeta> {
        self.last_sql = sql.to_string();
        let count = sql.matches('$').count();
        Ok(PrepareMeta {
            param_types: vec![ColType::Int32; count],
            result_columns: vec![ColumnMeta {
                name: "?column?".into(),
                ty: ColType::Int32,
            }],
        })
    }
    fn exec_prepared(&mut self, _name: &str, params: &[SqlValue]) -> WireResult<Output> {
        let value = params.first().cloned().ok_or_else(|| {
            SqlError::new("08P01", "exec_prepared without parameters")
        })?;
        Ok(Output::Rows(RecordSet {
            columns: vec![ColumnMeta {
                name: "?column?".into(),
                ty: ColType::Int32,
            }],
            rows: vec![vec![value]],
        }))
    }
    fn close_prepared(&mut self, _name: &str) {}
    fn reset(&mut self) {}
}

fn have_psql() -> bool {
    Command::new("psql")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// 启动 mock 服务端，返回连接参数。
fn spawn_server(cfg: PgConfig) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        let _ = serve_listener(listener, cfg, std::sync::Arc::new(|| {
            Box::new(Mock::default()) as Box<dyn WireSession>
        }));
    });
    format!("host=127.0.0.1 port={} user=alice dbname=app", addr.port())
}

fn cleartext_cfg() -> PgConfig {
    let mut cfg = PgConfig::trust();
    cfg.password = Some("secret".into());
    cfg
}

#[test]
fn psql_runs_a_simple_query_over_tcp() {
    if !have_psql() {
        eprintln!("psql not installed; skipping driver smoke");
        return;
    }
    let conn = spawn_server(PgConfig::trust());
    let out = Command::new("psql")
        .env("PGCONNECT_TIMEOUT", "5")
        .args([&conn, "-Atc", "select 1"])
        .output()
        .expect("run psql");
    assert!(
        out.status.success(),
        "psql failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "1");
}

/// psql 17 的 `\bind` 走 Parse/Bind/Execute 扩展协议。
#[test]
fn psql_extended_protocol_binds_a_parameter() {
    if !have_psql() {
        eprintln!("psql not installed; skipping driver smoke");
        return;
    }
    let conn = spawn_server(PgConfig::trust());
    let mut child = Command::new("psql")
        .env("PGCONNECT_TIMEOUT", "5")
        .args([&conn, "-At"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn psql");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(b"SELECT $1::int \\bind 42 \\g\n")
        .expect("write script");
    let out = child.wait_with_output().expect("psql output");
    assert!(
        out.status.success(),
        "psql failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "42");
}

/// libpq cleartext 密码认证（PGPASSWORD）。
#[test]
fn psql_authenticates_with_cleartext_password() {
    if !have_psql() {
        eprintln!("psql not installed; skipping driver smoke");
        return;
    }
    let conn = spawn_server(cleartext_cfg());
    let out = Command::new("psql")
        .env("PGCONNECT_TIMEOUT", "5")
        .env("PGPASSWORD", "secret")
        .args([&conn, "-Atc", "select 1"])
        .output()
        .expect("run psql");
    assert!(
        out.status.success(),
        "psql auth failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "1");
}
