//! 真实驱动冒烟：libpq/psql 对 pgwire 服务端完成 startup + simple query。
//!
//! 无 psql 的环境（如精简 CI 镜像未装 postgresql-client）跳过，不视为失败。

use std::net::TcpListener;
use std::process::Command;

use dendro_pgwire::{serve_listener, PgConfig};
use dendro_sql::wire::{
    ColType, ColumnMeta, Output, PrepareMeta, RecordSet, SqlValue, WireResult, WireSession,
};
use dendro_sql::SqlError;

struct Mock;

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
    fn prepare(&mut self, _name: &str, _sql: &str, _hint: &[ColType]) -> WireResult<PrepareMeta> {
        Err(SqlError::new("08S01", "not used"))
    }
    fn exec_prepared(&mut self, _name: &str, _params: &[SqlValue]) -> WireResult<Output> {
        Err(SqlError::new("08S01", "not used"))
    }
    fn close_prepared(&mut self, _name: &str) {}
    fn reset(&mut self) {}
}

#[test]
fn psql_runs_a_simple_query_over_tcp() {
    if Command::new("psql")
        .arg("--version")
        .output()
        .map(|o| !o.status.success())
        .unwrap_or(true)
    {
        eprintln!("psql not installed; skipping driver smoke");
        return;
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        let _ = serve_listener(listener, PgConfig::trust(), std::sync::Arc::new(|| {
            Box::new(Mock) as Box<dyn WireSession>
        }));
    });

    let out = Command::new("psql")
        .env("PGCONNECT_TIMEOUT", "5")
        .args([
            "-h",
            "127.0.0.1",
            "-p",
            &addr.port().to_string(),
            "-U",
            "alice",
            "-d",
            "app",
            "-Atc",
            "select 1",
        ])
        .output()
        .expect("run psql");
    assert!(
        out.status.success(),
        "psql failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "1");
}
