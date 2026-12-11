//! 真实驱动冒烟：PyMySQL 完成 handshake/mysql_native_password + COM_QUERY。
//!
//! 无 pymysql 的环境跳过（CI 用 venv 安装后启用）。

use std::process::{Command, Stdio};

use dendro_mywire::{MyConfig, MyServer};
use dendro_sql::wire::{
    ColType, ColumnMeta, Output, PrepareMeta, RecordSet, SqlValue, WireResult, WireSession,
};
use dendro_sql::SqlError;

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
