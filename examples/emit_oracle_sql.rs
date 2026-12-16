//! Batch emitter for target-dialect oracle checks.
//!
//! Usage: emit_oracle_sql <pg|mysql|sqlite|duckdb> <queries.json> [out.json]
//! Reads a JSON array of SQL strings (or objects with `"sql"`) and emits a
//! JSON array of `{ "sql", "emitted", "error" }` via the same-dialect
//! Gateway pipeline (IR -> SQL').

use dendro_ir::legalize::MigrationPolicy;
use dendro_sql::{prepare, Mode, SqlDialect};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        eprintln!("usage: emit_oracle_sql <pg|mysql|sqlite|duckdb> <queries.json> [out.json]");
        std::process::exit(2);
    }
    let (dialect, target) = match args[0].as_str() {
        "pg" => (SqlDialect::Pg, "pg-16"),
        "mysql" => (SqlDialect::MySql, "mysql-8.0"),
        "sqlite" => (SqlDialect::Sqlite, "sqlite-3.50"),
        "duckdb" => (SqlDialect::DuckDb, "duckdb-2.0.1"),
        other => {
            eprintln!("unknown dialect `{other}`");
            std::process::exit(2);
        }
    };
    let text = std::fs::read_to_string(&args[1]).expect("read queries");
    let data: serde_json::Value = serde_json::from_str(&text).expect("json");
    let objects = data.as_array().expect("array");
    let mut out = Vec::new();
    for item in objects {
        let sql = item
            .get("sql")
            .and_then(|v| v.as_str())
            .or_else(|| item.as_str())
            .expect("query string");
        let result = prepare(
            sql,
            dialect,
            Mode::Gateway {
                target: target.to_string(),
            },
            MigrationPolicy::default(),
        );
        let row = match result {
            Ok(prepared) => match prepared.sql {
                Some(emitted) => serde_json::json!({
                    "sql": sql,
                    "emitted": emitted,
                    "error": serde_json::Value::Null,
                }),
                None => serde_json::json!({
                    "sql": sql,
                    "emitted": serde_json::Value::Null,
                    "error": "pipeline produced no SQL",
                }),
            },
            Err(e) => serde_json::json!({
                "sql": sql,
                "emitted": serde_json::Value::Null,
                "error": e.message,
            }),
        };
        out.push(row);
    }
    let rendered = serde_json::to_string_pretty(&serde_json::Value::Array(out)).unwrap();
    if let Some(path) = args.get(2) {
        std::fs::write(path, rendered).unwrap();
    } else {
        println!("{rendered}");
    }
}
