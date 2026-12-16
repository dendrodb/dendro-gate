//! Stage-1 SQL e2e corpus gate: SQL → IR₁ → SQL' → IR₂ and classification.
//!
//! Usage:
//!   cargo run --offline --example e2e_corpora -- <pg|mysql|sqlite> <corpus.json> [report.json]
//!
//! Every input row is classified as:
//! - `supported`: lowering + same-dialect IR→SQL emission + re-lowering yields an
//!   equal IR module (ignoring source spans);
//! - `explicit_unsupported`: lowering/emission failed explicitly (0A000);
//! - `parse_error`: the parser rejected the statement (distinguished by message);
//! - `silent_loss`: any reparse failure or IR mismatch after emission (must be 0).

use std::collections::BTreeMap;

use dendro_ir::legalize::MigrationPolicy;
use dendro_ir::Module;
use dendro_sql::{prepare, Mode, SqlDialect};

fn without_spans(module: &Module) -> Module {
    let mut copy = module.clone();
    for op in &mut copy.ops {
        op.span = None;
    }
    copy
}

struct Counts {
    total: usize,
    supported: usize,
    emitted: usize,
    explicit_unsupported: usize,
    parse_error: usize,
    silent_loss: usize,
    samples: Vec<(String, String)>,
}

impl Counts {
    fn new() -> Self {
        Self {
            total: 0,
            supported: 0,
            emitted: 0,
            explicit_unsupported: 0,
            parse_error: 0,
            silent_loss: 0,
            samples: Vec::new(),
        }
    }
    fn sample(&mut self, kind: &str, sql: &str, detail: &str) {
        if self.samples.len() < 200 {
            self.samples.push((kind.to_string(), format!("{sql}\t{detail}")));
        }
    }
}

fn is_parse_error(message: &str) -> bool {
    message.starts_with("PG parse error")
        || message.starts_with("MySQL parse error")
        || message.starts_with("SQLite parse error")
        || message.starts_with("DuckDB parse error")
}

fn run_row(dialect: SqlDialect, target: &str, sql: &str, counts: &mut Counts) {
    counts.total += 1;
    let prepared = match prepare(sql, dialect, Mode::Gateway { target: target.to_string() }, MigrationPolicy::default()) {
        Ok(prepared) => prepared,
        Err(error) => {
            if is_parse_error(&error.message) {
                counts.parse_error += 1;
            } else {
                counts.explicit_unsupported += 1;
            }
            return;
        }
    };
    let Some(module1) = prepared.module.as_ref() else {
        counts.silent_loss += 1;
        counts.sample("silent_loss", sql, "gateway result has no IR module");
        return;
    };
    let Some(emitted) = prepared.sql.as_deref() else {
        counts.silent_loss += 1;
        counts.sample("silent_loss", sql, "gateway result has no SQL");
        return;
    };
    counts.emitted += 1;
    let (module2, _root2) = match prepare(emitted, dialect, Mode::Frontend, MigrationPolicy::default()) {
        Ok(prepared) => match (prepared.module, prepared.root) {
            (Some(module), Some(root)) => (module, root),
            _ => {
                counts.silent_loss += 1;
                counts.sample("silent_loss", sql, "re-lowered result has no IR");
                return;
            }
        },
        Err(error) => {
            counts.silent_loss += 1;
            counts.sample(
                "silent_loss",
                sql,
                &format!("reparse/lower failed: {} (emitted: {emitted})", error.message),
            );
            return;
        }
    };
    if without_spans(module1) == without_spans(&module2) {
        counts.supported += 1;
    } else {
        counts.silent_loss += 1;
        counts.sample(
            "silent_loss",
            sql,
            &format!("IR mismatch after emit (emitted: {emitted})"),
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        eprintln!("usage: e2e_corpora <pg|mysql|sqlite> <corpus.json> [report.json]");
        std::process::exit(2);
    }
    let dialect = match args[0].as_str() {
        "pg" => (SqlDialect::Pg, "pg-16"),
        "mysql" => (SqlDialect::MySql, "mysql-8.0"),
        "sqlite" => (SqlDialect::Sqlite, "sqlite-3.50"),
        "duckdb" => (SqlDialect::DuckDb, "duckdb-2.0.1"),
        other => {
            eprintln!("unknown dialect `{other}`");
            std::process::exit(2);
        }
    };
    let text = std::fs::read_to_string(&args[1])
        .unwrap_or_else(|e| panic!("read {}: {e}", args[1]));
    let sqls: Vec<String> = match serde_json::from_str::<serde_json::Value>(&text) {
        Ok(data) => {
            let rows: Vec<serde_json::Value> = if let Some(statements) = data.get("statements") {
                statements.as_array().cloned().unwrap_or_default()
            } else {
                // slt_oracle.json is a map of numbered rows.
                let mut out = Vec::new();
                if let Some(object) = data.as_object() {
                    let mut keys: Vec<&String> = object
                        .keys()
                        .filter(|k| k.chars().all(|c| c.is_ascii_digit()))
                        .collect();
                    keys.sort_by_key(|k| k.parse::<usize>().unwrap_or(0));
                    for key in keys {
                        out.push(object[key].clone());
                    }
                }
                out
            };
            rows.into_iter()
                .filter_map(|row| row.get("sql").and_then(|v| v.as_str()).map(str::to_string))
                .collect()
        }
        Err(_) => text
            .lines()
            .map(str::trim)
            .filter(|line| {
                !line.is_empty()
                    && !line.starts_with('#')
                    && !line.starts_with("--")
            })
            .map(str::to_string)
            .collect(),
    };
    let mut counts = Counts::new();
    for sql in &sqls {
        run_row(dialect.0, dialect.1, sql, &mut counts);
    }
    let summary = format!(
        "{} total={} supported={} emitted={} explicit_unsupported={} parse_error={} silent_loss={}",
        args[0], counts.total, counts.supported, counts.emitted, counts.explicit_unsupported, counts.parse_error, counts.silent_loss
    );
    println!("{summary}");
    for (kind, sample) in &counts.samples {
        if kind == "silent_loss" {
            eprintln!("SILENT LOSS: {sample}");
        }
    }
    if args.len() >= 3 {
        let mut map = serde_json::Map::new();
        map.insert("dialect".into(), serde_json::Value::String(args[0].clone()));
        map.insert("corpus".into(), serde_json::Value::String(args[1].clone()));
        map.insert("total".into(), counts.total.into());
        map.insert("supported".into(), counts.supported.into());
        map.insert("emitted".into(), counts.emitted.into());
        map.insert("explicit_unsupported".into(), counts.explicit_unsupported.into());
        map.insert("parse_error".into(), counts.parse_error.into());
        map.insert("silent_loss".into(), counts.silent_loss.into());
        let samples: Vec<serde_json::Value> = counts
            .samples
            .iter()
            .map(|(kind, sample)| {
                let mut m = BTreeMap::new();
                m.insert("kind", kind.clone());
                m.insert("row", sample.clone());
                serde_json::json!(m)
            })
            .collect();
        map.insert("samples".into(), serde_json::Value::Array(samples));
        std::fs::write(
            &args[2],
            serde_json::to_string_pretty(&serde_json::Value::Object(map)).unwrap(),
        )
        .unwrap();
    }
    if counts.silent_loss > 0 {
        std::process::exit(1);
    }
}
