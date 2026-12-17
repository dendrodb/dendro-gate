//! Scope guard: dendro-gateway is strictly PG/MySQL wire-only.
//! SQLite / DuckDB support must never be added to this repository.

use std::fs;
use std::path::{Path, PathBuf};

use dendro_ir::wire::SqlDialect;

fn wire_dialect_name(dialect: SqlDialect) -> &'static str {
    // Exhaustive compile-time guard: adding Sqlite/Duckdb to the wire dialect
    // must fail this build.
    match dialect {
        SqlDialect::Pg => "pg",
        SqlDialect::MySql => "mysql",
    }
}

#[test]
fn wire_dialect_is_pg_mysql_only() {
    assert_eq!(wire_dialect_name(SqlDialect::Pg), "pg");
    assert_eq!(wire_dialect_name(SqlDialect::MySql), "mysql");
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "target" || name == ".git" {
                continue;
            }
            collect_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn gateway_scope_forbids_sqlite_duckdb_artifacts() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    collect_files(&root.join("src"), &mut files);
    let crates_dir = root.join("crates");
    for entry in fs::read_dir(&crates_dir)
        .expect("crates dir")
        .flatten()
    {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        collect_files(&path.join("src"), &mut files);
        let manifest = path.join("Cargo.toml");
        if manifest.exists() {
            files.push(manifest);
        }
    }
    files.push(root.join("Cargo.toml"));

    const FORBIDDEN: &[&str] = &[
        "sqlite",
        "duckdb",
        "rusqlite",
        "libsqlite3",
        "dendro-embed",
    ];
    for file in files {
        let Ok(text) = fs::read_to_string(&file) else {
            continue;
        };
        let lower = text.to_ascii_lowercase();
        for token in FORBIDDEN {
            assert!(
                !lower.contains(token),
                "scope violation: {} references forbidden token {:?}; \
                 dendro-gateway is PG/MySQL wire-only (see AGENTS.md)",
                file.display(),
                token
            );
        }
    }
}
