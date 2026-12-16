//! Committed corpus-gate reports must stay fail-closed: every row classified,
//! zero silent loss, and all active dialects (plus SLT(Duck) fixtures) present.
//! Regenerate with `scripts/e2e_corpora.sh`.

use std::fs;
use std::path::Path;

#[test]
fn e2e_corpus_reports_are_complete_and_silent_loss_free() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("reports/e2e");
    let mut names: Vec<String> = Vec::new();
    for entry in fs::read_dir(&dir).expect("reports/e2e") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        let text = fs::read_to_string(&path).expect("read report");
        let report: serde_json::Value = serde_json::from_str(&text).expect("json");
        let n = |key: &str| report.get(key).and_then(|v| v.as_u64()).unwrap_or_else(|| {
            panic!("{name}: missing numeric field `{key}`")
        }) as usize;
        let total = n("total");
        let supported = n("supported");
        let emitted = n("emitted");
        let unsupported = n("explicit_unsupported");
        let parse_error = n("parse_error");
        let silent_loss = n("silent_loss");
        assert_eq!(silent_loss, 0, "{name}: silent_loss must be 0");
        assert_eq!(
            total,
            supported + unsupported + parse_error + silent_loss,
            "{name}: every row must land in exactly one class"
        );
        assert!(emitted >= supported, "{name}: supported rows emit SQL");
        assert!(emitted <= total, "{name}: emitted cannot exceed total");
        let dialect = report
            .get("dialect")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if name.starts_with("slt_duck_") || name == "slt_oracle" {
            assert_eq!(dialect, "duckdb", "{name}: SLT(Duck) reports use duckdb dialect");
            assert!(supported > 0, "{name}: expected supported rows");
        }
        names.push(name);
    }
    for required in [
        "pg_oracle",
        "my_oracle",
        "sqlite_oracle",
        "slt_oracle",
        "slt_duck_duckdb_smoke",
        "slt_duck_sqlite_superset_smoke",
    ] {
        assert!(
            names.iter().any(|n| n == required),
            "missing e2e report `{required}` (have: {names:?})"
        );
    }
}
