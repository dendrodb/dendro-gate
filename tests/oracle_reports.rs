//! Committed target-dialect semantic oracle reports must be complete and pass.
//! Regenerate with `scripts/oracle_semantics.py --dialect duckdb|sqlite`.

use std::fs;
use std::path::Path;

#[test]
fn oracle_semantic_reports_pass_and_are_complete() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("reports/oracle");
    for (dialect, min_cases) in [("duckdb", 16usize), ("sqlite", 5usize)] {
        let path = dir.join(format!("{dialect}_semantics.json"));
        let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let report: serde_json::Value = serde_json::from_str(&text).expect("json");
        let total = report.get("total").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        let passed = report.get("passed").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        let failed = report.get("failed").and_then(|v| v.as_u64()).unwrap_or(1) as usize;
        assert_eq!(failed, 0, "{dialect}: oracle failures present");
        assert_eq!(passed, total, "{dialect}: passed != total");
        assert!(total >= min_cases, "{dialect}: expected at least {min_cases} cases, got {total}");
        let cases = report.get("cases").and_then(|v| v.as_array()).expect("cases");
        assert_eq!(cases.len(), total);
        assert!(cases.iter().all(|c| c.get("ok") == Some(&serde_json::Value::Bool(true))));
    }
}
