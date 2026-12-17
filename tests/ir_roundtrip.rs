//! IR 单位 e2e：SQL → IR(SSA) → SQL → IR，比较两次 IR 解码出的 Plan。
//! 同方言不经过 AST 还原；以 IR 为操作单位（MLIR 语义）。

use dendro_sql::ssa_bridge::ssa_to_plan;
use dendro_ir::legalize::MigrationPolicy;
use dendro_sql::emit_target_sql;

fn try_lower(sql: &str) -> Result<(dendro_ir::Module, dendro_ir::ValueId), String> {
    dendro_parse::lowering::sqlite::parse_sqlite_to_ssa(sql)
}

fn lower(sql: &str) -> (dendro_ir::Module, dendro_ir::ValueId) {
    try_lower(sql).unwrap_or_else(|e| panic!("lower `{sql}`: {e}"))
}

fn try_emit(module: &dendro_ir::Module, root: dendro_ir::ValueId) -> Result<String, String> {
    emit_target_sql(module, root, "sqlite-3.50", MigrationPolicy::default())
        .map(|o| o.sql)
        .map_err(|e| e.to_string())
}

fn emit(module: &dendro_ir::Module, root: dendro_ir::ValueId) -> String {
    try_emit(module, root).unwrap_or_else(|e| panic!("emit: {e}"))
}

fn roundtrip(sql: &str) {
    let (m1, r1) = lower(sql);
    let out = emit(&m1, r1);
    let (m2, r2) = lower(&out);
    let p1 = ssa_to_plan(&m1, r1).unwrap_or_else(|e| panic!("plan1 `{sql}`: {e}"));
    let p2 = ssa_to_plan(&m2, r2).unwrap_or_else(|e| panic!("plan2 `{out}`: {e}"));
    assert_eq!(p1, p2, "IR drift for `{sql}` -> `{out}`");
}

#[test]
fn select_shapes_roundtrip_through_ir() {
    for sql in [
        "SELECT * FROM t",
        "SELECT id, name FROM users WHERE id = 1",
        "SELECT id FROM t WHERE a = 1 AND b IS NULL",
        "SELECT id FROM t ORDER BY id DESC LIMIT 3 OFFSET 1",
        "SELECT k, count(*) FROM t GROUP BY k HAVING count(*) > 1",
        "SELECT DISTINCT id FROM t",
        "SELECT a.id, b.name FROM a JOIN b ON a.id = b.id",
        "SELECT CASE WHEN x > 0 THEN 1 ELSE 0 END FROM t",
        "SELECT CAST(x AS INTEGER) FROM t",
        "SELECT a + b * 2 FROM t",
        "SELECT abs(x) FROM t",
        "SELECT 's' FROM t WHERE x IN (1, 2, 3)",
        "SELECT id FROM a UNION SELECT id FROM b",
        "SELECT id FROM a UNION ALL SELECT id FROM b",
        "SELECT id FROM a UNION SELECT id FROM b ORDER BY id LIMIT 5",
        "WITH w AS (SELECT id FROM t) SELECT * FROM w",
        "WITH a(x) AS (SELECT id FROM t), b AS (SELECT x FROM a) SELECT * FROM b",
        "SELECT 1",
        "SELECT 1 + 2",
        "SELECT 1 UNION SELECT 2",
    ] {
        roundtrip(sql);
    }
}

/// 语料驱动 IR e2e：SQL → IR → SQL → IR；两次 IR 的 Plan 必须相等。
/// 不支持形状冻结在 `corpus/ir_select.gaps`（`UPDATE_IR_GAPS=1` 重生成）。
#[test]
fn ir_select_corpus_roundtrips() {
    let corpus = include_str!("corpus/ir_select.txt");
    let mut checked = 0usize;
    let mut gaps: Vec<String> = Vec::new();
    for line in corpus.lines() {
        let sql = line.trim();
        if sql.is_empty() || sql.starts_with('#') {
            continue;
        }
        let l1 = std::panic::catch_unwind(|| try_lower(sql));
        let (m1, r1) = match l1 {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                gaps.push(format!("lower\t{sql}\t{e}"));
                continue;
            }
            Err(_) => {
                gaps.push(format!("lower-panic\t{sql}"));
                continue;
            }
        };
        let out = match std::panic::catch_unwind(|| try_emit(&m1, r1)) {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                gaps.push(format!("emit\t{sql}\t{e}"));
                continue;
            }
            Err(_) => {
                gaps.push(format!("emit-panic\t{sql}"));
                continue;
            }
        };
        let l2 = std::panic::catch_unwind(|| try_lower(&out));
        let (m2, r2) = match l2 {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                gaps.push(format!("reparse\t{sql}\t{e}"));
                continue;
            }
            Err(_) => {
                gaps.push(format!("reparse-panic\t{sql}"));
                continue;
            }
        };
        let p1 = match ssa_to_plan(&m1, r1) {
            Ok(p) => p,
            Err(e) => {
                gaps.push(format!("plan1\t{sql}\t{e}"));
                continue;
            }
        };
        let p2 = match ssa_to_plan(&m2, r2) {
            Ok(p) => p,
            Err(e) => {
                gaps.push(format!("plan2\t{sql}\t{e}"));
                continue;
            }
        };
        if p1 != p2 {
            gaps.push(format!("plan-drift\t{sql}\t=> {out}"));
            continue;
        }
        checked += 1;
    }
    gaps.sort();
    gaps.dedup();
    if std::env::var_os("UPDATE_IR_GAPS").is_some() {
        std::fs::write("tests/corpus/ir_select.gaps", gaps.join("\n") + "\n").unwrap();
    }
    let snapshot: Vec<String> = include_str!("corpus/ir_select.gaps")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.to_string())
        .collect();
    eprintln!(
        "IR select corpus: checked={checked} gaps={} (snapshot={})",
        gaps.len(),
        snapshot.len()
    );
    assert!(checked >= 100, "IR e2e coverage regressed: {checked}");
    assert_eq!(gaps.len(), snapshot.len(), "gap set changed; review/UPDATE_IR_GAPS=1");
    for (g, s) in gaps.iter().zip(snapshot.iter()) {
        assert_eq!(g, s, "gap drift (review UPDATE_IR_GAPS=1)");
    }
}
