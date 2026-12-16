#!/usr/bin/env python3
"""Target-dialect semantic oracle: compare original SQL vs IR-emitted SQL.

Builds/runs the gate's `emit_oracle_sql` example for each corpus query, then
executes setup + original query and setup + emitted query in the real target
CLI (DuckDB v2.0.1 or SQLite 3.50.4) and compares stdout/exit status.

Usage:
  python3 -I scripts/oracle_semantics.py --dialect duckdb [--jobs 4]
  python3 -I scripts/oracle_semantics.py --dialect sqlite

Reports: reports/oracle/<dialect>_semantics.json
"""

import argparse
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def find_binary(dialect: str) -> Path:
    env = "DUCKDB_BIN" if dialect == "duckdb" else "SQLITE_BIN"
    if os.environ.get(env):
        return Path(os.environ[env])
    if dialect == "duckdb":
        candidates = [
            Path.home() / ".cache/duckdb-2.0.1/duckdb",
            Path("/home/nzinfo/.cache/duckdb-2.0.1/duckdb"),
        ]
    else:
        candidates = [
            Path.home() / ".cache/sqlite-tools-3500400/sqlite3",
            Path("/home/nzinfo/.cache/sqlite-tools-3500400/sqlite3"),
        ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return Path(dialect)


def run_sql(binary: Path, dialect: str, sql: str):
    if dialect == "duckdb":
        cmd = [str(binary), "-csv", "-noheader", "-no-agent", "-c", sql]
    else:
        cmd = [str(binary), "-batch", "-csv", ":memory:"]
    proc = subprocess.run(
        cmd,
        input=None if dialect == "duckdb" else sql.encode("utf-8"),
        capture_output=True,
        timeout=60,
    )
    return {
        "rc": proc.returncode,
        "stdout": proc.stdout.decode("utf-8", "replace"),
        "stderr": proc.stderr.decode("utf-8", "replace"),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dialect", choices=["duckdb", "sqlite"], required=True)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--corpus", type=Path)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--no-build", action="store_true")
    args = parser.parse_args()

    dialect = args.dialect
    corpus_path = args.corpus or ROOT / "tests" / "oracle" / f"{dialect}_semantics.json"
    report_path = args.report or ROOT / "reports" / "oracle" / f"{dialect}_semantics.json"
    cases = json.loads(corpus_path.read_text(encoding="utf-8"))
    binary = find_binary(dialect)
    if not binary.exists():
        raise SystemExit(f"oracle binary not found for {dialect}: {binary}")

    emit_example = ROOT / "target" / "debug" / "examples" / "emit_oracle_sql"
    if not args.no_build:
        env = os.environ.copy()
        env.setdefault("CARGO_BUILD_JOBS", "1")
        subprocess.run(
            ["cargo", "build", "--offline", "--quiet", "--example", "emit_oracle_sql"],
            cwd=ROOT,
            check=True,
            env=env,
        )
    if not emit_example.exists():
        raise SystemExit(f"missing emitter binary: {emit_example}")
    queries_path = report_path.with_suffix(".queries.json")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    queries_path.write_text(
        json.dumps([{"sql": c["sql"]} for c in cases], indent=2), encoding="utf-8"
    )
    emitted_path = report_path.with_suffix(".emitted.json")
    subprocess.run(
        [str(emit_example), dialect, str(queries_path), str(emitted_path)],
        check=True,
    )
    emitted_rows = json.loads(emitted_path.read_text(encoding="utf-8"))

    def check(index_case):
        index, case = index_case
        row = emitted_rows[index]
        if row.get("error"):
            return {
                "name": case.get("name", f"case{index}"),
                "ok": False,
                "error": row["error"],
                "sql": case["sql"],
            }
        emitted = row["emitted"]
        setup = "; ".join(case.get("setup", []))
        original_sql = f"{setup}; {case['sql']}" if setup else case["sql"]
        emitted_sql = f"{setup}; {emitted}" if setup else emitted
        orig = run_sql(binary, dialect, original_sql)
        new = run_sql(binary, dialect, emitted_sql)
        ok = orig["rc"] == new["rc"] and orig["stdout"] == new["stdout"]
        return {
            "name": case.get("name", f"case{index}"),
            "ok": ok,
            "sql": case["sql"],
            "emitted": emitted,
            "original_rc": orig["rc"],
            "emitted_rc": new["rc"],
            "original_stdout": orig["stdout"],
            "emitted_stdout": new["stdout"],
            "original_stderr": orig["stderr"],
            "emitted_stderr": new["stderr"],
        }

    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        results = list(pool.map(check, enumerate(cases)))
    passed = sum(1 for r in results if r["ok"])
    report = {
        "generated_by": "scripts/oracle_semantics.py",
        "dialect": dialect,
        "oracle_binary": str(binary),
        "corpus": str(corpus_path.relative_to(ROOT)),
        "total": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "cases": results,
    }
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    queries_path.unlink(missing_ok=True)
    emitted_path.unlink(missing_ok=True)
    print(f"{dialect}: oracle semantics {passed}/{len(results)} passed -> {report_path}")
    if passed != len(results):
        for r in results:
            if not r["ok"]:
                print(f"FAIL {r['name']}: rc {r.get('original_rc')} vs {r.get('emitted_rc')}", file=sys.stderr)
                print(f"  orig={r.get('original_stdout')!r} err={r.get('original_stderr')!r}", file=sys.stderr)
                print(f"  emit={r.get('emitted_stdout')!r} err={r.get('emitted_stderr')!r}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
