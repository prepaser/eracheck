import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

from baseline import ROOT, prepare

ENV = dict(os.environ, GOMAXPROCS="1", GOMEMLIMIT="1500MiB")


def main():
    parser = argparse.ArgumentParser(description="Replay source-bound proof outcomes using preserved cases.")
    parser.add_argument("binary", type=Path, help="era200audit executable")
    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    catalog = json.loads((ROOT / "baseline.json").read_text())
    rows = [row for row in catalog["observations"] if row["suite"] == "audit"]
    failures = []
    summaries = 0
    with tempfile.TemporaryDirectory(prefix="eracheck-audit-") as tmp:
        base = Path(tmp)
        fixture_root = base / "fixtures"
        fixture_root.mkdir()
        paths = prepare(catalog, fixture_root)
        evidence = base / "evidence.jsonl"
        outcome = base / "outcome.jsonl"
        summary = base / "summary.jsonl"
        for row in rows:
            root = paths[row["fixture"]]
            (root / ".eracheckrc").write_text(f"engine={row['engine']}\nworld=closed\n")
            command = [str(binary), "-verify-source", "-evidence", str(evidence), "-proof-outcome-evidence", str(outcome), "-proof-outcome-summary", str(summary), str(root)]
            subprocess.run(command, env=ENV, check=True, stdout=subprocess.DEVNULL, timeout=args.timeout)
            subprocess.run([str(binary), "-verify-outcomes", str(outcome), str(root)], env=ENV, check=True, stdout=subprocess.DEVNULL, timeout=args.timeout)
            events = [json.loads(line) for line in outcome.read_text().splitlines()]
            actual = [event["line"] for event in events if event["status"] == "emitted" and event.get("code") == "ERA146"]
            records = [json.loads(line) for line in summary.read_text().splitlines()]
            summaries += len(records)
            if actual != row["expected"] or not records or not all(r["reconciled"] and r["semanticReconciled"] for r in records):
                failures.append({"case": row, "actual": actual})
                print(f"FAIL {row['group']} {row['fixture']} {row['engine']}: {actual}", flush=True)
    print(f"verified {len(rows)} outcomes and {summaries} summary rows; failures: {len(failures)}")
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
