import argparse
import hashlib
import json
import os
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ENV = dict(os.environ, GOMAXPROCS="1", GOMEMLIMIT="1500MiB")


def prepare(catalog, root):
    paths = {}
    for key, fixture in catalog["fixtures"].items():
        target = root / key
        target.mkdir()
        for file in fixture["files"]:
            data = "".join(catalog["blocks"][part] for part in file["blocks"]).encode()
            if hashlib.sha256(data).hexdigest() != file["sha256"]:
                raise ValueError(f"fixture hash mismatch: {key}/{file['name']}")
            path = target / file["name"]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        paths[key] = target / fixture["file"] if fixture["file"] else target
    return paths


def run(binary, row, target, timeout):
    args = [
        str(binary), "-engine", row["engine"], "-analysis-level", row["depth"],
        "-world", row["world"], "-proofs", "-format", "json", "-fail-level", "none",
    ]
    if row.get("debug"):
        args.append("-debug")
    return subprocess.run(args + [str(target)], env=ENV, check=True, capture_output=True, timeout=timeout).stdout


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--reference", type=Path, help="compare complete proof JSON on the same fixture")
    parser.add_argument("--suite", choices=("prior", "parity", "all"), default="prior")
    parser.add_argument("--group", action="append", help="run only a named group, repeatable")
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.suite in ("parity", "all") and not args.reference:
        parser.error("--reference is required for parity")
    candidate = args.candidate.resolve(strict=True)
    reference = args.reference.resolve(strict=True) if args.reference else None
    catalog = json.loads((ROOT / "baseline.json").read_text())
    names = {row["group"] for row in catalog["observations"] if row["suite"] in ("prior", "parity")}
    if args.group and (unknown := set(args.group) - names):
        parser.error(f"unknown groups: {', '.join(sorted(unknown))}")
    rows = [row for row in catalog["observations"] if (row["suite"] in ("prior", "parity") if args.suite == "all" else row["suite"] == args.suite) and (not args.group or row["group"] in args.group)]
    totals = Counter()
    failures = []
    with tempfile.TemporaryDirectory(prefix="eracheck-baseline-") as tmp:
        paths = prepare(catalog, Path(tmp))
        for row in rows:
            key = (row["suite"], row["group"])
            totals[key] += 1
            output = run(candidate, row, paths[row["fixture"]], args.timeout)
            diagnostics = json.loads(output)["diagnostics"]
            actual = [[d["line"], d["code"]] for d in diagnostics]
            ok = actual == row["expected"] if "expected" in row else True
            if "count" in row:
                ok = sum(code == "ERA146" for _, code in actual) == row["count"]
            if reference:
                ok = ok and output == run(reference, row, paths[row["fixture"]], args.timeout)
            if not ok:
                failures.append({"case": row, "actual": actual})
                print(f"FAIL {key[0]}/{key[1]} {row['fixture']} {row['engine']} {row['depth']}", flush=True)
    for (suite, group), count in totals.items():
        bad = sum(r["case"]["suite"] == suite and r["case"]["group"] == group for r in failures)
        print(f"{suite}/{group}: {count - bad}/{count}", flush=True)
    print(f"checked {len(rows)} observations; failures: {len(failures)}")
    if args.output:
        args.output.write_text(json.dumps({"observations": len(rows), "failures": failures}, indent=2) + "\n")
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
