import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CASES = ROOT / "recovered"
ENV = dict(os.environ, GOMAXPROCS="1")


def run(binary, row, target):
    args = [
        str(binary),
        "-engine",
        row["profile"],
        "-analysis-level",
        row["depth"],
        "-world",
        row["world"],
        "-proofs",
        "-format",
        "json",
        "-fail-level",
        "none",
    ]
    if row["case"] == "debug-assert":
        args.append("-debug")
    return subprocess.run(args + [str(target)], check=True, capture_output=True, env=ENV, timeout=30).stdout


def diagnostics(result):
    return [[d["code"], d["line"], d["message"]] for d in json.loads(result)["diagnostics"]]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--reference", type=Path, help="compare complete proof JSON with this binary")
    parser.add_argument("--historical", type=Path, help="check recorded diagnostics with the historical binary")
    args = parser.parse_args()
    candidate = args.candidate.resolve()
    reference = args.reference.resolve() if args.reference else None
    historical = args.historical.resolve() if args.historical else None
    manifest = json.loads((CASES / "manifest.json").read_text())
    for case in manifest:
        for file in case["files"]:
            path = CASES / case["case"] / file["path"]
            if hashlib.sha256(path.read_bytes()).hexdigest() != file["sha256"]:
                raise SystemExit(f"fixture hash mismatch: {path}")
    rows = json.loads((ROOT / "history.json").read_text())
    failures = 0
    for row in rows:
        target = CASES / row["case"]
        if row["file"]:
            target /= "main.erb"
        result = run(candidate, row, target)
        if reference and result != run(reference, row, target):
            print("proof mismatch:", row["case"], row["profile"], flush=True)
            failures += 1
        if historical and diagnostics(run(historical, row, target)) != row["diagnostics"]:
            print("historical mismatch:", row["case"], row["profile"], flush=True)
            failures += 1
    print(f"checked {len(rows)} observations; failures: {failures}")
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
