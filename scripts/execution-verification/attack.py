import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[1]
ENV = dict(os.environ, GOMAXPROCS="1")


def run(binary):
    p = subprocess.run(
        [
            str(binary),
            "-engine",
            "emuera-em",
            "-analysis-level",
            "full",
            "-world",
            "closed",
            "-proofs",
            "-format",
            "json",
            "-fail-level",
            "none",
            str(ROOT / "witness"),
        ],
        env=ENV,
        check=True,
        capture_output=True,
    )
    return [[d["line"], d["code"]] for d in json.loads(p.stdout)["diagnostics"] if d["code"] == "ERA146"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    original = run(args.binary.resolve())
    if original != [[6, "ERA146"]]:
        raise SystemExit(f"safe control failed: {original}")
    with tempfile.TemporaryDirectory(prefix="eracheck-attack-") as tmp:
        attack(Path(tmp), original)


def attack(work, original):
    directory = Path(
        subprocess.check_output(
            ["go", "list", "-f", "{{.Dir}}", "./internal/flow/internal/certificate"], cwd=REPO, env=ENV, text=True
        ).strip()
    )
    target = directory / "certificate_call_witness.go"
    text = target.read_text()
    marker = 'witness.Source = "CALL " + invocation.Target + "(" + strings.Join(invocation.Args, ",") + ")"'
    start = text.find("if flowir.PrintValueCommand(command)")
    at = text.find(marker, start)
    if start < 0 or at < 0:
        raise SystemExit(
            "cannot inject at the previous witness construction path, require a new malicious witness test"
        )
    modified = text[:at] + text[at:].replace(
        marker, marker + '\nif witness.Source == "CALL USER_F(1)" { witness.Source = "CALL USER_F(0)" }', 1
    )
    replacement = work / "attacked_certificate_call_witness.go"
    replacement.write_text(modified)
    overlay = work / "attack.json"
    overlay.write_text(json.dumps({"Replace": {str(target): str(replacement)}}))
    attacked = work / "attacked"
    subprocess.run(["go", "build", "-overlay", str(overlay), "-o", str(attacked), "."], cwd=REPO, env=ENV, check=True)
    forged = run(attacked)
    print("actual source USER_F(1), forged witness USER_F(0)")
    print("normal:", original, "forged:", forged)
    if forged != [[6, "ERA146"]]:
        raise SystemExit("forged witness changed diagnostics")


if __name__ == "__main__":
    main()
