import argparse
import json
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description="Build a verification variant using a temporary Go overlay")
    parser.add_argument("output", type=Path)
    parser.add_argument("--fullscan", action="store_true", help="disable replay and incremental terminal scheduling")
    parser.add_argument("--backend", choices=("map", "fact"), help="force the map or fact backend")
    args = parser.parse_args()
    if not args.fullscan and not args.backend:
        parser.error("select --fullscan or --backend")
    root = Path(subprocess.check_output(["go", "list", "-f", "{{.Dir}}", "."], cwd=REPO, text=True).strip())
    edits = {}
    if args.fullscan:
        edits["internal/flow/internal/proof/cfg.go"] = ("replay := config.hooks == nil", "replay := false")
        edits["internal/flow/internal/proof/ordinary_terminal_plan.go"] = (
            "if privateSource && config.hooks == nil {",
            "if false {",
        )
    if args.backend:
        anchor = "func scheduleAbstractCFGBackend(nodes []Node, edges []flowgraph.EdgeSet, liveness *AbstractLiveness) abstractCFGBackendPlan {"
        if args.backend == "map":
            body = "return abstractCFGBackendPlan{backend: flowreport.AnalysisBackendMap}"
        else:
            body = "return sharedBackend(nodes)"
        edits["internal/flow/internal/cfg/abstract.go"] = (anchor, anchor + "\nif true { " + body + " }")
    with tempfile.TemporaryDirectory(prefix="eracheck-build-") as tmp:
        replacements = {}
        for name, (old, new) in edits.items():
            source = root / name
            data = source.read_text()
            if data.count(old) != 1:
                raise SystemExit(f"expected exactly one overlay anchor in {source}: {old}")
            dest = Path(tmp) / source.name
            data = data.replace(old, new, 1)
            if args.backend == "map" and source.name == "abstract.go":
                guard = "func preferFacts(nodes, width int) bool {"
                if data.count(guard) != 1:
                    raise SystemExit("expected one dynamic promotion guard")
                data = data.replace(guard, guard + "\nif true { return false }", 1)
            dest.write_text(data)
            replacements[str(source)] = str(dest)
        overlay = Path(tmp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": replacements}))
        subprocess.run(
            ["go", "build", "-overlay", str(overlay), "-o", str(args.output.resolve()), "."], cwd=REPO, check=True
        )


if __name__ == "__main__":
    main()
