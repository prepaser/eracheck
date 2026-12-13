import argparse
import json
import os
import random
import subprocess
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve()
    rng = random.Random(7001)
    choices = ["", "USER_K=0\n", "USER_K=1\n", "USER_M=0\n", "USER_M=1\n", "PRINTL okay\n", "RETURN\n"]
    controls = ["", "[ELSE]\nUSER_K=0\n", "[ELSE]\nUSER_K=1\n", "[ELSE]\nRETURN\n"]
    failures = 0
    with tempfile.TemporaryDirectory(prefix="eracheck-projections-") as tmp:
        path = Path(tmp) / "main.erb"
        for i in range(180):
            prefix, first, second, suffix = (rng.choice(choices) for _ in range(4))
            outerelse = rng.choice(controls)
            source = (
                "@MAIN\n#DIM USER_K\n#DIM USER_M\n#DIM USER_Z\nUSER_K=1\nUSER_M=1\n[IF FLAG]\n"
                + prefix
                + "[IF OTHER]\n"
                + first
                + "[ELSE]\n"
                + second
                + "[ENDIF]\n"
                + suffix
                + outerelse
                + "[ENDIF]\nSKIPDISP 0\nUSER_Z=0\nPRINTV 1/USER_K\nPRINTV 1/USER_Z\nRETURN\n"
            )
            path.write_text(source)

            def run(defines):
                cmd = [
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
                ]
                if defines is not None:
                    for define in defines or ["UNDEFINED"]:
                        cmd += ["-define", define]
                data = json.loads(
                    subprocess.check_output(cmd + [tmp], env=dict(os.environ, GOMAXPROCS="1"), timeout=30)
                )
                return [(d["line"], d["code"]) for d in data["diagnostics"] if d["code"] == "ERA146"]

            unknown = run(None)
            defines = ([], ["FLAG"], ["OTHER"], ["FLAG", "OTHER"])
            projections = [run(d) for d in defines]
            paths = [
                (prefix if "FLAG" in d else "")
                + (first if "OTHER" in d else second)
                + (suffix if "FLAG" in d else outerelse)
                for d in defines
            ]
            invalid = [
                site
                for site in unknown
                if not any(site in projection for projection in projections)
                or any(
                    "RETURN\n" not in path and not any(other[0] <= site[0] for other in projection)
                    for path, projection in zip(paths, projections)
                )
            ]
            if invalid:
                failures += 1
                print(f"case {i}: unknown={unknown}, projections={projections}\n{source}", flush=True)
    print(f"checked 180 conditional cases; failures: {failures}")
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
