import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PROFILES = ("common", "emuera-em", "emuera-1824")
ENV = dict(os.environ, GOMAXPROCS="1", GOMEMLIMIT="1500MiB")
CASES = None


def fixture(name, main, headers=None, reduction="NO"):
    path = CASES / name
    path.mkdir(parents=True, exist_ok=True)
    (path / "main.erb").write_text(main)
    (path / "emuera.config").write_text("Reduce argument on load:" + reduction + "\n")
    if headers is not None:
        (path / "vars.erh").write_text(headers)
    return path


def diagnostic(exe, path, profile, define=None):
    args = [
        exe,
        "-engine",
        profile,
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
    if define is not None:
        args += ["-define", define]
    p = subprocess.run([str(a) for a in args + [path]], env=ENV, capture_output=True, text=True, timeout=90, check=True)
    data = json.loads(p.stdout)
    return [
        [d["line"], d["code"]] for d in data["diagnostics"] if d["code"] in ("ERA146", "ERA138", "ERA156", "ERA178")
    ]


def line(source, content):
    return source.splitlines().index(content) + 1


def cases():
    for profile in PROFILES:
        for reduction in ("NO", "YES"):
            for n, outer in enumerate(("", "USER_N=1\n", "PRINTL outer\n", "[ELSE]\nUSER_N=1\n")):
                for value in (0, 1):
                    child = f"USER_K={value}"
                    source = (
                        "@MAIN\n#DIM USER_K\n#DIM USER_N\nUSER_K=1\n[IF FLAG]\n[IF_NDEBUG]\n"
                        + child
                        + "\n[ENDIF]\n"
                        + outer
                        + "[ENDIF]\nSKIPDISP 0\nUSER_N=0\nPRINTV 1/USER_K\nPRINTV 1/USER_N\nRETURN\n"
                    )
                    expected = line(source, "PRINTV 1/USER_K" if value == 0 else "PRINTV 1/USER_N")
                    path = fixture(f"guard-{profile}-{reduction}-{n}-{value}", source, reduction=reduction)
                    for define in (None, "FLAG", "OTHER"):
                        yield "guard", path, profile, define, [[expected, "ERA146"]]
            for index, (prefix, middle, suffix) in enumerate(
                (
                    ("RETURN\n", "PRINTL nested\n", "[ELSE]\nRETURN\n"),
                    ("", "RETURN\n", ""),
                    ("RETURN\n", "RETURN\n", "[ELSE]\nRETURN\n"),
                )
            ):
                source = (
                    "@MAIN\n#DIM USER_Z\nUSER_Z=0\n[IF FLAG]\n"
                    + prefix
                    + "[IF_NDEBUG]\n"
                    + middle
                    + "[ENDIF]\n"
                    + suffix
                    + "[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n"
                )
                path = fixture(f"guard-terminal-{profile}-{reduction}-{index}", source, reduction=reduction)
                for define in (None, "FLAG", "OTHER"):
                    yield "guard-terminal", path, profile, define, []
            for command, initial, expression, fails in (
                ("CLEARBIT", 1, "1/USER_N", True),
                ("CLEARBIT", 1, "1/(USER_N-1)", True),
                ("SETBIT", 0, "1/(USER_N-1)", True),
                ("SETBIT", 0, "1/USER_N", False),
                ("INVERTBIT", 1, "1/USER_N", True),
                ("INVERTBIT", 0, "1/(USER_N-1)", True),
                ("CLEARBIT", 1, "(++USER_T)+1/USER_N", True),
                ("SETBIT", 0, "(++USER_T)+1/USER_N", False),
            ):
                operation = f"{command} USER_N,0,{expression}"
                source = f"@MAIN\n#DIM USER_N\n#DIM USER_T\n#DIM USER_Z\nSKIPDISP 0\nUSER_T=0\nUSER_N={initial}\n{operation}\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n"
                expected = line(source, operation if fails else "PRINTV 1/USER_Z")
                name = f"bit-{profile}-{reduction}-{command}-{initial}-{expression.replace('/', 'd').replace('+', 'p').replace('(', '').replace(')', '')}"
                path = fixture(name, source, reduction=reduction)
                yield (
                    "bit",
                    path,
                    profile,
                    None,
                    [[expected, "ERA156" if command == "CLEARBIT" and expression == "1/(USER_N-1)" else "ERA146"]],
                )
            for command, value in (
                ("CALL", 0),
                ("CALL", 1),
                ("TRYCALL", 0),
                ("TRYCALL", 1),
                ("CALLFORM", 0),
                ("CALLFORM", 1),
                ("TRYCALLFORM", 0),
                ("TRYCALLFORM", 1),
            ):
                operation = f"{command} USER_F,{value}"
                source = f"@MAIN\n#DIM USER_Z\nSKIPDISP 0\n{operation}\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_A)\n#DIM USER_A\n#DIM USER_R\nUSER_R=1/USER_A\nRETURN\n"
                expected = line(source, operation if value == 0 else "PRINTV 1/USER_Z")
                path = fixture(f"invoke-{profile}-{reduction}-{command}-{value}", source, reduction=reduction)
                yield "invoke", path, profile, None, [[expected, "ERA146"]]
            for command, value, skip, lazy, preceding in (
                ("PRINTV", 0, False, False, False),
                ("PRINTV", 1, False, False, False),
                ("PRINTVL", 0, False, False, False),
                ("PRINTSINGLEV", 0, False, False, False),
                ("PRINTV", 0, False, False, True),
                ("PRINTV", 0, False, True, False),
                ("PRINTV", 0, True, False, False),
                ("PRINTFORM", 0, False, False, False),
                ("PRINTFORM", 1, False, False, False),
                ("PRINTFORML", 0, False, False, False),
                ("PRINTFORMC", 0, False, False, False),
                ("PRINTFORM", 0, False, False, True),
                ("PRINTFORM", 0, False, True, False),
                ("PRINTFORM", 0, True, False, False),
            ):
                call = f"USER_F({value})"
                expr = f"0?{call}#2" if lazy else call
                if command.startswith("PRINTFORM"):
                    operand = ("{1}" if preceding else "") + "{" + expr + "}"
                else:
                    operand = ("1," if preceding else "") + expr
                operation = f"{command} {operand}"
                source = f"@MAIN\n#DIM USER_Z\nSKIPDISP {int(skip)}\n{operation}\nSKIPDISP 0\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_A)\n#FUNCTION\n#DIM USER_A\nRETURNF 1/USER_A\n"
                expected = line(source, operation if value == 0 and not lazy and not skip else "PRINTV 1/USER_Z")
                name = f"call-{profile}-{reduction}-{command}-{value}-{int(skip)}-{int(lazy)}-{int(preceding)}"
                path = fixture(name, source, reduction=reduction)
                yield "call", path, profile, None, [[expected, "ERA146"]]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()
    global CASES
    tmp = tempfile.TemporaryDirectory(prefix="eracheck-matrix-")
    CASES = Path(tmp.name)
    rows = []
    for group, path, profile, define, want in cases():
        got = diagnostic(args.binary.resolve(), path, profile, define)
        previous = diagnostic(args.baseline.resolve(), path, profile, define) if args.baseline else None
        rows.append(
            {
                "group": group,
                "path": path.name,
                "profile": profile,
                "define": define,
                "expected": want,
                "actual": got,
                "baseline": previous,
                "ok": want == got,
            }
        )
    if args.output:
        args.output.write_text(json.dumps(rows, indent=2) + "\n")
    for group in sorted({r["group"] for r in rows}):
        current = [r for r in rows if r["group"] == group]
        failed = [r for r in current if not r["ok"]]
        print(group, len(current) - len(failed), "/", len(current), flush=True)
        for r in failed[:8]:
            print(r["path"], r["profile"], r["define"], "expected", r["expected"], "actual", r["actual"], flush=True)
    if not all(r["ok"] for r in rows):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
