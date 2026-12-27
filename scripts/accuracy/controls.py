"""Measure site-level diagnostic precision and recall on independent controls."""

import argparse
import hashlib
import json
import os
import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

from scores import measures

# Secondary diagnostics also required by the synthetic fixtures.
SECONDARY = {
    "pair-1-1": [("ERA022", "main.erb", 4)],
    "pair-3-1": [("ERA023", "main.erb", 2)],
    "pair-4-1": [("ERA200", "main.erb", 4)],
    "pair-34-0": [("ERA202", "main.erb", 2)],
    "mixed-1": [("ERA002", "main.erb", 1)],
}


def checks():
    # A pair differs at one input feature. The diagnostic is anchored in the mutant.
    pairs = [
        (20, 2, "IF FLAG:0", "ELSE", "@MAIN\n{}\nPRINTL ok\nENDIF\nRETURN"),
        (21, 5, "ELSEIF FLAG:1", "ELSE", "@MAIN\nIF FLAG:0\nPRINTL a\n{}\nELSE\nPRINTL b\nENDIF\nRETURN"),
        (22, 3, "ENDIF", "WEND", "@MAIN\nIF FLAG:0\n{}\nRETURN"),
        (101, 2, "done", "missing", "@MAIN\nGOTO {}\n$done\nRETURN"),
        (
            133,
            5,
            "4",
            "3",
            "@MAIN\nSELECTCASE FLAG:0\nCASE 1 TO 3\nRETURN\nCASE {} TO 6\nRETURN\nENDSELECT",
        ),
        (138, 3, "2", "3", "@MAIN\n#DIM USER_A,3\nPRINTV USER_A:{}\nRETURN"),
        (146, 4, "1", "0", "@MAIN\n#DIM USER_N\nUSER_N={}\nPRINTV 8/USER_N\nRETURN"),
        (146, 4, "1", "0", "@MAIN\n#DIM USER_N\nUSER_N={}\nPRINTV 8%USER_N\nRETURN"),
        (147, 3, "1", "0", "@MAIN\n#DIM USER_I\nFOR USER_I,0,5,{}\nNEXT\nRETURN"),
        (152, 3, "1", "5", "@MAIN\nSELECTCASE FLAG:0\nCASE {} TO 3\nRETURN\nENDSELECT"),
        (159, 2, "ABS(1)", "ABS(1", "@MAIN\nPRINTV {}\nRETURN"),
        (159, 3, r"\@ ARG ? yes # no \@", r"\@ ARG ? yes # no", "@USER_F(ARG)\n#FUNCTIONS\nRETURNF {}"),
        (159, 3, r"\@ ARG ? a,b # c \@", r"\@ ARG + ? a,b # c \@", "@USER_F(ARG)\n#FUNCTIONS\nRETURNF {}"),
        (161, 3, "0", "3", "@MAIN\n#DIM USER_I\nFOR USER_I,{},3,1\nNEXT\nRETURN"),
        (161, 3, "4", "2", "@MAIN\n#DIM USER_I\nFOR USER_I,{},3,-1\nNEXT\nRETURN"),
        (162, 1, "RETURNF 1", "PRINTL x", "@USER_F\n#FUNCTION\n{}"),
        (
            163,
            1,
            "5",
            "6",
            "@USER_F\n#FUNCTION\n#DIM USER_X\nUSER_X=RAND:{}\nSELECTCASE USER_X\n"
            + "".join(f"CASE {i}\nRETURNF {i}\n" for i in range(5))
            + "ENDSELECT",
        ),
        (174, 2, ",2", "", "@MAIN\nCALL USER_FN,1{}\nRETURN\n@USER_FN(ARG:0,FLAG:1)\nRETURN"),
        (
            174,
            2,
            "USER_COLOR",
            "FLAG:1",
            "@MAIN\nCALL USER_FN,1\nRETURN\n@USER_FN(ARG:0,{})\n#DIM USER_COLOR=GETDEFCOLOR()\nRETURN",
        ),
        (
            176,
            3,
            "USER_COLOR",
            "FLAG:1",
            "@MAIN\nRETURN\n@USER_FN(ARG:0,{}=4)\n#DIM USER_COLOR=GETDEFCOLOR()\nRETURN",
        ),
        (
            174,
            2,
            "USER_COLOR=4",
            "FLAG:1",
            "@MAIN\nCALL USER_FN,1\nRETURN\n@USER_FN(ARG:0,{})\n#DIM USER_COLOR=GETDEFCOLOR()\nRETURN",
        ),
        (159, 2, "'unbalanced(", "'raw,ABS(", "@MAIN\nPRINTV {}\nRETURN"),
        (159, 2, 'STRFORM("ok")', 'STRFORM("ok"', "@MAIN\nPRINTS {}\nRETURN"),
        (186, 2, "1.25", "BAD", "@MAIN\nTIMES FLAG:0,{}\nRETURN"),
        (196, 2, "65", "0", "@MAIN\nPRINTS UNICODE({})\nRETURN"),
        (199, 2, "(ARG)", "", "@USER_F{}\nPRINTV ARG\nRETURN"),
        (200, 3, "PRINTL here", "RETURN", "@MAIN\n{}\nPRINTL next\nRETURN"),
        (201, 2, "", "PRINTL skip", "@MAIN\n[SKIPSTART]\n{}\n[SKIPEND]\nRETURN"),
        (205, 1, "USER_B", "USER_A", "@USER_A\nCALL {}\nRETURN\n@USER_B\nRETURN"),
        (208, 2, "", "\n", "@MAIN\nSIF FLAG:0\n{}PRINTL hello\nRETURN"),
        (211, 3, "=", "==", "@MAIN\n#DIM USER_X\nUSER_X {} 1\nRETURN"),
        (217, 3, "1", "0", "@MAIN\nIF {}\nPRINTL ok\nENDIF\nRETURN"),
        (218, 4, "1", "0", "@MAIN\n#DIM CONST USER_ENABLED={}\nIF USER_ENABLED\nPRINTL ok\nENDIF\nRETURN"),
        (
            220,
            4,
            "MISSING",
            "USER_B",
            "@MAIN\nTRYCCALL {}\nCATCH\nPRINTL fallback\nENDCATCH\nRETURN\n@USER_B\nRETURN",
        ),
    ]
    for command in ("PRINTFORMS", "PRINTSINGLES", "PRINTSINGLEFORMS"):
        pairs.append((159, 2, "TOSTR(1)", "TOSTR(1", "@MAIN\n" + command + " {}\nRETURN"))
    for i, (number, line, safe, fault, template) in enumerate(pairs):
        for bad, fragment in enumerate((safe, fault)):
            yield (
                f"pair-{i + 1}-{bad}",
                number,
                line if bad else None,
                {"main.erb": template.format(fragment) + "\n"},
            )
    for i in (0, 1):
        boundary = "USER_MISSING" if i else "1p63"
        yield (
            f"header-{i}",
            170,
            1 if i else None,
            {"main.erb": "@MAIN\nRETURN\n", "main.erh": f"#DIM CONST USER_BOUND = {boundary}\n"},
        )
        yield f"nul-{i}", 1, 1 if i else None, {"main.erb": "@MAIN" + i * "\x00" + "\nRETURN\n"}
        cp932 = "@MAIN\nPRINTL あ\nRETURN\n".encode("cp932" if i else "utf-8-sig")
        yield f"encoding-{i}", 2, 1 if i else None, {"main.erb": cp932}
        yield (
            f"mixed-{i}",
            3,
            1 if i else None,
            {"main.erb": cp932, "other.erb": b"\xef\xbb\xbf@OTHER\nRETURN\n"},
        )
        yield (
            f"table-{i}",
            160,
            2 if i else None,
            {
                "main.erb": "@MAIN\nRETURN\n",
                "CSV/FLAG.csv": "0,FIRST\n" + ("0" if i else "1") + ",SECOND\n",
            },
        )


def integer(n):
    return "(-9223372036854775807-1)" if n == -(2**63) else f"({n})"


def native(data):
    for i, row in enumerate(data["cases"]):
        extra = []
        if row["kind"] == "numeric":
            op = {"divide": "/", "modulo": "%"}[row["operation"]]
            code, line, fault = 146, 2, "division"
            if row["fault"] == "overflow":
                extra.append(("ERA156", "main.erb", line))
            body = f"PRINTV {integer(row['left'])}{op}{integer(row['right'])}"
        else:
            code, line, fault = 138, 3, "bounds"
            axes = zip(row["indices"], row["dimensions"], strict=True)
            invalid = sum(not 0 <= index < size for index, size in axes)
            extra = [("ERA138", "main.erb", line)] * max(0, invalid - 1)
            dims = ",".join(map(str, row["dimensions"]))
            indices = ":".join(map(integer, row["indices"]))
            body = f"#DIM USER_A,{dims}\nPRINTV USER_A:{indices}"
        yield (
            f"native-{i}",
            code,
            line if row["fault"] == fault else None,
            {"main.erb": f"@MAIN\n{body}\nRETURN\n"},
            extra,
        )


def observe(binary, engine, files, level="full"):
    with TemporaryDirectory() as name:
        root = Path(name)
        for filename, body in files.items():
            path = root / filename
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(body if isinstance(body, bytes) else body.encode("utf-8-sig"))
        args = [
            binary,
            "-engine",
            engine,
            "-analysis-level",
            level,
            "-world",
            "closed",
            "-fail-level",
            "none",
            "-format",
            "json",
            "-proofs",
            root,
        ]
        output = subprocess.check_output(args, env=dict(os.environ, GOMAXPROCS="1"), timeout=30)
        diagnostics = json.loads(output)["diagnostics"]
        return [(d["code"], str(Path(d["file"]).relative_to(root)), d["line"]) for d in diagnostics]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    counts = defaultdict(Counter)
    results = []
    controls = [(*case, SECONDARY.get(case[0], [])) for case in checks()]
    groups = [(e, controls) for e in ("emuera-em", "emuera-1824", "common")]
    source_hashes = {}
    if args.native:
        data = json.loads(args.native.read_bytes())
        source_hashes = {Path(path).name: digest for path, digest in data["source_sha256"].items()}
        if len(data["cases"]) != 48 or not source_hashes:
            parser.error("expected the complete Emuera probe output")
        groups.append(("emuera-em", list(native(data))))
    strict = []

    def check_all(name, engine, level, expected, actual):
        row = {"case": name, "engine": engine, "level": level, "expected": sorted(expected), "observed": sorted(actual)}
        strict.append(row)
        if row["expected"] != row["observed"]:
            print(row)

    for engine, tests in groups:
        for name, number, line, files, extra in tests:
            code = f"ERA{number:03}"
            ds = observe(args.binary.resolve(), engine, files)
            actual = sorted({(file, n) for c, file, n in ds if c == code})
            file = {3: ".", 160: "CSV/FLAG.csv", 170: "main.erh"}.get(number, "main.erb")
            target = (file, line) if line is not None else None
            expected = [(code, file, line)] if target else []
            check_all(name, engine, "full", expected + extra, ds)
            tp = int(target in actual)
            tally = counts[code]
            tally.update(
                tp=tp,
                fp=len(actual) - tp,
                fn=int(line is not None) - tp,
                tn=int(line is None and not actual),
            )
            row = {"case": name, "engine": engine, "code": code, "expected": target, "observed": actual}
            results.append(row)

    cases = [
        ("literal", "LOCALS = bonus(15)", []),
        ("builtin-literal", 'LOCALS = ABS("abc")', []),
        ("argument-literal", "LOCALS = ARG", []),
        ("mixed", "LOCALS = bonus(15) {OTHER(1)}", [("ERA177", "main.erb", 2)]),
        ("target", "LOCALS:OTHER(1) = hello", [("ERA177", "main.erb", 2)]),
        ("expression", "LOCAL = OTHER(1)", [("ERA177", "main.erb", 2)]),
    ]
    for engine in ("emuera-em", "emuera-1824", "common"):
        for level in ("light", "full"):
            for name, statement, expected in cases:
                files = {"main.erb": f"@MAIN\n{statement}\nRETURN\n"}
                check_all(name, engine, level, expected, observe(args.binary.resolve(), engine, files, level))
    failed = sum(row["observed"] != row["expected"] for row in strict)
    args.output.write_text(
        json.dumps(
            {
                "binary_sha256": hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                "native_sha256": source_hashes,
                "total": measures(sum(counts.values(), Counter())),
                "scores": {k: measures(v) for k, v in sorted(counts.items())},
                "observations": results,
                "strict_mismatches": failed,
                "strict_observations": strict,
            },
            indent=2,
        )
        + "\n"
    )
    total = sum(counts.values(), Counter())
    print(len(results), "target rule sites", measures(total))
    print(len(strict), "complete diagnostic lists,", failed, "mismatches")
    if total["fp"] or total["fn"] or failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
