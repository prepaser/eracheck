"""Exercise project comparisons without relying on a real project or analyzer."""

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from project import (
    ambiguous_line,
    choose,
    decoding,
    difference,
    encode,
    trial_status,
    unique_names,
)

SCRIPT = Path(__file__).with_name("project.py")
FAKE = """#!/usr/bin/env python3
import json,sys
from pathlib import Path
args=sys.argv[1:]
if "-help" in args:
 print("  -encoding string")
 raise SystemExit(0)
if "-list-rules" in args:
 print(json.dumps([{"code":c} for c in ("ERA001","ERA100","ERA103","ERA104","ERA137","ERA200","ERA217")]))
 raise SystemExit(0)
target=Path(args[-1]); files=[target] if target.is_file() else sorted(target.rglob("*.erb")); diags=[]
root=target.parent if target.is_file() else target
config={}
if (root / ".eracheckrc").exists():
 for entry in (root / ".eracheckrc").read_text().splitlines():
  k,sep,v=entry.partition("=")
  if sep: config[k.strip()]=v.strip()
world=args[args.index("-world")+1] if "-world" in args else config.get("world", "open" if target.is_file() else "closed")
for path in files:
 data=path.read_bytes()
 if b"\\0" in data: diags.append({"file":str(path),"line":1,"code":"ERA001","severity":"error","message":"invalid"});continue
 for line,text in enumerate(data.decode("utf-8-sig").splitlines(),1):
  code=None
  if text.lstrip().startswith("#DIM FLAG"): code="ERA170"
  if text.lstrip().startswith("PRINXL"): code="ERA103" if world=="closed" else "ERA104"
  if text.lstrip().startswith("CALL USER_ACCURACY_MISSING_"): code="ERA100"
  if "FLAG:-1" in text:code="ERA137"
  if line>1 and data.decode("utf-8-sig").splitlines()[line-2].lstrip().startswith("IF 0"):code="ERA217"
  if line>1 and data.decode("utf-8-sig").splitlines()[line-2].lstrip()=="RETURN" and text.lstrip().startswith("PRINTL"):code="ERA200"
  if code: diags.append({"file":str(path),"line":line,"code":code,"severity":"error","message":"fault"})
print(json.dumps({"diagnostics":diags,"analysis":{"level":config.get("analysis-level", "full"),"has_csv":(root/"CSV"/"FLAG.csv").exists()}}))
"""


class ProjectTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.project = self.root / "project"
        self.project.mkdir()
        self.source = self.project / "main.erb"
        self.source.write_text("@MAIN\nPRINTL message\nRETURN\n")
        self.binary = self.root / "analyzer"
        self.binary.write_text(FAKE)
        self.binary.chmod(0o755)
        self.report = self.root / "report.json"

    def run_tool(self, target=None, *options, old=None):
        return subprocess.run(
            [
                "python",
                "-B",
                str(SCRIPT),
                str(old or self.binary),
                str(self.binary),
                str(target or self.project),
                "--output",
                str(self.report),
                *options,
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_project_and_labels(self):
        source_hash = hashlib.sha256(self.source.read_bytes()).hexdigest()
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(self.report.read_text())
        self.assertEqual(report["comparison"]["old"]["detected"], 6)
        self.assertEqual(report["comparison"]["clean_difference"], {"added": [], "removed": []})
        self.assertEqual(hashlib.sha256(self.source.read_bytes()).hexdigest(), source_hash)
        self.assertTrue(all(row["runs"]["old"]["peak_rss_kib"] > 0 for row in report["trials"]))
        labels = self.root / "labels.json"
        labels.write_text(
            json.dumps(
                {
                    "fingerprint": report["input"]["fingerprint"],
                    "labels": [{"code": "ERA100", "file": "main.erb", "line": 2, "verdict": "negative"}],
                }
            )
        )
        self.report = self.root / "second.json"
        result = self.run_tool(None, "--labels", str(labels))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            json.loads(self.report.read_text())["comparison"]["old"]["reviewed"]["correct_absences"], 1
        )

    def test_single_file_defaults_to_open(self):
        result = self.run_tool(self.source)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(self.report.read_text())
        self.assertEqual(report["input"]["world"], "open")
        self.assertEqual(
            next(x for x in report["trials"] if x["kind"] == "call")["runs"]["old"]["verdict"],
            "withheld_open_world",
        )
        self.assertEqual(
            next(x for x in report["trials"] if x["kind"] == "command")["expected"]["code"], "ERA104"
        )

    def test_output_inside_input_is_rejected(self):
        self.report = self.project / "report.json"
        result = self.run_tool()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.report.exists())

    def test_encoding_round_trip_and_missing_final_newline(self):
        for codec, bom in (("utf-16-le", b"\xff\xfe"), ("utf-16-be", b"\xfe\xff")):
            original = bom + "@MAIN\r\nPRINTL sample".encode(codec)
            text, chosen = decoding(original, "auto")
            self.assertEqual(chosen, codec)
            self.assertEqual(encode(text, chosen), original)
        raw = "@MAIN\nPRINTL 가\nRETURN\n".encode("cp949")
        self.assertFalse(ambiguous_line(raw, 1))
        self.assertTrue(ambiguous_line(raw, 2))

    def test_incomplete_encoding_does_not_prove_withholding_at_another_site(self):
        result = {"status": "ok", "analysis": {"withheld": {"encoding": 1}}, "diagnostics": []}
        verdict = trial_status(
            result, result, "ERA103", "main.erb", 2, ["ERA103"], "command", "closed", False, False
        )
        self.assertEqual(verdict, "missed")
        verdict = trial_status(
            result, result, "ERA103", "main.erb", 2, ["ERA103"], "command", "closed", True, False
        )
        self.assertEqual(verdict, "withheld_ambiguous_encoding")

    def test_line_shifts_do_not_count_as_new_diagnostics(self):
        row = {"file": "main.erb", "line": 7, "code": "ERA100", "severity": "error", "message": "fault"}
        shifted = {**row, "line": 9}
        self.assertEqual(
            difference([row], [shifted], "main.erb", 2, "condition"), {"removed": [], "added": []}
        )

    def test_conditionally_excluded_function_is_not_selected(self):
        self.source.write_text(
            "[IF\tUNKNOWN]\n@INACTIVE\nPRINTL hidden\n[ENDIF]\n@VISIBLE\nPRINTL visible\nRETURN\n"
        )
        site = choose(self.project, "auto", 1)
        self.assertIsNotNone(site)
        self.assertEqual(site["line"], 6)

    def test_mutation_names_avoid_existing_source_and_aliases(self):
        (self.project / "aliases.csv").write_text("PRINXL,EXISTING\nUSER_ACCURACY_MISSING_0,VALUE\n")
        typo, callee = unique_names(self.project)
        self.assertEqual(typo, "PRINQL")
        self.assertEqual(callee, "USER_ACCURACY_MISSING_1")

    def test_external_work_directory_required(self):
        result = self.run_tool(None, "--work-dir", str(self.project))
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.report.exists())

    def test_unavailable_analysis_does_not_count_as_miss(self):
        clean = {"status": "ok", "analysis": {"skipped": ["local-flow", "semantic"]}, "diagnostics": []}
        for kind, code in (
            ("index", "ERA137"),
            ("condition", "ERA217"),
            ("return", "ERA200"),
            ("call", "ERA100"),
            ("command", "ERA103"),
        ):
            with self.subTest(kind=kind):
                verdict = trial_status(
                    clean, clean, code, "main.erb", 2, [code], kind, "closed", False, False
                )
                self.assertEqual(verdict, "withheld_analysis_level")

    def test_single_file_keeps_config_and_auxiliary_inputs(self):
        (self.project / ".eracheckrc").write_text("analysis-level=light\nworld=closed\nencoding=cp949\n")
        (self.project / "unrelated.bin").write_bytes(b"not a project input")
        (self.project / "EMUERA.CONFIG").write_text("")
        (self.project / "CSV").mkdir()
        (self.project / "CSV" / "FLAG.csv").write_text("0,NAME\n")
        result = self.run_tool(self.source)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(self.report.read_text())
        self.assertEqual(report["clean"]["new"]["analysis"]["level"], "light")
        self.assertTrue(report["clean"]["new"]["analysis"]["has_csv"])
        self.assertEqual(report["input"]["world"], "closed")
        self.assertEqual(report["input"]["encoding"], "cp949")
        self.assertEqual(report["input"]["fingerprint"]["files"], 4)
        self.assertEqual(report["input"]["source_fingerprint"]["files"], 1)
        self.assertEqual(
            next(r for r in report["trials"] if r["kind"] == "call")["runs"]["new"]["verdict"], "detected"
        )

    def test_prior_error_withholds_detected_trial_for_both(self):
        self.source.write_text("@MAIN\n#DIM FLAG,3\nPRINTL message\nRETURN\n")
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(self.report.read_text())
        for trial in report["trials"]:
            for run in trial["runs"].values():
                self.assertEqual(run["verdict"], "withheld_prior_error")

    def test_prior_error_in_one_binary_withholds_both(self):
        old = self.root / "old"
        old.write_text(
            FAKE.replace(
                'if text.lstrip().startswith("#DIM FLAG"): code="ERA170"',
                'if text.lstrip().startswith("#DIM USER_X"): code="ERA170"',
            )
        )
        old.chmod(0o755)
        self.source.write_text("@MAIN\n#DIM USER_X\nPRINTL message\nRETURN\n")
        result = self.run_tool(old=old)
        self.assertEqual(result.returncode, 0, result.stderr)
        for trial in json.loads(self.report.read_text())["trials"]:
            for run in trial["runs"].values():
                self.assertEqual(run["verdict"], "withheld_prior_error")

    def test_area_message_lines_are_rebased(self):
        row = {
            "file": "main.erb",
            "line": 4,
            "code": "ERA200",
            "severity": "warn",
            "message": "unreachable region (lines 4-4)",
        }
        after = {**row, "line": 6, "message": "unreachable region (lines 6-6)"}
        self.assertEqual(
            difference([row], [after], "main.erb", 2, "condition"), {"removed": [], "added": []}
        )

    def test_failed_clean_run_exits_nonzero_and_preserves_report(self):
        self.binary.write_text("#!/bin/sh\nexit 1\n")
        result = self.run_tool()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(self.report.read_text())["comparison"]["status"], "failed")

    def test_explicit_auto_requires_encoding_option(self):
        old = self.root / "old"
        old.write_text(FAKE.replace("  -encoding string", "  old analyzer"))
        old.chmod(0o755)
        result = self.run_tool(None, "--encoding", "auto", old=old)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(self.report.read_text())
        self.assertEqual(report["clean"]["old"]["status"], "unsupported_encoding")
        self.assertEqual(report["clean"]["new"]["status"], "ok")

    def test_no_candidate_is_reported(self):
        self.source.write_text("@MAIN\nRETURN\n")
        result = self.run_tool()
        self.assertEqual(result.returncode, 2)
        report = json.loads(self.report.read_text())
        self.assertIsNone(report["site"])
        self.assertEqual(report["comparison"]["old"]["withheld_no_site"], 6)


if __name__ == "__main__":
    unittest.main()
