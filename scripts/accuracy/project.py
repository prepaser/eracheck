"""Compare two analyzers against reversible mutations of an external project."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TIME = Path("/usr/bin/time")
PRINT = re.compile(r"^([ \t]*)PRINTL(?=\s|$)", re.IGNORECASE)
HEADER = re.compile(r"^\s*@[^\s(]+(?:\s*\([^\r\n]*\))?\s*(?:;.*)?$")
DIRECTIVE = re.compile(r"^\s*#(?:DIM|DIMS|LOCALSIZE|LOCALSSIZE|ARGSIZE|ARGSSIZE)\b", re.IGNORECASE)
MUTATIONS = ("command", "call", "index", "condition", "return", "encoding")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inside(path, directory):
    return path == directory or path.is_relative_to(directory)


def inputs(target):
    if target.is_file():
        return [target]
    files = []
    for parent, dirs, names in os.walk(target, followlinks=True):
        path = Path(parent)
        physical = path.resolve()
        if any(
            ancestor.is_relative_to(target) and ancestor.resolve() == physical for ancestor in path.parents
        ):
            raise ValueError(f"symlink cycle at {path}")
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for name in names:
            if name == ".git":
                continue
            p = path / name
            if p.is_file():
                files.append(p)
    return sorted(files)


def context_paths(target):
    if target.is_dir():
        return [target]
    # Keep the single-file loader's auxiliary inputs and case collisions.
    names = {
        target.name.casefold(),
        ".eracheckrc",
        "emuera.config",
        "lazyloading.cfg",
        "lazyloading.dat",
        "csv",
        "erb",
    }
    return sorted(path for path in target.parent.iterdir() if path.name.casefold() in names)


def copy_context(target, base):
    for path in context_paths(target):
        dest = base if target.is_dir() else base / path.name
        if path.is_dir():
            shutil.copytree(path, dest, ignore=shutil.ignore_patterns(".git"))
        else:
            base.mkdir(exist_ok=True)
            shutil.copy2(path, dest)


def fingerprint(target, *, source_only=False):
    root = target if target.is_dir() else target.parent
    h = hashlib.sha256()
    files = (
        [target] if source_only else sorted(file for path in context_paths(target) for file in inputs(path))
    )
    for path in files:
        relative = path.relative_to(root)
        h.update(os.fsencode(str(relative)) + b"\0")
        h.update(bytes.fromhex(digest(path)))
    return {"sha256": h.hexdigest(), "files": len(files)}


def decoding(data, encoding):
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig"), "utf-8-sig"
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16-le"), "utf-16-le"
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be"), "utf-16-be"
    for codec in ("utf-8", "cp932", "cp949") if encoding == "auto" else (encoding,):
        try:
            text = data.decode(codec)
            if text.encode(codec) == data:
                return text, codec
        except UnicodeError:
            continue
    raise UnicodeError("no round-trip source encoding")


def ambiguous_decoding(data):
    if data.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
        return False
    choices = set()
    for codec in ("utf-8", "cp932", "cp949"):
        try:
            choices.add(data.decode(codec))
        except UnicodeError:
            pass
    return len(choices) > 1


def ambiguous_line(data, line):
    if data.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
        return False
    choices = set()
    for codec in ("utf-8", "cp932", "cp949"):
        try:
            lines = data.decode(codec).splitlines()
            if line > len(lines):
                return True
            choices.add(lines[line - 1])
        except UnicodeError:
            pass
    return len(choices) > 1


def encode(text, codec):
    bom = {"utf-16-le": b"\xff\xfe", "utf-16-be": b"\xfe\xff"}.get(codec, b"")
    return bom + text.encode(codec)


def choose(target, encoding, rank):
    root = target if target.is_dir() else target.parent
    for path in inputs(target):
        if path.suffix.lower() != ".erb":
            continue
        try:
            text, codec = decoding(path.read_bytes(), encoding)
        except UnicodeError:
            continue
        lines = text.splitlines(keepends=True)
        in_header = False
        conditional = 0
        skip = 0
        header = 0
        for index, line in enumerate(lines):
            stripped = line.strip()
            directive = stripped.upper()
            if re.match(r"^\[\s*IF(?:_|[\t \]])", directive) and directive.endswith("]"):
                conditional += 1
                in_header = False
                continue
            if directive == "[ENDIF]":
                conditional = max(conditional - 1, 0)
                in_header = False
                continue
            if directive == "[SKIPSTART]":
                skip += 1
                in_header = False
                continue
            if directive == "[SKIPEND]":
                skip = max(skip - 1, 0)
                in_header = False
                continue
            if conditional or skip:
                in_header = False
                continue
            if HEADER.fullmatch(stripped):
                in_header, header = True, index + 1
                continue
            if not in_header or not stripped:
                continue
            if stripped.startswith((";!;", ";#;", ";^;")):
                in_header = False
                continue
            if stripped.startswith(";"):
                continue
            if DIRECTIVE.match(stripped):
                continue
            in_header = False
            if PRINT.match(line):
                rank -= 1
                if rank == 0:
                    return {
                        "file": path.relative_to(root).as_posix(),
                        "line": index + 1,
                        "header": header,
                        "codec": codec,
                    }
    return None


def command(binary, target, settings):
    args = [str(binary), "-format", "json", "-fail-level", "none", "-proofs"]
    for flag, value in settings.items():
        if value is not None:
            args.extend([f"-{flag}", value])
    return args + [str(target)]


def rules(binary, timeout):
    try:
        proc = subprocess.run(
            [binary, "-format", "json", "-list-rules"], capture_output=True, timeout=timeout, check=True
        )
        return {row["code"] for row in json.loads(proc.stdout)}
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, KeyError, TypeError):
        return None


def encoding_supported(binary, timeout):
    try:
        result = subprocess.run([binary, "-help"], capture_output=True, timeout=timeout, check=False)
        return b"-encoding " in result.stdout + result.stderr
    except (OSError, subprocess.SubprocessError):
        return False


def run(binary, target, settings, timeout, root):
    if not TIME.is_file():
        raise RuntimeError("GNU time is required at /usr/bin/time")
    with tempfile.NamedTemporaryFile() as timing:
        started = time.monotonic()
        try:
            proc = subprocess.run(
                [str(TIME), "-f", "%M", "-o", timing.name, *command(binary, target, settings)],
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {"status": "timeout", "elapsed_seconds": time.monotonic() - started}
        elapsed = time.monotonic() - started
        if proc.returncode:
            return {
                "status": "error",
                "exit_code": proc.returncode,
                "stderr": proc.stderr.decode(errors="replace")[-4096:],
                "elapsed_seconds": elapsed,
            }
        try:
            result = json.loads(proc.stdout)
            diagnostics = []
            for item in result["diagnostics"]:
                path = Path(item["file"])
                path = path if path.is_absolute() else root / path
                row = dict(item)
                row["file"] = path.relative_to(root).as_posix()
                diagnostics.append(row)
            memory = int(Path(timing.name).read_text().strip())
        except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            return {"status": "invalid_output", "error": str(exc), "elapsed_seconds": elapsed}
        return {
            "status": "ok",
            "elapsed_seconds": elapsed,
            "peak_rss_kib": memory,
            "analysis": result.get("analysis"),
            "diagnostics": diagnostics,
        }


def unique_names(target):
    typos = ["PRINXL", "PRINQL", "PRINVL", "PRINKL"]
    used = set()
    for path in inputs(target):
        if path.suffix.lower() not in (
            ".erb",
            ".erh",
            ".csv",
            ".erd",
            ".als",
            ".config",
        ) and path.name.lower() not in (".eracheckrc", ".eracheckignore", "replace.txt"):
            continue
        raw = path.read_bytes().replace(b"\0", b"").upper()
        typos = [name for name in typos if name.encode() not in raw]
        used.update(re.findall(rb"USER_ACCURACY_MISSING_[0-9]+", raw))
    for number in range(len(used) + 1):
        name = f"USER_ACCURACY_MISSING_{number}"
        if name.encode() not in used:
            return next(iter(typos), None), name


def mutation(kind, line, name, typo):
    ending = "\r\n" if line.endswith("\r\n") else "\n" if line.endswith("\n") else ""
    content = line.removesuffix(ending) if ending else line
    newline = ending or "\n"
    match = PRINT.match(content)
    if not match:
        raise ValueError("site no longer matches PRINTL")
    indent = match.group(1)
    if kind == "command":
        return indent + typo + content[match.end() :] + ending, 0
    if kind == "call":
        return indent + "CALL " + name + ending, 0
    if kind == "index":
        return indent + "PRINTV FLAG:-1" + ending, 0
    if kind == "condition":
        return indent + "IF 0" + newline + content + newline + indent + "ENDIF" + ending, 1
    if kind == "return":
        return indent + "RETURN" + newline + content + ending, 1
    raise ValueError(kind)


def shifted_line(number, line, kind):
    if kind in ("condition", "return") and number == line:
        return number + 1
    return number + ({"condition": 2, "return": 1}.get(kind, 0) if number > line else 0)


def diagnostic_key(item, file=None, line=None, kind=None):
    location = item["line"]
    message = item["message"]
    if item["file"] == file and line is not None:
        location = shifted_line(location, line, kind)
        if item["code"] in ("ERA200", "ERA217"):
            message = re.sub(
                r"\(lines (\d+)-(\d+)\)",
                lambda m: (
                    f"(lines {shifted_line(int(m[1]), line, kind)}-{shifted_line(int(m[2]), line, kind)})"
                ),
                message,
            )
    return (item["file"], location, item["code"], item["severity"], message)


def difference(before, after, file=None, line=None, kind=None):
    previous = {diagnostic_key(x, file, line, kind) for x in before}
    current = {diagnostic_key(x) for x in after}
    return {"removed": sorted(previous - current), "added": sorted(current - previous)}


def prior_error(clean, file, header, line):
    return clean["status"] == "ok" and any(
        row.get("file") == file
        and row.get("severity") == "error"
        and (header <= row.get("line", 0) <= line or row.get("code") in ("ERA000", "ERA001"))
        for row in clean["diagnostics"]
    )


def project_settings(directory):
    path = directory / ".eracheckrc"
    if not path.exists():
        return {}
    result = {}
    for line in path.read_text(encoding="utf-8-sig", errors="replace").split("\n"):
        line = line.strip().removeprefix("\ufeff").strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if sep and key.strip().lower() in ("world", "encoding"):
            result[key.strip().lower()] = value.strip().lower()
    return result


def trial_status(result, clean, code, file, line, supported, kind, world, ambiguous, blocked):
    if result["status"] != "ok" or clean["status"] != "ok":
        return (
            "withheld_encoding"
            if "unsupported_encoding" in (result["status"], clean["status"])
            else "analysis_failed"
        )
    if supported is not None and code not in supported:
        return "unsupported"
    if blocked:
        return "withheld_prior_error"
    if kind == "call" and world != "closed":
        return "withheld_open_world"
    expected = (code, file, line)
    sites = {(d["code"], d["file"], d["line"]) for d in result["diagnostics"]}
    prior = {(d["code"], d["file"], d["line"]) for d in clean["diagnostics"]}
    original_line = line - (1 if kind in ("condition", "return") else 0)
    if (code, file, original_line) in prior:
        return "withheld_existing_diagnostic"
    if expected in sites:
        return "detected"
    info = result.get("analysis") or {}
    clean_info = clean.get("analysis") or {}
    if (
        info.get("incompleteSources")
        or info.get("incompleteAuxiliaryData")
        or clean_info.get("incompleteSources")
        or clean_info.get("incompleteAuxiliaryData")
    ):
        return "indeterminate_incomplete"
    skipped = set(info.get("skipped") or ()) | set(clean_info.get("skipped") or ())
    if kind in ("condition", "return", "index") and "local-flow" in skipped:
        return "withheld_analysis_level"
    if kind in ("command", "call") and "semantic" in skipped:
        return "withheld_analysis_level"
    if ambiguous:
        return "withheld_ambiguous_encoding"
    if supported is None:
        return "withheld_unknown_rules"
    return "missed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--engine", choices=("common", "emuera-em", "emuera-1824"))
    parser.add_argument("--level", choices=("minimal", "light", "medium", "heavy", "full"))
    parser.add_argument("--world", choices=("open", "closed"))
    parser.add_argument("--encoding", choices=("auto", "utf-8", "cp932", "cp949"))
    parser.add_argument("--site", type=int, default=1, help="1-based candidate site in sorted source order")
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--work-dir", type=Path, help="external directory for temporary project copies")
    parser.add_argument("--labels", type=Path, help="external review judgments for clean diagnostics")
    args = parser.parse_args()
    old, new, target, output = (p.resolve() for p in (args.old, args.new, args.input, args.output))
    if not old.is_file() or not new.is_file() or not (target.is_file() or target.is_dir()):
        parser.error("both binaries and the input project or file must exist")
    if args.site < 1 or args.timeout < 1:
        parser.error("site and timeout must be positive")
    context = target if target.is_dir() else target.parent
    roots = [path.resolve() for path in context_paths(target)]
    if (
        inside(output, REPO)
        or any(inside(output, path) for path in roots)
        or output in (old, new)
        or output.exists()
    ):
        parser.error("output must be a new path outside the repository and input")
    if not output.parent.is_dir():
        parser.error("the output parent directory must exist")
    if target.is_file() and target.suffix.lower() != ".erb":
        parser.error("a single-file input must have the .erb extension")
    work_dir = (args.work_dir or output.parent).resolve()
    if not work_dir.is_dir() or inside(work_dir, REPO) or any(inside(work_dir, path) for path in roots):
        parser.error("work directory must exist outside the repository and input project")
    configured = project_settings(context)
    world = args.world or configured.get("world") or ("closed" if target.is_dir() else "open")
    encoding = args.encoding or configured.get("encoding") or "auto"
    settings = {"engine": args.engine, "analysis-level": args.level, "world": world}
    binary_info = {
        label: {
            "path": str(path),
            "sha256": digest(path),
            "rules": sorted(r) if (r := rules(path, args.timeout)) is not None else None,
            "encoding_option": encoding_supported(path, args.timeout),
        }
        for label, path in (("old", old), ("new", new))
    }
    for binary in binary_info.values():
        binary["effective_encoding"] = encoding if binary["encoding_option"] else "legacy-default"
    info = {
        "input": str(target),
        "context": str(context),
        "fingerprint": fingerprint(target),
        "source_fingerprint": fingerprint(target, source_only=True) if target.is_file() else None,
        "world": world,
        "settings": settings,
        "encoding": encoding,
        "requested_encoding": args.encoding,
        "binaries": binary_info,
    }

    def measure(label, binary, project, base):
        selected = dict(settings)
        if args.encoding is not None:
            if not binary_info[label]["encoding_option"]:
                return {"status": "unsupported_encoding"}
            selected["encoding"] = args.encoding
        observed = run(binary, project, selected, args.timeout, base)
        if (
            not binary_info[label]["encoding_option"]
            and observed.get("status") == "error"
            and 'unknown key "encoding"' in observed.get("stderr", "")
        ):
            observed["status"] = "unsupported_encoding"
        return observed

    ambiguous_files = []
    if encoding == "auto":
        for source in inputs(target):
            if source.suffix.lower() in (".erb", ".erh") and ambiguous_decoding(source.read_bytes()):
                ambiguous_files.append(source.relative_to(context).as_posix())
    info["ambiguous_encoding_files"] = ambiguous_files
    selection_encoding = encoding if encoding in ("auto", "utf-8", "cp932", "cp949") else "auto"
    site = choose(target, selection_encoding, args.site)
    site_ambiguous = bool(
        site
        and site["file"] in ambiguous_files
        and ambiguous_line(
            (target / site["file"] if target.is_dir() else target).read_bytes(), site["line"]
        )
    )
    result = {"input": info, "site": site, "clean": {}, "trials": [], "comparison": {}}
    with tempfile.TemporaryDirectory(prefix="eracheck-accuracy-", dir=work_dir) as tmp:
        root = Path(tmp)
        base = root / "project"
        copy_context(target, base)
        project = base if target.is_dir() else base / target.name
        copied = fingerprint(base)
        if copied != info["fingerprint"]:
            raise RuntimeError("the input changed while copying or the copy differs")
        for label, binary in (("old", old), ("new", new)):
            result["clean"][label] = measure(label, binary, project, base)
        if not site:
            for kind in MUTATIONS:
                result["trials"].append(
                    {
                        "kind": kind,
                        "expected": None,
                        "runs": {label: {"verdict": "withheld_no_site"} for label in ("old", "new")},
                    }
                )
        if site:
            blocked = any(
                prior_error(clean, site["file"], site["header"], site["line"])
                for clean in result["clean"].values()
            )
            typo, name = unique_names(base)
            selected = base / site["file"]
            original = selected.read_bytes()
            text, codec = decoding(original, selection_encoding)
            lines = text.splitlines(keepends=True)
            for kind in MUTATIONS:
                if kind == "command" and not typo or kind == "call" and not name:
                    result["trials"].append(
                        {
                            "kind": kind,
                            "expected": None,
                            "runs": {
                                label: {"verdict": "withheld_name_collision"} for label in ("old", "new")
                            },
                        }
                    )
                    continue
                current = list(lines)
                if kind == "encoding":
                    bom = (
                        original[:3]
                        if original.startswith(b"\xef\xbb\xbf")
                        else original[:2]
                        if original.startswith((b"\xff\xfe", b"\xfe\xff"))
                        else b""
                    )
                    payload = (
                        bom
                        + (b"\x00\x00" if codec.startswith("utf-16") else b"\x00")
                        + original[len(bom) :]
                    )
                    code, expected = "ERA001", 1
                else:
                    current[site["line"] - 1], offset = mutation(
                        kind, current[site["line"] - 1], name, typo
                    )
                    payload = encode("".join(current), codec)
                    code = {
                        "command": "ERA103" if world == "closed" else "ERA104",
                        "call": "ERA100",
                        "index": "ERA137",
                        "condition": "ERA217",
                        "return": "ERA200",
                    }[kind]
                    expected = site["line"] + offset
                selected.write_bytes(payload)
                row = {
                    "kind": kind,
                    "expected": {"code": code, "file": site["file"], "line": expected},
                    "runs": {},
                }
                for label, binary in (("old", old), ("new", new)):
                    clean = result["clean"][label]
                    observed = (
                        measure(label, binary, project, base)
                        if clean["status"] == "ok"
                        else {"status": clean["status"]}
                    )
                    supported = binary_info[label]["rules"]
                    delta = (
                        difference(
                            clean["diagnostics"], observed["diagnostics"], site["file"], site["line"], kind
                        )
                        if clean["status"] == "ok" and observed["status"] == "ok"
                        else None
                    )
                    row["runs"][label] = {
                        "difference": delta,
                        "verdict": trial_status(
                            observed,
                            result["clean"][label],
                            code,
                            site["file"],
                            expected,
                            supported,
                            kind,
                            world,
                            site_ambiguous and binary_info[label]["encoding_option"],
                            blocked,
                        ),
                        **observed,
                    }
                result["trials"].append(row)
                selected.write_bytes(original)
        if fingerprint(base) != copied or fingerprint(target) != info["fingerprint"]:
            raise RuntimeError("input or working copy changed during comparison")
    result["comparison"]["status"] = (
        "ok" if all(result["clean"][label]["status"] == "ok" for label in ("old", "new")) else "failed"
    )
    for label in ("old", "new"):
        result["comparison"][label] = dict(
            Counter(row["runs"][label]["verdict"] for row in result["trials"])
        )
    if all(result["clean"][label]["status"] == "ok" for label in ("old", "new")):
        result["comparison"]["clean_difference"] = difference(
            result["clean"]["old"]["diagnostics"], result["clean"]["new"]["diagnostics"]
        )
    if args.labels:
        labels = json.loads(args.labels.read_bytes())
        if labels.get("fingerprint") != info["fingerprint"]:
            parser.error("review labels do not match the input fingerprint")
        entries = labels.get("labels")
        if not isinstance(entries, list):
            parser.error("review labels must contain a labels list")
        known = set()
        for entry in entries:
            if (
                not isinstance(entry, dict)
                or entry.get("verdict") not in ("positive", "negative", "unknown")
                or not isinstance(entry.get("file"), str)
                or not isinstance(entry.get("line"), int)
                or entry["line"] < 1
                or not re.fullmatch(r"ERA[0-9]{3}", str(entry.get("code")))
            ):
                parser.error("invalid review label")
            key = (entry["code"], entry["file"], entry["line"])
            if key in known or Path(entry["file"]).is_absolute() or ".." in Path(entry["file"]).parts:
                parser.error("duplicate or non-relative review label")
            known.add(key)
        for label in ("old", "new"):
            if result["clean"][label]["status"] != "ok":
                result["comparison"][label]["reviewed"] = {"withheld": len(entries)}
                continue
            actual = {(d["code"], d["file"], d["line"]) for d in result["clean"][label]["diagnostics"]}
            counts = Counter()
            for entry in entries:
                key = (entry["code"], entry["file"], entry["line"])
                verdict = entry["verdict"]
                if verdict == "unknown":
                    counts["unknown"] += 1
                elif verdict == "positive":
                    counts["true_positives" if key in actual else "missed_positives"] += 1
                else:
                    counts["false_positives" if key in actual else "correct_absences"] += 1
            counts["unreviewed"] = len(actual - known)
            result["comparison"][label]["reviewed"] = dict(counts)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    print(
        json.dumps(
            {"output": str(output), "site": site, "comparison": result["comparison"]}, ensure_ascii=False
        )
    )
    if result["comparison"]["status"] != "ok":
        raise SystemExit(1)
    if not site:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
