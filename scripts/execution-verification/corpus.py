import argparse
import hashlib
import json
import os
import resource
import subprocess
import time
from collections import Counter
from pathlib import Path

ENV = dict(os.environ, GOMAXPROCS="1", GOMEMLIMIT="2500MiB")


def file_hash(path):
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for block in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def fingerprint(root):
    digest = hashlib.sha256()
    files = 0

    def fail(error):
        raise error

    for parent, dirs, names in os.walk(root, followlinks=True, onerror=fail):
        directory = Path(parent)
        ancestors = {path.resolve(strict=True) for path in directory.parents if path == root or root in path.parents}
        if directory.resolve(strict=True) in ancestors:
            dirs[:] = []
            continue
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for name in dirs + sorted(name for name in names if name != ".git"):
            path = directory / name
            relative = os.fsencode(str(path.relative_to(root)))
            digest.update(len(relative).to_bytes(8, "big"))
            digest.update(relative)
            if path.is_symlink():
                digest.update(b"L" + os.fsencode(os.readlink(path)) + b"\0")
                if not path.exists():
                    digest.update(b"M")
                    continue
            if path.is_file():
                digest.update(b"F" + bytes.fromhex(file_hash(path)))
                files += 1
            elif path.is_dir():
                digest.update(b"D")
            else:
                raise ValueError(f"unsupported project entry: {path}")
    return {"sha256": digest.hexdigest(), "files": files}


def invoke(binary, project, args):
    command = [
        str(binary), "-engine", args.engine, "-analysis-level", args.level,
        "-proofs", "-format", "json", "-fail-level", "none",
    ]
    if args.world:
        command += ["-world", args.world]
    if args.encoding:
        command += ["-encoding", args.encoding]
    if args.debug:
        command.append("-debug")
    for define in args.define:
        command += ["-define", define]
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic()
    run = subprocess.run(command + [str(project)], env=ENV, capture_output=True, check=True, timeout=args.timeout)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    result = json.loads(run.stdout)
    return {
        "binary": str(binary),
        "binary_sha256": file_hash(binary),
        "json_sha256": hashlib.sha256(run.stdout).hexdigest(),
        "wall_seconds": round(time.monotonic() - start, 3),
        "cpu_seconds": round(after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime, 3),
        "diagnostics": len(result["diagnostics"]),
    }, result, run.stdout


def key(diagnostic):
    return json.dumps(diagnostic, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def main():
    parser = argparse.ArgumentParser(description="Compare two analyzer binaries on one unchanged project.")
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("project", type=Path)
    parser.add_argument("--engine", choices=("common", "emuera-em", "emuera-1824"), required=True)
    parser.add_argument("--level", choices=("minimal", "light", "medium", "heavy", "full"), default="full")
    parser.add_argument("--world", choices=("open", "closed"))
    parser.add_argument("--encoding", choices=("auto", "utf-8", "cp932", "cp949"))
    parser.add_argument("--define", action="append", default=[])
    parser.add_argument("--debug", action="store_true")
    parser.add_argument("--timeout", type=int, default=1500)
    parser.add_argument("--output", type=Path, help="write full comparison JSON outside the project")
    parser.add_argument("--allow-differences", action="store_true")
    args = parser.parse_args()
    project = args.project.resolve(strict=True)
    if not project.is_dir():
        parser.error("project must be a directory")
    if args.output and args.output.resolve().is_relative_to(project):
        parser.error("output must be outside the project")
    before = fingerprint(project)
    results = []
    for binary in (args.baseline.resolve(strict=True), args.candidate.resolve(strict=True)):
        initial_binary_hash = file_hash(binary)
        meta, result, raw = invoke(binary, project, args)
        if initial_binary_hash != meta["binary_sha256"]:
            raise ValueError(f"binary changed during analysis: {binary}")
        if before != fingerprint(project):
            raise ValueError("project changed during comparison")
        results.append((meta, result, raw))
    old = Counter(map(key, results[0][1]["diagnostics"]))
    new = Counter(map(key, results[1][1]["diagnostics"]))
    equal = results[0][2] == results[1][2]
    report = {
        "project": str(project),
        "fingerprint": before,
        "options": {"engine": args.engine, "level": args.level, "world": args.world, "encoding": args.encoding, "debug": args.debug, "define": args.define},
        "baseline": results[0][0],
        "candidate": results[1][0],
        "identical_json": equal,
        "removed": [json.loads(value) for value in (old - new).elements()],
        "added": [json.loads(value) for value in (new - old).elements()],
    }
    if args.output:
        args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    print(f"project {project}; input {before['sha256']}; {before['files']} files")
    print(f"baseline {results[0][0]['diagnostics']} diagnostics; candidate {results[1][0]['diagnostics']} diagnostics")
    print(f"identical JSON: {equal}; added: {len(report['added'])}; removed: {len(report['removed'])}")
    if not equal and not args.allow_differences:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
