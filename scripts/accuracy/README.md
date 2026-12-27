# Diagnostic accuracy

The controls check language contracts on synthetic inputs.

## Controls

From the repository root, with Python 3.11 or later and the Go toolchain available, run

```sh
go build -o /tmp/eracheck .
python -B scripts/accuracy/controls.py /tmp/eracheck --output /tmp/controls.json
```

Each pair varies a source feature while the expected code, file and line come from the contract. There are 42 pairs under each of three engine settings. Full closed-world analysis runs on fresh temporary inputs. Only the target diagnostic is scored. Several reports of that code at the same location count as one site. A report at the wrong site counts as both a false positive and a miss when the expected site is absent. Precision is TP / (TP + FP), recall is TP / (TP + FN), and a zero denominator gives JSON null.

The runner also compares the complete list of diagnostic codes, files and lines for each control, including expected secondary diagnostics. Six additional string assignment controls run in both light and full mode for each engine. Missing, duplicate or unexpected diagnostics fail the run. These comparisons are recorded in `strict_observations` separately from the site-level scores.

To include 48 observations from [Emuera EM methods](native/README.md), set `STATEMENTS_DIR` to the runtime’s `Script/Statements` directory and run

```sh
python -B scripts/accuracy/native/probe.py --runtime "$STATEMENTS_DIR" > /tmp/emuera.json
python -B scripts/accuracy/controls.py /tmp/eracheck --native /tmp/emuera.json --output /tmp/controls.json
```

These observations use only the EM profile. The operand values and error classifications come from the extracted runtime implementations. Overflow with a nonzero divisor is negative for ERA146. A multidimensional index outside both axes is one positive ERA138 site. The strict comparison expects ERA156 on overflow and one ERA138 per invalid axis. The report records the number of differing lists in `strict_mismatches`. The harness uses arithmetic to construct the minimum signed integer without relying on parser-specific literal conversion.

The report records every observation, source hashes for the optional native methods and per-code scores. The command exits 1 on any disagreement. The three engine settings share implementations. Treat these checks as a regression suite.

## Compare an external project

Run the two analyzer binaries on a private copy of an existing project and compare their diagnostics and controlled mutations. The input may be a project directory or an `.erb` file. `--output` must name a new file outside both this repository and the input. The tool uses Python 3.11 or later and GNU `time` at `/usr/bin/time`.

```sh
python -B scripts/accuracy/project.py OLD_BINARY NEW_BINARY INPUT --output REPORT
```

For a directory, the default world is closed. For a single file, it is open. Project configuration can override either default. Pass `--world`, `--engine` or `--level` to use specific settings. Both binaries receive the resolved world and the same explicit settings. `--timeout` sets the limit for each execution. Omitting `--encoding` retains the project setting or each binary's default. An explicit `--encoding`, including `auto`, is passed only to binaries advertising `-encoding`. Other binaries are reported as `unsupported_encoding`. A legacy binary whose project configuration contains an unsupported `encoding` key is also reported as unsupported. The report records the requested and effective encoding for each binary.

The runner makes a temporary copy and hashes all input files except `.git` before copying, after copying and after analysis. For a single file it copies and fingerprints the source, case variants of its name, project settings, lazy-loading manifests and the CSV and ERB directories beside it. The report also includes the selected file's own fingerprint. The temporary directory is created beside the report. Use `--work-dir` to choose another existing directory outside the repository and input when the copy needs more space. It selects a `PRINTL` that is the first executable line after a function header and declarations. `--site N` selects the Nth eligible line in sorted path order. If no eligible line exists, every mutation is recorded as withheld and the runner exits 2. It never edits the input. The copy may require space comparable to the input project.

At that line, one mutation at a time tests a misspelled command, an undefined static call, a negative built-in array index, an unreachable literal condition and a statement after a return. An additional mutation inserts an invalid NUL at the start of the selected file. The expected code, relative file and line are recorded for each trial. The runner compares that site with each binary's clean result. It records `detected`, `missed`, `unsupported`, `analysis_failed` or a `withheld_*` reason. Open-world undefined calls are withheld. Existing diagnostics, earlier errors in the same function, incomplete analysis and checks disabled by the analysis level are not treated as misses. If either clean run has an earlier error in the selected function, both sides withhold the affected trial before checking for a detection. When valid auto-decodings differ at the selected line and the newer binary supports encoding selection, an absent diagnostic is reported as `withheld_ambiguous_encoding`. Differences elsewhere do not establish that this site was withheld. `analysis.withheld` is included as reported by each binary and is an aggregate, not site-level proof. A diagnostic emitted at the expected site is a detection even when the analyzer reports incomplete input elsewhere. Rule metadata is checked before claiming a miss.

The JSON report includes binary hashes, input hashes, chosen site, clean diagnostics and differences, all trial diagnostics, relative site differences, exit status, elapsed seconds and peak RSS in KiB. Differences account for added lines in the selected file. The comparison status is `failed` and the command exits 1 if either clean analysis fails or cannot accept the requested encoding. The report can contain source paths, messages and other project-specific information, so keep it where you intend to store the project data. Results describe only the selected site and mutations. They are not an estimate of the full project's accuracy.

An optional external label file lets the tool compare clean diagnostics with independent judgments. A label identifies the diagnostic code, relative file and physical line. The fingerprint must match the `input.fingerprint` field from a prior report.

```json
{
  "fingerprint": {"sha256": "COPY_FROM_REPORT", "files": 1},
  "labels": [
    {"file": "main.erb", "line": 10, "code": "ERA200", "verdict": "positive"},
    {"file": "main.erb", "line": 20, "code": "ERA163", "verdict": "negative"}
  ]
}
```

Pass it with `--labels LABEL_FILE`. The comparison records reviewed true positives, false positives, missed positives, correct absences, unknowns and unreviewed sites. A `positive` label means the named diagnostic should appear. A `negative` label means it should be absent. Unknown labels remain outside the counts. A label says nothing about unreviewed sites.
