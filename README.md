# eracheck

`eracheck` is a static analyzer for Emuera-compatible erabasic source (`.ERB` and `.ERH`). It scans a file or project directory, collects functions and local labels, and reports structural and static-reference problems without running the game.

## Features

- Check block structure, declarations, function and label references, argument contracts, and project configuration and CSV data.
- Select shared or runtime-specific contracts for `common`, `emuera-em`, and `emuera-1824`.
- Analyze control flow, values, array bounds, and supported resource states without executing source, leaving unproven behavior unknown.
- Choose from five analysis depths, from basic loading and syntax checks to interprocedural summaries and FORM target discovery.
- Export text, JSON, or SARIF diagnostics with configurable output and CI failure thresholds.

## Quick Start

Download a prebuilt binary for Windows, macOS, or Linux from [GitHub Releases](https://github.com/prepaser/eracheck/releases).

Building from source requires Go 1.26.10 or newer.

```sh
git clone https://github.com/prepaser/eracheck.git
cd eracheck
go build -o eracheck .
./eracheck /path/to/project
```

Replace `/path/to/project` with a project directory or a single `.ERB` / `.ERH` file.

## Usage

```sh
./eracheck -version
./eracheck -format json ./game
./eracheck -print-level error ./game
./eracheck -exclude 'ERB/patches/**' -define DEBUG ./game
./eracheck -builtin PROJECT_HOOK ./game
./eracheck -world open ./game
./eracheck -encoding cp949 ./game
./eracheck -debug ./game
```

## Diagnostic levels

| Level | Meaning | Default exit status |
|---|---|---|
| `error` | A conclusively established problem that prevents a valid static relationship or structure. | Fails |
| `warn` | A conclusively established problem that may still be intentional. | Allowed; fails with `-fail-level warn` |
| `info` | A conclusively established source or project fact worth noting. | Allowed |

The analyzer only reports claims it can establish. The effect of an unknown command depends on the selected world. In a closed project it is an error. In an open project it is a warning because an extension may supply it.

Severity describes the impact of each finding.

- `error` means the established fact invalidates source structure or a static relationship.
- `warn` means the established fact is hazardous but may be deliberate.
- `info` describes a non-fatal fact.

A wrong `info` is still a false positive. Checks that cannot meet the same confidence threshold stay disabled or are limited to `-world closed`, where the project symbol set is explicit.

See [checks and known limits](docs/checks.md) for the complete diagnostic reference.

## Source selection and configuration

Directories default to `-world closed`. Missing required functions are errors. Single files default to `-world open` because a definition can live in another file. Use `-world open` to keep the previous directory behavior for external calls. Register a known extension with `-builtin NAME`.

`-engine` selects `common` (default), `emuera-em`, or `emuera-1824`. For files without a BOM, `-encoding auto` considers UTF-8, CP932 and CP949. If several decodings are valid, only their shared conclusions are reliable. Use `-encoding utf-8`, `-encoding cp932` or `-encoding cp949` when the encoding is known.

Store reusable project options in `.eracheckrc`; command-line values override scalar settings. See [Source selection and configuration](docs/configuration.md) for discovery rules, runtime configuration, filters, and encoding.

## Output and exit status

Text output follows this shape:

```text
ERB/MAIN.ERB:17:1: error[ERA100]: undefined function "SHOW_MENU"
checked 4 files, 18 functions: 1 errors, 0 warnings, 0 infos
```

`-format json` emits one versioned JSON object containing `schemaVersion`, `files`, `functions`, `errors`, `warnings`, `infos`, and `diagnostics`. Every diagnostic has `file`, `line`, `column`, `severity`, `code`, and `message` fields. When a source path contains bytes that are not valid UTF-8, `file` uses percent-byte escaping and includes `fileEncoding: "percent-byte"` so the original path remains distinguishable and reversible.

`-format sarif` emits SARIF 2.1.0 with registry-backed rule metadata. `-proofs` adds available proof facts and contract provenance to JSON or SARIF. `-print-level error|warn|info|none` limits text, JSON, and SARIF output to diagnostics at or above that severity (`info` by default). Output counts reflect the filtered diagnostics. This does not affect the exit status; use `-fail-level` for that. In particular, `-print-level warn` suppresses informational `ERA201` output while retaining errors and warnings. `-fail-level none` permits every diagnostic and therefore returns status 0 unless usage or loading fails. Use `-list-rules` or `-explain ERA200` without a target to inspect the rule registry.

| Exit status | Meaning |
|---:|---|
| 0 | No diagnostic meets the configured `-fail-level` (with the default, no errors). |
| 1 | A diagnostic meets `-fail-level` (`error` by default). |
| 2 | Invalid CLI usage or the target could not be read. |

For CI that rejects warnings:

```sh
go run . -fail-level warn ./game
```

CLI migration:

| Removed | Replacement |
|---|---|
| `-json` | `-format json` |
| `-sarif` | `-format sarif` |
| `-strict` | `-fail-level warn` |
| `-profile emuer` | `-engine common -world open` |
| `-profile minimal` | `-engine common -world closed` |

## Analysis depth

`-analysis-level minimal|light|medium|heavy|full` selects the work performed. The default is `full`, preserving the existing analysis. `.eracheckrc` accepts `analysis-level=medium`; an explicit CLI/API value overrides that setting.

| Level | Analysis performed |
|---|---|
| `minimal` | Loading, decoding, preprocessing and unambiguous basic block errors |
| `light` | Minimal plus declarations, scope, static references, argument contracts and source-local literal/type checks |
| `medium` | Light plus intraprocedural CFG, values/ranges and character/resource state |
| `heavy` | Medium plus static-call SCC summaries, return/effect and certified post-state |
| `full` | Heavy plus state-resolved FORM discovery and summary/CFG fixed-point iteration |

Lower levels actually skip stages; they do not run full analysis and filter its results. `minimal/light` do not build flow state, `medium` does not compute user function summaries, and `heavy` does not iterate FORM discovery. Basic shallow block checking stays silent within functions with conditional or unsupported recovery contexts; deeper structural and expression-context checks run from `medium` onward. Literal `EXISTCSV` precision is available from `medium`. A `heavy` CFG can use an already-certified callee after resolving a FORM locally, but it does not feed newly discovered edges back into the summary solver.

All levels keep the same proof requirements for checks that use flow claims. Unknown calls invalidate affected facts rather than acquiring guessed summaries. More analysis can suppress a candidate as well as reveal one, so diagnostic sets need not strictly nest. Direct syntax, loading, declaration, and contract diagnostics are owned by their stage; only candidates that carry a source-certified flow claim go through the independent proof boundary described in the architecture documents. When stages are omitted, text identifies them, JSON includes `analysis` with `level` and `skipped`, and SARIF places it in `runs[].properties.analysis`. If interpretation is uncertain, `analysis.withheld` reports affected files or sites, including at full depth. These counts do not affect the exit status. Depth is independent of Error/Warn/Info, `-print-level` and `-fail-level`; failure status uses diagnostics actually produced at the selected depth.

## License

eracheck is licensed under [AGPL-3.0-only](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the Go runtime and standard library notice.
