# Execution verification

Run the scripts from any directory with Python 3 and an analyzer binary built from the source under test:

```sh
python scripts/execution-verification/matrix.py /path/to/eracheck
python scripts/execution-verification/projections.py /path/to/eracheck
python scripts/execution-verification/attack.py /path/to/eracheck
python scripts/execution-verification/build.py /path/to/fullscan --fullscan
python scripts/execution-verification/recovered.py /path/to/eracheck --reference /path/to/fullscan
python scripts/execution-verification/build.py /path/to/map --backend map
python scripts/execution-verification/build.py /path/to/fact --backend fact
python scripts/execution-verification/recovered.py /path/to/fact --reference /path/to/map
```

The 378-case matrix checks independently specified diagnostic locations for nested conditional writes and termination, ordered bit operands, calls, display suppression, and lazy expressions. `--baseline` records diagnostic locations from another binary without making equality a pass condition; `--output` writes JSON. Inputs are generated in a temporary directory.

The deterministic projection check generates 180 nested conditional programs. An unknown-define diagnostic must be reached in every concrete projection or preceded by an earlier zero-divisor diagnostic or return. These alternatives prevent execution from reaching the reported site. This checks a zero-divisor property, not complete diagnostic parity.

The witness check builds a Go overlay in a temporary directory. It forges an analyzer-produced call actual while the source remains safe, and requires the downstream sentinel to remain the first fault. It fails if the expected injection point changes. It needs Go and the same checkout used to build the supplied binary.

The builder creates Go overlays from the current checkout and fails if an expected source anchor changes. `--fullscan` disables replay and incremental terminal scheduling. `--backend map` forces the map backend; `--backend fact` forces native fact propagation or its materialized variant when required. These options can be combined. Compare binaries built from the same source.

The recovered check verifies file hashes and runs 150 case/profile observations. Without `--reference`, the candidate gets a smoke test that checks process success and the JSON diagnostic structure. Use `--reference` to compare complete proof JSON byte for byte on identical input paths. The comparison includes the smoke test. The optional `--historical` flag compares the historical binary's codes, locations, order and messages with recorded expectations. This repository does not include the historical binary.

The preserved 50 inputs comprise 30 audit copies and 20 reconstructed cases, not byte-identical restorations of all missing originals. The audit-only configuration was removed; its overwritten original cannot be recovered. The manifest records origins and file hashes. The separate regression catalog below covers the 667 full-recomputation comparisons.

The source-bound regression catalog makes the previously external R64/R65 checks reproducible without scratch directories. It stores 712 deduplicated fixtures as SHA-256-addressed text blocks, including the original source bytes and configuration. The catalog contains 694 recorded code-and-line expectations, 667 cases for complete proof JSON comparison, and 186 cases for independent audit replay. These are observations rather than 1,547 distinct fixtures. Fixture reconstruction verifies every file hash.

```sh
python scripts/execution-verification/baseline.py /path/to/eracheck
python scripts/execution-verification/baseline.py /path/to/eracheck --suite parity --reference /path/to/fullscan
python scripts/execution-verification/baseline.py /path/to/eracheck --suite all --reference /path/to/fact
go build -o /path/to/era200audit ./internal/analyzer/era200audit
python scripts/execution-verification/audit.py /path/to/era200audit
```

The prior suite checks recorded diagnostic code and line pairs. The parity suite compares complete proof JSON between binaries on the same reconstructed input path. `--group` selects a group and may be repeated. `--output` writes a summary and failure details. A mismatch exits nonzero. The source-bound audit reopens and verifies each recorded proof outcome, checks expected emitted ERA146 locations, and requires reconciled summary records. Build each executable from the tree being tested.

For an external project, supply both executables, an existing project directory and its runtime profile.

```sh
python scripts/execution-verification/corpus.py /path/to/baseline /path/to/candidate /path/to/project --engine emuera-em --level full --output /path/outside/project/comparison.json
```

The command fingerprints all project files and entry names before and after each analysis, compares complete output JSON on the same project path, and records added and removed diagnostics including proof information. A changed input or executable invalidates the comparison. Differences return a nonzero status by default. `--allow-differences` preserves the report and permits an intentional difference to return success. The command uses one worker and reports wall time and CPU time as observations rather than performance gates. Project source and output stay local. The output path must be outside the project.
