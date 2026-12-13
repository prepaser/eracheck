# Diagnostic accuracy

The controls check language contracts on synthetic inputs.

## Controls

From the repository root, with Python 3.11 or later and the Go toolchain available, run

```sh
go build -o /tmp/eracheck .
python -B scripts/accuracy/controls.py /tmp/eracheck --output /tmp/controls.json
```

Each pair varies a source feature while the expected code, file and line come from the contract. There are 42 pairs under each of three engine settings. Full closed-world analysis runs on fresh temporary inputs. Only the target diagnostic is scored. Several reports of that code at the same location count as one site. A report at the wrong site counts as both a false positive and a miss when the expected site is absent. Precision is TP / (TP + FP), recall is TP / (TP + FN), and a zero denominator gives JSON null.

To include 48 observations from [Emuera EM methods](native/README.md), set `STATEMENTS_DIR` to the runtime’s `Script/Statements` directory and run

```sh
python -B scripts/accuracy/native/probe.py --runtime "$STATEMENTS_DIR" > /tmp/emuera.json
python -B scripts/accuracy/controls.py /tmp/eracheck --native /tmp/emuera.json --output /tmp/controls.json
```

These observations use only the EM profile. The operand values and error classifications come from the extracted runtime implementations. Overflow with a nonzero divisor is negative for ERA146. A multidimensional index outside both axes is one positive ERA138 site. The harness uses arithmetic to construct the minimum signed integer without relying on parser-specific literal conversion.

The report records every observation, source hashes for the optional native methods and per-code scores. The command exits 1 on any disagreement. The three engine settings share implementations. Treat these checks as a regression suite.
