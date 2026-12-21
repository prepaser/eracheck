# Development

Run commands from the repository root.

## Setup

Use Go 1.26.10 or newer, as specified in [go.mod](../go.mod). The check scripts also use Git, Bash, and `rg`. Install `staticcheck` for source checks.

The build embeds the CP932 and CP949 lookup tables directly. Run `python3 scripts/gen-codepages.py` to regenerate them using Python's standard codecs. Entries are little-endian 16-bit code points in ascending lead and trail byte order. Zero marks an undefined pair. Normal Go builds require no generator or external modules.

```sh
go build -o eracheck .
go run . /path/to/project
```

See [Architecture](architecture.md) for package ownership and the proof boundary, [frontend design](frontend.md) for loading and preprocessing, and [checks](checks.md) for diagnostics and known limits.

Keep changes in the owning stage. Unknown runtime behavior must remain unknown rather than becoming a guessed value or diagnostic. Use small synthetic fixtures instead of copied game text, names, or local corpus paths. Write ordinary examples, comments, and documentation in English; use non-ASCII inputs when they exercise encoding, identifier handling, or another Unicode-specific behavior.

## Precision boundaries

Recognizing a built-in does not mean every overload or runtime behavior is modeled. Unsupported or conflicting behavior stays unknown; built-in contracts and runtime availability remain in the checked-in contract manifests used to generate the analyzer tables.

Modeled built-ins are not exact for every overload or runtime state. Array reductions require authenticated declarations, in-range bounds, and known elements: `SUMARRAY` supports the last axis of rank-1–3 arrays with fixed preceding coordinates, while `MAXARRAY` and `MINARRAY` remain rank-1 only. Nested reduction proofs must bind their dependencies before their parents; map iteration order must not affect diagnostic coverage.

Character-axis reductions require a source-declared `CHARADATA` array, an independently verified character count, and literal-coordinate writes with a verified straight-line path. Character-axis reduction proofs require rank-1 arrays; legacy `SUMCARRAY` also accepts numeric character scalars and higher-rank arrays. Valid numeric `CHARADATA SAVEDATA` declarations are included.

Implicit selectors on source-declared `CHARADATA` use the current `TARGET` for abstract identity, but claims still require independently verified selector lineage. Bare accesses without explicit coordinates remain unknown.

DataTable column methods read their column name only after finding the table. `DT_COLUMN_ADD` reads its type and nullable arguments only when that column is absent. Proving absence requires source/CFG evidence of `DT_RELEASE` followed by `DT_CREATE`, leaving only the default `id` column; `DT_CREATE` alone may retain an existing schema. Prior column mutations, uncertain calls, and unknown column contents remain conservative. `DT_COLUMN_EXIST` can return `MaxInt` for imported column types outside its five built-in types.

Literal XML validation is tri-state. Definite structural failures may produce diagnostics, and a restricted internal DTD subset containing only literal general entities may establish that the document loads and that later arguments are reachable. XPath selection remains unknown for every DTD document because the literal selector model intentionally excludes the DOCTYPE branch. External identifiers, parameter entities, recursive references, other DTD declarations, and runtime-specific numeric character references remain unknown; a failure detector returning false is not a validity proof. The native nonvalidating loader does not require the DOCTYPE name to match the document root.

XPath execution proofs separately require a plain location path without unresolved namespace prefixes; predicates, functions, and unions remain unknown. Balanced delimiters do not establish that `SelectNodes` succeeds. XML declarations are checked against the native string loader, which receives decoded text rather than selecting a decoder from the encoding name. Encoding values outside the positively modeled subset remain unknown.

An eager diagnostic prefix is not a complete argument-effect footprint. Arguments that may execute must invalidate affected facts even when they cannot support a diagnostic. Unknown XML validity does not prove that later arguments are skipped. `XML_GET` reads its output style before its integer output selector, including when a valid XPath selects no nodes; string-array output selectors are references, not evaluated expressions. `XML_REPLACE` evaluates and parses its replacement payload before reading the resource key; missing resources still skip the XPath.

Both runtimes expose a method as a command when no explicit command takes precedence in that runtime. Normal return assigns the method result to `RESULT` or `RESULTS`; an expression call has only the method's intrinsic output effects and the enclosing expression's effects. For example, `ABS 1` writes `RESULT`, while the explicit `POWER` command writes its destination. A zero `MAP_GETKEYS` output flag skips its array and count writes, but command form still assigns the returned string to `RESULTS`.

Output effects depend on the overload and execution path. `DT_TOXML` and `XML_GET` output-array operands bind the whole backing array, so `USER_S:1` does not move the write origin. For an existing table, `DT_TOXML` writes schema output to explicit element zero or implicit `RESULTS:1`; its command return separately writes data XML to `RESULTS:0`. A missing table returns an empty string without writing the schema output. Command calls, expression calls, and calls evaluated inside formatted values or widths need independent output-preservation checks. Implicit RESULTS outputs also overlap compatible REF storage: `CHKDATA` and `CHKCHARADATA` write element zero, EM-only `HTML_SUBSTRING` writes two elements when space exists, and `FIND_CHARADATA` writes a prefix bounded by matches and output length. A fresh empty table makes default-output `DT_SELECT` write zero to `RESULT`; it leaves an explicit output array unchanged. A name enumeration with no matches preserves `RESULTS`. These facts require independent source and resource evidence. Raw string assignments containing apparent method calls cannot establish that those calls executed.

Restoring REF post-state from an expression call requires a unique, mandatory call site with source-bound actuals. Conditional and repeated calls remain conservative. Bare rank-one array writes also restore their element-zero alias; scalars and higher-rank arrays must not acquire that alias.

Ordinary function REF actuals bind the complete non-character array, including when the actual has selectors. Callee element writes use coordinates from that array's origin. Calls invalidate all affected global and REF footprints before restoring certified post-state; overlapping actuals must not make the result depend on map iteration order. TARGET and TARGET:0 share selector identity. Selector mutations invalidate implicit character facts independently of engine-effect classification; restoring the selector requires an independently certified post-state. Construction and any reached selector restructuring remain separate obligations.

REF storage can alias an ordinary global counter in either direction. Implicit loop writes and assignments through references invalidate overlapping facts. A single visible caller does not prove that same-rank REF storage is disjoint in an open world; unknown external bindings remain unknown.

Ordinary private variables default to STATIC. Reentrant calls can change the caller's STATIC storage, including through indirect calls. DYNAMIC storage and REF bindings have separate invocation frames. Exact private post-state is limited to source-authenticated numeric scalar assignments selected by a literal ARG comparison; unsupported bodies retain conservative effects.

`COUNT` is shared global storage, including its implicit REPEAT and loop-tail writes to element zero. Other elements need separate mutation footprints. A stable selector does not make a pseudo-variable read stable: `RAND` samples on each access, debug `__LINE__` belongs to its source position, and `LINECOUNT` depends on output. Exact output increments require source-proven display state under normal enabled-console execution. Argument construction can still fail before a skipped print is discarded.

Array-search target expressions can be skipped by range validation or evaluated repeatedly. Target effects remain conditional unless the native range is independently authenticated; `CMATCH` uses the character count, not the array's last dimension. Range operands and reference selectors retain their native evaluation order.

Nested scalar increment post-state is certified only for supported, source-bound forms with a verified previous value, writable declaration, matching function identity and unshadowed builtin authority. The supported wrappers are evaluated string assignment through `TOSTR` and `PRINTV ABS`; raw string text, unknown aliases, competing mutations and unsupported control flow remain uncertified.

Authenticated literal `ADDCHARA` and `ADDSPCHARA` operations can advance the character count, but character changes invalidate existing element facts. `REPLACE` precision accepts valid UTF-8 literal patterns without regex operators and replacement strings without substitutions; empty patterns remain unknown.

Explicit `ALIGNMENT` state requires independent source/CFG verification on every incoming path. Unknown calls and conflicting branches invalidate it. A proven return value does not establish normal completion of a call. Counted-loop completion requires authenticated bounds, an unmodified non-formal local counter, and a non-overflowing final increment. Exact integer actuals and explicit constant defaults establish completion only for that invocation; nested loops and unresolved bounds remain uncertified.

FOR entry checks distinguish the selector used to write the start value from the selector read for comparison. Source verification of a changing selector supports only an authenticated straight-line prefix of literal integer assignments; REF declarations, calls, control flow and unresolved values leave entry unknown. REPEAT resets COUNT before evaluating its end expression and compares against the resulting COUNT.

Unknown label normalization retains possible jump targets. Identical spellings resolve independently of culture; possible aliases cannot establish absence or unreachable code. Conditional labels retain every possible source position, and an optional jump keeps its fallthrough unless a target is definitely present. Index bounded name variants for ordinary, TRY-list and CATCH jumps rather than comparing every label for each query; unbounded names remain conservative. TRY lists retain source order and stop only at a definitely present candidate. A conditional function header can leave following labels in the previous body, so uncertain ownership cannot establish absence; an unconditional header closes that ownership uncertainty.

Dynamic local-label prefix checks use source-body identity. Repeated event-function declarations share a name but retain separate local-label namespaces. High-degree successor batches deduplicate in source order; CFG compilation must not repeat a linear membership scan for each already unique successor.

Native operators that reevaluate stateful operands use a bounded abstract replay budget. Exhausting it invalidates mutable facts and returns unknown; it must never retain a partial post-state or suppress a diagnostic from an assumed final value.

Input construction and runtime reads have separate, engine-specific argument boundaries. Nonfoldable methods can still restructure their children. Native instructions cache their constructed arguments across loop iterations and function calls, so input guards join first-construction and cached states unless a first-construction witness exists. Missing authority for a potentially forbidden system variable cannot establish its availability.

Timed input captures its duration after argument construction and before later runtime operands can change its dependencies. INPUTMOUSEKEY additionally narrows positive durations to signed int32; other timed input families retain their int64 limits.

Expression array declarations must match the consuming function and live source-catalog revision. Standalone certificates receive that consuming context from their caller; the outer source/CFG claim must bind it to the actual statement. Missing or ambiguous consumers cannot bypass local shadows of global declarations.

Sequential mutation within an expression needs independent write authority and replay. The supported `ARRAYMSORTEX` form authenticates an ordinary numeric scalar option increment/decrement and its initial value before checking a later arithmetic `TOSTR` name. Unsupported effects, aliases or uncertain ordering remain unknown; producer post-write facts are not authority for that check.

Global loading records construction and reduction progress before registration; retries retain effects from expressions already reached. Uncertain header order invalidates affected initial values without choosing an arbitrary first declaration. Nested `GETNUM`/`ERDNAME` restructuring can reevaluate original arguments; its mutable footprint stays unknown rather than acquiring a single-visit post-state. Runtime `HTML_STRINGLINES` skips its width for empty input and may read it repeatedly for nonempty input; replay proves the skip for empty literals and otherwise widens width mutations.

An observed matching ERD entry that fails to resolve remains unknown and reports an input error. Disabled ERD, excluded entries and genuinely absent files do not become read failures.

Unknown UseERD retains discovered user-table sources as uncertain without making unrelated tables uncertain. Observed standard CSV sources that cannot be read or have ambiguous filenames likewise retain table-specific uncertainty. Bare selector names use variable and function-reference precedence before CSV fallback; parentheses reset that fallback context. Preserve grouping through parsing and expression rendering, and keep string selector terms distinct from their eventual numeric indices during construction checks.

Loader snapshots retain native nonzero system defaults and PBAND from enabled `CSV/_Replace.csv` loading; ambient values remain unknown. Private ERB initializers run before header defaults, even when their functions are never called. Their construction uses the global namespace available during scanning; label-private names become available later. Inexact values, uncertain admission and uncertain source order are separate states. Pure literal header defaults use selected-name views; interpolation, opaque calls and mutation retain the required scope and replay checks.

Declared type remains known independently of value or reduction form. Initializer construction checks user/system ranks, character axes, CONST writes and operator types before reducing any entry. Headers construct the complete formal/default list before reducing it, then validate and reduce each argument in order. Invalid formal admission stops before its default; invalid default admission or reduction preserves effects already reached and stops subsequent defaults. A default result type is checked after reduction. Construction folding visits children in native restructuring order, which can differ from runtime operand evaluation order. Selector construction uses SystemNoTarget and CompatiRAND at the native phase. RAND's early zero guard applies to a literal SingleTerm, including grouping and unary plus; later arithmetic, negation, CONST and call folding cannot move that failure before earlier effects. Formatted preflight visits nested expressions once and checks integer conditional predicates; alignment tokens use the runtime's ordinal keyword comparison, independently of culture-sensitive identifier lookup. Definite malformed fields remain distinct from unsupported or uncertain forms. String comparisons produce numbers, while string repetition produces a string.

Formatted strings retain raw escape provenance across parsing, copying and serialization. Construction visits all initializer terms before reduction; reduction preserves the native term order and formatter failures, including signed int32 curly widths. Known mutable values are distinct from native Single compile-time terms. Macro lexical admission can accept an exponent boundary while exact numerical evaluation remains unknown when CLR conversion results are platform-dependent.

Proof caches reuse immutable source views, declaration indexes and resource prefixes within their owning context. Both source-index and declaration-catalog digests include namespace completeness and runtime settings; matching visible text alone does not authorize cross-context reuse. Live readers are revalidated and released contexts cannot issue cached proofs.

## Changing an operator

Check the assignment reader, argument builder and operator implementation in both supported runtimes. Record a valid example, an invalid example and an observable result. A downstream condition or divisor can establish the value a statement produced. An empty diagnostic list alone cannot establish that the analyzer executed the assignment.

Update token recognition and precedence in `runtimelex`, then update the operator plans in `internal/analyzer/contractmanifestgen` and regenerate the contracts. Pass parsed operands through the existing IR. Keep source replay independent of analyzer state. See [assignment and expression rules](architecture.md#assignment-and-expression-rules).

Run `go test -count=1 . -run TestAssignmentCLI` to exercise option parsing, analysis and JSON diagnostics for both file and directory inputs across all three engine profiles and five analysis levels. Keep expected values independent of the generated contracts. For ordering changes, include a case where the wrong order changes the outcome and verify that a skipped or failing operand cannot supply later facts.

## Checks

The [accuracy harness](../scripts/accuracy/README.md) checks paired synthetic inputs and optional runtime method probes. It also compares two binaries on a user-supplied external project, including their resource usage and detection of controlled edits. Keep the report, labels and inputs outside the repository.

Use [scripts/check.sh](../scripts/check.sh) to select the appropriate scope:

| Command | Runs |
|---|---|
| `scripts/check.sh quick ./internal/flow/...` | Tests for flow, its implementation packages and integration tests, plus a whitespace diff check |
| `scripts/check.sh lint internal/flow` | Qlty checks for the named paths without automatic fixes |
| `scripts/check.sh source` | Go formatting validation, vet, staticcheck, generated contract and diagnostic table checks, and a whitespace diff check |
| `scripts/check.sh verify` | The ordinary test suite and source checks |
| `scripts/check.sh full` | The race-enabled test suite and source checks |
| `scripts/check.sh tooling` | Shell harnesses for the check and profiling scripts |

For a single regression, run the relevant test directly:

```sh
go test ./internal/flow/... -run TestConditionalIndexTernaryDoesNotWarnForUnselectedNegativeIndex -count=1
```

`verify` and `full` default to `GOMAXPROCS=2`. To also limit package build and test concurrency:

```sh
GOMAXPROCS=2 GOFLAGS=-p=1 scripts/check.sh verify
```

## Generated files

Builtin and system-variable contracts come from the manifests in [internal/contracts/data](../internal/contracts/data). Diagnostic rule metadata lives in [internal/contracts/rules.go](../internal/contracts/rules.go). Update these inputs rather than editing generated Go tables or the generated rule tables in `docs/checks.md`.

```sh
go generate ./internal/analyzer
scripts/check.sh source
```

The builtin manifest supplies graphics argument ranges (`graphicsGuards`), the first zero-based operand requiring an existing buffer (`bufferFrom`), activation guards (`activationGuarded` with a zero eager prefix), arity-specific result ranges and parameter types for counted method overloads (`countedTypes`). Generation emits [analyzer metadata](../internal/contracts/builtin_metadata_gen.go) and separate verifier tables. Check runtime availability and allowed arities before selecting parameter types.

[Analyzer specifications](../internal/contracts/builtin_specs.go) are maintained by hand. Update them for evaluator selection, storage effects, engine-specific count rules and other analyzer behavior. Review the generated diff with the manifest change and check both command and method forms where available.

## Profiling

Compare the working tree against a Git revision using an explicitly selected local corpus:

```sh
scripts/check.sh profile /path/to/corpus HEAD /tmp/eracheck-profile
```

Use a fresh output directory outside the corpus. Keep corpora and machine-specific paths out of committed fixtures and documentation. The comparison verifies input-corpus identity and records performance measurements and diagnostic counts. Compare diagnostic output separately because equal counts do not establish parity.

The built-in profiling runners use the analyzer package's `BenchmarkCorpus`. Direct corpus and median runs default to full analysis even when the corpus configuration selects a shallower level; `ERACHECK_BENCH_ANALYSIS_LEVEL` selects an explicit depth for those runs. Comparison remains full-only, and the analysis-level runner measures each depth. The benchmark's `post-gc-heap-bytes` metric is the process-wide heap after GC, including the benchmark harness and retained caches. TSV output keeps the `retained_bytes` column; parsers also accept the earlier `retained-bytes/op` metric when reading historical measurements.

Flow microbenchmarks must use the same IR storage and metadata in both revisions. Project normalized statements into fixtures without adding operand ranges that production does not cache, and initialize CFG scratch before timing. Comparing legacy statement storage with model-backed storage measures different workloads.
