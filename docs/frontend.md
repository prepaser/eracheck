# Frontend architecture

Eracheck preserves source order because Emuera macros, conditional compilation, lazy providers, and declarations are order-sensitive. The frontend therefore uses a staged pipeline without converting the project into an unordered global parse.

```text
frontend.Analyze → frontend.Result (model.Project, candidates, runtime facts)
semantic.Analyze → model.SemanticResult
flow.AnalyzeProject → flow.Result
```

The production source reader recognizes CR, LF, and CRLF while preserving byte spans and parses each physical line directly into the preprocessed stream. Runtime CSV, configuration, and name-table readers share the same line cursor. Continuation delimiters use the stream reader's broader Unicode trimming, while identifiers and call actuals preserve non-lexical whitespace such as NBSP. ERH files require sharp directives and cannot hide invalid lines with ERB SKIP preprocessing. Lexical whitespace is space, tab, and optionally U+3000; native bracket directive keywords are case-sensitive. Continuations are assembled only in a selected active region; an inactive `{` cannot consume a following `[ENDIF]` or function header. Literal GOTO targets are collected from the resulting typed statements for SIF adjacency.

Scripts with NUL characters still receive ERA001. If the decoded text is unambiguous and every NUL is confined to a standalone ordinary comment, the loader retains the original text and can analyze the rest of the file. Continuation bodies, source markers and potential rename substitutions in the affected line prevent this recovery. The audit reader hashes the same decoded text. Configuration and table decoding remain strict.

Function availability can use encoding-ambiguous UTF-8 sources when the syntax that establishes function names is invariant. The check requires ASCII function headers, restricted declaration directives and an ASCII first token byte on executable rows. It rejects opaque loader effects, uncertain source sets, conditional or continuation syntax, rename references and executable comment markers. Body text and variable declarations retain their own uncertainty.

Frontend preprocessing expands the shared macro environment in runtime loading order and records source location, active state, conditional depth, and the command form used by the CFG. Emuera visits files before subdirectories; the 1824 snapshot visits subdirectories before files. `SortWithFilename` controls sibling ordering and defaults to `NO`, while the analyzer uses a deterministic fallback only when the native enumeration order is unavailable. `common` with `SortWithFilename=YES` replays both runtime orders and decoding policies for an audited source subset and keeps only macro entry facts and semantic values that agree; other collations or encoding-dependent interpretations remain unknown and taint only the affected facts. A single ERH is stable before ERB files; conflicting or unresolved multi-ERH visibility is marked unknown. Its result is preallocated to the logical-line count. SKIP and selected conditional regions remain in the preprocessed stream with `analyze=false`; this lets SIF adjacency retain its physical-line semantics without exposing excluded source to later checks.

Executable source markers preserve their byte positions: `;!;` is active in both engines, `;#;` requires debug mode, and leading `;^;` is modern-only. The common profile keeps modern-only source ambiguous. Runtime data readers and their source witnesses carry the same marker and debug policies; raw configuration, rename, and replacement readers keep their separate behavior.

Frontend orchestrates parsing with the shared statement, expression, declaration and function-header parsers in `model`, and publishes the resulting statements, expressions, function ranges, and structural annotations through `model.Project`. Its builder reader is live until construction finishes; published views are borrowed and read-only. Semantic then builds immutable symbol, reference, jump, FORM, and REF-actual indexes. Flow receives only those stage results; it does not own frontend or semantic maps.

| Lifetime | Retained data | Released data |
|---|---|---|
| Project | file/source IDs, compact statements, declarations, function ranges, reusable expression nodes | decoded-file scratch after project completion |
| Function | evaluated operands, CFG nodes and states, dynamic FORM expressions, proof scratch | function-local arenas after reporting |
| SCC component | kernel expression arena, typed summary operations, reverse-call work queue | plan and state storage after certification |

## Runtime loading and validation

Modern EM derives function and command case matching from `IgnoreCase`; only 1824 applies `CompatiFunctionNoignoreCase`. The common profile keeps disagreements unknown. Reserved event and system names retain the engine's source-spelling rules rather than inheriting ordinary function lookup equivalence.

Runtime configuration keys follow the selected engine's lookup rules. Modern EM accepts English and Japanese labels; legacy 1824 accepts exact enum names and Japanese labels. Japanese labels work across both engines. The common profile evaluates each engine's interpretation and leaves divergent settings unknown. For example, modern EM ignores `IgnoreCase:NO`, while `Ignore case:NO` applies only to modern EM and `大文字小文字の違いを無視する:NO` applies to both. Use a BOM-marked configuration file when sharing Japanese labels across engines. Modern case-insensitive names use .NET ordinal comparison, which keeps long s and dotless i distinct from ASCII S and I.

Runtime settings are resolved before file discovery. Their effective values retain unknown states rather than OR-merging files or treating invalid values as `NO`. Variables, functions, and labels have independent exact/fold/unknown naming policies, carried through abstract state, reader wrappers, and kernel certificates. CFG, summary, FOR and dynamic FORM capabilities accept known exact or fold policies without merging differently spelled exact identifiers; unknown policies cannot establish source capabilities. Constant calls resolve the function namespace and selected runtime before applying a builtin contract. Declaration expressions and header defaults resolve builtins before label initialization; executable expressions and structural FOR preparation use the initialized function lookup. Literal `EXISTFUNCTION` names retain that builtin's separate case-query contract rather than the ordinary function namespace. An unknown naming policy retains structural and static contract checks and records the omitted flow stages in existing analysis metadata.

`SystemNoTarget` requires explicit character selectors, `SystemIgnoreStringSet` forbids plain string `=` assignments, and `AllowFunctionOverloading=NO` rejects builtin method replacements. Modern EM converts the `WINAPI` drawing mode to `TEXTRENDERER`; legacy methods with an unsupported-backend guard do not evaluate their arguments. Divergent drawing configurations cannot establish argument evaluation or return facts in the common profile.

Configuration path selection and decoding are cached only within a loading request. Discovery supplies the file set for macro order replay rather than triggering another filesystem walk. CSV aliases and name tables share decoded text, not duplicate or abort semantics.

The project configuration accepts a UTF-8 BOM. Exclude patterns use slash-normalized matching on every platform. Explicit source-file requests do not apply directory ignore rules. Discovery records unreadable ignore files, directory entries, and source paths as `ERA000` while retaining the sources that were successfully loaded; a structured result marks `analysis.incompleteSources=true`, and text output states that results are partial. Symlink cycles mark the source set incomplete without inventing a file-read diagnostic. Case-insensitive lazy metadata or character-template filename collisions cannot establish exact provider or character facts.

`UseRenameFile` (default `NO`), `UseReplaceFile` (default `YES`), `SortWithFilename` (default `NO`), `SystemAllowFullSpace`, continuation replacement, and argument-reduction settings participate in frontend processing. An explicitly enabled `_Rename.csv` that is missing from a direct game root produces `ERA142`; arbitrary source directories do not cause parent configuration or files to be inferred. Expression tokenization uses the selected whitespace policy, including unquoted full-width spaces. Macros do not rewrite command tokens or raw PRINT/color text; assignment targets, declaration expressions, and actual FORM interpolations remain expandable. Expansion counts replacements against the runtime's 100-replacement limit and detects self-reference. Reserved and function-like macro declarations are rejected. Trailing preprocessor text is warned about without discarding a valid directive; inactive SKIP source still cannot alter preprocessing state. Plain PRINT operands preserve literal semicolons.

Rename tokens cannot cross physical lines, and a disabled `_Rename.csv` does not produce runtime diagnostics. Formatted-string syntax checks distinguish evaluated fragments from literal text, including nested string arguments and conditional formatted branches.

Macro names end at native lexical delimiters, so replacement text need not follow whitespace. Definitions tokenize replacements even when unused. Replacement tokens may form balanced fragments rather than complete expressions; nested formatted literals retain their own quote and expression contexts.

For a known string variable, plain `=` uses FORM syntax. In `LOCALS = LABEL bonus(15) {PRICE(2)}`, `LABEL` and `bonus(15)` are literal text. Only `PRICE(2)` is an expression. Macro expansion and call discovery follow the same boundary. An apostrophe in `PRINTV` starts literal text through the next unescaped comma or the end of the operand list.

The frontend records nested fields with their source ranges. A field can be checked during construction even when its runtime branch is skipped. The flow analyzer evaluates nested fields through the enclosing expression so that short-circuit operators and conditional branches still apply. The recursion check includes possible calls from these fields and excludes calls on statically skipped paths.

Assignment destination selectors are evaluated before the RHS. Metadata reference methods preserve the first variable's identity without evaluating its selectors. Optional dimensions in defaults may use known global initial values.

Quoted semicolons and conditional markers inside interpolations remain part of the expression. Nested conditional regions are scanned without recursive suffix rescanning. Malformed evaluated fragments invalidate their statement, while raw PRINT text and uncertain preprocessor branches do not produce formatted-expression errors.

CSV/ALS name lookup preserves case and whitespace independently of variable-name folding. ALS loading exists only in the EM snapshot: `common` and `emuera-1824` retain CSV base names without adding ALS facts or diagnostics. Numeric duplicates warn before replacement; malformed ALS rows are skipped, while a duplicate alias stops loading the remaining rows. Alias values are range-checked when used, not merely because the loader accepted an out-of-range value. Disabled or unknown replacement loading does not validate `_Replace.csv`.

An existing runtime data file that cannot be read reports `ERA000` and supplies no facts. Missing optional files remain silent. Mixed source encodings are reported at every analysis level, including `minimal`.

An explicit `-define` set selects conditional branches as a complete set and retains the CLI's case-normalized define names. Without it, source-defined macro names and native `[IF_DEBUG]`/`[IF_NDEBUG]` settings resolve known conditions; unresolved names remain ambiguous. Cross-file macro visibility is exact only when the runtime order is established or the per-runtime `common` replay agrees; unknown header order taints only the affected cross-file names, while same-file definitions remain exact. `[IF DEBUG]` queries a macro rather than debug mode. IF/ELSEIF branch history prevents a selected branch from reactivating ELSE. Resolved bracket directives cannot act as executable IF terminators; ordinary terminators inside inactive regions stay inactive. Ambiguous branches cannot publish a branch-specific constant or execution-time diagnostic.

CSV names have default runtime bounds. VariableSize overrides follow engine-specific availability, dimension limits, and CanForbid metadata. Invalid rows leave previous accepted bounds intact; forbidden storage is distinct from a zero-length array. EM ERD discovery always searches the ERB tree recursively and CSV only at its top level, independently of `SearchSubdirectory`. Rank-one user arrays bind unsuffixed tables; higher ranks bind `@1..@3` tables. ERD names and lookup keys retain their exact whitespace. ERD readers use the configured continuation replacement, report malformed continuations, and publish parsed row locations for bounds checks; semantic analysis does not rescan physical rows. Duplicate, unbound, or out-of-range tables cannot supply exact index facts. Declaration-bound aliases are shared with typed actual-argument classification. Literal ERDNAME/GETNUM/GETNUMB queries become abstract facts only through independent declaration/table capabilities in the EM profile; common and 1824 retain unknown values.

Method validation distinguishes argument shape/type checks, argument construction and constant folding, and execution-time checks. Function header defaults use ordinary method value and reference checks, including character-template absence when the catalog is complete. Nonempty bracketed subnames are rejected before expression reduction, matching the supported native parsers. Foldable reference methods retain array identity: CONST array operations and metadata queries can form valid defaults without reading a mutable array value. Literal short-circuit and ternary exclusion suppress execution-only failures such as skipped `RAND(0)`, not type errors or constant-fold failures in a constructed argument. Certified CFG exclusion also suppresses pending value checks in unreachable statements; `ReduceArgumentOnLoad:YES` retains load-time fold failures there. Modern numeric enum values `0`, `1`, and `2` mean `YES`, `ONCE`, and `NO`. `ONCE` cannot establish unconditional load reduction. Structural FOR argument preparation still runs in unreachable regions. Builtin eager-prefix exclusion is applied after user-function and override resolution.

`ENUM*` and `GETNUM` validate their input types separately from output-reference storage. Character and pseudo variables cannot back user-function REF formals, including user-defined `CHARADATA`. Builtin reference arguments follow their own contracts; a permitted character-array reference is not rejected merely because it is character storage. `ARRAYCOPY` rejects known character storage. Registered `REF` and `REFBYNAME` commands remain runtime stubs (`ERA213`); a `#DIM REF` formal is a different, supported language feature.

## Typed and reparsed source

A statement such as `LOCALS == text` uses the compatibility spelling of assignment. The parser keeps the source span for ERA211 and treats the right side like an ordinary `=` assignment. Equality in expressions and array selectors is unchanged.

Call argument parsing accepts empty `[]` on its own. A nonempty bracketed suffix or additional arguments after `[]` fail before argument evaluation. A trailing comma in a regular argument list adds no slot.

The model statement store retains typed assignments, structured operands, array-index uses, FORM targets, compact expression IDs, and a compact source core. Locations are `FileID + line + column`; command, function, label, target, and leading-word names are project symbol IDs. Operand text is reconstructed from an offset and length in the retained statement text. Reporter and CFG boundaries restore paths and names only when needed.

CFG evaluation operands use a function-scoped scratch arena. Argument policy comes from `BuiltinSpec`; raw-text, debug-only, and eager-prefix commands are parsed according to the runtime evaluation boundary. The CFG consumes the resulting `operandIR` values for division, call, and array-index proofs, then releases the arena immediately after reporting the function.

Expression semantics use the compact arena directly. Abstract evaluation, condition refinement, division checks, and call/array visitors share `ExprID` nodes. Parameterized function-return summaries retain an `arena + ExprID` reference rather than mixing compact children with legacy AST pointers. Legacy expressions remain only at compatibility helper boundaries.

`BuiltinSpec` owns the metadata and family identifiers for abstract evaluation and command transfer; the handlers remain flow-owned. Contract checking, abstract return evaluation, concrete constant transfer, and abstract transfer therefore select the same registered family. Modeled, conservatively unsupported, and reference-conflict methods are checked by a registry drift test so unsupported entries cannot accidentally acquire an evaluator.

Exact and bounded results, their arity policy, and literal resource create/exist/release operations are registry metadata as well. REF call arguments retain their original `operandIR`; contract checking and function effect substitution share one classification of name, exact element, whole array, invalid, or unknown operands. Static calls and exactly resolved FORM calls therefore do not parse their arguments again during summary propagation. Index-use records carry compact source spans and their own parsed expression identity; sharing an unrelated operand AST was rejected after it changed `ERA138` results.

The retained IR does not keep the frontend's complete lexical token stream. It keeps the leading token as a symbol ID and typed expression-call records; function-local CFG construction lexes word references and releases them with the function analysis. This prevents punctuation-heavy source from multiplying project memory while preserving call invalidation and liveness behavior. The shared syntax cursor uses an ASCII fast path for whitespace and the fixed punctuation alphabet, falling back to Unicode classification only for non-ASCII input. Cursor/legacy parity and malformed UTF-8 fuzz tests protect the boundary.

Dynamic FORM interpolation and summary substitution create expressions that do not exist in the retained source IR. They use resettable function/SCC scratch. The independent proof kernel also parses source as part of its trust boundary.

To limit peak memory use, the analyzer parses large `SELECTCASE` and command evaluation expressions only for the current function's CFG.

## CFG streaming

`cfgStream` receives a typed configuration for runtime facts, summaries, authority readers and reporting. Each function first compiles a compact view containing statement IDs, typed annotations, and at most two successors. The stream handles function boundaries, declaration facts, node construction, constant transfer, and flow depth independently. Finishing a function performs CFG build, abstract transfer, and reporting synchronously before discarding nodes and scratch expressions. Frontend function and label boundaries likewise have separate structure handlers; symbol and reference collectors do not mutate their state directly.

## Compatibility boundary

Frontend refactors must not change diagnostics. Verify affected parser and semantic fixtures, including adjacent valid and ambiguous cases. Fix semantic defects separately from structural changes and document the supporting runtime contract.

Unknown conditional declarations cannot establish types, constants, REF ranks or array bounds after the branch. An uncertain function header leaves ownership unresolved until the next definite header. Encoding-dependent CSV sizes remain unknown rather than falling back to runtime defaults.

## Independent proof boundary

Abstract analysis proposes a diagnostic; it does not authorize its own production proof when it submits a source-certified flow claim. For flow candidates using `ERA138`, `ERA146`, `ERA156`, `ERA178`, and `ERA200`, the proof kernel independently authenticates the relevant source and summary fields before the reporter can emit the candidate. Direct syntax, loading, declaration and contract checks remain stage-owned; sharing a diagnostic code does not make them kernel-certified.

```text
source ── analyzer typed IR ── candidate claim ─┐
   └──── proofkernel source/CFG/loop/summary ───┼─ verified claim ─ reporter
                                                └─ failure ─────── suppression
```

The kernel builds source and declaration authority from the preprocessed lines, then independently verifies loop and summary claims. The paths may share immutable source text and generated verifier contracts. They do not share expression nodes, CFG edges, abstract state, or computed summary results. Certification is field- and target-granular: failure to prove one global or REF element does not authorize it, but does not erase an independently verified field. Production verification failure suppresses the diagnostic; strict and shadow tests fail immediately.

## Streaming expression boundary

Both compact and compatibility expression parsers consume the same source-span token cursor. Production analysis does not retain a token slice. Constraint checks project only symbols and exact array elements used directly by comparisons; shared immutable facts are linked only when a builtin call or context lookup requires them. Refinement materializes the normal CFG environment only when it emits a successor state.

Large expressions memoize abstract values and evaluation-order access within one read-only evaluation. The cache is bound to its arena and state, distinguishes reads before and after writes, and is never reused across assignments, calls with new bindings, or scratch resets. Small expressions use the uncached path.

Function return syntax is collected once into typed return plans. The summary solver joins those plans with global/REF writes, category effects, and the tri-state return status. Literal, formal-only, and structured return facts therefore share one source scan and one invalidation boundary.

The general syntax layer follows the same lifetime rule. A `syntaxCursor` returns source-backed token spans to statement parsing, target resolution, symbol collection, and liveness. Only compatibility tests materialize a token slice. Function-local expression nodes use a reusable scratch arena that is reset after CFG reporting; retained project expressions remain in the project arena and are never reset.

Function summaries own return values, canonical formal expressions, exact formal dependency bits, global/REF writes, effects, and return state. CFG facts are generated from those summaries rather than maintained as a second return database. Unknown actual arguments that correspond to unused formals no longer discard a proven result, while their runtime evaluation is still checked.
