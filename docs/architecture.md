# Architecture

## Dependency direction

```text
analyzer facade
├── frontend ── model, runtimelex, proofkernel/source
├── semantic ── model, contracts, proofpolicy, proofkernel/form
├── flow ────── model, contracts, proofpolicy, proofkernel
└── contracts ─ model

proofkernel/* ── runtimelex + independent verifier contracts
```

The facade passes immutable stage results explicitly; `flow` does not import `frontend` or `semantic`. `proofkernel` is independent of every production analysis package, including the analyzer builtin registry. `TestProofKernelIndependentOfAnalysis` in [proofkernel_architecture_test.go](../internal/analyzer/proofkernel_architecture_test.go) checks that trust boundary. Other package relationships describe the current organization rather than a fixed import allowlist.

The kernel is organized by verification responsibility. Values, policies, syntax, contracts and source snapshots form its lower layers; expression and graph verification feed loops, summaries, state lineage and composite claims. Shared character, resource and mutation logic lives in sibling kernel packages, and condition verification lives in `expr`.

`source.Catalog` is the canonical copied source index. `source.DeclarationCatalog` owns declaration and function-source authority and maintains its source index; `CompileDeclarationSnapshot` uses a private snapshot, while `CompileDeclarations` retains a reader for freshness checks. `source.FunctionLine`, `source.Revision` and `source.TextDigest` describe and identify source, and `source.FunctionAvailability` binds function lookup to the catalog and policies. A `summary/graph.Context` composes a declaration catalog, a loop context and CFG authority caches. Releasing it invalidates those caches and releases the declaration catalog; releasing a loop context alone clears only its own caches.

Function shadow checks bind each header to the immutable source index when the declaration catalog issues the authority. Later checks verify the same index, source digest, catalog and naming policy. Releasing either catalog invalidates the authority.

Within `summary`, `graph` owns source context, function-source descriptors and hashes, CFG certificates, compiled graphs and authority; `gate` owns return-gate representations; and `completion` verifies normal completion. `engine` normalizes and queries source, interprets raw nodes, solves the mutable summary lattice and owns capabilities, seals and tokens. Transient gate, CFG topology, call and binding authorizations are issued within `summary/internal/authorization`; shared call proofs, FORM tokens and digests remain in `proofkernel/internal/evidence`. `application` checks call and FORM proofs using read-only engine queries; its opaque FORM binding supplies a graph projection while retaining the original proof checks. The root `summary` package coordinates verification through its facade.

Flow separates IR, values, storage, call data, certificates, evaluation, CFG propagation, proof checks and summary solving. Its root package keeps the API and project coordination. See [IR lifetime](#ir-lifetime) for storage and scratch rules.

## Package ownership

| Package | Owns | Does not own |
|---|---|---|
| `runtimelex` | Operator tokens, precedence, quoting, interpolation boundaries and physical lines | Parsed operands, symbol resolution and execution |
| `model` | Compact IR storage, IDs, source spans, shared syntax parsers, symbols, semantic DTOs and configuration | Project loading and preprocessing, mutable analysis state, reporting policy |
| `contracts` | Rule metadata, operator semantics and builtin contract descriptors | Project state and transfer handlers |
| `frontend` | Source and runtime-data loading, decoding, discovery, logical lines, preprocessing, parse orchestration and structural annotations | Symbol resolution and CFG conclusions |
| `semantic` | Declarations, scopes, duplicate/lazy resolution, calls, jumps, REF actuals and argument contracts | Frontend maps and CFG environments |
| `flow` | CFG, abstract state, summaries, FORM fixed points and proof adapters | Source loading and public compatibility policy |
| `analyzer` | Public API, stage orchestration, severity application and result ordering | New parsers or reusable graph algorithms |
| `proofkernel` | Independent source parsing, certificate DTOs and verification | Analyzer AST, CFG, state or registry conclusions |

Frontend orchestrates project parsing using the shared statement, expression, declaration and function-header parsers in `model`. Those parsers operate on supplied text and syntax policies; they do not discover project files or resolve project symbols.

Each stage builds mutable indexes privately and returns immutable, source-ordered data. Compatibility aliases may remain at the public boundary, but a second retained project IR is not allowed.

## Stage data flow

```text
source bytes
  → frontend result / model.Project
  → semantic symbols, references and candidates
  → flow graphs, summaries and proof claims
  → analyzer result merge and ordering
```

Source order follows the selected runtime. Emuera processes files before subdirectories; the 1824 runtime processes subdirectories before files. `SortWithFilename` changes sibling ordering only. `common` retains facts shared by both supported orders and decoding policies; unresolved enumeration, conflicting header visibility, encoding-dependent interpretation and incomplete lazy metadata remain unknown.

The frontend performs decoding, case-insensitive `.erb`/`.erh` discovery, configuration loading, macro and conditional preprocessing, logical-line construction, `SKIP` handling, and structural recovery. It records typed index uses and FORM targets once. Semantic consumes those records for declarations, scope, calls, jumps, REF actuals and builtin contracts. Flow consumes the same records and does not rescan source-backed indexes or FORM syntax.

Discovery and macro replay use the same discovered file set. Runtime configuration and CSV decoding caches are request-local; consumers retain their own precedence, duplicate and recovery rules. Semantic keeps function-local scope in a separate context and publishes it through the source-ordered project result.

Semantic loading admits global declarations through a retry queue and binds user tables immediately after successful registration. Full semantic analysis resumes that prepared state without replaying global effects. Minimal analysis with user-table sources runs only this shared loading phase before collecting table diagnostics.

`runtimelex` reads CR, LF and CRLF as physical boundaries and keeps the original byte spans. The frontend and verifier share directive tokens under the active whitespace policy. Each independently follows conditional regions and assembles continuations. The verifier checks projected rows against raw source. `model.SourceFile` resolves headers and containing statements over ordered, half-open function ranges rebuilt for each projection.

## IR lifetime

`flow.AnalyzeProject`, its audit and timing variants, and `flow.AnalyzeStaticProject` consume the supplied semantic result. Flow can change runtime check suppression and reachability. Build a semantic projection cache before handing off the baseline. A successful cache keeps its own copy of those checks, so each projection starts with semantic decisions only.

The model-owned store is the only retained source IR. It uses `FileID`, `StatementID`, `ExprID`, `SymbolID`, source spans and owned text only where preprocessing changes the source. Typed operands, index uses, TRY-list context, FORM target parts, assignments, calls and block annotations refer to compact IDs rather than raw strings or pointers into scratch memory.

Function CFGs and semantic plans are function-local views over model ranges. Expression, CFG, dynamic FORM and proof scratch is reset after reporting; summary scratch is released after its SCC component. No stage may retain a pointer into another stage's resettable storage.

`IRBuilder.Reader` is a live builder view, not a frozen snapshot. `Project.SourceView`, `MacroView`, and `LoaderFacts` are borrowed read-only views after frontend publication; their nested slices and maps refer to project-owned storage and must not be mutated or retained after that project stage ends. `Project.Files` and `Project.Sources` are detached outer slices, but their source records still refer to the project IR. Flow state tables likewise distinguish borrowed environments from detached copies; code that mutates a returned environment must request a detached copy.

Liveness includes implicit inputs to edge decisions. For example, `REPEAT` must retain `COUNT` until the edge comparison even when only the bound appears in source. Summary refinement classifies the operation before requesting branch state.

Edge-specific liveness pruning requires an owned state. Unrefined sibling edges must separate their shared transfer state before pruning or applying other edge-specific mutations. A replay session lends its published state table until the next propagation. Starting a fresh generation retires the previous generation’s map leases.

Checked-in contract manifests are the authoritative inputs for the generated contract tables. The analyzer binary consumes those generated Go tables and does not load external source trees at runtime. Manifest refreshes are explicit generator operations, so an installed analyzer remains self-contained.

Exact static and verified FORM calls participate in summary discovery. Dynamic, ambiguous, unsupported or incompletely recovered targets retain conservative fallthrough and invalidate only the affected fact family. `TRYCALLLIST`, `TRYJUMPLIST` and `TRYGOTOLIST` are represented as typed optional call, tail-jump and label-jump targets; malformed or out-of-block records remain ambiguous.

The function summary work queue coordinates return values, dependencies, writes, effects, post-state and returnability. It uses field-level changes and reverse callers to avoid unrelated recomputation, but source-wide effect aggregation and independent proof certification remain separate concerns. A claimed optimization is not considered a semantic guarantee until parity and measured behavior are checked.

The proof kernel identifies strongly connected components (SCCs) before solving. Return values and symbolic return expressions widen separately. A change in one does not automatically discard the other, independently verified writes or returnability. If all possible completed returns are the same constant integer or direct returns from members of the same component, the verifier can propose a common return value. The component must have a concrete base return, no implicit exit and authenticated source, signatures and call edges. The existing fixed point checks the proposed value. It establishes no termination claim.

For concrete calls, the evaluation context includes the source function, arguments, global inputs and shared static locals. REF frames also record storage bindings. Dynamic locals belong to one invocation. An identical completed scalar frame can supply its result and writes. Repeating an active state returns unknown. Direct scalar tail calls can reuse the current frame after evaluating arguments in the old state. Nested REF calls bind types, dimensions and defaults before evaluating actuals. The first failing actual retains its own source occurrence.

FORM discovery collects literal leaves of nested conditionals and finite reaching assignments to a local string target. The verifier checks the source occurrence, selectors, complete candidate set, actual arguments and defaults together. `TRYCALLFORM` can use this path only if all candidates are present. Each candidate runs from the same entry state. A common global postcondition requires a valid postcondition token for every target. Removal of the continuation for a call failure requires a verified failure on every alternative. A missing or completing alternative blocks that proof. Adding a target proof or changing presence information reschedules the owner.

## Assignment and expression rules

The analyzer and the proof kernel share lexical rules. Each parses its own input and resolves its own evidence. The following boundaries keep a change to an operator from depending on the text scanners in individual checks.

| Decision | Analyzer | Independent verification |
|---|---|---|
| Comments, macros and syntax policy | The frontend constructs logical lines and preserves source spans through expansion. Macro tokens use the expression and assignment token rules. | Source and policy authentication precede replay. |
| Argument boundaries | The model cursor walks top-level separators, respecting nested FORM strings, escapes, interpolation and conditionals. | Kernel syntax uses the same lexical states and validates embedded conditions with its own parser. |
| Assignment and increment targets | `model.ParseAssignmentParts` locates a top-level operator. The frontend shares the resulting offsets across syntax, call and index checks until the source text or syntax policy changes. It stores target and value operand IDs plus the exact operator in `AssignmentRecord`. Increment operands and compatibility assignments have separate fields. | Kernel syntax splits source again. Summaries, mutation checks and loop checks use the reconstructed target. |
| Operator precedence | The model expression parser uses `runtimelex.BinaryPrecedence` for each binary grammar level. | The kernel builds its own expression tree using the same operator classes. |
| Types and calls | Declaration lookup and function signatures supply operand types. The generated binary and assignment contracts determine legal combinations. | The verifier authenticates declarations, calls, argument positions and result types against the source snapshot. |
| Array writes and effects | Flow reads the stored operands, applies the evaluation order and invalidates aliases when it cannot identify the write. | Lineage verification checks the original statement, prior facts, selector bounds and the claimed transition. |

FORM targets and expression checks use the same `runtimelex` scanner for literal text, numeric and string fields, triple symbols and conditional branches. The frontend retains the original operand spans. Semantic analysis and control flow use the same [FORM resolver](../internal/proofkernel/form/target.go) with the active name and syntax policies. Each provides its own variable bindings. The verifier reconstructs the target from source and checks the declarations and writes that supply its value. The policy revision includes the triple-symbol setting, so proofs cannot cross expansion modes. Both branches undergo construction checks even when the condition selects a single value. The resolver tracks the resulting name separately from the time of lookup. Short-circuit evaluation and constant conditions can determine a name even when a runtime read in a skipped operand prevents load-time binding. The flow verifier reconstructs the name from the source, the declarations visible to that function, and the active builtin overrides before using it to prove that a call cannot return.

Dynamic local jumps initially include every possible label and fallback. After propagating values, the analyzer verifies each proposed target against the graph before pruning any edges in that pass. It carries the evidence into the final reachability check. If different paths supply different names, the fallback remains possible. Scalar writes and explicit writes to element zero retain their original storage keys for verification.

For consecutive calls, the [FORM verifier](../internal/proofkernel/claims/form_sequence.go) tracks direct writes to ordinary variables and constant-index array elements in source order. Every coordinate must be within the declared extent. A forward branch can skip read-only statements, but a path that bypasses a write invalidates the accumulated facts. The verifier checks intervening static calls as well as dynamic ones. A call can preserve this storage when its certified effects and arguments leave it unchanged or when a closed project proves the optional call is skipped. This includes optional method calls. Each dynamic call needs its own source-bound target proof. Other checks at the same statement can reuse an authenticated read within that propagation round while both the value and its supporting evidence match.

The frontend uses the target span to distinguish the outer call from expression calls within its arguments. The flow pass reads the stored argument spans for both comma-separated and parenthesized calls. It evaluates the selected name fields before lookup, distinguishes value reads from reference binding, and stops at the first proven runtime failure. The unresolved-call count is computed after propagation stabilizes.

Semantic analysis binds each argument in the caller's scope. If the FORM target is still unknown, the statement ID identifies the argument list. A projection remaps that ID when it reuses the caller. Once flow proves the target, [the same parameter checks](../internal/contracts/arguments.go) apply to direct and resolved calls. Argument facts alone cannot resolve a target.

For a metadata selector such as the first argument of builtin `GETNUM`, semantic analysis and flow both read the operand range from the IR. A nested expression inside that selector contributes no runtime reads or writes.

For other reads, [FORM evidence collection](../internal/flow/internal/proof/form_fact_path.go) walks backward from each read to the writes that determine it. A compound assignment still needs the previous value. The [lineage verifier](../internal/proofkernel/lineage/runtime_fact_batch.go) rebuilds the conservative graph independently and shares its predecessor index across reads. Each value must hold on every reachable incoming path. Linear code can release a constant-index element after its last use when the remaining statements expose their reads. Reference arguments and additional reads from callees keep the affected arrays live.

The declaration catalog collects all function headers before evaluating initializers. This lets a function in a later file shadow a builtin used by an earlier declaration. The same integer builtin contracts govern initializers and FORM targets.

Declaration initializers and parameter defaults have their own grammar. A top-level assignment operator in executable code does not establish that the text to its left is a valid variable. Statement classification also checks the parsed target and the command's text policy.

For a compound assignment, the target read and the destination write can evaluate an index twice. A constant numeric `+=` or `-=` can use a single selection. Division and remainder read the divisor first and stop on zero. For example, with `USER_N = 1`, `USER_N /= USER_N++` reads a divisor of one, increments the variable and divides two by one. The final value is two. When evaluation order, aliasing or bounds cannot be established, a later diagnostic requiring that value is withheld.

## Execution contracts

The generated binary plan defines divisor-first evaluation and the right-operand guard and result for each short-circuit operator. Semantic evaluation, abstract state, call discovery and independent replay supply their own facts to that plan. Construction can still inspect expressions that runtime control will skip. FOR, timed input, bit updates, guarded arrays and DataTable option roles use generated argument schedules. XML checks walk the method order and validate the resource as soon as each relevant argument has been evaluated.

The [builtin manifest](../internal/contracts/data/builtin-contract-manifest.json) assigns an operation to each registered spelling. The generator emits the same static descriptors into `contracts` and `proofkernel/contracts`. It checks schedules, argument roles, overloads, construction flags and call metadata. A use still requires the selected runtime, arity, shadowing and source binding. See the [decision inventory](execution-migration.md).

`flow/internal/execution` depends on typed IR and contract data below CFG scheduling. Both the streaming CFG builder and the summary CFG builder bind a statement ID, a generated descriptor ID and its uncertainty flags. The descriptor index belongs to one generated table and never crosses a cache, process or proof boundary. Typed expression inspection can avoid unnecessary work. It cannot authorize a proof. The abstract evaluator applies effects through a state editor, so earlier writes are visible to later operands without allocating a complete state history.

Completion and value precision are independent. A normal expression may have an unknown result. A verified failure records the reached prefix and its phase. Admission before evaluating an operand has an explicit marker. Two incompatible failures with no proven order can establish a stop without identifying a unique cause. A transfer that never returns to the caller has no implied diagnostic. Ordinary function returns and continuation inside a function are separate control decisions.

Execution and suppression decisions use typed causes. For example, a `CVARSET` index failure retains the variable name, index and extent at the failing statement. The proof checks those values against the source declaration and the reached operands. Reporting supplies the diagnostic wording.

For example, `CLEARBIT USER_N,0,1/USER_N` evaluates the first bit expression, reads the destination and writes it before evaluating the second bit expression. A starting value of one becomes zero. Replaying both expressions against the original state would miss the division by zero. The kernel replays the same source while independently authenticating the target and input facts.

The proof adapter uses the plan, current inputs and domain-specific verifiers to determine which successors remain. A failure during construction takes precedence over runtime evaluation. A proven runtime output failure with unknown display state leaves the skipped path. Each CFG retains detached evidence for first failures until reporting. The report checks final reachability and the relevant source witness. A new binding that changes live reads starts fresh value and display sessions. The next refinement can reuse those sessions. An ordered evaluator can report tentative failure and stop subsequent mutations. Only a source-verified failure may remove an edge.

Ordinary and invocation checks share the same statement walk. Argument construction runs before a method body. Invocation verification binds occurrences in source order, then executes only reached operands in runtime order. The operand index and the failing call occurrence are separate. A division in the caller can fail after a method returns, or before a call in its numerator. Verified failures use one edge removal path. Reporting uses detached evidence and rechecks final reachability.

Reference arguments bind to typed caller storage. The verifier evaluates all index expressions before checking the resulting coordinates. Scalar, element and whole-array writes use the same canonical names as flow storage. A completed nested call forwards its writes to the caller's storage. An unresolved alias prevents using the affected value in a proof.

### Conditional compilation

The frontend identifies preprocessor choices by opening line and arm. An inner condition replaces the active frame. Closing it restores the parent's choice. The kernel checks physical source, active statements, roles and unchanged regions before accepting a projection.

Repeated names and nested guards connect source regions. A reduced ordered decision graph partitions assignments by the lines they activate. One representative covers each partition. For straight-line functions with independent local writes and a single output depending on at most one group, a replay can cover one representative from each group simultaneously. A guarded nonwaiting plain print with a single literal word can precede that output. The verifier reconstructs group membership and coverage from the source. Overlapping writes and mixed reads prevent this shortcut.

The frontend forks the source IR when preprocessing permits. Other projections can rebuild it, including those with macros. Each choice is compared with the original loaded project. Unchanged files in a fork keep their IDs. Rebuilt records require matching source and statement structure, including typed operands, calls, indexes and FORM targets. The cache rebinds statement IDs, operand ranges and text references before publishing a result.

The [semantic projection cache](../internal/semantic/projection_cache.go) indexes functions by source location. Reverse dependencies connect changed declarations to their readers and callees to callers, including expression calls and references to another function's locals. Invalidation follows those edges to a fixed point. An indirect reference can require rechecking its owner when declarations change. File count, function naming conventions and the presence of a macro do not determine eligibility.

A verified literal store to an ordinary numeric local can change flow without changing semantic facts. If all changes qualify, the projection reuses the complete semantic result. Otherwise the analyzer retains the project's declaration order, globals, function headers and defaults and visits the affected bodies. It merges the other bodies' cached references, effects and diagnostics in deterministic order. Changed loader facts, unverified IR, ambiguous loading or declaration effects that cannot be isolated require complete analysis. Each replay receives its own proof authority. Event reachability and recursion can require full CFG reporting.

When all choices fit the work budget, narrowing replay to the guarded functions also requires checking their callers. The semantic index includes references to qualified locals. An uncertain header, a caller of a guarded function, dynamic FORM resolution or event dispatch can require whole-project replay. A function in an unchanged file can observe a conditional return value.

The `projection-replay` timer includes reprojection, verification, analysis and merging across choices. `projection_choices` counts attempted choices and `projection_scoped_choices` counts those requested with a file or function filter. The `projection_semantic_` counters report indexed, reused and rechecked function bodies and complete semantic fallbacks. The `projection-semantic-index` timer covers index construction. A project with no scheduled choices skips the cache.

The scheduler limits replays using source bytes and statement count. The decision graph has a separate node budget. A group that cannot be covered retains the conservative result. Replays merge by source location, comparing both diagnostics and proof records, combining compatible transfer origins and assigning final candidate IDs after merging. See the [execution inventory](execution-migration.md).

## Proof trust boundary

The analyzer proposes typed claims. The proof kernel re-authenticates their source identity, spans, operands, declarations, CFG predecessors and runtime contract before a claim can produce a diagnostic. It owns an independent compact expression arena and generated verifier contracts; it does not call analyzer evaluators or consume analyzer CFG edges as evidence.

### Names and declarations

Variable, function and label namespaces keep separate exact, folded and unknown policies. A missing, duplicate, ambiguous or incompatible policy cannot authenticate a name. Embedded runtime lineage witnesses inherit omitted name and syntax context from the outer CFG and reject configured mismatches; function shadow authority must belong to that source catalog. Literal and parameterized return gates retain their summary revision and are rebound to the current source authority before disabling a region. CSV/ALS, ERD and global declarations are accepted only with source identity, dimensions, kind and evidence that match the consuming operation. Runtime-specific facts require the selected engine; `common` keeps only facts shared by both runtimes, including facts whose source decoding agrees.

Macro names, expression-call targets and mutable fact keys retain the selected policy without a second legacy fold. Modern EM uses OrdinalIgnoreCase; common leaves divergent Unicode folds unknown. Internal expression serialization uses ERA string escapes so Unicode names inside literal GETVAR targets survive reparsing.

A summary verification batch uses one effective name policy, syntax policy and runtime profile. Mixed batches fail closed, and imported capabilities must match all three. Capability seals authenticate both name and syntax policy. A cache cannot change policy after publishing expression references; signature and call-path metadata remain immutable throughout the solve.

Static reentry checks cache answers by target and owner within one CFG authority. A private source snapshot also retains the completion order of verified acyclic subgraphs until release. Every descendant completes before its parent. This rules out a path to a later or unnumbered owner. Other queries still check the actual edges.

Summary seals also cover certified post-state maps, runtime profile, syntax policy and source-catalog identity. Preservation and post-state tokens are rebound to the current callee definition and authenticated dependency revision when a CFG authority is present. Runtime lineage digests bind the function identity, naming policy, syntax policy and engine profile; nested witnesses must use the same context. FOR witnesses carry that profile through helper calls. A capability from another source snapshot or policy cannot authorize a caller's facts.

Proof outcome JSONL records bind the selected engine and encoding through the replay configuration. Independent audit verification reopens the file with those settings before checking its decoded-source digest. Outcome replay applies the recorded API options, verifies the resolved analysis configuration digest, and reanalyzes the current project. It checks each recorded status, stage and reason. Legacy records without a replay context use the target configuration and full analysis. Replay requires status and stage fields. Records without an engine use the target's `.eracheckrc` engine, defaulting to `common`. Filesystem strings containing invalid UTF-8 use reversible percent-byte escaping and a companion encoding field, such as `fileEncoding: "percent-byte"`. Audit origins, failure paths, source identities and definition/helper references follow the same convention. Verification restores the original file bytes before authenticating the identity. Absent encoding fields preserve ordinary UTF-8 records. Unknown encodings and malformed escapes fail verification.

### Calls, effects and post-state

Graphics methods can stop evaluating arguments after a range check. Flow and the verifier read the same generated bounds and supply their own evidence for each operand. Discovery includes possible calls and mutations. A non-returning call stops its caller only when it must execute. In the six-argument EM form of `GCLEAR`, the buffer must exist before the four rectangle operands are read. Both forms evaluate the color after a valid buffer ID, even for an absent buffer.

An activation guard allows the runtime to skip an operand. For `GETKEY` and `GETKEYTRIGGERED`, a possible write invalidates dependent facts even when no argument is guaranteed to execute. A fault inside the operand alone cannot prove that the invocation fails. Construction checks remain independent.

The kernel independently discovers calls, assignments, mutation targets, returns and implicit returns from the function source. Analyzer call/effect claims are comparison inputs, not authority. Unknown calls, aliases, dynamic resource keys, partial writes, unsupported built-ins and conflicted contracts widen the affected category and never fabricate a post-state. Independently certified post-state is applied only after pre-call dependencies are checked and overlapping effects are invalidated.

For exact branch returns, Flow builds a plan from its typed CFG only after the kernel certifies the function. Each side selects a path independently and the results must agree. The kernel requests a REF element during evaluation only if the selected return reads it. The proof must bind that element to the call site, array declaration and incoming fact.

### CFG and diagnostic claims

The kernel reconstructs a conservative source CFG and preserves fallthrough for incomplete syntax, unknown conditions, ambiguous jumps and unverified non-returning calls. It independently verifies condition, divisor, index, resource, character and unreachable-region claims when the analyzer submits a source-certified flow claim. Direct syntax, loading, declaration and contract diagnostics are emitted by their owning stage and are not described as kernel-certified merely because they use one of these codes. A flow candidate is emitted only after its relevant claim and source witness pass verification. Verification failure suppresses the candidate; it is not converted to a lower-confidence severity.

Resource, character-count and summary capabilities are opaque, source-bound tokens. A capability authorizes only the field and target it names. It does not establish general purity, normal completion, unrelated array elements or other runtime state. The analysis releases retained fault evidence with the CFG that owns it.

## Precision and performance

A function scope borrows the global constant table until a local declaration introduces a constant or shadows a global. Expression references are processed in the statement groups emitted by semantic traversal. Metadata checks resolve text through file readers and do not build a source-file map for every statement.

### Analysis depth

`minimal`, `light`, `medium`, `heavy` and `full` are cumulative analysis policies. Lower levels skip stages before semantic or flow state is built; they do not run full analysis and filter its output. `minimal` covers loading and basic structure, `light` adds declarations and contracts, `medium` adds intraprocedural flow, `heavy` adds static-call summaries, and `full` adds state-resolved FORM discovery and fixed-point iteration.

All levels use the same proof requirements. Unknown calls remain barriers, and severity does not describe analysis cost or confidence. Outputs identify skipped stages, including `full` runs limited by ambiguous runtime settings; normal full output remains unchanged.

### Revalidation

For a private source snapshot, an ordinary proof depends on incoming state, outgoing edges, display state, optional target binding and terminal output state. A change schedules the site and its successors. Removed edges also schedule their former destinations so that lost paths are reflected at joins. The work queue and dirty flags belong to that analysis. The work queue marks each affected node once per pass, including nodes reached through a back edge. External hooks and live source readers use a full scan. The [verification scripts](../scripts/execution-verification/README.md) can build a fresh-propagation reference from the same source.

The map, shared fact and small backends pass a stable transfer input and a separate writable output to preservation hooks. They apply the same uncertainty rule before pruning a branch and refine resource facts at the selected successor.

Local analysis skips the expression, event and FORM reference tables used only by summaries. It keeps the identities of previously checked calls for deduplication during FORM discovery. The source verifier can look up one statement in an immutable function snapshot without copying the whole body. Header verification still checks every encoded field and the live catalog.

### Performance records

Performance measurements are evidence for a particular source, binary, host and configuration, not semantic claims. Historical single samples and incomplete experiments remain historical; they do not establish a current release gate. Use the profiling scripts with an explicit output directory for reproducible measurements.

Profile output directories must be outside the corpus. Corpus fingerprints reject incomplete directory enumeration and track symlink cycles by exact resolved paths. Analysis-level metadata encodes `%`, tab, newline and carriage return as `%25`, `%09`, `%0A` and `%0D` inside TSV values; decode those escapes after splitting fields. Profiling preserves signal exit statuses from its runners.

The analyzer does not silently disable an independently verified diagnostic to meet a wall-time target. If a backend or optimization cannot preserve exact diagnostics and proof shape, the conservative path remains in use. See [frontend boundaries](frontend.md#runtime-loading-and-validation) for loading-specific limits.

Small states share immutable snapshots. The last successor can take ownership of the transfer output. The map pool clears only slots used in the current pass. At a function boundary it retains up to twice that many maps, with room for at least 128. If a pass requested a map for more than 256 entries, the pool discards all leased maps at that boundary. A lease expires on release or reset, even if another function later reuses its slot.

Backend selection considers graph size, branching, liveness and distinct storage locations, including indexed writes. If computed selectors grow the map beyond the estimated copy budget, propagation restarts with shared facts. CFG replay uses the same state representation. A function with unsupported transfers materializes a temporary map only at the relevant nodes.

The state table shares immutable 32-entry pages using a radix tree. Updates copy the changed path. Join results can be reused at the same tree position for identical inputs. Liveness pruning processes changed entries and bases that cease to be live. Straight-line code with proven constant array accesses can also drop individual elements after their last use. Indirect selectors, calls and aliasing retain conservative base-level liveness.
