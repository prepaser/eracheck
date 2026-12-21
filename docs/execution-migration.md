# Execution migration

The original comparison point `47195fc2`, execution plan checkpoint `381f47dd`, R69 baseline `503f5e6f` and its predecessor `7e2a2705` are historical identifiers unavailable in this checkout. At the execution plan checkpoint the analyzer already generated operation tables, yet some consumers reconstructed operand order, dropped parameters, or used a token search to decide whether execution mattered. A comparison against an older analyzer can miss a shared error. The decisive check is which statement the runtime actually reaches.

## R69 baseline

Use `4a0bbd05248a4cca596d7d5d5c63c76206103cb3` to reproduce the pre-refactoring behavior in this history. For a new migration, record the reachable parent revision and run the [comparison harness](../scripts/execution-verification/README.md) against its binary. Preserve the engine, analysis level, world, definitions, source paths, compiler version and build flags across comparisons. Build each revision in a separate source tree. Never use a binary from a changing checkout as a baseline.

The [verification corpus](../scripts/execution-verification/README.md) stores generated source blocks, hashes, expected locations and replay configurations. Compare the same input paths to avoid differences in source identities. Compare diagnostics including their proof and audit records. A changed result requires a minimized source and a runtime or language contract that establishes the expected behavior.

| Decision to migrate | R69 duplication or lost information | Acceptance check |
|---|---|---|
| Failure selection | Conditional calls can remove an edge before ordinary construction checks run. A call occurrence and an operand number can have different orders. | A later construction error prevents an earlier runtime call from being reported. A failing divisor prevents numerator calls. |
| Value-dependent operands | Array command guards and bit writes are encoded separately in state transfer and proof replay. | Compare the reached prefix and resulting state for zero, negative and positive arguments. |
| Interprocedural effects | Scalar and reference evaluators bind storage and enter callees separately. Re-entering the same function loses even a changed argument. | Compare shared and separate storage, changing recursive inputs and genuinely repeated states. |
| Conditional compilation | A single change selects an entire file and repeats analysis. | Measure both the number of configurations and the functions actually checked for independent guards. |
| State ownership | An empty overlay can consume a depth level and force materialization. | Clone and mutate both sides independently, then compare replay results and allocation profiles. |

## Decision inventory

| Decision | Previous competing paths | Current owner and consumer |
|---|---|---|
| Operation selection | IR, parsing, summaries, load reduction and command lists | Schema 9 in the [builtin manifest](../internal/contracts/data/builtin-contract-manifest.json) supplies separate analyzer and kernel tables. Availability and shadow checks still run at the site. |
| Statement identity | Repeated command classification during propagation | `execution.Resolve` associates the generated descriptor with a statement ID and uncertainty flags. A CFG node retains its immutable plan. |
| Numeric evaluation | Token searches and separately selected proof contexts | `BinaryFor` selects divisor-first and short-circuit behavior. The verifier independently parses operands and checks their occurrence against its catalog. |
| Ordered effects | Static facts, abstract storage and diagnostics implemented bit writes separately | Generated operand steps distinguish each bit argument, target read and target write. Both consumers use the generated bit operation. Guarded array steps define evaluation order and the stop or reject decision after each argument. |
| Control | Static CASE matching, sequential checks and FOR reordering | `execution.EvaluateCase` and `ControlOperands` define the step order. Static matching validates the whole clause. The first CASE after a literal SELECTCASE evaluates only the reached prefix. Other uncertain mutations join the changed and unchanged states. |
| Display and input | Timer, display and command argument handling | Generated input indexes and timer activation rules feed state and lineage. The display decision applies after construction. A conditional failure can leave only a skipped path. |
| Invocation | Statement calls, nested expressions and formatted fragments | The kernel binds the target and actuals at the original occurrence. The terminal plan binds actuals before evaluation. Reached methods consume earlier writes, including changes through verified rank-one REF arguments. Defaults use the callee scope. Graph and reporting share the resolved invocation and callee fault. |
| Conditional compilation | A function-wide uncertainty flag and rewritten closing statements | The frontend preserves physical statements. The catalog verifies projected roles from the source, and both graphs represent conditional presence. |
| State transfer | Independent map and native statement interpreters | `eval.ApplyStateEffects` orders transfer on borrowed input and writable output. Five backends retain separate storage, joins, work lists and ownership operations. Summaries consume the transfer outcome and the independently established control transfer. |
| Overlap | REF, global writes and local array keys used different matching rules | `proofkernel/storage` owns location parsing and possible overlap. Character effects require source-backed declaration evidence before preserving an array. |
| Resource lifecycle | DataTable and XML report checks repeated the reachability analysis | Domain evaluators return completion, reached prefix and the certified cause. Resource existence, argument validity and termination remain distinct questions. |
| Summary control | Private numeric return modes and Boolean terminal queries | Summary control consumes completion plus control transfer. The independent summary engine composes source-certified call outcomes, effects and alternative failures. |
| Failure publication | Re-evaluating a site against a different propagation generation | Only the selected failure for the same statement can remove its continuation. Reporting rechecks reachability, display and the retained witness. Audits reconcile cuts after delayed reports and semantic candidates. |
| Revalidation | Repeated terminal scans and late FORM discovery | The work queue follows changed inputs and old and new successors through cycles. New call bindings update liveness and require fresh propagation. Live readers and external hooks use full checks. |

## Changing semantics

1. Establish native order in both runtime sources. Record which part happens while constructing arguments, which operands can be skipped and which effects survive an interrupted evaluation.
2. Update the manifest and generator when the new operation needs static metadata. Run `go run ./internal/analyzer/contractmanifestgen -root .` from the repository root and inspect both tables.
3. Implement dynamic decisions in the appropriate plan or domain evaluator. Apply effects to the supplied editor. Keep graph mutation, reporting policy and diagnostic wording out of the execution package.
4. Reconstruct evidence from the original statement in the kernel. A descriptor cannot establish that a call is present, a condition holds or a variable refers to the intended storage.
5. Exercise the production path through transfer, summary application, graph refinement and reporting. Remove the displaced decision at its old call sites. Validate a failing case, a safe control and the first independent statement that follows.

## Acceptance examples

- After `CLEARBIT USER_N,0,1/USER_N` starts with one, the second bit sees zero. Its division fails, so no following runtime failure can be reached. A constant invalid bit can instead fail while constructing the entire argument list.
- A parameterized numeric method in `PRINTV` and `PRINTFORM` receives the same arguments. Changing a normalized witness from one to zero must fail certification even if the method name and arity still match.
- When a native debug condition overrides an unknown outer arm, its unconditional write survives a resumed parent that only changes another variable. A possible return must never create an invented continuation.
- A missing optional call preserves the same facts under all storage strategies. An implicit character selector can overlap an explicit selector even if the written keys have different numbers of indexes.

## Independent checks and limits

The analyzer and verifier deliberately share static metadata. Their agreement cannot validate a mistaken runtime specification. Native component controls, independent expected diagnostics, explicit conditional projections and altered-evidence tests cover this risk. Replay and full recomputation check different properties.

The analyzer keeps uncertainty for incomplete source, unbound calls, conflicting runtime profiles and unresolved aliases. A proof of a resource warning alone cannot remove a successor. Unverified conditional effects must not establish a definite state. The public diagnostic schema, configuration and analysis levels remain unchanged.

Run `scripts/check.sh verify`, `scripts/check.sh full` and `scripts/check.sh tooling` for cross-cutting changes. The local report records the exact inputs, comparison results, performance observations and any remaining limits.

## Migration results and boundaries

| Area | Implemented | Independent responsibility |
|---|---|---|
| Construction and runtime | Ordinary checks and calls share one statement walk. Unordered causes cannot select a winner by insertion order. | Source verification establishes the reached operand and the trustworthiness of its inputs. |
| Arrays, bits and resources | Evaluation and proof use generated array guards and bit updates. Graphics checks track each resource through its last required lookup. | Each domain still establishes its own availability, type and lifetime. |
| Calls | A single binding check authenticates finite FORM alternatives and arguments. Terminal failure requires all alternatives. Recursive summaries and concrete REF frames keep separate data for completed returns and effects. | Every candidate and nested argument must be authenticated from source. |
| Preprocessing | Independent groups share replays. Reverse dependencies select function bodies for reanalysis. Reused results are rebound to the projected IR, including calls and operand ranges. | Compare merged facts and diagnostics with full analysis. Unverified loading, IR or declaration effects require complete analysis. |
| Propagation | Empty overlays do not consume depth. Wide writes can use paged facts when the projected clone cost is high. | Storage backends must preserve hook results and sibling isolation. |

The [execution checks](../scripts/execution-verification/README.md) cover call and operand order, conditional alternatives, source-bound audit replay, complete recomputation and storage parity. A matching diagnostic count alone cannot establish that the same source occurrence failed. Compare the code, location and proof.
