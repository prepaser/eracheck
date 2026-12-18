# Diagnostic reference

## Checks

The rule table contains both direct checks and flow checks. Syntax, loading, declaration, and contract rules are emitted by their owning stage. A flow occurrence is independently source-certified only when its candidate carries the corresponding proof claim; the diagnostic code by itself does not imply kernel verification. Unknown or unverifiable flow facts remain silent.

### Errors

<!-- BEGIN GENERATED ERROR RULES -->

| Code | Check |
|---|---|
| `ERA000` | Source path cannot be read. |
| `ERA001` | Source encoding is malformed or undecodable. |
| `ERA011` | Local label appears outside a function. |
| `ERA012` | Function contains a duplicate local label. |
| `ERA020` | Block branch has no matching opening command. |
| `ERA021` | Conditional branch appears after ELSE. |
| `ERA022` | Closing command does not match the innermost block. |
| `ERA023` | Structured block reaches the function or file end unclosed. |
| `ERA024` | CASE appears outside SELECTCASE. |
| `ERA025` | CASE appears after CASEELSE. |
| `ERA026` | Expression-function marker appears outside a function. |
| `ERA027` | RETURNF appears outside an expression function. |
| `ERA030` | CATCH has no matching try block. |
| `ERA031` | Try block contains more than one CATCH. |
| `ERA032` | ENDCATCH appears outside a catch block. |
| `ERA033` | Try block closes without its required CATCH. |
| `ERA034` | SIF is not followed by an executable statement. |
| `ERA035` | BREAK or CONTINUE appears outside a loop. |
| `ERA037` | Executable source appears outside a function. |
| `ERA038` | TRY list or FUNC entry has invalid structure. |
| `ERA044` | ERH source is not a supported header directive. |
| `ERA045` | NOSKIP block is nested or unmatched. |
| `ERA046` | TRYGOTOLIST FUNC entry supplies forbidden arguments. |
| `ERA047` | Selected emuera-em runtime rejects arguments on a reserved system function. |
| `ERA049` | CASE and SELECTCASE have incompatible known types. |
| `ERA050` | Function declaration syntax is malformed. |
| `ERA051` | Expression function contains a runtime-unsafe statement. |
| `ERA052` | Executable statement precedes the first CASE. |
| `ERA053` | Expression-function name starts with a digit. |
| `ERA054` | Source line uses an invalid colon label prefix. |
| `ERA055` | Function or local-label declaration has no valid name. |
| `ERA056` | Function has conflicting numeric and string return markers. |
| `ERA057` | Local-size directive has no size expression. |
| `ERA100` | Required static target is absent in a closed world. |
| `ERA101` | Static local jump target is absent. |
| `ERA102` | Call target kind is incompatible with the call operation. |
| `ERA103` | Unknown command in a closed world. |
| `ERA130` | Function-local declaration is duplicated. |
| `ERA146` | Evaluated divisor or remainder operand is proven exactly zero; a range that merely includes zero is silent. |
| `ERA155` | Logical statement has an unclosed string literal. |
| `ERA156` | Command arguments, target, or function context violate a proven runtime contract. |
| `ERA159` | Logical statement has malformed delimiters or continuation. |
| `ERA170` | Variable declaration violates a proven loader contract. |
| `ERA171` | Data block contains a forbidden statement or has invalid placement. |
| `ERA172` | REF argument is missing, non-assignable, or incompatible. |
| `ERA174` | Static call omits a required function argument. |
| `ERA176` | Function argument declaration or default is invalid. |
| `ERA177` | Expression target is absent in a closed world. |
| `ERA178` | Built-in method call violates a proven runtime contract. |
| `ERA179` | Event function declares a forbidden argument list. |
| `ERA213` | Source uses a feature proven disabled by the selected runtime. |
| `ERA215` | Required input is reached while output skipping is proven active. |
| `ERA216` | Source attempts to mutate a read-only built-in variable. |

<!-- END GENERATED ERROR RULES -->

The block checker handles `IF` / `ENDIF`, `SELECTCASE` / `ENDSELECT`, `FOR` / `NEXT`, `REPEAT` / `REND`, `WHILE` / `WEND`, `DO` / `LOOP`, `NOSKIP` / `ENDNOSKIP`, `TRY*LIST` / `ENDFUNC`, `DATA`, `STRDATA`, and `PRINTDATA*` / `ENDDATA`. Conditional compilation accepts both `[IF_NAME]` and `[IF NAME]` spellings and is tracked separately from runtime nesting. Duplicate non-event functions follow Emuera's first-definition semantics and are not diagnosed; a complete lazy-loading manifest may select a different provider explicitly.

### Warnings

<!-- BEGIN GENERATED WARN RULES -->

| Code | Check |
|---|---|
| `ERA028` | Unmatched SKIPEND is ignored with a runtime warning. |
| `ERA029` | SKIPSTART reaches file end with a runtime warning. |
| `ERA036` | Conditional-compilation block reaches file end with a runtime warning. |
| `ERA039` | Nested SKIPSTART is ignored with a runtime warning. |
| `ERA040` | Invalid preprocessor arguments produce a runtime warning. |
| `ERA041` | Malformed or unknown bracketed preprocessor directive produces a runtime warning. |
| `ERA042` | Sharp directive outside an ERB function header is ignored with a runtime warning. |
| `ERA043` | Malformed, unknown, or unsupported sharp directive is ignored with a runtime warning. |
| `ERA048` | Expression-function marker on a reserved system function is ignored by the runtime. |
| `ERA104` | Unknown command in an open world. |
| `ERA131` | Expression-function marker is repeated. |
| `ERA133` | SELECTCASE literal ranges overlap or a comparison clause is fully shadowed. |
| `ERA134` | Source mutates a known CONST declaration. |
| `ERA135` | Macro declaration is malformed. |
| `ERA137` | Literal index exceeds a VariableSize dimension. |
| `ERA138` | Known scalar index, array index or complete abstract range is invalid for its declaration; mixed valid/invalid ranges and unknown bounds are silent. |
| `ERA139` | Call supplies arguments beyond an explicit signature. |
| `ERA140` | VariableSize source is undecodable or violates a supported size contract. |
| `ERA141` | VariableSize declares a variable more than once. |
| `ERA142` | Enabled rename source is missing, undecodable, malformed, or out of range. |
| `ERA143` | Macro name is redefined. |
| `ERA144` | Macro expansion is recursive or does not stabilize. |
| `ERA145` | Unmatched or repeated conditional-compilation branch produces a runtime warning. |
| `ERA147` | FOR loop has a constant zero step. |
| `ERA148` | Assignment value has a proven type mismatch. |
| `ERA149` | RETURNF value has a proven return-type mismatch. |
| `ERA150` | Replace CSV cannot be decoded. |
| `ERA151` | Local variable dimension is outside loader limits. |
| `ERA152` | CASE range is empty or cannot match its constant selector. |
| `ERA153` | Statement is skipped by a nonliteral constant false SIF. |
| `ERA154` | Call argument has a proven parameter-type mismatch. |
| `ERA157` | Loop body cannot execute. |
| `ERA158` | Variable-name CSV, ERD, or alias source violates a name-table contract. |
| `ERA160` | Name-table row has a malformed index, missing name, or conflicting mapping. |
| `ERA161` | FOR loop has statically empty bounds. |
| `ERA164` | FOR range can index outside a declared dimension. |
| `ERA173` | Lazy-loading manifest is malformed or inconsistent. |
| `ERA175` | Function parameters or call arguments alias the same storage through multiple positions. |
| `ERA180` | Nested loop counter reuse can prevent termination. |
| `ERA181` | Event modifier is duplicated, conflicting, misplaced, or used on an incompatible function. |
| `ERA182` | Event function declares an ignored local size. |
| `ERA183` | Source after a local-label name is ignored. |
| `ERA184` | Numeric command omits an argument and receives zero. |
| `ERA185` | Local-size directive is repeated. |
| `ERA186` | TIMES has a malformed literal or trailing source ignored by the runtime. |
| `ERA187` | SAVEVAR repeats a direct variable target. |
| `ERA188` | Selected event declares more than one ONLY handler. |
| `ERA189` | VARSIZE ignores trailing source. |
| `ERA190` | ARRAYSORT ignores trailing arguments. |
| `ERA191` | SORTCHARA ignores trailing source. |
| `ERA192` | Fixed-arity command ignores excess source. |
| `ERA193` | Literal command value has altered or backend-dependent behavior. |
| `ERA194` | PRINT_SPACE uses its warning-producing four-dimensional form. |
| `ERA195` | Source uses a deprecated runtime feature. |
| `ERA196` | UNICODE names a runtime-warning control character. |
| `ERA197` | Comparison operators are chained at one expression level. |
| `ERA199` | Function implicitly creates ARG or ARGS. |
| `ERA200` | Condition is proven constant or a statement has no path from function entry; unknown calls and ambiguous state preserve all possible branches. |
| `ERA211` | Known variable uses compatibility-only equality assignment. |
| `ERA212` | DataTable mutation targets the reserved id column. |
| `ERA214` | Runtime path is absolute or contains parent traversal. |

<!-- END GENERATED WARN RULES -->

### Informational diagnostics

<!-- BEGIN GENERATED INFO RULES -->

| Code | Check |
|---|---|
| `ERA002` | Source uses a legacy encoding. |
| `ERA003` | Selected source set mixes encodings. |
| `ERA162` | Expression function always uses an implicit default return. |
| `ERA163` | Expression function can use an implicit default return. |
| `ERA201` | Non-empty source is excluded by SKIPSTART. |
| `ERA202` | Optional static target is absent in a closed world. |
| `ERA204` | Dynamic function or local-label prefix has no target in a closed world. |
| `ERA205` | Reachable static calls form a recursive component. |
| `ERA206` | Optional static local jump target is absent. |
| `ERA207` | Data block produces no value. |
| `ERA208` | SIF-guarded statement is not physically adjacent. |
| `ERA209` | Lazy-loading provider shadows a duplicate function body. |
| `ERA210` | Legacy advisory for names that start with a digit. |
| `ERA217` | Literal condition disables a source region. |
| `ERA218` | Certified CONST declaration disables a source region. |
| `ERA219` | Certified function gate disables a source region or empty branch. |
| `ERA220` | Known TRY target leaves its CATCH fallback inactive. |

<!-- END GENERATED INFO RULES -->

### Proven branch and TRY behavior

`[SKIPSTART]` regions are excluded before sharp-directive validation, macro definition, conditional compilation, and semantic analysis. The enclosing region still produces one `ERA201` Info. In `SELECTCASE`, an empty or comment-only earlier `CASE` can intentionally consume values to exclude them from a later common range; that pattern is not reported as `ERA133`.

ERA146 can use an earlier write to a constant index in a system array when the verifier can bind the read to the same storage and prove the index is in bounds. The proof uses the configured shape or a verified runtime default. An intervening alias write, an unknown call effect or an unverified bound can prevent the diagnosis.

For ERA163 the verifier checks the control-flow graph for a path to an implicit return. It can exclude the no-match edge of an exhaustive integer IF or SELECTCASE chain. Supported evidence includes complementary comparisons against a stable expression, the full domain of a positive constant RAND bound and a verified set of constant method returns. An arm that falls through still contributes its own exit. A complete set of return values does not establish termination.

`ERA200` remains a warning for derived constant conditions and unreachable source, but consecutive unreachable statements are reported once as a certified region. Literal-only gates such as `IF 0 == 1` and `SIF 0` produce one `ERA217` Info instead. Function headers start a new CFG/function range; blank and comment-only lines are not executable dead code. A unique numeric scalar `#DIM CONST` with a default-zero or fully literal initializer produces `ERA218` Info when it disables a region. Dependent initializers, shadowed declarations, calls, arrays, and mixed mutable conditions remain warnings or unknown. A unique zero-argument numeric function whose only executable statement is literal `RETURNF 0` or `RETURNF 1` produces `ERA219` Info when its static call alone disables a region. The same code is used for a source-authenticated one-argument numeric gate only when the call is exactly `GATE(0)`, or that call is the leftmost operand of `&&`; the kernel also authenticates every strict helper and its runtime range contract. Empty and fully skipped branches produce a condition-only Info instead of a dead-code warning. Nonliteral or nonzero arguments, omitted defaults, `||`, negation, comparison wrappers, ambiguous targets, effects, writes, and partial coverage remain warnings or unknown. The abstract interpreter tracks exact strings, integer intervals, constant-index array elements, modeled effects, and dependency provenance. A derived condition is reported only from a direct write in the same straight-line block or a pure exact-return function summary. Conventional `LOCAL` / `LOCALS` toggles and branch-joined facts stay silent. Unknown calls invalidate mutable facts; ambiguous states preserve every possible branch. Exact `ISDEFINED`, `EXISTFUNCTION`, and `EXISTMETH` calls are folded only from positive symbol facts, while missing symbols remain unknown. A `TRYC*` target that is definitely present takes only its success path; a definitely absent target takes only `CATCH`.

When a definitely present `TRYCCALL`, `TRYCJUMP`, or `TRYCGOTO` target leaves the complete paired `CATCH` body inactive, `ERA220` reports that fallback as Info. The proof kernel independently restores unknown-target paths and requires every reported statement to become reachable. A partial fallback, an unknown target, or a region also blocked by a return, branch, or non-returning call remains `ERA200` or silent as appropriate.

A missing constant label in `TRYCGOTO` leaves execution on the next line. Reaching `CATCH` sequentially skips its body. In `TRYCGOTOFORM`, a folded name such as `L{0}` follows the constant-label rule. A failed runtime lookup such as `L{ARG}` enters the handler. Even when `L{1 ? 1 # ARG}` always yields `L1`, the unselected variable prevents the engine from binding the name at load time. A missing `L1` therefore enters the handler in this case. The same rule applies to `L{1 ? 1 # ABS(ARG)}` when `ABS` resolves to the builtin. For a conditional name with two literal alternatives, both labels must exist to rule out the handler. The analyzer preserves alternatives when it cannot determine how the runtime resolved a FORM target.

For FORM jumps, only spaces and tabs at the outer edges of the literal segments are removed before interpolation. The name produced by `%"ALT "%` retains its trailing space and does not match `$ALT`. Conditional arms use the same rules. With triple-symbol expansion enabled, `***` reads `NAME:TARGET` even inside a conditional arm. If the value is unknown, analysis keeps all possible destinations. With expansion disabled, the three characters remain literal.

A literal descending `CASE` range already receives `ERA152` at the clause that can never match. When that empty range alone explains the complete unreachable body, the generic `ERA200` region is suppressed. Mixed valid clauses, dynamic bounds, and bodies that remain partially unreachable retain their ordinary CFG behavior.

`ASSERT`, `DEBUGPRINT*`, and `DEBUGCLEAR` arguments are not diagnosed by default because the reference runtime skips their argument parser unless launched with `-Debug`. Pass `-debug` to analyze those arguments.

At `light` depth and above, an unregistered command in executable position produces `ERA103` (closed, error) or `ERA104` (open, warning). For example, `PRINNTL` suggests `PRINTL`. A suggestion requires a unique nearest spelling. Known commands unavailable in the selected runtime retain `ERA213`. Assignment targets, data bodies, registered extensions and unresolved preprocessing are excluded from the unknown-command check.

`ERA002` identifies a legacy source encoding. If both CP932 and CP949 remain possible, the diagnostic reports that ambiguity. `ERA003` requires that no single supported encoding can explain all selected source files. An ASCII-only file is compatible with any of UTF-8, CP932 and CP949 in automatic mode.

`CATCH` / `ENDCATCH`, `TRY*LIST` / `ENDFUNC`, and `DATALIST` / `ENDLIST` are checked as nested blocks alongside ordinary control flow. Literal and directly constant Form-call targets are resolved; unresolved names retain the conservative prefix check. Unused-function analysis is intentionally limited to expression functions because command functions are frequently runtime event hooks.

## Scope and known limits

### Parsing and control flow

`eracheck` first joins Emuera's standalone `{` ... `}` continuation blocks into logical statements, then tokenizes them with quote-aware comments and Unicode identifiers. Literal print text and plain string `=` assignments are kept distinct from quoted expression strings; `PRINTV*`, `PRINTS*`, `PRINTFORMS*`, and button value operands are still analyzed as expressions. It then builds lightweight statement, expression (including nested calls), and control-flow representations. Expression parsing follows Emuera's left-associative groups: relational operators bind more tightly than equality, `&` / `|` / `^` share a level, and `&&` / `||` / `^^` / `!&` / `!|` share a level. Thus `A || B && C` means `((A || B) && C)`, not `A || (B && C)`; parentheses are required to state the latter intent. The conditional form is `condition ? true # false` and an unparenthesized chain is left-associative. Unparenthesized variable indices follow Emuera's single-operand binding, so `A:1 % 3` means `(A:1) % 3`; use `A:(1 % 3)` for an index expression. The CFG follows static and Form local/function jumps, `RESTART`, non-returning `BEGIN` / `LOADDATA`, runtime and unknown conditional-compile branches, `SELECTCASE`, pre- and post-condition loops, `SIF`, `BREAK` / `CONTINUE`, target-aware Try/Catch, and `TRY*LIST` paths. Production CFG edges are removed only by explicit transfers, exact constant conditions, decisive logical operands, and incompatible or complementary comparisons of the same stable integer expression; empty CASE bodies never fall through.

### Compound assignments

A numeric variable accepts `+=`, `-=`, `*=`, `/=`, `%=`, `<<=`, `>>=`, `&=`, `|=` and `^=` with a numeric operand. String variables use `=` for formatted text, `'=` for a string expression, `+=` for concatenation and `*=` for repetition. For example, `USER_S *= 3` repeats the current text three times. A string multiplier such as `"3"` produces `ERA148` when the types are known.

For an ordinary one-dimensional array, an omitted index selects element zero. With `#DIM USER_N,3`, both `USER_N /= 0` and `USER_N:0 /= 0` report `ERA146`. The same rule applies to a string array's repetition count. Character data has a separate slot selector. For a direct assignment to a built-in character array or a declared `CHARADATA` array, `ERA156` can identify an invalid explicit slot or an invalid implicit `TARGET` when the analyzer can verify the assignment, current character count and ordinary dimensions.

Shift counts use the low six bits of the operand. For example, `USER_N <<= 64` leaves the value unchanged. A left shift drops bits outside the signed 64-bit result, and a right shift extends the sign bit.

From `light` onwards, `ERA159` checks invalid tokens and missing operands in expression assignments, including individual elements of batch assignments. Empty grouping parentheses in `1 + ()` are invalid. A second conditional in the true branch needs parentheses, as in `1 ? (2 ? 3 # 4) # 5`. A call such as `GETTIME()` has its own argument rules. Plain string `=` preserves text such as `0 <> 0`, while a numeric assignment treats that sequence as an invalid expression.

At local-flow depth and above, `ERA156` can report a string repetition count proven to fall outside 0 through 9999. This requires a reachable evaluation, a verified string target and a count that fails on every possible value. A zero count produces the empty string. Flow tracks exact repeated strings up to 4096 bytes. Larger valid results can lose precision without producing a range error.

### Abstract state and conservative invalidation

Numeric, graphics, and XML result models discard known invalid inputs before supplying return ranges or resource state. Checks follow the selected runtime's integer conversions and early returns. Graphics dimensions, coordinates, rectangles, and color-matrix slices are diagnosed only when resource state establishes that those arguments are read; unknown image dimensions do not establish a sprite-bound violation. `RETURNFORM` expressions retain their call effects, and empty `FOR` or `REPEAT` loops still initialize their counters.

Its forward abstract interpreter carries numeric intervals, exact string values, constant-index array elements, character-count mutations, literal resource lifecycles, and effect-scoped invalidation. `DELALLCHARA`, `ADDVOIDCHARA`, an authenticated `ADDDEFCHARA`, source-certified template additions, sequential literal copies, valid distinct deletions, valid copy/swap operations, and literal pickup sets can update `CHARANUM`; missing or ambiguous GameBase evidence, missing templates, disabled SP characters, dynamic or role-based selectors, overflow, and other uncertain mutations immediately discard the affected state. Direct writes and `SETVAR` / `VARSETEX` are independently reparsed against source-derived declaration or generated system-variable contracts before they can publish facts. Exact ordinary-array elements can support condition proofs only when every index is a non-negative integer and the proof kernel authenticates their declaration, write, and complete predecessor lineage. Character-variable arrays, named aliases, dynamic indices, whole-array writes, and ambiguous calls remain unknown. Exact `GETVAR` / `GETVARS` reads additionally require the same declaration and mutation lineage. A uniquely parsed `CSV/GameBase.csv` also supplies the immutable `GAMEBASE_DEFAULTCHARA` value, but never implies character existence by itself. Under an explicit `emuera-em` profile with case-folded variable matching, literal `EXISTVAR` calls can use positive, source-authenticated system/global/ERH declarations; absence and local scope remain unknown. Exact or unknown variable-name policies do not refine these queries because the checked-in evidence does not establish string-query casing. Character additions require an authenticated template catalog or GameBase count rebuilt from retained CSV evidence. Literal MAP, XML, DataTable, graphics, and sprite IDs are tracked only across source-authenticated create/existence/release operations whose post-state is unconditional on normal return. The `emuera-em` profile additionally refines literal-only MAP operations from an authenticated existence state without inferring key contents. Dynamic same-family keys invalidate that resource family; conditional sprite creation, file-backed creation, and other fallible transitions remain unknown. Unique functions are summarized over static and exactly resolved FORM call edges. Return values, dependencies, global/REF writes, exact `SETVAR` global posts, resource effects and literal resource posts, exact input-independent character-count post-state, and returnability share an SCC work queue; recursive components widen conservatively, and only fields independently certified from source are published. Exact non-optional calls may produce or preserve a fact only when their source target, actual operands, normal return, write/effect footprint, REF substitution, and sealed post-state token are all certified; optional, tail, ambiguous, or unknown calls remain barriers for facts that would cross them, except that a unique active static `TRYCALL` can restore independently certified character/resource post-state. Joined mutable facts are accepted only after the proof kernel rebuilds a conservative source CFG and authenticates every predecessor transition. Generic condition, divisor, array-index, character-selector, and named-range certificates are also rebound to retained source text before evaluation. Mixed returns, partial writes, unknown aliases, and ambiguous targets remain unknown. Only exact zero divisors, source-certified FOR range violations, wholly invalid array ranges, constant conditions, unreachable statements, and exactly resolved Form targets reach production diagnostics; possible failures remain silent.

### Runtime-specific and function-summary limits

Literal `EXISTCSV` calls use an authenticated CSV catalog and SP configuration to prove presence or absence. The `common` engine requires both runtime results and their source decoding to agree. Exact brace `{...}` and percent `%...%` FORM targets participate in summary discovery after independent verification. These analyses are enabled by default; uncertain evidence stays unknown, and performance does not determine diagnostic severity or disable verified results.

`GETMETH` and `GETMETHS` propagate the effects of literal user-method targets; unresolved targets invalidate mutable state. Their fallback expressions are guarded by user-method availability, so a builtin-only name does not suppress fallback evaluation. Provided fallbacks must still have the method's return type even when they are skipped. Known target signatures and return types are checked only when the call is evaluated. A definitely absent static `TRYCALLF` skips runtime actual evaluation while retaining argument-construction checks. Dynamic method execution remains a barrier where independent source verification cannot authenticate its effects.

### Function return and REF limits

At `heavy` and `full`, pure numeric IF/ELSEIF/ELSE return trees can be evaluated for exact numeric arguments, with independent source and typed-IR agreement. Trailing omitted arguments may use explicit source-constant defaults, including zero-actual calls; implicit, dynamic and middle omissions remain unknown. The result belongs to that call, not every invocation of the function. Read-only REF return proofs also accept source-authenticated rank-two numeric arrays with constant or exact numeric formal coordinates and matching formal/actual ranks. Numeric branch returns accept both bare formal names and their authenticated fixed slots (`ARG` aliases only `ARG:0`). Indexed REF returns additionally authenticate the caller's index fact and selected element; the new path requires one explicitly supplied REF array. Unknown arguments, aliases, partial writes, and unsupported control remain conservative. Exhaustive branches may return different REF elements, including one REF read combined with integer constants through `+`, `-`, or `*`: only the exact selected element and its index origins are required. Even multiplication by zero must authenticate the read; overflow and multiple REF reads remain unknown. Separately authenticated read-only REF expression calls can preserve existing facts across the call; source identity, actual declarations and complete effects are checked independently from the return value. This preservation path still requires fully supplied actuals. Uncertain assignment contexts remain conservative.

For terminal faults, a separate source-bound evaluation follows calls in assignments, output and control expressions. It can track numeric and string REF storage with up to three declared dimensions, including aliases and supported nested method calls. Every coordinate of a multidimensional reference must be supplied. A dynamic or unresolved storage identity can prevent a proof.

The terminal evaluator limits ordinary and REF recursion to 128 frames and 4,096 calls per evaluation. Direct scalar tail recursion can reuse a frame for up to 4,096 transitions. A repeated active state or exhausted budget leaves the result unknown. A recursive summary can prove that a function always returns the same integer if it returns, independently of whether it terminates.

A runtime argument error requires a resolved target that evaluates the argument. Both `CALL USER_F,1/USER_Z` and `CALL USER_F(1/USER_Z)` use the same argument checks. When a closed project proves that a target is absent, required calls report the missing function. Optional calls skip the arguments and take the failure branch if one exists. Runtime checks cover the name expression before lookup, even when both branches select the same function. Only the selected branch contributes runtime operands. Load-time checks still apply to both branches.

`CALLFORM` and `TRYCALLFORM` can join verified alternatives selected by numeric conditions, string concatenations and a local string with a finite set of reaching constant assignments. The verifier checks literal and scalar arguments and omitted constant defaults against every signature. A call-site failure requires every candidate to fail. Unresolved targets, missing optional callees, unsupported argument effects and incomplete reaching definitions cannot authorize that conclusion.

### Resource and character lifecycle

With an explicit `emuera-em` engine, authenticated literal DataTable state also refines documented missing-table results without inferring row, column, or cell contents. Every argument must be literal. Only `DT_CLEAR` and `DT_NOCASE` also have a certified present-table result, and mutating calls still invalidate the ordinary DataTable lifecycle state.

Across both supported runtimes, a literal sprite proven absent by `SPRITEDISPOSE`, an exact `SPRITECREATED(...)` branch, or an independently certified helper post-state refines `SPRITEWIDTH`, `SPRITEHEIGHT`, `SPRITEPOSX`, `SPRITEPOSY`, `SPRITEMOVE`, and `SPRITESETPOS` to zero and `SPRITEGETCOLOR` to `-1` when every evaluated argument is literal. The proof kernel independently rebuilds the source CFG before accepting a branch fact. Conditional sprite creation remains unknown, and position mutations still invalidate the tracked sprite lifecycle state.

### Audit-only semantic checks

Character-variable selector intent is not a production diagnostic. Cross-character access such as `CFLAG:ARG:76` versus `CFLAG:76` can be intentional and requires source review. The analyzer does not infer intended numeric IDs, prove a project-specific `TFLAG` lifecycle, or report a read merely because no matching setter is statically found.

### Loading, declarations and dynamic calls

The analyzer loads simple global `.ERH` `#DEFINE` substitutions for later `.ERB` expansion, while `.ERH` token streams are parsed with Emuera's macro expansion disabled. It accepts runtime-valid `CSV/VariableSize.csv` overrides and checks dimensions declared by `#DIM`, `#DIMS`, `#LOCALSIZE`, and `#LOCALSSIZE`. Unique ordinary `.ERH` user declarations retain type, rank, mutability, and bounds metadata across `.ERB` files; ambiguous, duplicate, and unknown-size declarations remain conservative. Raw `FORM_STR` command text remains text, but calls inside actual interpolation sections are parsed and checked; expression-bearing print operands are handled separately from plain print text. Names from the standard CSV files and matching `.als` aliases follow name-first, first-mapping-wins lookup order. `Str.csv` contains values and is excluded from reverse lookup; `Strname.csv` supplies names for `STR`. Omitted `#DIM(S)` sizes use Emuera's one-element default, initializer lists infer their size, `REF` dimensions preserve rank without claiming a bound, and `#LOCALSIZE` accepts constant expressions. Enabled `_Rename.csv` substitutions apply before source parsing; `_Replace.csv` supplies replacement defaults such as PBAND. Loading and proof boundaries are described in [frontend architecture](frontend.md#runtime-loading-and-validation).

Calls computed at runtime are not treated as static targets. A `CALLFORM*` / `JUMPFORM*` name without interpolation or with directly constant interpolation is treated as a normal static call. Under `-world closed`, remaining computed Form calls are checked against the literal prefix before `{...}` or `%...%` and report `ERA204` as Info when no declared or configured function matches. Dynamic `TRYGOTOLIST` targets use the enclosing function's local-label namespace instead. A bare ordinary one-dimensional variable and its element at a proven zero index refer to the same storage. A qualified local keeps its function owner. With implicit character selection enabled, `NAME` reads `NAME:TARGET` and `NAME:0` always reads slot zero. The engine trims the outer literal segments before interpolation. Spaces produced by an expression remain part of the lookup key, so `CALLFORM %"FOO "%` does not call `@FOO`. A conditional FORM contributes only the literal text before the choice to a dynamic prefix check. A dynamic jump can use a proven array element such as `%USER_S:1%`. Unresolved dynamic local jumps conservatively reach any local label. When an optional target is known to be absent and its lookup is safe, the analyzer can preserve variable values across the skipped call. Argument construction can still fail before lookup. If a project loads optional patch files together, use `-exclude` or `.eracheckignore` to distinguish a real duplicate from an inactive patch.
