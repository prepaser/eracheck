# Source selection and configuration

## Source selection

The target can be one `.ERB` / `.ERH` file or a directory. A game root containing an `ERB` directory scans only that runtime source tree. Its effective `SearchSubdirectory` setting controls recursive loading and defaults to `NO`; an ambiguous setting rejects game-root discovery rather than guessing which files exist. Other directory targets remain recursive. No parent or nested game root is inferred. Headers precede bodies; `emuera-em` additionally loads bodies in direct `#` subdirectories first, even with `SearchSubdirectory=NO`. This exception does not load their headers or recurse further. When these files differ between runtimes, common analysis treats them as optional and leaves closed-world conclusions unknown. `SortWithFilename` defaults to `NO`; filesystem enumeration is not proof of runtime order. With sorting enabled, EM traverses files before subdirectories and 1824 does the reverse. Common analysis preserves only macro visibility shared by both orders, and unknown cross-header order cannot establish operand values. When a game root has both `lazyloading.cfg` and `lazyloading.dat`, the manifest's selected provider resolves otherwise duplicate lazy entry points within the loaded source set. Incomplete or ambiguous lazy metadata is ignored conservatively.

If a nested source path cannot be read, eracheck reports `ERA000`, analyzes the sources it could load, and marks structured output with `analysis.incompleteSources: true`. Read, decoding, and logical-line errors in auxiliary data such as CSV tables set `analysis.incompleteAuxiliaryData: true` independently of source discovery. JSON `files` counts discovered files, and `analysis.analyzedFiles` gives the successfully loaded count when it differs. Text output counts loaded files and indicates when results are partial. These fields remain visible when diagnostics are filtered. Symlink cycles mark the source set incomplete.

## Runtime configuration and data

Runtime configuration follows default settings → `CSV/_default.config` → `emuera.config` → `CSV/_fixed.config`. Legacy `default.config` and `fixed.config` names are accepted when the underscored file is absent. Boolean settings accept `YES/NO`, `TRUE/FALSE`, and signed 32-bit integers (`0` is false). Enabled `_Rename.csv` substitutions precede logical-line construction and parsing; a missing enabled file in a directly selected game root produces `ERA142`. `UseReplaceFile` defaults to `YES`; disabled or unknown replacement loading suppresses `_Replace.csv` validation. CSV/ALS name keys preserve spelling, case and surrounding whitespace. Malformed ALS rows are skipped, while a duplicate alias aborts its remaining rows; out-of-range ALS values are diagnosed when used rather than when loaded. Built-in CSV name tables use runtime default sizes when `VariableSize.csv` does not override them. EM user-array ERD tables are declaration-bound; unrelated tables cannot produce runtime diagnostics. Their keywords come from primary ERD/CSV rows; `.als` entries do not participate in user-array ERD keyword lookup. See [frontend boundaries](frontend.md#runtime-loading-and-validation) for settings that deliberately limit abstract analysis.

## Exclusions and conditional compilation

`-exclude` is repeatable and accepts a relative path glob; a trailing `/**` excludes a whole subtree. For an explicitly selected source file, the pattern is matched relative to that file's parent directory. Directory targets also read `.eracheckignore`, one pattern per line; an explicit file target does not read an ignore file. `-define NAME` enables `[IF_NAME]` blocks; when at least one define is supplied, other named conditional-compile blocks are treated as inactive. Without `-define`, every conditional-compile branch is structurally checked.

## Engine and world profiles

The default world is `closed` for a directory and `open` for a single file. An explicit `-world` overrides `world=` in the project configuration. A directory scan checks the selected source set, including exclusions. Select `open` when analyzing a partial directory or using unknown extensions. A failure to load a required input can invalidate absence proofs even in a closed world.

In `closed`, missing required functions and unknown commands are errors. In `open`, missing external functions are allowed and unknown commands are warnings. Use repeated `-builtin NAME` options to declare known external functions or commands. Registering a name does not establish the effects of an extension.

`-engine` selects `common` (default), `emuera-em`, or `emuera-1824` runtime contracts. For command recognition, `common` accepts names registered by either engine. Analysis uses only the semantics that are shared by both. Runtime name comparisons still follow the selected engine's culture and case rules.

## Project configuration

For reproducible project selection, `.eracheckrc` accepts `engine=`, `world=`, `encoding=`, `analysis-level=`, `debug=`, `exclude=`, `define=`, and `builtin=` lines. Command-line values are merged afterward and override scalar configuration. For example, `-debug=false` overrides `debug=true`; omitting `-debug` inherits the project setting. Go callers can express this override with `DebugSet: true`.

## Encoding

A UTF-8, UTF-16LE or UTF-16BE BOM selects that decoder, even with an explicit encoding. For BOM-less input the default `-encoding auto` tries UTF-8, CP932 and CP949 independently for each file, including runtime settings, CSV, ERD, aliases and lazy-loading data. Identical text is analyzed once. When alternatives disagree, the analyzer keeps common facts and withholds affected findings. If no decoder accepts the input, the loader reports an encoding failure. Engine selection does not break ties.

Set `encoding=utf-8`, `encoding=cp932` or `encoding=cp949` in `.eracheckrc` to select one decoder for BOM-less files. The project options file itself uses UTF-8. The command line takes precedence, including `-encoding auto` to clear a configured choice.

When present, `analysis.withheld` reports the number of files with different valid decodings (`encoding`), logical lines affected by runtime settings or preprocessing (`runtimeSettings` and `preprocessing`), and reachable dynamic call sites that remain unresolved after flow analysis (`dynamicCalls`). Each category counts a site once, and categories can overlap. These counts do not measure the number of missed errors. Missing source and auxiliary inputs still use `incompleteSources` and `incompleteAuxiliaryData`.
