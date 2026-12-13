#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/eracheck-profile-analysis-levels-test.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
(cd "$script_dir/.." && GOMAXPROCS=1 go build -p=1 -o "$tmp/profileinputs" ./internal/analyzer/profileinputs)
export ERACHECK_PROFILE_INPUTS_BIN="$tmp/profileinputs"
mkdir -p "$tmp/bin" "$tmp/corpus"

printf '%s\n' '#!/usr/bin/env bash' 'exit 0' >"$tmp/bin/systemctl"
printf '%s\n' \
	'#!/usr/bin/env bash' \
	'set -euo pipefail' \
	'for ((i = 1; i <= $#; i++)); do [[ ${!i} == env ]] && { exec "${@:i}"; }; done' \
	'exit 64' >"$tmp/bin/systemd-run"
printf '%s\n' \
	'#!/usr/bin/env bash' \
	'set -euo pipefail' \
	'level=${ERACHECK_BENCH_ANALYSIS_LEVEL:?}' \
	'if [[ ${STUB_MODE:-} == drift && $level == light ]]; then printf "changed\\n" >>"$ERACHECK_BENCH_CORPUS/main.erb"; fi' \
	'if [[ ${STUB_MODE:-} == fail ]]; then exit 42; fi' \
	'if [[ ${STUB_MODE:-} == missing ]]; then printf "BenchmarkCorpus-2 1 100 ns/op 200 B/op 3 allocs/op 400 retained-bytes/op\\nPASS\\n"; exit 0; fi' \
	'if [[ ${STUB_MODE:-} == spread ]]; then' \
	'  case $level in minimal) count_file=$STUB_MIN_COUNT ;; light) count_file=$STUB_LIGHT_COUNT ;; *) count_file=/dev/null ;; esac' \
	'  if [[ $count_file != /dev/null ]]; then count=$(cat "$count_file" 2>/dev/null || printf 0); count=$((count + 1)); printf "%s\\n" "$count" >"$count_file"; else count=1; fi' \
	'else count=1; fi' \
	'case $level in' \
	'  minimal) [[ ${STUB_MODE:-} != monotonic ]] && wall=100 || wall=100 ;;' \
	'  light) [[ ${STUB_MODE:-} == monotonic ]] && wall=110 || { [[ ${STUB_MODE:-} == spread ]] && wall=$((count == 1 ? 90 : 91)) || wall=90; } ;;' \
	'  medium) wall=110 ;;' \
	'  heavy) wall=120 ;;' \
	'  full) wall=130 ;;' \
	'  *) exit 2 ;;' \
	'esac' \
	'if [[ ${STUB_MODE:-} == spread && $level == minimal ]]; then case $count in 1) wall=100 ;; 2) wall=80 ;; 3) wall=140 ;; esac; fi' \
	'printf "BenchmarkCorpus-2 1 %s ns/op 200 B/op 3 allocs/op 400 retained-bytes/op 7.000 diagnostics/op" "$wall"' \
	'if [[ ${ERACHECK_STAGE_TIMINGS:-0} == 1 ]]; then printf "  11 frontend-ns/op 13 semantic-ns/op 17 summary-transfers/op 19 form-rounds/op\\n"; else printf "\\n"; fi' \
	'printf "PASS\\n"' >"$tmp/analyzer"
chmod +x "$tmp/bin/systemctl" "$tmp/bin/systemd-run" "$tmp/analyzer"

PATH="$tmp/bin:$PATH" ERACHECK_PROFILE_BIN="$tmp/analyzer" \
	"$script_dir/profile-analysis-levels.sh" "$tmp/corpus" "$tmp/out" >/dev/null

[[ $(awk -F '\t' 'NR > 1 { print $1 }' "$tmp/out/samples.tsv" | paste -sd, -) == 1,2,3,4,5,6,7,8,9 ]]
[[ $(awk -F '\t' 'NR > 1 { print $3 }' "$tmp/out/samples.tsv" | paste -sd, -) == minimal,light,medium,heavy,full,minimal,minimal,light,light ]]
[[ $(awk -F '\t' '$2 == "minimal" { print $3 }' "$tmp/out/summary.tsv") == 3 ]]
[[ $(awk -F '\t' '$1 == "minimal" { print $5 }' "$tmp/out/pairs.tsv") == stable ]]
[[ $(awk -F '\t' '$2 == "medium" { print $10 }' "$tmp/out/summary.tsv") == single-sample ]]
[[ $(awk -F '\t' 'NR > 1 { print $10 }' "$tmp/out/samples.tsv" | sort -u) == 7 ]]
[[ $(awk -F '\t' '$1 == "checkout_revision" { print $2 }' "$tmp/out/metadata.tsv") != "" ]]
[[ $(awk -F '\t' '$1 == "binary_revision" { print $2 }' "$tmp/out/metadata.tsv") == unknown ]]
[[ $(awk -F '\t' '$1 == "binary_go_version" { print $2 }' "$tmp/out/metadata.tsv") == unknown ]]
[[ $(awk -F '\t' '$1 == "binary_sha256" { print $2 }' "$tmp/out/metadata.tsv") =~ ^[[:xdigit:]]{64}$ ]]
[[ $(awk -F '\t' '$1 == "memory_swap_max" { print $2 }' "$tmp/out/metadata.tsv") == 0 ]]

mkdir -p "$tmp/drift-corpus"
printf '@MAIN\nRETURN\n' >"$tmp/drift-corpus/main.erb"
if PATH="$tmp/bin:$PATH" ERACHECK_PROFILE_BIN="$tmp/analyzer" STUB_MODE=drift \
	"$script_dir/profile-analysis-levels.sh" "$tmp/drift-corpus" "$tmp/drift" >"$tmp/drift.log" 2>&1; then
	printf 'changed analysis corpus unexpectedly passed\n' >&2
	exit 1
fi
grep -q 'profile corpus changed during measurement' "$tmp/drift.log"
[[ $(awk -F '\t' 'NR == 2 { print $1 }' "$tmp/drift/status.tsv") == incomplete ]]

if PATH="$tmp/bin:$PATH" ERACHECK_PROFILE_BIN="$tmp/analyzer" \
	"$script_dir/profile-analysis-levels.sh" "$tmp/corpus" "$tmp/out" >"$tmp/reuse.log" 2>&1; then
	printf 'existing analysis-level output was unexpectedly reused\n' >&2
	exit 1
fi
grep -q 'fresh output directory' "$tmp/reuse.log"

PATH="$tmp/bin:$PATH" ERACHECK_PROFILE_BIN="$tmp/analyzer" STUB_MODE=monotonic ERACHECK_STAGE_TIMINGS=1 \
	"$script_dir/profile-analysis-levels.sh" "$tmp/corpus" "$tmp/timed" >/dev/null
[[ -f $tmp/timed/timings.tsv ]]
[[ $(awk -F '\t' 'NR > 1 { print $5 }' "$tmp/timed/timings.tsv" | sort -u | paste -sd, -) == frontend,semantic ]]
[[ $(awk -F '\t' 'NR > 1 { print $5 }' "$tmp/timed/counters.tsv" | sort -u | paste -sd, -) == form-rounds/op,summary-transfers/op ]]

PATH="$tmp/bin:$PATH" ERACHECK_PROFILE_BIN="$tmp/analyzer" STUB_MODE=monotonic \
	"$script_dir/profile-analysis-levels.sh" "$tmp/corpus" "$tmp/no-inversion" >/dev/null
[[ $(awk -F '\t' 'NR > 1 { print $3 }' "$tmp/no-inversion/samples.tsv" | paste -sd, -) == minimal,light,medium,heavy,full ]]
[[ $(awk -F '\t' 'NR > 1 { print $10 }' "$tmp/no-inversion/summary.tsv" | sort -u) == single-sample ]]
[[ $(wc -l <"$tmp/no-inversion/pairs.tsv") == 1 ]]

: >"$tmp/min-count"
: >"$tmp/light-count"
PATH="$tmp/bin:$PATH" ERACHECK_PROFILE_BIN="$tmp/analyzer" STUB_MODE=spread \
	STUB_MIN_COUNT="$tmp/min-count" STUB_LIGHT_COUNT="$tmp/light-count" \
	"$script_dir/profile-analysis-levels.sh" "$tmp/corpus" "$tmp/spread" >/dev/null
[[ $(awk -F '\t' '$1 == "minimal" { print $5 }' "$tmp/spread/pairs.tsv") == inconclusive ]]
[[ $(awk -F '\t' '$2 == "minimal" { print $10 }' "$tmp/spread/summary.tsv") == inconclusive ]]

if PATH="$tmp/bin:$PATH" ERACHECK_PROFILE_BIN="$tmp/analyzer" STUB_MODE=missing \
	"$script_dir/profile-analysis-levels.sh" "$tmp/corpus" "$tmp/missing" >"$tmp/missing.log" 2>&1; then
	printf 'missing benchmark metric unexpectedly passed\\n' >&2
	exit 1
fi
grep -q 'invalid diagnostic metric' "$tmp/missing.log"
if PATH="$tmp/bin:$PATH" ERACHECK_PROFILE_BIN="$tmp/analyzer" STUB_MODE=fail \
	"$script_dir/profile-analysis-levels.sh" "$tmp/corpus" "$tmp/fail" >/dev/null 2>&1; then
	printf 'failing benchmark unexpectedly passed\\n' >&2
	exit 1
fi

if PATH="$tmp/bin:$PATH" ERACHECK_PROFILE_BIN="$tmp/analyzer" \
	"$script_dir/profile-analysis-levels.sh" "$tmp/corpus" "$tmp/corpus/inside" >"$tmp/inside.log" 2>&1; then
	printf 'analysis profile output inside corpus was unexpectedly accepted\\n' >&2
	exit 1
fi
grep -q 'outside the corpus' "$tmp/inside.log"
[[ ! -e $tmp/corpus/inside ]]

special_corpus=$tmp/corpus/$'tab\tline\nnext'
mkdir -p "$special_corpus"
PATH="$tmp/bin:$PATH" ERACHECK_PROFILE_BIN="$tmp/analyzer" \
	"$script_dir/profile-analysis-levels.sh" "$special_corpus" "$tmp/special" >/dev/null
escaped_corpus=${special_corpus//$'%'/%25}
escaped_corpus=${escaped_corpus//$'\t'/%09}
escaped_corpus=${escaped_corpus//$'\n'/%0A}
escaped_corpus=${escaped_corpus//$'\r'/%0D}
[[ $(awk -F '\t' '$1 == "corpus" { print $2 }' "$tmp/special/metadata.tsv") == "$escaped_corpus" ]]

trailing_corpus=$tmp/corpus/$'trailing\n'
trailing_output=$tmp/$'trailing-output\n'
mkdir -p "$trailing_corpus"
PATH="$tmp/bin:$PATH" ERACHECK_PROFILE_BIN="$tmp/analyzer" \
	"$script_dir/profile-analysis-levels.sh" "$trailing_corpus" "$trailing_output" >/dev/null
escaped_trailing=${trailing_corpus//$'%'/%25}
escaped_trailing=${escaped_trailing//$'\t'/%09}
escaped_trailing=${escaped_trailing//$'\n'/%0A}
escaped_trailing=${escaped_trailing//$'\r'/%0D}
[[ $(awk -F '\t' '$1 == "corpus" { print $2 }' "$trailing_output/metadata.tsv") == "$escaped_trailing" ]]

mkdir -p "$tmp/lexical" "$tmp/physical"
printf '@MAIN\nRETURN\n' >"$tmp/physical/main.erb"
ln -s "$tmp/physical/main.erb" "$tmp/lexical/main.erb"
PATH="$tmp/bin:$PATH" ERACHECK_PROFILE_BIN="$tmp/analyzer" STUB_MODE=monotonic \
	"$script_dir/profile-analysis-levels.sh" "$tmp/lexical/main.erb" "$tmp/lexical-output" >/dev/null
[[ $(awk -F '\t' '$1 == "corpus" { print $2 }' "$tmp/lexical-output/metadata.tsv") == "$tmp/lexical/main.erb" ]]
