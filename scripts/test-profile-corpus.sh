#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/eracheck-profile-corpus-test.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
(cd "$script_dir/.." && GOMAXPROCS=1 go build -p=1 -o "$tmp/profileinputs" ./internal/analyzer/profileinputs)
export ERACHECK_PROFILE_INPUTS_BIN="$tmp/profileinputs"
mkdir -p "$tmp/bin" "$tmp/corpus"
original_path=$PATH

printf '%s\n' '#!/usr/bin/env bash' 'exit 0' >"$tmp/bin/systemctl"
# shellcheck disable=SC2016
printf '%s\n' \
	'#!/usr/bin/env bash' \
	'set -euo pipefail' \
	'[[ -z ${STUB_LEVELS:-} || $* == *"ERACHECK_BENCH_ANALYSIS_LEVEL=${ERACHECK_BENCH_ANALYSIS_LEVEL:-}"* ]]' \
	'for ((i = 1; i <= $#; i += 1)); do' \
	'  if [[ ${!i} == env ]]; then' \
	'    exec "${@:i}"' \
	'  fi' \
	'done' \
	'exit 64' >"$tmp/bin/systemd-run"

# shellcheck disable=SC2016
printf '%s\n' \
	'#!/usr/bin/env bash' \
	'set -euo pipefail' \
	'printf x >>"$STUB_RUNS"' \
	'[[ -z ${STUB_CORPUS_LOG:-} ]] || printf "%s\n" "$ERACHECK_BENCH_CORPUS" >>"$STUB_CORPUS_LOG"' \
	'[[ -z ${STUB_LEVELS:-} ]] || printf "%s\n" "${ERACHECK_BENCH_ANALYSIS_LEVEL:-}" >>"$STUB_LEVELS"' \
	'sample=$(wc -c <"$STUB_RUNS")' \
	'if [[ ${STUB_EDIT_CORPUS:-0} == 1 && $sample == 2 ]]; then printf "changed\\n" >>"$ERACHECK_BENCH_CORPUS/main.erb"; fi' \
	'IFS=, read -ra walls <<<"$STUB_WALLS"' \
	'wall=${walls[sample-1]}' \
	'printf "%s\n" "$*" >>"$STUB_ARGS"' \
	'IFS=, read -ra allocated_values <<<"${STUB_ALLOCATED:-200,200,200,200,200}"' \
	'allocated=${allocated_values[sample-1]:-200}' \
	'for ((i = 1; i <= $#; i += 1)); do' \
	'  if [[ ${!i} == -test.memprofile ]]; then' \
	'    profile_index=$((i + 1))' \
	'    : >"${!profile_index}"' \
	'  elif [[ ${!i} == -test.cpuprofile ]]; then' \
	'    profile_index=$((i + 1))' \
	'    : >"${!profile_index}"' \
	'  fi' \
	'done' \
	'if [[ ${STUB_BAD_METRIC:-0} == 1 ]]; then' \
	'  printf "BenchmarkCorpus-2 1 invalid ns/op 200 B/op 3 allocs/op 400 retained-bytes/op\\n"' \
	'  printf "PASS\\n"' \
	'  exit 0' \
	'fi' \
	'[[ ${STUB_INCOMPLETE:-0} != 1 ]] || exit 0' \
	'printf "BenchmarkCorpus-2 1 %s ns/op %s B/op 3 allocs/op 400 retained-bytes/op" "$wall" "$allocated"' \
	'[[ -z ${STUB_DIAGNOSTICS:-} ]] || printf " %s diagnostics/op" "$STUB_DIAGNOSTICS"' \
	'printf "\n"' \
	'printf "PASS\n"' \
	'exit 0' >"$tmp/flow-template"

# shellcheck disable=SC2016
printf '%s\n' \
	'#!/usr/bin/env bash' \
	'set -euo pipefail' \
	'if [[ $1 == test && $2 == -c ]]; then' \
	'  printf x >>"$STUB_BUILDS"' \
	'  [[ -z ${STUB_PACKAGES:-} ]] || printf "%s\n" "${!#}" >>"$STUB_PACKAGES"' \
	'  [[ -z ${STUB_PWDS:-} ]] || pwd >>"$STUB_PWDS"' \
	'  for ((i = 1; i <= $#; i += 1)); do' \
	'    if [[ ${!i} == -o ]]; then output_index=$((i + 1)); break; fi' \
	'  done' \
	'  cp "$STUB_FLOW_TEMPLATE" "${!output_index}"' \
	'  chmod +x "${!output_index}"' \
	'  exit 0' \
	'fi' \
	'if [[ $1 == tool && $2 == pprof ]]; then' \
	'  printf "stub pprof\n"' \
	'  exit 0' \
	'fi' \
	'exit 65' >"$tmp/bin/go"
chmod +x "$tmp/bin/systemctl" "$tmp/bin/systemd-run" "$tmp/bin/go" "$tmp/flow-template"

export PATH="$tmp/bin:$PATH"
export STUB_BUILDS=$tmp/builds
export STUB_RUNS=$tmp/runs
export STUB_ARGS=$tmp/args
export STUB_FLOW_TEMPLATE=$tmp/flow-template
export STUB_PWDS=$tmp/pwds

: >"$STUB_BUILDS"
: >"$STUB_RUNS"
: >"$STUB_ARGS"
: >"$STUB_PWDS"
STUB_WALLS=100,105,109 "$script_dir/profile-corpus-median.sh" "$tmp/corpus" "$tmp/stable" >/dev/null
[[ $(wc -c <"$STUB_BUILDS") == 1 ]]
[[ $(wc -c <"$STUB_RUNS") == 3 ]]
[[ $(tail -n 1 "$tmp/stable/samples.tsv" | cut -f1-2) == $'median\t105' ]]
[[ $(awk -F '\t' '$1 == "min" { print $2 }' "$tmp/stable/samples.tsv") == 100 ]]
[[ $(awk -F '\t' '$1 == "max" { print $2 }' "$tmp/stable/samples.tsv") == 109 ]]
[[ $(awk -F '\t' '$1 == "wall_ns" { print $3 }' "$tmp/stable/stability.tsv") == stable ]]

mkdir -p "$tmp/drift-corpus"
printf '@MAIN\nRETURN\n' >"$tmp/drift-corpus/main.erb"
: >"$STUB_BUILDS"
: >"$STUB_RUNS"
if STUB_EDIT_CORPUS=1 STUB_WALLS=100,100,100 "$script_dir/profile-corpus-median.sh" "$tmp/drift-corpus" "$tmp/drift" >"$tmp/drift.log" 2>&1; then
	printf 'changed median corpus unexpectedly passed\n' >&2
	exit 1
fi
grep -q 'profile corpus changed during measurement' "$tmp/drift.log"
[[ $(awk -F '\t' '$1 == "corpus_inputs" { print $3 }' "$tmp/drift/stability.tsv") == incomplete ]]
: >"$STUB_BUILDS"
: >"$STUB_RUNS"
if rg -q -- '-test.(mem|cpu)profile' "$STUB_ARGS"; then
	printf 'timed samples unexpectedly enabled profiling\n' >&2
	exit 1
fi

if "$script_dir/profile-corpus-median.sh" "$tmp/corpus" "$tmp/stable" >"$tmp/reuse.log" 2>&1; then
	printf 'existing median output was unexpectedly reused\n' >&2
	exit 1
fi
grep -q 'fresh output directory' "$tmp/reuse.log"

: >"$STUB_RUNS"
: >"$STUB_ARGS"
ERACHECK_PROFILE_RUNS=1 STUB_WALLS=107 \
	"$script_dir/profile-corpus-median.sh" "$tmp/corpus" "$tmp/single" >/dev/null
[[ $(wc -c <"$STUB_RUNS") == 1 ]]
[[ $(tail -n 1 "$tmp/single/samples.tsv" | cut -f1-2) == $'1\t107' ]]
[[ $(awk -F '\t' '$1 == "wall_ns" { print $3 }' "$tmp/single/stability.tsv") == single-sample ]]
[[ $(awk -F '\t' '$1 == "1" { print $7 }' "$tmp/single/samples.tsv") == - ]]
[[ $(awk -F '\t' '$1 == "min" || $1 == "max" || $1 == "median" { found = 1 } END { exit found }' "$tmp/single/samples.tsv") == "" ]]

: >"$STUB_RUNS"
ERACHECK_PROFILE_RUNS=1 STUB_DIAGNOSTICS=3.000 STUB_WALLS=100 \
	"$script_dir/profile-corpus-median.sh" "$tmp/corpus" "$tmp/diagnostics" >/dev/null
[[ $(awk -F '\t' '$1 == "1" { print $7 }' "$tmp/diagnostics/samples.tsv") == 3.000 ]]

mkdir -p "$tmp/symlink-project" "$tmp/symlink-real"
printf '@MAIN\nRETURN\n' >"$tmp/symlink-real/main.erb"
ln -s "$tmp/symlink-real/main.erb" "$tmp/symlink-project/main.erb"
: >"$STUB_RUNS"
STUB_CORPUS_LOG="$tmp/corpus-paths" ERACHECK_PROFILE_BIN="$tmp/flow-template" STUB_WALLS=100 \
	"$script_dir/profile-corpus.sh" "$tmp/symlink-project/main.erb" "$tmp/symlink-profile" >/dev/null
[[ $(cat "$tmp/corpus-paths") == "$tmp/symlink-project/main.erb" ]]

mkdir -p "$tmp/assets-project/ERB" "$tmp/assets-project/assets"
printf '@MAIN\nRETURN\n' >"$tmp/assets-project/ERB/main.erb"
chmod 000 "$tmp/assets-project/assets"
status=0
: >"$STUB_RUNS"
ERACHECK_PROFILE_BIN="$tmp/flow-template" STUB_WALLS=100 \
	"$script_dir/profile-corpus.sh" "$tmp/assets-project" "$tmp/assets-profile" >"$tmp/assets-profile.log" 2>&1 || status=$?
chmod 700 "$tmp/assets-project/assets"
[[ $status == 0 ]]

for invalid_runs in abc 3.0 999999999999999999999999999999999999; do
	if ERACHECK_PROFILE_RUNS=$invalid_runs \
		"$script_dir/profile-corpus-median.sh" "$tmp/corpus" "$tmp/invalid-$invalid_runs" >"$tmp/invalid-$invalid_runs.log" 2>&1; then
		printf 'invalid ERACHECK_PROFILE_RUNS value was accepted: %s\n' "$invalid_runs" >&2
		exit 1
	fi
	grep -q 'ERACHECK_PROFILE_RUNS must be a decimal positive odd integer' "$tmp/invalid-$invalid_runs.log"
done

: >"$STUB_RUNS"
: >"$STUB_ARGS"
ERACHECK_PROFILE_RUNS=0003 STUB_WALLS=100,105,109 \
	"$script_dir/profile-corpus-median.sh" "$tmp/corpus" "$tmp/leading-zero" >/dev/null
[[ $(tail -n 1 "$tmp/leading-zero/samples.tsv" | cut -f1-2) == $'median\t105' ]]

: >"$STUB_RUNS"
if ERACHECK_PROFILE_RUNS=1 STUB_WALLS=100 STUB_INCOMPLETE=1 \
	"$script_dir/profile-corpus-median.sh" "$tmp/corpus" "$tmp/incomplete" >"$tmp/incomplete.log" 2>&1; then
	printf 'incomplete benchmark was accepted\n' >&2
	exit 1
fi
grep -q 'incomplete corpus measurement' "$tmp/incomplete.log"
[[ $(wc -l <"$tmp/incomplete/samples.tsv") == 1 ]]
[[ $(awk -F '\t' '$1 == "wall_ns" { print $3 }' "$tmp/incomplete/stability.tsv") == incomplete ]]

: >"$STUB_RUNS"
if STUB_WALLS=100 STUB_BAD_METRIC=1 ERACHECK_PROFILE_BIN="$tmp/flow-template" \
	"$script_dir/profile-corpus.sh" "$tmp/corpus" "$tmp/bad-metric" >"$tmp/bad-metric.log" 2>&1; then
	printf 'non-numeric benchmark metric was accepted\n' >&2
	exit 1
fi
grep -q 'incomplete corpus measurement' "$tmp/bad-metric.log"

: >"$STUB_RUNS"
ERACHECK_PROFILE_BIN="$tmp/flow-template" STUB_WALLS=101 \
	"$script_dir/profile-corpus.sh" "$tmp/corpus" "$tmp/direct" >/dev/null
[[ $(wc -c <"$STUB_RUNS") == 1 ]]
if ERACHECK_PROFILE_BIN="$tmp/flow-template" STUB_WALLS=102 \
	"$script_dir/profile-corpus.sh" "$tmp/corpus" "$tmp/direct" >"$tmp/direct-reuse.log" 2>&1; then
	printf 'existing direct profile output was unexpectedly reused\n' >&2
	exit 1
fi
grep -q 'fresh corpus artifacts' "$tmp/direct-reuse.log"
[[ $(wc -c <"$STUB_RUNS") == 1 ]]

trailing_corpus=$tmp/corpus/$'trailing\n'
trailing_output=$tmp/$'trailing-output\n'
mkdir -p "$trailing_corpus"
: >"$STUB_RUNS"
ERACHECK_PROFILE_BIN="$tmp/flow-template" STUB_WALLS=103 \
	"$script_dir/profile-corpus.sh" "$trailing_corpus" "$trailing_output" >/dev/null
[[ -f "$trailing_output/trailing_.bench.txt" ]]

: >"$STUB_RUNS"
ERACHECK_BENCH_ANALYSIS_LEVEL=light ERACHECK_PROFILE_RUNS=1 STUB_WALLS=100 \
	STUB_LEVELS="$tmp/levels" STUB_PACKAGES="$tmp/packages" \
	"$script_dir/profile-corpus-median.sh" "$tmp/corpus" "$tmp/depth" >/dev/null
[[ $(cat "$tmp/levels") == light ]]
[[ $(cat "$tmp/packages") == ./internal/analyzer ]]

external=$tmp/external-flow.test
cp "$tmp/flow-template" "$external"
chmod +x "$external"
: >"$STUB_BUILDS"
: >"$STUB_RUNS"
ERACHECK_PROFILE_BIN="$external" ERACHECK_PROFILE_RUNS=1 STUB_WALLS=106 \
	"$script_dir/profile-corpus-median.sh" "$tmp/corpus" "$tmp/external" >/dev/null
[[ ! -s $STUB_BUILDS ]]
[[ $(wc -c <"$STUB_RUNS") == 1 ]]

mkdir -p "$tmp/source"
: >"$STUB_RUNS"
: >"$STUB_PWDS"
ERACHECK_PROFILE_SOURCE="$tmp/source" ERACHECK_PROFILE_RUNS=1 STUB_WALLS=108 \
	"$script_dir/profile-corpus-median.sh" "$tmp/corpus" "$tmp/source-run" >/dev/null
[[ $(cat "$STUB_PWDS") == "$(realpath "$tmp/source")" ]]

: >"$STUB_RUNS"
: >"$STUB_ARGS"
STUB_WALLS=100,105,130 "$script_dir/profile-corpus-median.sh" "$tmp/corpus" "$tmp/unstable" >/dev/null
[[ $(awk -F '\t' '$1 == "wall_ns" { print $3 }' "$tmp/unstable/stability.tsv") == inconclusive ]]

: >"$STUB_RUNS"
STUB_WALLS=100,100,100 STUB_ALLOCATED=100,100,130 \
	"$script_dir/profile-corpus-median.sh" "$tmp/corpus" "$tmp/memory-unstable" >/dev/null
[[ $(awk -F '\t' '$1 == "allocated_bytes" { print $3 }' "$tmp/memory-unstable/stability.tsv") == inconclusive ]]

: >"$STUB_RUNS"
: >"$STUB_ARGS"
: >"$STUB_BUILDS"
ERACHECK_PROFILE_HEAP=1 ERACHECK_PROFILE_CPU=1 STUB_WALLS=100,105,109,100,100 \
	"$script_dir/profile-corpus-median.sh" "$tmp/corpus" "$tmp/profiles" >/dev/null
[[ $(wc -c <"$STUB_BUILDS") == 1 ]]
[[ $(wc -c <"$STUB_RUNS") == 5 ]]
[[ $(rg -c -- '-test.memprofile' "$STUB_ARGS") == 1 ]]
[[ $(rg -c -- '-test.cpuprofile' "$STUB_ARGS") == 1 ]]
timed_profiles=$(sed -n '1,3p' "$STUB_ARGS" | rg -c -- '-test.(mem|cpu)profile' || true)
[[ ${timed_profiles:-0} == 0 ]]
[[ -f $tmp/profiles/heap-profile/corpus.heap.pb.gz ]]
[[ -f $tmp/profiles/heap-profile/corpus.alloc-space.txt ]]
[[ -f $tmp/profiles/heap-profile/corpus.inuse-space.txt ]]
[[ -f $tmp/profiles/cpu-profile/corpus.cpu.pb.gz ]]

if ERACHECK_PROFILE_BIN="$tmp/flow-template" STUB_WALLS=100 \
	"$script_dir/profile-corpus.sh" "$tmp/corpus" "$tmp/corpus/profiles" >"$tmp/inside.log" 2>&1; then
	printf 'profile output inside corpus was unexpectedly accepted\n' >&2
	exit 1
fi
grep -q 'outside the corpus' "$tmp/inside.log"
[[ ! -e $tmp/corpus/profiles ]]

if ERACHECK_PROFILE_BIN="$tmp/flow-template" STUB_WALLS=100 \
	"$script_dir/profile-corpus-median.sh" "$tmp/corpus" "$tmp/corpus/median" >"$tmp/median-inside.log" 2>&1; then
	printf 'median profile output inside corpus was unexpectedly accepted\n' >&2
	exit 1
fi
grep -q 'outside the corpus' "$tmp/median-inside.log"
[[ ! -e $tmp/corpus/median ]]

mkdir -p "$tmp/external-source"
printf 'engine=emuera-em\n' >"$tmp/corpus/.eracheckrc"
printf 'Search subfolders:YES\n' >"$tmp/corpus/emuera.config"
ln -s "$tmp/external-source" "$tmp/corpus/ERB"
mkdir -p "$tmp/nested-source"
ln -s "$tmp/nested-source" "$tmp/external-source/nested"
ln -s "$tmp/corpus" "$tmp/nested-source/cycle"
for profiler in profile-corpus.sh profile-corpus-median.sh profile-analysis-levels.sh; do
	if ERACHECK_PROFILE_BIN="$tmp/flow-template" STUB_WALLS=100 \
		"$script_dir/$profiler" "$tmp/corpus" "$tmp/external-source/output" >"$tmp/linked-output.log" 2>&1; then
		printf '%s accepted output reachable through corpus symlink\n' "$profiler" >&2
		exit 1
	fi
	grep -q 'outside the corpus' "$tmp/linked-output.log"
	[[ ! -e $tmp/external-source/output ]]
	if ERACHECK_PROFILE_BIN="$tmp/flow-template" STUB_WALLS=100 \
		"$script_dir/$profiler" "$tmp/corpus" "$tmp/nested-source/output" >"$tmp/nested-output.log" 2>&1; then
		printf '%s accepted output reachable through a nested corpus symlink\n' "$profiler" >&2
		exit 1
	fi
	grep -q 'outside the corpus' "$tmp/nested-output.log"
	[[ ! -e $tmp/nested-source/output ]]
done
source "$script_dir/profile-paths.sh"
profile_output_outside_corpus "$tmp/corpus" "$tmp/independent-output"

mkdir -p "$tmp/excluded-project/ERB" "$tmp/excluded-target"
printf 'engine=emuera-em\n' >"$tmp/excluded-project/.eracheckrc"
printf 'Search subfolders:YES\n' >"$tmp/excluded-project/emuera.config"
ln -s "$tmp/excluded-target" "$tmp/excluded-project/ERB/ignored"
printf 'ERB/ignored/**\n' >"$tmp/excluded-project/.eracheckignore"
profile_output_outside_corpus "$tmp/excluded-project" "$tmp/excluded-target/output"
rm "$tmp/excluded-project/.eracheckignore"
if profile_output_outside_corpus "$tmp/excluded-project" "$tmp/excluded-target/output"; then
	printf 'output reachable through an included source link was accepted\n' >&2
	exit 1
fi
printf 'engine=emuera-em\nexclude=ERB/ignored/**\n' >"$tmp/excluded-project/.eracheckrc"
profile_output_outside_corpus "$tmp/excluded-project" "$tmp/excluded-target/output"
printf '\357\273\277exclude=ERB/ignored/**\nengine=emuera-em\n' >"$tmp/excluded-project/.eracheckrc"
profile_output_outside_corpus "$tmp/excluded-project" "$tmp/excluded-target/output"
printf 'engine=emuera-em\n' >"$tmp/excluded-project/.eracheckrc"
for pattern in 'ERB/ignor?d/**' 'ERB/ignore*/**' 'ERB/[iy]gnored/**' 'E?B/ignored/**'; do
	printf '%s\n' "$pattern" >"$tmp/excluded-project/.eracheckignore"
	profile_output_outside_corpus "$tmp/excluded-project" "$tmp/excluded-target/output"
done
printf '\302\240ERB/ignored/**\302\240\n' >"$tmp/excluded-project/.eracheckignore"
profile_output_outside_corpus "$tmp/excluded-project" "$tmp/excluded-target/output"

mkdir -p "$tmp/nonrecursive/ERB/ordinary"
printf 'engine=emuera-em\n' >"$tmp/nonrecursive/.eracheckrc"
printf 'Search subfolders:NO\nUse ERD:NO\n' >"$tmp/nonrecursive/emuera.config"
printf '@MAIN\nRETURN\n' >"$tmp/nonrecursive/ERB/main.erb"
chmod 000 "$tmp/nonrecursive/ERB/ordinary"
status=0
profile_output_outside_corpus "$tmp/nonrecursive" "$tmp/independent-output" || status=$?
chmod 700 "$tmp/nonrecursive/ERB/ordinary"
[[ $status == 0 ]]
mkdir -p "$tmp/newline-project/ERB" "$tmp/newline-target"
printf 'engine=emuera-em\n' >"$tmp/newline-project/.eracheckrc"
printf 'Search subfolders:YES\n' >"$tmp/newline-project/emuera.config"
ln -s "$tmp/newline-target" "$tmp/newline-project/ERB/"$'ignored\nsuffix'
printf 'ERB/ignored\n' >"$tmp/newline-project/.eracheckignore"
if profile_output_outside_corpus "$tmp/newline-project" "$tmp/newline-target/output"; then
	printf 'excluded prefix incorrectly matched a newline in a source path\n' >&2
	exit 1
fi

if profile_output_outside_corpus / "$tmp/independent-output"; then
	printf 'output inside filesystem root was accepted\n' >&2
	exit 1
fi
rm "$tmp/corpus/ERB"
ln -s "$tmp/new-source" "$tmp/corpus/ERB"
for profiler in profile-corpus.sh profile-corpus-median.sh profile-analysis-levels.sh; do
	if ERACHECK_PROFILE_BIN="$tmp/flow-template" STUB_WALLS=100 \
		"$script_dir/$profiler" "$tmp/corpus" "$tmp/new-source/output" >"$tmp/dangling-output.log" 2>&1; then
		printf '%s accepted output that would create a corpus symlink target\n' "$profiler" >&2
		exit 1
	fi
	grep -q 'outside the corpus' "$tmp/dangling-output.log"
	[[ ! -e $tmp/new-source ]]
done
rm "$tmp/corpus/ERB"
[[ -f $tmp/profiles/cpu-profile/corpus.cpu.txt ]]

source "$script_dir/profile-metrics.sh"
printf '%s\n' 'BenchmarkCorpus-2 1 100 ns/op 200 B/op 3 allocs/op 400 retained-bytes/op 401 post-gc-heap-bytes' PASS >"$tmp/duplicate-metric.txt"
if require_benchmark "$tmp/duplicate-metric.txt"; then
	printf 'duplicate heap metrics were accepted\n' >&2
	exit 1
fi
printf '@MAIN\n#DIM USER_N\nUSER_N=0\nIF USER_N==0\nPRINTL sample\nENDIF\nRETURN\n' >"$tmp/corpus/main.erb"
printf 'analysis-level=minimal\n' >"$tmp/corpus/.eracheckrc"
mkdir -p "$tmp/realbin"
cp "$tmp/bin/systemctl" "$tmp/bin/systemd-run" "$tmp/realbin/"
PATH="$tmp/realbin:$original_path" "$script_dir/profile-corpus.sh" "$tmp/corpus" "$tmp/real" >/dev/null
real_bench=$(find "$tmp/real" -name '*.bench.txt' -print -quit)
require_benchmark "$real_bench"
grep -q 'post-gc-heap-bytes' "$real_bench"
awk '/^BenchmarkCorpus/ { for (i = 1; i <= NF; i++) if ($i == "diagnostics/op" && $(i - 1) + 0 > 0) found = 1 } END { exit !found }' "$real_bench"
status=0
PATH="$tmp/realbin:$original_path" ERACHECK_PROFILE_MAX_RATIO=100 "$script_dir/profile-compare.sh" HEAD "$tmp/corpus" "$tmp/real-compare" >"$tmp/real-compare.log" 2>&1 || status=$?
if [[ $status != 0 && $status != 3 ]]; then
	cat "$tmp/real-compare.log" >&2
	exit "$status"
fi
for side in baseline candidate; do
	for sample in 1 2 3; do
		bench=$(find "$tmp/real-compare/$side-$sample" -name '*.bench.txt' -print -quit)
		require_benchmark "$bench"
	done
done
(cd "$script_dir/.." && PATH="$tmp/realbin:$original_path" go test -c -o "$tmp/real-analyzer.test" ./internal/analyzer)
PATH="$tmp/realbin:$original_path" ERACHECK_PROFILE_BIN="$tmp/real-analyzer.test" "$script_dir/profile-analysis-levels.sh" "$tmp/corpus" "$tmp/real-levels" >"$tmp/real-levels.log" 2>&1
[[ $(wc -l <"$tmp/real-levels/summary.tsv") == 6 ]]
