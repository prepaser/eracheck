#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/eracheck-profile-compare-test.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
(cd "$script_dir/.." && GOMAXPROCS=1 go build -p=1 -o "$tmp/profileinputs" ./internal/analyzer/profileinputs)
export ERACHECK_PROFILE_INPUTS_BIN="$tmp/profileinputs"
repo=$tmp/repo
mkdir -p "$repo/corpus" "$repo/scripts"
mkdir -p "$repo/file-project/CSV"
mkdir -p "$repo/game-input/ERB" "$repo/game-input/assets"
printf '@MAIN\nRETURN\n' >"$repo/game-input/ERB/main.erb"
printf 'asset\n' >"$repo/game-input/assets/art.bin"
printf 'asset\n' >"$repo/game-input/ERB/unrelated.bin"
printf '@MAIN\nRETURN\n' >"$repo/file-project/main.erb"
printf 'engine=emuera-em\nworld=open\n' >"$repo/file-project/.eracheckrc"
printf 'CFLAG,2000\n' >"$repo/file-project/CSV/VariableSize.csv"
printf '0,example\n' >"$repo/file-project/USER_G.erd"
cp "$script_dir/profile-corpus.sh" "$repo/scripts/"
cp "$script_dir/profile-corpus-median.sh" "$repo/scripts/"
cp "$script_dir/profile-metrics.sh" "$repo/scripts/"
cp "$script_dir/profile-paths.sh" "$repo/scripts/"
chmod +x "$repo/scripts/profile-corpus.sh" "$repo/scripts/profile-corpus-median.sh" "$repo/scripts/profile-metrics.sh"
printf 'fixture\n' >"$repo/corpus/fixture.erb"
printf 'shared target\n' >"$repo/shared.erb"
mkdir -p "$repo/shared-dir"
printf 'shared directory target\n' >"$repo/shared-dir/fixture.erb"
ln -s ../shared.erb "$repo/corpus/linked.erb"
ln -s ../shared-dir "$repo/corpus/tree"
ln -s . "$repo/corpus/CSV"
git -C "$repo" init -q
git -C "$repo" add .
git -C "$repo" -c user.name=test -c user.email=test@example.invalid commit -qm baseline
base=$(git -C "$repo" rev-parse HEAD)
profile_out=$repo/profile-output
mkdir -p "$tmp/tmp" "$tmp/go-tmp" "$tmp/go-cache" "$tmp/modcache" "$tmp/gopath"
export TMPDIR=$tmp/tmp
export GOTMPDIR=$tmp/go-tmp
export GOCACHE=$tmp/go-cache
export GOMODCACHE=$tmp/modcache
export GOPATH=$tmp/gopath
mkdir -p "$repo/untracked"
printf 'fixture\n' >"$repo/untracked/fixture.erb"

cat >"$tmp/median" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
corpus=$1
out=$2
mkdir -p "$out"
if [[ $PWD == */baseline ]]; then
	side=baseline
	wall=${STUB_BASE_WALL:-100}
	rss=${STUB_BASE_RSS:-100}
	allocated=${STUB_BASE_ALLOCATED:-100}
	retained=${STUB_BASE_RETAINED:-100}
	status=${STUB_BASE_STATUS:-stable}
else
	side=candidate
	wall=${STUB_CANDIDATE_WALL:-101}
	rss=${STUB_CANDIDATE_RSS:-101}
	allocated=${STUB_CANDIDATE_ALLOCATED:-101}
	retained=${STUB_CANDIDATE_RETAINED:-101}
	status=${STUB_CANDIDATE_STATUS:-stable}
fi
sample_index=${out##*-}
if [[ ${STUB_EDIT_CORPUS:-0} == 1 && $side == candidate && $sample_index == 1 ]]; then
	printf 'changed during measurement\n' >>"$corpus/fixture.erb"
fi
wall_list=${STUB_BASE_WALLS:-}
[[ $side == candidate ]] && wall_list=${STUB_CANDIDATE_WALLS:-}
if [[ $sample_index =~ ^[1-9][0-9]*$ && -n $wall_list ]]; then
	IFS=, read -ra walls <<<"$wall_list"
	if ((sample_index <= ${#walls[@]})); then wall=${walls[sample_index-1]}; fi
fi
allocated_list=${STUB_BASE_ALLOCATEDS:-}
[[ $side == candidate ]] && allocated_list=${STUB_CANDIDATE_ALLOCATEDS:-}
if [[ $sample_index =~ ^[1-9][0-9]*$ && -n $allocated_list ]]; then
	IFS=, read -ra values <<<"$allocated_list"
	if ((sample_index <= ${#values[@]})); then allocated=${values[sample_index-1]}; fi
fi
if [[ -n ${STUB_CALLS:-} ]]; then printf '%s\n' "$side" >>"$STUB_CALLS"; fi
if [[ ${STUB_FAIL_SIDE:-} == "$side" ]]; then exit 19; fi
if [[ $status == inconclusive ]]; then
	case $out in
	*-1) wall=80 ;;
	*-2) wall=100 ;;
	*-3) wall=120 ;;
	esac
fi
printf 'sample\twall_ns\tpeak_rss_kib\tallocated_bytes\tallocations\tretained_bytes\nmedian\t%s\t%s\t%s\t1\t%s\n' "$wall" "$rss" "$allocated" "$retained" >"$out/samples.tsv"
diagnostics=${STUB_BASE_DIAGNOSTICS:-}
[[ $side == candidate ]] && diagnostics=${STUB_CANDIDATE_DIAGNOSTICS:-}
if [[ -n $diagnostics ]]; then
	sed -i "1s/$/\tdiagnostics/; 2s/$/\t$diagnostics/" "$out/samples.tsv"
fi
case ${STUB_MALFORMED:-0} in
1) sed -i 's/median\t[0-9]*/median\tbad/' "$out/samples.tsv" ;;
missing) sed -i 's/\t[0-9]*$//' "$out/samples.tsv" ;;
esac
printf 'wall_spread_percent\tstatus\n0\t%s\n' "$status" >"$out/stability.tsv"
EOF
chmod +x "$tmp/median"
cp "$tmp/median" "$repo/relative-median"
chmod +x "$repo/relative-median"

cat >"$tmp/legacy-median" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
out=$2
mkdir -p "$out"
if [[ $PWD == */baseline ]]; then
	wall=100
else
	wall=101
fi
printf 'sample\twall_ns\tpeak_rss_kib\tallocated_bytes\tallocations\tretained_bytes\n' >"$out/samples.tsv"
printf '1\t%s\t100\t100\t1\t100\n' "$wall" >>"$out/samples.tsv"
printf 'min\t%s\t100\t100\t1\t100\n' "$wall" >>"$out/samples.tsv"
printf 'max\t%s\t100\t100\t1\t100\n' "$wall" >>"$out/samples.tsv"
printf 'median\t%s\t100\t100\t1\t100\n' "$wall" >>"$out/samples.tsv"
printf 'wall_spread_percent\tstatus\n0\tstable\n' >"$out/stability.tsv"
EOF
chmod +x "$tmp/legacy-median"

mkdir -p "$tmp/bin"
printf '%s\n' '#!/usr/bin/env bash' 'exit 0' >"$tmp/bin/systemctl"
# shellcheck disable=SC2016
printf '%s\n' \
	'#!/usr/bin/env bash' \
	'set -euo pipefail' \
	'for ((i = 1; i <= $#; i += 1)); do' \
	'  if [[ ${!i} == env ]]; then' \
	'    command_index=$((i + 1))' \
	'    while [[ ${!command_index} == *=* ]]; do ((command_index += 1)); done' \
	'    exec "${@:command_index}"' \
	'  fi' \
	'done' \
	'exit 64' >"$tmp/bin/systemd-run"
# shellcheck disable=SC2016
printf '%s\n' \
	'#!/usr/bin/env bash' \
	'set -euo pipefail' \
	'printf "%s\n" "${PWD##*/}" >>"$STUB_BUILD_ORDER"' \
	'if [[ $1 == test && $2 == -c ]]; then' \
	'  printf x >>"$STUB_BUILDS"' \
	'  for ((i = 1; i <= $#; i += 1)); do' \
	'    if [[ ${!i} == -o ]]; then output_index=$((i + 1)); break; fi' \
	'  done' \
	'  cp "$STUB_FLOW" "${!output_index}"' \
	'  chmod +x "${!output_index}"' \
	'  exit 0' \
	'fi' \
	'exit 65' >"$tmp/bin/go"
# shellcheck disable=SC2016
printf '%s\n' '#!/usr/bin/env bash' \
	'printf "%s\n" "${ERACHECK_PROFILE_SOURCE##*/}" >>"$STUB_RUN_ORDER"' \
	'printf "BenchmarkCorpus-2 1 100 ns/op 200 B/op 3 allocs/op 400 retained-bytes/op\n"' \
	'printf "PASS\n"' >"$tmp/flow"
chmod +x "$tmp/bin/systemctl" "$tmp/bin/systemd-run" "$tmp/bin/go" "$tmp/flow"

: >"$tmp/builds"
: >"$tmp/build-order"
: >"$tmp/run-order"
(
	cd "$repo"
	# This integration case checks build reuse; RSS belongs to a shell stub.
	PATH="$tmp/bin:$PATH" STUB_BUILDS="$tmp/builds" STUB_BUILD_ORDER="$tmp/build-order" \
		STUB_RUN_ORDER="$tmp/run-order" STUB_FLOW="$tmp/flow" \
		ERACHECK_PROFILE_MAX_RATIO=100 \
		ERACHECK_PROFILE_MAX_RSS_KIB=1000 \
		ERACHECK_PROFILE_MAX_ALLOCATED_BYTES=1000 \
		ERACHECK_PROFILE_MAX_RETAINED_BYTES=1000 \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/default" >/dev/null
)
[[ $(wc -c <"$tmp/builds") == 2 ]]
[[ $(<"$tmp/build-order") == $'baseline\nrepo' ]]
[[ $(<"$tmp/run-order") == $'baseline\nrepo\nrepo\nbaseline\nbaseline\nrepo' ]]
for sample in baseline-1 baseline-2 baseline-3 candidate-1 candidate-2 candidate-3; do
	[[ -f $profile_out/default/$sample/samples.tsv ]]
done
[[ $(awk -F '\t' '$1 == "wall" { print $4 }' "$profile_out/default/absolute.tsv") == not-requested ]]

newline_output=$tmp/$'profile-output-newline\n'
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		"$script_dir/profile-compare.sh" "$base" corpus "$newline_output" >/dev/null
)
[[ -f $newline_output/relative.tsv ]]
[[ ! -e ${newline_output%$'\n'}/relative.tsv ]]

newline_runner=$tmp/$'median-newline\n'
newline_runner_without_lf=${newline_runner%$'\n'}
cp "$tmp/median" "$newline_runner"
chmod +x "$newline_runner"
printf '%s\n' '#!/usr/bin/env bash' 'exit 73' >"$newline_runner_without_lf"
chmod +x "$newline_runner_without_lf"
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$newline_runner" \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/newline-runner" >/dev/null
)
[[ -f $profile_out/newline-runner/relative.tsv ]]

(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT=relative-median \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/relative-runner" >/dev/null
)
[[ -f $profile_out/relative-runner/relative.tsv ]]

status=0
printf 'changed\n' >"$repo/corpus/fixture.erb"
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/different-corpus" >/dev/null
) || status=$?
[[ $status == 2 ]]
printf 'fixture\n' >"$repo/corpus/fixture.erb"

status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" ERACHECK_PROFILE_SCREEN=1 STUB_EDIT_CORPUS=1 \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/changed-during-sample" >"$tmp/changed-during-sample.log" 2>&1
) || status=$?
[[ $status == 2 ]]
grep -q 'profile corpus changed during measurement' "$tmp/changed-during-sample.log"
[[ $(awk -F '\t' '$1 == "candidate-1" { print $2 "\t" $4 }' "$profile_out/changed-during-sample/screening.tsv") == $'incomplete\tcorpus-changed' ]]
printf 'fixture\n' >"$repo/corpus/fixture.erb"

pipe_external=$tmp/pipe-root
pipe_repo=$tmp/pipe-root\|repo
mkdir -p "$pipe_external" "$pipe_repo/corpus"
printf 'external target\n' >"$pipe_external/fixture.erb"
ln -s "$pipe_external" "$pipe_repo/corpus/external"
git -C "$pipe_repo" init -q
git -C "$pipe_repo" add .
git -C "$pipe_repo" -c user.name=test -c user.email=test@example.invalid commit -qm baseline
pipe_base=$(git -C "$pipe_repo" rev-parse HEAD)
(
	cd "$pipe_repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		"$script_dir/profile-compare.sh" "$pipe_base" corpus "$tmp/pipe-output" >/dev/null
)
[[ -f $tmp/pipe-output/relative.tsv ]]

printf 'fixture\n' >"$repo/corpus/fixture.erb"
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		"$script_dir/profile-compare.sh" "$base" untracked/fixture.erb "$profile_out/missing-baseline-corpus" >/dev/null
)
[[ -f $profile_out/missing-baseline-corpus/relative.tsv ]]

status=0
printf 'changed through symlink\n' >"$repo/shared.erb"
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/symlink-corpus" >/dev/null
) || status=$?
[[ $status == 2 ]]
printf 'shared target\n' >"$repo/shared.erb"

status=0
printf 'changed directory target\n' >"$repo/shared-dir/fixture.erb"
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/symlink-directory-corpus" >/dev/null
) || status=$?
[[ $status == 2 ]]
printf 'shared directory target\n' >"$repo/shared-dir/fixture.erb"

status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MAX_RATIO=0 ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/zero-ratio" >/dev/null
) || status=$?
[[ $status == 2 ]]

: >"$tmp/screen-memory-calls"
status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" ERACHECK_PROFILE_SCREEN=1 \
		ERACHECK_PROFILE_MAX_RATIO=1.02 STUB_CANDIDATE_ALLOCATED=103 \
		STUB_CALLS="$tmp/screen-memory-calls" \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/screen-memory" >/dev/null
) || status=$?
[[ $status == 4 ]]
[[ $(<"$tmp/screen-memory-calls") == $'baseline\ncandidate' ]]
[[ $(awk -F '\t' 'NR == 2 { print $8 }' "$profile_out/screen-memory/screen-pairs.tsv") == screened-out ]]
[[ $(awk -F '\t' 'NR == 2 { print $5 }' "$profile_out/screen-memory/screen-pairs.tsv") == 1.030000000 ]]
[[ $(awk -F '\t' 'NR == 3 { print $2 }' "$profile_out/screen-memory/screening.tsv") == screened-out ]]
[[ ! -e $profile_out/screen-memory/baseline-2 && ! -e $profile_out/screen-memory/candidate-2 ]]

: >"$tmp/screen-baseline-failure-calls"
status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" ERACHECK_PROFILE_SCREEN=1 \
		STUB_FAIL_SIDE=baseline STUB_CALLS="$tmp/screen-baseline-failure-calls" \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/screen-baseline-failure" >/dev/null
) || status=$?
[[ $status == 2 ]]
[[ $(<"$tmp/screen-baseline-failure-calls") == baseline ]]
[[ $(awk -F '\t' 'NR == 3 { print $2 "\t" $4 }' "$profile_out/screen-baseline-failure/screening.tsv") == $'incomplete\texecution-failed' ]]
[[ ! -e $profile_out/screen-baseline-failure/candidate-1 ]]

: >"$tmp/screen-invalid-calls"
status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" ERACHECK_PROFILE_SCREEN=1 \
		STUB_MALFORMED=missing STUB_CALLS="$tmp/screen-invalid-calls" \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/screen-invalid" >/dev/null
) || status=$?
[[ $status == 2 ]]
[[ $(<"$tmp/screen-invalid-calls") == baseline ]]
[[ $(awk -F '\t' 'NR == 3 { print $2 "\t" $4 }' "$profile_out/screen-invalid/screening.tsv") == $'incomplete\tinvalid-sample' ]]

: >"$tmp/screen-zero-rss-calls"
status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" ERACHECK_PROFILE_SCREEN=1 \
		STUB_BASE_RSS=0 STUB_CALLS="$tmp/screen-zero-rss-calls" \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/screen-zero-rss" >/dev/null
) || status=$?
[[ $status == 2 ]]
[[ $(awk -F '\t' 'NR == 3 { print $2 "\t" $4 }' "$profile_out/screen-zero-rss/screening.tsv") == $'incomplete\tinvalid-sample' ]]

status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" STUB_BASE_ALLOCATED=0 \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/zero-baseline" >/dev/null
) || status=$?
[[ $status == 2 ]]
[[ $(awk -F '\t' '$1 == "allocated" { print $5 }' "$profile_out/zero-baseline/relative.tsv") == invalid ]]

status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" ERACHECK_PROFILE_SCREEN=1 STUB_BASE_ALLOCATED=0 \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/screen-zero-baseline" >/dev/null
) || status=$?
[[ $status == 2 ]]
[[ $(awk -F '\t' 'NR == 3 { print $2 "\t" $4 }' "$profile_out/screen-zero-baseline/screening.tsv") == $'incomplete\tinvalid metric denominator' ]]

: >"$tmp/screen-boundary-calls"
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" ERACHECK_PROFILE_SCREEN=1 \
		ERACHECK_PROFILE_MAX_RATIO=1.02 STUB_CANDIDATE_RSS=102 \
		STUB_CALLS="$tmp/screen-boundary-calls" \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/screen-boundary" >/dev/null
)
[[ $(wc -l <"$tmp/screen-boundary-calls") == 6 ]]
[[ $(awk -F '\t' 'NR == 2 { print $8 }' "$profile_out/screen-boundary/screen-pairs.tsv") == continue ]]

: >"$tmp/screen-wall-calls"
status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" ERACHECK_PROFILE_SCREEN=1 \
		STUB_CANDIDATE_WALL=111 STUB_CALLS="$tmp/screen-wall-calls" \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/screen-wall" >/dev/null
) || status=$?
[[ $status == 4 ]]
[[ $(awk -F '\t' 'NR == 2 { print $8 }' "$profile_out/screen-wall/screen-pairs.tsv") == screened-out ]]
[[ $(awk -F '\t' 'NR == 2 { print $7 }' "$profile_out/screen-wall/screen-pairs.tsv") == 1.110000000 ]]
[[ $(awk -F '\t' 'NR == 3 { print $4 }' "$profile_out/screen-wall/screening.tsv") == wall:1.110000000:1.10 ]]
[[ $(wc -l <"$tmp/screen-wall-calls") == 2 ]]

: >"$tmp/screen-pass-calls"
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" ERACHECK_PROFILE_SCREEN=1 \
		STUB_CALLS="$tmp/screen-pass-calls" \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/screen-pass" >/dev/null
)
[[ $(<"$tmp/screen-pass-calls") == $'baseline\ncandidate\ncandidate\nbaseline\nbaseline\ncandidate' ]]
[[ $(awk -F '\t' '$1 == "full-run" { print $2 }' "$profile_out/screen-pass/screening.tsv") == complete ]]
[[ $(awk -F '\t' 'NR == 4 { print $8 }' "$profile_out/screen-pass/screen-pairs.tsv") == completed ]]

: >"$tmp/screen-reuse-calls"
status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" ERACHECK_PROFILE_SCREEN=1 \
		STUB_CALLS="$tmp/screen-reuse-calls" \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/screen-pass" >/dev/null 2>&1
) || status=$?
[[ $status == 2 ]]
[[ ! -s $tmp/screen-reuse-calls ]]
[[ $(awk -F '\t' '$1 == "full-run" { print $2 }' "$profile_out/screen-pass/screening.tsv") == complete ]]

: >"$tmp/screen-failure-calls"
status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" ERACHECK_PROFILE_SCREEN=1 \
		STUB_FAIL_SIDE=candidate STUB_CALLS="$tmp/screen-failure-calls" \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/screen-incomplete" >/dev/null
) || status=$?
[[ $status == 2 ]]
[[ $(<"$tmp/screen-failure-calls") == $'baseline\ncandidate' ]]
[[ $(awk -F '\t' 'NR == 3 { print $2 "\t" $4 }' "$profile_out/screen-incomplete/screening.tsv") == $'incomplete\texecution-failed' ]]
[[ $(wc -l <"$profile_out/screen-incomplete/screen-pairs.tsv") == 1 ]]
[[ ! -e $profile_out/screen-incomplete/baseline-2 && ! -e $profile_out/screen-incomplete/candidate-2 ]]

(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		ERACHECK_PROFILE_MAX_RSS_KIB=1000 \
		ERACHECK_PROFILE_MAX_ALLOCATED_BYTES=1000 \
		ERACHECK_PROFILE_MAX_RETAINED_BYTES=1000 \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/pass" >/dev/null
)
[[ $(awk -F '\t' '$1 == "wall" { print $5 }' "$profile_out/pass/relative.tsv") == pass ]]
[[ $(awk -F '\t' '$1 == "allocated" { print $5 }' "$profile_out/pass/relative.tsv") == pass ]]
[[ $(awk -F '\t' '$1 == "rss" { print $5 }' "$profile_out/pass/relative.tsv") == pass ]]

(
	cd "$repo"
	STUB_BASE_DIAGNOSTICS=0 STUB_CANDIDATE_DIAGNOSTICS=2 ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/diagnostics" >/dev/null
)
[[ $(awk -F '\t' '$1 == "baseline" { print $12 }' "$profile_out/diagnostics/comparison.tsv") == 0 ]]
[[ $(awk -F '\t' '$1 == "candidate" { print $12 }' "$profile_out/diagnostics/comparison.tsv") == 2 ]]

printf 'world=closed\n' >"$repo/file-project/.eracheckrc"
status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		"$script_dir/profile-compare.sh" "$base" file-project/main.erb "$tmp/changed-file-config" >/dev/null 2>&1
) || status=$?
[[ $status == 2 && ! -e $tmp/changed-file-config ]]
printf 'engine=emuera-em\nworld=open\n' >"$repo/file-project/.eracheckrc"
printf 'CFLAG,1000\n' >"$repo/file-project/CSV/VariableSize.csv"
status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		"$script_dir/profile-compare.sh" "$base" file-project/main.erb "$tmp/changed-file-csv" >/dev/null 2>&1
) || status=$?
[[ $status == 2 && ! -e $tmp/changed-file-csv ]]
printf 'CFLAG,2000\n' >"$repo/file-project/CSV/VariableSize.csv"
printf '1,changed\n' >"$repo/file-project/USER_G.erd"
status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		"$script_dir/profile-compare.sh" "$base" file-project/main.erb "$tmp/changed-file-erd" >/dev/null 2>&1
) || status=$?
[[ $status == 2 && ! -e $tmp/changed-file-erd ]]
printf '0,example\n' >"$repo/file-project/USER_G.erd"

chmod 000 "$repo/game-input/assets"
chmod 000 "$repo/game-input/ERB/unrelated.bin"
status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		"$script_dir/profile-compare.sh" "$base" game-input "$tmp/game-assets-profile" >/dev/null 2>&1
) || status=$?
chmod 700 "$repo/game-input/assets"
chmod 600 "$repo/game-input/ERB/unrelated.bin"
[[ $status == 0 && -f $tmp/game-assets-profile/comparison.tsv ]]

mkdir -p "$profile_out/stale/baseline-4" "$profile_out/stale/baseline-5" \
	"$profile_out/stale/candidate-4" "$profile_out/stale/candidate-5"
for side in baseline candidate; do
	for index in 4 5; do
		printf 'sample\twall_ns\tpeak_rss_kib\tallocated_bytes\tallocations\tretained_bytes\nmedian\t99\t99\t99\t1\t99\n' \
			>"$profile_out/stale/$side-$index/samples.tsv"
	done
done
status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		ERACHECK_PROFILE_MAX_RATIO=1.02 STUB_BASE_WALLS=100,100,120 STUB_CANDIDATE_WALLS=100,100,120 \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/stale" >/dev/null
) || status=$?
[[ $status == 2 ]]
[[ ! -e $profile_out/stale/relative.tsv ]]

(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/legacy-median" \
		ERACHECK_PROFILE_MAX_RSS_KIB=1000 \
		ERACHECK_PROFILE_MAX_ALLOCATED_BYTES=1000 \
		ERACHECK_PROFILE_MAX_RETAINED_BYTES=1000 \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/legacy" >/dev/null
)
[[ $(awk -F '\t' '$1 == "wall" { print $5 }' "$profile_out/legacy/relative.tsv") == pass ]]

(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		ERACHECK_PROFILE_MAX_RSS_KIB=1000 \
		ERACHECK_PROFILE_MAX_ALLOCATED_BYTES=1000 \
		ERACHECK_PROFILE_MAX_RETAINED_BYTES=1000 \
		"$script_dir/profile-compare.sh" "$base" untracked "$profile_out/untracked" >/dev/null
)

status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		ERACHECK_PROFILE_MAX_RSS_KIB=1000 \
		ERACHECK_PROFILE_MAX_ALLOCATED_BYTES=1000 \
		ERACHECK_PROFILE_MAX_RETAINED_BYTES=1000 \
		STUB_CANDIDATE_STATUS=inconclusive \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/inconclusive" >/dev/null
) || status=$?
[[ $status == 3 ]]
[[ $(awk -F '\t' '$1 == "wall" { print $5 }' "$profile_out/inconclusive/relative.tsv") == inconclusive ]]

status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" ERACHECK_PROFILE_SCREEN=1 \
		STUB_CANDIDATE_ALLOCATEDS=100,120,80 \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/memory-inconclusive" >/dev/null
) || status=$?
[[ $status == 3 ]]
[[ $(awk -F '\t' '$1 == "allocated" { print NF, $4, $5 }' "$profile_out/memory-inconclusive/relative.tsv") == '5 - inconclusive' ]]
[[ $(awk -F '\t' '$1 == "full-run" { print $2 }' "$profile_out/memory-inconclusive/screening.tsv") == inconclusive ]]

backslash_repo="$tmp/repo\backslash"
cp -a "$repo" "$backslash_repo"
(
	cd "$backslash_repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		"$script_dir/profile-compare.sh" "$base" corpus "$tmp/backslash-output" >/dev/null
)
[[ -f $tmp/backslash-output/relative.tsv ]]

mkdir -p "$tmp/linked-corpus" "$tmp/linked-target"
ln -s "$tmp/linked-target" "$tmp/linked-corpus/ERB"
if (
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		"$script_dir/profile-compare.sh" "$base" "$tmp/linked-corpus" "$tmp/linked-target/output" >"$tmp/linked-compare.log" 2>&1
); then
	printf 'comparison output reachable through corpus symlink was accepted\n' >&2
	exit 1
fi
grep -q 'outside the corpus' "$tmp/linked-compare.log"
[[ ! -e $tmp/linked-target/output ]]

if (
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		ERACHECK_PROFILE_MAX_RSS_KIB=1000 \
		ERACHECK_PROFILE_MAX_ALLOCATED_BYTES=1000 \
		ERACHECK_PROFILE_MAX_RETAINED_BYTES=1000 \
		STUB_CANDIDATE_ALLOCATED=103 \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/fail" >/dev/null
); then
	printf 'relative allocation regression unexpectedly passed\n' >&2
	exit 1
fi

(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		ERACHECK_PROFILE_MAX_RSS_KIB=100 \
		ERACHECK_PROFILE_MAX_ALLOCATED_BYTES=1000 \
		ERACHECK_PROFILE_MAX_RETAINED_BYTES=1000 \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/relative-rss-pass" >/dev/null
)
[[ $(awk -F '\t' '$1 == "rss" { print $5 }' "$profile_out/relative-rss-pass/relative.tsv") == pass ]]
[[ $(awk -F '\t' '$1 == "rss" { print $4 }' "$profile_out/relative-rss-pass/absolute.tsv") == fail ]]

(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		ERACHECK_PROFILE_MAX_ALLOCATED_BYTES=100 ERACHECK_PROFILE_MAX_RETAINED_BYTES=100 \
		STUB_CANDIDATE_ALLOCATED=102 \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/absolute-only" >/dev/null
)
[[ $(awk -F '\t' '$1 == "allocated" { print $5 }' "$profile_out/absolute-only/relative.tsv") == pass ]]
[[ $(awk -F '\t' '$1 == "allocated" { print $4 }' "$profile_out/absolute-only/absolute.tsv") == fail ]]

status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" STUB_CANDIDATE_WALL=invalid \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/invalid" >/dev/null
) || status=$?
[[ $status == 2 ]]

if (
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		ERACHECK_PROFILE_MAX_RSS_KIB=100 \
		ERACHECK_PROFILE_MAX_ALLOCATED_BYTES=1000 \
		ERACHECK_PROFILE_MAX_RETAINED_BYTES=1000 \
		STUB_CANDIDATE_RSS=103 \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/rss-fail" >/dev/null
); then
	printf 'absolute and relative RSS regression unexpectedly passed\n' >&2
	exit 1
fi

(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		"$script_dir/profile-compare.sh" "$base" corpus "$tmp/external-output" >/dev/null
)
[[ -f $tmp/external-output/relative.tsv ]]

status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		"$script_dir/profile-compare.sh" "$base" corpus "$repo/corpus/profiles" >/dev/null
) || status=$?
[[ $status == 2 ]]
[[ ! -e $repo/corpus/profiles ]]

cat >"$tmp/count-inputs" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$1" >>"$PROFILE_INPUTS_CALLS"
exec "$PROFILE_INPUTS_REAL" "$@"
EOF
chmod +x "$tmp/count-inputs"
for corpus_arg in "$repo/corpus" corpus; do
	: >"$tmp/input-calls"
	(
		cd "$repo"
		PROFILE_INPUTS_REAL="$ERACHECK_PROFILE_INPUTS_BIN" PROFILE_INPUTS_CALLS="$tmp/input-calls" \
			ERACHECK_PROFILE_INPUTS_BIN="$tmp/count-inputs" ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
			"$script_dir/profile-compare.sh" "$base" "$corpus_arg" "$profile_out/count-${corpus_arg##*/}-${#corpus_arg}" >/dev/null
	)
	count=$(grep -c '^hash$' "$tmp/input-calls")
	if [[ $corpus_arg == /* ]]; then
		[[ $count == 13 ]]
	else
		[[ $count == 26 ]]
	fi
done

status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" ERACHECK_PROFILE_SCREEN=1 STUB_EDIT_CORPUS=1 \
		"$script_dir/profile-compare.sh" "$base" "$repo/corpus" "$profile_out/shared-changed" >"$tmp/shared-changed.log" 2>&1
) || status=$?
[[ $status == 2 ]]
grep -q 'profile corpus changed during measurement' "$tmp/shared-changed.log"
printf 'fixture\n' >"$repo/corpus/fixture.erb"

cat >"$tmp/signal-median" <<'EOF'
#!/usr/bin/env bash
set -u
sleep 60 &
sleep_pid=$!
trap 'kill -TERM "$sleep_pid" 2>/dev/null; wait "$sleep_pid" 2>/dev/null; exit 143' TERM INT
printf '%s\n' "$$" >"$SIGNAL_PID_FILE"
wait "$sleep_pid"
EOF
chmod +x "$tmp/signal-median"
signal_pid_file=$tmp/signal.pid
status=0
(
	cd "$repo"
	SIGNAL_PID_FILE="$signal_pid_file" ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/signal-median" \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/signal" >/dev/null
) &
profile_pid=$!
for _ in {1..50}; do
	[[ -s $signal_pid_file ]] && break
	sleep 0.1
done
kill -TERM "$(<"$signal_pid_file")"
wait "$profile_pid" || status=$?
[[ $status == 143 ]]

chmod 000 "$repo/corpus/fixture.erb"
status=0
(
	cd "$repo"
	ERACHECK_PROFILE_MEDIAN_SCRIPT="$tmp/median" \
		"$script_dir/profile-compare.sh" "$base" corpus "$profile_out/find-failure" >/dev/null
) || status=$?
chmod 600 "$repo/corpus/fixture.erb"
[[ $status == 2 ]]
