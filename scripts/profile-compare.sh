#!/usr/bin/env bash
set -Eeuo pipefail
trap 'exit 2' ERR

usage() {
	printf 'usage: scripts/profile-compare.sh BASE_REF CORPUS OUT_DIR\n' >&2
	exit 2
}

[[ $# == 3 ]] || usage
if [[ -n ${ERACHECK_BENCH_ANALYSIS_LEVEL:-} ]]; then
	printf 'analysis-depth measurements use profile-corpus.sh or profile-corpus-median.sh, not the legacy full-only comparison\n' >&2
	exit 2
fi

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/profile-paths.sh"
base_ref=$1
corpus=$2
out_dir=$3
root=$(git rev-parse --show-toplevel)
median_script=${ERACHECK_PROFILE_MEDIAN_SCRIPT:-}
max_ratio=${ERACHECK_PROFILE_MAX_RATIO:-1.02}
max_rss=${ERACHECK_PROFILE_MAX_RSS_KIB-}
max_allocated=${ERACHECK_PROFILE_MAX_ALLOCATED_BYTES-}
max_retained=${ERACHECK_PROFILE_MAX_RETAINED_BYTES-}
max_wall=${ERACHECK_PROFILE_MAX_WALL_NS-}
screen_mode=${ERACHECK_PROFILE_SCREEN:-0}
screen_wall_ratio=1.10

if [[ ! $max_ratio =~ ^[0-9]+([.][0-9]+)?$ ]] ||
	! awk -v ratio="$max_ratio" 'BEGIN { exit !(ratio > 0) }'; then
	printf 'ERACHECK_PROFILE_MAX_RATIO must be a positive number\n' >&2
	exit 2
fi
for limit in "$max_rss" "$max_allocated" "$max_retained" "$max_wall"; do
	[[ -z $limit || $limit =~ ^[1-9][0-9]*$ ]] || { printf 'profile limits must be positive integers or unset\n' >&2; exit 2; }
done
[[ $screen_mode == 0 || $screen_mode == 1 ]] || { printf 'ERACHECK_PROFILE_SCREEN must be 0 or 1\n' >&2; exit 2; }

if [[ -n $median_script ]]; then
	profile_resolve_missing "$median_script" median_script || {
		printf 'cannot resolve profile runner: %s\n' "$median_script" >&2
		exit 2
	}
fi

[[ $out_dir == /* ]] || out_dir=$root/$out_dir
profile_resolve_missing "$out_dir" out_dir || {
	printf 'cannot resolve profile output: %s\n' "$out_dir" >&2
	exit 2
}
work=$(mktemp -d "${TMPDIR:-/tmp}/eracheck-profile-compare.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
profile_prepare_inputs "$work"
base_dir=$work/baseline
mkdir -p "$base_dir"
git -C "$root" archive "$base_ref" | tar -x -C "$base_dir"

profile_source() {
	local source=$1
	local corpus_path=$2
	local destination=$3
	local profile_bin=$4
	local runner=$median_script
	if [[ -z $runner ]]; then
		runner=$root/scripts/profile-corpus-median.sh
	fi
	(
		cd "$source"
		_ERACHECK_CORPUS_CHECKED=1 ERACHECK_PROFILE_SOURCE="$source" ERACHECK_PROFILE_RUNS=1 ERACHECK_PROFILE_BIN="$profile_bin" \
			"$runner" "$corpus_path" "$destination" >/dev/null
	)
}

profile_sample_line() {
	awk -F '\t' '
		$1 == "median" { median = $0; medians++ }
		$1 ~ /^[0-9]+$/ { sample = $0; samples++ }
		END {
			selected = medians == 1 ? median : (medians == 0 && samples == 1 ? sample : "")
			if (selected == "") exit 1
			print selected
		}
	' "$1"
}

profile_metric() {
	local file=$1
	local column=$2
	profile_sample_line "$file" | cut -f"$column"
}

declare -A sample_values=()
screen_pairs=$out_dir/screen-pairs.tsv
screen_status=$out_dir/screening.tsv

if [[ $corpus = /* ]]; then
	base_corpus=$corpus
	candidate_corpus=$corpus
else
	base_corpus=$base_dir/$corpus
	candidate_corpus=$root/$corpus
fi
if [[ $corpus != /* && ! -e $base_corpus && -e $candidate_corpus ]]; then
	base_corpus=$candidate_corpus
fi
[[ -e $base_corpus ]] || {
	printf 'baseline corpus does not exist: %s\n' "$base_corpus" >&2
	exit 2
}
[[ -e $candidate_corpus ]] || {
	printf 'candidate corpus does not exist: %s\n' "$candidate_corpus" >&2
	exit 2
}
profile_absolute "$base_corpus" base_corpus || exit 2
profile_absolute "$candidate_corpus" candidate_corpus || exit 2

base_corpus_sha256=$("$ERACHECK_PROFILE_INPUTS_BIN" hash "$base_corpus")
if [[ $base_corpus == "$candidate_corpus" ]]; then
	candidate_corpus_sha256=$base_corpus_sha256
else
	candidate_corpus_sha256=$("$ERACHECK_PROFILE_INPUTS_BIN" hash "$candidate_corpus")
fi
if [[ $base_corpus_sha256 != "$candidate_corpus_sha256" ]]; then
	printf 'baseline and candidate corpus inputs differ (sha256 %s vs %s)\n' \
		"$base_corpus_sha256" "$candidate_corpus_sha256" >&2
	exit 2
fi

for input in "$base_corpus" "$candidate_corpus"; do
	status=0
	profile_output_outside_corpus "$input" "$out_dir" || status=$?
	if ((status == 1)); then
		printf 'profile output must be outside the corpus: %s\n' "$out_dir" >&2
		exit 2
	elif ((status != 0)); then
		printf 'cannot inspect corpus paths: %s\n' "$input" >&2
		exit 2
	fi
done
if [[ -e $out_dir && ! -d $out_dir ]]; then
	printf 'profile output is not a directory: %s\n' "$out_dir" >&2
	exit 2
fi
mkdir -p "$out_dir"
existing=$(find "$out_dir" -mindepth 1 -maxdepth 1 -print -quit)
if [[ -n $existing ]]; then
	printf 'profile comparison requires a fresh output directory; prior entry exists: %s\n' "$existing" >&2
	exit 2
fi
if [[ $screen_mode == 1 ]]; then
	printf 'pair\tbaseline_wall_ns\tcandidate_wall_ns\trss_ratio\tallocated_ratio\tretained_ratio\twall_ratio\tdecision\tbaseline_diagnostics\tcandidate_diagnostics\n' >"$screen_pairs"
	printf 'event\tstatus\tpairs_completed\treason\nstart\trunning\t0\tfirst pair pending\n' >"$screen_status"
fi

declare -A source_for=( [baseline]=$base_dir [candidate]=$root )
declare -A corpus_for=( [baseline]=$base_corpus [candidate]=$candidate_corpus )
declare -A binary_for=( [baseline]='' [candidate]='' )
if [[ -z $median_script ]]; then
	binary_for[baseline]=$work/baseline-analyzer.test
	binary_for[candidate]=$work/candidate-analyzer.test
	if ! (
		cd "$base_dir"
		go test -c -o "${binary_for[baseline]}" ./internal/analyzer
	); then
		if [[ $screen_mode == 1 ]]; then printf 'baseline-build\tincomplete\t0\tbuild failed\n' >>"$screen_status"; fi
		exit 2
	fi
	if ! (
		cd "$root"
		go test -c -o "${binary_for[candidate]}" ./internal/analyzer
	); then
		if [[ $screen_mode == 1 ]]; then printf 'candidate-build\tincomplete\t0\tbuild failed\n' >>"$screen_status"; fi
		exit 2
	fi
fi
sequence=(baseline candidate candidate baseline baseline candidate)
declare -A count=( [baseline]=0 [candidate]=0 )
completed_pairs=0

run_sample() {
	local side=$1 index=$2 run_dir=$3 row wall rss allocated allocations retained diagnostics columns column value
	if profile_source "${source_for[$side]}" "${corpus_for[$side]}" "$run_dir" "${binary_for[$side]}"; then
		:
	else
		local status=$?
		if ((status >= 128)); then
			return "$status"
		fi
		return 1
	fi
	row=$(profile_sample_line "$run_dir/samples.tsv") || return 2
	IFS=$'\t' read -r _ wall rss allocated allocations retained diagnostics <<<"$row"
	columns=$(awk -F '\t' -v row="$row" 'BEGIN { print split(row, fields, FS) }')
	diagnostics=${diagnostics:--}
	if [[ ( $columns != 6 && $columns != 7 ) ||
		! $wall =~ ^[0-9]+$ || ! $rss =~ ^[0-9]+$ || ! $allocated =~ ^[0-9]+$ ||
		! $allocations =~ ^[0-9]+$ || ! $retained =~ ^[0-9]+$ ||
		( $diagnostics != - && ! $diagnostics =~ ^[0-9]+([.][0-9]+)?$ ) ]] || ((wall == 0 || rss == 0)); then
		return 2
	fi
	sample_values["$side:$index:diagnostics"]=$diagnostics
	for column in 2 3 4 5 6; do
		case $column in
		2) value=$wall ;;
		3) value=$rss ;;
		4) value=$allocated ;;
		5) value=$allocations ;;
		6) value=$retained ;;
		esac
		sample_values["$side:$index:$column"]=$value
	done
}

screen_ratio() {
	local pair=$1 column=$2 base candidate
	base=${sample_values["baseline:$pair:$column"]}
	candidate=${sample_values["candidate:$pair:$column"]}
	awk -v base="$base" -v candidate="$candidate" 'BEGIN { if (base <= 0) exit 1; printf "%.9f\n", candidate / base }'
}

record_screen_pair() {
	local pair=$1 decision=$2 rss allocated retained wall
	rss=$(screen_ratio "$pair" 3) || return 1
	allocated=$(screen_ratio "$pair" 4) || return 1
	retained=$(screen_ratio "$pair" 6) || return 1
	wall=$(screen_ratio "$pair" 2) || return 1
	printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$pair" \
		"${sample_values["baseline:$pair:2"]}" "${sample_values["candidate:$pair:2"]}" \
		"$rss" "$allocated" "$retained" "$wall" "$decision" \
		"${sample_values["baseline:$pair:diagnostics"]}" "${sample_values["candidate:$pair:diagnostics"]}" >>"$screen_pairs"
}

screen_regression() {
	local ratio name column
	for column in 3 4 6; do
		ratio=$(screen_ratio 1 "$column") || return 2
		if awk -v ratio="$ratio" -v limit="$max_ratio" 'BEGIN { exit !(ratio > limit) }'; then
			case $column in 3) name=rss ;; 4) name=allocated ;; 6) name=retained ;; esac
			printf '%s\n' "$name:$ratio:$max_ratio"
			return 0
		fi
	done
	ratio=$(screen_ratio 1 2) || return 2
	if awk -v ratio="$ratio" -v limit="$screen_wall_ratio" 'BEGIN { exit !(ratio > limit) }'; then
		printf '%s\n' "wall:$ratio:$screen_wall_ratio"
		return 0
	fi
	return 1
}

check_corpus_inputs() {
	local side actual expected
	for side in baseline candidate; do
		if [[ $side == candidate && $base_corpus == "$candidate_corpus" ]]; then
			continue
		fi
		if [[ $side == baseline ]]; then
			expected=$base_corpus_sha256
		else
			expected=$candidate_corpus_sha256
		fi
		actual=$("$ERACHECK_PROFILE_INPUTS_BIN" hash "${corpus_for[$side]}") || return 1
		if [[ $actual != "$expected" ]]; then
			printf 'profile corpus changed during measurement: %s\n' "${corpus_for[$side]}" >&2
			return 1
		fi
	done
}

run_side() {
	local side=$1
	if ! check_corpus_inputs; then
		if [[ $screen_mode == 1 ]]; then
			printf '%s\tincomplete\t%s\tcorpus-changed\n' "$side" "$completed_pairs" >>"$screen_status"
		fi
		exit 2
	fi
	count[$side]=$((count[$side] + 1))
	local index=${count[$side]} run_dir=$out_dir/$side-${count[$side]} status reason
	if run_sample "$side" "$index" "$run_dir"; then
		:
	else
		status=$?
		if ((status >= 128)); then
			if [[ $screen_mode == 1 ]]; then
				printf '%s\tincomplete\t%s\tsignal-%s\n' "$side-$index" "$completed_pairs" "$status" >>"$screen_status"
			fi
			exit "$status"
		fi
		if [[ $screen_mode == 1 ]]; then
			[[ $status == 1 ]] && reason=execution-failed || reason=invalid-sample
			printf '%s\tincomplete\t%s\t%s\n' "$side-$index" "$completed_pairs" "$reason" >>"$screen_status"
		fi
		printf 'profile sample failed: %s\n' "$run_dir" >&2
		exit 2
	fi
	if ! check_corpus_inputs; then
		if [[ $screen_mode == 1 ]]; then
			printf '%s-%s\tincomplete\t%s\tcorpus-changed\n' "$side" "$index" "$completed_pairs" >>"$screen_status"
		fi
		exit 2
	fi
	if [[ -n ${sample_values["baseline:$index:2"]+x} && -n ${sample_values["candidate:$index:2"]+x} ]]; then
		completed_pairs=$index
	fi
}

if [[ $screen_mode == 1 ]]; then
	run_side baseline
	run_side candidate
	if screen_reason=$(screen_regression); then
		if ! record_screen_pair 1 screened-out; then
			printf 'pair-1\tincomplete\t0\tinvalid metric denominator\n' >>"$screen_status"
			exit 2
		fi
		printf 'pair-1\tscreened-out\t1\t%s\n' "$screen_reason" >>"$screen_status"
		printf 'profile screen stopped after the first pair: %s\n' "$screen_reason" >&2
		exit 4
	else
		screen_result=$?
		if ((screen_result == 2)); then
			printf 'pair-1\tincomplete\t0\tinvalid metric denominator\n' >>"$screen_status"
			printf 'pair-1\t%s\t%s\t-\t-\t-\t-\tincomplete\t%s\t%s\n' \
				"${sample_values["baseline:1:2"]}" "${sample_values["candidate:1:2"]}" \
				"${sample_values["baseline:1:diagnostics"]}" "${sample_values["candidate:1:diagnostics"]}" >>"$screen_pairs"
			exit 2
		fi
		if ! record_screen_pair 1 continue; then
			printf 'pair-1\tincomplete\t0\tinvalid metric denominator\n' >>"$screen_status"
			exit 2
		fi
		completed_pairs=1
		printf 'pair-1\tcontinue\t1\tfirst-pair screen passed\n' >>"$screen_status"
		sequence=(candidate baseline baseline candidate)
	fi
else
	sequence=(baseline candidate candidate baseline baseline candidate)
fi

for side in "${sequence[@]}"; do run_side "$side"; done

if [[ $screen_mode == 1 ]]; then
	for pair in 2 3; do
		if ! record_screen_pair "$pair" completed; then
			printf 'full\tincomplete\t%s\tinvalid metric denominator in pair %s\n' "$completed_pairs" "$pair" >>"$screen_status"
			exit 2
		fi
	done
fi

median_of_column() {
	local side=$1
	local column=$2
	{
		for index in 1 2 3; do
		profile_metric "$out_dir/$side-$index/samples.tsv" "$column"
		done
	} | sort -n | sed -n '2p'
}

status_for() {
	local side=$1 column=${2:-2}
	local min_value median_value max_value
	read -r min_value median_value max_value < <(
		for index in 1 2 3; do
		profile_metric "$out_dir/$side-$index/samples.tsv" "$column"
		done | sort -n | xargs
	)
	awk -v low="$min_value" -v median="$median_value" -v high="$max_value" '
		BEGIN { print (median > 0 && (high - low) / median <= 0.10 ? "stable" : "inconclusive") }
	'
}

paired_ratio() {
	local column=$1
	local index base candidate
	for index in 1 2 3; do
		base=$(profile_metric "$out_dir/baseline-$index/samples.tsv" "$column")
		candidate=$(profile_metric "$out_dir/candidate-$index/samples.tsv" "$column")
		awk -v base="$base" -v candidate="$candidate" 'BEGIN { if (base <= 0) exit 1; printf "%.9f\n", candidate / base }' || return 2
	done | sort -n | sed -n '2p'
}

summary=$out_dir/comparison.tsv
printf 'side\twall_ns\tpeak_rss_kib\tallocated_bytes\tallocations\tretained_bytes\twall_status\trss_status\tallocated_status\tallocations_status\tretained_status\tdiagnostics\n' >"$summary"
for side in baseline candidate; do
	wall=$(median_of_column "$side" 2)
	rss=$(median_of_column "$side" 3)
	allocated=$(median_of_column "$side" 4)
	allocations=$(median_of_column "$side" 5)
	retained=$(median_of_column "$side" 6)
	wall_status=$(status_for "$side" 2)
	rss_status=$(status_for "$side" 3)
	allocated_status=$(status_for "$side" 4)
	allocations_status=$(status_for "$side" 5)
	retained_status=$(status_for "$side" 6)
	diagnostics=-
	if [[ ${sample_values["$side:1:diagnostics"]} != - && ${sample_values["$side:2:diagnostics"]} != - && ${sample_values["$side:3:diagnostics"]} != - ]]; then
		diagnostics=$(printf '%s\n' "${sample_values["$side:1:diagnostics"]}" "${sample_values["$side:2:diagnostics"]}" "${sample_values["$side:3:diagnostics"]}" | sort -n | sed -n '2p')
	fi
	printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
		"$side" "$wall" "$rss" "$allocated" "$allocations" "$retained" \
		"$wall_status" "$rss_status" "$allocated_status" "$allocations_status" "$retained_status" "$diagnostics" >>"$summary"
done

metric() {
	local side=$1
	local column=$2
	awk -F '\t' -v side="$side" '$1 == side { print $'"$column"' }' "$summary"
}

base_wall=$(metric baseline 2)
candidate_wall=$(metric candidate 2)
base_rss=$(metric baseline 3)
candidate_rss=$(metric candidate 3)
base_allocated=$(metric baseline 4)
candidate_allocated=$(metric candidate 4)
base_retained=$(metric baseline 6)
candidate_retained=$(metric candidate 6)
base_status=$(metric baseline 7)
candidate_status=$(metric candidate 7)
base_rss_status=$(metric baseline 8)
candidate_rss_status=$(metric candidate 8)
base_allocated_status=$(metric baseline 9)
candidate_allocated_status=$(metric candidate 9)
base_retained_status=$(metric baseline 11)
candidate_retained_status=$(metric candidate 11)

relative=$out_dir/relative.tsv
printf 'metric\tbaseline\tcandidate\tratio\tstatus\n' >"$relative"
invalid_ratio=0
inconclusive=0
ratio_status() {
	local ratio=$1
	local status=pass
	awk -v ratio="$ratio" -v max="$max_ratio" 'BEGIN { exit !(ratio > max) }' && status=fail
	printf '%.6f' "$ratio"
	printf '\t%s\n' "$status"
}
for entry in \
	"rss:$base_rss:$candidate_rss:3:$base_rss_status:$candidate_rss_status" \
	"allocated:$base_allocated:$candidate_allocated:4:$base_allocated_status:$candidate_allocated_status" \
	"retained:$base_retained:$candidate_retained:6:$base_retained_status:$candidate_retained_status"; do
	IFS=: read -r name base candidate column base_metric_status candidate_metric_status <<<"$entry"
	printf '%s\t%s\t%s\t' "$name" "$base" "$candidate" >>"$relative"
	if ! awk -v base="$base" 'BEGIN { exit !(base > 0) }'; then
		printf -- '-\tinvalid\n' >>"$relative"
		invalid_ratio=1
	elif [[ $base_metric_status != stable || $candidate_metric_status != stable ]]; then
		printf -- '-\tinconclusive\n' >>"$relative"
		inconclusive=1
	elif ratio=$(paired_ratio "$column"); then
		ratio_status "$ratio" >>"$relative"
	else
		printf -- '-\tinvalid\n' >>"$relative"
		invalid_ratio=1
	fi
done

wall_status=inconclusive
wall_ratio=-
if wall_ratio_value=$(paired_ratio 2); then
	wall_ratio=$wall_ratio_value
	if [[ $base_status == stable && $candidate_status == stable ]]; then
		wall_status=pass
		awk -v ratio="$wall_ratio" -v max="$max_ratio" 'BEGIN { exit !(ratio > max) }' && wall_status=fail
	fi
else
	wall_status=invalid
	invalid_ratio=1
fi
printf 'wall\t%s\t%s\t%s\t%s\n' "$base_wall" "$candidate_wall" "$wall_ratio" "$wall_status" >>"$relative"

failed=0
awk -F '\t' '$5 == "fail" { exit 1 }' "$relative" || failed=1
absolute=$out_dir/absolute.tsv
printf 'metric\tcandidate\tlimit\tstatus\n' >"$absolute"
for entry in "rss:$candidate_rss:$max_rss" "allocated:$candidate_allocated:$max_allocated" "retained:$candidate_retained:$max_retained" "wall:$candidate_wall:$max_wall"; do
	IFS=: read -r name candidate limit <<<"$entry"
	if [[ -z $limit ]]; then
		printf '%s\t%s\t-\tnot-requested\n' "$name" "$candidate" >>"$absolute"
		continue
	fi
	status=pass
	awk -v candidate="$candidate" -v limit="$limit" 'BEGIN { exit !(candidate > limit) }' && status=fail
	if [[ $name == wall && $candidate_status != stable ]]; then status=inconclusive; fi
	printf '%s\t%s\t%s\t%s\n' "$name" "$candidate" "$limit" "$status" >>"$absolute"
done

cat "$summary"
cat "$relative"
cat "$absolute"
if [[ $screen_mode == 1 ]]; then
	if ((invalid_ratio)); then
		printf 'full-run\tincomplete\t3\tinvalid metric denominator\n' >>"$screen_status"
	elif ((failed)); then
		printf 'full-run\tfailed\t3\trelative gate failed\n' >>"$screen_status"
	elif [[ $wall_status == inconclusive || $inconclusive == 1 ]]; then
		printf 'full-run\tinconclusive\t3\tmeasurement spread gate inconclusive\n' >>"$screen_status"
	else
		printf 'full-run\tcomplete\t3\tfull comparison completed; see result tables\n' >>"$screen_status"
	fi
fi
if ((invalid_ratio)); then
	printf 'profile comparison has a zero baseline metric; ratios are undefined\n' >&2
	exit 2
fi
if ((failed)); then
	printf 'profile comparison exceeds a relative regression gate\n' >&2
	exit 1
fi
if [[ $wall_status == inconclusive || $inconclusive == 1 ]]; then
	printf 'profile comparison is inconclusive; measurements retained at %s\n' "$out_dir" >&2
	exit 3
fi
