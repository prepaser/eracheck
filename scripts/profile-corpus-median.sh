#!/usr/bin/env bash
set -euo pipefail

corpus=${1:?usage: scripts/profile-corpus-median.sh CORPUS OUT_DIR}
out_dir=${2:?usage: scripts/profile-corpus-median.sh CORPUS OUT_DIR}
runs=${ERACHECK_PROFILE_RUNS:-3}
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/profile-metrics.sh"
source "$script_dir/profile-paths.sh"
case "$runs" in
	'' | *[!0-9]*)
		printf 'ERACHECK_PROFILE_RUNS must be a decimal positive odd integer no greater than 2147483647\n' >&2
		exit 1
		;;
esac
normalized_runs=$runs
while [[ ${#normalized_runs} -gt 1 && ${normalized_runs:0:1} == 0 ]]; do
	normalized_runs=${normalized_runs:1}
done
if [[ ${#normalized_runs} -gt 10 ||
	(${#normalized_runs} == 10 && $normalized_runs > 2147483647) ]]; then
	printf 'ERACHECK_PROFILE_RUNS must be a decimal positive odd integer no greater than 2147483647\n' >&2
	exit 1
fi
runs=$((10#$normalized_runs))
root=${ERACHECK_PROFILE_SOURCE:-$(cd -- "$script_dir/.." && pwd)}
profile_resolve_existing "$root" root || {
	printf 'profile source does not exist: %s\n' "$root" >&2
	exit 1
}
scratch=$(mktemp -d "${TMPDIR:-/tmp}/eracheck-profile-corpus-median.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
profile_prepare_inputs "$scratch"
cd "$root"

for setting in ERACHECK_PROFILE_HEAP ERACHECK_PROFILE_CPU; do
	value=${!setting:-0}
	case "$value" in
	0 | 1) ;;
	*)
		printf '%s must be 0 or 1\n' "$setting" >&2
		exit 2
		;;
	esac
done

((runs >= 1 && runs % 2 == 1)) || {
	printf 'ERACHECK_PROFILE_RUNS must be a positive odd integer\n' >&2
	exit 1
}

[[ $corpus == /* ]] || corpus=$root/$corpus
[[ -e $corpus ]] || {
	printf 'corpus does not exist: %s\n' "$corpus" >&2
	exit 1
}
profile_absolute "$corpus" corpus || {
	printf 'cannot resolve corpus: %s\n' "$corpus" >&2
	exit 1
}
corpus_resolved=
profile_resolve_existing "$corpus" corpus_resolved || exit 1
[[ $out_dir == /* ]] || out_dir=$root/$out_dir
profile_resolve_missing "$out_dir" out_dir || {
	printf 'cannot resolve profile output: %s\n' "$out_dir" >&2
	exit 1
}
status=0
profile_output_outside_corpus "$corpus" "$out_dir" || status=$?
if ((status == 1)); then
	printf 'profile output must be outside the corpus: %s\n' "$out_dir" >&2
	exit 2
elif ((status != 0)); then
	printf 'cannot inspect corpus paths: %s\n' "$corpus" >&2
	exit 2
fi
mkdir -p "$out_dir"
profile_resolve_existing "$out_dir" out_dir || {
	printf 'cannot resolve profile output: %s\n' "$out_dir" >&2
	exit 1
}
existing=$(find "$out_dir" -mindepth 1 -maxdepth 1 -print -quit)
if [[ -n $existing ]]; then
	printf 'corpus median profile requires a fresh output directory; prior entry exists: %s\n' "$existing" >&2
	exit 2
fi
summary=$out_dir/samples.tsv
stability=$out_dir/stability.tsv
profile_package=analyzer
profile_bin=${ERACHECK_PROFILE_BIN:-$scratch/$profile_package.test}
if [[ -z ${ERACHECK_PROFILE_BIN:-} ]]; then
	go test -c -o "$profile_bin" "./internal/$profile_package"
fi
[[ -x $profile_bin ]] || {
	printf 'profile test binary is not executable: %s\n' "$profile_bin" >&2
	exit 1
}
profile_resolve_existing "$profile_bin" profile_bin || {
	printf 'cannot resolve profile test binary: %s\n' "$profile_bin" >&2
	exit 1
}
printf 'sample\twall_ns\tpeak_rss_kib\tallocated_bytes\tallocations\tretained_bytes\tdiagnostics\n' >"$summary"
printf 'metric\tspread_percent\tstatus\nwall_ns\t-\tincomplete\n' >"$stability"
corpus_sha256=
if [[ ${_ERACHECK_CORPUS_CHECKED:-0} != 1 ]]; then
	corpus_sha256=$("$ERACHECK_PROFILE_INPUTS_BIN" hash "$corpus")
fi
check_corpus_inputs() {
	local actual
	[[ ${_ERACHECK_CORPUS_CHECKED:-0} != 1 ]] || return 0
	if ! actual=$("$ERACHECK_PROFILE_INPUTS_BIN" hash "$corpus") || [[ $actual != "$corpus_sha256" ]]; then
		printf 'metric\tspread_percent\tstatus\ncorpus_inputs\t-\tincomplete\n' >"$stability"
		printf 'profile corpus changed during measurement: %s\n' "$corpus" >&2
		return 1
	fi
}

for ((sample = 1; sample <= runs; sample++)); do
	run_dir=$out_dir/run-$sample
	check_corpus_inputs
	ERACHECK_PROFILE_BIN="$profile_bin" ERACHECK_PROFILE_HEAP=0 ERACHECK_PROFILE_CPU=0 \
		"$script_dir/profile-corpus.sh" "$corpus" "$run_dir" >/dev/null
	check_corpus_inputs
	bench=$(find "$run_dir" -name '*.bench.txt' -print -quit)
	read -r wall allocated allocations retained diagnostics < <(parse_benchmark "$bench") || {
		printf 'incomplete corpus measurement (BenchmarkCorpus is missing or invalid): %s\n' "$bench" >&2
		exit 1
	}
	rss=$(awk -F: '/Maximum resident set size/ { gsub(/[[:space:]]/, "", $2); print $2 }' "$bench")
	if [[ ! $rss =~ ^[0-9]+$ ]] || ((rss == 0)) || ! require_benchmark "$bench"; then
		printf 'incomplete corpus measurement (BenchmarkCorpus is missing or invalid): %s\n' "$bench" >&2
		exit 1
	fi
	printf '%d\t%s\t%s\t%s\t%s\t%s\t%s\n' \
		"$sample" "$wall" "$rss" "$allocated" "$allocations" "$retained" "$diagnostics" >>"$summary"
done

ordered_column() {
	local column=$1
	local row=$2
	awk -F '\t' -v column="$column" '$1 ~ /^[0-9]+$/ { print $column }' "$summary" |
		sort -n | sed -n "${row}p"
}

summary_row() {
	local label=$1
	local row=$2
	local diagnostics
	if awk -F '\t' '$1 ~ /^[0-9]+$/ && $7 == "-" { missing = 1 } END { exit !missing }' "$summary"; then
		diagnostics=-
	else
		diagnostics=$(ordered_column 7 "$row")
	fi
	printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$label" \
		"$(ordered_column 2 "$row")" "$(ordered_column 3 "$row")" \
		"$(ordered_column 4 "$row")" "$(ordered_column 5 "$row")" \
		"$(ordered_column 6 "$row")" "$diagnostics" >>"$summary"
}

spread_row() {
	local metric=$1 column=$2 min median max spread status
	min=$(ordered_column "$column" 1)
	median=$(ordered_column "$column" "$((runs / 2 + 1))")
	max=$(ordered_column "$column" "$runs")
	read -r spread status < <(
		awk -v min="$min" -v median="$median" -v max="$max" \
			'BEGIN {
				spread = median == 0 ? 100 : (max - min) * 100 / median
				printf "%.2f %s\n", spread, (spread > 10 ? "inconclusive" : "stable")
			}'
	)
	printf '%s\t%s\t%s\n' "$metric" "$spread" "$status" >>"$stability"
}

if ((runs == 1)); then
	: >"$stability"
	printf 'metric\tspread_percent\tstatus\n' >"$stability"
	for metric in wall_ns peak_rss_kib allocated_bytes allocations retained_bytes; do
		printf '%s\t0\tsingle-sample\n' "$metric" >>"$stability"
	done
else
	summary_row min 1
	summary_row max "$runs"
	median_row=$((runs / 2 + 1))
	summary_row median "$median_row"
	printf 'metric\tspread_percent\tstatus\n' >"$stability"
	spread_row wall_ns 2
	spread_row peak_rss_kib 3
	spread_row allocated_bytes 4
	spread_row allocations 5
	spread_row retained_bytes 6
fi

if [[ ${ERACHECK_PROFILE_HEAP:-0} == 1 ]]; then
	check_corpus_inputs
	ERACHECK_PROFILE_BIN="$profile_bin" ERACHECK_PROFILE_HEAP=1 ERACHECK_PROFILE_CPU=0 \
		"$script_dir/profile-corpus.sh" "$corpus" "$out_dir/heap-profile" >/dev/null
	check_corpus_inputs
fi
if [[ ${ERACHECK_PROFILE_CPU:-0} == 1 ]]; then
	check_corpus_inputs
	ERACHECK_PROFILE_BIN="$profile_bin" ERACHECK_PROFILE_HEAP=0 ERACHECK_PROFILE_CPU=1 \
		"$script_dir/profile-corpus.sh" "$corpus" "$out_dir/cpu-profile" >/dev/null
	check_corpus_inputs
fi

printf '%s\n%s\n' "$summary" "$stability"
