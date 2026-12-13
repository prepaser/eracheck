#!/usr/bin/env bash
set -euo pipefail

corpus=${1:?usage: scripts/profile-analysis-levels.sh CORPUS OUT_DIR}
out_dir=${2:?usage: scripts/profile-analysis-levels.sh CORPUS OUT_DIR}
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/profile-paths.sh"
root=${ERACHECK_PROFILE_SOURCE:-$(cd -- "$script_dir/.." && pwd)}
profile_resolve_existing "$root" root || {
	printf 'profile source does not exist: %s\n' "$root" >&2
	exit 1
}
scratch=$(mktemp -d "${TMPDIR:-/tmp}/eracheck-profile-analysis-levels.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
profile_prepare_inputs "$scratch"
cd "$root"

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
existing=$(find "$out_dir" -mindepth 1 -maxdepth 1 -print -quit)
if [[ -n $existing ]]; then
	printf 'analysis-level profile requires a fresh output directory; prior entry exists: %s\n' "$existing" >&2
	exit 2
fi

memory_max=${ERACHECK_MEMORY_MAX:-4G}
mem_limit=${GOMEMLIMIT:-2500MiB}
max_procs=${GOMAXPROCS:-2}
profile_env=()
for setting in TMPDIR GOTMPDIR GOCACHE GOMODCACHE GOPATH STATICCHECK_CACHE; do
	if [[ -v $setting ]]; then
		profile_env+=("$setting=${!setting}")
	fi
done
profile_bin=${ERACHECK_PROFILE_BIN:-$scratch/analyzer.test}
if [[ -z ${ERACHECK_PROFILE_BIN:-} ]]; then
	go test -c -o "$profile_bin" ./internal/analyzer
fi
[[ -x $profile_bin ]] || {
	printf 'profile test binary is not executable: %s\n' "$profile_bin" >&2
	exit 1
}
profile_resolve_existing "$profile_bin" profile_bin || {
	printf 'cannot resolve profile test binary: %s\n' "$profile_bin" >&2
	exit 1
}

checkout_revision=$(git rev-parse --short HEAD)
binary_sha256=$(sha256sum <"$profile_bin" | awk '{ print $1 }')
checkout_worktree=clean
worktree_status=$(git status --porcelain --untracked-files=all -- .)
[[ -z $worktree_status ]] || checkout_worktree=dirty
host_go_version=$(go version)
binary_build_info=$(go version -m "$profile_bin" 2>/dev/null || true)
binary_go_version=$(awk '$NF ~ /^go[0-9]/ { print $NF; exit }' <<<"$binary_build_info")
binary_revision=$(awk '$1 == "build" && $2 ~ /^vcs.revision=/ { sub(/^vcs.revision=/, "", $2); print $2 }' <<<"$binary_build_info")
binary_go_version=${binary_go_version:-unknown}
binary_revision=${binary_revision:-unknown}
metadata=$out_dir/metadata.tsv
samples=$out_dir/samples.tsv
summary=$out_dir/summary.tsv
pairs=$out_dir/pairs.tsv
timings=$out_dir/timings.tsv
counters=$out_dir/counters.tsv

tsv_escape() {
	local value=$1
	value=${value//'%'/'%25'}
	value=${value//$'\t'/'%09'}
	value=${value//$'\n'/'%0A'}
	value=${value//$'\r'/'%0D'}
	printf '%s' "$value"
}

corpus_tsv=$(tsv_escape "$corpus")
host_go_version_tsv=$(tsv_escape "$host_go_version")
corpus_sha256=$("$ERACHECK_PROFILE_INPUTS_BIN" hash "$corpus")
printf 'key\tvalue\ncheckout_revision\t%s\nbinary_sha256\t%s\ncheckout_worktree\t%s\nhost_go_version\t%s\nbinary_revision\t%s\nbinary_go_version\t%s\ncorpus\t%s\ncorpus_sha256\t%s\nmemory_max\t%s\nmemory_swap_max\t0\ngomemlimit\t%s\ngomaxprocs\t%s\nmeasurement\tinitial-five-plus-targeted-retries\n' \
	"$checkout_revision" "$binary_sha256" "$checkout_worktree" "$host_go_version_tsv" "$binary_revision" "$binary_go_version" "$corpus_tsv" "$corpus_sha256" \
	"$memory_max" "$mem_limit" "$max_procs" >"$metadata"
printf 'execution_order\tlevel_order\tlevel\tsample\twall_ns\tpeak_rss_kib\tallocated_bytes\tallocations\tretained_bytes\tdiagnostics\n' >"$samples"
printf 'status\treason\nincomplete\tmeasurement pending\n' >"$out_dir/status.tsv"
if [[ ${ERACHECK_STAGE_TIMINGS:-0} == 1 ]]; then
	printf 'execution_order\tlevel_order\tlevel\tsample\tphase\tduration_ns\n' >"$timings"
	printf 'execution_order\tlevel_order\tlevel\tsample\tmetric\tvalue\n' >"$counters"
fi

levels=(minimal light medium heavy full)
execution_order=0

declare -A first_wall
declare -A sample_count

parse_benchmark() {
	local bench=$1
	awk '
		/^BenchmarkCorpus(-[0-9]+)?[[:space:]]/ {
			matches++
			for (i = 1; i <= NF; i++) {
				if ($i == "ns/op") wall = $(i - 1)
				if ($i == "B/op") allocated = $(i - 1)
				if ($i == "allocs/op") allocations = $(i - 1)
				if ($i == "retained-bytes/op" || $i == "post-gc-heap-bytes") { retained = $(i - 1); retainedFields++ }
				if ($i == "diagnostics/op") diagnostics = $(i - 1)
			}
		}
		END {
			if (matches != 1 || retainedFields != 1) exit 1
			sub(/\.0+$/, "", diagnostics)
			print wall, allocated, allocations, retained, diagnostics
		}
	' "$bench"
}

run_level() {
	local level=$1
	local sample=$2
	local level_order=$3
	execution_order=$((execution_order + 1))
	local run_dir
	run_dir=$out_dir/run-$(printf '%02d' "$execution_order")-$level-$sample
	mkdir -p "$run_dir"
	check_corpus_inputs
	env "${profile_env[@]}" \
		"ERACHECK_PROFILE_BIN=$profile_bin" \
		ERACHECK_PROFILE_HEAP=0 ERACHECK_PROFILE_CPU=0 \
		"ERACHECK_BENCH_ANALYSIS_LEVEL=$level" \
		"ERACHECK_STAGE_TIMINGS=${ERACHECK_STAGE_TIMINGS:-0}" \
		"ERACHECK_MEMORY_MAX=$memory_max" "GOMEMLIMIT=$mem_limit" "GOMAXPROCS=$max_procs" \
		"$script_dir/profile-corpus.sh" "$corpus" "$run_dir" >/dev/null
	check_corpus_inputs
	local bench
	bench=$(find "$run_dir" -name '*.bench.txt' -print -quit)
	[[ -n $bench && -f $bench ]] || {
		printf 'benchmark output is missing for %s sample %s\n' "$level" "$sample" >&2
		exit 1
	}
	local wall allocated allocations retained diagnostics rss
	read -r wall allocated allocations retained diagnostics < <(parse_benchmark "$bench")
	rss=$(awk -F: '/Maximum resident set size/ { gsub(/[[:space:]]/, "", $2); print $2 }' "$bench")
	for value in "$wall" "$rss" "$allocated" "$allocations" "$retained"; do
		[[ $value =~ ^[0-9]+$ ]] || {
			printf 'invalid benchmark metric for %s sample %s: %s\n' "$level" "$sample" "$value" >&2
			exit 1
		}
	done
	if [[ ${ERACHECK_STAGE_TIMINGS:-0} == 1 ]]; then
		awk -v order="$execution_order" -v level_order="$level_order" -v level="$level" -v sample="$sample" '
			/^BenchmarkCorpus(-[0-9]+)?[[:space:]]/ {
				for (i = 1; i <= NF; i++) {
					if ($i ~ /-ns\/op$/ && $(i - 1) ~ /^[0-9]+$/) {
						phase = $i
						sub(/-ns\/op$/, "", phase)
						print order "\t" level_order "\t" level "\t" sample "\t" phase "\t" $(i - 1)
						found++
					}
				}
			}
			END { exit found > 0 ? 0 : 1 }
		' "$bench" >>"$timings" || {
			printf 'stage timing metrics are missing for %s sample %s\n' "$level" "$sample" >&2
			exit 1
		}
	fi
	if [[ ${ERACHECK_STAGE_TIMINGS:-0} == 1 ]]; then
		awk -v order="$execution_order" -v level_order="$level_order" -v level="$level" -v sample="$sample" '
			/^BenchmarkCorpus(-[0-9]+)?[[:space:]]/ {
				for (i = 1; i <= NF; i++) {
					if ($i ~ /\/op$/ && $i !~ /-ns\/op$/ && $i !~ /^(ns|B|allocs|diagnostics|retained-bytes)\/op$/ && $(i - 1) ~ /^[0-9]+([.][0-9]+)?$/) {
						print order "\t" level_order "\t" level "\t" sample "\t" $i "\t" $(i - 1)
						found++
					}
				}
			}
			END { exit found > 0 ? 0 : 1 }
		' "$bench" >>"$counters" || {
			printf 'analysis counter metrics are missing for %s sample %s\n' "$level" "$sample" >&2
			exit 1
		}
	fi
	((wall > 0 && rss > 0)) || {
		printf 'benchmark metrics must be positive for %s sample %s\n' "$level" "$sample" >&2
		exit 1
	}
	[[ $diagnostics =~ ^[0-9]+([.][0-9]+)?$ ]] || {
		printf 'invalid diagnostic metric for %s sample %s: %s\n' "$level" "$sample" "$diagnostics" >&2
		exit 1
	}
	diagnostics=$(awk -v value="$diagnostics" 'BEGIN { if (value != int(value)) exit 1; print int(value) }') || {
		printf 'diagnostic metric is not an integer for %s sample %s: %s\n' "$level" "$sample" "$diagnostics" >&2
		exit 1
	}
	printf '%d\t%d\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\n' \
		"$execution_order" "$level_order" "$level" "$sample" \
		"$wall" "$rss" "$allocated" "$allocations" "$retained" "$diagnostics" >>"$samples"
	first_wall[$level]=${first_wall[$level]:-$wall}
	sample_count[$level]=$(( ${sample_count[$level]:-0} + 1 ))
}

check_corpus_inputs() {
	local actual
	if ! actual=$("$ERACHECK_PROFILE_INPUTS_BIN" hash "$corpus") || [[ $actual != "$corpus_sha256" ]]; then
		printf 'status\treason\nincomplete\tcorpus changed\n' >"$out_dir/status.tsv"
		printf 'profile corpus changed during measurement: %s\n' "$corpus" >&2
		return 1
	fi
}

for index in "${!levels[@]}"; do
	run_level "${levels[$index]}" 1 "$((index + 1))"
done

declare -a retry_pairs=()
for ((index = 0; index + 1 < ${#levels[@]}; index++)); do
	lower=${levels[$index]}
	upper=${levels[$((index + 1))]}
	lower_wall=${first_wall[$lower]}
	upper_wall=${first_wall[$upper]}
	if awk -v lower="$lower_wall" -v upper="$upper_wall" 'BEGIN { exit !(upper > 0 && lower > upper * 1.10) }'; then
		retry_pairs+=( "$lower:$upper" )
	fi
done

declare -A retry_levels
for pair in "${retry_pairs[@]}"; do
	IFS=: read -r lower upper <<<"$pair"
	retry_levels[$lower]=1
	retry_levels[$upper]=1
done
for index in "${!levels[@]}"; do
	level=${levels[$index]}
	[[ ${retry_levels[$level]:-0} == 1 ]] || continue
	run_level "$level" 2 "$((index + 1))"
	run_level "$level" 3 "$((index + 1))"
done

median_column() {
	local level=$1
	local column=$2
	awk -F '\t' -v level="$level" -v column="$column" \
		'$3 == level { print $column }' "$samples" | sort -n |
		awk '{ values[++n] = $0 } END { if (n > 0) print values[int((n + 1) / 2)]; else exit 1 }'
}

spread_status() {
	local level=$1
	local count=${sample_count[$level]}
	if ((count == 1)); then
		printf 'single-sample'
		return
	fi
	local column min max median
	for column in 5 6 7 8 9; do
		min=$(awk -F '\t' -v level="$level" -v column="$column" '$3 == level { print $column }' "$samples" | sort -n | sed -n '1p')
		max=$(awk -F '\t' -v level="$level" -v column="$column" '$3 == level { print $column }' "$samples" | sort -n | tail -n 1)
		median=$(median_column "$level" "$column")
		if ! awk -v min="$min" -v max="$max" -v median="$median" \
			'BEGIN { exit !(median > 0 && (max - min) * 100 <= median * 10) }'; then
			printf 'inconclusive'
			return
		fi
	done
	printf 'stable'
}

printf 'level_order\tlevel\tsamples\twall_ns\tpeak_rss_kib\tallocated_bytes\tallocations\tretained_bytes\tdiagnostics\tstatus\n' >"$summary"
for index in "${!levels[@]}"; do
	level=${levels[$index]}
	printf '%d\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
		"$((index + 1))" "$level" "${sample_count[$level]}" \
		"$(median_column "$level" 5)" "$(median_column "$level" 6)" \
		"$(median_column "$level" 7)" "$(median_column "$level" 8)" \
		"$(median_column "$level" 9)" "$(median_column "$level" 10)" \
		"$(spread_status "$level")" >>"$summary"
done

printf 'lower_level\thigher_level\tinitial_lower_wall_ns\tinitial_higher_wall_ns\tstatus\n' >"$pairs"
for pair in "${retry_pairs[@]}"; do
	IFS=: read -r lower upper <<<"$pair"
	lower_status=$(spread_status "$lower")
	upper_status=$(spread_status "$upper")
	status=stable
	[[ $lower_status == stable && $upper_status == stable ]] || status=inconclusive
	printf '%s\t%s\t%s\t%s\t%s\n' "$lower" "$upper" "${first_wall[$lower]}" "${first_wall[$upper]}" "$status" >>"$pairs"
done

printf '%s\n%s\n%s\n%s\n' "$metadata" "$samples" "$summary" "$pairs"
printf 'status\treason\ncomplete\tmeasurement finished\n' >"$out_dir/status.tsv"
if [[ ${ERACHECK_STAGE_TIMINGS:-0} == 1 ]]; then
	printf '%s\n' "$timings"
	printf '%s\n' "$counters"
fi
