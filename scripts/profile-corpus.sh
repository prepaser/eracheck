#!/usr/bin/env bash
set -euo pipefail

corpus=${1:?usage: scripts/profile-corpus.sh CORPUS OUT_DIR}
out_dir=${2:?usage: scripts/profile-corpus.sh CORPUS OUT_DIR}
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/profile-metrics.sh"
source "$script_dir/profile-paths.sh"
root=${ERACHECK_PROFILE_SOURCE:-$(cd -- "$script_dir/.." && pwd)}
profile_resolve_existing "$root" root || {
	printf 'profile source does not exist: %s\n' "$root" >&2
	exit 1
}
scratch=$(mktemp -d "${TMPDIR:-/tmp}/eracheck-profile-corpus.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
profile_prepare_inputs "$scratch"
mem_limit=${GOMEMLIMIT:-2500MiB}
max_procs=${GOMAXPROCS:-2}
memory_max=${ERACHECK_MEMORY_MAX:-4G}
capture_heap=${ERACHECK_PROFILE_HEAP:-0}
capture_cpu=${ERACHECK_PROFILE_CPU:-0}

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
cd "$root"
systemctl --user show-environment >/dev/null 2>&1 || {
	printf 'a running user systemd manager is required for the corpus memory cap\n' >&2
	exit 1
}

name=${corpus##*/}
safe_name=$(printf '%s' "$name" | tr -cs '[:alnum:]._-' '_')
heap_profile=$out_dir/$safe_name.heap.pb.gz
cpu_profile=$out_dir/$safe_name.cpu.pb.gz
bench=$out_dir/$safe_name.bench.txt
alloc=$out_dir/$safe_name.alloc-space.txt
inuse=$out_dir/$safe_name.inuse-space.txt
cpu=$out_dir/$safe_name.cpu.txt
profile_bin=${ERACHECK_PROFILE_BIN:-}

for artifact in "$heap_profile" "$cpu_profile" "$bench" "$alloc" "$inuse" "$cpu"; do
	if [[ -e $artifact || -L $artifact ]]; then
		printf 'profile output requires fresh corpus artifacts; prior entry exists: %s\n' "$artifact" >&2
		exit 1
	fi
done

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

if [[ -z $profile_bin ]]; then
	profile_package=analyzer
	profile_bin=$scratch/$profile_package.test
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

go_env=(GOMEMLIMIT="$mem_limit" GOMAXPROCS="$max_procs")
for setting in TMPDIR GOTMPDIR GOCACHE GOMODCACHE GOPATH STATICCHECK_CACHE; do
	if [[ -v $setting ]]; then
		go_env+=("$setting=${!setting}")
	fi
done
go_env+=(ERACHECK_BENCH_ANALYSIS_LEVEL="${ERACHECK_BENCH_ANALYSIS_LEVEL:-full}")
if [[ ${ERACHECK_STAGE_TIMINGS:-0} == 1 ]]; then
	go_env+=(ERACHECK_STAGE_TIMINGS=1)
fi
bench_args=(
	-test.run '^$' -test.bench '^BenchmarkCorpus$'
	-test.benchtime=1x -test.count=1 -test.benchmem
)
if ((capture_heap)); then
	bench_args+=(-test.memprofile "$heap_profile")
fi
if ((capture_cpu)); then
	bench_args+=(-test.cpuprofile "$cpu_profile")
fi

systemd-run --user --pipe --quiet --wait --collect -d \
	-p MemoryMax="$memory_max" -p MemorySwapMax=0 \
	env "${go_env[@]}" LC_ALL=C \
	ERACHECK_BENCH_CORPUS="$corpus" \
	/usr/bin/time -v "$profile_bin" "${bench_args[@]}" </dev/null >"$bench" 2>&1

if ! require_benchmark "$bench"; then
	printf 'incomplete corpus measurement (BenchmarkCorpus is missing or invalid): %s\n' "$bench" >&2
	exit 1
fi

if ((capture_heap)); then
	go tool pprof -top -sample_index=alloc_space "$heap_profile" >"$alloc"
	go tool pprof -top -sample_index=inuse_space "$heap_profile" >"$inuse"
fi
if ((capture_cpu)); then
	go tool pprof -top "$cpu_profile" >"$cpu"
fi

printf '%s\n' "$bench"
if ((capture_heap)); then
	printf '%s\n%s\n%s\n' "$heap_profile" "$alloc" "$inuse"
fi
if ((capture_cpu)); then
	printf '%s\n%s\n' "$cpu_profile" "$cpu"
fi
