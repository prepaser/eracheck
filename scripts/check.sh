#!/usr/bin/env bash
set -euo pipefail

usage() {
	cat >&2 <<'EOF'
usage:
  scripts/check.sh quick PACKAGE [PACKAGE...]
  scripts/check.sh lint PATH [PATH...]
  scripts/check.sh source
  scripts/check.sh verify
  scripts/check.sh tooling
  scripts/check.sh full
  scripts/check.sh profile CORPUS BASE_REF OUT_DIR

quick runs only the named Go packages and a whitespace diff check.
lint runs qlty only for the named source paths.
source runs repository-wide source lint and generator checks without tests.
verify runs ordinary tests and source checks without race.
tooling runs shell harnesses for check and profile tools.
full runs race tests and source checks.
profile compares the current tree with BASE_REF for an explicitly supplied corpus.
EOF
	exit 2
}

[[ $# -ge 1 ]] || usage

mode=$1
shift
root=$(git rev-parse --show-toplevel)
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$root"

run_source_checks() {
	local go_files unformatted
	mapfile -d '' -t go_files < <(rg --files --hidden -g '*.go' -g '!.git/**' -0)
	if ((${#go_files[@]})); then
		unformatted=$(gofmt -l -- "${go_files[@]}") || return $?
		if [[ -n $unformatted ]]; then
			printf 'unformatted Go files:\n%s\n' "$unformatted" >&2
			return 1
		fi
	fi
	go vet ./... || return $?
	staticcheck ./... || return $?
	(
		cd internal/analyzer || exit 2
		go run ./contractmanifestgen -check &&
			go run ./rulegen -check
	) || return $?
	git diff --check HEAD
}

run_full_checks() {
	local race=not-run source=not-run status=0
	if GOMAXPROCS="${GOMAXPROCS:-2}" go test -race -count=1 -p=1 ./...; then
		race=pass
	else
		status=$?; race=fail
	fi
	if [[ $race == pass ]]; then
		if run_source_checks; then source=pass; else status=$?; source=fail; fi
	fi
	printf 'check\tstatus\nrace\t%s\nsource\t%s\n' "$race" "$source"
	return "$status"
}

run_tooling_checks() {
	"$script_dir/test-check-gates.sh"
	"$script_dir/test-profile-corpus.sh"
	"$script_dir/test-profile-analysis-levels.sh"
	"$script_dir/test-profile-compare.sh"
	git diff --check HEAD
}

case "$mode" in
quick)
	[[ $# -gt 0 ]] || usage
	go test -count=1 "$@"
	git diff --check HEAD
	;;
lint)
	[[ $# -gt 0 ]] || usage
	qlty check --no-fix --no-progress --no-upgrade-check "$@"
	git diff --check HEAD
	;;
source)
	[[ $# -eq 0 ]] || usage
	run_source_checks
	;;
verify)
	[[ $# -eq 0 ]] || usage
	GOMAXPROCS="${GOMAXPROCS:-2}" go test -count=1 ./...
	run_source_checks
	;;
tooling)
	[[ $# -eq 0 ]] || usage
	run_tooling_checks
	;;
full)
	[[ $# -eq 0 ]] || usage
	run_full_checks
	;;
profile)
	[[ $# -eq 3 ]] || usage
	corpus=$1
	base_ref=$2
	out=$3
	[[ -e $corpus ]] || { printf 'profile corpus does not exist: %s\n' "$corpus" >&2; exit 2; }
	printf 'profile artifacts: %s\n' "$out"
	"$script_dir/profile-compare.sh" "$base_ref" "$corpus" "$out"
	;;
*)
	usage
	;;
esac
