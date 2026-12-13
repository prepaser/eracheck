#!/usr/bin/env bash

# Resolve paths through a NUL-delimited temporary file so trailing newlines
# remain part of the path and realpath's exit status is preserved.
profile_resolve_path() {
	local input=$1 output_var=$2 mode=$3 output tmp status
	tmp=$(mktemp "${TMPDIR:-/tmp}/eracheck-profile-path.XXXXXX") || return 1
	if [[ $mode == existing ]]; then
		if realpath -z -- "$input" >"$tmp"; then
			:
		else
			status=$?
			rm -f -- "$tmp"
			return "$status"
		fi
	else
		if realpath -m -z -- "$input" >"$tmp"; then
			:
		else
			status=$?
			rm -f -- "$tmp"
			return "$status"
		fi
	fi
	if IFS= read -r -d '' output <"$tmp"; then
		:
	else
		rm -f -- "$tmp"
		return 1
	fi
	if ! rm -f -- "$tmp"; then
		return 1
	fi
	printf -v "$output_var" '%s' "$output"
}

profile_resolve_existing() {
	profile_resolve_path "$1" "$2" existing
}

profile_resolve_missing() {
	profile_resolve_path "$1" "$2" missing
}

profile_absolute() {
	local input=$1 output_var=$2 output tmp
	tmp=$(mktemp "${TMPDIR:-/tmp}/eracheck-profile-path.XXXXXX") || return 1
	if ! realpath -s -m -z -- "$input" >"$tmp" || ! IFS= read -r -d '' output <"$tmp"; then
		rm -f -- "$tmp"
		return 1
	fi
	rm -f -- "$tmp"
	printf -v "$output_var" '%s' "$output"
}

profile_path_within() {
	local path=$1 parent=$2
	[[ $parent == / || $path == "$parent" || $path == "$parent"/* ]]
}

profile_prepare_inputs() {
	local scratch=$1 source_root
	if [[ -n ${ERACHECK_PROFILE_INPUTS_BIN:-} ]]; then
		[[ -x $ERACHECK_PROFILE_INPUTS_BIN ]]
		return
	fi
	source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
	ERACHECK_PROFILE_INPUTS_BIN=$scratch/profileinputs
	(cd "$source_root" && go build -o "$ERACHECK_PROFILE_INPUTS_BIN" ./internal/analyzer/profileinputs)
	export ERACHECK_PROFILE_INPUTS_BIN
}

profile_output_outside_corpus() {
	local corpus=$1 output=$2
	"$ERACHECK_PROFILE_INPUTS_BIN" guard "$corpus" "$output"
}
