#!/usr/bin/env bash
set -euo pipefail
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/eracheck-check-gates-test.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/repo/scripts" "$tmp/repo/internal/analyzer" "$tmp/bin" "$tmp/runtime" "$tmp/build"
cp "$script_dir/check.sh" "$tmp/repo/scripts/"
printf '%s\n' 'package analyzer' >"$tmp/repo/internal/analyzer/check.go"
git -C "$tmp/repo" init -q
export TMPDIR=$tmp/runtime GOTMPDIR=$tmp/build
export GOCACHE=$tmp/cache GOMODCACHE=$tmp/modules GOPATH=$tmp/gopath STATICCHECK_CACHE=$tmp/staticcheck
export EXPECTED_ENV_ROOT=$tmp
cat >"$tmp/bin/go" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ $TMPDIR == "$EXPECTED_ENV_ROOT/runtime" && $GOTMPDIR == "$EXPECTED_ENV_ROOT/build" ]]
[[ $GOCACHE == "$EXPECTED_ENV_ROOT/cache" && $GOMODCACHE == "$EXPECTED_ENV_ROOT/modules" ]]
[[ $GOPATH == "$EXPECTED_ENV_ROOT/gopath" && $STATICCHECK_CACHE == "$EXPECTED_ENV_ROOT/staticcheck" ]]
if [[ ${GATE_FAIL:-} == race && $1 == test ]]; then exit 7; fi
if [[ ${GATE_FAIL:-} == vet && $1 == vet ]]; then exit 8; fi
if [[ ${GATE_FAIL:-} == contracts && $* == "run ./contractmanifestgen -check" ]]; then exit 9; fi
if [[ ${GATE_FAIL:-} == rules && $* == "run ./rulegen -check" ]]; then exit 11; fi
exit 0
EOF
printf '%s\n' '#!/usr/bin/env bash' '[[ ${GATE_FAIL:-} != staticcheck ]] || exit 10' >"$tmp/bin/staticcheck"
printf '%s\n' '#!/usr/bin/env bash' 'if [[ ${GATE_FAIL:-} == gofmt ]]; then printf "%s\\n" broken.go; fi' >"$tmp/bin/gofmt"
chmod +x "$tmp/bin/go" "$tmp/bin/staticcheck" "$tmp/bin/gofmt"
git -C "$tmp/repo" add .
git -C "$tmp/repo" -c user.name=test -c user.email=test@example.invalid commit -qm fixture
for fail in race gofmt vet staticcheck contracts rules none; do
	status=0
	(cd "$tmp/repo" && PATH="$tmp/bin:$PATH" \
		GATE_FAIL="$fail" bash scripts/check.sh full) >"$tmp/$fail.tsv" || status=$?
	case $fail in
	race)
		[[ $status == 7 ]]
		grep -qx $'race\tfail' "$tmp/$fail.tsv"
		grep -qx $'source\tnot-run' "$tmp/$fail.tsv"
		;;
	gofmt)
		[[ $status == 1 ]]
		grep -qx $'race\tpass' "$tmp/$fail.tsv"
		grep -qx $'source\tfail' "$tmp/$fail.tsv"
		;;
	vet | staticcheck | contracts | rules)
		case $fail in vet) [[ $status == 8 ]];; staticcheck) [[ $status == 10 ]];; contracts) [[ $status == 9 ]];; rules) [[ $status == 11 ]];; esac
		grep -qx $'race\tpass' "$tmp/$fail.tsv"
		grep -qx $'source\tfail' "$tmp/$fail.tsv"
		;;
	none)
		[[ $status == 0 ]]
		[[ $(grep -c $'\tpass$' "$tmp/$fail.tsv") == 2 ]]
		;;
	esac
done
