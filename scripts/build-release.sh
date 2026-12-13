#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
version=$(<VERSION)
mkdir -p dist
stage=$(mktemp -d dist/.build.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT

export CGO_ENABLED=0
for os in windows linux darwin; do
	for arch in amd64 arm64; do
		name="eracheck-$version-$os-$arch"
		if [[ $os == windows ]]; then
			name+=.exe
		fi
		printf 'Building %s\n' "$name"
		GOOS="$os" GOARCH="$arch" go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$stage/$name" .
	done
done

(cd "$stage" && sha256sum eracheck-* > SHA256SUMS)
mv -- "$stage"/eracheck-* "$stage/SHA256SUMS" dist/
printf 'Wrote binaries and SHA256SUMS to dist/\n'
