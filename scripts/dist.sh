#!/usr/bin/env bash
# Build release archives and a SHA256SUMS file into dist/.
#   VERSION=v1.0.0 ./scripts/dist.sh
# PLATFORMS overrides the target list ("os/arch ...").
set -euo pipefail

cd "$(dirname "$0")/.."

VERSION=${VERSION:-$(git describe --tags --always --dirty)}
COMMIT=${COMMIT:-$(git rev-parse HEAD)}
PLATFORMS=${PLATFORMS:-"linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 freebsd/amd64"}
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}

# GNU tar can produce byte-identical archives for a given commit.
tarflags=()
if tar --version 2>/dev/null | grep -q 'GNU tar'; then
	tarflags=(--sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH")
fi

sha256() {
	if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

rm -rf dist
mkdir -p dist

for p in $PLATFORMS; do
	os=${p%/*}
	arch=${p#*/}
	name="ssh-mcp_${VERSION#v}_${os}_${arch}"
	stage="dist/$name"
	mkdir -p "$stage"
	echo "building $p"
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false \
		-ldflags "-s -w -X main.version=$VERSION -X main.commit=$COMMIT" \
		-o "$stage/ssh-mcp" ./cmd/ssh-mcp
	cp README.md SKILL.md "$stage/"
	tar ${tarflags[@]+"${tarflags[@]}"} -C dist -cf - "$name" | gzip -n -9 >"dist/$name.tar.gz"
	rm -rf "$stage"
done

(cd dist && sha256 ./*.tar.gz | sed 's|  \./|  |' >SHA256SUMS)
cat dist/SHA256SUMS
