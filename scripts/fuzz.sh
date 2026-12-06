#!/usr/bin/env bash
# Runs every Go fuzz target of the repo, one `go test -fuzz` invocation each
# (go allows only one fuzz target per invocation).
#
# Targets are discovered by grepping for `func FuzzXxx(` in *_test.go files, so
# new fuzz targets are picked up automatically.
#
# Environment:
#   FUZZTIME  duration per target (default 30s), e.g. FUZZTIME=2m scripts/fuzz.sh
#   FUZZ_DIRS space separated roots to search (default: repository root)
set -euo pipefail

cd "$(dirname "$0")/.."

FUZZTIME="${FUZZTIME:-30s}"
FUZZ_DIRS="${FUZZ_DIRS:-.}"

# shellcheck disable=SC2086
targets="$(grep -rEn --include='*_test.go' '^func Fuzz[A-Za-z0-9_]*\(' $FUZZ_DIRS \
	| sed -E 's/^([^:]+):[0-9]+:func (Fuzz[A-Za-z0-9_]*)\(.*/\1 \2/' \
	| sort -u || true)"

if [ -z "$targets" ]; then
	echo "fuzz: no fuzz targets found"
	exit 0
fi

failed=0
while read -r file name; do
	[ -n "$name" ] || continue
	pkg="./$(dirname "$file" | sed -E 's#^\./##')"
	[ "$pkg" = "./." ] && pkg="."
	echo "==> fuzz $pkg $name ($FUZZTIME)"
	if ! go test -run='^$' -fuzz="^${name}\$" -fuzztime="$FUZZTIME" "$pkg"; then
		echo "fuzz: $pkg $name FAILED" >&2
		failed=1
	fi
done <<<"$targets"

exit "$failed"
