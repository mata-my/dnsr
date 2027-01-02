#!/usr/bin/env bash
# Stamp the workspace version and internal dependency pins from a release tag.
#
#   scripts/ci/stamp_version.sh <version>       # e.g. 0.1.0, 0.1.0-beta.1

set -euo pipefail

VERSION="${1:?usage: stamp_version.sh <version>}"
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]; then
    echo "::error::Invalid semver version: $VERSION" >&2
    exit 1
fi

CURRENT=$(cargo metadata --no-deps --format-version=1 \
    | jq -r '.packages[] | select(.name == "dnsr") | .version')

if [[ "$VERSION" != "$CURRENT" ]]; then
    STAMP_VERSION="$VERSION" perl -i -pe 'if (!$done && /^version = "/) { s/^version = ".*"/version = "$ENV{STAMP_VERSION}"/; $done=1 }' Cargo.toml
    STAMP_VERSION="$VERSION" perl -i -pe 's/(^dnsr(?:-[a-z0-9-]+)? = \{ version = ")[^"]*(")/${1}$ENV{STAMP_VERSION}${2}/g' Cargo.toml
    echo "Stamped dnsr workspace: $CURRENT -> $VERSION"
else
    echo "Version already $VERSION, verifying internal pins."
fi

METADATA=$(cargo metadata --no-deps --format-version=1)
MISMATCHES=$(jq -r --arg ver "$VERSION" '
    .packages[] as $pkg |
    (if $pkg.version != $ver then "\($pkg.name) version=\($pkg.version)" else empty end),
    ($pkg.dependencies[]
        | select(.name | test("^dnsr($|-)"))
        | select(.kind != "dev")
        | select(.req != ("^" + $ver) and .req != ("=" + $ver))
        | "\($pkg.name) -> \(.name) req=\(.req)")
' <<<"$METADATA")

if [[ -n "$MISMATCHES" ]]; then
    echo "::error::Internal workspace version mismatch after stamping $VERSION:" >&2
    printf '%s\n' "$MISMATCHES" >&2
    exit 1
fi

echo "OK: all workspace crates and internal dependencies match $VERSION."
