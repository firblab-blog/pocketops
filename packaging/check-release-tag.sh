#!/usr/bin/env bash
# =============================================================================
# check-release-tag.sh: refuse to release a tag that isn't a real release.
# =============================================================================
# Run by the GitHub release workflow (.github/workflows/release.yml) from the
# checked-out tag, after `git fetch origin main`. Passes only when:
#   - the tag is vX.Y.Z,
#   - X.Y.Z is the workspace version in Cargo.toml, and
#   - the tagged commit is on origin/main.
# Prints which check failed and exits 1 otherwise.
#
# Usage: bash packaging/check-release-tag.sh <tag>
# Test:  bash packaging/test-check-release-tag.sh
# =============================================================================
set -euo pipefail

[[ $# -eq 1 ]] || { echo "usage: $0 <tag>" >&2; exit 2; }
tag=$1

if [[ ! $tag =~ ^v([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
  echo "release tag '$tag' is not a vX.Y.Z tag" >&2
  exit 1
fi
want=${BASH_REMATCH[1]}

# The version line inside [workspace.package] (the only package version the
# workspace defines; crates inherit it).
have=$(awk '/^\[workspace\.package\]/ {in_pkg=1; next} /^\[/ {in_pkg=0}
  in_pkg && /^version *=/ {gsub(/.*= *"|".*/, ""); print; exit}' Cargo.toml)
if [[ $have != "$want" ]]; then
  echo "release tag $tag does not match the Cargo.toml version ${have:-<none>}" >&2
  exit 1
fi

if ! git merge-base --is-ancestor HEAD origin/main; then
  echo "release tag $tag is not on main" >&2
  exit 1
fi

echo "release tag $tag: version $have, on main"
