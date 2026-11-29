#!/usr/bin/env bash
# =============================================================================
# test-check-release-tag.sh: check packaging/check-release-tag.sh.
# =============================================================================
# Builds a throwaway repository with a Cargo.toml at version 1.2.3, a `main`
# branch (and its origin/main) and a side commit, then checks:
#   - v1.2.3 on main passes;
#   - a tag whose version doesn't match Cargo.toml fails ("does not match");
#   - the right version on a commit that is not on main fails ("not on main");
#   - a name that isn't vX.Y.Z fails.
#
# Usage: bash packaging/test-check-release-tag.sh   (ci-local.sh and CI)
# Needs: bash, git.
# =============================================================================
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail=0
expect() {
  local want=$1 needle=$2 tag=$3 out code=0
  out=$(cd "$work/repo" && bash "$here/check-release-tag.sh" "$tag" 2>&1) || code=$?
  if [[ $want == pass && $code -ne 0 ]] || [[ $want == fail && $code -eq 0 ]] ||
    [[ -n $needle && $out != *"$needle"* ]]; then
    echo "FAIL: $tag at $(git -C "$work/repo" rev-parse --short HEAD): want $want${needle:+ ($needle)}, got exit $code: $out" >&2
    fail=1
  else
    echo "ok: $tag -> $want"
  fi
}

git init -q -b main "$work/repo"
cd "$work/repo"
git config user.email t@example.org
git config user.name t
printf '[workspace]\nmembers = []\n\n[workspace.package]\nversion = "1.2.3"\nedition = "2024"\n' >Cargo.toml
git add Cargo.toml
git commit -q -m first
git update-ref refs/remotes/origin/main HEAD
git checkout -q -b side
git commit -q --allow-empty -m side
cd - >/dev/null

git -C "$work/repo" checkout -q main
expect pass "" v1.2.3
expect fail "does not match" v1.2.4
expect fail "not a vX.Y.Z" release-1
git -C "$work/repo" checkout -q side
expect fail "not on main" v1.2.3

exit "$fail"
