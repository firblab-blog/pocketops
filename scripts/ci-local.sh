#!/usr/bin/env bash
# =============================================================================
# ci-local.sh: run exactly what CI runs, locally, and stop at the first failure.
# =============================================================================
# Gates (same as .gitlab-ci.yml):
#   1. toolchain matches rust-toolchain.toml (refuses to run otherwise)
#   1b. the generated type and icon tables are current (tools/assetgen)
#   2. cargo fmt --check
#   3. cargo clippy --all-targets --all-features -D warnings
#   4. cargo test --all-features
#   4b. shellcheck + packaging/test-launch.sh (the launch script) +
#       packaging/test-check-release-tag.sh (the GitHub release tag check) + the
#       device-test helpers' unit tests (scripts/devtest)
#   4c. public check: scripts/publiccheck tests, then the deny-list scan with
#       firblab's scripts/sanitize.yml (FIRBLAB_SANITIZE_YML, default
#       ../firblab/scripts/sanitize.yml; needs PyYAML). Without that file it
#       prints a notice and skips the scan (CI never skips).
#   5. cargo deny check advisories bans licenses sources
#   6. cargo audit
#   7. Semgrep: rule self-tests, then project scan (.semgrep/)
#   8. gitleaks: secret scan of the full git history
#
# Usage:   bash scripts/ci-local.sh && git commit ...
# Needs:   rustup (so rust-toolchain.toml is honoured), cargo-deny, cargo-audit,
#          semgrep, gitleaks (at least the versions pinned in .gitlab-ci.yml),
#          and shellcheck at exactly the version pinned there (SHELLCHECK_IMAGE)
#          cargo install cargo-deny cargo-audit --locked
#          brew install semgrep gitleaks shellcheck   (or brew upgrade)
#
# Always invoke with `bash`: this runs in its own process so `set -e` is
# honoured regardless of the calling shell.
# =============================================================================
set -euo pipefail

cd "$(dirname "$0")/.."

step() { printf '\n==> %s\n' "$*"; }

step "toolchain"
want=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)
have=$(rustc --version | awk '{print $2}')
if [[ "$have" != "$want" ]]; then
  echo "rustc $have does not match rust-toolchain.toml ($want)." >&2
  echo "Install rustup so the pinned toolchain is used: https://rustup.rs" >&2
  exit 1
fi
echo "rustc $have (pinned)"

for tool in cargo-deny cargo-audit semgrep gitleaks shellcheck; do
  if ! command -v "$tool" >/dev/null; then
    echo "$tool is not installed (see the header of this script)" >&2
    exit 1
  fi
done

# Require local scanners at least as new as the CI pins, so a local pass
# means a CI pass (an older Semgrep can miss what CI catches).
pinned() { sed -n "s|^ *$1: *[^:]*:v\{0,1\}\([0-9.]*\).*|\1|p" .gitlab-ci.yml; }
at_least() { [[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" == "$2" ]]; }
require() {
  local name=$1 have=$2 want=$3
  if ! at_least "$have" "$want"; then
    echo "$name $have is older than the CI pin $want; upgrade it" >&2
    exit 1
  fi
  echo "$name $have (CI pin $want)"
}
require semgrep "$(semgrep --version 2>/dev/null | tail -1)" "$(pinned SEMGREP_IMAGE)"
require gitleaks "$(gitleaks version)" "$(pinned GITLEAKS_IMAGE)"
# shellcheck must match exactly: versions rename warnings, so a newer local
# one can pass a script that CI's flags under another code (or the reverse).
want_sc=$(pinned SHELLCHECK_IMAGE)
have_sc=$(shellcheck --version | sed -n 's/^version: *//p')
if [[ "$have_sc" != "$want_sc" ]]; then
  echo "shellcheck $have_sc is not the CI pin $want_sc." >&2
  echo "Install that release: https://github.com/koalaman/shellcheck/releases/tag/v$want_sc" >&2
  exit 1
fi
echo "shellcheck $have_sc (CI pin $want_sc, exact)"

step "assets"
cargo run -q -p assetgen -- --check

step "fmt"
cargo fmt --all --check

step "clippy"
cargo clippy --all-targets --all-features -- -D warnings

step "test"
cargo test --all-features

step "launch script"
shellcheck packaging/launch packaging/test-launch.sh packaging/build-deb.sh packaging/check-release-tag.sh packaging/test-check-release-tag.sh scripts/device-test.sh
bash packaging/test-launch.sh
bash packaging/test-check-release-tag.sh
python3 -I -m unittest discover -s scripts/devtest -p 'test_*.py'

step "public check"
python3 -I -m unittest discover -s scripts/publiccheck -p 'test_*.py'
sanitize_yml=${FIRBLAB_SANITIZE_YML:-../firblab/scripts/sanitize.yml}
if [[ -f "$sanitize_yml" ]]; then
  python3 -I scripts/publiccheck/public_check.py --sanitize-yml "$sanitize_yml"
else
  python3 -I scripts/publiccheck/public_check.py
fi

step "deny"
cargo deny check advisories bans licenses sources

step "audit"
cargo audit

step "semgrep"
semgrep --test --metrics=off --config .semgrep/rust-security.yml .semgrep/rust-security.rs
semgrep scan --metrics=off --error --config .semgrep/rust-security.yml .

step "gitleaks"
gitleaks git --redact --no-banner --exit-code 1 .

printf '\nci-local: all gates passed\n'
