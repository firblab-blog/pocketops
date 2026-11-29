#!/usr/bin/env bash
# =============================================================================
# release.sh: the tag pipeline's release steps (GitLab CI only).
# =============================================================================
# Usage:
#   packaging/release.sh check-tag          # validate stage, first job
#   packaging/release.sh publish <dist dir> # release stage, after package:deb
#
# check-tag  refuses the release unless the tag is vX.Y.Z, matches the
#            workspace version in Cargo.toml, and points at a commit already
#            on the default branch (merged, pipeline-gated). Tags themselves
#            are protected (maintainers only) in FirbLab Terraform Layer 03.
# publish    uploads the .deb, its .sha256 and the SBOM to the project's
#            generic package registry as pocketops/<version>. A version is
#            published once: if a file already exists it must be byte-for-byte
#            what this pipeline built (a retried job), otherwise the job fails
#            before uploading anything, and the version must be bumped.
#            Retry the failed job, not the pipeline: a rebuilt SBOM has a new
#            timestamp and serial number, so it never matches. Then it writes
#            release.md (the release description, with the SHA-256s) and
#            release.env (dotenv for the release job).
#
# Needs: git, curl, sha256sum, and the CI variables CI_COMMIT_TAG,
# CI_COMMIT_SHA, CI_DEFAULT_BRANCH, CI_API_V4_URL, CI_PROJECT_ID and
# CI_JOB_TOKEN. The job token is only ever sent as a header to the GitLab
# API; never echo it or run this with `set -x`.
# =============================================================================
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)

die() { echo "release: $*" >&2; exit 1; }
need() { [ -n "${!1:-}" ] || die "$1 is not set (run in a GitLab tag pipeline)"; }

workspace_version() {
  sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "$root/Cargo.toml"
}

check_tag() {
  need CI_COMMIT_TAG; need CI_COMMIT_SHA; need CI_DEFAULT_BRANCH
  [[ $CI_COMMIT_TAG =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] \
    || die "tag $CI_COMMIT_TAG is not vMAJOR.MINOR.PATCH"
  local version
  version=$(workspace_version)
  [ "$CI_COMMIT_TAG" = "v$version" ] \
    || die "tag $CI_COMMIT_TAG does not match Cargo.toml version $version (bump it in an MR first)"
  git -C "$root" fetch --quiet origin "$CI_DEFAULT_BRANCH"
  git -C "$root" merge-base --is-ancestor "$CI_COMMIT_SHA" FETCH_HEAD \
    || die "$CI_COMMIT_TAG ($CI_COMMIT_SHA) is not on $CI_DEFAULT_BRANCH; tag a merged commit"
  echo "release: $CI_COMMIT_TAG matches Cargo.toml and is on $CI_DEFAULT_BRANCH"
}

# HTTP status of a registry file (200 present, 404 absent).
status_of() {
  curl -sS -o /dev/null -w '%{http_code}' -H "JOB-TOKEN: $CI_JOB_TOKEN" "$1"
}

# Prints "upload" if the file is absent from the registry, "same" if the
# published copy is byte-for-byte this file (a retried job), and fails if a
# different file was published: versions are immutable.
plan_for() {
  local file=$1 url=$2 code existing
  code=$(status_of "$url")
  case $code in
    404) echo upload ;;
    200)
      existing=$(curl -sS --fail -H "JOB-TOKEN: $CI_JOB_TOKEN" "$url" | sha256sum | cut -d' ' -f1)
      [ "$existing" = "$(sha256sum "$file" | cut -d' ' -f1)" ] \
        || die "$(basename "$file") is already published with different contents; versions are immutable, bump the version"
      echo same
      ;;
    *) die "registry returned HTTP $code for $(basename "$file")" ;;
  esac
}

publish() {
  local dist=${1:-}
  [ -n "$dist" ] && [ -d "$dist" ] || die "usage: $0 publish <dist dir>"
  need CI_COMMIT_TAG; need CI_COMMIT_SHA; need CI_API_V4_URL; need CI_PROJECT_ID; need CI_JOB_TOKEN
  local version=${CI_COMMIT_TAG#v}
  local deb=pocketops_${version}_arm64.deb
  local sbom=pocketops_${version}_arm64.cdx.json
  [ -f "$dist/$deb" ] || die "missing $dist/$deb"
  [ -f "$dist/$sbom" ] || die "missing $dist/$sbom"
  (cd "$dist" && sha256sum -c "$deb.sha256") || die "$deb does not match its .sha256"
  (cd "$dist" && sha256sum "$sbom" > "$sbom.sha256")

  local base="$CI_API_V4_URL/projects/$CI_PROJECT_ID/packages/generic/pocketops/$version"
  # Check every file before uploading any, so a refused release leaves
  # nothing half-published.
  local files=("$deb" "$deb.sha256" "$sbom" "$sbom.sha256") plans=() f i
  for f in "${files[@]}"; do
    plans+=("$(plan_for "$dist/$f" "$base/$f")")
  done
  for i in "${!files[@]}"; do
    f=${files[$i]}
    if [ "${plans[$i]}" = upload ]; then
      curl -sS --fail-with-body -o /dev/null -H "JOB-TOKEN: $CI_JOB_TOKEN" \
        --upload-file "$dist/$f" "$base/$f"
      echo "release: uploaded $f"
    else
      echo "release: $f already published, identical"
    fi
  done

  local deb_sum sbom_sum
  deb_sum=$(cut -d' ' -f1 "$dist/$deb.sha256")
  sbom_sum=$(cut -d' ' -f1 "$dist/$sbom.sha256")
  cat > "$dist/release.md" <<EOF
pocketops $version for the M5Stack CardputerZero (Debian 13, arm64), built
from \`$CI_COMMIT_SHA\` by the tag pipeline after every validate and scan gate
passed.

| File | SHA-256 |
|------|---------|
| \`$deb\` | \`$deb_sum\` |
| \`$sbom\` (CycloneDX 1.6 SBOM) | \`$sbom_sum\` |

Verify before installing, then pin the SHA-256 in inventory
(\`pocketops_version: "$version"\`, \`pocketops_deb_sha256\`):

\`\`\`bash
sha256sum -c $deb.sha256
sudo apt install --no-install-recommends ./$deb
\`\`\`
EOF
  printf 'RELEASE_VERSION=%s\nRELEASE_PACKAGE_URL=%s\n' "$version" "$base" > "$dist/release.env"
  echo "release: wrote $dist/release.md and $dist/release.env"
}

case ${1:-} in
  check-tag) check_tag ;;
  publish) publish "${2:-}" ;;
  *) die "usage: $0 check-tag | publish <dist dir>" ;;
esac
