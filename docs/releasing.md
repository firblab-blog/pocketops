# Releasing pocketops

> This is the maintainer's process, which runs in a private GitLab. Public
> releases, built by GitHub Actions from the same tag, are on the GitHub
> repository's Releases page (step 5).

A release is a `vX.Y.Z` tag on a commit already merged to `main`. Pushing
the tag starts a tag pipeline that re-runs every gate, builds the arm64
`.deb` and its SBOM, publishes them to the project's package registry and
creates the GitLab release. Nothing is published by hand.

## Steps

1. **Bump the version** in an MR: `[workspace.package] version` in
   `Cargo.toml` (and the `pocketops-fb` path dependency's `version` in
   `crates/pocketops/Cargo.toml` if it changes), then `cargo update -w` so
   `Cargo.lock` agrees. Merge it as usual.
2. **Tag the merged commit** and push the tag:

   ```bash
   git switch main && git pull --ff-only
   git tag -a v0.3.0 -m "pocketops 0.3.0"
   git push origin v0.3.0
   ```

3. **Watch the tag pipeline.** On success, the release page lists the
   `.deb`, its `.sha256` and the SBOM, and its description carries both
   SHA-256s.
4. **Pin it in FirbLab** (`inventory/group_vars/handhelds.yml`):
   `pocketops_version` and `pocketops_deb_sha256` from the release
   description, then download the `.deb` into the artifact directory the FirbLab
   deploy reads and run the deploy as usual.
5. **Check the public release.** After the GitLab release, the tag pipeline's
   `public:publish` job tags the matching commit in the public copy; the
   mirror carries the tag to GitHub, where `.github/workflows/release.yml`
   builds its own `.deb`, SBOM and build provenance and publishes the GitHub
   release. Check, in order: the `public:publish` log ("tagged vX.Y.Z"), the
   mirror's last update in the public copy's settings, the GitHub Actions
   run, and the release page (three files and an attestation). The GitHub
   `.deb` is a separate build of the same source: its SHA-256 differs from
   the GitLab one, and FirbLab keeps deploying the GitLab build.

   If `public:publish` fails on the tag with "publish main first", the tag
   pipeline got there before that commit's `main` pipeline: retry the job
   once the `main` pipeline has published. If a later merge overtook the
   tagged commit before its `main` pipeline published it, that tree never
   reaches public `main` and the tag can't be published: release a new
   version from the current `main` instead.

## What the tag pipeline checks

| Job | Refuses the release when |
|-----|--------------------------|
| `release:check-tag` | the tag isn't `vMAJOR.MINOR.PATCH`, doesn't equal `v` + the Cargo.toml version, or its commit isn't on `main` |
| fmt, clippy, test, deny, audit, Semgrep, gitleaks | any gate fails. They run again on the tag, so an advisory published since the merge stops the release |
| `package:deb` | the binary isn't AArch64 or needs a glibc newer than the device's (2.41) |
| `release:publish` | the `.deb` doesn't match its `.sha256`, or any file of that version is already in the registry with different contents |

Only maintainers can create `v*` tags. The tag protection is
`gitlab_tag_protection` in FirbLab Terraform Layer 03 (`03-gitlab-config`),
not a UI setting.

## Where the files live

`release:publish` uploads to the generic package registry, under
`pocketops/<version>`:

- `pocketops_<version>_arm64.deb` and `.deb.sha256`
- `pocketops_<version>_arm64.cdx.json` (CycloneDX 1.6 SBOM of the binary's
  runtime dependencies for `aarch64-unknown-linux-gnu`) and its `.sha256`

A published version is immutable. `release:publish` checks every file
before uploading any. A file that's already there must be byte-for-byte the
same (a retried job), otherwise nothing is uploaded and the version has to
be bumped. **Retry the failed job, not the pipeline**: a rebuilt SBOM has a
new timestamp and serial number, so it never matches the published one.

The project is private, so downloads need a GitLab login (the browser) or a
token with `read_api`.

## Not yet

- **Signatures on the GitLab build.** Its integrity rests on the SHA-256s:
  they're pinned in FirbLab inventory, and Ansible checks them on the
  controller and on the device. The public GitHub build carries GitHub build
  provenance (`gh attestation verify`); the GitLab build has no signature
  that proves who built it (SECURITY.md T12).
