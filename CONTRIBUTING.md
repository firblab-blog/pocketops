# Contributing to pocketops

Thanks for looking. pocketops is developed in a private GitLab repository; the
public GitHub repository is a one-way copy of it, updated automatically after
every change passes CI there.

- **Bugs and ideas: open an issue.** Say which pocketops version and which
  data source (Proxmox, Uptime Kuma, Prometheus, Alertmanager) it involves,
  and what you expected. Never paste tokens, passwords or your `config.yaml`
  with real hostnames into an issue.
- **Security problems: don't open an issue.** Use private vulnerability
  reporting instead, as described in [SECURITY.md](SECURITY.md).
- **Pull requests** can't be merged here, because the next copy would overwrite
  them. A small, focused pull request is still welcome as a proposal: if it is
  accepted, the change is re-applied in the private repository (with credit)
  and arrives here with the next copy.

Every change has to pass the same gates locally and in CI: `rustfmt`, `clippy`
with warnings as errors, the tests, `cargo deny`, `cargo audit`, Semgrep,
gitleaks and the public-source check. `scripts/ci-local.sh` runs them all; see
the Development section of the [README](README.md).

By contributing you agree that your contribution is licensed under the
project's terms, MIT OR Apache-2.0, at the user's option.
