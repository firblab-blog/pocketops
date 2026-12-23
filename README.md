# pocketops

A pocket homelab status screen and network field tool for the
[M5Stack CardputerZero](https://docs.m5stack.com/en/CardputerZero).

pocketops shows the health of your lab on the CardputerZero's 320×170 screen.
HOME is a launcher: one icon for each service you set up, each with a health
badge (green, amber, red, grey for unknown; a count where it helps). Move with
`f`/`x`/`z`/`c` (the arrows without Fn), Enter opens, Esc comes back; number
keys open icon N. It reads from the services you already run:

- **Proxmox VE**: nodes and guests
- **Uptime Kuma**: every monitor, problems first, with response times and
  certificate expiry
- **Prometheus / Alertmanager**: firing alerts and your own PromQL status rows,
  either direct or through Grafana's datasource proxy

Push alerts (a chime when something critical fires) are planned as a separate
app, pocketops-pager.

It also has a **port check** screen (which switch port and VLAN am I on, and is
that what I expected?) and a **serial console**.

| | |
|---|---|
| ![HOME: an icon per service, each with a health badge](docs/images/home.png) | ![PROXMOX: nodes with CPU, memory and disk use](docs/images/proxmox.png) |
| ![KUMA: monitors, problems first](docs/images/kuma.png) | ![PORTCHECK: a port on the wrong VLAN](docs/images/portcheck.png) |

The screenshots show sample data, enlarged four times. They come from the
snapshot tests (`crates/pocketops-fb/tests/snapshots`).

> **Status: 0.3.** On a real CardputerZero, HOME, PROXMOX, KUMA, ALERTS and
> K8S show live data, and the encrypted secret store, PIN unlock, the setup
> wizard (on the device or over SSH), idle screen-off and auto-lock work.
> PORTCHECK ([docs/portcheck.md](docs/portcheck.md)) and CONSOLE
> ([docs/console.md](docs/console.md)) are built and covered by tests, but
> haven't been tried on hardware yet: PORTCHECK on a real switch port, and
> CONSOLE with a USB serial adapter. Releases are on this repository's
> [Releases](../../releases) page. See [docs/design.md](docs/design.md) for the
> design and milestones.

## Install on the CardputerZero

Download `pocketops_<version>_arm64.deb` and its `.sha256` from this
repository's [Releases](../../releases) page. Each release is built by GitHub
Actions from its tag, with signed build provenance you can check with the
GitHub CLI (`<owner>` is this repository's owner). On the device:

```bash
sha256sum -c pocketops_0.3.0_arm64.deb.sha256
gh attestation verify pocketops_0.3.0_arm64.deb --repo <owner>/pocketops
sudo apt install ./pocketops_0.3.0_arm64.deb
```

To build the package yourself, on an arm64 Linux machine with the toolchain
from `rust-toolchain.toml`:

```bash
cargo build --release --locked -p pocketops -p pocketops-secrets
bash packaging/build-deb.sh target/release/pocketops target/release/pocketops-secrets dist
```

The user that runs the launcher needs the `video`, `input` and `dialout`
groups (and `_lldpd` for PORTCHECK, once `lldpd` is installed). pocketops
then appears in the launcher. It runs as a sandboxed systemd user unit and
writes nothing. Ctrl-Q quits.

### Set it up for your lab

On the device: start pocketops from the launcher. With no config yet, it
opens the setup wizard on the screen. On lists, `f`/`x` move up and down
(the arrows without Fn; Fn+F/Fn+X work too, and so do `z`/`c`; the data
screens scroll the same way), Space ticks a box, Enter answers, Esc goes back and Ctrl-Q leaves (it asks first). In a token
field the characters show as dots; Tab shows the last 4 so you can check
what you typed. To trust a self-signed certificate, compare its fingerprint
and press `y` (Enter does nothing there). Press `s` on HOME later to add,
edit or remove a source (it asks for your passphrase first, if you set
one).

Forgot the passphrase? Press Tab on the unlock screen: setup opens on
"Forgot your passphrase?" without asking for it. Choose "start over" (or
"enter the passphrase" if it comes back to you). Start over sets
pocketops up from scratch: the old config is kept as `config.yaml.bak`, but
the old store is replaced once the new one is saved, so you enter your
tokens again.

The wizard runs in its own sandboxed unit, `pocketops-setup`, which can
write only `~/.config/pocketops`; the normal app never can
([SECURITY.md](SECURITY.md#the-setup-unit-m115)).

Or over SSH, with a laptop keyboard:

```bash
pocketops setup
```

It asks which services you run (Proxmox, Uptime Kuma, Prometheus,
Alertmanager, directly or through Grafana; none is fine), their URLs and a
read-only token for each, tests every connection, then (with a USB serial
adapter plugged in) whether to add a serial console, and a passphrase, and
saves `~/.config/pocketops/config.yaml` and the encrypted
`secrets.store`. Tokens are never shown or written unencrypted. Run it again
to add, edit or remove a source; `/back` goes back and `/quit` leaves
without saving. Then restart pocketops on the device (setup says so; with
`--config` pointing elsewhere it says the device won't use that file). The
config records a PIN or passphrase as `unlock: pin`. Only one setup runs at
a time: the device and an SSH session can't both write.

A self-signed certificate (usual for Proxmox) is never skipped: the wizard
shows its SHA-256 fingerprint for you to compare and pins it, or uses a CA
file you copy to the device.

Advanced: write `config.yaml` by hand ([examples/config](examples/config))
and fill the store with `pocketops-secrets` (below); custom PromQL rows for
HOME and K8S are added this way.

## Design principles

- **Read-only.** pocketops never changes anything in your lab. A lost device
  can leak status, but it can't stop a VM.
- **Least-privilege tokens.** Every source uses a read-only, revocable token,
  such as Proxmox `PVEAuditor` or a Grafana Viewer service account.
- **Encrypted at rest.** Tokens live in an encrypted store, `~/.config/pocketops/secrets.store`,
unlocked with your PIN or passphrase. The key comes from Argon2id (64 MiB,
3 passes) and the store is encrypted with XChaCha20-Poly1305, with the header
authenticated so its settings can't be tampered with
([format spec](docs/secret-store-format.md)). The config only refers to
secrets by name (`{ secret: kuma }`).
- **Screen off and auto-lock.** The screen turns off after the device's
  own screen timeout (set in the launcher's settings) and the next key only
  wakes it. An untouched device locks after `idle.lock_after` (default 10
  minutes; `0` never), dropping the tokens from memory like `L`.

Create and manage the store with `pocketops-secrets` (installed on the
device with the `.deb`, for scripts and automation). Values are read from
stdin, so you can pipe them from a password manager and the plaintext never
touches disk:

```bash
pass show homelab/uptime-kuma | pocketops-secrets set secrets.store kuma
pocketops-secrets list  secrets.store              # names only
pocketops-secrets check secrets.store config.yaml  # exit 1 if any are missing
```

A short PIN only stops casual access: anyone who copies the file can guess a
4–6 digit PIN offline. Use read-only, revocable tokens, and prefer a
passphrase. The device waits longer after each wrong attempt (from the third
on).

## Security

See [SECURITY.md](SECURITY.md) for the threat model, the rules every change
follows, and how to report a vulnerability privately.

## Development

Development happens in a private GitLab repository; the public GitHub
repository is a one-way copy of it. Every change passes the CI in
`.gitlab-ci.yml` before it is copied (that file includes shared templates that
live in the private GitLab, so it doesn't run on GitHub). GitHub Actions builds
the public releases (`.github/workflows/release.yml`). Issues are welcome; see
[CONTRIBUTING.md](CONTRIBUTING.md).

```bash
bash scripts/ci-local.sh   # every CI gate: fmt, clippy, tests, public check, deny, audit, Semgrep, gitleaks
```

`public:check` keeps private values out of the public repo: every file not
listed in `.public-exclude` is scanned against a deny-list (in FirbLab, built
from its sanitizer config by Terraform) and the job fails on a match, naming
file, line and rule but never the value. See `scripts/publiccheck/`.

On a CardputerZero (the build installed, pocketops selected in the
launcher), the device checks run from the laptop and write a report with a
screenshot of every step:

```bash
POCKETOPS_DEVICE=user@host bash scripts/device-test.sh   # POCKETOPS_SSH_KEY: optional identity file
```

The type and icons are pre-rendered tables generated from `assets/fonts`
and `tools/assetgen/src/icons.rs`. After changing either, regenerate (CI
fails on a stale table):

```bash
cargo run -p assetgen
```

Preview the screens on a desktop (writes PNGs, no device or native libraries
needed):

```bash
cargo run -p pocketops-fb --example render   # → target/previews/home.png, kuma-list.png, …
```

Screens have pixel-exact snapshot tests. After an intended visual change, run
`UPDATE_SNAPSHOTS=1 cargo test -p pocketops-fb --test snapshots` and review the
PNGs in the diff.

The workspace pins its toolchain in `rust-toolchain.toml`. CI runs the same
checks plus `cargo-deny` and `cargo-audit`.

| Crate | Purpose |
|---|---|
| `pocketops-core` | Config, adapters, secrets and the state model. No UI, so it builds on any OS. |
| `pocketops-fb` | The CardputerZero frontend: screens drawn with `embedded-graphics` onto any RGB565 target. |
| `pocketops-secrets` | CLI to create and manage the encrypted secret store. |

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this work by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.
