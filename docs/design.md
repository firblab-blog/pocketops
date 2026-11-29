# pocketops — design

_Status: agreed 2026-11-16. Living document — update it in the same change as the code it describes._

Pocket homelab status and field-tool app for the M5Stack CardputerZero. It's portable, read-only, and written in Rust.
License: MIT OR Apache-2.0. Repo: private on GitLab first (`applications/pocketops`), public GitHub mirror later.

## 1. Goals / non-goals

**Goals**
- See the health of any homelab at a glance on a 320×170 screen. Keyboard-driven, works on battery.
- Work in *other people's* labs. All behaviour comes from one YAML config, and nothing is FirbLab-specific.
- Read-only by design. A lost device can leak status, but it can't change anything.
- Be easy for other CardputerZero owners to install from the M5Stack app store (.deb).

**Non-goals (v1)**
- No actions such as VM start/stop or restarting a deployment. This could come later through a separate backend design.
- No Kubernetes API adapter. Prometheus covers k8s health in v1.
- No history graphs or log viewing; the screen is too small.
- No custom OS image. Stock Pi OS is the target, and a Packer arm-image build is a later option.

## 2. Platform constraints (verified)
- Pi CM0: 4× Cortex-A53 at 1 GHz, **512 MB RAM**, microSD, 2.4 GHz Wi-Fi/BT. Ethernet is unconfirmed.
- Display: `/dev/fb0`, ST7789V, 320×170, RGB565. Keyboard via evdev.
- App model (CardputerZero/AppBuilder):
  - Each app is a standalone aarch64 executable in a .deb, at `usr/share/APPLaunch/bin/<exe>`, with a systemd unit.
  - It **must run as non-root**, with the user in the `video` and `input` groups.
  - The manifest is `app-builder.json`, with `store.permissions` flags: network, background_service, …
  - The first store release needs an on-device video and a maintainer's review.
- Reference: M5Stack's `examples/Rust_FrameBuffer_HelloWorld` (framebuffer + embedded-graphics + evdev).

## 3. Architecture

```
pocketops/                      Cargo workspace
  crates/
    pocketops-core/             no UI, no device deps, runs on any OS
      config/                   YAML schema + validation (serde + serde-saphyr), secret refs
      secrets/                  encrypted token store + unlock
      adapters/                 trait Source; proxmox, uptime_kuma,
                                prometheus (direct|grafana_proxy), alertmanager
      model/                    normalized state: Health, Node, Guest, Monitor, Alert, …
      poller/                   per-source schedule, backoff, staleness tracking
      portcheck/                lldpcli JSON + DHCP/VLAN + reachability vs expected map
    pocketops-fb/               CardputerZero frontend
      embedded-graphics widgets (status row, bar, list, detail pane, toast)
      backends: linuxfb (device, M10) | embedded-graphics-simulator off-screen
                display -> PNG previews + snapshot tests (no SDL/native libs)
      input: evdev (device, M10)
    pocketops-tui/              LATER: ratatui frontend for SSH/any Linux
  packaging/                    app-builder.json, systemd unit, .deb staging (AppBuilder template)
  examples/config/              example configs (single-node Proxmox, full stack, …)
```

- Frontends only ever **read a `Snapshot`** from core over a channel. They never call the network.
- Runtime and HTTP stack: decided at the start of M4 by comparing dependency trees (blocking `ureq` + `tungstenite` vs `tokio` + `reqwest`), under the rules in [`network-security.md`](network-security.md) and [`SECURITY.md`](../SECURITY.md).
- Crate versions and the Rust toolchain get pinned (`rust-toolchain.toml`, `Cargo.lock` committed) to the current stable at implementation time.

## 4. Adapters (v1)

| Adapter | Endpoint(s) | Auth | Feeds |
|---|---|---|---|
| `proxmox` | `/api2/json/cluster/resources`, `/nodes/{n}/status` | API token, role **PVEAuditor** | HOME, PROXMOX |
| `uptime_kuma` | `/metrics` (Prometheus text, Kuma 2.x). Verified against Kuma 2.1.3: `monitor_status` (1 up, 0 down, 2 pending, 3 maintenance), `monitor_response_time`, `monitor_cert_days_remaining`, `monitor_cert_is_valid`, all labelled with `monitor_id`; paused monitors are not exported. No status page, no socket.io (needs the admin login). If SSO (e.g. Authentik ForwardAuth) fronts Kuma, `/metrics` must bypass it; the API key protects it. | API key (Basic, empty user) | HOME, ALERTS |
| `prometheus` | `/api/v1/query`, either direct or `transport: grafana_proxy` (`/api/datasources/proxy/uid/<uid>/…`) | none / basic / bearer / Grafana Viewer SA token | HOME, K8S, custom rows |
| `alertmanager` | `/api/v2/alerts?active=true&silenced=false&inhibited=false&unprocessed=false`, direct (`url`) or `via` a `grafana_proxy` Prometheus source with the Alertmanager datasource's own `datasource_uid` (kube-prometheus-stack: `alertmanager`) | same as prometheus | ALERTS |

- Every adapter implements `Source { fn poll(&self) -> Result<Partial<Snapshot>> }`.
- Each source has a `stale_after` setting. Stale data is shown greyed out with its age, never as healthy.

## 5. Config (sketch)

```yaml
# ~/.config/pocketops/config.yaml
unlock: pin                     # pin | none (none only if no secrets)
sources:
  pve:
    type: proxmox
    url: https://pve.example.lan:8006
    token_id: pocketops@pve!ro
    token_secret: { secret: pve }   # resolved from encrypted store
    tls: { pin_sha256: "AB:CD:…" }  # for self-signed; never skip-verify
  kuma:  { type: uptime_kuma, url: https://status.example.lan, api_key: { secret: kuma } }
  prom:  { type: prometheus, url: https://grafana.example.lan, transport: grafana_proxy,
           datasource_uid: prometheus, token: { secret: grafana } }
  am:    { type: alertmanager, via: prom, datasource_uid: alertmanager }
screens: [home, alerts, proxmox, k8s, portcheck, console]
home:                           # user-defined rows; PromQL rows optional
  - { label: K3S, query: 'sum(kube_node_status_condition{condition="Ready",status="true"})', of: 3 }
k8s:                            # K8S screen rows; same row format as home
  - { label: PODS, query: 'sum(kube_pod_status_phase{phase=~"Pending|Failed|Unknown"})', warn_above: 0 }
  - { label: CERTS, query: 'min(certmanager_certificate_expiration_timestamp_seconds - time()) / 86400', warn_below: 14, crit_below: 3 }
portcheck:
  expected: /etc/pocketops/ports.yaml   # optional; generated (FirbLab: from Terraform) or hand-written
```

## 6. Security model
- **Threat:** the device is lost or stolen, or someone on the same Wi-Fi watches traffic.
- **Tokens:**
  - Stored in an encrypted file: Argon2id key derivation (64 MiB, 3 passes; fits the device's RAM) and XChaCha20-Poly1305 with the header as associated data ([spec](secret-store-format.md)). Unlocked with a PIN on the keyboard at app start and held only in memory. Created with the `pocketops-secrets` CLI from stdin.
  - The docs say plainly that **a short PIN only stops casual access**. The real control is that every token is read-only, scoped and revocable. The README includes a token-creation guide for each adapter.
- **TLS everywhere:**
  - System roots, an optional custom CA bundle, and optional per-source SHA-256 pinning for self-signed Proxmox.
  - There is **no** `insecure_skip_verify` option.
- **Runtime:**
  - Runs as a non-root systemd service and needs only `video` and `input` group membership.
  - Port check uses `lldpcli` (lldpd) and unprivileged sockets. Any capability it does need gets documented, not hidden behind sudo.
- **Dependencies:** `cargo-deny` (licenses, advisories, bans) and `cargo-audit` run in CI.
- Nothing is logged that contains a secret: config debug output redacts secret values; config only ever holds `{ secret: <name> }` references, never the values.

## 7. Screens & keys

HOME is a launcher (U3): a grid of tiles, one per screen the configured sources feed, then PORTCHECK, CONSOLE (with a device) and Setup, each with a health badge. Arrows move, Enter opens, Esc returns to HOME (from a screen's top level), number keys open tile N. `screens` in the config only orders the source tiles.

| Tile | Content |
|---|---|
| PROXMOX | Node bars (CPU/RAM/disk). Enter = guests list (state/CPU/RAM) |
| KUMA | Uptime Kuma monitors, problems first; Enter = detail |
| ALERTS | Alertmanager alerts, worst then newest first. Enter = detail |
| K8S | PromQL rows: HOME's `home.rows`, then `k8s.rows` (e.g. nodes Ready, pods not running, cert expiry) |
| PORTCHECK | LLDP switch/port, VLAN/subnet, gateway, reachability matrix, ✓/✗ vs expected |
| CONSOLE | Serial terminal (tio-style) over USB-UART |
| Setup | Opens the setup wizard |

Other keys: arrows (Fn+F/Z/X/C on the CardputerZero, or plain `f`/`z`/`x`/`c`) move and scroll · Enter open · Esc back · `s` open setup from HOME (asks the passphrase; the app restarts after saving) · Tab on the unlock screen opens setup on "Forgot your passphrase?" (start over without a wrong guess) · `r` refresh now (PORTCHECK: run a check; closed CONSOLE: retry) · `L` lock (wipes in-memory secrets) · Ctrl-Q quit to the launcher (not on an open CONSOLE, where Ctrl-T q leaves first).

## 8. Testing
- **core:** unit tests, plus adapter tests against recorded fixtures (wiremock) for each API version. Config validation has golden tests.
- **fb:** snapshot tests that render a fixed `Snapshot` into an in-memory `DrawTarget` and compare PNGs. Day-to-day development renders PNG previews (`--example render`) on the Mac. An interactive SDL window was dropped: it needs native libraries in CI for no real gain.
- **Device:** a manual checklist per release (fits the store's video requirement).

## 9. Build, CI, release
- **CI (GitLab first):** fmt, clippy `-D warnings`, test, cargo-deny/audit, then an aarch64 cross build (`cross`) and the .deb.
  - **To verify:** whether the FirbLab gitlab-runner executor/arch can run `cross` (it needs Docker).
- **Release:** a protected `vX.Y.Z` tag on `main` re-runs every gate, then publishes the .deb, its SHA-256 and a CycloneDX SBOM to the package registry (immutable per version) and creates the GitLab release ([releasing.md](releasing.md)).
- **Public repo:** a one-way copy on GitHub. `public:check` blocks private values in every pipeline; on `main`, `public:publish` (`scripts/publiccheck/publish.py`) copies the checked tree minus `.public-exclude` to a private GitLab copy that FirbLab push-mirrors to GitHub, and on a release tag it tags the matching public commit. GitHub Actions then builds that tag on an arm64 runner (`.github/workflows/release.yml`): tests, `.deb`, SBOM, build provenance, GitHub release. No GitHub credential is in GitLab CI. Design: `docs/superpowers/specs/2026-11-28-public-mirror-design.md` (private). Later: store submission (`store.source_repo` must be public).

## 10. Milestones (each = one reviewable change)
- **M0** Create the GitLab project: add `pocketops` to `locals.projects` (group_key `applications`) and `branch_protections` in `firblab/terraform/layers/03-gitlab-config/main.tf`. the operator runs plan/apply.
- **M1** Workspace skeleton, licenses, README, `rust-toolchain.toml`, CI (fmt/clippy/test/deny), and core config parsing plus validation.
- **M2** ✅ fb frontend: `Snapshot`/`Health` model in core, HOME screen + widgets, PNG preview example, snapshot tests.
- **M2.1–M2.5** ✅ Selectable HOME layouts (`home.layout`: auto, list, problems, tiles, chips, dense) over a structured `AreaStatus` model (label, health, metric, summary, details, since). Health urgency is `Ok < Warn < Unknown < Crit`. Snapshot tests cover every layout × state (problems, healthy, overflow, empty). Cycling layouts with a key and Enter-for-detail need the input loop (M10).
- **S1** ✅ Security baseline: `SECURITY.md` (threat model, rules, MR checklist), blocking Semgrep project rules + gitleaks in CI, property-based fuzz tests for every untrusted parser, `docs/network-security.md`, `scripts/ci-local.sh` gate.
- **M3** ✅ Secrets: `core::secrets` (Argon2id + XChaCha20-Poly1305 store, KDF costs bounded before derivation, header authenticated, plaintext zeroized; replaced the `age` crate, which pulled 190 crates and two RustSec advisories), `core::unlock` (pure state machine, backoff 5 s doubling to 5 min after two free attempts), UNLOCK screen, and the `pocketops-secrets` CLI (`set`/`remove`/`list`/`check`, values from stdin, `--passphrase-file` for automation, atomic 0600 writes).
- **M4.1** ✅ `core::net`: the single read-only HTTPS client (ureq =3.5.1 with our rustls connector; Mozilla roots, CA file or SHA-256 pin; limits; no redirects; proxy env ignored; typed safe errors) with 17 hostile-server tests.
- **M4.2** ✅ Proxmox adapter (`adapters::proxmox`): one `GET /api2/json/cluster/resources` with a `PVEAuditor` token; nodes, guests (templates skipped) and storage validated (ranges, control characters, length caps, entry cap); HOME area (`online/total`, cluster cpu/mem, warns on offline nodes and ≥90% mem/root/storage, critical when all nodes are down); errors become Unknown with a short reason. The test fixture is synthetic (PVE 9 format) and should be replaced with a sanitized recording from a real cluster.
- **M4.3** ✅ PROXMOX screen (`screens::proxmox`): one row per node with CPU, memory and root-disk meters (memory and root warn at ≥90%, CPU shown but not judged), then any storage that needs attention (≥90% or unavailable on an online node). Enter opens the selected node's guests (state, CPU, memory; stopped drawn as an outline, not a warning); Esc goes back. Long lists scroll with "N more above/below" lines dotted in the worst hidden health. Colours come from the same core rules as the HOME entry (`Node::health`, `ProxmoxStatus::storage_health`), and a property test checks the two never disagree. Unavailable storage on an online node now also warns on HOME. Snapshot tests cover 13 states; a property test checks nothing is ever drawn off-screen.
- **M5** ✅ Uptime Kuma adapter (`adapters::uptime_kuma`): one `GET /metrics` with a Kuma API key (Basic auth, empty user) through new `core::net::get_text`; a strict, bounded Prometheus text parser (`core::promtext`) that checks every line and keeps only `monitor_*`; monitors keyed by `monitor_id` (Kuma 1.x is reported as unsupported). HOME area: `up/total` (maintenance not counted), critical on any down, warns on pending or a *valid* certificate expiring within 14 days (an invalid certificate on an UP monitor means Kuma ignores TLS errors for it, so it is not flagged). Errors become Unknown with a short reason, including a hint when SSO redirects `/metrics`. Config: `api_key` is now required and `status_page` is gone. The test fixture is a sanitized recording from a real Kuma 2.1.3 (`scripts/sanitize-kuma-metrics.py`: keeps only `monitor_*`, replaces names, hosts and URLs, fails closed on leftovers).
- **M6** ~~Push adapter (Gotify, ntfy) + chime~~ **Moved to pocketops-pager** (2026-11-28), a separate app started after pocketops is complete; see [Future: pocketops-pager](#14-future-pocketops-pager). pocketops 0.3.0 removed the `gotify` and `ntfy` source types; a config that still uses one gets an error saying so.
- **M7** ✅ Prometheus and Alertmanager adapters (`adapters::prometheus`, `adapters::alertmanager`), direct or through Grafana's datasource proxy with a Viewer service-account token. Grafana's newer `/api/ds/query` is POST-only and pocketops never sends POST, so the GET proxy routes are used (still supported in Grafana 13). Prometheus: instant queries with validated results (Prometheus number syntax, series cap, cleaned labels); HOME rows show `value/of` (OK at or above, warning when short, critical at zero) and are Unknown on no data, NaN, several series or any error. Alertmanager: active-only alerts; `critical`/`page` critical, `warning` or any unknown severity a warning, `info`/`none` (Watchdog) never raises HOME; `since` is the age of the oldest problem (strict RFC 3339 parser). Config: `alertmanager.datasource_uid` (required with `via`, which must be a `grafana_proxy` source); datasource UIDs, Basic-auth user names and query lengths are validated. Fixtures are real kube-prometheus-stack 93.3.1 / Grafana 13.3.1 responses, sanitized by `scripts/sanitize-prometheus-json.py`. Confirmed in the FirbLab integration (2026-11-17): a Viewer token can use the Alertmanager proxy route (Prometheus and Alertmanager proxy routes 200, an admin-only route `/api/serviceaccounts/search` 403).
- **M7.1** ✅ ALERTS screen: list (severity dot, name, age; informational alerts outlined and never coloured; "NONE FIRING" banner when nothing raises HOME; hidden rows colour the "more" line) and detail (severity, firing time, full name, summary), held by the alert's content so a refresh can never switch it to another alert ("no longer firing" once resolved). K8S screen: `k8s.rows` in the HOME row format, judged by the same `row_area`; rows gained `warn_above`/`crit_above` (should stay low, e.g. pods not running) and `warn_below`/`crit_below` (should stay high, e.g. days to cert expiry) next to `of`. Limits are exclusive; validation allows one kind per row, finite numbers and warn before crit. `HomeRow` is now `QueryRow`. Snapshot tests for every state and property tests that neither screen draws off-screen.
- **M8.1** ✅ PORTCHECK core (`core::portcheck`, format and checks in [portcheck.md](portcheck.md)): the expected map (`ports.yaml` v1: VLANs with subnet, gateway and reach checks; ports matched exactly on the LLDP switch and port names), `lldpcli -f json0` and `ip -j` parsers (json0 shape taken from lldpd's own tests and `display.c`), a safe tool runner (absolute path, no shell, empty environment, 256 KiB / 5 s, Semgrep bans `Command::new` elsewhere), TCP probes pinned to the wired interface with `SO_BINDTODEVICE` (never run unpinned; IP targets only, no DNS), and verdicts (link, switch, VLAN incl. advertised PVID, gateway, tagged VLANs when advertised, reach; a reset on an expected-blocked target warns that the zone policy let it through). Config: `portcheck.interface` (default `eth0`, validated). New dependency: `socket2` (=0.6.5, no new transitive crates). Still to capture: a real UniFi LLDP sample, to confirm the switch and port names the map must use and whether VLANs are advertised.
- **M8.2** ✅ PORTCHECK screen: verdict banner (only when something was compared with a map; the report now records `with_map`, so a passing link alone never reads as a match), rows led by the result, Enter for the full line, CHECKING... with the previous result kept, a `MAP` line when the map is unusable. Snapshot tests for every state and an off-screen property test.
- **M9.1** ✅ CONSOLE core (`core::console`, [console.md](console.md)): the one interactive feature, by decision (SECURITY.md rule 1 amended): sends only typed keys, nothing on open, never answers terminal queries, BREAK behind a confirm, nothing logged, lock wipes screen and scrollback, exists only when configured. Serial port via `rustix` termios (raw 8N1, no flow control, `NOCTTY`, exclusive `TIOCEXCL`, 100 ms reads); 80×24 grid with 500-line scrollback on `vte` (VT100 subset, counts clamped, OSC/DCS ignored, fuzz-tested); keys to VT100 bytes with tio's Ctrl-T prefix (`q`, `1`-`9`, `l`, `b`+`y`). Config `console: {device, baud}` with device paths limited to serial devices. New dependencies: `rustix` =1.1.6, `vte` =0.15.0 (+ `linux-raw-sys`, `errno`, `arrayvec`); `serialport` was ruled out (MPL-2.0, not on the licence allowlist).
- **M9.2** ✅ CONSOLE screen, both fits by decision: **Zoom** (default, 53×15 in 6×10, following the cursor's half-line and rows) and **Full** (all 80×24 in 4×6), toggled with Ctrl-T `z`; Ctrl-T Page Up/Down page through scrollback and typing returns to live. Header: device and baud, amber TX, `back N`, and the Ctrl-T menu or an amber SEND BREAK? while waiting. Amber underline cursor; non-Latin-1 shown as `?`. Snapshot tests for every state and an off-screen property test over arbitrary device output.
- **M10** On the device, in four parts, from facts gathered on hardware ([device-cardputer-zero.md](device-cardputer-zero.md): display, keyboard model verified against M5Stack's driver source, how the vendor launcher runs apps):
  - **M10.1** ✅ Device I/O (`fb::frame`, `fb::input`, `fb::device`): an in-memory RGB565 frame written to `/dev/fb_lcd` in one write, after sysfs confirms the 320×170/16 bpp/stride 640 panel; the keyboard read under an exclusive `EVIOCGRAB` (opening fails rather than read ungrabbed); key codes to keys with M5Stack's 32-entry Sym table (the Sym layer emits repurposed codes), the Fn layer as the driver delivers it, Shift/Ctrl tracked, Alt combinations dropped. New dependency `evdev` (Linux only). The Linux-only keyboard code first compiles in CI (a local aarch64 check needs the cross toolchain, M10.3).
  - **M10.2a** ✅ App core (`pocketops` crate, `app` and `sources`): a portable state machine (events in, commands out, a frame drawn on demand; no I/O, no secrets) covering unlock/lock, screen routing and keys, PORTCHECK and CONSOLE flows; `sources::fetch` reads one source into an update (missing secrets and errors become Unknown entries). Staleness: new `refresh` config (`every` default 60 s, `stale_after` default 3×, per-source overrides); data past `stale_after`, or after a failed read, shows as STALE with its age and is never healthy; detail screens show the failure, not old data. Lock forgets everything shown and ignores late updates. Detail screens use the first source of their type; Gotify/ntfy aren't read (push alerts later moved to pocketops-pager, §14).
  - **M10.2b** ✅ The shell (`pocketops::shell`) and the `pocketops` binary: config and store paths (`--config`/`--store`, default `$XDG_CONFIG_HOME` or `~/.config/pocketops/`); threads: grabbed keyboard (Linux), one refresh worker per source (`r` wakes them; lock stops them and they're joined off the main loop, the store dropped after the last one), unlock and PORTCHECK on short-lived threads (the expected map re-read per check), CONSOLE reader on a cloned port handle; a portable main loop (1 s tick, redraw only when changed, a blank screen on quit) tested on the Mac with a recording display; clock from `jiff` (system timezone). Ctrl-Q quits. New dependency: `jiff` (+ `jiff-core`). The Linux-only `run` (device open, keyboard thread) first compiles in CI.
  - **M10.3** ✅ Packaging (`packaging/`): an arm64 `.deb` with `/usr/bin/pocketops`, the launch wrapper `/usr/lib/pocketops/launch` (a sandboxed `systemd-run --user` unit; the filesystem is fully read-only to pocketops since it writes nothing), the APPLaunch desktop entry and a 100×100 RGBA icon generated from code (`fb::icon`, a dependency-free PNG writer; a test regenerates and compares it). `build-deb.sh` refuses a binary that isn't AArch64 or needs glibc newer than the device's 2.41, and uses the commit time for reproducible timestamps. CI `package:deb` builds with Debian trixie's own aarch64 cross toolchain (same release and glibc as the device) and keeps the `.deb` and its SHA-256 as artifacts. Release profile: thin LTO, one codegen unit, stripped.
  - **M10.4** On the device. ✅ First install and launch (2026-11-17, see [device-cardputer-zero.md](device-cardputer-zero.md#first-install-2026-11-17)): display, grabbed keyboard, sandboxed user unit, launcher hand-off and quit all work on hardware. ✅ Real sources and an encrypted store (2026-11-18): Proxmox, Uptime Kuma, Prometheus and Alertmanager show live data after unlock, on a device installed and configured by the FirbLab playbook (section 11; what the managed setup found on the device is in [device-cardputer-zero.md](device-cardputer-zero.md#firblab-managed-setup-2026-11-1718)). Still to do: PORTCHECK on a real switch port (lldpd is now installed, receive-only), and CONSOLE with a USB serial adapter. The tagged release pipeline is built ([releasing.md](releasing.md)); its first run is the first tag.
- **M11** ✅ (device checklist passed 2026-11-21: `scripts/device-test.sh` 10/10, items 5, 11 and 13 by hand, 3 by tests) Setup wizard: configure pocketops for any lab, on the device or with `pocketops setup` over SSH, without writing YAML or installing Rust (design: `docs/superpowers/specs/2026-11-18-setup-wizard-design.md`; plan: `docs/superpowers/plans/2026-11-18-setup-wizard.md`). Admin credentials never touch the device; the normal run stays read-only.
  - **M11.1** ✅ Core: the config is written back as YAML (`Config::to_yaml`, defaults left out); new passphrases need at least 8 characters (`secrets::check_new_passphrase`, also in `pocketops-secrets`; never checked at unlock); `setup::persist` saves safely (a `flock` on `.setup.lock`, nothing written unless the pair validates and the store has every secret, `.bak` copies, `0600` files in a `0700` dir, the store renamed before the config); `setup::draft` holds sources, secrets and screens and carries over what the wizard doesn't edit.
  - **M11.2** ✅ Wizard state machine (`setup::wizard`: fresh setup, editing behind the passphrase, repair or start over for a broken config; one question at a time, no secret ever in a question; Back never crosses into another source's steps) and connection tests (`setup::probe`: the adapters' own calls; an untrusted certificate's fingerprint read through the existing pin verifier with no request sent; pin only after the user confirms the fingerprint; a warning for a Proxmox token beyond `*.Audit` or a Grafana token that can write). **M11.3** ✅ `pocketops setup` over SSH: the wizard in a terminal (tokens read without echo, never printed; the setup lock taken at start; `/back`, `/quit`; refuses without a terminal and says to use `ssh -t`); a forgotten passphrase can start over; a store missing tokens is repaired before editing; a save that stopped halfway says so (exit 1). **M11.4** ✅ On-device wizard (`pocketops --setup`, SETUP screens in `pocketops-fb`: lists, checklists, a text field, masked tokens with Tab to show the last 4, the fingerprint in full; tests, unlock and save run on threads and keys pressed meanwhile are dropped). The normal run exits 10 (open setup) for HOME's `s`, a missing or broken config, a missing store, or a store that lacks secrets after unlocking; `--setup` exits 0 saved, 11 left with a config that still runs, 12 nothing to run (the launch script then returns to the launcher, so the app and setup never loop). **M11.5** ✅ `packaging/launch` runs the read-only unit unchanged; on exit 10 it starts `pocketops --setup` as a second fixed-name unit, `pocketops-setup`, with the same properties plus `ReadWritePaths=$HOME/.config/pocketops` (made `0700` first; a home path with whitespace refuses setup), then runs the app again after 0 or 11 and returns to the launcher after 12 or an error, at most 3 setups per launch (`packaging/test-launch.sh`, a stub `systemd-run`, in CI `packaging:launch` and `ci-local.sh`). The `.deb` ships `/usr/bin/pocketops-secrets`. Device checklist in `docs/device-cardputer-zero.md`. Tab on the unlock screen exits 13 and the launch script starts `pocketops --setup --forgot`, which opens on "Forgot your passphrase?" (enter it, start over, quit) instead of asking for the passphrase first (found on the device: reaching start over took a deliberately wrong passphrase).
- **UI** UI overhaul, in parts, each with its own mock-up and design. Part 1 (design: `docs/superpowers/specs/2026-11-21-home-launcher-design.md`; plan: `docs/superpowers/plans/2026-11-21-home-launcher.md`; reference look: `docs/superpowers/specs/assets/2026-11-21-home-spike.html`): HOME becomes a launcher of source icons with health badges, plus a KUMA screen.
  - **U1** ✅ Visual foundation: JetBrains Mono 2.304 (OFL 1.1, `assets/fonts`, licence shipped in the `.deb`) and seven line icons rasterized by the dev-only `tools/assetgen` into anti-aliased tables in `pocketops-fb` (nothing rasterized at runtime; CI `assets:check` fails on a stale table); `ui::text` (width, fit with an ellipsis, wrap, aligned draw, icons, blended over a known background); `theme::ui` palette and `ui_health`; `ui::frame` top bar and key-hint footer.
  - **U2** ✅ KUMA screen (`screens::kuma`, the first screen in the new style): every monitor, down, pending, unknown, certificate warnings, up, maintenance (outlined); the most useful fact on the right (`down`, `pending`, `cert 9d`, response time, `maint`); an ALL UP banner; "N more" lines in the worst hidden health; detail by monitor id (status, response, certificate, type, target; "no longer reported" if it disappears). The adapter now keeps each monitor's type and target (`monitor_type`, `monitor_url` or `hostname:port`; cleaned, capped). New `kuma` screen in the config (needs an `uptime_kuma` source).
  - **U3** ✅ HOME launcher (`core::launcher`, `screens::launcher`): tiles follow the sources (`screens` only orders them; `home.layout` is still read and ignored); badges from the same data the screen uses (grey while waiting, stale or failed; a count of problem items when it warns or fails); a summary line that leads with problems and never says "All good" while a source is unknown; arrows, Enter, number keys, Esc back to HOME with the selection kept; the old layouts and `v` removed; K8S also lists HOME's PromQL rows. Setup asks no screens question, only "Add a serial console?" when a USB adapter is plugged in (built-in `ttyS*`/`ttyAMA*` ports don't count; the edit menu lists every port), and its review shows the console instead of a screens line. Device harness scenario `home`.
  - **U4** Detail screens in the new look (design: `docs/superpowers/specs/2026-11-22-detail-restyle-design.md`; plan: `docs/superpowers/plans/2026-11-22-detail-restyle.md`): PROXMOX, ALERTS, K8S and PORTCHECK drawn on `ui::list` (the row pieces lifted out of KUMA, whose snapshots stayed identical) with the shared top bar and key-hint footer; titles lose the number prefix; detail pages show the full name in the body and wrap at word boundaries; multi-character footer keys get a pixel between glyphs. CONSOLE keeps its terminal grid until the unlock/setup part. Device harness scenario `details`.
  - **U5** One PIN entry (design: `docs/superpowers/specs/2026-11-22-one-pin-design.md`; plan: `docs/superpowers/plans/2026-11-22-one-pin.md`): the store key (Argon2id output with its salt and costs, never the PIN) is handed between the app and setup through the session keyring (`pocketops::handoff`, `linux-keyutils =0.2.5`): possessor-only, 60 s timeout, invalidated when read. A repair or an edit asks for the PIN once; setup saves with the key, keeping the salt so the same PIN opens the store. Device harness: `missing-token` and `store-removed` type the PIN once and check the app comes back unlocked.
  - **Idle** Screen off and auto-lock (design: `docs/superpowers/specs/2026-11-23-idle-screen-off-design.md`; plan: `docs/superpowers/plans/2026-11-23-idle-screen-off.md`). Measured on battery: about 1,130 mW with the screen off and 1,350 mW on, the same on a stock image; pocketops' polling and redraws cost nothing visible. The screen now turns off after the launcher's `dark_time` (`~/.config/cardputerzero/config.json`, seconds; 30 if unset, `0` never) and the waking key is consumed; `idle.lock_after` (default 600 s) locks an untouched device. The backlight level found at start is restored on every exit.
  - **U6** Unlock, setup and Console in the new look (design: `docs/superpowers/specs/2026-11-22-unlock-setup-restyle-design.md`; plan: `docs/superpowers/plans/2026-11-22-unlock-setup-restyle.md`): unlock on the shared frame with dots in a rounded box and `tab forgot?` instead of "Tab setup"; the setup wizard's questions and help wrapped at word boundaries, options as rows with drawn checkboxes, entry in a rounded box, keycap hints; CONSOLE's top bar (`Console · device · baud`) over the unchanged 80×24 grid. The old pixel fonts, header and row helpers are gone; `widgets` keeps only the scroll window and the compact age.

## 11. FirbLab integration (separate track, in the firblab repo)
Status 2026-11-18: items 2, 4 and 5 are done and pocketops runs on the device with real data; items 1 and 3 remain. Everything lives in the firblab repo (MRs !117–!126 there).
1. Admin SSID, VLAN 70 (Layer 00). **Open.** Until then the device is a DHCP client on the Default LAN (VLAN 1). The SSID's zone policies must allow the three destinations pocketops reads: Proxmox `:8006` on pve-01, Traefik `:443` for Uptime Kuma, the K3s Traefik `:443` for Grafana.
2. ✅ Read-only tokens, written to Vault under `secret/services/pocketops/`:
   - **Proxmox**: Ansible playbook `proxmox-readonly-token-setup.yml -e consumer=pocketops`, not Terraform. FirbLab's Terraform token can't create users or grant roles (no `User.Modify`/`Permissions.Modify`), and giving it those rights would let it grant itself anything. User `pocketops@pve` (PVE realm, no password, token only), token `pocketops@pve!pocketops-token` with privilege separation and `PVEAuditor` on `/` for user and token; the play fails if either holds any other role.
   - **Grafana**: new Terraform layer `09-grafana-config`, service account `pocketops` with role Viewer and a token; the datasource UIDs are looked up at plan time.
   - **Uptime Kuma**: an API key made in Kuma's UI (Kuma has no API for creating keys), seeded into Vault once by hand.
   - **Gotify**: none; push alerts moved to pocketops-pager (no read-only Gotify token exists).
3. Layer 00 output: the expected switch-port map, which becomes `ports.yaml`. **Open.** PORTCHECK runs without a map meanwhile.
4. ✅ Ansible role `pocketops` and playbook `pocketops-deploy.yml` (run with `-K`: the device user's sudo needs a password):
   - device baseline: kernel-hold guard (refuses to upgrade without the hold, checks the kernel packages didn't change, never unholds); `apt upgrade` only; Raspberry Pi Connect purged; autoremove; `lldpd` receive-only (`-r`, checked with `lldpcli`); user in `video`, `input`, `dialout`, `_lldpd`; the Pi OS first-boot sshd drop-in removed and `sshd -T` checked; AppArmor enabled with `lsm=apparmor` in `cmdline.txt` and the Wi-Fi country set (one reboot, then verified);
   - installs the **pinned** .deb, SHA-256 checked on the controller and the device;
   - renders `config.yaml` from inventory, with the Proxmox cluster CA as `tls.ca_file`;
   - `--tags secrets` builds the store on the controller: each value is piped `vault kv get | pocketops-secrets set`, the PIN is typed at run time and passed through a pipe, and `pocketops-secrets check` runs before the encrypted file is copied. FirbLab chose a 6-digit PIN (see section 13).
5. ✅ Device onboarding: inventory `handhelds` group (strict SSH host-key checking, unlike FirbLab's lab VMs), `common` + `hardening` with AIDE off (512 MB).

## 12. Open questions
1. ~~Uptime Kuma read API~~ resolved in M5: `/metrics` with an API key.
2. ~~Background chiming while another app owns the screen~~ moved to pocketops-pager (§14), which runs as its own user service.
3. Can the gitlab-runner do aarch64 cross builds?
4. Ethernet on the CardputerZero: present? If not, PORTCHECK needs a USB-Ethernet dongle (document supported chipsets). PORTCHECK works with any wired interface name (`portcheck.interface`).
5. ~~The FirbLab Proxmox path~~ resolved in the integration track: direct `:8006` to one node (pve-01; the cluster API reports every node), with the PVE cluster CA as `tls.ca_file`.

## 13. Design note: quick re-unlock (proposal, not implemented)
**Why:** typing a passphrase on the CardputerZero's keyboard at every launch is slow, so FirbLab chose a 6-digit store PIN instead. That trades T2 in `SECURITY.md` (a copied store is guessed offline; a 6-digit PIN falls in hours even at 64 MiB per Argon2id guess) for convenience. A quick re-unlock would let the store keep a strong passphrase and still make day-to-day unlocks short.

**Idea:** after one full passphrase unlock, the user sets a short quick PIN. pocketops keeps the store key (or the decrypted tokens) wrapped under a key derived from the quick PIN, **only in memory**, for a limited time. Unlocking within that time needs only the quick PIN; a few wrong quick PINs (say 3) or the timeout wipe the wrapped key, and the full passphrase is required again.

**Where the wrapped key lives**, in order of preference:
1. **In the running process**, for `L` lock and re-unlock without quitting: the simplest, with no new dependency or OS feature. It doesn't help after Ctrl-Q.
2. **The kernel keyring** (a user key with a timeout), to survive Ctrl-Q until reboot or timeout: never on disk, but readable by any process of the same user, and the transient `systemd-run --user` unit's keyring mode must be checked. It needs a keyring API without `unsafe` (a new dependency to vet).
3. A resident agent process: rejected, since a background service adds attack surface and breaks the launcher model.

**Threat-model effect:**
- **T2 (copied store):** back to passphrase strength, because the quick-PIN material never touches the disk.
- **T1 / T3 (device in someone's hands):** while a quick-unlock window is open, an attacker gets the quick-PIN attempts (3) before the full passphrase is needed. That's weaker than today's backoff only during the window, so the window should be short (hours) and the `L` lock should optionally wipe it.
- **Out of scope as now:** root on the running device can read either location.

**Before implementing:** decide the window length and attempt limit, check the systemd keyring behaviour on the device, and add `SECURITY.md` entries and tests (attempt counter, timeout, wipe on lock).

## 14. Future: pocketops-pager

Push alerts left pocketops on 2026-11-28 and become a separate app, started
once pocketops is complete. pocketops stays read-only status with no push
credential. What is already decided:

- **What it is for:** away from the desk, with the device on you, it chimes
  when something critical fires. The details stay on pocketops' ALERTS
  screen.
- **Shape:** a small program run as a sandboxed user service, separate from
  pocketops. Its only credential is a pager token; it never touches the
  pocketops store, reaches only the alert server, has no screen, and plays
  the chime on the device's speaker. It works whatever app is on screen and
  survives reboots. A pager mode inside pocketops was rejected: it would only
  work while pocketops is open.
- **Source: ntfy**, with a read-only access rule on one topic, so the
  read-only credential rule holds. Gotify was rejected: its client tokens can
  delete messages and it has no read-only token.
- **Order:** FirbLab first (deploy ntfy; route critical Alertmanager alerts
  to it, checking how Alertmanager's webhook reaches ntfy; Uptime Kuma can
  send to ntfy natively), then the app.
