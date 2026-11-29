# Security

pocketops holds homelab credentials on a small pocket computer that is easy to
lose, and talks to infrastructure people care about. Security is a design
requirement for every change, not a later phase. This document is the
contract: the threat model, the rules that follow from it, and the checklist
every merge request must pass.

## Reporting a vulnerability

Please do not open a public issue. Report privately on GitHub: the
repository's **Security** tab → **Report a vulnerability** (GitHub's private
vulnerability reporting), with steps to reproduce. We aim to acknowledge within 7 days and to fix or mitigate
confirmed issues before disclosing them. Credit is given unless you ask
otherwise.

## What pocketops protects

| Asset | Why it matters |
|---|---|
| API tokens (Proxmox, Grafana, Uptime Kuma, Prometheus) | Access to the lab, even if read-only |
| Lab topology and status | Hostnames, IPs, what is down: useful for reconnaissance |
| The device itself | It sits on the lab network |

## Threat model

| # | Threat | Mitigation | Where |
|---|---|---|---|
| T1 | **Lost or stolen device** | Tokens are encrypted at rest (Argon2id + XChaCha20-Poly1305) and live in memory only after unlock. Locking (the `L` key, wired up in M10) wipes them, and an untouched unlocked device locks itself after `idle.lock_after` (default 10 minutes; `0` turns it off). The screen turns off after the device's own timeout; the key that wakes it is never acted on. Tokens are read-only and revocable, so the worst case is leaked status, never control. | `core::secrets`, `docs/secret-store-format.md` |
| T2 | **Store file copied off the device** (offline guessing) | Argon2id at 64 MiB per guess. The docs say plainly that a short PIN only stops casual access, and recommend a passphrase. A new or changed passphrase needs at least 8 characters (`pocketops-secrets` and the setup wizard enforce it; existing stores still unlock). When setup saves, the previous store (old passphrase, removed tokens) is deleted once the new pair is in place; only `config.yaml.bak`, which holds no secrets, is kept. Read-only tokens limit the damage. A quick re-unlock that would keep a strong passphrase without typing it every launch is sketched in `docs/design.md` section 13. | `SECURITY.md`, README |
| T3 | **Guessing on the device** | Backoff after two wrong attempts: 5 s, doubling, capped at 5 min. | `core::unlock` |
| T4 | **Hostile network** (MITM on Wi-Fi) | TLS only, no `http://`, no option to skip verification. Optional certificate pinning for self-signed hosts. rustls, never OpenSSL (banned in `deny.toml`). | `core::config` validation, `core::net`, `docs/network-security.md`, `tests/net.rs` |
| T5 | **Malicious or compromised server** sending crafted responses | Response size limits, timeouts, strict typed parsing, no following redirects to other hosts, no response content in error messages that could carry secrets. | `core::net` (limits, no redirects, typed errors), `tests/net.rs` hostile-server tests |
| T6 | **Crafted local input** (config file, store file) | Strict parsing with unknown keys rejected, size limits, KDF costs bounded *before* derivation, every-byte tamper tests, property-based fuzz tests that assert no panics. | `core::config`, `core::secrets`; proptest fuzz tests in `crates/pocketops-core/tests/fuzz_config.rs` and the `fuzz` test modules of `secrets`, `unlock` and `widgets` |
| T7 | **Secrets leaking through logs, errors or the screen** | Secret values are `SecretString` (zeroized, redacted `Debug`). The config holds only secret *names*. The unlock screen sees only the typed-character count. A Semgrep rule bans `expose_secret()` inside formatting macros. | `core`, `.semgrep/` |
| T8 | **Supply chain** (malicious or vulnerable dependency) | Minimal dependency tree (about 110 crates). `cargo deny` and `cargo audit` on every pipeline, blocking. crates.io only, no git deps, no wildcards, license allowlist, explicit bans. `Cargo.lock` and the toolchain are pinned, and so are CI images. | `deny.toml`, `.gitlab-ci.yml`, `rust-toolchain.toml` |
| T9 | **Secrets committed to the repo** | gitleaks scans every pipeline, blocking. `.gitignore` excludes `config.yaml` and `*.store`. | `.gitlab-ci.yml`, `.gitignore` |
| T10 | **Memory-safety bugs** | `unsafe` is forbidden workspace-wide, and clippy pedantic is set to `-D warnings`. | `Cargo.toml` lints |
| T11 | **The device OS** (other processes, privilege) | Runs as a non-root systemd service with sandboxing; see "Device hardening" below. The store key handed between the app and setup waits in the session keyring, possessor-only, for at most 60 s ("One PIN entry"). | M10, U5 |
| T12 | **Tampered release** | Releases come only from the tag pipeline: `v*` tags are protected (maintainers only, Terraform), a tag must match the Cargo.toml version and sit on `main`, and every gate runs again first. The `.deb`, its SHA-256 and a CycloneDX SBOM go to the package registry once, never overwritten. The SHA-256 is pinned in FirbLab inventory and checked on the controller and on the device. Package timestamps come from the commit (`SOURCE_DATE_EPOCH`). The public GitHub releases are a second, separate build: `public:publish` tags only the public commit whose tree matches the tagged private commit, and the GitHub workflow refuses a tag that doesn't match `Cargo.toml` or isn't on `main`, builds with the repo's own pins and SHA-pinned actions using only its per-run token, and attaches signed build provenance. **Not yet:** a signature on the GitLab build, and a check that the two builds are byte-identical. | `.gitlab-ci.yml`, `packaging/release.sh`, `docs/releasing.md` |
| T13 | **External programs and what they print** (PORTCHECK runs `lldpcli` and `ip`; a switch controls what LLDP reports) | Programs start only through `core::portcheck::tools::run`: absolute path, argument list (no shell), empty environment, stdin closed, stderr discarded, output capped at 256 KiB and killed after 5 s. A Semgrep rule bans `Command::new` anywhere else. Interface names are validated before use as arguments. Output is parsed strictly with fuzz tests, and switch-supplied names are cleaned of control characters and capped. Errors never quote tool output. | `core::portcheck`, `.semgrep/` |
| T14 | **PORTCHECK probes leaving over the wrong interface** (a false ✓ via the Wi-Fi) | Each probe is pinned to the wired interface with `SO_BINDTODEVICE`; if pinning fails the probe reports an error and never runs unpinned. Targets are IP addresses only, so no DNS lookup can leave over another interface. Probes are plain TCP connects that send no data. | `core::portcheck::probe`, `docs/portcheck.md` |
| T15 | **A hostile device on the serial line** (a compromised box sending crafted output) | Output is parsed by `vte` into a fixed 80×24 grid: counts clamped, scrollback capped at 500 lines, only a VT100 subset acted on. Queries (cursor position, device attributes) are never answered and OSC/DCS strings (titles, clipboard) do nothing, so the device can't make pocketops send anything. Fuzz tests assert no panics and a cursor always on the grid. | `core::console::term` |
| T16 | **Console contents and misuse** (config dumps on screen, an unattended device left in a console) | Nothing from the console is logged or written to disk. Locking wipes the screen, scrollback and any half-typed command; the port is opened exclusively (`TIOCEXCL`) and never as the controlling terminal. The device path is limited to serial devices in config. CONSOLE exists only when configured. | `core::console`, `core::config` |

**Out of scope:** an attacker with root on the unlocked, running device can
read process memory. Physical attacks on a running, unlocked device are out of
scope too. Lock the device when you're not using it.

## Rules

1. **Read-only only.** No adapter may perform a write or action against a lab
   service. Token setup guides grant read-only roles (for example Proxmox
   `PVEAuditor`, a Grafana Viewer). **The one exception is CONSOLE**, an
   interactive serial terminal for recovery work: it sends only keys the
   user types, over a cable the user plugged in, and nothing on its own (no
   answers to terminal queries, nothing on open; BREAK needs a confirm). It
   uses no stored credentials and exists only when configured. No other
   feature may send to a lab system.
2. **No `unsafe`.** Enforced by the `unsafe_code = "forbid"` lint.
3. **TLS everywhere, verification always on.** No option to disable it.
   Self-signed certificates are handled by pinning, not by skipping checks.
4. **Secrets never leave `SecretString` except at the point of use** (an
   HTTP header or the KDF input). They are never formatted, logged, displayed
   or written in plaintext.
5. **Bound everything you read**: file size, response size, time, KDF cost,
   and number of entries.
6. **Errors are safe to show**: they name the problem, never echo secret or
   untrusted content verbatim.
7. **Every new parser of untrusted input gets property-based fuzz tests**
   asserting that it never panics.
8. **New dependencies are justified** in the merge request: what they do, why
   we can't do without them, and how many crates they add. Prefer small,
   audited crates such as RustCrypto and rustls.
9. **External programs only through `core::portcheck::tools::run`**: absolute
   path, no shell, empty environment, bounded output and time. Enforced by
   Semgrep.

## Merge-request security checklist

Every MR must meet all of these before it merges. Reviewers check them.

- [ ] `bash scripts/ci-local.sh` passes (toolchain, fmt, clippy, tests,
      cargo deny, cargo audit, Semgrep, gitleaks)
- [ ] No new write or action capability against any lab service (CONSOLE
      sends only typed keys; see rule 1)
- [ ] Secrets handled only as `SecretString`; none in logs, errors, `Debug`,
      the screen or test fixtures
- [ ] Untrusted input is size- and time-bounded and parsed strictly, with
      fuzz or property tests added for new parsers
- [ ] Network code follows `docs/network-security.md`
- [ ] New dependencies justified, with the crate count noted, and
      `cargo deny` clean
- [ ] Threat model updated if the change adds an asset, input or capability

## Device hardening (M10)

On the CardputerZero, apps are started by the vendor launcher (APPLaunch) as
the logged-in user, not by systemd (`docs/device-cardputer-zero.md`). The
kernel has no Landlock, AppArmor or SELinux enabled, so pocketops can't
restrict its own file access; unprivileged user namespaces are allowed, so
systemd can sandbox a **user** service. The launcher entry runs
`/usr/lib/pocketops/launch` ([`packaging/launch`](packaging/launch)), which
starts pocketops as a transient, sandboxed user unit and waits for it:

```sh
systemd-run --user --wait --pipe --collect --quiet --unit=pocketops \
  -p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=read-only \
  -p PrivateTmp=yes -p "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK" \
  -p RestrictNamespaces=yes -p RestrictRealtime=yes -p LockPersonality=yes \
  -p MemoryDenyWriteExecute=yes -p SystemCallFilter=@system-service \
  -p SystemCallArchitectures=native -p UMask=0077 /usr/bin/pocketops
```

The normal run writes nothing (config and store are only read, nothing is
logged), so the whole filesystem is read-only to it. The fixed unit name
stops a second copy from starting. It also starts pocketops with a clean environment and no file descriptors
inherited from the launcher. A user unit can't use `DeviceAllow` or limit
capabilities (a non-root user has none to drop): which devices pocketops can
open is decided by group membership, `video` (screen), `input` (keyboard),
`dialout` (CONSOLE) and `_lldpd` (PORTCHECK). The keyboard is grabbed
exclusively while pocketops runs (`fb::device::Keyboard`), so keys never
reach the launcher, a text console or `SysRq`.

### The setup unit (M11.5)

The setup wizard writes the config and the store, so it never runs inside
the read-only unit. When pocketops exits with code 10 ("open setup": no
config, a broken one, `s` on HOME) or 13 (Tab on the unlock screen, which
adds `--forgot`), the launch script starts `pocketops --setup` as a second
fixed-name unit,
`pocketops-setup`, with **the same properties plus one**:

```sh
  -p ReadWritePaths=$HOME/.config/pocketops
```

- It can write that directory and nothing else. The launch script creates
  it (`0700`) first, because `ReadWritePaths` needs it to exist; the path is
  expanded by the script, and a home path with whitespace refuses setup
  rather than grant a different path.
- It keeps the network (`AF_INET`/`AF_INET6`) for connection tests, which go
  through the same hardened client as the normal run.
- The read-only app can't reach the setup screens: only the launch script
  starts that unit, and only after the app has exited.
- After setup exits 0 (saved) or 11 (left; the config still runs), the
  launch script starts the normal unit again; 12 (nothing to run) or an
  error goes back to the launcher. Setup runs at most 3 times per launch.
- Tab on the unlock screen opens setup on "Forgot your passphrase?" without
  asking for it (enter it after all, start over, or quit), so the device is
  never stuck. Whoever holds the device can therefore start over and
  replace the setup, but can't read a token: the store stays encrypted and
  editing still needs the passphrase. Starting over does destroy the old
  tokens (only `config.yaml.bak` is kept; the old store is deleted once the
  new one is saved, or once the new config is saved if it has no sources),
  so this is a denial of service, not a disclosure; the
  tokens are revocable and can be entered again.
- `pocketops setup` over SSH runs as the logged-in user, outside any unit:
  that shell already has the same access. It uses the same lock and atomic
  writes.

### One PIN entry (U5)

The app and setup are separate units, so each used to ask for the PIN: a
repair took three entries. Now the process that unlocked the store hands
the **store key** to the next one through the kernel session keyring
(`pocketops::handoff`):

- What moves is the Argon2id output with its salt and KDF costs
  (`core::secrets::StoreKey`), never the PIN or passphrase. Holding it is
  equivalent to holding the unlocked store, which that process already has.
- Both units inherit the user manager's session keyring (`KeyringMode=`
  defaults to `inherit` for user services; `@system-service` includes
  `@keyring`). The key is added with possessor-only permissions, so only
  processes sharing that keyring (the user manager's children) can read it;
  an SSH login has its own session keyring and can't.
- It expires after 60 seconds if nobody takes it, is invalidated as soon as
  it is read, and never reaches disk. A key that doesn't open the current
  store (another store, a changed passphrase) is ignored, and the PIN is
  asked as usual.
- It is offered only when the app exits to setup after unlocking (a repair
  or `s`), and by setup after a save. `L` drops the app's key; Tab
  (forgotten passphrase) and setup over SSH hand nothing over.
- A save sealed with a handed-over key keeps its salt and costs with a fresh
  nonce (`docs/secret-store-format.md`).

The unit's `systemd-analyze --user security pocketops-setup.service` score
is recorded with the device checklist (`docs/device-cardputer-zero.md`).

If Landlock becomes available (enabled on the kernel command line by the
Ansible role), pocketops can add its own file restrictions on top.

Releases ship with an SBOM (CycloneDX), a signature over the `.deb` and its
checksum, and a reproducible-build recipe so anyone can verify that the binary
matches the tagged source.
