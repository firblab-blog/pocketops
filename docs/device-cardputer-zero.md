# M5Stack CardputerZero: device facts

What the device backend (M10) codes against, from `scripts/device-survey.sh`
and `scripts/device-keys.py` run on a stock unit (2026-11-17). Re-run the survey after OS or launcher
updates and update this page.

## Hardware and OS

| | |
|---|---|
| Board | Raspberry Pi Compute Module 0 Rev 1.0, arm64 |
| OS | Debian GNU/Linux 13 (trixie), Raspberry Pi kernel 6.18 (`+rpt-rpi-v8`) |
| libc | glibc 2.41 |
| Memory | 352 MB visible, about 117 MB available with the vendor launcher running |

The 64 MiB Argon2id unlock (`docs/secret-store-format.md`) fits, but with
little headroom; don't raise the KDF memory on this device.

## Display

`/dev/fb0` (stable alias `/dev/fb_lcd`), driver `panel-mipi-dbid` (a DRM
tiny driver with fbdev emulation; DRM node `card1`, alias
`/dev/dri/cardputer-zero-internal`). 320×170, 16 bits per pixel (RGB565),
stride 640 bytes (no padding), rotation 0. Group `video`.

This is the native format every pocketops screen already draws in.

## Keyboard

`tca8418c`, an I2C keypad controller: `/dev/input/event3`, stable path
`/dev/input/by-path/platform-3f804000.i2c-event` (M5Stack's udev rule also
adds `/dev/input/cardputer-zero-internal`). Group `input`.

**Source of truth:** M5Stack's driver and device-tree source in
[m5stack-linux-dtoverlays `modules/tca8418-1.0/`](https://github.com/m5stack/m5stack-linux-dtoverlays/tree/HEAD/modules/tca8418-1.0)
(`tca8418_keypad_m5stack.c`, `tca8418_fsm.c`, `tca8418_m5stack.dts`,
`tca8418_keypad_m5stack_keymap.map`; last changed 2026-08-20, commit
`00075ea5`). The three keymaps on the surveyed device
(`/sys/bus/i2c/devices/1-0034/of_node`) are identical, entry for entry, to
that source.

Confirmed on the device with `scripts/device-keys.py` (2026-11-17): the
Sym table file on the device has the same SHA-256 as the repo's
(`ac70eb97…`), and a guided test of hold, one-shot and lock for Shift, Sym
and Fn, plus Alt, Fn+F/Z/J and Sym+1, produced exactly the codes and
sequences the driver source describes. The launcher did not react while the
script held the grab.

**Layers are switched in the kernel driver.** Three device-tree keymaps:
`linux,keymap` (base), `linux,keymap1` (Sym) and `linux,keymap2` (Fn). A key
reports the code from the active layer, so Fn+F arrives as `KEY_UP`.

- **Shift, Sym and Fn are sticky** (`tca8418_fsm.c`): hold for the layer
  while held; tap for one key (one-shot, LED blinks); double-tap to lock
  (LED blinks fast), tap again to release. Sym can't combine with Shift or
  Fn. Shift is reported as ordinary `KEY_LEFTSHIFT` press/release; Sym and
  Fn report status codes `KEY_CD` (0x17f) and `KEY_DVD` (0x185), to ignore.
- **Ctrl and Alt are ordinary keys** (`KEY_LEFTCTRL`, `KEY_LEFTALT`).
- **Fn layer:** Fn+F up, Fn+Z left, Fn+X down, Fn+C right; Fn+K Home, Fn+N
  End, Fn+L Page Up, Fn+M Page Down, Fn+B Insert; Fn+Backspace Delete;
  Fn+1…0 F1-F10, Fn+O/P F11/F12; Fn+Q/W/E media, Fn+A/S/D mute and volume,
  Fn+U/I brightness, Fn+H Help, **Fn+J SysRq**. Because Fn is sticky, an
  arrow is two presses, so screens that only move and choose (the setup
  lists, the data screens) also take plain `f`/`z`/`x`/`c` as the arrows
  (`Key::plain_arrows`). Text fields and an open console type them.
- **Sym layer emits repurposed codes**, which M5Stack's console keymap turns
  into the printed symbols: for example Sym+1 sends `KEY_LEFTBRACE` (26) for
  `!`. pocketops carries the same 32-entry table (from
  `tca8418_keypad_m5stack_keymap.map`), so reading `event3` directly gives
  the symbol printed on the key, not the code's US-layout meaning.

Its handlers include `sysrq`: the kernel's magic SysRq can be reachable from
this keyboard, independent of pocketops.

Other input devices (`vc4-hdmi`, `gpio_ir_recv`, headphone jacks) belong to
HDMI, IR and audio, not the keyboard.

## Network

| Interface | Driver | Notes |
|---|---|---|
| `eth0` | `r8152` | Built-in 10/100 Ethernet (USB `0fe6:9900` behind an internal Genesys hub). PORTCHECK's default interface. |
| `wlan0` | `brcmfmac` | 2.4 GHz Wi-Fi |

## Serial

Only `/dev/ttyS0` (the GPIO mini-UART). The kernel console is `tty1`, so
`ttyS0` is not the device's own console. USB serial adapters will appear as
`ttyUSB*` / `ttyACM*` and under `/dev/serial/by-id/`.

## Updates and the kernel hold

- Package sources: Debian trixie (+ security, updates) and the Raspberry Pi
  archive. **No M5Stack repository**: the launcher, the keyboard driver and
  the overlay came with the image and don't change through apt.
- **The image holds every kernel package** (`apt-mark showhold`:
  `linux-image-*`, `linux-headers-*`, `linux-base-*`, `linux-kbuild-*` for
  6.18.39). M5Stack's keyboard driver is
  `/lib/modules/6.18.39+rpt-rpi-v8/extra/tca8418_keypad_m5stack.ko`, owned by
  no package and not rebuilt by DKMS (none installed), so a new kernel would
  boot without a working keyboard. Don't unhold the kernel.
- Trade-off: **no kernel security updates through apt**; they come with a
  new M5Stack image, or by rebuilding the driver for a new kernel (its
  source is public, `modules/tca8418-1.0/`).
- `apt upgrade` (not `full-upgrade`) is safe: on 2026-11-17 it upgraded 129
  packages (userland, security, Wi-Fi/Ethernet firmware) without touching
  the kernel, launcher or driver; 19 camera/PipeWire packages were held back
  (need dependency changes, unrelated to pocketops).
- Raspberry Pi Connect (`rpi-connect`, cloud remote access) and `wayvnc`
  are installed but disabled and inactive.
- The image ships with timezone `Etc/GMT+5` (fixed offset, no DST).

## Software

- `iproute2` 6.15 present (`/usr/bin/ip`); `lldpd` (`lldpcli`) and `tio`
  are not installed by default.
- The default user is already in `video`, `input` and `dialout`.
- The default user's `sudo` asks for a password (no NOPASSWD rule), so
  automation needs a become password (Ansible `-K`).

## Vendor launcher (APPLaunch) and the desktop

- **The LCD belongs to APPLaunch** (`/usr/share/APPLaunch/bin/M5CardputerZero-APPLaunch`,
  running as the logged-in user): it holds `/dev/fb0` and `/dev/input/event3`
  open.
- **The desktop is on HDMI**: `lightdm` then `labwc` (Wayland) with
  `card0` (vc4 HDMI) and the HDMI-CEC and IR inputs. It doesn't touch the LCD.
- **Apps are desktop entries** in `/usr/share/APPLaunch/applications/*.desktop`:
  ```ini
  [Desktop Entry]
  Name=Music
  Exec=/usr/share/APPLaunch/bin/M5CardputerZero-Music
  Terminal=false
  Icon=share/images/music.png
  Type=Application
  ```
  `Icon` is relative to `/usr/share/APPLaunch`. Some vendor apps run with
  `sudo -n`; pocketops needs no root.
- **While an app runs**, APPLaunch starts it as `sh -c <Exec>` (its own
  user), then sleeps with `fb0` and `event3` **still open**: it neither hands
  them over nor grabs the keyboard. Its `fb0` descriptor leaks into the app
  (not close-on-exec). The app opens `fb0` and `event3` itself.

## Consequence: pocketops grabs the keyboard

Without an exclusive grab, every key typed in pocketops also reaches the
sleeping launcher (which could act on stale keys when pocketops exits) and
the kernel's `kbd` handler, which feeds the active text console: the unlock
passphrase would be typed into a VT as well. The backend therefore takes an
exclusive `EVIOCGRAB` on `event3` for as long as it runs; the kernel drops
the grab when the process exits or crashes.

## First install (2026-11-17)

`pocketops_0.1.0_arm64.deb` from the CI `package:deb` job (SHA-256 checked
on the Mac and the device against the job log) installed with
`apt install --no-install-recommends` (no other packages). With a first-run
config (no sources, `unlock: none`; HOME, PORTCHECK, CONSOLE), launched from
the launcher:

- HOME drew with correct colours (little-endian RGB565 confirmed) and the
  local-time clock;
- number keys, `r` and Ctrl-Q arrived through the grabbed keyboard and the
  translator;
- PORTCHECK ran (`eth0` without cable: LINK fail; SWITCH: lldpd not
  installed); CONSOLE showed "no serial device" without an adapter;
- the sandboxed user unit (`ProtectSystem=strict`, user namespace) opened
  `fb0` and the keyboard through group membership, and was collected after
  Ctrl-Q; the launcher took the screen back normally.

## FirbLab managed setup (2026-11-17/18)

FirbLab's Ansible role and playbook (firblab repo, `roles/pocketops`,
`pocketops-deploy.yml`) set the device up and then ran pocketops 0.1.0 with
real Proxmox, Uptime Kuma, Prometheus and Alertmanager sources and an
encrypted store. What that found on the stock image, useful for any lab:

- **SSH first-boot leftover.** The image keeps
  `/etc/ssh/sshd_config.d/rename_user.conf` (only a `Banner`: "SSH may not
  work until a valid user has been set up") after the user exists. Drop-ins
  in `sshd_config.d` are read before `sshd_config` and win, so check the
  effective config with `sshd -T`, not the file. Password authentication was
  on by default.
- **Host key** at the DHCP address differed from an earlier record. Verify
  `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the device itself
  before trusting it.
- **AppArmor is built in but not enabled.** `CONFIG_SECURITY_APPARMOR=y`,
  `CONFIG_LSM=""`, no `lsm=` on the command line, so
  `/sys/kernel/security/lsm` shows only `capability` and `apparmor.service`
  skips itself. Of landlock, lockdown, yama and apparmor, only apparmor is
  built in. Adding `lsm=apparmor` to `/boot/firmware/cmdline.txt` and
  rebooting enables it (`aa-status --enabled` passes). The held kernel and
  the keyboard driver are untouched.
- **Wi-Fi regulatory domain** is set on the command line to `AE`
  (`cfg80211.ieee80211_regdom=AE`); set your own country there. US allows
  2.4 GHz channels 1-11 only, so check the current channel (`iw dev wlan0
  link`) before switching.
- **`/proc/cmdline` is longer than `cmdline.txt`.** The firmware prepends
  `coherent_pool`, `vc_mem.*`, `smsc95xx.macaddr` and others; edit only the
  file.
- **`/boot/firmware` is FAT:** no `:` in file names (Ansible's timestamped
  `backup: true` names fail with EINVAL) and no chmod. Use fixed backup names.
- **Autoremove** of `libfuse2t64`, `libqt5x11extras5` and `python3-prctl` (left
  behind as unused) is safe: no APPLaunch binary links them and no launcher
  script imports `prctl`.
- **Timezone** was already `America/New_York` on this unit by then (the
  image ships `Etc/GMT+5`). `rpi-connect` and `rpi-connect-lite` purge
  cleanly.
- **Memory:** `auditd` with immutable rules runs fine; AIDE was left off (its
  daily scan needs far more than 512 MB).
- **`--check` limits:** an Ansible dry run stops at the first service or
  file whose package is installed in the same run (chrony, auditd,
  `pwquality.conf`, lldpd); review those parts in stages.

## Setup wizard checklist (M11.5)

Run on the CardputerZero after installing a `.deb` built from M11.5 or
later. Each line says what passing looks like. Keep a copy of
`~/.config/pocketops` first if the device already has a working setup.

**Automated:** `POCKETOPS_DEVICE=user@host bash scripts/device-test.sh` runs items 1, 2 (the files),
4, 6, 7, 8, 9, 10, 12 and 14 from the laptop over SSH, plus `home` (the
launcher: arrows, Enter, Esc) and `details` (a screenshot of ALERTS, K8S and
PORTCHECK, with sources nothing answers). It injects keys into
the grabbed keyboard, reads the screen after every step, checks exit codes in
the journal and the config files, and writes a report with screenshots
(`target/device-test/<time>/index.html`). It moves `~/.config/pocketops`
aside and back. Install the build first, quit pocketops and leave it
selected in the launcher. Left to do by hand: 2 and 11 against real
servers, 3 (covered by `setup_probe` tests), 5, and 13 (watching for stray
keys).

1. **First launch with no config.** Move the config dir away, start
   pocketops from the launcher. Passes if the SETUP welcome screen appears
   (the app exited 10 and the launch script started `pocketops-setup`).
2. **One source.** Set up Proxmox with a `PVEAuditor` token. A self-signed
   certificate shows its fingerprint; compare it with
   `openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -fingerprint -sha256`
   on the node, press `y`. Passes if the review says "tested", saving
   returns to HOME with the node listed, and `ls -l ~/.config/pocketops`
   shows `config.yaml` and `secrets.store` as `-rw-------`, the dir as
   `drwx------`.
3. **Permission warnings.** Repeat with a Proxmox token that has more than
   `*.Audit` (for example `PVEAdmin`), and through Grafana with an Editor
   service account. Passes if each test result warns about the extra
   rights. Delete those tokens afterwards.
4. **No sources.** Press `s`, enter a wrong passphrase, choose "start
   over", and tick no source. Passes if HOME shows with no source rows,
   pocketops then starts without asking for a passphrase (`unlock: none`),
   and `~/.config/pocketops` holds no `secrets.store` (the old tokens are
   gone).
5. **`s` from HOME.** Press `s`, enter the passphrase, add Uptime Kuma, save.
   Passes if the app comes back with the new screen. A wrong passphrase
   shows "Could not unlock"; from the third wrong one on, "Wrong
   passphrase" with the seconds to wait.
6. **Leave without saving.** `s`, then Ctrl-Q, `y`. Passes if the app comes
   back unchanged (exit 11 runs it again).
7. **Broken config.** Add a line `screens: [nope]` to `config.yaml`, start
   pocketops. Passes if setup opens with the problem and offers Start over;
   choosing Quit returns to the launcher (exit 12), not to a loop.
8. **Forgotten passphrase.** Tab on the unlock screen. Passes if setup
   opens on "Forgot your passphrase?" without asking for it, with "enter
   the passphrase" selected; choose "start over" and finish. Then
   `config.yaml.bak` is kept and
   `secrets.store.bak` is gone (the old tokens are deleted, as SECURITY.md
   says).
9. **Missing token.** Remove one token with
   `pocketops-secrets remove ~/.config/pocketops/secrets.store <name>`
   (this also checks the `.deb` ships `pocketops-secrets`). Passes if,
   after unlocking, setup asks for just that token.
10. **SSH and device at once.** Start `pocketops setup` over `ssh -t`, then
    press `s` on the device. Passes if the device shows "Can't open setup"
    with the reason until a key is pressed, and nothing is written.
11. **A CA file.** Point a source's `tls.ca_file` at a file under
    `~/.config/pocketops` and one under `/etc/ssl` or `/usr/local/share`.
    Passes if the connection test succeeds from the setup unit for both
    (the sandbox keeps the rest of the filesystem readable).
12. **The user manager's environment.** Over SSH:
    ```bash
    systemctl --user show-environment | grep -E '^(HOME|XDG_CONFIG_HOME)='
    ```
    Passes if `HOME` is your home and `XDG_CONFIG_HOME` is absent: both
    units run with this environment, and the launch script grants
    `$HOME/.config/pocketops`. If `XDG_CONFIG_HOME` is set, setup can't save
    (it fails safe, back to the launcher).
13. **No keys leak between the units.** Press `s` on HOME and type at once,
    before the setup screen appears; do the same right after saving. Passes
    if nothing reaches the launcher or a text console (the keyboard is
    grabbed only while a unit runs).
14. **The setup unit's sandbox.** While the setup wizard is on screen, run
    over SSH and record the output here:
    ```bash
    systemd-analyze --user security pocketops-setup.service
    ```
    Also `systemctl --user show pocketops-setup -p ReadWritePaths`. Passes
    if it lists only `/home/<user>/.config/pocketops`. Then check the same
    properties refuse other writes, with a throwaway unit (not
    pocketops-setup itself):
    ```bash
    systemd-run --user --wait --pipe -p ProtectHome=read-only -p ReadWritePaths=$HOME/.config/pocketops touch ~/x
    ```
    Passes if it fails with "Read-only file system".
