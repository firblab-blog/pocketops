#!/usr/bin/env python3
# =============================================================================
# agent.py: drive pocketops on the CardputerZero and check what it does.
# =============================================================================
# Runs ON the device, started over SSH by scripts/device-test.sh (never run
# by hand on a laptop). Python 3 standard library only; nothing is installed.
#
# How it drives the device, with no change to pocketops:
#   - keys: key events written to the keyboard's evdev node are injected by
#     the kernel and delivered to whoever holds the grab (pocketops or the
#     setup unit). Needs the `input` group.
#   - screen: /dev/fb_lcd is read and saved as a PNG after each step. Needs
#     the `video` group.
#   - checks: unit starts and exit codes from the user journal, and the
#     config directory's files and modes.
#   - launching: pocketops is started the way a person does, by pressing
#     Enter on the launcher with pocketops selected; the journal must show it
#     started, or the run stops.
#
# Safety:
#   - ~/.config/pocketops is moved to ~/.cache/pocketops-devtest/backup-<time>
#     first and moved back at the end, even after a failure (the path is
#     printed, so a crash never loses it).
#   - stores it creates use a throwaway test passphrase and fake tokens;
#     sources point at 127.0.0.1:9 so nothing on the network is contacted.
#   - it refuses to start while pocketops or its setup unit is running.
#
# Usage (on the device):  python3 -I agent.py --out DIR [SCENARIO ...]
# =============================================================================
import argparse
import fcntl
import glob
import json
import os
import shutil
import struct
import subprocess
import sys
import time
import zlib

KEYBOARD = "/dev/input/by-path/platform-3f804000.i2c-event"
FRAMEBUFFER = "/dev/fb_lcd"
WIDTH, HEIGHT = 320, 170
CONF = os.path.expanduser("~/.config/pocketops")
CACHE = os.path.expanduser("~/.cache/pocketops-devtest")
# A throwaway passphrase for stores this agent creates; never a real one.
TEST_PASS = "devtest2026"
UNITS = ("pocketops", "pocketops-setup")

# Linux key codes (input-event-codes.h) that pocketops' translator knows.
EV_KEY, EV_SYN = 1, 0
CODES = {"esc": 1, "backspace": 14, "tab": 15, "enter": 28, "space": 57,
         "up": 103, "down": 108, "left": 105, "right": 106}
CTRL, SHIFT = 29, 42
_ROWS = [(16, "qwertyuiop"), (30, "asdfghjkl"), (44, "zxcvbnm"), (2, "1234567890")]


def char_code(ch):
    """(code, shift) for a letter, digit or space; ValueError otherwise."""
    if ch == " ":
        return CODES["space"], False
    for first, row in _ROWS:
        i = row.find(ch.lower())
        if i >= 0:
            return first + i, ch.isupper()
    raise ValueError(f"no key for {ch!r}")


def event(code, value, kind=EV_KEY):
    """One struct input_event (aarch64: two 64-bit time fields, then
    type, code, value); the kernel fills in the time."""
    return struct.pack("qqHHi", 0, 0, kind, code, value)


def rgb565_png(raw, width=WIDTH, height=HEIGHT):
    """PNG bytes for a little-endian RGB565 frame."""
    rows = bytearray()
    for y in range(height):
        rows.append(0)  # filter: none
        line = raw[y * width * 2:(y + 1) * width * 2]
        for i in range(0, len(line), 2):
            v = line[i] | (line[i + 1] << 8)
            r, g, b = (v >> 11) & 0x1F, (v >> 5) & 0x3F, v & 0x1F
            rows += bytes(((r << 3) | (r >> 2), (g << 2) | (g >> 4), (b << 3) | (b >> 2)))

    def chunk(tag, data):
        body = tag + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(bytes(rows), 6)) + chunk(b"IEND", b""))


def parse_unit_events(lines):
    """[(unit, what, code)] from the user manager's journal messages:
    ("pocketops-setup", "started", "--setup --forgot"),
    ("pocketops", "exited", 10), ("pocketops", "exited", 0)."""
    out = []
    for msg in lines:
        if msg.startswith("Started ") and "[systemd-run] /usr/bin/pocketops" in msg:
            unit = msg[len("Started "):].split(".service", 1)[0]
            args = msg.split("/usr/bin/pocketops", 1)[1].strip().rstrip(".").strip()
            out.append((unit, "started", args))
        elif ".service: Main process exited" in msg and "status=" in msg:
            unit = msg.split(".service", 1)[0]
            code = int(msg.split("status=", 1)[1].split("/", 1)[0])
            out.append((unit, "exited", code))
        elif msg.endswith(".service: Deactivated successfully."):
            unit = msg.split(".service", 1)[0]
            out.append((unit, "exited", 0))
    # A failed unit logs "Main process exited" and later no "Deactivated
    # successfully"; a clean one logs only the latter. Keep both shapes.
    return [e for e in out if e[0] in UNITS]


class Failed(Exception):
    """A scenario can't go on (a missing start, a timeout)."""


class Device:
    def __init__(self, out):
        self.out = out
        self.shots = []
        self.cursor = None

    # --- keys --------------------------------------------------------------
    def _write(self, events):
        with open(KEYBOARD, "wb") as k:
            for e in events:
                k.write(e)
                k.write(event(0, 0, EV_SYN))

    def key(self, name, pause=0.5):
        code = CODES[name] if name in CODES else char_code(name)[0]
        self._write([event(code, 1), event(code, 0)])
        time.sleep(pause)

    def ctrl(self, ch, pause=0.5):
        code = char_code(ch)[0]
        self._write([event(CTRL, 1), event(code, 1), event(code, 0), event(CTRL, 0)])
        time.sleep(pause)

    def type(self, text, pause=0.5):
        for ch in text:
            code, shift = char_code(ch)
            evs = [event(code, 1), event(code, 0)]
            if shift:
                evs = [event(SHIFT, 1)] + evs + [event(SHIFT, 0)]
            self._write(evs)
            time.sleep(0.08)
        time.sleep(pause)

    # --- screen ------------------------------------------------------------
    def frame(self):
        with open(FRAMEBUFFER, "rb") as f:
            return f.read(WIDTH * HEIGHT * 2)

    def shot(self, scenario, label):
        name = f"{len(self.shots) + 1:02d}-{scenario}-{label}.png"
        with open(os.path.join(self.out, name), "wb") as f:
            f.write(rgb565_png(self.frame()))
        self.shots.append({"scenario": scenario, "label": label, "file": name})
        return name

    # --- journal -----------------------------------------------------------
    def mark(self):
        """Only journal entries after now count for the next waits (a
        cursor, not a time: a time would catch the same second's events)."""
        r = subprocess.run(["journalctl", "--user", "--no-pager", "-n", "1",
                            "--show-cursor", "-o", "cat"],
                           capture_output=True, text=True, check=False)
        lines = [x for x in r.stdout.splitlines() if x.startswith("-- cursor: ")]
        self.cursor = lines[-1][len("-- cursor: "):] if lines else None

    def events(self):
        cmd = ["journalctl", "--user", "--no-pager", "-o", "cat"]
        if self.cursor:
            cmd.append(f"--after-cursor={self.cursor}")
        cmd += [a for u in UNITS for a in ("-u", u)]
        r = subprocess.run(cmd, capture_output=True, text=True, check=False)
        return parse_unit_events(r.stdout.splitlines())

    def wait(self, unit, what, value=None, timeout=10.0):
        """Wait for a unit event; returns the value (args or exit code)."""
        end = time.time() + timeout
        while time.time() < end:
            for u, w, v in self.events():
                if u == unit and w == what and (value is None or v == value):
                    return v
            time.sleep(0.25)
        raise Failed(f"no '{what}' for {unit}{'' if value is None else f' ({value})'} "
                     f"within {timeout:.0f}s; saw {self.events()}")

    def logged(self, text, timeout=10.0):
        """Whether one of our units logs a line containing `text` (after
        the last mark) within `timeout` seconds."""
        cmd = ["journalctl", "--user", "--no-pager", "-o", "cat"]
        if self.cursor:
            cmd.append(f"--after-cursor={self.cursor}")
        cmd += [a for u in UNITS for a in ("-u", u)]
        end = time.time() + timeout
        while time.time() < end:
            r = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if any(text in line for line in r.stdout.splitlines()):
                return True
            time.sleep(0.25)
        return False

    def exit_of(self, unit, timeout=10.0):
        """The unit's exit code. A failed exit logs "Main process exited,
        status=N"; a clean one (seen on the device) logs no status line, so
        a unit that has stopped with no such line exited 0. Only called for
        a unit known to be running (it may stop before the first look)."""
        end = time.time() + timeout
        stopped_at = None
        while time.time() < end:
            for u, w, v in self.events():
                if u == unit and w == "exited":
                    return v
            if active(unit):
                stopped_at = None
            else:
                stopped_at = stopped_at or time.time()
                # Give the journal a moment to deliver a status line.
                if time.time() - stopped_at > 1.5:
                    return 0
            time.sleep(0.25)
        raise Failed(f"{unit} didn't exit within {timeout:.0f}s; saw {self.events()}")

    def started_after(self, unit, seconds):
        """Whether `unit` starts within `seconds` (for "must not restart")."""
        try:
            self.wait(unit, "started", None, seconds)
            return True
        except Failed:
            return False


def active(unit):
    r = subprocess.run(["systemctl", "--user", "is-active", "--quiet", unit], check=False)
    return r.returncode == 0


def run(cmd, stdin=None):
    return subprocess.run(cmd, input=stdin, capture_output=True, text=True, check=False)


# --- config states -------------------------------------------------------------
NONE_CFG = "unlock: none\nsources: {}\nscreens:\n- home\n- portcheck\n"
BROKEN_CFG = NONE_CFG + "screens: [nope]\n"
# Sources that need no token, at an address nothing answers: their screens
# show the "Can't read" state (U4 photographs each detail screen).
DEAD_SOURCES_CFG = ("unlock: none\nsources:\n"
                    "  am: { type: alertmanager, url: https://127.0.0.1:9 }\n"
                    "  prom: { type: prometheus, url: https://127.0.0.1:9 }\n"
                    "k8s:\n  rows:\n    - { label: NODES, source: prom, query: 'up' }\n")


def kuma_cfg(*names):
    """A PIN config with one Uptime Kuma source per secret name, all pointing
    at 127.0.0.1:9 (discard port: nothing answers, nothing is contacted)."""
    srcs = "".join(
        f"  {n}:\n    type: uptime_kuma\n    url: https://127.0.0.1:9\n"
        f"    api_key:\n      secret: {n}\n" for n in names)
    return f"unlock: pin\nsources:\n{srcs}screens:\n- home\n- alerts\n"


def reset_conf(config=None, secrets=()):
    """Replace the config dir with `config` and a store holding fake
    values for `secrets` (made with pocketops-secrets and TEST_PASS)."""
    shutil.rmtree(CONF, ignore_errors=True)
    if config is None:
        return
    os.makedirs(CONF, mode=0o700)
    with open(os.path.join(CONF, "config.yaml"), "w") as f:
        f.write(config)
    os.chmod(os.path.join(CONF, "config.yaml"), 0o600)
    if secrets:
        passfile = os.path.join(CACHE, "pass")
        with open(os.open(passfile, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(TEST_PASS + "\n")
        try:
            for n in secrets:
                r = run(["pocketops-secrets", "--passphrase-file", passfile, "set",
                         os.path.join(CONF, "secrets.store"), n], stdin=f"fake-{n}-token\n")
                if r.returncode != 0:
                    raise Failed(f"pocketops-secrets set {n}: {r.stderr.strip()}")
        finally:
            os.remove(passfile)


def store_names():
    passfile = os.path.join(CACHE, "pass")
    with open(os.open(passfile, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(TEST_PASS + "\n")
    try:
        r = run(["pocketops-secrets", "--passphrase-file", passfile, "list",
                 os.path.join(CONF, "secrets.store")])
    finally:
        os.remove(passfile)
    return sorted(r.stdout.split()) if r.returncode == 0 else None


def listing():
    """{name: (octal mode, mtime)} of the config dir, plus '.' for the dir.
    The setup lock file is left out: every setup creates it (by design), so
    it isn't a write of the setup."""
    if not os.path.isdir(CONF):
        return {}
    out = {".": (oct(os.stat(CONF).st_mode & 0o777), 0)}
    for n in os.listdir(CONF):
        if n == ".setup.lock":
            continue
        st = os.stat(os.path.join(CONF, n))
        out[n] = (oct(st.st_mode & 0o777), st.st_mtime)
    return out


def config_text():
    try:
        with open(os.path.join(CONF, "config.yaml")) as f:
            return f.read()
    except FileNotFoundError:
        return None


# --- scenarios -------------------------------------------------------------------
class Result:
    def __init__(self, name, item):
        self.name, self.item = name, item
        self.checks, self.error = [], None

    def check(self, what, ok, detail=""):
        self.checks.append({"what": what, "ok": bool(ok), "detail": str(detail)})
        return ok

    @property
    def passed(self):
        return self.error is None and all(c["ok"] for c in self.checks)


def to_launcher(dev):
    """Leave pocketops and setup (Ctrl-Q, then y for setup's confirm)."""
    for _ in range(4):
        if active("pocketops-setup"):
            dev.ctrl("q")
            dev.key("y", 1.0)
        elif active("pocketops"):
            dev.ctrl("q", 1.0)
        else:
            time.sleep(1.5)  # the launcher redraws
            return
    if any(active(u) for u in UNITS):
        raise Failed("pocketops is still running after Ctrl-Q")


def launch(dev):
    """Press Enter on the launcher (pocketops selected) and wait for the
    app to take the screen and the keyboard. The launcher locks itself after
    a few idle minutes ("Press TAB to unlock", where Enter does nothing): if
    Enter starts nothing, press Tab to unlock it and Enter again. Tab is only
    sent after Enter failed, so it never moves an awake launcher's selection."""
    dev.mark()
    for _ in range(3):
        dev.key("enter", 0.2)
        if dev.started_after("pocketops", 3):
            break
        # Locked (or still waking): Tab unlocks; the launcher ignores keys
        # during its unlock animation, hence the wait. Tab on an awake
        # launcher leaves the selection alone (seen on the device).
        dev.key("tab", 2.5)
    else:
        raise Failed("the launcher didn't start pocketops: is it the selected app?")
    time.sleep(2.0)  # opening the framebuffer and grabbing the keyboard


def into_setup(dev):
    """Wait for the setup unit to take the screen; returns its arguments."""
    got = dev.wait("pocketops-setup", "started", None, 15)
    time.sleep(2.0)
    return got


def s_env(dev, r):
    out = run(["systemctl", "--user", "show-environment"]).stdout.splitlines()
    home = [line for line in out if line.startswith("HOME=")]
    r.check("HOME is the user's home", home == [f"HOME={os.path.expanduser('~')}"], home)
    r.check("XDG_CONFIG_HOME is not set", not any(x.startswith("XDG_CONFIG_HOME=") for x in out))


def s_sandbox(dev, r):
    home_file = os.path.expanduser("~/pocketops-devtest-x")
    os.makedirs(CONF, mode=0o700, exist_ok=True)
    conf_file = os.path.join(CONF, "devtest-y")
    base = ["systemd-run", "--user", "--wait", "--pipe", "--quiet",
            "-p", "ProtectHome=read-only", "-p", f"ReadWritePaths={CONF}"]
    a = run(base + ["touch", home_file])
    r.check("the setup grant refuses a write elsewhere in home",
            a.returncode != 0 and "Read-only file system" in a.stderr, a.stderr.strip())
    b = run(base + ["touch", conf_file])
    r.check("the setup grant allows the config dir", b.returncode == 0, b.stderr.strip())
    for p in (home_file, conf_file):
        if os.path.exists(p):
            os.remove(p)


def s_first_launch(dev, r):
    reset_conf(None)
    launch(dev)
    r.check("no config: the app exits 10", dev.exit_of("pocketops") == 10)
    into_setup(dev)
    dev.shot(r.name, "welcome")
    r.check("the config dir is made 0700 before setup", listing().get(".", ("",))[0] == "0o700",
            listing())
    rw = run(["systemctl", "--user", "show", "pocketops-setup", "-p", "ReadWritePaths",
              "--value"]).stdout.strip()
    r.check("the setup unit may write only the config dir", rw == CONF, rw)
    sec = run(["systemd-analyze", "--user", "security", "pocketops-setup.service",
               "--no-pager"]).stdout.strip().splitlines()
    r.check("systemd-analyze security (recorded)", True, sec[-1] if sec else "no output")
    dev.mark()
    dev.ctrl("q")
    dev.shot(r.name, "confirm-quit")
    dev.key("y")
    r.check("leaving with nothing to run exits 12", dev.exit_of("pocketops-setup") == 12)
    r.check("the app is not started again", not dev.started_after("pocketops", 3))
    r.check("nothing was written", config_text() is None)


def usb_serial_present():
    """Mirror setup's rule: it asks "Add a serial console?" only when a USB
    serial adapter is plugged in (built-in ttyS*/ttyAMA* ports don't count)."""
    return bool(glob.glob("/dev/ttyUSB*") or glob.glob("/dev/ttyACM*")
                or glob.glob("/dev/serial/by-id/*"))


def skip_console_question(dev):
    if usb_serial_present():
        dev.key("n")  # "Add a serial console?": no


def s_fresh_no_sources(dev, r):
    reset_conf(None)
    launch(dev)
    into_setup(dev)
    dev.key("enter")  # Welcome: yes
    dev.shot(r.name, "kinds")
    dev.key("enter")  # no kinds
    skip_console_question(dev)
    dev.shot(r.name, "review")
    dev.mark()
    dev.key("enter", 1.0)  # save
    r.check("saving exits 0", dev.exit_of("pocketops-setup") == 0)
    dev.wait("pocketops", "started")
    time.sleep(2.0)
    dev.shot(r.name, "home")
    cfg = config_text() or ""
    r.check("the config says unlock: none", "unlock: none" in cfg, cfg)
    ls = listing()
    r.check("config.yaml is 0600", ls.get("config.yaml", ("",))[0] == "0o600", ls)
    r.check("the dir is 0700", ls.get(".", ("",))[0] == "0o700", ls)
    r.check("no store is written", "secrets.store" not in ls, ls)
    to_launcher(dev)


def s_leave_without_saving(dev, r):
    reset_conf(NONE_CFG)
    before = listing()
    launch(dev)
    dev.shot(r.name, "home")
    dev.key("s")
    r.check("s on HOME exits 10", dev.exit_of("pocketops") == 10)
    into_setup(dev)
    dev.shot(r.name, "menu")
    dev.mark()
    dev.ctrl("q")
    dev.key("y")
    r.check("leaving without saving exits 11", dev.exit_of("pocketops-setup") == 11)
    r.check("the app runs again", dev.started_after("pocketops", 8))
    time.sleep(2.0)
    dev.shot(r.name, "home-again")
    r.check("nothing was written", listing() == before, listing())
    to_launcher(dev)


def s_broken(dev, r):
    reset_conf(BROKEN_CFG)
    launch(dev)
    r.check("a broken config exits 10", dev.exit_of("pocketops") == 10)
    into_setup(dev)
    dev.shot(r.name, "broken")
    dev.mark()
    dev.key("down")  # start over -> quit
    dev.key("enter")
    r.check("quit exits 12", dev.exit_of("pocketops-setup") == 12)
    r.check("no loop back into the app", not dev.started_after("pocketops", 3))
    r.check("the broken config is left as it was", config_text() == BROKEN_CFG)


def s_forgot(dev, r):
    reset_conf(kuma_cfg("kuma"), ["kuma"])
    launch(dev)
    dev.shot(r.name, "unlock")
    dev.key("tab")
    r.check("Tab exits 13", dev.exit_of("pocketops") == 13)
    args = into_setup(dev)
    r.check("setup starts with --forgot", args == "--setup --forgot", args)
    dev.shot(r.name, "forgot")
    dev.key("down")  # enter the passphrase -> start over
    dev.key("enter")
    dev.shot(r.name, "welcome")
    dev.key("enter")  # welcome: yes
    dev.key("enter")  # no kinds
    skip_console_question(dev)
    dev.mark()
    dev.key("enter", 1.0)
    r.check("starting over saves (exit 0)", dev.exit_of("pocketops-setup") == 0)
    ls = listing()
    r.check("the old store is deleted", "secrets.store" not in ls, ls)
    r.check("no store backup is left", "secrets.store.bak" not in ls, ls)
    r.check("config.yaml.bak is kept", "config.yaml.bak" in ls, ls)
    to_launcher(dev)


def s_missing_token(dev, r):
    reset_conf(kuma_cfg("kuma", "kuma2"), ["kuma"])
    launch(dev)
    dev.type(TEST_PASS)
    dev.mark()
    dev.key("enter")
    r.check("a store missing a token exits 10 after unlock",
            dev.exit_of("pocketops", 30) == 10)
    into_setup(dev)
    # U5: the app handed its key over, so setup asks for kuma2's token at
    # once, not for the PIN again.
    dev.shot(r.name, "repair")
    dev.type("fakekuma2token")
    dev.key("enter")
    dev.shot(r.name, "review")
    dev.mark()
    dev.key("enter", 1.0)
    r.check("the repair saves (exit 0)", dev.exit_of("pocketops-setup", 30) == 0)
    r.check("the store now has both tokens", store_names() == ["kuma", "kuma2"], store_names())
    r.check("the app comes back unlocked by setup's key (one PIN in all)",
            dev.logged("unlocked with the key setup handed over", 15))
    time.sleep(2.0)
    dev.shot(r.name, "home")
    to_launcher(dev)


def s_store_removed(dev, r):
    reset_conf(kuma_cfg("kuma"), ["kuma"])
    launch(dev)
    dev.type(TEST_PASS)
    dev.key("enter", 6.0)
    dev.shot(r.name, "home")
    dev.mark()
    dev.key("s")
    r.check("s on HOME exits 10", dev.exit_of("pocketops") == 10)
    into_setup(dev)
    # U5: setup opens the store with the app's key: straight to the menu.
    dev.shot(r.name, "menu")
    dev.key("down")
    dev.key("down")  # remove a source
    dev.key("enter")
    dev.key("enter")  # the only source
    dev.key("y")  # confirm
    dev.shot(r.name, "after-remove")
    for _ in range(5):
        dev.key("down", 0.2)  # save and exit
    dev.key("enter")
    dev.shot(r.name, "review")
    dev.mark()
    dev.key("enter", 1.0)
    r.check("saving with no sources exits 0", dev.exit_of("pocketops-setup", 30) == 0)
    ls = listing()
    r.check("the old store is deleted", "secrets.store" not in ls, ls)
    r.check("the config says unlock: none", "unlock: none" in (config_text() or ""))
    to_launcher(dev)


def s_home(dev, r):
    """HOME is a launcher (U3): with no sources its tiles are Portcheck and
    Setup. Arrows move, Enter opens, Esc returns to HOME."""
    reset_conf(NONE_CFG)
    launch(dev)
    dev.shot(r.name, "home")
    dev.mark()
    dev.key("c")  # right: Setup selected
    dev.shot(r.name, "setup-selected")
    dev.key("z")  # left: Portcheck again
    dev.key("enter")  # opens PORTCHECK
    dev.shot(r.name, "portcheck")
    dev.key("esc")  # back to HOME, Portcheck still selected
    dev.shot(r.name, "home-again")
    r.check("the app is still running", active("pocketops"))
    r.check("moving and opening never started setup", not dev.started_after("pocketops-setup", 1))
    to_launcher(dev)


def s_details(dev, r):
    """The detail screens in the U4 look: tiles 1-3 are Alerts, K8s and
    Portcheck; each opens with its number key and Esc returns to HOME."""
    reset_conf(DEAD_SOURCES_CFG)
    launch(dev)
    time.sleep(3.0)  # let the first reads fail
    dev.shot(r.name, "home")
    dev.mark()
    for number, label in (("1", "alerts"), ("2", "k8s"), ("3", "portcheck")):
        dev.key(number)
        time.sleep(0.5)
        dev.shot(r.name, label)
        dev.key("esc")
    r.check("the app is still running", active("pocketops"))
    r.check("opening screens never started setup", not dev.started_after("pocketops-setup", 1))
    to_launcher(dev)


def s_lock_clash(dev, r):
    reset_conf(NONE_CFG)
    before = listing()
    lock = open(os.path.join(CONF, ".setup.lock"), "a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        launch(dev)
        dev.key("s")
        into_setup(dev)
        dev.shot(r.name, "busy")
        dev.mark()
        dev.key("enter")
        r.check("a busy setup goes back to the launcher (exit 12)",
                dev.exit_of("pocketops-setup") == 12)
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()
    r.check("nothing was written", listing() == before, listing())


SCENARIOS = [
    ("env", "12", s_env),
    ("sandbox", "14", s_sandbox),
    ("first-launch", "1, 14", s_first_launch),
    ("fresh-no-sources", "2 (files)", s_fresh_no_sources),
    ("leave-without-saving", "6", s_leave_without_saving),
    ("broken", "7", s_broken),
    ("forgot", "8", s_forgot),
    ("missing-token", "9", s_missing_token),
    ("store-removed", "4", s_store_removed),
    ("lock-clash", "10", s_lock_clash),
    ("home", "U3", s_home),
    ("details", "U4", s_details),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("scenarios", nargs="*", help="names to run (default: all)")
    a = ap.parse_args()
    wanted = set(a.scenarios) or {n for n, _, _ in SCENARIOS}
    unknown = wanted - {n for n, _, _ in SCENARIOS}
    if unknown:
        sys.exit(f"unknown scenarios: {sorted(unknown)}")
    if any(active(u) for u in UNITS):
        sys.exit("pocketops is running: quit it (Ctrl-Q) and leave pocketops selected "
                 "in the launcher, then run again")
    os.makedirs(a.out, exist_ok=True)
    os.makedirs(CACHE, mode=0o700, exist_ok=True)
    backup = os.path.join(CACHE, time.strftime("backup-%Y%m%d-%H%M%S"))
    if os.path.isdir(CONF):
        shutil.move(CONF, backup)
        print(f"config moved to {backup} (moved back at the end)", flush=True)
    dev = Device(a.out)
    results = []
    try:
        for name, item, fn in SCENARIOS:
            if name not in wanted:
                continue
            r = Result(name, item)
            print(f"--> {name} (checklist {item})", flush=True)
            try:
                fn(dev, r)
            except Failed as e:
                r.error = str(e)
                dev.shot(name, "failed")
                try:
                    to_launcher(dev)
                except Failed as e2:
                    r.error += f"; {e2}"
            for c in r.checks:
                print(f"    {'ok  ' if c['ok'] else 'FAIL'} {c['what']}"
                      + (f"  [{c['detail']}]" if not c["ok"] and c["detail"] else ""), flush=True)
            if r.error:
                print(f"    FAIL {r.error}", flush=True)
            results.append(r)
    finally:
        shutil.rmtree(CONF, ignore_errors=True)
        if os.path.isdir(backup):
            shutil.move(backup, CONF)
            print("config moved back", flush=True)
    report = {"results": [{"name": r.name, "item": r.item, "passed": r.passed,
                           "error": r.error, "checks": r.checks} for r in results],
              "shots": dev.shots}
    with open(os.path.join(a.out, "report.json"), "w") as f:
        json.dump(report, f, indent=2)
    failed = [r.name for r in results if not r.passed]
    print(f"\n{len(results) - len(failed)}/{len(results)} scenarios passed"
          + (f"; failed: {', '.join(failed)}" if failed else ""), flush=True)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
