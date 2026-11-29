#!/usr/bin/env python3
"""Capture the CardputerZero keyboard's key codes (device survey, M10).

Grabs the keyboard exclusively (EVIOCGRAB) for 30 seconds, so the keys you
press reach only this script: not the launcher, not the text console. Prints
each key press and release as a Linux key code, then releases the grab. The
kernel also drops the grab if the script exits or is killed.

Read-only apart from the grab: nothing is written to the device or disk.
Standard library only. From your Mac:

    ssh <user>@<host> 'python3 -I -' < scripts/device-keys.py
    ssh <user>@<host> 'python3 -I - 90' < scripts/device-keys.py   # 90 s

Codes are named where they matter for pocketops (see
docs/device-cardputer-zero.md); `KEY_CD` and `KEY_DVD` are the driver's
Sym and Fn layer status codes.
"""
import fcntl
import os
import select
import struct
import sys
import time

DEVICE = "/dev/input/by-path/platform-3f804000.i2c-event"
EVIOCGRAB = 0x40044590  # _IOW('E', 0x90, int)
EV_KEY = 1
# struct input_event on 64-bit: timeval (2 x long), type u16, code u16, value s32.
EVENT = struct.Struct("llHHi")
SECONDS = int(sys.argv[1]) if len(sys.argv) > 1 else 30
NAMES = {
    1: "ESC", 14: "BACKSPACE", 15: "TAB", 26: "LEFTBRACE (Sym 1 = !)", 28: "ENTER",
    29: "LEFTCTRL", 30: "A", 42: "LEFTSHIFT", 44: "Z", 48: "B", 56: "LEFTALT",
    99: "SYSRQ", 102: "HOME", 103: "UP", 104: "PAGEUP", 105: "LEFT", 106: "RIGHT",
    107: "END", 108: "DOWN", 109: "PAGEDOWN", 111: "DELETE",
    383: "KEY_CD (Sym layer status)", 389: "KEY_DVD (Fn layer status)",
}

fd = os.open(DEVICE, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
try:
    fcntl.ioctl(fd, EVIOCGRAB, 1)
    print(f"grabbed {DEVICE}; press each key once (incl. Fn, Ctrl, Alt, Shift,", flush=True)
    print(f"Enter, Backspace, Tab, Esc, arrows and Fn combos). {SECONDS} s.", flush=True)
    end = time.monotonic() + SECONDS
    while (left := end - time.monotonic()) > 0:
        if not select.select([fd], [], [], left)[0]:
            continue
        data = os.read(fd, EVENT.size * 64)
        for i in range(0, len(data) - EVENT.size + 1, EVENT.size):
            _, _, etype, code, value = EVENT.unpack_from(data, i)
            if etype == EV_KEY and value in (0, 1):
                name = NAMES.get(code, "")
                print(f"code {code:3d} {'down' if value else 'up  '} {name}", flush=True)
finally:
    try:
        fcntl.ioctl(fd, EVIOCGRAB, 0)
    finally:
        os.close(fd)
print("released", flush=True)
sys.exit(0)
