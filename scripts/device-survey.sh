#!/usr/bin/env bash
# Read-only hardware/OS survey for pocketops' device backend (M10).
#
# Prints what the backend has to code against: framebuffers, input devices,
# network interfaces, serial ports, libc, tools and the vendor launcher.
# It changes nothing, needs no root and reads no secrets (no environment,
# no credentials). The only home-directory files read are the compositor's
# autostart list and launcher settings (`launcher` form). Run it from your
# Mac over SSH:
#
#   ssh <user>@<host> 'bash -s' < scripts/device-survey.sh
#   ssh <user>@<host> 'bash -s -- launcher' < scripts/device-survey.sh
#
# The `launcher` form instead shows how the vendor launcher (APPLaunch) and
# the compositor use the display and how launcher apps are packaged.
#
# Review the output before sharing it: it includes the device's hostname
# and local addresses.

set -u
section() { printf '\n===== %s =====\n' "$1"; }
show() { [ -r "$1" ] && printf '%s: %s\n' "$1" "$(tr -d '\0' < "$1")"; }

if [ "${1:-}" = launcher ]; then
  L=/usr/share/APPLaunch
  section "launcher package"
  dpkg -S "$L" 2>&1 | head -3
  pkg=$(dpkg -S "$L" 2>/dev/null | head -1 | cut -d: -f1)
  [ -n "$pkg" ] && dpkg-query -W -f='${Package} ${Version}\n${Description}\n' "$pkg"
  section "launcher tree (3 levels)"
  find "$L" -maxdepth 3 | head -120
  section "launcher config and app manifests"
  find "$L" /usr/share/applications ~/.config/APPLaunch* -maxdepth 4 \
    \( -name '*.json' -o -name '*.ini' -o -name '*.conf' -o -name '*.desktop' -o -name '*.toml' -o -name '*.yaml' \) \
    2>/dev/null | grep -iv -e mimeinfo | head -40
  for f in $(find "$L" -maxdepth 4 \( -name '*.json' -o -name '*.ini' -o -name '*.desktop' \) 2>/dev/null | head -6); do
    echo "--- $f"; head -c 1500 "$f"; echo
  done
  section "what the launcher and compositor hold open"
  for p in $(pgrep -u "$(id -u)" -f 'APPLaunch|labwc' ); do
    echo "--- pid $p $(tr '\0' ' ' < "/proc/$p/cmdline" | cut -c1-120)"
    for f in "/proc/$p/fd"/*; do readlink "$f"; done 2>/dev/null \
      | grep -E 'fb|dri|input|wayland|socket' | sort | uniq -c
  done
  section "autostart"
  ls -la ~/.config/labwc /etc/xdg/labwc 2>&1
  for f in ~/.config/labwc/autostart /etc/xdg/labwc/autostart; do [ -r "$f" ] && { echo "--- $f"; cat "$f"; }; done
  ls /etc/xdg/autostart ~/.config/autostart 2>&1
  section "done"
  exit 0
fi

section "system"
uname -a
# shellcheck source=/dev/null
. /etc/os-release && echo "os: $PRETTY_NAME"
show /proc/device-tree/model; echo
dpkg --print-architecture
ldd --version 2>&1 | head -1
free -m | head -2
echo "user: $(id -un)  groups: $(id -Gn)"

section "framebuffers"
ls -l /dev/fb* 2>&1
for fb in /sys/class/graphics/fb[0-9]*; do
  [ -d "$fb" ] || continue
  echo "--- $fb"
  for f in name virtual_size bits_per_pixel stride rotate; do show "$fb/$f"; done
done
ls -l /dev/dri 2>&1
show /sys/class/graphics/fbcon/cursor_blink
ls /sys/class/backlight 2>&1

section "input devices"
cat /proc/bus/input/devices
ls -l /dev/input/by-path 2>&1

section "network interfaces"
ip -br link
for n in /sys/class/net/*; do
  name=$(basename "$n")
  drv=$(basename "$(readlink -f "$n/device/driver" 2>/dev/null)" 2>/dev/null)
  echo "$name type=$(cat "$n/type") driver=${drv:-none} carrier=$(cat "$n/carrier" 2>/dev/null || echo -)"
done

section "usb"
command -v lsusb >/dev/null && lsusb || echo "lsusb not installed"

section "serial"
ls -l /dev/ttyAMA* /dev/ttyS* /dev/ttyUSB* /dev/ttyACM* 2>&1
ls -l /dev/serial /dev/serial/by-id 2>&1
echo "kernel console: $(tr ' ' '\n' < /proc/cmdline | grep '^console=' | tr '\n' ' ')"

section "tools"
for t in lldpcli ip tio iw; do printf '%-8s %s\n' "$t" "$(command -v "$t" || echo missing)"; done
dpkg-query -W -f='${Package} ${Version}\n' lldpd iproute2 tio 2>&1

section "vendor launcher and display users"
pgrep -a -i -f 'launch|lvgl|m5|app|fb|weston|labwc|wayfire|Xorg|lightdm'
systemctl list-units --type=service --state=running --no-pager --no-legend | grep -iE 'm5|launch|app|display|lightdm|getty' 
ls -d /opt/* /usr/local/share/* 2>/dev/null
systemctl get-default

section "done"
