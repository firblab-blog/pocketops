# CONSOLE

An interactive serial terminal for recovery work: plug a USB serial adapter
into a switch's or server's console port and log in, for example on a node a
bad port profile cut off the network.

CONSOLE is the one interactive feature in pocketops (SECURITY.md rule 1). It
sends **only keys you type**, over a cable you plugged in:

- nothing is sent when the port opens;
- terminal queries from the device (cursor position, device attributes) are
  never answered;
- BREAK, which can start a magic SysRq on Linux or drop network gear to a
  ROM monitor, needs a confirm;
- nothing is logged or written to disk;
- locking pocketops wipes the screen, scrollback and any half-typed command;
- it uses no stored credentials and only exists when configured.

## Config

```yaml
screens: [home, alerts, proxmox, k8s, portcheck, console]
console:
  device: /dev/serial/by-id/usb-FTDI_FT232R_USB_UART_A10ABCDE-if00-port0
  baud: 115200      # default; network gear often uses 9600
```

`device` must be a serial device: `/dev/ttyUSB*`, `/dev/ttyACM*`,
`/dev/ttyAMA*`, `/dev/ttyS*`, or a stable `/dev/serial/by-id/…` or
`/dev/serial/by-path/…` link (preferred: `ttyUSB0` can change between
plugs). Baud rates: 1200 to 921600, the standard values. The line is 8N1
with no flow control.

On a Raspberry Pi, `ttyAMA0`/`ttyS0` can be the device's own Linux console;
don't point CONSOLE at it.

## Device requirements

- The pocketops user in the `dialout` group (access to serial devices).
- The port is opened exclusively: while CONSOLE has it, `tio`, `screen` or
  another pocketops can't (and the other way round: "in use by another
  program").

## Keys

Everything you type goes to the device. **Ctrl-T** (the same prefix as
`tio`) reaches pocketops instead:

| Ctrl-T then | Does |
|---|---|
| `q` | leave the console screen (the session stays open) |
| `1`-`9` | switch to that screen |
| `l` | lock pocketops (wipes the console) |
| `b` | send BREAK, after `y` confirms (anything else cancels) |
| `z` | toggle between the readable window and all 80×24 |
| Page Up / Page Down | scroll back / forward a page (typing returns to live) |
| Ctrl-T | send a literal Ctrl-T |
| anything else | cancel; nothing is sent |

Arrows, Home/End, Delete and Page Up/Down send the usual VT100/xterm
sequences; Backspace sends DEL (0x7f), Enter sends CR.

## The screen

Two fits for the 80×24 terminal:

- **Zoom** (default): a readable 53×15 window in the 6×10 font. It shows the
  half of the line the cursor is in and the rows ending at the cursor's, so
  what you type is always on screen.
- **Full**: all 80×24 in the 4×6 font, for an overview (boot logs, wide
  tables). Tiny on the device.

Ctrl-T `z` switches. The header shows the device and baud rate, **TX** (amber)
while keys go out, `back N` while scrolled back, and turns into the Ctrl-T
menu or an amber **SEND BREAK?** while either waits for a key. The cursor is
an amber underline. Characters outside Latin-1 show as `?`.

## The terminal

80×24 with 500 lines of scrollback. A plain VT100 subset is supported:
printing with auto-wrap, cursor movement, erase line and screen,
insert/delete lines and characters, scroll regions, save/restore cursor,
bold and reverse video, cursor show/hide. Colours, underline and character
sets are ignored; OSC strings (window titles, clipboard) and DCS strings do
nothing. That covers login prompts, shells, `less`/`vi`, boot menus and the
CLIs of common network gear.

The device's output is treated as untrusted (SECURITY.md T15): every count
in a sequence is clamped to the screen and the parser is fuzz-tested.
