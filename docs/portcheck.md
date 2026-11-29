# PORTCHECK

Plug the device into a switch port and PORTCHECK tells you:

- which switch and port you're on (LLDP),
- the address, subnet and gateway the port gave you (DHCP),
- whether that matches the **expected map**, and
- whether the firewall lets this VLAN reach what it should, and blocks what
  it should.

Every line is marked **pass**, **fail**, **warn**, **unknown** (couldn't be
checked) or **info** (nothing to check against). Missing data is never a
pass.

## Device requirements

| Need | Why |
|---|---|
| A wired interface (built-in, or a USB-Ethernet adapter) | The check is about a switch port. Set its name with `portcheck.interface` (default `eth0`). |
| `lldpd` installed and running, and the pocketops user in the `_lldpd` group | `lldpcli` reads the switch's LLDP announcements from lldpd's socket. The switch must send LLDP (UniFi switches do by default). |
| iproute2 (`ip`) | Reads the interface's address and default route. |
| Linux 5.7 or later | Probes are pinned to the wired interface with `SO_BINDTODEVICE`, which needs no privileges from 5.7 on. |

Nothing needs root. Tools are run from `/usr/sbin/lldpcli` and `/usr/bin/ip`
(Debian, Raspberry Pi OS) with an empty environment, bounded output and a
5-second limit (see `SECURITY.md`, threat T13).

## Config

```yaml
portcheck:
  expected: /etc/pocketops/ports.yaml   # optional; without it every line is info
  interface: eth0
```

## The expected map (`ports.yaml`, version 1)

Hand-written, or generated from the switch configuration (FirbLab: from
Terraform Layer 00). Example: [`examples/config/ports.yaml`](../examples/config/ports.yaml).

```yaml
version: 1
vlans:
  - id: 20                      # 1-4094, unique
    name: Services              # 1-64 characters
    subnet: 198.51.100.0/24     # network address, /8 to /30; subnets must not overlap
    gateway: 198.51.100.1       # optional; a host inside the subnet
    reach:                      # optional, at most 32
      - { name: vault, host: 192.0.2.10, port: 8200, expect: open }
      - { name: pve-ui, host: 192.0.2.2, port: 8006, expect: blocked }
ports:
  - switch: switch-03           # LLDP system name, exactly as sent
    port: Port 4                # LLDP port ID, or port description, exactly as sent
    device: archive             # optional, shown on screen
    profile: Services Access    # optional, shown on screen
    native_vlan: 20             # must be listed in vlans
    tagged_vlans: []            # optional; omit to skip, [] for an access port
```

Limits: 256 KiB, 64 VLANs, 512 ports, 32 reach checks per VLAN. Unknown keys
are rejected and every problem is reported at once.

**Matching ports.** `switch` and `port` are compared exactly with what the
switch sends; pocketops doesn't guess at naming schemes. Run
`lldpcli show neighbors` on the device once per switch model to see the
values, and generate the map to match.

**Targets are IP addresses**, never host names: a DNS lookup can't be pinned
to the wired interface and could leave over the Wi-Fi.

## The checks

| Line | Pass | Fail | Other |
|---|---|---|---|
| LINK | carrier and a DHCP or static address | no interface, no carrier, or only a link-local address | unknown if `ip` fails |
| SWITCH | the port is in the map | | warn: not in the map, or several neighbours (a hub or unmanaged switch in between); unknown: no LLDP, or lldpd missing |
| VLAN | the address is in the port's `native_vlan` subnet, and the switch's advertised PVID (if any) agrees | another VLAN's subnet, no known subnet, or a different PVID | warn: address in no known VLAN on a port not in the map |
| GATEWAY | the default route's gateway is the VLAN's `gateway` | another gateway, or no default route | info without an expected gateway |
| TAGGED | the switch advertises exactly `tagged_vlans` | it advertises different ones | info: the switch doesn't advertise VLANs (many don't); then trunk VLANs can't be checked from the device |
| reach | `open`: connected. `blocked`: no answer, or unreachable | `open`: anything else. `blocked`: connected | **warn**: `blocked` but refused (see below); unknown: the probe couldn't run |

Reach checks run for the VLAN the address is in, even when the port isn't in
the map. Each is a TCP connect (2-second limit, all in parallel), closed at
once without sending data.

**"Refused" on an expected-blocked target is a warning.** A TCP reset comes
from the destination host itself: the zone policy let the packet through and
only the host firewall (or a closed port) stopped it. That's one layer of
protection instead of two, worth fixing in the zone policy.

## The screen

A verdict banner first: **MATCHES THE MAP**, **CHECK THE WARNINGS**,
**MISMATCH** or **INCOMPLETE** (something couldn't be checked, or the map is
unusable, which shows as a `MAP` line). Without a map there is no banner,
only "no expected map to compare with": a passing link alone is never
called a match. Then one row per line, result first; Up/Down scroll, Enter
shows a line in full (reach targets, expected values), Esc goes back. While a
check runs (a few seconds: probes wait for answers) the banner says
**CHECKING...** and the previous result stays visible.

**A probe never runs unpinned.** If the wired interface can't be pinned, the
probe reports "probe failed" (unknown) rather than risk a ✓ that came over
the Wi-Fi.
