#!/usr/bin/env python3
"""Sanitize Uptime Kuma /metrics output into a test fixture.

Reads Prometheus text exposition from stdin and writes only the monitor_*
metric families to stdout, with every identifying label value replaced.
The raw output never has to touch disk, and the key is passed to curl on
stdin so it is not visible in the process list (zsh):

    read -rs 'KUMA_KEY?Kuma API key: '
    printf 'user = ":%s"\\n' "$KUMA_KEY" \\
      | curl -sf -K - https://kuma.example.lan/metrics \\
      | python3 -I scripts/sanitize-kuma-metrics.py --deny your-domain \\
      > crates/pocketops-core/tests/fixtures/kuma/metrics.txt
    unset KUMA_KEY

Rules (default deny):
  - Only monitor_* families are kept (pocketops reads nothing else); the
    Node.js runtime and process families are dropped whole, and a count of
    dropped families goes to stderr.
  - Kept as-is: monitor_id, monitor_type, monitor_port, window, and the
    literal "null" in any label. Metric names, values and HELP/TYPE lines.
  - monitor_name -> "Monitor <id>"; monitor_url -> scheme + placeholder host
    + original port; monitor_hostname -> placeholder host. IPs become
    documentation addresses (192.0.2.0/24, RFC 5737), names become
    *.example.lan (RFC 2606-style).
  - Any other label value -> "redacted". Other comment lines are dropped.
  - Fails closed: a line it cannot parse, or output that still contains a
    replaced value or a private (RFC 1918) address, aborts with no output.
    Pass --deny WORD (repeatable) to also refuse output containing WORD,
    for example your domain.

Python standard library only. Run with -I so nothing is imported from the
current directory.
"""

import argparse
import ipaddress
import re
import sys
from urllib.parse import urlsplit

NAME = r"[a-zA-Z_:][a-zA-Z0-9_:]*"
SAMPLE = re.compile(rf"^({NAME})(\{{.*\}})?\s+(\S+)(\s+-?\d+)?$")
COMMENT = re.compile(rf"^# (HELP|TYPE) ({NAME})(\s.*)?$")
VALUE = re.compile(r"^([+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?|[+-]?Inf|NaN)$")
LABEL = re.compile(rf'({NAME})="((?:[^"\\]|\\.)*)"\s*,?\s*')
KEEP = {"monitor_id", "monitor_type", "monitor_port", "window"}
PRIVATE = re.compile(
    r"\b(10\.\d{1,3}|172\.(1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b"
)


class Fail(Exception):
    pass


class Sanitizer:
    def __init__(self):
        self.hosts = {}
        # Metric names of dropped (non-monitor_*) samples and families.
        self.dropped = set()
        # original value -> label key it came from (for safe diagnostics)
        self.replaced = {}

    def mark(self, value, key):
        self.replaced.setdefault(value, key)

    def host(self, original):
        if original not in self.hosts:
            n = len(self.hosts) + 1
            try:
                ipaddress.ip_address(original)
                if n > 254:
                    raise Fail("more than 254 distinct IPs")
                self.hosts[original] = f"192.0.2.{n}"
            except ValueError:
                self.hosts[original] = f"host-{n}.example.lan"
        self.mark(original, "host")
        return self.hosts[original]

    def url(self, original):
        parts = urlsplit(original)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            self.mark(original, "monitor_url")
            return "redacted"
        port = f":{parts.port}" if parts.port else ""
        self.mark(original, "monitor_url")
        return f"{parts.scheme}://{self.host(parts.hostname)}{port}"

    def labels(self, block):
        inner = block[1:-1]
        pairs = []
        pos = 0
        while pos < len(inner):
            m = LABEL.match(inner, pos)
            if not m:
                raise Fail(f"cannot parse labels: {block[:60]}...")
            pairs.append((m.group(1), m.group(2)))
            pos = m.end()
        ids = dict(pairs)
        out = []
        for key, value in pairs:
            if value == "null" or key in KEEP:
                new = value
            elif key == "monitor_name":
                mid = ids.get("monitor_id")
                if mid is None or not mid.isdigit():
                    raise Fail("monitor_name without a numeric monitor_id")
                self.mark(value, key)
                new = f"Monitor {mid}"
            elif key == "monitor_url":
                new = self.url(value)
            elif key == "monitor_hostname":
                new = self.host(value)
            else:
                self.mark(value, key)
                new = "redacted"
            out.append(f'{key}="{new}"')
        return "{" + ",".join(out) + "}"

    def line(self, raw):
        line = raw.rstrip("\n")
        if not line.strip():
            return ""
        if line.startswith("#"):
            m = COMMENT.match(line)
            if not m:
                return None
            if not m.group(2).startswith("monitor_"):
                self.dropped.add(m.group(2))
                return None
            return line
        m = SAMPLE.match(line)
        if not m:
            raise Fail(f"cannot parse line: {line[:60]}...")
        name, block, value, ts = m.groups()
        if not name.startswith("monitor_"):
            self.dropped.add(name)
            return None
        if not VALUE.match(value):
            raise Fail(f"bad value on line: {line[:60]}...")
        labels = self.labels(block) if block else ""
        return f"{name}{labels} {value}{ts or ''}"


def where(text, needle):
    """Where `needle` reappears, described without quoting any value: the
    output line number, metric name, and the label key (or comment) that
    contains it."""
    low = needle.lower()
    for no, line in enumerate(text.splitlines(), 1):
        if low not in line.lower():
            continue
        if line.startswith("#"):
            return f"line {no}, in a HELP/TYPE comment"
        m = SAMPLE.match(line)
        name = m.group(1) if m else "?"
        if low in name.lower():
            return f"line {no}, in the metric name {name}"
        block = (m.group(2) or "") if m else ""
        for key, value in LABEL.findall(block[1:-1]):
            if low in value.lower():
                return f"line {no} ({name}), inside label {key!r}"
            if low in key.lower():
                return f"line {no} ({name}), in the label name {key!r}"
        return f"line {no} ({name}), in the sample value"
    return "location not found"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--deny", action="append", default=[], metavar="WORD")
    args = ap.parse_args()

    s = Sanitizer()
    out = []
    try:
        for raw in sys.stdin:
            new = s.line(raw)
            if new is not None:
                out.append(new)
        text = "\n".join(out).strip() + "\n"
        if len(text.strip()) == 0:
            raise Fail("no input")
        lowered = text.lower()
        for original, key in s.replaced.items():
            if len(original) >= 3 and original.lower() in lowered:
                raise Fail(
                    f"a value replaced from label {key!r} ({len(original)} chars) "
                    f"is still present: {where(text, original)}"
                )
        for word in args.deny:
            if word.lower() in lowered:
                raise Fail(f"denied word {word!r} is present in the output")
        if PRIVATE.search(text):
            raise Fail("a private (RFC 1918) address is present in the output")
    except Fail as e:
        print(f"sanitize-kuma-metrics: refusing: {e}", file=sys.stderr)
        return 1
    sys.stdout.write(text)
    if s.dropped:
        print(
            f"sanitize-kuma-metrics: dropped {len(s.dropped)} non-monitor_* metric names",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
