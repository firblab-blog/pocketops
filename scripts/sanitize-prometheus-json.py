#!/usr/bin/env python3
"""Sanitize Alertmanager or Prometheus JSON responses into test fixtures.

Accepts on stdin either:
  - an Alertmanager v2 `GET /api/v2/alerts` response (a JSON array), or
  - a Prometheus `GET /api/v1/query` response ({"status": ..., "data": ...}),
and writes a sanitized copy to stdout. Meant to be fed from the clipboard so
the raw response never touches disk (macOS):

    pbpaste | python3 -I scripts/sanitize-prometheus-json.py --expect alerts \\
      --deny your-domain > crates/pocketops-core/tests/fixtures/alertmanager/alerts.json

Rules (default deny):
  - Alerts: label keys are kept; values are kept only for `alertname`,
    `severity` and `alertstate`, everything else becomes "<key>-<n>".
    Annotation values become placeholder text of similar length (capped);
    URLs become example.lan URLs. Fingerprints, silence/inhibit IDs and
    receiver names are replaced. Timestamps and states are kept. Unknown
    fields are dropped.
  - Prometheus: `status`, `resultType` and sample values are kept; metric
    labels other than `__name__` are replaced as above.
  - Fails closed: unknown shapes, or output that still contains a replaced
    value (6+ characters), a private (RFC 1918) address or a --deny word,
    abort with no output. Diagnostics name keys and lengths, never values.

Python standard library only. Run with -I so nothing is imported from the
current directory.
"""

import argparse
import json
import re
import sys

KEEP_LABELS = {"alertname", "severity", "alertstate", "__name__"}
PRIVATE = re.compile(
    r"\b(10\.\d{1,3}|172\.(1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b"
)
WORDS = (
    "lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod "
    "tempor incididunt ut labore et dolore magna aliqua"
).split()


class Fail(Exception):
    pass


class Sanitizer:
    def __init__(self):
        self.values = {}
        self.replaced = {}
        self.dropped = 0

    def mark(self, original, where):
        if isinstance(original, str):
            self.replaced.setdefault(original, where)

    def label(self, key, value):
        if key in KEEP_LABELS:
            return value
        self.mark(value, f"label {key}")
        k = (key, value)
        if k not in self.values:
            self.values[k] = f"{key}-{sum(1 for x in self.values if x[0] == key) + 1}"
        return self.values[k]

    def labels(self, obj):
        if not isinstance(obj, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in obj.items()
        ):
            raise Fail("labels are not a string map")
        return {k: self.label(k, v) for k, v in obj.items()}

    def text(self, key, value, n):
        if not isinstance(value, str):
            raise Fail(f"annotation {key!r} is not a string")
        self.mark(value, f"annotation {key}")
        if value.startswith(("http://", "https://")):
            return f"https://docs.example.lan/{key}/{n}"
        length = min(len(value), 300)
        words = []
        i = n
        while len(" ".join(words)) < length:
            words.append(WORDS[i % len(WORDS)])
            i += 1
        return " ".join(words)[: max(length, 1)]

    def alert(self, a, n):
        if not isinstance(a, dict):
            raise Fail("alert is not an object")
        out = {}
        for key, value in a.items():
            if key == "labels":
                out[key] = self.labels(value)
            elif key == "annotations":
                if not isinstance(value, dict):
                    raise Fail("annotations are not an object")
                out[key] = {k: self.text(k, v, n) for k, v in value.items()}
            elif key in ("startsAt", "endsAt", "updatedAt"):
                out[key] = value
            elif key == "fingerprint":
                self.mark(value, "fingerprint")
                out[key] = f"{n:016x}"
            elif key == "generatorURL":
                self.mark(value, "generatorURL")
                out[key] = "https://prometheus.example.lan/graph?g0.expr=redacted"
            elif key == "receivers":
                if not isinstance(value, list):
                    raise Fail("receivers is not a list")
                rs = []
                for r in value:
                    name = r.get("name") if isinstance(r, dict) else None
                    self.mark(name, "receiver")
                    rs.append({"name": self.label("receiver", name or "")})
                out[key] = rs
            elif key == "status":
                if not isinstance(value, dict):
                    raise Fail("status is not an object")
                st = {"state": value.get("state")}
                for ids in ("silencedBy", "inhibitedBy", "mutedBy"):
                    if ids in value:
                        lst = value[ids] if isinstance(value[ids], list) else []
                        for x in lst:
                            self.mark(x, ids)
                        st[ids] = [f"{ids}-{n}-{i}" for i, _ in enumerate(lst)]
                out[key] = st
            else:
                self.dropped += 1
        return out

    def prometheus(self, doc):
        data = doc.get("data")
        if doc.get("status") != "success" or not isinstance(data, dict):
            raise Fail("not a successful Prometheus query response")
        rtype = data.get("resultType")
        result = data.get("result")
        if rtype in ("vector", "matrix"):
            if not isinstance(result, list):
                raise Fail("result is not a list")
            rows = []
            for r in result:
                if not isinstance(r, dict):
                    raise Fail("result row is not an object")
                row = {"metric": self.labels(r.get("metric", {}))}
                for k in ("value", "values"):
                    if k in r:
                        row[k] = r[k]
                rows.append(row)
            result = rows
        elif rtype not in ("scalar", "string"):
            raise Fail("unknown resultType")
        return {"status": "success", "data": {"resultType": rtype, "result": result}}


def masked(obj):
    """JSON text of `obj` with kept label values blanked."""
    def walk(o, key=None):
        if isinstance(o, dict):
            return {k: ("" if k in KEEP_LABELS and isinstance(v, str) else walk(v, k))
                    for k, v in o.items()}
        if isinstance(o, list):
            return [walk(x) for x in o]
        return o
    return json.dumps(walk(obj))


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--deny", action="append", default=[], metavar="WORD")
    ap.add_argument(
        "--expect",
        choices=("alerts", "query"),
        required=True,
        help="which response this must be; anything else is refused",
    )
    args = ap.parse_args()
    s = Sanitizer()
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            raise Fail("no input")
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError as e:
            raise Fail(f"input is not JSON (line {e.lineno})") from None
        if args.expect == "alerts":
            if not isinstance(doc, list):
                raise Fail("expected an Alertmanager alerts list, got something else")
            out = [s.alert(a, i + 1) for i, a in enumerate(doc)]
        else:
            if not isinstance(doc, dict):
                raise Fail("expected a Prometheus query response, got something else")
            out = s.prometheus(doc)
        text = json.dumps(out, indent=2, sort_keys=True) + "\n"
        # Check for leftovers in everything except the values kept on
        # purpose (alert names often contain words like "alertmanager"
        # that are also replaced label values elsewhere).
        low = masked(out).lower()
        for original, where in s.replaced.items():
            if len(original) >= 6 and original.lower() in low:
                raise Fail(
                    f"a value replaced from {where} ({len(original)} chars) is still present"
                )
        for word in args.deny:
            if word.lower() in text.lower():
                raise Fail(f"denied word {word!r} is present in the output")
        if PRIVATE.search(text):
            raise Fail("a private (RFC 1918) address is present in the output")
    except Fail as e:
        print(f"sanitize-prometheus-json: refusing: {e}", file=sys.stderr)
        return 1
    sys.stdout.write(text)
    if s.dropped:
        print(f"sanitize-prometheus-json: dropped {s.dropped} unknown fields", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
