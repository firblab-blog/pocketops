#!/usr/bin/env python3
# =============================================================================
# report.py: turn a device-test run's report.json into index.html.
# =============================================================================
# One page: each scenario with its checklist item, pass/fail per check, and
# its screenshots in order (shown at 2x, pixel-sharp). Run by
# scripts/device-test.sh; standard library only.
#
# Usage:   python3 -I scripts/devtest/report.py DIR
# =============================================================================
import html
import json
import os
import sys


def render(report):
    shots = {}
    for s in report["shots"]:
        shots.setdefault(s["scenario"], []).append(s)
    total = len(report["results"])
    passed = sum(r["passed"] for r in report["results"])
    parts = [
        "<!doctype html><meta charset=utf-8><title>pocketops device test</title>",
        "<style>body{font:14px system-ui;margin:24px;background:#111;color:#ddd}"
        "h2{margin:28px 0 6px}.ok{color:#6c6}.fail{color:#f66}"
        "figure{display:inline-block;margin:6px 12px 6px 0}"
        "img{width:640px;image-rendering:pixelated;border:1px solid #444}"
        "figcaption{color:#999}li{margin:2px 0}</style>",
        f"<h1>pocketops device test: {passed}/{total} passed</h1>",
    ]
    for r in report["results"]:
        cls = "ok" if r["passed"] else "fail"
        parts.append(f"<h2 class={cls}>{'PASS' if r['passed'] else 'FAIL'} "
                     f"{html.escape(r['name'])} <small>(checklist {html.escape(r['item'])})"
                     "</small></h2><ul>")
        for c in r["checks"]:
            detail = f" <code>{html.escape(c['detail'])}</code>" if c["detail"] else ""
            parts.append(f"<li class={'ok' if c['ok'] else 'fail'}>"
                         f"{'ok' if c['ok'] else 'FAIL'} {html.escape(c['what'])}{detail}</li>")
        if r["error"]:
            parts.append(f"<li class=fail>FAIL {html.escape(r['error'])}</li>")
        parts.append("</ul>")
        for s in shots.get(r["name"], []):
            parts.append(f"<figure><img src='{html.escape(s['file'])}' alt=''>"
                         f"<figcaption>{html.escape(s['label'])}</figcaption></figure>")
    return "\n".join(parts)


def main():
    out = sys.argv[1]
    with open(os.path.join(out, "report.json")) as f:
        report = json.load(f)
    with open(os.path.join(out, "index.html"), "w") as f:
        f.write(render(report))


if __name__ == "__main__":
    main()
