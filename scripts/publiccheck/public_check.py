#!/usr/bin/env python3
"""public_check.py: fail if a file bound for the public repo holds a private value.

pocketops is published as a one-way showcase: CI copies each `main` commit
that passes this check into a public repository. Nothing is rewritten on the
way out, so the source itself must be clean. This script scans every tracked
file that is not listed in `.public-exclude` against a deny-list and reports
`<path>:<line>: matches <rule>`. It never prints the matched text or any deny
value, so CI logs stay safe to read.

The deny-list (format version 1, base64 of compact JSON):

    {"version": 1,
     "literals": ["<exact text>", ...],
     "patterns": [{"name": "<rule name>", "pattern": "<Python regex>"}, ...]}

Literals are named `sanitize.yml replacement <N>` (1-based position). In
FirbLab, Terraform Layer 03 builds the list from firblab's
`scripts/sanitize.yml` (the `find` values and `leak_patterns`) and sets it as
the CI variable PUBLIC_DENYLIST_B64. Locally, `--sanitize-yml PATH` reads that
file directly (needs PyYAML).

Where the list comes from, in order: PUBLIC_DENYLIST_B64, then
--sanitize-yml. With neither, CI (the CI variable is set) fails and a local
run prints a notice and skips.

Binary files (a NUL byte in the first 8 KiB) are skipped and counted. Other
files are decoded as UTF-8 with replacement, so a Latin-1 file is still read.

Exit codes: 0 clean (or skipped locally), 1 findings, 2 deny-list missing in
CI or unusable.

Usage:
    python3 -I scripts/publiccheck/public_check.py
    python3 -I scripts/publiccheck/public_check.py --sanitize-yml ../firblab/scripts/sanitize.yml
"""

from __future__ import annotations

import argparse
import base64
import binascii
import fnmatch
import json
import os
import re
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

ENV_VAR = "PUBLIC_DENYLIST_B64"
EXCLUDE_FILE = ".public-exclude"
BINARY_SNIFF = 8192


class DenylistError(Exception):
    """The deny-list is missing a part, malformed or empty."""


@dataclass(frozen=True)
class Rule:
    label: str
    literal: str | None
    regex: re.Pattern[str] | None


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    label: str


def _rules(literals: object, patterns: object) -> list[Rule]:
    if not isinstance(literals, list) or not isinstance(patterns, list):
        raise DenylistError("deny-list needs 'literals' and 'patterns' lists")
    rules: list[Rule] = []
    for i, lit in enumerate(literals, start=1):
        if not isinstance(lit, str) or not lit:
            raise DenylistError(f"literal {i} is not a non-empty string")
        rules.append(Rule(f"sanitize.yml replacement {i}", lit, None))
    for i, pat in enumerate(patterns, start=1):
        if not isinstance(pat, dict) or not isinstance(pat.get("name"), str) or not isinstance(pat.get("pattern"), str):
            raise DenylistError(f"pattern {i} needs a 'name' and a 'pattern'")
        try:
            rx = re.compile(pat["pattern"])
        except re.error as e:
            # The message names the rule, never the pattern text.
            raise DenylistError(f"pattern {pat['name']} is not a valid regex ({e.msg})") from None
        rules.append(Rule(pat["name"], None, rx))
    if not rules:
        raise DenylistError("deny-list is empty")
    return rules


def denylist_from_b64(blob: str) -> list[Rule]:
    try:
        raw = base64.b64decode(blob.strip(), validate=True)
        data = json.loads(raw.decode("utf-8"))
    except (binascii.Error, ValueError):
        raise DenylistError("deny-list is not base64-encoded JSON") from None
    if not isinstance(data, dict) or data.get("version") != 1:
        raise DenylistError("deny-list version is not 1")
    return _rules(data.get("literals"), data.get("patterns"))


def denylist_from_sanitize_yml(path: Path) -> list[Rule]:
    try:
        import yaml
    except ImportError:
        raise DenylistError("PyYAML is needed for --sanitize-yml") from None
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        raise DenylistError(f"cannot read {path}: {type(e).__name__}") from None
    if not isinstance(data, dict):
        raise DenylistError(f"{path} is not a mapping")
    replacements = data.get("replacements")
    if not isinstance(replacements, list) or not all(isinstance(r, dict) for r in replacements):
        raise DenylistError(f"{path} has no 'replacements' list")
    literals = [r.get("find") for r in replacements]
    patterns = [
        {"name": p.get("name"), "pattern": p.get("pattern")} if isinstance(p, dict) else p
        for p in (data.get("leak_patterns") or [])
    ]
    return _rules(literals, patterns)


def load_excludes(path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out


def is_excluded(rel: str, excludes: list[str]) -> bool:
    for ex in excludes:
        if ex.endswith("/"):
            if rel.startswith(ex):
                return True
        elif fnmatch.fnmatchcase(rel, ex):
            return True
    return False


def scan_text(rel: str, text: str, rules: list[Rule]) -> list[Finding]:
    """One finding per rule per line, in line order; lines are counted by "\\n" only.

    Literals are searched in the whole text, like firblab's sanitizer, so a
    literal that ends in or spans a newline still matches; it is reported on
    the line where it starts. Patterns are searched line by line.
    """
    hits: set[tuple[int, int]] = set()  # (line, rule index)
    for i, rule in enumerate(rules):
        if rule.literal is None:
            continue
        start = text.find(rule.literal)
        while start != -1:
            hits.add((text.count("\n", 0, start) + 1, i))
            start = text.find(rule.literal, start + 1)
    for n, line in enumerate(text.split("\n"), start=1):
        for i, rule in enumerate(rules):
            if rule.regex is not None and rule.regex.search(line):
                hits.add((n, i))
    return [Finding(rel, n, rules[i].label) for n, i in sorted(hits)]


def _tracked(root: Path) -> list[str]:
    out = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        check=True,
        capture_output=True,
    ).stdout
    return [p for p in out.decode("utf-8", "surrogateescape").split("\0") if p]


def scan_repo(root: Path, rules: list[Rule], excludes: list[str]) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    binaries = 0
    for rel in _tracked(root):
        if is_excluded(rel, excludes):
            continue
        path = root / rel
        if path.is_symlink():
            # git publishes the link's target string, not the file behind it.
            findings.extend(scan_text(rel, os.readlink(path), rules))
            continue
        if not path.is_file():  # deleted in the work tree, or a submodule
            continue
        data = path.read_bytes()
        if b"\0" in data[:BINARY_SNIFF]:
            binaries += 1
            continue
        findings.extend(scan_text(rel, data.decode("utf-8", errors="replace"), rules))
    return findings, binaries


def main(argv: list[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    env = os.environ if env is None else env
    ap = argparse.ArgumentParser(description="Fail if a public-bound file holds a private value.")
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--sanitize-yml", type=Path)
    args = ap.parse_args(argv)

    try:
        if env.get(ENV_VAR):
            rules, source = denylist_from_b64(env[ENV_VAR]), ENV_VAR
        elif args.sanitize_yml is not None:
            rules, source = denylist_from_sanitize_yml(args.sanitize_yml), "sanitize.yml"
        elif env.get("CI"):
            print(f"public-check: {ENV_VAR} is not set (FirbLab Terraform Layer 03)", file=sys.stderr)
            return 2
        else:
            print(f"public-check: skipped, no deny-list (set {ENV_VAR} or --sanitize-yml)")
            return 0
    except DenylistError as e:
        print(f"public-check: {e}", file=sys.stderr)
        return 2

    print(f"public-check: deny-list from {source}, {len(rules)} rules")
    root = args.root
    findings, binaries = scan_repo(root, rules, load_excludes(root / EXCLUDE_FILE))
    for f in findings:
        print(f"{f.path}:{f.line}: matches {f.label}")
    files = len({f.path for f in findings})
    print(f"public-check: {len(findings)} finding(s) in {files} file(s); {binaries} binary file(s) not scanned")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
