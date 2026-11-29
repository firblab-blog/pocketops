"""Tests for public_check.py (run: python3 -I -m unittest discover -s scripts/publiccheck -p 'test_*.py').

The deny values here are made up (a TEST-NET-free private-looking literal and
an .invalid domain); none of them is a real FirbLab value.
"""

import base64
import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from public_check import (
    DenylistError,
    Finding,
    denylist_from_b64,
    denylist_from_sanitize_yml,
    is_excluded,
    load_excludes,
    main,
    scan_repo,
    scan_text,
)

try:
    import yaml  # noqa: F401

    HAVE_YAML = True
except ImportError:
    HAVE_YAML = False

LITERAL = "10.99.88.77"
DOMAIN = "secret.example.invalid"


def b64(obj) -> str:
    raw = obj if isinstance(obj, str) else json.dumps(obj)
    return base64.b64encode(raw.encode()).decode()


BLOB = b64(
    {
        "version": 1,
        "literals": [LITERAL],
        "patterns": [{"name": "fake_domain", "pattern": r"secret\.example\.invalid"}],
    }
)
RULES = denylist_from_b64(BLOB)


def run_main(root: Path, env: dict, argv: list[str] | None = None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(["--root", str(root), *(argv or [])], env=env)
    return code, out.getvalue(), err.getvalue()


class RepoCase(unittest.TestCase):
    """A throwaway git repository; write() tracks a file unless told not to."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self._tmp.name)
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rel: str, data, track: bool = True):
        path = self.repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, bytes):
            path.write_bytes(data)
        else:
            path.write_text(data, encoding="utf-8")
        if track:
            subprocess.run(["git", "-C", str(self.repo), "add", rel], check=True)


class ScanTextTests(unittest.TestCase):
    def test_literal_hit_reports_path_line_label(self):
        self.assertEqual(
            scan_text("a.rs", f"x\nip = {LITERAL}\n", RULES),
            [Finding("a.rs", 2, "sanitize.yml replacement 1")],
        )

    def test_pattern_hit(self):
        self.assertEqual(
            scan_text("b.md", f"see {DOMAIN}", RULES),
            [Finding("b.md", 1, "fake_domain")],
        )


class LineEndTests(unittest.TestCase):
    """sanitize.yml has literals that end in a newline (firblab's sanitizer
    matches them against the whole file); they must still fire here."""

    def test_newline_terminated_literal_matches(self):
        rules = denylist_from_b64(b64({"version": 1, "literals": ["key = 7\n"], "patterns": []}))
        self.assertEqual(
            scan_text("c.ini", "a\nkey = 7\nb\n", rules),
            [Finding("c.ini", 2, "sanitize.yml replacement 1")],
        )

    def test_multiline_literal_reports_its_first_line(self):
        rules = denylist_from_b64(b64({"version": 1, "literals": ["one\ntwo"], "patterns": []}))
        self.assertEqual(
            scan_text("d.txt", "zero\none\ntwo\n", rules),
            [Finding("d.txt", 2, "sanitize.yml replacement 1")],
        )

    def test_line_numbers_count_only_newlines(self):
        # A form feed is a line break to str.splitlines() but not to grep or editors.
        self.assertEqual(
            scan_text("e.txt", f"a\x0cb\n{LITERAL}\n", RULES),
            [Finding("e.txt", 2, "sanitize.yml replacement 1")],
        )


class ExcludeTests(unittest.TestCase):
    def test_exclude_dir_prefix_is_exact(self):
        self.assertFalse(is_excluded("docs/superpowers-notes.md", ["docs/superpowers/"]))
        self.assertTrue(is_excluded("docs/superpowers/plans/p.md", ["docs/superpowers/"]))

    def test_load_excludes_skips_comments_and_blanks(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / ".public-exclude"
            p.write_text("# comment\n\ndocs/superpowers/\n", encoding="utf-8")
            self.assertEqual(load_excludes(p), ["docs/superpowers/"])
            self.assertEqual(load_excludes(Path(d) / "missing"), [])


class ScanRepoTests(RepoCase):
    def test_output_never_contains_matched_text(self):
        self.write("a.rs", f"x\nip = {LITERAL}\n")
        self.write("b.md", f"see {DOMAIN}\n")
        code, out, err = run_main(self.repo, env={"PUBLIC_DENYLIST_B64": BLOB})
        self.assertEqual(code, 1)
        self.assertNotIn(LITERAL, out + err)
        self.assertNotIn(DOMAIN, out + err)
        self.assertIn("a.rs:2: matches sanitize.yml replacement 1", out)
        self.assertIn("b.md:1: matches fake_domain", out)

    def test_excluded_dir_is_not_scanned(self):
        self.write(".public-exclude", "docs/superpowers/\n")
        self.write("docs/superpowers/x.md", f"{LITERAL}\n")
        self.assertEqual(scan_repo(self.repo, RULES, ["docs/superpowers/"])[0], [])
        code, out, _ = run_main(self.repo, env={"PUBLIC_DENYLIST_B64": BLOB})
        self.assertEqual(code, 0, out)

    def test_untracked_file_is_not_scanned(self):
        self.write("scratch.txt", f"{LITERAL}\n", track=False)
        self.assertEqual(scan_repo(self.repo, RULES, []), ([], 0))

    def test_binary_file_is_skipped_and_counted(self):
        self.write("img.png", b"\x00PNG " + LITERAL.encode())
        self.assertEqual(scan_repo(self.repo, RULES, []), ([], 1))

    def test_symlink_target_text_is_scanned(self):
        # The link string is what gets published, not the file it points to.
        import os
        os.symlink(f"/srv/{LITERAL}/data", self.repo / "link")
        subprocess.run(["git", "-C", str(self.repo), "add", "link"], check=True)
        self.assertEqual(scan_repo(self.repo, RULES, [])[0], [Finding("link", 1, "sanitize.yml replacement 1")])

    def test_non_utf8_text_is_scanned(self):
        self.write("latin.txt", f"caf\xe9 {LITERAL}\n".encode("latin-1"))
        self.assertEqual(len(scan_repo(self.repo, RULES, [])[0]), 1)

    def test_clean_tree_exits_0(self):
        self.write("ok.rs", "fn main() {}\n")
        code, out, _ = run_main(self.repo, env={"PUBLIC_DENYLIST_B64": BLOB})
        self.assertEqual(code, 0)
        lines = out.strip().splitlines()
        self.assertEqual(lines[0], "public-check: deny-list from PUBLIC_DENYLIST_B64, 2 rules")
        self.assertTrue(lines[-1].startswith("public-check: 0 finding(s) in 0 file(s)"), lines[-1])

    def test_missing_denylist_in_ci_is_an_error(self):
        code, _, err = run_main(self.repo, env={"CI": "true"})
        self.assertEqual(code, 2)
        self.assertIn("PUBLIC_DENYLIST_B64 is not set", err)

    def test_missing_denylist_locally_skips(self):
        code, out, _ = run_main(self.repo, env={})
        self.assertEqual(code, 0)
        self.assertIn("skipped", out)

    def test_bad_denylist_exits_2(self):
        code, _, err = run_main(self.repo, env={"PUBLIC_DENYLIST_B64": "not base64!"})
        self.assertEqual(code, 2)
        self.assertTrue(err.startswith("public-check: "), err)


class DenylistTests(unittest.TestCase):
    def test_empty_denylist_is_an_error(self):
        with self.assertRaises(DenylistError):
            denylist_from_b64(b64({"version": 1, "literals": [], "patterns": []}))

    def test_bad_input_is_an_error(self):
        bad = [
            "not base64!",
            b64("{"),
            b64({"version": 2, "literals": [LITERAL], "patterns": []}),
            b64({"version": 1, "literals": [], "patterns": [{"name": "x", "pattern": "("}]}),
        ]
        for blob in bad:
            with self.subTest(blob=blob):
                self.assertRaises(DenylistError, denylist_from_b64, blob)

    @unittest.skipUnless(HAVE_YAML, "PyYAML not installed")
    def test_sanitize_yml_source(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "sanitize.yml"
            p.write_text(
                "replacements:\n"
                f"  - find: \"{LITERAL}\"\n"
                "    replace: \"x\"\n"
                "    comment: test host\n"
                "leak_patterns:\n"
                "  - name: fake_domain\n"
                "    pattern: 'secret\\.example\\.invalid'\n",
                encoding="utf-8",
            )
            rules = denylist_from_sanitize_yml(p)
            self.assertEqual(len(rules), 2)
            self.assertEqual(
                scan_text("c.md", f"{LITERAL} {DOMAIN}", rules),
                [Finding("c.md", 1, "sanitize.yml replacement 1"), Finding("c.md", 1, "fake_domain")],
            )


if __name__ == "__main__":
    unittest.main()
