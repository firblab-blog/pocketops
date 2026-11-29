"""Tests for publish.py (run: python3 -I -m unittest discover -s scripts/publiccheck -p 'test_*.py').

A temporary "private" repository stands in for the pocketops checkout and a
bare repository for pocketops-public. Deny values are made up.
"""

import base64
import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from public_check import denylist_from_b64
from publish import BOT_EMAIL, BOT_NAME, filtered_files, publish_main, publish_tag, tree_hash

LITERAL = "10.99.88.77"
# A placeholder, not a credential: low entropy so secret scanners stay quiet.
TOKEN = "placeholder-placeholder-placeholder"
RULES = denylist_from_b64(
    base64.b64encode(json.dumps({"version": 1, "literals": [LITERAL], "patterns": []}).encode()).decode()
)


def git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


class PublishCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name)
        self.priv = base / "private"
        self.pub = base / "public.git"
        self.work = base / "work"
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.priv)], check=True)
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(self.pub)], check=True)
        git(self.priv, "config", "user.email", "dev@example.org")
        git(self.priv, "config", "user.name", "dev")
        self.write(".public-exclude", "docs/superpowers/\n")
        self.write("README.md", "hello\n")
        self.write("docs/superpowers/plan.md", "private plan\n")
        self.first = self.commit("feat: first", "private body line")

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rel: str, text: str):
        p = self.priv / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    def commit(self, subject: str, body: str = "") -> str:
        git(self.priv, "add", "-A")
        msg = subject + (f"\n\n{body}" if body else "")
        git(self.priv, "commit", "-q", "-m", msg)
        return git(self.priv, "rev-parse", "HEAD")

    def run_main(self, rev: str | None = None, tip: str | None = None, url: str | None = None):
        rev = rev or git(self.priv, "rev-parse", "HEAD")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = publish_main(self.priv, url or str(self.pub), TOKEN, RULES, tip or rev, rev, workdir=self.work)
        return code, out.getvalue() + err.getvalue()

    def run_tag(self, tag: str, rev: str | None = None):
        rev = rev or git(self.priv, "rev-parse", "HEAD")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = publish_tag(self.priv, str(self.pub), TOKEN, RULES, rev, tag, workdir=self.work)
        return code, out.getvalue() + err.getvalue()

    def pub_log(self) -> list[str]:
        return git(self.pub, "log", "--format=%s", "main").splitlines()

    def checkout(self, rev: str):
        git(self.priv, "checkout", "-q", rev)


class MainModeTests(PublishCase):
    def test_first_run_creates_initial_public_release(self):
        code, _ = self.run_main()
        self.assertEqual(code, 0)
        self.assertEqual(self.pub_log(), ["Initial public release"])
        files = filtered_files(self.priv, ["docs/superpowers/"])
        self.assertEqual(git(self.pub, "rev-parse", "main^{tree}"), tree_hash(self.priv, files))

    def test_next_commit_uses_checked_subject_and_bot_identity(self):
        self.run_main()
        self.write("README.md", "hello again\n")
        self.commit("feat: second", "more private body")
        code, _ = self.run_main()
        self.assertEqual(code, 0)
        self.assertEqual(self.pub_log()[0], "feat: second")
        self.assertEqual(git(self.pub, "log", "-1", "--format=%an <%ae>|%cn <%ce>", "main"),
                         f"{BOT_NAME} <{BOT_EMAIL}>|{BOT_NAME} <{BOT_EMAIL}>")

    def test_excluded_paths_are_not_published(self):
        self.run_main()
        listing = git(self.pub, "ls-tree", "-r", "--name-only", "main").splitlines()
        self.assertIn("README.md", listing)
        self.assertNotIn("docs/superpowers/plan.md", listing)

    def test_unchanged_tree_makes_no_commit(self):
        self.run_main()
        head = git(self.pub, "rev-parse", "main")
        self.write("docs/superpowers/plan.md", "edited plan\n")
        self.commit("docs: plan only")
        code, out = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("public tree unchanged", out)
        self.assertEqual(git(self.pub, "rev-parse", "main"), head)

    def test_body_is_never_published(self):
        self.run_main()
        self.write("README.md", "v2\n")
        self.commit("feat: two", "secret-ish body text")
        self.run_main()
        self.assertNotIn("secret-ish body text", git(self.pub, "log", "--format=%B", "main"))

    def test_subject_with_deny_hit_fails_1_and_prints_no_value(self):
        self.run_main()
        self.write("README.md", "v2\n")
        self.commit(f"fix: host {LITERAL}")
        code, out = self.run_main()
        self.assertEqual(code, 1)
        self.assertNotIn(LITERAL, out)
        self.assertIn("commit subject: matches", out)
        self.assertEqual(self.pub_log(), ["Initial public release"])

    def test_file_with_deny_hit_fails_1_and_pushes_nothing(self):
        self.write("src.txt", f"ip {LITERAL}\n")
        self.commit("feat: leak")
        code, out = self.run_main()
        self.assertEqual(code, 1)
        self.assertNotIn(LITERAL, out)
        self.assertEqual(git(self.pub, "for-each-ref"), "")

    def test_overtaken_commit_publishes_nothing(self):
        old = self.first
        self.write("README.md", "newer\n")
        newer = self.commit("feat: newer")
        self.checkout(old)
        code, out = self.run_main(rev=old, tip=newer)
        self.assertEqual(code, 0)
        self.assertIn("no longer the tip", out)
        self.assertEqual(git(self.pub, "for-each-ref"), "")

    def test_symlink_is_published_as_symlink(self):
        os.symlink("README.md", self.priv / "link.md")
        self.commit("feat: link")
        self.run_main()
        self.assertEqual(git(self.pub, "ls-tree", "main", "link.md").split()[0], "120000")

    def test_push_failure_is_exit_2(self):
        code, out = self.run_main(url=str(Path(self._tmp.name) / "no-such-repo.git"))
        self.assertEqual(code, 2)
        self.assertNotIn(TOKEN, out)

    def test_token_never_in_output_or_config(self):
        code, out = self.run_main()
        self.assertEqual(code, 0)
        self.assertNotIn(TOKEN, out)
        self.assertNotIn(TOKEN, (self.work / ".git" / "config").read_text(encoding="utf-8"))


class TagModeTests(PublishCase):
    def test_tag_on_published_tree(self):
        self.run_main()
        code, _ = self.run_tag("v1.2.3")
        self.assertEqual(code, 0)
        self.assertEqual(git(self.pub, "rev-parse", "v1.2.3^{commit}"), git(self.pub, "rev-parse", "main"))
        self.assertEqual(git(self.pub, "for-each-ref", "--format=%(contents:subject)", "refs/tags/v1.2.3"),
                         "pocketops 1.2.3")

    def test_tag_after_main_moved_on_finds_older_commit(self):
        self.run_main()
        tagged = git(self.pub, "rev-parse", "main")
        self.write("README.md", "later\n")
        self.commit("feat: later")
        self.run_main()
        self.checkout(self.first)
        code, _ = self.run_tag("v1.0.0", rev=self.first)
        self.assertEqual(code, 0)
        self.assertEqual(git(self.pub, "rev-parse", "v1.0.0^{commit}"), tagged)

    def test_tag_without_matching_tree_fails_and_leaves_main(self):
        self.run_main()
        head = git(self.pub, "rev-parse", "main")
        self.write("README.md", "never published\n")
        unpublished = self.commit("feat: unpublished")
        code, out = self.run_tag("v2.0.0", rev=unpublished)
        self.assertEqual(code, 2)
        self.assertIn("not on public main", out)
        self.assertEqual(git(self.pub, "rev-parse", "main"), head)
        self.assertEqual(git(self.pub, "tag"), "")

    def test_existing_tag_same_commit_is_ok_other_commit_fails(self):
        self.run_main()
        self.assertEqual(self.run_tag("v1.0.0")[0], 0)
        self.assertEqual(self.run_tag("v1.0.0")[0], 0)
        self.write("README.md", "v2\n")
        self.commit("feat: two")
        self.run_main()
        code, out = self.run_tag("v1.0.0")
        self.assertEqual(code, 2)
        self.assertIn("already points", out)

    def test_bad_tag_name_is_exit_2(self):
        self.run_main()
        self.assertEqual(self.run_tag("release-1")[0], 2)


if __name__ == "__main__":
    unittest.main()


HERE = Path(__file__).resolve().parent


class CommandLineTests(PublishCase):
    """The script as CI runs it: `python3 -I scripts/publiccheck/publish.py`."""

    def run_cli(self, *args: str, env: dict | None = None):
        return subprocess.run(
            ["python3", "-I", str(HERE / "publish.py"), *args],
            capture_output=True, text=True, env={"PATH": os.environ["PATH"], **(env or {})},
        )

    def test_runs_isolated_like_ci(self):
        res = self.run_cli("--help")
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_main_mode_from_environment(self):
        origin = Path(self._tmp.name) / "origin.git"
        subprocess.run(["git", "clone", "-q", "--bare", str(self.priv), str(origin)], check=True)
        git(self.priv, "remote", "add", "origin", str(origin))
        blob = base64.b64encode(json.dumps({"version": 1, "literals": [LITERAL], "patterns": []}).encode()).decode()
        res = self.run_cli("--mode", "main", "--root", str(self.priv), "--public-url", str(self.pub),
                           env={"PUBLIC_DENYLIST_B64": blob, "PUBLIC_PUSH_TOKEN": TOKEN})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.pub_log(), ["Initial public release"])
        self.assertNotIn(TOKEN, res.stdout + res.stderr)

    def test_missing_denylist_is_exit_2(self):
        res = self.run_cli("--mode", "main", "--root", str(self.priv), "--public-url", str(self.pub))
        self.assertEqual(res.returncode, 2)

    def test_https_url_without_token_is_exit_2(self):
        blob = base64.b64encode(json.dumps({"version": 1, "literals": [LITERAL], "patterns": []}).encode()).decode()
        res = self.run_cli("--mode", "main", "--root", str(self.priv), "--public-url", "https://example.invalid/x.git",
                           env={"PUBLIC_DENYLIST_B64": blob})
        self.assertEqual(res.returncode, 2)


class HardeningTests(PublishCase):
    def test_askpass_helper_answers_user_and_token(self):
        from publish import _askpass_env

        with tempfile.TemporaryDirectory() as d:
            env = _askpass_env(Path(d), TOKEN)
            run = lambda prompt: subprocess.run([env["GIT_ASKPASS"], prompt], capture_output=True, text=True,
                                                env={**os.environ, **env}).stdout.strip()
            self.assertEqual(run("Username for 'https://h': "), "oauth2")
            self.assertEqual(run("Password for 'https://oauth2@h': "), TOKEN)
            self.assertNotIn(TOKEN, Path(env["GIT_ASKPASS"]).read_text(encoding="utf-8"))

    def test_rejected_push_is_exit_2(self):
        hook = self.pub / "hooks" / "pre-receive"
        hook.write_text("#!/bin/sh\necho refused >&2\nexit 1\n", encoding="utf-8")
        hook.chmod(0o755)
        code, out = self.run_main()
        self.assertEqual(code, 2)
        self.assertNotIn(TOKEN, out)

    def test_bot_email_cannot_belong_to_an_account(self):
        self.assertTrue(BOT_EMAIL.endswith(".invalid"), BOT_EMAIL)

    def test_tracked_file_matching_gitignore_is_published(self):
        self.write(".gitignore", "*.log\n")
        self.write("keep.log", "tracked on purpose\n")
        git(self.priv, "add", "-f", "keep.log")
        self.commit("feat: tracked log")
        self.assertEqual(self.run_main()[0], 0)
        self.assertIn("keep.log", git(self.pub, "ls-tree", "-r", "--name-only", "main").splitlines())
