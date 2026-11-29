#!/usr/bin/env python3
"""publish.py: copy the checked pocketops tree to the public copy, and tag releases.

pocketops is published as a one-way showcase. In FirbLab, the `public:publish`
CI job runs this script; it pushes to the private GitLab project
pocketops-public, which a GitLab push mirror sends to GitHub.

Nothing is rewritten: the public tree is exactly the tracked files of the
private commit, minus the paths in `.public-exclude`. The check and the copy
use the same code (public_check), so they can never disagree about what goes
out.

Modes:
  main  For a commit on private main. Runs the deny-list check over the files
        and over the commit subject (the first line; the body is never
        published). If a newer commit is already on private main, does
        nothing (a later pipeline publishes the newer tree). Otherwise copies
        the tree into the public repo and commits it with the private subject
        ("Initial public release" for the first commit) under a fixed bot
        identity. An unchanged tree makes no commit.
  tag   For a protected vX.Y.Z tag. Finds the newest public main commit whose
        tree equals the tagged commit's filtered tree and puts an annotated
        tag on it. Never pushes main: if no such commit exists, it fails.

Exit codes: 0 done, unchanged or skipped; 1 deny-list finding (files or
subject); 2 configuration or git failure.

Never prints matched text, deny values or the token. The token reaches git
through a temporary GIT_ASKPASS helper, never through a URL.

Usage (CI):
    python3 -I scripts/publiccheck/publish.py --mode main
    python3 -I scripts/publiccheck/publish.py --mode tag
Environment: PUBLIC_PUSH_TOKEN, PUBLIC_DENYLIST_B64, CI_COMMIT_SHA,
CI_COMMIT_TAG, CI_SERVER_HOST; optional PUBLIC_REPO_URL.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path

# `python3 -I` leaves the script's own directory off sys.path; CI runs it that way.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from public_check import (  # noqa: E402
    ENV_VAR,
    EXCLUDE_FILE,
    DenylistError,
    Rule,
    denylist_from_b64,
    denylist_from_sanitize_yml,
    is_excluded,
    load_excludes,
    scan_repo,
    scan_text,
)

BOT_NAME = "pocketops publisher"
# A reserved domain: no account can claim it, so no one appears as the author.
BOT_EMAIL = "pocketops-publisher@example.invalid"
INITIAL_SUBJECT = "Initial public release"
TAG_RE = re.compile(r"^v(\d+\.\d+\.\d+)$")
TOKEN_ENV = "POCKETOPS_PUBLISH_TOKEN"  # only inside git's environment


class GitError(Exception):
    """A git command failed; the message is safe to print."""


def _git(cwd: Path, *args: str, env: Mapping[str, str] | None = None, input_text: str | None = None,
         redact: str | None = None, public: bool = False) -> str:
    """Run git. `public=True` for calls that reach the public repo: they clear
    any credential helper so only our askpass helper can answer. Calls to the
    private origin keep the runner's own credentials."""
    full = {**os.environ, **(env or {})}
    helper = ["-c", "credential.helper="] if public else []
    res = subprocess.run(
        ["git", "-C", str(cwd), *helper, *args],
        capture_output=True, text=True, env=full, input=input_text,
    )
    if res.returncode != 0:
        msg = (res.stderr or res.stdout).strip().splitlines()
        tail = msg[-1] if msg else f"exit {res.returncode}"
        if redact:
            tail = tail.replace(redact, "***")
        raise GitError(f"git {args[0]} failed: {tail}")
    return res.stdout


def filtered_files(root: Path, excludes: list[str]) -> list[str]:
    out = _git(root, "ls-files", "-z")
    return sorted(p for p in out.split("\0") if p and not is_excluded(p, excludes))


def tree_hash(root: Path, files: list[str]) -> str:
    """The git tree hash of exactly `files` as recorded in root's index."""
    keep = set(files)
    entries = []
    for line in _git(root, "ls-files", "-s", "-z").split("\0"):
        if not line:
            continue
        meta, path = line.split("\t", 1)
        if path in keep:
            mode, sha, _stage = meta.split()
            entries.append(f"{mode} {sha}\t{path}")
    with tempfile.TemporaryDirectory() as d:
        env = {"GIT_INDEX_FILE": str(Path(d) / "index")}
        _git(root, "read-tree", "--empty", env=env)
        _git(root, "update-index", "-z", "--index-info", env=env, input_text="\0".join(entries) + "\0")
        return _git(root, "write-tree", env=env).strip()


def subject(root: Path, rev: str) -> str:
    return _git(root, "log", "-1", "--format=%s", rev).strip()


def _askpass_env(d: Path, token: str) -> dict[str, str]:
    helper = d / "askpass.sh"
    helper.write_text(
        '#!/bin/sh\ncase "$1" in\n  Username*) echo oauth2 ;;\n'
        f'  *) printf \'%s\\n\' "${TOKEN_ENV}" ;;\nesac\n',
        encoding="utf-8",
    )
    helper.chmod(stat.S_IRWXU)
    return {"GIT_ASKPASS": str(helper), "GIT_TERMINAL_PROMPT": "0", TOKEN_ENV: token}


def _bot_env() -> dict[str, str]:
    return {
        "GIT_AUTHOR_NAME": BOT_NAME, "GIT_AUTHOR_EMAIL": BOT_EMAIL,
        "GIT_COMMITTER_NAME": BOT_NAME, "GIT_COMMITTER_EMAIL": BOT_EMAIL,
    }


def _check(root: Path, rules: list[Rule]) -> bool:
    findings, _ = scan_repo(root, rules, load_excludes(root / EXCLUDE_FILE))
    for f in findings:
        print(f"{f.path}:{f.line}: matches {f.label}")
    if findings:
        print(f"publish: {len(findings)} deny-list finding(s); nothing published", file=sys.stderr)
    return not findings


def _clone(url: str, work: Path, env: dict[str, str], token: str) -> bool:
    """Clone the public repo into `work`; True if it already has a main branch."""
    if work.exists():
        shutil.rmtree(work)
    work.parent.mkdir(parents=True, exist_ok=True)
    _git(work.parent, "clone", "--quiet", url, str(work), env=env, redact=token, public=True)
    heads = _git(work, "ls-remote", "--heads", "origin", "main", env=env, redact=token, public=True)
    return bool(heads.strip())


def _replace_tree(root: Path, work: Path, files: list[str]) -> None:
    for entry in work.iterdir():
        if entry.name == ".git":
            continue
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry)
        else:
            entry.unlink()
    for rel in files:
        src, dst = root / rel, work / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_symlink():
            os.symlink(os.readlink(src), dst)
        else:
            shutil.copy2(src, dst)


def publish_main(root: Path, public_url: str, token: str, rules: list[Rule], private_tip: str, rev: str,
                 workdir: Path | None = None) -> int:
    if private_tip != rev:
        print(f"publish: {rev[:12]} is no longer the tip of private main; a later pipeline publishes the newer tree")
        return 0
    if not _check(root, rules):
        return 1
    subj = subject(root, rev)
    hits = scan_text("commit subject", subj, rules)
    if hits:
        for h in hits:
            print(f"commit subject: matches {h.label}")
        print("publish: the commit subject holds a private value; nothing published", file=sys.stderr)
        return 1
    files = filtered_files(root, load_excludes(root / EXCLUDE_FILE))
    with tempfile.TemporaryDirectory() as d:
        work = workdir or Path(d) / "public"
        env = _askpass_env(Path(d), token)
        try:
            has_main = _clone(public_url, work, env, token)
            _git(work, "checkout", "-q", "-B", "main", *(["origin/main"] if has_main else []))
            _replace_tree(root, work, files)
            # --force: the tree is exactly the checked file list, so a tracked file
            # that matches the copied .gitignore must still go out.
            _git(work, "add", "-A", "--force")
            if has_main and _git(work, "status", "--porcelain").strip() == "":
                print("publish: public tree unchanged")
                return 0
            message = subj if has_main else INITIAL_SUBJECT
            _git(work, "commit", "-q", "-m", message, env=_bot_env())
            _git(work, "push", "--quiet", "origin", "main", env=env, redact=token, public=True)
        except GitError as e:
            print(f"publish: {e}", file=sys.stderr)
            return 2
    print(f"publish: public main updated ({message})")
    return 0


def publish_tag(root: Path, public_url: str, token: str, rules: list[Rule], rev: str, tag: str,
                workdir: Path | None = None) -> int:
    m = TAG_RE.match(tag)
    if not m:
        print(f"publish: {tag!r} is not a vX.Y.Z tag", file=sys.stderr)
        return 2
    if not _check(root, rules):
        return 1
    want = tree_hash(root, filtered_files(root, load_excludes(root / EXCLUDE_FILE)))
    with tempfile.TemporaryDirectory() as d:
        work = workdir or Path(d) / "public"
        env = _askpass_env(Path(d), token)
        try:
            if not _clone(public_url, work, env, token):
                print("publish: the public repo has no main branch yet", file=sys.stderr)
                return 2
            target = None
            for line in _git(work, "log", "--format=%H %T", "origin/main").splitlines():
                commit, tree = line.split()
                if tree == want:
                    target = commit
                    break
            if target is None:
                print(f"publish: the tree of {rev[:12]} is not on public main; publish main first", file=sys.stderr)
                return 2
            existing = _git(work, "ls-remote", "--tags", "origin", f"refs/tags/{tag}^{{}}", env=env, redact=token,
                            public=True)
            if not existing.strip():
                existing = _git(work, "ls-remote", "--tags", "origin", f"refs/tags/{tag}", env=env, redact=token,
                                public=True)
            if existing.strip():
                if existing.split()[0] == target:
                    print(f"publish: {tag} already on the public commit")
                    return 0
                print(f"publish: {tag} already points at another public commit", file=sys.stderr)
                return 2
            _git(work, "tag", "-a", tag, "-m", f"pocketops {m.group(1)}", target, env=_bot_env())
            _git(work, "push", "--quiet", "origin", f"refs/tags/{tag}", env=env, redact=token, public=True)
        except GitError as e:
            print(f"publish: {e}", file=sys.stderr)
            return 2
    print(f"publish: tagged {tag} on public main")
    return 0


def main(argv: list[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    env = os.environ if env is None else env
    ap = argparse.ArgumentParser(description="Publish the checked tree to the public copy.")
    ap.add_argument("--mode", choices=["main", "tag"], required=True)
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--sanitize-yml", type=Path)
    ap.add_argument("--public-url")
    args = ap.parse_args(argv)

    try:
        if env.get(ENV_VAR):
            rules = denylist_from_b64(env[ENV_VAR])
        elif args.sanitize_yml is not None:
            rules = denylist_from_sanitize_yml(args.sanitize_yml)
        else:
            print(f"publish: {ENV_VAR} is not set (FirbLab Terraform Layer 03)", file=sys.stderr)
            return 2
    except DenylistError as e:
        print(f"publish: {e}", file=sys.stderr)
        return 2

    token = env.get("PUBLIC_PUSH_TOKEN", "")
    url = args.public_url or env.get("PUBLIC_REPO_URL") or (
        f"https://{env['CI_SERVER_HOST']}/applications/pocketops-public.git" if env.get("CI_SERVER_HOST") else "")
    if not url or (url.startswith("https://") and not token):
        print("publish: the public repo URL or PUBLIC_PUSH_TOKEN is missing (FirbLab Terraform Layer 03)",
              file=sys.stderr)
        return 2
    root = args.root
    try:
        rev = env.get("CI_COMMIT_SHA") or _git(root, "rev-parse", "HEAD").strip()
        if args.mode == "main":
            tip_line = _git(root, "ls-remote", "origin", "refs/heads/main").split()
            if not tip_line:
                print("publish: cannot read private main from origin", file=sys.stderr)
                return 2
            return publish_main(root, url, token, rules, tip_line[0], rev)
        return publish_tag(root, url, token, rules, rev, env.get("CI_COMMIT_TAG", ""))
    except GitError as e:
        print(f"publish: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
