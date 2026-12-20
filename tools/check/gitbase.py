#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""The base commit a branch is judged against, for every gate that compares with one (fuzz-formats.py, test-sleeps.py,
sentinel.py, race-repeat.sh, changed-modules.sh, lint-gates.sh): one order, so a gate never sees another base than its
neighbour, locally or in CI.

Order: KSL_BASE when it is set (empty: there is no base; CI's lint job sets it, to the commit before a push or the merge
base with origin/main), else the merge base of HEAD with origin/main, else with main. A CI checkout has no local main
(only refs/remotes/origin/main is fetched), so origin/main comes first; a local main that is behind origin/main does not
move the base back either.
A ratchet (sentinel.py) takes every base it can find instead (`bases`): KSL_BASE's and both merge bases, so neither a
stale local main nor a stale origin/main lets in what the other forbids.

Usage: gitbase.py [--root DIR] [--all]   prints the base (with --all every base, one per line); nothing when there is
                                          none, and the reason on standard error; exit 0 either way, 2 on a usage error
       gitbase.py --scan [<root>]            the gate: a merge base with main or origin/main computed by hand under tools/
                                          or .github/ (not in *-test.sh) is a finding; exit 1 on one
Stdlib only, Python 3.9 or newer; run as python3 -I, or import it (base_commit, bases).
"""
import os
import re
import subprocess
import sys

ENV = "KSL_BASE"
REFS = ("origin/main", "main")


def _git(root, *args):
    return subprocess.run(["git", "-C", root, *args], capture_output=True, text=True)


def _commit(root, rev):
    return _git(root, "rev-parse", "-q", "--verify", f"{rev}^{{commit}}").stdout.strip() or None


def merge_bases(root):
    """The merge bases of HEAD with origin/main and with main, in that order, each once, the missing ones left out."""
    out = []
    for ref in REFS:
        mb = _git(root, "merge-base", "HEAD", ref).stdout.strip()
        if mb and mb not in out:
            out.append(mb)
    return out


def base_commit(root):
    """(commit, None), or (None, why) when there is no base."""
    if ENV in os.environ:
        given = os.environ[ENV].strip()
        if not given:
            return None, f"{ENV} is empty: no base"
        sha = _commit(root, given)
        return (sha, None) if sha else (None, f"{ENV}={given} is no commit here")
    found = merge_bases(root)
    return (found[0], None) if found else (None, "no merge base of HEAD with origin/main or main")


def bases(root):
    """Every base a ratchet compares with: KSL_BASE's commit when it names one, then the merge bases, each once."""
    out = []
    given = os.environ.get(ENV, "").strip()
    if given:
        sha = _commit(root, given)
        if sha:
            out.append(sha)
    for mb in merge_bases(root):
        if mb not in out:
            out.append(mb)
    return out


# --scan: a merge base with main or origin/main computed outside this file (an ancestry test, --is-ancestor, is no base)
_COPY = re.compile(r"""merge-base(?!\s+--is-ancestor)(?!["'],\s*["']--is-ancestor).{0,80}?\b(?:origin/)?main\b""")


def scan(root):
    r = _git(root, "ls-files", "-z", "--", "tools", ".github")
    found = []
    for path in sorted(p for p in r.stdout.split("\0") if p):
        if path == "tools/check/gitbase.py" or path.endswith("-test.sh") or path.startswith("tools/fuzz/"):
            continue
        try:
            with open(os.path.join(root, path), encoding="utf-8") as f:
                lines = f.read().split("\n")
        except (OSError, UnicodeDecodeError):
            continue
        for n, line in enumerate(lines, 1):
            if _COPY.search(line):
                found.append(f"{path}:{n} | base | a merge base with main computed by hand: use tools/check/gitbase.py")
    return found


def main(argv):
    root, every = ".", False
    args = list(argv)
    if args[:1] == ["--scan"] and len(args) <= 2:
        found = scan(args[1] if len(args) == 2 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
        for f in found:
            print(f)
        print(f"gitbase: {len(found)} finding(s)")
        return 1 if found else 0
    while args:
        a = args.pop(0)
        if a == "--root" and args:
            root = args.pop(0)
        elif a == "--all":
            every = True
        else:
            print(__doc__.split("Usage: ")[1].split("\n")[0], file=sys.stderr)
            return 2
    if every:
        for b in bases(root):
            print(b)
        return 0
    sha, why = base_commit(root)
    if sha:
        print(sha)
    else:
        print(f"gitbase: {why}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
