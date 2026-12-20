#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""The one privacy matcher: which names and home directories count as the maintainer's, for every check that looks for
them (the pre-push hook tools/hooks/pre-push before a push, tools/check/tracked-files.py over the tracked files,
tools/check/build-paths.py over built artifacts and, through it, site-paths.sh over the documentation site's sources).

Names, looked up at scan time and never written anywhere: the current user (USER, LOGNAME, the login name), the host
names (hostname, its short form, and on macOS `scutil --get LocalHostName` and `ComputerName`), every value of
`git config --get-all kuicksilver.privacy.names` and KSL_PRIVACY_NAMES (comma-separated). A name shorter than four
characters, and a generic account or placeholder name (GENERIC), is not looked for. A name matches in any case as a
word: no ASCII letter right before or after it (a digit, '_' or '.' is a boundary, so `zorbexquill99` and
`x_zorbex` are found); a space inside it matches ' ', '.', '_', '-' or nothing (`Zorbex_Quill`, `zorbex.quill`,
`ZorbexQuill`). A name with letters outside ASCII is also looked for as it is, lower, upper and title case, in UTF-8
and UTF-16 (`literals`; Python's case folding on bytes is ASCII only).
Home directories: `/Users/<name>/`, `/home/<name>/` or `<drive>:\\Users\\<name>\\` (also with `/`, any case), not after
a letter, digit, `}`, `)` or `$` (so `$tmp/home/x/` is a fixture's directory), unless <name> is in GENERIC (the tests'
placeholder accounts: someone, builder, runner, user, ...).

Usage: privacy.py --stdin [--label <what>]   scan standard input (any bytes, text or binary): one line per finding,
                                             `<label>:<line> | home path|local name`, the matched text left out; exit 1
                                             on a finding, 0 without; 2 when no name is configured (`git config
                                             kuicksilver.privacy.names`) and KSL_PRIVACY_REQUIRE_NAMES=1 (the hook)
       privacy.py --commits <sha>...          what each commit would publish: its message, author and committer, the
                                             lines it adds to text files and the whole content of each binary file it
                                             adds or changes (the pre-push hook); same output and exit status
Stdlib only, Python 3.9 or newer; run as python3 -I, or load it (tools/check/build-paths.py, tracked-files.py).
"""
import getpass
import os
import re
import socket
import subprocess
import sys

sys.dont_write_bytecode = True  # no __pycache__ in the tree

# account and host names that say nothing about a person (build machines, containers) and the placeholder accounts of
# the tests' and the documentation's paths: neither looked for as a name nor taken for a real home directory
GENERIC = {"localhost", "root", "runner", "admin", "user", "username", "build", "builder", "ubuntu", "docker", "jenkins",
           "someone", "name", "example", "me", "you"}
MIN_NAME = 4
HOME = re.compile(rb"(?<![\w})$])(?:/(?:Users|home)/|(?i:[a-z]:(?:\\\\|\\|/)users(?:\\\\|\\|/)))([A-Za-z0-9._-]+)(?:/|\\)")
LETTERS = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
SEPARATOR = rb"[ ._-]*"   # what a space inside a configured name matches


def _run(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def configured_names():
    """`git config --get-all kuicksilver.privacy.names` of the current checkout, and KSL_PRIVACY_NAMES."""
    names = _run("git", "config", "--get-all", "kuicksilver.privacy.names").splitlines()
    names += os.environ.get("KSL_PRIVACY_NAMES", "").split(",")
    return [n.strip() for n in names if n.strip()]


def local_names():
    """The user and host names of this machine and the configured private names, longest first."""
    names = [os.environ.get("USER", ""), os.environ.get("LOGNAME", "")]
    try:
        names.append(getpass.getuser())
    except Exception:
        pass
    host = socket.gethostname()
    names += [host, host.split(".")[0]]
    if sys.platform == "darwin":
        names += [_run("scutil", "--get", "LocalHostName").strip(), _run("scutil", "--get", "ComputerName").strip()]
    names += configured_names()
    names = {n.strip() for n in names if n and len(n.strip()) >= MIN_NAME and n.strip().lower() not in GENERIC}
    return sorted(names, key=len, reverse=True)


def name_pattern(name):
    """A name's bytes pattern (no boundaries): escaped, any case, a space matching SEPARATOR."""
    parts = [re.escape(p.encode("utf-8")) for p in name.split(" ") if p]
    return b"(?i:" + SEPARATOR.join(parts) + b")"


def literals(names):
    """The patterns of the names without boundaries: each as name_pattern, and a non-ASCII one also as it is, lower,
    upper and title case in UTF-8 and UTF-16 LE and BE."""
    out = [name_pattern(n) for n in names]
    for n in names:
        if not n.isascii():
            for form in sorted({n, n.lower(), n.upper(), n.title()}):
                out += [re.escape(form.encode(enc)) for enc in ("utf-8", "utf-16-le", "utf-16-be")]
    return out


def word_rx(names):
    """The names as words (no ASCII letter before or after), or None when there are none."""
    lits = literals(names)
    return re.compile(b"(?<![A-Za-z])(?:" + b"|".join(lits) + b")(?![A-Za-z])") if lits else None


def homes(data):
    """The home directories of real accounts in data: (offset, account) for each, placeholders left out."""
    return [(m.start(), m.group(1)) for m in HOME.finditer(data) if m.group(1).decode("ascii").lower() not in GENERIC]


def findings(data, names_rx):
    """(line, kind) for every home path and name in data, kind "home path" or "local name"."""
    out = [(data.count(b"\n", 0, at) + 1, "home path") for at, _ in homes(data)]
    if names_rx is not None:
        out += [(data.count(b"\n", 0, m.start()) + 1, "local name") for m in names_rx.finditer(data)]
    return sorted(set(out))


def _git(*args):
    return subprocess.run(["git", *args], capture_output=True)


def commit_findings(sha, names_rx):
    """What a commit would publish: its message, author and committer, the lines it adds to text files and the whole
    content of every binary file it adds or changes (Git shows those as "Binary files differ" only). A finding is
    `<short>:<what>:<line> | <kind>`; one that cannot be read is a finding too."""
    short = sha[:10]
    out = []
    meta = _git("log", "-1", "--format=%an <%ae>%n%cn <%ce>%n%B", sha)
    if meta.returncode != 0:
        return [f"{short} | unreadable | git log failed"]
    out += [f"{short}:message:{line} | {kind}" for line, kind in findings(meta.stdout, names_rx)]
    diff = _git("show", "--format=", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", sha)
    if diff.returncode != 0:
        return out + [f"{short} | unreadable | git show failed"]
    added = b"\n".join(l[1:] for l in diff.stdout.split(b"\n") if l.startswith(b"+") and not l.startswith(b"+++"))
    out += [f"{short}:added line {line} | {kind}" for line, kind in findings(added, names_rx)]
    stat = _git("diff-tree", "-r", "--root", "--no-commit-id", "--numstat", "-z", "--diff-filter=d", "--no-renames", sha)
    if stat.returncode != 0:
        return out + [f"{short} | unreadable | git diff-tree failed"]
    for rec in stat.stdout.split(b"\0"):
        if not rec.startswith(b"-\t-\t"):
            continue   # a text file: its added lines are above
        path = rec[4:].decode("utf-8", "surrogateescape")
        blob = _git("cat-file", "blob", f"{sha}:{path}")
        if blob.returncode != 0:
            out.append(f"{short}:{path} | unreadable | its content cannot be read")
            continue
        out += [f"{short}:{path}:{line} | {kind} (binary)" for line, kind in findings(blob.stdout, names_rx)]
    return out


def main(argv):
    label = "stdin"
    if argv[:1] == ["--commits"]:
        if os.environ.get("KSL_PRIVACY_REQUIRE_NAMES") == "1" and not configured_names():
            print("privacy: no kuicksilver.privacy.names in git config (docs/process.md)", file=sys.stderr)
            return 2
        rx = word_rx(local_names())
        found = [f for sha in argv[1:] for f in commit_findings(sha, rx)]
        for f in found:
            print(f)
        return 1 if found else 0
    if argv[:1] != ["--stdin"]:
        print(__doc__.split("Usage: ")[1].split("\n")[0], file=sys.stderr)
        return 2
    if argv[1:2] == ["--label"] and len(argv) == 3:
        label = argv[2]
    elif len(argv) != 1:
        print("usage: privacy.py --stdin [--label <what>]", file=sys.stderr)
        return 2
    if os.environ.get("KSL_PRIVACY_REQUIRE_NAMES") == "1" and not configured_names():
        print("privacy: no kuicksilver.privacy.names in git config (docs/process.md)", file=sys.stderr)
        return 2
    found = findings(sys.stdin.buffer.read(), word_rx(local_names()))
    for line, kind in found:
        print(f"{label}:{line} | {kind}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
