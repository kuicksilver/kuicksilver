#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""The one privacy matcher: which names and home directories count as the maintainer's, for every check that looks for
them (the pre-push hook tools/hooks/pre-push before a push, tools/check/tracked-files.py over the tracked files,
tools/check/build-paths.py over built artifacts and, through it, site-paths.sh over the documentation site's sources).

Names, looked up at scan time and never written anywhere: the current user (USER, LOGNAME, the login name), the host
names (hostname, its short form, and on macOS `scutil --get LocalHostName` and `ComputerName`), every value of
`git config --get-all kuicksilver.privacy.names` and KSL_PRIVACY_NAMES (comma-separated). A name shorter than four
characters, and a generic account or placeholder name (GENERIC), is not looked for. Any case matches, and a space
inside a name matches ' ', '.', '_', '-' or nothing (`Zorbex_Quill`, `zorbex.quill`, `ZorbexQuill`). A configured
name (`names_rx`: the hook, tracked-files.py) matches anywhere, also inside a longer word (`xzorbexquill`): it is the
maintainer's own and says who they are wherever it stands. A name of the machine matches as a word: no ASCII letter
right before or after it (a digit, '_' or '.' is a boundary), so a host or account name that is also a common word
inside identifiers is not found in them. build-paths.py holds every name to the word rule over built artifacts, where
a name inside a longer identifier is the common false positive. A name with letters outside ASCII is also looked for
as it is, lower, upper and title case, in UTF-8 and UTF-16 (`literals`; Python's case folding on bytes is ASCII only).
Binary content (`pieces`): the bytes as they are, each run of four or more printable ASCII characters written as
UTF-16 (LE or BE; build-paths.py takes the same runs from `utf16_runs`), the entries of a zip (a jar, an AAR; at most
MAX_ENTRIES entries and MAX_INFLATED bytes in all, nested archives two levels deep) and a gzip or zlib stream.
Home directories: `/Users/<name>/`, `/home/<name>/` or `<drive>:\\Users\\<name>\\` (also with `/`, any case), not after
a letter, digit, `}`, `)` or `$` (so `$tmp/home/x/` is a fixture's directory), unless <name> is in GENERIC (the tests'
placeholder accounts: someone, builder, runner, user, ...).

Usage: privacy.py --stdin [--label <what>]   scan standard input (any bytes, text or binary): one line per finding,
                                             `<label>:<line> | home path|local name`, the matched text left out; exit 1
                                             on a finding, 0 without; 2 when no name is configured (`git config
                                             kuicksilver.privacy.names`) and KSL_PRIVACY_REQUIRE_NAMES=1 (the hook)
       privacy.py --commits <sha>...          what each commit would publish: its message, author and committer, the
                                             lines it adds to text files and the whole content of each binary file it
                                             adds or changes (the pre-push hook), decoded as `pieces` says; same output
                                             and exit status
Stdlib only, Python 3.9 or newer; run as python3 -I, or load it (tools/check/build-paths.py, tracked-files.py).
"""
import getpass
import io
import os
import re
import socket
import subprocess
import sys
import zipfile
import zlib

sys.dont_write_bytecode = True  # no __pycache__ in the tree

# account and host names that say nothing about a person (build machines, containers) and the placeholder accounts of
# the tests' and the documentation's paths: neither looked for as a name nor taken for a real home directory
GENERIC = {"localhost", "root", "runner", "admin", "user", "username", "build", "builder", "ubuntu", "docker", "jenkins",
           "someone", "name", "example", "me", "you"}
MIN_NAME = 4
HOME = re.compile(rb"(?<![\w})$])(?:/(?:Users|home)/|(?i:[a-z]:(?:\\\\|\\|/)users(?:\\\\|\\|/)))([A-Za-z0-9._-]+)(?:/|\\)")
LETTERS = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
SEPARATOR = rb"[ ._-]*"   # what a space inside a configured name matches
# four or more printable ASCII characters as UTF-16, each followed (LE) or preceded (BE) by a zero byte
UTF16 = {"UTF-16LE": re.compile(rb"(?:[\t\x20-\x7e]\x00){4,}"), "UTF-16BE": re.compile(rb"(?:\x00[\t\x20-\x7e]){4,}")}
MAX_ENTRIES = 20000        # zip entries read per blob
MAX_INFLATED = 256 << 20   # bytes inflated per blob, all pieces together
MAX_DEPTH = 2              # an archive inside an archive inside the blob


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


def _keep(names):
    names = {n.strip() for n in names if n and len(n.strip()) >= MIN_NAME and n.strip().lower() not in GENERIC}
    return sorted(names, key=len, reverse=True)


def machine_names():
    """The user and host names of this machine (not the configured ones), longest first."""
    names = [os.environ.get("USER", ""), os.environ.get("LOGNAME", "")]
    try:
        names.append(getpass.getuser())
    except Exception:
        pass
    host = socket.gethostname()
    names += [host, host.split(".")[0]]
    if sys.platform == "darwin":
        names += [_run("scutil", "--get", "LocalHostName").strip(), _run("scutil", "--get", "ComputerName").strip()]
    return _keep(names)


def local_names():
    """The user and host names of this machine and the configured private names, longest first."""
    return _keep(machine_names() + configured_names())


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


def names_rx():
    """The hook's and tracked-files.py's names: a configured name anywhere, a name of the machine as a word; None when
    there are none."""
    conf = _keep(configured_names())
    word = [n for n in machine_names() if n.lower() not in {c.lower() for c in conf}]
    alts = []
    if conf:
        alts.append(b"(?:" + b"|".join(literals(conf)) + b")")
    if word:
        alts.append(b"(?<![A-Za-z])(?:" + b"|".join(literals(word)) + b")(?![A-Za-z])")
    return re.compile(b"|".join(alts)) if alts else None


def utf16_runs(data):
    """(encoding, offset, the ASCII it holds) for each run of UTF16 in data."""
    out = []
    for enc, rx in UTF16.items():
        for m in rx.finditer(data):
            out.append((enc, m.start(), m.group(0)[0::2] if enc == "UTF-16LE" else m.group(0)[1::2]))
    return out


def _inflate(data, wbits, budget):
    try:
        d = zlib.decompressobj(wbits)
        out = d.decompress(data, budget[0] + 1)
    except zlib.error:
        return None
    if len(out) > budget[0]:
        return None
    budget[0] -= len(out)
    return out


def pieces(data, where="", depth=0, budget=None):
    """(where, bytes) for data itself and for what it holds: its UTF-16 runs, a zip's entries (and their names), a gzip
    or zlib stream; bounded by MAX_ENTRIES, MAX_INFLATED and MAX_DEPTH (what is past a bound is left unread)."""
    budget = budget if budget is not None else [MAX_INFLATED]
    out = [(where, data)]
    out += [(f"{where}[{enc} at byte {at}]", run) for enc, at, run in utf16_runs(data)]
    if depth >= MAX_DEPTH:
        return out
    if data[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for k, info in enumerate(z.infolist()):
                    if k >= MAX_ENTRIES or info.file_size > budget[0]:
                        break
                    name = info.filename.encode("utf-8", "surrogateescape")
                    out.append((f"{where}[zip entry name {k}]", name))
                    with z.open(info) as e:
                        body = e.read(budget[0] + 1)
                    if len(body) > budget[0]:
                        break
                    budget[0] -= len(body)
                    out += pieces(body, f"{where}[zip entry {info.filename}]", depth + 1, budget)
        except (zipfile.BadZipFile, RuntimeError, NotImplementedError, ValueError, OSError, EOFError, zlib.error):
            pass
    elif data[:2] == b"\x1f\x8b":
        body = _inflate(data, 16 + zlib.MAX_WBITS, budget)
        if body is not None:
            out += pieces(body, f"{where}[gzip]", depth + 1, budget)
    elif len(data) > 2 and data[0] == 0x78 and (data[0] * 256 + data[1]) % 31 == 0:
        body = _inflate(data, zlib.MAX_WBITS, budget)
        if body is not None:
            out += pieces(body, f"{where}[zlib]", depth + 1, budget)
    return out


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
        for where, piece in pieces(blob.stdout):
            out += [f"{short}:{path}{where}:{line} | {kind} (binary)" for line, kind in findings(piece, names_rx)]
    return out


def main(argv):
    label = "stdin"
    if argv[:1] == ["--commits"]:
        if os.environ.get("KSL_PRIVACY_REQUIRE_NAMES") == "1" and not configured_names():
            print("privacy: no kuicksilver.privacy.names in git config (docs/process.md)", file=sys.stderr)
            return 2
        rx = names_rx()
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
    rx = names_rx()
    found = sorted({(where, line, kind) for where, piece in pieces(sys.stdin.buffer.read()) for line, kind in findings(piece, rx)})
    for where, line, kind in found:
        print(f"{label}{where}:{line} | {kind}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
