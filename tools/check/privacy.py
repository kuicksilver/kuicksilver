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
UTF-16 (LE or BE; build-paths.py takes the same runs from `utf16_runs`), the entries of a zip (a jar, an AAR; also one
after other bytes) and their names, every member of a gzip stream and a zlib stream, nested archives two levels deep.
It fails closed: what is not read to its end is a finding of its own, `not fully scanned (<why>)`, so the push is
refused: a zip that does not open, a zip local header without a central directory, an entry that is encrypted,
corrupt (a bad CRC) or truncated, more than MAX_ENTRIES entries, more than MAX_INFLATED bytes inflated from one blob
(a bomb), a corrupt or truncated gzip or zlib stream (what it gave before the error is still read), an archive
nested deeper than MAX_DEPTH, a blob over MAX_BLOB. KSL_PRIVACY_MAX_ENTRIES and KSL_PRIVACY_MAX_INFLATED may lower the
bounds, never raise them (the tests). A zip local header that the central directory does not list (a
second zip in the blob, a zip cut before its directory) is not fully scanned too. Not opened: a tar's members are read
as the tar's own bytes (a tar stores them as they are, so their text is seen; a jar inside it is the zip after other
bytes, or an unlisted local header when another zip follows it); other compressions (xz, bzip2, zstd, brotli) are read
as their bytes only. The paths a commit changes are published too and scanned as text;
one that holds a name is shown by its number (`changed path N`), never as it is, and so is a zip entry's name.
Home directories: `/Users/<name>/`, `/home/<name>/` or `<drive>:\\Users\\<name>\\` (also with `/`, any case), not after
a letter, digit, `}`, `)` or `$` (so `$tmp/home/x/` is a fixture's directory), unless <name> is in GENERIC (the tests'
placeholder accounts: someone, builder, runner, user, ...).

Usage: privacy.py --stdin [--label <what>]   scan standard input (any bytes, text or binary): one line per finding,
                                             `<label>:<line> | home path|local name`, the matched text left out, or
                                             `<label><where> | not fully scanned (<why>)`; exit 1 on a finding, 0 without; 2 when no name is configured (`git config
                                             kuicksilver.privacy.names`) and KSL_PRIVACY_REQUIRE_NAMES=1 (the hook)
       privacy.py --commits <sha>...          what each commit would publish: its message, author and committer, the
                                             lines it adds to text files and the whole content of each binary file it
                                             adds or changes (the pre-push hook), decoded as `pieces` says; same output
                                             and exit status
Stdlib only, Python 3.9 or newer; run as python3 -I, or load it (tools/check/build-paths.py, tracked-files.py).
"""
import bisect
import getpass
import io
import os
import re
import socket
import struct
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


def _limit(var, default):
    """A bound, which the environment may only lower (the tests: a small bomb is quick to build)."""
    try:
        value = int(os.environ.get(var, ""))
    except ValueError:
        return default
    return min(value, default) if value > 0 else default


def _size(n):
    return f"{n >> 20} MiB" if n % (1 << 20) == 0 else f"{n} bytes"


MAX_ENTRIES = _limit("KSL_PRIVACY_MAX_ENTRIES", 100000)          # zip entries read per blob (a large jar: ~50000)
MAX_INFLATED = _limit("KSL_PRIVACY_MAX_INFLATED", 256 << 20)     # bytes inflated per blob, all pieces together
MAX_DEPTH = 2              # an archive inside an archive inside the blob
MAX_BLOB = 256 << 20       # a larger blob is not read (GitHub refuses a file over 100 MB)
STEP = 1 << 20             # bytes read or inflated at a time
ZIP_LOCAL, ZIP_END = b"PK\x03\x04", b"PK\x05\x06"
ZIP_TAIL = 22 + 0xFFFF     # the end of central directory record lies in the last 64 KiB (its comment) and 22 bytes
ZLIB_LEVELS = {0x01, 0x5E, 0x9C, 0xDA}   # the second byte of a zlib stream without a preset dictionary, levels 0-9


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
    """(encoding, offset, the ASCII it holds) for each run of UTF16 in data, one at a time."""
    for enc, rx in UTF16.items():
        for m in rx.finditer(data):
            yield enc, m.start(), (m.group(0)[0::2] if enc == "UTF-16LE" else m.group(0)[1::2])


def _local_headers(data, start=0):
    """The offsets of the zip local headers in data that look real (stored or deflated, a printable name, and for a
    deflated one a stream that starts to inflate), at most 10000 signatures looked at. Native code holds the signature
    as a constant; a real header is what a zip cut before its central directory, a zip glued after other bytes, or a
    second zip in the same blob (a tar of two jars) leaves."""
    at = data.find(ZIP_LOCAL, start)
    for _ in range(10000):
        if at < 0 or at + 30 > len(data):
            return
        method, _t, _d, _c, _cs, _us, nlen, xlen = struct.unpack_from("<HHHIIIHH", data, at + 8)
        name = data[at + 30:at + 30 + nlen]
        if method in (0, 8) and 0 < nlen <= 1024 and xlen <= 4096 and len(name) == nlen \
                and all(0x20 <= b < 0x7F for b in name):
            if method == 0:
                yield at
            else:
                try:
                    zlib.decompressobj(-zlib.MAX_WBITS).decompress(data[at + 30 + nlen + xlen:at + 30 + nlen + xlen + 256], 64)
                    yield at
                except zlib.error:
                    pass
        at = data.find(ZIP_LOCAL, at + 1)


def _kind(data):
    """What data holds that pieces opens: "zip", "gzip", "zlib" or None."""
    if data[:4] == ZIP_LOCAL or ZIP_END in data[-(ZIP_TAIL):]:
        return "zip"
    if data[:3] == b"\x1f\x8b\x08":
        return "gzip"
    if len(data) > 2 and data[0] == 0x78 and data[1] in ZLIB_LEVELS:
        return "zlib"
    return None


def _inflate(data, wbits, budget):
    """(what one deflate stream at the start of data inflates to, the bytes after it, why it is not all of it or None).
    What was inflated before an error is kept; past budget[0] bytes nothing is kept (the stream is a finding anyway,
    and scanning a bomb's 256 MiB would only make the refusal slow)."""
    d = zlib.decompressobj(wbits)
    out, pos, why = bytearray(), 0, None
    try:
        while not d.eof:
            if d.unconsumed_tail:
                inp = d.unconsumed_tail
            elif pos < len(data):
                inp, pos = data[pos:pos + STEP], pos + STEP
            else:
                why = "truncated"
                break
            saved = d.copy()
            try:
                out += d.decompress(inp, min(STEP, budget[0] - len(out) + 1))
            except zlib.error:
                # the call that fails gives nothing: replay its input in small steps to keep what came before the error
                for i in range(0, len(inp), 256):
                    try:
                        out += saved.decompress(inp[i:i + 256])
                    except zlib.error:
                        break
                    if len(out) > budget[0]:
                        break
                out = out[:budget[0]]
                why = "corrupt"
                break
            if len(out) > budget[0]:
                budget[0] = 0
                return b"", b"", f"over the inflate budget of {_size(MAX_INFLATED)}"
    except zlib.error:
        why = "corrupt"
    budget[0] -= len(out)
    return out, (d.unused_data + data[pos:] if why is None else b""), why


def _label(name, k, rx):
    """A zip entry's name for a finding, or its number when the name itself is one (the matched text is never shown)."""
    raw = name.encode("utf-8", "surrogateescape")
    return f"#{k}" if homes(raw) or (rx is not None and rx.search(raw)) else name


def pieces(data, gaps, rx=None, where="", depth=0, budget=None):
    """(where, bytes), one at a time, for data itself and what it holds: its UTF-16 runs, a zip's entries and their names
    (also a zip after other bytes), every member of a gzip stream, a zlib stream. What cannot be read to the end is
    appended to gaps as (where, why): an archive that does not open, a corrupt, truncated or encrypted entry or stream,
    more than MAX_ENTRIES entries, more than MAX_INFLATED bytes inflated in all, an archive nested deeper than MAX_DEPTH.
    What was read before such a stop is still yielded. rx keeps an entry name that holds a name out of `where`."""
    budget = budget if budget is not None else [MAX_INFLATED]
    yield where, data
    for enc, at, run in utf16_runs(data):
        yield f"{where}[{enc} at byte {at}]", run
    kind = _kind(data)
    if kind is None:
        stray = next(_local_headers(data, 1), None)
        if stray is not None:
            gaps.append((where, f"a zip local header at byte {stray} without a central directory"))
        return
    if depth >= MAX_DEPTH:
        gaps.append((where, f"a {kind} archive nested more than {MAX_DEPTH} deep"))
        return
    if kind == "zip":
        yield from _zip_pieces(data, gaps, rx, where, depth, budget)
        return
    rest, n = data, 0
    while rest[:3] == b"\x1f\x8b\x08" or (kind == "zlib" and n == 0):
        body, rest, why = _inflate(rest, (16 if kind == "gzip" else 0) + zlib.MAX_WBITS, budget)
        at = f"{where}[{kind}{'' if n == 0 else f' member {n + 1}'}]"
        if why is not None:
            gaps.append((at, f"{kind} stream {why}"))
        yield from pieces(body, gaps, rx, at, depth + 1, budget)
        n += 1
        if why is not None or kind == "zlib":
            break


def _zip_pieces(data, gaps, rx, where, depth, budget):
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        infos = z.infolist()
    except Exception as e:  # zipfile raises many kinds: every one leaves the archive unread
        gaps.append((where, f"zip does not open: {type(e).__name__}"))
        return
    # the bytes the directory accounts for: each entry's header, name, extra field and data; a real local header
    # outside them is an entry the directory does not list (a second zip in the blob), which zipfile never reads
    spans = []
    for info in infos:
        at = info.header_offset
        if 0 <= at and at + 30 <= len(data) and data[at:at + 4] == ZIP_LOCAL:
            nlen, xlen = struct.unpack_from("<HH", data, at + 26)
            spans.append((at, at + 30 + nlen + xlen + info.compress_size))
    spans.sort()
    starts = [a for a, _ in spans]
    for at in _local_headers(data):
        k = bisect.bisect_right(starts, at) - 1
        if k < 0 or at >= spans[k][1]:
            gaps.append((where, f"a zip local header at byte {at} that its central directory does not list"))
            break
    if len(infos) > MAX_ENTRIES:
        gaps.append((where, f"zip has {len(infos)} entries, more than {MAX_ENTRIES}"))
        infos = infos[:MAX_ENTRIES]
    with z:
        for k, info in enumerate(infos):
            label = _label(info.filename, k, rx)
            at = f"{where}[zip entry {label}]"
            yield f"{where}[zip entry name {k}]", info.filename.encode("utf-8", "surrogateescape")
            if info.flag_bits & 0x1:
                gaps.append((at, "zip entry encrypted"))
                continue
            if info.file_size > budget[0]:
                gaps.append((at, f"zip entry over the inflate budget of {_size(MAX_INFLATED)}"))
                continue
            body, why = bytearray(), None
            try:
                with z.open(info) as e:
                    while True:
                        chunk = e.read(STEP)
                        if not chunk:
                            break
                        body += chunk
                        if len(body) > budget[0]:   # its size in the directory was a lie: as for a gzip bomb
                            budget[0], body = 0, bytearray()
                            why = f"zip entry over the inflate budget of {_size(MAX_INFLATED)}"
                            break
            except Exception as e:  # a bad CRC, a truncated or unsupported entry: what was read is still scanned
                why = f"zip entry unreadable: {type(e).__name__}"
            budget[0] -= len(body)
            if why is not None:
                gaps.append((at, why))
            yield from pieces(body, gaps, rx, at, depth + 1, budget)
            del body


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
    for k, rec in enumerate(r for r in stat.stdout.split(b"\0") if r):
        raw = rec.split(b"\t", 2)[-1]
        # the path itself is published too; one that holds a name or home is shown by its number, not as it is
        named = findings(raw, names_rx)
        out += [f"{short}:changed path {k + 1} (git show --name-only {short}) | {kind}" for _, kind in named]
        if not rec.startswith(b"-\t-\t"):
            continue   # a text file: its added lines are above
        path = f"changed path {k + 1}" if named else raw.decode("utf-8", "surrogateescape")
        size = _git("cat-file", "-s", f"{sha}:{raw.decode('utf-8', 'surrogateescape')}")
        if size.returncode != 0:
            out.append(f"{short}:{path} | unreadable | its content cannot be read")
            continue
        if int(size.stdout) > MAX_BLOB:
            out.append(f"{short}:{path} | not fully scanned (over {_size(MAX_BLOB)})")
            continue
        blob = _git("cat-file", "blob", f"{sha}:{raw.decode('utf-8', 'surrogateescape')}")
        if blob.returncode != 0:
            out.append(f"{short}:{path} | unreadable | its content cannot be read")
            continue
        gaps = []
        for where, piece in pieces(blob.stdout, gaps, names_rx):
            out += [f"{short}:{path}{where}:{line} | {kind} (binary)" for line, kind in findings(piece, names_rx)]
        out += [f"{short}:{path}{where} | not fully scanned ({why})" for where, why in gaps]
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
    gaps = []
    found = sorted({(where, line, kind) for where, piece in pieces(sys.stdin.buffer.read(), gaps, rx)
                    for line, kind in findings(piece, rx)})
    for where, line, kind in found:
        print(f"{label}{where}:{line} | {kind}")
    for where, why in gaps:
        print(f"{label}{where} | not fully scanned ({why})")
    return 1 if found or gaps else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
