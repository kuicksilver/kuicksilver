#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""Fails when a built artifact names a home directory, a temporary directory, a checkout, the user or the host of the
machine that built it, or an e-mail address that is not on the list below.

Every file under the given paths is read, and every archive is opened, recursively: zip-based ones (jar, aar, klib, zip,
or any file that starts as one), gzip (.gz, .tgz), tar, the members of a static archive (.a), and the base64 payload of
a DSSE envelope (the provenance bundle, .intoto.jsonl); so a klib's static archives and cstubs.bc, an AAR's libksl.so,
the classes of a jar, the documents of the SBOM zip and the provenance Statement are all looked at. Entry names count
too. Each file is searched byte for byte (UTF-8 and Latin-1 text and the strings of machine code), and again as UTF-16
LE and BE (the wide strings of Windows binaries and resources: every run of four or more printable UTF-16 characters).
A match is:
  - '/Users/', '/home/' or 'C:\\Users' (also 'C:/Users', any drive letter, in any case): the absolute path of a checkout,
    a toolchain or a home directory compiled into the artifact (0.2.0 and 0.2.1 were withdrawn for such a path);
  - a temporary directory: '/tmp/', '/private/tmp/', '/var/tmp/', '/var/folders/', '/private/var/folders/' (macOS);
  - '~/<dir>/' as text (a path in someone's home, after a space, a quote, '=', '(', ':', ',' or at the start), except the
    documented generic '~/.cache/' and '~/Library/Caches/' (the JNI library cache of KslLoader, in its KDoc and so in
    the sources jar); a bare '~/' is not looked for: it occurs in machine code and in KDoc ('~/**');
  - a fragment of a checkout's path without its home prefix, as a wrong -fdebug-prefix-map or a relative base would
    leave it: '.worktrees/', 'AndroidStudioProjects/', 'IdeaProjects/', 'scratchpad' (any case);
  - an e-mail address not in ALLOWED_EMAILS (the project's own, the scm URL's git@github.com, and the authors' addresses
    in the licences and banners of the libraries inside) and not at a reserved domain (example.com/.net/.org, .example,
    .invalid, .test, .localhost: RFC 2606); Kotlin labels ('this@Builder', 'return@forEach') are not addresses;
  - a compressed debug section (.zdebug_*, __zdebug_*, or an ELF section with SHF_COMPRESSED, in a file or an archive
    member): its strings, comp_dir among them, cannot be searched, and a release ships no debug sections anyway;
  - at scan time only, never written anywhere: the current user name ($USER, else the login name), the host names
    (hostname, its short form, and on macOS `scutil --get LocalHostName` and `ComputerName`), and every value of
    `git config --get-all kuicksilver.privacy.names` (the maintainer's own names, kept out of the repository);
    KSL_PRIVACY_NAMES (comma-separated) adds more. A name matches as a whole word in any case; names shorter than four
    characters and generic account names (root, runner, admin, user, build, builder, ubuntu, docker, jenkins,
    localhost) are ignored.
Each match is listed with the file it is in and a few bytes around it. Exit 1 on any match, 2 on a usage error.
Usage: build-paths.py <file or directory>...
"""
import base64
import getpass
import gzip
import io
import json
import os
import re
import socket
import subprocess
import struct
import sys
import tarfile
import zipfile
import zlib

PATHS = [rb"/Users/", rb"/home/", rb"(?i:[a-z]:(?:\\\\?|/)users)",
         rb"(?<![\w.-])/(?:private/)?tmp/", rb"/var/tmp/", rb"(?<![\w.-])/(?:private/)?var/folders/",
         # a home-relative path as text (after a space, quote, '=', '(', ':' or ',', or at the start), a directory name and
         # its '/': "~/" alone is common in machine code and KDoc ("~/**")
         rb"(?:(?<=[\s\"'=(:,])|^)~/(?!\.cache/|Library/Caches/)[A-Za-z0-9._-]+/",
         # a checkout's path without its home prefix (a wrong -fdebug-prefix-map, a relative base one level too high)
         rb"\.worktrees/", rb"(?<![A-Za-z0-9])(?:AndroidStudioProjects|IdeaProjects)/", rb"(?i:scratchpad)",
         # a compressed debug section: ELF and COFF .zdebug_*, Mach-O __zdebug_* (SHF_COMPRESSED: elf_sections below)
         rb"(?:\.|__)zdebug_[a-z]"]
# e-mail addresses that may ship: the project's (POM developers), the scm URL's, and the authors named in the licences
# and banners of what the artifacts bundle (zlib's LICENSE, the OpenSSL assembler banners in libcrypto); anything else,
# a committer's or a maintainer's address above all, fails. Addresses at reserved domains (RFC 2606) pass too.
ALLOWED_EMAILS = {
    "hello@kuicksilver.io",          # POM developers, KDoc
    "git@github.com",                # POM scm developerConnection
    "jloup@gzip.org",                # LICENSE.zlib.txt (Jean-loup Gailly)
    "madler@alumni.caltech.edu",     # LICENSE.zlib.txt (Mark Adler)
    "appro@openssl.org",             # OpenSSL perlasm banners in libcrypto
    "xiaokang.qian@arm.com",         # OpenSSL AArch64 assembler banner in libcrypto
    "crypt-supp8@bis.doc.gov",       # docs/guide/app-store.md: the US export self-classification report
    "enc@nsa.gov",                   # docs/guide/app-store.md: the same report
}
RESERVED_DOMAIN = re.compile(r"(?:^|\.)(?:example\.(?:com|net|org)|example|invalid|test|localhost)$")
# Kotlin's labels and qualified this/return read like addresses: this@Builder.x, return@forEach, super@Outer.f
KOTLIN_LABEL = {"this", "return", "super", "break", "continue"}
# an address: its top-level domain all lower or all upper case and not followed by another label, so a Kotlin IR
# signature's extension receiver (firstOrNull@kotlin.collections.Iterable, remoteEnded@io.kuicksilver.http2.core.H2...)
# is not one; a sentence's full stop after an address is not a label
EMAIL = re.compile(rb"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.(?:[a-z]{2,24}|[A-Z]{2,24}))"
                   rb"(?![A-Za-z0-9-]|\.[A-Za-z0-9])")


def run(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def local_names():
    """The user and host names of this machine and the configured private names: looked for, never written down."""
    names = [os.environ.get("USER", ""), os.environ.get("LOGNAME", "")]
    try:
        names.append(getpass.getuser())
    except Exception:
        pass
    host = socket.gethostname()
    names += [host, host.split(".")[0]]
    if sys.platform == "darwin":
        names += [run("scutil", "--get", "LocalHostName").strip(), run("scutil", "--get", "ComputerName").strip()]
    names += run("git", "config", "--get-all", "kuicksilver.privacy.names").splitlines()
    names += os.environ.get("KSL_PRIVACY_NAMES", "").split(",")
    names = {n.strip() for n in names if n and len(n.strip()) >= 4 and n.strip().lower() not in GENERIC}
    return sorted(names, key=len, reverse=True)


# account and host names that say nothing about a person (build machines, containers)
GENERIC = {"localhost", "root", "runner", "admin", "user", "build", "builder", "ubuntu", "docker", "jenkins"}
# a name as a whole word: "runner" is not found in "TestRunner"
LOCAL_NAMES = local_names()
NAMES = [b"(?i:(?<![A-Za-z0-9])" + re.escape(n.encode("utf-8")) + b"(?![A-Za-z0-9]))" for n in LOCAL_NAMES]
# a name with letters outside ASCII is looked for in UTF-16 as it is, lower, upper and title case (the runs below are
# printable ASCII only)
for n in LOCAL_NAMES:
    if not n.isascii():
        for form in {n, n.lower(), n.upper(), n.title()}:
            NAMES += [re.escape(form.encode("utf-16-le")), re.escape(form.encode("utf-16-be"))]
PATTERN = re.compile(b"|".join(PATHS + NAMES))
ZIPS = (".jar", ".aar", ".klib", ".zip")
# four or more printable ASCII characters as UTF-16, each followed (LE) or preceded (BE) by a zero byte
UTF16 = {"UTF-16LE": re.compile(rb"(?:[\t\x20-\x7e]\x00){4,}"), "UTF-16BE": re.compile(rb"(?:\x00[\t\x20-\x7e]){4,}")}
SHF_COMPRESSED = 0x800
MAX_INFLATED = 1 << 30   # a gzip member larger than this (1 GiB) is a fault, not an artifact


def report(name, data, start, end, found, what=""):
    ctx = data[max(0, start - 24) : end + 40]
    found.append((name, what + ctx.decode("latin-1").encode("unicode_escape").decode("ascii")))


def per_file(name, found):
    return len([f for f in found if f[0] == name])


def scan_text(name, data, found, what=""):
    """The path and name patterns, then the e-mail addresses, over one byte string."""
    for m in PATTERN.finditer(data):
        if per_file(name, found) >= 3:  # three per file are enough to see what it is
            return
        report(name, data, m.start(), m.end(), found, what)
    for m in EMAIL.finditer(data):
        if per_file(name, found) >= 3:
            return
        local, domain = m.group(1).decode("ascii"), m.group(2).decode("ascii").lower()
        if local in KOTLIN_LABEL or f"{local.lower()}@{domain}" in ALLOWED_EMAILS or RESERVED_DOMAIN.search(domain):
            continue
        report(name, data, m.start(), m.end(), found, (what or "") + "e-mail address not allowed: ")


def scan_bytes(name, data, found):
    scan_text(name, data, found)
    # wide strings: each run as the ASCII it holds (a Windows resource, a UTF-16 path in a PE)
    for enc, rx in UTF16.items():
        for m in rx.finditer(data):
            if per_file(name, found) >= 3:
                return
            run = m.group(0)[0::2] if enc == "UTF-16LE" else m.group(0)[1::2]
            scan_text(name, run, found, f"[{enc}] ")
    if data[:4] == b"\x7fELF":
        elf_sections(name, data, found)


def elf_sections(name, data, found):
    """An ELF section with SHF_COMPRESSED (zlib or zstd inside: its strings are out of reach) fails."""
    try:
        cls, order = data[4], {1: "<", 2: ">"}[data[5]]
        if cls == 2:
            shoff, = struct.unpack_from(order + "Q", data, 0x28); shentsize, shnum, shstrndx = struct.unpack_from(order + "HHH", data, 0x3A)
            hdr = order + "IIQQQQIIQQ"
        elif cls == 1:
            shoff, = struct.unpack_from(order + "I", data, 0x20); shentsize, shnum, shstrndx = struct.unpack_from(order + "HHH", data, 0x2E)
            hdr = order + "IIIIIIIIII"
        else:
            return
        if shoff == 0:
            return
        if shnum == 0:  # more than 0xff00 sections: the count is in section 0's size
            shnum = struct.unpack_from(hdr, data, shoff)[5]
        secs = [struct.unpack_from(hdr, data, shoff + i * shentsize) for i in range(shnum)]
        if shstrndx == 0xFFFF:
            shstrndx = secs[0][6]
        stroff = secs[shstrndx][4] if shstrndx < len(secs) else None
    except (KeyError, IndexError, struct.error):
        return  # not an ELF file after all, or a truncated one: the byte search above still covered it
    for sec in secs:
        if sec[2] & SHF_COMPRESSED:
            sname = ""
            if stroff is not None:
                end = data.find(b"\x00", stroff + sec[0])
                sname = data[stroff + sec[0] : end].decode("latin-1")
            found.append((name, f"compressed section {sname or '?'} (SHF_COMPRESSED): its strings cannot be searched"))


def scan_zip(name, data, found):
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        scan_bytes(name, data, found)
        return
    for info in z.infolist():
        if info.is_dir():
            continue
        inner = f"{name}!{info.filename}"
        scan_bytes(inner + " (entry name)", info.filename.encode("utf-8"), found)
        scan(inner, z.read(info), found)


def scan_gzip(name, data, found):
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as g:
            inner = g.read(MAX_INFLATED + 1)
    except (OSError, EOFError, zlib.error):
        scan_bytes(name, data, found)
        return
    if len(inner) > MAX_INFLATED:
        found.append((name, "gzip content above 1 GiB: not scanned"))
        return
    base = name[:-3] if name.lower().endswith(".gz") else name[:-4] + ".tar" if name.lower().endswith(".tgz") else name + "!gunzip"
    scan(f"{name}!{os.path.basename(base)}", inner, found)


def scan_tar(name, data, found):
    try:
        t = tarfile.open(fileobj=io.BytesIO(data), mode="r:")
        members = t.getmembers()
    except tarfile.TarError:
        scan_bytes(name, data, found)
        return
    for m in members:
        inner = f"{name}!{m.name}"
        scan_bytes(inner + " (entry name)", "\0".join([m.name, m.linkname, m.uname, m.gname]).encode("utf-8", "replace"), found)
        if m.isfile():
            scan(inner, t.extractfile(m).read(), found)


def scan_ar(name, data, found):
    """The members of a static archive, each as a file of its own (the whole archive was searched as bytes already)."""
    off = 8
    while off + 60 <= len(data):
        h = data[off : off + 60]
        if h[58:60] != b"`\n":
            return
        try:
            size = int(h[48:58].decode("ascii").strip())
        except ValueError:
            return
        mname, body = h[:16].decode("latin-1").strip(), data[off + 60 : off + 60 + size]
        if mname.startswith("#1/"):  # BSD: the name is the first bytes of the body
            try:
                n = int(mname[3:]); mname, body = body[:n].rstrip(b"\0").decode("latin-1"), body[n:]
            except ValueError:
                pass
        if body[:4] == b"\x7fELF":
            elf_sections(f"{name}({mname})", body, found)
        off += 60 + size + (size & 1)


def dsse_payloads(data):
    """The decoded payloads of the DSSE envelopes of an in-toto bundle (JSON Lines), or [] when it is not one."""
    out = []
    for line in data.splitlines():
        if not line.strip():
            continue
        try:
            env = json.loads(line)
            if isinstance(env, dict) and "payload" in env and "payloadType" in env:
                out.append(base64.b64decode(env["payload"], validate=True))
        except (ValueError, TypeError):
            return []
    return out


def scan(name, data, found):
    low = name.lower()
    if low.endswith(ZIPS) or data[:4] == b"PK\x03\x04":
        scan_zip(name, data, found)
    elif data[:2] == b"\x1f\x8b":
        scan_gzip(name, data, found)
    elif low.endswith(".tar") or data[257:262] == b"ustar":
        scan_tar(name, data, found)
    else:
        scan_bytes(name, data, found)
        if data[:8] == b"!<arch>\n":
            scan_ar(name, data, found)
        if low.endswith((".jsonl", ".json")) and b'"payloadType"' in data:
            for i, p in enumerate(dsse_payloads(data)):
                scan(f"{name}!payload[{i}]", p, found)


def main(argv):
    if not argv:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    found, files = [], 0
    for top in argv:
        if not os.path.exists(top):
            print(f"build-paths: {top} does not exist", file=sys.stderr)
            return 2
        paths = [top] if os.path.isfile(top) else [os.path.join(d, f) for d, _, fs in os.walk(top) for f in fs]
        for p in sorted(paths):
            with open(p, "rb") as fh:
                scan(p, fh.read(), found)
            files += 1
    for name, ctx in found:
        print(f"FAIL: {name}: ...{ctx}...")
    print(f"build-paths: {files} files, {len(found)} local paths, names or addresses" + ("" if found else " (none)"))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
