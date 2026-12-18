#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""Fails when a built artifact names a home directory, a temporary directory, a checkout, the user or the host of the
machine that built it, or an e-mail address that is not on the list below.

Every file under the given paths is read, and every archive is opened, recursively: zip-based ones (jar, aar, klib, zip,
or any file that starts as one), gzip, bzip2, xz and zlib streams, tar, the members of a static archive (.a), and the
base64 payload of a DSSE envelope (the provenance bundle, a Sigstore bundle; one that does not decode fails); so a
klib's static archives and cstubs.bc, an AAR's libksl.so, the classes of a jar, the documents of the SBOM zip and the
provenance Statement are all looked at. A container's own bytes are searched too: a tar as it is (pax records, what
follows its end marker), a gzip header (FNAME, FCOMMENT), and of a zip everything but its entries' data (the bytes
before the first entry, local headers, gaps, the central directory with its extra fields and comments). Entry names
count too, and a home there needs no leading '/' ('Users/<name>/', as tar writes it); an entry that cannot be read
fails. A klib's strings.knt is read by its size tables, each IR string on its own (they sit side by side with no
separator), and one of another layout fails. Each file is searched byte for byte (UTF-8 and Latin-1 text and the strings of machine code), and again as UTF-16
LE and BE (the wide strings of Windows binaries and resources: every run of four or more printable UTF-16 characters).
A match is:
  - '/Users/', '/home/' or 'C:\\Users' (also 'C:/Users', any drive letter, in any case): the absolute path of a checkout,
    a toolchain or a home directory compiled into the artifact (0.2.0 and 0.2.1 were withdrawn for such a path); also
    '/users/', '/Volumes/', '/root/' (not after a host name), and '/Users/' or '/home/' escaped as JSON ('\\/',
    '\\u002F') or URL ('%2F') writes it;
  - a temporary directory: '/tmp/', '/private/tmp/', '/var/tmp/', '/var/folders/', '/private/var/folders/' (macOS);
  - '~/<dir>/' as text (a path in someone's home, after a space, a quote, '=', '(', ':', ',' or at the start), except the
    documented generic '~/.cache/' and '~/Library/Caches/' (the JNI library cache of KslLoader, in its KDoc and so in
    the sources jar); a bare '~/' is not looked for: it occurs in machine code and in KDoc ('~/**');
  - a fragment of a checkout's path without its home prefix, as a wrong -fdebug-prefix-map or a relative base would
    leave it: '.worktrees/', 'AndroidStudioProjects/', 'IdeaProjects/' (with '/' or '\\'), 'scratchpad' (any case);
  - an e-mail address not in ALLOWED_EMAILS (the project's own, the scm URL's git@github.com, and the authors' addresses
    in the licences and banners of the libraries inside) and not at a reserved domain (example.com/.net/.org, .example,
    .invalid, .test, .localhost: RFC 2606), in any case and also as '%40'; with --docs, also DOC_EMAILS (the
    documentation site's scans). Kotlin labels ('this@Builder') and IR receivers ('firstOrNull@kotlin.collections.Iterable':
    a package path and a type name, or a CamelCase label) are not addresses;
  - a compressed debug section (.zdebug_*, __zdebug_*, or an ELF section with SHF_COMPRESSED, in a file or an archive
    member): its strings, comp_dir among them, cannot be searched, and a release ships no debug sections anyway;
  - at scan time only, never written anywhere: the current user name ($USER, else the login name), the host names
    (hostname, its short form, and on macOS `scutil --get LocalHostName` and `ComputerName`), and every value of
    `git config --get-all kuicksilver.privacy.names` (the maintainer's own names, kept out of the repository);
    KSL_PRIVACY_NAMES (comma-separated) adds more. A name matches as a whole word in any case (a letter or digit right
    after a control byte, or in a binary file after 0x0A, a length prefix, is no part of the word); names shorter than four
    characters and generic account names (root, runner, admin, user, build, builder, ubuntu, docker, jenkins,
    localhost) are ignored.
Each match is listed with the file it is in and a few bytes around it. Exit 1 on any match, 2 on a usage error.
Usage: build-paths.py [--docs] <file or directory>...
"""
import base64
import bz2
import getpass
import gzip
import io
import json
import lzma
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
         # a lower-case /users/ (macOS paths are case-insensitive; not after a host name: github.com/users/), an external
         # volume, root's home
         rb"(?<![A-Za-z0-9._-])/users/", rb"(?<![A-Za-z0-9._-])/Volumes/", rb"(?<![A-Za-z0-9._-])/root/",
         # a home directory written escaped: JSON's \/ and \u002F, URL-encoded %2F
         rb"\\/(?:Users|home)\\/", rb"(?i:\\u002f)(?:Users|home)(?i:\\u002f)", rb"(?i:%2f)(?:Users|home)(?i:%2f)",
         rb"(?<![\w.-])/(?:private/)?tmp/", rb"/var/tmp/", rb"(?<![\w.-])/(?:private/)?var/folders/",
         # a home-relative path as text (after a space, quote, '=', '(', ':' or ',', or at the start), a directory name and
         # its '/': "~/" alone is common in machine code and KDoc ("~/**")
         rb"(?:(?<=[\s\"'=(:,])|^)~/(?!\.cache/|Library/Caches/)[A-Za-z0-9._-]+/",
         # a checkout's path without its home prefix (a wrong -fdebug-prefix-map, a relative base one level too high)
         rb"\.worktrees[/\\]", rb"(?<![A-Za-z0-9])(?:AndroidStudioProjects|IdeaProjects)[/\\]", rb"(?i:scratchpad)",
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
}
# --docs (the scans of the documentation site and its sources) also allows the addresses the guide gives readers: no
# shipped artifact holds them
DOC_EMAILS = {
    "crypt-supp8@bis.doc.gov",       # docs/guide/app-store.md: the US export self-classification report
    "enc@nsa.gov",                   # docs/guide/app-store.md: the same report
}
RESERVED_DOMAIN = re.compile(r"(?:^|\.)(?:example\.(?:com|net|org)|example|invalid|test|localhost)$")
# Kotlin's labels and qualified this/return read like addresses: this@Builder.x, return@forEach, super@Outer.f
KOTLIN_LABEL = {"this", "return", "super", "break", "continue"}
# an address, '@' or URL-encoded '%40', with every label of its domain (someone@corp.dev.Next is one address, not a
# shorter one before ".Next"); a sentence's full stop after it is not a label
EMAIL = re.compile(rb"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._+-]{1,64})(?:@|%40)([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24})"
                   rb"(?![A-Za-z0-9-]|\.[A-Za-z0-9])")
# Kotlin IR signatures name an extension receiver as <name>@<fully qualified type>: firstOrNull@kotlin.collections.Iterable,
# toString@kotlin.Long, remoteEnded@io.kuicksilver.http2.core.H2ConnectionCore. Such a domain is a package path (its labels
# before the last all lower case, the first one a package root of the Kotlin world) ending in a type name (upper case
# first, then lower case or digits); or any domain with a CamelCase label (lower then upper case: ByteArray), which no
# host name is written as. A capitalised top-level domain of a real address (Someone@Corp.Com, someone@corp-mail.De)
# has neither shape: "Corp" is no package root.
PACKAGE_ROOTS = {"kotlin", "kotlinx", "io", "java", "javax", "jdk", "android", "androidx", "okio", "org", "com", "net", "platform", "cnames", "objcnames"}
CAMEL = re.compile(r"[a-z][A-Z]|^[A-Z]+[A-Z][a-z]")   # ByteArray, UInt; not MAIL, not Com


def kotlin_receiver(domain):
    labels = domain.split(".")
    # a receiver ends in a type name: a CamelCase label elsewhere (someone@iCloud.com, someone@mail.YandexMail.ru) is a host
    if labels[-1][:1].isupper() and any(CAMEL.search(lab) for lab in labels):
        return True
    # a package (lower-case labels from a package root) and then a type and its nested types (upper case first)
    k = next((i for i, lab in enumerate(labels) if lab[:1].isupper()), len(labels))
    return (0 < k < len(labels) and labels[0] in PACKAGE_ROOTS and all(lab == lab.lower() for lab in labels[:k])
            and all(lab[:1].isupper() for lab in labels[k:]))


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
# The boundary before a name: no letter or digit, or one letter or digit right after a control byte, which is a length
# prefix (a class file's CONSTANT_Utf8 u2 length, a protobuf varint in a .knm) and not part of a word: a name at the start
# of a string of length 70 sits after the byte 'F'. Tab, line feed and carriage return are text, not length bytes.
# (checked in name_boundary, after a match: a lookbehind in front of each name makes the search several times slower)
LITERALS = [b"(?i:" + re.escape(n.encode("utf-8")) + b")" for n in LOCAL_NAMES]
# the names as whole words, for tools/check/tracked-files.py (text files, no length prefixes)
NAMES = [b"(?i:(?<![A-Za-z0-9])" + re.escape(n.encode("utf-8")) + b"(?![A-Za-z0-9]))" for n in LOCAL_NAMES]
# a name with letters outside ASCII: (?i) on bytes folds ASCII only, so it is looked for in UTF-8 and UTF-16 as it is,
# lower, upper and title case (the UTF-16 runs below are printable ASCII only)
for n in LOCAL_NAMES:
    if not n.isascii():
        for form in {n, n.lower(), n.upper(), n.title()}:
            LITERALS += [re.escape(form.encode("utf-8")), re.escape(form.encode("utf-16-le")), re.escape(form.encode("utf-16-be"))]
PATTERN = re.compile(b"|".join(PATHS))
NAME_RX = re.compile(b"(?:" + b"|".join(LITERALS) + b")(?![A-Za-z0-9])") if LITERALS else None
ALNUM = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
LENGTH_BYTE = frozenset(list(range(0x00, 0x09)) + [0x0B, 0x0C] + list(range(0x0E, 0x20)) + [0x7F])


# in a binary file 0x0A is also a length prefix's tag: protobuf field 1 (Kotlin metadata's StringTable.string in a .knm)
BINARY_LENGTH_BYTE = LENGTH_BYTE | {0x0A}
BINARY_EXT = (".class", ".knm", ".knd", ".knb", ".knt", ".knf", ".kni", ".bc", ".o", ".a", ".so", ".dylib", ".dll", ".exe", ".lib")


def name_boundary(data, start, binary=False):
    """A name starts a word: no letter or digit before it, or one right after a control byte (a length prefix)."""
    return (start == 0 or data[start - 1] not in ALNUM
            or (start >= 2 and data[start - 2] in (BINARY_LENGTH_BYTE if binary else LENGTH_BYTE)))
ZIPS = (".jar", ".aar", ".klib", ".zip")
# four or more printable ASCII characters as UTF-16, each followed (LE) or preceded (BE) by a zero byte
UTF16 = {"UTF-16LE": re.compile(rb"(?:[\t\x20-\x7e]\x00){4,}"), "UTF-16BE": re.compile(rb"(?:\x00[\t\x20-\x7e]){4,}")}
# in an archive's entry names a home directory comes without its leading '/': tar strips it, and a zip may hold it so
ENTRY_HOME = re.compile(rb"(?:^|/)(?:Users|home)/")
SHF_COMPRESSED = 0x800
MAX_INFLATED = 1 << 30   # a decompressed stream larger than this (1 GiB) is a fault, not an artifact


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
    binary = None
    for m in NAME_RX.finditer(data) if NAME_RX else ():
        if per_file(name, found) >= 3:
            return
        if binary is None:
            binary = name.lower().endswith(BINARY_EXT) or b"\x00" in data[:8192]
        if name_boundary(data, m.start(), binary):
            report(name, data, m.start(), m.end(), found, what)
    for m in EMAIL.finditer(data):
        if per_file(name, found) >= 3:
            return
        local, written = m.group(1).decode("ascii"), m.group(2).decode("ascii")
        domain = written.lower()
        if (local in KOTLIN_LABEL or kotlin_receiver(written) or f"{local.lower()}@{domain}" in ALLOWED_EMAILS
                or RESERVED_DOMAIN.search(domain)):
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


def scan_entry_name(inner, entry, found):
    """An archive entry's name (or a tar member's link and owner names): the patterns, and a home without its '/'."""
    raw = entry.encode("utf-8", "replace")
    scan_bytes(inner + " (entry name)", raw, found)
    m = ENTRY_HOME.search(raw)
    if m:
        report(inner + " (entry name)", raw, m.start(), m.end(), found, "home directory without its leading '/': ")


def scan_zip(name, data, found):
    """Every entry, and the bytes that are not entry data: what precedes the first entry, each local header (name and
    extra field), gaps between entries, and the central directory (names, extra fields, comments, the archive comment)."""
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        infos = z.infolist()
    except (zipfile.BadZipFile, zipfile.LargeZipFile, ValueError, OSError, EOFError):
        scan_bytes(name, data, found)
        return
    spans = []
    for info in infos:
        off = info.header_offset
        if data[off : off + 4] == b"PK\x03\x04":
            n, e = struct.unpack_from("<HH", data, off + 26)
            scan_bytes(f"{name}!{info.filename} (local header)", data[off + 30 : off + 30 + n + e], found)
            spans.append((off, off + 30 + n + e + info.compress_size, info))
        else:
            spans.append((off, off, info))
    cd = getattr(z, "start_dir", len(data))
    first = min([sp[0] for sp in spans] + [cd])
    if first > 0:
        scan_bytes(f"{name} (bytes before the first entry)", data[:first], found)
    spans.sort(key=lambda sp: sp[0])
    for (_, e0, info), (s1, _, _) in zip(spans, spans[1:] + [(cd, cd, None)]):
        if s1 > e0 and not data_descriptor(data[e0:s1], info):  # anything but an entry's exact data descriptor
            scan_bytes(f"{name} (bytes between entries)", data[e0:s1], found)
    scan_bytes(f"{name} (central directory)", data[cd:], found)
    for info in infos:
        if info.is_dir():
            scan_entry_name(f"{name}!{info.filename}", info.filename, found)
            continue
        inner = f"{name}!{info.filename}"
        scan_entry_name(inner, info.filename, found)
        try:
            body = z.read(info)
        except (zipfile.BadZipFile, RuntimeError, NotImplementedError, ValueError, OSError, EOFError, zlib.error,
                lzma.LZMAError) as err:
            found.append((inner, f"the entry cannot be read ({type(err).__name__}: {err}): not scanned"))
            continue
        scan(inner, body, found)


def data_descriptor(gap, info):
    """The gap after an entry's data is exactly its data descriptor: CRC-32 and sizes (4- or 8-byte), with or without
    the PK\\x07\\x08 signature, the CRC that of the entry."""
    if not info.flag_bits & 0x08:
        return False
    body = gap[4:] if gap[:4] == b"PK\x07\x08" else gap
    return len(body) in (12, 20) and struct.unpack_from("<I", body, 0)[0] == info.CRC


def gzip_header_end(data):
    """The offset after a gzip member's header (FEXTRA, FNAME and FCOMMENT included), or 10 on a short one."""
    flags, pos = data[3] if len(data) > 3 else 0, 10
    try:
        if flags & 0x04:
            pos += 2 + struct.unpack_from("<H", data, pos)[0]
        for bit in (0x08, 0x10):
            if flags & bit:
                pos = data.index(b"\x00", pos) + 1
    except (struct.error, ValueError):
        return len(data)
    return pos


def inflate(kind, data):
    """(content, the bytes after the stream) of a gzip, bzip2, xz or zlib stream, None when it is not one, or "big"."""
    try:
        if kind == "gzip":
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as g:
                out, rest = g.read(MAX_INFLATED + 1), b""
        else:
            d = {"bzip2": bz2.BZ2Decompressor, "xz": lzma.LZMADecompressor, "zlib": zlib.decompressobj}[kind]()
            out = d.decompress(data, MAX_INFLATED + 1)
            rest = d.unused_data
    except (OSError, EOFError, ValueError, zlib.error, lzma.LZMAError):
        return None
    return "big" if len(out) > MAX_INFLATED else (out, rest)


def scan_stream(name, kind, data, found):
    got = inflate(kind, data)
    if got is None:
        scan_bytes(name, data, found)
        return
    if got == "big":
        found.append((name, f"{kind} content above 1 GiB: not scanned"))
        return
    inner, rest = got
    if kind == "gzip":  # the member's file name and comment, outside the compressed data
        scan_bytes(f"{name} (gzip header)", data[:gzip_header_end(data)], found)
    if rest:
        scan_bytes(f"{name} (bytes after the {kind} stream)", rest, found)
    low = name.lower()
    base = low.rsplit(".", 1)[0] if low.endswith((".gz", ".bz2", ".xz")) else low[:-4] + ".tar" if low.endswith(".tgz") else f"{kind}"
    scan(f"{name}!{os.path.basename(base)}", inner, found)


def scan_tar(name, data, found):
    """The tar's own bytes (headers, pax records such as comment= and xattr keys, what follows the end marker) as they
    are, then each member."""
    try:
        t = tarfile.open(fileobj=io.BytesIO(data), mode="r:")
        members = t.getmembers()
    except tarfile.TarError:
        scan_bytes(name, data, found)
        return
    scan_bytes(name, data, found)
    for m in members:
        inner = f"{name}!{m.name}"
        scan_entry_name(inner, "\0".join([m.name, m.linkname, m.uname, m.gname]), found)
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
    """The decoded payloads of the DSSE envelopes in a JSON document or JSON Lines (an in-toto bundle, a Sigstore bundle's
    dsseEnvelope, pretty-printed or not), and the number of envelopes or lines that could not be read."""
    try:
        docs, bad = [json.loads(data.decode("utf-8-sig"))], 0
    except ValueError:
        docs, bad = [], 0
        for line in data.splitlines():
            if line.strip():
                try:
                    docs.append(json.loads(line.decode("utf-8-sig")))
                except ValueError:
                    bad += 1
    out, stack = [], docs
    while stack:
        o = stack.pop()
        if isinstance(o, list):
            stack += o
        elif isinstance(o, dict):
            if "payloadType" in o:
                p = o.get("payload")
                dec = None
                if isinstance(p, str):
                    for alt in (None, b"-_"):
                        try:
                            dec = base64.b64decode(p.strip() + "=" * (-len(p.strip()) % 4), altchars=alt, validate=True)
                            break
                        except ValueError:
                            pass
                if dec is None:
                    bad += 1
                else:
                    out.append(dec)
            stack += o.values()
    return out, bad


def ir_array(b, compact=False):
    """The items of a klib IR array (strings.knt and the like): a big-endian int32 count, the sizes, the items
    concatenated. A file's own table is compact when its count is negative: one byte per size. None when b is not one."""
    if len(b) < 4:
        return None
    n, = struct.unpack_from(">i", b, 0)
    if compact and n < 0:
        n, width = -n, 1
    elif n >= 0:
        width = 4
    else:
        return None
    if 4 + n * width > len(b):
        return None
    sizes = b[4 : 4 + n] if width == 1 else struct.unpack_from(f">{n}I", b, 4)
    off = 4 + n * width
    if off + sum(sizes) != len(b):
        return None
    items = []
    for size in sizes:
        items.append(b[off : off + size]); off += size
    return items


def knt_strings(data):
    """The strings of a klib's strings.knt (per file, a table of its strings; or one flat table), or None when the layout
    is neither."""
    files = ir_array(data)
    if files is None:
        return None
    tables = [ir_array(f, compact=True) for f in files]
    if all(t is not None for t in tables):
        return [x for t in tables for x in t]
    return files  # one level only: the items are the strings


def scan_knt(name, data, found):
    """A configured name as a whole IR string (a literal or an identifier that is the name, or starts or ends with it):
    the strings sit side by side with no separator, so each is searched on its own, between NUL and a space."""
    strings = knt_strings(data)
    if strings is None:
        found.append((name, "not the strings.knt layout this scan knows (count, sizes, strings per file): its strings "
                            "were searched only as one run"))
        return
    if NAME_RX is None:
        return
    joined = b"\x00 ".join(strings)
    for m in NAME_RX.finditer(joined):
        if per_file(name, found) >= 3:
            return
        if m.start() == 0 or joined[m.start() - 1] not in ALNUM:  # the start of a string, or a word inside one
            report(name + " (IR string)", joined, m.start(), m.end(), found)


def scan(name, data, found):
    low = name.lower()
    if low.endswith(ZIPS) or data[:4] == b"PK\x03\x04":
        scan_zip(name, data, found)
    elif data[:2] == b"\x1f\x8b":
        scan_stream(name, "gzip", data, found)
    elif data[:3] == b"BZh" and data[4:10] == b"1AY&SY":
        scan_stream(name, "bzip2", data, found)
    elif data[:6] == b"\xfd7zXZ\x00":
        scan_stream(name, "xz", data, found)
    elif len(data) > 2 and data[0] == 0x78 and data[1] in (0x01, 0x5E, 0x9C, 0xDA) and inflate("zlib", data) not in (None, "big"):
        scan_stream(name, "zlib", data, found)
    elif low.endswith(".tar") or data[257:262] == b"ustar":
        scan_tar(name, data, found)
    else:
        scan_bytes(name, data, found)
        if data[:8] == b"!<arch>\n":
            scan_ar(name, data, found)
        if low.endswith("/strings.knt") or low == "strings.knt" or low.endswith("!strings.knt"):
            scan_knt(name, data, found)
        if b'"payloadType"' in data:
            payloads, bad = dsse_payloads(data)
            if bad or not payloads:
                found.append((name, f"a DSSE envelope whose payload cannot be decoded ({bad} unreadable): not scanned"))
            for i, p in enumerate(payloads):
                scan(f"{name}!payload[{i}]", p, found)


def main(argv):
    if argv[:1] == ["--docs"]:
        ALLOWED_EMAILS.update(DOC_EMAILS)
        argv = argv[1:]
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
