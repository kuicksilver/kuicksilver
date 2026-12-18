#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/build-paths.py: clean artifacts pass; a home directory in a jar entry, in a jar nested
# in an AAR, in a static archive, in a klib's cstubs.bc, in a Windows DLL and in an entry name fails; so do temporary
# directories, home-relative paths, host, user and configured private names, without false positives on the forms that
# release outputs hold. The later passes: a path as UTF-16 LE and BE, inside a gzip, a tar and a .tar.gz, in the payload
# of a DSSE envelope, an e-mail address off the allowlist (the allowed ones, reserved domains and Kotlin labels pass),
# a checkout fragment without its home, and a compressed debug section (by name, and SHF_COMPRESSED in an ELF file and
# in an ELF member of a static archive). Review round (rv-cfix): what a container holds outside its members (gzip
# FNAME and FCOMMENT, tar pax records and the bytes after its end marker, a zip's comment, extra fields and the bytes
# before its first entry), a home in an entry name without its '/', mixed-case and URL-encoded addresses, DSSE in other
# shapes (pretty-printed, Sigstore, URL-safe) and an undecodable one, a name after a class file's length byte, lower-case
# /users/, /Volumes/, /root/, backslash fragments, escaped paths, bzip2, xz and zlib streams, a corrupt zip entry and an
# upper-case non-ASCII name. Usage: build-paths-test.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
rc=0
expect() { # <0|1> <what> <path>
  python3 -I "$here/build-paths.py" "$3" > "$tmp/out.txt" 2>&1; local got=$?
  if [ "$got" = "$1" ]; then echo "ok: $2"; else echo "FAIL: $2 (exit $got, want $1)"; sed 's/^/  | /' "$tmp/out.txt"; rc=1; fi
}
zipdir() { # <zip> <dir>: zips the contents of <dir>
  python3 -I -c 'import os, sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as z:
    for d, _, fs in os.walk(sys.argv[2]):
        for f in fs: z.write(os.path.join(d, f), os.path.relpath(os.path.join(d, f), sys.argv[2]))' "$1" "$2"
}
mk() { mkdir -p "$(dirname "$1")"; printf '%b' "$2" > "$1"; }

mk "$tmp/clean/x/io/A.class" '\xca\xfe\xba\xbe relative/path/A.kt kuicksilver-native/src/c/ksl.c'
mk "$tmp/clean/x/lib.a" '!<arch>\n./crypto/x.c compiler: cc -fPIC -Os'
zipdir "$tmp/clean/ok.jar" "$tmp/clean/x"; rm -rf "$tmp/clean/x"
expect 0 "clean artifacts pass" "$tmp/clean"

mk "$tmp/j/io/A.class" '\xca\xfe\xba\xbe /Users/someone/src/A.kt'; zipdir "$tmp/home.jar" "$tmp/j"
expect 1 "negative: /Users/ in a jar entry" "$tmp/home.jar"

mk "$tmp/c/io/B.class" '\xca\xfe /home/builder/w/B.kt'; mkdir -p "$tmp/aar"; zipdir "$tmp/aar/classes.jar" "$tmp/c"
mk "$tmp/aar/AndroidManifest.xml" '<manifest/>'; zipdir "$tmp/nested.aar" "$tmp/aar"
expect 1 "negative: /home/ in a jar inside an AAR" "$tmp/nested.aar"

mk "$tmp/win.a" '!<arch>\ncompiler: C:\\Users\\builder\\mingw\\bin\\gcc.exe -O2'
expect 1 "negative: C:\\Users in a static archive" "$tmp/win.a"

mk "$tmp/k/default/targets/mingw_x64/native/cstubs.bc" 'BC\xc0\xde /Users/someone/checkout/kuicksilver-native clang'
zipdir "$tmp/cinterop.klib" "$tmp/k"
expect 1 "negative: a compilation directory in a klib's cstubs.bc" "$tmp/cinterop.klib"

mk "$tmp/x.dll" 'MZ\x90\x00 C:/Users/builder/ksl.c'
expect 1 "negative: C:/Users in a DLL" "$tmp/x.dll"

mk "$tmp/lower.dll" 'MZ\x90\x00 d:\\users\\builder\\ksl.c'
expect 1 "negative: d:\\users in any case" "$tmp/lower.dll"

mk "$tmp/prov/statement.json" '{"host": {"os": "Darwin arm64"}, "src": "/home/builder/w"}'
expect 1 "negative: a home directory in a provenance statement" "$tmp/prov/statement.json"

mkdir -p "$tmp/n3"
python3 -I -c 'import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z: z.writestr("/Users/someone/leak.txt", "x")' "$tmp/n3/names.zip"
expect 1 "negative: a home directory as an entry name" "$tmp/n3/names.zip"

# temporary directories, home-relative paths, and the names of this machine and its user (looked up at scan time;
# KSL_PRIVACY_NAMES adds names, as `git config kuicksilver.privacy.names` does on the maintainer's machine)
export KSL_PRIVACY_NAMES="zorbex-host,Zorbex Quill"
mk "$tmp/t1.a" '!<arch>\n/tmp/build-xyz/ksl.o'; expect 1 "negative: /tmp/ in a static archive" "$tmp/t1.a"
mk "$tmp/t2.so" '\x7fELF /private/tmp/k/ksl.c'; expect 1 "negative: /private/tmp/" "$tmp/t2.so"
mk "$tmp/t3.so" '\x7fELF /var/folders/xx/abc/T/ksl.c'; expect 1 "negative: /var/folders/ (macOS temp)" "$tmp/t3.so"
mk "$tmp/t4.so" '\x7fELF /private/var/folders/xx/abc/T/ksl.c'; expect 1 "negative: /private/var/folders/" "$tmp/t4.so"
mk "$tmp/t5.so" '\x7fELF /var/tmp/ksl.c'; expect 1 "negative: /var/tmp/" "$tmp/t5.so"
mk "$tmp/t6.json" '{"dir": "~/Projects/kuicksilver/build"}'; expect 1 "negative: ~/<dir>/ as text" "$tmp/t6.json"
mk "$tmp/t7.txt" 'Built on zorbex-host.'; expect 1 "negative: a host name without a path" "$tmp/t7.txt"
mk "$tmp/t8.txt" 'signed by ZORBEX QUILL'; expect 1 "negative: a configured private name, any case" "$tmp/t8.txt"
me="${USER:-$(id -un)}"
case "$(printf '%s' "$me" | tr 'A-Z' 'a-z')" in
  root|runner|admin|user|build|builder|ubuntu|docker|jenkins) echo "ok: (the user name $me is generic: not looked for)" ;;
  *) if [ ${#me} -ge 4 ]; then mk "$tmp/t9.txt" "made by $me today"; expect 1 "negative: the current user name without a path" "$tmp/t9.txt"; fi ;;
esac
host=$(hostname 2>/dev/null | cut -d. -f1)
if [ ${#host} -ge 4 ] && [ "$host" != localhost ]; then mk "$tmp/t10.txt" "compiled on $host"; expect 1 "negative: this host's name, found without configuration" "$tmp/t10.txt"; fi
mkdir -p "$tmp/fp"
# UTF-16: wide strings of a Windows binary or resource
python3 -I -c 'import sys; open(sys.argv[1], "wb").write(b"MZ\x90\x00" + "C:\\Users\\someone\\ksl.c".encode("utf-16-le") + b"\x00\x00")' "$tmp/w16le.dll"
expect 1 "negative: C:\\Users as UTF-16LE in a DLL" "$tmp/w16le.dll"
python3 -I -c 'import sys; open(sys.argv[1], "wb").write(b"\x00\x01" + "/Users/someone/x".encode("utf-16-be") + b"\x00\x00")' "$tmp/w16be.bin"
expect 1 "negative: /Users/ as UTF-16BE" "$tmp/w16be.bin"
python3 -I -c 'import sys; open(sys.argv[1], "wb").write(b"MZ" + "Zorbex Quill".encode("utf-16-le"))' "$tmp/w16name.res"
KSL_PRIVACY_NAMES="Zorbex Quill" expect 1 "negative: a configured name as UTF-16LE" "$tmp/w16name.res"
python3 -I -c 'import sys; open(sys.argv[1], "wb").write(b"MZ" + "ksl_version 4.1 OpenSSL".encode("utf-16-le"))' "$tmp/fp/w16clean.dll"

# gzip and tar members
mkdir -p "$tmp/gz"
python3 -I -c 'import gzip, sys; open(sys.argv[1], "wb").write(gzip.compress(b"compiled in /home/someone/w"))' "$tmp/gz/notes.txt.gz"
expect 1 "negative: /home/ inside a gzip file" "$tmp/gz/notes.txt.gz"
python3 -I - "$tmp" <<'PY'
import gzip, io, sys, tarfile
def tar(members):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        for n, d in members:
            i = tarfile.TarInfo(n); i.size = len(d); t.addfile(i, io.BytesIO(d))
    return b.getvalue()
d = sys.argv[1]
open(f"{d}/member.tar", "wb").write(tar([("ok.txt", b"fine"), ("src/a.c", b"/Users/someone/src/a.c")]))
open(f"{d}/name.tar", "wb").write(tar([("k/.worktrees/x/a.c", b"fine")]))
open(f"{d}/src.tgz", "wb").write(gzip.compress(tar([("a.txt", b"made in /private/tmp/b")])))
open(f"{d}/fp/clean.tar.gz", "wb").write(gzip.compress(tar([("kuicksilver/README.md", b"relative/path only")])))
PY
expect 1 "negative: /Users/ in a tar member" "$tmp/member.tar"
expect 1 "negative: a checkout fragment in a tar member's name" "$tmp/name.tar"
expect 1 "negative: a temporary directory in a .tgz member" "$tmp/src.tgz"

# the provenance bundle: the Statement is base64 in the DSSE envelope
python3 -I -c 'import base64, json, sys
p = base64.b64encode(json.dumps({"predicate": {"dir": "/Users/someone/k"}}).encode()).decode()
open(sys.argv[1], "w").write(json.dumps({"payloadType": "application/vnd.in-toto+json", "payload": p, "signatures": []}) + "\n")' "$tmp/prov.intoto.jsonl"
expect 1 "negative: /Users/ in the base64 payload of a DSSE envelope" "$tmp/prov.intoto.jsonl"

# e-mail addresses: only the allowlisted ones and reserved domains pass
mk "$tmp/m1.pom" '<developer><email>someone@example.org.uk</email></developer>'
expect 1 "negative: an e-mail address off the allowlist" "$tmp/m1.pom"
mk "$tmp/m2.class" '\xca\xfe\xba\xbe Author: Someone <SOMEONE@MAIL.EXAMPLE.NET.XX>'
expect 1 "negative: an upper-case e-mail address" "$tmp/m2.class"
mk "$tmp/m3.txt" 'Contact: someone@mail.someone.dev.'
expect 1 "negative: an e-mail address before a full stop" "$tmp/m3.txt"
mk "$tmp/fp/mails.txt" 'hello@kuicksilver.io git@github.com jloup@gzip.org madler@alumni.caltech.edu appro@openssl.org xiaokang.qian@arm.com someone@example.org a@b.invalid this@Builder.x return@forEach firstOrNull@kotlin.collections.Iterable<0:0> remoteEnded@io.kuicksilver.http2.core.H2Conn toString@kotlin.Long( size@kotlin.Int\x12 e@kotlin.collections.Map.Entry< x@kotlin.UInt( q@io.kuicksilver.quic.QPACK( mailto:hello%40kuicksilver.io'

# a checkout's path without its home prefix
mk "$tmp/c1.a" '!<arch>\n./.worktrees/consumer/kuicksilver-native/src/c/ksl.c'; expect 1 "negative: .worktrees/ without a home" "$tmp/c1.a"
mk "$tmp/c2.so" '\x7fELF AndroidStudioProjects/kuicksilver/ksl.c'; expect 1 "negative: AndroidStudioProjects/ without a home" "$tmp/c2.so"
mk "$tmp/c3.json" '{"dir": "Scratchpad/x"}'; expect 1 "negative: a scratchpad directory, any case" "$tmp/c3.json"

# compressed debug sections: by name (ELF/COFF .zdebug_*, Mach-O __zdebug_*) and by the SHF_COMPRESSED flag
mk "$tmp/z1.o" '\x7fELF\x02\x01 .shstrtab .zdebug_info .text'; expect 1 "negative: a .zdebug_ section" "$tmp/z1.o"
mk "$tmp/z2.dylib" '\xcf\xfa\xed\xfe __zdebug_str __DWARF'; expect 1 "negative: a Mach-O __zdebug_ section" "$tmp/z2.dylib"
python3 -I - "$tmp" <<'PY'
import struct, sys
def elf(flags):
    """A minimal ELF64 LE: a null section, .debug_info with the given flags, and .shstrtab."""
    names = b"\x00.debug_info\x00.shstrtab\x00"
    body = b"\x01\x00\x00\x00" * 6   # an Elf64_Chdr-sized blob
    shoff = 64 + len(names) + len(body)
    hdr = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 3, 2)
    sh = lambda n, t, f, off, size: struct.pack("<IIQQQQIIQQ", n, t, f, 0, off, size, 0, 0, 1, 0)
    secs = sh(0, 0, 0, 0, 0) + sh(1, 1, flags, 64 + len(names), len(body)) + sh(13, 3, 0, 64, len(names))
    return hdr + names + body + secs
d = sys.argv[1]
open(f"{d}/z3.so", "wb").write(elf(0x800))
ar = lambda name, data: b"!<arch>\n" + f"{name:<16}{0:<12}{0:<6}{0:<6}{644:<8}{len(data):<10}".encode() + b"`\n" + data + (b"\n" if len(data) % 2 else b"")
open(f"{d}/z4.a", "wb").write(ar("x.o/", elf(0x800)))
open(f"{d}/fp/plain.so", "wb").write(elf(0))
open(f"{d}/fp/plain.a", "wb").write(ar("x.o/", elf(0)))
PY
expect 1 "negative: an ELF section with SHF_COMPRESSED" "$tmp/z3.so"
expect 1 "negative: SHF_COMPRESSED in an ELF member of a static archive" "$tmp/z4.a"
# review round (rv-cfix): a container's own bytes, outside its members
python3 -I - "$tmp" <<'PY'
import bz2, gzip, io, lzma, struct, sys, tarfile, zipfile, zlib
d, P = sys.argv[1], "/Users/someone/kuicksilver/ksl.c"
deflated = zlib.compress(b"fine")[2:-4] + struct.pack("<II", zlib.crc32(b"fine"), 4)
open(f"{d}/r-fname.gz", "wb").write(b"\x1f\x8b\x08\x08\x00\x00\x00\x00\x00\x03" + P.encode() + b"\x00" + deflated)
open(f"{d}/r-fcomment.gz", "wb").write(b"\x1f\x8b\x08\x10\x00\x00\x00\x00\x00\x03" + P.encode() + b"\x00" + deflated)
def tar(members, pax=None, fmt=tarfile.USTAR_FORMAT, member_pax=None):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=fmt, pax_headers=pax or {}) as t:
        for n, data in members:
            i = tarfile.TarInfo(n); i.size = len(data); i.pax_headers = member_pax or {}; t.addfile(i, io.BytesIO(data))
    return b.getvalue()
open(f"{d}/r-pax-comment.tar", "wb").write(tar([("a.txt", b"fine")], pax={"comment": P}, fmt=tarfile.PAX_FORMAT))
open(f"{d}/r-pax-xattr.tar", "wb").write(tar([("a.txt", b"fine")], fmt=tarfile.PAX_FORMAT, member_pax={"SCHILY.xattr.user.origin": P}))
open(f"{d}/r-tar-tail.tar", "wb").write(tar([("a.txt", b"fine")]) + P.encode())
open(f"{d}/r-noslash.tar", "wb").write(tar([("Users/someone/proj/a.c", b"fine")]))
def zipf(members, comment=b"", extra=b""):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for n, data in members:
            zi = zipfile.ZipInfo(n); zi.extra = extra; zi.compress_type = zipfile.ZIP_DEFLATED; z.writestr(zi, data)
        z.comment = comment
    return b.getvalue()
open(f"{d}/r-comment.zip", "wb").write(zipf([("a.txt", b"fine")], comment=P.encode()))
open(f"{d}/r-extra.jar", "wb").write(zipf([("a.txt", b"fine")], extra=struct.pack("<HH", 0xCAFE, len(P)) + P.encode()))
open(f"{d}/r-prefix.jar", "wb").write(P.encode() + zipf([("a.txt", b"fine")]))
open(f"{d}/r-noslash.jar", "wb").write(zipf([("home/someone/kuicksilver/a.c", b"fine")]))
bad = bytearray(zipf([("a.txt", b"fine and long enough to compress " * 4)])); bad[40] ^= 0xFF
open(f"{d}/r-corrupt.jar", "wb").write(bytes(bad))
open(f"{d}/r-bz2.txt.bz2", "wb").write(bz2.compress(P.encode()))
open(f"{d}/r-xz.txt.xz", "wb").write(lzma.compress(P.encode() * 8))
open(f"{d}/r-zlib.bin", "wb").write(zlib.compress(P.encode() * 8))
open(f"{d}/fp/r-clean.tar", "wb").write(tar([("kuicksilver/a.txt", b"fine")], pax={"comment": "relative/path"}, fmt=tarfile.PAX_FORMAT))
open(f"{d}/fp/r-clean.jar", "wb").write(zipf([("io/kuicksilver/homes/A.class", b"fine")], comment=b"built by Gradle"))
open(f"{d}/fp/r-clean.bz2", "wb").write(bz2.compress(b"nothing here"))
PY
expect 1 "negative: a home in a gzip FNAME" "$tmp/r-fname.gz"
expect 1 "negative: a home in a gzip FCOMMENT" "$tmp/r-fcomment.gz"
expect 1 "negative: a home in a tar's global pax comment" "$tmp/r-pax-comment.tar"
expect 1 "negative: a home in a member's pax xattr record" "$tmp/r-pax-xattr.tar"
expect 1 "negative: a home after the tar's end marker" "$tmp/r-tar-tail.tar"
expect 1 "negative: Users/ without its '/' in a tar member's name" "$tmp/r-noslash.tar"
expect 1 "negative: a home in a zip comment" "$tmp/r-comment.zip"
expect 1 "negative: a home in a zip extra field" "$tmp/r-extra.jar"
expect 1 "negative: a home before a zip's first entry" "$tmp/r-prefix.jar"
expect 1 "negative: home/ without its '/' in a zip entry name" "$tmp/r-noslash.jar"
expect 1 "negative: a corrupt zip entry is reported, not skipped" "$tmp/r-corrupt.jar"
if grep -q Traceback "$tmp/out.txt"; then echo "FAIL: a corrupt zip entry gives a traceback"; rc=1; else echo "ok: a corrupt zip entry gives no traceback"; fi
expect 1 "negative: a home inside a bzip2 file" "$tmp/r-bz2.txt.bz2"
expect 1 "negative: a home inside an xz file" "$tmp/r-xz.txt.xz"
expect 1 "negative: a home inside a raw zlib stream" "$tmp/r-zlib.bin"

# review round: addresses
mk "$tmp/r-m1.pom" '<email>Someone.Person@Corp.Com</email>'; expect 1 "negative: an address with a title-case domain" "$tmp/r-m1.pom"
mk "$tmp/r-m2.txt" 'Author: someone <someone@corp-mail.De>'; expect 1 "negative: an address with a mixed-case TLD" "$tmp/r-m2.txt"
mk "$tmp/r-m3.txt" 'mailto:someone%40corp-mail.dev'; expect 1 "negative: a URL-encoded address" "$tmp/r-m3.txt"
mk "$tmp/r-m4.txt" 'someone@corp-mail.dev.Next'; expect 1 "negative: an address followed by a label" "$tmp/r-m4.txt"
mk "$tmp/docs/app-store.html" 'by email to <code>enc@nsa.gov</code>'
expect 1 "negative: a guide's address in an artifact (without --docs)" "$tmp/docs"
if python3 -I "$here/build-paths.py" --docs "$tmp/docs" > "$tmp/out.txt" 2>&1; then echo "ok: --docs allows the guide's addresses"
else echo "FAIL: --docs allows the guide's addresses"; sed 's/^/  | /' "$tmp/out.txt"; rc=1; fi

# review round: DSSE in other shapes, and one that cannot be decoded
python3 -I - "$tmp" <<'PY'
import base64, json, sys
d = sys.argv[1]; P = b"/Users/someone/kuicksilver/ksl.c"
env = lambda p: {"payloadType": "application/vnd.in-toto+json", "payload": p, "signatures": []}
open(f"{d}/r-pretty.intoto.jsonl", "w").write(json.dumps(env(base64.b64encode(P).decode()), indent=1) + "\n")
open(f"{d}/r-sigstore.sigstore.json", "w").write(json.dumps({"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "dsseEnvelope": env(base64.b64encode(P).decode())}))
open(f"{d}/r-urlsafe.intoto.jsonl", "w").write(json.dumps(env(base64.urlsafe_b64encode(P + b"\xff\xfe>?").decode().rstrip("="))) + "\n")
open(f"{d}/r-undecodable.intoto.jsonl", "w").write(json.dumps(env("not base64 at all!")) + "\n")
open(f"{d}/fp/r-clean.intoto.jsonl", "w").write(json.dumps(env(base64.b64encode(b'{"predicate": {"dir": "."}}').decode()), indent=2) + "\n")
PY
expect 1 "negative: a home in a pretty-printed DSSE envelope" "$tmp/r-pretty.intoto.jsonl"
expect 1 "negative: a home in a Sigstore bundle's dsseEnvelope" "$tmp/r-sigstore.sigstore.json"
expect 1 "negative: a home in a URL-safe base64 payload" "$tmp/r-urlsafe.intoto.jsonl"
expect 1 "negative: a DSSE payload that cannot be decoded fails closed" "$tmp/r-undecodable.intoto.jsonl"

# review round: a configured name right after a class file's CONSTANT_Utf8 length (70 = 'F'), and in upper case
# outside ASCII
python3 -I -c 'import sys; s = b"Zorbex Quill/src".ljust(70, b"x"); open(sys.argv[1], "wb").write(b"\xca\xfe\xba\xbe\x01\x00" + bytes([len(s)]) + s)' "$tmp/r-lenbyte.class"
KSL_PRIVACY_NAMES="Zorbex Quill" expect 1 "negative: a name after a class file's length byte" "$tmp/r-lenbyte.class"
python3 -I -c 'import sys; open(sys.argv[1], "wb").write("signed by ZÖRBEX PLACEHOLDER".encode())' "$tmp/r-upper.txt"
KSL_PRIVACY_NAMES="Zörbex Placeholder" expect 1 "negative: a non-ASCII name in upper case in UTF-8" "$tmp/r-upper.txt"

# review round: more path forms
mk "$tmp/r-p1.txt" '/users/someone/kuicksilver/ksl.c'; expect 1 "negative: a lower-case /users/" "$tmp/r-p1.txt"
mk "$tmp/r-p2.txt" '/Volumes/Work/kuicksilver/ksl.c'; expect 1 "negative: /Volumes/" "$tmp/r-p2.txt"
mk "$tmp/r-p3.so" '\x7fELF /root/project/ksl.c'; expect 1 "negative: /root/" "$tmp/r-p3.so"
mk "$tmp/r-p4.dll" 'MZ kuicksilver\\.worktrees\\consumer\\ksl.c'; expect 1 "negative: a backslash .worktrees fragment" "$tmp/r-p4.dll"
mk "$tmp/r-p5.json" '{"u":"\\/Users\\/someone\\/x"}'; expect 1 "negative: a JSON-escaped home" "$tmp/r-p5.json"
mk "$tmp/r-p6.json" '{"u":"file:%2FUsers%2Fsomeone"}'; expect 1 "negative: a URL-encoded home" "$tmp/r-p6.json"
mk "$tmp/fp/r-paths.txt" 'https://github.com/users/kuicksilver /usr/root/x a/root/b Gradle/Volumes/x'
# review round 3 (rv-cfix2): addresses with a CamelCase host, a name as a whole klib IR string, a name after a protobuf
# field-1 length, DSSE after a BOM or in an array, and bytes between zip entries that are no data descriptor
mk "$tmp/r3-m1.pom" '<email>someone@iCloud.com</email>'; expect 1 "negative: an address at iCloud.com" "$tmp/r3-m1.pom"
mk "$tmp/r3-m2.txt" 'Someone <someone@MyCorp.com>'; expect 1 "negative: an address at MyCorp.com" "$tmp/r3-m2.txt"
mk "$tmp/r3-m3.txt" 'someone@GMail.com'; expect 1 "negative: an address at GMail.com" "$tmp/r3-m3.txt"
mk "$tmp/r3-m4.txt" 'someone@mail.YandexMail.ru'; expect 1 "negative: an address at a CamelCase subdomain" "$tmp/r3-m4.txt"
python3 -I - "$tmp" <<'PY'
import base64, io, json, os, struct, sys, zipfile, zlib
d = sys.argv[1]
def table(strings, compact):
    if compact:
        return struct.pack(">i", -len(strings)) + bytes(len(x) for x in strings) + b"".join(strings)
    return struct.pack(">I", len(strings)) + b"".join(struct.pack(">I", len(x)) for x in strings) + b"".join(strings)
nested = lambda files: table([table(f, True) for f in files], False)
os.makedirs(f"{d}/r3a"); open(f"{d}/r3a/strings.knt", "wb").write(nested([[b"io", b"kuicksilver"], [b"handshakeDone", b"Zorbex Quill", b"idleTimeout"]]))
os.makedirs(f"{d}/r3b"); open(f"{d}/r3b/strings.knt", "wb").write(table([b"handshakeDone", b"Zorbex Quillish", b"idleTimeout"], False))
os.makedirs(f"{d}/r3c"); open(f"{d}/r3c/strings.knt", "wb").write(nested([[b"handshakeDone", b"Zorbex Quill at work", b"idleTimeout"]]))
os.makedirs(f"{d}/r3e"); open(f"{d}/r3e/strings.knt", "wb").write(nested([[b"handshakeDone", b"built by Zorbex Quill", b"idleTimeout"]]))
os.makedirs(f"{d}/r3d"); open(f"{d}/r3d/strings.knt", "wb").write(b"\x00\x00\x00\x09not an IR array")
open(f"{d}/fp/r3-strings.knt", "wb").write(nested([[b"io", b"kuicksilver", b"QuicConnection"], [b"handshakeDone", b"AZorbex Quill"]]))
s = b"Zorbex Quill/" + b"x" * 57   # 70 bytes: the length byte 'F'
open(f"{d}/r3-field1.knm", "wb").write(b"\x0a" + bytes([len(s)]) + s)
open(f"{d}/r3-field1b.knm", "wb").write(b"\x12\x05abcde\x0a" + bytes([len(s)]) + s)
env = {"payloadType": "application/vnd.in-toto+json", "payload": base64.b64encode(b"/Users/someone/k").decode(), "signatures": []}
open(f"{d}/r3-bom.intoto.jsonl", "wb").write(b"\xef\xbb\xbf" + json.dumps(env).encode() + b"\n")
open(f"{d}/r3-array.json", "w").write(json.dumps([env]))
def zipf():
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("a.txt", b"fine"); z.writestr("b.txt", b"fine")
    return b.getvalue()
z = zipf(); second = z.index(b"PK\x03\x04", 4)
for n, gap in (("r3-gap8.jar", b"Zorbexqq"),):
    data = z[:second] + gap + z[second:]
    cd = data.index(b"PK\x01\x02")
    # move the second entry's offset in the central directory by the gap
    i = data.index(b"PK\x01\x02", cd + 46)
    off, = struct.unpack_from("<I", data, i + 42)
    data = data[:i + 42] + struct.pack("<I", off + len(gap)) + data[i + 46:]
    e = data.index(b"PK\x05\x06")
    cdo, = struct.unpack_from("<I", data, e + 16)
    data = data[:e + 16] + struct.pack("<I", cdo + len(gap)) + data[e + 20:]
    open(f"{d}/{n}", "wb").write(data)
class Stream(io.RawIOBase):   # unseekable: zipfile writes a data descriptor after each entry
    def __init__(self): self.b = bytearray()
    def writable(self): return True
    def write(self, x): self.b += x; return len(x)
st = Stream()
with zipfile.ZipFile(st, "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("a.txt", b"fine " * 20); z.writestr("b.txt", b"fine " * 20)
open(f"{d}/fp/r3-descriptor.jar", "wb").write(bytes(st.b))
PY
KSL_PRIVACY_NAMES="Zorbex Quill" expect 1 "negative: a configured name as a whole klib IR string" "$tmp/r3a"
KSL_PRIVACY_NAMES="Zorbex Quill" expect 0 "a flat IR string table: a name inside a longer word is no match" "$tmp/r3b"
KSL_PRIVACY_NAMES="Zorbex Quill" expect 1 "negative: an IR string that starts with a configured name" "$tmp/r3c"
KSL_PRIVACY_NAMES="Zorbex Quill" expect 1 "negative: an IR string that ends with a configured name" "$tmp/r3e"
expect 1 "negative: a strings.knt of an unknown layout is reported" "$tmp/r3d"
KSL_PRIVACY_NAMES="Zorbex Quill" expect 1 "negative: a name after a protobuf field-1 length (tag 0x0A)" "$tmp/r3-field1.knm"
KSL_PRIVACY_NAMES="Zorbex Quill" expect 1 "negative: the same after another field" "$tmp/r3-field1b.knm"
expect 1 "negative: a DSSE envelope after a UTF-8 BOM" "$tmp/r3-bom.intoto.jsonl"
expect 1 "negative: DSSE envelopes in a top-level JSON array" "$tmp/r3-array.json"
KSL_PRIVACY_NAMES="Zorbexqq" expect 1 "negative: eight bytes between zip entries (no data descriptor)" "$tmp/r3-gap8.jar"
mkdir -p "$tmp/r3k"; mv "$tmp/fp/r3-strings.knt" "$tmp/r3k/strings.knt"
KSL_PRIVACY_NAMES="Zorbex Quill" expect 0 "no false positive: a name inside a longer IR string" "$tmp/r3k"
mk "$tmp/fp/kdoc.txt" '/** `~/.cache/kuicksilver/` or `~/Library/Caches/kuicksilver/` */ ~/** KDoc'
mk "$tmp/fp/code.bin" '\x00~/\xa9\xcf /usr/local/tmp/x TestRunner zorbex-hostname Zorbex_Quillish'
expect 0 "no false positive: documented ~/ caches, ~/ in code, /usr/local/tmp, a name inside a longer word, clean UTF-16, a clean .tar.gz, allowed e-mail addresses, reserved domains, Kotlin labels and IR receivers, uncompressed ELF sections" "$tmp/fp"
unset KSL_PRIVACY_NAMES

[ "$rc" = 0 ] && echo "all passed" || echo "FAILED"
exit "$rc"
