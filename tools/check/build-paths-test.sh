#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/build-paths.py: clean artifacts pass; a home directory in a jar entry, in a jar nested
# in an AAR, in a static archive, in a klib's cstubs.bc, in a Windows DLL and in an entry name fails; so do temporary
# directories, home-relative paths, host, user and configured private names, without false positives on the forms that
# release outputs hold. The later passes: a path as UTF-16 LE and BE, inside a gzip, a tar and a .tar.gz, in the payload
# of a DSSE envelope, an e-mail address off the allowlist (the allowed ones, reserved domains and Kotlin labels pass),
# a checkout fragment without its home, and a compressed debug section (by name, and SHF_COMPRESSED in an ELF file and
# in an ELF member of a static archive). Usage: build-paths-test.sh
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
open(f"{d}/name.tar", "wb").write(tar([("Users/x/.worktrees/k/a.c", b"fine")]))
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
mk "$tmp/fp/mails.txt" 'hello@kuicksilver.io git@github.com jloup@gzip.org madler@alumni.caltech.edu appro@openssl.org xiaokang.qian@arm.com someone@example.org a@b.invalid this@Builder.x return@forEach firstOrNull@kotlin.collections.Iterable<0:0> remoteEnded@io.kuicksilver.http2.core.H2Conn toString@kotlin.Long( fn@foo.bar.Baz'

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
mk "$tmp/fp/kdoc.txt" '/** `~/.cache/kuicksilver/` or `~/Library/Caches/kuicksilver/` */ ~/** KDoc'
mk "$tmp/fp/code.bin" '\x00~/\xa9\xcf /usr/local/tmp/x TestRunner zorbex-hostname Zorbex_Quillish'
expect 0 "no false positive: documented ~/ caches, ~/ in code, /usr/local/tmp, a name inside a longer word, clean UTF-16, a clean .tar.gz, allowed e-mail addresses, reserved domains, Kotlin labels and IR receivers, uncompressed ELF sections" "$tmp/fp"
unset KSL_PRIVACY_NAMES

[ "$rc" = 0 ] && echo "all passed" || echo "FAILED"
exit "$rc"
