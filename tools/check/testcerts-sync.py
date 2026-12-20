#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""Every TestCerts.kt is the one test PKI: one source, derived copies, no drift.

The source is the DER files tools/certs/gen-testcerts.sh writes (kuicksilver-native/src/c/test/testdata/*.der, for the
C tests) and the Kotlin file it writes from them, kuicksilver-tls/src/commonTest/kotlin/io/kuicksilver/tls/TestCerts.kt.
The modules share no test source set, so each one that needs the PKI keeps a copy; a copy is the source with two lines
changed and nothing else:
  - its package line is the package of its directory (the path after /kotlin/);
  - in a main source set (src/*Main/ or a JVM module's src/main/: a bench or soak tool that ships the test PKI to run
    without a CA) the object and its members are internal, so the test PKI is never public API; in a test source set
    they stay public.
Checked: the source's constants are the DER files, each once (a regeneration that left the Kotlin file behind, or the
reverse, is found); every tracked TestCerts.kt but samples/ (the samples are separate builds with their own PKI and
generator, samples/http3-server/certs/gen.sh) equals the copy derived for its path.
Usage: testcerts-sync.py [--write] [root]   (exit 1 on a drifted copy or a DER mismatch; --write rewrites every copy
from the source instead, after the DER check, and exits 0 when that check passed)
Not seen: a TestCerts object under another file name, an untracked copy (outside a git work tree every TestCerts.kt
under the root is read, but .worktrees, build and .gradle).
"""
import base64
import os
import re
import subprocess
import sys

args = sys.argv[1:]
write = "--write" in args
args = [a for a in args if a != "--write"]
if len(args) > 1 or any(a.startswith("-") for a in args):
    sys.exit("usage: testcerts-sync.py [--write] [root]")
root = os.path.abspath(args[0] if args else os.path.join(os.path.dirname(__file__), "..", ".."))
SOURCE = "kuicksilver-tls/src/commonTest/kotlin/io/kuicksilver/tls/TestCerts.kt"
DER_DIR = "kuicksilver-native/src/c/test/testdata"
CONST = re.compile(r'^    public val (\w+): ByteArray by lazy \{ b64\("([A-Za-z0-9+/=]*)"\) \}$', re.M)

findings = []
try:
    source = open(os.path.join(root, SOURCE), encoding="utf-8").read()
except OSError:
    sys.exit(f"testcerts-sync: the source {SOURCE} is missing (tools/certs/gen-testcerts.sh writes it)")


def kotlin_name(der_file):
    """The constant gen-testcerts.sh names a DER file by: client-no-eku.key.der is clientNoEkuKey."""
    n = re.sub(r"\.key$", "Key", der_file[: -len(".der")])
    return re.sub(r"-([a-z])", lambda m: m.group(1).upper(), n)


# 1. the source's constants are the DER files
consts = {}
for m in CONST.finditer(source):
    if m.group(1) in consts:
        findings.append(f"{SOURCE}: {m.group(1)} is defined twice")
    consts[m.group(1)] = m.group(2)
der_dir = os.path.join(root, DER_DIR)
ders = sorted(f for f in os.listdir(der_dir) if f.endswith(".der")) if os.path.isdir(der_dir) else []
if not ders:
    findings.append(f"{DER_DIR}: no DER file (tools/certs/gen-testcerts.sh writes them)")
for f in ders:
    name = kotlin_name(f)
    with open(os.path.join(der_dir, f), "rb") as fh:
        want = base64.b64encode(fh.read()).decode()
    got = consts.pop(name, None)
    if got is None:
        findings.append(f"{SOURCE}: no constant {name} for {DER_DIR}/{f}")
    elif got != want:
        findings.append(f"{SOURCE}: {name} is not {DER_DIR}/{f} (regenerate both: tools/certs/gen-testcerts.sh)")
spki = consts.pop("serverSpkiSha256", None)
spki_file = os.path.join(der_dir, "server.spki.sha256.b64")
if spki is None:
    findings.append(f"{SOURCE}: no constant serverSpkiSha256")
elif os.path.isfile(spki_file):
    if open(spki_file, encoding="ascii").read().strip() != spki:
        findings.append(f"{SOURCE}: serverSpkiSha256 is not {DER_DIR}/server.spki.sha256.b64")
else:
    findings.append(f"{DER_DIR}/server.spki.sha256.b64 is missing")
for name in sorted(consts):
    findings.append(f"{SOURCE}: {name} has no DER file in {DER_DIR}")
if not re.search(r"^package io\.kuicksilver\.tls$", source, re.M) or not re.search(r"^public object TestCerts \{$", source, re.M):
    findings.append(f"{SOURCE}: no `package io.kuicksilver.tls` or `public object TestCerts {{` line (the generator's shape drifted)")


def derive(path):
    """The copy of the source that belongs at [path] (relative to the root)."""
    pkg = os.path.dirname(path.split("/kotlin/", 1)[1]).replace("/", ".")
    text = re.sub(r"^package io\.kuicksilver\.tls$", f"package {pkg}", source, count=1, flags=re.M)
    if re.search(r"(^|/)src/([A-Za-z0-9]*Main|main)/", path):   # a KMP main source set, or a JVM module's src/main
        text = re.sub(r"^public object TestCerts", "internal object TestCerts", text, count=1, flags=re.M)
        text = re.sub(r"^    public ", "    internal ", text, flags=re.M)
    return text


def copies():
    try:
        out = subprocess.run(["git", "-C", root, "ls-files", "-z", "--", "*/TestCerts.kt", "TestCerts.kt"],
                             capture_output=True, check=True).stdout.decode()
        if subprocess.run(["git", "-C", root, "rev-parse", "--show-toplevel"], capture_output=True,
                          text=True).stdout.strip() == os.path.realpath(root):
            return sorted(p for p in out.split("\0") if p)
    except (OSError, subprocess.CalledProcessError):
        pass
    found = []
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in (".git", ".worktrees", "build", ".gradle")]
        if "TestCerts.kt" in files:
            found.append(os.path.relpath(os.path.join(d, "TestCerts.kt"), root).replace(os.sep, "/"))
    return sorted(found)


paths = [p for p in copies() if p != SOURCE and not p.startswith("samples/")]
if findings and write:
    print("\n".join(findings))
    sys.exit("testcerts-sync: the source is not the DER files; nothing written")
for p in paths:
    if "/kotlin/" not in p:
        findings.append(f"{p}: not under a kotlin/ source directory (its package cannot be derived)")
        continue
    want = derive(p)
    full = os.path.join(root, p)
    if write:
        with open(full, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(want)
        print(f"written: {p}")
        continue
    got = open(full, encoding="utf-8").read()
    if got != want:
        g, w = got.splitlines(), want.splitlines()
        line = next((i + 1 for i in range(max(len(g), len(w))) if i >= len(g) or i >= len(w) or g[i] != w[i]), 0)
        findings.append(f"{p}: drifted from {SOURCE} at line {line} (fix: python3 tools/check/testcerts-sync.py --write)")
if findings:
    print("\n".join(findings))
    sys.exit(1)
print(f"testcerts-sync: {SOURCE} is the {len(ders)} DER files; {len(paths)} copies {'written' if write else 'match it'}")
