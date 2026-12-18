#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/aar-kotlin-module.sh on fixture AARs: class files with a @kotlin.Metadata kind and a
# module index in Kotlin's format, written here. An AAR whose index names every facade (file facades, a `@file:JvmName`
# one, a multifile facade and its part, a @JvmPackageName file) under its package passes; no index (the 0.3.0-rc1 AARs),
# another module's index, an empty index, an index that is not a module mapping (one that holds every name as text, with
# or without a valid binary version before it), one that misses a file facade, the `@file:JvmName` facade, the multifile
# facade, its part or the @JvmPackageName file, one that names the facades under another package, one that names only
# one of two facades with the same short name, and a class newer than JVM 17 fail; a missing AAR and an AAR without
# classes.jar are usage errors.
# Usage: aar-kotlin-module-test.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
rc=0
# aar <aar> <spec>: spec is JSON {"classes": [[internal name, kind or null, pn or null], ...], "index": null | "raw:<text>" |
# "hdr:<text>" | {"<package>": {"parts": [...], "facades": [...]}, ...}, "entry": index entry name, "major": class file version, "jvm":
# [[kotlin package, jvm package, short name], ...]}
aar() {
  python3 -I - "$1" "$2" <<'EOF'
import io, json, struct, sys, zipfile
out, spec = sys.argv[1], json.loads(sys.argv[2])

def klass(name, kind, pn, major):
    pool = []
    def add(entry):
        pool.append(entry)
        return len(pool)
    def utf(s):
        b = s.encode()
        return add(b"\x01" + struct.pack(">H", len(b)) + b)
    this = add(None); this_name = utf(name); pool[this - 1] = b"\x07" + struct.pack(">H", this_name)
    sup = add(None); sup_name = utf("java/lang/Object"); pool[sup - 1] = b"\x07" + struct.pack(">H", sup_name)
    attrs = b""
    if kind is not None:
        rva, meta = utf("RuntimeVisibleAnnotations"), utf("Lkotlin/Metadata;")
        pairs = []
        mv = utf("mv"); one = add(b"\x03" + struct.pack(">i", 2))
        pairs.append(struct.pack(">H", mv) + b"[" + struct.pack(">H", 1) + b"I" + struct.pack(">H", one))
        if kind != 1:
            pairs.append(struct.pack(">H", utf("k")) + b"I" + struct.pack(">H", add(b"\x03" + struct.pack(">i", kind))))
        d2 = utf("d2"); s = utf("x")
        pairs.append(struct.pack(">H", d2) + b"[" + struct.pack(">H", 1) + b"s" + struct.pack(">H", s))
        if pn:
            pairs.append(struct.pack(">H", utf("pn")) + b"s" + struct.pack(">H", utf(pn)))
        ann = struct.pack(">HH", meta, len(pairs)) + b"".join(pairs)
        body = struct.pack(">H", 1) + ann
        attrs = struct.pack(">HI", rva, len(body)) + body
    data = b"\xca\xfe\xba\xbe" + struct.pack(">HH", 0, major) + struct.pack(">H", len(pool) + 1) + b"".join(pool)
    data += struct.pack(">HHHH", 0x31, this, sup, 0) + struct.pack(">HH", 0, 0)
    return data + struct.pack(">H", 1 if attrs else 0) + attrs

def varint(n):
    out = b""
    while True:
        b = n & 0x7F; n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n: return out

def ld(num, payload):
    return varint(num << 3 | 2) + varint(len(payload)) + payload

def index(packages, jvm):
    body, jvm_pkgs = b"", []
    for pkg, e in packages.items():
        parts = ld(1, pkg.encode()) + b"".join(ld(2, s.encode()) for s in e.get("parts", []))
        parts += b"".join(ld(4, s.encode()) for s in e.get("facades", []))
        named = [j for j in jvm if j[0] == pkg]
        for _, jp, short in named:
            if jp not in jvm_pkgs: jvm_pkgs.append(jp)
            parts += ld(5, short.encode())
        if named:
            parts += ld(6, b"".join(varint(jvm_pkgs.index(jp)) for _, jp, _ in named))
        body += ld(1, parts)
    body += b"".join(ld(3, p.encode()) for p in jvm_pkgs)
    return struct.pack(">5i", 3, 2, 4, 0, 0) + body

major = spec.get("major", 61)
jar = io.BytesIO()
with zipfile.ZipFile(jar, "w") as z:
    for name, kind, pn in spec.get("classes", []):
        z.writestr(name + ".class", klass(name, kind, pn, major))
    z.writestr("META-INF/licenses/kuicksilver-x/LICENSE.txt", "Apache-2.0")
    ix = spec.get("index")
    if isinstance(ix, str):  # raw:<text> as it is; hdr:<text> after a valid binary version
        raw = (struct.pack(">5i", 3, 2, 4, 0, 0) if ix.startswith("hdr:") else b"") + ix[4:].encode()
        z.writestr(spec.get("entry", "META-INF/io.kuicksilver_kuicksilver-x.kotlin_module"), raw)
    elif ix is not None:
        z.writestr(spec.get("entry", "META-INF/io.kuicksilver_kuicksilver-x.kotlin_module"), index(ix, spec.get("jvm", [])))
with zipfile.ZipFile(out, "w") as z:
    z.writestr("AndroidManifest.xml", "<manifest/>")
    if spec.get("classes") or spec.get("index") is not None: z.writestr("classes.jar", jar.getvalue())
EOF
}
expect() { # <exit> <what> <aar>...
  local want=$1 what=$2; shift 2
  bash "$here/aar-kotlin-module.sh" "$@" > "$tmp/out.txt" 2>&1; local got=$?
  if [ "$got" = "$want" ]; then echo "ok: $what"; else echo "FAIL: $what (exit $got, want $want)"; sed 's/^/  | /' "$tmp/out.txt"; rc=1; fi
}
case_() { # <exit> <what> <spec>: one fixture AAR in a directory of its own
  local d; d=$(mktemp -d "$tmp/c.XXXX"); aar "$d/kuicksilver-x.aar" "$3" && expect "$1" "$2" "$d/kuicksilver-x.aar"
}
# the classes of every case: two file facades, a `@file:JvmName` facade, a multifile facade and its part, a file in a
# @JvmPackageName package, a class, a synthetic class and a nested lambda class (the last three are no facades)
# shellcheck disable=SC2016   # JSON: the $ of a nested class name is literal
classes='[["io/kuicksilver/x/ConfigDslKt", 2, null], ["io/kuicksilver/x/WireKt", 2, null], ["io/kuicksilver/x/AndroidNetworks", 2, null],
  ["io/kuicksilver/x/Frames", 5, null], ["io/kuicksilver/x/Frames__CodecKt", 4, null], ["io/kuicksilver/x/jvm/PlatformKt", 2, "io.kuicksilver.x.common"],
  ["io/kuicksilver/x/Config", 1, null], ["io/kuicksilver/x/ConfigDslKt$build$1", 3, null], ["io/kuicksilver/x/Plain", null, null]]'
full='{"io.kuicksilver.x": {"parts": ["ConfigDslKt", "WireKt", "AndroidNetworks", "Frames__CodecKt"], "facades": ["Frames"]}, "io.kuicksilver.x.common": {}}'
jvm='[["io.kuicksilver.x.common", "io.kuicksilver.x.jvm", "PlatformKt"]]'
case_ 0 "an AAR whose index names every facade under its package passes" "{\"classes\": $classes, \"index\": $full, \"jvm\": $jvm}"
d=$(mktemp -d "$tmp/c.XXXX"); aar "$d/kuicksilver-x.aar" "{\"classes\": $classes, \"index\": $full, \"jvm\": $jvm}"
mkdir -p "$tmp/pub"; cp "$d/kuicksilver-x.aar" "$tmp/pub/kuicksilver-x-android-1.2.3-SNAPSHOT.aar"
expect 0 "a published AAR (<module>-android-<version>.aar) passes" "$tmp/pub/kuicksilver-x-android-1.2.3-SNAPSHOT.aar"
case_ 0 "older classes (JVM 11) pass" "{\"classes\": $classes, \"index\": $full, \"jvm\": $jvm, \"major\": 55}"
case_ 1 "negative: no module index in classes.jar (0.3.0-rc1)" "{\"classes\": $classes, \"index\": null}"
d2=$(mktemp -d "$tmp/c.XXXX"); aar "$d2/kuicksilver-x.aar" "{\"classes\": $classes, \"index\": null}"
expect 1 "negative: one AAR without its index among passing ones" "$d/kuicksilver-x.aar" "$d2/kuicksilver-x.aar"
case_ 1 "negative: another module's index" "{\"classes\": $classes, \"index\": $full, \"jvm\": $jvm, \"entry\": \"META-INF/io.kuicksilver_kuicksilver-y.kotlin_module\"}"
case_ 1 "negative: an empty index" "{\"classes\": $classes, \"index\": \"raw:\"}"
case_ 1 "negative: an index that is not a module mapping, though it holds every name" \
  "{\"classes\": $classes, \"index\": \"raw:io.kuicksilver.x ConfigDslKt WireKt AndroidNetworks Frames Frames__CodecKt io.kuicksilver.x.common PlatformKt\"}"
case_ 1 "negative: a valid binary version, then text that is no protobuf message" \
  "{\"classes\": $classes, \"index\": \"hdr:io.kuicksilver.x ConfigDslKt WireKt AndroidNetworks Frames Frames__CodecKt\"}"
case_ 1 "negative: an index that does not name a file facade" \
  "{\"classes\": $classes, \"index\": {\"io.kuicksilver.x\": {\"parts\": [\"WireKt\", \"AndroidNetworks\", \"Frames__CodecKt\"], \"facades\": [\"Frames\"]}}, \"jvm\": $jvm}"
case_ 1 "negative: an index without the @file:JvmName facade (AndroidNetworks)" \
  "{\"classes\": $classes, \"index\": {\"io.kuicksilver.x\": {\"parts\": [\"ConfigDslKt\", \"WireKt\", \"Frames__CodecKt\"], \"facades\": [\"Frames\"]}}, \"jvm\": $jvm}"
case_ 1 "negative: an index without the multifile facade" \
  "{\"classes\": $classes, \"index\": {\"io.kuicksilver.x\": {\"parts\": [\"ConfigDslKt\", \"WireKt\", \"AndroidNetworks\", \"Frames__CodecKt\"]}}, \"jvm\": $jvm}"
case_ 1 "negative: an index without the multifile part" \
  "{\"classes\": $classes, \"index\": {\"io.kuicksilver.x\": {\"parts\": [\"ConfigDslKt\", \"WireKt\", \"AndroidNetworks\"], \"facades\": [\"Frames\"]}}, \"jvm\": $jvm}"
case_ 1 "negative: an index without the @JvmPackageName file" \
  "{\"classes\": $classes, \"index\": {\"io.kuicksilver.x\": {\"parts\": [\"ConfigDslKt\", \"WireKt\", \"AndroidNetworks\", \"Frames__CodecKt\"], \"facades\": [\"Frames\"]}}}"
case_ 1 "negative: the facades named under another package" \
  "{\"classes\": $classes, \"index\": {\"io.kuicksilver.y\": {\"parts\": [\"ConfigDslKt\", \"WireKt\", \"AndroidNetworks\", \"Frames__CodecKt\"], \"facades\": [\"Frames\"]}}, \"jvm\": $jvm}"
case_ 1 "negative: the same short name in two packages, only one named" \
  "{\"classes\": [[\"io/kuicksilver/x/WireKt\", 2, null], [\"io/kuicksilver/x/h3/WireKt\", 2, null]], \"index\": {\"io.kuicksilver.x\": {\"parts\": [\"WireKt\"]}}}"
case_ 1 "negative: JVM 21 classes (0.3.0-rc1)" "{\"classes\": $classes, \"index\": $full, \"jvm\": $jvm, \"major\": 65}"
expect 2 "negative: a missing AAR" "$tmp/absent/kuicksilver-x.aar"
case_ 2 "negative: an AAR without classes.jar" '{"classes": [], "index": null}'
[ "$rc" = 0 ] && echo "all passed"
exit "$rc"
