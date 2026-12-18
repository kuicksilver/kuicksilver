#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/aar-kotlin-module.sh on fixture AARs: an AAR whose classes.jar carries its module index,
# naming every file facade, passes; no index (the 0.3.0-rc1 AARs), another module's index, an empty index and an index
# that misses a facade, and a class newer than JVM 17 fail; a missing AAR and an AAR without classes.jar are usage errors.
# Usage: aar-kotlin-module-test.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
rc=0
aar() { # <aar> <index entry name, or - for none> <index content> <class entry>...: an AAR whose classes.jar holds them
  python3 -I - "$@" <<'EOF'
import io, os, sys, zipfile
out, index, content, classes = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
major = int(os.environ.get("MAJOR", "61"))   # the class file version of every class (61: JVM 17)
jar = io.BytesIO()
with zipfile.ZipFile(jar, "w") as z:
    for c in classes: z.writestr(c, b"\xca\xfe\xba\xbe\x00\x00" + major.to_bytes(2, "big"))
    z.writestr("META-INF/licenses/kuicksilver-x/LICENSE.txt", "Apache-2.0")
    if index != "-": z.writestr(index, content.encode())
with zipfile.ZipFile(out, "w") as z:
    z.writestr("AndroidManifest.xml", "<manifest/>")
    if classes or index != "-": z.writestr("classes.jar", jar.getvalue())
EOF
}
expect() { # <exit> <what> <aar>...
  local want=$1 what=$2; shift 2
  bash "$here/aar-kotlin-module.sh" "$@" > "$tmp/out.txt" 2>&1; local got=$?
  if [ "$got" = "$want" ]; then echo "ok: $what"; else echo "FAIL: $what (exit $got, want $want)"; sed 's/^/  | /' "$tmp/out.txt"; rc=1; fi
}
idx=META-INF/io.kuicksilver_kuicksilver-x.kotlin_module
both=$'\x0a\x10io.kuicksilver.x\x12\x09ConfigDslKt\x12\x05WireKt'
aar "$tmp/kuicksilver-x.aar" "$idx" "$both" io/kuicksilver/x/ConfigDslKt.class io/kuicksilver/x/WireKt.class \
  'io/kuicksilver/x/ConfigDslKt$build$1.class' io/kuicksilver/x/Config.class
expect 0 "an AAR with its index naming every facade passes (nested and plain classes are not facades)" "$tmp/kuicksilver-x.aar"
mkdir -p "$tmp/pub"; cp "$tmp/kuicksilver-x.aar" "$tmp/pub/kuicksilver-x-android-1.2.3-SNAPSHOT.aar"
expect 0 "a published AAR (<module>-android-<version>.aar) passes" "$tmp/pub/kuicksilver-x-android-1.2.3-SNAPSHOT.aar"
mkdir -p "$tmp/none"; aar "$tmp/none/kuicksilver-x.aar" - "" io/kuicksilver/x/ConfigDslKt.class
expect 1 "negative: no module index in classes.jar (0.3.0-rc1)" "$tmp/none/kuicksilver-x.aar"
expect 1 "negative: one AAR without its index among passing ones" "$tmp/kuicksilver-x.aar" "$tmp/none/kuicksilver-x.aar"
mkdir -p "$tmp/other"; aar "$tmp/other/kuicksilver-x.aar" META-INF/io.kuicksilver_kuicksilver-y.kotlin_module "$both" io/kuicksilver/x/WireKt.class
expect 1 "negative: another module's index" "$tmp/other/kuicksilver-x.aar"
mkdir -p "$tmp/empty"; aar "$tmp/empty/kuicksilver-x.aar" "$idx" "" io/kuicksilver/x/WireKt.class
expect 1 "negative: an empty index" "$tmp/empty/kuicksilver-x.aar"
mkdir -p "$tmp/miss"; aar "$tmp/miss/kuicksilver-x.aar" "$idx" $'\x0a\x10io.kuicksilver.x\x12\x05WireKt' \
  io/kuicksilver/x/ConfigDslKt.class io/kuicksilver/x/WireKt.class
expect 1 "negative: an index that does not name a facade" "$tmp/miss/kuicksilver-x.aar"
mkdir -p "$tmp/j21"; MAJOR=65 aar "$tmp/j21/kuicksilver-x.aar" "$idx" "$both" io/kuicksilver/x/ConfigDslKt.class io/kuicksilver/x/WireKt.class
expect 1 "negative: JVM 21 classes (0.3.0-rc1)" "$tmp/j21/kuicksilver-x.aar"
mkdir -p "$tmp/j11"; MAJOR=55 aar "$tmp/j11/kuicksilver-x.aar" "$idx" "$both" io/kuicksilver/x/ConfigDslKt.class io/kuicksilver/x/WireKt.class
expect 0 "older classes (JVM 11) pass" "$tmp/j11/kuicksilver-x.aar"
expect 2 "negative: a missing AAR" "$tmp/absent/kuicksilver-x.aar"
mkdir -p "$tmp/nojar"; aar "$tmp/nojar/kuicksilver-x.aar" - ""
expect 2 "negative: an AAR without classes.jar" "$tmp/nojar/kuicksilver-x.aar"
[ "$rc" = 0 ] && echo "all passed"
exit "$rc"
