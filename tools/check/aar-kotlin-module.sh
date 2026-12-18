#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Every published Android AAR carries its Kotlin module index: classes.jar holds META-INF/io.kuicksilver_<module>.kotlin_module,
# and that index names every file facade (a top-level <Name>Kt class) of the jar. The Kotlin compiler finds top-level
# declarations (quicClientConfig, tlsConfig) through it; without it an Android consumer resolves the classes and none of
# the top-level functions (0.3.0-rc1: an android { packaging } exclude stripped it from every AAR). And no class in it is
# newer than JVM 17 bytecode (major 61, docs/guide/android.md): an app compiled for JVM 17 cannot inline from a newer
# class, and the DSL entry points are inline (0.3.0-rc1: the android classes followed the JDK 21 toolchain).
# Usage: aar-kotlin-module.sh [<aar>...]   (from the repository root; without arguments, the AAR of every module that
#        applies kuicksilver.publish, from <module>/build/outputs/aar/<module>.aar after :<module>:bundleAndroidMainAar)
#        An AAR is named <module>.aar (the build output) or <module>-android-<version>.aar (as published to a Maven repository).
# Exit status: 0 when every AAR passes; 1 when one lacks its index, a facade is missing from it or a class is newer than
# JVM 17; 2 on a usage error (a
# missing or unreadable AAR, no AAR at all).
set -uo pipefail
if [ $# -eq 0 ]; then
  for b in kuicksilver-*/build.gradle.kts; do
    grep -q 'id("kuicksilver.publish")' "$b" || continue
    m=${b%%/*}; set -- "$@" "$m/build/outputs/aar/$m.aar"
  done
  [ $# -gt 0 ] || { echo "aar-kotlin-module.sh: no module applies kuicksilver.publish (run from the repository root)" >&2; exit 2; }
fi
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT INT TERM HUP
rc=0
for aar in "$@"; do
  [ -f "$aar" ] || { echo "FAIL: $aar: no such AAR (build it with :<module>:bundleAndroidMainAar)"; exit 2; }
  m=$(basename "$aar" .aar); m=${m%%-android-*}; index="META-INF/io.kuicksilver_$m.kotlin_module"
  unzip -p "$aar" classes.jar > "$tmp/classes.jar" 2>/dev/null && [ -s "$tmp/classes.jar" ] \
    || { echo "FAIL: $aar: no classes.jar"; exit 2; }
  entries=$(unzip -Z1 "$tmp/classes.jar") || { echo "FAIL: $aar: classes.jar is not a zip"; exit 2; }
  if ! grep -qxF "$index" <<< "$entries"; then
    echo "FAIL: $aar: classes.jar has no $index (META-INF: $(grep '^META-INF/.' <<< "$entries" | tr '\n' ' '))"; rc=1; continue
  fi
  unzip -p "$tmp/classes.jar" "$index" > "$tmp/index"
  [ -s "$tmp/index" ] || { echo "FAIL: $aar: $index is empty"; rc=1; continue; }
  # file facades: top-level classes named <Name>Kt (no nested or synthetic class: no '$'); the index stores their short names
  facades=$(grep -E '^[^$]*Kt\.class$' <<< "$entries" | sed 's|.*/||; s|\.class$||' | sort -u)
  missing=0; n=0
  for f in $facades; do
    n=$((n+1)); grep -aqF "$f" "$tmp/index" || { echo "FAIL: $aar: $index does not name the facade $f"; missing=1; }
  done
  [ "$missing" = 0 ] || { rc=1; continue; }
  newer=$(python3 -I -c '
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    for e in z.namelist():
        if e.endswith(".class"):
            head = z.read(e)[:8]
            major = int.from_bytes(head[6:8], "big") if head[:4] == b"\xca\xfe\xba\xbe" else -1
            if major > 61 or major < 0: print(f"{e} (major {major})")
' "$tmp/classes.jar") || { echo "FAIL: $aar: classes.jar could not be read"; exit 2; }
  [ -z "$newer" ] || { echo "FAIL: $aar: classes newer than JVM 17 (major 61) or not class files: $(head -3 <<< "$newer" | tr '\n' ' ')($(wc -l <<< "$newer" | tr -d ' ') in all)"; rc=1; continue; }
  echo "ok: $m: $index ($n facades), JVM 17 bytecode"
done
exit "$rc"
