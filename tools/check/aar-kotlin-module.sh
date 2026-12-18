#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Every published Android AAR carries its Kotlin module index: classes.jar holds META-INF/io.kuicksilver_<module>.kotlin_module,
# a well-formed module mapping that names every facade of the jar under its package (the classes whose @kotlin.Metadata
# kind is a file facade, `@file:JvmName` ones included, a multifile facade or one of its parts). The Kotlin compiler finds
# top-level declarations (quicClientConfig, tlsConfig) through it; without it an Android consumer resolves the classes and
# none of the top-level functions (0.3.0-rc1: an android { packaging } exclude stripped it from every AAR). And no class in
# it is newer than JVM 17 bytecode (major 61, docs/guide/android.md): an app compiled for JVM 17 cannot inline from a
# newer class, and the DSL entry points are inline (0.3.0-rc1: the android classes followed the JDK 21 toolchain).
# tools/check/aar-kotlin-module.py reads the class files and the index.
# Usage: aar-kotlin-module.sh [<aar>...]   (from the repository root; without arguments, the AAR of every module that
#        applies kuicksilver.publish, from <module>/build/outputs/aar/<module>.aar after :<module>:bundleAndroidMainAar)
#        An AAR is named <module>.aar (the build output) or <module>-android-<version>.aar (as published to a Maven repository).
# Exit status: 0 when every AAR passes; 1 when one lacks its index, the index is malformed or misses a facade, or a class
# is newer than JVM 17; 2 on a usage error (a missing or unreadable AAR, no AAR at all).
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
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
  out=$(python3 -I "$here/aar-kotlin-module.py" "$tmp/classes.jar" "$index"); r=$?
  case $r in
    0) echo "ok: $m: $out" ;;
    1) while IFS= read -r l; do echo "FAIL: $aar: $l"; done <<< "$out"; rc=1 ;;
    *) while IFS= read -r l; do echo "FAIL: $aar: $l"; done <<< "$out"; exit 2 ;;
  esac
done
exit "$rc"
