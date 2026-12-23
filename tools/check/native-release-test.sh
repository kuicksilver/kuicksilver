#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/native-release.sh on the host: a clean library passes; a sanitizer build, a library without
# the pinned OpenSSL text, one that can be unmapped (tools/check/stays-mapped.sh; with the NDK's compiler an ELF library and a
# DLL on a macOS host too) and (ELF hosts) one with debug sections fail. Usage: native-release-test.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; root="$(cd "$here/../.." && pwd)"
ossl=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/gradle/openssl.toml")
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
plat=$([ "$(uname)" = Darwin ] && echo macos || echo linux); ext=$([ "$plat" = macos ] && echo dylib || echo so)
. "$here/llvm-tool.sh"
stay=$([ "$plat" = linux ] && echo "-Wl,-z,nodelete")   # macOS: the thread-local variable below keeps the image mapped
echo 'static _Thread_local int per_thread; int *ksl_per_thread(void) { return &per_thread; }' | tee "$tmp/ok.c" > "$tmp/old.c"
printf 'const char *ksl_version_text(void) { return "OpenSSL %s 29 Sep 2026"; }\n' "$ossl" >> "$tmp/ok.c"
printf 'const char *ksl_version_text(void) { return "OpenSSL 0.0.0 1 Jan 2000"; }\n' >> "$tmp/old.c"
printf 'const char *ksl_version_text(void) { return "OpenSSL %s 29 Sep 2026"; }\n' "$ossl" > "$tmp/unmapped.c"
CC="${CC:-cc}"; vis="-fvisibility=default"; rc=0
command -v "${CC%% *}" >/dev/null || { echo "FAIL: no C compiler ($CC)"; exit 2; }
expect() { # <0|1> <what> <lib>
  bash "$here/native-release.sh" "$3" "$plat" > "$tmp/out.txt" 2>&1; local got=$?; [ "$got" = 0 ] || got=1
  if [ "$got" = "$1" ]; then echo "ok: $2"; else echo "FAIL: $2 (exit $got)"; sed 's/^/  | /' "$tmp/out.txt"; rc=1; fi
}
$CC -shared -fPIC $vis $stay -O2 "$tmp/ok.c" -o "$tmp/clean.$ext" && expect 0 "a clean library passes" "$tmp/clean.$ext"
$CC -shared -fPIC $vis $stay -O1 -fsanitize=address,undefined "$tmp/ok.c" -o "$tmp/asan.$ext" && expect 1 "negative: a sanitizer build fails" "$tmp/asan.$ext"
$CC -shared -fPIC $vis $stay -O2 "$tmp/old.c" -o "$tmp/old.$ext" && expect 1 "negative: another OpenSSL version fails" "$tmp/old.$ext"
$CC -shared -fPIC $vis -O2 "$tmp/unmapped.c" -o "$tmp/unmapped.$ext" && expect 1 "negative: a library that can be unmapped fails" "$tmp/unmapped.$ext"
readelf=$(ksl_llvm_tool llvm-readelf); ndkcc="${readelf%/*}/clang"
if [ "$plat" = macos ] && [ -d "${readelf%/*}/../sysroot" ] && [ -x "$ndkcc" ]; then   # what the Android and Linux libraries are held to
  plat=android
  $ndkcc --target=aarch64-linux-android24 -shared -fPIC $vis -O2 -Wl,-z,nodelete "$tmp/unmapped.c" -o "$tmp/elf.so" && expect 0 "an ELF library with -z nodelete passes" "$tmp/elf.so"
  $ndkcc --target=aarch64-linux-android24 -shared -fPIC $vis -O2 "$tmp/unmapped.c" -o "$tmp/elf2.so" && expect 1 "negative: an ELF library without -z nodelete fails" "$tmp/elf2.so"
  plat=windows; bin="${readelf%/*}"   # a DLL without a C runtime, kernel32's import library made from a list of names
  printf 'LIBRARY KERNEL32.dll\nEXPORTS\nGetModuleHandleW\nGetModuleHandleExW\n' > "$tmp/k32.def"
  "$bin/llvm-dlltool" -m i386:x86-64 -d "$tmp/k32.def" -l "$tmp/k32.lib" || { echo "FAIL: making an import library"; exit 2; }
  for f in GetModuleHandleW GetModuleHandleExW; do
    { cat "$tmp/unmapped.c"; echo "__declspec(dllimport) int $f(unsigned, void *, void *); int JNI_OnLoad(void) { void *m; return $f(5, (void *)&JNI_OnLoad, &m); }"; } > "$tmp/$f.c"
    $ndkcc --target=x86_64-w64-windows-gnu -std=c11 -shared -nostdlib -fuse-ld=lld -Wl,-e,JNI_OnLoad -Wl,-s -O2 "$tmp/$f.c" "$tmp/k32.lib" -o "$tmp/$f.dll" || { echo "FAIL: linking a DLL"; exit 2; }
  done
  expect 0 "a DLL that pins its module passes" "$tmp/GetModuleHandleExW.dll"
  expect 1 "negative: a DLL that does not pin its module fails" "$tmp/GetModuleHandleW.dll"
  plat=macos
fi
if [ "$plat" = linux ]; then $CC -shared -fPIC $vis $stay -O2 -g "$tmp/ok.c" -o "$tmp/debug.$ext" && expect 1 "negative: debug sections fail" "$tmp/debug.$ext"; fi
mkdir -p "$tmp/arch"; for a in libcrypto libssl libksl; do $CC -c -O1 -fsanitize=address "$tmp/ok.c" -o "$tmp/$a.o" && ar rcs "$tmp/arch/$a.a" "$tmp/$a.o" 2>/dev/null || { echo "FAIL: building the sanitized archives"; exit 2; }; done
bash "$here/native-release.sh" "$tmp/arch" archives > "$tmp/out.txt" 2>&1 && { echo "FAIL: negative: sanitized archives pass"; rc=1; } || echo "ok: negative: sanitized archives fail"
exit $rc
