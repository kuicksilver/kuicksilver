#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# A JVM or Android library is never unmapped, also when the class loader that loaded it is collected and the JVM closes it:
# OpenSSL has registered destructors with every thread that used it, and they run when such a thread ends. ELF: the NODELETE
# flag (-Wl,-z,nodelete, tools/build-jni.sh and tools/build-android-so.sh). macOS has no such link flag; dyld keeps an image with
# thread-local variables, so the library must have some. Windows: JNI_OnLoad pins the module (ksl_jni.c), nothing to see here.
# Usage: stays-mapped.sh <lib> <linux|android|macos|windows>
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/llvm-tool.sh"
lib="${1:?lib}"; plat="${2:?platform}"
[ -f "$lib" ] || { echo "FAIL: $lib missing"; exit 2; }
case "$plat" in
  linux|android)
    RE="$(ksl_llvm_tool llvm-readelf)" || RE=$(command -v readelf)
    [ -x "$RE" ] || { echo "FAIL: no readelf (set LLVM_READELF or ANDROID_NDK_ROOT)"; exit 2; }
    flags=$("$RE" -d "$lib" 2>/dev/null | grep -E 'FLAGS_1') ;;
  macos) flags=$(otool -l "$lib" 2>/dev/null | grep -E 'sectname __thread_vars' | sed 's/__thread_vars/NODELETE/') ;;
  windows) exit 0 ;;
  *) echo "unknown platform $plat" >&2; exit 2 ;;
esac
case "$flags" in *NODELETE*) echo "OK: $(basename "$lib") stays mapped" ;; *) echo "FAIL: $lib can be unmapped (no NODELETE flag; macOS: no thread-local variables)"; exit 1 ;; esac
