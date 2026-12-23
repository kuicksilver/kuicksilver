#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# A JVM or Android library is never unmapped, also when the class loader that loaded it is collected and the JVM closes it:
# OpenSSL has registered destructors with every thread that used it, and they run when such a thread ends. ELF: the NODELETE
# flag (-Wl,-z,nodelete, tools/build-jni.sh and tools/build-android-so.sh). macOS has no such link flag; dyld keeps an image with
# thread-local variables, so the library must have some. Windows: JNI_OnLoad pins the module (ksl_jni.c), the only call of
# GetModuleHandleExW in the library, so the DLL must import it (OpenSSL is built with no-pinshared and calls GetModuleHandleW);
# that the pin holds is for KslClassLoadersTest on a Windows host.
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
  windows)
    OD="$(ksl_llvm_tool llvm-objdump)" || OD=$(command -v x86_64-w64-mingw32-objdump)
    [ -x "$OD" ] || { echo "FAIL: no objdump that reads a DLL (set LLVM_OBJDUMP or ANDROID_NDK_ROOT)"; exit 2; }
    flags=$("$OD" -p "$lib" 2>/dev/null | grep -E '[[:space:]]GetModuleHandleExW[[:space:]]*$' | sed 's/GetModuleHandleExW/NODELETE/') ;;
  *) echo "unknown platform $plat" >&2; exit 2 ;;
esac
holds="stays mapped"; [ "$plat" = windows ] && holds="calls for its module to be pinned (that it stays mapped: KslClassLoadersTest on Windows)"
case "$flags" in *NODELETE*) echo "OK: $(basename "$lib") $holds" ;; *) echo "FAIL: $lib can be unmapped (no NODELETE flag; macOS: no thread-local variables; Windows: no import of GetModuleHandleExW)"; exit 1 ;; esac
