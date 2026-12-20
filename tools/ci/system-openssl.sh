#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# System-OpenSSL mode (Linux only) at the C level inside Docker: ksl built with -DKSL_SYSTEM_OPENSSL against the distribution's
# libssl. Ubuntu 24.04 (OpenSSL 3.0) must be refused with KSL_INIT_VERSION; a 3.5+ distribution must initialise, and
# SSLKEYLOGFILE in the environment must be refused with KSL_INIT_KEYLOG_ENV. Usage: tools/ci/system-openssl.sh
# The accepted range is KSL_SYSTEM_OPENSSL_MAX_MAJOR (kuicksilver-native/src/c/ksl_internal.h): 3 by default, so a libssl.so.4
# is refused. KSL_SYSTEM_OPENSSL_MAX_MAJOR=4 in the environment opens the range for a trial (a distribution with OpenSSL 4 and
# the soname libssl.so.4: the runtime package is then libssl4); 4.x is prepared but not supported in 0.3.0 (docs/stability.md).
set -euo pipefail
# the distribution images by digest (review I8; resolved from Docker Hub 2026-10-08)
U2604=ubuntu:26.04@sha256:f144425ff09be612d6d9ad965196e9cdc23dae1f42110a8a11a3e9a8198759f7
maxmajor="${KSL_SYSTEM_OPENSSL_MAX_MAJOR:-3}"   # -> -DKSL_SYSTEM_OPENSSL_MAX_MAJOR; the runtime package and soname follow it (libssl$maxmajor, libssl.so.$maxmajor)
[[ $maxmajor =~ ^[0-9]+$ ]] || { echo "KSL_SYSTEM_OPENSSL_MAX_MAJOR must be a number, got '$maxmajor'" >&2; exit 2; }
root="$(cd "$(dirname "$0")/../.." && pwd)"
. "$root/tools/ci/matrix.sh"; U2404=$KSL_UBUNTU_IMAGE   # the 24.04 image of every Docker step
probe='#include <stdio.h>
#include <stdlib.h>
#include "ksl.h"
int main(int argc, char **argv) { int rc = ksl_init(); printf("ksl_init=%d version=\"%s\"\n", rc, rc == KSL_OK ? ksl_version() : ""); return argc > 1 ? (rc == atoi(argv[1]) ? 0 : 1) : (rc == KSL_OK ? 0 : 1); }'
# An apt failure in either container prints apt's log and exits 4, apart from the probe's own exit codes (0, 1) and 3: no
# libssl.so.N, also when the image has no libssl<N> package at all (checked with apt-cache policy before installing).
build() { # image: compiles the probe against the image's libssl headers into build/sys-openssl/
  mkdir -p "$root/build/sys-openssl"
  docker run --rm --platform linux/amd64 -v "$root:/w" -w /w "$1" bash -c "{ apt-get -qq update && apt-get -qq install -y gcc libc6-dev libssl-dev; } >/tmp/apt.log 2>&1 || { echo 'apt-get install gcc libc6-dev libssl-dev failed:'; cat /tmp/apt.log; exit 4; }; echo '$probe' > /tmp/probe.c; gcc -std=c11 -DKSL_SYSTEM_OPENSSL -DKSL_SYSTEM_OPENSSL_MAX_MAJOR=$maxmajor -Ikuicksilver-native/src/c /tmp/probe.c kuicksilver-native/src/c/ksl_*.c -lssl -lcrypto -lresolv -ldl -o build/sys-openssl/probe && dpkg -s libssl-dev | grep ^Version"
}
run() { # image expected-code [env]: runs the probe built above against the image's runtime libssl
  docker run --rm --platform linux/amd64 -v "$root:/w" -w /w ${3:+-e "$3"} "$1" bash -c "apt-get -qq update >/tmp/apt.log 2>&1 || { echo 'apt-get update failed:'; cat /tmp/apt.log; exit 4; }; pkg=; for p in libssl${maxmajor}t64 libssl$maxmajor; do apt-cache policy \$p 2>/dev/null | grep -q 'Candidate: [^(]' && { pkg=\$p; break; }; done; [ -n \"\$pkg\" ] || { echo 'no libssl$maxmajor package in the image, so no libssl.so.$maxmajor'; exit 3; }; apt-get -qq install -y \$pkg >>/tmp/apt.log 2>&1 || { echo \"apt-get install \$pkg failed:\"; cat /tmp/apt.log; exit 4; }; if [ $maxmajor != 3 ]; then ls /usr/lib/*/libssl.so.$maxmajor >/dev/null || { echo no libssl.so.$maxmajor in the image; exit 3; }; fi; build/sys-openssl/probe $2"
}
echo "== build against ubuntu:26.04 headers (OpenSSL 3.5)"; build "$U2604"
echo "== ubuntu:26.04 runtime: expect KSL_OK (0)"; run "$U2604" 0
echo "== ubuntu:26.04 with SSLKEYLOGFILE: expect KSL_INIT_KEYLOG_ENV (-4)"; run "$U2604" -4 SSLKEYLOGFILE=/tmp/k
echo "== ubuntu:24.04 runtime (OpenSSL 3.0): the loader refuses the versioned symbols before ksl_init runs"
out=$(run "$U2404" 0 2>&1 || true); echo "$out" | tail -1
echo "$out" | grep -q "OPENSSL_3.5.0' not found" || { echo "FAIL: expected a versioned-symbol refusal on OpenSSL 3.0"; exit 1; }
echo "system-openssl checks passed"
