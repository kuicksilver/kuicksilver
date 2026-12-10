#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/sans-io.sh on a scratch tree. Fail: a `suspend` function, a coroutines import, a
# socket import, a clock (TimeSource) and Random.Default, each in a core package and each in a root-package core file
# (ConnectionCore.kt, a congestion controller); a listed root-package file that is missing. Pass: the clean tree; the
# same constructs in a file of the root package that is not listed (the coroutine-level API) and in the runtime package;
# an explicit package list that leaves the root files out; the word in a longer identifier (`isSuspended`).
# Usage: sans-io-test.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
rc=0
root="$tmp/kuicksilver-quic/src/commonMain/kotlin/io/kuicksilver/quic"
listed=(ConnectionCore.kt EndpointCore.kt EndpointCore.admission.kt Bbr.kt Cubic.kt NewReno.kt CongestionController.kt
  ConnectionEvent.kt TransportError.kt TimeMark.kt)

fresh() {
  rm -rf "$tmp/kuicksilver-quic"; mkdir -p "$root/core" "$root/wire" "$root/runtime"
  for f in "${listed[@]}"; do printf 'package io.kuicksilver.quic\n\nclass X { val isSuspended = false }\n' > "$root/$f"; done
  printf 'package io.kuicksilver.quic.core\n\nfun pure(a: Int): Int = a + 1\n' > "$root/core/Pure.kt"
  # the coroutine level may do all of it: an unlisted root file and the runtime package
  printf 'package io.kuicksilver.quic\n\nimport kotlinx.coroutines.delay\n\nsuspend fun api() = delay(1)\n' > "$root/QuicConnection.kt"
  printf 'package io.kuicksilver.quic.runtime\n\nimport kotlin.time.TimeSource\n\nsuspend fun loop() {}\n' > "$root/runtime/Loop.kt"
}

run() { (cd "$tmp" && bash "$here/sans-io.sh" "$@" 2>&1); }

expect_pass() { # <name> [args...]
  local name="$1"; shift
  if out=$(run "$@"); then :; else echo "FAIL $name: expected a pass"; echo "$out" | sed 's/^/    /'; rc=1; fi
}

expect_fail() { # <name> <text the output must name> [args...]
  local name="$1" want="$2"; shift 2
  if out=$(run "$@"); then echo "FAIL $name: expected a finding"; rc=1
  elif ! echo "$out" | grep -qF "$want"; then echo "FAIL $name: the output does not name $want"; echo "$out" | sed 's/^/    /'; rc=1; fi
}

fresh; expect_pass clean

bad() { # <name> <file relative to the root package> <line of Kotlin>
  fresh; printf '%s\n' "$3" >> "$root/$2"; expect_fail "$1" "$2"
}
bad pkg-suspend core/Pure.kt 'suspend fun wait() {}'
bad pkg-coroutines wire/Codec.kt 'import kotlinx.coroutines.delay'
bad pkg-clock core/Pure.kt 'val t = kotlin.time.TimeSource.Monotonic.markNow()'
bad root-suspend ConnectionCore.kt 'suspend fun poll() {}'
bad root-coroutines EndpointCore.kt 'import kotlinx.coroutines.channels.Channel'
bad root-admission-socket EndpointCore.admission.kt 'import io.ktor.network.sockets.aSocket'
bad root-clock Bbr.kt 'val t = kotlin.time.TimeSource.Monotonic.markNow()'
bad root-random Cubic.kt 'val r = kotlin.random.Random.Default.nextInt()'
bad root-newreno NewReno.kt 'import io.ktor.utils.io.ByteReadChannel'
bad root-timemark TimeMark.kt 'val now = Clock.System.now()'

fresh; rm "$root/NewReno.kt"; expect_fail root-missing "listed file not found"
# an explicit list checks what it names, no more: the http2 and http3 calls are untouched by the quic default
fresh; printf 'suspend fun poll() {}\n' >> "$root/ConnectionCore.kt"; expect_pass explicit-packages kuicksilver-quic quic wire core
fresh; printf 'suspend fun poll() {}\n' >> "$root/ConnectionCore.kt"
expect_fail explicit-file ConnectionCore.kt kuicksilver-quic quic wire ConnectionCore.kt

# the tree itself passes, with the root-package files in the check
if out=$(cd "$here/../.." && bash tools/check/sans-io.sh); then
  :
else
  echo "FAIL tree: the repository does not pass"; echo "$out" | sed 's/^/    /'; rc=1
fi
[ $rc -eq 0 ] && echo "sans-io-test OK"
exit $rc
