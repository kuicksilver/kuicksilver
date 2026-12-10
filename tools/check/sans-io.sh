#!/usr/bin/env bash
# Sans-IO rule (ADR-0004): the core packages know nothing about sockets, clocks or coroutines.
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Usage: sans-io.sh [module [base pkg|File.kt...]]
#   a name ending in .kt is a file of the base package itself: the core's files that live beside the coroutine-level ones
#   (ConnectionCore.kt, EndpointCore.kt, the congestion controllers); one that is listed and missing is a finding, so a
#   rename cannot take a file out of the check unnoticed
#   default: kuicksilver-quic quic wire crypto recovery flow stream core endpoint and the root-package core files below
set -uo pipefail
module="${1:-kuicksilver-quic}"; rc=0
base="${2:-quic}"
if [ $# -ge 3 ]; then
  shift 2; pkgs=("$@")
else
  pkgs=(wire crypto recovery flow stream core endpoint)
  # the sans-IO core's files in the root package of kuicksilver-quic (ADR-0004: both levels are public, so they share it)
  if [ "$module" = kuicksilver-quic ] && [ "$base" = quic ]; then
    pkgs+=(ConnectionCore.kt EndpointCore.kt EndpointCore.admission.kt Bbr.kt Cubic.kt NewReno.kt CongestionController.kt
      ConnectionEvent.kt TransportError.kt TimeMark.kt)
  fi
fi
core="$module/src/commonMain/kotlin/io/kuicksilver/$base"
# io.ktor.network.sockets.InetSocketAddress is a plain value type (by design: addresses are ktor's); sockets themselves stay out
pat='(^|[^a-zA-Z])suspend |import kotlinx\.coroutines|import io\.ktor\.network\.(selector|sockets\.(aSocket|Socket|Datagram|Connected|Bound|Server|TcpSocket|UDPSocket))|import io\.ktor\.utils\.io\.(ByteReadChannel|ByteWriteChannel|ByteChannel)|TimeSource|Random\.Default|Clock\.System'
scan() {
  if grep -nE "$pat" "$1" >/dev/null; then
    echo "sans-IO rule violated: $1"; grep -nE "$pat" "$1" | head -3; rc=1
  fi
}
for pkg in "${pkgs[@]}"; do
  case "$pkg" in
    *.kt)
      if [ -f "$core/$pkg" ]; then scan "$core/$pkg"; else echo "sans-IO rule: listed file not found: $core/$pkg"; rc=1; fi
      continue ;;
  esac
  dir="$core/$pkg"; [ -d "$dir" ] || continue
  while IFS= read -r f; do scan "$f"; done < <(find "$dir" -name '*.kt')
done
[ $rc -eq 0 ] && echo "sans-IO OK"
exit $rc
