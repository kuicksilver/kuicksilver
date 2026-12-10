#!/usr/bin/env bash
# Layer rule for kuicksilver-quic (an approved deviation, ADR-0004): from kuicksilver-native only PacketBuffer and the annotations may be imported,
# and LeakRegistry, the leak sentinel's bookkeeping of the runtime's owners (pure Kotlin, no native call; docs/process.md).
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Also allowed: SpinLock, the library's one lock for short sections of common code (pure Kotlin as well).
set -uo pipefail
module="${1:-kuicksilver-quic}"; rc=0
while IFS= read -r f; do
  if grep -nE '^import io\.kuicksilver\.native\.' "$f" | grep -vE 'io\.kuicksilver\.native\.(PacketBuffer|LeakRegistry|SpinLock|of|toByteArray)$' >/dev/null; then
    echo "forbidden kuicksilver-native import: $f"; grep -nE '^import io\.kuicksilver\.native\.' "$f" | grep -vE '(PacketBuffer|LeakRegistry|SpinLock|of|toByteArray)$' | head -3; rc=1
  fi
done < <(find "$module/src" -path '*/build' -prune -o -path '*Main/*' -name '*.kt' -print)   # main source sets only: tests may load the library
[ $rc -eq 0 ] && echo "quic imports OK"
exit $rc
