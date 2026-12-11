#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of the --anchors mode of tools/fuzz/planted-check.sh and h3-planted-check.sh: in a scratch tree with
# the two scripts and the files they plant in, the anchors of the checkout match; an anchor that drifted (one line of a
# planted file edited) or that became ambiguous (the line twice) fails the script and names the plant. Usage:
# planted-check-test.sh
set -uo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
pass=0; fail=0
files() { # <script>: the planted files the script names
  grep -oE '"kuicksilver-[a-z0-9-]+/src/[^"]+\.kt"|rt \+ "[^"]+\.kt"' "$root/tools/fuzz/$1" \
    | sed -E 's/^rt \+ "/kuicksilver-http3\/src\/commonMain\/kotlin\/io\/kuicksilver\/http3\//; s/"//g' | sort -u
}
tree() { # <dir> <script>: the script and its planted files as in the checkout
  rm -rf "$1"; mkdir -p "$1/tools/fuzz"; cp "$root/tools/fuzz/$2" "$1/tools/fuzz/"
  local f; for f in $(files "$2"); do mkdir -p "$1/$(dirname "$f")"; cp "$root/$f" "$1/$f" || return 1; done
}
t() { # <label> <expected rc: 0|nonzero> <pattern of the output or ""> <dir> <script>
  local out rc got
  out=$(bash "$4/tools/fuzz/$5" --anchors 2>&1); rc=$?
  got=$([ $rc = 0 ] && echo 0 || echo nonzero)
  if [ "$got" = "$2" ] && { [ -z "$3" ] || grep -qE -- "$3" <<< "$out"; }; then pass=$((pass+1)); echo "ok   $1"
  else fail=$((fail+1)); echo "FAIL $1: rc=$rc"; sed 's/^/     | /' <<< "$out" | tail -5; fi
}
for s in planted-check.sh h3-planted-check.sh; do
  n=$(files "$s" | wc -l | tr -d ' ')
  [ "$n" -ge 4 ] || { echo "FAIL $s: only $n planted files found; the file pattern of this test drifted"; exit 1; }
  tree "$tmp/ok" "$s" || { echo "FAIL $s: a planted file is gone from the checkout"; exit 1; }
  t "$s: the checkout's anchors match" 0 "" "$tmp/ok" "$s"
done
# a drifted anchor: one line the plant replaces is edited (h1 client-length; h3 reset-leak)
f=kuicksilver-ktor-client/src/commonMain/kotlin/io/kuicksilver/ktor/client/h1/H1Exchange.kt
tree "$tmp/drift" planted-check.sh; sed -i.bak 's/val copied = input.copyToKeepingCause(out, contentLength)/val copied = input.copyTo(out, contentLength)/' "$tmp/drift/$f"
t "negative_h1AnchorDrifted" nonzero "the anchor in $f is gone" "$tmp/drift" planted-check.sh
f=kuicksilver-http3/src/commonMain/kotlin/io/kuicksilver/http3/runtime/ServerRequestStream.kt
tree "$tmp/drift3" h3-planted-check.sh; sed -i.bak 's/        session.afterEnd.launch { done() }$/        session.scope.launch { done() }/' "$tmp/drift3/$f"
t "negative_h3AnchorDrifted" nonzero "the anchor of reset-leak in .*ServerRequestStream.kt is gone" "$tmp/drift3" h3-planted-check.sh
# an ambiguous anchor: the line twice
f=kuicksilver-http3/src/commonMain/kotlin/io/kuicksilver/http3/qpack/QpackDecoder.kt
tree "$tmp/twice" h3-planted-check.sh; grep -m1 '                table.setCapacity(c)$' "$tmp/twice/$f" >> "$tmp/twice/$f"
t "negative_h3AnchorTwice" nonzero "the anchor of qpack-capacity in .* is gone or not unique" "$tmp/twice" h3-planted-check.sh
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
