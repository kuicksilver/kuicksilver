#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Test of tools/fuzz/seal.sh: with a certificate of its own, a sealed finding opens again with the key, does not with
# another one, and shows nothing of the input; a target without a finding seals nothing.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
fail() { echo "fuzz-seal-test: $*" >&2; exit 1; }
mkdir -p "$t/fuzz" "$t/state/crashes/a.b" "$t/state/crashes/empty" "$t/state/logs"
cp "$root/tools/fuzz/seal.sh" "$t/fuzz/"
for n in own other; do
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$n" -keyout "$t/$n.key" -out "$t/$n.pem" 2>/dev/null
done
cp "$t/own.pem" "$t/fuzz/findings-cert.pem"
printf 'the secret input' > "$t/state/crashes/a.b/crash-1"
printf 'the secret log' > "$t/state/logs/a.b-1.log"
printf 'not of this target' > "$t/state/logs/c.d-1.log"
export KSL_FUZZ_STATE="$t/state"
bash "$t/fuzz/seal.sh" a.b "$t/sealed"
! grep -aq secret "$t/sealed" || fail "the sealed file shows the input"
bash "$t/fuzz/seal.sh" --open "$t/own.key" "$t/sealed" "$t/opened"
cmp "$t/opened/crash-1" "$t/state/crashes/a.b/crash-1" || fail "the input came back changed"
[ "$(ls "$t/opened" | tr '\n' ' ')" = "a.b-1.log crash-1 " ] || fail "sealed: $(ls "$t/opened")"
! bash "$t/fuzz/seal.sh" --open "$t/other.key" "$t/sealed" "$t/wrong" 2>/dev/null || fail "another key opened it"
for target in empty none; do
  rc=0; bash "$t/fuzz/seal.sh" "$target" "$t/nothing" || rc=$?
  [ "$rc" = 3 ] && [ ! -e "$t/nothing" ] || fail "$target: exit $rc"
done
openssl x509 -in "$root/tools/fuzz/findings-cert.pem" -noout -checkend 0 > /dev/null || fail "the committed certificate is not valid"
echo "fuzz-seal-test: passed"
