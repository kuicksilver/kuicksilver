#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Seals what a fuzz target found, so that it can leave a public CI run: the inputs that failed and the slice logs of one
# target, packed and encrypted for the maintainers (CMS, AES-256-GCM, to the certificate tools/fuzz/findings-cert.pem; the
# private key is on no server and in no secret of the repository). SECURITY.md says why, CONTRIBUTING.md how a finding goes on.
# Usage: tools/fuzz/seal.sh <target> <out>              seals build/fuzz-campaign (KSL_FUZZ_STATE); exits 3 when nothing was found
#        tools/fuzz/seal.sh --open <key> <in> <dir>     a maintainer opens it into the new directory <dir>
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
if [ "${1:-}" = --open ]; then
  [ $# -eq 4 ] || { echo "usage: seal.sh --open <key> <in> <dir>" >&2; exit 2; }
  mkdir "$4"   # a new directory only: what is inside is an untrusted input
  openssl cms -decrypt -binary -inform DER -in "$3" -recip "$here/findings-cert.pem" -inkey "$2" | tar -xz -f - -C "$4"
  exit
fi
[ $# -eq 2 ] || { echo "usage: seal.sh <target> <out>" >&2; exit 2; }
target=$1; out=$2
state="${KSL_FUZZ_STATE:-$here/../../build/fuzz-campaign}"
[ -d "$state/crashes/$target" ] || exit 3
found=$(find "$state/crashes/$target" -type f \( -name 'crash-*' -o -name 'timeout-*' -o -name 'oom-*' -o -name 'leak-*' \))
[ -n "$found" ] || exit 3
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
mkdir "$work/in"
while IFS= read -r f; do cp "$f" "$work/in/"; done <<< "$found"
for log in "$state/logs/$target"-*.log; do [ ! -f "$log" ] || tail -c 1000000 "$log" > "$work/in/${log##*/}"; done
tar -cz -f "$work/plain.tgz" -C "$work/in" .
openssl cms -encrypt -binary -aes-256-gcm -outform DER -in "$work/plain.tgz" -out "$work/sealed" "$here/findings-cert.pem"
mv "$work/sealed" "$out"
