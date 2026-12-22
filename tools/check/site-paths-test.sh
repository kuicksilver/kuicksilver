#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/site-paths.sh on a fixture tree: clean sources pass; a temporary or home directory in
# the guide, in llms-full.txt, in docs/process.md or in a main source set's KDoc fails; a published source that is missing,
# or no main source set, is a usage error.
# Usage: site-paths-test.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
rc=0
fixture() { # <dir>: a clean tree with every published source
  mkdir -p "$1/docs/guide" "$1/docs/benchmarks" "$1/docs/spec" "$1/kuicksilver-x/src/commonMain/kotlin"
  printf '/** Keys go to a file the application names. */\nfun keys() = Unit\n' > "$1/kuicksilver-x/src/commonMain/kotlin/K.kt"
  printf '# TLS\n\n```kotlin\nval path = "keys/kuicksilver-keys.txt"\n```\n' > "$1/docs/guide/tls.md"
  printf 'results\n' > "$1/docs/benchmarks/results.md"; printf '| RFC |\n' > "$1/docs/spec/rfc-compliance.md"
  printf '# Process\n' > "$1/docs/process.md"; printf '# llms\n' > "$1/llms.txt"; printf 'all docs\n' > "$1/llms-full.txt"
  mkdir -p "$1/samples"; for f in docs/install.md docs/stability.md README.md samples/README.md CHANGELOG.md llms-small.txt llms-spec.txt; do printf 'text\n' > "$1/$f"; done
}
expect() { # <exit> <what> <root>
  bash "$here/site-paths.sh" "$3" > "$tmp/out.txt" 2>&1; local got=$?
  if [ "$got" = "$1" ]; then echo "ok: $2"; else echo "FAIL: $2 (exit $got, want $1)"; sed 's/^/  | /' "$tmp/out.txt"; rc=1; fi
}
fixture "$tmp/clean"; expect 0 "clean published sources pass" "$tmp/clean"
fixture "$tmp/g"; printf 'val path = "/tmp/kuicksilver-keys.txt"\n' >> "$tmp/g/docs/guide/tls.md"
expect 1 "negative: /tmp/ in a guide sample" "$tmp/g"
fixture "$tmp/l"; printf 'see /Users/someone/kuicksilver/README.md\n' >> "$tmp/l/llms-full.txt"
expect 1 "negative: a home directory in llms-full.txt" "$tmp/l"
fixture "$tmp/p"; printf 'logs in /private/var/folders/xy/T/gate\n' >> "$tmp/p/docs/process.md"
expect 1 "negative: a macOS temporary directory in docs/process.md" "$tmp/p"
fixture "$tmp/c"; printf 'found in /Users/someone/x.log\n' >> "$tmp/c/CHANGELOG.md"
expect 1 "negative: a home directory in the changelog" "$tmp/c"
fixture "$tmp/m"; rm "$tmp/m/llms-full.txt"; expect 2 "negative: a missing published source" "$tmp/m"
fixture "$tmp/k"; printf '/** Example: SSLKEYLOGFILE=/tmp/keys.txt */\nfun k() = Unit\n' > "$tmp/k/kuicksilver-x/src/commonMain/kotlin/L.kt"
expect 1 "negative: /tmp/ in KDoc (the API reference)" "$tmp/k"
fixture "$tmp/n"; rm -r "$tmp/n/kuicksilver-x"; expect 2 "negative: no main source set" "$tmp/n"
[ "$rc" = 0 ] && echo "all passed"
exit "$rc"
