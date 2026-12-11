#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/translations.py on a fixture tree: a page with the current quickstart hash passes; a
# changed quickstart, a page without the hash line and a page with a malformed hash each fail; no pages at all pass.
# Usage: tools/check/translations-test.sh   (exit 1 when a control behaves wrongly)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
fails=0
check() { python3 -I "$here/translations.py" "$tmp" >/dev/null 2>&1; }
expect() { # <0|1> <name>
  if check; then got=0; else got=1; fi
  if [ "$got" = "$1" ]; then echo "ok   $2"; else echo "FAIL $2 (exit $got, wanted $1)"; fails=$((fails + 1)); fi
}
mkdir -p "$tmp/docs/guide" "$tmp/docs/site"
printf '# Quickstart\n\nfirst\n' > "$tmp/docs/guide/quickstart.md"
expect 0 "no translated pages"
h="$(python3 -I "$here/translations.py" --print "$tmp")"
printf '<!-- license\n en-quickstart: %s -->\n<p>x</p>\n' "$h" > "$tmp/docs/site/landing-ru.html"
expect 0 "a page with the current hash"
printf '# Quickstart\n\nsecond\n' > "$tmp/docs/guide/quickstart.md"
expect 1 "the quickstart changed after the page"
printf '# Quickstart\n\nfirst\n' > "$tmp/docs/guide/quickstart.md"
printf '<!-- license -->\n<p>x</p>\n' > "$tmp/docs/site/landing-zh-CN.html"
expect 1 "a page without the hash line"
printf '<!-- license\n en-quickstart: %s -->\n<p>x</p>\n' "${h:0:20}" > "$tmp/docs/site/landing-zh-CN.html"
expect 1 "a page with a malformed hash"
[ "$fails" = 0 ] || exit 1
