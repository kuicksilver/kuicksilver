#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/plan-rows.py on a scratch tree: a table whose every row has a plan row passes, a plan
# row named after a failure kind passes; a table row without a plan row, a plan row of no table row or kind, an id the
# table has twice, and a spec without the table each fail. Then this repository passes. Usage: plan-rows-test.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
r="$tmp/repo"; rc=0
plan="$r/kuicksilver-ktor-client/src/commonTest/kotlin/io/kuicksilver/ktor/client/ConnectionPlanTest.kt"
mkdir -p "$r/docs/spec" "$(dirname "$plan")"
spec() { # <table rows...>
  { printf '# Endpoint selection\n\n## Failure kinds\n\n| Kind | x |\n|---|---|\n| LC, lost after sending | x |\n\n## The table\n\n'
    printf '| Row | x |\n|---|---|\n'; for id in "$@"; do printf '| %s | x |\n' "$id"; done; } > "$r/docs/spec/endpoint-selection.md"
}
rows() { # <plan row ids...>
  { printf 'class ConnectionPlanTest {\n  val plan = listOf(\n'; for id in "$@"; do printf '    Row(\n      "%s a case",\n    ),\n' "$id"; done
    printf '  )\n}\n'; } > "$plan"
}
expect() { # <0|1> <what> <pattern>
  python3 -I "$here/plan-rows.py" "$r" > "$tmp/out.txt" 2>&1; local got=$?
  if [ "$got" = "$1" ] && grep -qF -- "$3" "$tmp/out.txt"; then echo "ok: $2"
  else echo "FAIL: $2 (exit $got, want $1 and '$3')"; sed 's/^/  | /' "$tmp/out.txt"; rc=1; fi
}
spec A1 A2; rows A1 A2 A2 LC
expect 0 "every table row has a plan row, a kind's plan row too" "2 table row(s), 4 plan row(s), 0 finding(s)"
spec A1 A2 B1; rows A1 A2
expect 1 "negative: a table row without a plan row" "| B1 | no row of ConnectionPlanTest names it"
spec A1; rows A1 Z9
expect 1 "negative: a plan row of no table row" "| Z9 | a plan row names no row of the table"
spec A1 A1; rows A1
expect 1 "negative: an id the table has twice" "| A1 | the table has this id 2 times"
printf '# Endpoint selection\n' > "$r/docs/spec/endpoint-selection.md"; rows A1
expect 1 "negative: no table" "no table rows under '## The table'"
if python3 -I "$here/plan-rows.py" "$here/../.." > "$tmp/out.txt" 2>&1; then echo "ok: this repository passes"
else echo "FAIL: this repository"; sed 's/^/  | /' "$tmp/out.txt"; rc=1; fi
[ "$rc" = 0 ] && echo "plan-rows-test: all passed"
exit "$rc"
