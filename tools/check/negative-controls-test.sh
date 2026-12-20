#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/negative-controls.py on a scratch repository: negative_* tests the threat model names
# (bare, as Class.name, or through a listed prefix `negative_x_*`) and the ones the lock lists pass; a new negative_*
# test in neither fails and is named, also a C SECTION("negative_...") and an @Ignore'd test; --update puts it in the
# lock; a lock line whose test is gone, or that the threat model names now, is stale; a negative_ name in a string, a
# comment or a helper that is no test does not count. Usage: negative-controls-test.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
r="$tmp/repo"; rc=0
a="kuicksilver-x/src/commonTest/kotlin/x/ATest.kt"; c="kuicksilver-native/src/c/test/test_x.c"; tm="docs/spec/threat-model.md"
mkdir -p "$r/tools/check" "$r/docs/spec" "$(dirname "$r/$c")"
git -C "$r" init -q -b main
tests() { # <names...>: ATest with one @Test per name (a name may carry its annotations: "@Ignore @Test fun two")
  mkdir -p "$(dirname "$r/$a")"
  { printf 'package x\n\nimport kotlin.test.Test\n\nclass ATest {\n    val s = "@Test fun negative_inAString() {}"\n'
    printf '    // @Test fun negative_inAComment() {}\n    private fun negative_helper() {}\n'
    for n in "$@"; do case "$n" in @*) printf '    %s() {}\n' "$n" ;; *) printf '    @Test fun %s() {}\n' "$n" ;; esac; done
    printf '}\n'; } > "$r/$a"
  git -C "$r" add -A
}
model() { printf '# Threat model\n\n%s\n' "$1" > "$r/$tm"; git -C "$r" add -A; }
expect() { # <0|1> <what> <pattern>
  python3 -I "$here/negative-controls.py" "$r" > "$tmp/out.txt" 2>&1; local got=$?
  if [ "$got" = "$1" ] && grep -qF -- "$3" "$tmp/out.txt"; then echo "ok: $2"
  else echo "FAIL: $2 (exit $got, want $1 and '$3')"; sed 's/^/  | /' "$tmp/out.txt"; rc=1; fi
}
update() { python3 -I "$here/negative-controls.py" --update "$r" >/dev/null 2>&1; git -C "$r" add -A; }
printf 'void t(void) {\n    SECTION("negative_c_listed");\n}\n' > "$r/$c"
model 'Controls: `negative_listed`, `ATest.negative_qualified`, `negative_family_*`, `negative_c_listed`.'
tests negative_listed negative_qualified negative_family_one negative_family_two plainTest
expect 0 "every negative_* test the threat model names passes, without a lock" "5 negative_* tests, 5 in"
tests negative_listed negative_qualified negative_family_one negative_family_two negative_regression
expect 1 "negative: a new negative_* test in neither list is named" "unlisted | negative_regression"
update
expect 0 "--update puts it in the lock" "1 in tools/check/negative-controls.lock, 0 finding(s)"
tests negative_listed negative_qualified negative_family_one negative_family_two negative_regression "@kotlin.test.Ignore @Test fun negative_off"
expect 1 "negative: an @Ignore'd negative_* test counts too" "unlisted | negative_off"
tests negative_listed negative_qualified negative_family_one negative_family_two negative_regression
printf 'void t(void) {\n    SECTION("negative_c_listed");\n    SECTION("negative_c_new");\n}\n' > "$r/$c"; git -C "$r" add -A
expect 1 "negative: a new C SECTION control in neither list is named" "unlisted | negative_c_new"
printf 'void t(void) {\n    SECTION("negative_c_listed");\n}\n' > "$r/$c"; git -C "$r" add -A
expect 0 "back to the recorded tree" "0 finding(s)"
model 'Controls: `negative_listed`, `ATest.negative_qualified`, `negative_family_*`, `negative_c_listed`, `negative_regression`.'
expect 1 "negative: a lock line the threat model names now is stale" "stale | negative_regression: docs/spec/threat-model.md names it now"
update
expect 0 "--update drops it" "0 in tools/check/negative-controls.lock, 0 finding(s)"
tests negative_listed negative_qualified negative_family_one negative_family_two negative_regression negative_gone
update
tests negative_listed negative_qualified negative_family_one negative_family_two negative_regression
expect 1 "negative: a lock line whose test is gone is stale" "stale | negative_gone: no negative_* test of this name"
update
expect 0 "--update drops that too" "0 finding(s)"
model 'Controls: `negative_qualified`, `negative_family_*`, `negative_c_listed`, `negative_regression`.'
expect 1 "negative: a control dropped from the threat model must be put in the lock" "unlisted | negative_listed"
exit $rc
