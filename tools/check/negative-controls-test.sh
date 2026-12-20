#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/negative-controls.py on a scratch repository: negative_* tests the threat model names
# (bare, as Class.name, or through a listed prefix `negative_x_*`) and the ones the lock lists pass; a new negative_*
# test in neither fails and is named, also a C SECTION("negative_...") and an @Ignore'd test; --update puts it in the
# lock; a lock line whose test is gone, or that the threat model names now, is stale; a negative_ name in a string, a
# comment or a helper that is no test does not count. C labels count in any string literal that starts with the name
# (CHECK, EXPECT_FAIL, a table row), not in a comment nor further into a string. The other way: a threat-model name that
# is no test, or a prefix that covers none, fails unless marked `(no test yet: ...)`; a marked name that is a test
# fails; a name inside another name's parenthesis counts. A class qualifier must name the class that declares the test.
# The sections file places names by section; --update writes the appendix and the count lines from it, and either out
# of date fails, as do a sections line out of order, twice, in no section, for a name the text names, or for no test.
# Usage: negative-controls-test.sh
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
base='Controls: `negative_listed`, `ATest.negative_qualified`, `negative_family_*`, `negative_c_listed`, `negative_regression`'
model "$base."
expect 0 "back to the recorded threat model" "0 finding(s)"
cfile() { { printf 'void t(void) {\n    SECTION("negative_c_listed");\n'; printf '%s\n' "$@"; printf '}\n'; } > "$r/$c"; git -C "$r" add -A; }
cfile '    CHECK(x == 1, "negative_c_check: the refusal");'
expect 1 "negative: a C CHECK label in neither list is named" "unlisted | negative_c_check"
cfile '    EXPECT_FAIL(f(), "negative_c_expect");'
expect 1 "negative: a C EXPECT_FAIL label is named" "unlisted | negative_c_expect"
cfile '    static const struct row rows[] = {{1, "negative_c_row"}, {2, "plain"}};'
expect 1 "negative: a C table-row label is named" "unlisted | negative_c_row"
cfile '    /* CHECK(x, "negative_c_block"); */' '    // CHECK(x, "negative_c_line");' '    CHECK(x, "see negative_c_inside");' "    char q = '\"'; /* \"negative_c_after_char\" */"
expect 0 "a C label in a comment, or not at the start of its string, does not count" "0 finding(s)"
cfile
model "$base, \`negative_nowhere\`."
expect 1 "negative: a threat-model name that is no test fails" "no test | negative_nowhere"
model "$base, \`negative_empty_*\`."
expect 1 "negative: a threat-model prefix that covers no test fails" "no test | negative_empty_*"
model "$base, \`negative_nowhere\` (no test yet: the fixture cannot build such a peer)."
expect 0 "a name marked (no test yet: ...) passes" "0 finding(s)"
model 'Controls: `negative_listed` (no test of this name: a script), `ATest.negative_qualified`, `negative_family_*`, `negative_c_listed`, `negative_regression`.'
expect 1 "negative: a marked name that is a test fails" "marked | negative_listed"
tests negative_listed negative_qualified negative_family_one negative_family_two negative_regression negative_inner
model "$base (also \`negative_inner\`)."
expect 0 "a name inside another name's parenthesis counts" "0 finding(s)"
# class qualifiers: the class must declare the test (a second class in the same file is a class of its own)
printf 'package x\n\nimport kotlin.test.Test\n\nclass BTest {\n    @Test fun negative_inB() {}\n    @Test fun helper() {}\n}\n' > "$r/kuicksilver-x/src/commonTest/kotlin/x/ATestB.kt"
tests negative_listed negative_qualified negative_family_one negative_family_two negative_regression
model "$base, \`BTest.negative_inB\`."
expect 0 "a qualifier naming the class that declares the test passes, whatever its file" "0 finding(s)"
model "$base, \`ATest.negative_inB\`."
expect 1 "negative: a qualifier naming another class fails" "class | docs/spec/threat-model.md:3: ATest declares no test negative_inB; BTest does"
model "$base, \`BTest.helper\`, \`.negative_listed\`."
expect 1 "negative: a .negative_ name after Class.member takes that class" "class | docs/spec/threat-model.md:3: BTest declares no test negative_listed"
model "$base, \`SocketChannel.write\`, \`.negative_inB\`."
expect 0 "a member of a class that has no tests sets no qualifier" "0 finding(s)"
model "$base; \`negative_inB\` — \`x.ATest\`/\`BTest\`."
expect 1 "negative: each class of a 'name — Class' line must declare it" "class | docs/spec/threat-model.md:3: ATest declares no test negative_inB"
# the sections file and the appendix written from it
sec="tools/check/negative-controls.sections"; app="docs/spec/threat-model-controls.md"
smodel() { printf '# Threat model\n\n### 3.1 First\n\n%s\n\n#### 3.1.1 Sub\n\nText.\n\n### 3.2 Second\n\nText.\n' "$1" > "$r/$tm"; git -C "$r" add -A; }
sfile() { printf '%s\n' "$@" > "$r/$sec"; git -C "$r" add -A; }
base='Controls: `negative_listed`, `ATest.negative_qualified`, `negative_family_*`, `negative_c_listed`'
smodel "$base."
sfile '3.1 negative_inB' '3.2 negative_regression'
expect 1 "negative: a placed name needs the appendix" "stale | docs/spec/threat-model-controls.md: not what --update writes"
expect 1 "negative: and the section's count line" "stale | docs/spec/threat-model.md: a section's line"
update
expect 0 "--update writes the appendix and the count lines" "2 in tools/check/negative-controls.sections, 0 in tools/check/negative-controls.lock, 0 finding(s)"
if grep -q '^- \*\*Negative controls by name:\*\* 1 further control: see \[controls §3.1\](threat-model-controls.md#s3-1)\.$' "$r/$tm" \
   && [ "$(grep -n 'Negative controls by name' "$r/$tm" | head -1 | cut -d: -f1)" -lt "$(grep -n '^#### 3.1.1' "$r/$tm" | cut -d: -f1)" ] \
   && grep -q '^- `BTest`: `negative_inB`$' "$r/$app" && grep -q '<a id="s3-2"></a>3.2 Second' "$r/$app"; then
  echo "ok: the count line ends the section's own text, the appendix groups by section and class"
else echo "FAIL: count line or appendix"; sed 's/^/  | /' "$r/$tm" "$r/$app"; rc=1; fi
printf 'x\n' >> "$r/$app"; git -C "$r" add -A
expect 1 "negative: an appendix edited by hand is stale" "stale | docs/spec/threat-model-controls.md"
update
sfile '3.2 negative_inB' '3.2 negative_regression'
expect 1 "negative: a reclassification without --update is stale" "stale | docs/spec/threat-model-controls.md"
update
expect 0 "a reclassification is one line and --update" "0 finding(s)"
if grep -q '3.1' <(grep 'Negative controls by name' "$r/$tm"); then echo "FAIL: an emptied section keeps its count line"; rc=1
else echo "ok: an emptied section loses its count line"; fi
sfile '3.2 negative_regression' '3.2 negative_inB'
expect 1 "negative: sections lines out of order fail" "sections | tools/check/negative-controls.sections:2: negative_inB is out of order"
sfile '3.2 negative_inB' '3.1 negative_inB' '3.2 negative_regression'
expect 1 "negative: a second line for a name fails" "negative_inB has a line already"
sfile '3.9 negative_inB' '3.2 negative_regression'
expect 1 "negative: a section the threat model has no heading for fails" "sections | negative_inB: docs/spec/threat-model.md has no section 3.9"
sfile '3.2 negative_inB' '3.2 negative_listed' '3.2 negative_regression'
expect 1 "negative: a name the text names already fails" "sections | negative_listed: docs/spec/threat-model.md names it in its text already"
sfile '3.2 negative_gone' '3.2 negative_inB' '3.2 negative_regression'
expect 1 "negative: a placed name that is no test fails" "no test | negative_gone: tools/check/negative-controls.sections places it in 3.2"
sfile '3.2 negative_inB' '3.2 negative_regression' 'negative_bare'
expect 1 "negative: a malformed line fails" "not \`<section> negative_<name>\`"
exit $rc
