#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/guide-sync.sh on a fixture tree: a guide block found in its test passes; a guide line
# missing from the test fails; an import block (a marker named `*imports`) that drops an import, adds one or reorders
# them fails, while an ordinary block may be a subset of its test block; a line that names Random fails. A module's Module.md: a block marked by the
# `<!-- guide:<page>:<name> -->` line before its fence and found in a sample function (marker above the function) passes;
# a line of it missing from the sample, a kotlin block without that line, and a marker inside the fence that no test
# carries fail; `<!-- guide-sync: not compiled (...) -->` exempts a block there too.
# Usage: tools/check/guide-sync-test.sh   (exit 1 when a control behaves wrongly)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
fails=0
test_file() {   # the test side: an import list under its marker, and one sample block
  mkdir -p "$tmp/m/src/jvmTest/kotlin"
  cat > "$tmp/m/src/jvmTest/kotlin/GuideImportsTest.kt" <<'K'
package x

// guide:g:imports
import a.First
import a.Second
import a.Third

fun sample() {
    // guide:g:sample
    val one = First()
    val two = Second()
    val three = Third()
}
K
}
guide() {   # guide <the import lines> <the sample lines>
  mkdir -p "$tmp/docs/guide"
  printf '# G\n\n```kotlin\n// guide:g:imports\n%s```\n\n```kotlin\n// guide:g:sample\n%s```\n' "$1" "$2" > "$tmp/docs/guide/g.md"
}
expect() {   # expect <pass|fail> <name> [pattern]
  local out rc=0
  out="$(bash "$here/guide-sync.sh" "$tmp" 2>&1)" || rc=$?
  if [ "$1" = pass ] && [ "$rc" -ne 0 ]; then echo "FAIL $2: expected a pass"; echo "$out"; fails=$((fails + 1))
  elif [ "$1" = fail ] && { [ "$rc" -eq 0 ] || ! grep -q -- "$3" <<<"$out"; }; then echo "FAIL $2: expected '$3'"; echo "$out"; fails=$((fails + 1)); fi
}
all=$'import a.First\nimport a.Second\nimport a.Third\n'
test_file
guide "$all" $'val one = First()\nval three = Third()\n'
expect pass "the same imports; a sample that is a subset"
guide $'import a.First\nimport a.Third\n' $'val one = First()\n'
expect fail "an import dropped from the guide" "only in the test:  import a.Second"
guide "$all"$'import a.Fourth\n' $'val one = First()\n'
expect fail "an import the test does not have" "only in the guide: import a.Fourth"
guide $'import a.Second\nimport a.First\nimport a.Third\n' $'val one = First()\n'
expect fail "the same imports in another order" "same imports, other order"
guide "$all" $'val four = Fourth()\n'
expect fail "a sample line missing from the test" "guide line not found in the test"
# a predictable random source in a sample fails, also where the test shows the same line
sed -i.bak 's/^    val three = Third()$/    val three = Third(Random)/' "$tmp/m/src/jvmTest/kotlin/GuideImportsTest.kt"
rm "$tmp/m/src/jvmTest/kotlin/GuideImportsTest.kt.bak"
guide "$all" $'val three = Third(Random)\n'
expect fail "a sample that passes Random" "a sample names Random; leave the default"
test_file
# Module.md, against a sample function of the module's commonTest
mkdir -p "$tmp/kuicksilver-x/src/commonTest/kotlin/x/samples"
cat > "$tmp/kuicksilver-x/src/commonTest/kotlin/x/samples/XSamples.kt" <<'K'
package x.samples

/** A sample. */
// guide:module-x:first
suspend fun firstCall(peer: Peer): String {
    val conn = peer.connect()
    val reply = conn.ask("ping")
    conn.close()
    return reply
}
K
module() {   # module <the lines of its kotlin block> [the line before the fence]
  printf '# Module kuicksilver-x\n\nA first call:\n\n%s\n```kotlin\n%s```\n' "${2-<!-- guide:module-x:first -->}" "$1" > "$tmp/kuicksilver-x/Module.md"
}
guide "$all" $'val one = First()\n'
module $'val conn = peer.connect()\nval reply = conn.ask("ping")\nconn.close()\n'
expect pass "a Module.md block found in its sample function"
module $'val conn = peer.connect()\nconn.ask("pong")\n'
expect fail "a Module.md line missing from the sample" "DRIFT module-x:first (kuicksilver-x/Module.md:5 vs kuicksilver-x/src/commonTest/kotlin/x/samples/XSamples.kt:4): guide line not found"
module $'val conn = peer.connect()\n' ''
expect fail "a Module.md kotlin block without the marker line" "kuicksilver-x/Module.md:6: a kotlin block without a guide marker"
module $'// guide:module-x:other\nval conn = peer.connect()\n' ''
expect fail "a marker inside the fence that no test carries" "DRIFT module-x:other (kuicksilver-x/Module.md:7): no test carries this marker"
printf '# Module kuicksilver-x\n\n<!-- guide:module-x:first -->\n```kotlin\nval conn = peer.connect()\n```\n\n```kt\nval other = 1\n```\n' > "$tmp/kuicksilver-x/Module.md"
expect fail "a Module.md \`\`\`kt block without the marker line" "kuicksilver-x/Module.md:8: a kotlin block without a guide marker"
module $'val conn = peer.connect()\n' '<!-- guide-sync: not compiled (a fragment) -->'
expect fail "the sample's marker then has no block" "DRIFT module-x:first (kuicksilver-x/src/commonTest/kotlin/x/samples/XSamples.kt:4): test marker without a guide block"
rm "$tmp/kuicksilver-x/src/commonTest/kotlin/x/samples/XSamples.kt"
expect pass "an exempt Module.md block"
[ "$fails" = 0 ] && echo "guide-sync-test: all controls behave" || { echo "guide-sync-test: $fails control(s) failed"; exit 1; }
