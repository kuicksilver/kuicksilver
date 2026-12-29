#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/wall-bounds.py on a scratch repository. Pass: bounds in a file that reads no real clock
# (virtual time: a test scheduler's markNow), a plain number in an assertion that names no time, a bound in a comment or
# a string, main sources; a bound judged separated with numbers that separate it; a justified one. Fail, each named with
# its function and bound: an unjudged upper bound (a duration literal, `3.5.seconds`, a constant of the file, a plain
# number of milliseconds next to `took`, a range `in a..b`), an unjudged lower bound, both sides of a two-sided window;
# a separated entry
# whose good and bad are less than twice apart, have less than 1 s to the bound, or sit on one side of it; a separated
# upper bound below 2 s; one side of a two-sided window judged separated; a justified entry with a short reason; a stale
# entry, a second site of a judged bound; malformed entries (no numbers, a bad bound, an unknown verdict, twice).
# Timeouts: a `withTimeout` below 2 s on a real clock is an unjudged upper bound (a literal, both arms of a conditional, a
# plain number of milliseconds, a constant of the file), also in a file that reads no clock itself; one of 2 s or more, one
# that only makes a timeout (`awaitCancellation()`), one on virtual time (a function that calls runTest, the block of a
# virtualTest, also under an import alias, a function of TestScope or VirtualTestScope) and `withTimeoutOrNull` pass; a
# timeout in a runTest function or a virtualTest block that names a real dispatcher is a site, and so are one beside the
# virtualTest block and one in a steppedTest or a function of its scope.
# Table rows (`Row("<id>", within = listOf(...), atLeast = ...)`) in a file that reads a real clock: an unjudged upper and
# lower bound fail, one side of a row's two-sided window judged separated fails, a judged row passes, and a row in a file
# that reads no clock passes.
# Usage: wall-bounds-test.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
r="$tmp/repo"; rc=0
t="kuicksilver-x/src/commonTest/kotlin/x"
mkdir -p "$r/tools/check" "$r/$t" "$r/kuicksilver-x/src/commonMain/kotlin/x"
git -C "$r" init -q
cat > "$r/$t/VirtualTest.kt" <<'EOF'
package x

class VirtualTest {
    @kotlin.test.Test fun virtual() = runTest {
        val t = testTimeSource.markNow()
        kotlin.test.assertTrue(t.elapsedNow() < 1.seconds)
    }
}
EOF
cat > "$r/$t/OkTest.kt" <<'EOF'
package x

import kotlin.time.TimeSource

class OkTest {
    @kotlin.test.Test fun counts() {
        val t = TimeSource.Monotonic.markNow()
        kotlin.test.assertTrue(listOf(1).size < 5) // no time named: a count
        // kotlin.test.assertTrue(t.elapsedNow() < 1.seconds) in a comment
        println("assertTrue(took < 1.seconds) in a string")
    }
}
EOF
printf 'package x\nfun f(t: kotlin.time.TimeSource.Monotonic.ValueTimeMark) = check(t.elapsedNow() < 1.seconds)\n' > "$r/kuicksilver-x/src/commonMain/kotlin/x/Main.kt"
git -C "$r" add -A
expect() { # <0|1> <what> <pattern>
  python3 -I "$here/wall-bounds.py" "$r" > "$tmp/out.txt" 2>&1; local got=$?
  if [ "$got" = "$1" ] && grep -qF -- "$3" "$tmp/out.txt"; then echo "ok: $( [ "$1" = 1 ] && echo 'negative: ')$2"
  else echo "FAIL: $2 (exit $got, want $1 and '$3')"; sed 's/^/  | /' "$tmp/out.txt"; rc=1; fi
}
case_() { # <0|1> <what> <pattern> <path> <content>
  printf '%s\n' "$5" > "$r/$4"; git -C "$r" add -A
  expect "$1" "$2" "$3"
  git -C "$r" rm -q --cached "$4"; rm "$r/$4"
}
allow() { printf '%s\n' "$@" > "$r/tools/check/wall-bounds.allow"; }
A="$t/ATest.kt"
one() { printf 'package x\nclass ATest {\n    @kotlin.test.Test fun f() {\n        val t0 = kotlin.time.TimeSource.Monotonic.markNow()\n        val took = t0.elapsedNow()\n        %s\n    }\n%s}\n' "$1" "${2:-}"; }
expect 0 "virtual time, counts, comments, strings and main sources pass" "0 bound(s), 0 finding(s)"
case_ 1 "an unjudged upper bound" "$A:6 | f <10s | a wall-clock bound without numbers" "$A" "$(one 'kotlin.test.assertTrue(took < 10.seconds, "took $took")')"
case_ 1 "a fractional literal" "| f <3.5s |" "$A" "$(one 'kotlin.test.assertTrue(took < 3.5.seconds)')"
case_ 1 "a constant of the file" "| f <10s |" "$A" "$(one 'kotlin.test.assertTrue(took < FIN_WITHIN)' '    private val FIN_WITHIN = 10.seconds
')"
case_ 1 "a plain number of milliseconds next to a time" "| f <800ms |" "$A" "$(one 'kotlin.test.assertTrue(took.inWholeMilliseconds < 800)')"
case_ 1 "an unjudged lower bound" "| f >=300ms |" "$A" "$(one 'kotlin.test.assertTrue(took >= 300.milliseconds)')"
case_ 1 "both sides of a two-sided window" "| f >1.5s |" "$A" "$(one 'kotlin.test.assertTrue(took > 1_500.milliseconds && took < 3_500.milliseconds)')"
case_ 1 "a range of durations is two bounds" "| f >=1s |" "$A" "$(one 'kotlin.test.assertTrue(took in 1.seconds..5.seconds)')"
case_ 1 "a range of durations is two bounds (the upper)" "| f <=5s |" "$A" "$(one 'kotlin.test.assertTrue(took in 1.seconds..5.seconds)')"
UP="$(one 'kotlin.test.assertTrue(took < 10.seconds)')"
allow "$A | f | <10s | 1 | separated | good 300ms, bad 30s | the refusal against the handshake timeout"
case_ 0 "a separated bound with numbers that separate it" "1 bound(s), 0 finding(s)" "$A" "$UP"
allow "$A | f | <10s | 1 | separated | good 6s, bad 11s | the two paths are close here"
case_ 1 "good and bad less than twice apart" "6s and 11s are less than twice apart" "$A" "$UP"
allow "$A | f | <10s | 1 | separated | good 300ms, bad 10.5s | the bad path is just above"
case_ 1 "less than 1 s from the bound to the bad path" "less than 1 s between the bound and 10.5s" "$A" "$UP"
allow "$A | f | <10s | 1 | separated | good 300ms, bad 5s | both are below the bound"
case_ 1 "good and bad on one side of the bound" "are not on either side of the bound" "$A" "$UP"
allow "$A | f | <1.5s | 1 | separated | good 100ms, bad 30s | far apart but the bound is short"
case_ 1 "a separated upper bound below 2 s" "an upper bound below 2 s is justified" "$A" "$(one 'kotlin.test.assertTrue(took < 1500.milliseconds)')"
allow "$A | f | >1s | 1 | separated | good 3s, bad 0s | a lower side of a window" "$A | f | <8s | 1 | separated | good 3s, bad 30s | the upper side of the window"
case_ 1 "one side of a two-sided window judged separated" "one side of a two-sided window is justified" "$A" "$(one 'kotlin.test.assertTrue(took > 1.seconds && took < 8.seconds)')"
allow "$A | f | <1.5s | 1 | justified | good 100ms, bad 30s | the reason is short"
case_ 1 "a justified entry with a short reason" "a justified bound needs a reason of at least eight words" "$A" "$(one 'kotlin.test.assertTrue(took < 1500.milliseconds)')"
allow "$A | f | <1.5s | 1 | justified | good 100ms, bad 30s | the path is a local computation of a few milliseconds that load cannot stretch by a second"
case_ 0 "a justified bound passes" "1 bound(s), 0 finding(s)" "$A" "$(one 'kotlin.test.assertTrue(took < 1500.milliseconds)')"
allow "$A | f | <10s | 1 | separated | good 300ms, bad 30s | the refusal against the handshake timeout"
case_ 1 "a second site of a judged bound" "2 sites (lines 6, 7)" "$A" "$(one 'kotlin.test.assertTrue(took < 10.seconds)
        kotlin.test.assertTrue(took < 10.seconds)')"
case_ 1 "the entry of a bound that is gone is stale" "| stale | $A has 0 <10s bound(s) in f" "$A" "$(one 'println(took)')"
allow "$A | f | <10s | 1 | separated | 300ms vs 30s | numbers not in the form"
case_ 1 "an entry without good and bad" "is not \`good <duration>, bad <duration>\`" "$A" "$UP"
allow "$A | f | under 10s | 1 | separated | good 300ms, bad 30s | a bound not in the form"
case_ 1 "an entry with a malformed bound" "bound 'under 10s' is not like" "$A" "$UP"
allow "$A | f | <10s | 1 | fine | good 300ms, bad 30s | an unknown verdict here"
case_ 1 "an entry with an unknown verdict" "verdict 'fine' is none of" "$A" "$UP"
allow "$A | f | <10s | 1 | separated | good 300ms, bad 30s | first entry here" "$A | f | <10s | 1 | separated | good 300ms, bad 40s | second entry here"
case_ 1 "two entries for one bound" "a second entry for $A | f | <10s (the first at line 1)" "$A" "$UP"
allow
W="$t/WTest.kt"
wt() { printf 'package x\nclass WTest {\n    @kotlin.test.Test fun f() = runBlocking {\n        %s\n    }\n%s}\n' "$1" "${2:-}"; }
case_ 1 "a timeout below 2 s" "$W:4 | f <1s | a wall-clock bound without numbers" "$W" "$(wt 'withTimeout(1.seconds) { job.join() }')"
case_ 1 "a timeout below 2 s in one arm of a conditional" "| f <1s |" "$W" "$(wt 'withTimeout(if (ours) 1.seconds else 5.seconds) { job.join() }')"
case_ 1 "a timeout of a plain number of milliseconds" "| f <500ms |" "$W" "$(wt 'withTimeout(500) { job.join() }')"
case_ 1 "a timeout of a named plain number" "| f <1.5s |" "$W" "$(wt 'kotlinx.coroutines.withTimeout(timeMillis = 1_500L) { job.join() }')"
case_ 1 "a timeout of a constant of the file" "| f <800ms |" "$W" "$(wt 'withTimeout(SOON) { job.join() }' '    private val SOON = 800.milliseconds
')"
case_ 1 "a timeout in a runTest function that names a real dispatcher" "| g <1s |" "$W" "$(printf 'package x\nclass WTest {\n    @kotlin.test.Test fun g() = runTest {\n        withContext(Dispatchers.Default) { withTimeout(1.seconds) { job.join() } }\n    }\n}\n')"
case_ 0 "a timeout of 2 s or more bounds a wait" "0 bound(s), 0 finding(s)" "$W" "$(wt 'withTimeout(2.seconds) { job.join() }
        withTimeout(if (ours) 2_500.milliseconds else 5.seconds) { job.join() }
        withTimeout(30_000) { job.join() }')"
case_ 0 "a timeout that only makes a timeout" "0 bound(s), 0 finding(s)" "$W" "$(wt 'runCatching { withTimeout(1) { awaitCancellation() } }')"
case_ 0 "withTimeoutOrNull is not read" "0 bound(s), 0 finding(s)" "$W" "$(wt 'kotlin.test.assertNull(withTimeoutOrNull(100.milliseconds) { ch.receive() })')"
case_ 0 "a timeout on virtual time" "0 bound(s), 0 finding(s)" "$W" "$(printf 'package x\nclass WTest {\n    @kotlin.test.Test fun g() = runTest {\n        withTimeout(1.seconds) { job.join() }\n    }\n    private suspend fun TestScope.h() = withTimeout(100.milliseconds) { job.join() }\n}\n')"
vt() { printf 'package x\nimport io.kuicksilver.testkit.virtualTest as inVirtualTime\nclass WTest {\n%s\n}\n' "$1"; }
case_ 0 "a timeout in a virtualTest" "0 bound(s), 0 finding(s)" "$W" "$(vt '    @kotlin.test.Test fun g() = virtualTest { p.use { withTimeout(1.seconds) { job.join() } } }')"
case_ 0 "a timeout in a virtualTest with an argument, under an import alias" "0 bound(s), 0 finding(s)" "$W" "$(vt '    @kotlin.test.Test fun g() = inVirtualTime(timeout = 90.seconds) { withTimeout(1.seconds) { job.join() } }')"
case_ 0 "a timeout in a function of VirtualTestScope" "0 bound(s), 0 finding(s)" "$W" "$(vt '    private suspend fun VirtualTestScope.h() = withTimeout(100.milliseconds) { job.join() }')"
case_ 1 "a timeout in a virtualTest that names a real dispatcher" "| g <1s |" "$W" "$(vt '    @kotlin.test.Test fun g() = virtualTest { withContext(Dispatchers.Default) { withTimeout(1.seconds) { job.join() } } }')"
case_ 1 "a timeout beside a virtualTest" "$W:6 | g <1s |" "$W" "$(vt '    @kotlin.test.Test fun g() {
        virtualTest { withTimeout(1.seconds) { job.join() } }
        runBlocking { withTimeout(1.seconds) { job.join() } }
    }')"
case_ 1 "a timeout in a steppedTest" "| g <1s |" "$W" "$(vt '    @kotlin.test.Test fun g() = steppedTest { withTimeout(1.seconds) { job.join() } }')"
case_ 1 "a timeout in a function of SteppedTestScope" "| h <1s |" "$W" "$(vt '    private suspend fun SteppedTestScope.h() = withTimeout(1.seconds) { job.join() }')"
case_ 0 "a timeout in a comment or a string" "0 bound(s), 0 finding(s)" "$W" "$(wt 'println("withTimeout(1.seconds) { }") // withTimeout(1.seconds) { }')"
allow "$W | f | <1s | 1 | justified | good 10ms, bad 30s | the wake is local and takes a few milliseconds, a second is a hundred times that"
case_ 0 "a justified timeout passes" "1 bound(s), 0 finding(s)" "$W" "$(wt 'withTimeout(1.seconds) { job.join() }')"
allow "$W | f | <1.5s | 1 | separated | good 100ms, bad 30s | far apart, but below 2 s"
case_ 1 "a timeout below 2 s judged separated" "an upper bound below 2 s is justified" "$W" "$(wt 'withTimeout(1_500.milliseconds) { job.join() }')"
R="$t/RTest.kt"
rt() { printf 'package x\nclass RTest {\n    private val m = kotlin.time.TimeSource.Monotonic.markNow()\n    val plan = listOf(\n        %s\n    )\n}\n' "$1"; }
case_ 1 "a table row's upper bound" "$R:5 | row a1 <3s | a wall-clock bound without numbers" "$R" "$(rt 'Row("a1", within = listOf(null, 3.seconds)),')"
case_ 1 "a table row's lower bound" "| row a2 >=2.8s |" "$R" "$(rt 'Row("a2", atLeast = 2800.milliseconds),')"
allow "$R | row a3 | <4.2s | 1 | separated | good 3s, bad 9s | far apart on either side" "$R | row a3 | >=2.8s | 1 | justified | good 3s, bad 1.5s | the lower side of the window, a budget the path waits out on purpose"
case_ 1 "one side of a table row's window judged separated" "one side of a two-sided window is justified" "$R" "$(rt 'Row("a3", atLeast = 2800.milliseconds, within = listOf(4200.milliseconds)),')"
allow "$R | row a4 | <3s | 1 | justified | good 1s, bad 6s | the row serves well inside its bound on a loaded host too"
case_ 0 "a judged table row passes" "1 bound(s), 0 finding(s)" "$R" "$(rt 'Row("a4", within = listOf(3.seconds)),')"
allow
case_ 0 "a row in a file that reads no clock" "0 bound(s), 0 finding(s)" "$R" "$(printf 'package x\nval plan = listOf(Row("a5", within = listOf(3.seconds)))\n')"
[ "$rc" = 0 ] && echo "wall-bounds-test: all passed" || echo "wall-bounds-test: FAILED" >&2
exit $rc
