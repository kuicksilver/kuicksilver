#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/real-time.py on a scratch repository. The first --update records the tree, which then
# passes; markers in comments and strings, the type ValueTimeMark, samples/, a site behind `?:` that names the seams, and in
# a virtual test what stands outside it do not count. Each of these fails, and --update does not record it: every marker of
# the main sources, also under an import alias and through a member import; `?:` without the seams; a loop that only
# yields, in its three forms; the three reads of the wall clock; inside a virtualTest every marker, also in a block handed
# on by a function of the file or of another file of the source set, and in a function on VirtualTestScope; a test's dispatcher
# given without its clock. A renamed file fails as moved until --update carries the count; another source set gets none. A
# place gone fails until --update lowers the lock. An allowlist line covers as many as it says and no more; one without a
# reason, not used up, or for nothing fails. Usage: real-time-test.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
r="$tmp/repo"; rc=0
m="kuicksilver-x/src/commonMain/kotlin/x"; t="kuicksilver-x/src/commonTest/kotlin/x"
mkdir -p "$r/tools/check" "$r/$m" "$r/$t" "$r/samples/s/src/main/kotlin"
git -C "$r" init -q
file() { # <path> <lines...>
  local f="$r/$1"; shift; mkdir -p "$(dirname "$f")"; printf '%s\n' "package x" "" "$@" > "$f"; git -C "$r" add -A
}
gone() { git -C "$r" rm -qf "$@"; }
expect() { # <0|1> <what> <pattern>
  python3 -I "$here/real-time.py" "$r" > "$tmp/out.txt" 2>&1; local got=$?
  if [ "$got" = "$1" ] && grep -qF -- "$3" "$tmp/out.txt"; then echo "ok: $2"
  else echo "FAIL: $2 (exit $got, want $1 and '$3')"; sed 's/^/  | /' "$tmp/out.txt"; rc=1; fi
}
update() { python3 -I "$here/real-time.py" --update "$r" > /dev/null 2>&1; }
none="main 1, poll 1, clock 1, virtual 0; 0 finding(s)"

file "$m/Old.kt" 'val scope = CoroutineScope(Dispatchers.Default)'
file "$t/OldTest.kt" 'suspend fun a() {' '    while (!done) yield()' '    val from = TimeSource.Monotonic.markNow()' '}'
file "$m/Clean.kt" '// Dispatchers.IO in a comment' 'val s = "GlobalScope"' 'var at: TimeSource.Monotonic.ValueTimeMark? = null' \
  'val a = seams?.dispatcher ?: Dispatchers.Default' 'val b =' '    currentCoroutineContext()[RuntimeSeams]?.dispatcher' '        ?: Dispatchers.IO' \
  'val c = config.seamsForTest?.time ?: TimeSource.Monotonic'
file "$t/CleanTest.kt" 'fun a() = virtualTest { // Dispatchers.IO' '    log("runBlocking {}")' '    while (x) { yield(); step() }' '}' \
  'fun b() = runBlocking { withContext(Dispatchers.IO) { } }' 'fun c() = bind(dispatcher = seams.dispatcher, clock = other(seams))'
printf 'val x = GlobalScope\n' > "$r/samples/s/src/main/kotlin/A.kt"; git -C "$r" add -A
update
expect 0 "the first --update records the tree; comments, strings, types, samples and seamed sites do not count" "$none"
git -C "$r" add -A; git -C "$r" -c user.name=t -c user.email=t@example.invalid commit -qm base

bad() { # <kind> <what> <file> <lines...>: fails, and --update does not record it
  local kind="$1" what="$2" f="$3"; shift 3
  file "$f" "$@"
  expect 1 "negative: $what" "| $kind | 1, allowed 0"
  update; expect 1 "negative: --update does not record $what" "| $kind | 1, allowed 0"
  gone "$f"
}
n="$m/New.kt"
bad main "TimeSource.Monotonic in main" "$n" 'val a = TimeSource.Monotonic.markNow()'
bad main "Dispatchers.Default in main" "$n" 'val a = Dispatchers.Default'
bad main "Dispatchers.IO in main" "$n" 'val a = Dispatchers.IO.limitedParallelism(1)'
bad main "GlobalScope in main" "$n" 'fun a() = GlobalScope.launch { }'
bad main "an alias of Dispatchers" "$n" 'import kotlinx.coroutines.Dispatchers as D' 'val a = D.IO'
bad main "an alias of GlobalScope" "$n" 'import kotlinx.coroutines.GlobalScope as Everywhere' 'fun a() = Everywhere.launch { }'
bad main "Monotonic imported by itself" "$n" 'import kotlin.time.TimeSource.Monotonic' 'val a = Monotonic.markNow()'
bad main "Dispatchers.IO imported by itself" "$n" 'import kotlinx.coroutines.Dispatchers.IO' 'val a = CoroutineScope(IO)'
bad main "a fallback that knows no seams" "$n" 'val a = config.dispatcher ?: Dispatchers.Default'
bad main "a site in a string template" "$n" 'val a = "at ${TimeSource.Monotonic.markNow()}"'
n="$t/NewTest.kt"
bad poll "a loop that yields" "$n" 'suspend fun a() { while (!b()) yield() }'
bad poll "a loop with a block that yields" "$n" 'suspend fun a() { while (!b()) { kotlinx.coroutines.yield() } }'
bad poll "a do loop that yields" "$n" 'suspend fun a() { do { yield() } while (!b()) }'
bad clock "TimeSource.Monotonic in a test" "$n" 'val a = TimeSource.Monotonic.markNow()'
bad clock "System.nanoTime" "$n" 'val a = System.nanoTime()'
bad clock "currentTimeMillis" "$n" 'val a = System.currentTimeMillis()'
for x in 'withContext(Dispatchers.Default) { }' 'withContext(Dispatchers.IO) { }' 'GlobalScope.launch { }' 'runBlocking { }' 'Thread.sleep(1)' \
  'val s = SelectorManager(c)' 'val s = aSocket(m)' 'val s = bindTcp(m)' 'val s = connectTcp(m)' 'val s = DatagramIo.open(at)'; do
  bad virtual "$x in a virtual test" "$n" "@Test fun a() = virtualTest { $x }"
done
bad virtual "a virtual test with a timeout" "$n" '@Test fun a() = virtualTest(timeout = 1.seconds) { runBlocking { } }'
bad virtual "a block handed on to a virtual test" "$n" 'private fun idle(test: suspend () -> Unit) = virtualTest { test() }' \
  '@Test fun a() = idle { GlobalScope.launch { } }'
bad virtual "a function on VirtualTestScope" "$n" 'private suspend fun VirtualTestScope.quiet() {' '    runBlocking { }' '}'
bad virtual "a test's dispatcher without its clock" "$n" 'fun a() = runtime { dispatcher = StandardTestDispatcher(testScheduler) }'
bad virtual "a value that is a test's dispatcher, without its clock" "$n" 'val d = UnconfinedTestDispatcher()' 'val a = Setup(dispatcher = d)'
bad virtual "the seams' dispatcher alone" "$n" 'fun a() = Setup(dispatcher = seams.dispatcher)'
file "$t/Harness.kt" 'fun idle(test: suspend () -> Unit) = virtualTest { test() }'
bad virtual "a block handed on by another file of the source set" "$n" '@Test fun a() = idle { runBlocking { } }'
gone "$t/Harness.kt"

git -C "$r" mv "$m/Old.kt" "$m/Renamed.kt"
expect 1 "negative: a renamed file fails as moved" "Renamed.kt | moved | main: 1"
update; expect 0 "--update carries the count to the renamed file" "$none"
git -C "$r" reset -q --hard
mkdir -p "$r/kuicksilver-x/src/jvmMain/kotlin/x"; git -C "$r" mv "$m/Old.kt" "kuicksilver-x/src/jvmMain/kotlin/x/Old.kt"; update
expect 1 "negative: a move to another source set is an addition there" "jvmMain/kotlin/x/Old.kt:3 | main | 1, allowed 0"
git -C "$r" reset -q --hard
file "$m/Old.kt" 'val scope = 1'
expect 1 "negative: a place gone fails" "Old.kt | lower | main: 0, allowed 1"
update; expect 0 "--update lowers the lock" "main 0, poll 1, clock 1, virtual 0; 0 finding(s)"
git -C "$r" reset -q --hard

allow() { printf '%s\n' "$@" > "$r/tools/check/real-time.allow"; }
file "$m/New.kt" 'val a = Dispatchers.IO'
allow "main $m/New.kt | 1 | blocks its thread in a system call"
expect 0 "an allowed place passes" "main 2, poll 1, clock 1, virtual 0; 0 finding(s)"
file "$m/New.kt" 'val a = Dispatchers.IO' 'val b = Dispatchers.IO'
expect 1 "negative: one more than allowed" "New.kt:3,4 | main | 2, allowed 1"
update; expect 1 "negative: --update does not record it" "New.kt:3,4 | main | 2, allowed 1"
allow "main $m/New.kt | 3 | blocks its thread in a system call"
expect 1 "negative: an allowance not used up" "New.kt | lower | main: 2, allowed 3"
allow "main $m/New.kt | 2 |"
expect 1 "negative: an allowance without a reason" "real-time.allow:1 | allow | one line a file"
gone "$m/New.kt"; allow "main $m/New.kt | 1 | blocks its thread in a system call"
expect 1 "negative: an allowance for nothing" "real-time.allow:1 | allow | nothing of that kind there"
[ "$rc" = 0 ] && echo "real-time-test: passed"
exit $rc
