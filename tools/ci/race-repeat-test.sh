#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/ci/race-repeat.sh on a scratch repository with a stub tools/ci/flake-hunt.sh that records its
# arguments: nothing is built or run. Picked: a race test added on the branch (by its name, and a test added to a file
# named *Race*), a test whose body gained a hook assignment, the whole class when a helper outside a test gained one, a
# race test in nativeTest (the macOS runner, or listed on another host), one in androidDeviceTest (listed, not run). Not
# picked: a race test whose same-file helper changed, one that only lost a line (a pure deletion). Not picked: main
# sources, a race test the base already had unchanged (also when another test of its file changed), a test
# whose hook assignment was there before (another line of it changed), a file deleted on the branch, a file that only
# compares a hook (`== null`), a test named trace or grace; with a passed gate stamp of an ancestor, what came before it.
# The stub is called with the runs, the target and one -T pattern per test; its failure fails the script; a bad base and
# -n 0 are refused with exit 2; nothing changed is a pass. --quiet reaches the stub, with 3 runs unless -n says otherwise
# and no burners. The real flake-hunt.sh --quiet, with a fake Gradle that records its arguments, priority and nice
# value: --max-workers=1 (the caller's own value dropped), --no-daemon, one fork, 3 runs, no burners, one
# -Pkuicksilver.test.jvmArgs holding the caller's flags and -XX:ActiveProcessorCount=1 (FLAKE_HUNT_QUIET_JVM_ARGS
# replaces it), the build niced, and on macOS the build and a process it starts in the background band (taskpolicy -b);
# without --quiet none of that.
# Usage: race-repeat-test.sh
set -uo pipefail
# the cases run in a scratch repository: the caller's base (lint-gates.sh and CI's lint job export KSL_BASE) names no
# commit there; the case that tests it sets its own
unset KSL_BASE
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
r="$tmp/repo"; rc=0
mkdir -p "$r/tools/ci" "$r/tools/check"
cp "$here/race-repeat.sh" "$r/tools/ci/"
cp "$here/../check/race-tests.py" "$here/../check/kotlin_scan.py" "$here/../check/gitbase.py" "$r/tools/check/"
cat > "$r/tools/ci/flake-hunt.sh" <<'EOF'
#!/usr/bin/env bash
echo "flake-hunt $*" >> "$(dirname "$0")/../../calls.txt"
[ -z "${STUB_FAIL:-}" ]
EOF
git -C "$r" init -q -b main
git -C "$r" config user.email t@t; git -C "$r" config user.name t
put() { mkdir -p "$(dirname "$r/$1")"; printf '%s\n' "$2" > "$r/$1"; }
put kuicksilver-x/src/commonTest/kotlin/x/OldRaceTest.kt 'class OldRaceTest {
    @kotlin.test.Test fun old() = Unit
}'
put kuicksilver-x/src/commonTest/kotlin/x/GoneRaceTest.kt 'class GoneRaceTest { @kotlin.test.Test fun gone() = Unit }'
put kuicksilver-x/src/commonTest/kotlin/x/KeptHookTest.kt 'class KeptHookTest {
    @kotlin.test.Test fun f() {
        startForTest = { }
        println(1)
    }
}'
put kuicksilver-x/src/commonTest/kotlin/x/HelpedRaceTest.kt 'class HelpedRaceTest {
    @kotlin.test.Test fun usesTheHelper() = helper()

    @kotlin.test.Test fun standsAlone() = Unit

    private fun helper() {
        println(1)
    }
}'
put kuicksilver-x/src/commonTest/kotlin/x/ShrunkRaceTest.kt 'class ShrunkRaceTest {
    @kotlin.test.Test fun lostALine() {
        println(1)
        println(2)
    }

    @kotlin.test.Test fun untouched() = Unit
}'
git -C "$r" add -A; git -C "$r" commit -qm base
git -C "$r" checkout -qb topic
echo calls.txt > "$r/.gitignore"
run() { (cd "$r" && bash tools/ci/race-repeat.sh "$@") > "$tmp/out.txt" 2>&1; }
check() { # <want exit> <what> <pattern in output> [<pattern absent>]
  local got=$1; shift
  if [ "$got" = "$1" ] && grep -qF -- "$3" "$tmp/out.txt" && { [ -z "${4:-}" ] || ! grep -qF -- "$4" "$tmp/out.txt"; }; then
    echo "ok: $2"
  else echo "FAIL: $2 (exit $got, want $1, '$3'${4:+ and not '$4'})"; sed 's/^/  | /' "$tmp/out.txt"; rc=1; fi
}
run --list; check $? 0 "nothing changed: a pass" "no race test or test hook changed since"
put kuicksilver-x/src/commonMain/kotlin/x/Racing.kt 'fun racingMain() = Unit'
put kuicksilver-x/src/commonTest/kotlin/x/WordsTest.kt 'class WordsTest { @kotlin.test.Test fun traceAndGrace() { check(hookForTest == null) } }'
put kuicksilver-x/src/commonTest/kotlin/x/StopTest.kt 'class StopTest { @kotlin.test.Test fun aStopRacingAHead() = Unit }'
put kuicksilver-x/src/jvmTest/kotlin/x/SelectRaceTest.kt 'class SelectRaceTest { @kotlin.test.Test fun plainName() = Unit }'
put kuicksilver-y/src/commonTest/kotlin/y/HookTest.kt 'class HookTest { @kotlin.test.Test fun f() { startForTest = { } } }'
put kuicksilver-x/src/nativeTest/kotlin/x/NativeRaceTest.kt 'class NativeRaceTest { @kotlin.test.Test fun n() = Unit }'
put kuicksilver-x/src/androidDeviceTest/kotlin/x/DeviceRaceTest.kt 'class DeviceRaceTest { @kotlin.test.Test fun d() = Unit }'
put kuicksilver-x/src/commonTest/kotlin/x/OldRaceTest.kt 'class OldRaceTest {
    @kotlin.test.Test fun old() = Unit

    @kotlin.test.Test fun added() = Unit
}'
put kuicksilver-x/src/commonTest/kotlin/x/KeptHookTest.kt 'class KeptHookTest {
    @kotlin.test.Test fun f() {
        startForTest = { }
        println(2)
    }
}'
put kuicksilver-x/src/commonTest/kotlin/x/HelpedRaceTest.kt 'class HelpedRaceTest {
    @kotlin.test.Test fun usesTheHelper() = helper()

    @kotlin.test.Test fun standsAlone() = Unit

    private fun helper() {
        println(2)
    }
}'
put kuicksilver-x/src/commonTest/kotlin/x/ShrunkRaceTest.kt 'class ShrunkRaceTest {
    @kotlin.test.Test fun lostALine() {
        println(1)
    }

    @kotlin.test.Test fun untouched() = Unit
}'
put kuicksilver-x/src/commonTest/kotlin/x/HelperTest.kt 'class HelperTest {
    private fun setUp() {
        startForTest = { }
    }

    @kotlin.test.Test fun g() = setUp()
}'
git -C "$r" rm -q kuicksilver-x/src/commonTest/kotlin/x/GoneRaceTest.kt
git -C "$r" add -A; git -C "$r" commit -qm topic
run --list; out=$?
check $out 0 "a race test by its name is picked" "jvm    kuicksilver-x *.StopTest.aStopRacingAHead (a race test"
check $out 0 "a test of a file named *Race* is picked" "kuicksilver-x *.SelectRaceTest.plainName (a race test"
check $out 0 "a test whose body gained a hook assignment is picked" "kuicksilver-y *.HookTest.f (its hook assignments changed)"
check $out 0 "a Native race test runs on macOS" "macos  kuicksilver-x *.NativeRaceTest.n"
check $out 0 "an Android device race test is listed, not run" "not repeated: kuicksilver-x *.DeviceRaceTest.d (androidDeviceTest"
check $out 0 "negative: a comparison with a hook, trace and grace are not picked" "10 runs under load" "WordsTest"
check $out 0 "a test added to a file named *Race* is picked" "*.OldRaceTest.added (a race test"
check $out 0 "negative: an unchanged race test beside a changed one is not picked" "10 runs under load" "OldRaceTest.old"
check $out 0 "negative: a deleted race test is not picked" "10 runs under load" "GoneRaceTest"
check $out 0 "a race test whose helper changed is picked" "*.HelpedRaceTest.usesTheHelper (a race test"
check $out 0 "negative: a race test that does not reach the changed helper is not picked" "10 runs under load" "HelpedRaceTest.standsAlone"
check $out 0 "a race test that only lost a line is picked" "*.ShrunkRaceTest.lostALine (a race test"
check $out 0 "negative: and its unchanged neighbour is not" "10 runs under load" "ShrunkRaceTest.untouched"
check $out 0 "a helper that gained a hook assignment picks its class" "kuicksilver-x *.HelperTest (a helper that assigns a hook changed)"
check $out 0 "negative: a hook assignment that was there before is not picked" "10 runs under load" "KeptHookTest"
check $out 0 "negative: main sources are not picked" "10 runs under load" " Racing ("
check $out 0 "negative: --list runs nothing" "10 runs under load" "race-repeat: tools/ci/flake-hunt.sh"
[ ! -e "$r/calls.txt" ] || { echo "FAIL: --list called flake-hunt.sh"; rc=1; }
run -n 3 -b 0; out=$?
check $out 0 "the JVM tests go to flake-hunt.sh in one call" "-T *.StopTest.aStopRacingAHead -T *.SelectRaceTest.plainName -T *.HookTest.f kuicksilver-x kuicksilver-y"
calls=$(cat "$r/calls.txt" 2>/dev/null)
if grep -qF -- "-t jvm" <<< "$calls" && grep -qF -- "kuicksilver-x kuicksilver-y" <<< "$calls"; then echo "ok: flake-hunt.sh got the modules"
else echo "FAIL: flake-hunt.sh calls: $calls"; rc=1; fi
if [ "$(uname -s)" = Darwin ]; then
  grep -qF -- "-t macos" <<< "$calls" && grep -qF -- "-T *.NativeRaceTest.n" <<< "$calls" && echo "ok: the Native class goes to the macOS runner" \
    || { echo "FAIL: no macOS call: $calls"; rc=1; }
else
  check $out 0 "the Native class is listed on another host" "the Native classes need a macOS host"
fi
git -C "$r" rev-parse HEAD > "$tmp/gated"
mkdir -p "$r/build/ci/gate"; printf 'commit=%s\nresult=pass\n' "$(cat "$tmp/gated")" > "$r/build/ci/gate/$(cat "$tmp/gated").stamp"
run --list; check $? 0 "negative: a passed gate that did not run the repeat is no base" "since $(git -C "$r" rev-parse --short main)" "since $(cut -c1-7 "$tmp/gated")"
printf 'race-repeat=ran\n' >> "$r/build/ci/gate/$(cat "$tmp/gated").stamp"
echo build/ >> "$r/.gitignore"
put kuicksilver-x/src/commonTest/kotlin/x/LateRaceTest.kt 'class LateRaceTest { @kotlin.test.Test fun late() = Unit }'
git -C "$r" add -A; git -C "$r" commit -qm after-gate
run --list; out=$?
check $out 0 "with a passed gate of an ancestor, what came after it is picked" "*.LateRaceTest.late"
check $out 0 "negative: and what the gate already passed is not" "since $(cut -c1-7 "$tmp/gated")" "StopTest"
(cd "$r" && KSL_BASE= bash tools/ci/race-repeat.sh --list) > "$tmp/out.txt" 2>&1
check $? 0 "an empty KSL_BASE is no base (tools/check/gitbase.py): nothing to repeat, not the gate's commit" "KSL_BASE is empty" "since "
(cd "$r" && KSL_BASE=main bash tools/ci/race-repeat.sh --list) > "$tmp/out.txt" 2>&1
check $? 0 "KSL_BASE comes before the gate's commit (tools/check/gitbase.py)" "since $(git -C "$r" rev-parse --short main)" "since $(cut -c1-7 "$tmp/gated")"
mv "$r/build/ci/gate" "$tmp/gate.keep"; git -C "$r" update-ref refs/remotes/origin/main main; git -C "$r" branch -qm main base-only
run --list; check $? 0 "without a local main, the merge base with origin/main (a CI checkout)" "since $(git -C "$r" rev-parse --short origin/main)"
git -C "$r" branch -qm base-only main; git -C "$r" update-ref -d refs/remotes/origin/main; mv "$tmp/gate.keep" "$r/build/ci/gate"
rm -f "$r/calls.txt"
run --quiet --base main; out=$?
calls=$(cat "$r/calls.txt" 2>/dev/null)
if [ "$out" = 0 ] && grep -qF -- "flake-hunt --quiet -n 3 -t jvm" <<< "$calls" && ! grep -qF -- " -b " <<< "$calls"; then
  echo "ok: --quiet reaches flake-hunt.sh, with 3 runs and no burners"
else echo "FAIL: --quiet: exit $out, calls: $calls"; sed 's/^/  | /' "$tmp/out.txt"; rc=1; fi
rm -f "$r/calls.txt"
run --quiet -n 5 --base main; grep -qF -- "flake-hunt --quiet -n 5 -t jvm" "$r/calls.txt" && echo "ok: --quiet keeps a given -n" \
  || { echo "FAIL: --quiet -n 5: $(cat "$r/calls.txt")"; rc=1; }
run --list --quiet --base main; check $? 0 "--quiet --list names the quiet runs" "3 runs under quiet load"
# the real flake-hunt.sh, with a fake Gradle
cp "$here/flake-hunt.sh" "$r/tools/ci/fh.sh"
cat > "$tmp/gradle" <<'GRADLE'
#!/usr/bin/env bash
out=$FAKE_GRADLE_OUT
printf '%s\n' "$@" > "$out.args"
ps -o pri=,nice= -p $$ | awk '{ print "self pri=" $1 " nice=" $2 }' > "$out.prio"
bash -c 'ps -o pri= -p $$' | awk '{ print "child pri=" $1 }' >> "$out.prio"
GRADLE
chmod +x "$tmp/gradle"
fh() { (cd "$r" && FAKE_GRADLE_OUT="$tmp/$1" FLAKE_HUNT_GRADLE_ARGS="${FHA:-}" bash tools/ci/fh.sh -g "$tmp/gradle" -o "$tmp/fh-$1" "${@:2}" kuicksilver-x) > "$tmp/out.txt" 2>&1; }
FHA="--max-workers=4 -Pkuicksilver.test.jvmArgs=-Dmine=1 -Pfoo=bar" fh quiet --quiet -T '*.ATest'; out=$?
a=$(cat "$tmp/quiet.args" 2>/dev/null); p=$(cat "$tmp/quiet.prio" 2>/dev/null)
want=(--max-workers=1 --no-daemon -Pkuicksilver.test.repeat=3 -Pkuicksilver.test.forks=1 -Pfoo=bar
  "-Pkuicksilver.test.jvmArgs=-Dmine=1 -XX:ActiveProcessorCount=1" -Pkotlin.compiler.execution.strategy=in-process)
miss=""; for w in "${want[@]}"; do grep -qxF -- "$w" <<< "$a" || miss="$miss [$w]"; done
[ "$(grep -c -- '^-Pkuicksilver.test.jvmArgs=' <<< "$a")" = 1 ] || miss="$miss [one jvmArgs]"
! grep -qxF -- --max-workers=4 <<< "$a" || miss="$miss [the caller's --max-workers dropped]"
grep -qF "0 CPU burners" "$tmp/out.txt" || miss="$miss [0 CPU burners]"
if [ "$out" = 0 ] && [ -z "$miss" ]; then echo "ok: flake-hunt.sh --quiet: one worker, one fork, 3 runs, no burners, jvmArgs merged"
else echo "FAIL: flake-hunt.sh --quiet (exit $out), missing:$miss"; sed 's/^/  | /' "$tmp/out.txt"; printf '  arg: %s\n' "$a"; rc=1; fi
FLAKE_HUNT_QUIET_JVM_ARGS="-XX:ActiveProcessorCount=1 -XX:+UseSerialGC" fh variant --quiet
grep -qxF -- "-Pkuicksilver.test.jvmArgs=-XX:ActiveProcessorCount=1 -XX:+UseSerialGC" "$tmp/variant.args" \
  && echo "ok: FLAKE_HUNT_QUIET_JVM_ARGS replaces the quiet JVM flags" || { echo "FAIL: FLAKE_HUNT_QUIET_JVM_ARGS: $(cat "$tmp/variant.args")"; rc=1; }
FHA="" fh plain -n 1 -b 0; out=$?
pa=$(cat "$tmp/plain.args" 2>/dev/null); pp=$(cat "$tmp/plain.prio" 2>/dev/null)
if [ "$out" = 0 ] && [ -n "$pa" ] && ! grep -qE -- '^(--max-workers|--no-daemon|-Pkuicksilver.test.jvmArgs)' <<< "$pa"; then
  echo "ok: negative: without --quiet no worker limit, daemon or JVM flag is added"
else echo "FAIL: flake-hunt.sh without --quiet (exit $out) added: $pa"; rc=1; fi
qn=$(sed -n 's/^self pri=[0-9]* nice=//p' <<< "$p"); pn=$(sed -n 's/^self pri=[0-9]* nice=//p' <<< "$pp")
if [ -n "$qn" ] && [ -n "$pn" ] && { [ "$qn" -gt "$pn" ] || [ "$qn" = 20 ]; }; then echo "ok: --quiet nices the build ($pn -> $qn)"
else echo "FAIL: --quiet nice: '$qn', without: '$pn'"; rc=1; fi
if [ "$(uname -s)" = Darwin ]; then
  # the background band is priority 4 and below: the scheduler lowers a busy process a little further
  if grep -q "^self pri=[0-4] " <<< "$p" && grep -qx "child pri=[0-4]" <<< "$p" && ! grep -q "^self pri=[0-4] " <<< "$pp"; then
    echo "ok: --quiet runs the build and what it starts in the background band (taskpolicy -b)"
  else echo "FAIL: background band: quiet '$p', plain '$pp'"; rc=1; fi
fi
STUB_FAIL=1 run -n 2 --base main; check $? 1 "negative: a failed repeat fails the script" "race-repeat: tools/ci/flake-hunt.sh"
run --base nosuchcommit; check $? 2 "negative: a base that is not a commit" "'nosuchcommit' is not a commit"
run -n 0; check $? 2 "negative: -n 0" "-n needs a positive number"
[ "$rc" = 0 ] && echo "race-repeat-test: all passed" || echo "race-repeat-test: FAILED" >&2
exit $rc
