#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/ci/step-tests.py on a scratch tree: a step whose tasks wrote their results after its start
# passes and its line counts tests, skips and failures; results older than the start (an up-to-date or cached task) fail,
# per task named; a step with no result at all fails unless its log says it had no module to test; a task without
# --tests below its lock floor fails, a filtered one or one below -p is not held to it; a `bash -c '...'` command line is
# read; skipped JUnit tests and SKIPPED/KSL-SKIP log lines are listed; skips are counted per runner (a task, below -p
# too, and a bare task after `cd <dir> && ../../gradlew`), a runner over its ceiling in the skips lock fails, one at it
# or not listed passes, a malformed lock line fails.
# Usage: step-tests-test.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
pass=0; fail=0
r="$tmp/r"; mkdir -p "$r/tools/check" "$r/tools/ci"
printf '# ceilings
:kuicksilver-b:jvmTest	1
:kuicksilver-a:jvmTest	0
samples/s:jvmTest	0
' > "$r/tools/ci/test-skips.lock"
printf '# lock\nkuicksilver-a/src/commonTest\tx.A.one\nkuicksilver-a/src/jvmTest\tx.A.two\nkuicksilver-a/src/androidDeviceTest\tx.A.dev\nkuicksilver-b/src/commonTest\tx.B.one\nkuicksilver-c/src/iosTest\tx.HostInteropTest.one\nkuicksilver-c/src/iosTest\tx.HostInteropTest.two\nkuicksilver-c/src/iosTest\tx.C.one\n' > "$r/tools/check/test-count.lock"
xml() { # <dir> <n run> [skipped] [failed]: a JUnit file with n test cases, the first skipped or failed when asked
  mkdir -p "$r/$1"; { echo '<testsuite>'; local k
    for ((k = 1; k <= $2; k++)); do
      if [ "$k" = 1 ] && [ "${3:-}" = skipped ]; then echo "<testcase name=\"t$k()[jvm]\" classname=\"x.C\"><skipped/></testcase>"
      elif [ "$k" = 1 ] && [ "${4:-}" = failed ]; then echo "<testcase name=\"t$k()[jvm]\" classname=\"x.C\"><failure message=\"m\"/></testcase>"
      else echo "<testcase name=\"t$k()[jvm]\" classname=\"x.C\" time=\"0.1\"/>"; fi
    done; echo '</testsuite>'; } > "$r/$1/TEST-x.C.xml"
}
start() { rm -rf "$r"/kuicksilver-* "$r/samples" "$r/build"; mkdir -p "$r/build/ci"; touch -t 202601010000 "$r/old"; sleep 1; touch "$r/build/ci/start"; : > "$r/build/ci/log"; }
old() { find "$r/$1" -type f -exec touch -t 202601010000 {} +; }   # results of an earlier run
t() { # <label> <0|1> <pattern or ""> <command words...>
  local label="$1" exp="$2" pat="$3" out rc; shift 3
  out=$(python3 -I "$here/step-tests.py" --root "$r" --marker "$r/build/ci/start" --log "$r/build/ci/log" --lock "$r/tools/check/test-count.lock" --skips-lock "$r/tools/ci/test-skips.lock" -- "$@" 2>&1); rc=$?
  if [ "$rc" = "$exp" ] && { [ -z "$pat" ] || grep -qE -- "$pat" <<< "$out"; }; then pass=$((pass+1)); echo "ok   $label"
  else fail=$((fail+1)); echo "FAIL $label: rc=$rc"; sed 's/^/     | /' <<< "$out"; fi
}
G=(./gradlew -q --max-workers=2)
start; xml kuicksilver-a/build/test-results/jvmTest 2; xml kuicksilver-b/build/test-results/jvmTest 1 skipped
t "fresh results of every task pass; the line counts them" 0 '^tests=3 skipped=1 failed=0' "${G[@]}" :kuicksilver-a:jvmTest :kuicksilver-b:jvmTest
t "a skipped JUnit test is listed" 0 '^skip: x\.C\.t1\(\)\[jvm\]' "${G[@]}" :kuicksilver-a:jvmTest :kuicksilver-b:jvmTest
start; xml kuicksilver-a/build/test-results/jvmTest 2; xml kuicksilver-b/build/test-results/jvmTest 1; old kuicksilver-b
t "negative_aTaskWithOnlyOldResults (up to date or from the cache)" 1 ':kuicksilver-b:jvmTest wrote no test results in this run' "${G[@]}" :kuicksilver-a:jvmTest :kuicksilver-b:jvmTest
start; xml kuicksilver-a/build/test-results/jvmTest 2; old kuicksilver-a
t "negative_aStepWithOnlyOldResults" 1 'ran no test in this run' bash tools/ci/some-wrapper.sh
start; echo "no module to test on JDK 17 (KSL_MATRIX_ALL_MODULES=1 tests every one)" > "$r/build/ci/log"
t "a step with no module in its scope passes without results" 0 '^tests=0' jdk_tests 17
start; xml kuicksilver-a/build/test-results/jvmTest 1
t "negative_belowTheLockFloor (commonTest + jvmTest list 2)" 1 ':kuicksilver-a:jvmTest ran 1 test\(s\); tools/check/test-count.lock lists 2' "${G[@]}" :kuicksilver-a:jvmTest
t "a filtered task is not held to the floor" 0 '^tests=1' "${G[@]}" :kuicksilver-a:jvmTest --tests 'x.A*'
start; mkdir -p "$r/kuicksilver-a/build/test-results/macosArm64Test"; xml kuicksilver-a/build/test-results/macosArm64Test 1
t "the floor counts only the target's sets (macosArm64Test: commonTest)" 0 '^tests=1' "${G[@]}" :kuicksilver-a:macosArm64Test
start; xml samples/s/build/test-results/jvmTest 1
t "a task below -p has its own project directory" 0 '^tests=1' "${G[@]}" -p samples/s :jvmTest
start; xml samples/s/app/build/test-results/jvmTest 1; old samples
t "negative_aTaskBelowDashPWithOldResults" 1 ':app:jvmTest wrote no test results' "${G[@]}" -p samples/s :app:jvmTest
start; xml kuicksilver-a/build/test-results/jvmTest 2 "" failed
t "a bash -c command line is read, and failures are counted" 0 '^tests=2 skipped=0 failed=1' bash -c "./gradlew -q :kuicksilver-a:jvmTest && python3 x.py"
start; xml kuicksilver-a/build/test-results/jvmTest 2; old kuicksilver-a
t "negative_bashCommandLineWithOldResults" 1 ':kuicksilver-a:jvmTest wrote no test results' bash -c "./gradlew -q :kuicksilver-a:jvmTest && python3 x.py"
start; xml kuicksilver-a/build/test-results/jvmTest 2; printf 'x\nSKIPPED negative_anUndecidedConnect: this network answers\nKSL-SKIP x.C.t ipv6 unavailable\n' > "$r/build/ci/log"
t "SKIPPED and KSL-SKIP lines of the log are listed" 0 '^skip: KSL-SKIP x\.C\.t ipv6 unavailable$' "${G[@]}" :kuicksilver-a:jvmTest
t "SKIPPED and KSL-SKIP lines of the log are listed: SKIPPED" 0 '^skip: SKIPPED negative_anUndecidedConnect: this network answers$' "${G[@]}" :kuicksilver-a:jvmTest
t "SKIPPED and KSL-SKIP lines of the log are listed: both counted" 0 '^tests=2 skipped=0 failed=0 logged-skips=2$' "${G[@]}" :kuicksilver-a:jvmTest
# a class with a test task of its own (HostInteropTest: 2 of the 3 the lock lists for iosTest)
start; mkdir -p "$r/kuicksilver-c/build/test-results/iosSimulatorArm64Test"; xml kuicksilver-c/build/test-results/iosSimulatorArm64Test 1
t "the target's task is not held to a class with a run of its own" 0 '^tests=1' "${G[@]}" :kuicksilver-c:iosSimulatorArm64Test
start; xml kuicksilver-c/build/test-results/iosSimulatorArm64HostInteropTest 1
t "negative_theClassesOwnRunBelowItsFloor" 1 ':kuicksilver-c:iosSimulatorArm64HostInteropTest ran 1 test\(s\); tools/check/test-count.lock lists 2' "${G[@]}" :kuicksilver-c:iosSimulatorArm64HostInteropTest
start; xml kuicksilver-c/build/test-results/iosSimulatorArm64HostInteropTest 2
t "the class's own run at its floor passes" 0 '^tests=2' "${G[@]}" :kuicksilver-c:iosSimulatorArm64HostInteropTest
start; xml kuicksilver-c/build/test-results/iosSimulatorArm64Test 1
t "negative_theClassesOwnRunWithoutResults" 1 ':kuicksilver-c:iosSimulatorArm64HostInteropTest wrote no test results' "${G[@]}" :kuicksilver-c:iosSimulatorArm64HostInteropTest
# skips per runner, against tools/ci/test-skips.lock
start; xml kuicksilver-a/build/test-results/jvmTest 2; xml kuicksilver-b/build/test-results/jvmTest 1 skipped
t "each runner gets its line" 0 '^runner: :kuicksilver-b:jvmTest tests=1 skipped=1$' "${G[@]}" :kuicksilver-a:jvmTest :kuicksilver-b:jvmTest
start; xml kuicksilver-a/build/test-results/jvmTest 2 skipped
t "negative_moreSkipsThanTheCeiling" 1 ':kuicksilver-a:jvmTest skipped 1 test\(s\); tools/ci/test-skips.lock allows it 0' "${G[@]}" :kuicksilver-a:jvmTest
start; xml samples/s/build/test-results/jvmTest 2 skipped
t "negative_moreSkipsBelowDashP (the runner is <dir>:<task>)" 1 'samples/s:jvmTest skipped 1 test\(s\)' "${G[@]}" -p samples/s :jvmTest
start; mkdir -p "$r/kuicksilver-a/build/test-results/macosArm64Test"; xml kuicksilver-a/build/test-results/macosArm64Test 1 skipped
t "a runner the lock does not list is counted, not held" 0 'runner: :kuicksilver-a:macosArm64Test tests=1 skipped=1 \(no ceiling in the lock\)' "${G[@]}" :kuicksilver-a:macosArm64Test --tests 'x*'
# the samples' steps: cd samples/<x> && ../../gradlew <bare task names>
start; xml samples/s/build/test-results/jvmTest 2 skipped
t "negative_sampleStepBareTaskOverItsCeiling" 1 'samples/s:jvmTest skipped 1 test\(s\)' bash -c 'cd samples/s && rm -rf build/test-results && ../../gradlew -q --no-build-cache jvmTest'
start; xml samples/s/build/test-results/jvmTest 1; old samples
t "negative_sampleStepBareTaskWithOldResults" 1 'samples/s:jvmTest wrote no test results' bash -c 'cd samples/s && ../../gradlew -q jvmTest'
start; mkdir -p "$r/samples/h/build/test-results/test"; xml samples/h/build/test-results/test 1
t "a JVM sample's bare test task is a runner" 0 '^runner: samples/h:test tests=1 skipped=0' bash -c 'cd samples/h && ../../gradlew -q test'
start; xml kuicksilver-a/build/test-results/jvmTest 2
t "a bare word outside a Gradle command is no task" 0 '^tests=2' bash -c "./gradlew -q :kuicksilver-a:jvmTest && echo jvmTest"
cp "$r/tools/ci/test-skips.lock" "$tmp/skips.bak"; printf ':kuicksilver-a:jvmTest 3
' >> "$r/tools/ci/test-skips.lock"
start; xml kuicksilver-a/build/test-results/jvmTest 2
t "negative_malformedSkipsLock (a space, not a tab)" 1 'test-skips.lock:5: not' "${G[@]}" :kuicksilver-a:jvmTest
# a second line of a runner, well formed: its number must not take the place of the first
cp "$tmp/skips.bak" "$r/tools/ci/test-skips.lock"; printf ':kuicksilver-a:jvmTest\t3\n' >> "$r/tools/ci/test-skips.lock"
t "negative_malformedSkipsLock (a runner twice)" 1 'test-skips.lock:5: not .*:kuicksilver-a:jvmTest' "${G[@]}" :kuicksilver-a:jvmTest
cp "$tmp/skips.bak" "$r/tools/ci/test-skips.lock"
out=$(python3 -I "$here/step-tests.py" -- ./gradlew :kuicksilver-a:jvmTest 2>&1); rc=$?
if [ "$rc" = 2 ] && grep -q usage <<< "$out"; then pass=$((pass+1)); echo "ok   a run without a marker is a usage error"; else fail=$((fail+1)); echo "FAIL a run without a marker: rc=$rc"; fi
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
