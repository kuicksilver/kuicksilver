#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Runs tools/ci/android-connected-check.sh on the CI emulator with a time limit of its own, so that a hung run leaves its
# logs: the job's limit ends the step before it saves anything. Two minutes before the limit, while the hung test process
# still lives, its threads are written to build/reports/anr; after any failure the state of /data and the logs
# (TestRunner's "started:" line names the test that hangs) go to build/reports.
#
# Usage: [KSL_DEVICE_TESTS_LIMIT=<seconds, more than 120>] tools/ci/android-device-tests.sh (from the repository root)
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
limit=${KSL_DEVICE_TESTS_LIMIT:-4800}
out=build/reports
adb_() { timeout -k 5 60 adb "$@"; }   # adb itself may be what hangs

threads() {
  mkdir -p "$out"
  # SIGQUIT makes ART dump the threads to /data/anr; before API 26 the process itself writes them, to a file it may not
  # create there. Through su, which the emulator images without Google Play have: `adb root` restarts adbd, which ends the
  # run and may take the process with it, so it comes only before the pull
  adb_ shell su 0 sh <<'DEVICE'
if [ "$(getprop ro.build.version.sdk)" -lt 26 ]; then
  t=/data/anr/traces.txt; touch $t; chmod 666 $t; restorecon $t
fi
for d in /proc/[0-9]*; do
  if grep -q "^io\.kuicksilver" $d/cmdline 2>/dev/null; then kill -3 ${d#/proc/}; fi
done
sleep 5
DEVICE
  adb_ root > /dev/null 2>&1
  adb_ wait-for-device
  adb_ pull /data/anr "$out/anr" > /dev/null 2>&1
}

( trap 'kill "$nap" 2>/dev/null; exit 0' TERM
  sleep $((limit - 120)) & nap=$!
  wait "$nap"
  trap '' TERM
  echo "android-device-tests.sh: still running after $((limit - 120)) s, writing the threads to $out/anr"
  threads ) &
watch=$!
timeout -k 60 "$limit" bash "$here/android-connected-check.sh"
rc=$?
kill "$watch" 2>/dev/null
wait "$watch" 2>/dev/null
if [ "$rc" != 0 ]; then
  mkdir -p "$out"
  adb_ shell df /data > "$out/df.txt" 2>&1
  adb_ logcat -d -b crash -b main -b system > "$out/logcat.txt" 2>&1
fi
exit "$rc"
