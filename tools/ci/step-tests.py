#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""Did a test step of the local gate (tools/ci/local-matrix.sh) run its tests, in this run? A test task that Gradle
found up to date, or took from the build cache, leaves the results of an earlier run (another commit, another worktree)
and the step passes on them; a wrapper that runs no suite passes on nothing. Read after the step, from the JUnit XML
written since the step's start marker:
  - every Gradle test task the command names (`:<project>:<target>Test`, below `-p <dir>` when given) must have written
    results in this run (<project dir>/build/test-results/<task>/*.xml newer than the marker);
  - a step must have run at least one test, unless its log says it had no module to test ("no module to test");
  - a task run without a --tests filter must have run at least as many tests as tools/check/test-count.lock lists for
    the source sets it compiles (commonTest and the target's own sets: the floor of that lane; a test inherited by
    several classes runs more often than it is listed, so this is a floor, not an equality);
  - skips are reported, never hidden: each skipped JUnit test and each `SKIPPED ...` or `KSL-SKIP ...` line of the step's
    log is listed after the summary.
Prints `tests=<run> skipped=<n> failed=<n>` (the step's line in the gate record), then `skip: <name>` lines.
Not seen: device tests (their results are not JUnit XML under build/test-results), test executables run outside Gradle
(run-kexe.sh, docker-jvm.sh: judged by their own exit status and markers), a task named through a shell variable the
command line does not expand.
Usage: step-tests.py --marker <file> [--log <file>] [--lock <file>] [--root <dir>] -- <command words...>
Exit status: 0 when the step ran its tests; 1 with the reasons on stderr; 2 on a usage error.
"""
import os
import re
import shlex
import sys

TASK = re.compile(r"^((?::[A-Za-z0-9_.-]+)+):((?:jvm|macosArm64|iosSimulatorArm64|iosX64|linuxX64|linuxArm64|mingwX64)Test)$")
SETS = {
    "jvmTest": ("commonTest", "jvmTest", "jvmCommonTest"),
    "macosArm64Test": ("commonTest", "nativeTest", "posixTest", "appleTest", "macosTest", "macosArm64Test"),
    "iosSimulatorArm64Test": ("commonTest", "nativeTest", "posixTest", "appleTest", "iosTest", "iosSimulatorArm64Test"),
    "iosX64Test": ("commonTest", "nativeTest", "posixTest", "appleTest", "iosTest", "iosX64Test"),
    "linuxX64Test": ("commonTest", "nativeTest", "posixTest", "linuxTest", "linuxX64Test"),
    "linuxArm64Test": ("commonTest", "nativeTest", "posixTest", "linuxTest", "linuxArm64Test"),
    "mingwX64Test": ("commonTest", "nativeTest", "mingwTest", "mingwX64Test"),
}
CASE = re.compile(r'<testcase\b([^>]*?)(/>|>(.*?)</testcase>)', re.S)
SKIP_LINE = re.compile(r"^\s*(?:SKIPPED|KSL-SKIP)\b.*$", re.M)
PRUNE = {".git", ".worktrees", ".gradle", "node_modules"}


def attr(s, name):
    m = re.search(r'\b' + name + r'="([^"]*)"', s)
    return m.group(1) if m else ""


def main(argv):
    marker = log = None
    lock = "tools/check/test-count.lock"
    root = "."
    args = list(argv)
    while args and args[0] != "--":
        opt = args.pop(0)
        if opt in ("--marker", "--log", "--lock", "--root") and args:
            val = args.pop(0)
            if opt == "--marker":
                marker = val
            elif opt == "--log":
                log = val
            elif opt == "--lock":
                lock = val
            else:
                root = val
        else:
            print(f"step-tests: unknown option {opt}", file=sys.stderr)
            return 2
    if not args or not marker:
        print("usage: step-tests.py --marker <file> [--log <file>] [--lock <file>] [--root <dir>] -- <command words...>",
              file=sys.stderr)
        return 2
    words = []
    for w in args[1:]:  # a `bash -c '...'` argument holds a command line of its own
        try:
            words += shlex.split(w) if any(c in w for c in " \t\n") else [w]
        except ValueError:
            words += w.split()
    since = os.stat(marker).st_mtime
    fresh = {}  # results directory -> [(classname.name, skipped, failed)]
    for dirpath, dirnames, names in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in PRUNE and os.path.join(dirpath, d) != os.path.join(root, "build", "ci")]
        if "/build/test-results/" not in dirpath.replace(os.sep, "/") + "/":
            continue
        for n in names:
            p = os.path.join(dirpath, n)
            if not n.endswith(".xml") or os.stat(p).st_mtime < since:
                continue
            text = open(p, encoding="utf-8", errors="replace").read()
            for m in CASE.finditer(text):
                body = m.group(3) or ""
                fresh.setdefault(os.path.normpath(dirpath), []).append(
                    (attr(m.group(1), "classname") + "." + attr(m.group(1), "name"), "<skipped" in body,
                     "<failure" in body or "<error" in body))
    cases = [c for v in fresh.values() for c in v]
    problems = []
    filtered = "--tests" in words
    prefix = ""
    lock_lines = []
    if os.path.exists(lock):
        lock_lines = [line.rstrip("\n").split("\t", 1)[0] for line in open(lock, encoding="utf-8") if not line.startswith("#")]
    for i, w in enumerate(words):
        if w == "-p" and i + 1 < len(words):
            prefix = words[i + 1]
            continue
        m = TASK.match(w)
        if not m:
            continue
        project_dir = os.path.normpath(os.path.join(root, prefix, *m.group(1).strip(":").split(":")))
        task = m.group(2)
        results = os.path.join(project_dir, "build", "test-results", task)
        here = [c for d, v in fresh.items() if d == results or d.startswith(results + os.sep) for c in v]
        if not here:
            problems.append(f"{w} wrote no test results in this run (up to date, from the build cache, or no test "
                            f"class): {os.path.relpath(results, root)} has nothing newer than the step's start")
            continue
        if not filtered and not prefix:
            module = m.group(1).strip(":").split(":")[0]
            floor = sum(1 for s in lock_lines if s.split("/")[0] == module and s.split("/")[-1] in SETS[task])
            if len(here) < floor:
                problems.append(f"{w} ran {len(here)} test(s); tools/check/test-count.lock lists {floor} for its source "
                                f"sets ({', '.join(SETS[task])}): tests were lost (a filter, an exclusion, a suite not "
                                "run)")
    log_text = open(log, encoding="utf-8", errors="replace").read() if log and os.path.exists(log) else ""
    if not cases and "no module to test" not in log_text:
        problems.append("the step ran no test in this run (no JUnit result newer than its start)")
    skips = [c[0] for c in cases if c[1]] + [m.group(0).strip() for m in SKIP_LINE.finditer(log_text)]
    print(f"tests={len(cases)} skipped={sum(1 for c in cases if c[1])} failed={sum(1 for c in cases if c[2])}"
          + (f" logged-skips={len(SKIP_LINE.findall(log_text))}" if log_text else ""))
    for s in skips:
        print(f"skip: {s}")
    for p in problems:
        print(f"step-tests: {p}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
