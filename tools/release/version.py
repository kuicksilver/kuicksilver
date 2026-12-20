#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""The one version grammar and the one version source of the release tools, the workflows and the documentation site.

Grammar: X.Y.Z (a final release), X.Y.Z-alphaN, -betaN, -rcN (a prerelease: N from 1, no dot, no leading zero) and
X.Y.Z-SNAPSHOT (a build of a line, never on Maven Central); X, Y and Z without a leading zero (docs/release.md). Every
checker takes its form from here: the shell scripts and the workflows through `check`, or `ere` for a `[[ =~ ]]`
of their own; site.py, history.py and github-repository.py import the module (tools/release/version-test.sh refuses
a copy of the grammar anywhere else).
Source: the version a tree builds by default is kuicksilver.version's default in build-logic (kuicksilver.kmp), e.g.
0.3.0-SNAPSHOT: the release that tree prepares. `default` reads it (tools/docs/version-at.sh [<commit>] is its shell name).

Usage: version.py check <form> <version>...   exit 0 when every version has the form, else 1 with a message per version
       version.py ere <form>                  the form as a POSIX extended regular expression (bash =~, grep -E)
       version.py default [<commit>]          the default version of the working tree, or of <commit> (git show)
       version.py base [<commit>]             the same without -SNAPSHOT: the release the tree prepares
Forms: final, prerelease, release (final or prerelease), snapshot, any (release or snapshot).
Stdlib only, Python 3.9 or newer; run as python3 -I.
"""
import os
import re
import subprocess
import sys

NUM = "(0|[1-9][0-9]*)"
PRE = "(alpha|beta|rc)[1-9][0-9]*"
_CORE = rf"{NUM}\.{NUM}\.{NUM}"
# POSIX ERE and Python re alike (no \d, no (?:...)); groups 1-3 the numbers, the last group of the suffix the
# prerelease kind
FORMS = {
    "final": rf"^{_CORE}$",
    "prerelease": rf"^{_CORE}-({PRE})$",
    "release": rf"^{_CORE}(-({PRE}))?$",
    "snapshot": rf"^{_CORE}-(SNAPSHOT)$",
    "any": rf"^{_CORE}(-({PRE}|SNAPSHOT))?$",
}
DESCRIBE = {
    "final": "X.Y.Z",
    "prerelease": "X.Y.Z-alphaN|betaN|rcN",
    "release": "X.Y.Z[-alphaN|betaN|rcN]",
    "snapshot": "X.Y.Z-SNAPSHOT",
    "any": "X.Y.Z[-alphaN|betaN|rcN|SNAPSHOT]",
}


def _compiled(form):   # Python's $ also matches before a final newline: \Z does not
    return re.compile(FORMS[form][:-1] + r"\Z")


VERSION, RELEASE, PRERELEASE, FINAL = (_compiled(f) for f in ("any", "release", "prerelease", "final"))
# a version inside a file name (kuicksilver-native-jvm-0.3.0-SNAPSHOT.jar), before its extension
IN_FILE_NAME = re.compile(rf"-{_CORE}(-({PRE}|SNAPSHOT))?(?=\.[A-Za-z0-9]+$)")
PRE_RANK = {"SNAPSHOT": 0, "alpha": 1, "beta": 2, "rc": 3}
SOURCE = "build-logic/src/main/kotlin/kuicksilver.kmp.gradle.kts"
_DEFAULT = re.compile(r'^version = providers\.gradleProperty\("kuicksilver\.version"\)\.getOrElse\("([^"]*)"\)$', re.M)
ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))


def ok(v, form="any"):
    return isinstance(v, str) and re.fullmatch(FORMS[form], v) is not None


def suffix(v):
    """The part after X.Y.Z- (rc1, SNAPSHOT), or None for a final version; v must have the form `any`."""
    m = VERSION.match(v)
    return m.group(5)


def version_key(v):
    """SNAPSHOT < alphaN < betaN < rcN < the final release (SemVer 11's order of these identifiers), N numerically: rc10
    follows rc9."""
    m = VERSION.match(v)
    pre = m.group(5)
    kind, n = re.fullmatch(r"(SNAPSHOT|alpha|beta|rc)([0-9]*)", pre).groups() if pre else ("", "")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), pre is None, PRE_RANK.get(kind, 0), int(n or 0))


def default(commit=None, root=ROOT):
    """kuicksilver.version's default in build-logic, of the working tree or of `commit`; a ValueError when there is
    none or it is not X.Y.Z-SNAPSHOT."""
    if commit is None:
        with open(os.path.join(root, SOURCE), encoding="utf-8") as f:
            text = f.read()
    else:
        r = subprocess.run(["git", "-C", root, "show", f"{commit}:{SOURCE}"], capture_output=True, text=True)
        if r.returncode != 0:
            raise ValueError(f"no {SOURCE} at {commit}")
        text = r.stdout
    found = _DEFAULT.findall(text)
    if len(found) != 1:
        raise ValueError(f"no default version in {SOURCE}" + (f" at {commit}" if commit else ""))
    if not ok(found[0], "snapshot"):
        raise ValueError(f"the default version '{found[0]}' in {SOURCE} is not {DESCRIBE['snapshot']}")
    return found[0]


# `scan`: what only this file may hold. A copy of the grammar, a hand-written version pattern or a hard-coded default
# version elsewhere drifts from it (a leading zero passed one tool and failed the site; build.yml built the dev site as
# 0.3.0-SNAPSHOT whatever build-logic said).
SCAN_DIRS = ("tools", ".github", "build-logic")
SCAN_RULES = (
    ("grammar", re.compile(r"\(alpha\|beta\|rc\)|\(0\|\[1-9\]"),
     "a copy of the version grammar: take it from tools/release/version.py (check, ere, or import)"),
    ("pattern", re.compile(r"(\[0-9\]\+|\\d\+)\\\.(\[0-9\]\+|\\d\+)\\\.(\[0-9\]\+|\\d\+)"),
     "a hand-written X.Y.Z pattern: take the form from tools/release/version.py (check, ere, or import)"),
    ("default", re.compile(r"(?<![0-9.])[0-9]+\.[0-9]+\.[0-9]+-SNAPSHOT\b"),
     "the default version written by hand: read it with tools/release/version.py default"),
    ("reader", re.compile(r"getOrElse\\?\("),
     "reads kuicksilver.version's default by hand: use tools/release/version.py default"),
)
# (path, rule): why that file may; every entry must still match (a stale one is a finding too)
SCAN_ALLOWED = {
    ("tools/release/local-release.sh", "pattern"):
        "finds every X.Y.Z-SNAPSHOT fallback of the tree, a malformed one included, to refuse it (not a validator)",
    ("tools/release/local-release.sh", "reader"): "finds every getOrElse fallback of the tree to compare it with the version",
    ("tools/ci/interop-host.sh", "pattern"): "the version of tshark, not of Kuicksilver",
    ("tools/interop/run-local.sh", "pattern"): "the version of tshark, not of Kuicksilver",
}


def _comment(line):
    s = line.lstrip()
    return s.startswith(("#", "//", "*", "/*"))


def scan(root=ROOT, files=None):
    """Findings "<path>:<line> | <rule> | <why>" for every copy outside this file, and every stale SCAN_ALLOWED entry.
    Tests (*-test.sh) and their fixtures may name versions; build-logic's *.gradle.kts fallbacks are the source (and
    local-release.sh refuses a tree whose fallbacks differ), so only the grammar rules apply there."""
    if files is None:
        r = subprocess.run(["git", "-C", root, "ls-files", "-z", "--", *SCAN_DIRS], capture_output=True, text=True, check=True)
        files = [f for f in r.stdout.split("\0") if f]
    me = "tools/release/version.py"
    findings, used = [], set()
    for path in sorted(files):
        if path == me or path.endswith("-test.sh") or path.startswith("tools/fuzz/") or "/fixtures/" in path:
            continue
        try:
            with open(os.path.join(root, path), encoding="utf-8") as f:
                lines = f.read().split("\n")
        except (OSError, UnicodeDecodeError):
            continue
        kts = path.endswith(".kts") or path.endswith(".kt")
        for n, line in enumerate(lines, 1):
            for rule, rx, why in SCAN_RULES:
                if kts and rule in ("default", "reader"):
                    continue
                if rule == "default" and _comment(line):
                    continue
                if rx.search(line):
                    if (path, rule) in SCAN_ALLOWED:
                        used.add((path, rule))
                    else:
                        findings.append(f"{path}:{n} | {rule} | {why}")
    for (path, rule), why in sorted(SCAN_ALLOWED.items()):
        if (path, rule) not in used and path in files:
            findings.append(f"{path} | {rule} | stale exemption in tools/release/version.py SCAN_ALLOWED ({why})")
        elif path not in files:
            findings.append(f"{path} | {rule} | exemption for a file that does not exist (tools/release/version.py)")
    return findings


def main(argv):
    usage = "usage: version.py check <form> <version>... | ere <form> | default [<commit>] | base [<commit>] | scan [<root>]"
    if argv[:1] == ["scan"] and len(argv) <= 2:
        root = argv[1] if len(argv) == 2 else ROOT
        found = scan(root)
        for f in found:
            print(f)
        print(f"version: {len(found)} finding(s)")
        return 1 if found else 0
    if not argv:
        print(usage, file=sys.stderr)
        return 2
    cmd, args = argv[0], argv[1:]
    if cmd in ("check", "ere"):
        if not args or args[0] not in FORMS or (cmd == "ere" and len(args) != 1) or (cmd == "check" and len(args) < 2):
            print(usage + " (forms: " + ", ".join(FORMS) + ")", file=sys.stderr)
            return 2
        if cmd == "ere":
            print(FORMS[args[0]])
            return 0
        bad = [v for v in args[1:] if not ok(v, args[0])]
        for v in bad:
            print(f"version '{v}' is not {DESCRIBE[args[0]]}", file=sys.stderr)
        return 1 if bad else 0
    if cmd in ("default", "base") and len(args) <= 1:
        try:
            v = default(args[0] if args else None)
        except (OSError, ValueError) as e:
            print(f"version.py: {e}", file=sys.stderr)
            return 1
        print(v[: -len("-SNAPSHOT")] if cmd == "base" else v)
        return 0
    print(usage, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
