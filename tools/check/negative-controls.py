#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""Every `negative_*` test is either a security check's control, listed in docs/spec/threat-model.md, or one the lock
says is not: tools/check/negative-controls.lock.

A test named `negative_<what>` is a negative control: it fails when the check it covers (a refusal, a limit, a
validation) is removed (CONTRIBUTING.md, "Tests"). The controls of security checks are listed in the threat model; the
others (a regression's control, a protocol check that guards no asset) are listed in the lock, one name per line, so
the choice is made once, in the commit that adds the test, and is a line a reviewer reads: a security control left out
of the threat model shows up as a new line of the lock.
  unlisted  a `negative_*` test the threat model does not name and the lock does not list: name it in the threat model
            at its threat (section 3) or in the release gate's checklist (section 5); if it guards no security check,
            run --update and commit the lock with the test;
  stale     a lock line whose test is gone, or that the threat model names now: run --update.
The tests are the @Test and @FuzzTest functions of every test source set (kotlin_scan.py; an @Ignore'd or @Disabled one
counts too: a disabled control is still a name the documents use) and the C tests' SECTION("negative_...") of
kuicksilver-native/src/c/test. Names are compared bare, as the threat model cites them; a name it lists with a trailing
`*` or `_` (`negative_ech_config_*`) covers every test that starts with it. That the names the threat model lists exist
is doc-refs.sh's check.
Not seen: whether a control the lock lists guards a security check after all (review); a negative control not named
`negative_`.
Usage: negative-controls.py [--check | --update] [root]   (--check, the default, exits 1 on any finding)
"""
import os
import re
import sys

sys.dont_write_bytecode = True  # no __pycache__ in the tree
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kotlin_scan as ks  # noqa: E402

LOCK = "tools/check/negative-controls.lock"
THREAT_MODEL = "docs/spec/threat-model.md"
C_TESTS = re.compile(r"^kuicksilver-native/src/c/test/[^/]+\.c$")
C_SECTION = re.compile(r'\bSECTION\(\s*"(negative_[A-Za-z0-9_]+)"')
LISTED = re.compile(r"\b(negative_[A-Za-z0-9_]+\*?)")
HEADER = ("# The negative_* tests that are no security check's control, so the threat model does not list them\n"
          "# (tools/check/negative-controls.py). One name per line; regenerate with --update in the commit that adds one.\n")


def controls(root):
    """The bare names of every negative_* test of the tree."""
    names = set()
    for f in ks.tracked(root):
        if C_TESTS.match(f):
            names.update(C_SECTION.findall(ks.read(root, f)))
            continue
        if not ks.test_set(f):
            continue
        text = ks.read(root, f)
        if "negative_" not in text:
            continue
        for t in ks.tests_in(ks.blank(text), text):
            if t["fun"] and t["name"].startswith("negative_"):
                names.add(t["name"])
    return names


def listed(root):
    """(exact names, prefixes) the threat model lists."""
    try:
        text = open(os.path.join(root, THREAT_MODEL), encoding="utf-8").read()
    except OSError:
        sys.exit(f"negative-controls: {THREAT_MODEL} is missing")
    exact, prefixes = set(), set()
    for name in LISTED.findall(text):
        if name.endswith(("*", "_")):
            prefixes.add(name.rstrip("*"))
        else:
            exact.add(name)
    return exact, prefixes


def read_lock(path):
    if not os.path.exists(path):
        return set()
    with open(path, encoding="utf-8") as fh:
        return {line.strip() for line in fh if line.strip() and not line.startswith("#")}


def main(argv):
    update = "--update" in argv
    args = [a for a in argv if a not in ("--update", "--check")]
    if len(args) > 1 or any(a.startswith("-") for a in args):
        print("usage: negative-controls.py [--check | --update] [root]", file=sys.stderr)
        return 2
    root = os.path.abspath(args[0] if args else os.path.join(os.path.dirname(__file__), "..", ".."))
    names = controls(root)
    exact, prefixes = listed(root)

    def in_threat_model(n):
        return n in exact or any(n.startswith(p) for p in prefixes)

    unlisted = {n for n in names if not in_threat_model(n)}
    lock_path = os.path.join(root, LOCK)
    lock = read_lock(lock_path)
    if update:
        with open(lock_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(HEADER)
            for n in sorted(unlisted):
                fh.write(n + "\n")
        print(f"negative-controls: {len(names)} negative_* tests, {len(names) - len(unlisted)} in {THREAT_MODEL}; wrote "
              f"{len(unlisted)} to {LOCK} ({len(unlisted - lock)} added, {len(lock - unlisted)} removed)", file=sys.stderr)
        return 0
    findings = []
    for n in sorted(unlisted - lock):
        findings.append(f"unlisted | {n}: name it in {THREAT_MODEL} if it is a security check's control; otherwise run "
                        "negative-controls.py --update and commit the lock with the test")
    for n in sorted(lock - unlisted):
        why = f"{THREAT_MODEL} names it now" if n in names else "no negative_* test of this name"
        findings.append(f"stale | {n}: {why}; run negative-controls.py --update")
    for x in findings:
        print(x)
    print(f"negative-controls: {len(names)} negative_* tests, {len(names) - len(unlisted)} in {THREAT_MODEL}, "
          f"{len(lock)} in {LOCK}, {len(findings)} finding(s)", file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
