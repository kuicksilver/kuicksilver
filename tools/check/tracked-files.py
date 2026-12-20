#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""What the repository tracks holds no build cache and no local home path. A Python run of the checks writes
tools/check/__pycache__/*.pyc, whose bytes name the absolute path of the checkout it ran in; `git add -A` once committed
them (dropped from the history before a push). build-paths.py looks at built artifacts and site-paths.sh at the site's
sources; this looks at every tracked file. Findings:
  cache      a tracked `*.pyc` or `*.pyo`, anything under a `__pycache__/` directory, or a `.DS_Store`, anywhere;
  binary     a tracked file under tools/ with a NUL byte in its first 8 KiB, outside the fuzz inputs that are binary by
             nature (tools/fuzz/corpus/, tools/fuzz/ksl/seeds/): tools/ holds scripts and text data;
  home path  a tracked file, text or binary, that names a home directory: `/Users/<name>/`, `/home/<name>/` or
             `<drive>:\\Users\\<name>\\` (also with `/`, in any case), not after a letter, digit, `}`, `)` or `$` (so
             `$tmp/home/x/` is a fixture's directory, not a home), unless <name> is a placeholder the tests use
             (tools/check/privacy.py's GENERIC: someone, builder, runner, user, ...);
  local name a tracked file that names, in any case, a name tools/check/privacy.py looks for (names_rx: a configured
             name anywhere, a name of the machine as a word) at scan time (the
             user and host names of this machine, `git config --get-all kuicksilver.privacy.names`, KSL_PRIVACY_NAMES;
             a space in one matches ' ', '.', '_', '-' or nothing): never written anywhere, so a finding names only the
             file and line.
The matcher is privacy.py's, which the pre-push hook and build-paths.py share.
Usage: tracked-files.py [root]   (exit 1 on any finding)
"""
import importlib.util
import os
import re
import subprocess
import sys

sys.dont_write_bytecode = True  # no __pycache__ in the tree


def _privacy():
    """tools/check/privacy.py: the one matcher of names and home directories (the pre-push hook, build-paths.py)."""
    spec = importlib.util.spec_from_file_location("ksl_privacy", os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                                            "privacy.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BINARY_OK = ("tools/fuzz/corpus/", "tools/fuzz/ksl/seeds/")
CACHE = re.compile(r"(?:^|/)(?:__pycache__/|\.DS_Store$)|\.py[co]$")


def main(argv):
    root = os.path.abspath(argv[0] if argv else os.path.join(os.path.dirname(__file__), "..", ".."))
    out = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, check=True).stdout
    files = [f for f in out.decode("utf-8", "surrogateescape").split("\0") if f]
    privacy = _privacy()
    local = privacy.names_rx()
    findings = []
    for f in files:
        if CACHE.search(f):
            findings.append(f"{f} | cache | a build cache is tracked: `git rm --cached` it (the root .gitignore ignores it)")
        path = os.path.join(root, f)
        if os.path.islink(path) or not os.path.isfile(path):
            continue
        with open(path, "rb") as fh:
            data = fh.read()
        if f.startswith("tools/") and not f.startswith(BINARY_OK) and b"\0" in data[:8192]:
            findings.append(f"{f} | binary | a binary file under tools/ (scripts and text data only; fuzz inputs go under "
                            f"{' or '.join(BINARY_OK)})")
        for at, _ in privacy.homes(data)[:1]:
            line = data.count(b"\n", 0, at) + 1
            findings.append(f"{f}:{line} | home path | names a home directory of a real account: write a path relative "
                            "to the checkout, or a placeholder name (someone)")
        m = local.search(data) if local else None
        if m:
            line = data.count(b"\n", 0, m.start()) + 1
            findings.append(f"{f}:{line} | local name | names this machine's user or host, or a configured private name")
    for x in findings:
        print(x)
    print(f"tracked-files: {len(files)} file(s), {len(findings)} finding(s)", file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
