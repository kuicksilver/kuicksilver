#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""The keep rules docs/guide/troubleshooting.md lists are the rules the libraries ship. A build that ignores consumer rules
from dependencies copies them from that page verbatim ("As of 0.3.0 they are the two blocks below ..."), so a rule added
to a module's consumer-rules.pro (an Android 7 block that keeps a helper out of R8's inlining, a JNI name) and not to the
page is lost in exactly the builds that read the page, and a rule the page keeps after the module dropped it is dead text.

Read: every tracked `<module>/consumer-rules.pro` and every ```proguard block of the troubleshooting page. A rule is a line
that starts with `-` and, when it (or the next line of code) opens a `{`, the lines up to the `}` that closes it; compared with comments left out,
each line stripped and every run of whitespace one space. Findings:
  - a rule of a consumer-rules.pro that no proguard block of the page holds (`missing`);
  - a rule of the page that no consumer-rules.pro holds (`not shipped`), or that the page lists twice;
  - a count the page states that is not the count of the rules: "the <n> blocks below (`kuicksilver-native`" (the rules
    of kuicksilver-native/consumer-rules.pro), "<n> blocks that keep helpers out of R8's inlining" and "The <n> Android 7
    blocks" (the `-keepclassmembers` rules with `allowshrinking`, the Android 7 ones, of every module); each phrase must
    be on the page, every occurrence of it is checked, a number in words (one to twelve) or digits.
Usage: keep-rules-doc.py [root]   (exit 1 on any finding)
"""
import os
import re
import subprocess
import sys

DOC = "docs/guide/troubleshooting.md"
RULES = re.compile(r"^[^/]+/consumer-rules\.pro$")
WORDS = {w: i for i, w in enumerate("zero one two three four five six seven eight nine ten eleven twelve".split())}
NUM = r"(\d+|" + "|".join(WORDS) + r")"
COUNTS = (  # (pattern on the page, which rules it counts, what that is)
    (r"\b[Tt]he " + NUM + r" blocks below \(`kuicksilver-native`", "native", "the rules of kuicksilver-native/consumer-rules.pro"),
    (r"\b" + NUM + r" blocks that keep helpers out of R8's inlining", "art7", "the Android 7 rules (-keepclassmembers with allowshrinking)"),
    (r"\b[Tt]he " + NUM + r" Android 7 blocks", "art7", "the Android 7 rules (-keepclassmembers with allowshrinking)"),
)


def rules_of(lines, first):
    """[(line number, normalized rule)] of proguard text; first: the number of lines[0]."""
    out, i = [], 0
    while i < len(lines):
        text = lines[i].split("#", 1)[0].strip()
        if not text.startswith("-"):
            i += 1
            continue
        at, body = first + i, [" ".join(text.split())]
        depth = text.count("{") - text.count("}")
        if depth == 0 and "{" not in text:  # the class specification's `{` may open on a later line
            j = i + 1
            while j < len(lines) and not lines[j].split("#", 1)[0].strip():
                j += 1
            nxt = lines[j].split("#", 1)[0].strip() if j < len(lines) else ""
            if nxt.startswith("{"):
                i = j
                body[0] += " " + " ".join(nxt.split())  # compared as if on the rule's line
                depth = nxt.count("{") - nxt.count("}")
        while depth > 0 and i + 1 < len(lines):
            i += 1
            t = lines[i].split("#", 1)[0].strip()
            if t:
                body.append(" ".join(t.split()))
            depth += t.count("{") - t.count("}")
        out.append((at, "\n".join(body)))
        i += 1
    return out


def doc_blocks(text):
    """[(line number, normalized rule)] of the ```proguard blocks of a Markdown page."""
    out, lines, i = [], text.split("\n"), 0
    while i < len(lines):
        if re.match(r"^\s*```proguard\s*$", lines[i]):
            j = i + 1
            while j < len(lines) and not re.match(r"^\s*```\s*$", lines[j]):
                j += 1
            out += rules_of(lines[i + 1:j], i + 2)
            i = j
        i += 1
    return out


def number(s):
    return int(s) if s.isdigit() else WORDS[s]


def main(argv):
    root = os.path.abspath(argv[0] if argv else os.path.join(os.path.dirname(__file__), "..", ".."))
    files = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, check=True).stdout.decode().split("\0")
    findings, shipped = [], []
    for f in sorted(x for x in files if RULES.match(x)):
        with open(os.path.join(root, f), encoding="utf-8") as fh:
            shipped += [(f, at, r) for at, r in rules_of(fh.read().split("\n"), 1)]
    with open(os.path.join(root, DOC), encoding="utf-8") as fh:
        page = fh.read()
    listed = doc_blocks(page)
    seen = {}
    for at, r in listed:
        if r in seen:
            findings.append(f"{DOC}:{at} | twice | the page lists this rule already at line {seen[r]}: {r.splitlines()[0]}")
        seen.setdefault(r, at)
    ours = {r for _, _, r in shipped}
    for f, at, r in shipped:
        if r not in seen:
            findings.append(f"{f}:{at} | missing | no ```proguard block of {DOC} lists this rule, which builds that ignore "
                            f"consumer rules copy from there: {r.splitlines()[0]}")
    for at, r in listed:
        if r not in ours:
            findings.append(f"{DOC}:{at} | not shipped | no consumer-rules.pro holds this rule (changed or dropped there?): "
                            f"{r.splitlines()[0]}")
    count = {"native": sum(1 for f, _, _ in shipped if f == "kuicksilver-native/consumer-rules.pro"),
             "art7": sum(1 for _, _, r in shipped
                         if r.startswith("-keepclassmembers") and "allowshrinking" in r.splitlines()[0])}
    flat = " ".join(page.split())
    for pattern, kind, what in COUNTS:
        ms = list(re.finditer(pattern, flat))
        if not ms:
            findings.append(f"{DOC} | count | the page no longer says /{pattern}/: state the count of {what} "
                            f"({count[kind]}) again, or change {os.path.basename(__file__)}")
        for m in ms:  # every occurrence: a second copy of the phrase must not keep an old count
            if number(m.group(1)) != count[kind]:
                findings.append(f"{DOC} | count | '{m.group(0)}' says {number(m.group(1))}, but there are {count[kind]}: "
                                f"{what}")
    for x in findings:
        print(x)
    print(f"keep-rules-doc: {len(shipped)} shipped rule(s), {len(listed)} on the page, {len(findings)} finding(s)",
          file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
