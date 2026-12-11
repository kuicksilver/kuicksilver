#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Translated landing pages against the English quickstart: every docs/site/landing-<code>.html names, in its license
# comment, the SHA-256 of docs/guide/quickstart.md it was last checked against (`en-quickstart: <hex>`). When the
# quickstart changes, this fails until each translation is checked and its hash updated (--print shows the current one).
# Usage: tools/check/translations.py [--print] [root]
import hashlib, os, re, sys

args = [a for a in sys.argv[1:] if a != "--print"]
root = args[0] if args else os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
with open(os.path.join(root, "docs", "guide", "quickstart.md"), "rb") as f:
    current = hashlib.sha256(f.read()).hexdigest()
if "--print" in sys.argv:
    print(current); sys.exit(0)
site = os.path.join(root, "docs", "site")
pages = sorted(p for p in os.listdir(site) if re.fullmatch(r"landing-[A-Za-z-]+\.html", p)) if os.path.isdir(site) else []
problems = []
for p in pages:
    text = open(os.path.join(site, p), encoding="utf-8").read()
    m = re.search(r"\A<!--.*?en-quickstart: ([0-9a-f]{64}).*?-->", text, re.S)
    if not m:
        problems.append(f"docs/site/{p}: no `en-quickstart: <sha256>` line in its first comment")
    elif m.group(1) != current:
        problems.append(f"docs/site/{p}: written against another docs/guide/quickstart.md; check the translation, then set "
                        f"en-quickstart to {current}")
for line in problems:
    print(f"translations: {line}", file=sys.stderr)
print(f"translations: {len(pages)} page(s), {len(problems)} finding(s)")
sys.exit(1 if problems else 0)
