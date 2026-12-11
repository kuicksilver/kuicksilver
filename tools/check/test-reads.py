#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""The repository files the tests read are inputs of their test tasks (build-logic/src/main/kotlin/TestReads.kt).

A test that reads a guide (or another repository file) at run time, while Gradle does not know it, is skipped as up to
date, or taken from the build cache, after a change to that file alone: a guide that drifted from the code passes. Every
Kotlin file under a module's test source sets (kuicksilver-*/src/*Test*/) is scanned for a repository path given to
File(...), resolve(...), Path.of(...) or Paths.get(...) as a string literal: docs/..., samples/..., tools/... (except
tools/fuzz/, which kuicksilver.kmp declares from the fuzz target table), gradle/..., build-logic/... or a top-level
UPPER.md. Each one must be covered by a path TestReads.kt declares for that module (the path itself or a directory
above it). A declared path that does not exist, or a module that is not there, is a finding too.
Not seen: a path built from pieces ("docs/" + name), read through a variable or a resource, or read by a script a test
starts.
Usage: test-reads.py [root]   (exit 1 on any finding)
"""
import os
import re
import sys

root = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", ".."))
DECL = "build-logic/src/main/kotlin/TestReads.kt"
READ = re.compile(r'\b(?:File|resolve|Path\.of|Paths\.get)\((?:[^()"]*,\s*)?"((?:docs|samples|tools|gradle|build-logic)/[^"$]*|[A-Z][A-Z_-]*\.md)"')
ENTRY = re.compile(r'"(:[\w-]+)"\s+to\s+listOf\(([^)]*)\)')

findings = []
try:
    decl_text = open(os.path.join(root, DECL)).read()
except OSError:
    sys.exit(f"test-reads: {DECL} is missing")
declared = {m.group(1): re.findall(r'"([^"]+)"', m.group(2)) for m in ENTRY.finditer(decl_text)}
if not declared:
    findings.append(f"{DECL}: no entry read (the pattern `\":module\" to listOf(\"path\", ...)` drifted)")
for module, paths in sorted(declared.items()):
    if not os.path.isdir(os.path.join(root, module[1:])):
        findings.append(f"{DECL}: {module} is no module directory")
    for p in paths:
        if not os.path.exists(os.path.join(root, p)):
            findings.append(f"{DECL}: {module} declares {p}, which does not exist")

seen = 0
for module in sorted(d for d in os.listdir(root) if d.startswith("kuicksilver-") and os.path.isdir(os.path.join(root, d, "src"))):
    src = os.path.join(root, module, "src")
    for sourceset in sorted(os.listdir(src)):
        if "Test" not in sourceset:
            continue
        for dirpath, _, names in os.walk(os.path.join(src, sourceset)):
            for name in sorted(names):
                if not name.endswith(".kt"):
                    continue
                path = os.path.join(dirpath, name)
                rel = os.path.relpath(path, root)
                for no, line in enumerate(open(path, encoding="utf-8"), 1):
                    if line.lstrip().startswith(("//", "*", "/*")):
                        continue
                    for m in READ.finditer(line):
                        read = m.group(1).rstrip("/")
                        if read.startswith("tools/fuzz/"):
                            continue
                        seen += 1
                        if not any(read == d or read.startswith(d.rstrip("/") + "/") for d in declared.get(":" + module, [])):
                            findings.append(f"{rel}:{no}: reads {read}, which {DECL} does not declare for :{module}")
for f in findings:
    print(f"test-reads: {f}")
print(f"test-reads: {seen} read(s) of repository files by tests, {sum(map(len, declared.values()))} declared path(s), "
      f"{len(findings)} finding(s)")
sys.exit(1 if findings else 0)
