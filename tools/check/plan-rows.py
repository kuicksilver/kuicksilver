#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""Every row of the endpoint-selection table has a row of the plan test. docs/spec/endpoint-selection.md says where a
request, a WebSocket and a WebTransport session connect, one table row per case (`| A2 | ...`), and ConnectionPlanTest
asserts it, each of its rows naming the table row first (`Row("A2 Auto, ...", ...)`). Findings: a table row with no
plan row; a plan row whose id is neither a row of the table nor a failure kind of the spec (`| LC, lost ... |`); an id
the table has twice. Usage: plan-rows.py [<repo root>]"""
import re
import sys
from pathlib import Path

SPEC = "docs/spec/endpoint-selection.md"
PLAN = "kuicksilver-ktor-client/src/commonTest/kotlin/io/kuicksilver/ktor/client/ConnectionPlanTest.kt"
TABLE_ROW = re.compile(r"^\| ([A-Z][0-9]+) \|", re.M)
KIND_ROW = re.compile(r"^\| ([A-Z]{2}), ", re.M)
PLAN_ROW = re.compile(r'\bRow\(\s*"([A-Z][A-Z0-9]*) ')


def code_only(src):
    """[src] with its comments dropped and every string literal blanked except a `Row(` id's: a `Row("X1 ...")` in a
    comment or inside another string is no plan row (rv-plat12 n1)."""
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            depth, i = 1, i + 2  # Kotlin block comments nest
            while i < n and depth:
                if src.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif src.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
            out.append(" ")
        elif c == '"':
            raw = src.startswith('"""', i)
            q = '"""' if raw else '"'
            j = i + len(q)
            while j < n and not src.startswith(q, j):
                j += 2 if (not raw and src[j] == "\\") else 1
            body = src[i + len(q):j]
            keep = re.search(r"\bRow\(\s*$", "".join(out[-64:])) is not None and not raw
            out.append('"' + (body if keep else "") + '"')
            i = j + len(q)
        else:
            out.append(c)
            i += 1
    return "".join(out)


def section(text, heading):
    """The text under [heading] up to the next heading of its level."""
    m = re.search(r"^## " + re.escape(heading) + r"\s*$", text, re.M)
    if not m:
        return ""
    end = re.search(r"^## ", text[m.end():], re.M)
    return text[m.end():m.end() + end.start()] if end else text[m.end():]


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    spec = (root / SPEC).read_text()
    plan = (root / PLAN).read_text()
    table = TABLE_ROW.findall(section(spec, "The table"))
    kinds = set(KIND_ROW.findall(section(spec, "Failure kinds")))
    rows = PLAN_ROW.findall(code_only(plan))
    findings = []
    if not table:
        findings.append(f"{SPEC} | no table rows under '## The table'")
    for rid in sorted({r for r in table if table.count(r) > 1}):
        findings.append(f"{SPEC} | {rid} | the table has this id {table.count(rid)} times")
    for rid in dict.fromkeys(table):
        if rid not in rows:
            findings.append(f"{SPEC} | {rid} | no row of ConnectionPlanTest names it: add one ({PLAN})")
    for rid in dict.fromkeys(rows):
        if rid not in table and rid not in kinds:
            findings.append(f"{PLAN} | {rid} | a plan row names no row of the table nor a failure kind of {SPEC}")
    for f in findings:
        print(f)
    print(f"plan-rows: {len(set(table))} table row(s), {len(rows)} plan row(s), {len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
