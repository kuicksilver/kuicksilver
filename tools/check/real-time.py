#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""Keeps real time out of what a test is to control (docs/process.md, "Repository checks"). Four counts, each per file:
  main      main sources: a clock or a dispatcher written into the code, TimeSource.Monotonic, Dispatchers.Default,
            Dispatchers.IO, GlobalScope. A test cannot replace it, so whatever waits there waits for the wall clock. A site
            that takes the test's when there is one is none: the marker behind `?:` in a statement that names
            RuntimeSeams or a `seams` (`seams?.dispatcher ?: Dispatchers.Default`), nor is the type
            TimeSource.Monotonic.ValueTimeMark. samples/ are applications and not looked at;
  poll      test sources: a loop that does nothing but `yield()` until something holds;
  clock     test sources: a read of the wall clock, TimeSource.Monotonic, System.nanoTime, currentTimeMillis;
  virtual   test sources, inside a virtualTest: the four markers of main, runBlocking, Thread.sleep, a real selector or socket
            (SelectorManager, aSocket, bindTcp, connectTcp, DatagramIo.open): virtual time passes meanwhile. Inside is the block of
            a call of virtualTest, or of a function of the source set that hands its block to one, and the body of a function
            on VirtualTestScope. Also anywhere in a test source: a test's dispatcher given to a component (`dispatcher =
            StandardTestDispatcher(..)`, a value made so, `seams.dispatcher`) by a call or block that does not give it the
            clock too (`seams`).
Import aliases are followed (`import kotlinx.coroutines.Dispatchers as D`, `import kotlin.time.TimeSource.Monotonic`);
comments and strings do not count, the code of a string template does. Not seen: a poll or a clock read behind a helper's
name (test-sleeps.py follows those that sleep), and the end of a wait that is only a withTimeout.
main is held by tools/check/clock-sites.lock, poll and clock by tools/check/real-time.lock: what was there when the check
came. Those counts only go down (--update lowers them, and moves one with a file Git takes for renamed or copied inside its
source set). virtual has no lock. Whatever is above needs a line in tools/check/real-time.allow, `<count> <path> | <how many> |
<reason>`, the reason saying why real time is meant there; one that is not used up is a finding.
Usage: real-time.py [--check | --update] [root]   (--check, the default, exits 1 on any finding)
"""
import importlib.util
import os
import re
import sys

sys.dont_write_bytecode = True  # no __pycache__ in the tree
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
import kotlin_scan as ks  # noqa: E402
_spec = importlib.util.spec_from_file_location("test_sleeps", os.path.join(here, "test-sleeps.py"))
ts = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ts)

CLOCK_LOCK, TEST_LOCK, ALLOW = "tools/check/clock-sites.lock", "tools/check/real-time.lock", "tools/check/real-time.allow"
KINDS = ("main", "poll", "clock", "virtual")
IMPORT = re.compile(r"^[ \t]*import[ \t]+([\w.]+)(?:[ \t]+as[ \t]+(\w+))?[ \t]*;?[ \t]*$", re.M)
# the simple name of a marker, and what it is when written in full
OBJECTS = {"TimeSource": "kotlin.time.TimeSource", "Dispatchers": "kotlinx.coroutines.Dispatchers"}
MEMBERS = {"kotlin.time.TimeSource.Monotonic": "TimeSource.Monotonic", "kotlinx.coroutines.Dispatchers.Default": "Dispatchers.Default",
           "kotlinx.coroutines.Dispatchers.IO": "Dispatchers.IO", "kotlinx.coroutines.GlobalScope": "GlobalScope"}
SITES = r"\bTimeSource\s*\.\s*Monotonic\b(?!\s*\.\s*ValueTimeMark)|\bDispatchers\s*\.\s*(?:Default|IO)\b|\bGlobalScope\b"
SITE = re.compile(SITES)
CLOCK = re.compile(r"\bTimeSource\s*\.\s*Monotonic\b(?!\s*\.\s*ValueTimeMark)|\bSystem\s*\.\s*nanoTime\b|\bcurrentTimeMillis\b")
IN_VIRTUAL = re.compile(SITES + r"|\brunBlocking\b(?=\s*[<({])|\bThread\s*\.\s*sleep\b|\b(?:SelectorManager|aSocket|bindTcp|connectTcp)\s*\("
                        r"|\bDatagramIo\s*\.\s*open\b")
SEAMED = re.compile(r"\b(?:RuntimeSeams|\w*[sS]eams\w*)\b.*\?:\s*$", re.S)
YIELD = r"(?:kotlinx\s*\.\s*coroutines\s*\.\s*)?yield\s*\(\s*\)"
TEST_DISPATCHER = r"(?:\b(?:Standard|Unconfined)TestDispatcher\s*\(|\bseams\s*\.\s*dispatcher\b)"


def source(root, path):
    """The blanked code of a file, its imports taken out and their aliases written out."""
    text = ks.read(root, path)
    code = ks.blank(text, templates=True)
    names = {}
    for fq, alias in IMPORT.findall(code):
        short = fq.rsplit(".", 1)[-1]
        if fq in MEMBERS and (alias or short) != MEMBERS[fq]:
            names[alias or short] = MEMBERS[fq]
        for simple, full in OBJECTS.items():
            if fq == full and alias:
                names[alias] = simple
        if alias and short in ("runBlocking", "SelectorManager", "aSocket", "yield"):
            names[alias] = short
    code = IMPORT.sub(lambda m: ks._blank(m.group(0)), code)
    for name, full in names.items():
        code = re.sub(rf"(?<![\w.]){name}\b(?!\s*=[^=])", full, code)
    return code


def statement_before(code, pos):
    """The code before pos back to the start of its statement: earlier lines too while a line goes on with an operator."""
    start = code.rfind("\n", 0, pos) + 1
    while start > 0:
        line = code[start:pos].lstrip()
        prev = code[code.rfind("\n", 0, start - 1) + 1:start - 1].rstrip()
        if not (line.startswith(("?:", "?.", ".")) or prev.endswith(("=", "?:", "(", ","))):
            break
        start = code.rfind("\n", 0, start - 1) + 1
    return code[start:pos]


def lines(code, positions):
    return [code.count("\n", 0, p) + 1 for p in positions]


def polls(code):
    """The loops that only yield: `while (..) yield()`, `while (..) { yield() }`, `do yield() while (..)`."""
    out = []
    for m in re.finditer(r"\bwhile\s*\(", code):
        end = ks._skip_group(code, m.end() - 1)
        if re.match(rf"\s*(?:{YIELD}|\{{\s*{YIELD}\s*\}})", code[end:end + 200]):
            out.append(m.start())
    return out + [m.start() for m in re.finditer(rf"\bdo\s*(?:{YIELD}|\{{\s*{YIELD}\s*\}})\s*while\b", code)]


def blocks(code, names):
    """(start, end) of the last lambda of every call of one of names."""
    out = []
    for m in re.finditer(r"(?<![\w.])(" + "|".join(map(re.escape, sorted(names))) + r")\b\s*(?=[({])", code):
        if re.search(r"\bfun\s+(?:<[^>]*>\s*)?$", code[max(0, m.start() - 80):m.start()]):
            continue
        i = m.end()
        if code[i] == "(":
            i = ks._skip_group(code, i)
            while i < len(code) and code[i] in " \t":
                i += 1
        if i < len(code) and code[i] == "{":
            out.append((i, ks._skip_group(code, i)))
    return out


def virtual(files):
    """{path: positions} of what may not be inside a virtual test. files: {path: code} of the test sources."""
    sets = {}
    for f in files:
        sets.setdefault(ks.test_set(f), []).append(f)
    found = {}
    for members in sets.values():
        shared, own = {"virtualTest"}, {f: set() for f in members}
        bodies = {f: ks.function_bodies(files[f]) for f in members}
        while True:  # a function that takes a block and calls virtualTest (or such a function) hands it on
            grown = False
            for f in members:
                code = files[f]
                names = shared | own[f]
                for name, start, end in bodies[f]:
                    head_at = code.rfind("fun", 0, start)
                    head = code[code.rfind("\n", 0, head_at) + 1:start]
                    if name in names or "->" not in head or name in ts.NOT_HELPERS:
                        continue
                    if any(start <= a < end for a, _ in blocks(code, names)):
                        (own[f] if re.search(r"\bprivate\b", head) else shared).add(name)
                        grown = True
            if not grown:
                break
        for f in members:
            code = files[f]
            inside = blocks(code, shared | own[f])
            inside += [(s, e) for _, s, e in bodies[f] if re.search(r"\bVirtualTestScope\s*\.\s*\w+\s*\($", code[:code.find("(", code.rfind("fun", 0, s)) + 1][-120:])]
            hits = {m.start() for m in IN_VIRTUAL.finditer(code) if any(a < m.start() < b for a, b in inside)}
            hits |= set(half_given(code))
            if hits:
                found[f] = sorted(hits)
    return found


def half_given(code):
    """A test's dispatcher given without its clock."""
    made = re.findall(rf"\bva[lr]\s+(\w+)(?:\s*:\s*\w+)?\s*=\s*{TEST_DISPATCHER}", code)
    value = TEST_DISPATCHER + ("".join(rf"|\b{re.escape(n)}\b(?!\s*[.(])" for n in made))
    out = []
    for m in re.finditer(rf"(?<!val )(?<!var )\bdispatcher\s*=\s*(?:{value})", code):
        # the call or block around it
        depth, i = 0, m.start() - 1
        while i >= 0 and not (code[i] in "({" and depth == 0):
            depth += {")": 1, "}": 1, "(": -1, "{": -1}.get(code[i], 0)
            i -= 1
        around = code[i:ks._skip_group(code, i)] if i >= 0 else ""
        if not re.search(r"\bseams\b(?!\s*\.\s*dispatcher)", around):
            out.append(m.start())
    return out


def measure(root):
    """{(kind, path): lines}"""
    out, tests = {}, {}
    for f in ks.tracked(root):
        if not f.endswith(".kt") or f.startswith("samples/"):
            continue
        if ks.test_set(f):
            code = tests[f] = source(root, f)
            found = {"poll": polls(code), "clock": [m.start() for m in CLOCK.finditer(code)]}
        elif ks.MAIN_SET.match(f):
            code = source(root, f)
            found = {"main": [m.start() for m in SITE.finditer(code) if not SEAMED.search(statement_before(code, m.start()))]}
        else:
            continue
        for kind, at in found.items():
            if at:
                out[kind, f] = lines(code, at)
    for f, at in virtual(tests).items():
        out["virtual", f] = lines(tests[f], at)
    return out


def group(key):
    m = ks.MAIN_SET.match(key.split(" ", 1)[1]) or ks.TEST_SET.match(key.split(" ", 1)[1])
    return key.split(" ", 1)[0], m.group("module"), m.group("set")


def read_allow(path):
    """{key: (how many, reason, line)} and the findings about its form."""
    rows, bad = {}, []
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            for i, line in enumerate(fh, 1):
                if line.startswith("#") or not line.strip():
                    continue
                parts = [p.strip() for p in line.split("|", 2)]
                if len(parts) != 3 or parts[0].split(" ")[0] not in KINDS or not parts[1].isdigit() or parts[1] == "0" \
                        or len(parts[2].split()) < 3 or parts[0] in rows:
                    bad.append(f"{ALLOW}:{i} | allow | one line a file, `<{'|'.join(KINDS)}> <path> | <how many> | <reason>`")
                else:
                    rows[parts[0]] = (int(parts[1]), parts[2], i)
    return rows, bad


ADVICE = {
    "main": "take the test's when there is one (`seams?.dispatcher ?: ...`, RuntimeSeams in kuicksilver-tls)",
    "poll": "wait for the event itself (a CompletableDeferred, a channel, a state flow)",
    "clock": "let the test control the time (virtualTest, steppedTest)",
    "virtual": "virtual time passes while that works: take it out, give `seams` whole, or use steppedTest",
}


def main(argv):
    update = "--update" in argv
    args = [a for a in argv if a not in ("--update", "--check")]
    root = os.path.abspath(args[0] if args else os.path.join(here, "..", ".."))
    at = {f"{k} {f}": ls for (k, f), ls in measure(root).items()}
    allow, findings = read_allow(os.path.join(root, ALLOW))
    lock, first = {}, []
    for name, kinds in ((CLOCK_LOCK, ("main",)), (TEST_LOCK, ("poll", "clock"))):
        path = os.path.join(root, name)
        if not os.path.exists(path):
            first += kinds
        for key, (n, _) in ts.read_table(path, "\t").items():
            lock[key if len(kinds) > 1 else f"main {key}"] = int(n)
    # what the allowlist covers is no part of the ratchet
    over = {k: len(ls) for k, ls in at.items() if not k.startswith("virtual ")}
    now = {k: max(0, n - allow.get(k, (0,))[0]) for k, n in over.items()}
    moved = ts.sources(root)
    pairs = {f"{k} {new}": {f"{k} {old}" for old in olds} for new, olds in moved.items() for k in KINDS}
    new = {}
    for kinds in (("main",), ("poll", "clock")):
        mine = [{k: v for k, v in d.items() if k.split(" ")[0] in kinds} for d in (now, lock)]
        new.update(ts.ratchet(*mine, (), all(k in first for k in kinds), pairs, group=group))
    if update:
        for name, kinds, what in (
                (CLOCK_LOCK, ("main",), "Clocks and dispatchers written into the main sources (TimeSource.Monotonic, Dispatchers.Default, Dispatchers.IO,\n"
                 "# GlobalScope) where no RuntimeSeams replaces them, tools/check/real-time.py: <path>\\t<count>."),
                (TEST_LOCK, ("poll", "clock"), "Loops that only yield (poll) and reads of the wall clock (clock) per test file, tools/check/real-time.py:\n"
                 "# <kind> <path>\\t<count>.")):
            rows = sorted((k.split(" ", 1)[1] if len(kinds) == 1 else k, n) for k, n in new.items() if k.split(" ")[0] in kinds)
            with open(os.path.join(root, name), "w", encoding="utf-8") as fh:
                fh.write(f"# {what} The counts only go down;\n# --update moves one with a renamed or split file inside its source set.\n")
                fh.writelines(f"{k}\t{n}\n" for k, n in rows)
            print(f"real-time: wrote {len(rows)} files, {sum(n for _, n in rows)} places to {name}", file=sys.stderr)
        return 0
    for key in sorted(set(at) | set(lock)):
        kind, path = key.split(" ", 1)
        n, had, may = len(at.get(key, ())), lock.get(key, 0), allow.get(key, (0,))[0]
        where = ",".join(map(str, at.get(key, ())))
        if n > had + may:
            if new.get(key, 0) + may >= n:
                findings.append(f"{path} | moved | {kind}: {n}, the lock says {had}; Git takes it for a rename or copy of a file that has "
                                "as many fewer: run real-time.py --update")
            else:
                findings.append(f"{path}:{where} | {kind} | {n}, allowed {had + may}: {ADVICE[kind]}, or give the reason in {ALLOW}")
        elif n < had + may:
            findings.append(f"{path} | lower | {kind}: {n}, allowed {had + may}: " +
                            (f"lower its line in {ALLOW}" if n < may else "run real-time.py --update to keep the gain"))
    for key, (may, _, line) in sorted(allow.items()):
        if key not in at and key not in lock:
            findings.append(f"{ALLOW}:{line} | allow | nothing of that kind there (or the file is gone): remove the line")
    for x in findings:
        print(x)
    totals = ", ".join(f"{k} {sum(len(ls) for key, ls in at.items() if key.startswith(k + ' '))}" for k in KINDS)
    print(f"real-time: {totals}; {len(findings)} finding(s)", file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
