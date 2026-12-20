#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""Every `negative_*` test is either a security check's control, listed in docs/spec/threat-model.md (in its text, or
by section in tools/check/negative-controls.sections), or one the lock says is not: tools/check/negative-controls.lock.

A test named `negative_<what>` is a negative control: it fails when the check it covers (a refusal, a limit, a
validation) is removed (CONTRIBUTING.md, "Tests"). The controls of security checks are listed in the threat model; the
others (a regression's control, a protocol check that guards no asset) are listed in the lock, one name per line, so
the choice is made once, in the commit that adds the test, and is a line a reviewer reads: a security control left out
of the threat model shows up as a new line of the lock. The rule holds the other way too: what the threat model lists
as a control is a test. A control the threat model's text does not discuss is a line `<section> <name>` of
tools/check/negative-controls.sections (sorted by name, so a reclassification is a one-line diff); --update writes them
out as docs/spec/threat-model-controls.md, by section and then by test class, and puts the count at the end of each
section of the threat model ("N further controls: see [controls §x](...)").
  unlisted  a `negative_*` test the threat model does not name, the sections file does not place and the lock does not
            list: name it in the threat model at its threat (section 3) or in the release gate's checklist (section 5),
            or give it its section in the sections file; if it guards no security check, run --update and commit the
            lock with the test;
  stale     a lock line whose test is gone, or that the threat model names now; the appendix or a section's count line
            out of date with the sections file: run --update;
  no test   a name the threat model or the sections file lists that is no test, or a listed prefix that covers none:
            name the test that is there, or mark the entry, right after the name, with a parenthesis that says so: `(no
            test yet: <what is missing>)` for a gap, `(no test of this name: <what covers it>)` for a control checked
            another way (a script, a test of another name);
  marked    a name marked so that is a test after all: drop the marker;
  class     a name the threat model qualifies with a class (`FooTest.negative_x`, or `.negative_y` after it on the same
            line) that this class does not declare: name the class that does;
  sections  a sections line that is malformed, out of order, a second line of one name, a section the threat model has
            no heading for, or a name the threat model's text names already.
The tests are the @Test and @FuzzTest functions of every test source set (kotlin_scan.py; an @Ignore'd or @Disabled one
counts too: a disabled control is still a name the documents use) and, in the C tests (kuicksilver-native/src/c/test),
every string literal outside comments that starts with a name `negative_<what>` (the label of a SECTION, a CHECK, an
EXPECT_FAIL or a table row: the name runs up to the first character that is no letter, digit or `_`). Names are
compared bare, as the threat model cites them; a name it lists with a trailing `*` or `_` (`negative_ech_config_*`)
covers every test that starts with it. A test's class is the outermost class or object around it (a C test's, its file).
Not seen: whether a control the lock lists guards a security check after all (review); a negative control not named
`negative_`; a C label built at run time.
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
SECTIONS = "tools/check/negative-controls.sections"
APPENDIX = "docs/spec/threat-model-controls.md"
HEADING = re.compile(r"^(#{3,4}) (?:<a id=\"[^\"]*\"></a>)?(3\.\d+[a-z]?(?:\.\d+)?) (.+)$", re.M)
COUNT_LINE = re.compile(r"^- \*\*Negative controls by name:\*\* .*$\n?", re.M)
QUALIFIED = re.compile(r"(?<![A-Za-z0-9_])([A-Z][A-Za-z0-9]*)\.([a-z][A-Za-z0-9_]*\*?)|(?<=`)\.([a-z][A-Za-z0-9_]*\*?)"
                       r"|`(negative_[A-Za-z0-9_]+\*?)` — ((?:`(?:[a-z0-9]+\.)*[A-Z][A-Za-z0-9]*`/?)+)")
SECTION_LINE = re.compile(r"^(3\.\d+[a-z]?(?:\.\d+)?) (negative_[A-Za-z0-9_]+)$")
C_TESTS = re.compile(r"^kuicksilver-native/src/c/test/[^/]+\.c$")
C_LABEL = re.compile(r"negative_[A-Za-z0-9_]+")
LISTED = re.compile(r"\b(negative_[A-Za-z0-9_]+\*?)(?=`?(\s*\(([^()]*)\))?)")   # a lookahead: names inside the parenthesis count too
MARKERS = ("no test yet", "no test of this name")
HEADER = ("# The negative_* tests that are no security check's control, so the threat model does not list them\n"
          "# (tools/check/negative-controls.py). One name per line; regenerate with --update in the commit that adds one.\n")


def controls(root):
    """{bare name: (outermost classes, every enclosing class)} of every negative_* test of the tree; a C label's class
    is its file."""
    names = {}

    def add(name, outer, every):
        o, e = names.setdefault(name, (set(), set()))
        o.add(outer)
        e.update(every)
    for f in ks.tracked(root):
        if C_TESTS.match(f):
            for n in c_labels(ks.read(root, f)):
                add(n, os.path.basename(f), {os.path.basename(f)})
            continue
        if not ks.test_set(f):
            continue
        text = ks.read(root, f)
        if "negative_" not in text:
            continue
        for t in ks.tests_in(ks.blank(text), text):
            if t["fun"] and t["name"].startswith("negative_"):
                classes = [fr.name for fr in t["stack"] if fr.kind in ("class", "object", "interface") and fr.name]
                stem = os.path.basename(f).rsplit(".", 1)[0]
                add(t["name"], classes[0] if classes else stem, set(classes) or {stem})
    return names


def c_labels(text):
    """The negative_* names that start a string literal of C source text, comments skipped."""
    out, i, n = set(), 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            if c == '"':
                m = C_LABEL.match(text, i + 1, j)
                if m:
                    out.add(m.group(0))
            i = j + 1
        else:
            i += 1
    return out


def threat_model(root):
    try:
        return open(os.path.join(root, THREAT_MODEL), encoding="utf-8").read()
    except OSError:
        sys.exit(f"negative-controls: {THREAT_MODEL} is missing")


def listed(text):
    """(exact names, prefixes, marked names) the threat model's text lists; a marked name is followed by a parenthesis
    that says it has no test (MARKERS)."""
    exact, prefixes, marked = set(), set(), set()
    for m in LISTED.finditer(text):
        name = m.group(1)
        if name.endswith(("*", "_")):
            prefixes.add(name.rstrip("*"))
        else:
            exact.add(name)
            if m.group(3) is not None and any(k in m.group(3) for k in MARKERS):
                marked.add(name)
    return exact, prefixes, marked


def read_lock(path):
    if not os.path.exists(path):
        return set()
    with open(path, encoding="utf-8") as fh:
        return {line.strip() for line in fh if line.strip() and not line.startswith("#")}


def headings(text):
    """{section number: (heading level, title)} of the threat model's section 3, in their order."""
    return {m.group(2): (len(m.group(1)), m.group(3)) for m in HEADING.finditer(text)}


def anchor(sec):
    return "s" + sec.replace(".", "-")


def read_sections(root, findings):
    """{name: section} of the sections file; its problems go to findings."""
    out, prev = {}, ""
    path = os.path.join(root, SECTIONS)
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.rstrip("\n")
            if not line.strip() or line.startswith("#"):
                continue
            m = SECTION_LINE.match(line)
            if not m:
                findings.append(f"sections | {SECTIONS}:{n}: not `<section> negative_<name>`: {line!r}")
                continue
            sec, name = m.groups()
            if name in out:
                findings.append(f"sections | {SECTIONS}:{n}: {name} has a line already")
            elif name < prev:
                findings.append(f"sections | {SECTIONS}:{n}: {name} is out of order (the lines are sorted by name)")
            out[name], prev = sec, max(prev, name)
    return out


def appendix(names, placed, heads):
    """The text of APPENDIX: each section's controls, by the outermost class of the test."""
    by_sec = {}
    for name, sec in placed.items():
        for cls in sorted(names[name][0]) if name in names else ["(no test)"]:
            by_sec.setdefault(sec, {}).setdefault(cls, []).append(name)
    out = ["<!--", "Copyright 2026 The Kuicksilver Authors", "SPDX-License-Identifier: Apache-2.0", "-->", "",
           "# Kuicksilver — threat model: negative controls by section", "",
           f"Generated by `tools/check/negative-controls.py --update` from `{SECTIONS}`; do not edit it by hand.",
           "", "The `negative_*` tests that are controls of a section of the [threat model](threat-model.md) and that "
           "its text does not name: each fails when the check it covers is removed (CONTRIBUTING.md, \"Tests\"). They "
           "are grouped by the section and then by the test class (or C file) that declares them. To move a control to "
           f"another section, change its line in `{SECTIONS}` and run `--update`; the controls that are no security "
           "check's are in `tools/check/negative-controls.lock`.", ""]
    for sec in heads:
        if sec not in by_sec:
            continue
        level, title = heads[sec]
        classes = by_sec[sec]
        count = len({n for v in classes.values() for n in v})   # names, as the count line: one in two classes is one
        out += [f"{'#' * (level - 1)} <a id=\"{anchor(sec)}\"></a>{sec} {title}", "",
                f"<details><summary>{count} control{'s' if count != 1 else ''} in {len(classes)} test "
                f"class{'es' if len(classes) != 1 else ''}</summary>", ""]
        for cls in sorted(classes, key=str.lower):
            out.append(f"- `{cls}`: " + ", ".join(f"`{n}`" for n in sorted(classes[cls])))
        out += ["", "</details>", ""]
    return "\n".join(out)


def count_line(sec, count):
    return (f"- **Negative controls by name:** {count} further control{'s' if count != 1 else ''}: see "
            f"[controls §{sec}](threat-model-controls.md#{anchor(sec)}).\n")


def with_counts(text, placed):
    """The threat model with each section's count line where it belongs: the last line of the section's own text
    (before its first subsection), none for a section the sections file places nothing in."""
    counts = {}
    for sec in placed.values():
        counts[sec] = counts.get(sec, 0) + 1
    text = COUNT_LINE.sub("", text)
    heads = [(m.start(), m.group(2)) for m in HEADING.finditer(text)]
    ends = [m.start() for m in re.finditer(r"^#{1,6} ", text, re.M)]
    for start, sec in reversed(heads):
        if sec not in counts:
            continue
        end = next((e for e in ends if e > start), len(text))
        body = text[start:end].rstrip("\n")
        tail = "\n" if end < len(text) else ""
        text = text[:start] + body + "\n\n" + count_line(sec, counts[sec]) + tail + text[end:]
    return re.sub(r"\n{3,}(- \*\*Negative controls by name:\*\*)", r"\n\n\1", text)


def qualifier_findings(text, names):
    """A name the threat model qualifies with a class that does not declare it: `Class.negative_x`, `.negative_y` after
    a `Class.member` of the same line, or `negative_x` — `Class` (or `A`/`B`, each of which must declare it)."""
    out, test_classes = [], {c for v in names.values() for c in v[1]}
    for n, line in enumerate(text.split("\n"), 1):
        cls = None
        for m in QUALIFIED.finditer(line):
            if m.group(1):
                cls, name = m.group(1), m.group(2)
                classes = [cls]
                if cls not in test_classes and not name.startswith("negative_"):
                    cls = None   # `SocketChannel.write`: no test class, so no qualifier for what follows
            elif m.group(4):
                name, classes = m.group(4), re.findall(r"([A-Z][A-Za-z0-9]*)`", m.group(5))
            elif cls is None:
                continue
            else:
                name, classes = m.group(3), [cls]
            if not name.startswith("negative_"):
                continue
            if name.endswith(("*", "_")):
                hit = [k for k in names if k.startswith(name.rstrip("*"))]
            else:
                hit = [name] if name in names else []
            for c in classes:
                if hit and not any(c in names[k][1] for k in hit):
                    where = sorted({o for k in hit for o in names[k][0]})
                    out.append(f"class | {THREAT_MODEL}:{n}: {c} declares no test {name}; {', '.join(where)} does")
    return out


def main(argv):
    update = "--update" in argv
    args = [a for a in argv if a not in ("--update", "--check")]
    if len(args) > 1 or any(a.startswith("-") for a in args):
        print("usage: negative-controls.py [--check | --update] [root]", file=sys.stderr)
        return 2
    root = os.path.abspath(args[0] if args else os.path.join(os.path.dirname(__file__), "..", ".."))
    names = controls(root)
    text = threat_model(root)
    findings = []
    placed = read_sections(root, findings)
    heads = headings(text)
    exact, prefixes, marked = listed(text)

    def in_text(n):
        return n in exact or any(n.startswith(p) for p in prefixes)

    unlisted = {n for n in names if not in_text(n) and n not in placed}
    lock_path = os.path.join(root, LOCK)
    lock = read_lock(lock_path)
    app_path = os.path.join(root, APPENDIX)
    want_app = appendix(names, placed, heads) if placed else None
    want_text = with_counts(text, placed)
    if update:
        with open(lock_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(HEADER)
            for n in sorted(unlisted):
                fh.write(n + "\n")
        if want_app is not None:
            with open(app_path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(want_app)
        if want_text != text:
            with open(os.path.join(root, THREAT_MODEL), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(want_text)
        print(f"negative-controls: {len(names)} negative_* tests, {len(names) - len(unlisted) - len(placed)} in "
              f"{THREAT_MODEL}, {len(placed)} in {SECTIONS}; wrote {len(unlisted)} to {LOCK} "
              f"({len(unlisted - lock)} added, {len(lock - unlisted)} removed)"
              + (f" and {APPENDIX}" if want_app is not None else ""), file=sys.stderr)
        return 0
    for n in sorted(unlisted - lock):
        findings.append(f"unlisted | {n}: name it in {THREAT_MODEL} or give it its section in {SECTIONS} if it is a "
                        "security check's control; otherwise run negative-controls.py --update and commit the lock "
                        "with the test")
    for n in sorted(lock - unlisted):
        why = (f"{THREAT_MODEL} names it now" if in_text(n) else f"{SECTIONS} places it" if n in placed
               else "no negative_* test of this name")
        findings.append(f"stale | {n}: {why}; run negative-controls.py --update")
    for n in sorted(exact - set(names) - marked):
        findings.append(f"no test | {n}: {THREAT_MODEL} lists it and no test has this name: name the test that is there, "
                        "or mark it `(no test yet: ...)` / `(no test of this name: ...)`")
    for p in sorted(prefixes):
        if not any(n.startswith(p) for n in names):
            findings.append(f"no test | {p}*: {THREAT_MODEL} lists this prefix and no test starts with it")
    for n in sorted(marked & set(names)):
        findings.append(f"marked | {n}: {THREAT_MODEL} says it has no test, and it is one: drop the marker")
    for n, sec in sorted(placed.items()):
        if n not in names:
            findings.append(f"no test | {n}: {SECTIONS} places it in {sec} and no test has this name")
        if sec not in heads:
            findings.append(f"sections | {n}: {THREAT_MODEL} has no section {sec}")
        if in_text(n):
            findings.append(f"sections | {n}: {THREAT_MODEL} names it in its text already; drop its line from "
                            f"{SECTIONS}")
    findings += qualifier_findings(text, names)
    have_app = open(app_path, encoding="utf-8").read() if os.path.exists(app_path) else None
    if have_app != want_app:
        findings.append(f"stale | {APPENDIX}: " + ("not what --update writes from " + SECTIONS if want_app is not None
                                                   else f"{SECTIONS} places nothing; remove it")
                        + "; run negative-controls.py --update")
    if want_text != text:
        findings.append(f"stale | {THREAT_MODEL}: a section's line `- **Negative controls by name:** N further "
                        f"controls` is missing, wrong or out of place for {SECTIONS}; run negative-controls.py --update")
    for x in findings:
        print(x)
    print(f"negative-controls: {len(names)} negative_* tests, {len(names) - len(unlisted) - len(placed)} in "
          f"{THREAT_MODEL}, {len(placed)} in {SECTIONS}, {len(lock)} in {LOCK}, {len(findings)} finding(s)",
          file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
