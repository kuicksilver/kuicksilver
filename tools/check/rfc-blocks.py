#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""The requirement blocks of docs/spec/rfc/*.md (format: tools/docs/rfc_blocks.py) and the views made from them. For
every note that has blocks (a migrated note):
  format    a block that does not parse: an unknown, repeated or misordered key, a line that is no `key: value` or
            `  - item`, a value YAML would not read as text, a block without its `<a id="r-...">` anchor line;
  value     a field outside its set: clause, level (MUST, MUST NOT, SHOULD, SHOULD NOT, MAY, or none for a statement without
            a BCP 14 keyword), status (done, partial, open,
            n-a), since (a version, not after the one being built; — only for open and n-a), reason (n-a only, and required there), open (none for done,
            the open item for partial and open), req (one sentence, no test name), verify (a "How we verify" page);
            a done requirement names code and tests, a partial one code; a duplicate id;
  section   every section with a Status: line has blocks and a **Summary.** paragraph, and its Status mark and since are
            what its blocks make (all done: ✅ since the latest; any partial, or done and open: 🔶; all open: ⬜; all n-a: ❌);
            an **Open items.** paragraph that is not "None" needs a block whose open: is not none;
            a partial or open section's **Recorded status.** says its mark (🔶, ⬜), not ✅ alone;
  code      a code path is a tracked file, and its symbol (each part of `A.b`) a name in that file's code, not only in a
            comment or a string; in Kotlin `A.b` is b declared after A (a member, an enum entry or an extension A.b);
  test      a test item names an existing test or test class (resolved as tools/check/rfc-tests.py resolves a span), in
            one file: a name more than one file declares is qualified by its package (stream.StreamStateTest.*);
  mapping   every test the section's prose names (the rfc-tests mapping of that section) is listed in one of its blocks,
            so the blocks are the complete index of what pins the section, and no prose bullet only lists tests (the
            blocks are that list: one source per fact);
  region    docs/spec/rfc-compliance.md has exactly one generated region per migrated note, none for another note, and no
            hand-kept row of a migrated note outside its region;
  stale     docs/spec/rfc-compliance.md, docs/spec/rfc-compliance.json, llms-spec.txt or the migrated notes llms.txt names
            are not what
            tools/docs/rfc_blocks.py --write makes of the blocks (run it).
Usage: rfc-blocks.py [root]   (exit 1 and one line per finding as `file:line | kind | message`)
"""
import importlib.util
import os
import re
import sys

sys.dont_write_bytecode = True  # no __pycache__ in the tree
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import kotlin_scan as ks  # noqa: E402


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rb = load("ksl_rfc_blocks", os.path.join(HERE, "..", "docs", "rfc_blocks.py"))
rt = load("ksl_rfc_tests", os.path.join(HERE, "rfc-tests.py"))
# the comments (and, in C, Objective-C and Swift, the string and character literals) of a code path that is no Kotlin or
# Java: `#` starts a comment only in a shell, Python or TOML file (in C `#define`, in Swift `#if` are code)
HASH_COMMENTED = (".sh", ".bash", ".py", ".toml")
HASH_COMMENTS = re.compile(r"#[^\n]*")
C_COMMENTS = re.compile(r"/\*.*?\*/|//[^\n]*|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'", re.S)


def strip_comments(path, raw):
    """raw without its comments (and C-family literals), newlines kept: what a code symbol must be a word of."""
    if path.endswith(HASH_COMMENTED):
        return HASH_COMMENTS.sub(" ", raw)
    return C_COMMENTS.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), raw)


LABELS = {"client", "server", "and", "or", "the", "jvm", "native", "android", "ios", "linux", "macos", "windows", "also",
          "with", "in", "of"}


def bare_words(line, body, n):
    """The words of a prose bullet (with its indented continuation lines) outside code spans, labels such as "client:"
    aside: none when it only names tests."""
    text = [line]
    for m, t in body:
        if m > n and t.startswith("  "):
            text.append(t)
        elif m > n:
            break
    plain = re.sub(r"`[^`]*`", " ", " ".join(text))
    return [w for w in re.findall(r"[A-Za-z0-9][\w.-]*", plain) if w.lower() not in LABELS]


def unqualified(name):
    """A test name without its package qualifier (stream.StreamStateTest.x -> StreamStateTest.x)."""
    parts = name.replace("#", ".").split(".")
    while len(parts) > 1 and parts[0][:1].islower():
        parts = parts[1:]
    return ".".join(parts)


def covered(name, block_names):
    """Whether a test the prose names is listed in the blocks (package qualifiers aside: they only pick the file)."""
    name, block_names = unqualified(name), {unqualified(b) for b in block_names}
    if name in block_names:
        return True
    if "." not in name:
        return any(b.endswith("." + name) for b in block_names)
    cls, member = name.rsplit(".", 1)
    return f"{cls}.*" in block_names or (member == "*" and any(b.startswith(cls + ".") for b in block_names))


def main(argv):
    root = os.path.abspath(argv[0] if argv else os.path.join(HERE, "..", ".."))
    files = ks.tracked(root)
    tracked = set(files)
    idx = rt.Index(root, files)
    findings = []
    all_notes = rb.notes(root, files)
    texts = {}

    def code_of(path):
        """The file's code without comments and string contents (a name only a KDoc mentions is no symbol of it)."""
        if path not in texts:
            raw = ks.read(root, path)
            texts[path] = ks.blank(raw) if path.endswith((".kt", ".kts", ".java")) else strip_comments(path, raw)
        return texts[path]

    def words(path):
        return set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", code_of(path)))

    def member_missing(path, sym):
        """The first part of A.b.c that is not declared inside (after the declaration of) the part before it, or None."""
        code, parts = code_of(path), sym.split(".")
        for outer, inner in zip(parts, parts[1:]):
            at = re.search(rf"\b(?:class|object|interface|fun|val|var|typealias)\s+(?:<[^>]*>\s*)?{re.escape(outer)}\b", code)
            if re.search(rf"\b(?:fun|val|var)\s+(?:<[^>]*>\s*)?{re.escape(outer)}(?:<[^>]*>)?\.{re.escape(inner)}\b", code):
                continue   # an extension of outer
            if not at:
                return outer
            rest = code[at.end():]
            if not (re.search(rf"\b(?:class|object|interface|fun|val|var|typealias|const val)\s+(?:<[^>]*>\s*)?"
                              rf"(?:[\w.<>?, ]+\.)?{re.escape(inner)}\b", rest)
                    or re.search(rf"^\s*(?:@\w+(?:\([^)]*\))?\s*)*{re.escape(inner)}\s*(?:\(|,|;|\{{|$)", rest, re.M)):
                return inner   # neither a member nor an enum entry of outer
        return None

    secs_by_doc = {}
    for doc, anchor, line, status, body in rt.sections(root, files):
        secs_by_doc.setdefault(doc, []).append((line, body))
    def only_tests(line):
        """Whether every code span of the bullet names a test or test class (not an API name or a file)."""
        last, spans = None, re.findall(r"`([^`]+)`", line)
        for sp in spans:
            for tok in re.split(r"[\s,]+", sp.strip()):
                ok, cls, _ = rt.resolve(idx, tok, last)
                if not ok:
                    return False
                last = cls or last
        return bool(spans)

    for note in rb.migrated(all_notes):
        for n, p in note.problems:
            findings.append(f"{note.path}:{n} | format | {p}")
        for n, p in rb.validate(note, rb.project_version(root)):
            findings.append(f"{note.path}:{n} | value | {p}")
        for b in note.blocks:
            for c in b.fields.get("code", []):
                m = rb.CODE.match(c)
                if not m:
                    continue
                path, sym = m.group(1), m.group(2)
                if path not in tracked:
                    findings.append(f"{note.path}:{b.line} | code | {b.id}: {path} is not a tracked file")
                elif sym:
                    gone = [s for s in sym.split(".") if s not in words(path)]
                    if gone:
                        findings.append(f"{note.path}:{b.line} | code | {b.id}: {path} has no {'.'.join(gone)} "
                                        "(outside comments and strings)")
                    elif "." in sym and path.endswith((".kt", ".kts", ".java")) and member_missing(path, sym):
                        findings.append(f"{note.path}:{b.line} | code | {b.id}: {path} declares no "
                                        f"{member_missing(path, sym)} in {sym.rsplit('.', 1)[0]}")
            for t in b.fields.get("tests", []):
                ok, cls, problem = rt.resolve(idx, t, None)
                if not ok:
                    findings.append(f"{note.path}:{b.line} | test | {b.id}: {problem or t + ' is no test or test class'}")
                    continue
                where = rb.test_files(idx, t)
                # the page and the JSON would link one of them: say which (one test in the platform variants of a file
                # of one directory, test_udp.c and test_udp_win.c, is one test)
                if len(where) > 1 and len({os.path.dirname(w) for w in where}) > 1:
                    hint = " or ".join(f"{w.rsplit('/', 2)[-2]}.{unqualified(t)}" for w in where)
                    findings.append(f"{note.path}:{b.line} | test | {b.id}: {t} is in {len(where)} files "
                                    f"({', '.join(where)}): qualify it with its package ({hint})")
                elif not where and t != unqualified(t):
                    findings.append(f"{note.path}:{b.line} | test | {b.id}: no file of {t} is under its package path")
        # the rfc-tests mapping of each section against its blocks
        by_line = {s.line: s for s in note.sections}
        for line, body in secs_by_doc.get(note.path, []):
            s = by_line.get(line)
            if not s or not s.blocks:
                continue
            # an open item the prose keeps must be one a block says (the views would state "none")
            oi = re.search(r"^\*\*Open items\.\*\*(.*?)(?=^\*\*[A-Z][^*]*\.\*\*|^#{2,} |\Z)", "\n".join(t for _, t in body), re.S | re.M)
            prose_open = re.sub(r"<!--.*?-->", "", oi.group(1), flags=re.S).strip() if oi else ""
            if prose_open and not re.match(r"none\b", prose_open, re.I) \
                    and all(str(b.fields.get("open", "none")).strip().lower() == "none" for b in s.blocks):
                findings.append(f"{note.path}:{line} | section | #{s.anchor}: its **Open items.** name an open item, but "
                                "every block says open: none (make the block partial or open with that item)")
            # one source per fact: a bullet of the prose that only names tests repeats the blocks (a bullet that says
            # what a test pins, citing it, stays: the mapping below keeps its names inside the blocks)
            for n, t in body:
                if t.startswith("- ") and "`" in t and not bare_words(t, body, n) and only_tests(t):
                    findings.append(f"{note.path}:{n} | mapping | #{s.anchor}: a prose bullet that only lists tests: "
                                    "the blocks' tests: are that list (delete it, or say what the tests pin)")
            _, _, prose, blocks = rt.check_section(idx, body)
            have = set(blocks)
            for name in dict.fromkeys(prose):
                if not covered(name, have):
                    findings.append(f"{note.path}:{line} | mapping | #{s.anchor}: the prose names {name}, which no block "
                                    "of the section lists under tests:")
    # the summary's regions
    summary = os.path.join(root, rb.SUMMARY)
    text = open(summary, encoding="utf-8").read() if os.path.exists(summary) else ""
    regions = [m.group(1) for m in rb.REGION.finditer(text)]
    mig = {"rfc/" + n.stem + ".md" for n in rb.migrated(all_notes)}
    for f in sorted(mig):
        if regions.count(f) != 1:
            findings.append(f"{rb.SUMMARY} | region | {f} is migrated: it needs exactly one "
                            f"<!-- rfc-blocks:begin {f} --> region (has {regions.count(f)})")
    for f in sorted(set(regions) - mig):
        findings.append(f"{rb.SUMMARY} | region | the region of {f} names a note without requirement blocks")
    outside = rb.REGION.sub(lambda m: "\n" * m.group(0).count("\n"), text)
    for n, row in enumerate(outside.split("\n"), 1):
        m = re.search(r"\]\((rfc/[^)#\s]+)[#)]", row)   # a row's details link, with or without an anchor
        if row.startswith("|") and m and m.group(1) in mig:
            findings.append(f"{rb.SUMMARY}:{n} | region | a hand-kept row of the migrated {m.group(1)}: its rows are "
                            "generated from the blocks (delete this one)")
    # the views
    for path, want in rb.outputs(root, files, idx).items():
        full = os.path.join(root, path)
        have = open(full, encoding="utf-8").read() if os.path.exists(full) else None
        if have != want:
            findings.append(f"{path} | stale | not what the blocks make: run python3 tools/docs/rfc_blocks.py --write")
    for x in findings:
        print(x)
    m = rb.migrated(all_notes)
    print(f"rfc-blocks: {len(m)} migrated notes, {sum(len(n.blocks) for n in m)} requirements, {len(findings)} finding(s)",
          file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
