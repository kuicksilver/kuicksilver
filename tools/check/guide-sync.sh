#!/usr/bin/env bash
# Guide/test drift check: every `// guide:<guide>:<name>` block in docs/guide/*.md must match the block under the same
# marker in a GuideSamplesTest, so the code shown to readers is the code that compiles and runs.
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Usage: guide-sync.sh [repo root]   exit 0: no drift; exit 1: drifts listed on stdout
#
# Matching rules (kept loose on purpose, the tests need scaffolding the guides leave out):
# - A guide block runs from its marker to the next marker or the end of the fenced code block; lines above the first
#   marker of a fenced block are context (values the test defines its own way) and are not compared.
# - A test block runs from its marker to a blank line followed by a line not deeper than the marker, a line indented less than the marker, or another marker at the
#   same or a lower indentation (a marker nested deeper, e.g. inside a `launch {}`, is part of the outer block too).
#   A test marker may carry a note in parentheses, e.g. `// guide:quic:server-accept (the bind)`; several test
#   markers with the same name are read in file order as one block.
# - Lines are compared after dropping comments and blank lines, collapsing whitespace, and replacing addresses and
#   ports (`InetSocketAddress("0.0.0.0", 443)`, `connect("server.test", 443)`, `port = 0`, `127.0.0.1:8080`), and
#   `wait = true` (a test cannot block in `start(wait = true)`).
# - Every guide line must appear in the test block, in order; the test may have extra lines (assertions, timeouts).
# - A guide line `@file:OptIn(...)` (a sample that uses experimental API says so; best the first line of its fenced block,
#   where a reader expects it, and then it belongs to the block of the first marker) names markers the test file that
#   holds the block opts in to with its own `@file:OptIn`; keep the test file's opt-ins to what its samples show.
# - A marker whose name ends in `imports` (`// guide:quic:imports`, `// guide:ktor:server-imports`) marks the import list
#   of a test file of its own: there the guide block must equal the test block exactly, line for line. (A block that
#   shows a few imports only, such as `guide:ktor:both-engines-aliases`, is named otherwise and compared as a subset.)
# - Every ```kotlin (or ```kt) block of a guide carries a marker, unless the line before the fence is
#   `<!-- guide-sync: not compiled (<why>) -->` (a build script, say).
# - No guide line names `Random` (kotlin.random): where the library takes one, its default is OpenSSL's CSPRNG, and a sample
#   that passes a predictable one teaches connection IDs an attacker can guess (RFC 9000 section 21.5 on).
# - The modules' Module.md (the module pages of the API reference, which Dokka renders as they are) are read too. There
#   the marker of a block is the line before its fence, `<!-- guide:<page>:<name> -->`, so the page shows no marker; it
#   names the whole block (a `// guide:` line inside the block starts another one, as in a guide). The test side is
#   usually a sample function of the module's `src/commonTest/kotlin/.../samples/` (the `@sample` targets of the KDoc),
#   with its marker on the line above the function.
set -euo pipefail
root="${1:-$(cd "$(dirname "$0")/../.." && pwd)}"
exec python3 - "$root" <<'PY'
import os, re, sys

root = sys.argv[1]
MARK = re.compile(r'^(\s*)//\s*guide:([a-z0-9-]+):([A-Za-z0-9_-]+)(?:\s*\(([^)]*)\))?\s*$')
FENCE_MARK = re.compile(r'^\s*<!--\s*guide:([a-z0-9-]+):([A-Za-z0-9_-]+)\s*-->\s*$')   # Module.md: the line before the fence

def strip_comments(line):
    out, i, in_str = [], 0, None
    while i < len(line):
        c = line[i]
        if in_str:
            out.append(c)
            if c == '\\' and i + 1 < len(line): out.append(line[i + 1]); i += 2; continue
            if c == in_str: in_str = None
        elif c in '"\'':
            in_str = c; out.append(c)
        elif line.startswith('//', i):
            break
        elif line.startswith('/*', i):
            end = line.find('*/', i + 2)
            if end < 0: break
            i = end + 2; continue
        else:
            out.append(c)
        i += 1
    return ''.join(out)

ADDR = r'"(?:\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9.-]+\.(?:test|example|com|org|local)|localhost|::1?)"'
def normalize(line):
    s = strip_comments(line).strip()
    if not s: return None
    s = re.sub(r'\b(\d{1,3}(?:\.\d{1,3}){3}|localhost):\d+', r'<addr>:<port>', s)
    s = re.sub(r'(InetSocketAddress|connect)\(\s*' + ADDR + r'\s*,\s*[A-Za-z0-9_.]+\s*\)', r'\1(<addr>, <port>)', s)
    s = re.sub(r'\bport\s*=\s*[0-9]+\b', 'port = <port>', s)
    s = re.sub(r'\bwait\s*=\s*(true|false)\b', 'wait = <wait>', s)
    s = re.sub(r'\s+', ' ', s)
    s = re.sub(r'\s*([(){}\[\],;])\s*', r'\1', s)
    return s

# guide blocks: key -> list of (normalized, original) lines
guides, guide_where = {}, {}
file_optins = {}   # key -> the @file:OptIn lines the guide block shows
unmarked = []
prev = ''
gdir = os.path.join(root, 'docs', 'guide')
pages = [(f'docs/guide/{n}', os.path.join(gdir, n)) for n in sorted(os.listdir(gdir)) if n.endswith('.md')]
pages += [(f'{d}/Module.md', os.path.join(root, d, 'Module.md')) for d in sorted(os.listdir(root))
          if d not in ('build', 'docs', 'samples') and not d.startswith('.') and os.path.isfile(os.path.join(root, d, 'Module.md'))]
for name, path in pages:
    in_code, key = False, None
    for no, line in enumerate(open(path, encoding='utf-8'), 1):
        line = line.rstrip('\n')
        if line.lstrip().startswith('```'):
            opening = not in_code
            if opening:
                fence_lang, fence_at, fence_marked = line.strip()[3:].strip(), no, False
                pending_optins = []   # an `@file:OptIn` above the first marker (the first line of a block) belongs to its block
                fence_exempt = prev.strip().startswith('<!-- guide-sync: not compiled')
            elif fence_lang in ('kotlin', 'kt') and not fence_marked and not fence_exempt:
                unmarked.append(f'{name}:{fence_at}')
            in_code = not in_code; key = None
            fm = FENCE_MARK.match(prev) if opening and name.endswith('/Module.md') else None
            if fm:
                fence_marked = True
                key = f'{fm.group(1)}:{fm.group(2)}'
                if key in guides: print(f'DUPLICATE guide marker {key} at {name}:{no - 1}')
                guides[key] = []; guide_where[key] = f'{name}:{no - 1}'
            prev = line; continue
        prev = line
        if not in_code: continue
        if MARK.match(line): fence_marked = True
        m = MARK.match(line)
        if m:
            key = f'{m.group(2)}:{m.group(3)}' + (f' ({m.group(4)})' if m.group(4) else '')
            if key in guides: print(f'DUPLICATE guide marker {key} at {name}:{no}')
            guides[key] = []; guide_where[key] = f'{name}:{no}'
            if pending_optins: file_optins.setdefault(key, []).extend(pending_optins); pending_optins = []
            continue
        if key is None:
            n = normalize(line)
            if n and n.startswith('@file:OptIn('): pending_optins.append(n)
        if key is not None:
            n = normalize(line)
            if n and n.startswith('@file:OptIn('):
                file_optins.setdefault(key, []).append(n)
            elif n:
                guides[key].append((n, line.strip()))

# test blocks: key -> list of runs; a run is a list of (normalized, original)
tests, test_where, test_file_optins = {}, {}, {}
for top, dirs, files in os.walk(root):
    dirs[:] = [d for d in dirs if d not in ('build', '.git', '.gradle', '.worktrees', '.claude', 'node_modules', 'plans')]
    if '/src/' not in top + '/' or 'Test' not in top: continue
    for f in files:
        if not f.endswith('.kt'): continue
        path = os.path.join(top, f)
        lines = open(path, encoding='utf-8').read().split('\n')
        i = 0
        while i < len(lines):
            m = MARK.match(lines[i])
            if not m: i += 1; continue
            indent = len(m.group(1))
            name = f'{m.group(2)}:{m.group(3)}'
            qualified = name + (f' ({m.group(4)})' if m.group(4) else '')
            key = qualified if qualified in guides else name
            run, j = [], i + 1
            while j < len(lines):
                l = lines[j]
                if not l.strip():   # the formatter puts blank lines between when branches: a blank line ends the block only before a shallower line
                    k = j + 1
                    while k < len(lines) and not lines[k].strip(): k += 1
                    if k >= len(lines) or len(lines[k]) - len(lines[k].lstrip()) <= indent: break
                    j = k; continue
                if len(l) - len(l.lstrip()) < indent: break
                if MARK.match(l) and len(l) - len(l.lstrip()) <= indent: break
                n = normalize(l)
                if n: run.append((n, l.strip()))
                j += 1
            tests.setdefault(key, []).append(run)
            test_where.setdefault(key, f'{os.path.relpath(path, root)}:{i + 1}')
            test_file_optins.setdefault(key, set()).update(n for n in (normalize(x) for x in lines) if n and n.startswith('@file:OptIn('))
            i += 1

drifts = 0
for key, glines in guides.items():
    if key not in tests:
        print(f'DRIFT {key} ({guide_where[key]}): no test carries this marker'); drifts += 1; continue
    # the formatter may wrap one guide line over several test lines (and the guide may show a wrapped call on one line):
    # compare the joined text, each guide line as a substring found in order, with trailing commas before a closing bracket dropped
    def joined(parts):
        t = re.sub(r'\s+', ' ', ' '.join(parts).replace(';', ' '))   # `a; b` in a guide is `a` and `b` on two test lines
        t = re.sub(r'\s*([(){}\[\],])\s*', r'\1', t)
        t = re.sub(r',(?=[)\]}])', '', t).rstrip(',')   # trailing commas: the formatter adds them before a closing bracket
        return t.replace('{', '').replace('}', '').replace(' ', '')   # braces and spaces: the formatter wraps branches and chains
    text = joined(n for run in tests[key] for n, _ in run)
    gi, pos = 0, 0
    while gi < len(glines):
        at = text.find(joined([glines[gi][0]]), pos)
        if at < 0: break
        pos = at + len(joined([glines[gi][0]])); gi += 1
    if gi < len(glines):
        drifts += 1
        print(f'DRIFT {key} ({guide_where[key]} vs {test_where[key]}): guide line not found in the test, in order:')
        print(f'    guide: {glines[gi][1]}')
        cands = [o for run in tests[key] for _, o in run]
        near = [o for o in cands if o.split('(')[0] == glines[gi][1].split('(')[0]]
        if near: print(f'    test:  {near[0]}')
# an import block (a marker whose name ends in "imports") is the whole import list of a file of its own: the guide shows
# exactly the test's imports, so an import dropped from the guide (or added to the test only) is a drift, not a subset
for key, glines in guides.items():
    if not key.split(':')[1].split(' ')[0].endswith('imports') or key not in tests: continue
    g = [n for n, _ in glines]
    t = [n for run in tests[key] for n, _ in run]
    if g != t:
        drifts += 1
        print(f'DRIFT {key} ({guide_where[key]} vs {test_where[key]}): an import block must equal the test file\'s imports exactly')
        for x in sorted(set(t) - set(g)): print(f'    only in the test:  {x}')
        for x in sorted(set(g) - set(t)): print(f'    only in the guide: {x}')
        if set(g) == set(t): print('    same imports, other order')
for key, glines in guides.items():
    for n, o in glines:
        if re.search(r'\bRandom\b', n):
            drifts += 1
            print(f'DRIFT {key} ({guide_where[key]}): a sample names Random; leave the default, the library\'s CSPRNG: {o}')
def optin_classes(lines):
    return {c for l in lines for c in re.findall(r'(\w+)::class', l)}
for key, wanted in file_optins.items():
    missing = optin_classes(wanted) - optin_classes(test_file_optins.get(key, ()))
    if key in tests and missing:
        print(f'DRIFT {key} ({guide_where[key]} vs {test_where[key]}): the test file does not opt in to {sorted(missing)}'); drifts += 1
for where in unmarked:
    print(f'DRIFT {where}: a kotlin block without a guide marker (compiled by no test)'); drifts += 1
for key in tests:
    if key not in guides:
        print(f'DRIFT {key} ({test_where[key]}): test marker without a guide block'); drifts += 1
print(f'guide-sync: {len(guides)} guide blocks, {drifts} drift(s)')
sys.exit(1 if drifts else 0)
PY
