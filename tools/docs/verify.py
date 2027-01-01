# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""The "How we verify" section of the documentation site: tables and badges generated from the CI results of the published
commit, in every language of tools/docs/i18n.py (English canonical; the data is computed once and only the labels differ).

Two steps, so that the CI jobs upload a few kilobytes of counts instead of their reports:

  verify.py collect --lane NAME --host LABEL --out FILE [--sha SHA --run-id ID] [sources...]
      run at the end of a build.yml job (from the repository root): reads what the job produced and writes one JSON record
      with the commit, run and attempt it belongs to (GITHUB_SHA, GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT by default). Only
      counts, outcomes, test and file names and sizes are kept: no path, host name or output of the runner. A source that
      matches nothing, or a declared h2spec, h3spec or Autobahn run without a report, makes the exit status 1 after the record is written
      (--allow-empty: a source may match nothing). Sources (each may repeat):
        --junit TARGET:GLOB         JUnit XML reports (Gradle test-results, Android connected tests); the module is the
                                    first path component of each file
        --cases MODULE              also keep each test case of MODULE (the engine interop pairs)
        --gtest TARGET:GLOB         Kotlin/Native test executable logs (GTest format), one log per module named <module>.log
        --compiled TARGET:OUTCOME   a target that is compiled but not run (OUTCOME: the step's outcome, success or other)
        --size KIND:GLOB            artifact sizes; KIND aar (with the libksl .so of each ABI inside), jni (the platform
                                    from the libksl_<abi>_<platform> name), klib (a file or an unpacked directory under
                                    build/classes/kotlin/<target>/), jar, zip, xcframework (the framework binary of
                                    each slice of an .xcframework directory)
        --skip-module MODULE        no size of MODULE (a module that is not published)
        --h2spec-manifest FILE      the runs tools/interop/h2spec.sh declared (build/h2spec/variants.txt: kind, variant,
                                    report directory) and their reports
        --h3spec-manifest FILE      the same for tools/interop/h3spec.sh (build/h3spec/variants.txt)
        --autobahn-manifest FILE    the same for tools/interop/autobahn.sh (build/autobahn/variants.txt; the variants
                                    are the server and the client)
        --interop-runner IMAGE:GLOB QUIC Interop Runner result files (tools/interop/run-local.sh)
        --bench GLOB                the kuicksilver-bench JUnit XML reports: the allocation gate and idle footprint figures
                                    their tests print (tools/docs/history.py BENCH)
  verify.py build --sha SHA --version V --ref REF --src REPO --out VERSION_DIR [--meta FILE --data DIR]
                  [--fuzz-meta FILE --fuzz-stats DIR] [--fuzz-targets FILE] [--perf-meta FILE --perf DIR]
                  [--public-h3-meta FILE --public-h3 FILE] [--base-url URL]
      writes VERSION_DIR/verify/*.html (English), VERSION_DIR/<lang>/verify/*.html, VERSION_DIR/verify/badges/*.svg and
      VERSION_DIR/verify/data.json. --meta is the build.yml run (gh run view --json: databaseId, attempt, headSha,
      createdAt, url, event, conclusion) and --data the downloaded verify-* artifacts. The run must be a successful run of
      exactly SHA and every record must name SHA, that run and one of its attempts (the newest attempt of each lane
      counts; two records of one lane and attempt are refused), else nothing is written and the exit status is 1 (no
      stale or foreign data is ever shown as this commit's). A missing run, or a run whose records are gone (artifacts
      expire), is "no data" on the page, never a failure; data.json then has no lanes. The fuzzing
      campaign (fuzz.yml, weekly) and perf.yml run on other commits: they are shown with their own commit and date, never
      as this commit's. REPO is the published commit's checkout (RFC table, committed corpora and benchmarks).
  verify.py keep --new VERSION_DIR --old VERSION_DIR [--base-url URL]
      the Pages workflow, before it replaces a published version: when the new pages have no CI data (data.json without
      lanes), the published data of the same commit is kept, rendered again in every language together; if its schema
      is not this one or it does not render, the published verify directories are kept as they are; with no published
      pages, the new "no data" pages stay (a warning). It decides the verify section only and never stops the site.
  verify.py check-pairs --sources DIR
      every test class of the engine interop sources (DIR) has a row in tools/docs/engine-pairs.tsv (exit 1 otherwise)
  verify.py bench-entry --kind ci --sha SHA --version V --date DATE --meta FILE --data DIR [--release R] --out FILE
  verify.py bench-entry --kind perf|loops --version V --date DATE --meta FILE --results DIR --jobs FILE [--release R] --out FILE
      one entry of the benchmark history (tools/docs/history.py): ci from a successful build.yml push run on main of SHA
      and its verify-* records (checked as build does: data of another commit or run is refused, exit 1); perf from a
      perf.yml run's result files, loops from the loops-bench-windows JMH report, each with the runner type of its jobs
      (--jobs: gh api .../runs/ID/jobs, .jobs; a run on another branch than main, or without jobs, is refused). DATE is
      the commit date (stored in UTC), V the build's default version at the commit, R whether the commit is an ancestor
      of the tag v<V without -SNAPSHOT>: in, after (the tag exists and does not contain it) or open (no tag yet).
      No figure in the run: no file is written, exit 0
  verify.py history add --site SITE [--entries DIR]
      appends the entries of DIR (*.json) to SITE/data/bench-history.jsonl that it lacks; when the file does not exist yet
      it is first seeded with the sizes of the published versions' verify/data.json
  verify.py history render --site SITE --dir DIR [--base-url URL]
      renders the verify pages of SITE/DIR again from their data.json, every language, with the history of SITE; a
      data.json of another schema is left as it is (a note)

Tests: tools/docs/verify-test.sh and tools/docs/history-test.sh (fixtures in tools/docs/testdata/verify/).
"""
import argparse
import glob
import html
import importlib.util
import json
import os
import re
import statistics
import sys
import xml.etree.ElementTree as ET
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_URL = "https://github.com/kuicksilver/kuicksilver"
SITE_URL = "https://kuicksilver.github.io/kuicksilver/"
SCHEMA = 2   # 2: run_attempt
# the version of verify/data.json (the model the pages are rendered from): raise it with any change of its keys, so that
# keep never renders an older one with code that reads it differently
MODEL_SCHEMA = 3   # 2: dir and snapshot (the development snapshot /dev/); 3: bench (the allocation figures; runner_cells and public_h3, optional, read with get)
SHA = re.compile(r"^[0-9a-f]{40}$")
# the platform matrix, in this order; a target without a record shows "no data"
TARGETS = ["jvm", "android", "iosArm64", "iosSimulatorArm64", "macosArm64", "linuxX64", "linuxArm64", "mingwX64"]
PAGES = ["index", "platforms", "interop", "public", "conformance", "fuzzing", "sizes", "benchmarks", "rfc", "how"]
STATUS = ["✅", "🔶", "⬜", "❌"]


def _load(name, file):
    sys.dont_write_bytecode = True   # no __pycache__ next to the tools
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


i18n = _load("ksl_i18n", "i18n.py")
site = _load("ksl_site", "site.py")
history = _load("ksl_history", "history.py")

# the interop matrix's cells: a tint over the page and a glyph colour per result, each glyph at least 4.5:1 against its
# tinted cell in both colour schemes (WCAG 1.4.3; verify-test computes it)
CELL_TINT = {"td.cell.pass": ((26, 127, 55), .15), "td.cell.fail": ((207, 34, 46), .18),
             "td.cell.fail.known": ((207, 34, 46), .07)}
CELL_GLYPH = {"light": {"pass": "#116329", "fail": "#a40e26", "known": "#985252"},
              "dark": {"pass": "#3fb950", "fail": "#ff7b72", "known": "#c47070"}}
STYLE = site.STYLE + """
header nav.lang { display: flex; gap: 12px; font-size: 14px; }
header nav.lang a[aria-current] { font-weight: 600; color: var(--fg); text-decoration: none; }
.prov { color: var(--muted); font-size: 90%; }
.note { border-left: 4px solid var(--line); padding: 4px 12px; color: var(--muted); }
.nodata { color: var(--muted); font-style: italic; }
.pass { color: #1a7f37; font-weight: 600; } .fail { color: #cf222e; font-weight: 600; } .warn { color: #9a6700; font-weight: 600; }
@media (prefers-color-scheme: dark) { .pass { color: #3fb950; } .fail { color: #f85149; } .warn { color: #d29922; } }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
table.matrix td.cell { text-align: center; padding: 2px 6px; } table.matrix td.cell a { text-decoration: none; }
table.matrix th.case { vertical-align: bottom; padding: 4px 2px; } table.matrix th.case span { writing-mode: vertical-rl;
  transform: rotate(180deg); white-space: nowrap; font-size: 13px; }
table.matrix th[scope=row] { position: sticky; left: 0; background: var(--bg); z-index: 1; }
th.case button.sort::after { content: none; } th.case[aria-sort] span { text-decoration: underline; }
""" + "".join(f"{sel} {{ background: rgba({t[0]}, {t[1]}, {t[2]}, {a}); }}\n" for sel, (t, a) in CELL_TINT.items()) + """
td.cell.pass a, td.cell.pass span { color: var(--cell-pass); } td.cell.fail a, td.cell.fail span { color: var(--cell-fail); font-weight: 700; }
td.cell.fail.known a, td.cell.fail.known span { color: var(--cell-known); font-weight: 400; }
:root { """ + " ".join(f"--cell-{k}: {v};" for k, v in CELL_GLYPH["light"].items()) + """ }
@media (prefers-color-scheme: dark) { :root { """ + " ".join(f"--cell-{k}: {v};" for k, v in CELL_GLYPH["dark"].items()) + """ } }
.rfc-filter { margin: 8px 0 12px; display: flex; flex-wrap: wrap; gap: 4px 8px; align-items: center; }
.rfc-filter > input { position: absolute; opacity: 0; width: 1px; height: 1px; }
.rfc-filter > label { cursor: pointer; border: 1px solid var(--line); border-radius: 999px; padding: 2px 12px; font-size: 14px; }
.rfc-filter > input:checked + label { background: var(--hi); border-color: var(--link); font-weight: 600; }
.rfc-filter > input:focus-visible + label { outline: 2px solid var(--link); outline-offset: 2px; }
.rfc-filter > h3, .rfc-filter > table { flex: 0 0 100%; }
#im-red:checked ~ table tbody tr.green { display: none; }
td.cell.req { box-shadow: inset 0 0 0 2px var(--fg); }
details.failed-cell { border: 1px solid var(--line); border-radius: 6px; padding: 4px 10px; margin: 0 0 6px; }
details.failed-cell:target { border-color: var(--link); } details.failed-cell pre { max-height: 20em; }
.badges img { margin-right: 6px; }
figure.metric { margin: 8px 0 4px; overflow-x: auto; }
svg.chart { max-width: 100%; height: auto; }
svg.chart .grid { stroke: var(--line); stroke-width: 1; }
svg.chart .boundary { stroke: var(--muted); stroke-width: 1; stroke-dasharray: 3 3; }
svg.chart .axis { fill: var(--muted); font-size: 11px; font-family: inherit; }
svg.chart .line { fill: none; stroke: var(--link); stroke-width: 2; stroke-linejoin: round; }
svg.chart .dot { fill: var(--link); stroke: var(--bg); stroke-width: 2; }
svg.chart .spread { stroke: var(--link); stroke-width: 2; opacity: .5; }
svg.chart .hit { fill: transparent; }
svg.chart g:hover .dot { r: 5; }
"""


class Refused(Exception):
    """Data that does not belong to the published commit and run: the build writes nothing."""


# ---------------------------------------------------------------------------------------------------------------- collect

def _split(spec, what):
    key, sep, value = spec.partition(":")
    if not sep or not key or not value:
        sys.exit(f"verify.py: {what} '{spec}' is not KEY:VALUE")
    return key, value


def _files(pattern):
    return sorted(p for p in glob.glob(pattern, recursive=True) if os.path.isfile(p))


def _module(path):
    parts = os.path.normpath(path).split(os.sep)
    return parts[0] if len(parts) > 1 else ""


RERUN = re.compile(r"-rerun(\d*)-")   # run-local.sh: <peer>-<role>-rerun[N]-<case>.json, a cell run again
# what a log excerpt published on the site never shows: the directories of home, temporary and runner paths (a path
# begins at a word boundary: /home in https://example.org/home/x or /opt in optimizations.kt is none, nor /var in
# /variables); the file name and :line of a path two or more names deep stay (<path>/server.go:12), a user's name never
_PATHS = re.compile(r"(?<![\w.:/\\-])(?:(?:/home|/Users|/root|/tmp|/private|/var|/opt|/runner|/github|/__w|/mnt|/srv"
                    r"|/Volumes|/media)(?![\w.-])|~(?=/)|\$HOME\b|\$\{HOME\}|%USERPROFILE%|[A-Za-z]:(?=\\))[^\s'\"()]*")
_FILE = re.compile(r"[\w-]+\.[A-Za-z]\w{0,7}(?::\d+){0,2}")


def _redact_path(m):
    """<path>, or <path>/name.ext:line when the path names a file two or more names below its prefix."""
    names = [x for x in re.split(r"[/\\]", m.group(0)) if x][1:]   # the names after the prefix
    if len(names) >= 2 and _FILE.fullmatch(names[-1]):
        return "<path>/" + names[-1]
    return "<path>"


# what a log could echo of a secret: GitHub tokens, and the value of an Authorization header or a Bearer credential (a
# word after "token" or "basic" is no secret: "Retry token verification failed" stays); terminal escapes: CSI, and OSC
# ended by BEL or ESC \ (or by nothing, cut off), each in linear time
_TOKENS = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"
                     r"|(?i:\bauthorization:\s*(?:(?:bearer|basic|token)\s+)?)[^\s'\"]+"
                     r"|(?i:\bbearer\s+)[A-Za-z0-9._~+/=-]{12,}")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?")
EXCERPT_LINES, EXCERPT_CHARS = 20, 1500


def _iso(t):
    """A runner time (seconds since the epoch) as an ISO 8601 UTC string; "" for anything else."""
    import datetime
    if not isinstance(t, (int, float)) or t <= 0:
        return ""
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_rel(path):
    """A path inside an artifact: relative, of plain names only; "" otherwise."""
    return path if path and re.fullmatch(r"[\w.+-]+(?:/[\w.+-]+)*", path) and ".." not in path.split("/") else ""


def _token(m):
    """The secret of a token match replaced, the header name kept (Authorization: <token>)."""
    head = re.match(r"(?i)authorization:\s*(?:(?:bearer|basic|token)\s+)?|bearer\s+", m.group(0))
    return (head.group(0) if head else "") + "<token>"


def _excerpt(path):
    """The last lines of a failed cell's output.txt, paths replaced: what the page shows after the artifact expired."""
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    except OSError:
        return ""
    # each line cut to EXCERPT_CHARS first: the patterns run over what can be shown, never a whole megabyte line
    text = "\n".join(_ANSI.sub("", line[-EXCERPT_CHARS:]).rstrip() for line in lines[-EXCERPT_LINES:])
    text = _PATHS.sub(_redact_path, _TOKENS.sub(_token, text))
    return text[-EXCERPT_CHARS:]


def parse_junit(path):
    """(cases, ok): every <testcase> of a JUnit XML file as (classname, name, outcome pass|fail|skip)."""
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError:
        return [], False
    cases = []
    for tc in root.iter("testcase"):
        tags = {c.tag for c in tc}
        outcome = "fail" if tags & {"failure", "error"} else "skip" if "skipped" in tags else "pass"
        cases.append((tc.get("classname", ""), tc.get("name", ""), outcome))
    return cases, True


GTEST_TOTAL = re.compile(r"^\[=+\] (\d+) tests? from \d+ test (?:cases|suites) ran")
GTEST_PASSED = re.compile(r"^\[ *PASSED *\] (\d+) tests?")
GTEST_FAILED = re.compile(r"^\[ *FAILED *\] (\d+) tests?, listed below")
GTEST_SKIPPED = re.compile(r"^\[ *(?:SKIPPED|IGNORED) *\] (\d+) tests?")


def parse_gtest(path):
    raw = open(path, "rb").read()
    text = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8-sig", errors="replace")
    total = passed = failed = skipped = None
    for line in text.splitlines():
        line = re.sub(r"^\S*Z ", "", line.strip())   # a timestamp prefix, as in a downloaded Actions log
        for rx, name in ((GTEST_TOTAL, "total"), (GTEST_PASSED, "passed"), (GTEST_FAILED, "failed"), (GTEST_SKIPPED, "skipped")):
            m = rx.match(line)
            if m:
                if name == "total":
                    total = int(m.group(1))
                elif name == "passed":
                    passed = int(m.group(1))
                elif name == "failed":
                    failed = int(m.group(1))
                else:
                    skipped = int(m.group(1))
    if total is None:
        # no summary: the executable crashed or was killed before the end
        return {"tests": 0, "passed": 0, "failed": 0, "skipped": 0, "status": "error"}
    failed = failed or 0
    skipped = skipped if skipped is not None else max(0, total - failed - (passed or 0))
    passed = passed if passed is not None else total - failed - skipped
    return {"tests": total, "passed": passed, "failed": failed, "skipped": skipped,
            "status": "fail" if failed else "pass" if total else "empty"}


def _row(target, host, module, counts):
    return dict(target=target, host=host, module=module, **counts)


def _tree_size(path):
    if os.path.isfile(path):
        return os.path.getsize(path)
    return sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(path) for f in fs)


def collect(args):
    sha = args.sha or os.environ.get("GITHUB_SHA", "")
    run_id = args.run_id or os.environ.get("GITHUB_RUN_ID", "")
    attempt = args.run_attempt or os.environ.get("GITHUB_RUN_ATTEMPT", "") or "1"
    if not SHA.match(sha):
        sys.exit(f"verify.py collect: '{sha}' is not a commit SHA (--sha or GITHUB_SHA)")
    if not str(run_id).isdigit():
        sys.exit(f"verify.py collect: '{run_id}' is not a run id (--run-id or GITHUB_RUN_ID)")
    if not str(attempt).isdigit():
        sys.exit(f"verify.py collect: '{attempt}' is not a run attempt (--run-attempt or GITHUB_RUN_ATTEMPT)")
    # what the job was asked for and did not produce: the record is still written (it shows what there is), and the
    # exit status is 1 so the job says so (--allow-empty for a source that may legitimately match nothing)
    problems = []

    def matched(what, spec, files):
        if not files and not args.allow_empty:
            problems.append(f"{what} {spec} matched nothing")
        return files

    rec = {"schema": SCHEMA, "sha": sha, "run_id": int(run_id), "run_attempt": int(attempt), "lane": args.lane, "host": args.host, "results": [],
           "cases": [], "compiled": [], "sizes": [], "conformance": [], "interop_runner": [], "fuzz_regression": None, "bench": {}}
    fuzz = {"tests": 0, "failed": 0}
    case_modules = set(args.cases or [])
    for spec in args.junit or []:
        target, pattern = _split(spec, "--junit")
        per_module = {}
        for f in matched("--junit", spec, _files(pattern)):
            mod = _module(f)
            cases, ok = parse_junit(f)
            c = per_module.setdefault(mod, {"tests": 0, "passed": 0, "failed": 0, "skipped": 0, "broken": 0})
            if not ok:
                c["broken"] += 1
            for cls, name, outcome in cases:
                c["tests"] += 1
                c[{"pass": "passed", "fail": "failed", "skip": "skipped"}[outcome]] += 1
                if ".fuzz." in cls and target == "jvm":
                    fuzz["tests"] += 1
                    fuzz["failed"] += outcome == "fail"
                if mod in case_modules:
                    rec["cases"].append({"module": mod, "class": cls.rsplit(".", 1)[-1], "name": name, "outcome": outcome})
        for mod, c in sorted(per_module.items()):
            broken = c.pop("broken")
            c["status"] = "error" if broken else "fail" if c["failed"] else "pass" if c["tests"] else "empty"
            rec["results"].append(_row(target, args.host, mod, c))
    if fuzz["tests"]:
        rec["fuzz_regression"] = fuzz
    for spec in args.gtest or []:
        target, pattern = _split(spec, "--gtest")
        for f in matched("--gtest", spec, _files(pattern)):
            rec["results"].append(_row(target, args.host, os.path.basename(f).rsplit(".", 1)[0], parse_gtest(f)))
    for spec in args.compiled or []:
        target, outcome = _split(spec, "--compiled")
        rec["compiled"].append({"target": target, "host": args.host, "outcome": outcome})
    for spec in args.size or []:
        kind, pattern = _split(spec, "--size")
        for f in matched("--size", spec, sorted(glob.glob(pattern, recursive=True))):
            if _module(f) in (args.skip_module or []):
                continue
            name = os.path.basename(f.rstrip("/"))
            if kind == "klib":
                parts = os.path.normpath(f).split(os.sep)
                target = parts[parts.index("kotlin") + 1] if "kotlin" in parts[:-1] else ""
                rec["sizes"].append({"kind": "klib", "name": _module(f), "target": target, "bytes": _tree_size(f)})
            elif kind == "jni":
                # libksl_<abi>_<platform>.<ext> names its platform; another file is named by its directory
                m = re.match(r"^libksl_\d+_(.+)\.(?:so|dylib|dll)$", name)
                rec["sizes"].append({"kind": "jni", "name": name, "target": m.group(1) if m else os.path.basename(os.path.dirname(f)),
                                     "bytes": os.path.getsize(f)})
            elif kind == "xcframework":
                # each slice's framework binary (<slice>/<Name>.framework/<Name>): what an app embeds
                for b in matched("--size", f"{spec} (framework binaries)", sorted(glob.glob(os.path.join(f, "*", "*.framework", "*")))):
                    fw = os.path.basename(os.path.dirname(b))
                    if os.path.isfile(b) and os.path.basename(b) == fw[: -len(".framework")]:
                        rec["sizes"].append({"kind": "framework", "name": fw, "target": os.path.basename(os.path.dirname(os.path.dirname(b))),
                                             "bytes": os.path.getsize(b)})
            elif kind in ("aar", "jar", "zip"):
                rec["sizes"].append({"kind": kind, "name": name, "target": "", "bytes": os.path.getsize(f)})
                if kind == "aar":
                    with zipfile.ZipFile(f) as z:
                        for i in z.infolist():
                            m = re.match(r"^jni/([^/]+)/(libksl[^/]*\.so)$", i.filename)
                            if m:
                                rec["sizes"].append({"kind": "aar-so", "name": m.group(2), "target": m.group(1),
                                                     "bytes": i.file_size})
            else:
                sys.exit(f"verify.py collect: unknown size kind '{kind}'")
    # h2spec, h3spec and the Autobahn|Testsuite: the runs tools/interop/h2spec.sh, h3spec.sh and autobahn.sh declared in
    # their manifests ("<kind> <variant> <report dir>" per line, written before any run); a declared run without a report
    # is shown as incomplete and fails the collect. h2spec's report is its own output; the other two write summary.txt,
    # whose "recorded" failures are the cases the script lists as wrong in the suite itself, each failing as recorded.
    for suite, option, manifests, report_name in (("h2spec", "--h2spec-manifest", args.h2spec_manifest, "h2spec.txt"),
                                                  ("h3spec", "--h3spec-manifest", args.h3spec_manifest, "summary.txt"),
                                                  ("Autobahn", "--autobahn-manifest", args.autobahn_manifest, "summary.txt")):
        script = {"h2spec": "h2spec.sh", "h3spec": "h3spec.sh", "Autobahn": "autobahn.sh"}[suite]
        for path in manifests or []:
            if not os.path.isfile(path):
                problems.append(f"{option} {path}: no manifest ({script} did not start)")
                continue
            for line in open(path, encoding="utf-8"):
                cols = line.split()
                if len(cols) != 3:
                    continue
                kind, variant, d = cols
                entry = {"suite": suite, "variant": variant, "host": f"{args.host} ({kind})" if suite == "Autobahn" else
                         f"{args.host} ({kind} server)", "tests": 0, "passed": 0, "skipped": 0, "failed": 0, "recorded": 0,
                         "status": "error"}
                report = os.path.join(d, report_name)   # relative to the repository root, as the scripts write it
                m = None
                if os.path.isfile(report):
                    for rl in open(report, encoding="utf-8", errors="replace"):
                        m = re.match(r"^(\d+) tests, (\d+) passed, (\d+) skipped, (\d+) failed(?:, (\d+) recorded)?", rl.strip()) or m
                if m:
                    t, p, sk, fl = (int(x) for x in m.groups()[:4])
                    rc = int(m.group(5) or 0)
                    entry.update(tests=t, passed=p, skipped=sk, failed=fl, recorded=rc,
                                 status="fail" if fl != rc or sk or p + fl != t else "pass")
                else:
                    problems.append(f"{suite} {kind} {variant}: declared in {path}, no summary in {d}/{report_name}")
                rec["conformance"].append(entry)
    # the QUIC Interop Runner's result files (run-local.sh: <run>/<peer>-<role>.json beside its log directory, and
    # <peer>-<role>-rerun[N]-<case>.json for a cell it ran again): a cell of a rerun replaces the earlier one. Each cell
    # keeps where its logs are inside the job's interop artifact (<run>/<peer>-<role>/<server>_<client>/<case>), the start
    # and end of its result file's run (the runner has no time per cell), how often it ran, and for a failed cell the
    # end of its output.txt, so the page still says something once the artifact has expired
    if args.interop_artifact:
        if not str(args.interop_artifact).isdigit():
            sys.exit(f"verify.py collect: --interop-artifact '{args.interop_artifact}' is not an artifact id")
        rec["interop_artifact"] = int(args.interop_artifact)
    runner_cells = {}
    # the cells CI requires at the commit collected (its checkout): a page of another commit shows that commit's
    # requirement, not its own (verify.py build reads the ref's file only for records without it)
    req_file = os.path.join("tools", "interop", "required.json")
    required_here = load_required(".") if args.interop_runner and os.path.isfile(req_file) else None
    for spec in args.interop_runner or []:
        image, pattern = _split(spec, "--interop-runner")
        for f in matched("--interop-runner", spec, _files(pattern)):
            try:
                r = json.load(open(f, encoding="utf-8"))
            except (OSError, ValueError):
                continue
            rr = RERUN.search(os.path.basename(f))
            attempt = 1 + (int(rr.group(1) or 1) if rr else 0)
            run_dir = os.path.basename(os.path.dirname(os.path.abspath(f)))
            # the log directory beside the result file, of the same name (run-local.sh); never the file's own log_dir,
            # which is a path of the machine that ran it
            log_dir = os.path.basename(f)[:-5] if f.endswith(".json") else ""
            if not os.path.isdir(os.path.join(os.path.dirname(os.path.abspath(f)), log_dir)):
                log_dir = ""
            when = {k: _iso(r.get(k)) for k in ("start_time", "end_time")}
            servers, clients = r.get("servers") or [], r.get("clients") or []
            for ci, client in enumerate(clients):
                for si, server in enumerate(servers):
                    idx = ci * len(servers) + si
                    cells = (r.get("results") or [])[idx] if idx < len(r.get("results") or []) else []
                    for cell in cells or []:
                        case = cell.get("name", "")
                        key = (image, server, client, case)
                        if key in runner_cells and runner_cells[key]["attempt"] > attempt:
                            continue
                        rel = "/".join(x for x in (run_dir, log_dir, f"{server}_{client}", case) if x) if log_dir else ""
                        entry = {"image": image, "server": server, "client": client, "case": case,
                                 "result": cell.get("result", ""), "attempt": attempt, "log": _safe_rel(rel),
                                 "started": when["start_time"], "ended": when["end_time"]}
                        if required_here is not None:
                            entry["required"] = f"{server}->{client}:{case}" in required_here
                        if entry["result"] not in ("succeeded", "unsupported") and log_dir:
                            entry["excerpt"] = _excerpt(os.path.join(os.path.dirname(os.path.abspath(f)), log_dir,
                                                                     f"{server}_{client}", case, "output.txt"))
                        runner_cells[key] = entry
    for key in sorted(runner_cells):
        c = runner_cells[key]
        c["runs"] = c.pop("attempt")
        rec["interop_runner"].append(c)
    for pattern in args.bench or []:
        rec["bench"].update(history.bench_figures(matched("--bench", pattern, _files(pattern))))
    if args.bench:
        for key in history.BENCH_KEYS:
            if key not in rec["bench"]:
                print(f"verify.py collect: --bench: no figure {key} (its test did not run or print it)", file=sys.stderr)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(rec, f, indent=1, sort_keys=True)
    n = len(rec["results"])
    print(f"verify.py collect: {args.out}: {n} test records, {len(rec['cases'])} cases, {len(rec['sizes'])} sizes, "
          f"{len(rec['interop_runner'])} interop cells", file=sys.stderr)
    for p in problems:
        print(f"verify.py collect: {p}", file=sys.stderr)
    return 1 if problems else 0


# ------------------------------------------------------------------------------------------------------------- the model

def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def load_ci(meta_path, data_dir, sha):
    """(meta, records) of the build.yml run of SHA; (None, []) when there is no run. Raises Refused on anything that is not
    exactly that commit's successful run."""
    if not meta_path or not os.path.isfile(meta_path):
        return None, []
    meta = load_json(meta_path)
    if meta.get("headSha") != sha:
        raise Refused(f"the build.yml run {meta.get('databaseId')} is of commit {meta.get('headSha')}, not {sha}")
    if meta.get("conclusion") != "success":
        raise Refused(f"the build.yml run {meta.get('databaseId')} concluded '{meta.get('conclusion')}', not success")
    if meta.get("event") == "pull_request":
        raise Refused(f"the build.yml run {meta.get('databaseId')} is a pull_request run (it built a merge commit)")
    by_lane, seen = {}, set()
    for f in sorted(glob.glob(os.path.join(data_dir or "", "**", "*.json"), recursive=True)) if data_dir else []:
        rec = load_json(f)
        if rec.get("schema") != SCHEMA:
            raise Refused(f"{os.path.basename(f)}: schema {rec.get('schema')}, expected {SCHEMA}")
        if rec.get("sha") != sha:
            raise Refused(f"{os.path.basename(f)} (lane {rec.get('lane')}) is of commit {rec.get('sha')}, not {sha}")
        if rec.get("run_id") != meta.get("databaseId"):
            raise Refused(f"{os.path.basename(f)} (lane {rec.get('lane')}) is from run {rec.get('run_id')}, not {meta.get('databaseId')}")
        attempt = rec.get("run_attempt")
        if not isinstance(attempt, int) or attempt < 1 or attempt > int(meta.get("attempt") or 1):
            raise Refused(f"{os.path.basename(f)} (lane {rec.get('lane')}) is from attempt {attempt}, the run has {meta.get('attempt') or 1}")
        # a re-run job uploads its lane again under a new attempt: only the newest attempt of a lane counts (an earlier,
        # failed attempt's record never shows on the successful run); two records of one lane and attempt are refused
        if (rec["lane"], attempt) in seen:
            raise Refused(f"two records of lane {rec['lane']} from attempt {attempt}")
        seen.add((rec["lane"], attempt))
        prev = by_lane.get(rec["lane"])
        if not prev or prev["run_attempt"] < attempt:
            by_lane[rec["lane"]] = rec
    return meta, [by_lane[k] for k in sorted(by_lane)]


def load_pairs(path):
    """engine-pairs.tsv: class, test-name regex ('*' for all), client, server, wire; the first matching row wins."""
    rows = []
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\n")
        if not line.strip() or line.startswith("#"):
            continue
        cols = line.split("\t")
        if len(cols) != 5:
            sys.exit(f"verify.py: {path}: not 5 tab-separated columns: {line!r}")
        rows.append(cols)
    return rows


def pair_of(rows, cls, name):
    for c, rx, client, server, wire in rows:
        if c == cls and (rx == "*" or re.search(rx, name)):
            return client, server, wire
    return None


def check_pairs(sources, pairs_path):
    rows = load_pairs(pairs_path)
    known = {r[0] for r in rows}
    classes = set()
    for d, _, files in os.walk(sources):
        for f in files:
            if f.endswith(".kt"):
                for m in re.finditer(r"^(?:internal |public )?class (\w+Test)\b", open(os.path.join(d, f), encoding="utf-8").read(), re.M):
                    classes.add(m.group(1))
    missing = sorted(classes - known)
    stale = sorted(known - classes)
    for c in missing:
        print(f"check-pairs: {c} has no row in {pairs_path}")
    for c in stale:
        print(f"check-pairs: {pairs_path} names {c}, which is not a test class of {sources}")
    print(f"check-pairs: {len(classes)} test classes, {len(rows)} rows", file=sys.stderr)
    return 1 if missing or stale or not classes else 0


def rfc_summary(path):
    sections, rows, section = [], [], None
    if not os.path.isfile(path):
        return None
    for line in open(path, encoding="utf-8"):
        if line.startswith("## "):
            section = line[3:].strip()
            continue
        if section and line.startswith("| ") and not line.startswith("| RFC |"):
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) >= 6 and cells[2] in STATUS:
                m = re.search(r"\]\(([^)]+)\)", cells[5])
                rows.append({"section": section, "rfc": cells[0], "topic": cells[1], "status": cells[2], "since": cells[3],
                             "summary": cells[4], "details": m.group(1) if m else ""})
                if section not in sections:
                    sections.append(section)
    per = {s: {k: sum(1 for r in rows if r["section"] == s and r["status"] == k) for k in STATUS} for s in sections}
    total = {k: sum(1 for r in rows if r["status"] == k) for k in STATUS}
    return {"sections": per, "total": total, "open": [r for r in rows if r["status"] in ("🔶", "❌")]}


def median(xs):
    return statistics.median(xs) if xs else None


def benchmarks_summary(src):
    d = os.path.join(src, "docs", "benchmarks")
    if not os.path.isdir(d):
        return None
    out = {"env": {}, "goodput": [], "handshakes": []}
    env = os.path.join(d, "env.txt")
    if os.path.isfile(env):
        for line in open(env, encoding="utf-8"):
            for key in ("date", "commit"):
                if line.startswith(key + ":") and key not in out["env"]:
                    out["env"][key] = line.split(":", 1)[1].split(" (")[0].strip()   # without the remark in parentheses
    import csv
    gp = os.path.join(d, "goodput.csv")
    if os.path.isfile(gp):
        groups = {}
        for r in csv.DictReader(open(gp, encoding="utf-8")):
            g = groups.setdefault((r["server"], r["client"], r["measurement"]), {"ok": [], "runs": 0})
            g["runs"] += 1
            if r.get("ok") == "1" and r.get("kbps"):
                g["ok"].append(float(r["kbps"]))
        for (s, c, meas), g in sorted(groups.items()):
            out["goodput"].append({"server": s, "client": c, "measurement": meas, "runs": g["runs"], "ok": len(g["ok"]),
                                   "median_kbps": median(g["ok"])})
    hs = os.path.join(d, "handshakes.csv")
    if os.path.isfile(hs):
        groups = {}
        for r in csv.DictReader(open(hs, encoding="utf-8")):
            groups.setdefault((r["server"], r["client"]), []).append(float(r["hs_per_s"]))
        for (s, c), v in sorted(groups.items()):
            out["handshakes"].append({"server": s, "client": c, "runs": len(v), "median": median(v)})
    return out


def fuzz_model(src, targets_file, fuzz_meta, stats_dir, records):
    if targets_file and os.path.isfile(targets_file):
        targets = [t.strip() for t in open(targets_file, encoding="utf-8") if t.strip()]
    else:
        targets = []
    corpus_root = os.path.join(src, "tools", "fuzz", "corpus")
    corpus = {}
    if os.path.isdir(corpus_root):
        for t in sorted(os.listdir(corpus_root)):
            p = os.path.join(corpus_root, t)
            if os.path.isdir(p):
                files = [os.path.join(dd, f) for dd, _, fs in os.walk(p) for f in fs]
                corpus[t] = {"files": len(files), "bytes": sum(os.path.getsize(f) for f in files)}
    if not targets:
        targets = sorted(corpus)
    # every JVM lane runs the fuzz test classes; the macOS lane (apple) is the one whose regression step is named, the
    # others count only when it is missing
    regression = None
    for r in sorted(records, key=lambda r: r["lane"] != "apple"):
        if r.get("fuzz_regression"):
            regression = {"tests": r["fuzz_regression"]["tests"], "failed": r["fuzz_regression"]["failed"], "host": r["host"]}
            break
    campaign = None
    if fuzz_meta and os.path.isfile(fuzz_meta):
        meta = load_json(fuzz_meta)
        per = {}
        for f in sorted(glob.glob(os.path.join(stats_dir or "", "**", "stats.tsv"), recursive=True)) if stats_dir else []:
            for line in open(f, encoding="utf-8", errors="replace"):
                c = line.rstrip("\n").split("\t")
                if len(c) < 8 or not c[2].isdigit():
                    continue
                p = per.setdefault(c[1], {"slices": 0, "seconds": 0, "execs": 0, "cov": 0, "corpus": 0, "finding": False})
                p["slices"] += 1
                p["seconds"] += int(c[2])
                p["execs"] += int(c[3]) if c[3].isdigit() else 0
                p["cov"] = max(p["cov"], int(c[4]) if c[4].isdigit() else 0)
                p["corpus"] = int(c[6]) if c[6].isdigit() else p["corpus"]
                # the result names a finding's file: only whether there was one is shown (fuzz.yml keeps them private)
                p["finding"] |= c[7] not in ("ok", "load-timeout")
        campaign = {"run_id": meta.get("databaseId"), "sha": meta.get("headSha", ""), "date": meta.get("createdAt", ""),
                    "url": meta.get("url", ""), "conclusion": meta.get("conclusion", ""), "targets": per}
    return {"targets": targets, "corpus": corpus, "regression": regression, "campaign": campaign}


def perf_model(perf_meta, perf_dir, sha):
    if not perf_meta or not os.path.isfile(perf_meta):
        return None
    meta = load_json(perf_meta)
    cells = []
    for f in sorted(glob.glob(os.path.join(perf_dir or "", "**", "*.json"), recursive=True)) if perf_dir else []:
        try:
            r = load_json(f)
        except ValueError:
            continue
        servers, clients = r.get("servers") or [], r.get("clients") or []
        for ci, client in enumerate(clients):
            for si, server in enumerate(servers):
                idx = ci * len(servers) + si
                for cell in ((r.get("measurements") or [])[idx] if idx < len(r.get("measurements") or []) else []) or []:
                    m = re.match(r"^([0-9.]+)", cell.get("details") or "")
                    cells.append({"server": server, "client": client, "measurement": cell.get("name", ""),
                                  "result": cell.get("result", ""), "kbps": float(m.group(1)) if m else None})
    return {"run_id": meta.get("databaseId"), "sha": meta.get("headSha", ""), "date": meta.get("createdAt", ""),
            "url": meta.get("url", ""), "conclusion": meta.get("conclusion", ""), "this_commit": meta.get("headSha") == sha,
            "cells": cells}


# the public HTTP/3 check's targets (PublicH3Main) and the stack each one runs, as docs/how-we-verify.md lists them;
# verify-test compares the names with the check's sources
PUBLIC_H3_STACKS = {"Cloudflare": "Cloudflare quiche", "Google": "Google QUICHE", "Meta": "mvfst", "Fastly": "quicly (H2O)",
                    "LiteSpeed": "LSQUIC", "nginx": "nginx QUIC"}
PUBLIC_H3_CHECKS = ["HTTP/3", "Alt-Svc", "0-RTT", "Migration", "ECH"]
PUBLIC_H3_VERDICTS = {"Pass": "pass", "NotApplicable": "na", "Warn": "warn", "Fail": "fail"}
# an IPv4 or IPv6 address (IPv6: with "::" or its seven colons, so a time of day stays)
_ADDRESS = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?!\w|\.\d)|(?<![\w.:])(?:(?=[0-9A-Fa-f:]*::|(?:[0-9A-Fa-f]{1,4}:){6})[0-9A-Fa-f:]{2,}"
                      r"(?:\.\d{1,3}){0,3})(?![\w:])")
REASON_CHARS = 300


def public_h3_model(meta_path, results_path):
    """The newest public-h3.yml run on main with results (pages.yml), whatever its conclusion: a red cell is what the page
    is for. None without one; a file that does not read, or holds something else than the check writes, is left out with
    a warning and never stops the build. A reason can carry a server's text: one line, cut, without addresses."""
    if not meta_path or not os.path.isfile(meta_path) or not results_path or not os.path.isfile(results_path):
        return None
    try:
        meta, rows = load_json(meta_path), load_json(results_path)
        if not isinstance(meta, dict) or not isinstance(rows, list) or not rows:
            raise ValueError("no run or no results")
        cells = []
        for row in rows:
            reason = _ADDRESS.sub("<address>", " ".join(str(row["reason"]).split()))
            cells.append({"target": str(row["target"]), "check": str(row["check"]),
                          "verdict": PUBLIC_H3_VERDICTS[row["verdict"]],
                          "reason": reason if len(reason) <= REASON_CHARS else reason[:REASON_CHARS] + "…"})
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"verify.py build: the public-h3 results are not used: {type(e).__name__}: {e}", file=sys.stderr)
        return None
    return {"run_id": meta.get("databaseId"), "sha": meta.get("headSha", ""), "date": meta.get("createdAt", ""),
            "url": meta.get("url", ""), "conclusion": meta.get("conclusion", ""), "newest": meta.get("newest") is True,
            "cells": cells}


def has_data(model):
    """CI results to show: a run and at least one of its records (after 30 days the artifacts are gone, the run is not)."""
    return model["run"] is not None and bool(model["lanes"])


def status_of(rows):
    if not rows:
        return "none"
    if any(r["status"] in ("fail", "error") for r in rows):
        return "fail"
    if all(r["status"] == "empty" for r in rows):
        return "empty"
    return "pass"


def load_required(src):
    """The cells of tools/interop/required.json at the ref ("<server>-><client>:<case>", as check-required.py reads it): the ones CI keeps green."""
    try:
        data = json.load(open(os.path.join(src, "tools", "interop", "required.json"), encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    return {x for x in data.get("required") or [] if isinstance(x, str)}


def load_interop(meta_path, data_dir):
    """(meta, records) of the weekly run's interop lanes (pages.yml: the newest weekly run with interop records, which says
    "newest": true when no newer one was passed over): its own commit, any conclusion (a red cell is what the page is
    for); a file that is no JSON object, or records of another commit or run, are refused, other lanes ignored."""
    if not meta_path or not os.path.isfile(meta_path):
        return {}, []
    def read(path):   # an empty or cut file (a gh call that failed half-way) refuses the run, it does not stop the build
        try:
            got = load_json(path)
        except (ValueError, OSError) as e:
            raise Refused(f"{os.path.basename(path)} does not read as JSON ({e})") from None
        if not isinstance(got, dict):
            raise Refused(f"{os.path.basename(path)} is no JSON object")
        return got
    meta = read(meta_path)
    by_lane = {}
    for f in sorted(glob.glob(os.path.join(data_dir or "", "**", "*.json"), recursive=True)) if data_dir else []:
        rec = read(f)
        if rec.get("schema") != SCHEMA or not str(rec.get("lane", "")).startswith("interop-"):
            continue
        if rec.get("sha") != meta.get("headSha") or rec.get("run_id") != meta.get("databaseId"):
            raise Refused(f"{os.path.basename(f)} (lane {rec.get('lane')}) is not of the interop run {meta.get('databaseId')}")
        prev = by_lane.get(rec["lane"])
        if not prev or prev.get("run_attempt", 0) < rec.get("run_attempt", 0):
            by_lane[rec["lane"]] = rec
    return meta, [by_lane[k] for k in sorted(by_lane)]


def runner_model(records, required):
    """The per-peer summaries and every cell of the QUIC Interop Runner records: Kuicksilver (ours, an image) as client
    or server against a peer, one case; a cell says whether tools/interop/required.json requires it, where its logs are
    and, for a failure, the end of its output."""
    runner, cells_out = {}, []
    for rec in records:
        for cell in rec["interop_runner"]:
            ours = cell["server"] if cell["server"].startswith("kuicksilver") else cell["client"]
            peer = cell["client"] if ours == cell["server"] else cell["server"]
            role = "server" if ours == cell["server"] else "client"
            r = runner.setdefault((cell["image"], peer, role), {"image": cell["image"], "peer": peer, "role": role,
                                                                 "succeeded": 0, "failed": 0, "unsupported": 0, "failures": []})
            res = cell["result"]
            out = {"image": cell["image"], "ours": ours, "peer": peer, "role": role, "case": cell["case"],
                   "result": res if res in ("succeeded", "unsupported") else "failed", "lane": rec["lane"],
                   "required": cell["required"] if isinstance(cell.get("required"), bool)
                   else f'{cell["server"]}->{cell["client"]}:{cell["case"]}' in required}
            for k in ("log", "started", "ended", "excerpt", "runs"):
                if cell.get(k):
                    out[k] = cell[k]
            if rec.get("interop_artifact"):
                out["artifact"] = rec["interop_artifact"]
            cells_out.append(out)
            if res == "succeeded":
                r["succeeded"] += 1
            elif res == "unsupported":
                r["unsupported"] += 1
            else:
                r["failed"] += 1
                r["failures"].append(cell["case"])
    return runner, cells_out


def build_model(args):
    meta, records = load_ci(args.meta, args.data, args.sha)
    pairs = load_pairs(args.pairs)
    results = [r for rec in records for r in rec["results"]]
    compiled = [c for rec in records for c in rec["compiled"]]
    platforms = []
    for t in TARGETS:
        rows = [r for r in results if r["target"] == t]
        hosts = []
        for h in sorted({r["host"] for r in rows}):
            hr = [r for r in rows if r["host"] == h]
            hosts.append({"host": h, "modules": len(hr), "tests": sum(r["tests"] for r in hr),
                          "passed": sum(r["passed"] for r in hr), "failed": sum(r["failed"] for r in hr),
                          "skipped": sum(r["skipped"] for r in hr), "status": status_of(hr),
                          "problems": sorted(r["module"] for r in hr if r["status"] in ("fail", "error"))})
        comp = [c for c in compiled if c["target"] == t]
        status = status_of(rows) if rows else ("compiled" if comp and all(c["outcome"] == "success" for c in comp)
                                               else "fail" if comp else "none")
        platforms.append({"target": t, "hosts": hosts, "compiled": comp, "status": status})
    # engine interop: the cases of the engine-interop module, mapped to pairs
    cells = {}
    unmapped = []
    for rec in records:
        for c in rec["cases"]:
            p = pair_of(pairs, c["class"], c["name"])
            if not p:
                unmapped.append(c)
                continue
            cell = cells.setdefault(p, {"client": p[0], "server": p[1], "wire": p[2], "tests": 0, "passed": 0, "failed": 0,
                                        "skipped": 0, "failures": []})
            cell["tests"] += 1
            key = {"pass": "passed", "fail": "failed", "skip": "skipped"}[c["outcome"]]
            cell[key] += 1
            if c["outcome"] == "fail":
                cell["failures"].append(f"{c['class']}.{c['name']}")
    interop = sorted(cells.values(), key=lambda c: (c["client"], c["server"], c["wire"]))
    for c in interop:
        c["status"] = "fail" if c["failed"] else "pass" if c["passed"] else "empty"
    conformance = [c for rec in records for c in rec["conformance"]]
    required = load_required(args.src)
    runner, cells_out = runner_model(records, required)
    runner_source = None
    if cells_out and meta:
        runner_source = {"own": True, "sha": args.sha, "id": meta.get("databaseId"), "date": meta.get("createdAt", ""),
                         "url": meta.get("url", ""), "event": meta.get("event", "")}
    elif getattr(args, "interop_meta", None):
        try:
            fmeta, frecs = load_interop(args.interop_meta, args.interop_data)
        except Refused as e:   # the page goes without the weekly cells rather than without its other results
            print(f"verify.py build: the weekly interop run is not used: {e}", file=sys.stderr)
            fmeta, frecs = {}, []
        runner, cells_out = runner_model(frecs, required)
        if cells_out:
            # own: this commit's run had no interop lanes; same: the weekly run is of this commit all the same (a failed
            # one, which the commit's own lookup of a successful run does not take)
            runner_source = {"own": False, "same": fmeta.get("headSha") == args.sha, "sha": fmeta.get("headSha", ""),
                             "id": fmeta.get("databaseId"), "date": fmeta.get("createdAt", ""), "url": fmeta.get("url", ""),
                             "event": fmeta.get("event", ""), "conclusion": fmeta.get("conclusion", ""),
                             # newest: pages.yml passed over no newer weekly run (one without readable interop
                             # records); only then does the page call it the newest
                             "newest": fmeta.get("newest") is True,
                             # lanes with records of the run's interop jobs (a cancelled or expired one has none)
                             "lanes": len(frecs), "lanes_of": fmeta.get("interopJobs")
                             if isinstance(fmeta.get("interopJobs"), int) else None}
    sizes = [s for rec in records for s in rec["sizes"]]
    bench = {}
    for rec in records:
        for k, v in (rec.get("bench") or {}).items():
            if k in history.BENCH_KEYS and isinstance(v, int):
                bench[k] = {"key": k, "value": v, "host": rec["host"]}
    return {
        "sha": args.sha,
        "version": args.version,
        "dir": args.dir or args.version,
        # a development snapshot of a commit on main (/dev/): its commit date; None for a release
        "snapshot": {"sha": args.sha, "date": args.snapshot_date} if args.dir == "dev" else None,
        "ref": args.ref,
        "run": None if meta is None else {"id": meta.get("databaseId"), "date": meta.get("createdAt", ""),
                                          "url": meta.get("url", ""), "event": meta.get("event", "")},
        "lanes": sorted(rec["lane"] for rec in records),
        "platforms": platforms,
        "interop": interop,
        "unmapped": unmapped,
        "conformance": conformance,
        "runner": sorted(runner.values(), key=lambda r: (r["image"], r["peer"], r["role"])),
        # every cell of the QUIC Interop Runner: Kuicksilver (ours, an image) as client or server against a peer, one case
        "runner_cells": sorted(cells_out, key=lambda c: (c["role"], c["peer"], c["image"], c["case"])),
        # the run those cells are from: this commit's (own) or the newest weekly run's, named on the page; None without cells
        "runner_source": runner_source,
        "fuzz": fuzz_model(args.src, args.fuzz_targets, args.fuzz_meta, args.fuzz_stats, records),
        "sizes": sizes,
        # the figures of the kuicksilver-bench tests (allocation gate, idle footprint), in history.BENCH order
        "bench": [bench[k] for k in history.BENCH_KEYS if k in bench],
        "perf": perf_model(args.perf_meta, args.perf, args.sha),
        "public_h3": public_h3_model(args.public_h3_meta, args.public_h3),
        "benchmarks": benchmarks_summary(args.src),
        "rfc": rfc_summary(os.path.join(args.src, "docs", "spec", "rfc-compliance.md")),
        "process": process_anchors(args.src),
        "schema": MODEL_SCHEMA,
    }


# -------------------------------------------------------------------------------------------------------------- badges

def badge(label, value, color):
    """A flat badge in the shields.io layout; the width is estimated from the text (Verdana 11px, about 6.5 px a char)."""
    lw = int(len(label) * 6.5) + 12
    vw = int(len(value) * 6.5) + 12
    w = lw + vw
    e = html.escape
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="20" role="img" aria-label="{e(label)}: {e(value)}">'
        f"<title>{e(label)}: {e(value)}</title>"
        f'<rect width="{lw}" height="20" fill="#555"/><rect x="{lw}" width="{vw}" height="20" fill="{color}"/>'
        '<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
        f'<text x="{lw / 2}" y="14">{e(label)}</text><text x="{lw + vw / 2}" y="14">{e(value)}</text></g></svg>\n'
    )


GREEN, RED, GREY, AMBER = "#2da44e", "#cf222e", "#6e7781", "#bf8700"


def badges(model):
    """Language-independent badges (English labels, as on every README)."""
    out = {}
    if not has_data(model):
        out["tests"] = badge("test runs", "no data", GREY)
        out["platforms"] = badge("platforms", "no data", GREY)
        out["engine-interop"] = badge("engine interop", "no data", GREY)
    else:
        passed = sum(h["passed"] for p in model["platforms"] for h in p["hosts"])
        failed = sum(h["failed"] for p in model["platforms"] for h in p["hosts"])
        # every test run of every CI host: a JVM test that runs on five hosts counts five times (the platform page says so)
        out["tests"] = badge("test runs", f"{passed} passed" + (f", {failed} failed" if failed else ""),
                             RED if failed else GREEN if passed else GREY)
        ok = sum(1 for p in model["platforms"] if p["status"] in ("pass", "compiled"))
        bad = any(p["status"] == "fail" for p in model["platforms"])
        out["platforms"] = badge("platforms", f"{ok}/{len(TARGETS)} green", RED if bad else GREEN if ok == len(TARGETS) else AMBER)
        good = sum(1 for c in model["interop"] if c["status"] == "pass")
        out["engine-interop"] = badge("engine interop", f"{good}/{len(model['interop'])} pairs" if model["interop"] else "no data",
                                      RED if good < len(model["interop"]) else GREEN if model["interop"] else GREY)
    rfc = model["rfc"]
    out["rfc"] = (badge("RFC", f"{rfc['total']['✅']} met, {rfc['total']['🔶']} partial", GREEN if not rfc["total"]["🔶"] else AMBER)
                  if rfc else badge("RFC", "no data", GREY))
    return out


# --------------------------------------------------------------------------------------------------------------- pages

def esc(x):
    return html.escape(str(x))


def num(n):
    return f"{n:,}".replace(",", " ") if isinstance(n, int) else esc(n)


def kib(b):
    return f"{b / 1024:,.1f}".replace(",", " ") + " KiB"


def short(sha):
    return sha[:12] if sha else ""


def date_of(ts):
    return ts.replace("T", " ").rstrip("Z")[:16] + " UTC" if ts else ""


def mark(m, status):
    cls = {"pass": "pass", "compiled": "pass", "fail": "fail", "error": "fail", "empty": "warn", "none": "nodata"}.get(status, "nodata")
    return f'<span class="{cls}">{esc(m("status." + status))}</span>'


def gh(model, path):
    return f"{REPO_URL}/blob/{model['ref']}/{path}"


def table(head, rows, nums=(), sortable=True):
    th = "".join(f'<th scope="col"{" class=num" if i in nums else ""}>{h}</th>' for i, h in enumerate(head))
    body = "".join("<tr>" + "".join(f'<td{" class=num" if i in nums else ""}>{c}</td>' for i, c in enumerate(r)) + "</tr>"
                   for r in rows)
    return f"<table{' class=sortable' if sortable and len(rows) > 1 else ''}><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table>"


def nodata(m, key="nodata.run"):
    return f'<p class="nodata">{esc(m(key))}</p>'


def provenance(m, model):
    dev = " <!--ksl:slink:dev--><!--/ksl:slink-->"   # site.py index: the same page of dev, where there is one
    if model["run"] is None:
        return f'<p class="prov">{esc(m("prov.none", sha=model["sha"]))}{dev}</p>'
    r = model["run"]
    if not has_data(model):
        return (f'<p class="prov">{esc(m("prov.expired", sha=model["sha"], date=date_of(r["date"])))} '
                f'<a href="{esc(r["url"])}">{esc(m("prov.link", id=r["id"]))}</a>{dev}</p>')
    return (f'<p class="prov">{esc(m("prov.run", sha=model["sha"], date=date_of(r["date"])))} '
            f'<a href="{esc(r["url"])}">{esc(m("prov.link", id=r["id"]))}</a></p>')


def page_index(m, model, rel_badges):
    imgs = "".join(f'<img src="{rel_badges}{n}.svg" alt="{esc(n)}">' for n in ("tests", "platforms", "engine-interop", "rfc"))
    rows = []
    for p in PAGES[1:]:
        rows.append([f'<a href="{p}.html">{esc(m("page." + p))}</a>', esc(m("lead." + p))])
    return (f"<h1>{esc(m('page.index'))}</h1>\n{provenance(m, model)}\n<p class=badges>{imgs}</p>\n"
            f"<p>{esc(m('index.intro'))}</p>\n" + table([esc(m("col.section")), esc(m("col.what"))], rows, sortable=False))


def page_platforms(m, model):
    if not has_data(model):
        return nodata(m)
    rows = []
    for p in model["platforms"]:
        if p["hosts"]:
            for h in p["hosts"]:
                problems = (" " + esc(m("platforms.problems", modules=", ".join(h["problems"])))) if h["problems"] else ""
                rows.append([f"<code>{esc(p['target'])}</code>", esc(h["host"]), num(h["modules"]), num(h["tests"]),
                             num(h["passed"]), num(h["failed"]), num(h["skipped"]), mark(m, h["status"]) + problems])
        elif p["compiled"]:
            for c in p["compiled"]:
                st = "compiled" if c["outcome"] == "success" else "fail"
                rows.append([f"<code>{esc(p['target'])}</code>", esc(c["host"]), "", "", "", "", "",
                             mark(m, st) + " " + esc(m("platforms.compiledOnly"))])
        else:
            rows.append([f"<code>{esc(p['target'])}</code>", "", "", "", "", "", "", mark(m, "none")])
    head = [m("col.target"), m("col.where"), m("col.modules"), m("col.tests"), m("col.passed"), m("col.failed"),
            m("col.skipped"), m("col.status")]
    return (f"<p>{esc(m('platforms.intro'))} <!--ksl:glink:platforms--><!--/ksl:glink--></p>\n" + table([esc(h) for h in head], rows, nums=(2, 3, 4, 5, 6)) +
            f'\n<p class="note">{esc(m("platforms.note"))}</p>')


def page_interop(m, model):
    out = [f"<p>{esc(m('interop.intro'))} <a href=\"{gh(model, 'docs/spec/interop.md')}\">docs/spec/interop.md</a></p>"]
    if not has_data(model):
        out.append(nodata(m))
    elif not model["interop"]:
        out.append(nodata(m, "nodata.lane"))
    else:
        clients = sorted({c["client"] for c in model["interop"]})
        servers = sorted({c["server"] for c in model["interop"]})
        grid = []
        for cl in clients:
            row = [esc(cl)]
            for sv in servers:
                here = [c for c in model["interop"] if c["client"] == cl and c["server"] == sv]
                row.append(" ".join(f'<span class="{"pass" if c["status"] == "pass" else "fail" if c["status"] == "fail" else "warn"}">'
                                    f'{esc(c["wire"])} {"✓" if c["status"] == "pass" else "✗" if c["status"] == "fail" else "?"}</span>'
                                    for c in here) or "—")
            grid.append(row)
        out.append(f"<h2>{esc(m('interop.grid'))}</h2>")
        out.append(table([esc(m("col.clientServer"))] + [esc(s) for s in servers], grid))
        if any("—" in row for row in grid):
            out.append(f'<p class="note">{esc(m("interop.dash"))}</p>')
        out.append(f"<h2>{esc(m('interop.pairs'))}</h2>")
        rows = [[esc(c["client"]), esc(c["server"]), esc(c["wire"]), num(c["tests"]), num(c["passed"]), num(c["failed"]),
                 num(c["skipped"]), mark(m, c["status"]) + ("<br><small>" + esc(", ".join(c["failures"])) + "</small>" if c["failures"] else "")]
                for c in model["interop"]]
        out.append(table([esc(m(k)) for k in ("col.client", "col.server", "col.wire", "col.tests", "col.passed", "col.failed",
                                              "col.skipped", "col.status")], rows, nums=(3, 4, 5, 6)))
    out.append(f"<h2>{esc(m('interop.runner'))}</h2>")
    out.append(runner_source_note(m, model))   # the summary below is of that run too, not of the provenance line's
    if model["runner"]:
        rows = [[esc(r["image"]), esc(r["peer"]), esc(m("role." + r["role"])), num(r["succeeded"]), num(r["failed"]),
                 num(r["unsupported"]), (mark(m, "fail") + " <small>" + esc(", ".join(r["failures"])) + "</small>") if r["failed"] else mark(m, "pass")]
                for r in model["runner"]]
        out.append(table([esc(m(k)) for k in ("col.image", "col.peer", "col.role", "col.succeeded", "col.failed",
                                              "col.unsupported", "col.status")], rows, nums=(3, 4, 5)))
    else:
        out.append(f'<p class="nodata">{esc(m("interop.runnerNone"))} <a href="{WEEKLY_RUNS}">{esc(m("interop.weeklyRuns"))}</a> '
                   "<!--ksl:slink:dev--><!--/ksl:slink--></p>")
    if model.get("runner_cells"):
        out.append(runner_matrix(m, model))
    return "\n".join(out)


WEEKLY_RUNS = f"{REPO_URL}/actions/workflows/build.yml?query=event%3Aschedule"   # GitHub's list, open to everyone
RESULT_MARK = {"succeeded": ("pass", "✓"), "failed": ("fail", "✗"), "unsupported": ("nodata", "–")}


def runner_source_note(m, model):
    """Which run the runner's cells are from, when it is not this commit's: a weekly run (the newest only when pages.yml
    says so), its commit and date."""
    src = model.get("runner_source") or {}
    if not src or src.get("own"):
        return ""
    link = f'<a href="{esc(src.get("url", ""))}">{esc(m("prov.link", id=src.get("id")))}</a>' if src.get("url") else ""
    key = ("interop.fromWeeklySame" if src.get("same") else "interop.fromWeekly" if src.get("newest")
           else "interop.fromWeeklyOlder")
    part = ""
    if isinstance(src.get("lanes_of"), int) and isinstance(src.get("lanes"), int) and src["lanes"] < src["lanes_of"]:
        part = " " + esc(m("interop.lanesOf", n=src["lanes"], total=src["lanes_of"]))
    return (f'<p class="note">{esc(m(key, sha=str(src.get("sha", ""))[:12], date=str(src.get("date", ""))[:10]))}{part}'
            f" {link}</p>")


def _cell_id(c):
    return re.sub(r"[^a-z0-9-]+", "-", f'cell-{c["role"]}-{c["peer"]}-{c["image"]}-{c["case"]}'.lower())


def runner_matrix(m, model):
    """The QUIC Interop Runner as the runner's own site shows it: per role a grid of peer (and image) × test case, a cell
    per result linked to its logs (the job's interop artifact, else the run), a required cell (tools/interop/required.json)
    outlined; a summary per peer; then every failed cell with the end of its output, which outlives the artifact. A
    result filter of style only, a text filter and column sorting from the page's script."""
    cells = model["runner_cells"]
    src = model.get("runner_source") or model.get("run") or {}
    when = f'{str(src.get("date", ""))[:10]}, {m("prov.link", id=src.get("id"))}' if src else ""
    cases = sorted({c["case"] for c in cells})
    # the run's note stands once, under the runner's h2 above: the matrix is of the same run
    out = [f'<h2 id="matrix">{esc(m("interop.matrix"))}</h2>',
           f"<p>{esc(m('interop.matrixIntro'))} {esc(m('interop.requiredNote'))}</p>",
           '<p class="filter"><label>' + esc(m("ui.filter")) + ' <input type="search" data-filter="interop-matrix" '
           'autocomplete="off" spellcheck="false"></label></p>',
           '<div class="rfc-filter" role="group" aria-label="' + esc(m("ui.show")) + '">'
           '<input type="radio" name="im-f" id="im-all" checked><label for="im-all">' + esc(m("interop.allRows")) + "</label>"
           '<input type="radio" name="im-f" id="im-red"><label for="im-red">' + esc(m("interop.redRows")) + "</label>"]

    def logs_url(c):
        """The run's list of artifacts, not the artifact: GitHub answers 404 for that one's address to a reader who is
        not signed in, though anyone sees the list (and the job's artifact in it, named by the cell's lane)."""
        if c.get("artifact") and src.get("url"):
            return f'{src["url"]}#artifacts'
        return src.get("url", "")
    for role in ("client", "server"):
        mine = [c for c in cells if c["role"] == role]
        if not mine:
            continue
        rows = sorted({(c["peer"], c["image"], c["ours"]) for c in mine})
        head = ("<tr><th scope=\"col\">" + esc(m("col.peer")) + "</th><th scope=\"col\">" + esc(m("col.image"))
                + '</th><th scope="col" class="num">' + esc(m("interop.passedOf")) + "</th>"
                + "".join(f'<th scope="col" class="case"><span>{esc(k)}</span></th>' for k in cases) + "</tr>")
        body = []
        for peer, image, ours in rows:
            by = {c["case"]: c for c in mine if (c["peer"], c["image"]) == (peer, image)}
            ok = sum(1 for c in by.values() if c["result"] == "succeeded")
            tried = sum(1 for c in by.values() if c["result"] != "unsupported")
            red = any(c["result"] == "failed" for c in by.values())
            tds = []
            for k in cases:
                c = by.get(k)
                if not c:
                    tds.append('<td class="cell nodata" data-sort="3">·</td>')
                    continue
                cls, glyph = RESULT_MARK[c["result"]]
                pair = f"{ours} → {peer}" if role == "client" else f"{peer} → {ours}"
                bits = [f"{pair}: {k}, {c['result']}", m("interop.required") if c.get("required") else m("interop.notRequired"),
                        c["lane"]]
                if c.get("started"):
                    bits.append(c["started"].replace("T", " ").rstrip("Z") + " UTC")
                if c.get("runs", 1) > 1:
                    bits.append(m("interop.runs", n=c["runs"]))
                if c.get("log"):
                    bits.append(m("interop.logIn", path=c["log"]))
                title = esc(" · ".join(bits))
                href = f"#{_cell_id(c)}" if c["result"] == "failed" else logs_url(c)
                link = (f'<a href="{esc(href)}" title="{title}" aria-label="{title}">{glyph}</a>' if href
                        else f'<span title="{title}">{glyph}</span>')
                extra = " req" if c.get("required") else ""
                if c["result"] == "failed" and not c.get("required"):
                    extra += " known"
                tds.append(f'<td class="cell {cls}{extra}" data-sort="{ {"pass": 0, "fail": 2, "nodata": 1}[cls] }">{link}</td>')
            body.append(f'<tr class="{"red" if red else "green"}"><th scope="row">{esc(peer)}</th><td>{esc(image)}</td>'
                        f'<td class="num" data-sort="{ok / tried if tried else 0:.3f}">{ok}/{tried}</td>{"".join(tds)}</tr>')
        out.append(f'<h3>{esc(m("interop.as" + role.capitalize()))}</h3>'
                   f'<table class="matrix sortable" data-filtered="interop-matrix"><thead>{head}</thead>'
                   f'<tbody>{"".join(body)}</tbody></table>')
    out.append("</div>")
    peers = sorted({c["peer"] for c in cells})
    srows = []
    for peer in peers:
        mine = [c for c in cells if c["peer"] == peer]
        part = []
        for role in ("client", "server"):
            r = [c for c in mine if c["role"] == role]
            ok = sum(1 for c in r if c["result"] == "succeeded")
            tried = sum(1 for c in r if c["result"] != "unsupported")
            part.append(f'<td class="num" data-sort="{ok / tried if tried else 0:.3f}">{ok}/{tried}</td>')
        srows.append(f'<tr><th scope="row">{esc(peer)}</th>{"".join(part)}<td>{esc(when)}</td></tr>')
    out.append(f'<h3>{esc(m("interop.perPeer"))}</h3><table class="sortable"><thead><tr><th scope="col">{esc(m("col.peer"))}</th>'
               f'<th scope="col" class="num">{esc(m("interop.asClient"))}</th><th scope="col" class="num">'
               f'{esc(m("interop.asServer"))}</th><th scope="col">{esc(m("interop.lastRun"))}</th></tr></thead>'
               f'<tbody>{"".join(srows)}</tbody></table>')
    failed = [c for c in cells if c["result"] == "failed"]
    if failed:
        out.append(f'<h3 id="failed-cells">{esc(m("interop.failedCells"))}</h3>')
        items = []
        for c in failed:
            pair = f'{c["ours"]} → {c["peer"]}' if c["role"] == "client" else f'{c["peer"]} → {c["ours"]}'
            req = m("interop.required") if c.get("required") else m("interop.notRequired")
            url = logs_url(c)
            logs = (f' · <a href="{esc(url)}">{esc(m("interop.logs" if c.get("artifact") else "interop.theRun"))}</a>'
                    + (f" <code>{esc(c['log'])}</code>" if c.get("log") else "")) if url else ""
            excerpt = (f"<pre><code>{esc(c['excerpt'])}</code></pre>" if c.get("excerpt")
                       else f'<p class="nodata">{esc(m("interop.noExcerpt"))}</p>')
            items.append(f'<details id="{_cell_id(c)}" class="failed-cell"><summary><strong>{esc(pair)}: {esc(c["case"])}</strong> '
                         f'({esc(c["image"])}) · {esc(req)}{logs}</summary>{excerpt}</details>')
        out.append("".join(items))
    return "\n".join(out)


def page_public(m, model):
    out = [f"<p>{esc(m('public.intro'))}</p>"]
    p = model.get("public_h3")
    if not p:
        out.append(nodata(m, "public.none"))
    else:
        key = "public.runThis" if p["sha"] == model["sha"] else "public.runOther" if p["newest"] else "public.runOlder"
        out.append(f'<p class="note">{esc(m(key, sha=short(p["sha"]), date=date_of(p["date"])))} '
                   f'<a href="{esc(p["url"])}">{esc(m("prov.link", id=p["run_id"]))}</a></p>')
        by = {(c["target"], c["check"]): c for c in p["cells"]}
        # every server of the check, also one a run cut short never reached
        targets = list(PUBLIC_H3_STACKS) + [t for t in dict.fromkeys(c["target"] for c in p["cells"]) if t not in PUBLIC_H3_STACKS]
        reached = {c["target"] for c in p["cells"]}
        if p["conclusion"] != "success":
            out.append(f'<p class="note"><span class="fail">{esc(m("public.failedRun", conclusion=p["conclusion"]))}</span></p>')
        checks = PUBLIC_H3_CHECKS + [c for c in dict.fromkeys(c["check"] for c in p["cells"]) if c not in PUBLIC_H3_CHECKS]
        cls = {"pass": "pass", "fail": "fail", "warn": "warn", "na": "nodata"}
        rows = []
        for t in targets:
            row = [esc(t), esc(PUBLIC_H3_STACKS.get(t, "—"))]
            for c in checks:
                if t not in reached:
                    row.append(mark(m, "none"))
                    continue
                cell = by.get((t, c))
                row.append(f'<span class="{cls[cell["verdict"]]}">{esc(m("public." + cell["verdict"]))}</span>' if cell else "—")
            rows.append(row)
        out.append(table([esc(m("col.server")), esc(m("col.stack"))] + [esc(c) for c in checks], rows))
        out.append(f'<p class="note">{esc(m("public.legend"))}</p>')
        notes = [c for c in p["cells"] if c["verdict"] != "pass"]
        if notes:
            out.append(f"<h2>{esc(m('public.details'))}</h2>\n<ul>" + "".join(
                f'<li>{esc(c["target"])}, {esc(c["check"])}: <span class="{cls[c["verdict"]]}">{esc(m("public." + c["verdict"]))}</span>. '
                f'<span lang="en">{esc(c["reason"])}</span></li>' for c in notes) + "</ul>")
    out.append(f'<p><a href="{gh(model, "docs/how-we-verify.md")}#public-http3-servers">{esc(m("public.how"))}</a></p>')
    return "\n".join(out)


def page_conformance(m, model):
    rows = []
    for suite, variants in (("h2spec", ("tls", "h2c")), ("h3spec", ("server",)), ("Autobahn", ("server", "client"))):
        runs = [c for c in model["conformance"] if c["suite"] == suite]
        for variant in variants:
            mine = [c for c in runs if c["variant"] == variant]
            label = f"{esc(suite)} ({esc(variant)})"
            if mine:
                for c in mine:
                    status = mark(m, c["status"])
                    if c.get("recorded"):   # beside the verdict: the number cells are the same in every language
                        status += f' <small>{esc(m("conformance.recorded", n=c["recorded"]))}</small>'
                    rows.append([label, esc(c["host"]), num(c["tests"]), num(c["passed"]), num(c["skipped"]), num(c["failed"]),
                                 status])
            else:
                rows.append([label, "", "", "", "", "", f'<span class="nodata">{esc(m("conformance.notInCi"))}</span>'])
    return (f"<p>{esc(m('conformance.intro'))}</p>\n" +
            table([esc(m(k)) for k in ("col.suite", "col.where", "col.tests", "col.passed", "col.skipped", "col.failed", "col.status")],
                  rows, nums=(2, 3, 4, 5)) +
            f'\n<p class="note">{esc(m("conformance.local"))} <a href="{gh(model, "docs/spec/interop.md")}">docs/spec/interop.md</a></p>')


def page_fuzzing(m, model):
    f = model["fuzz"]
    out = [f"<p>{esc(m('fuzzing.intro', targets=len(f['targets'])))}</p>"]
    reg = f["regression"]
    out.append(f"<h2>{esc(m('fuzzing.regression'))}</h2>")
    if reg:
        out.append(f"<p>{esc(m('fuzzing.regressionCount', tests=reg['tests'], failed=reg['failed']))} "
                   f"{mark(m, 'fail' if reg['failed'] else 'pass')}</p>")
    else:
        out.append(nodata(m))
    out.append(f"<h2>{esc(m('fuzzing.targets'))}</h2>")
    camp = f["campaign"]
    rows = []
    for t in f["targets"]:
        c = f["corpus"].get(t)
        ct = camp["targets"].get(t) if camp else None
        rows.append([f"<code>{esc(t)}</code>", num(c["files"]) if c else "—", kib(c["bytes"]) if c else "—",
                     f"{ct['seconds'] / 3600:.1f}" if ct else "—", num(ct["execs"]) if ct else "—", num(ct["cov"]) if ct else "—",
                     (mark(m, "fail") if ct["finding"] else mark(m, "pass")) if ct else "—"])
    out.append(table([esc(m(k)) for k in ("col.fuzzTarget", "col.corpusFiles", "col.corpusSize", "col.hours", "col.execs",
                                          "col.coverage", "col.findings")], rows, nums=(1, 2, 3, 4, 5)))
    if camp:
        key = "fuzzing.campaignThis" if camp["sha"] == model["sha"] else "fuzzing.campaignOther"
        out.append(f'<p class="note">{esc(m(key, sha=short(camp["sha"]), date=date_of(camp["date"]), conclusion=camp["conclusion"]))} '
                   f'<a href="{esc(camp["url"])}">{esc(m("prov.link", id=camp["run_id"]))}</a></p>')
    else:
        out.append(nodata(m, "fuzzing.noCampaign"))
    out.append(f"<h2>{esc(m('fuzzing.mutation'))}</h2>\n" + nodata(m, "fuzzing.mutationNone"))
    return "\n".join(out)


def file_label(name):
    """An artifact's file name without its version: CI builds a release's commit as the -SNAPSHOT of its line, and
    that name on the pages of the release looks like another version's."""
    return site._release_version().IN_FILE_NAME.sub("", name)


def page_sizes(m, model):
    s = model["sizes"]
    out = [f"<p>{esc(m('sizes.intro'))}</p>"]
    if not has_data(model):
        return "\n".join(out + [nodata(m)])
    groups = [("sizes.android", [x for x in s if x["kind"] in ("aar", "aar-so")]),
              ("sizes.jni", [x for x in s if x["kind"] in ("jni", "jar")])]
    for key, items in groups:
        out.append(f"<h2>{esc(m(key))}</h2>")
        if items:
            out.append(table([esc(m("col.file")), esc(m("col.platform")), esc(m("col.size"))],
                             [[f"<code>{esc(file_label(x['name']))}</code>", esc(x["target"]), kib(x["bytes"])] for x in items], nums=(2,)))
        else:
            out.append(nodata(m, "nodata.lane"))
    out.append(f"<h2>{esc(m('sizes.klib'))}</h2>")
    kl = [x for x in s if x["kind"] == "klib"]
    if kl:
        rows = []
        for t in sorted({x["target"] for x in kl}):
            mine = [x for x in kl if x["target"] == t]
            rows.append([f"<code>{esc(t)}</code>", num(len(mine)), kib(sum(x["bytes"] for x in mine))])
        out.append(table([esc(m("col.target")), esc(m("col.modules")), esc(m("col.size"))], rows, nums=(1, 2)))
    else:
        out.append(nodata(m, "nodata.lane"))
    out.append(f"<h2>{esc(m('sizes.ios'))}</h2>")
    ios = [x for x in s if x["kind"] == "framework" or (x["kind"] == "zip" and "xcframework" in x["name"])]
    if ios:
        out.append(table([esc(m("col.file")), esc(m("col.platform")), esc(m("col.size"))],
                         [[f"<code>{esc(file_label(x['name']))}</code>", esc(x["target"]), kib(x["bytes"])] for x in ios], nums=(2,)))
        out.append(f'<p class="note">{esc(m("sizes.iosNote"))}</p>')
    else:
        out.append(nodata(m, "sizes.iosNone"))
    return "\n".join(out)


def page_benchmarks(m, model):
    out = [f"<p>{esc(m('benchmarks.intro'))} <a href=\"{gh(model, 'docs/benchmarks.md')}\">docs/benchmarks.md</a></p>"]
    out.append(f"<h2>{esc(m('benchmarks.thisCommit'))}</h2>")
    if model.get("bench"):
        out.append(table([esc(m("col.figure")), esc(m("col.value")), esc(m("col.where"))],
                         [[esc(metric_label(m, b["key"])), num(b["value"]) + " B", esc(b["host"])] for b in model["bench"]], nums=(1,)))
        out.append(f'<p class="note">{esc(m("benchmarks.thisCommitNote"))}</p>')
    else:
        out.append(nodata(m, "benchmarks.thisCommitNone"))
    out.append(page_history(m, model))
    out.append(f"<h2>{esc(m('benchmarks.perf'))}</h2>")
    p = model["perf"]
    if p and p["this_commit"] and p["cells"]:
        out.append(table([esc(m(k)) for k in ("col.server", "col.client", "col.measurement", "col.status", "col.kbps")],
                         [[esc(c["server"]), esc(c["client"]), esc(c["measurement"]),
                           mark(m, "pass" if c["result"] == "succeeded" else "fail"), num(int(c["kbps"])) if c["kbps"] else "—"]
                          for c in p["cells"]], nums=(4,)))
        cls = "" if p["conclusion"] == "success" else ' class="warn"'
        out.append(f'<p class="prov"><span{cls}>{esc(m("benchmarks.perfConclusion", id=p["run_id"], conclusion=p["conclusion"]))}</span> '
                   f'<a href="{esc(p["url"])}">{esc(m("prov.link", id=p["run_id"]))}</a></p>')
    else:
        out.append(nodata(m, "benchmarks.perfNone"))
    b = model["benchmarks"]
    out.append(f"<h2>{esc(m('benchmarks.committed'))}</h2>")
    if not b or not (b["goodput"] or b["handshakes"]):
        out.append(nodata(m, "benchmarks.committedNone"))
        return "\n".join(out)
    out.append(f'<p class="note">{esc(m("benchmarks.committedNote", date=b["env"].get("date", "?"), sha=short(b["env"].get("commit", ""))))}'
               f' <a href="{gh(model, "docs/benchmarks/env.txt")}">docs/benchmarks/env.txt</a></p>')
    if b["goodput"]:
        out.append(f"<h3>{esc(m('benchmarks.goodput'))}</h3>")
        out.append(table([esc(m(k)) for k in ("col.server", "col.client", "col.measurement", "col.runs", "col.kbps")],
                         [[esc(g["server"]), esc(g["client"]), esc(g["measurement"]), f"{g['ok']}/{g['runs']}",
                           num(int(g["median_kbps"])) if g["median_kbps"] is not None else "—"] for g in b["goodput"]], nums=(3, 4)))
    if b["handshakes"]:
        out.append(f"<h3>{esc(m('benchmarks.handshakes'))}</h3>")
        out.append(table([esc(m(k)) for k in ("col.server", "col.client", "col.runs", "col.hsPerS")],
                         [[esc(h["server"]), esc(h["client"]), num(h["runs"]), f"{h['median']:.0f}"] for h in b["handshakes"]],
                         nums=(2, 3)))
    return "\n".join(out)


def metric_label(m, key):
    """A metric's name in the page's language; file, target and peer names stay as they are."""
    parts = key.split(".")
    if key in history.BENCH_KEYS:
        return m("metric." + key)
    if parts[0] == "size" and len(parts) >= 3 and parts[1] in ("aar", "aar-so", "jni", "jar", "klib", "framework", "zip"):
        return m("metric.size." + parts[1], name=".".join(parts[2:]))
    if parts[0] == "perf" and len(parts) == 4:
        return m("metric.perf", measurement=parts[1], server=parts[2], client=parts[3])
    if parts[0] == "loops" and len(parts) >= 2:
        return m("metric.loops", name=" ".join(parts[1:]))
    return key


def fmt_value(v, unit):
    """A value with its unit, the same in every language: bytes as integers (sizes in KiB), rates without decimals."""
    if unit == "B":
        return num(int(round(v))) + " B"
    if unit == "KiB":   # v in bytes
        return kib(v)
    return f"{v:,.0f}".replace(",", "\u202f") + " " + esc(unit)


def fmt_change(m, row, unit):
    """A version row's change (plain text): a percentage of the previous median, or from a median of 0 the absolute change
    ("+4 096 B (from 0)")."""
    z = row.get("change_from_zero")
    if z is not None:
        return m("benchmarks.fromZero", change=("+" if z > 0 else "-") + html.unescape(fmt_value(abs(z), unit)))
    c = row["change"]
    return "—" if c is None else ("±0.0 %" if abs(c) < 0.05 else f"{c:+.1f} %")


def _version_cell(m, row):
    if row.get("after"):
        label = m("benchmarks.afterRelease", version=row["version"])
    else:
        label = m("benchmarks.inProgress", version=row["version"]) if row["in_progress"] else row["version"]
    if row["stats"] is None:
        label += " — " + m("benchmarks.fewRuns", n=row["n"], min=history.MIN_NOISY_RUNS)
    return esc(label)


def _span(row):
    f, l = row["first"], row["last"]
    if f is l or f["sha"] == l["sha"]:
        return f"<code>{esc(short(f['sha']))}</code> {esc(f['date'][:10])}"
    return (f"<code>{esc(short(f['sha']))}</code> {esc(f['date'][:10])} – <code>{esc(short(l['sha']))}</code> "
            f"{esc(l['date'][:10])}")


def _versions_table(m, metric, unit):
    rows = []
    for r in metric["versions"]:
        st = r["stats"]
        cells = [fmt_value(st[k], unit) for k in ("median", "min", "max")] if st else ["—", "—", "—"]
        rows.append([_version_cell(m, r), num(r["n"])] + cells + [esc(fmt_change(m, r, unit)), _span(r)])
    return table([esc(m(k)) for k in ("col.version", "col.commits" if metric["kind"] == "ci" else "col.runs", "col.median",
                                      "col.min", "col.max", "col.change", "col.span")], rows, nums=(1, 2, 3, 4, 5))


def _metric_html(m, metric):
    unit = "KiB" if metric["key"].startswith("size.") else metric["unit"]
    label = metric_label(m, metric["key"])
    pts = metric["points"]
    shown, ranges = history.downsample(pts)
    noisy = metric["kind"] in history.NOISY

    def describe(p):
        where = p["runner"] if noisy else p["host"]
        spread = f" (± {fmt_value(p['spread'], unit)})" if p.get("spread") else ""
        return (f"{short(p['sha'])} · {p['date'][:10]} · {p.get('label') or p['version']} · {where}: "
                f"{html.unescape(fmt_value(p['value'], unit))}{html.unescape(spread)}")

    out = [f"<h4>{esc(label)}</h4>",
           f'<figure class="metric">{history.chart(shown, label, lambda v: html.unescape(fmt_value(v, unit)), describe)}</figure>']
    if ranges:
        out.append(f'<p class="prov">{esc(m("benchmarks.downsampled", n=len(pts), ranges=ranges))}</p>')
    if noisy:
        out.append(table([esc(m(k)) for k in ("col.date", "col.commit", "col.version", "col.runner", "col.value", "col.spread", "col.run")],
                         [[esc(p["run_date"][:16].replace("T", " ")), f"<code>{esc(short(p['sha']))}</code>", esc(p.get("label") or p["version"]),
                           esc(p["runner"]), fmt_value(p["value"], unit),
                           ("± " + fmt_value(p["spread"], unit)) if p.get("spread") is not None else "—",
                           f'<a href="{REPO_URL}/actions/runs/{int(p["run_id"])}">{esc(m("prov.link", id=p["run_id"]))}</a>']
                          for p in pts], nums=(4, 5)))
    else:
        hosts = sorted({p["host"] for p in pts if p["host"]}) or ["—"]
        out.append(f'<p class="prov">{esc(m("benchmarks.conditions", hosts=", ".join(hosts), n=len(pts), first=pts[0]["date"][:10], last=pts[-1]["date"][:10]))}</p>')
    out.append(_versions_table(m, metric, unit))
    return "\n".join(out)


def page_history(m, model):
    out = [f"<h2>{esc(m('benchmarks.history'))}</h2>"]
    h = model.get("history")
    if h is None:
        return "\n".join(out + [f'<p class="note">{esc(m("benchmarks.historyPending"))}</p>'])
    out.append(f"<p>{esc(m('benchmarks.historyIntro'))}</p>")
    ci = [x for x in h["metrics"] if x["kind"] == "ci"]
    noisy = [x for x in h["metrics"] if x["kind"] in history.NOISY]
    if h.get("ignored"):
        out.append(f'<p class="warn">{esc(m("benchmarks.historyIgnored", n=h["ignored"]))}</p>')
    if not ci:
        out.append(nodata(m, "benchmarks.historyNone"))
    else:
        out.append(f'<p class="prov">{esc(m("benchmarks.historyRange", n=h["commits"], first=h["first"][:10], last=h["last"][:10]))}'
                   + (f' {esc(m("benchmarks.historySeeded", n=h["seeded"]))}' if h["seeded"] else "") + "</p>")
        for group in ("alloc", "idle", "size"):
            mine = [x for x in ci if x["key"].split(".")[0] == group]
            if not mine:
                continue
            title = esc(m("benchmarks.group." + ("sizes" if group == "size" else group)))
            body = "\n".join(_metric_html(m, x) for x in mine)
            out.append(f"<details><summary><h3>{title}</h3></summary>\n{body}\n</details>" if group == "size" else f"<h3>{title}</h3>\n{body}")
    out.append(f"<h3>{esc(m('benchmarks.group.noisy'))}</h3>")
    out.append(f'<p class="note">{esc(m("benchmarks.noisyIntro", min=history.MIN_NOISY_RUNS))}</p>')
    if noisy:
        out.extend(_metric_html(m, x) for x in noisy)
    else:
        out.append(nodata(m, "benchmarks.noisyNone"))
    return "\n".join(out)


def page_rfc(m, model):
    r = model["rfc"]
    link = f'<a href="{gh(model, "docs/spec/rfc-compliance.md")}">docs/spec/rfc-compliance.md</a>'
    if not r:
        return nodata(m, "rfc.none") + f"<p>{link}</p>"
    rows = [[esc(s)] + [num(c[k]) for k in STATUS] for s, c in r["sections"].items()]
    rows.append([f"<strong>{esc(m('rfc.total'))}</strong>"] + [f"<strong>{num(r['total'][k])}</strong>" for k in STATUS])
    out = [f"<p>{esc(m('rfc.intro'))} {link}</p>\n<p><!--ksl:slink:rfc--><!--/ksl:slink--></p>",
           table([esc(m("col.area"))] + [f"{k} {esc(m('rfc.status.' + str(i)))}" for i, k in enumerate(STATUS)], rows,
                 nums=(1, 2, 3, 4), sortable=False),   # its last row is the total
           f"<h2>{esc(m('rfc.open'))}</h2>"]
    if r["open"]:
        out.append(table([esc(m(k)) for k in ("col.rfc", "col.topic", "col.status", "col.details")],
                         [[esc(o["rfc"]), esc(o["topic"]), o["status"],
                           f'<a href="{esc(gh(model, "docs/spec/" + o["details"]))}">{esc(m("rfc.details"))}</a>' if o["details"] else ""]
                          for o in r["open"]]))
    else:
        out.append(f"<p>{esc(m('rfc.noOpen'))}</p>")
    return "\n".join(out)


PROCESS_SECTIONS = ["1. A test that fails before the fix", "2. Review: the code and the RFC text",
                    "4. The RFC compliance matrix and the threat model", "5. Integration and the local gate", "6. Hosted CI",
                    "7. Before a release: soak, fuzzing, benchmarks", "8. The release"]


def process_anchors(src):
    """The GitHub anchor of each of PROCESS_SECTIONS in the published commit's docs/process.md; "" for a heading it no
    longer has (the link then goes to the top of the document instead of to a missing anchor)."""
    path = os.path.join(src, "docs", "process.md")
    heads = set()
    if os.path.isfile(path):
        heads = {line.lstrip("#").strip() for line in open(path, encoding="utf-8") if line.startswith("## ")}
    return ["#" + site.slug(s) if s in heads else "" for s in PROCESS_SECTIONS]


def page_how(m, model):
    items = "".join(f'<li><a href="{gh(model, "docs/process.md")}{a}">{esc(m("how.step" + str(i)))}</a></li>'
                    for i, a in enumerate(model["process"]))
    return (f"<p>{esc(m('how.intro'))}</p>\n<ol>{items}</ol>\n"
            f"<p>{esc(m('how.release'))} <a href=\"{gh(model, 'docs/verifying.md')}\">docs/verifying.md</a></p>\n"
            f'<p class="note">{esc(m("how.source"))} <a href="{gh(model, "docs/process.md")}">docs/process.md</a></p>')


def frame(model):
    """The site's page layout (tools/docs/site.py): its shared header, with the version switcher written by site.py index,
    and the language switch."""
    def lay(m, root, title, head, lang_nav, banner, body, nav):
        labels = {k: m(k) for k in site.LABELS}
        top = site.header(root + "../", root, "verify", model.get("dir") or model["version"], labels=labels, verify=True,
                          extra=lang_nav)
        return site.document(title, top, body, lang=m.code, head=head, style=STYLE, banner=banner, nav=nav, labels=labels)
    return lay


def render(model, langs, out, base_url, history_summary=None):
    """The pages of the model; history_summary (history.summarize) is shown on the benchmarks page and never stored in
    data.json, which stays the model of the commit alone."""
    stored = model
    if history_summary is not None:
        model = dict(model, history=history_summary)
    renderers = {"platforms": page_platforms, "interop": page_interop, "public": page_public, "conformance": page_conformance,
                 "fuzzing": page_fuzzing, "sizes": page_sizes, "benchmarks": page_benchmarks, "rfc": page_rfc, "how": page_how}
    written, lay = [], frame(model)
    for code, m in langs.items():
        root = i18n.up(m.prefix + "verify/x.html")
        rel_badges = root + "verify/badges/"
        for p in PAGES:
            rel = f"verify/{p}.html" if p != "index" else "verify/index.html"
            nav = f'<nav class="pages" aria-label="{esc(m("nav.verify"))}"><ul>' + "".join(
                f'<li{" class=current" if q == p else ""}><a href="{q}.html"{" aria-current=page" if q == p else ""}>'
                f'{esc(m("page." + q))}</a></li>' for q in PAGES) + "</ul></nav>"
            if p == "index":
                body = page_index(m, model, rel_badges)
            else:
                body = f"<h1>{esc(m('page.' + p))}</h1>\n" + (provenance(m, model) if p not in ("public", "rfc", "how") else "") + renderers[p](m, model)
            if code != i18n.DEFAULT:
                en = root + rel
                body = f'<p class="note">{esc(m("lang.unreviewed"))} <a href="{en}" hreflang="en" lang="en">English</a></p>\n' + body
            title = f"{m('page.' + p)} - Kuicksilver {model['version']}"
            path = os.path.join(out, m.prefix + rel)
            banner = ""
            if model.get("snapshot"):
                sn = model["snapshot"]
                banner = (f'<div class="snapshot" role="note" title="{esc(sn["sha"])}">'   # the short hash fits a phone line
                          f'{esc(m("dev.banner", sha=sn["sha"][:12], date=sn["date"]))} '
                          f'<a href="{root}../index.html">{esc(m("dev.releases"))}</a></div>\n')
            site.write(path, i18n.shell(m, rel, title, body, langs, base_url, STYLE, nav, banner, frame=lay))
            written.append(path)
    for name, svg in badges(model).items():
        site.write(os.path.join(out, "verify", "badges", name + ".svg"), svg)
    site.write(os.path.join(out, "verify", "data.json"), json.dumps(stored, indent=1, sort_keys=True, ensure_ascii=False) + "\n")
    return written


def build(args):
    if not SHA.match(args.sha):
        sys.exit(f"verify.py build: '{args.sha}' is not a commit SHA")
    try:
        langs = i18n.load(args.messages)
        model = build_model(args)
    except Refused as e:
        print(f"verify.py build: refused: {e}", file=sys.stderr)
        return 1
    except i18n.MessageError as e:
        print(f"verify.py build: messages: {e}", file=sys.stderr)
        return 1
    if (args.dir == "dev") != bool(args.snapshot_date):
        sys.exit("verify.py build: --dir dev and --snapshot-date go together")
    if args.dir not in (None, "dev", args.version):
        sys.exit("verify.py build: --dir is the version or dev")
    base = args.base_url or f"{SITE_URL}{args.dir or args.version}/"
    try:
        written = render(model, langs, args.out, base)
    except i18n.MessageError as e:
        print(f"verify.py build: messages: {e}", file=sys.stderr)
        return 1
    print(f"verify.py build: {len(written)} pages in {len(langs)} languages; "
          f"{'run ' + str(model['run']['id']) if model['run'] else 'no build.yml run'}, lanes: {', '.join(model['lanes']) or 'none'}",
          file=sys.stderr)
    return 0


def _model_of(version_dir):
    try:
        return load_json(os.path.join(version_dir, "verify", "data.json"))
    except (OSError, ValueError):
        return None


def _note(text):
    # a warning annotation in the Actions log, plain text elsewhere
    print(("::warning::" if os.environ.get("GITHUB_ACTIONS") == "true" else "verify.py keep: ") + text, file=sys.stderr)


def keep(args):
    """Only the verify section is decided here; the rest of the version's site is published either way, and keep never
    fails for want of data. The new pages stay when they have CI data. Without it, the published pages of the same
    commit with data are kept: rendered again from their data.json in every language at once (no language mixed with
    no-data pages, and a language added since gets them too) when its schema is this one and the rendering succeeds;
    otherwise (an older or unknown schema, a rendering that fails) the published verify directories are kept exactly as
    they are, every language, with a warning: real data is never replaced by "no data". Only when no verification pages
    were published, or they have no data either, do the new "no data" pages go out."""
    import shutil
    import tempfile
    new = _model_of(args.new)
    if new is None:
        print(f"verify.py keep: {args.new} has no verify/data.json", file=sys.stderr)
        return 1
    if new.get("lanes"):
        print(f"verify.py keep: the new pages have CI data ({len(new['lanes'])} lanes)", file=sys.stderr)
        return 0
    if not os.path.isdir(os.path.join(args.old, "verify")):
        _note(f"no CI data for {new.get('sha')} and no published verification pages: the pages say no data (run build.yml "
              "on the commit and publish the version again to fill them)")
        return 0
    old = _model_of(args.old)
    if old is not None and old.get("sha") not in (None, new.get("sha")):
        _note(f"the published verification pages are of {old.get('sha')}, not {new.get('sha')}: the new pages say no data")
        return 0
    langs = i18n.load(args.messages)
    if old is not None and old.get("schema") == MODEL_SCHEMA:
        if not old.get("lanes"):
            _note(f"no CI data for {new.get('sha')}, neither now nor in the published pages: the pages say no data")
            return 0
        tmp = tempfile.mkdtemp(prefix="verify-keep-")
        try:
            render(old, langs, tmp, args.base_url or f"{SITE_URL}{old['dir']}/")
        except Exception as e:   # any error of the old model with this code: the published pages stay as they are
            shutil.rmtree(tmp, ignore_errors=True)
            _note(f"the published data.json of {old.get('sha')} does not render with this verify.py ({type(e).__name__}: {e}): "
                  "its published verification pages are kept as they are")
        else:
            for m in langs.values():
                shutil.rmtree(os.path.join(args.new, m.prefix, "verify"), ignore_errors=True)
                shutil.copytree(os.path.join(tmp, m.prefix, "verify"), os.path.join(args.new, m.prefix, "verify"))
            shutil.rmtree(tmp, ignore_errors=True)
            print(f"verify.py keep: no CI data in the new pages; kept the published data of {old['sha']} ({len(old['lanes'])} "
                  f"lanes), rendered in all {len(langs)} languages", file=sys.stderr)
            return 0
    else:
        _note(f"the published verification pages have data.json schema {None if old is None else old.get('schema')}, this "
              f"verify.py reads {MODEL_SCHEMA}: they are kept as they are")
    # the published verify directories exactly as they are: every language they have, and none they do not (their own
    # language switch links only to those)
    for m in langs.values():
        dst = os.path.join(args.new, m.prefix, "verify")
        shutil.rmtree(dst, ignore_errors=True)
        src = os.path.join(args.old, m.prefix, "verify")
        if os.path.isdir(src):
            shutil.copytree(src, dst)
    return 0


def bench_entry(args):
    """One history entry (tools/docs/history.py) written to --out; none when the run has no figure."""
    if not history.VERSION.match(args.version):
        sys.exit(f"verify.py bench-entry: '{args.version}' is not a version")
    if not history.DATE.match(args.date):
        sys.exit(f"verify.py bench-entry: '{args.date}' is not an ISO 8601 date")
    try:
        meta = load_json(args.meta)
        if not isinstance(meta, dict):
            raise history.Invalid("--meta is no run")
        if args.kind == "ci":
            if not args.sha or not SHA.match(args.sha):
                sys.exit("verify.py bench-entry: --kind ci needs --sha")
            _, records = load_ci(args.meta, args.data, args.sha)
            entry = history.ci_entry(meta, records, args.sha, args.version, args.date, args.release)
        else:
            if meta.get("conclusion") not in ("success", "failure") or not SHA.match(str(meta.get("headSha", ""))):
                raise history.Invalid(f"run {meta.get('databaseId')}: conclusion {meta.get('conclusion')!r}, commit {meta.get('headSha')!r}")
            if meta.get("headBranch") != "main":
                raise history.Invalid(f"run {meta.get('databaseId')} is on {meta.get('headBranch')!r}, not main")
            if meta.get("event") != "workflow_dispatch":
                raise history.Invalid(f"run {meta.get('databaseId')} was started by {meta.get('event')!r}, not by hand")
            if args.sha and meta.get("headSha") != args.sha:
                raise Refused(f"run {meta.get('databaseId')} is of commit {meta.get('headSha')}, not {args.sha}")
            # the runner type is part of every noisy point: a run whose jobs could not be read is no entry
            jobs = load_json(args.jobs) if args.jobs and os.path.isfile(args.jobs) else None
            if not isinstance(jobs, list) or not jobs or not all(isinstance(j, dict) for j in jobs):
                raise history.Invalid(f"run {meta.get('databaseId')}: no list of its jobs in --jobs")
            make = history.perf_entry if args.kind == "perf" else history.loops_entry
            entry = make(meta, args.results or "", jobs, args.version, args.date, args.release)
    except (Refused, history.Invalid) as e:
        print(f"verify.py bench-entry: refused: {e}", file=sys.stderr)
        return 1
    if entry is None:
        print(f"verify.py bench-entry: run {meta.get('databaseId')} has no figure: no entry", file=sys.stderr)
        return 0
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(entry, f, indent=1, sort_keys=True, ensure_ascii=False)
    print(f"verify.py bench-entry: {args.kind} run {entry['run_id']} of {entry['sha'][:12]}: {len(entry['metrics'])} figures",
          file=sys.stderr)
    return 0


def _published_dirs(root):
    """The version directories and dev of a site (not latest/, a copy of one of them)."""
    if not os.path.isdir(root):
        return []
    return sorted(d for d in os.listdir(root) if (site.VERSION.match(d) or d == "dev") and os.path.isdir(os.path.join(root, d)))


def history_add(args):
    path = os.path.join(args.site, history.HISTORY_FILE)
    new = []
    if not os.path.exists(path):
        new = history.seed_entries(args.site, _published_dirs(args.site))
        print(f"verify.py history: no {history.HISTORY_FILE} yet: seeded with the sizes of {len(new)} published version(s)",
              file=sys.stderr)
    for f in sorted(glob.glob(os.path.join(args.entries, "*.json"))) if args.entries else []:
        try:
            new.append(history.validate(load_json(f)))
        except (ValueError, history.Invalid) as e:
            print(f"verify.py history: {os.path.basename(f)} is not an entry ({e})", file=sys.stderr)
            return 1
    n = history.add(path, new) if new else 0
    entries, bad = history.read(path)
    print(f"verify.py history: {n} entries added, {len(entries)} in the history" + (f", {bad} unreadable lines skipped" if bad else ""),
          file=sys.stderr)
    return 0


def history_summary(site_root):
    entries, bad = history.read(os.path.join(site_root, history.HISTORY_FILE))
    released = []
    if os.path.isdir(site_root):
        released = [d for d in os.listdir(site_root) if site.VERSION.match(d) and site.kind_of(d) in ("final", "prerelease")]
    summary = history.summarize(entries, released)
    summary["ignored"] = bad
    return summary


def history_render(args):
    import shutil
    import tempfile
    vdir = os.path.join(args.site, args.dir)
    model = _model_of(vdir)
    if model is None:
        print(f"verify.py history: {args.dir} has no verify/data.json: nothing to render", file=sys.stderr)
        return 0
    if model.get("schema") != MODEL_SCHEMA:
        _note(f"the verify pages of {args.dir} have data.json schema {model.get('schema')}, this verify.py reads {MODEL_SCHEMA}: "
              "they are left as they are (the history shows from their next publication)")
        return 0
    langs = i18n.load(args.messages)
    tmp = tempfile.mkdtemp(prefix="verify-history-")
    try:
        try:
            render(model, langs, tmp, args.base_url or f"{SITE_URL}{model.get('dir') or model['version']}/", history_summary(args.site))
        except Exception as e:   # the published pages stay as they are; the history itself is never held back by them
            _note(f"the verify pages of {args.dir} do not render with this verify.py ({type(e).__name__}: {e}): left as they are")
            return 0
        for m in langs.values():
            shutil.rmtree(os.path.join(vdir, m.prefix, "verify"), ignore_errors=True)
            shutil.copytree(os.path.join(tmp, m.prefix, "verify"), os.path.join(vdir, m.prefix, "verify"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"verify.py history: rendered the verify pages of {args.dir} with the history", file=sys.stderr)
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--lane", required=True)
    c.add_argument("--host", required=True)
    c.add_argument("--out", required=True)
    c.add_argument("--sha")
    c.add_argument("--run-id")
    c.add_argument("--run-attempt")
    c.add_argument("--allow-empty", action="store_true", help="a source that matches nothing is not an error")
    c.add_argument("--interop-artifact", help="the id of the upload-artifact of this job's runner logs (build/interop/2*)")
    for opt in ("--junit", "--cases", "--gtest", "--compiled", "--size", "--skip-module", "--h2spec-manifest", "--h3spec-manifest",
                "--autobahn-manifest", "--interop-runner", "--bench"):
        c.add_argument(opt, action="append")
    b = sub.add_parser("build")
    b.add_argument("--sha", required=True)
    b.add_argument("--version", required=True)
    b.add_argument("--ref", required=True)
    b.add_argument("--src", required=True)
    b.add_argument("--out", required=True)
    b.add_argument("--meta")
    b.add_argument("--data")
    b.add_argument("--fuzz-meta")
    b.add_argument("--fuzz-stats")
    b.add_argument("--fuzz-targets")
    b.add_argument("--perf-meta")
    b.add_argument("--perf")
    b.add_argument("--public-h3-meta", help="the newest public-h3.yml run on main with results (gh run view JSON)")
    b.add_argument("--public-h3", help="that run's results.json")
    b.add_argument("--base-url")
    b.add_argument("--dir", help="the directory the pages are for: the version (default) or dev, a development snapshot")
    b.add_argument("--snapshot-date", help="with --dir dev: the commit date shown in the snapshot banner")
    b.add_argument("--messages", default=os.path.join(HERE, "messages"))
    b.add_argument("--pairs", default=os.path.join(HERE, "engine-pairs.tsv"))
    b.add_argument("--interop-meta", help="the newest weekly build.yml run with interop records (gh run view JSON, with "
                   "newest: true when no newer run was passed over): its cells are shown, labelled with its commit and "
                   "date, when the commit's own run has none")
    b.add_argument("--interop-data", help="that run's verify-interop-* records")
    k = sub.add_parser("keep")
    k.add_argument("--new", required=True)
    k.add_argument("--old", required=True)
    k.add_argument("--base-url")
    k.add_argument("--messages", default=os.path.join(HERE, "messages"))
    e = sub.add_parser("bench-entry")
    e.add_argument("--kind", required=True, choices=history.KINDS)
    e.add_argument("--sha")
    e.add_argument("--version", required=True)
    e.add_argument("--date", required=True, help="the commit date (ISO 8601)")
    e.add_argument("--meta", required=True)
    e.add_argument("--data", help="ci: the downloaded verify-* artifacts")
    e.add_argument("--results", help="perf, loops: the downloaded result files")
    e.add_argument("--jobs", help="perf, loops: the run's jobs (gh api .../jobs --jq .jobs)")
    e.add_argument("--release", choices=history.RELEASE, help="in, after or open: the commit and the tag v<version> (history.py)")
    e.add_argument("--out", required=True)
    h = sub.add_parser("history")
    hs = h.add_subparsers(dest="action", required=True)
    ha = hs.add_parser("add")
    ha.add_argument("--site", required=True)
    ha.add_argument("--entries")
    hr = hs.add_parser("render")
    hr.add_argument("--site", required=True)
    hr.add_argument("--dir", required=True)
    hr.add_argument("--base-url")
    hr.add_argument("--messages", default=os.path.join(HERE, "messages"))
    p = sub.add_parser("check-pairs")
    p.add_argument("--sources", required=True)
    p.add_argument("--pairs", default=os.path.join(HERE, "engine-pairs.tsv"))
    args = ap.parse_args()
    if args.cmd == "collect":
        return collect(args)
    if args.cmd == "keep":
        return keep(args)
    if args.cmd == "bench-entry":
        return bench_entry(args)
    if args.cmd == "history":
        return history_add(args) if args.action == "add" else history_render(args)
    if args.cmd == "check-pairs":
        return check_pairs(args.sources, args.pairs)
    return build(args)


if __name__ == "__main__":
    sys.exit(main())
