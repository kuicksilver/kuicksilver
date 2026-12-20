# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""The benchmark history of the documentation site (tools/docs/verify.py: `bench-entry`, `history add`, `history render`).

Where it is kept: data/bench-history.jsonl on the gh-pages branch, one JSON object per line, appended to and never
rewritten (a line that does not parse or validate is left in place and skipped when reading). Each line is an entry:

  {"schema": 1, "kind": "ci" | "perf" | "loops", "source": "run" | "published", "sha": <commit>, "run_id": <int>,
   "run_attempt": <int>, "date": <the commit's date, ISO 8601>, "run_date": <the run's start>, "version": <the build's
   default version at the commit, X.Y.Z-SNAPSHOT>, "metrics": {key: number}, "hosts": {key: host label},
   "units": {key: unit} (perf and loops), "spread": {key: number} (perf and loops: what the run itself reported),
   "runner": <runner type> (perf and loops), "release": "in" | "after" | "open" (optional: whether the commit is an
   ancestor of the tag v<version without -SNAPSHOT> when the entry was made; "open": there was no such tag)}

Dates are stored in UTC ("...Z"; an entry written before that may carry an offset) and ordered by their instant.

  ci     one successful build.yml push run on main: the deterministic figures it already produces (the allocation gate and
         the idle footprint of the kuicksilver-bench tests, the artifact sizes of the sizes page). source "published": a
         one-time seed from a version's published verify/data.json (sizes only), written when the file did not exist yet
  perf   one perf.yml run (QUIC Interop Runner goodput and crosstraffic, by hand, shared runners: noisy)
  loops  one build.yml run by hand with windows-loops-bench (MultiLoopBenchmark's JMH report, shared Windows runner: noisy)

Entries are identified by (kind, source, run_id, run_attempt): adding one that is there is a no-op, so a re-run of the
pages workflow, a retry after a lost push race and two runs adding the same perf.yml run all leave one line. When the
history is read, one entry counts per commit (ci: a run's entry before a published seed, then the newest run and
attempt) and per run (perf, loops: the newest attempt).

Standard library only; no network, no clock (every date comes from the entries).
"""
import datetime
import glob
import json
import math
import os
import re
import statistics
import sys
import xml.etree.ElementTree as ET


def _release_version():
    """tools/release/version.py: the one version grammar of the release tools, the workflows and the site."""
    if "ksl_version" not in sys.modules:
        import importlib.util
        sys.dont_write_bytecode = True
        spec = importlib.util.spec_from_file_location(
            "ksl_version", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "release", "version.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        sys.modules["ksl_version"] = mod
    return sys.modules["ksl_version"]


ENTRY_SCHEMA = 1
KINDS = ("ci", "perf", "loops")
NOISY = ("perf", "loops")
MIN_NOISY_RUNS = 3   # a noisy metric enters a version's figures from this many runs of that version
HISTORY_FILE = os.path.join("data", "bench-history.jsonl")
SHA = re.compile(r"^[0-9a-f]{40}$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")
VERSION = _release_version().VERSION   # the one version grammar, tools/release/version.py
KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._=,-]{0,159}$")
LABEL = re.compile(r"^[^<>&\"\x00-\x1f]{1,120}$")
RELEASE = ("in", "after", "open")   # the commit is part of its release, came after its tag, or there was no tag yet
MAX_POINTS = 300   # a chart draws at most this many points; more commits are drawn as ranges (lowest and highest of each)

# The figures the kuicksilver-bench tests print (build.yml, apple job, "bench: allocation gate"), by test case: (key, class,
# test, pattern, unit). With the JUnit XML's output per test case (kuicksilver-bench/build.gradle.kts) each figure is its
# test's own line; from a report whose output is per class, a pattern counts only when it matches exactly once there.
BENCH = [
    ("alloc.send", "CoreAllocationTest", "steadyStateSendPathAllocatesZero", r"^allocation gate \(client→server\): (\d+) bytes over", "B"),
    ("alloc.receive", "CoreAllocationTest", "steadyStateReceivePathAllocatesZero", r"^allocation gate \(server→client\): (\d+) bytes over", "B"),
    ("alloc.keyUpdate", "CoreAllocationTest", "steadyStateWithKeyUpdateAllocatesZero", r"^allocation gate \(client→server\): (\d+) bytes over", "B"),
    ("alloc.datagrams", "CoreAllocationTest", "steadyStateDatagramsAllocatesZero", r"^allocation gate \(client→server, datagrams\): (\d+) bytes over", "B"),
    ("alloc.cubic", "CoreAllocationTest", "steadyStateCubicAllocatesZero", r"^allocation gate \(client→server\): (\d+) bytes over", "B"),
    ("alloc.bbr", "CoreAllocationTest", "steadyStateBbrAllocatesZero", r"^allocation gate \(client→server\): (\d+) bytes over", "B"),
    ("alloc.handshake", "HandshakeAllocationTest", "aConnectionStaysUnderItsAllocationCeiling", r"^handshake allocation: (\d+) bytes per connection", "B"),
    ("idle.http3", "IdleFootprintTest", "anIdleHttp3ServerConnectionStaysUnderItsCeiling", r"^http3 server connection inventory: (\d+) B", "B"),
    ("idle.core", "IdleFootprintTest", "anIdleQuicServerCoreStaysUnderItsCeiling", r"^server core inventory: (\d+) B", "B"),
]
BENCH_KEYS = [b[0] for b in BENCH]


class Invalid(Exception):
    """An entry that is not one: never written."""


def _warn(msg):
    print(f"history.py: {msg}", file=sys.stderr)


def instant(s):
    """The moment an ISO 8601 date (DATE) names, as an aware datetime in UTC."""
    return datetime.datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(datetime.timezone.utc)


def utc(s):
    """A DATE in UTC ("2026-11-18T08:00:00Z", whole seconds); anything else is returned as it is (validate refuses it)."""
    if not isinstance(s, str) or not DATE.match(s):
        return s
    try:
        return instant(s).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:   # shaped like a date but not one (month 13): validate refuses it
        return s


# ------------------------------------------------------------------------------------------------- figures of a CI run

def _test_name(name):
    # Gradle's names in a Kotlin Multiplatform report: "test()[jvm]" in a suite named "Class[jvm]"
    return re.sub(r"(?:\(\))?(?:\[[^\]]*\])?$", "", name or "")


def bench_figures(paths):
    """{key: value} from the kuicksilver-bench JUnit XML reports; a figure whose line is not found is left out, and so is
    the figure of a failed or skipped test."""
    out = {}
    for path in paths:
        try:
            root = ET.parse(path).getroot()
        except (ET.ParseError, OSError):
            continue
        suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
        for suite in suites:
            suite_out = "".join(e.text or "" for e in suite.findall("system-out"))
            cases = suite.findall("testcase")
            classes = {(c.get("classname") or "").rsplit(".", 1)[-1] for c in cases} | {_test_name(suite.get("name")).rsplit(".", 1)[-1]}
            for key, cls, test, pattern, _ in BENCH:
                if cls not in classes:
                    continue
                case = next((c for c in cases if _test_name(c.get("name")) == test
                             and (c.get("classname") or cls).rsplit(".", 1)[-1] == cls), None)
                if case is None or any(case.find(t) is not None for t in ("failure", "error", "skipped")):
                    continue
                rx = re.compile(pattern, re.M)
                own = "".join(e.text or "" for e in case.findall("system-out"))
                if own:
                    m = rx.search(own)
                else:
                    m = rx.search(suite_out) if len(rx.findall(suite_out)) == 1 else None
                if m:
                    out[key] = int(m.group(1))
    return out


VERSIONED = _release_version().IN_FILE_NAME


def _part(s):
    return re.sub(r"[^A-Za-z0-9._-]", "_", s)[:60] or "_"


def size_figures(sizes):
    """{key: bytes} from the size records of the sizes page (verify.py collect --size): one figure per file and platform,
    file names without their version (the jar's name carries it), the klibs summed per target as the page shows them."""
    out = {}
    for s in sizes:
        kind, name, target, b = s.get("kind"), str(s.get("name", "")), str(s.get("target", "")), s.get("bytes")
        if not isinstance(b, int) or b < 0:
            continue
        if kind == "klib":
            key = f"size.klib.{_part(target)}"
            out[key] = out.get(key, 0) + b
            continue
        if kind not in ("aar", "aar-so", "jni", "jar", "zip", "framework"):
            continue
        if kind == "jni":
            key = f"size.jni.{_part(target)}"
        elif kind == "framework":
            key = f"size.framework.{_part(target)}"
        else:
            key = f"size.{kind}.{_part(VERSIONED.sub('', name))}" + (f".{_part(target)}" if target else "")
        out[key] = b
    return out


# -------------------------------------------------------------------------------------------------------------- entries

def _finite(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def validate(e):
    """The entry if it is one, else raises Invalid: what is read from gh-pages or written there is checked the same way."""
    if not isinstance(e, dict) or e.get("schema") != ENTRY_SCHEMA:
        raise Invalid("not an entry of schema 1")
    if e.get("kind") not in KINDS or e.get("source") not in ("run", "published"):
        raise Invalid(f"kind {e.get('kind')!r}, source {e.get('source')!r}")
    if not isinstance(e.get("sha"), str) or not SHA.match(e["sha"]):
        raise Invalid("no commit SHA")
    for k in ("run_id", "run_attempt"):
        if not isinstance(e.get(k), int) or isinstance(e.get(k), bool) or e[k] < 1:
            raise Invalid(f"{k} {e.get(k)!r}")
    for k in ("date", "run_date"):
        if not isinstance(e.get(k), str) or not DATE.match(e[k]):
            raise Invalid(f"{k} {e.get(k)!r}")
        try:
            instant(e[k])
        except ValueError:   # the shape of a date, but none (month 13): it could not be ordered
            raise Invalid(f"{k} {e.get(k)!r}") from None
    if not isinstance(e.get("version"), str) or not VERSION.match(e["version"]):
        raise Invalid(f"version {e.get('version')!r}")
    m = e.get("metrics")
    if not isinstance(m, dict) or not m or not all(isinstance(k, str) and KEY.match(k) and _finite(v) for k, v in m.items()):
        raise Invalid("metrics")
    for field in ("hosts", "units"):
        d = e.get(field, {})
        if not isinstance(d, dict) or not all(k in m and isinstance(v, str) and LABEL.match(v) for k, v in d.items()):
            raise Invalid(field)
    sp = e.get("spread", {})
    if not isinstance(sp, dict) or not all(k in m and _finite(v) and v >= 0 for k, v in sp.items()):
        raise Invalid("spread")
    if e["kind"] in NOISY and not (isinstance(e.get("runner"), str) and LABEL.match(e["runner"])):
        raise Invalid("a noisy entry without its runner")
    if "release" in e and e["release"] not in RELEASE:
        raise Invalid(f"release {e.get('release')!r}")
    return e


def ident(e):
    return (e["kind"], e["source"], e["run_id"], e["run_attempt"])


def _release(release):
    return {"release": release} if release is not None else {}


def ci_entry(meta, records, sha, version, date, release=None):
    """The entry of a successful build.yml push run on main (meta: gh run view --json, records: verify.py load_ci's), or
    None when its records carry no figure (artifacts expired, or older than the figures)."""
    if meta.get("event") != "push" or meta.get("headBranch") != "main" or meta.get("conclusion") != "success" or meta.get("headSha") != sha:
        raise Invalid(f"build.yml run {meta.get('databaseId')} is not a successful push run on main of {sha}")
    metrics, hosts = {}, {}
    for rec in records:
        for k, v in (rec.get("bench") or {}).items():
            if k in BENCH_KEYS and _finite(v):
                metrics[k], hosts[k] = v, rec.get("host", "")
        for k, v in size_figures(rec.get("sizes") or []).items():
            metrics[k], hosts[k] = (metrics.get(k, 0) + v if k.startswith("size.klib.") else v), rec.get("host", "")
    if not metrics:
        return None
    return validate({"schema": ENTRY_SCHEMA, "kind": "ci", "source": "run", "sha": sha, "run_id": int(meta["databaseId"]),
                     "run_attempt": int(meta.get("attempt") or 1), "date": utc(date), "run_date": utc(meta.get("createdAt", "")),
                     "version": version, "metrics": metrics, "hosts": {k: v for k, v in hosts.items() if v}, **_release(release)})


def runner_of(jobs):
    """The runner type of a run's measuring jobs (gh api .../jobs: labels, runner_group_name): only the labels of a
    GitHub-hosted image, never a machine's name ("self-hosted" for anything else)."""
    kinds = set()
    for j in jobs or []:
        labels = [l for l in (j.get("labels") or []) if isinstance(l, str) and re.fullmatch(r"[A-Za-z0-9._-]{1,40}", l)]
        if j.get("runner_group_name") == "GitHub Actions" and labels:
            kinds.add("GitHub-hosted " + ", ".join(sorted(labels)))
        else:
            kinds.add("self-hosted")
    return "; ".join(sorted(kinds)) or "unknown runner"


def _names(x):
    return isinstance(x, list) and all(isinstance(s, str) for s in x)


def perf_entry(meta, perf_dir, jobs, version, date, release=None):
    """The entry of a perf.yml run: each succeeded measurement's mean (kbit/s) and the spread the runner reported (±). A
    result file or cell of another shape is skipped with a warning; the others still count."""
    metrics, units, spread = {}, {}, {}
    for f in sorted(glob.glob(os.path.join(perf_dir, "**", "*.json"), recursive=True)):
        name = os.path.basename(f)
        try:
            r = json.load(open(f, encoding="utf-8"))
        except (OSError, ValueError):
            _warn(f"perf result {name} does not parse: skipped")
            continue
        if not isinstance(r, dict):
            _warn(f"perf result {name} is no object: skipped")
            continue
        servers, clients, ms = r.get("servers") or [], r.get("clients") or [], r.get("measurements") or []
        if not (_names(servers) and _names(clients) and isinstance(ms, list)):
            _warn(f"perf result {name}: servers, clients or measurements of another shape: skipped")
            continue
        for ci, client in enumerate(clients):
            for si, server in enumerate(servers):
                idx = ci * len(servers) + si
                row = (ms[idx] if idx < len(ms) else []) or []
                if not isinstance(row, list):
                    _warn(f"perf result {name}: measurements of {server} and {client} are no list: skipped")
                    continue
                for cell in row:
                    if not isinstance(cell, dict) or not isinstance(cell.get("details") or "", str):
                        _warn(f"perf result {name}: a measurement of another shape: skipped")
                        continue
                    m = re.match(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*(?:\(±\s*([0-9]+(?:\.[0-9]+)?)\))?", cell.get("details") or "")
                    if cell.get("result") != "succeeded" or not m:
                        continue
                    key = f"perf.{_part(str(cell.get('name', '')))}.{_part(str(server))}.{_part(str(client))}"
                    metrics[key], units[key] = float(m.group(1)), "kbit/s"
                    if m.group(2):
                        spread[key] = float(m.group(2))
    return _noisy("perf", meta, metrics, units, spread, jobs, version, date, release)


def loops_entry(meta, loops_dir, jobs, version, date, release=None):
    """The entry of a build.yml run with windows-loops-bench: each JMH result's score, unit and score error. A report or
    result of another shape is skipped with a warning; the others still count."""
    metrics, units, spread = {}, {}, {}
    for f in sorted(glob.glob(os.path.join(loops_dir, "**", "*.json"), recursive=True)):
        fname = os.path.basename(f)
        try:
            rs = json.load(open(f, encoding="utf-8"))
        except (OSError, ValueError):
            _warn(f"loops report {fname} does not parse: skipped")
            continue
        if not isinstance(rs, list):
            _warn(f"loops report {fname} is no list: skipped")
            continue
        for r in rs:
            pm = r.get("primaryMetric") if isinstance(r, dict) else None
            params = (r.get("params") or {}) if isinstance(r, dict) else None
            if not isinstance(pm, dict) or not isinstance(params, dict):
                _warn(f"loops report {fname}: a result of another shape: skipped")
                continue
            if not _finite(pm.get("score")):
                continue
            name = str(r.get("benchmark", "")).rsplit(".", 1)[-1]
            key = "loops." + _part(name) + "".join(f".{_part(str(k))}={_part(str(v))}" for k, v in sorted(params.items()))
            metrics[key] = float(pm["score"])
            units[key] = str(pm.get("scoreUnit") or "")[:20] or "score"
            if _finite(pm.get("scoreError")):
                spread[key] = abs(float(pm["scoreError"]))
    return _noisy("loops", meta, metrics, units, spread, jobs, version, date, release)


def _noisy(kind, meta, metrics, units, spread, jobs, version, date, release=None):
    if not metrics:
        return None
    return validate({"schema": ENTRY_SCHEMA, "kind": kind, "source": "run", "sha": meta.get("headSha", ""),
                     "run_id": int(meta["databaseId"]), "run_attempt": int(meta.get("attempt") or 1), "date": utc(date),
                     "run_date": utc(meta.get("createdAt", "")), "version": version, "metrics": metrics, "units": units,
                     "spread": spread, "runner": runner_of(jobs), **_release(release)})


def seed_entries(site, dirs):
    """The one-time seed when the history file does not exist: the sizes of each published version's verify/data.json
    (a CI run of its commit; there are no allocation figures in it)."""
    out = []
    for d in dirs:
        try:
            m = json.load(open(os.path.join(site, d, "verify", "data.json"), encoding="utf-8"))
            run = m.get("run") or {}
            if run.get("event") not in ("push", "schedule"):
                continue
            metrics = size_figures(m.get("sizes") or [])
            if not metrics:
                continue
            date = (m.get("snapshot") or {}).get("date") or run.get("date")
            out.append(validate({"schema": ENTRY_SCHEMA, "kind": "ci", "source": "published", "sha": m.get("sha"),
                                 "run_id": run.get("id"), "run_attempt": 1, "date": utc(date), "run_date": utc(run.get("date")),
                                 "version": m.get("version"), "metrics": metrics}))
        except (OSError, ValueError, AttributeError, TypeError, Invalid):
            continue
    return out


# -------------------------------------------------------------------------------------------------------- the file

def read(path):
    """(entries, unreadable lines). A missing file is an empty history."""
    entries, bad = [], 0
    try:
        f = open(path, encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return [], 0
    with f:
        for line in f:
            if not line.strip():
                continue
            try:
                entries.append(validate(json.loads(line)))
            except (ValueError, Invalid):
                bad += 1
    return entries, bad


def add(path, new):
    """Appends the entries not in the file yet (by ident); never rewrites a line. A last line without its newline (a
    truncated write) is closed first, so the next entry stays a line of its own. Returns the number appended."""
    have, _ = read(path)
    seen = {ident(e) for e in have}
    lines = []
    for e in new:
        validate(e)
        if ident(e) in seen:
            continue
        seen.add(ident(e))
        lines.append(json.dumps(e, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n")
    if not lines:
        return 0
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tail = b""
    if os.path.isfile(path) and os.path.getsize(path):
        with open(path, "rb") as f:
            f.seek(-1, os.SEEK_END)
            tail = f.read(1)
    with open(path, "a", encoding="utf-8") as f:
        if tail and tail != b"\n":
            f.write("\n")
        f.writelines(lines)
    return len(lines)


# ---------------------------------------------------------------------------------------------------------- statistics

def base_version(v):
    return v[: -len("-SNAPSHOT")] if v.endswith("-SNAPSHOT") else v


version_key = _release_version().version_key   # SNAPSHOT < alphaN < betaN < rcN < the final release, N numerically


def _one_per(entries, key):
    best = {}
    for e in entries:
        k = key(e)
        rank = (e["source"] == "run", e["run_id"], e["run_attempt"])
        if k not in best or rank > best[k][0]:
            best[k] = (rank, e)
    return sorted((v[1] for v in best.values()), key=lambda e: (instant(e["date"]), instant(e["run_date"]), e["run_id"]))


def _stats(values):
    return {"n": len(values), "median": statistics.median(values), "min": min(values), "max": max(values)}


def summarize(entries, released=()):
    """What the benchmarks page shows: per metric its points over commits (ci) or runs (perf, loops) and its figures per
    version (median, min, max, change of the median against the previous version that has the metric). A version is the
    build's default version without -SNAPSHOT; one not in `released` (the published final and prerelease versions) is
    in progress. A commit made after its version's release tag (release "after": main still names X.Y.Z-SNAPSHOT) counts
    in a row of its own, "after X.Y.Z", in progress, whose change is against X.Y.Z; the next version's change is against
    X.Y.Z too. An entry without the field, or recorded before the tag existed ("open"), counts in X.Y.Z. A change from a
    median of 0 is absolute (change_from_zero) instead of a percentage; 0 to 0 is a change of 0. A noisy metric gets a
    version's figures only from MIN_NOISY_RUNS runs of that version."""
    released = set(released)
    ci = _one_per([e for e in entries if e["kind"] == "ci"], lambda e: e["sha"])
    noisy = _one_per([e for e in entries if e["kind"] in NOISY], lambda e: (e["kind"], e["run_id"]))
    metrics = {}
    for kind, items in (("ci", ci), ("noisy", noisy)):
        for i, e in enumerate(items):
            v = base_version(e["version"])
            after = e.get("release") == "after"
            for k, val in e["metrics"].items():
                m = metrics.setdefault(k, {"key": k, "kind": e["kind"], "unit": (e.get("units") or {}).get(k) or "B", "points": []})
                m["points"].append({"i": i, "value": val, "sha": e["sha"], "date": utc(e["date"]), "run_date": utc(e["run_date"]),
                                    "run_id": e["run_id"], "version": v, "after": after, "label": v + ("+" if after else ""),
                                    "host": (e.get("hosts") or {}).get(k, ""),
                                    "runner": e.get("runner", ""), "spread": (e.get("spread") or {}).get(k),
                                    "source": e["source"]})
    for m in metrics.values():
        by = {}
        for p in m["points"]:
            by.setdefault((p["version"], p["after"]), []).append(p)
        rows, prev = [], None
        for v, after in sorted(by, key=lambda k: (version_key(k[0]), k[1])):
            pts = by[(v, after)]
            row = {"version": v, "after": after, "in_progress": after or v not in released, "n": len(pts), "first": pts[0],
                   "last": pts[-1], "hosts": sorted({p["host"] or p["runner"] for p in pts if p["host"] or p["runner"]}),
                   "stats": None, "change": None, "change_from_zero": None}
            if m["kind"] == "ci" or len(pts) >= MIN_NOISY_RUNS:
                row["stats"] = _stats([p["value"] for p in pts])
                if prev is not None:
                    d = row["stats"]["median"] - prev["median"]
                    if prev["median"]:
                        row["change"] = d / abs(prev["median"]) * 100
                    elif d:
                        row["change_from_zero"] = d
                    else:
                        row["change"] = 0.0
                if not after:   # the tail of a release is no baseline: the next version compares with the release
                    prev = row["stats"]
            rows.append(row)
        m["versions"] = rows
    order = {k: i for i, k in enumerate(BENCH_KEYS)}
    keys = sorted(metrics, key=lambda k: (k.split(".")[0] not in ("alloc", "idle"), order.get(k, len(order)), k))
    return {"metrics": [metrics[k] for k in keys], "commits": len(ci), "runs": len(noisy),
            "first": utc(ci[0]["date"]) if ci else "", "last": utc(ci[-1]["date"]) if ci else "",
            "seeded": sum(1 for e in ci if e["source"] == "published")}


# ------------------------------------------------------------------------------------------------------------- charts

def downsample(points, cap=MAX_POINTS):
    """At most cap points in commit order: above it, the commits split into cap/2 consecutive ranges, each drawn by its
    lowest and highest point (a spike stays visible). Returns (points, ranges or 0)."""
    if len(points) <= cap:
        return points, 0
    n = cap // 2
    out = []
    for b in range(n):
        chunk = points[b * len(points) // n:(b + 1) * len(points) // n]
        if not chunk:
            continue
        lo = min(chunk, key=lambda p: p["value"])
        hi = max(chunk, key=lambda p: p["value"])
        out.extend(sorted({id(lo): lo, id(hi): hi}.values(), key=lambda p: p["i"]))
    return out, n


def _esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def chart(points, label, fmt, describe, width=640, height=170):
    """An inline SVG of one metric: a line over commits (or dots with the reported spread for a noisy metric), version
    boundaries and their names, the lowest and highest value on the axis; each point's tooltip (<title>) names its
    commit, date, version, host or runner and value. fmt formats a value, describe(point) is its tooltip."""
    if not points:
        return ""
    noisy = any(p.get("spread") is not None or p.get("runner") for p in points)
    left, right, top, bottom = 104, 12, 12, 34
    w, h = width - left - right, height - top - bottom
    lo = min(p["value"] - (p.get("spread") or 0) for p in points)
    hi = max(p["value"] + (p.get("spread") or 0) for p in points)
    if hi == lo:
        pad = abs(hi) * 0.01 or 1
        lo, hi = lo - pad, hi + pad
    first, last = points[0]["i"], points[-1]["i"]
    span = max(1, last - first)

    def x(i):
        return left + (w / 2 if last == first else (i - first) / span * w)

    def y(v):
        return top + h - (v - lo) / (hi - lo) * h

    out = [f'<svg class="chart" viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" '
           f'aria-label="{_esc(label)}" xmlns="http://www.w3.org/2000/svg">']
    for v in (lo, (lo + hi) / 2, hi):
        out.append(f'<line class="grid" x1="{left}" x2="{left + w}" y1="{y(v):.1f}" y2="{y(v):.1f}"/>'
                   f'<text class="axis" x="{left - 6}" y="{y(v) + 4:.1f}" text-anchor="end">{_esc(fmt(v))}</text>')
    seen, label_end = set(), -1e9
    for p in points:   # version boundaries: the first commit of each version (X.Y.Z+: after its release), named where it fits
        name = p.get("label") or p["version"]
        if name in seen:
            continue
        seen.add(name)
        px = x(p["i"])
        out.append(f'<line class="boundary" x1="{px:.1f}" x2="{px:.1f}" y1="{top}" y2="{top + h}"/>')
        if px + 3 >= label_end + 6:
            out.append(f'<text class="axis" x="{px + 3:.1f}" y="{top + h + 14}">{_esc(name)}</text>')
            label_end = px + 3 + 6.5 * len(name)
    out.append(f'<text class="axis" x="{left}" y="{height - 4}">{_esc(points[0]["date"][:10])}</text>'
               f'<text class="axis" x="{left + w}" y="{height - 4}" text-anchor="end">{_esc(points[-1]["date"][:10])}</text>')
    if not noisy and len(points) > 1:
        out.append('<polyline class="line" points="' + " ".join(f"{x(p['i']):.1f},{y(p['value']):.1f}" for p in points) + '"/>')
    for p in points:
        px, py = x(p["i"]), y(p["value"])
        if p.get("spread"):
            out.append(f'<line class="spread" x1="{px:.1f}" x2="{px:.1f}" y1="{y(p["value"] - p["spread"]):.1f}" '
                       f'y2="{y(p["value"] + p["spread"]):.1f}"/>')
        dot = f'<circle class="dot" cx="{px:.1f}" cy="{py:.1f}" r="4"/>' if noisy or len(points) <= 60 else ""
        out.append(f'<g>{dot}<circle class="hit" cx="{px:.1f}" cy="{py:.1f}" r="7"><title>{_esc(describe(p))}</title></circle></g>')
    out.append("</svg>")
    return "".join(out)
