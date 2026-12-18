#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Tests of the benchmark history (tools/docs/history.py through tools/docs/verify.py: collect --bench, bench-entry,
# history add and render) on the fixtures in tools/docs/testdata/verify/ (no Gradle, no network, no gh): the figures of
# the kuicksilver-bench reports, one entry per run and its refusals (another commit, a run that is no push on main),
# append-only and deduplicated writes (a re-run, a retry after a lost push race, two publishes adding the same run), a
# missing, truncated or corrupt history file, the per-version figures (median, min, max, change; a version of one commit;
# a metric missing in some runs; perf and loops only from 3 runs; a change from 0; commits after their release tag in an
# "after X.Y.Z" row, a tag created after entries exist), dates in UTC ordered by their instant, malformed perf and loops
# results, charts of a huge history, markup that never reaches a page, and the pages workflow's triggers, jobs and rights.
# Usage: bash tools/docs/history-test.sh
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
repo="$(pwd)"
py=(python3 -I "$repo/tools/docs/verify.py")
fx="$repo/tools/docs/testdata/verify"
tmp="${KSL_HISTORY_TEST_KEEP:-$(mktemp -d)}"; [ -n "${KSL_HISTORY_TEST_KEEP:-}" ] || trap 'rm -rf "$tmp"' EXIT
fails=0
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1${2:+: $2}"; fails=$((fails + 1)); }
has() { grep -qF -- "$2" "$1"; }
SHA=0123456789abcdef0123456789abcdef01234567
OTHER=1111111111111111111111111111111111111111
H="$repo/tools/docs"

# --- collect --bench: the figures of the kuicksilver-bench reports
data="$tmp/data"; ws="$tmp/ws"; mkdir -p "$ws/kuicksilver-bench/build/test-results/jvmTest"
cp "$fx"/bench/junit/*.xml "$ws/kuicksilver-bench/build/test-results/jvmTest/"
(cd "$ws" && "${py[@]}" collect --lane apple-bench --host "macOS arm64" --out "$data/verify-apple-bench-a1/apple-bench.json" \
  --sha "$SHA" --run-id 1001 --bench 'kuicksilver-bench/build/test-results/jvmTest/*.xml' 2> "$tmp/collect.err")
rc=$?
python3 -I - "$data/verify-apple-bench-a1/apple-bench.json" <<'EOF' && [ $rc = 0 ] && grep -q "no figure alloc.bbr" "$tmp/collect.err" \
  && pass "collect --bench: each test case's figure; a failed case's is left out" \
  || fail "collect --bench: each test case's figure; a failed case's is left out" "rc=$rc $(cat "$tmp/collect.err")"
import json, sys
r = json.load(open(sys.argv[1]))
assert r["bench"] == {"alloc.send": 4096, "alloc.receive": 2048, "alloc.keyUpdate": 5120, "alloc.datagrams": 0, "alloc.cubic": 4100,
                      "alloc.handshake": 112652, "idle.http3": 78304, "idle.core": 33864}, r["bench"]
assert r["results"] == [] and r["schema"] == 2, r
assert "fixture-private" not in json.dumps(r)
EOF
# output per class (no outputPerTestCase): a line that names several tests is attributed to none
mkdir -p "$tmp/perclass"
python3 -I - "$fx/bench/junit/TEST-io.kuicksilver.bench.CoreAllocationTest.xml" "$tmp/perclass/TEST-io.kuicksilver.bench.CoreAllocationTest.xml" <<'EOF'
import re, sys
t = open(sys.argv[1], encoding="utf-8").read()
outs = re.findall(r"<system-out><!\[CDATA\[(.*?)\]\]></system-out>", t, re.S)
t = re.sub(r"\s*<system-out><!\[CDATA\[.*?\]\]></system-out>", "", t, flags=re.S)
t = t.replace("<system-err>", "<system-out><![CDATA[" + "".join(outs) + "]]></system-out>\n  <system-err>", 1)
t = t.replace('<failure message="allocated 99999 bytes">fixture-private-path</failure>', "")
open(sys.argv[2], "w", encoding="utf-8").write(t)
EOF
python3 -I -c '
import importlib.util, sys
sys.dont_write_bytecode = True   # no __pycache__ next to the tools (-I ignores PYTHONDONTWRITEBYTECODE)
s = importlib.util.spec_from_file_location("h", sys.argv[1]); h = importlib.util.module_from_spec(s); s.loader.exec_module(h)
f = h.bench_figures([sys.argv[2]])
assert f == {"alloc.receive": 2048, "alloc.datagrams": 0}, f
assert h.bench_figures([sys.argv[3]]) == {}   # not XML
' "$H/history.py" "$tmp/perclass/TEST-io.kuicksilver.bench.CoreAllocationTest.xml" "$H/history-test.sh" \
  && pass "collect --bench: output per class: only the lines that name one test count" \
  || fail "collect --bench: output per class: only the lines that name one test count"

# --- bench-entry ci: the sizes of another lane and the figures of apple-bench, from a push run on main
mkdir -p "$data/verify-jvm-jar-a1" "$data/verify-apple-native-a1"
python3 -I - "$data" "$SHA" <<'EOF'
import json, sys
d, sha = sys.argv[1], sys.argv[2]
base = {"schema": 2, "sha": sha, "run_id": 1001, "run_attempt": 1, "results": [], "cases": [], "compiled": [], "conformance": [],
        "interop_runner": [], "fuzz_regression": None}
json.dump(dict(base, lane="jvm-jar", host="Linux x64", sizes=[
    {"kind": "jar", "name": "kuicksilver-native-jvm-0.3.0-SNAPSHOT.jar", "target": "", "bytes": 8512439},
    {"kind": "jni", "name": "libksl_7_linux_x86_64.so", "target": "linux_x86_64", "bytes": 4475864}]),
    open(f"{d}/verify-jvm-jar-a1/jvm-jar.json", "w"))
json.dump(dict(base, lane="apple-native", host="macOS arm64 (Xcode 27)", sizes=[
    {"kind": "klib", "name": "kuicksilver-quic", "target": "iosArm64", "bytes": 5000000},
    {"kind": "klib", "name": "kuicksilver-tls", "target": "iosArm64", "bytes": 1000000},
    {"kind": "framework", "name": "Kuicksilver.framework", "target": "ios-arm64", "bytes": 13956264},
    {"kind": "zip", "name": "Kuicksilver.xcframework.zip", "target": "", "bytes": 10088818}]),
    open(f"{d}/verify-apple-native-a1/apple-native.json", "w"))
EOF
meta_with() { # <base meta> <out> key=json...
  python3 -I -c 'import json, sys
m = json.load(open(sys.argv[1]))
for kv in sys.argv[3:]:
    k, v = kv.split("=", 1); m[k] = json.loads(v)
json.dump(m, open(sys.argv[2], "w"))' "$@"
}
meta_with "$fx/meta.json" "$tmp/meta.json" 'headBranch="main"' 'attempt=1'
ent="$tmp/entries"; mkdir -p "$ent"
if "${py[@]}" bench-entry --kind ci --sha "$SHA" --version 0.3.0-SNAPSHOT --date 2026-11-18T08:00:00Z --meta "$tmp/meta.json" \
     --data "$data" --out "$ent/ci-1001.json" 2> /dev/null \
  && python3 -I - "$ent/ci-1001.json" <<'EOF'
import json, sys
e = json.load(open(sys.argv[1]))
m = e["metrics"]
assert e["kind"] == "ci" and e["source"] == "run" and e["run_id"] == 1001 and e["version"] == "0.3.0-SNAPSHOT", e
assert m["alloc.send"] == 4096 and m["idle.core"] == 33864 and "alloc.bbr" not in m, m
assert m["size.jar.kuicksilver-native-jvm.jar"] == 8512439 and m["size.jni.linux_x86_64"] == 4475864, m
assert m["size.klib.iosArm64"] == 6000000 and m["size.framework.ios-arm64"] == 13956264, m   # klibs summed per target
assert e["hosts"]["alloc.send"] == "macOS arm64" and e["hosts"]["size.jni.linux_x86_64"] == "Linux x64", e["hosts"]
EOF
then pass "bench-entry ci: the run's figures and sizes, one entry, the jar's version dropped from its key"
else fail "bench-entry ci: the run's figures and sizes, one entry, the jar's version dropped from its key"; fi
refused() { # <name> [bench-entry args...]
  local name=$1; shift; rm -f "$tmp/refused.json"
  if "${py[@]}" bench-entry "$@" --out "$tmp/refused.json" 2> "$tmp/refused.err"; then fail "negative: $name" "exit 0"
  elif [ -e "$tmp/refused.json" ]; then fail "negative: $name" "an entry was written"
  else pass "negative: $name: refused, nothing written"; fi
}
ci=(--kind ci --version 0.3.0-SNAPSHOT --date 2026-11-18T08:00:00Z --data "$data")
meta_with "$tmp/meta.json" "$tmp/meta-pr.json" 'event="pull_request"'
refused "a pull_request run is no history point" "${ci[@]}" --sha "$SHA" --meta "$tmp/meta-pr.json"
meta_with "$tmp/meta.json" "$tmp/meta-branch.json" 'headBranch="feature"'
refused "a push run on another branch is no history point" "${ci[@]}" --sha "$SHA" --meta "$tmp/meta-branch.json"
meta_with "$tmp/meta.json" "$tmp/meta-dispatch.json" 'event="workflow_dispatch"'
refused "a dispatched run is no history point" "${ci[@]}" --sha "$SHA" --meta "$tmp/meta-dispatch.json"
refused "a run of another commit" "${ci[@]}" --sha "$OTHER" --meta "$tmp/meta.json"
cp -R "$data" "$tmp/data-other"
python3 -I -c 'import json, sys; f = sys.argv[1]; r = json.load(open(f)); r["sha"] = sys.argv[2]; json.dump(r, open(f, "w"))' \
  "$tmp/data-other/verify-jvm-jar-a1/jvm-jar.json" "$OTHER"
refused "a record of another commit in the run's artifacts" --kind ci --version 0.3.0-SNAPSHOT --date 2026-11-18T08:00:00Z \
  --data "$tmp/data-other" --sha "$SHA" --meta "$tmp/meta.json"
refused "a version that is none" --kind ci --version '0.3.0"><script>' --date 2026-11-18T08:00:00Z --data "$data" --sha "$SHA" --meta "$tmp/meta.json"
mkdir -p "$tmp/emptydata"
if "${py[@]}" bench-entry "${ci[@]/$data/$tmp/emptydata}" --sha "$SHA" --meta "$tmp/meta.json" --out "$tmp/none.json" 2> /dev/null \
  && [ ! -e "$tmp/none.json" ]; then pass "bench-entry ci: a run without figures (expired artifacts): no entry, no failure"
else fail "bench-entry ci: a run without figures (expired artifacts): no entry, no failure"; fi

# --- bench-entry perf and loops: the runner type, never a machine's name; the reported spread
meta_with "$fx/perf-meta.json" "$tmp/perf-meta.json" 'attempt=1' 'headBranch="main"'
if "${py[@]}" bench-entry --kind perf --version 0.3.0-SNAPSHOT --date 2026-11-18T08:00:00Z --meta "$tmp/perf-meta.json" \
     --results "$fx/perf" --jobs "$fx/bench/perf-jobs.json" --out "$ent/perf-3003.json" 2> /dev/null \
  && "${py[@]}" bench-entry --kind loops --version 0.3.0-SNAPSHOT --date 2026-11-18T08:00:00Z --meta "$fx/bench/loops-meta.json" \
     --results "$fx/bench/loops" --jobs "$fx/bench/loops-jobs.json" --out "$ent/loops-4004.json" 2> /dev/null \
  && python3 -I - "$ent/perf-3003.json" "$ent/loops-4004.json" <<'EOF'
import json, sys
p, l = (json.load(open(f)) for f in sys.argv[1:])
assert p["metrics"] == {"perf.goodput.kuicksilver.quinn": 9377.0} and p["spread"] == {"perf.goodput.kuicksilver.quinn": 120.0}, p
assert p["runner"] == "GitHub-hosted ubuntu-24.04" and p["units"]["perf.goodput.kuicksilver.quinn"] == "kbit/s", p
assert l["metrics"] == {"loops.handshakes.loops=4": 1523.4} and l["spread"] == {"loops.handshakes.loops=4": 61.2}, l
assert l["runner"] == "self-hosted", l
assert "fixture-private" not in json.dumps(p) + json.dumps(l)
EOF
then pass "bench-entry perf and loops: each succeeded measurement with its spread and runner type (no runner name)"
else fail "bench-entry perf and loops: each succeeded measurement with its spread and runner type (no runner name)"; fi
refused "a perf.yml run of another commit than asked" --kind perf --sha "$OTHER" --version 0.3.0-SNAPSHOT --date 2026-11-18T08:00:00Z \
  --meta "$tmp/perf-meta.json" --results "$fx/perf" --jobs "$fx/bench/perf-jobs.json"

# --- history add: seed, append, dedup, append-only
site="$tmp/site"; mkdir -p "$site/0.3.0-rc1/verify" "$site/dev/verify" "$site/latest/verify"
python3 -I - "$site" "$SHA" "$OTHER" <<'EOF'
import json, sys
site, sha, other = sys.argv[1:]
def model(sha, version, d, date, run, sizes):
    return {"schema": 3, "sha": sha, "version": version, "dir": d, "snapshot": {"sha": sha, "date": date} if d == "dev" else None,
            "ref": sha if d == "dev" else "v" + version, "run": {"id": run, "date": date, "url": "", "event": "push"},
            "lanes": ["jvm-jar"], "platforms": [], "interop": [], "unmapped": [], "conformance": [], "runner": [],
            "fuzz": {"targets": [], "corpus": {}, "regression": None, "campaign": None}, "sizes": sizes, "bench": [],
            "perf": None, "benchmarks": None, "rfc": None, "process": [""] * 7}
jar = lambda b: [{"kind": "jar", "name": "kuicksilver-native-jvm-0.3.0-rc1.jar", "target": "", "bytes": b}]
json.dump(model(other, "0.3.0-rc1", "0.3.0-rc1", "2026-11-10T00:00:00Z", 900, jar(8000000)), open(f"{site}/0.3.0-rc1/verify/data.json", "w"))
json.dump(model(sha, "0.3.0-SNAPSHOT", "dev", "2026-11-18T08:00:00Z", 1001, jar(8100000)), open(f"{site}/dev/verify/data.json", "w"))
json.dump({"schema": 3, "sha": "f" * 40, "run": {"id": 5, "event": "push", "date": "2026-11-01T00:00:00Z"}, "version": "0.2.0",
           "sizes": jar(1)}, open(f"{site}/latest/verify/data.json", "w"))
EOF
hist="$site/data/bench-history.jsonl"
if "${py[@]}" history add --site "$site" --entries "$ent" 2> "$tmp/add.err" \
  && python3 -I - "$hist" <<'EOF'
import json, sys
lines = [json.loads(l) for l in open(sys.argv[1])]
seeds = [e for e in lines if e["source"] == "published"]
assert len(lines) == 5 and len(seeds) == 2, [(e["kind"], e["source"], e["run_id"]) for e in lines]   # latest/ is a copy: not seeded
assert {e["version"] for e in seeds} == {"0.3.0-rc1", "0.3.0-SNAPSHOT"} and all(set(e["metrics"]) == {"size.jar.kuicksilver-native-jvm.jar"} for e in seeds)
EOF
then pass "history add: a missing file is seeded once with the published sizes, then the entries are appended"
else fail "history add: a missing file is seeded once with the published sizes, then the entries are appended" "$(cat "$tmp/add.err")"; fi
cp "$hist" "$tmp/hist.before"
"${py[@]}" history add --site "$site" --entries "$ent" 2> /dev/null
cmp -s "$hist" "$tmp/hist.before" && pass "history add: the same run again (re-run, retry after a lost race) adds nothing" \
  || fail "history add: the same run again (re-run, retry after a lost race) adds nothing"
# a concurrent publish: two clones of one gh-pages add different runs; the one that lost the push race adds its entry
# again on the winner's file, which keeps both (the workflow's retry), and a third publish of either adds nothing
mkdir -p "$tmp/a/data" "$tmp/b/data" "$tmp/ea" "$tmp/eb"
cp "$hist" "$tmp/a/data/bench-history.jsonl"; cp "$hist" "$tmp/b/data/bench-history.jsonl"
python3 -I - "$ent/ci-1001.json" "$tmp/ea/ci.json" "$tmp/eb/ci.json" <<'EOF'
import json, sys
e = json.load(open(sys.argv[1]))
json.dump(dict(e, run_id=1002, sha="2" * 40, date="2026-11-19T08:00:00Z"), open(sys.argv[2], "w"))
json.dump(dict(e, run_id=1001, run_attempt=2), open(sys.argv[3], "w"))   # the same run's second attempt is its own entry
EOF
"${py[@]}" history add --site "$tmp/a" --entries "$tmp/ea" 2> /dev/null   # a pushes first
"${py[@]}" history add --site "$tmp/b" --entries "$tmp/eb" 2> /dev/null   # b loses the race and redoes it on a's file:
cp "$tmp/a/data/bench-history.jsonl" "$tmp/b/data/bench-history.jsonl"
"${py[@]}" history add --site "$tmp/b" --entries "$tmp/eb" 2> /dev/null
"${py[@]}" history add --site "$tmp/b" --entries "$tmp/ea" 2> /dev/null
if [ "$(wc -l < "$tmp/b/data/bench-history.jsonl")" -eq 7 ] && head -c "$(wc -c < "$hist")" "$tmp/b/data/bench-history.jsonl" | cmp -s - "$hist"; then
  pass "history add: concurrent publishes keep both entries, the earlier lines byte for byte"
else fail "history add: concurrent publishes keep both entries, the earlier lines byte for byte"; fi
# corrupt and truncated: unreadable lines stay where they are and are skipped; a last line without its newline is closed
cp "$hist" "$tmp/corrupt.jsonl"
printf 'not json\n{"schema": 1, "kind": "ci", "source": "run", "sha": "%s", "run_id": 7, "run_attempt": 1, "date": "2026-11-20T00:00:00Z", "run_date": "2026-11-20T00:00:00Z", "version": "0.3.0-SNAPSHOT", "metrics": {"alloc.send": 1}, "hosts": {"alloc.send": "<script>alert(1)</script>"}}\n{"schema": 1, "kind": "ci", "trunc' "$SHA" >> "$tmp/corrupt.jsonl"
mkdir -p "$tmp/c/data"; cp "$tmp/corrupt.jsonl" "$tmp/c/data/bench-history.jsonl"
"${py[@]}" history add --site "$tmp/c" --entries "$tmp/ea" 2> "$tmp/c.err"
if head -c "$(wc -c < "$tmp/corrupt.jsonl")" "$tmp/c/data/bench-history.jsonl" | cmp -s - "$tmp/corrupt.jsonl" \
  && [ "$(tail -n 1 "$tmp/c/data/bench-history.jsonl" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["run_id"])')" = 1002 ] \
  && grep -q "3 unreadable lines skipped" "$tmp/c.err"; then
  pass "history add: corrupt and truncated lines are kept in place and skipped; the next entry is a line of its own"
else fail "history add: corrupt and truncated lines are kept in place and skipped; the next entry is a line of its own" "$(cat "$tmp/c.err")"; fi
mkdir -p "$tmp/e/data"; : > "$tmp/e/data/bench-history.jsonl"; mkdir -p "$tmp/e/dev/verify"; cp "$site/dev/verify/data.json" "$tmp/e/dev/verify/"
"${py[@]}" history add --site "$tmp/e" 2> /dev/null
[ ! -s "$tmp/e/data/bench-history.jsonl" ] && pass "history add: an existing (even empty) file is never seeded again" \
  || fail "history add: an existing (even empty) file is never seeded again"
mkdir -p "$tmp/bad"; echo '{"schema": 1, "kind": "ci"}' > "$tmp/bad/x.json"
if "${py[@]}" history add --site "$tmp/e" --entries "$tmp/bad" 2> /dev/null; then fail "negative: history add refuses an entry that is none"
else pass "negative: history add refuses an entry that is none"; fi

# --- per-version figures
python3 -I - "$H/history.py" <<'EOF' && pass "summarize: median, min, max, change per version; one commit; missing metrics; perf from 3 runs" \
  || fail "summarize: median, min, max, change per version; one commit; missing metrics; perf from 3 runs"
import importlib.util, sys
sys.dont_write_bytecode = True   # no __pycache__ next to the tools (-I ignores PYTHONDONTWRITEBYTECODE)
s = importlib.util.spec_from_file_location("h", sys.argv[1]); h = importlib.util.module_from_spec(s); s.loader.exec_module(h)
def e(kind, run, sha, day, version, metrics, attempt=1, source="run", **kw):
    x = {"schema": 1, "kind": kind, "source": source, "sha": sha * 40 if len(sha) == 1 else sha, "run_id": run, "run_attempt": attempt,
         "date": f"2026-11-{day:02d}T00:00:00Z", "run_date": f"2026-11-{day:02d}T01:00:00Z", "version": version, "metrics": metrics}
    if kind != "ci":
        x.update(runner="GitHub-hosted ubuntu-24.04", units={k: "kbit/s" for k in metrics}, spread={k: 10.0 for k in metrics})
    x.update(kw)
    return h.validate(x)
es = [
    e("ci", 1, "a", 1, "0.2.1-SNAPSHOT", {"alloc.send": 100}),                       # 0.2.1: one commit
    e("ci", 2, "b", 2, "0.3.0-SNAPSHOT", {"alloc.send": 90, "idle.core": 5}),
    e("ci", 3, "c", 3, "0.3.0-SNAPSHOT", {"alloc.send": 70}),                         # idle.core missing in this run
    e("ci", 4, "d", 4, "0.3.0-SNAPSHOT", {"alloc.send": 80, "idle.core": 7}),
    e("ci", 4, "d", 4, "0.3.0-SNAPSHOT", {"alloc.send": 81, "idle.core": 7}, attempt=2),   # the newer attempt counts
    e("ci", 9, "d", 4, "0.3.0-SNAPSHOT", {"alloc.send": 1}, source="published"),             # a seed never beats a run
    e("perf", 10, "b", 2, "0.3.0-SNAPSHOT", {"perf.goodput.a.b": 9000.0}),
    e("perf", 11, "c", 3, "0.3.0-SNAPSHOT", {"perf.goodput.a.b": 9400.0}),
    e("perf", 12, "a", 1, "0.2.1-SNAPSHOT", {"perf.goodput.a.b": 9100.0}),
]
r = h.summarize(es, released=["0.2.1"])
m = {x["key"]: x for x in r["metrics"]}
assert r["commits"] == 4 and r["runs"] == 3, r
v = {x["version"]: x for x in m["alloc.send"]["versions"]}
assert v["0.2.1"]["stats"] == {"n": 1, "median": 100, "min": 100, "max": 100} and not v["0.2.1"]["in_progress"], v
assert v["0.3.0"]["stats"] == {"n": 3, "median": 81, "min": 70, "max": 90} and v["0.3.0"]["in_progress"], v["0.3.0"]
assert abs(v["0.3.0"]["change"] - -19.0) < 1e-9 and v["0.2.1"]["change"] is None, v
assert [p["value"] for p in m["alloc.send"]["points"]] == [100, 90, 70, 81]
assert m["idle.core"]["versions"][0]["stats"] == {"n": 2, "median": 6.0, "min": 5, "max": 7}, m["idle.core"]
pv = {x["version"]: x for x in m["perf.goodput.a.b"]["versions"]}
assert pv["0.3.0"]["n"] == 2 and pv["0.3.0"]["stats"] is None and pv["0.2.1"]["stats"] is None, pv   # fewer than 3 runs
es.append(e("perf", 13, "d", 4, "0.3.0-SNAPSHOT", {"perf.goodput.a.b": 9200.0}))
es.append(e("perf", 13, "d", 4, "0.3.0-SNAPSHOT", {"perf.goodput.a.b": 9300.0}, attempt=2))   # one run, newest attempt
pv = {x["version"]: x for x in [y for y in h.summarize(es)["metrics"] if y["key"] == "perf.goodput.a.b"][0]["versions"]}
assert pv["0.3.0"]["stats"] == {"n": 3, "median": 9300.0, "min": 9000.0, "max": 9400.0}, pv
assert pv["0.3.0"]["change"] is None   # 0.2.1 had no figures to compare with
# order: versions by SemVer, a prerelease before its final version (the in-progress SNAPSHOT counts as it)
r = h.summarize([e("ci", 1, "a", 5, "0.3.0-SNAPSHOT", {"alloc.send": 1}), e("ci", 2, "b", 1, "0.3.0-rc1", {"alloc.send": 2}),
                 e("ci", 3, "c", 2, "0.10.0-SNAPSHOT", {"alloc.send": 3})], released=["0.3.0-rc1"])
assert [x["version"] for x in r["metrics"][0]["versions"]] == ["0.3.0-rc1", "0.3.0", "0.10.0"], r["metrics"][0]["versions"]
# validation: markup or a broken value never becomes an entry
for bad in ({"hosts": {"alloc.send": "<b>"}}, {"metrics": {"alloc.send": float("nan")}}, {"metrics": {"a<b": 1}}, {"version": "x"},
            {"metrics": {}}, {"run_id": True}, {"date": "yesterday"}, {"date": "2026-13-45T00:00:00Z"}, {"run_date": "2026-02-30T25:00:00Z"}):
    try:
        h.validate(dict(es[0], **bad)); raise AssertionError(bad)
    except h.Invalid:
        pass
EOF

# --- charts: a huge history is drawn with at most MAX_POINTS points, a spike kept; markup escaped
python3 -I - "$H/history.py" <<'EOF' && pass "charts: 5000 commits drawn as 150 ranges with the spike; text escaped" \
  || fail "charts: 5000 commits drawn as 150 ranges with the spike; text escaped"
import importlib.util, re, sys
sys.dont_write_bytecode = True
s = importlib.util.spec_from_file_location("h", sys.argv[1]); h = importlib.util.module_from_spec(s); s.loader.exec_module(h)
pts = [{"i": i, "value": 100 + (5000 if i == 3333 else i % 7), "sha": "a" * 40, "date": "2026-11-01T00:00:00Z", "version": "0.3.0"} for i in range(5000)]
shown, ranges = h.downsample(pts)
assert ranges == 150 and len(shown) <= h.MAX_POINTS and any(p["value"] == 5100 for p in shown), (ranges, len(shown))
svg = h.chart(shown, 'a"<b>', str, lambda p: "</title><script>x</script>")
assert svg.count("<title>") == len(shown) and "<script>" not in svg and "&lt;script&gt;" in svg and 'aria-label="a&quot;&lt;b&gt;"' in svg
assert h.downsample(pts[:10]) == (pts[:10], 0) and h.chart([], "x", str, str) == ""
one = h.chart(pts[:1], "x", str, lambda p: "t")   # one point, flat values: no division by zero
assert "NaN" not in one and "inf" not in one
EOF

# --- history render: the pages of dev again, every language, with the history; an older data.json is left alone
cp -R "$tmp/c/data" "$site/" 2> /dev/null; cp "$tmp/c/data/bench-history.jsonl" "$hist"
src="$tmp/src"; mkdir -p "$src/docs"
mkdir -p "$tmp/dv/dev"
"${py[@]}" build --sha "$SHA" --version 0.3.0-SNAPSHOT --ref "$SHA" --src "$src" --out "$tmp/dv/dev" --dir dev \
  --snapshot-date 2026-11-18T08:00:00Z --meta "$tmp/meta.json" --data "$data" --perf-meta "$tmp/perf-meta.json" --perf "$fx/perf" 2> /dev/null
rm -rf "$site/dev"; cp -R "$tmp/dv/dev" "$site/dev"
mkdir -p "$site/dev/guide" "$site/dev/api" "$site/0.3.0-rc1/guide" "$site/0.3.0-rc1/api"
for f in "$site/index.html" "$site/dev/guide/index.html" "$site/dev/api/index.html" "$site/0.3.0-rc1/guide/index.html" "$site/0.3.0-rc1/api/index.html"; do
  echo '<html></html>' > "$f"; done
has "$site/dev/verify/benchmarks.html" 'The history is added when the pages workflow publishes these pages.' \
  && has "$site/dev/verify/benchmarks.html" '<td class=num>4 096 B</td>' \
  && pass "build: the benchmarks page shows this commit's figures, the history comes at publication" \
  || fail "build: the benchmarks page shows this commit's figures, the history comes at publication"
before_json=$(cat "$site/dev/verify/data.json")
if "${py[@]}" history render --site "$site" --dir dev 2> "$tmp/render.err"; then pass "history render: dev"
else fail "history render: dev" "$(cat "$tmp/render.err")"; fi
b="$site/dev/verify/benchmarks.html"
python3 -I - "$site/dev" <<'EOF' && pass "history render: a chart per metric and the version table, the same data cells in every language" \
  || fail "history render: a chart per metric and the version table, the same data cells in every language"
import re, sys
d = sys.argv[1]
pages = [open(f"{d}/{l}verify/benchmarks.html", encoding="utf-8").read() for l in ("", "ru/", "zh/")]
en = pages[0]
assert en.count('<svg class="chart"') >= 10, en.count('<svg class="chart"')
assert "Send path, client to server, 100 000 packets" in en and "Artifact sizes" in en and "History over commits" in en
assert "0.3.0 (in progress)" in en and "0.3.0-rc1" in en
assert "GitHub-hosted ubuntu-24.04" in en and "loops=4" in en and "1 of 3 runs: no figures yet" in en
assert "1 lines of the history file could not be read" not in en and "3 lines of the history file could not be read" in en, re.findall(r"\d+ lines", en)
assert "build.yml push runs on main, GitHub-hosted runners; host: macOS arm64" in en
assert "Отправка" in pages[1] or "Путь отправки" in pages[1]
assert "<script>alert" not in en and "&lt;script&gt;alert" not in en   # the line with markup is no entry at all
cells = [re.findall(r"<td class=num>(.*?)</td>", p) for p in pages]
assert cells[0] and cells[0] == cells[1] == cells[2]
EOF
[ "$(cat "$site/dev/verify/data.json")" = "$before_json" ] && ! grep -q '"history"' "$site/dev/verify/data.json" \
  && pass "history render: data.json stays the model of the commit (no history in it)" \
  || fail "history render: data.json stays the model of the commit (no history in it)"
if python3 -I tools/docs/site.py index "$site" > /dev/null 2>&1 && python3 -I tools/docs/site.py check "$site" > "$tmp/check.out" 2>&1; then
  pass "history render: every link resolves, nothing loaded from another site (site.py index, check)"
else fail "history render: every link resolves, nothing loaded from another site (site.py index, check)" "$(cat "$tmp/check.out")"; fi
leaks=$(grep -rlE "fixture-private|$tmp" "$site" || true)
[ -z "$leaks" ] && python3 -I tools/check/build-paths.py --docs "$site" > /dev/null 2>&1 \
  && pass "privacy: no runner name, host name or path in the pages and the history file" \
  || fail "privacy: no runner name, host name or path in the pages and the history file" "$leaks"
cp -R "$site/0.3.0-rc1" "$tmp/rc1.before"
"${py[@]}" history render --site "$site" --dir 0.3.0-rc1 2> "$tmp/old.err"   # its data.json has no pages: rendered fresh
python3 -I -c 'import json, sys; f = sys.argv[1]; d = json.load(open(f)); d["schema"] = 2; json.dump(d, open(f, "w"))' "$site/dev/verify/data.json"
cp -R "$site/dev/verify" "$tmp/dev-verify.before"
if "${py[@]}" history render --site "$site" --dir dev 2> "$tmp/old.err" && diff -r "$site/dev/verify" "$tmp/dev-verify.before" > /dev/null \
  && grep -q "schema 2" "$tmp/old.err"; then pass "history render: a data.json of an older schema: the pages are left as they are"
else fail "history render: a data.json of an older schema: the pages are left as they are" "$(cat "$tmp/old.err")"; fi
"${py[@]}" history render --site "$site" --dir 9.9.9 2> /dev/null && pass "history render: a directory without pages is no failure" \
  || fail "history render: a directory without pages is no failure"
mkdir -p "$tmp/nohist/dev"; cp -R "$tmp/dv/dev/." "$tmp/nohist/dev/"
if "${py[@]}" history render --site "$tmp/nohist" --dir dev 2> /dev/null && has "$tmp/nohist/dev/verify/benchmarks.html" 'No history yet' \
  && has "$tmp/nohist/dev/verify/benchmarks.html" 'No perf.yml or loops benchmark run recorded yet.'; then
  pass "history render: a missing history file: the pages say no history yet"
else fail "history render: a missing history file: the pages say no history yet"; fi

# --- a huge history renders in bounded size
python3 -I - "$tmp/big/data/bench-history.jsonl" <<'EOF'
import json, os, sys
os.makedirs(os.path.dirname(sys.argv[1]), exist_ok=True)
with open(sys.argv[1], "w") as f:
    for i in range(3000):
        f.write(json.dumps({"schema": 1, "kind": "ci", "source": "run", "sha": f"{i:040x}", "run_id": i + 1, "run_attempt": 1,
                            "date": f"2026-{1 + i // 300 % 12:02d}-{1 + i % 28:02d}T{i % 24:02d}:00:00Z", "run_date": "2026-11-01T00:00:00Z",
                            "version": f"0.{3 + i // 1000}.0-SNAPSHOT", "metrics": {"alloc.send": 4000 + i % 50, "size.jni.linux_x86_64": 4400000 + i},
                            "hosts": {"alloc.send": "macOS arm64"}}) + "\n")
EOF
mkdir -p "$tmp/big/dev"; cp -R "$tmp/dv/dev/." "$tmp/big/dev/"
if "${py[@]}" history render --site "$tmp/big" --dir dev 2> /dev/null && has "$tmp/big/dev/verify/benchmarks.html" '3000 commits, drawn as 150 ranges' \
  && [ "$(wc -c < "$tmp/big/dev/verify/benchmarks.html")" -lt 400000 ]; then
  pass "history render: 3000 commits: downsampled charts, a page under 400 kB"
else fail "history render: 3000 commits: downsampled charts, a page under 400 kB" "$(wc -c < "$tmp/big/dev/verify/benchmarks.html")"; fi

# --- the pages workflow: who records, who writes, with which rights
python3 -I - "$repo/.github/workflows/pages.yml" <<'EOF' && pass "pages.yml: history-entry reads runs, history alone writes gh-pages with the retry" \
  || fail "pages.yml: history-entry reads runs, history alone writes gh-pages with the retry"
import re, sys
t = open(sys.argv[1], encoding="utf-8").read()
def job(name):
    m = re.search(rf"^  {re.escape(name)}:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)", t, re.S | re.M)
    assert m, name
    return m.group(1)
e, h = job("history-entry"), job("history")
assert "needs.resolve.outputs.record == 'true'" in e.split("runs-on:")[0] and re.search(r"permissions:\n\s+actions: read\s+#[^\n]*\n\s+contents: read\n", e), e[:600]
assert "contents: write" not in e and "verify.py bench-entry" in e
assert re.search(r"permissions:\n\s+contents: write", h) and "actions:" not in h.split("steps:")[0] and "verify.py history add" in h
assert "for attempt in" in h and "verify.py history render" in h and "site.py check" in h and "build-paths.py" in h
assert "concurrency" not in h.split("steps:")[0]   # a waiting job in a group can be replaced: an entry would be lost
assert len(re.findall(r"^\s+contents: write", t, re.M)) == 2   # publish and history
d = job("deploy")
assert "needs: [publish, history]" in d and "needs.history.result == 'success'" in d
r = job("resolve")
assert "record:" in r and "out record true" in r
EOF

# --- the change from a zero baseline (0 → 4096 B is a rise, 0 → 0 none), shown as an absolute change
python3 -I - "$H/history.py" "$H/verify.py" <<'EOF' && pass "summarize: a change from a zero median is absolute (+4 096 B (from 0)), 0 → 0 is no change" \
  || fail "summarize: a change from a zero median is absolute (+4 096 B (from 0)), 0 → 0 is no change"
import importlib.util, sys
sys.dont_write_bytecode = True
def load(name, path):
    s = importlib.util.spec_from_file_location(name, path); mod = importlib.util.module_from_spec(s); s.loader.exec_module(mod); return mod
h, v = load("h", sys.argv[1]), load("v", sys.argv[2])
def e(run, sha, day, version, metrics):
    return h.validate({"schema": 1, "kind": "ci", "source": "run", "sha": sha * 40, "run_id": run, "run_attempt": 1,
                       "date": f"2026-11-{day:02d}T00:00:00Z", "run_date": f"2026-11-{day:02d}T01:00:00Z", "version": version, "metrics": metrics})
r = h.summarize([e(1, "a", 1, "0.2.1-SNAPSHOT", {"alloc.send": 0, "alloc.receive": 0}),
                 e(2, "b", 2, "0.3.0-SNAPSHOT", {"alloc.send": 4096, "alloc.receive": 0})], released=["0.2.1"])
m = {x["key"]: x for x in r["metrics"]}
up, flat = m["alloc.send"]["versions"][1], m["alloc.receive"]["versions"][1]
assert up["change"] is None and up["change_from_zero"] == 4096, up
assert flat["change"] == 0.0 and flat.get("change_from_zero") is None, flat
msgs = v.i18n.load(v.os.path.join(v.HERE, "messages"))
en = msgs["en"] if "en" in msgs else next(iter(msgs.values()))
assert v.fmt_change(en, up, "B") == "+4\u202f096 B (from 0)", v.fmt_change(en, up, "B")
assert v.fmt_change(en, flat, "B") == "±0.0 %", v.fmt_change(en, flat, "B")
assert v.fmt_change(en, dict(up, change_from_zero=-10), "B") == "-10 B (from 0)"
for lang in msgs.values():   # every language has the label, and the figure stays the same
    assert "+4\u202f096 B" in v.fmt_change(lang, up, "B"), lang
EOF

# --- a release: main still on X.Y.Z-SNAPSHOT after the tag vX.Y.Z counts in "after X.Y.Z", not in the release
python3 -I - "$H/history.py" <<'EOF' && pass "summarize: points recorded after their release tag form an in-progress \"after X.Y.Z\" row" \
  || fail "summarize: points recorded after their release tag form an in-progress \"after X.Y.Z\" row"
import importlib.util, sys
sys.dont_write_bytecode = True
s = importlib.util.spec_from_file_location("h", sys.argv[1]); h = importlib.util.module_from_spec(s); s.loader.exec_module(h)
def e(run, sha, day, version, value, release=None, kind="ci"):
    x = {"schema": 1, "kind": kind, "source": "run", "sha": sha * 40, "run_id": run, "run_attempt": 1,
         "date": f"2026-11-{day:02d}T00:00:00Z", "run_date": f"2026-11-{day:02d}T01:00:00Z", "version": version,
         "metrics": {"alloc.send": value}}
    if release:
        x["release"] = release
    return h.validate(x)
es = [e(1, "a", 1, "0.2.1-SNAPSHOT", 100),                    # an entry from before the field: as before, in 0.2.1
      e(2, "b", 2, "0.2.1-SNAPSHOT", 110, "open"),            # recorded before the tag existed
      e(3, "c", 3, "0.2.1-SNAPSHOT", 120, "in"),              # an ancestor of v0.2.1
      e(4, "d", 4, "0.2.1-SNAPSHOT", 500, "after"),           # main after the release, still on 0.2.1-SNAPSHOT
      e(5, "e", 5, "0.2.1-SNAPSHOT", 700, "after"),
      e(6, "f", 6, "0.3.0-SNAPSHOT", 130, "open")]
rows = h.summarize(es, released=["0.2.1"])["metrics"][0]["versions"]
assert [(r["version"], r["after"], r["in_progress"], r["n"]) for r in rows] == \
    [("0.2.1", False, False, 3), ("0.2.1", True, True, 2), ("0.3.0", False, True, 1)], rows
assert rows[0]["stats"]["median"] == 110 and rows[1]["stats"]["median"] == 600
assert abs(rows[1]["change"] - (600 - 110) / 110 * 100) < 1e-9, rows[1]   # after X.Y.Z: against X.Y.Z
assert abs(rows[2]["change"] - (130 - 110) / 110 * 100) < 1e-9, rows[2]   # the next version: against X.Y.Z, not its tail
pts = h.summarize(es, released=["0.2.1"])["metrics"][0]["points"]
assert [p["label"] for p in pts] == ["0.2.1", "0.2.1", "0.2.1", "0.2.1+", "0.2.1+", "0.3.0"], [p["label"] for p in pts]
for bad in ("yes", 1, ""):
    try:
        h.validate(dict(es[0], release=bad)); raise AssertionError(bad)
    except h.Invalid:
        pass
EOF
rm -f "$tmp/rel.json"
if "${py[@]}" bench-entry --kind ci --sha "$SHA" --version 0.3.0-SNAPSHOT --date 2026-11-18T08:00:00Z --meta "$tmp/meta.json" \
     --data "$data" --release after --out "$tmp/rel.json" 2> /dev/null \
  && python3 -I -c 'import json, sys; assert json.load(open(sys.argv[1]))["release"] == "after"' "$tmp/rel.json"; then
  pass "bench-entry: --release is recorded in the entry"
else fail "bench-entry: --release is recorded in the entry"; fi
refused "a --release that is none" "${ci[@]}" --sha "$SHA" --meta "$tmp/meta.json" --release '"><b>'

# --- dates: normalised to UTC at entry creation, ordered by the instant, shown as the UTC day
if "${py[@]}" bench-entry --kind ci --sha "$SHA" --version 0.3.0-SNAPSHOT --date 2026-11-19T01:30:00+05:00 --meta "$tmp/meta.json" \
     --data "$data" --out "$tmp/utc.json" 2> /dev/null \
  && python3 -I -c 'import json, sys; e = json.load(open(sys.argv[1])); assert e["date"] == "2026-11-18T20:30:00Z", e["date"]; assert e["run_date"].endswith("Z"), e' "$tmp/utc.json"; then
  pass "bench-entry: the commit date is stored in UTC"
else fail "bench-entry: the commit date is stored in UTC"; fi
python3 -I - "$H/history.py" <<'EOF' && pass "summarize: entries with offsets are ordered by their instant and shown in UTC" \
  || fail "summarize: entries with offsets are ordered by their instant and shown in UTC"
import importlib.util, sys
sys.dont_write_bytecode = True
s = importlib.util.spec_from_file_location("h", sys.argv[1]); h = importlib.util.module_from_spec(s); s.loader.exec_module(h)
def e(run, sha, date, value):
    return h.validate({"schema": 1, "kind": "ci", "source": "run", "sha": sha * 40, "run_id": run, "run_attempt": 1, "date": date,
                       "run_date": date, "version": "0.3.0-SNAPSHOT", "metrics": {"alloc.send": value}})
# as strings "2026-11-02T01:00:00+05:00" sorts after "2026-11-01T21:00:00Z"; as instants it is an hour earlier
r = h.summarize([e(1, "a", "2026-11-01T21:00:00Z", 1), e(2, "b", "2026-11-02T01:00:00+05:00", 2), e(3, "c", "2026-11-01T19:00:00-03:00", 3)])
pts = r["metrics"][0]["points"]
assert [p["value"] for p in pts] == [2, 1, 3], pts
assert [p["date"] for p in pts] == ["2026-11-01T20:00:00Z", "2026-11-01T21:00:00Z", "2026-11-01T22:00:00Z"], [p["date"] for p in pts]
assert r["first"] == "2026-11-01T20:00:00Z" and r["last"] == "2026-11-01T22:00:00Z", r
EOF

# --- noisy runs: malformed result files never stop an entry, the jobs list must name the runner, main only
mkdir -p "$tmp/badperf/a" "$tmp/badloops/a"
cp "$fx/perf/quinn-server.json" "$tmp/badperf/a/good.json"
printf '%s\n' '{"servers": "kuicksilver", "clients": ["quinn"], "measurements": [[1, "x", null]]}' > "$tmp/badperf/a/str.json"
printf '%s\n' '{"servers": ["k"], "clients": ["q"], "measurements": [{"name": "goodput"}]}' > "$tmp/badperf/a/dictrow.json"
printf '%s\n' '{"servers": ["k"], "clients": ["q"], "measurements": [[{"name": "goodput", "result": "succeeded", "details": 9000}]]}' > "$tmp/badperf/a/num.json"
printf '%s\n' '[1, "x"]' > "$tmp/badperf/a/list.json"
printf '%s\n' '{"servers": ["k"], "clients": ["q"], "measurements": 7}' > "$tmp/badperf/a/int.json"
cp "$fx/bench/loops/main/2026-12-01T10.00.00/jvm.json" "$tmp/badloops/a/good.json"
printf '%s\n' '[{"benchmark": "x.MultiLoopBenchmark.bad", "params": ["loops", 4], "primaryMetric": {"score": 1.0}}, 5, {"primaryMetric": 3}]' > "$tmp/badloops/a/bad.json"
printf '%s\n' '{"benchmark": "not a list"}' > "$tmp/badloops/a/dict.json"
if "${py[@]}" bench-entry --kind perf --version 0.3.0-SNAPSHOT --date 2026-11-18T08:00:00Z --meta "$tmp/perf-meta.json" \
     --results "$tmp/badperf" --jobs "$fx/bench/perf-jobs.json" --out "$tmp/badperf.json" 2> "$tmp/badperf.err" \
  && "${py[@]}" bench-entry --kind loops --version 0.3.0-SNAPSHOT --date 2026-11-18T08:00:00Z --meta "$fx/bench/loops-meta.json" \
     --results "$tmp/badloops" --jobs "$fx/bench/loops-jobs.json" --out "$tmp/badloops.json" 2> "$tmp/badloops.err" \
  && python3 -I - "$tmp/badperf.json" "$tmp/badloops.json" <<'EOF' && grep -q "skipped" "$tmp/badperf.err" && grep -q "skipped" "$tmp/badloops.err"
import json, sys
p, l = (json.load(open(f)) for f in sys.argv[1:])
assert p["metrics"] == {"perf.goodput.kuicksilver.quinn": 9377.0}, p["metrics"]
assert l["metrics"] == {"loops.handshakes.loops=4": 1523.4}, l["metrics"]
EOF
then pass "bench-entry perf and loops: malformed result files and cells are skipped with a warning, the good ones kept"
else fail "bench-entry perf and loops: malformed result files and cells are skipped with a warning, the good ones kept" "$(cat "$tmp/badperf.err" "$tmp/badloops.err")"; fi
noisy_args=(--kind perf --version 0.3.0-SNAPSHOT --date 2026-11-18T08:00:00Z --results "$fx/perf")
echo '[]' > "$tmp/nojobs.json"
refused "a perf.yml run whose jobs list is empty (no runner to name)" "${noisy_args[@]}" --meta "$tmp/perf-meta.json" --jobs "$tmp/nojobs.json"
refused "a perf.yml run without its jobs file" "${noisy_args[@]}" --meta "$tmp/perf-meta.json" --jobs "$tmp/missing-jobs.json"
echo '{"jobs": []}' > "$tmp/dictjobs.json"
refused "a perf.yml jobs file that is no list" "${noisy_args[@]}" --meta "$tmp/perf-meta.json" --jobs "$tmp/dictjobs.json"
meta_with "$tmp/perf-meta.json" "$tmp/perf-meta-branch.json" 'headBranch="feature"'
refused "a perf.yml run on another branch" "${noisy_args[@]}" --meta "$tmp/perf-meta-branch.json" --jobs "$fx/bench/perf-jobs.json"
meta_with "$fx/bench/loops-meta.json" "$tmp/loops-meta-branch.json" 'headBranch="feature"'
refused "a loops run on another branch" --kind loops --version 0.3.0-SNAPSHOT --date 2026-11-18T08:00:00Z --results "$fx/bench/loops" \
  --meta "$tmp/loops-meta-branch.json" --jobs "$fx/bench/loops-jobs.json"

# --- a release tag created after entries exist: what was recorded stays; points of the release keep counting in it
python3 -I - "$H/history.py" <<'EOF' && pass "summarize: entries recorded before the tag (open) stay in the release once it is published" \
  || fail "summarize: entries recorded before the tag (open) stay in the release once it is published"
import importlib.util, sys
sys.dont_write_bytecode = True
s = importlib.util.spec_from_file_location("h", sys.argv[1]); h = importlib.util.module_from_spec(s); s.loader.exec_module(h)
def e(run, day, release):
    return h.validate({"schema": 1, "kind": "ci", "source": "run", "sha": f"{run:040x}", "run_id": run, "run_attempt": 1,
                       "date": f"2026-11-{day:02d}T00:00:00Z", "run_date": f"2026-11-{day:02d}T00:00:00Z", "version": "0.4.0-SNAPSHOT",
                       "metrics": {"alloc.send": run}, "release": release})
es = [e(1, 1, "open"), e(2, 2, "open")]
before = h.summarize(es)["metrics"][0]["versions"]
assert [(r["version"], r["after"], r["in_progress"]) for r in before] == [("0.4.0", False, True)], before
after = h.summarize(es + [e(3, 3, "after")], released=["0.4.0"])["metrics"][0]["versions"]
assert [(r["version"], r["after"], r["in_progress"], r["n"]) for r in after] == [("0.4.0", False, False, 2), ("0.4.0", True, True, 1)], after
EOF

# --- the rendered page: the "after X.Y.Z" row and a change from 0, in every language
mkdir -p "$tmp/rel/data" "$tmp/rel/0.2.1" "$tmp/rel/dev"; cp -R "$tmp/dv/dev/." "$tmp/rel/dev/"
python3 -I - "$tmp/rel/data/bench-history.jsonl" <<'EOF'
import json, sys
with open(sys.argv[1], "w") as f:
    for i, (release, value) in enumerate([("in", 0), ("in", 0), ("after", 4096)]):
        f.write(json.dumps({"schema": 1, "kind": "ci", "source": "run", "sha": f"{i + 1:040x}", "run_id": i + 1, "run_attempt": 1,
                            "date": f"2026-11-0{i + 1}T00:00:00Z", "run_date": f"2026-11-0{i + 1}T00:00:00Z", "version": "0.2.1-SNAPSHOT",
                            "metrics": {"alloc.datagrams": value}, "hosts": {"alloc.datagrams": "macOS arm64"}, "release": release}) + "\n")
EOF
if "${py[@]}" history render --site "$tmp/rel" --dir dev 2> "$tmp/rel.err" && python3 -I - "$tmp/rel/dev" <<'EOF'
import sys
d = sys.argv[1]
en, ru, zh = (open(f"{d}/{l}verify/benchmarks.html", encoding="utf-8").read() for l in ("", "ru/", "zh/"))
assert "after 0.2.1 (in progress" in en and "+4 096 B (from 0)" in en, en[en.find("DATAGRAM"):][:3000]
assert "после 0.2.1" in ru and "+4 096 B (с 0)" in ru
assert "0.2.1 之后" in zh and "+4 096 B（自 0 起）" in zh
assert ">0.2.1+<" in en   # the chart's boundary of the release's tail
EOF
then pass "history render: the after-release row and a change from 0, in every language"
else fail "history render: the after-release row and a change from 0, in every language" "$(cat "$tmp/rel.err")"; fi

# --- the workflow's release_of on a repository: in, after, open (an annotated tag; a tag created later)
python3 -I - "$repo/.github/workflows/pages.yml" > "$tmp/release_of.sh" <<'EOF'
import re, sys
t = open(sys.argv[1], encoding="utf-8").read()
m = re.search(r"^( +)release_of\(\) \{\n.*?^\1\}\n", t, re.S | re.M)
print("\n".join(l[len(m.group(1)):] for l in m.group(0).splitlines()))
EOF
gr="$tmp/gitrepo"; mkdir -p "$gr"
g() { git -C "$gr" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false -c tag.gpgsign=false "$@"; }
g init -q && g commit -q --allow-empty -m a && a=$(g rev-parse HEAD) && g commit -q --allow-empty -m b && b=$(g rev-parse HEAD) \
  && g tag -a v0.2.1 -m 0.2.1 "$a" && g commit -q --allow-empty -m c && c=$(g rev-parse HEAD)
got=$(cd "$gr" && . "$tmp/release_of.sh" && echo "$(release_of "$a" 0.2.1-SNAPSHOT) $(release_of "$b" 0.2.1-SNAPSHOT) $(release_of "$c" 0.2.1-SNAPSHOT) $(release_of "$c" 0.3.0-SNAPSHOT)")
g tag v0.3.0 "$b"
got2=$(cd "$gr" && . "$tmp/release_of.sh" && release_of "$c" 0.3.0-SNAPSHOT)
[ "$got" = "in after after open" ] && [ "$got2" = after ] \
  && pass "pages.yml release_of: an ancestor of the tag is in, a later commit after, no tag open" \
  || fail "pages.yml release_of: an ancestor of the tag is in, a later commit after, no tag open" "$got / $got2"

# --- the pages workflow: perf.yml runs, backfill, refusals
python3 -I - "$repo/.github/workflows/pages.yml" "$repo/.github/workflows/perf.yml" <<'EOF' && pass "pages.yml: perf.yml runs on main start it, backfill of missed runs, release ancestry, main only" \
  || fail "pages.yml: perf.yml runs on main start it, backfill of missed runs, release ancestry, main only"
import re, sys
t = open(sys.argv[1], encoding="utf-8").read()
perf = open(sys.argv[2], encoding="utf-8").read()
def job(name):
    m = re.search(rf"^  {re.escape(name)}:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)", t, re.S | re.M)
    assert m, name
    return m.group(1)
on = t.split("\njobs:")[0]
assert re.search(r"workflow_run:\n\s+workflows: \[build, perf\][^\n]*\n\s+types: \[completed\]\n\s+branches: \[main\]", on), on[-600:]
r = job("resolve")
cond = r.split("runs-on:")[0]
for s in ("github.event.workflow_run.conclusion == 'success'", "github.event.workflow_run.head_branch == 'main'",
          "github.event.workflow_run.head_repository.full_name == github.repository",
          "github.event.workflow_run.name == 'build' && github.event.workflow_run.event == 'push'",
          "github.event.workflow_run.name == 'perf' && github.event.workflow_run.event == 'workflow_dispatch'"):
    assert s in cond, s
assert "WF_NAME: ${{ github.event.workflow_run.name }}" in r and "out perf" in r
e, h = job("history-entry"), job("history")
for j in (e, h):
    assert "github.event_name != 'workflow_dispatch' || github.ref == 'refs/heads/main'" in j.split("runs-on:")[0], j[:400]
assert "--workflow build.yml --branch main --event push --status success --limit 5" in e   # backfill
assert 'merge-base --is-ancestor "$1" "refs/tags/v$base"' in e and "--release" in e
assert re.search(r'gh api "repos/\$REPO/actions/runs/\$id/jobs"[^\n]*\n[^\n]*\|\| return 1', e), "jobs status unchecked"
assert "jq -e 'length > 0'" in e
assert "--limit 10" in e and "--status completed" in e
for name in ("verify", "openssl-mingw"):
    assert "needs.resolve.outputs.channel" in job(name).split("runs-on:")[0]
m = re.search(r"name: 'perf-\$\{\{ matrix.peer \}\}'\n(.*?)retention-days: (\d+)", perf, re.S)
assert m and m.group(2) == "30", m and m.group(2)
EOF

echo
if [ $fails = 0 ]; then echo "history-test.sh: all passed"; exit 0; fi
echo "history-test.sh: $fails failed"; exit 1
