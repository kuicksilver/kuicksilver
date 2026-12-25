#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Tests of tools/docs/verify.py on the fixtures in tools/docs/testdata/verify/ (no Gradle, no network, no gh): collect
# from JUnit XML, Kotlin/Native logs, interop runner results and artifacts; build the pages in every language; and the
# negative controls: a missing artifact or run is "no data" and no crash, a failing pair and a failing target show red, a
# record or run of another commit (or an unsuccessful or pull_request run) is refused with nothing written, a message
# file with a missing, extra or changed key fails, no host name, path or finding name reaches the pages, and every engine
# interop test class has a pair.   Usage: bash tools/docs/verify-test.sh
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
repo="$(pwd)"
py=(python3 -I "$repo/tools/docs/verify.py")
fx="$repo/tools/docs/testdata/verify"
tmp="${KSL_VERIFY_TEST_KEEP:-$(mktemp -d)}"; [ -n "${KSL_VERIFY_TEST_KEEP:-}" ] || trap 'rm -rf "$tmp"' EXIT
fails=0
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1${2:+: $2}"; fails=$((fails + 1)); }
has() { grep -qF -- "$2" "$1"; }
SHA=0123456789abcdef0123456789abcdef01234567
OTHER=1111111111111111111111111111111111111111

# --- the workspace of a CI job: the fixtures with their _build directories named build (build/ is ignored by git)
ws="$tmp/ws"; cp -R "$fx/ws" "$ws"
for d in "$ws"/*/_build; do mv "$d" "${d%_build}build"; done
mkdir -p "$ws/kuicksilver-quic/build/classes/kotlin/linuxX64/main/klib/kuicksilver-quic/default" "$ws/jni/linux-x86_64" "$ws/aar"
head -c 3000 /dev/zero > "$ws/kuicksilver-quic/build/classes/kotlin/linuxX64/main/klib/kuicksilver-quic/default/ir.bin"
mkdir -p "$ws/kuicksilver-testing/build/classes/kotlin/linuxX64/main/klib/kuicksilver-testing"   # not published: --skip-module
head -c 100 /dev/zero > "$ws/kuicksilver-testing/build/classes/kotlin/linuxX64/main/klib/kuicksilver-testing/ir.bin"
head -c 2048 /dev/zero > "$ws/jni/linux-x86_64/libksl_1_linux_x86_64.so"
python3 -I -c 'import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("jni/arm64-v8a/libksl_1.so", b"\0" * 4096)
    z.writestr("jni/x86_64/libksl_1.so", b"\0" * 5120)
    z.writestr("classes.jar", b"")' "$ws/aar/kuicksilver-native.aar"

data="$tmp/data"
col() { # <lane> <host> [collect args...]
  local lane=$1 host=$2; shift 2
  (cd "$ws" && "${py[@]}" collect --lane "$lane" --host "$host" --out "$data/verify-$lane/$lane.json" --sha "$SHA" --run-id 1001 "$@")
}
col apple "macOS arm64" --junit 'jvm:*/build/test-results/jvmTest/*.xml' --cases kuicksilver-engine-interop 2> /dev/null \
  && col apple-native "macOS arm64" --junit 'macosArm64:*/build/test-results/macosArm64Test/*.xml' --compiled iosArm64:success 2> /dev/null \
  && col linux-native "Linux x64" --gtest 'linuxX64:kexe/*.log' --h2spec-manifest h2spec/variants.txt --h3spec-manifest h3spec/variants.txt \
       --autobahn-manifest autobahn/variants.txt --interop-runner 'jvm:interop/*.json' --interop-artifact 4242 --size 'klib:*/build/classes/kotlin/*/main/klib/*' --skip-module kuicksilver-testing 2> /dev/null \
  && col android "Android API 35 emulator" --junit 'android:*/build/outputs/androidTest-results/connected/**/*.xml' \
       --size 'aar:aar/*.aar' --size 'jni:jni/*/*.so' 2> /dev/null \
  && col empty "nowhere" --junit 'jvm:nothing/**/*.xml' --allow-empty 2> /dev/null \
  && pass "collect: five lanes from the fixtures" || fail "collect: five lanes from the fixtures"
python3 -I - "$data" <<'EOF' && pass "collect: counts, outcomes, cases and sizes" || fail "collect: counts, outcomes, cases and sizes"
import json, sys
d = sys.argv[1]
a = json.load(open(f"{d}/verify-apple/apple.json"))
q = [r for r in a["results"] if r["module"] == "kuicksilver-quic"][0]
assert (q["tests"], q["passed"], q["skipped"], q["failed"], q["status"]) == (5, 4, 1, 0, "pass"), q
assert a["fuzz_regression"] == {"tests": 2, "failed": 0}, a["fuzz_regression"]
assert {c["class"] for c in a["cases"]} == {"ClientToNettyH2Test", "OkHttpToServerH2Test", "RawClientsToServerTest"}
assert not [c for c in a["cases"] if "quic" in c["class"].lower()], "cases of another module kept"
n = json.load(open(f"{d}/verify-linux-native/linux-native.json"))
by = {r["module"]: r for r in n["results"]}
assert (by["kuicksilver-quic"]["tests"], by["kuicksilver-quic"]["passed"], by["kuicksilver-quic"]["skipped"]) == (5, 4, 1), by["kuicksilver-quic"]
assert by["kuicksilver-tls"]["status"] == "error", by["kuicksilver-tls"]          # no summary line: crashed
assert by["kuicksilver-http3"]["status"] == "fail" and by["kuicksilver-http3"]["failed"] == 1, by["kuicksilver-http3"]
assert n["conformance"][0]["status"] == "pass" and n["conformance"][0]["tests"] == 146
cf = {(c["suite"], c["variant"]): c for c in n["conformance"]}
assert (cf[("h3spec", "server")]["status"], cf[("h3spec", "server")]["recorded"]) == ("pass", 1), cf   # its failure is a recorded one
assert cf[("Autobahn", "server")]["status"] == "pass" and cf[("Autobahn", "server")]["tests"] == 517, cf
assert cf[("Autobahn", "client")]["status"] == "fail", cf   # one failure more than it records
assert len(n["interop_runner"]) == 5 and len(n["sizes"]) == 1 and n["sizes"][0]["target"] == "linuxX64" and n["sizes"][0]["bytes"] == 3000, n["sizes"]
an = json.load(open(f"{d}/verify-android/android.json"))
assert {(s["kind"], s["target"]) for s in an["sizes"]} >= {("aar", ""), ("aar-so", "arm64-v8a"), ("aar-so", "x86_64"), ("jni", "linux_x86_64")}, an["sizes"]
e = json.load(open(f"{d}/verify-empty/empty.json"))
assert e["results"] == [], e
EOF
if (cd "$ws" && env -u GITHUB_SHA "${py[@]}" collect --lane x --host y --out "$tmp/x.json" --run-id 1 > /dev/null 2>&1); then
  fail "collect: refuses to run without a commit SHA"
else pass "collect: refuses to run without a commit SHA"; fi
rc=0; (cd "$ws" && "${py[@]}" collect --lane e --host y --out "$tmp/e.json" --sha "$SHA" --run-id 1 --junit 'jvm:nothing/*.xml' \
  --gtest 'linuxX64:kexe/*.log' > /dev/null 2> "$tmp/e.err") || rc=$?
[ $rc = 1 ] && [ -f "$tmp/e.json" ] && grep -q "jvm:nothing/\*.xml matched nothing" "$tmp/e.err" \
  && pass "negative: a source that matches nothing fails the collect (the record is still written)" \
  || fail "negative: a source that matches nothing fails the collect (the record is still written)" "rc=$rc $(cat "$tmp/e.err")"

# --- the published commit's checkout
src="$tmp/src"; mkdir -p "$src/docs/spec" "$src/docs/benchmarks" "$src/tools/fuzz"
cp "$fx/src-rfc-compliance.txt" "$src/docs/spec/rfc-compliance.md"
cp "$fx/src-process.txt" "$src/docs/process.md"
cp "$fx/src-goodput.csv" "$src/docs/benchmarks/goodput.csv"
cp "$fx/src-handshakes.csv" "$src/docs/benchmarks/handshakes.csv"
cp "$fx/src-env.txt" "$src/docs/benchmarks/env.txt"
cp -R "$fx/corpus" "$src/tools/fuzz/corpus"
mkdir -p "$src/tools/interop"; cp "$fx/src-required.json" "$src/tools/interop/required.json"

site_dir() { # <dir>: a site with the version directory 0.3.0 that the pages link to (landing, guide, API reference)
  mkdir -p "$1/0.3.0/guide" "$1/0.3.0/api"
  for f in "$1/index.html" "$1/0.3.0/guide/index.html" "$1/0.3.0/api/index.html"; do echo '<html></html>' > "$f"; done
}
build() { # <out site> [extra args]: builds into <out>/0.3.0
  local out=$1; shift
  "${py[@]}" build --sha "$SHA" --version 0.3.0 --ref v0.3.0 --src "$src" --out "$out/0.3.0" "$@"
}
full=(--meta "$fx/meta.json" --data "$data" --fuzz-meta "$fx/fuzz-meta.json" --fuzz-stats "$fx/fuzz-stats"
      --fuzz-targets "$fx/fuzz-targets.txt" --perf-meta "$fx/perf-meta.json" --perf "$fx/perf"
      --public-h3-meta "$fx/public-h3-meta.json" --public-h3 "$fx/public-h3-results.json")

out="$tmp/site"; site_dir "$out"
if build "$out" "${full[@]}" 2> "$tmp/build.err"; then pass "build: the full fixture set"; else fail "build: the full fixture set" "$(cat "$tmp/build.err")"; fi
v="$out/0.3.0"
missing=""
for l in "" ru/ zh/; do
  for p in index platforms interop public conformance fuzzing sizes benchmarks rfc how; do [ -f "$v/${l}verify/$p.html" ] || missing+=" ${l}verify/$p.html"; done
done
for b in tests platforms engine-interop rfc; do [ -f "$v/verify/badges/$b.svg" ] || missing+=" badges/$b.svg"; done
[ -f "$v/verify/data.json" ] || missing+=" data.json"
[ -z "$missing" ] && pass "build: 30 pages, 4 badges and data.json" || fail "build: 30 pages, 4 badges and data.json" "missing$missing"
if python3 -I tools/docs/site.py check "$out" > "$tmp/check.out" 2>&1; then pass "build: every link of the pages resolves (site.py check)"
else fail "build: every link of the pages resolves (site.py check)" "$(cat "$tmp/check.out")"; fi

# languages: lang attribute, hreflang alternates, the language switch, the note on the unreviewed translations
has "$v/verify/platforms.html" '<html lang="en">' && has "$v/ru/verify/platforms.html" '<html lang="ru">' \
  && has "$v/zh/verify/platforms.html" '<html lang="zh-CN">' \
  && pass "languages: the lang attribute of each page" || fail "languages: the lang attribute of each page"
ok=1
for f in "$v/verify/rfc.html" "$v/ru/verify/rfc.html" "$v/zh/verify/rfc.html"; do
  for h in 'hreflang="en" href="https://kuicksilver.github.io/kuicksilver/0.3.0/verify/rfc.html"' \
           'hreflang="ru" href="https://kuicksilver.github.io/kuicksilver/0.3.0/ru/verify/rfc.html"' \
           'hreflang="zh-CN" href="https://kuicksilver.github.io/kuicksilver/0.3.0/zh/verify/rfc.html"' \
           'hreflang="x-default" href="https://kuicksilver.github.io/kuicksilver/0.3.0/verify/rfc.html"'; do
    has "$f" "$h" || { ok=0; echo "  $f lacks $h"; }
  done
done
has "$v/zh/verify/rfc.html" '<a hreflang="ru" lang="ru" href="../../ru/verify/rfc.html">' || ok=0
[ $ok = 1 ] && pass "languages: hreflang alternates and the switch on every language" || fail "languages: hreflang alternates and the switch on every language"
has "$v/ru/verify/rfc.html" 'data-anchor="Ссылка на этот раздел"' && has "$v/ru/verify/rfc.html" '<a class="skip" href="#content">Перейти к содержимому</a>' \
  && has "$v/zh/verify/rfc.html" 'data-copy="复制"' && has "$v/verify/rfc.html" '<nav class="site" aria-label="Site">' \
  && has "$v/ru/verify/rfc.html" '<!--ksl:versions--><span class="version">0.3.0</span><!--/ksl:versions-->' \
  && pass "languages: the site's shared header and the script's labels in the page's language" \
  || fail "languages: the site's shared header and the script's labels in the page's language"
has "$v/zh/verify/index.html" '本译文未经母语者审校' && has "$v/zh/verify/index.html" 'href="../../verify/index.html" hreflang="en"' \
  && has "$v/ru/verify/index.html" 'не вычитан' && ! has "$v/verify/index.html" 'native speaker' \
  && pass "languages: ru and zh say the English page is authoritative, en does not" \
  || fail "languages: ru and zh say the English page is authoritative, en does not"
python3 -I - "$v" <<'EOF' && pass "languages: the data cells are the same in every language" || fail "languages: the data cells are the same in every language"
import re, sys
v = sys.argv[1]
for page in ("platforms", "interop", "fuzzing", "sizes", "benchmarks", "rfc", "conformance"):
    cells = [re.findall(r"<td class=num>(.*?)</td>", open(f"{v}/{l}verify/{page}.html", encoding="utf-8").read()) for l in ("", "ru/", "zh/")]
    assert cells[0] and cells[0] == cells[1] == cells[2], (page, cells)
EOF

# content
python3 -I - "$v" <<'EOF' && pass "content: platforms, interop, conformance, fuzzing, sizes, benchmarks, RFC" || fail "content: platforms, interop, conformance, fuzzing, sizes, benchmarks, RFC"
import json, re, sys
v = sys.argv[1]
d = json.load(open(f"{v}/verify/data.json", encoding="utf-8"))
p = {x["target"]: x for x in d["platforms"]}
# quic 5 + engine interop 6, of which one failed: the failing pair also turns the jvm target red
assert p["jvm"]["status"] == "fail" and p["jvm"]["hosts"][0]["tests"] == 5 + 6 and p["jvm"]["hosts"][0]["problems"] == ["kuicksilver-engine-interop"], p["jvm"]
assert p["linuxX64"]["status"] == "fail" and p["linuxX64"]["hosts"][0]["problems"] == ["kuicksilver-http3", "kuicksilver-tls"]
assert p["iosArm64"]["status"] == "compiled" and p["mingwX64"]["status"] == "none" and p["android"]["status"] == "pass"
pairs = {(c["client"], c["server"], c["wire"]): c for c in d["interop"]}
assert pairs[("Ktor OkHttp", "Kuicksilver", "h2")]["status"] == "fail"
assert pairs[("Kuicksilver", "Ktor Netty", "h2")]["status"] == "pass"
assert pairs[("OkHttp", "Kuicksilver", "wss")]["passed"] == 1 and pairs[("JDK HttpClient", "Kuicksilver", "h2")]["passed"] == 1
r = {(x["peer"], x["role"]): x for x in d["runner"]}
assert r[("quic-go", "server")]["succeeded"] == 2 and r[("quic-go", "server")]["unsupported"] == 1
assert r[("quic-go", "client")]["failures"] == ["multiplexing"]
assert d["rfc"]["total"] == {"✅": 2, "🔶": 1, "⬜": 1, "❌": 1}, d["rfc"]["total"]
assert d["process"] == ["#1-a-test-that-fails-before-the-fix", "", "", "", "#6-hosted-ci", "", ""], d["process"]
f = d["fuzz"]
assert f["targets"] == ["quic.frameDecode", "quic.packetHeader", "tls.clientHelloScan"] and f["corpus"]["quic.frameDecode"] == {"files": 2, "bytes": 3}
assert f["campaign"]["targets"]["quic.frameDecode"]["execs"] == 980000 and f["campaign"]["targets"]["quic.packetHeader"]["finding"]
assert f["regression"]["tests"] == 2
assert d["benchmarks"]["goodput"][0]["median_kbps"] == 9200 and d["benchmarks"]["handshakes"][0]["median"] == 1745
html = {n: open(f"{v}/verify/{n}.html", encoding="utf-8").read() for n in ("interop", "fuzzing", "conformance", "benchmarks", "platforms", "index", "rfc")}
assert "— : no test runs this pair." in html["interop"] and "engine-pairs.tsv" not in html["interop"]
assert '<span class="fail">h2 ✗</span>' in html["interop"] and "OkHttpToServerH2Test.post1MiB()" in html["interop"]
# the interop matrix: a grid per role, peer × case, a cell per result with its pair, case and lane; the per-peer N/M
rc = {(c["role"], c["peer"], c["case"]): c["result"] for c in d["runner_cells"]}
assert rc == {("client", "quic-go", "handshake"): "succeeded", ("client", "quic-go", "multiplexing"): "failed",
              ("server", "quic-go", "handshake"): "succeeded", ("server", "quic-go", "transfer"): "succeeded",
              ("server", "quic-go", "chacha20"): "unsupported"}, rc
im = html["interop"]
assert "<!--ksl:glink:platforms--><!--/ksl:glink-->" in html["platforms"]   # filled by site.py index
assert "<!--ksl:slink:rfc--><!--/ksl:slink-->" in html["rfc"]
assert "<!--ksl:slink:dev-->" not in html["platforms"]   # a page with its run
assert '<table class="matrix sortable" data-filtered="interop-matrix">' in im and im.count('<table class="matrix') == 2, im
assert 'title="kuicksilver → quic-go: multiplexing, failed · required · linux-native' in im and 'title="quic-go → kuicksilver: chacha20, unsupported · not required' in im, im
# a cell's logs: a failed one links to its entry below (output kept, paths removed), the others to the job's artifact;
# a rerun replaces the earlier result (runs 2) and is counted once; required cells (tools/interop/required.json) outlined
cl = {(c["role"], c["case"]): c for c in d["runner_cells"]}
mx = cl[("client", "multiplexing")]
assert mx["required"] and mx["log"] == "interop/quic-go-client/quic-go_kuicksilver/multiplexing" and mx["artifact"] == 4242, mx
assert mx["started"] == "1970-01-01T00:00:01Z" and mx["ended"] == "1970-01-01T00:00:02Z", mx   # the fixture's run times
assert "stream limit 1000" in mx["excerpt"] and "/home/runner" not in mx["excerpt"] and "<path>" in mx["excerpt"], mx["excerpt"]
assert cl[("client", "handshake")]["runs"] == 2 and cl[("client", "handshake")]["log"].startswith("interop/quic-go-client-rerun-handshake/"), cl
assert cl[("server", "handshake")]["required"] and not cl[("server", "transfer")]["required"]
assert "excerpt" not in cl[("server", "handshake")] and not cl[("server", "handshake")].get("log")   # no log directory beside it
assert r[("quic-go", "client")]["succeeded"] == 1   # the rerun's handshake once, not twice
assert '<td class="cell fail req" data-sort="2"><a href="#cell-client-quic-go-jvm-multiplexing"' in im, im
assert '<details id="cell-client-quic-go-jvm-multiplexing" class="failed-cell">' in im and 'stream limit 1000' in im
# the run's list of artifacts, never one artifact's address: GitHub answers 404 for it to a reader who is not signed in
assert "/artifacts/4242" not in im and 'href="https://github.com/kuicksilver/kuicksilver/actions/runs/1001#artifacts" title="kuicksilver → quic-go: handshake, succeeded' in im, im
assert 'run 2 times (the last result counts)' in im and '<td class="cell pass req"' in im
assert "newest weekly run" not in im   # the commit's own run
assert '<tr class="red"><th scope="row">quic-go</th><td>jvm</td><td class="num" data-sort="0.500">1/2</td>' in im, im
assert '<tr class="green"><th scope="row">quic-go</th><td>jvm</td><td class="num" data-sort="1.000">2/2</td>' in im
assert '<td class="cell nodata" data-sort="3">·</td>' in im   # a case the other role did not run
assert '#im-red:checked ~ table tbody tr.green' in im and '<input type="search" data-filter="interop-matrix"' in im
assert "on another commit" in html["fuzzing"] and "(" + "fedcba987654" + ")" in html["fuzzing"] and "It is not a result of this commit" in html["fuzzing"]
assert "h2spec (h2c)" in html["conformance"] and "not run in hosted CI" in html["conformance"] and "h3spec (server)" in html["conformance"]
assert "Autobahn (client)" in html["conformance"] and "(1 recorded, each with the RFC text that allows its verdict)" in html["conformance"], html["conformance"]
assert "9 377" in html["benchmarks"] and "9 200" in html["benchmarks"]
assert "0123456789abcdef0123456789abcdef01234567" in html["platforms"] and "2026-11-18 09:00 UTC" in html["platforms"]
assert "actions/runs/1001" in html["platforms"]
EOF
has "$v/verify/badges/engine-interop.svg" '#cf222e' && has "$v/verify/badges/engine-interop.svg" '3/4 pairs' \
  && has "$v/verify/badges/platforms.svg" '#cf222e' \
  && pass "badges: a failing pair and a failing target turn them red" || fail "badges: a failing pair and a failing target turn them red"

# what a reader outside the project can use: a page without an interop run links the weekly ones, and an artifact's name
# carries no version (CI builds a release's commit as a -SNAPSHOT)
python3 -I -B - <<'EOF' && pass "outsiders: no interop run links the weekly runs and dev; file names without a version" || fail "outsiders: weekly runs link, file names"
import importlib.util
spec = importlib.util.spec_from_file_location("v", "tools/docs/verify.py"); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
en = m.i18n.load("tools/docs/messages")["en"]
model = {"run": {"id": 1, "url": "u", "date": "2026-12-07"}, "ref": "r", "interop": [], "unmapped": [], "runner": [], "sizes": [
    {"kind": "jar", "name": "kuicksilver-native-jvm-1.2.3-SNAPSHOT.jar", "target": "", "bytes": 1}]}
m.has_data = lambda model: True
page = m.page_interop(en, model)
assert 'actions/workflows/build.yml?query=event%3Aschedule">The weekly runs on GitHub</a> <!--ksl:slink:dev-->' in page, page
assert "<code>kuicksilver-native-jvm.jar</code>" in m.page_sizes(en, model)
EOF

# the public HTTP/3 servers: the run's own commit and date, a cell per check, reasons escaped, on one line and without
# addresses; the stack names are those of the check's sources
python3 -I -B - "$v" <<'EOF' && pass "public servers: cells, provenance, reasons, stack names" || fail "public servers: cells, provenance, reasons, stack names"
import importlib.util, json, re, sys
v = sys.argv[1]
en, ru = (open(f"{v}/{l}verify/public.html", encoding="utf-8").read() for l in ("", "ru/"))
assert "run started 2026-11-17 04:41 UTC" in en and "on another commit (" + "fedcba987654" + ")" in en and "actions/runs/4004" in en, en
assert "Data from the successful" not in en   # the commit's build.yml run is not where these come from
rows = [re.findall(r"<td[^>]*>(.*?)</td>", x) for x in re.findall(r"<tr>(<td.*?)</tr>", en)]
assert rows[:2] == [["Cloudflare", "Cloudflare quiche", '<span class="pass">pass</span>', "—", "—", '<span class="nodata">not offered</span>', '<span class="fail">fail</span>'],
                ["Google", "Google QUICHE", '<span class="pass">pass</span>', "—", "—", '<span class="warn">warning</span>', "—"]], rows[:2]
assert [x[0] for x in rows[2:]] == ["Meta", "Fastly", "LiteSpeed", "nginx"] and all(c == '<span class="nodata">no data</span>' for x in rows[2:] for c in x[2:]), rows
assert "The run ended as failure" in en and "the newest with results" in en
assert "&lt;b&gt;sni=plaintext&lt;/b&gt; second line" in en and "<b>sni" not in en, en
assert "ValidationTimeout at 04:41:07; QUIC went to &lt;address&gt;, &lt;address&gt;, /&lt;address&gt;:443" in en and "192.0.2" not in en + json.dumps(json.load(open(f"{v}/verify/data.json"))), en
assert "предупреждение" in ru and "status 200" not in en   # a pass needs no reason
spec = importlib.util.spec_from_file_location("v", "tools/docs/verify.py"); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
src = open("kuicksilver-ktor-client/src/jvmTest/kotlin/io/kuicksilver/ktor/client/publich3/PublicH3Targets.kt", encoding="utf-8").read()
got = {re.match(r'\s*(?:name = )?"([^"]+)"', t).group(1): re.search(r'stack = "([^"]+)"', t).group(1) for t in re.split(r"\bTarget\(", src)[2:]}
assert got == m.PUBLIC_H3_STACKS, got
EOF

# privacy: nothing of the runner (host and device names, paths, the interop log directory, a finding's file name)
leaks=$(grep -rlE "fixture-private|fixture-log-dir|crash-0a1b2c3d|$tmp" "$out" || true)
[ -z "$leaks" ] && pass "privacy: no host, device, path or finding name in the pages" || fail "privacy: no host, device, path or finding name in the pages" "$leaks"
if python3 -I tools/check/build-paths.py "$out" > "$tmp/paths.out" 2>&1; then pass "privacy: tools/check/build-paths.py on the generated site"
else fail "privacy: tools/check/build-paths.py on the generated site" "$(cat "$tmp/paths.out")"; fi

# the newest weekly run's interop cells on a page whose commit has no interop run of its own: labelled with that run
wk="$tmp/weekly"; mkdir -p "$wk/data"
printf '{"databaseId": 2002, "headSha": "%s", "createdAt": "2026-12-07T03:17:00Z", "url": "https://github.com/kuicksilver/kuicksilver/actions/runs/2002", "conclusion": "failure", "event": "schedule", "attempt": 1, "newest": true}\n' "$OTHER" > "$wk/meta.json"
(cd "$ws" && "${py[@]}" collect --lane interop-jvm-quic-go --host 'Linux x64 (QUIC Interop Runner)' --out "$wk/data/i.json" --sha "$OTHER" --run-id 2002 \
  --interop-runner 'jvm:interop/*.json' --interop-artifact 77 2> /dev/null)
ow="$tmp/withweekly"; site_dir "$ow"
if build "$ow" --interop-meta "$wk/meta.json" --interop-data "$wk/data" > /dev/null 2>&1 \
   && has "$ow/0.3.0/verify/interop.html" "the cells below are from the newest weekly run, of commit ${OTHER:0:12} on 2026-12-07" \
   && has "$ow/0.3.0/verify/interop.html" 'href="https://github.com/kuicksilver/kuicksilver/actions/runs/2002#artifacts"' \
   && has "$ow/0.3.0/verify/interop.html" '<td>2026-12-07, CI run 2002</td>' \
   && python3 -I -c 'import sys; t = open(sys.argv[1], encoding="utf-8").read(); h = t.index("QUIC Interop Runner</h2>"); n = t.index("from the newest weekly run", h); assert n < t.index("<table", h), "the weekly note comes after the runner summary"; assert t.count("from the newest weekly run") == 1, "the weekly note twice"' "$ow/0.3.0/verify/interop.html"; then
  pass "weekly interop: a page without its own interop run shows the newest weekly run's cells, labelled with its commit and date"
else fail "weekly interop: a page without its own interop run shows the newest weekly run's cells"; fi
# pages.yml passed over a newer weekly run (no readable interop records): the page does not call this one the newest
sed 's/"newest": true/"newest": false/' "$wk/meta.json" > "$tmp/meta-older.json"
oo="$tmp/withweeklyolder"; site_dir "$oo"
if build "$oo" --interop-meta "$tmp/meta-older.json" --interop-data "$wk/data" > /dev/null 2>&1 \
   && has "$oo/0.3.0/verify/interop.html" "the cells below are from an earlier weekly run, of commit ${OTHER:0:12} on 2026-12-07" \
   && ! has "$oo/0.3.0/verify/interop.html" "newest weekly run"; then
  pass "weekly interop: a run chosen after a newer one was passed over is not called the newest"
else fail "weekly interop: an older weekly run is not the newest"; fi
# an empty or cut interop-meta.json (a gh call that failed half-way) is refused: the page goes on without weekly cells
for bad in "" '{"databaseId": 20'; do
  printf '%s' "$bad" > "$tmp/meta-bad.json"; obm="$tmp/withweeklybad"; rm -rf "$obm"; site_dir "$obm"
  if build "$obm" --interop-meta "$tmp/meta-bad.json" --interop-data "$wk/data" > "$tmp/bad.out" 2>&1 \
     && grep -q "the weekly interop run is not used: meta-bad.json does not read as JSON" "$tmp/bad.out" \
     && ! grep -q 'id="matrix"' "$obm/0.3.0/verify/interop.html"; then
    pass "negative_weeklyMetaBroken: an interop-meta.json of '${bad:-(empty)}' is refused and the build goes on"
  else fail "negative_weeklyMetaBroken: '${bad:-(empty)}'" "$(tail -3 "$tmp/bad.out")"; fi
done
# a weekly run that had 12 interop jobs of which one left a record: the note says so
sed 's/"attempt": 1,/"attempt": 1, "interopJobs": 12,/' "$wk/meta.json" > "$tmp/meta-12.json"
o12="$tmp/withweekly12"; site_dir "$o12"
if build "$o12" --interop-meta "$tmp/meta-12.json" --interop-data "$wk/data" > /dev/null 2>&1 \
   && has "$o12/0.3.0/verify/interop.html" "Only 1 of its 12 interop jobs left results" && ! has "$ow/0.3.0/verify/interop.html" "interop jobs left results"; then
  pass "weekly interop: a run with records of only some of its interop jobs says N of M"
else fail "weekly interop: N of M lanes"; fi
# the weekly run's own required cells: its record says which cells its commit's tools/interop/required.json requires,
# and the page shows that, not what this commit's file says (here: transfer required there, handshake not)
wr="$tmp/weeklyreq"; cp -R "$ws" "$wr"; mkdir -p "$wr/tools/interop" "$tmp/weeklyreqdata"
printf '{"required": ["quic-go->kuicksilver:transfer"]}\n' > "$wr/tools/interop/required.json"
(cd "$wr" && "${py[@]}" collect --lane interop-jvm-quic-go --host 'Linux x64 (QUIC Interop Runner)' --out "$tmp/weeklyreqdata/i.json" --sha "$OTHER" --run-id 2002 \
  --interop-runner 'jvm:interop/*.json' 2> /dev/null)
owr="$tmp/withweeklyreq"; site_dir "$owr"
if build "$owr" --interop-meta "$wk/meta.json" --interop-data "$tmp/weeklyreqdata" > /dev/null 2>&1 \
   && python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); c = {(x["role"], x["case"]): x for x in d["runner_cells"]}; assert c[("server", "transfer")]["required"] and not c[("server", "handshake")]["required"], c' "$owr/0.3.0/verify/data.json" \
   && python3 -I -c 'import json, sys; r = json.load(open(sys.argv[1])); assert all("required" in c for c in r["interop_runner"])' "$tmp/weeklyreqdata/i.json" \
   && ! python3 -I -c 'import json, sys; r = json.load(open(sys.argv[1])); assert any("required" in c for c in r["interop_runner"])' "$wk/data/i.json" 2> /dev/null; then
  pass "weekly interop: the required cells are those of the weekly run's commit (from its record), not this commit's"
else fail "weekly interop: required cells of the weekly run's commit"; fi
# a failed weekly run of this very commit (its successful run, which the page's own lookup takes, had no interop job)
ws2="$tmp/weeklysame"; mkdir -p "$ws2/data"; sed "s/$OTHER/$SHA/" "$wk/meta.json" > "$ws2/meta.json"
(cd "$ws" && "${py[@]}" collect --lane interop-jvm-quic-go --host 'Linux x64 (QUIC Interop Runner)' --out "$ws2/data/i.json" --sha "$SHA" --run-id 2002 \
  --interop-runner 'jvm:interop/*.json' --interop-artifact 77 2> /dev/null)
os2="$tmp/withweeklysame"; site_dir "$os2"
if build "$os2" --interop-meta "$ws2/meta.json" --interop-data "$ws2/data" > /dev/null 2>&1 \
   && has "$os2/0.3.0/verify/interop.html" "from another run of this same commit, its weekly run of 2026-12-07" \
   && ! has "$os2/0.3.0/verify/interop.html" "not of this commit"; then
  pass "weekly interop of the same commit: labelled as another run of this commit"
else fail "weekly interop of the same commit"; fi
sed -i.bak 's/"run_id": 2002/"run_id": 2003/' "$wk/data/i.json"; rm -f "$wk/data/i.json.bak"
ob="$tmp/badweekly"; site_dir "$ob"
if build "$ob" --interop-meta "$wk/meta.json" --interop-data "$wk/data" > /dev/null 2>&1 && ! grep -q 'id="matrix"' "$ob/0.3.0/verify/interop.html"; then
  pass "negative_weeklyOtherRun: a weekly record of another run is not shown, and the build goes on"
else fail "negative_weeklyOtherRun"; fi

# results of the public servers that do not read, or hold a verdict the page does not know, are left out with a warning
for bad in '' '[]' '{"target": 1}' '[{"target": "X", "check": "ECH", "verdict": "Maybe", "reason": ""}]'; do
  obp="$tmp/pub-bad"; rm -rf "$obp"; site_dir "$obp"; printf '%s' "$bad" > "$tmp/pub-bad.json"
  if build "$obp" --public-h3-meta "$fx/public-h3-meta.json" --public-h3 "$tmp/pub-bad.json" > "$tmp/bad.out" 2>&1 \
    && grep -q 'the public-h3 results are not used' "$tmp/bad.out" && has "$obp/0.3.0/verify/public.html" 'No run with results was found'; then
    pass "negative_publicServersBroken: results of '${bad:-(empty)}' are not used and the build goes on"
  else fail "negative_publicServersBroken: results of '${bad:-(empty)}' are not used and the build goes on" "$(cat "$tmp/bad.out")"; fi
done

# --- negative controls: missing data is "no data", not a crash
o2="$tmp/nodata"; site_dir "$o2"
if build "$o2" > /dev/null 2>&1 && has "$o2/0.3.0/verify/platforms.html" 'No successful CI run was found for commit' \
  && has "$o2/0.3.0/verify/badges/tests.svg" 'no data' && has "$o2/0.3.0/verify/fuzzing.html" 'No fuzzing campaign was found' \
  && has "$o2/0.3.0/verify/public.html" 'No run with results was found' \
  && has "$o2/0.3.0/verify/benchmarks.html" 'No perf.yml run for this commit' \
  && has "$o2/0.3.0/verify/platforms.html" '<!--ksl:slink:dev--><!--/ksl:slink--></p>'; then
  pass "negative: no build.yml run: every CI section says no data"
else fail "negative: no build.yml run: every CI section says no data"; fi
o3="$tmp/nolane"; site_dir "$o3"; mkdir -p "$tmp/emptydata"
if build "$o3" --meta "$fx/meta.json" --data "$tmp/emptydata" --fuzz-stats "$tmp/none" --perf "$tmp/none" > /dev/null 2>&1 \
  && python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); assert all(p["status"] == "none" for p in d["platforms"]) and not d["interop"]' \
       "$o3/0.3.0/verify/data.json" \
  && has "$o3/0.3.0/verify/interop.html" 'No data: there is no CI run for this commit' \
  && has "$o3/0.3.0/verify/platforms.html" 'its results are no longer available' && has "$o3/0.3.0/verify/platforms.html" 'ksl:slink:dev' && ! has "$o3/0.3.0/verify/platforms.html" 'Data from the successful' \
  && has "$o3/0.3.0/verify/badges/tests.svg" 'no data' && has "$o3/0.3.0/verify/badges/platforms.svg" 'no data' \
  && ! has "$o3/0.3.0/verify/badges/platforms.svg" '0/8' && has "$o3/0.3.0/zh/verify/index.html" '其结果已不可用' \
  && python3 -I tools/docs/site.py check "$o3" > /dev/null 2>&1; then
  pass "negative: a run whose artifacts expired: no data in every section and badge, its own provenance line"
else fail "negative: a run whose artifacts expired: no data in every section and badge, its own provenance line"; fi
o4="$tmp/nosrc"; site_dir "$o4"
if "${py[@]}" build --sha "$SHA" --version 0.3.0 --ref v0.3.0 --src "$tmp/missing-src" --out "$o4/0.3.0" > /dev/null 2>&1 \
  && has "$o4/0.3.0/verify/rfc.html" 'The RFC compliance matrix was not found'; then
  pass "negative: a checkout without the RFC matrix, corpora or benchmarks"
else fail "negative: a checkout without the RFC matrix, corpora or benchmarks"; fi

# --- negative controls: data of another commit or run is refused and nothing is written
refused() { # <name> <meta file> <data dir>
  local o="$tmp/refused-$1"
  if build "$o" --meta "$2" --data "$3" > /dev/null 2> "$tmp/refused.err"; then fail "negative: $1 is refused" "exit 0"
  elif [ -e "$o/0.3.0/verify" ]; then fail "negative: $1 is refused" "pages were written"
  elif ! grep -q 'refused' "$tmp/refused.err"; then fail "negative: $1 is refused" "$(cat "$tmp/refused.err")"
  else pass "negative: $1 is refused, nothing written"; fi
}
meta_with() { python3 -I -c 'import json, sys; m = json.load(open(sys.argv[1])); m[sys.argv[2]] = json.loads(sys.argv[3]); json.dump(m, open(sys.argv[4], "w"))' "$fx/meta.json" "$@"; }
meta_with headSha "\"$OTHER\"" "$tmp/meta-stale.json"; refused "a run of another commit (stale SHA)" "$tmp/meta-stale.json" "$data"
meta_with conclusion '"failure"' "$tmp/meta-red.json"; refused "a failed run" "$tmp/meta-red.json" "$data"
meta_with event '"pull_request"' "$tmp/meta-pr.json"; refused "a pull_request run" "$tmp/meta-pr.json" "$data"
cp -R "$data" "$tmp/data-stale"
python3 -I -c 'import json, sys; f = sys.argv[1]; r = json.load(open(f)); r["sha"] = sys.argv[2]; json.dump(r, open(f, "w"))' \
  "$tmp/data-stale/verify-android/android.json" "$OTHER"
refused "a record of another commit" "$fx/meta.json" "$tmp/data-stale"
cp -R "$data" "$tmp/data-run"
python3 -I -c 'import json, sys; f = sys.argv[1]; r = json.load(open(f)); r["run_id"] = 999; json.dump(r, open(f, "w"))' \
  "$tmp/data-run/verify-apple/apple.json"
refused "a record of another run" "$fx/meta.json" "$tmp/data-run"
# attempts: the newest attempt of a lane wins (a failed first attempt never shows), one lane twice in an attempt is refused
cp -R "$data" "$tmp/data-att"; mkdir -p "$tmp/data-att/verify-apple-a2"
python3 -I - "$tmp/data-att" <<'PY'
import json, sys
d = sys.argv[1]
a1 = json.load(open(f"{d}/verify-apple/apple.json"))
for r in a1["results"]:
    r.update(failed=r["tests"], passed=0, status="fail")          # attempt 1: everything red
json.dump(a1, open(f"{d}/verify-apple/apple.json", "w"))
a2 = dict(a1, run_attempt=2, results=[dict(r, failed=0, passed=r["tests"], skipped=0, status="pass") for r in a1["results"]])
json.dump(a2, open(f"{d}/verify-apple-a2/apple.json", "w"))
PY
meta_with attempt 2 "$tmp/meta-a2.json"
if build "$tmp/att" --meta "$tmp/meta-a2.json" --data "$tmp/data-att" > /dev/null 2>&1 \
  && python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); j = [p for p in d["platforms"] if p["target"] == "jvm"][0]; assert j["hosts"][0]["failed"] == 0, j' \
       "$tmp/att/0.3.0/verify/data.json"; then
  pass "attempts: the newest attempt of a lane replaces a failed earlier one"
else fail "attempts: the newest attempt of a lane replaces a failed earlier one"; fi
refused "a record of an attempt the run does not have" "$fx/meta.json" "$tmp/data-att"
cp -R "$data/verify-apple" "$tmp/data-att/verify-apple-copy"
refused "the same lane twice in one attempt" "$tmp/meta-a2.json" "$tmp/data-att"

# keep: decides the verify section only. A rebuild without CI data keeps the published data of the commit (every language
# rendered again, together); with nothing to keep the honest no-data pages go out and keep still succeeds (the guide and
# API reference are never held back); new pages with data are never replaced
kp="$tmp/keep"; mkdir -p "$kp"; site_dir "$kp/site"
cp -R "$out/0.3.0" "$kp/old"; cp -R "$o3/0.3.0" "$kp/new"
if "${py[@]}" keep --new "$kp/new" --old "$kp/old" 2> /dev/null && has "$kp/new/verify/platforms.html" 'Data from the successful' \
  && has "$kp/new/zh/verify/platforms.html" '数据来自提交' && has "$kp/new/ru/verify/index.html" 'Данные из успешного' \
  && has "$kp/new/verify/badges/platforms.svg" '/8 green'; then
  pass "keep: no data in the rebuild: the published data is kept in every language"
else fail "keep: no data in the rebuild: the published data is kept in every language"; fi
# a data.json of schema 3 written before the matrix (58d54f145: no runner_cells, no runner_source) renders through keep:
# the runner's summary, no matrix and no weekly note
rm -rf "$kp/new" "$kp/oldbase"; cp -R "$out/0.3.0" "$kp/oldbase"; cp -R "$o3/0.3.0" "$kp/new"
python3 -I -c 'import json, sys; p = sys.argv[1]; d = json.load(open(p)); assert d["schema"] == 3 and d["runner"]; d.pop("runner_cells"); d.pop("runner_source", None); json.dump(d, open(p, "w"))' \
  "$kp/oldbase/verify/data.json"
if "${py[@]}" keep --new "$kp/new" --old "$kp/oldbase" 2> /dev/null && has "$kp/new/verify/interop.html" 'QUIC Interop Runner</h2>' \
  && has "$kp/new/verify/interop.html" 'Data from the successful' && ! has "$kp/new/verify/interop.html" 'id="matrix"' \
  && ! has "$kp/new/verify/interop.html" 'newest weekly run' && ! has "$kp/new/verify/interop.html" 'no longer available'; then
  pass "keep: a schema-3 data.json from before the matrix (no runner_cells, no runner_source) renders again"
else fail "keep: a schema-3 data.json from before the matrix renders again"; fi
rm -rf "$kp/new" "$kp/oldbase"; cp -R "$o3/0.3.0" "$kp/new"
# the published version lacks ru/ and zh/ (a language added since, or pages lost): all languages come from its data
rm -rf "$kp/new" "$kp/old/ru" "$kp/old/zh"; cp -R "$o3/0.3.0" "$kp/new"
if "${py[@]}" keep --new "$kp/new" --old "$kp/old" 2> /dev/null && has "$kp/new/ru/verify/platforms.html" 'Данные из успешного' \
  && has "$kp/new/zh/verify/interop.html" '数据来自提交' && ! grep -rlq 'its results are no longer available' "$kp/new" \
  && rm -rf "$kp/site/0.3.0" && cp -R "$kp/new" "$kp/site/0.3.0" && mkdir -p "$kp/site/0.3.0/guide" "$kp/site/0.3.0/api" \
  && echo '<html></html>' | tee "$kp/site/0.3.0/guide/index.html" > "$kp/site/0.3.0/api/index.html" \
  && python3 -I tools/docs/site.py check "$kp/site" > /dev/null 2>&1; then
  pass "keep: published pages missing a language: every language from the kept data, none mixed with no-data pages"
else fail "keep: published pages missing a language: every language from the kept data, none mixed with no-data pages"; fi
rm -rf "$kp/new"; cp -R "$o3/0.3.0" "$kp/new"
if "${py[@]}" keep --new "$kp/new" --old "$kp/missing" 2> "$tmp/keep.err" && has "$kp/new/verify/platforms.html" 'its results are no longer available' \
  && grep -q 'say no data' "$tmp/keep.err"; then
  pass "keep: no data and nothing published: the no-data pages go out, with a warning, and the site is not stopped"
else fail "keep: no data and nothing published: the no-data pages go out, with a warning, and the site is not stopped"; fi
rm -rf "$kp/new"; cp -R "$o2/0.3.0" "$kp/new"
if "${py[@]}" keep --new "$kp/new" --old "$kp/missing" 2> /dev/null && has "$kp/new/verify/platforms.html" 'No successful CI run was found'; then
  pass "keep: no run at all and nothing published: the no-data pages go out"
else fail "keep: no run at all and nothing published: the no-data pages go out"; fi
cp -R "$out/0.3.0" "$kp/other"
python3 -I -c 'import json, sys; f = sys.argv[1]; d = json.load(open(f)); d["sha"] = sys.argv[2]; json.dump(d, open(f, "w"))' "$kp/other/verify/data.json" "$OTHER"
rm -rf "$kp/new"; cp -R "$o3/0.3.0" "$kp/new"
if "${py[@]}" keep --new "$kp/new" --old "$kp/other" 2> /dev/null && has "$kp/new/verify/platforms.html" 'its results are no longer available'; then
  pass "negative: keep never takes the pages of another commit"
else fail "negative: keep never takes the pages of another commit"; fi
cp -R "$out/0.3.0" "$kp/fresh"
before=$(cat "$kp/fresh/verify/data.json")
if "${py[@]}" keep --new "$kp/fresh" --old "$o3/0.3.0" 2> /dev/null && [ "$(cat "$kp/fresh/verify/data.json")" = "$before" ] \
  && has "$kp/fresh/verify/platforms.html" 'Data from the successful'; then
  pass "keep: new pages with data are left as they are"; else fail "keep: new pages with data are left as they are"; fi
# keep with a published data.json this verify.py cannot render: an older schema, or a model that makes the rendering
# throw. The published verify directories stay exactly as they are (every language, byte for byte), never no-data pages
untouched() { # <old version dir> <new version dir>: the verify directories of new are those of old, in every language
  local l rc=0
  for l in "" ru/ zh/; do
    if [ -d "$1/${l}verify" ]; then diff -r "$1/${l}verify" "$2/${l}verify" > /dev/null || rc=1
    else [ ! -e "$2/${l}verify" ] || rc=1; fi
  done
  return $rc
}
cp -R "$out/0.3.0" "$kp/oldschema"
python3 -I -c 'import json, sys; f = sys.argv[1]; d = json.load(open(f)); del d["schema"]; d["platformz"] = d.pop("platforms"); json.dump(d, open(f, "w"))' \
  "$kp/oldschema/verify/data.json"
rm -rf "$kp/new"; cp -R "$o3/0.3.0" "$kp/new"
if "${py[@]}" keep --new "$kp/new" --old "$kp/oldschema" 2> "$tmp/keep.err" && untouched "$kp/oldschema" "$kp/new" \
  && grep -q 'schema None' "$tmp/keep.err"; then
  pass "keep: a published data.json of an older schema: its pages are kept untouched in every language, with a warning"
else fail "keep: a published data.json of an older schema: its pages are kept untouched in every language, with a warning"; fi
cp -R "$out/0.3.0" "$kp/throws"
python3 -I -c 'import json, sys; f = sys.argv[1]; d = json.load(open(f)); d["platforms"] = [{"target": "jvm"}]; json.dump(d, open(f, "w"))' \
  "$kp/throws/verify/data.json"
rm -rf "$kp/new"; cp -R "$o3/0.3.0" "$kp/new"
if "${py[@]}" keep --new "$kp/new" --old "$kp/throws" 2> "$tmp/keep.err" && untouched "$kp/throws" "$kp/new" \
  && grep -q 'does not render with this verify.py (KeyError' "$tmp/keep.err" && ! ls -d "${TMPDIR:-/tmp}"/verify-keep-* > /dev/null 2>&1; then
  pass "keep: a published data.json whose rendering throws: its pages are kept untouched, no half-written pages"
else fail "keep: a published data.json whose rendering throws: its pages are kept untouched, no half-written pages"; fi
rm -rf "$kp/oldschema/zh"; rm -rf "$kp/new"; cp -R "$o3/0.3.0" "$kp/new"
if "${py[@]}" keep --new "$kp/new" --old "$kp/oldschema" 2> /dev/null && untouched "$kp/oldschema" "$kp/new" && [ ! -e "$kp/new/zh/verify" ]; then
  pass "keep: kept as they are means no language the published pages lack (no zh no-data page beside them)"
else fail "keep: kept as they are means no language the published pages lack (no zh no-data page beside them)"; fi
grep -q '"schema": 3' "$out/0.3.0/verify/data.json" && pass "data.json carries its schema" || fail "data.json carries its schema"
if "${py[@]}" keep --new "$kp/missing" --old "$kp/fresh" 2> /dev/null; then fail "negative: keep without new pages fails"
else pass "negative: keep without new pages fails"; fi

# h2spec.sh clears its manifest and old reports before anything can stop it (here: no h2spec image)
hs="$tmp/h2specrepo"; mkdir -p "$hs/tools/interop" "$hs/build/h2spec/linux-x64" "$hs/build/h2spec/linux-x64-h2c" "$hs/bin"
cp tools/interop/h2spec.sh "$hs/tools/interop/"
printf 'jvm tls build/h2spec/jvm\nlinux-x64 h2c build/h2spec/linux-x64-h2c\n' > "$hs/build/h2spec/variants.txt"
printf '146 tests, 146 passed, 0 skipped, 0 failed\n' | tee "$hs/build/h2spec/linux-x64/h2spec.txt" > "$hs/build/h2spec/linux-x64-h2c/h2spec.txt"
printf '#!/bin/sh\nexit 1\n' > "$hs/bin/docker"; chmod +x "$hs/bin/docker"
if ! PATH="$hs/bin:$PATH" bash "$hs/tools/interop/h2spec.sh" --no-build linux-x64 > /dev/null 2>&1 \
  && [ "$(cat "$hs/build/h2spec/variants.txt")" = "$(printf 'linux-x64 tls build/h2spec/linux-x64\nlinux-x64 h2c build/h2spec/linux-x64-h2c')" ] \
  && [ ! -e "$hs/build/h2spec/linux-x64/h2spec.txt" ] && [ ! -e "$hs/build/h2spec/linux-x64-h2c/h2spec.txt" ]; then
  pass "negative: h2spec.sh without its image leaves a fresh manifest and no old report"
else fail "negative: h2spec.sh without its image leaves a fresh manifest and no old report"; fi

# the interop matrix cells: every glyph at least 4.5:1 against its tinted cell over the page, light and dark
python3 -I - tools/docs/verify.py <<'EOF' && pass "interop cells: glyph contrast at least 4.5:1 in both schemes" || fail "interop cell contrast"
import importlib.util, re, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("v", sys.argv[1]); v = importlib.util.module_from_spec(spec); spec.loader.exec_module(v)
bgs = re.findall(r"--bg: (#[0-9a-f]{6})", v.site.STYLE)[:2]   # the page background, light then dark
assert len(bgs) == 2, bgs
hx = lambda h: tuple(int(h[i:i + 2], 16) for i in (1, 3, 5))
lin = lambda c: c / 255 / 12.92 if c / 255 <= 0.03928 else ((c / 255 + 0.055) / 1.055) ** 2.4
lum = lambda rgb: 0.2126 * lin(rgb[0]) + 0.7152 * lin(rgb[1]) + 0.0722 * lin(rgb[2])
for mode, bg in zip(("light", "dark"), bgs):
    for kind, sel in (("pass", "td.cell.pass"), ("fail", "td.cell.fail"), ("known", "td.cell.fail.known")):
        tint, a = v.CELL_TINT[sel]
        cell = tuple(round(tint[i] * a + hx(bg)[i] * (1 - a)) for i in range(3))
        hi, lo = sorted((lum(hx(v.CELL_GLYPH[mode][kind])), lum(cell)), reverse=True)
        ratio = (hi + 0.05) / (lo + 0.05)
        assert ratio >= 4.5, (mode, kind, round(ratio, 2))
assert "var(--cell-known)" in v.STYLE and "#c47070; font-weight" not in v.STYLE
EOF
# the excerpt of a failed cell: paths of every runner and host form, token-shaped strings and colour escapes removed
python3 -I - tools/docs/verify.py "$tmp/excerpt.txt" <<'EOF' && pass "excerpt: paths, tokens and colour escapes removed, and nothing else" || fail "excerpt sanitizer"
import importlib.util, sys
spec = importlib.util.spec_from_file_location("v", sys.argv[1]); v = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True; spec.loader.exec_module(v)
tok = "gh" + "p_" + "A1b2" * 9   # built here: no token-shaped string in the repository
lines = ["/__w/kuicksilver/kuicksilver/build/x failed", "cache /mnt/data/y", "srv /srv/www/z", "mac /Volumes/Disk/w",
         "home ~/work/a", "env $HOME/b and ${HOME}/c", "win %USERPROFILE%\\d", "push with " + tok,
         "pat github_" + "pat_" + "Z9" * 15, "Authorization: Bearer abcdefghijklmnop.qrs", "\x1b[31mred\x1b[0m done"]
open(sys.argv[2], "w").write("\n".join(lines) + "\n")
e = v._excerpt(sys.argv[2])
for bad in ("__w", "/mnt", "/srv", "Volumes", "~/", "$HOME", "${HOME}", "USERPROFILE", tok, "Z9Z9", "abcdefghijklmnop", "\x1b"):
    assert bad not in e, (bad, e)
assert e.count("<path>") == 8 and e.count("<token>") == 3 and "red done" in e, e
# no over-redaction: words after "token" or "basic", a URL path, a path inside a word or a name, a peer's file:line
keep = {"Retry token verification failed": None, "received token successfully": None,
        "basic connectivity check failed": None, "see https://example.org/home/index.html": None,
        "at kuicksilver/optimizations.kt:12": None, "error in /variables": None,
        "panic (/opt/quic-go/server.go:12)": "panic (<path>/server.go:12)", "user /Users/some.one": "user <path>",
        "osc \x1b]0;title\x1b\\ok": "osc ok", "Authorization: Basic dXNlcjpwYXNzd29yZA==": "Authorization: Basic <token>"}
for line, want in keep.items():
    open(sys.argv[2], "w").write(line + "\n")
    got = v._excerpt(sys.argv[2])
    assert got == (want or line), (line, got)
# an unterminated OSC run is linear: 80k openers on one line, cut to EXCERPT_CHARS first
import time
open(sys.argv[2], "w").write("\x1b]" * 80000 + "\n"); t0 = time.monotonic(); v._excerpt(sys.argv[2])
assert time.monotonic() - t0 < 0.5, time.monotonic() - t0
EOF
# the development snapshot (/dev/): the same data and rules, a banner with the commit and date on every page in every
# language, the canonical and hreflang URLs under /dev/, and keep renders a kept dev page as dev again
dv="$tmp/devsite"; mkdir -p "$dv/dev/guide" "$dv/dev/api"; echo '<html></html>' | tee "$dv/index.html" "$dv/dev/guide/index.html" > "$dv/dev/api/index.html"
if "${py[@]}" build --sha "$SHA" --version 0.3.0-SNAPSHOT --ref "$SHA" --src "$src" --out "$dv/dev" --dir dev --snapshot-date 2026-11-18T09:00:00Z \
     --meta "$fx/meta.json" --data "$data" 2> /dev/null \
  && has "$dv/dev/verify/sizes.html" "Development snapshot of ${SHA:0:12} (2026-11-18T09:00:00Z), not a release." && has "$dv/dev/verify/sizes.html" "role=\"note\" title=\"$SHA\"" \
  && has "$dv/dev/ru/verify/rfc.html" "Снимок разработки (development snapshot) коммита ${SHA:0:12}" \
  && has "$dv/dev/zh/verify/how.html" "提交 ${SHA:0:12}（2026-11-18T09:00:00Z）的开发快照" \
  && has "$dv/dev/verify/index.html" 'href="https://kuicksilver.github.io/kuicksilver/dev/zh/verify/index.html"' \
  && has "$dv/dev/verify/index.html" 'href="../../index.html">All releases' \
  && ! has "$out/0.3.0/verify/index.html" 'class="snapshot"' && ! grep -rq 'name="robots"' "$out/0.3.0" \
  && [ "$(grep -rL '<meta name="robots" content="noindex">' "$dv/dev/verify" "$dv/dev/ru/verify" "$dv/dev/zh/verify" --include='*.html')" = "" ] \
  && python3 -I tools/docs/site.py check "$dv" > /dev/null 2>&1; then
  pass "dev: banner and noindex on every page in every language, URLs under /dev/, neither on a release"
else fail "dev: banner and noindex on every page in every language, URLs under /dev/, neither on a release"; fi
cp -R "$dv/dev" "$kp/devold"; rm -rf "$kp/devnew"; mkdir -p "$kp/devnew"
"${py[@]}" build --sha "$SHA" --version 0.3.0-SNAPSHOT --ref "$SHA" --src "$src" --out "$kp/devnew" --dir dev --snapshot-date 2026-11-18T09:00:00Z \
  --meta "$fx/meta.json" --data "$tmp/emptydata" 2> /dev/null
if "${py[@]}" keep --new "$kp/devnew" --old "$kp/devold" 2> /dev/null && has "$kp/devnew/zh/verify/platforms.html" '的开发快照' \
  && has "$kp/devnew/verify/platforms.html" 'Data from the successful' \
  && has "$kp/devnew/verify/platforms.html" 'href="https://kuicksilver.github.io/kuicksilver/dev/verify/platforms.html"'; then
  pass "dev: keep renders the kept data of a snapshot as a snapshot, under /dev/"
else fail "dev: keep renders the kept data of a snapshot as a snapshot, under /dev/"; fi
if "${py[@]}" build --sha "$SHA" --version 0.3.0-SNAPSHOT --ref "$SHA" --src "$src" --out "$tmp/devbad" --dir dev > /dev/null 2>&1; then
  fail "negative: --dir dev without the commit date is refused"; else pass "negative: --dir dev without the commit date is refused"; fi

if "${py[@]}" build --sha "${SHA:0:12}" --version 0.3.0 --ref v0.3.0 --src "$src" --out "$tmp/short" > /dev/null 2>&1; then
  fail "negative: a short SHA is refused"; else pass "negative: a short SHA is refused"; fi

# --- attacks on the collector: a truncated XML report, markup in a test name, a UTF-16 log (Windows PowerShell 5)
aws="$tmp/attack"; mkdir -p "$aws/kuicksilver-engine-interop/build/test-results/jvmTest" "$aws/kuicksilver-tls/build/test-results/jvmTest" "$aws/logs"
printf '<?xml version="1.0"?><testsuite name="x"><testcase name="a" classname="io.kuicksilver.tls.A"/>' \
  > "$aws/kuicksilver-tls/build/test-results/jvmTest/TEST-io.kuicksilver.tls.A.xml"
cat > "$aws/kuicksilver-engine-interop/build/test-results/jvmTest/TEST-io.kuicksilver.engineinterop.ClientToNettyH2Test.xml" <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="io.kuicksilver.engineinterop.ClientToNettyH2Test" tests="1" failures="1">
  <testcase name="x&lt;script&gt;alert(1)&lt;/script&gt;" classname="io.kuicksilver.engineinterop.ClientToNettyH2Test"><failure/></testcase>
</testsuite>
XML
printf '[==========] 2 tests from 1 test cases ran. (1 ms total)\r\n[  PASSED  ] 2 tests.\r\n' | iconv -f UTF-8 -t UTF-16 > "$aws/logs/kuicksilver-quic.log"
# an expected h2c report that is missing, and an XCFramework with two slices (plus a dSYM, which is no framework binary)
for sl in ios-arm64 ios-arm64_x86_64-simulator; do
  mkdir -p "$aws/xcf/Kuicksilver.xcframework/$sl/Kuicksilver.framework" "$aws/xcf/Kuicksilver.xcframework/$sl/dSYMs/Kuicksilver.framework.dSYM"
  head -c 7000 /dev/zero > "$aws/xcf/Kuicksilver.xcframework/$sl/Kuicksilver.framework/Kuicksilver"
  head -c 10 /dev/zero > "$aws/xcf/Kuicksilver.xcframework/$sl/Kuicksilver.framework/Info.plist"
done
(cd "$aws/xcf" && zip -qr Kuicksilver.xcframework.zip Kuicksilver.xcframework)
mkdir -p "$aws/build/h2spec/linux-x64"; printf '146 tests, 146 passed, 0 skipped, 0 failed\n' > "$aws/build/h2spec/linux-x64/h2spec.txt"
printf 'linux-x64 tls build/h2spec/linux-x64\nlinux-x64 h2c build/h2spec/linux-x64-h2c\n' > "$aws/build/h2spec/variants.txt"
# an RFC row whose details link would break out of the href attribute
asrc="$tmp/asrc"; cp -R "$src" "$asrc"
printf '| RFC 1 | x | 🔶 | 0.3.0 | y. | [details](rfc/x.md#a"onmouseover="alert(1)) |\n' >> "$asrc/docs/spec/rfc-compliance.md"
rm -rf "$tmp/adata"; arc=0
(cd "$aws" && "${py[@]}" collect --lane apple --host h --out "$tmp/adata/verify-apple/apple.json" --sha "$SHA" --run-id 1001 \
  --junit 'jvm:*/build/test-results/jvmTest/*.xml' --cases kuicksilver-engine-interop --gtest 'mingwX64:logs/*.log' \
  --h2spec-manifest build/h2spec/variants.txt --size 'xcframework:xcf/Kuicksilver.xcframework' --size 'zip:xcf/*.zip' 2> /dev/null) || arc=$?
if [ $arc = 1 ] \
  && "${py[@]}" build --sha "$SHA" --version 0.3.0 --ref v0.3.0 --src "$asrc" --out "$tmp/asite/0.3.0" --meta "$fx/meta.json" --data "$tmp/adata" 2> /dev/null \
  && python3 -I - "$tmp/asite/0.3.0" <<'PY'
import json, sys
v = sys.argv[1]
d = json.load(open(f"{v}/verify/data.json"))
p = {x["target"]: x for x in d["platforms"]}
assert p["jvm"]["status"] == "fail" and "kuicksilver-tls" in p["jvm"]["hosts"][0]["problems"], p["jvm"]   # truncated report
assert p["mingwX64"]["status"] == "pass" and p["mingwX64"]["hosts"][0]["tests"] == 2, p["mingwX64"]      # UTF-16 log
c = {x["variant"]: x for x in d["conformance"]}
assert c["tls"]["status"] == "pass" and c["tls"]["host"] == "h (linux-x64 server)" and c["h2c"]["status"] == "error", c   # declared, missing
assert '<span class="fail">incomplete</span>' in open(f"{v}/verify/conformance.html", encoding="utf-8").read()
fw = sorted((x["target"], x["bytes"]) for x in d["sizes"] if x["kind"] == "framework")
assert fw == [("ios-arm64", 7000), ("ios-arm64_x86_64-simulator", 7000)], d["sizes"]
sizes = open(f"{v}/verify/sizes.html", encoding="utf-8").read()
assert "Kuicksilver.xcframework.zip" in sizes and "6.8 KiB" in sizes and "built no Kuicksilver.xcframework" not in sizes
for l in ("", "ru/", "zh/"):
    t = open(f"{v}/{l}verify/interop.html", encoding="utf-8").read()
    assert "<script>alert" not in t and "x&lt;script&gt;alert(1)&lt;/script&gt;" in t, l   # the page's own script aside
    r = open(f"{v}/{l}verify/rfc.html", encoding="utf-8").read()
    assert '"onmouseover' not in r and "&quot;onmouseover" in r, l
PY
then pass "attacks: truncated report fails, markup and a details href are escaped, UTF-16 log read, a declared h2c run without report fails the collect; XCFramework slices"
else fail "attacks: truncated report fails, markup and a details href are escaped, UTF-16 log read, a declared h2c run without report fails the collect; XCFramework slices" "collect exit $arc"; fi

# --- negative controls: the message files of every language
msg_case() { # <name> <python statement on t (the table of the file)> <file>
  local d="$tmp/msg-$RANDOM"; cp -R tools/docs/messages "$d"
  python3 -I -c 'import json, sys; f = sys.argv[1]; t = json.load(open(f, encoding="utf-8")); exec(sys.argv[2]); json.dump(t, open(f, "w", encoding="utf-8"), ensure_ascii=False)' "$d/$3" "$2"
  if build "$tmp/msg-out-$RANDOM" --messages "$d" > /dev/null 2> "$tmp/msg.err"; then fail "negative: $1 fails the build"
  elif ! grep -q 'messages:' "$tmp/msg.err"; then fail "negative: $1 fails the build" "$(cat "$tmp/msg.err")"
  else pass "negative: $1 fails the build"; fi
}
for f in ru.json zh-CN.json en.json; do
  msg_case "$f without a key" 'del t["col.tests"]' "$f"
done
msg_case "ru.json with a key en.json lacks" 't["col.extra"] = "x"' ru.json
msg_case "zh-CN.json with another placeholder" 't["prov.link"] = "CI {run}"' zh-CN.json
msg_case "ru.json with an empty message" 't["col.tests"] = " "' ru.json
python3 -I - <<'EOF' && pass "messages: every key verify.py names exists, every language has every key" || fail "messages: every key verify.py names exists, every language has every key"
import json, re
src = open("tools/docs/verify.py", encoding="utf-8").read() + open("tools/docs/i18n.py", encoding="utf-8").read()
en = json.load(open("tools/docs/messages/en.json", encoding="utf-8"))
used = set(re.findall(r"""\bm\(\s*["']([a-zA-Z0-9.]+)["']\s*[,)]""", src))
# and the keys written as plain strings (a tuple of column keys): every literal with a prefix of en.json's keys
prefixes = {k.split(".")[0] for k in en}
used |= {k for k in re.findall(r"""["']([a-z]+\.[a-zA-Z0-9.]*[a-zA-Z0-9])["'](?!\s*\+)""", src) if k.split(".")[0] in prefixes}
assert len(used) > 80, len(used)
missing = sorted(used - set(en))
assert not missing, missing
for lang in ("ru.json", "zh-CN.json"):
    assert set(json.load(open(f"tools/docs/messages/{lang}", encoding="utf-8"))) == set(en), lang
EOF

# --- engine interop pairs: the real sources are covered; a new test class without a row fails
if "${py[@]}" check-pairs --sources kuicksilver-engine-interop/src > /dev/null 2>&1; then pass "pairs: every engine interop test class has a row"
else fail "pairs: every engine interop test class has a row" "$("${py[@]}" check-pairs --sources kuicksilver-engine-interop/src 2>&1)"; fi
cp -R kuicksilver-engine-interop/src "$tmp/pairs-src"
printf 'package x\ninternal class ClientToNewEngineH2cTest : HttpPairSuite()\n' > "$tmp/pairs-src/New.kt"
if "${py[@]}" check-pairs --sources "$tmp/pairs-src" > /dev/null 2>&1; then fail "negative: a test class without a pair fails check-pairs"
else pass "negative: a test class without a pair fails check-pairs"; fi

echo
[ $fails -eq 0 ] && { echo "verify-test.sh: all passed"; exit 0; }
echo "verify-test.sh: $fails failed"; exit 1
