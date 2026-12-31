#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Cases for merge-results.py on made-up result files: a complete set of jobs, then one fault at a time (no Docker, no
# network; needs python3). Usage: merge-results-test.sh
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fails=0
unset KSL_WIDE_PEERS GITHUB_RUN_ID
export GITHUB_SHA=0123456789abcdef0123456789abcdef01234567
check() {   # name expected-exit [pattern in the output] -- command
  local name=$1 want=$2 pat=$3; shift 4
  local got out; out=$("$@" 2>&1); got=$?
  if [ "$got" != "$want" ]; then echo "FAIL $name: exit $got, want $want"; printf '    %s\n' "$out"; fails=$((fails + 1))
  elif [ -n "$pat" ] && ! grep -q -- "$pat" <<< "$out"; then echo "FAIL $name: no '$pat' in"; printf '    %s\n' "$out"; fails=$((fails + 1))
  else echo "ok   $name"; fi
}
mr() { python3 -I "$here/merge-results.py" "$@"; }
# a green result file for every role of every job, in the layout of the artifacts: <artifact>/<run>/<peer>-<role>.json
cat > "$tmp/make.py" <<'PY'
import importlib.util, json, os, sys
spec = importlib.util.spec_from_file_location("m", sys.argv[1]); m = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True; spec.loader.exec_module(m)
jobs = {}
for image, peer, role, case in m.plan(sys.argv[2])[0]:
    jobs.setdefault((image, peer, role), []).append(case)
for (image, peer, role), cases in jobs.items():
    d = f"{sys.argv[3]}/interop-cells-{image}-{peer}-a1/20270101-000000"; os.makedirs(d, exist_ok=True)
    pair = (m.OURS[image], peer) if role == "server" else (peer, m.OURS[image])
    with open(f"{d}/{peer}-{role}.json", "w") as f:
        json.dump({"servers": [pair[0]], "clients": [pair[1]], "results": [[{"name": c, "result": "succeeded"} for c in cases]]}, f)
PY
python3 -I "$tmp/make.py" "$here/merge-results.py" wide "$tmp/wide"; python3 -I "$tmp/make.py" "$here/merge-results.py" all "$tmp/all"
cells_of() { python3 -I -c 'import glob,json,sys; print(sum(len(json.load(open(f))["results"][0]) for f in glob.glob(sys.argv[1], recursive=True)))' "$1"; }
W=$(cells_of "$tmp/wide/**/*.json"); W1=$((W - 1)); ALL=$(cells_of "$tmp/all/**/*.json"); K=$(cells_of "$tmp/wide/interop-cells-jvm-aioquic-a1/**/aioquic-client.json")
A=interop-cells-jvm-aioquic-a1/20270101-000000   # the job the faults below are planted in
fresh() { rm -rf "$tmp/in"; cp -R "$tmp/wide" "$tmp/in"; }
table() { mr --scope wide --in "$tmp/in" --json "$tmp/t.json" --markdown "$tmp/t.md" "$@"; }
put() {   # file server client case verdict: a result file with one cell (verdict as JSON)
  printf '{"servers":["%s"],"clients":["%s"],"results":[[{"name":"%s","result":%s}]]}' "$2" "$3" "$4" "$5" > "$tmp/in/$1"
}
set_() {   # case verdict (JSON): in the result file of the aioquic server, that is our client
  python3 -I - "$tmp/in/$A/aioquic-client.json" "$1" "$2" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); c = [x for x in d["results"][0] if x["name"] == sys.argv[2]]
c[0]["result"] = json.loads(sys.argv[3]); json.dump(d, open(sys.argv[1], "w"))
PY
}
cell() {   # peer role case expected-text [image]: the cell of the JSON, and the same text in the Markdown table
  python3 -I - "$tmp/t.json" "$tmp/t.md" "$@" <<'PY'
import json, sys
t = json.load(open(sys.argv[1])); peer, role, case, want = sys.argv[3:7]; image = (sys.argv[7:] or ["jvm"])[0]
c = [x for x in t["cells"] if (x["image"], x["peer"], x["role"], x["case"]) == (image, peer, role, case)]
assert len(c) == 1 and c[0]["text"] == want, (c, want)
ours = {"jvm": "kuicksilver", "native": "kuicksilver-native"}[image]
part = open(sys.argv[2], encoding="utf-8").read().split(f"### {ours} as {role}\n")[1].strip("\n").split("\n\n")[0].splitlines()
head = [x.strip() for x in part[0].split("|")]
row = next(l for l in part if l.startswith(f"| {case} |")).split("|")
assert row[head.index(peer)].strip() == want, row
print("status", c[0]["status"])
PY
}

fresh
check "every job green: exit 0"                                  0 "$W green, 0 red, 0 flaky, 0 unsupported, 0 our exit 127, 0 not judged, 0 not compliant, 0 MISSING; 0 refused" -- table
check "  a cell"                                                 0 "status green" -- cell aioquic client transfer "✓"
check "  a role a peer lacks is n/a in the table"                0 "" -- bash -c 'sed -n "/^### kuicksilver as server/,/^### kuicksilver as client/p" "$1" | grep -E "^\| handshake \|.*\| n/a \| n/a \| ✓ \|$"' _ "$tmp/t.md"
check "  and no cell of the JSON"                                0 "" -- python3 -I -c '
import json, sys
t = json.load(open(sys.argv[1])); has = {(c["peer"], c["role"]) for c in t["cells"]}
assert ("nginx", "client") in has and ("nginx", "server") not in has and ("chrome", "server") in has and ("chrome", "client") not in has
assert t["commit"] == "0123456789abcdef0123456789abcdef01234567" and t["images"]["nginx"].count("@sha256:") == 1' "$tmp/t.json"
check "  the webtransport suite has a section of its own, with its peers and cases only" 0 "" -- python3 -I -c '
import sys
quic, wt = open(sys.argv[1], encoding="utf-8").read().split("\n## WebTransport, the runner")
assert "wt-" not in quic and "transfer-datagram-send" not in quic and "| v2 |" not in wt and "| case | wt-" in wt
assert wt.count("| transfer-datagram-send | ") == 4 and "### kuicksilver-native as client, WebTransport" in wt' "$tmp/t.md"
check "  the same case name of both suites is two cells"         0 "" -- python3 -I -c '
import json, sys
c = [(c["peer"], c["role"]) for c in json.load(open(sys.argv[1]))["cells"] if c["image"] == "jvm" and c["case"] == "handshake" and c["peer"].endswith("xquic")]
assert sorted(c) == [("wt-xquic", "client"), ("wt-xquic", "server"), ("xquic", "client"), ("xquic", "server")], c' "$tmp/t.json"
cp "$tmp/t.json" "$tmp/base.json"
check "scope all has the usual six too"                          0 "$ALL green, 0 red, .* 0 MISSING" -- mr --scope all --in "$tmp/all" --json "$tmp/t.json" --markdown "$tmp/t.md"
check "scope all without the usual jobs: MISSING"                1 "MISSING: native msquic, kuicksilver as client" -- mr --scope all --in "$tmp/wide" --json "$tmp/t.json" --markdown "$tmp/t.md"

# red cells and their repeats: nothing turns a red verdict green
fresh; set_ transfer '"failed"'
for i in 1 2 3; do put "$A/aioquic-client-repeat$i-transfer.json" aioquic kuicksilver transfer '"succeeded"'; done
check "red once, green three times: informs, exit 0"             0 "$W1 green, 0 red, 1 flaky" -- table
check "  shown as 1/4 red, never as green"                       0 "status flaky" -- cell aioquic client transfer "1/4 red"
for i in 1 2 3; do put "$A/aioquic-client-repeat$i-transfer.json" aioquic kuicksilver transfer '"failed"'; done
check "red four times"                                           0 "$W1 green, 1 red, 0 flaky" -- table
check "  shown as 4/4 red"                                       0 "status red" -- cell aioquic client transfer "4/4 red"
rm "$tmp/in/$A/aioquic-client-repeat3-transfer.json"
check "a repeat that left no file is said"                       0 "1 red" -- table
check "  as lost"                                                0 "status red" -- cell aioquic client transfer "3/3 red (1 lost)"
put "$A/aioquic-client-repeat3-transfer.json" aioquic kuicksilver transfer null; table > /dev/null
check "a repeat without a verdict is lost, not green"            0 "status red" -- cell aioquic client transfer "3/3 red (1 lost)"
fresh; mkdir -p "$tmp/in/interop-cells-jvm-aioquic-a2/20270102-000000"; cp "$tmp/in/$A/aioquic-client.json" "$tmp/in/interop-cells-jvm-aioquic-a2/20270102-000000/"
set_ transfer '"failed"'; for i in 1 2 3; do put "$A/aioquic-client-repeat$i-transfer.json" aioquic kuicksilver transfer '"failed"'; done; table > /dev/null
check "a job started again and green hides no red of the first"  0 "status flaky" -- cell aioquic client transfer "4/5 red"
check "  and has lost nothing"                                   1 "" -- grep -q "lost)" "$tmp/t.md"
rm "$tmp/in/$A"/aioquic-client-repeat*.json; table > /dev/null
check "  its other verdicts do not stand for the lost repeats"   0 "status flaky" -- cell aioquic client transfer "1/2 red (3 lost)"
note() { printf '%s\n' "$@" > "$tmp/in/$A/aioquic-client.notes.txt"; }   # what run-with-notes.py wrote for the aioquic server
fresh; set_ v2 '"unsupported"'; note $'v2\texit127\tserver'
check "the peer's unsupported is neither green nor red"          0 "$W1 green, 0 red, 0 flaky, 1 unsupported" -- table
check "  shown as ?"                                             0 "status unsupported" -- cell aioquic client v2 "?"
no_result() {   # name reason: the run fails, and the table says why at its top
  check "$1" 1 "^NO RESULT: .*$2" -- table
  check "  the table says so" 0 "" -- bash -c 'grep -A9 "^\*\*This table is no result" "$1" | grep -q -- "$2"' _ "$tmp/t.md" "$2"
}
note $'v2\texit127\tclient';                          no_result "our own exit 127 is no 'unsupported'" "aioquic->kuicksilver:v2.: 1/1 our exit 127"
note $'v2\texit127\tclient' $'v2\texit127\tserver';  no_result "  nor when the peer did too" "1/1 our exit 127"
note $'v2\texit127\tunknown';                         no_result "  nor when nobody is known to have" "1/1 unsupported, reason unknown"
rm "$tmp/in/$A/aioquic-client.notes.txt";              no_result "  nor without notes" "1/1 unsupported, reason unknown"
note $'v2\texit127\tserver' '<b>';                    no_result "  nor with notes that are none" "reason unknown"
note $'v2\tnokeylog';                                 no_result "a case the runner could not judge without a key log" "aioquic->kuicksilver:v2.: 1/1 not judged: no key log"
check "  has a status of its own"                                1 "1 not judged, 0 not compliant" -- table
note $'v2\tnokeylog' $'v2\texit127\tclient';           no_result "  which hides no exit 127 of ours" "1/1 our exit 127"
note $'v2\tnokeylog' $'v2\tsilent\tclient';            no_result "  a silent client of ours is no peer's lack" "1/1 not judged: no key log"
note $'v2\tsilent\tclient';                           no_result "  nor is silence alone a reason" "1/1 unsupported, reason unknown"
fresh; SA="$tmp/in/$A/aioquic-server"
sed -i.bak 's/\("name": *"v2", *"result": *\)"[a-z]*"/\1"unsupported"/' "$SA.json"; rm "$SA.json.bak"
printf 'v2\tnokeylog\nv2\tsilent\tclient\n' > "$SA.notes.txt"
check "  a peer's client that sent no packet does not run the case" 0 "1 unsupported, 0 our exit 127, 0 not judged" -- table
check "  and the table says so"                                 0 "status unsupported" -- cell aioquic server v2 "? (sent no packet)"
printf 'v2\tsilent\tclient\n' > "$SA.notes.txt";          no_result "  but only a case the runner could not judge" "kuicksilver->aioquic:v2.: 1/1 unsupported, reason unknown"
fresh; set_ transfer '"unsupported"'; note $'transfer\texit127\tserver'
no_result "a peer that does not do transfer" "aioquic->kuicksilver:transfer. is unsupported, which wide-peers.json does not expect"
unsupported() {   # file side case...: the peer has none of these cases
  python3 -I - "$tmp/in/$1" "${@:2}" <<'PY'
import json, sys
f, side, cases = sys.argv[1], sys.argv[2], sys.argv[3:]; d = json.load(open(f))
for c in d["results"][0]:
    if not cases or c["name"] in cases: c["result"] = "unsupported"
json.dump(d, open(f, "w"))
open(f[:-5] + ".notes.txt", "w").writelines(f"{c['name']}\texit127\t{side}\n" for c in d["results"][0] if c["result"] == "unsupported")
PY
}
C=interop-cells-jvm-chrome-a1/20270101-000000
fresh; unsupported "$C/chrome-server.json" client handshake transfer
check "chrome's handshake and transfer are named as exceptions"  0 "2 unsupported" -- table
unsupported "$C/chrome-server.json" client;            no_result "  a whole role unsupported is none" "jvm chrome, kuicksilver as server: every cell is unsupported"

# datagram requests sent again: beside the cell from more than one in a hundred, and only as our own endpoint counted them
D=interop-cells-jvm-wt-xquic-a1/20270101-000000/wt-xquic-client
wt_row() { sed -n '/^### kuicksilver as client, WebTransport/,/^###* k/p' "$tmp/t.md" | grep '^| transfer-datagram-receive |'; }
for x in "2 client 0" "3 client 1" "200 server 0"; do
  read -r k side shown <<< "$x"; fresh; printf 'transfer-datagram-receive\tagain\t%s\t%s\t200\n' "$side" "$k" > "$tmp/in/$D.notes.txt"
  check "$k of 200 datagram requests sent again by the $side: exit 0" 0 "$W green" -- table
  check "  shown: $shown" $((1 - shown)) "" -- grep -qF "| ✓ ($k/200 asked again) |" <(wt_row)
done

# whose results they are, and the images that ran
fresh; H=$(printf '%040d' 7); G=sha256:$(printf '%064d' 9)
images() { printf "commit\t$1\nrun\t41\nimage\tsim\tx/sim\t$2\nimage\taioquic\taiortc/aioquic-qns:latest@$G\t$G\n" > "$tmp/in/$3/images.txt"; }
images "$H" "$G" "$A"
said() { python3 -I -c 'import json,sys; t = json.load(open(sys.argv[1])); print(t["commit"], t["run"], t["images_used"]["sim"], t["images_used"]["aioquic"], t["images_used"]["neqo"])' "$tmp/t.json"; }
GITHUB_SHA="" table > /dev/null
check "commit, run and digests are those the jobs wrote"         0 "^$H 41 \['x/sim@$G'\] \['aiortc/aioquic-qns:latest@$G'\] \[\]$" -- said
check "  the table has the digests"                              0 "" -- grep -qF -- "- sim: \`x/sim@$G\`" "$tmp/t.md"
check "  and says which are not recorded"                        0 "" -- grep -qF -- "- neqo: **not recorded**" "$tmp/t.md"
images "$H" unknown "$C"; GITHUB_SHA="" table > /dev/null
check "  another digest of the same image stands beside it"      0 "x/sim@$G', 'x/sim@unknown" -- said
images "$(printf '%040d' 8)" "$G" "$C"
GITHUB_SHA="" no_result "results of two commits" "the results are of different commits"
fresh; echo 'image<b>' > "$tmp/in/$A/images.txt"
check "an images.txt that is none is refused"                    0 "; 1 refused" -- table
check "--commit and --run say it for files that do not"          0 "" -- table --commit "$H" --run 42
check "  in the table"                                           0 "^$H 42 " -- said
check "--commit takes a commit"                                  2 "40 hex digits" -- table --commit main
check "--run takes a run"                                        2 "a run id" -- table --run x

# MISSING
fresh; rm -r "$tmp/in/interop-cells-native-kwik-a1"
check "a job without results fails the run"                      1 "MISSING: native kwik, kuicksilver as server" -- table
check "  its cells are MISSING"                                  0 "status MISSING" -- cell kwik client handshake MISSING native
check "  the Markdown names the job"                             0 "" -- grep -q 'MISSING.*`native kwik, kuicksilver as client`' "$tmp/t.md"
fresh; rm "$tmp/in/$A/aioquic-server.json"
check "one role without results fails the run"                   1 "^MISSING: jvm aioquic, kuicksilver as server$" -- table
fresh; set_ http3 null
check "one cell without a verdict fails the run"                 1 "^MISSING: aioquic->kuicksilver:http3$" -- table
check "  and is named"                                           0 "" -- grep -q '`aioquic->kuicksilver:http3`' "$tmp/t.md"
rm -rf "$tmp/in"; mkdir "$tmp/in"
check "no artifact at all: every cell MISSING, a table all the same" 1 " 0 green, .* $W MISSING" -- table
check "  written"                                                0 "" -- grep -q "$W MISSING of $W cells" "$tmp/t.md"

# a peer the runner refused: no verdict, told from MISSING by the runner's log; our own refusal is no excuse
fresh; python3 -I - "$tmp/in/$A/aioquic-client.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for c in d["results"][0]: c["result"] = None
json.dump(d, open(sys.argv[1], "w"))
PY
check "no verdicts and no reason: MISSING"                       1 "$K MISSING" -- table
printf '\033[31maioquic server not compliant.\033[0m\nNot compliant, skipping\n' > "$tmp/in/$A/aioquic-client.runner.log"
check "the peer's image refused by the runner: fails the run"    1 "$K not compliant, 0 MISSING" -- table
no_result "  as no result" "jvm aioquic, kuicksilver as client: the runner refused the peer's image"
check "  shown so"                                               0 "status not compliant" -- cell aioquic client handshake "not compliant"
printf 'kuicksilver client not compliant.\n' > "$tmp/in/$A/aioquic-client.runner.log"
check "our own image refused: MISSING"                           1 "$K MISSING" -- table

# results are data: a file that is anything else is refused, its cells are MISSING, and nothing of it reaches the table
refuse() {   # name reason: the planted aioquic-client.json is refused
  check "$1" 1 "$K MISSING; 1 refused" -- table
  check "  with the reason" 0 "" -- grep -q "$2" "$tmp/t.md"
}
fresh; echo '{"servers":' > "$tmp/in/$A/aioquic-client.json"; refuse "a result file cut off" "aioquic-client.json': "
fresh; echo '[]' > "$tmp/in/$A/aioquic-client.json"; refuse "a result file of another shape" "no object"
fresh; put "$A/aioquic-client.json" aioquic kuicksilver '<img src=x>|' '"succeeded"'; refuse "a case name with markup" "a cell without a case name"
check "  no markup in the table" 1 "" -- grep -q "<img" "$tmp/t.md"
fresh; put "$A/aioquic-client.json" aioquic kuicksilver handshake '"green"'; refuse "a verdict the runner does not have" "known verdict"
fresh; printf '{"servers":["aioquic"],"clients":["kuicksilver"],"results":[[{"name":"transfer","result":"failed"},{"name":"transfer","result":"succeeded"}]]}' > "$tmp/in/$A/aioquic-client.json"; refuse "a case twice, red and then green" "a case twice"
fresh; put "$A/aioquic-client.json" neqo kuicksilver handshake '"succeeded"'; refuse "another pair than the file name's" "not the file name's"
fresh; put "$A/aioquic-client.json" quic-go aioquic handshake '"succeeded"'; refuse "a pair without us" "not the file name's"
fresh; python3 -I -c 'import sys; open(sys.argv[1], "w").write("[" * 100000)' "$tmp/in/$A/aioquic-client.json"; refuse "a file nested without end" "RecursionError"
fresh; python3 -I -c 'import sys; open(sys.argv[1], "w").write(" " * (5 << 20))' "$tmp/in/$A/aioquic-client.json"; refuse "a file larger than a result" "larger than a result file"
fresh; mv "$tmp/in/$A/aioquic-client.json" "$tmp/elsewhere.json"; ln -s "$tmp/elsewhere.json" "$tmp/in/$A/aioquic-client.json"; refuse "a link" "a link"
fresh; put "$A/aioquic-client-repeat1-retry.json" aioquic kuicksilver transfer '"succeeded"'
check "a repeat of another case than its name's is refused"      0 "$W green, .* 1 refused" -- table
fresh; put "$A/aioquic-client-repeat1-goodput.json" aioquic kuicksilver goodput '"succeeded"'
check "a cell the scope does not expect is listed, not counted"  0 "$W green, .* 1 refused" -- table

# the environment's reasons
fresh; set_ rebind-port '"failed"'; printf 'aioquic_kuicksilver rebind-port the close | <b>raced</b> the rebind\nneqo_kuicksilver retry no such pair\n' > "$tmp/in/$A/aioquic-client.environment.txt"; table > /dev/null
check "a verdict that rests on the environment is told, still red" 0 "status red" -- cell aioquic client rebind-port "1/1 red (3 lost)"
check "  with the reason, without its markup"                    0 "" -- grep -qF -- "- \`aioquic->kuicksilver:rebind-port\` (1/1 red (3 lost)): 1 of its verdicts: the close ' 'b'raced'/b' the rebind" "$tmp/t.md"
check "  a line of another pair is not taken"                    1 "" -- grep -q "no such pair" "$tmp/t.md"

# the baseline
fresh; set_ transfer '"failed"'; put "$A/aioquic-client-repeat1-transfer.json" aioquic kuicksilver transfer '"succeeded"'
check "a cell worse than the baseline is named, exit 0"          0 "baseline: 1 worse" -- table --baseline "$tmp/base.json"
check "  with both states"                                       0 "" -- grep -qF -- '- `aioquic->kuicksilver:transfer`: green → 1/2 red (2 lost)' "$tmp/t.md"
cp "$tmp/t.json" "$tmp/worse.json"; fresh
check "a cell better than the baseline"                          0 "baseline: 0 worse" -- table --baseline "$tmp/worse.json"
check "  is named"                                               0 "" -- grep -qF -- '- `aioquic->kuicksilver:transfer`: 1/2 red (2 lost) → ✓' "$tmp/t.md"
check "no change: only counts"                                   0 "" -- bash -c 'python3 -I "$1" --scope wide --in "$2" --json "$3" --markdown "$4" --baseline "$5" > /dev/null && grep -q "^$6 cells as before, 0 not in the baseline, 0 of" "$4" && ! grep -q "^Worse" "$4"' _ "$here/merge-results.py" "$tmp/in" "$tmp/t.json" "$tmp/t.md" "$tmp/base.json" "$W"
for f in none.json "$A/aioquic-client.json"; do
  check "a baseline that is no table fails: $(basename "$f")"    1 "$W green.*baseline: " -- table --baseline "$tmp/in/$f"
  check "  the table is written, and says so"                    0 "" -- grep -q "The baseline cannot be used" "$tmp/t.md"
done
sed 's/"status": "green"/"status": "<b>"/' "$tmp/base.json" > "$tmp/bad.json"
check "a baseline with an unknown status fails"                  1 "a cell of it is malformed" -- table --baseline "$tmp/bad.json"
for k in image peer role case status text; do
  python3 -I -c 'import json,sys; t = json.load(open(sys.argv[1])); t["cells"][0][sys.argv[3]] = []; json.dump(t, open(sys.argv[2], "w"))' "$tmp/base.json" "$tmp/bad.json" "$k"; rm -f "$tmp/t.md"
  check "a baseline whose $k is a list fails"                    1 "a cell of it is malformed" -- table --baseline "$tmp/bad.json"
  check "  the table is written"                                 0 "" -- test -s "$tmp/t.md"
done

# the public runner's results: three servers, two clients, a verdict for each pair, client by client as the runner writes them
public() {   # file [python to change d]
  python3 -I - "$tmp/$1" "${2:-}" <<'PY'
import json, sys
S, C = ["aioquic", "neqo", "kuicksilver"], ["aioquic", "kwik"]
v = {("aioquic", "aioquic"): "succeeded", ("neqo", "aioquic"): "failed", ("kuicksilver", "aioquic"): "failed",
     ("aioquic", "kwik"): "succeeded", ("neqo", "kwik"): "succeeded", ("kuicksilver", "kwik"): "failed"}
d = {"servers": S, "clients": C, "results": [[{"abbr": "DC", "name": "transfer", "result": v[s, c]},
     {"abbr": "S", "name": "retry", "result": None if s == "neqo" else "unsupported"}] for c in C for s in S]}
exec(sys.argv[2]); json.dump(d, open(sys.argv[1], "w"))
PY
}
public public.json
fresh; set_ transfer '"failed"'; set_ retry '"failed"'
put "$A/aioquic-server.json" kuicksilver aioquic transfer '"failed"'
W2=interop-cells-jvm-wt-xquic-a1/20270101-000000; put "$W2/wt-xquic-client-repeat1-handshake.json" wt-xquic kuicksilver handshake '"failed"'
table > /dev/null; cp "$tmp/t.json" "$tmp/without.json"
check "public results: the red cells are looked up"              1 "public results: 3 red cells looked up" -- table --public "$tmp/public.json"
check "  the others as clients of the peer, the peer's own among them" 0 "" -- grep -qE "^\| transfer \|.* 1/1 red \(3 lost\); public 2 pass, 0 fail \|" "$tmp/t.md"
check "  the others as servers of the peer, without ours"        0 "" -- grep -qE "^\| transfer \|.* 1/1 red \(3 lost\); public 1 pass, 1 fail \|" "$tmp/t.md"
check "  unsupported and no verdict are not counted"             0 "" -- grep -qE "^\| retry \|.* 1/1 red \(3 lost\); public: no verdict \|" "$tmp/t.md"
check "  nothing beside the other cells, no status changed"      0 "" -- python3 -I -c '
import json, sys
a, b = (json.load(open(f)) for f in sys.argv[1:3])
with_ = {(c["peer"], c["role"], c["case"]): c.pop("public") for c in b["cells"] if "public" in c}
assert with_ == {("aioquic", "client", "transfer"): {"passed": 2, "failed": 0}, ("aioquic", "server", "transfer"): {"passed": 1, "failed": 1},
                 ("aioquic", "client", "retry"): {"passed": 0, "failed": 0}}, with_
assert a["cells"] == b["cells"] and a["counts"] == b["counts"] and a["public"] is None' "$tmp/without.json" "$tmp/t.json"
check "a webtransport peer has no public count"                  1 "" -- grep -q "public" <(sed -n '/^## WebTransport/,/^✓ green/p' "$tmp/t.md" | sed '$d')
# the webtransport suite's file: the peers there have no prefix, and its handshake is not the QUIC suite's
public wt.json 'S[:] = ["xquic", "flupke-webtransport"]; C[:] = ["ngtcp2", "chrome"]; d["results"] = [[{"abbr": "H", "name": "handshake", "result": r}] for r in ("succeeded", "succeeded", "failed", "succeeded")]'
check "the webtransport suite's file: its red cell is looked up"  1 "public results: 1 red cells looked up" -- table --public "$tmp/wt.json"
check "  the others as clients of the same peer"                  0 "" -- grep -qE "^\| handshake \|.* 1/2 red[^|]*; public 1 pass, 1 fail \|" "$tmp/t.md"
check "both files, in any order"                                  1 "public results: 4 red cells looked up" -- table --public "$tmp/wt.json" --public "$tmp/public.json"
check "  each cell has its own suite's count"                     0 "" -- python3 -I -c '
import json, sys
got = {(c["peer"], c["role"], c["case"]): c["public"] for c in json.load(open(sys.argv[1]))["cells"] if "public" in c}
assert got == {("aioquic", "client", "transfer"): {"passed": 2, "failed": 0}, ("aioquic", "server", "transfer"): {"passed": 1, "failed": 1},
               ("aioquic", "client", "retry"): {"passed": 0, "failed": 0}, ("wt-xquic", "client", "handshake"): {"passed": 1, "failed": 1}}, got' "$tmp/t.json"
check "two files of one suite are refused"                        1 "public results: two files of the same suite" -- table --public "$tmp/public.json" --public "$tmp/public.json"
fresh; set_ transfer '"failed"'
bad_public() {   # name change reason: the table is written without counts, and the run fails
  public bad.json "$2"
  check "public results refused: $1" 1 "$W1 green.*public results: $3" -- table --public "$tmp/bad.json"
  check "  the table says so" 0 "" -- grep -q "The public results cannot be used.*$3" "$tmp/t.md"
}
bad_public "a pair is missing" 'd["results"].pop()' "its results are not one list per pair"
bad_public "another shape" 'd = []' "no object"
bad_public "a name with markup" 'd["clients"][0] = "<b>|"' "its implementation names are malformed"
bad_public "a name twice" 'd["servers"][0] = "neqo"' "its implementation names are malformed"
bad_public "an unknown verdict" 'd["results"][0][0]["result"] = "<b>"' "a cell of it is malformed"
bad_public "no cell at all" 'd["results"] = [[] for _ in d["results"]]' "it has no cells"
bad_public "a verdict that is a list" 'd["results"][0][0]["result"] = []' "a cell of it is malformed"
check "public results that are no file"                          1 "public results: No such file" -- table --public "$tmp/none.json"
check "  no markup and no path in the table"                     1 "" -- grep -qE "<b>|$tmp" "$tmp/t.md"

# the workflow's input
check "baseline kind: empty"                 0 "^none$" -- mr --baseline-kind ""
check "baseline kind: digits"                0 "^run 40571281407$" -- mr --baseline-kind 40571281407
check "baseline kind: a file of the tree"    0 "^file tools/interop/required.json$" -- mr --baseline-kind tools/interop/required.json
for v in ../../etc/passwd /etc/passwd 'tools/../README.md' 'no/such.json' $'1\nrun=2' '$(id)' '-x'; do
  check "baseline kind: refused: ${v//$'\n'/ }" 2 "neither a run id nor a file" -- mr --baseline-kind "$v"
done
fresh; set_ transfer '"failed"'; set_ v2 '"unsupported"'
check "--red-cases names the red cells only" 0 "" -- bash -c '[ "$(python3 -I "$1" --red-cases "$2")" = transfer ]' _ "$here/merge-results.py" "$tmp/in/$A/aioquic-client.json"

[ $fails -eq 0 ] && echo "all merge-results cases passed" || { echo "$fails case(s) failed"; exit 1; }
