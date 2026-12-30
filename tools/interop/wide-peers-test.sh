#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Cases for wide-peers.py (a planted fault for each of its checks, refresh on a stub docker) and for run-local.sh --wide
# with a stub runner, git, tshark and docker (no Docker, no network; needs python3). Usage: wide-peers-test.sh
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; root="$(cd "$here/../.." && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fails=0
unset KSL_WIDE_PEERS KSL_INTEROP_TAG KSL_INTEROP_ENV_RERUNS KSL_INTEROP_START_GATE KSL_INTEROP_DEBUG KSL_HOST_ARCH CI
check() {   # name expected-exit [pattern in the output] -- command
  local name=$1 want=$2 pat=$3; shift 4
  local got out; out=$("$@" 2>&1); got=$?
  if [ "$got" != "$want" ]; then echo "FAIL $name: exit $got, want $want"; printf '    %s\n' "$out"; fails=$((fails + 1))
  elif [ -n "$pat" ] && ! grep -q -- "$pat" <<< "$out"; then echo "FAIL $name: no '$pat' in"; printf '    %s\n' "$out"; fails=$((fails + 1))
  else echo "ok   $name"; fi
}
wp() { python3 -I "$here/wide-peers.py" "$@"; }

# what the file holds now, so a refresh of its digests or a new peer changes no case here
count=$(wp list | wc -l | tr -d ' ')
pin=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["peers"]["aioquic"]["image"])' "$here/wide-peers.json")
old=${pin##*:}; old=${old:0:12}
roles=$(python3 -I -c 'import json,sys; print(sum(2 if p["role"] == "both" else 1 for n, p in json.load(open(sys.argv[1]))["peers"].items() if not n.startswith("wt-")))' "$here/wide-peers.json")

# check: the tree as it is, then one fault at a time in a copy of the files it reads
fresh() {
  rm -rf "$tmp/tree"; mkdir -p "$tmp/tree/tools/interop" "$tmp/tree/tools/ci" "$tmp/tree/.github/workflows"
  cp "$here/wide-peers.json" "$tmp/tree/tools/interop/"; cp "$root/tools/ci/matrix.sh" "$tmp/tree/tools/ci/"
  cp "$root/.github/workflows/build.yml" "$tmp/tree/.github/workflows/"
}
fault() {   # name pattern file python-expression over s
  fresh
  python3 -I - "$tmp/tree/$3" "$4" <<'PY' || { echo "FAIL $1: the fault could not be planted"; fails=$((fails + 1)); return; }
import json, re, sys
s = open(sys.argv[1]).read(); t = eval(sys.argv[2])
assert t != s
open(sys.argv[1], "w").write(t)
PY
  check "$1" 1 "$2" -- wp check "$tmp/tree"
}
L=tools/interop/wide-peers.json; M=tools/ci/matrix.sh; Y=.github/workflows/build.yml
check "the repository's own files agree" 0 "$count peers, pinned by digest" -- wp check
fresh; check "a copy of them agrees" 0 "$count peers" -- wp check "$tmp/tree"
fault "an image by tag only"                     "aioquic: image not pinned"         $L 're.sub(r"(aioquic-qns:latest)@sha256:[0-9a-f]+", r"\1", s)'
fault "an image by digest without its tag"       "neqo: image not pinned"            $L 's.replace("neqo-qns:latest@", "neqo-qns@")'
fault "a digest cut short"                       "kwik: image not pinned"            $L 're.sub(r"(kwik_n_flupke-interop:latest@sha256:[0-9a-f]{63})[0-9a-f]", r"\1", s)'
fault "an image with a space (a compose variable)" "rama: image not pinned"          $L 's.replace("glendc/rama", "x y/rama")'
fault "a role that does not exist"               "nginx: role 'srv' is none of"      $L 's.replace("\"role\": \"server\"", "\"role\": \"srv\"", 1)'
fault "a url that is no https URL"               "url 'http://"                      $L 's.replace("https://", "http://", 1)'
fault "platforms left empty"                     "platforms \[\] is no list"         $L 're.sub(r"\"platforms\": \[[^\]]*\]", "\"platforms\": []", s, count=1)'
fault "a peer name that is no name"              "is not lower-case words"           $L 's.replace("\"chrome\":", "\"Chrome;x\":")'
fault "no peers at all"                          "no peers"                          $L 'json.dumps({"peers": {}})'
fault "a file that is not JSON"                  "wide-peers: "                      $L 's[:-20]'
fault "a peer the lists do not have"             "KSL_INTEROP_WIDE_PEERS (tools/ci/matrix.sh): " $L 's.replace("\"chrome\":", "\"chromium\":")'
fault "matrix.sh lacks a peer"                   "KSL_INTEROP_WIDE_PEERS (tools/ci/matrix.sh): " $M 's.replace("rama nginx", "nginx")'
fault "matrix.sh lost the list"                  "KSL_INTEROP_WIDE_PEERS (tools/ci/matrix.sh): not found" $M 's.replace("KSL_INTEROP_WIDE_PEERS=", "KSL_OTHER=")'
fault "the workflow lacks a peer"                "the interop-wide job's peers (build.yml): " $Y 's.replace("rama, nginx", "nginx")'
fault "the workflow has no interop-wide job"     "the interop-wide job's peers (build.yml): not found" $Y 's.replace("\n  interop-wide:\n", "\n  interop-other:\n")'
fault "the usual job got another peer"           "the interop job's peers (build.yml)" $Y 's.replace("quinn, msquic]", "quinn, msquic, neqo]")'
fault "a peer in both scopes"                    "rama is a usual peer"              $M 's.replace("quinn msquic\"", "quinn msquic rama\"")'

# register: our entries win over the runner's, the usual peers stay as they are, an implementation of no scope is named
echo '{"quic-go":{"image":"q:latest","url":"u","role":"both"},"mvfst":{"image":"old/mvfst:latest","url":"u","role":"both"},"newquic":{"image":"n","url":"u","role":"both"}}' > "$tmp/impls.json"
check "register names an implementation no scope runs" 0 "the runner lists 'newquic', which no scope runs" -- wp register quic "$tmp/impls.json" --usual "quic-go ngtcp2"
check "  the digest pin replaces the runner's image, rama is added, the usual peer is untouched" 0 "" -- python3 -I -c '
import json, sys
d, w = json.load(open(sys.argv[1])), {p: v for p, v in json.load(open(sys.argv[2]))["peers"].items() if not p.startswith("wt-")}
assert not any(p.startswith("wt-") for p in d)
assert all(d[p]["image"] == w[p]["image"] and "@sha256:" in d[p]["image"] and d[p]["role"] == w[p]["role"] for p in w) and "rama" in d
assert d["quic-go"] == {"image": "q:latest", "url": "u", "role": "both"}' "$tmp/impls.json" "$here/wide-peers.json"
echo '{"chrome":{"image":"c","url":"u","role":"client"},"newwt":{"image":"n","url":"u","role":"both"}}' > "$tmp/impls3.json"
check "register webtransport: its own peers, and only the unknown one is named" 0 "^wide-peers: the runner lists 'newwt', which no scope runs [^,]*$" -- wp register webtransport "$tmp/impls3.json" --usual ""
check "  beside the runner's entries"  0 "" -- python3 -I -c '
import json, sys
d, w = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))["peers"]
assert sorted(p for p in d if p.startswith("wt-")) == sorted(p for p in w if p.startswith("wt-")) and "neqo" not in d and d["chrome"]["image"] == "c"' "$tmp/impls3.json" "$here/wide-peers.json"
check "register of an unknown suite is refused" 2 "Usage" -- wp register http "$tmp/impls3.json"
check "list webtransport: the peers wt-<name>" 0 "" -- bash -c '[ "$(python3 -I "$1" list webtransport)" = "$(python3 -I "$1" list | grep ^wt-)" ] && [ "$(python3 -I "$1" list quic)" = "$(python3 -I "$1" list | grep -v ^wt-)" ]' _ "$here/wide-peers.py"
echo '{"quic-go":{"image":"q:latest","url":"u","role":"both"}}' > "$tmp/impls2.json"
check "  and says nothing when every one has a scope" 0 "" -- bash -c '[ -z "$(python3 -I "$1" register quic "$2" --usual "quic-go" 2>&1)" ]' _ "$here/wide-peers.py" "$tmp/impls2.json"

check "has-role: nginx is a server"        0 "" -- wp has-role nginx server
check "has-role: nginx is no client"       1 "" -- wp has-role nginx client
check "has-role: chrome is no server"      1 "" -- wp has-role chrome server
check "has-role: aioquic is both"          0 "" -- wp has-role aioquic client
check "has-role: an unknown peer is no 'no'" 2 "no peer 'quic-go'" -- wp has-role quic-go server
check "an unknown command is refused"      2 "Usage" -- wp frobnicate

# refresh: the digest is the SHA-256 of the raw manifest the registry answers with
mkdir -p "$tmp/bin" "$tmp/m"
cat > "$tmp/bin/docker" <<'SH'
#!/bin/bash
[ "$1 $2 $3 $4" = "buildx imagetools inspect --raw" ] || exit 9
f="$STUB_DIR/m/$(echo "$5" | tr '/:' '__')"; [ -f "$f" ] || { echo "ERROR: $5: not found" >&2; exit 1; }
cat "$f"
SH
chmod +x "$tmp/bin/docker"; export STUB_DIR="$tmp" KSL_DOCKER="$tmp/bin/docker"
printf '%s' '{"schemaVersion":2,"manifests":[{"platform":{"os":"linux","architecture":"arm64"}},{"platform":{"os":"linux","architecture":"amd64"}},{"platform":{"os":"unknown","architecture":"unknown"}}]}' > "$tmp/m/aiortc_aioquic-qns_latest"
printf '%s' '{"schemaVersion":2,"config":{},"layers":[]}' > "$tmp/m/litespeedtech_lsquic-qir_latest"
echo '{"errors":[]}' > "$tmp/m/haproxytech_haproxy-qns_latest"
cp "$here/wide-peers.json" "$tmp/lock.json"; export KSL_WIDE_PEERS="$tmp/lock.json"
check "refresh --dry-run reports a change"      0 "aioquic: aiortc/aioquic-qns:latest: $old ->" -- wp refresh --dry-run aioquic
check "  and writes nothing"                    0 "" -- cmp "$here/wide-peers.json" "$tmp/lock.json"
check "refresh writes the new pins"             0 "lsquic: .* -> " -- wp refresh aioquic lsquic
want=$(python3 -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$tmp/m/aiortc_aioquic-qns_latest")
check "  as the digest of the raw manifest, with the platforms of the index" 0 "" -- python3 -I -c '
import json, sys
a, l = (json.load(open(sys.argv[1]))["peers"][p] for p in ("aioquic", "lsquic"))
assert a["image"] == "aiortc/aioquic-qns:latest@sha256:" + sys.argv[2] and a["platforms"] == ["linux/amd64", "linux/arm64"]
assert l["platforms"] == ["linux/amd64"]' "$tmp/lock.json" "$want"
check "refresh a second time: unchanged"        0 "aioquic: aiortc/aioquic-qns:latest: unchanged" -- wp refresh aioquic
cp "$tmp/lock.json" "$tmp/before.json"
check "an image that cannot be read fails"      1 "neqo: .*cannot be read, the pin stays: ERROR" -- wp refresh neqo
check "an answer that is no manifest fails"     1 "haproxy: .*the answer is no image manifest" -- wp refresh haproxy
check "  and both pins stay"                    0 "" -- cmp "$tmp/before.json" "$tmp/lock.json"
check "refresh of a peer the file lacks"        2 "no such peer: quic-go" -- wp refresh quic-go
unset KSL_WIDE_PEERS

# run-local.sh --wide in a copy of the tree's scripts. The stub runner writes the verdicts of $T/verdict/<server>_<client>_<case>,
# one word a run (the last one stays), "succeeded" without that file; $T/crash names a pair whose result file is never written.
T="$tmp/wide"; mkdir -p "$T/tools" "$T/bin" "$T/verdict" "$T/build/interop/runner" "$T/build/interop/venv/bin"; export T
cp -R "$root/tools/interop" "$T/tools/interop"; mkdir -p "$T/tools/ci"; cp "$root/tools/ci/matrix.sh" "$T/tools/ci/"
echo '{"mvfst":{"image":"old/mvfst:latest","url":"https://x.example","role":"both"}}' > "$T/build/interop/runner/implementations_quic.json"
printf '#!/bin/bash\nexit 0\n' > "$T/bin/git"
printf '#!/bin/bash\necho "TShark (Wireshark) 4.6.0"\n' > "$T/bin/tshark"
printf '#!/bin/bash\necho "$*" >> "$T/docker.log"; exit 0\n' > "$T/bin/docker"
printf '#!/bin/bash\nexec python3 -I "$T/fake.py" "$@"\n' > "$T/build/interop/venv/bin/python"
cat > "$T/fake.py" <<'PY'
import json, os, sys
a = dict(zip(sys.argv[2::2], sys.argv[3::2])); T = os.environ["T"]
s, c, cells = a["-s"], a["-c"], []
image = json.load(open(f"implementations_{a['-p']}.json"))[s if "kuicksilver" in c else c]["image"]
open(T + "/runs.log", "a").write(f"{s} {c} {a['-t']} {image}\n")
if os.path.exists(f"{T}/crash") and open(f"{T}/crash").read().strip() == f"{s}_{c}":
    sys.exit("Traceback")
if os.path.exists(f"{T}/notcompliant") and s == open(f"{T}/notcompliant").read().strip():
    print(f"{s} server not compliant.\nNot compliant, skipping", file=sys.stderr)
    cells = [{"name": t, "result": None} for t in a["-t"].split(",")]
else:
    for t in a["-t"].split(","):
        f, v = f"{T}/verdict/{s}_{c}_{t}", "succeeded"
        if os.path.exists(f):
            w = open(f).read().split(); v = w[0]
            open(f, "w").write(" ".join(w[1:] or w))
        cells.append({"name": t, "result": v})
os.makedirs(a["-l"])
json.dump({"servers": [s], "clients": [c], "results": [cells]}, open(a["-j"], "w"))
sys.exit(sum(x["result"] == "failed" for x in cells))
PY
chmod +x "$T/bin/"* "$T/build/interop/venv/bin/python"
n=0
wide() {   # arguments of run-local.sh; the results go to $T/build/run<n>
  rm -f "$T/runs.log" "$T/docker.log"
  PATH="$T/bin:$PATH" KSL_DOCKER="$T/bin/docker" bash "$T/tools/interop/run-local.sh" --out "build/run$n" "$@"
}
runs() { [ "$(cut -d' ' -f1-3 "$T/runs.log" | tr '\n' '|')" = "$1" ] || { cat "$T/runs.log"; return 1; }; }
echo "failed succeeded succeeded failed" > "$T/verdict/aioquic_kuicksilver_transfer"
echo "unsupported" > "$T/verdict/kuicksilver_aioquic_transfer"
n=1; check "wide: red cells fail nothing"                       0 "RED: .*/aioquic_kuicksilver/transfer: repeat 3 of 3" -- wide --wide --repeat-red 3 -t handshake,transfer aioquic
check "  only the red cell is repeated, as often as asked, a green repeat ends nothing, an unsupported cell is left" 0 "" -- \
  runs "kuicksilver aioquic handshake,transfer|aioquic kuicksilver handshake,transfer|aioquic kuicksilver transfer|aioquic kuicksilver transfer|aioquic kuicksilver transfer|"
check "  every verdict is kept, the first one too"              0 "" -- python3 -I -c '
import json, sys
v = [json.load(open(f"{sys.argv[1]}/aioquic-client{x}.json"))["results"][0][-1]["result"] for x in ("", "-repeat1-transfer", "-repeat2-transfer", "-repeat3-transfer")]
assert v == ["failed", "succeeded", "succeeded", "failed"], v' "$T/build/run1"
check "  the runner was given the image by digest"              0 "" -- grep -qF "$pin" "$T/runs.log"
check "  and the image was looked for by digest before the run" 0 "" -- grep -qF "image inspect $pin" "$T/docker.log"
n=2; check "wide: a role a server-only peer lacks is not run"   0 "not applicable, nginx has no client" -- wide --wide -t handshake nginx
check "  the other one is"                                      0 "" -- runs "nginx kuicksilver handshake|"
n=3; check "wide: a role a client-only peer lacks is not run"   0 "not applicable, chrome has no server" -- wide --wide --image native -t handshake chrome
check "  the other one is, with the native image"               0 "" -- runs "kuicksilver-native chrome handshake|"
echo "failed" > "$T/verdict/nginx_kuicksilver_handshake"
n=4; check "wide: without --repeat-red nothing is repeated"     0 "" -- wide --wide -t handshake nginx
check "  one run"                                               0 "" -- runs "nginx kuicksilver handshake|"
echo "nginx_kuicksilver" > "$T/crash"
n=5; check "wide: a role without a result file fails the run"   1 "again left no result file" -- wide --wide --repeat-red 3 -t handshake nginx
rm "$T/crash"; echo kuicksilver > "$T/notcompliant"
n=6; check "wide: our own image not compliant fails the run"    1 "our own image kuicksilver-interop:local" -- wide --wide --repeat-red 3 -t handshake chrome
echo nginx > "$T/notcompliant"
n=7; check "wide: a peer not compliant is a warning"            0 "WARNING: optional peer nginx (server) is not compliant" -- wide --wide --repeat-red 3 -t handshake nginx
rm "$T/notcompliant"
n=8; check "wide without peers runs all of the QUIC suite"            0 "" -- wide --wide -t handshake
check "  every role they have"                                            0 "" -- bash -c '[ "$(wc -l < "$T/runs.log" | tr -d " ")" = "$1" ]' _ "$roles"
echo '{"chrome":{"image":"c","url":"u","role":"client"}}' > "$T/build/interop/runner/implementations_webtransport.json"
n=11; check "wide: a peer wt-<name> runs the webtransport suite" 0 "not applicable, wt-chrome has no server" -- wide --wide -t handshake,transfer-datagram-send wt-chrome
check "  against its own image, by digest"                      0 "" -- grep -qE "^kuicksilver wt-chrome handshake,transfer-datagram-send martenseemann/chrome-webtransport[^ ]*@sha256:" "$T/runs.log"
n=12; check "wide refuses peers of both suites"                 2 "a run has one suite, not chrome with wt-chrome" -- wide --wide -t handshake wt-chrome chrome
check "  in either order"                                       2 "a run has one suite, not wt-chrome with chrome" -- wide --wide -t handshake chrome wt-chrome
n=9; check "wide refuses a usual peer"                          2 "no peer 'quic-go'" -- wide --wide quic-go
check "wide goes not with --check-required"                     2 "a run of its own" -- wide --wide --check-required nginx
check "wide goes not with --perf"                               2 "a run of its own" -- wide --wide --perf nginx
check "--repeat-red needs --wide"                               2 "goes with --wide" -- wide --repeat-red 3 quic-go
check "--repeat-red takes a number"                             2 "takes a number" -- wide --wide --repeat-red x nginx
# the usual run: its peers' images as the runner lists them, no pin of ours, no repeats, exit 1 for a red cell
echo '{"quic-go":{"image":"q/quic-go:latest","url":"https://x.example","role":"both"}}' > "$T/build/interop/runner/implementations_quic.json"
echo "failed" > "$T/verdict/quic-go_kuicksilver_handshake"
n=10; check "the usual run still fails on a red cell"           1 "" -- wide -t handshake quic-go
check "  both roles once"                                       0 "" -- runs "kuicksilver quic-go handshake|quic-go kuicksilver handshake|"
check "  with the runner's own list"                            1 "" -- grep -q sha256 "$T/build/interop/runner/implementations_quic.json"

[ $fails -eq 0 ] && echo "all wide-peers cases passed" || { echo "$fails case(s) failed"; exit 1; }
