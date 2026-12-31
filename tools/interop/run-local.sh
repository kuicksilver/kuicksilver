#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Runs the QUIC Interop Runner locally with kuicksilver as server and as client against the given peers, one peer at a time.
# Usage: run-local.sh [--check-required | --perf | --wide [--repeat-red N]] [--results DIR | --out DIR] [--image native] [-t testcases] [peer ...]   (default peers: quic-go ngtcp2 quiche picoquic quinn msquic)
# --image native runs kuicksilver-interop-native:local (the Kotlin/Native executable) under the name kuicksilver-native.
# KSL_INTEROP_TAG=<tag> runs the images tagged <tag> instead of local (as tools/interop/build-image.sh built them with the same variable).
# --results DIR[,DIR...] checks existing results directories (the union of their cells) instead of running the matrix again.
# Results: build/interop/<date>/<peer>-{server,client}/ (logs) and <peer>-{server,client}.json (matrix); --out DIR puts this run's
# results there instead (relative to the repository, not existing yet; CI's debug rerun keeps them out of the results artifact). With --check-required every cell listed in
# tools/interop/required.json that this run could produce (its implementations and test cases) must be successful, otherwise exit 1; --results dir1,dir2 merges runs.
# Before a run every image it needs (the peers', the simulator, the iperf endpoint) is made present: a missing one is pulled, for
# linux/amd64 (emulated on arm64) when it has no manifest for the host; one that cannot be obtained fails the run up front, naming it
# (tools/interop/peer-images.sh, cases in peer-images-test.sh). A required peer the runner finds "not compliant" is an error naming its image.
# --perf runs only the runner's measurements (goodput, crosstraffic; -t narrows them) against the peers of tools/interop/perf-thresholds.json
# (unless peers are given) and then tools/interop/check-perf.sh on the results: exit 1 on a measurement below its threshold or missing.
# --wide takes its peers (default: all of the QUIC suite) from tools/interop/wide-peers.json, the runner's other implementations with their
# images by digest and their roles: a role a peer does not have is not run. Each red cell then runs --repeat-red N times more
# (default 0) into <peer>-<role>-repeat<N>-<case>/, whatever the repeats say: the first verdict stands beside theirs, and
# tools/interop/merge-results.py shows "1/4 red". A cell whose verdict rests on the environment (below) is not rerun apart from that:
# <run>.environment.txt names it, "<server>_<client> <case> <why>". The cells inform: exit 1 only when a role left no result
# or the runner refused an image, the peer's or ours ("not compliant": no cell of the role ran). The peers wt-<name> run the runner's webtransport suite, with its cases for -t; a run has one suite.
# Beside each <result>.json: <result>.notes.txt (run-with-notes.py: whose exit 127 an "unsupported" is, datagram requests sent
# again); in the results directory images.txt, the images that ran by the digest they had (record_images).
# The sim container runs tools/interop/sim-entrypoint.sh (a compose override written next to the runner's docker-compose.yml) so its
# dumpcaps finish writing before the container is torn down (it forwards the teardown signal 0.5 s late, so their last block of
# packets is written too), and in the rebind cases opens the clients' ready port only after the first rebind (rebind-port 1.25 s,
# rebind-addr 0.3 s after it, KSL_INTEROP_START_GATE overrides), so transfers end away from the next rebinds (see the script). A cell
# whose verdict rests on the environment (tools/interop/environment.sh)
# is reported as ENVIRONMENT and rerun into <peer>-<role>-rerun-<case>/, again into rerun<N>-<case>/ while the rerun hits the
# environment too, at most KSL_INTEROP_ENV_RERUNS (5) times: a sim output still lacking a dumpcap summary (an unflushed,
# incomplete pcap: the runner's verdict does not stand either way; not when the runner timed the cell out, which cuts the output
# off and judges no capture), and a rebind cell of our server failed only because the
# client started just before the simulator's rebind at 1 s, so the handshake ran across it and nobody could read the
# PATH_CHALLENGE the runner checks (tools/interop/handshake-challenge.py; 5 of 10 runs of kuicksilver->quiche:rebind-addr on
# 2026-10-16), and a rebind cell whose client's CONNECTION_CLOSE was the first packet from a new path, answered by the server
# with its own close there instead of a PATH_CHALLENGE (tools/interop/closing-rebind.py; 0.2.0 gate 6,
# msquic->kuicksilver-native:rebind-port), and a rebind cell whose client had closed when the server's PATH_CHALLENGE on the new
# path reached it, the rebind having landed just after its close left (tools/interop/closing-challenge.py; CI run 40571281407,
# quiche->kuicksilver:rebind-addr; or, for our client by its qlog, just after it entered the closing state: CI run 40645584772,
# quinn->kuicksilver:rebind-addr), and a cell that ran on the sim the timed-out cell before it left running ("Container sim
# Running": a stale ARP entry for the server; the override below has compose recreate the sim in every cell, this is the backstop),
# and a cell whose server container started only after the sim had stopped waiting for it (no scenario ran, no packet was sent),
# and a loss cell of our server whose peer client idled out because the rest of its two-packet ClientHello never reached us while the
# simulator dropped every ACK of ours (tools/interop/clienthello-lost.py; 0.2.1 gate 2, kuicksilver->quiche:handshakeloss, 1 of 10 reruns),
# and a rebind cell of the ngtcp2 server whose downloading client the sim rebound to a source port that server drops (below 1024:
# the fixed-seed 193.167.0.155:745 at 11 s in rebind-addr), so the server kept sending to the old binding until the client idled
# out (tools/interop/prohibited-port-rebind.py; release/0.2.x run 40563746089, ngtcp2->kuicksilver:rebind-addr), and a zerortt cell of our server
# whose msquic client's first connection raised its PMTU probe after our ACK and took the runner's 1-RTT budget: without the raised
# probe, and with no data in 1-RTT, it stayed within 5000 bytes (tools/interop/msquic-probe-budget.py; 0.3.0 integration run 20261121-105505).
# The prohibited_port_rebind cell is the exception (environment-yellow, owner's decision 2026-10-28): the binding at 11 s is fixed, so
# on a host where the transfer still runs then every rerun fails alike; it is not rerun, it gets a warning (::warning:: in CI) and
# --check-required (check-required.py) reports it apart and does not count it red. Every other ENVIRONMENT cell that stays red fails.
# --check-required merges the reruns (a green rerun counts), --results reports such cells only.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"; cd "$root"
[ -d /Applications/Wireshark.app/Contents/MacOS ] && export PATH="$PATH:/Applications/Wireshark.app/Contents/MacOS"   # the runner needs tshark
export LC_ALL=C   # the runner's certs.sh pipes /dev/urandom through tr, which rejects bytes under a UTF-8 locale on macOS (long chains of amplificationlimit failed silently)
check=0; perf=0; wide=0; repeat_red=0; results=""; outdir=""; tests=""; peers=(); image=jvm; me=kuicksilver; suite=quic
env_reruns=${KSL_INTEROP_ENV_RERUNS:-5}   # reruns of a cell while its verdict rests on the environment (see environment.sh); 0: none
[[ "$env_reruns" =~ ^[0-9]+$ ]] || { echo "KSL_INTEROP_ENV_RERUNS must be a number, not '$env_reruns'" >&2; exit 2; }
usage() { echo "usage: run-local.sh [--check-required | --perf | --wide [--repeat-red N]] [--results DIR | --out DIR] [--image native] [-t testcases] [peer ...]" >&2; exit 2; }
# an option it does not know is refused, never taken for a peer name (a misquoted --out made one, review 2026-10-28 ci.md B1)
while [ $# -gt 0 ]; do
  case "$1" in
    --check-required) check=1 ;;
    --perf) perf=1 ;;
    --wide) wide=1 ;;
    --results|--out|--image|--repeat-red|-t) [ $# -ge 2 ] && [ -n "$2" ] || { echo "$1 needs a value" >&2; usage; }
      case "$1" in --results) results="$2" ;; --out) outdir="$2" ;; --image) image="$2" ;; --repeat-red) repeat_red="$2" ;; -t) tests="$2" ;; esac; shift ;;
    -*) echo "unknown option $1" >&2; usage ;;
    *) peers+=("$1") ;;
  esac
  shift
done
case "$image" in jvm|native) ;; *) echo "--image takes native (or jvm), not $image" >&2; usage ;; esac
[ -z "$results" ] || [ -z "$outdir" ] || { echo "--results checks existing results, --out names a new run's: one of them" >&2; exit 2; }
if [ -n "$outdir" ]; then   # the runner is given the paths relative to its checkout, build/interop/runner
  case "$outdir" in /*|*..*) echo "--out takes a path relative to the repository, without '..', not $outdir" >&2; exit 2 ;; esac
  [ ! -e "$outdir" ] || { echo "--out $outdir exists already" >&2; exit 2; }
fi
[ "$image" = native ] && me=kuicksilver-native
thresholds=tools/interop/perf-thresholds.json
[[ "${KSL_INTEROP_START_GATE:-}" =~ ^([0-9]+(\.[0-9]+)?)?$ ]] || { echo "KSL_INTEROP_START_GATE must be a number of seconds, not '$KSL_INTEROP_START_GATE'" >&2; exit 2; }
if [ $perf -eq 1 ]; then
  [ $check -eq 0 ] || { echo "--perf and --check-required are separate runs" >&2; exit 2; }
  [ -n "$tests" ] || tests="goodput,crosstraffic"
  # shellcheck disable=SC2207   # peer names have no spaces
  [ ${#peers[@]} -gt 0 ] || peers=($(jq -r --arg me "$me" '[.thresholds | keys[] | split(":")[0] | split("->") | select(index($me)) | .[] | select(. != $me)] | unique | .[]' "$thresholds"))
  [ ${#peers[@]} -gt 0 ] || { echo "no thresholds for $me in $thresholds" >&2; exit 2; }
fi
[[ "$repeat_red" =~ ^[0-9]$ ]] || { echo "--repeat-red takes a number from 0 to 9, not '$repeat_red'" >&2; exit 2; }
if [ $wide -eq 1 ]; then
  [ $check -eq 0 ] && [ $perf -eq 0 ] && [ -z "$results" ] || { echo "--wide is a run of its own: not with --check-required, --perf or --results" >&2; exit 2; }
  env_reruns=0
  # shellcheck disable=SC2207   # peer names have no spaces
  [ ${#peers[@]} -gt 0 ] || peers=($(python3 -I tools/interop/wide-peers.py list quic))
  [ ${#peers[@]} -gt 0 ] || { echo "no peers in tools/interop/wide-peers.json" >&2; exit 2; }
  case "${peers[0]}" in wt-*) suite=webtransport ;; esac
  for peer in "${peers[@]}"; do   # exit 2: not a peer of the file
    st=0; python3 -I tools/interop/wide-peers.py has-role "$peer" server || st=$?
    [ $st -le 1 ] || exit 2
    case "$suite $peer" in "quic wt-"*) mixed=1 ;; "quic "*|"webtransport wt-"*) mixed=0 ;; *) mixed=1 ;; esac
    [ $mixed -eq 0 ] || { echo "the peers wt-<name> are of the runner's webtransport suite: a run has one suite, not $peer with ${peers[0]}" >&2; exit 2; }
  done
elif [ "$repeat_red" -ne 0 ]; then echo "--repeat-red goes with --wide" >&2; exit 2
fi
[ -n "$tests" ] || tests="handshake,transfer"
[ ${#peers[@]} -gt 0 ] || peers=(quic-go ngtcp2 quiche picoquic quinn msquic)
runner=build/interop/runner; impls=$runner/implementations_$suite.json; lock=$(cat tools/interop/runner.lock)
# shellcheck source=tools/interop/peer-images.sh
source tools/interop/peer-images.sh   # ensure_images, image_of, report_noncompliant
# shellcheck source=tools/interop/environment.sh
source tools/interop/environment.sh   # truncated_captures, handshake_rebind, environment_cells
environment_memo=$(mktemp -d); yellow_keys=""; trap 'rm -rf "$environment_memo" ${yellow_keys:+"$yellow_keys"}' EXIT   # one classification per role directory
if [ -z "$results" ]; then   # the runner and its prerequisites: --results only classifies existing results
  # the runner needs tshark 4.5 or later: 4.2 cannot follow a connection whose peer switched to a new connection ID (keyupdate:
  # "Failed to read key phase bits"; rebind-*: "Unknown QUIC connection") and crashed in amplificationlimit (CI run 40515478566)
  tv=$(tshark --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
  if [ -z "$tv" ] || [ "$(printf '%s\n4.5.0\n' "$tv" | sort -V | head -1)" != 4.5.0 ]; then
    if [ -n "${CI:-}" ]; then echo "tshark ${tv:-missing} is older than 4.5.0, which the interop runner needs" >&2; exit 2; fi
    echo "WARNING: tshark ${tv:-missing} is older than 4.5.0, which the interop runner needs; red keyupdate/rebind cells may be the capture's" >&2
  fi
  # upstream first, then the project's fork of it (on 2026-12-14 the upstream repository answered 404 to clones and the API
  # while the organisation still listed it); either way the commit is the one in runner.lock
  [ -d "$runner" ] || git clone -q https://github.com/quic-interop/quic-interop-runner "$runner" 2>/dev/null \
    || git clone -q https://github.com/kinchpik/quic-interop-runner "$runner"
  git -C "$runner" fetch -q origin "$lock" 2>/dev/null || true; git -C "$runner" checkout -q "$lock"
  venv=build/interop/venv; [ -x "$venv/bin/python" ] || { python3 -m venv "$venv"; "$venv/bin/pip" -q install -r "$runner/requirements.txt"; }
  # the sim's entrypoint waits for its dumpcaps (see sim-entrypoint.sh); compose reads docker-compose.override.yml beside docker-compose.yml.
  # KSL_INTEROP_SIM_CELL is left to compose to fill in (escaped here) from the variables the runner sets for each cell, its fresh log
  # directories among them, so the sim's configuration differs in every cell and compose recreates the sim instead of reusing one
  # still running: after a runner timeout its "docker compose stop" lacks those variables and fails ("invalid spec: :/www:ro"), the
  # previous cell's sim keeps running, and its ARP entry for the server still names the previous server container's MAC, so not one
  # client packet reaches the new server (run 20261020-031632: kuicksilver->picoquic:zerortt right after the timed-out v2 cell).
  # (unindented: environment-test.sh extracts this heredoc from its first line to EOF)
cat > "$runner/docker-compose.override.yml" <<EOF
services:
  sim:
    entrypoint: ["/bin/bash", "/kuicksilver/sim-entrypoint.sh"]
    environment:
      - "KSL_INTEROP_START_GATE=${KSL_INTEROP_START_GATE:-}"
      - "KSL_INTEROP_SIM_CELL=\${TESTCASE_SERVER:-}:\${TESTCASE_CLIENT:-}:\${SERVER_LOGS:-}:\${CLIENT_LOGS:-}"
    volumes:
      - "$root/tools/interop/sim-entrypoint.sh:/kuicksilver/sim-entrypoint.sh:ro"
EOF
  # register our image in the runner's implementation list of the suite (a copy, the checkout stays clean)
  python3 - "$impls" "${KSL_INTEROP_TAG:-local}" <<'PY'
import json, sys
p, tag = sys.argv[1], sys.argv[2]   # the runner keeps QUIC and WebTransport lists apart
d = json.load(open(p))
d["kuicksilver"] = {"image": f"kuicksilver-interop:{tag}", "url": "https://github.com/kuicksilver/kuicksilver", "role": "both"}
d["kuicksilver-native"] = {"image": f"kuicksilver-interop-native:{tag}", "url": "https://github.com/kuicksilver/kuicksilver", "role": "both"}
json.dump(d, open(p, "w"), indent=2)
PY
  # the wide scope's peers by digest, over the runner's own entries; the usual run leaves the runner's list as it is
  [ $wide -eq 0 ] || python3 -I tools/interop/wide-peers.py register "$suite" "$impls" \
    --usual "$(. tools/ci/matrix.sh; echo "$KSL_INTEROP_PEERS")"
  # every image this run needs must be present for a platform this host can run, or the run fails here naming it: the runner's
  # compliance probe of an image that does not run (cloudflare/quiche-qns:latest has no linux/arm64 manifest) skips the whole pair
  # silently (0.2.1 gate, 2026-11-04). Our own image is built locally (build-image.sh), never pulled: it is checked, not fetched.
  images=(martenseemann/quic-network-simulator)
  # the iperf endpoint serves the measurements only
  if [ $perf -eq 1 ] || [[ ",$tests," == *,goodput,* ]] || [[ ",$tests," == *,crosstraffic,* ]]; then images+=(martenseemann/quic-interop-iperf-endpoint); fi
  for peer in "$me" "${peers[@]}"; do
    img=$(image_of "$peer" "$impls")
    [ -n "$img" ] || { echo "peer $peer is not in the runner's ${impls##*/}" >&2; exit 2; }
    images+=("$img")
  done
  ensure_images "${images[@]}" || exit 2
elif ! command -v tshark >/dev/null 2>&1; then
  echo "WARNING: no tshark: the ENVIRONMENT classifiers that read the captures cannot analyse a cell (any version will do for them)" >&2
fi
# a required peer the runner found not compliant is an error naming its image (report_noncompliant, peer-images.sh), never just red cells
noncompliant=0; crashed=0
dbg=(); [ -z "${KSL_INTEROP_DEBUG:-}" ] || dbg=(-d)   # the runner's debug log, docker compose output included (CI prints it for a failed job)
fail=0
if [ -n "$results" ]; then out="$results"; else
out=${outdir:-"build/interop/$(date +%Y%m%d-%H%M%S)"}; mkdir -p "$out"
record_images "$impls" "$me" "${peers[@]}" > "$out/images.txt"
# A run's stderr goes through a pipe, not a process substitution: the shell waits for a pipe's tee, so the log is whole when it is read.
for peer in "${peers[@]}"; do
  for role in server client; do
    if [ "$role" = server ]; then s=$me; c=$peer; else s=$peer; c=$me; fi
    if [ $wide -eq 1 ]; then   # $role is ours, the peer takes the other one
      other=client; [ "$role" = server ] || other=server
      python3 -I tools/interop/wide-peers.py has-role "$peer" "$other" || { echo "== $me as $role vs $peer: not applicable, $peer has no $other"; continue; }
    fi
    dir="$out/$peer-$role"   # the runner creates it and refuses an existing one
    echo "== $me as $role vs $peer: $tests"
    { ( cd "$runner" && ../venv/bin/python "$root/tools/interop/run-with-notes.py" ${dbg[@]+"${dbg[@]}"} -p "$suite" -s "$s" -c "$c" -t "$tests" -l "../../../$dir" -j "../../../$dir.json" ) 2>&1 >&3 | tee "$dir.runner.log" >&2; } 3>&1 || fail=1
    if [ ! -f "$dir.json" ]; then   # the runner died (its traceback is in $dir.runner.log): no verdict for any cell of this role
      echo "RUNNER CRASH: $dir left no result file; rerunning the role once" >&2
      rm -rf "$dir"
      { ( cd "$runner" && ../venv/bin/python "$root/tools/interop/run-with-notes.py" ${dbg[@]+"${dbg[@]}"} -p "$suite" -s "$s" -c "$c" -t "$tests" -l "../../../$dir" -j "../../../$dir.json" ) 2>&1 >&3 | tee -a "$dir.runner.log" >&2; } 3>&1 || fail=1
      [ -f "$dir.json" ] || { echo "RUNNER CRASH: $dir again left no result file" >&2; fail=1; crashed=1; }
    fi
    report_noncompliant tools/interop/required.json "$impls" "$dir.runner.log" || noncompliant=1
    [ $perf -eq 1 ] && continue
    if [ $wide -eq 1 ] && [ -n "$(noncompliant_peers "$dir.runner.log")" ]; then
      echo "ERROR: $dir: the runner refused an image, no cell of this role ran" >&2; noncompliant=1
    fi
    [ $wide -eq 0 ] || { environment_cells "$dir" > "$dir.environment.txt"; continue; }   # repeated below, once both roles have a verdict
    yellow=$(environment_yellow_cells "$dir")
    while read -r pair case why; do
      [ -n "$pair" ] || continue
      if grep -qxF "$pair $case" <<< "$yellow"; then   # deterministic on a slow host: a rerun fails the same way, --check-required excuses it
        environment_warn "$dir/$pair/$case" "$why; not rerun, environment-yellow"; continue
      fi
      if [ "$env_reruns" -eq 0 ]; then echo "ENVIRONMENT: $dir/$pair/$case: $why; not rerun (KSL_INTEROP_ENV_RERUNS=0)"; continue; fi
      echo "ENVIRONMENT: $dir/$pair/$case: $why; rerunning the cell"
      for attempt in $(seq 1 "$env_reruns"); do
        rerun="$dir-rerun-$case"; [ "$attempt" -gt 1 ] && rerun="$dir-rerun$attempt-$case"
        { ( cd "$runner" && ../venv/bin/python "$root/tools/interop/run-with-notes.py" ${dbg[@]+"${dbg[@]}"} -p "$suite" -s "$s" -c "$c" -t "$case" -l "../../../$rerun" -j "../../../$rerun.json" ) 2>&1 >&3 | tee "$rerun.runner.log" >&2; } 3>&1 || true   # --check-required merges all runs; the plain exit code keeps the first run's verdict
        report_noncompliant tools/interop/required.json "$impls" "$rerun.runner.log" || noncompliant=1
        again=$(environment_cells "$rerun")
        [ -n "$again" ] || break   # a verdict of the endpoints, green or red, stands
        echo "ENVIRONMENT: rerun $attempt of $env_reruns hit the environment again: $rerun/$pair/$case: ${again#* * }" >&2
        [ "$attempt" -lt "$env_reruns" ] || fail=1
      done
    done < <(environment_cells "$dir")
  done
done
fi
if [ "$repeat_red" -gt 0 ]; then
  for peer in "${peers[@]}"; do for role in server client; do
    dir="$out/$peer-$role"; [ -f "$dir.json" ] || continue
    if [ "$role" = server ]; then s=$me; c=$peer; else s=$peer; c=$me; fi
    while read -r case; do
      [ -n "$case" ] || continue
      for attempt in $(seq 1 "$repeat_red"); do
        rerun="$dir-repeat$attempt-$case"
        echo "RED: $dir/${s}_$c/$case: repeat $attempt of $repeat_red"
        { ( cd "$runner" && ../venv/bin/python "$root/tools/interop/run-with-notes.py" ${dbg[@]+"${dbg[@]}"} -p "$suite" -s "$s" -c "$c" -t "$case" -l "../../../$rerun" -j "../../../$rerun.json" ) < /dev/null 2>&1 >&3 | tee "$rerun.runner.log" >&2; } 3>&1 || true
        environment_cells "$rerun" > "$rerun.environment.txt"
      done
    done < <(python3 -I tools/interop/merge-results.py --red-cases "$dir.json")
  done; done
fi
echo "results in $out"
if [ -n "$results" ]; then   # the runner logs of the existing results (reruns included) are scanned too
  for d in ${out//,/ }; do
    report_noncompliant tools/interop/required.json "$impls" "$d"/*.runner.log || noncompliant=1
  done
fi
[ $noncompliant -eq 0 ] || fail=1   # also under --check-required and --perf
if [ -n "$results" ] && [ $perf -eq 0 ]; then   # --results: report cells whose verdict rests on the environment (no rerun here)
  for d in ${out//,/ }; do for r in "$d"/*-server "$d"/*-client; do [ -d "$r" ] || continue
    yellow=$(environment_yellow_cells "$r")
    while read -r pair case why; do
      [ -n "$pair" ] || continue
      if grep -qxF "$pair $case" <<< "$yellow"; then environment_warn "$r/$pair/$case" "$why; environment-yellow"
      else echo "ENVIRONMENT: $r/$pair/$case: $why"; fi
    done < <(environment_cells "$r")
  done; done
fi
if [ $perf -eq 1 ]; then
  bash tools/interop/check-perf.sh --expect "$(IFS=,; echo "${peers[*]}")" "$out" "$thresholds" || fail=1   # a role without a result file is MISSING
  exit $fail   # a runner crash that left no result file for a role, or a peer not compliant, also fails the run
fi
if [ $wide -eq 1 ]; then exit $((crashed | noncompliant)); fi   # its cells, green or red, are the table's (merge-results.py)
if [ $check -eq 1 ]; then
  yellow_keys=$(mktemp)
  environment_yellow_keys "$out" > "$yellow_keys"
  python3 tools/interop/check-required.py "$out" tools/interop/required.json "$yellow_keys" || exit 1
  exit $noncompliant   # with --check-required only the required cells decide; a red optional cell is reported, not fatal
fi
exit $fail
