#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""Detects a rebind cell of the ngtcp2 or the s2n-quic server failed only because the simulator rebound the client to a source
port that server drops (an ENVIRONMENT verdict for run-local.sh).

The rebind cases move the client's NAT binding every 5 s to a random port (and, in rebind-addr, a random address). The ngtcp2
interop server drops every datagram whose source port is below 1024 or one of 1900, 5353, 11211, 20800, 27015
(examples/util.cc:360-371, prohibited_port, called from examples/server.cc:1680-1684 before it logs or reads the packet), so
after such a rebind it never hears from the client again (RFC 9308 section 8.1 notes that services might block source ports of
protocols open to reflection, at a cost to clients; ngtcp2 blocks all of 0-1023 besides its list). It
keeps sending to the old binding, which the simulator no longer knows ("unknown binding for destination"), and a client that
is only downloading has nothing ack-eliciting in flight, so nothing to send or retransmit (RFC 9002 section 6.2) until its idle
timeout (release/0.2.x run 40563746089: ngtcp2->kuicksilver:rebind-addr, 193.167.0.229:18108 -> 193.167.0.155:745 at 11 s,
seven ACKs from :745 reached the server's link, none in its log, 33 KB short of the 10 MB file). The simulator's addresses come
from a fixed seed, so its binding at 11 s in rebind-addr is always 193.167.0.155:745 (sim-entrypoint.sh): a cell hits this when
its transfer still runs at 11 s, which depends on the host's speed. msquic has a similar list (src/core/binding.c:1402-1435), but applies it only to packets that match no connection
(binding.c:1523, before it would create one), so a rebound client of an existing connection is not dropped: no msquic rule.

The s2n-quic server refuses a migration of an existing connection from a port of 1024 or more to one below it and drops the
datagram, but only after it logged it: "datagram_dropped: ... remote_addr=[::ffff:193.167.0.155]:745 ...
reason=RejectedConnectionMigration { reason: PortScopeChanged }" (run 52744197331, the same binding: seven packets from :745 at
the server's link, seven such lines, none answered, idle timeout). So its log has to say that of every packet the client sent
from there; without the log there is no verdict. The rest of the signature is ngtcp2's.
No other server: lsquic, quiche, quinn, picoquic and msquic answer that binding. An lsquic cell went red there all the same (run
52753221187): its one PATH_CHALLENGE to :745 was lost in the simulator, and it never sent another. That is not this signature.

A cell has the signature when the server is ngtcp2 or s2n-quic, the case is rebind-addr or rebind-port, the client exited with a non-zero
code, and for one rebind A -> B whose new port is prohibited, on the server-side capture, from the first packet that involves
B onwards: that first packet came from the client at B; the server sent nothing to B; the server sent at least one packet,
every one to A (it kept the old binding, no later path either); every client packet came from A or B (the client was silent on
every later binding); and the ngtcp2 server's own log, when it has one, never names B. The client's side has to show that it idled
out and did not crash: it exited with code 1 (our interop client's lost connection, kuicksilver-interop Main.kt), its log (its
lines of the compose output and its log directory) holds the line Main.kt prints for an idle timeout, "connection lost:
<...>Timeout: Idle timeout after <duration>", and no stack trace, uncaught exception or other exception or error line; and
its one qlog shows the connection closed by the idle timer (trigger idle_timeout) at least that duration after the last packet
it received and, less the 0.5 s an ACK may wait, after the last packet it sent. Its last sent packet is its last one from B:
on the server-side capture it sent from no later binding. And it had nothing to send: its last recovery:metrics_updated has
bytes_in_flight 0 and every packet it sent after that is ACK-only (no frames but ACK and PADDING in the qlog's packet_sent),
so no PTO was due (RFC 9002 section 6.2), and no packet it declared lost after its last tracked one (that data is sent again
at once, so silence then is a dead send loop); a client that went quiet with something in flight has a broken loss timer, not an idle connection. A client that died of anything else between the rebind and its
idle timeout (an exception, a crash, an early exit) is no ENVIRONMENT verdict. Anything else is none either.

Usage: prohibited-port-rebind.py CELL_DIR          decodes the cell's output.txt, server log, client log and qlog and
                                                   sim/trace_node_right.pcap (tshark)
       prohibited-port-rebind.py --decoded FILE    the same analysis on a decoded summary (tools/interop/environment-test.sh)
       prohibited-port-rebind.py --dump CELL_DIR   prints the decoded summary as JSON (to make a test fixture)
       prohibited-port-rebind.py --client CELL_DIR prints the client's part of it only (exit code, log, qlogs; no tshark)
Exit 0: the signature is present (one line on stdout); 1: absent; 2: the cell cannot be analysed.
"""
import json
import os
import re
import subprocess
import sys

SERVER_PORT = "443"
CASES = {"rebind-addr", "rebind-port"}
# ngtcp2 examples/util.cc:360-371 (prohibited_port)
NGTCP2_PROHIBITED = {1900, 5353, 11211, 20800, 27015}
# s2n-quic's line for a datagram of a connection whose new source port changed its scope (no colour codes in it)
S2N_REFUSED = re.compile(r"datagram_dropped: .*\bremote_addr=\[(?:::ffff:)?([0-9a-fA-F.:]+)\]:(\d+) .*RejectedConnectionMigration \{ reason: PortScopeChanged \}")
SERVERS = {"ngtcp2", "s2n-quic"}
LOST_EXIT = 1  # kuicksilver-interop Main.kt: a lost connection (and only that, besides a failed transfer) exits with 1
# Main.kt: Files.log("connection lost: $lost"), the Throwable's toString: "<class>: <message>", the class
# io.kuicksilver.quic.QuicException$ConnectionLost$Timeout on the JVM (with dots on Kotlin/Native), the message
# "$kind timeout after $duration" (QuicException.kt), a kotlin.time.Duration such as "30s" or "1m 0.5s"
IDLE_LOST = re.compile(r"^connection lost: [\w.$]*\bTimeout: Idle timeout after ((?:-?\d+(?:\.\d+)?(?:d|h|m|s|ms|us|ns) ?)+)\s*$")
DURATION_PART = re.compile(r"(-?\d+(?:\.\d+)?)(d|h|ms|us|ns|m|s)")
UNIT_S = {"d": 86400.0, "h": 3600.0, "m": 60.0, "s": 1.0, "ms": 1e-3, "us": 1e-6, "ns": 1e-9}
# what a crash leaves in the client's log: a JVM or Kotlin/Native stack trace, an uncaught exception, any exception or error
CRASH = re.compile(r"Exception in thread|Uncaught Kotlin exception|^\s*at \S|^Caused by:|^\s*\.\.\. \d+ more|Exception|Error|panic|SIGSEGV|core dumped|Killed")
ACK_WAIT_S = 0.5  # the client's ACK of its last received packet may leave up to max_ack_delay later; generous


def duration_s(text):
    """Seconds of a kotlin.time.Duration's toString ("30s", "1m 0.5s")."""
    return sum(float(v) * UNIT_S[u] for v, u in DURATION_PART.findall(text))


def prohibited(addr):
    port = int(addr.rsplit(":", 1)[1])
    return port < 1024 or port in NGTCP2_PROHIBITED


def output(cell):
    """The sim's rebinds [(old, new)] and the client's exit code (None when output.txt has none)."""
    rebinds, exit_code = [], None
    with open(os.path.join(cell, "output.txt"), errors="replace") as f:
        for line in f:
            m = re.search(r"\d+(?:\.\d+)?s:\s+rebinding: (\S+:\d+) -> (\S+:\d+)", line)
            if m: rebinds.append((m.group(1), m.group(2)))
            m = re.search(r"client exited with code (\d+)", line)
            if m and exit_code is None: exit_code = int(m.group(1))
    return rebinds, exit_code


def dissect(pcap):
    out = subprocess.run(["tshark", "-r", pcap, "-Y", "udp.port == " + SERVER_PORT + " && !icmp", "-T", "fields", "-E", "separator=|",
                          "-e", "frame.number", "-e", "ip.src", "-e", "ipv6.src", "-e", "udp.srcport", "-e", "ip.dst", "-e", "ipv6.dst", "-e", "udp.dstport"],
                         check=True, capture_output=True, text=True).stdout
    result = []
    for line in out.splitlines():
        n, s4, s6, sp, d4, d6, dp = (line.split("|") + [""] * 7)[:7]
        result.append({"n": int(n), "src": f"{s4 or s6}:{sp}", "dst": f"{d4 or d6}:{dp}", "from_server": sp == SERVER_PORT})
    return result


def log_names(cell, targets):
    """Whether the server left a non-empty log, which of the targets ("ip:port") it names (ngtcp2: "remote=[ip]:port"), and of
    how many datagrams from each it says, as s2n-quic does, that it dropped them for the port's scope."""
    seen, refused, any_log = set(), {}, False
    for root, _, files in os.walk(os.path.join(cell, "server")):
        for name in files:
            path = os.path.join(root, name)
            if not name.endswith((".txt", ".log")) or name == "keys.log" or os.path.getsize(path) == 0: continue
            any_log = True
            with open(path, errors="replace") as f:
                for line in f:
                    for t in targets:
                        ip, port = t.rsplit(":", 1)
                        if f"[{ip}]:{port}" in line or f"{ip}:{port} " in line: seen.add(t)
                    m = S2N_REFUSED.search(line)
                    if m and f"{m.group(1)}:{m.group(2)}" in targets:
                        t = f"{m.group(1)}:{m.group(2)}"; refused[t] = refused.get(t, 0) + 1
    return any_log, sorted(seen), refused


def client_lines(cell):
    """The client's log: its lines of the compose output ("client  | ...", prefix removed) and its log directory's text files."""
    lines = []
    with open(os.path.join(cell, "output.txt"), errors="replace") as f:
        for line in f:
            m = re.match(r"client\s*\| ?(.*)$", line.rstrip("\n"))
            if m: lines.append(m.group(1))
    for root, _, files in os.walk(os.path.join(cell, "client")):
        for name in sorted(files):
            if not name.endswith((".txt", ".log")) or name == "keys.log": continue
            with open(os.path.join(root, name), errors="replace") as f:
                lines.extend(line.rstrip("\n") for line in f)
    return lines


def client_log(cell):
    """The idle timeout (seconds) of the client's "connection lost: ...Timeout: Idle timeout after ..." line (None when it has
    none, or more than one), and the other lines that look like a crash (at most 10)."""
    idle, crash = [], []
    for line in client_lines(cell):
        m = IDLE_LOST.match(line.strip())
        if m: idle.append(duration_s(m.group(1))); continue
        if CRASH.search(line) and len(crash) < 10: crash.append(line)
    return (idle[0] if len(idle) == 1 else None), crash


def ack_only(frames):
    """Whether a qlog packet_sent's frames are ACK, PADDING and CONNECTION_CLOSE at most: not ack-eliciting (RFC 9002 section
    2), so nothing recovery tracks or a PTO waits for. Since 0.3.0 our qlog lists every frame a packet carries (before, a
    PATH_CHALLENGE or a DATAGRAM was left out, and a packet carrying only those read as ACK-only)."""
    return all(isinstance(f, dict) and f.get("frame_type") in ("ack", "padding", "connection_close") for f in frames)


def client_qlogs(cell):
    """Per qlog of the client: the trigger and time (s) of its connection_closed, of its last sent and received packet, the
    bytes_in_flight of its last recovery:metrics_updated, how many packets it sent after that with frames recovery tracks, and
    how many packets it declared lost after the last such packet it sent."""
    result = []
    for root, _, files in os.walk(os.path.join(cell, "client")):
        for name in sorted(files):
            if not name.endswith((".sqlog", ".qlog")): continue
            q = {"trigger": None, "closed": None, "last_sent": None, "last_received": None, "bytes_in_flight": None, "tracked_after": 0,
                 "lost_after": 0}
            with open(os.path.join(root, name), errors="replace") as f:
                for line in f:
                    line = line.strip().lstrip("\x1e")
                    if not line: continue
                    try: e = json.loads(line)
                    except ValueError: continue
                    if not isinstance(e, dict) or "time" not in e: continue
                    t, ev = round(float(e["time"]) / 1000.0, 6), e.get("name")  # qlog ms, to s (µs, no float noise)
                    # since 0.3.0 the trace goes on through the closing or draining period after connection_closed: what the
                    # connection sent and received while it was alive is what counts here
                    if q["closed"] is not None and ev != "connectivity:connection_closed": continue
                    if ev == "transport:packet_sent":
                        q["last_sent"] = t
                        # ACK-only: no ack-eliciting frame (RFC 9002 section 2), whether the qlog lists the frames or, as
                        # QlogWriter did before 0.3.0 for a packet recovery does not track, leaves the list empty
                        if not ack_only(e.get("data", {}).get("frames") or []): q["tracked_after"] += 1; q["lost_after"] = 0
                    elif ev == "recovery:metrics_updated":
                        q["bytes_in_flight"], q["tracked_after"] = e.get("data", {}).get("bytes_in_flight"), 0
                    elif ev == "recovery:packet_lost": q["lost_after"] += 1
                    elif ev == "transport:packet_received": q["last_received"] = t
                    elif ev == "connectivity:connection_closed" and q["closed"] is None:
                        q["closed"], q["trigger"] = t, e.get("data", {}).get("trigger")
            result.append(q)
    return result


def decode(cell):
    right = os.path.join(cell, "sim", "trace_node_right.pcap")
    if not os.path.isfile(right):
        raise ValueError("no server-side capture")
    pair, case = os.path.basename(os.path.dirname(cell)), os.path.basename(cell)
    rebinds, exit_code = output(cell)
    targets = [new for _, new in rebinds if prohibited(new)]
    packets = dissect(right) if targets else []
    summary = []
    for old, new in rebinds:
        r = {"from": old, "to": new}
        if new in targets:
            first = next((i for i, x in enumerate(packets) if new in (x["src"], x["dst"])), None)
            r["after"] = [] if first is None else packets[first:]
        summary.append(r)
    has_log, named, refused = log_names(cell, targets)
    idle, crash = client_log(cell)
    return {"pair": pair, "case": case, "client_exit": exit_code, "rebinds": summary, "server_log": has_log, "server_log_names": named, "server_refused": refused,
            "client_idle_timeout": idle, "client_crash_lines": crash, "client_qlogs": client_qlogs(cell)}


def idled_out(d):
    """Whether the client's own record shows it idled out and nothing else ended it (see the module docstring)."""
    if d["client_exit"] != LOST_EXIT or d["client_crash_lines"]: return False
    idle, qlogs = d["client_idle_timeout"], d["client_qlogs"]
    if not isinstance(idle, (int, float)) or idle <= 0 or len(qlogs) != 1: return False
    q = qlogs[0]
    if q["trigger"] != "idle_timeout" or any(not isinstance(q[k], (int, float)) for k in ("closed", "last_sent", "last_received")): return False
    # it had nothing to send: nothing in flight at its last recovery update, and only ACK-only packets after it (a client
    # with an ack-eliciting packet outstanding must probe, RFC 9002 6.2; one that stayed silent then is broken, not idle)
    if q["bytes_in_flight"] != 0 or q["tracked_after"] != 0: return False
    # and nothing waited for a retransmission: a loss declared after its last tracked packet (the update that follows a loss
    # shows 0 in flight) leaves data a live client sends again at once (RFC 9002 section 6.1; review 2026-10-28 C-N1)
    if q["lost_after"] != 0: return False
    return q["closed"] - q["last_received"] >= idle - 1e-3 and q["closed"] - q["last_sent"] >= idle - ACK_WAIT_S


def analyse(d):
    """The ENVIRONMENT explanation of the cell, or None."""
    server = d["pair"].split("_", 1)[0]
    if server not in SERVERS or d["case"] not in CASES: return None
    if not isinstance(d["client_exit"], int) or d["client_exit"] == 0: return None
    # the client idled out: its log names the idle timeout and no crash, its qlog closed on the idle timer after its last packet
    if not idled_out(d): return None
    for r in d["rebinds"]:
        a, b, after = r["from"], r["to"], r.get("after")
        if not prohibited(b) or not after: continue
        # the client's packet from B opened it; the server never answered there and kept to A, with no other path after
        if after[0]["from_server"] or after[0]["src"] != b: continue
        sent = [x for x in after if x["from_server"]]
        if not sent or any(x["dst"] != a for x in sent): continue
        if any(x["src"] not in (a, b) for x in after if not x["from_server"]): continue
        got = sum(1 for x in after if not x["from_server"] and x["src"] == b)
        if server == "ngtcp2":
            if d["server_log"] and b in d["server_log_names"]: continue
            rule = "a source port the ngtcp2 server drops (examples/util.cc prohibited_port)"
        else:
            # the port's scope changed, and the server's log says of every packet from there that it was dropped for that
            if int(b.rsplit(":", 1)[1]) >= 1024 or int(a.rsplit(":", 1)[1]) < 1024 or d["server_refused"].get(b, 0) < got: continue
            rule = "a source port below 1024 the s2n-quic server drops (PortScopeChanged for each packet in its log)"
        return (f"the sim rebound the client {a} -> {b}, {rule}: "
                f"{got} client packets from {b} reached the server's link, the server never answered there and sent its {len(sent)} "
                f"later packets to the old binding {a}, and the client, with nothing to send, was silent until its idle timeout of "
                f"{d['client_idle_timeout']:g} s (its log and qlog, no crash) and exited with code {d['client_exit']}")
    return None


def main(argv):
    if len(argv) == 3 and argv[1] == "--decoded":
        where = argv[2]
        try:
            d = json.load(open(where))
        except (OSError, ValueError) as e:
            print(f"prohibited-port-rebind: {where}: cannot analyse: {e}", file=sys.stderr); return 2
    elif len(argv) == 3 and argv[1] == "--client":
        cell = argv[2].rstrip("/"); idle, crash = client_log(cell)
        print(json.dumps({"client_exit": output(cell)[1], "client_idle_timeout": idle, "client_crash_lines": crash,
                          "client_qlogs": client_qlogs(cell)}, indent=1)); return 0
    elif len(argv) == 3 and argv[1] == "--dump":
        print(json.dumps(decode(argv[2].rstrip("/")), indent=1)); return 0
    elif len(argv) == 2:
        cell = argv[1].rstrip("/"); where = cell
        try:
            rebinds, _ = output(cell)
            if not any(prohibited(new) for _, new in rebinds): return 1
            d = decode(cell)
        except (ValueError, OSError, subprocess.CalledProcessError) as e:
            print(f"prohibited-port-rebind: {cell}: cannot analyse: {e}", file=sys.stderr); return 2
    else:
        print(__doc__, file=sys.stderr); return 2
    try:
        why = analyse(d)
    except (KeyError, TypeError, ValueError, IndexError, AttributeError) as e:  # a malformed summary is no verdict either way
        print(f"prohibited-port-rebind: {where}: cannot analyse: {e!r}", file=sys.stderr); return 2
    if why is None: return 1
    print(f"{where}: {why}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
