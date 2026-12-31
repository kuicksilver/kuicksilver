#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""Merges the results of many run-local.sh runs (one job per image and peer) into one table, as Markdown and as JSON.

Usage: merge-results.py --scope wide|all --in DIR --json FILE --markdown FILE [--baseline FILE] [--public FILE]...
                        [--commit SHA] [--run ID]
         DIR: the jobs' result files (<peer>-<role>.json, their -rerun and -repeat files, *.runner.log, *.notes.txt,
         *.environment.txt and images.txt), in any directories. The peers and cases expected are those of tools/ci/matrix.sh, the roles
         and images those of tools/interop/wide-peers.json. FILE of --baseline: the JSON table of an earlier run.
         FILE of --public: a result file of the public QUIC Interop Runner (many servers, many clients). Beside each cell
         with a red verdict it prints how many implementations pass and fail that case against the same peer there, the
         peer with itself included, ours not. Never downloaded here. The public runner keeps its webtransport suite in
         a result file of its own: give both. Each says itself which suite it is, by its cases.
         --commit and --run: whose results they are, for files without an images.txt that says it; otherwise GITHUB_SHA
         and GITHUB_RUN_ID, else what the images.txt files say.
         Exit 0; 1 when the table is no result (both files are written all the same): an expected cell is MISSING, not
         compliant, not judged or refused by our own endpoint; a handshake or transfer is unsupported that wide-peers.json does not
         name in unsupported_basics, or every cell of a role is; the jobs ran different commits; the baseline or the public
         file cannot be used.
       merge-results.py --red-cases RESULT.json
         the cases of one result file that failed, one per line (run-local.sh repeats them)
       merge-results.py --baseline-kind VALUE
         "none", "run <id>" (digits) or "file <path>" (a path of the repository) for the workflow's input; exit 2 otherwise

A cell is one case of one pair with one image of ours. All its verdicts count, the first run's, its reruns' and those of a
job started again; none replaces another:
  ✓                every verdict green
  1/4 red          one red verdict of four; 4/4 red: red each time. "(2 lost)": two repeats left no verdict
  ?                unsupported by the peer: it ended with 127 (*.notes.txt of run-with-notes.py; the runner does not say who)
  1/1 our exit 127 our endpoint did: no case of the lists is one it lacks, so its image is broken. "unsupported, reason
                   unknown": nobody is known to have
  1/1 not judged: no key log   the runner said "unsupported" itself, as neither side left the key log it needs for the case
  ? (sent no packet)   the same, and the peer's client sent no QUIC packet at all: it does not run the case, though it ended
                   with 0. No result of ours is lost, so it fails nothing
  ✓ (9/200 asked again)   datagram requests sent again for 200 files, shown above 1 %. The simulator's link loses nothing in
                   these cases (a queue of 25 packets, at most 16 requests in flight, half a second before one is sent again
                   against 30 ms of round trip), so none is expected; two in 200 are left to a host that stalled. More means
                   datagrams an endpoint dropped, which the repetition would hide
  n/a              the peer has no such role; never green or red, and not counted
  not compliant    the runner refused the peer's image (it does not answer an unknown case with exit 127): no verdict, and
                   no result
  MISSING          expected, and no job left a verdict
The result files hold what other people's images made of a run, so they are read as data: only names and verdicts of the
known sets are taken, and a file that is anything else is listed as refused, its cells then MISSING.
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SCHEMA = "kuicksilver-interop-table/1"
OURS = {"jvm": "kuicksilver", "native": "kuicksilver-native"}
ROLES = ("server", "client")   # ours
WT = "wt-"   # the peers of the runner's webtransport suite (wide-peers.py), which has cases of its own
VERDICTS = ("succeeded", "failed", "unsupported")
NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
LIMIT = 4 << 20   # bytes of one file; the runner's are a few KB
RESULT = re.compile(r"(?P<peer>.+?)-(?P<role>server|client)(?:-(?P<again>rerun|repeat)(?P<n>\d*)-(?P<case>.+))?\.json")
STATUSES = ("green", "red", "flaky", "unsupported", "our exit 127", "not judged", "not compliant", "MISSING")
NO_RESULT = STATUSES[-4:]
OURS_127, UNKNOWN_127, NOT_JUDGED, SILENT = "ours", "unknown", "not judged", "silent"   # verdicts beside the runner's: an "unsupported" that is not the peer's
BASICS = ("handshake", "transfer")
SHOW_AGAIN = 0.01   # the share of datagram requests sent again above which a cell shows it
NOTE = re.compile(r"(?P<case>[a-z0-9-]+)\t(?:exit127\t(?P<who>client|server|unknown)|(?P<nokeylog>nokeylog)|(?P<silent>silent)\tclient|again\t(?P<side>client|server)\t(?P<n>\d{1,9})\t(?P<of>\d{1,9}))")
IMAGE = re.compile(r"image\t(?P<name>[a-z0-9-]+)\t(?P<image>[A-Za-z0-9._/:@-]+)\t(?P<digest>sha256:[0-9a-f]{64}|unknown)")
SIM = "sim"   # the simulator, in images.txt


def read_text(path):
    if os.path.islink(path) or os.path.getsize(path) > LIMIT:
        raise ValueError("a link, or larger than a result file")
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def verdicts(path):
    """(server, client, {case: verdict or None}) of one result file of the runner with one pair; ValueError otherwise."""
    d = json.loads(read_text(path))
    if not isinstance(d, dict):
        raise ValueError("no object")
    servers, clients, results = d.get("servers"), d.get("clients"), d.get("results")
    if not all(isinstance(x, list) and len(x) == 1 for x in (servers, clients, results)) or not isinstance(results[0], list):
        raise ValueError("not the result of one pair")
    if not all(isinstance(x, str) and NAME.fullmatch(x) for x in (servers[0], clients[0])):
        raise ValueError("no implementation names")
    cells = {}
    for c in results[0]:
        name, res = (c.get("name"), c.get("result")) if isinstance(c, dict) else (None, "")
        if not isinstance(name, str) or not NAME.fullmatch(name) or not (res is None or res in VERDICTS):
            raise ValueError("a cell without a case name or a known verdict")
        if name in cells:
            raise ValueError("a case twice")
        cells[name] = res
    return servers[0], clients[0], cells


def plain(text, limit=300):
    """A line of a log for the tables: printable, without what Markdown or HTML would read."""
    s = re.sub(r"[^\x20-\x7e]", " ", text)
    s = re.sub(r"[|`<>\[\]*\\@]", "'", s).strip()
    return s if len(s) <= limit else s[:limit] + "..."


def matrix_lists():
    out = {}
    with open(os.path.join(ROOT, "tools", "ci", "matrix.sh"), encoding="utf-8") as f:
        for m in re.finditer(r'^(KSL_INTEROP_[A-Z_]+)="?([^"\n#]*)"?', f.read(), re.M):
            out[m.group(1)] = re.sub(r"\$(\w+)", lambda v: out[v.group(1)], m.group(2)).strip()
    return out


def plan(scope):
    """The expected cells in order, [(image, peer, role, case)], with the peers' roles, the images, the repeats of a red cell and the
    names of the handshake and transfer cells that may be unsupported."""
    m = matrix_lists()
    with open(os.environ.get("KSL_WIDE_PEERS") or os.path.join(HERE, "wide-peers.json"), encoding="utf-8") as f:
        lock = json.load(f)
    lock, basics = lock["peers"], set(lock.get("unsupported_basics", []))
    groups = [(m["KSL_INTEROP_WIDE_PEERS"].split(), m["KSL_INTEROP_WIDE_CASES"], m["KSL_INTEROP_WIDE_NATIVE_CASES"])]
    if scope == "all":
        groups.insert(0, (m["KSL_INTEROP_PEERS"].split(), m["KSL_INTEROP_CASES"], m["KSL_INTEROP_NATIVE_CASES"]))
    cells, roles = [], {}
    for peers, jvm, native in groups:
        for image, cases in (("jvm", jvm), ("native", native)):
            for peer in peers:
                has = lock.get(peer, {}).get("role", "both")   # the usual six have both
                # by our role: a server-only peer leaves us the client
                roles[peer] = {"server": has in ("client", "both"), "client": has in ("server", "both")}
                cells += [(image, peer, r, c) for r in ROLES if roles[peer][r]
                          for c in (m["KSL_INTEROP_WT_CASES"] if peer.startswith(WT) else cases).split(",")]
    return cells, roles, {p: lock[p]["image"] for p in roles if p in lock}, int(m["KSL_INTEROP_WIDE_REPEATS"]), basics


def order(path):
    """First runs, then reruns, then repeats, each by number."""
    m = RESULT.fullmatch(os.path.basename(path))
    return (os.path.dirname(path), {None: 0, "rerun": 1, "repeat": 2}[m["again"]], int(m["n"] or 1) if m["again"] else 0, os.path.basename(path))


def read_notes(path, ours):
    """({case: who ended with 127, or "nokeylog" and "silent"}, {case: (requests sent again, files)}) of a notes file."""
    who, again = {}, {}
    for line in (read_text(path) if os.path.isfile(path) else "").splitlines():
        m = NOTE.fullmatch(line)
        if not m:
            raise ValueError("a line that is no note")
        if m["who"] or m["nokeylog"] or m["silent"]:
            who.setdefault(m["case"], set()).add(m["who"] or m["nokeylog"] or m["silent"])
        elif m["side"] == ours and int(m["of"]):
            again[m["case"]] = (int(m["n"]), int(m["of"]))
    return who, again


def read_images(files, base, bad):
    """({name: [image and digest...]}, commits, run ids) of the jobs' images.txt."""
    used, commits, runs = {}, set(), set()
    for path in files:
        try:
            for line in read_text(path).splitlines():
                m = IMAGE.fullmatch(line)
                if m:
                    used.setdefault(m["name"], set()).add(m["image"].split("@")[0] + "@" + m["digest"])
                elif re.fullmatch(r"commit\t[0-9a-f]{40}", line):
                    commits.add(line[7:])
                elif re.fullmatch(r"run\t[0-9]{1,20}", line):
                    runs.add(line[4:])
                else:
                    raise ValueError("a line that names no image")
        except (OSError, ValueError) as e:
            bad.append((os.path.relpath(path, base), str(e)))
    return {n: sorted(v) for n, v in sorted(used.items())}, commits, runs


def collect(base):
    """({(image, peer, role): {case: [(run, verdict)...]}}, refused peers, environment reasons, requests sent again, what the
    images.txt files say, refused files). A run is one directory of results: a job started again leaves another."""
    found, refused_peers, env, resent, bad = {}, {}, {}, {}, []
    files = [os.path.join(d, f) for d, _, fs in os.walk(base) for f in fs]
    for path in sorted((f for f in files if RESULT.fullmatch(os.path.basename(f))), key=order):
        m = RESULT.fullmatch(os.path.basename(path))
        try:
            server, client, cells = verdicts(path)
            image = next((i for i, n in OURS.items() if n == (server if m["role"] == "server" else client)), None)
            if image is None or m["peer"] != (client if m["role"] == "server" else server):
                raise ValueError("the pair is not the file name's")
            if m["again"] and list(cells) != [m["case"]]:
                raise ValueError("the case is not the file name's")
        except (OSError, ValueError, RecursionError) as e:
            bad.append((os.path.relpath(path, base), type(e).__name__ if isinstance(e, RecursionError) else str(e))); continue
        key = (image, m["peer"], m["role"])
        side = path[:-len(".json")]
        try:
            who, again = read_notes(side + ".notes.txt", m["role"])
        except (OSError, ValueError) as e:
            who, again = {}, {}; bad.append((os.path.relpath(side, base) + ".notes.txt", str(e)))
        for case, verdict in cells.items():
            if verdict == "unsupported" and who.get(case) != {"client" if m["role"] == "server" else "server"}:
                said = who.get(case, set())
                verdict = (OURS_127 if m["role"] in said else SILENT if said == {"nokeylog", "silent"} and m["role"] == "server"
                           else NOT_JUDGED if said in ({"nokeylog"}, {"nokeylog", "silent"}) else UNKNOWN_127)
            found.setdefault(key, {}).setdefault(case, []).append((os.path.dirname(path), verdict))
            if case in again:
                resent.setdefault(key + (case,), []).append(again[case])
        try:
            log = re.sub(r"\x1b\[[0-9;]*m", "", read_text(side + ".runner.log")) if os.path.isfile(side + ".runner.log") else ""
            other = "client" if m["role"] == "server" else "server"
            if re.search(rf"^{re.escape(m['peer'])} {other} not compliant\.\s*$", log, re.M):
                refused_peers[key] = True
            for line in (read_text(side + ".environment.txt") if os.path.isfile(side + ".environment.txt") else "").splitlines():
                pair, _, rest = line.partition(" "); case, _, why = rest.partition(" ")
                if pair == f"{server}_{client}" and case in cells and why:
                    env.setdefault(key + (case,), []).append(plain(why))
        except (OSError, ValueError) as e:
            bad.append((os.path.relpath(side, base) + ".*", str(e)))
    return found, refused_peers, env, resent, read_images([f for f in sorted(files) if os.path.basename(f) == "images.txt"], base, bad), bad


def judge(seen, refused, expected_repeats):
    """The status, the text of the table and the counts of one cell from all its verdicts, [(run, verdict)...]."""
    got = [v for _, v in seen if v is not None]
    red, green, total = got.count("failed"), got.count("succeeded"), len(got)
    ours, unknown = got.count(OURS_127), got.count(UNKNOWN_127)
    lost = 0
    for run in {r for r, _ in seen}:   # each run by itself: the verdicts of another do not stand for its lost repeats
        all_, there = [v for r, v in seen if r == run], [v for r, v in seen if r == run and v is not None]
        # a wide cell red at first was to run that often again
        lost += max(len(all_) - len(there), 1 + expected_repeats - len(there) if expected_repeats and "failed" in there else 0)
    if ours or unknown:
        status, text = "our exit 127", f"{ours}/{total} our exit 127" if ours else f"{unknown}/{total} unsupported, reason unknown"
    elif NOT_JUDGED in got:
        status, text = "not judged", f"{got.count(NOT_JUDGED)}/{total} not judged: no key log"
    elif not got:
        status = "not compliant" if refused else "MISSING"
        text = status
    elif green == total:
        status, text = "green", "✓"
    elif red:
        status, text = ("red" if red == total else "flaky"), f"{red}/{total} red"
    elif green:
        status, text = "flaky", f"{total - green}/{total} unsupported"
    else:
        status, text = "unsupported", "? (sent no packet)" if SILENT in got else "?"
    if lost and got:
        text += f" ({lost} lost)"
    return {"status": status, "text": text, "red": red, "green": green, "verdicts": total, "lost": lost if got else 0}


def key_of(c):
    return (c["image"], c["peer"], c["role"], c["case"])


def name_of(c):
    ours = OURS[c["image"]]
    return f"{ours}->{c['peer']}:{c['case']}" if c["role"] == "server" else f"{c['peer']}->{ours}:{c['case']}"


def load_baseline(path):
    """{cell key: (status, text)} of an earlier table; ValueError when it is none."""
    d = json.loads(read_text(path))
    if not isinstance(d, dict) or d.get("schema") != SCHEMA or not isinstance(d.get("cells"), list):
        raise ValueError(f"not a table of {SCHEMA}")
    out = {}
    for c in d["cells"]:
        if not isinstance(c, dict) or not all(isinstance(c.get(k), str) for k in ("image", "role", "status")) or c["image"] not in OURS or c.get("role") not in ROLES or c.get("status") not in STATUSES \
                or not all(isinstance(c.get(k), str) and NAME.fullmatch(c[k]) for k in ("peer", "case")) or not isinstance(c.get("text"), str):
            raise ValueError("a cell of it is malformed")
        out[key_of(c)] = (c["status"], plain(c["text"].replace("✓", "green").replace("?", "unsupported"), 40))
    if not out:
        raise ValueError("it has no cells")
    return out


def load_public(path, wt_cases):
    """(whether it is of the webtransport suite, {(server, client, case): verdict}) of a result file of the runner with many
    pairs; ValueError when it is none. The suites share a case name (handshake), so all the names together decide."""
    d = json.loads(read_text(path))
    if not isinstance(d, dict):
        raise ValueError("no object")
    servers, clients, results = d.get("servers"), d.get("clients"), d.get("results")
    if not all(isinstance(x, list) and x for x in (servers, clients, results)):
        raise ValueError("not a result file of the runner")
    for names in (servers, clients):
        if not all(isinstance(x, str) and NAME.fullmatch(x) for x in names) or len(set(names)) != len(names):
            raise ValueError("its implementation names are malformed")
    if len(results) != len(servers) * len(clients):
        raise ValueError("its results are not one list per pair")
    out = {}
    # the runner writes them client by client, and for each client server by server (interop.py, _export_results)
    for (client, server), cells in zip(((c, s) for c in clients for s in servers), results):
        for c in cells if isinstance(cells, list) else [None]:
            name, res = (c.get("name"), c.get("result")) if isinstance(c, dict) else (None, "")
            if not isinstance(name, str) or not NAME.fullmatch(name) or not (res is None or res in VERDICTS):
                raise ValueError("a cell of it is malformed")
            out[(server, client, name)] = res
    cases = {case for _, _, case in out}
    if not cases:
        raise ValueError("it has no cells")
    return cases <= set(wt_cases), out


def load_all_public(paths, wt_cases):
    """{whether webtransport: the verdicts of that suite's file}; ValueError for two files of one suite."""
    out = {}
    for path in paths:
        wt, verdicts_ = load_public(path, wt_cases)
        if wt in out:
            raise ValueError("two files of the same suite")
        out[wt] = verdicts_
    return out


def add_public(cells, public):
    """To each cell with a red verdict: how many implementations pass and fail the same case with the same peer in the results
    of its suite, when they were given. The webtransport suite's file names a peer without our prefix."""
    for c in cells:
        wt = c["peer"].startswith(WT)
        if not c["red"] or wt not in public:
            continue
        peer = c["peer"][len(WT):] if wt else c["peer"]
        # our server's peer is the client: the others are the servers this client was run with
        same = [v for (server, client, case), v in public[wt].items() if case == c["case"] and
                (client == peer and server not in OURS.values() if c["role"] == "server" else
                 server == peer and client not in OURS.values())]
        c["public"] = {"passed": same.count("succeeded"), "failed": same.count("failed")}


def table_text(c):
    """What the table shows of a cell: its verdicts, many datagram requests sent again and, when known, the verdicts of the others."""
    p, a = c.get("public"), c.get("asked_again")
    text = c["text"] + (f" ({a['again']}/{a['files']} asked again)" if a and a["again"] > SHOW_AGAIN * a["files"] else "")
    if not p:
        return text
    return text + (f"; public {p['passed']} pass, {p['failed']} fail" if p["passed"] or p["failed"] else "; public: no verdict")


def compare(cells, base):
    """Each cell whose status changed, as worse, better or other; the cells one side lacks are counted."""
    out = {"worse": [], "better": [], "other": [], "new": 0, "same": 0}
    for c in cells:
        if key_of(c) not in base:
            out["new"] += 1; continue
        was, text = base[key_of(c)]
        if was == c["status"]:
            out["same"] += 1; continue
        now = c["status"]
        kind = "worse" if was == "green" or now in NO_RESULT or (was == "flaky" and now == "red") else \
            "better" if now == "green" or (was == "red" and now == "flaky") else "other"
        out[kind].append({"cell": name_of(c), "was": text, "now": c["text"]})
    out["not_in_this_run"] = len(set(base) - {key_of(c) for c in cells})
    return out


def markdown(t):
    n = t["counts"]
    out = [f"## Interop table, scope {t['scope']}", ""]
    out += [f"Kuicksilver {t['commit'] or 'of an unknown commit'}, QUIC Interop Runner {t['runner'][:12]}; "
            + ", ".join(f"{n[s]} {s}" for s in STATUSES if n[s] or s in ("green", "red", "MISSING")) + f" of {len(t['cells'])} cells.", ""]
    if t["faults"]:
        out += ["**This table is no result**:", ""] + [f"- {x}" for x in t["faults"]] + [""]
    if t["missing_jobs"]:
        out += ["**MISSING**, a role of a job that left no verdict at all: " + ", ".join(f"`{j}`" for j in t["missing_jobs"]), ""]
    if t["missing_cells"]:
        out += [f"**MISSING** in jobs that left other verdicts ({len(t['missing_cells'])}): " + ", ".join(f"`{x}`" for x in t["missing_cells"]), ""]
    by = {key_of(c): c for c in t["cells"]}
    for image, wt in ((i, w) for w in (False, True) for i in OURS):
        peers = [p for p in t["peers"] if p.startswith(WT) == wt]
        cases = list(dict.fromkeys(c["case"] for c in t["cells"] if c["image"] == image and c["peer"] in peers))
        if wt and image == next(iter(OURS)):
            out += ["## WebTransport, the runner's `webtransport` suite", ""]
        for role in ROLES:
            out += [f"### {OURS[image]} as {role}{', WebTransport' if wt else ''}", "", "| case | " + " | ".join(peers) + " |", "|---" * (len(peers) + 1) + "|"]
            for case in cases:
                row = []
                for p in peers:
                    c = by.get((image, p, role, case))
                    row.append(table_text(c) if c else "n/a" if not t["peers"][p][role] else "-")
                out.append(f"| {case} | " + " | ".join(row) + " |")
            out.append("")
    out += ["✓ green; `1/4 red`: one red verdict of four, none is dropped; ? unsupported by the peer; our exit 127: our own endpoint refused the case, "
            "or nobody is known to; not judged: neither side left the key log the runner needs; `? (sent no packet)`: nor did the peer's client send any QUIC packet; n/a: the peer has no such role; "
            "-: the case is not in this peer's list; not compliant: the runner refused the peer's image; `9/200 asked again`: datagram "
            "requests sent again for 200 files, shown above 1 %, none is expected on the simulator's link.", ""]
    if t["public"] and t["public"].get("error"):
        out += [f"**The public results cannot be used**: {t['public']['error']}", ""]
    elif t["public"]:
        out += ["`public 5 pass, 9 fail`: that many other implementations pass and fail the same case with the same peer in the "
                "public runner's results given to this table; unsupported is not counted, and they are not runs with our images.", ""]
    notes = [c for c in t["cells"] if c.get("environment")]
    if notes:
        out += ["### Verdicts that rest on the environment (tools/interop/environment.sh)", ""]
        out += [f"- `{name_of(c)}` ({c['text']}): {len(c['environment'])} of its verdicts: {c['environment'][0]}" for c in notes] + [""]
    if t["refused"]:
        out += ["### Refused result files", ""] + [f"- '{plain(r['file'])}': {plain(r['why'])}" for r in t["refused"]] + [""]
    out += ["### Images", "", "By the digest each job's host had; an image whose tag moved between jobs has several.", ""]
    out += [f"- {n}: " + (", ".join(f"`{x}`" for x in t["images_used"][n]) or "**not recorded**") for n in t["images_used"]] + [""]
    b = t["baseline"]
    if b and b.get("error"):
        out += ["### Baseline", "", f"**The baseline cannot be used**: {b['error']}", ""]
    elif b:
        out += ["### Against the baseline", "", f"{b['same']} cells as before, {b['new']} not in the baseline, {b['not_in_this_run']} of the baseline not in this run.", ""]
        for kind in ("worse", "better", "other"):
            if b[kind]:
                out += [f"{kind.capitalize()} ({len(b[kind])}):", ""] + [f"- `{x['cell']}`: {x['was']} → {x['now']}" for x in b[kind]] + [""]
    return "\n".join(out)


def merge(args):
    expected, roles, images, repeats, basics = plan(args.scope)
    found, refused_peers, env, resent, (used, commits, runs), bad = collect(args.dir)
    usual = [p for p in roles if p not in images]
    cells = []
    for image, peer, role, case in expected:
        key = (image, peer, role)
        c = {"image": image, "peer": peer, "role": role, "case": case}
        c.update(judge(found.get(key, {}).get(case, []), key in refused_peers, 0 if peer in usual else repeats))
        if key + (case,) in env:
            c["environment"] = env[key + (case,)]
        if key + (case,) in resent:   # of its runs the one with the largest share
            n, of = max(resent[key + (case,)], key=lambda x: x[0] / x[1])
            c["asked_again"] = {"again": n, "files": of}
        cells.append(c)
    known = set(expected)
    bad += [(f"{i}-{p}-{r}: {case}", "a cell this scope does not expect") for (i, p, r), cs in sorted(found.items()) for case in cs
            if (i, p, r, case) not in known]
    groups = {}
    for c in cells:
        groups.setdefault((c["image"], c["peer"], c["role"]), []).append(c["status"])
    with open(os.path.join(HERE, "runner.lock"), encoding="utf-8") as f:
        runner = f.read().strip()
    sha, run = args.commit or os.environ.get("GITHUB_SHA", ""), args.run or os.environ.get("GITHUB_RUN_ID", "")
    sha, run = sha or (min(commits) if len(commits) == 1 else ""), run or (min(runs) if len(runs) == 1 else "")
    faults = [f"`{name_of(c)}`: {c['text']}" for c in cells if c["status"] in ("our exit 127", "not judged")]
    faults += [f"`{name_of(c)}` is unsupported, which wide-peers.json does not expect" for c in cells
               if c["status"] == "unsupported" and c["case"] in BASICS and name_of(c) not in basics]
    for (i, p, r), st in groups.items():
        if set(st) == {"unsupported"}:
            faults.append(f"{i} {p}, kuicksilver as {r}: every cell is unsupported")
        elif "not compliant" in st:
            faults.append(f"{i} {p}, kuicksilver as {r}: the runner refused the peer's image, {st.count('not compliant')} cells without a verdict")
    if len(commits | ({sha} if sha else set())) > 1:
        faults.append("the results are of different commits: " + ", ".join(sorted(commits | ({sha} if sha else set()))))
    table = {"schema": SCHEMA, "scope": args.scope, "commit": sha if re.fullmatch(r"[0-9a-f]{40}", sha) else None,
             "run": int(run) if run.isdigit() else None, "runner": runner, "images": images,
             "images_used": {n: used.get(n, []) for n in [SIM, *OURS.values(), *roles]}, "faults": faults, "peers": roles,
             "counts": {s: sum(c["status"] == s for c in cells) for s in STATUSES},
             "missing_jobs": [f"{i} {p}, kuicksilver as {r}" for (i, p, r), st in groups.items() if set(st) == {"MISSING"}],
             "missing_cells": [name_of(c) for c in cells if c["status"] == "MISSING" and set(groups[key_of(c)[:3]]) != {"MISSING"}],
             "cells": cells, "refused": [{"file": f, "why": w} for f, w in bad], "baseline": None, "public": None}
    unusable = False
    if args.public:
        try:
            add_public(cells, load_all_public(args.public, matrix_lists()["KSL_INTEROP_WT_CASES"].split(",")))
            table["public"] = {"red_cells": sum("public" in c for c in cells)}
        except (OSError, ValueError, RecursionError) as e:
            table["public"], unusable = {"error": plain(getattr(e, "strerror", None) or str(e))}, True
    if args.baseline:
        try:
            table["baseline"] = compare(cells, load_baseline(args.baseline))
        except (OSError, ValueError, RecursionError) as e:
            table["baseline"], unusable = {"error": plain(getattr(e, "strerror", None) or str(e))}, True   # an OSError's text has the path
    with open(args.json, "w", encoding="utf-8") as f:
        f.write(json.dumps(table, indent=1, ensure_ascii=False) + "\n")
    with open(args.markdown, "w", encoding="utf-8") as f:
        f.write(markdown(table) + "\n")
    n = table["counts"]
    print("interop table: " + ", ".join(f"{n[s]} {s}" for s in STATUSES) + f"; {len(bad)} refused"
          + (f"; baseline: {table['baseline'].get('error') or str(len(table['baseline']['worse'])) + ' worse'}" if args.baseline else "")
          + (f"; public results: {table['public'].get('error') or str(table['public']['red_cells']) + ' red cells looked up'}" if args.public else ""))
    for j in table["missing_jobs"] + table["missing_cells"]:
        print(f"MISSING: {j}")
    for x in faults:
        print(f"NO RESULT: {x}")
    return 1 if n["MISSING"] or faults or unusable else 0


def baseline_kind(value):
    if value == "":
        print("none")
    elif re.fullmatch(r"[0-9]{1,20}", value):
        print(f"run {value}")
    elif re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._/-]*", value) and ".." not in value.split("/") and os.path.isfile(os.path.join(ROOT, value)):
        print(f"file {value}")
    else:
        print("merge-results: the baseline is neither a run id nor a file of the repository", file=sys.stderr); return 2
    return 0


def main(a):
    if len(a) == 2 and a[0] == "--red-cases":
        print("\n".join(c for c, v in verdicts(a[1])[2].items() if v == "failed")); return 0
    if len(a) == 2 and a[0] == "--baseline-kind":
        return baseline_kind(a[1])
    p = argparse.ArgumentParser(usage=__doc__.replace("%", "%%"), add_help=False, allow_abbrev=False)
    p.add_argument("--scope", choices=("wide", "all"), required=True)
    p.add_argument("--in", dest="dir", required=True)
    p.add_argument("--json", required=True)
    p.add_argument("--markdown", required=True)
    p.add_argument("--baseline")
    p.add_argument("--public", action="append")
    p.add_argument("--commit")
    p.add_argument("--run")
    args = p.parse_args(a)
    if args.commit is not None and not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        p.error("--commit takes 40 hex digits")
    if args.run is not None and not re.fullmatch(r"[0-9]{1,20}", args.run):
        p.error("--run takes a run id, digits")
    return merge(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
