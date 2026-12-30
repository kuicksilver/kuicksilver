#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""Merges the results of many run-local.sh runs (one job per image and peer) into one table, as Markdown and as JSON.

Usage: merge-results.py --scope wide|all --in DIR --json FILE --markdown FILE [--baseline FILE] [--public FILE]...
         DIR: the jobs' result files (<peer>-<role>.json, their -rerun and -repeat files, *.runner.log and
         *.environment.txt), in any directories. The peers and cases expected are those of tools/ci/matrix.sh, the roles
         and images those of tools/interop/wide-peers.json. FILE of --baseline: the JSON table of an earlier run.
         FILE of --public: a result file of the public QUIC Interop Runner (many servers, many clients). Beside each cell
         with a red verdict it prints how many implementations pass and fail that case against the same peer there, the
         peer with itself included, ours not. Never downloaded here. The public runner keeps its webtransport suite in
         a result file of its own: give both. Each says itself which suite it is, by its cases.
         Exit 0; 1 when an expected cell is MISSING or the baseline or the public file cannot be used (both files are
         written all the same).
       merge-results.py --red-cases RESULT.json
         the cases of one result file that failed, one per line (run-local.sh repeats them)
       merge-results.py --baseline-kind VALUE
         "none", "run <id>" (digits) or "file <path>" (a path of the repository) for the workflow's input; exit 2 otherwise

A cell is one case of one pair with one image of ours. All its verdicts count, the first run's, its reruns' and those of a
job started again; none replaces another:
  ✓                every verdict green
  1/4 red          one red verdict of four; 4/4 red: red each time. "(2 lost)": two repeats left no verdict
  ?                unsupported by either side, as the runner reports it
  n/a              the peer has no such role; never green or red, and not counted
  not compliant    the runner refused the peer's image (it does not answer an unknown case with exit 127): no verdict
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
STATUSES = ("green", "red", "flaky", "unsupported", "not compliant", "MISSING")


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
    """The expected cells in order, [(image, peer, role, case)], with the peers' roles and the images."""
    m = matrix_lists()
    with open(os.environ.get("KSL_WIDE_PEERS") or os.path.join(HERE, "wide-peers.json"), encoding="utf-8") as f:
        lock = json.load(f)["peers"]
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
    return cells, roles, {p: lock[p]["image"] for p in roles if p in lock}, int(m["KSL_INTEROP_WIDE_REPEATS"])


def order(path):
    """First runs, then reruns, then repeats, each by number."""
    m = RESULT.fullmatch(os.path.basename(path))
    return (os.path.dirname(path), {None: 0, "rerun": 1, "repeat": 2}[m["again"]], int(m["n"] or 1) if m["again"] else 0, os.path.basename(path))


def collect(base):
    """({(image, peer, role): {case: [verdict...]}}, refused peers, environment reasons, refused files)."""
    found, refused_peers, env, bad = {}, {}, {}, []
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
        for case, verdict in cells.items():
            found.setdefault(key, {}).setdefault(case, []).append(verdict)
        side = path[:-len(".json")]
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
    return found, refused_peers, env, bad


def judge(seen, refused, expected_repeats):
    """The status, the text of the table and the counts of one cell from all its verdicts."""
    got = [v for v in seen if v is not None]
    red, green, total = got.count("failed"), got.count("succeeded"), len(got)
    lost = max(0, len(seen) - total)
    if red and expected_repeats:   # a wide cell red at first was to run that often again
        lost = max(lost, 1 + expected_repeats - total)
    if not got:
        status = "not compliant" if refused else "MISSING"
        text = status
    elif green == total:
        status, text = "green", "✓"
    elif red:
        status, text = ("red" if red == total else "flaky"), f"{red}/{total} red"
    elif green:
        status, text = "flaky", f"{total - green}/{total} unsupported"
    else:
        status, text = "unsupported", "?"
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
        if not isinstance(c, dict) or c.get("image") not in OURS or c.get("role") not in ROLES or c.get("status") not in STATUSES \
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
    """What the table shows of a cell: its verdicts and, when known, those of the others."""
    p = c.get("public")
    if not p:
        return c["text"]
    return c["text"] + (f"; public {p['passed']} pass, {p['failed']} fail" if p["passed"] or p["failed"] else "; public: no verdict")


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
        kind = "worse" if was == "green" or now == "MISSING" or (was == "flaky" and now == "red") else \
            "better" if now == "green" or (was == "red" and now == "flaky") else "other"
        out[kind].append({"cell": name_of(c), "was": text, "now": c["text"]})
    out["not_in_this_run"] = len(set(base) - {key_of(c) for c in cells})
    return out


def markdown(t):
    n = t["counts"]
    out = [f"## Interop table, scope {t['scope']}", ""]
    out += [f"Kuicksilver {t['commit'] or 'of an unknown commit'}, QUIC Interop Runner {t['runner'][:12]}; "
            + ", ".join(f"{n[s]} {s}" for s in STATUSES if n[s] or s in ("green", "red", "MISSING")) + f" of {len(t['cells'])} cells.", ""]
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
    out += ["✓ green; `1/4 red`: one red verdict of four, none is dropped; ? unsupported by either side; n/a: the peer has no such role; "
            "-: the case is not in this peer's list; not compliant: the runner refused the peer's image.", ""]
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
    expected, roles, images, repeats = plan(args.scope)
    found, refused_peers, env, bad = collect(args.dir)
    usual = [p for p in roles if p not in images]
    cells = []
    for image, peer, role, case in expected:
        key = (image, peer, role)
        c = {"image": image, "peer": peer, "role": role, "case": case}
        c.update(judge(found.get(key, {}).get(case, []), key in refused_peers, 0 if peer in usual else repeats))
        if key + (case,) in env:
            c["environment"] = env[key + (case,)]
        cells.append(c)
    known = set(expected)
    bad += [(f"{i}-{p}-{r}: {case}", "a cell this scope does not expect") for (i, p, r), cs in sorted(found.items()) for case in cs
            if (i, p, r, case) not in known]
    groups = {}
    for c in cells:
        groups.setdefault((c["image"], c["peer"], c["role"]), []).append(c["status"])
    with open(os.path.join(HERE, "runner.lock"), encoding="utf-8") as f:
        runner = f.read().strip()
    sha, run = os.environ.get("GITHUB_SHA", ""), os.environ.get("GITHUB_RUN_ID", "")
    table = {"schema": SCHEMA, "scope": args.scope, "commit": sha if re.fullmatch(r"[0-9a-f]{40}", sha) else None,
             "run": int(run) if run.isdigit() else None, "runner": runner, "images": images, "peers": roles,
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
    return 1 if n["MISSING"] or unusable else 0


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
    p = argparse.ArgumentParser(usage=__doc__, add_help=False, allow_abbrev=False)
    p.add_argument("--scope", choices=("wide", "all"), required=True)
    p.add_argument("--in", dest="dir", required=True)
    p.add_argument("--json", required=True)
    p.add_argument("--markdown", required=True)
    p.add_argument("--baseline")
    p.add_argument("--public", action="append")
    return merge(p.parse_args(a))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
