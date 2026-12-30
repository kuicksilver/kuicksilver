#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""The peers of the wide interop scope, tools/interop/wide-peers.json: image by digest, role, URL.

Usage: wide-peers.py check [ROOT]
         the file is well formed (every image name:tag@sha256:<digest>, every role server, client or both), its peers are
         KSL_INTEROP_WIDE_PEERS of tools/ci/matrix.sh and the peers of the interop-wide job of .github/workflows/build.yml,
         none of them is one of the usual peers (KSL_INTEROP_PEERS), and the usual interop job runs those; exit 1 otherwise
       wide-peers.py register quic|webtransport IMPLEMENTATIONS.json [--usual "PEER PEER..."]
         writes that suite's peers over the entries of the runner's list (run-local.sh --wide, in the runner's checkout); with
         --usual, names on stderr each implementation of the list that neither scope has
       wide-peers.py has-role PEER server|client
         exit 0 when the peer has that role, 1 when it has not, 2 for a peer the file does not have
       wide-peers.py list [quic|webtransport]
         the peers, or those of one of the runner's suites, one per line: wt-<name> is a peer of webtransport, any other of quic
       wide-peers.py refresh [--dry-run] [PEER...]
         asks the registry what each image's tag names now and writes that digest (and the platforms of a multi-platform
         image) into the file; prints every change. Exit 1 when an image cannot be read: its pin stays. Needs the docker
         CLI (KSL_DOCKER, as peer-images.sh), pulls nothing.
The file's unsupported_basics names the only cells of handshake and transfer that may be "unsupported" (merge-results.py).
KSL_WIDE_PEERS names another file than tools/interop/wide-peers.json (tests).
"""
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
IMAGE = re.compile(r"([a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+)@sha256:([0-9a-f]{64})")
URL = re.compile(r"https://[A-Za-z0-9._~/%-]+")
BASIC = re.compile(r"(kuicksilver(?:-native)?->(?P<client>[a-z0-9-]+)|(?P<server>[a-z0-9-]+)->kuicksilver(?:-native)?):(?:handshake|transfer)")
PLATFORM = re.compile(r"linux/[a-z0-9]+")
ROLES = ("server", "client", "both")
SUITES = ("quic", "webtransport")
WT = "wt-"


def lock_file():
    return os.environ.get("KSL_WIDE_PEERS") or os.path.join(HERE, "wide-peers.json")


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def problems(lock):
    """What is wrong with the lock's own form."""
    peers = lock.get("peers") if isinstance(lock, dict) else None
    if not isinstance(peers, dict) or not peers:
        return ["no peers"]
    out = []
    for name, p in peers.items():
        if not NAME.fullmatch(name):
            out.append(f"peer name {name!r} is not lower-case words joined by '-'")
        if not isinstance(p, dict):
            out.append(f"{name}: not an object"); continue
        if not IMAGE.fullmatch(str(p.get("image"))):
            out.append(f"{name}: image not pinned as name:tag@sha256:<64 hex digits>: {p.get('image')}")
        if p.get("role") not in ROLES:
            out.append(f"{name}: role {p.get('role')!r} is none of {', '.join(ROLES)}")
        if not URL.fullmatch(str(p.get("url"))):
            out.append(f"{name}: url {p.get('url')!r} is no https URL")
        pl = p.get("platforms")
        if not isinstance(pl, list) or not pl or not all(PLATFORM.fullmatch(str(x)) for x in pl):
            out.append(f"{name}: platforms {pl!r} is no list of linux/<arch>")
    basics = lock.get("unsupported_basics", [])
    for cell in basics if isinstance(basics, list) else [basics]:
        m = BASIC.fullmatch(cell) if isinstance(cell, str) else None
        peer = m and peers.get(m["client"] or m["server"])
        if not isinstance(peer, dict) or peer.get("role") not in ("both", "client" if m["client"] else "server"):
            out.append(f"unsupported_basics: {cell!r} is no handshake or transfer cell of a peer")
    return out


def shell_list(text, name):
    m = re.search(rf'^{name}="([^"]*)"', text, re.M)
    return m.group(1).split() if m else None


def job_peers(text, job):
    """The `peer: [...]` list of a job of the workflow (its block ends at the next line indented like the job)."""
    m = re.search(rf"^  {job}:\n((?:(?:    .*)?\n)+)", text, re.M)
    p = re.search(r"^        peer: \[([^\]]*)\]", m.group(1), re.M) if m else None
    return [x.strip() for x in p.group(1).split(",")] if p else None


def check(root):
    def read(*parts):
        with open(os.path.join(root, *parts), encoding="utf-8") as f:
            return f.read()
    try:
        lock = json.loads(read("tools", "interop", "wide-peers.json"))
        sh, yml = read("tools", "ci", "matrix.sh"), read(".github", "workflows", "build.yml")
    except (OSError, ValueError) as e:
        print(f"wide-peers: {e}"); return 1
    bad = problems(lock)
    if bad != ["no peers"]:
        have = sorted(lock["peers"])
        usual, wide = shell_list(sh, "KSL_INTEROP_PEERS"), shell_list(sh, "KSL_INTEROP_WIDE_PEERS")
        for what, got, want in (("KSL_INTEROP_WIDE_PEERS (tools/ci/matrix.sh)", wide, have),
                                ("the interop-wide job's peers (build.yml)", job_peers(yml, "interop-wide"), have),
                                ("the interop job's peers (build.yml), against KSL_INTEROP_PEERS", job_peers(yml, "interop"), sorted(usual or []))):
            if got is None:
                bad.append(f"{what}: not found")
            elif sorted(got) != want:
                bad.append(f"{what}: {' '.join(sorted(got))}; expected {' '.join(want)}")
        for p in have:
            if p in (usual or []):
                bad.append(f"{p} is a usual peer (KSL_INTEROP_PEERS) too: a peer is in one scope")
    for b in bad:
        print(f"wide-peers: {b}")
    if not bad:
        print(f"wide-peers: {len(lock['peers'])} peers, pinned by digest; matrix.sh and build.yml name the same")
    return 1 if bad else 0


def loaded():
    lock = load(lock_file())
    bad = problems(lock)
    if bad:
        sys.exit(f"wide-peers: {lock_file()}: " + "; ".join(bad))
    return lock


def of_suite(peers, suite):
    return {n: p for n, p in peers.items() if n.startswith(WT) == (suite == "webtransport")}


def register(suite, path, usual):
    peers, impls = of_suite(loaded()["peers"], suite), load(path)
    for name, p in peers.items():
        impls[name] = {k: p[k] for k in ("image", "url", "role")}
    if usual is not None:
        for name in impls:
            if name not in peers and WT + name not in peers and name not in usual and not name.startswith("kuicksilver"):
                print(f"wide-peers: the runner lists {name!r}, which no scope runs (tools/interop/wide-peers.json)", file=sys.stderr)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(impls, f, indent=2)
    return 0


def has_role(peer, role):
    peers = loaded()["peers"]
    if peer not in peers or role not in ("server", "client"):
        print(f"wide-peers: no peer {peer!r} with a role {role!r} to look up", file=sys.stderr); return 2
    return 0 if peers[peer]["role"] in (role, "both") else 1


def registry(tag):
    """(digest, platforms or None) of what a tag names: the digest of an image is the SHA-256 of its raw manifest."""
    r = subprocess.run([os.environ.get("KSL_DOCKER") or "docker", "buildx", "imagetools", "inspect", "--raw", tag], capture_output=True)
    if r.returncode != 0:
        raise ValueError((r.stderr.decode("utf-8", "replace").strip().splitlines() or ["docker failed"])[-1])
    d = json.loads(r.stdout)
    if not isinstance(d, dict) or d.get("schemaVersion") != 2 or not ("manifests" in d or "layers" in d):
        raise ValueError("the answer is no image manifest")
    found = None
    if isinstance(d.get("manifests"), list):
        pl = [m.get("platform") for m in d["manifests"] if isinstance(m, dict)]
        found = sorted({"linux/" + str(x.get("architecture")) for x in pl if isinstance(x, dict) and x.get("os") == "linux"})
    return hashlib.sha256(r.stdout).hexdigest(), found


def refresh(names, dry):
    lock = loaded()
    unknown = [n for n in names if n not in lock["peers"]]
    if unknown:
        print(f"wide-peers: no such peer: {' '.join(unknown)}", file=sys.stderr); return 2
    rc = changed = 0
    for name in names or list(lock["peers"]):
        p = lock["peers"][name]
        tag, old = IMAGE.fullmatch(p["image"]).groups()
        try:
            new, found = registry(tag)
        except (OSError, ValueError) as e:
            print(f"{name}: {tag}: cannot be read, the pin stays: {e}", file=sys.stderr); rc = 1; continue
        if new == old:
            print(f"{name}: {tag}: unchanged"); continue
        changed += 1
        print(f"{name}: {tag}: {old[:12]} -> {new[:12]}")
        p["image"] = f"{tag}@sha256:{new}"
        if found:
            p["platforms"] = found
    bad = problems(lock)
    if bad:
        print("wide-peers: not written: " + "; ".join(bad), file=sys.stderr); return 1
    if changed and not dry:
        with open(lock_file(), "w", encoding="utf-8") as f:
            f.write(json.dumps(lock, indent=2, ensure_ascii=False) + "\n")
    return rc


def main(a):
    if a[:1] == ["check"] and len(a) <= 2:
        return check(a[1] if len(a) == 2 else os.path.dirname(os.path.dirname(HERE)))
    if a[:1] == ["register"] and a[1:2] and a[1] in SUITES and (len(a) == 3 or (len(a) == 5 and a[3] == "--usual")):
        return register(a[1], a[2], a[4].split() if len(a) == 5 else None)
    if a[:1] == ["has-role"] and len(a) == 3:
        return has_role(a[1], a[2])
    if a == ["list"]:
        print("\n".join(loaded()["peers"])); return 0
    if a[:1] == ["list"] and len(a) == 2 and a[1] in SUITES:
        print("\n".join(of_suite(loaded()["peers"], a[1]))); return 0
    if a[:1] == ["refresh"]:
        rest = [x for x in a[1:] if x != "--dry-run"]
        if not any(x.startswith("-") for x in rest):
            return refresh(rest, "--dry-run" in a)
    print(__doc__, file=sys.stderr); return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
