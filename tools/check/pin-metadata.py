#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""Pins a SHA-256 next to the PGP signature of every signed .pom and .module in gradle/verification-metadata.xml.

Why: Gradle fetches the .asc of a metadata file through a cache key that differs from the one it stored the file under
when the metadata comes from its descriptor cache, and it takes a signature it could not fetch (no network, --offline,
a 429 or 5xx, a cached 404, a repository not in the read-only cache) as "unsigned" without a word. An unsigned file
needs a checksum, a signed group has none, and the build fails with "checksum is missing from verification metadata"
on .pom and .module files only (runs 47201334437, 48373054716, 48644146020). With the SHA-256 pinned, a missing
signature is not fatal and the checksum decides; a signature that is there is still checked too.

Input: the dry-run files `--write-verification-metadata sha256 --dry-run` wrote (CONTRIBUTING.md, "Dependency
verification"), which list every artifact the run resolved with its SHA-256. A .pom or .module the metadata file does
not name yet is pinned when the Gradle cache holds it under the directory its SHA-1 names, every cached copy has the
dry-run's SHA-256, and its .asc is cached next to it (a file without one is unsigned, and the regular update already
gave it a checksum). The value is the one the strict check afterwards verifies together with the signature.
Usage: pin-metadata.py [--cache <files-2.1>] <verification-metadata.xml> <dry-run.xml>...
Exit status: 0 (prints what it pinned and what it left out); 1 when two dry-runs or a cached copy disagree; 2 on a
usage error or a metadata file it cannot parse.
"""
import hashlib
import os
import re
import sys

COMPONENT = re.compile(r'(      <component group="([^"]+)" name="([^"]+)" version="([^"]+)">\n)(.*?)(      </component>\n)', re.S)
ARTIFACT = re.compile(r'         <artifact name="([^"]+)">\n.*?         </artifact>\n', re.S)
DRY_ARTIFACT = re.compile(r'<artifact name="([^"]+)">\s*<sha256 value="([0-9a-f]{64})"')
ORIGIN = 'origin="Gradle cache, PGP signature verified" reason="Metadata: kept when its signature cannot be fetched"'


def digest(path, algo):
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def cached(cache, gav, name):
    base = os.path.join(cache, *gav)
    if not os.path.isdir(base):
        return []
    return [os.path.join(base, d, name) for d in sorted(os.listdir(base)) if os.path.isfile(os.path.join(base, d, name))]


def parse_components(text, where):
    try:
        head, rest = text.split("   <components>\n", 1)
        body, tail = rest.split("   </components>\n", 1)
    except ValueError:
        sys.exit(f"pin-metadata: {where}: no <components> section")
    components, seen = {}, []
    for m in COMPONENT.finditer(body):
        artifacts = {a.group(1): a.group(0) for a in ARTIFACT.finditer(m.group(5))}
        if "".join(artifacts.values()) != m.group(5):
            sys.exit(f"pin-metadata: {where}: unexpected content in {m.group(2)}:{m.group(3)}:{m.group(4)}")
        components[(m.group(2), m.group(3), m.group(4))] = artifacts
        seen.append(m.group(0))
    if "".join(seen) != body:
        sys.exit(f"pin-metadata: {where}: unexpected content between components")
    return head, components, tail


def main(argv):
    cache = os.path.expanduser("~/.gradle/caches/modules-2/files-2.1")
    if argv[:1] == ["--cache"] and len(argv) > 1:
        cache, argv = argv[1], argv[2:]
    if len(argv) < 2 or any(a.startswith("-") for a in argv):
        print(__doc__.split("Usage: ")[1].split("\n")[0], file=sys.stderr)
        return 2
    meta, dry_runs = argv[0], argv[1:]
    head, components, tail = parse_components(open(meta, encoding="utf-8").read(), meta)
    wanted, bad = {}, []
    for d in dry_runs:
        for m in COMPONENT.finditer(open(d, encoding="utf-8").read()):
            gav = (m.group(2), m.group(3), m.group(4))
            for name, sha in DRY_ARTIFACT.findall(m.group(5)):
                if name.endswith((".pom", ".module")) and wanted.setdefault((gav, name), sha) != sha:
                    bad.append(f"{':'.join(gav)} {name}: the dry-runs disagree")
    pinned, left = [], []
    for (gav, name), sha in sorted(wanted.items()):
        if name in components.get(gav, {}):
            continue
        where = f"{':'.join(gav)} {name}"
        files = cached(cache, gav, name)
        if not files:
            left.append(f"{where}: not in the Gradle cache")
            continue
        wrong = [f for f in files if digest(f, "sha1").lstrip("0") != os.path.basename(os.path.dirname(f)).lstrip("0")
                 or digest(f, "sha256") != sha]
        if wrong:
            bad.append(f"{where}: cached copy {wrong[0]} is not the file the dry-run hashed")
            continue
        if not cached(cache, gav, name + ".asc"):
            left.append(f"{where}: no cached signature (unsigned files get their checksum from the regular update)")
            continue
        components.setdefault(gav, {})[name] = (f'         <artifact name="{name}">\n'
                                               f'            <sha256 value="{sha}" {ORIGIN}/>\n'
                                               f'         </artifact>\n')
        pinned.append(where)
    if bad:
        for b in bad:
            print(f"pin-metadata: {b}", file=sys.stderr)
        return 1
    out = [head, "   <components>\n"]
    for gav in sorted(components):
        out.append(f'      <component group="{gav[0]}" name="{gav[1]}" version="{gav[2]}">\n')
        out.extend(components[gav][a] for a in sorted(components[gav]))
        out.append("      </component>\n")
    out += ["   </components>\n", tail]
    with open(meta, "w", encoding="utf-8") as f:
        f.write("".join(out))
    for p in pinned:
        print(f"pinned: {p}")
    for p in left:
        print(f"left out: {p}")
    print(f"pin-metadata: {len(pinned)} pinned, {len(left)} left out")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
