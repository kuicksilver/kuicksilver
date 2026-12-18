#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""Fails when the published BOM and the publication it belongs to disagree.

Reads a local Maven repository's io/kuicksilver directory (publishToMavenLocal -Dmaven.repo.local=..., or
build/release/m2/io/kuicksilver of tools/release/local-release.sh). Every artifactId with a POM at the version, other
than kuicksilver-bom itself, must be a constraint of kuicksilver-bom's POM (<dependencyManagement>, groupId io.kuicksilver,
that version), and the POM may name nothing else: a Maven consumer imports the BOM and then depends on
kuicksilver-<m>-jvm (the root artifact is the metadata jar), so a missing platform artifact leaves its version unmanaged
("dependencies.dependency.version is missing"), and a name that is not published is a dangling constraint. The BOM's
Gradle module metadata (.module) must constrain the same set, in each of its variants, at the same version.
Exit 1 on a difference, 2 on a usage error (no BOM, no version, several versions and none given).
Usage: bom-coverage.py <repository>/io/kuicksilver [version]
"""
import json
import os
import sys
import xml.etree.ElementTree as ET

GROUP = "io.kuicksilver"
BOM = "kuicksilver-bom"
NS = {"m": "http://maven.apache.org/POM/4.0.0"}


def pom_constraints(path):
    """(groupId, artifactId, version, [other elements]) of each <dependencyManagement> entry."""
    root = ET.parse(path).getroot()
    out = []
    for d in root.findall("m:dependencyManagement/m:dependencies/m:dependency", NS):
        g, a, v = ((d.findtext(f"m:{k}", default="", namespaces=NS) or "").strip() for k in ("groupId", "artifactId", "version"))
        # a type, classifier or scope would make the entry manage another artifact than the plain one (or import it)
        other = sorted(e.tag.split("}")[-1] for e in d if e.tag.split("}")[-1] not in ("groupId", "artifactId", "version"))
        out.append((g, a, v, other))
    return out


def main(argv):
    if not 1 <= len(argv) <= 2:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    top = argv[0]
    bom_dir = os.path.join(top, BOM)
    if not os.path.isdir(bom_dir):
        print(f"bom-coverage: no {BOM} in {top}", file=sys.stderr)
        return 2
    if len(argv) == 2:
        version = argv[1]
    else:
        versions = sorted(v for v in os.listdir(bom_dir) if os.path.isdir(os.path.join(bom_dir, v)))
        if len(versions) != 1:
            print(f"bom-coverage: {bom_dir} holds {versions or 'no version'}: name the version", file=sys.stderr)
            return 2
        version = versions[0]
    pom = os.path.join(bom_dir, version, f"{BOM}-{version}.pom")
    if not os.path.isfile(pom):
        print(f"bom-coverage: no {pom}", file=sys.stderr)
        return 2
    published = sorted(a for a in os.listdir(top)
                       if a != BOM and os.path.isfile(os.path.join(top, a, version, f"{a}-{version}.pom")))
    fails = []
    entries = pom_constraints(pom)
    for g, a, v, other in entries:
        if other:
            fails.append(f"the BOM POM entry {a} has {', '.join(other)}: only groupId, artifactId and version are expected")
        if g != GROUP:
            fails.append(f"the BOM POM constrains {g}:{a}, outside {GROUP}")
        if v != version:
            fails.append(f"the BOM POM constrains {a} at {v or '(no version)'}, not {version}")
    named = sorted(e[1] for e in entries)
    dups = sorted({a for a in named if named.count(a) > 1})
    fails += [f"the BOM POM names {a} more than once" for a in dups]
    fails += [f"published but not in the BOM POM: {a}" for a in published if a not in named]
    fails += [f"in the BOM POM but not published at {version}: {a}" for a in sorted(set(named)) if a not in published]
    module = os.path.join(bom_dir, version, f"{BOM}-{version}.module")
    if os.path.isfile(module):
        with open(module, encoding="utf-8") as fh:
            variants = json.load(fh).get("variants", [])
        names = sorted(var.get("name", "") for var in variants)
        if names != ["apiElements", "runtimeElements"]:
            fails.append(f"the BOM .module has the variants {names}, not apiElements and runtimeElements")
        for var in variants:
            cs = var.get("dependencyConstraints", [])
            got = sorted(c.get("module", "") for c in cs if c.get("group") == GROUP)
            fails += [f"the BOM .module variant {var.get('name')} names {a} more than once" for a in sorted({a for a in got if got.count(a) > 1})]
            got = sorted(set(got))
            fails += [f"the BOM .module variant {var.get('name')} constrains {c.get('group')}:{c.get('module')}, outside {GROUP}"
                      for c in cs if c.get("group") != GROUP]
            fails += [f"the BOM .module variant {var.get('name')} constrains {c.get('module')} at "
                      f"{c.get('version', {}).get('requires')}, not {version}"
                      for c in cs if c.get("version", {}).get("requires") != version]
            if got != published:
                miss = [a for a in published if a not in got]
                extra = [a for a in got if a not in published]
                fails.append(f"the BOM .module variant {var.get('name')} differs from the publication: missing {miss}, not published {extra}")
    else:
        fails.append(f"no {module}")
    for f in fails:
        print(f"FAIL: {f}")
    print(f"bom-coverage: {version}: {len(published)} published artifacts, {len(named)} BOM constraints"
          + (f", {len(fails)} problems" if fails else ", all covered"))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
