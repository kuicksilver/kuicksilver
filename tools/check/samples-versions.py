#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""The samples take their versions from their own catalogs, and those agree with the repository's build.

Each sample (samples/<name>/settings.gradle.kts) is a build of its own that a reader may copy out of the repository and
build alone, from Maven Central or Maven Local: so its versions live in its own catalog, samples/<name>/gradle/
libs.versions.toml, which Gradle imports as `libs`, and nothing of the sample reads a file of the repository outside it.
What a sample shares with the repository's build is kept equal here:
  versions   a [versions] entry whose name the repository's gradle/libs.versions.toml has: the same value;
  library    a [libraries] entry whose module the repository's catalog has: the same version, or whose module a build
             file of the repository pins with a literal coordinate (a version floor of settings.gradle.kts or
             build-logic): that version;
  literal    a version written in a sample's build or settings script ("group:name:1.2", `version "1.2"`) and not
             taken from its catalog: a finding unless tools/check/samples-versions.allow lists it
             (`<file> | <group:name> | <reason>`); a reason `mirror of <file>` makes it a floor of that repository file,
             whose version it must have; an allow line that matches nothing is stale;
  outside    a sample script or catalog that reads the repository's catalog (`../../gradle/libs.versions.toml`), and a
             sample without its own catalog.
Usage: samples-versions.py [--write] [root]   (exit 1 on a finding; --write first sets each [versions] entry of a
sample's catalog that a versions or library finding names, then checks)
Not seen: a version built at run time; a sample library the repository's build resolves to another version than it
names (a BOM, a constraint); whether a sample's own versions (Compose, androidx) are current.
"""
import glob
import os
import re
import sys
import tomllib

args = sys.argv[1:]
write = "--write" in args
args = [a for a in args if a != "--write"]
if len(args) > 1 or any(a.startswith("-") for a in args):
    sys.exit("usage: samples-versions.py [--write] [root]")
root = os.path.abspath(args[0] if args else os.path.join(os.path.dirname(__file__), "..", ".."))
CATALOG = "gradle/libs.versions.toml"
ALLOW = "tools/check/samples-versions.allow"
COORD = re.compile(r'"([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([0-9][^"$\s]*)"')
PLUGIN_VERSION = re.compile(r'\bid\("([A-Za-z0-9_.-]+)"\)\s*version\s*"([^"$]+)"')
findings = []


def rel(p):
    return os.path.relpath(p, root).replace(os.sep, "/")


def read_toml(path):
    with open(path, "rb") as fh:
        return tomllib.load(fh)


def lib_version(lib, versions):
    """The version a catalog library entry names: inline, or through version.ref; None for a BOM-managed one."""
    if isinstance(lib, str):
        parts = lib.split(":")
        return parts[2] if len(parts) > 2 else None
    v = lib.get("version")
    if isinstance(v, str):
        return v
    if isinstance(v, dict):
        if "ref" in v:
            return versions.get(v["ref"])
        return v.get("strictly") or v.get("require") or v.get("prefer")
    return None


def lib_module(lib):
    if isinstance(lib, str):
        return ":".join(lib.split(":")[:2])
    return lib.get("module") or (f"{lib['group']}:{lib['name']}" if "group" in lib and "name" in lib else None)


repo = read_toml(os.path.join(root, CATALOG))
repo_versions = repo.get("versions", {})
repo_libs = {lib_module(v): lib_version(v, repo_versions) for v in repo.get("libraries", {}).values()}

# the floors the repository's own build scripts pin with a literal coordinate
floors = {}
for f in ["settings.gradle.kts", "build.gradle.kts"] + sorted(glob.glob(os.path.join(root, "build-logic", "**", "*.kts"),
                                                                       recursive=True)):
    p = f if os.path.isabs(f) else os.path.join(root, f)
    if not os.path.isfile(p):
        continue
    for m in COORD.finditer(open(p, encoding="utf-8").read()):
        floors.setdefault(f"{m.group(1)}:{m.group(2)}", {})[rel(p)] = m.group(3)

allow = []   # [line number, file, module, reason, used]
allow_path = os.path.join(root, ALLOW)
if os.path.isfile(allow_path):
    for k, raw in enumerate(open(allow_path, encoding="utf-8"), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [x.strip() for x in line.split("|")]
        if len(parts) != 3 or not all(parts):
            sys.exit(f"samples-versions: {ALLOW}:{k}: expected `<file> | <group:name> | <reason>`")
        allow.append([k] + parts + [False])

samples = sorted(os.path.dirname(p) for p in glob.glob(os.path.join(root, "samples", "*", "settings.gradle.kts")))


def set_version(text, key, value):
    """[text] of a catalog with its [versions] entry [key] set to [value]."""
    return re.sub(rf'^({re.escape(key)}\s*=\s*)"[^"]*"', lambda m: f'{m.group(1)}"{value}"', text, count=1, flags=re.M)


for s in samples:
    cat_path = os.path.join(s, CATALOG)
    if not os.path.isfile(cat_path):
        findings.append(f"outside | {rel(s)}: no catalog of its own ({CATALOG}); a copy of the sample would not configure")
        continue
    for _ in range(2 if write else 1):   # --write: fix, then check what was written
        cat = read_toml(cat_path)
        versions = cat.get("versions", {})
        text = open(cat_path, encoding="utf-8").read()
        wanted = {}   # version key -> (value, why)
        for key, value in versions.items():
            if key in repo_versions and repo_versions[key] != value:
                wanted[key] = (repo_versions[key], f"the repository's {CATALOG} has {key} = \"{repo_versions[key]}\"")
        lib_findings = []
        for name, lib in cat.get("libraries", {}).items():
            module, have = lib_module(lib), lib_version(lib, versions)
            want = repo_libs.get(module)
            why = f"the repository's {CATALOG} has {module}:{want}"
            if want is None and module in floors:
                vals = sorted(set(floors[module].values()))
                want = vals[0] if len(vals) == 1 else None
                why = f"{', '.join(sorted(floors[module]))} pins {module}:{want}"
            if want is None or have == want:
                continue
            ref = lib.get("version", {}).get("ref") if isinstance(lib, dict) and isinstance(lib.get("version"), dict) else None
            if ref:
                wanted.setdefault(ref, (want, why))
            else:
                lib_findings.append(f"library | {rel(cat_path)}: {name} ({module}) is {have}, {why}")
        if write and wanted:
            for key, (value, _) in wanted.items():
                text = set_version(text, key, value)
            with open(cat_path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            print(f"written: {rel(cat_path)} ({', '.join(sorted(wanted))})")
            continue
        for key, (value, why) in sorted(wanted.items()):
            findings.append(f"versions | {rel(cat_path)}: {key} is \"{versions.get(key)}\", {why} "
                            "(fix: python3 tools/check/samples-versions.py --write)")
        findings.extend(lib_findings)
        break
    if "../" in "".join(re.findall(r"from\(files\(([^)]*)\)", open(cat_path, encoding="utf-8").read())):
        findings.append(f"outside | {rel(cat_path)}: reads a file outside the sample")
    for f in sorted(glob.glob(os.path.join(s, "**", "*.gradle.kts"), recursive=True)):
        if "/build/" in rel(f) or "/.gradle/" in rel(f):
            continue
        text = open(f, encoding="utf-8").read()
        if re.search(r"\.\./gradle/libs\.versions\.toml", text):
            findings.append(f"outside | {rel(f)}: reads the repository's catalog; the sample's own is {rel(cat_path)}")
        hits = [(f"{m.group(1)}:{m.group(2)}", m.group(3), text.count("\n", 0, m.start()) + 1) for m in COORD.finditer(text)]
        hits += [(m.group(1), m.group(2), text.count("\n", 0, m.start()) + 1) for m in PLUGIN_VERSION.finditer(text)]
        for module, version, n in hits:
            rule = next((a for a in allow if a[1] == rel(f) and a[2] == module), None)
            if rule is None:
                findings.append(f"literal | {rel(f)}:{n}: {module}:{version} is not taken from {rel(cat_path)} "
                                f"(add it there, or list it in {ALLOW} with the reason)")
                continue
            rule[4] = True
            m = re.match(r"mirror of (\S+)", rule[3])
            if m:
                pinned = floors.get(module, {}).get(m.group(1))
                if pinned is None:
                    findings.append(f"literal | {rel(f)}:{n}: {ALLOW}:{rule[0]} says it mirrors {m.group(1)}, which pins "
                                    f"no {module}")
                elif pinned != version:
                    findings.append(f"literal | {rel(f)}:{n}: {module}:{version}, but {m.group(1)} pins {pinned}")
for a in allow:
    if not a[4]:
        findings.append(f"stale | {ALLOW}:{a[0]}: {a[1]} has no literal {a[2]}")
if findings:
    print("\n".join(findings))
    sys.exit(1)
print(f"samples-versions: {len(samples)} samples, each with its own catalog, agree with {CATALOG}; "
      f"{sum(1 for a in allow)} allowlisted literal(s)")
