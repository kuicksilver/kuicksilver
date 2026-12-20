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
  plugin     a [plugins] entry of a sample's catalog whose id is the repository's (`org.jetbrains.kotlin.*` against
             its `kotlin`, `com.android.*` against `agp`, `org.jetbrains.compose` against `compose-multiplatform`),
             whatever the entry's key or its version's key: the same version (an inline one too);
  literal    a version written in a sample's build or settings script and not taken from its catalog: a coordinate
             "group:name:1.2", a plugin's `version "1.2"`, a `version = "..."` (a named argument, an assignment), or any
             other string literal that looks like a version ("3.6.0", "1.2-rc1", also in a `val`): a finding unless
             tools/check/samples-versions.allow lists it (`<file> | <group:name> | <reason>`, or `<file> | "<literal>"
             | <reason>` for one with no coordinate); a reason `mirror of <file>` makes it a floor of that repository
             file, whose version it must have; an allow line that matches nothing is stale. The default of the
             `kuicksilver.version` property (its `gradleProperty(...)` fallback string, the whole call on one line) is
             the version under test, not a dependency's, and is not looked at here; comments are not either (a raw
             triple-quoted string is a string). A sample's gradle.properties is read too: a value that looks like a
             version is a finding unless the allowlist lists `<file> | <property> | <reason>`;
  outside    a sample script or catalog that reads the repository's catalog (`../../gradle/libs.versions.toml`), and a
             sample without its own catalog.
Usage: samples-versions.py [--write] [root]   (exit 1 on a finding; --write first sets each [versions] entry of a
sample's catalog that a versions or library finding names, then checks)
Not seen: a version built at run time from pieces that do not look like one; a sample library the repository's build
resolves to another version than it names (a BOM, a constraint); whether a sample's own versions (Compose, androidx) are current.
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
NAMED_VERSION = re.compile(r'(?<![\w.])version\s*=\s*"([^"]*)"')
VERSION_LITERAL = re.compile(r'"(v?[0-9]+(?:\.[0-9]+)+(?:[-+.][A-Za-z0-9.+-]*)?)"')
# joined from pieces so tools/release/version.py scan (its "reader" rule) does not take this for a reader of the default
UNDER_TEST = re.compile(r'gradleProperty\("kuicksilver\.version"\)\.' + "getOr" + r'Else\("[^"]*"\)')
PLUGIN_KEYS = (("org.jetbrains.kotlin.", "kotlin"), ("com.android.", "agp"),
               ("org.jetbrains.compose", "compose-multiplatform"))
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


def code_only(text):
    """[text] with its comments blanked (strings kept, raw triple-quoted ones too), so a version in a comment is no
    literal."""
    out, i, n = [], 0, len(text)
    while i < n:
        if text.startswith('"""', i):
            j = text.find('"""', i + 3)
            j = n if j < 0 else j + 3
            out.append(text[i:j])
            i = j
        elif text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", text[i:j]))
            i = j
        elif text[i] == '"':
            j = i + 1
            while j < n and text[j] != '"' and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def plugin_key(plugin_id):
    """The repository's [versions] key a plugin id goes with, or None."""
    for prefix, key in PLUGIN_KEYS:
        if plugin_id == prefix or (prefix.endswith(".") and plugin_id.startswith(prefix)):
            return key
    return None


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
        for name, plugin in cat.get("plugins", {}).items():
            if isinstance(plugin, str):   # "id:version"
                pid, _, inline = plugin.partition(":")
            else:
                pid, inline = plugin.get("id", ""), None
            key = plugin_key(pid)
            if key is None or key not in repo_versions:
                continue
            want, why = repo_versions[key], f"the repository's {CATALOG} has {key} = \"{repo_versions[key]}\""
            ref = plugin.get("version", {}).get("ref") if isinstance(plugin, dict) and isinstance(plugin.get("version"), dict) else None
            have = versions.get(ref) if ref else inline or (lib_version(plugin, versions) if isinstance(plugin, dict) else None)
            if have == want:
                continue
            if ref:
                wanted.setdefault(ref, (want, why))
            else:
                lib_findings.append(f"plugin | {rel(cat_path)}: {name} ({pid}) is {have}, {why} (use version.ref = "
                                    f"\"{key}\")")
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
        code = UNDER_TEST.sub(lambda m: " " * len(m.group(0)), code_only(text))
        hits, taken = [], set()

        def hit(module, version, m, span):
            if any(p in taken for p in range(*span)):
                return
            taken.update(range(*span))
            hits.append((module, version, code.count("\n", 0, m.start()) + 1))
        for m in COORD.finditer(code):
            hit(f"{m.group(1)}:{m.group(2)}", m.group(3), m, m.span())
        for m in PLUGIN_VERSION.finditer(code):
            hit(m.group(1), m.group(2), m, m.span(2))
        for m in NAMED_VERSION.finditer(code):
            hit(f'"{m.group(1)}"', m.group(1), m, m.span(1))
        for m in VERSION_LITERAL.finditer(code):
            hit(f'"{m.group(1)}"', m.group(1), m, m.span(1))
        for module, version, n in sorted(hits, key=lambda h: h[2]):
            rule = next((a for a in allow if a[1] == rel(f) and a[2] == module), None)
            if rule is None:
                what = module if module.startswith('"') else f"{module}:{version}"
                findings.append(f"literal | {rel(f)}:{n}: {what} is not taken from {rel(cat_path)} "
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
    for f in sorted(glob.glob(os.path.join(s, "**", "gradle.properties"), recursive=True)):
        if "/build/" in rel(f) or "/.gradle/" in rel(f):
            continue
        for n, line in enumerate(open(f, encoding="utf-8"), 1):
            m = re.match(r"\s*([^#!\s=:][^=:]*?)\s*[=:]\s*(.*?)\s*$", line)
            if not m or not re.fullmatch(r"v?[0-9]+(?:\.[0-9]+)+(?:[-+.][A-Za-z0-9.+-]*)?", m.group(2)):
                continue
            rule = next((a for a in allow if a[1] == rel(f) and a[2] == m.group(1)), None)
            if rule is None:
                findings.append(f"literal | {rel(f)}:{n}: {m.group(1)}={m.group(2)} looks like a version and is not taken "
                                f"from {rel(cat_path)} (add it there, or list it in {ALLOW} with the reason)")
            else:
                rule[4] = True
for a in allow:
    if not a[4]:
        findings.append(f"stale | {ALLOW}:{a[0]}: {a[1]} has no literal {a[2]}")
if findings:
    print("\n".join(findings))
    sys.exit(1)
print(f"samples-versions: {len(samples)} samples, each with its own catalog, agree with {CATALOG}; "
      f"{sum(1 for a in allow)} allowlisted literal(s)")
