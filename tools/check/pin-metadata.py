#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""Pins a SHA-256 next to the PGP signature of every signed .pom and .module in gradle/verification-metadata.xml.

Why: Gradle takes a signature it cannot fetch (--offline, a 404, 429 or 5xx, or one not cached for the repository that
serves the file) as no signature, without a word. An unsigned file needs a checksum, a group trusted by its key has
none, and the build fails with "checksum is missing from verification metadata" (runs 47201334437, 48373054716,
48644146020: .pom and .module files only, which Gradle checks on every resolution of their module). With the SHA-256
pinned, a missing signature is not fatal and the checksum decides; a signature that is there is still checked too.

Input: the dry-run files that `--write-verification-metadata sha256 --dry-run` with -Pkuicksilver.resolveAll.eager=true
wrote (CONTRIBUTING.md, "Dependency verification"), which list every artifact the run resolved with its SHA-256. A
candidate is a .pom or .module of a dry-run, or of the metadata file, whose entry has no sha256 or sha512 yet (none, or
an artifact-level <pgp> only: the SHA-256 is added beside the <pgp>). It is pinned when
  - every copy in the Gradle cache sits in the directory its SHA-1 names and has the same SHA-256 (the dry-run's, if it
    lists the file),
  - every cached .asc of it verifies with BouncyCastle (tools/check/PinMetadataSig.java) against the keyring next to the
    metadata file, by a key the metadata trusts for that file (<trusted-key> by group, name, version, file and regex, or
    the artifact's own <pgp>) and does not ignore (<ignored-keys>, the artifact's <ignored-key>).
A candidate without a cached .asc is left out: its group is trusted by key, so the file is signed, and a verified online
resolution fetches the .asc (CONTRIBUTING.md says how). Any other failed check writes nothing.
Usage: pin-metadata.py [--check] [--cache <files-2.1>] [--keyring <file>] [--bc-classpath <jars>] <verification-metadata.xml> <dry-run.xml>...
  --check  write nothing; exit 1 when a file would be pinned or is left out (CI's gradle-deps job)
  BouncyCastle: --bc-classpath, else $KSL_BC_CLASSPATH, else the bcprov, bcpg and bcutil jars of the Gradle distribution
  the wrapper names (under $GRADLE_USER_HOME/wrapper/dists, ~/.gradle by default); java: $JAVA_HOME/bin/java, else PATH.
Exit status: 0 when the file was written (left-out files are listed) or, with --check, nothing is to pin or left out; 1 when a check failed (the dry-runs or
a cached copy disagree, a signature does not verify or its key is not trusted for the file) or, with --check, a file
would be pinned or is left out; 2 on a usage error, a file it cannot parse, or no BouncyCastle or java.
"""
import glob
import hashlib
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
NS = "{https://schema.gradle.org/dependency-verification}"
COMPONENT = re.compile(r'(      <component group="([^"]+)" name="([^"]+)" version="([^"]+)">\n)(.*?)(      </component>\n)', re.S)
ARTIFACT = re.compile(r'         <artifact name="([^"]+)">\n.*?         </artifact>\n', re.S)
DRY_ARTIFACT = re.compile(r'<artifact name="([^"]+)">\s*<sha256 value="([0-9a-f]{64})"')
CHECKSUM = re.compile(r'<sha(256|512) ')
ORIGIN = 'origin="Gradle cache, PGP signature verified" reason="Metadata: kept when its signature cannot be fetched"'
METADATA = (".pom", ".module")


def fail(code, msg):
    print(f"pin-metadata: {msg}", file=sys.stderr)
    sys.exit(code)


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


def in_place(path):
    """True when the cached file sits in the directory its SHA-1 names (Gradle's files-2.1 layout)."""
    return digest(path, "sha1").lstrip("0") == os.path.basename(os.path.dirname(path)).lstrip("0")


def parse_components(text, where):
    try:
        head, rest = text.split("   <components>\n", 1)
        body, tail = rest.split("   </components>\n", 1)
    except ValueError:
        fail(2, f"{where}: no <components> section")
    components, seen = {}, []
    for m in COMPONENT.finditer(body):
        artifacts = {a.group(1): a.group(0) for a in ARTIFACT.finditer(m.group(5))}
        if "".join(artifacts.values()) != m.group(5):
            fail(2, f"{where}: unexpected content in {m.group(2)}:{m.group(3)}:{m.group(4)}")
        components[(m.group(2), m.group(3), m.group(4))] = artifacts
        seen.append(m.group(0))
    if "".join(seen) != body:
        fail(2, f"{where}: unexpected content between components")
    return head, components, tail


class Trust:
    """The keys gradle/verification-metadata.xml trusts and ignores, as Gradle matches them."""

    def __init__(self, path):
        try:
            root = ET.parse(path).getroot()
        except (ET.ParseError, OSError) as e:
            fail(2, f"{path}: {e}")
        config = root.find(NS + "configuration")
        self.rules = []  # (key id, group, name, version, file, regex)
        for key in config.iterfind(f"{NS}trusted-keys/{NS}trusted-key"):
            scopes = key.findall(NS + "trusting") or [key]
            for s in scopes:
                self.rules.append((key.get("id").upper(), s.get("group"), s.get("name"), s.get("version"), s.get("file"),
                                   s.get("regex") == "true"))
        self.ignored = {k.get("id").upper() for k in config.iterfind(f"{NS}ignored-keys/{NS}ignored-key")}
        self.artifact_keys, self.artifact_ignored = {}, {}
        for c in root.iterfind(f"{NS}components/{NS}component"):
            for a in c.findall(NS + "artifact"):
                k = (c.get("group"), c.get("name"), c.get("version"), a.get("name"))
                self.artifact_keys[k] = {p.get("value").upper() for p in a.findall(NS + "pgp")}
                self.artifact_ignored[k] = {p.get("id").upper() for p in a.findall(NS + "ignored-key")}

    @staticmethod
    def _match(pattern, value, regex):
        return pattern is None or (re.fullmatch(pattern, value) is not None if regex else pattern == value)

    def trusts(self, gav, name, signers):
        """True when one of the signers (<primary>/<signing key> fingerprints) is trusted for the file and none is ignored."""
        key = gav + (name,)
        trusted = set(self.artifact_keys.get(key, ()))
        for kid, g, n, v, f, rx in self.rules:
            if all(self._match(p, val, rx) for p, val in ((g, gav[0]), (n, gav[1]), (v, gav[2]), (f, name))):
                trusted.add(kid)
        ignored = self.ignored | self.artifact_ignored.get(key, set())
        for signer in signers:
            ids = {x for fp in signer.split("/") for x in (fp, fp[-16:])}
            if ids & trusted and not ids & ignored:
                return True
        return False


def bc_classpath(cli):
    if cli:
        return cli
    if os.environ.get("KSL_BC_CLASSPATH"):
        return os.environ["KSL_BC_CLASSPATH"]
    home = os.environ.get("GRADLE_USER_HOME") or os.path.expanduser("~/.gradle")
    version = "*"
    props = os.path.join(HERE, "..", "..", "gradle", "wrapper", "gradle-wrapper.properties")
    if os.path.isfile(props):
        m = re.search(r"gradle-([0-9][^-/]*)-(?:bin|all)\.zip", open(props, encoding="utf-8").read())
        version = m.group(1) if m else "*"
    for plugins in sorted(glob.glob(os.path.join(home, "wrapper", "dists", f"gradle-{version}-*", "*", "gradle-*", "lib", "plugins")),
                          reverse=True):
        jars = [sorted(glob.glob(os.path.join(plugins, f"{j}-jdk18on-*.jar"))) for j in ("bcprov", "bcpg", "bcutil")]
        if all(jars):
            return os.pathsep.join(j[-1] for j in jars)
    fail(2, f"no BouncyCastle jars of Gradle {version} under {home}/wrapper/dists: pass --bc-classpath")


def java():
    if os.environ.get("JAVA_HOME") and os.path.isfile(os.path.join(os.environ["JAVA_HOME"], "bin", "java")):
        return os.path.join(os.environ["JAVA_HOME"], "bin", "java")
    return shutil.which("java") or fail(2, "no java: set JAVA_HOME")


def verify_signatures(pairs, keyring, classpath):
    """{file: (status, [signer])} for (file, .asc) pairs; a file with several .asc copies gets the worst status."""
    if not pairs:
        return {}
    r = subprocess.run([java(), "-cp", classpath, os.path.join(HERE, "PinMetadataSig.java"), keyring],
                       input="".join(f"{f}\t{s}\n" for f, s in pairs), capture_output=True, text=True)
    if r.returncode != 0:
        fail(2, f"PinMetadataSig.java failed: {r.stderr.strip()[:2000]}")
    results = {}
    lines = r.stdout.splitlines()
    if len(lines) != len(pairs):
        fail(2, f"PinMetadataSig.java answered {len(lines)} of {len(pairs)} signatures")
    for (f, s), line in zip(pairs, lines):
        _, status, signers = line.split("\t")
        results.setdefault(f, []).append((s, status, [x for x in signers.split(";") if x]))
    return results


def main(argv):
    home = os.environ.get("GRADLE_USER_HOME") or os.path.expanduser("~/.gradle")
    check, cache, keyring, cp = False, os.path.join(home, "caches", "modules-2", "files-2.1"), None, None
    while argv and argv[0].startswith("--"):
        opt = argv.pop(0)
        if opt == "--check":
            check = True
        elif opt in ("--cache", "--keyring", "--bc-classpath") and argv:
            val = argv.pop(0)
            cache, keyring, cp = (val, keyring, cp) if opt == "--cache" else (cache, val, cp) if opt == "--keyring" else (cache, keyring, val)
        else:
            argv = []
    if len(argv) < 2 or any(a.startswith("-") for a in argv):
        print("usage: " + __doc__.split("Usage: ")[1].split("\n")[0], file=sys.stderr)
        return 2
    meta, dry_runs = argv[0], argv[1:]
    keyring = keyring or os.path.join(os.path.dirname(meta), "verification-keyring.keys")
    if not os.path.isfile(keyring):
        fail(2, f"no keyring {keyring}")
    try:
        text = open(meta, encoding="utf-8").read()
    except OSError as e:
        fail(2, str(e))
    head, components, tail = parse_components(text, meta)
    trust = Trust(meta)

    wanted, bad = {}, []
    for d in dry_runs:
        try:
            dry = open(d, encoding="utf-8").read()
        except OSError as e:
            fail(2, str(e))
        for m in COMPONENT.finditer(dry):
            gav = (m.group(2), m.group(3), m.group(4))
            for name, sha in DRY_ARTIFACT.findall(m.group(5)):
                if name.endswith(METADATA) and wanted.setdefault((gav, name), sha) != sha:
                    bad.append(f"{':'.join(gav)} {name}: the dry-runs disagree")
    for gav, artifacts in components.items():  # pgp-only metadata entries the dry-runs did not list
        for name, block in artifacts.items():
            if name.endswith(METADATA) and not CHECKSUM.search(block):
                wanted.setdefault((gav, name), None)

    candidates, left = [], []
    for (gav, name), sha in sorted(wanted.items(), key=lambda kv: kv[0]):
        if CHECKSUM.search(components.get(gav, {}).get(name, "")):
            continue
        where = f"{':'.join(gav)} {name}"
        files = cached(cache, gav, name)
        if not files:
            left.append(f"{where}: not in the Gradle cache")
            continue
        sums = {digest(f, "sha256") for f in files}
        misplaced = [f for f in files if not in_place(f)]
        if misplaced or len(sums) != 1 or (sha is not None and sums != {sha}):
            bad.append(f"{where}: cached copy {(misplaced or files)[0]} is not the file the dry-run hashed")
            continue
        sigs = cached(cache, gav, name + ".asc")
        if not sigs:
            left.append(f"{where}: signed (its group is trusted by key) but its .asc is not in the Gradle cache: run a "
                        "verified online resolution that fetches it, then this again")
            continue
        candidates.append((gav, name, sums.pop(), files[0], sigs))

    results = verify_signatures([(c[3], s) for c in candidates for s in c[4]], keyring, bc_classpath(cp))
    pinned = []
    for gav, name, sha, f, _ in candidates:
        where = f"{':'.join(gav)} {name}"
        problems = []
        for sig, status, signers in results[f]:
            if status != "OK":
                problems.append(f"{sig}: {status}")
            elif not trust.trusts(gav, name, signers):
                problems.append(f"{sig}: signed by {', '.join(signers)}, not trusted for this file (or ignored)")
        if problems:
            bad.append(f"{where}: " + "; ".join(problems))
            continue
        line = f'            <sha256 value="{sha}" {ORIGIN}/>\n'
        block = components.setdefault(gav, {}).get(name)
        if block is None:
            components[gav][name] = f'         <artifact name="{name}">\n{line}         </artifact>\n'
        else:  # after its <pgp> and <ignored-key> lines, where Gradle writes checksums
            components[gav][name] = block[: -len("         </artifact>\n")] + line + "         </artifact>\n"
        pinned.append(where)

    if bad:
        for b in bad:
            print(f"pin-metadata: {b}", file=sys.stderr)
        print(f"pin-metadata: {len(bad)} check(s) failed, nothing written", file=sys.stderr)
        return 1
    for p in pinned:
        print(f"{'would pin' if check else 'pinned'}: {p}")
    for p in left:
        print(f"left out: {p}")
    if check:
        print(f"pin-metadata: --check: {len(pinned)} to pin, {len(left)} left out")
        return 1 if pinned or left else 0
    out = [head, "   <components>\n"]
    for gav in sorted(components):
        out.append(f'      <component group="{gav[0]}" name="{gav[1]}" version="{gav[2]}">\n')
        out.extend(components[gav][a] for a in sorted(components[gav]))
        out.append("      </component>\n")
    out += ["   </components>\n", tail]
    with open(meta, "w", encoding="utf-8") as f:
        f.write("".join(out))
    print(f"pin-metadata: {len(pinned)} pinned, {len(left)} left out")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
