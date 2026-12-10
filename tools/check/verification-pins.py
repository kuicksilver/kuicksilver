#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""The shape of gradle/verification-metadata.xml that keeps dependency verification strict and the metadata pins in place.

Gradle takes a signature it cannot fetch (--offline, a 404, 429 or 5xx, or one not cached for the repository that serves
the file) as no signature and then wants a checksum; signed .pom and .module files therefore carry a SHA-256 besides the
key that trusts them (tools/check/pin-metadata.py, CONTRIBUTING.md "Dependency verification"). A finding is:
  - a <component>/<artifact> named *.pom or *.module without a <sha256> or <sha512> (a pgp-only entry, an empty one);
  - a sha256 that is not 64, a sha512 that is not 128 lower-case hex digits;
  - an <also-trust> under a checksum pin-metadata.py wrote (origin "Gradle cache, PGP signature verified"): that value
    is the one the signature verified, and a second one would trust bytes nobody checked;
  - a <trusted-artifacts> section (it switches verification off for what it names);
  - <verify-metadata> or <verify-signatures> other than true, <key-servers> other than enabled="false";
  - a sample build (samples/*/settings.gradle.kts) whose gradle/verification-metadata.xml or
    gradle/verification-keyring.keys is not a symbolic link to the root file (the samples share them).
Not seen: whether a pin matches the published file (pin-metadata.py checks that against the signature; the strict
ksResolveAll checks it on every resolution) and a .pom or .module the file does not name at all (trusted by its key;
pin-metadata.py --check in the gradle-deps job finds those).
Usage: verification-pins.py [root]   (exit 1 on any finding, 2 when the file cannot be parsed)
"""
import glob
import os
import re
import sys
import xml.etree.ElementTree as ET

NS = "{https://schema.gradle.org/dependency-verification}"
PINNED_ORIGIN = "Gradle cache, PGP signature verified"
HEX = {"sha256": re.compile(r"[0-9a-f]{64}"), "sha512": re.compile(r"[0-9a-f]{128}")}


def main(argv):
    root = os.path.abspath(argv[0] if argv else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
    meta = os.path.join(root, "gradle", "verification-metadata.xml")
    try:
        doc = ET.parse(meta).getroot()
    except (ET.ParseError, OSError) as e:
        print(f"verification-pins: {meta}: {e}", file=sys.stderr)
        return 2
    findings = []
    config = doc.find(NS + "configuration")
    if config is None:
        findings.append("no <configuration>")
        config = ET.Element("none")
    for flag in ("verify-metadata", "verify-signatures"):
        e = config.find(NS + flag)
        if e is None or (e.text or "").strip() != "true":
            findings.append(f"<{flag}> is not true")
    ks = config.find(NS + "key-servers")
    if ks is None or ks.get("enabled") != "false":
        findings.append('<key-servers> is not enabled="false": a build must use the keyring only')
    if config.find(NS + "trusted-artifacts") is not None:
        findings.append("<trusted-artifacts> is present: it switches verification off for what it names")
    artifacts = 0
    for c in doc.iterfind(f"{NS}components/{NS}component"):
        gav = f"{c.get('group')}:{c.get('name')}:{c.get('version')}"
        for a in c.findall(NS + "artifact"):
            name = a.get("name") or ""
            artifacts += 1
            sums = [e for e in a if e.tag in (NS + "sha256", NS + "sha512")]
            if name.endswith((".pom", ".module")) and not sums:
                findings.append(f"{gav} {name}: no sha256 or sha512 (a signature Gradle cannot fetch fails it: run "
                                "tools/check/pin-metadata.py)")
            for e in sums:
                kind = e.tag[len(NS):]
                if not HEX[kind].fullmatch(e.get("value") or ""):
                    digits = 64 if kind == "sha256" else 128
                    findings.append(f"{gav} {name}: {kind} {e.get('value')!r} is not {digits} lower-case hex digits")
                if e.get("origin") == PINNED_ORIGIN and e.find(NS + "also-trust") is not None:
                    findings.append(f"{gav} {name}: <also-trust> under a value pin-metadata.py verified by signature")
    for settings in sorted(glob.glob(os.path.join(root, "samples", "*", "settings.gradle.kts"))):
        sample = os.path.dirname(settings)
        for f in ("verification-metadata.xml", "verification-keyring.keys"):
            p = os.path.join(sample, "gradle", f)
            rel = os.path.relpath(p, root)
            if not os.path.islink(p):
                findings.append(f"{rel}: not a symbolic link to gradle/{f}")
            elif os.path.realpath(p) != os.path.realpath(os.path.join(root, "gradle", f)):
                findings.append(f"{rel}: links to {os.readlink(p)}, not to gradle/{f}")
    for f in findings:
        print(f"verification-pins: {f}")
    print(f"verification-pins: {artifacts} artifact entries, {len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
