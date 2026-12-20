#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Supply-chain pins (review I8): every GitHub action by a full commit SHA with a version comment, every Dockerfile base
# image by digest, the Gradle wrapper by distributionSha256Sum, and no owner placeholder (OWNER-FILL-IN) left anywhere.
# One value per pin: an image tag has one digest wherever it is written (tools/ci/matrix.sh holds the shared ones); the
# JDK is gradle/toolchains.toml's [jvm] jdk, and every jvmToolchain(N), JavaLanguageVersion.of(N), java-version and
# eclipse-temurin:N written with a number must be it; every pip install takes --require-hashes (PIP_UNHASHED lists the
# exceptions, each with its reason; a command continued with a backslash is read as one line, global options such as
# --isolated may stand before install). Dockerfiles and .clusterfuzzlite/ are scanned too. A *-test.sh is a fixture of
# these rules, not a pin: the JDK and pip scans leave it out.
# Usage: pins.sh [root]
set -uo pipefail
root="${1:-.}"; rc=0
fail() { echo "FAIL: $*"; rc=1; }
while IFS= read -r f; do
  while IFS= read -r line; do
    ref=$(printf '%s' "$line" | sed -E 's/^[[:space:]-]*uses:[[:space:]]*//; s/[[:space:]]+#.*$//')
    case "$ref" in ./*|docker://*@sha256:*) continue ;; esac
    printf '%s' "$ref" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+@[0-9a-f]{40}$' || { fail "$f: action not pinned by commit SHA: $ref"; continue; }
    printf '%s' "$line" | grep -Eq '#[[:space:]]*v[0-9]' || fail "$f: pinned action without a '# vX.Y.Z' comment: $ref"
  done < <(grep -E '^[[:space:]-]*uses:' "$f")
done < <(find "$root/.github" -type f \( -name '*.yml' -o -name '*.yaml' \) 2>/dev/null)
while IFS= read -r f; do
  while IFS= read -r line; do
    printf '%s' "$line" | grep -Eq '@sha256:[0-9a-f]{64}([[:space:]]|$)' || fail "$f: base image not pinned by digest: $line"
    printf '%s' "$line" | grep -Eq '@sha256:0{64}' && fail "$f: placeholder digest: $line"
  done < <(grep -E '^FROM[[:space:]]' "$f" | grep -vE '^FROM[[:space:]]+(scratch|\$)')
done < <(find "$root" \( -path '*/build' -o -path '*/.git' -o -path '*/.worktrees' -o -path '*/.gradle' \) -prune -o -type f \( -name 'Dockerfile' -o -name 'Dockerfile.*' -o -name '*.Dockerfile' \) -print)
grep -Eq '^distributionSha256Sum=[0-9a-f]{64}$' "$root/gradle/wrapper/gradle-wrapper.properties" || fail "gradle-wrapper.properties: no distributionSha256Sum"
# container images run by the scripts and workflows outside a Dockerfile: h2spec (tools/interop/h2spec.sh) by digest too
while IFS= read -r line; do
  printf '%s' "$line" | grep -Eq 'summerwind/h2spec:[0-9.]+@sha256:[0-9a-f]{64}' || fail "h2spec image not pinned by digest: $line"
done < <(grep -rnE 'summerwind/h2spec:[0-9]' "$root/.github" "$root/tools" 2>/dev/null)
# the Autobahn|Testsuite image (tools/interop/autobahn.sh) by digest; h3spec's release binaries (tools/interop/h3spec.sh) by
# their sha256, both of them
while IFS= read -r line; do
  printf '%s' "$line" | grep -Eq 'crossbario/autobahn-testsuite:[0-9.]+@sha256:[0-9a-f]{64}' || fail "autobahn-testsuite image not pinned by digest: $line"
done < <(grep -rnE 'crossbario/autobahn-testsuite:[0-9]' "$root/.github" "$root/tools" 2>/dev/null)
for v in mac_sha256 linux_sha256; do
  grep -Eq "^$v=[0-9a-f]{64}\$" "$root/tools/interop/h3spec.sh" 2>/dev/null || fail "tools/interop/h3spec.sh: no $v= pin of h3spec's release binary"
done
# one digest per image tag, in the scripts, workflows and Dockerfiles
digests=$( { grep -rhoIE '[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}' "$root/.github" "$root/tools" "$root/.clusterfuzzlite" 2>/dev/null
  (cd "$root" && git ls-files -- '*Dockerfile*' 2>/dev/null | xargs grep -hoIE '[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}' 2>/dev/null); } | sort -u)
while IFS= read -r tag; do
  [ -n "$tag" ] || continue
  n=$(grep -c -- "^$tag@" <<< "$digests")
  [ "$n" = 1 ] || fail "image $tag is pinned to $n digests: $(grep -- "^$tag@" <<< "$digests" | sed 's/.*@sha256:\(.\{12\}\).*/\1…/' | tr '\n' ' ')"
done < <(sed 's/@sha256:.*//' <<< "$digests" | sort -u)
# the JDK: one pin, and every number written for it is that pin
jdk=$(sed -n 's/^jdk = "\([0-9]*\)".*/\1/p' "$root/gradle/toolchains.toml" 2>/dev/null)
if [ -z "$jdk" ]; then fail "gradle/toolchains.toml: no [jvm] jdk = \"<major>\""
else
  while IFS= read -r hit; do
    v=$(sed -E 's/.*(jvmToolchain\(|JavaLanguageVersion\.of\(|java-version:[[:space:]]*["'"'"']?|eclipse-temurin:)([0-9]+).*/\2/' <<< "${hit#*:*:}")
    [ "$v" = "$jdk" ] || fail "${hit%%:*}: JDK $v, gradle/toolchains.toml [jvm] pins $jdk: ${hit#*:*:}"
  done < <(cd "$root" && git ls-files -- '*.kts' '*.yml' '*.yaml' '*.sh' '*Dockerfile*' '.clusterfuzzlite/*' ':!*-test.sh' 2>/dev/null \
    | xargs grep -nHE 'jvmToolchain\([0-9]+\)|JavaLanguageVersion\.of\([0-9]+\)|java-version:[[:space:]]*["'"'"']?[0-9]+|eclipse-temurin:[0-9]+' 2>/dev/null)
fi
# pip installs pinned by hash; an exception names the file and why
# pip, its global options (short or long: -q, --isolated) and then install
PIP_RX='(^|[[:space:]/":])pip3?"?[[:space:]]+(-{1,2}[A-Za-z][A-Za-z-]*(=[^[:space:]]*)?[[:space:]]+)*install([[:space:]]|$)'
PIP_UNHASHED="tools/interop/run-local.sh"   # the QUIC Interop Runner's own requirements.txt, from its pinned checkout; hashing it needs a download (docs/process.md)
while IFS= read -r hit; do
  f=${hit%%:*}; case " $PIP_UNHASHED " in *" $f "*) continue ;; esac
  grep -q -- '--require-hashes' <<< "$hit" || fail "$f: pip install without --require-hashes: ${hit#*:*:}"
done < <(cd "$root" && git ls-files -- '*.yml' '*.yaml' '*.sh' '*Dockerfile*' '.clusterfuzzlite/*' ':!*-test.sh' 2>/dev/null | while IFS= read -r f; do
  # a command continued with a trailing backslash is one line here, so --require-hashes on the next line counts
  awk -v f="$f" '{ if (cont) { buf = buf " " $0 } else { buf = $0; start = NR }
    if (sub(/\\$/, "", buf)) { cont = 1; next } cont = 0; print f ":" start ":" buf }
    END { if (cont) print f ":" start ":" buf }' "$f" 2>/dev/null
done | grep -E "$PIP_RX" | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#')
for f in $PIP_UNHASHED; do
  (cd "$root" && grep -qE "$PIP_RX" "$f" 2>/dev/null) || fail "PIP_UNHASHED names $f, which installs nothing with pip: drop it"
done
left=$(grep -rIl 'OWNER-FILL-IN' "$root/.github" "$root/tools" "$root/gradle" 2>/dev/null | grep -v 'tools/check/pins.sh$')
[ -z "$left" ] || fail "owner placeholders left in: $(echo "$left" | tr '\n' ' ')"
[ $rc -eq 0 ] && echo "pins OK"
exit $rc
