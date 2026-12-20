#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Supply-chain pins (review I8): every GitHub action by a full commit SHA with a version comment, every Dockerfile base
# image by digest, the Gradle wrapper by distributionSha256Sum, and no owner placeholder (OWNER-FILL-IN) left anywhere.
# One value per pin: an image tag has one digest wherever it is written (tools/ci/matrix.sh holds the shared ones); the
# JDK is gradle/toolchains.toml's [jvm] jdk, and every jvmToolchain(N), JavaLanguageVersion.of(N), java-version and
# eclipse-temurin:N written with a number must be it; every pip install takes --require-hashes (PIP_UNHASHED lists the
# exceptions, each with its reason; a command continued with a backslash is read as one line, cut at &&, ||, ; and |
# into commands that each need it, a trailing # comment does not count, global options such as --isolated or
# --index-url <url> may stand before install). An image a Dockerfile takes with COPY --from= or RUN --mount=from= is
# pinned by digest as a FROM is. Dockerfiles, Containerfiles and .clusterfuzzlite/ are scanned too. A *-test.sh is a
# fixture of these rules, not a pin: the JDK and pip scans leave it out. Every scan fails closed: its output goes to a
# file first, and a scan whose command fails (any stage exits above 1, grep's "no match"; a parse error) fails the
# run instead of reading as a scan that found nothing. KSL_PINS_BREAK_SCAN=<scan> breaks that scan on purpose (pins-test.sh:
# each scan's control); it can only make the run fail.
# Usage: pins.sh [root]
set -uo pipefail
root="${1:-.}"; rc=0
fail() { echo "FAIL: $*"; rc=1; }
T=$(mktemp -d) || { echo "FAIL: no temporary directory"; exit 1; }
trap 'rm -rf "$T"' EXIT
# the status of a pipeline's stages: 0 and 1 (grep's "no match", find's unreadable directory) are fine, more is not
stages_ok() { local r m=0; for r; do [ "$r" -le 1 ] || m=$r; done; return "$m"; }
# grep through xargs: a batch without a match is fine, an error is not (xargs then exits 123)
XGREP='grep "$@"; r=$?; exit $((r > 1))'
scan() { # <name> <function> [args]: the function's output in $T/<name>; a scan that does not run to its end fails
  local name=$1; shift
  if [ "${KSL_PINS_BREAK_SCAN:-}" = "$name" ]; then sh -c 'exit 2' > "$T/$name"; else "$@" > "$T/$name"; fi
  local r=$?
  [ "$r" -le 1 ] || fail "the $name scan did not run to its end (exit $r): what it checks is not checked"
  return 0
}

# actions by commit SHA with a version comment
s_workflows() { find "$root/.github" -type f \( -name '*.yml' -o -name '*.yaml' \) 2>/dev/null; stages_ok "${PIPESTATUS[@]}"; }
s_uses() { grep -E '^[[:space:]-]*uses:' "$1"; stages_ok "${PIPESTATUS[@]}"; }
scan workflows s_workflows
while IFS= read -r f; do
  scan uses s_uses "$f"
  while IFS= read -r line; do
    ref=$(printf '%s' "$line" | sed -E 's/^[[:space:]-]*uses:[[:space:]]*//; s/[[:space:]]+#.*$//')
    case "$ref" in ./*|docker://*@sha256:*) continue ;; esac
    printf '%s' "$ref" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+@[0-9a-f]{40}$' || { fail "$f: action not pinned by commit SHA: $ref"; continue; }
    printf '%s' "$line" | grep -Eq '#[[:space:]]*v[0-9]' || fail "$f: pinned action without a '# vX.Y.Z' comment: $ref"
  done < "$T/uses"
done < "$T/workflows"

# Dockerfiles: base images and the images of COPY --from= / RUN --mount=from= by digest
s_dockerfiles() {
  find "$root" \( -path '*/build' -o -path '*/.git' -o -path '*/.worktrees' -o -path '*/.gradle' \) -prune -o -type f \( -name 'Dockerfile' \
    -o -name 'Dockerfile.*' -o -name '*.Dockerfile' -o -name 'Containerfile' -o -name 'Containerfile.*' -o -name '*.Containerfile' \) -print
  stages_ok "${PIPESTATUS[@]}"
}
# the file's instructions with continued lines (a trailing backslash) joined, as Docker reads them
s_joined() { awk '{ if (cont) { buf = buf " " $0 } else { buf = $0 } if (sub(/\\$/, "", buf)) { cont = 1; next } cont = 0; print buf }
    END { if (cont) print buf }' "$1"; }
s_from() {
  grep -iE '^[[:space:]]*FROM[[:space:]]' "$T/lines" | grep -viE '^[[:space:]]*FROM[[:space:]]+(--[^[:space:]]+[[:space:]]+)*(scratch|\$)'
  stages_ok "${PIPESTATUS[@]}"
}
# an image named by COPY --from= or RUN --mount=...,from= (also under ONBUILD) is pulled as a FROM is: by digest too;
# a stage of this file (FROM ... AS <stage>, any case) or a stage number is not an image
s_stages() {
  sed -nE 's/^[[:space:]]*[Ff][Rr][Oo][Mm][[:space:]].*[[:space:]][Aa][Ss][[:space:]]+([^[:space:]]+).*/\1/p' "$T/lines" | tr '[:upper:]' '[:lower:]'
  stages_ok "${PIPESTATUS[@]}"
}
s_fromimages() {
  grep -iE '^[[:space:]]*(ONBUILD[[:space:]]+)?(COPY|ADD|RUN)[[:space:]]' "$T/lines" \
    | grep -oE '(--from=|[,=[:space:]]from=)[^[:space:],]+' | sed -E 's/^[,=[:space:]]?(--)?from=//'
  stages_ok "${PIPESTATUS[@]}"
}
scan dockerfiles s_dockerfiles
while IFS= read -r f; do
  scan lines s_joined "$f"
  scan from s_from
  while IFS= read -r line; do
    printf '%s' "$line" | grep -Eq '@sha256:[0-9a-f]{64}([[:space:]]|$)' || fail "$f: base image not pinned by digest: $line"
    printf '%s' "$line" | grep -Eq '@sha256:0{64}' && fail "$f: placeholder digest: $line"
  done < "$T/from"
  scan stages s_stages
  scan fromimages s_fromimages
  while IFS= read -r src; do
    [ -n "$src" ] || continue
    case "$src" in *@sha256:*) printf '%s' "$src" | grep -Eq '@sha256:[0-9a-f]{64}$' || fail "$f: image not pinned by digest: --from=$src"; continue ;; esac
    { printf '%s' "$src" | grep -Eq '^[0-9]+$' || grep -qxF -- "$(tr '[:upper:]' '[:lower:]' <<< "$src")" "$T/stages"; } \
      || fail "$f: image not pinned by digest: --from=$src"
  done < "$T/fromimages"
done < "$T/dockerfiles"
grep -Eq '^distributionSha256Sum=[0-9a-f]{64}$' "$root/gradle/wrapper/gradle-wrapper.properties" || fail "gradle-wrapper.properties: no distributionSha256Sum"

# container images run by the scripts and workflows outside a Dockerfile: h2spec (tools/interop/h2spec.sh) and the
# Autobahn|Testsuite image (tools/interop/autobahn.sh) by digest; h3spec's release binaries (tools/interop/h3spec.sh) by
# their sha256, both of them
s_image() { grep -rnE "$1" "$root/.github" "$root/tools" 2>/dev/null; stages_ok "${PIPESTATUS[@]}"; }
scan h2spec s_image 'summerwind/h2spec:[0-9]'
while IFS= read -r line; do
  printf '%s' "$line" | grep -Eq 'summerwind/h2spec:[0-9.]+@sha256:[0-9a-f]{64}' || fail "h2spec image not pinned by digest: $line"
done < "$T/h2spec"
scan autobahn s_image 'crossbario/autobahn-testsuite:[0-9]'
while IFS= read -r line; do
  printf '%s' "$line" | grep -Eq 'crossbario/autobahn-testsuite:[0-9.]+@sha256:[0-9a-f]{64}' || fail "autobahn-testsuite image not pinned by digest: $line"
done < "$T/autobahn"
for v in mac_sha256 linux_sha256; do
  grep -Eq "^$v=[0-9a-f]{64}\$" "$root/tools/interop/h3spec.sh" 2>/dev/null || fail "tools/interop/h3spec.sh: no $v= pin of h3spec's release binary"
done

# one digest per image tag, in the scripts, workflows and Dockerfiles
DIGEST_RX='[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}'
s_digests() {
  local d dirs=()
  for d in .github tools .clusterfuzzlite; do [ ! -e "$root/$d" ] || dirs+=("$root/$d"); done   # a missing one holds none
  [ ${#dirs[@]} = 0 ] || { grep -rhoIE "$DIGEST_RX" "${dirs[@]}"; stages_ok $?; } || return 2
  (cd "$root" && git ls-files -- '*Dockerfile*' '*Containerfile*' | xargs sh -c "$XGREP" sh -hoIE "$DIGEST_RX"; stages_ok "${PIPESTATUS[@]}") || return 2
}
s_sorted() { sort -u "$1"; }
scan digests-raw s_digests
scan digests s_sorted "$T/digests-raw"
s_tags() { sed 's/@sha256:.*//' "$T/digests" | sort -u; stages_ok "${PIPESTATUS[@]}"; }
scan tags s_tags
while IFS= read -r tag; do
  [ -n "$tag" ] || continue
  n=$(grep -c -- "^$tag@" "$T/digests")
  [ "$n" = 1 ] || fail "image $tag is pinned to $n digests: $(grep -- "^$tag@" "$T/digests" | sed 's/.*@sha256:\(.\{12\}\).*/\1…/' | tr '\n' ' ')"
done < "$T/tags"

# the JDK: one pin, and every number written for it is that pin
JDK_RX='jvmToolchain\([0-9]+\)|JavaLanguageVersion\.of\([0-9]+\)|java-version:[[:space:]]*["'"'"']?[0-9]+|eclipse-temurin:[0-9]+'
s_jdk() {
  (cd "$root" && git ls-files -- '*.kts' '*.yml' '*.yaml' '*.sh' '*Dockerfile*' '*Containerfile*' '.clusterfuzzlite/*' ':!*-test.sh' \
    | xargs sh -c "$XGREP" sh -nHE "$JDK_RX"; stages_ok "${PIPESTATUS[@]}")
}
jdk=$(sed -n 's/^jdk = "\([0-9]*\)".*/\1/p' "$root/gradle/toolchains.toml" 2>/dev/null)
if [ -z "$jdk" ]; then fail "gradle/toolchains.toml: no [jvm] jdk = \"<major>\""
else
  scan jdk s_jdk
  while IFS= read -r hit; do
    v=$(sed -E 's/.*(jvmToolchain\(|JavaLanguageVersion\.of\(|java-version:[[:space:]]*["'"'"']?|eclipse-temurin:)([0-9]+).*/\2/' <<< "${hit#*:*:}")
    [ "$v" = "$jdk" ] || fail "${hit%%:*}: JDK $v, gradle/toolchains.toml [jvm] pins $jdk: ${hit#*:*:}"
  done < "$T/jdk"
fi

# pip installs pinned by hash; an exception names the file and why
# pip (pip3, pip3.12; also after `(` or `$(`), its global options (short or long, a value with = or as the next word:
# -q, --isolated, --index-url X) and then install
PIP_RX='(^|[[:space:]/":(`])pip(3(\.[0-9]+)?)?"?[[:space:]]+(-{1,2}[A-Za-z][A-Za-z-]*(=[^[:space:]]*)?([[:space:]]+[^-[:space:]][^[:space:]]*)?[[:space:]]+)*install([[:space:]]|$)'
PIP_UNHASHED="tools/interop/run-local.sh"   # the QUIC Interop Runner's own requirements.txt, from its pinned checkout; hashing it needs a download (docs/process.md)
# a command continued with a trailing backslash is one line here, so --require-hashes on the next line counts; a
# comment (# after a space) is dropped, and the line is cut at &&, ||, ;, |, parentheses and backquotes so that each
# pip command (also one in a subshell or a command substitution) needs its own
s_pip() {
  (cd "$root" && git ls-files -- '*.yml' '*.yaml' '*.sh' '*Dockerfile*' '*Containerfile*' '.clusterfuzzlite/*' ':!*-test.sh' \
    | while IFS= read -r f; do
      awk -v f="$f" '{ if (cont) { buf = buf " " $0 } else { buf = $0; start = NR }
        if (sub(/\\$/, "", buf)) { cont = 1; next } cont = 0; out() }
        END { if (cont) out() }
        function out(   n, i, segs) { sub(/(^|[[:space:]])#.*$/, "", buf); n = split(buf, segs, /&&|\|\||;|\||[()`]/)
          for (i = 1; i <= n; i++) print f ":" start ":" segs[i] }' "$f" || exit 2
    done | grep -E "$PIP_RX"; stages_ok "${PIPESTATUS[@]}")
}
scan pip s_pip
while IFS= read -r hit; do
  f=${hit%%:*}; case " $PIP_UNHASHED " in *" $f "*) continue ;; esac
  grep -q -- '--require-hashes' <<< "${hit#*:*:}" || fail "$f: pip install without --require-hashes: ${hit#*:*:}"
done < "$T/pip"
for f in $PIP_UNHASHED; do
  (cd "$root" && grep -qE "$PIP_RX" "$f" 2>/dev/null) || fail "PIP_UNHASHED names $f, which installs nothing with pip: drop it"
done
s_owner() {
  grep -rIl 'OWNER-FILL-IN' "$root/.github" "$root/tools" "$root/gradle" 2>/dev/null | grep -v 'tools/check/pins.sh$'
  stages_ok "${PIPESTATUS[@]}"
}
scan owner s_owner
[ ! -s "$T/owner" ] || fail "owner placeholders left in: $(tr '\n' ' ' < "$T/owner")"
[ $rc -eq 0 ] && echo "pins OK"
exit $rc
