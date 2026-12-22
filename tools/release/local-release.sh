#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Release to Maven Central from the owner's Mac (docs/release.md, "Every release"): everything .github/workflows/release.yml
# and the JNI jobs of build.yml do, with no GitHub runner. One Gradle publish invocation, so one Central deployment, which
# stops at VALIDATED (automaticRelease = false): the owner presses Publish in the portal. This script never tags or pushes.
#
#   1. refuses unless: the version is X.Y.Z[-alpha|beta|rcN] (no -SNAPSHOT); HEAD is main or the maintenance branch
#      release/<X.Y>.x of the version's own X.Y (or the commit named by --release-commit, contained in main or in that
#      branch), and not main once that branch exists (release mode fetches origin first), nor a branch behind origin; the
#      version is not on Maven Central yet (release mode); every version fallback of the tree is <X.Y.Z>-SNAPSHOT of the version
#      and, for a final version, the README, docs/install.md, the iOS guide, the quickstart and llms-small.txt name it; the Swift package repository clones, has no tag
#      <version> yet and its rendered manifest reads back (swift-package.sh prepare); the tree is clean; build/ci/gate/<HEAD>.stamp from tools/ci/local-matrix.sh
#      says the full matrix (every step, selection=all: Android, Docker, interop, Windows) passed on this exact commit; CHANGELOG.md has the version
#      with its date; the NDK and Xcode of gradle/toolchains.toml are installed; the portal token and a signing key are configured.
#   2. OpenSSL: fetch and verify the pinned tarball; rebuild all twelve targets from it, never from build/openssl or the build
#      cache (KSL_OPENSSL_FRESH=1): linux-x64, linux-arm64 and mingw-x64 in Docker (one container at a time, under nice;
#      linux-x64 and mingw run emulated on Apple Silicon), the macOS, iOS, Android and Kotlin/Native Linux ones on the host;
#      no-sslkeylog and no FIPS provider in each; the prefixed Kotlin/Native archives are made again from them.
#      Kuicksilver.xcframework.zip for SwiftPM from them (tools/release/xcframework.sh), and its SwiftPM checksum.
#   3. The five JVM libraries, each into build/release/jni-artifacts/jni-<classifier> (the layout of the CI artifacts):
#      osx-aarch_64, osx-x86_64 (cross-built with clang -arch x86_64), linux-x86_64, linux-aarch_64 (manylinux2014),
#      windows-x86_64 (mingw-w64, tools/ci/jni-windows.sh). Checks per library: architecture, export whitelist, the shared
#      libraries it imports, the glibc floor 2.17 (Linux), the pinned OpenSSL version string inside, its manifest.sha256.
#   4. tools/ci/collect-jni.sh, the kuicksilver-native jar, --check-jar (all five present), the jar's libraries equal to the
#      collected ones, its manifest naming the pinned OpenSSL and this commit.
#   5. publishToMavenLocal into build/release/m2 (never ~/.m2), file count and size against the Central limits; the published
#      AAR's three libksl.so and every Kotlin/Native klib's static archives checked as the JVM libraries are (pinned OpenSSL
#      inside, no sanitizer or coverage instrumentation, no debug sections, the export whitelist or the ksl_ prefix), the
#      BOM constraining every published artifact and nothing else (tools/check/bom-coverage.py), and
#      no file of the publication or the xcframework zip naming a home directory of macOS, Linux or Windows
#      (tools/check/build-paths.py, inside every jar, AAR and klib; the SBOM archive and the provenance too, once made).
#      Supply chain (docs/release.md, "Supply chain"; none of it goes to Central, so the deployment count is unchanged): the
#      CycloneDX SBOM of every publication, checked against the CycloneDX 1.6 schema, in build/release/kuicksilver-<v>-sbom.zip;
#      the SLSA provenance v1 statement (source commit, toolchain pins, OpenSSL tarball, digests of every file of the
#      publication, the SBOM archive and the xcframework zip) as a signed DSSE envelope in the in-toto bundle
#      build/release/kuicksilver-<v>.intoto.jsonl; the bundle, the SBOM archive and the xcframework zip signed with the
#      release key as the artifacts (.asc, checked). The next commit of the Swift package repository
#      kuicksilver/kuicksilver-swift in build/release/kuicksilver-swift (tools/release/swift-package.sh finish), not
#      signed, tagged or pushed (that is by hand); prepared in step 1 already, so it fails early; its failure here is
#      not fatal and the script prints the command to make it again.
#   6. publishToMavenCentral (skipped by --dry-run), then the portal steps and the checks after publishing.
#
# --github-prerelease (docs/release.md, "Prereleases on GitHub only"): a prerelease (X.Y.Z-alpha|beta|rcN, a final version
# is refused, also in a dry run) for a GitHub prerelease only, never for Maven Central. Steps 1 to 5 as above, except
# that the Central Portal token is not read (its ORG_GRADLE_PROJECT_ variables are unset, Gradle gets it empty with
# -PmavenCentralUsername= -PmavenCentralPassword=, and publishToMavenCentral is excluded with -x), the count against the
# Central limits is reported but never refuses. The Swift package is prepared and committed as for a release, its binary
# target the zip of the GitHub prerelease. Instead of step 6: kuicksilver-<v>-maven-repository.zip, the signed
# publication as a Maven repository with checksums and maven-metadata.xml (tools/release/github-repository.py), its
# consumer instructions kuicksilver-<v>-maven-repository.md, both signed and in the provenance, the home-directory scan
# on them, and kuicksilver-<v>-SHA256SUMS of every asset, signed. Nothing is uploaded; the script prints the commands in
# their order, the checks of tools/release/swift-package-check.sh before the immutable Swift package tag included.
#
# Usage: tools/release/local-release.sh <version> [--dry-run [--unsigned]] [--github-prerelease | --central-prerelease]
#                                       [--resume] [--repro]
#                                       [--release-commit <sha>] [--allow-over-limit] [--allow-toolchain-drift]
#   --dry-run    everything but the upload; the refusals of step 1 become warnings; signed when a key is configured, else
#                -Pkuicksilver.sign=false. The file count is that of the signed upload either way.
#   --unsigned   (with --dry-run) -Pkuicksilver.sign=false even with a key configured.
#   --resume     reuse the JNI libraries a previous run built and checked for this same commit (build/release/jni-artifacts).
#   --repro      build every JNI library and the jar a second time and compare them byte for byte (report only).
#   --release-commit <sha>   release a detached checkout of <sha> (an ancestor of main or of release/<X.Y>.x) instead of
#                            the tip of a branch.
#   --allow-over-limit       publish although the count is above the Central limits (30 days of grace, then refused).
#   --allow-toolchain-drift  warn instead of refusing when the NDK or Xcode differs from gradle/toolchains.toml.
#   --central-prerelease     a prerelease to Maven Central after all: without it (or --github-prerelease) a prerelease
#                            version is refused, also in a dry run, as Central grants a few releases a month only.
#   --count-only             count the publication an earlier run (a dry run will do) left in build/release/m2 for this
#                            version against what is left of the month's Central quota, and stop: no gate, no build.
# Env: KSL_GRADLE  the Gradle launcher, which sets its own --max-workers (default ./gradlew --max-workers=2)
#      KSL_CENTRAL_MAX_FILES (3900), KSL_CENTRAL_MAX_BYTES (150000000), KSL_CENTRAL_MAX_RELEASES (7)  the portal's
#        monthly limits for this namespace
#      KSL_CENTRAL_USED_FILES, KSL_CENTRAL_USED_BYTES, KSL_CENTRAL_USED_RELEASES (0)  what this month's earlier deployments
#        took, as the portal shows it: the count is held to what is left of the month, not to the whole quota
# Credentials (never in the repository, never printed): ~/.gradle/gradle.properties or ORG_GRADLE_PROJECT_* variables,
#   mavenCentralUsername / mavenCentralPassword, and signing.keyId + signing.password + signing.secretKeyRingFile
#   or signingInMemoryKey + signingInMemoryKeyId + signingInMemoryKeyPassword.
set -euo pipefail
started=$(date +%s); given="$*"
# A release is built with the project's own compiler, flags and paths only, so that it is what the reproducibility checks
# rebuild: the variables that would change a native build are unset (tools/clean-build-env.sh, docs/guide/building.md).
. "$(cd "$(dirname "$0")/../.." && pwd)/tools/clean-build-env.sh"; ksl_clean_build_env note
root="$(cd "$(dirname "$0")/../.." && pwd)"; cd "$root"
. tools/check/llvm-tool.sh

version=""; dry=0; unsigned=0; resume=0; repro=0; release_commit=""; allow_over=0; allow_drift=0; gh=0; central_pre=0; count_only=0
while [ $# -gt 0 ]; do case "$1" in
  --dry-run) dry=1 ;; --github-prerelease) gh=1 ;; --central-prerelease) central_pre=1 ;; --unsigned) unsigned=1 ;; --resume) resume=1 ;; --repro) repro=1 ;; --allow-over-limit) allow_over=1 ;;
  --allow-toolchain-drift) allow_drift=1 ;; --count-only) count_only=1 ;; --release-commit) release_commit="${2:?--release-commit <sha>}"; shift ;;
  -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 0 ;;
  -*) echo "unknown option $1" >&2; exit 2 ;;
  *) [ -z "$version" ] || { echo "one version only" >&2; exit 2; }; version="$1" ;;
esac; shift; done
[ -n "$version" ] || { echo "usage: $0 <version> [--dry-run] [--resume] [--repro] (see --help)" >&2; exit 2; }
# drift accepted: the LLVM tools may come from another NDK than the pinned one (tools/clean-build-env.sh)
[ "$allow_drift" = 0 ] || ksl_allow_toolchain_drift

# io.kuicksilver's grant of 2026-11-14: 7 releases, 150 MB and 3900 files per month (2026-10-20: 100 MB, 2620 files;
# Sonatype's default is 1167 files, 78 MB)
max_files="${KSL_CENTRAL_MAX_FILES:-3900}"; max_bytes="${KSL_CENTRAL_MAX_BYTES:-150000000}"; max_releases="${KSL_CENTRAL_MAX_RELEASES:-7}"
used_files="${KSL_CENTRAL_USED_FILES:-0}"; used_bytes="${KSL_CENTRAL_USED_BYTES:-0}"; used_releases="${KSL_CENTRAL_USED_RELEASES:-0}"
for x in "$max_files" "$max_bytes" "$max_releases" "$used_files" "$used_bytes" "$used_releases"; do
  [[ "$x" =~ ^[0-9]+$ ]] || { echo "KSL_CENTRAL_MAX_* and KSL_CENTRAL_USED_* take whole numbers, not '$x'" >&2; exit 2; }
done
# what is left of the month: the count of this deployment is held to it
left_files=$((max_files - used_files)); left_bytes=$((max_bytes - used_bytes)); left_releases=$((max_releases - used_releases))
if [ -n "${KSL_GRADLE:-}" ]; then read -r -a G <<< "$KSL_GRADLE"; else G=(./gradlew --max-workers=2); fi   # a launcher sets its own --max-workers
out=build/release; logs="$out/logs"; art="$out/jni-artifacts"; m2="$root/$out/m2"
mkdir -p "$logs"
abi=$(sed -n 's/^#define KSL_ABI_VERSION \([0-9]*\)u/\1/p' kuicksilver-native/src/c/ksl.h)
ossl=$(sed -n 's/^version = "\(.*\)"/\1/p' gradle/openssl.toml)
head=$(git rev-parse HEAD); short=$(git rev-parse --short=7 HEAD)
sha() { (sha256sum "$@" 2>/dev/null || shasum -a 256 "$@") | cut -d' ' -f1; }
problems=0
refuse() { # a precondition: fatal for a release, a warning in a dry run
  if [ "$dry" = 1 ]; then echo "  WARN (a release would refuse): $*"; problems=$((problems+1)); else echo "REFUSED: $*" >&2; exit 1; fi
}
count() { # what the Central bundle holds: every artifact + .md5 + .sha1 + .asc (vanniktech 0.37: no maven-metadata, no checksums of .asc)
  local asc_est=870
  find "$m2/io/kuicksilver" -path "*/$version/*" -type f ! -name 'maven-metadata*' ! -name '*.md5' ! -name '*.sha1' ! -name '*.sha256' ! -name '*.sha512' |
  while read -r f; do printf '%s %s %s\n' "$(basename "$(dirname "$(dirname "$f")")")" "$(wc -c < "$f" | tr -d ' ')" "$f"; done |
  awk -v asc="$asc_est" '
    { a=$1; m=a; sub(/-(jvm|android|iosarm64|iossimulatorarm64|macosarm64|linuxx64|linuxarm64|mingwx64)$/, "", m)
      if ($3 ~ /\.asc$/) { ascb[m]+=$2; nasc[m]++; next }
      if (!((m, a) in pub)) { pub[m, a]=1; pubs[m]++ }; arts[m]++; bytes[m]+=$2 }
    END { for (m in arts) printf "%s %d %d %d %d\n", m, pubs[m], arts[m], arts[m]*4, bytes[m] + arts[m]*72 + (nasc[m] ? ascb[m] : arts[m]*asc) }' |
  sort | awk -v maxf="$left_files" -v maxb="$left_bytes" -v signed="$signed" -v usedf="$used_files" -v usedb="$used_bytes" '
    BEGIN { printf "     %-26s %5s %10s %8s %12s\n", "module", "pubs", "artifacts", "upload", "bytes" }
    { printf "     %-26s %5d %10d %8d %12d\n", $1, $2, $3, $4, $5; P+=$2; A+=$3; T+=$4; B+=$5 }
    END { printf "     %-26s %5d %10d %8d %12d  (%.2f MB)\n", "total", P, A, T, B, B/1000000
      printf "     Central limits left this month: %d files, %d bytes (%d files, %d bytes used before): %s\n", maxf, maxb, usedf, usedb, (T<=maxf && B<=maxb) ? "within" : "ABOVE"
      if (!signed) print "     (unsigned here: each .asc counted as 870 bytes, an armored 4096-bit RSA signature)"
      exit (T<=maxf && B<=maxb) ? 0 : 3 }'
}
# --count-only: the count of the publication an earlier run left in $m2, against what is left of the month, then stop
if [ "$count_only" = 1 ]; then
  ls "$m2"/io/kuicksilver/kuicksilver-bom/"$version"/*.pom > /dev/null 2>&1 \
    || { echo "--count-only: no publication of $version in $m2: run tools/release/local-release.sh $version --dry-run first" >&2; exit 2; }
  signed=0; [ -z "$(find "$m2/io/kuicksilver" -path "*/$version/*" -name '*.asc' | head -1)" ] || signed=1
  echo "== Central count of $version from $m2 (releases left this month: $left_releases of $max_releases)"
  set +e; count; rc=$?; set -e
  [ "$left_releases" -gt 0 ] || { echo "     no release left this month (KSL_CENTRAL_USED_RELEASES=$used_releases)"; rc=3; }
  exit "$rc"
fi
once_more() { "$@" || { echo "(failed; one retry: Docker image builds and yum mirrors fail transiently)"; "$@"; }; }
n=0
step() { # <name> <command...>: runs it with its output in build/release/logs/<n>.log, stops the release on failure
  local name="$1" log; shift; n=$((n+1)); log="$logs/$(printf '%02d' $n).log"
  printf '[%2d] %-58s' "$n" "$name"; local t0=$SECONDS
  if "$@" > "$log" 2>&1; then echo "ok ($((SECONDS-t0)) s)"; else echo "FAIL ($((SECONDS-t0)) s, see $log)"; tail -25 "$log" | sed 's/^/     | /'; exit 1; fi
}

echo "== Kuicksilver $version from $short ($([ "$dry" = 1 ] && echo "DRY RUN, nothing is uploaded" || { [ "$gh" = 1 ] && echo "GITHUB PRERELEASE, nothing is uploaded" || echo "RELEASE to the Central Portal"; }))"

# ---------------------------------------------------------------------------------------------------------------- 1. gate
echo "-- preconditions"
python3 -I "$root/tools/release/version.py" check release "$version" || { echo "REFUSED: version '$version' is not X.Y.Z[-alpha|beta|rcN] (tools/release/version.py)" >&2; exit 1; }
# a final version goes to Maven Central only; a dry run refuses it too, as it would build another kind of release
[ "$gh" = 0 ] || [[ "$version" == *-* ]] || { echo "REFUSED: --github-prerelease takes a prerelease (X.Y.Z-alphaN|betaN|rcN), not $version: a final version goes to Maven Central" >&2; exit 1; }
[ "$gh" = 0 ] || [ "$central_pre" = 0 ] || { echo "REFUSED: --github-prerelease and --central-prerelease exclude each other" >&2; exit 1; }
[ "$central_pre" = 0 ] || [[ "$version" == *-* ]] || { echo "REFUSED: --central-prerelease takes a prerelease, not $version" >&2; exit 1; }
# the month's Central quota: what earlier deployments took is the operator's to give (0 when there were none), never assumed
if [ "$gh" = 0 ] && [ "$dry" = 0 ] && { [ -z "${KSL_CENTRAL_USED_RELEASES:+x}" ] || [ -z "${KSL_CENTRAL_USED_FILES:+x}" ] || [ -z "${KSL_CENTRAL_USED_BYTES:+x}" ]; }; then
  refuse "KSL_CENTRAL_USED_RELEASES, KSL_CENTRAL_USED_FILES and KSL_CENTRAL_USED_BYTES are not all set: give this month's earlier deployments from the portal (0 when there were none)"
fi
# the month's Central quota counts releases too (a deployment that is dropped counts all the same)
if [ "$gh" = 0 ] && [ "$left_releases" -le 0 ]; then
  refuse "no Central release left this month ($used_releases of $max_releases used, KSL_CENTRAL_USED_RELEASES): wait for the next month"
fi
# Central grants a few releases a month and never removes one: a prerelease goes to GitHub only unless asked for
[ "$gh" = 1 ] || [ "$central_pre" = 1 ] || [[ "$version" != *-* ]] || { echo "REFUSED: $version is a prerelease: --github-prerelease publishes it on GitHub only (docs/release.md, \"Prereleases on GitHub only\"); --central-prerelease sends it to Maven Central after all" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || refuse "the working tree is not clean (git status)"
if [ "$dry" = 0 ]; then   # a dry run may be offline: it uses what was fetched last
  # Maven Central never takes a version twice, and a second deployment of a published one only fails in the portal;
  # repo1 answers 200 for a published POM, 404 otherwise (up to an hour after Publish it may still say 404).
  # KSL_CENTRAL_PROBE: a command that prints the HTTP status for a URL (tools/release/local-release-test.sh stubs it)
  pom="https://repo1.maven.org/maven2/io/kuicksilver/kuicksilver-bom/$version/kuicksilver-bom-$version.pom"
  if [ -n "${KSL_CENTRAL_PROBE:-}" ]; then status=$("$KSL_CENTRAL_PROBE" "$pom" 2>/dev/null || true)
  else status=$(curl -s -o /dev/null -I -w '%{http_code}' --connect-timeout 10 --max-time 30 "$pom" 2>/dev/null || true); fi
  case "$status" in
    404) echo "  Maven Central: $version is not published" ;;
    200) refuse "$version is already on Maven Central ($pom)" ;;
    *) refuse "could not ask Maven Central whether $version is published (HTTP ${status:-no answer} for $pom)" ;;
  esac
  # the branch checks below read origin's branches: a maintenance branch made elsewhere, a branch pushed from elsewhere
  git fetch -q --prune origin || refuse "git fetch origin failed: the branch checks need origin's current branches"
fi
branch=$(git symbolic-ref --short -q HEAD || true)
# main, or the maintenance branch of this version's X.Y (docs/release.md, "Releasing from a maintenance branch")
release_branch="release/$(printf '%s' "$version" | cut -d. -f1-2).x"
push_branch=main
# once release/<X.Y>.x exists (here or fetched from origin), X.Y.* comes from it and not from main, which moves on to the
# next minor version: main's tree would be released under the patch version
rb_ref=""
for r in "refs/heads/$release_branch" "refs/remotes/origin/$release_branch"; do
  if git show-ref -q --verify "$r"; then rb_ref="$r"; break; fi
done
from_branch="$release_branch exists: release $version from it, not from main (docs/release.md, \"Releasing from a maintenance branch\")"
if [ -n "$release_commit" ]; then
  [ "$(git rev-parse "$release_commit^{commit}" 2>/dev/null)" = "$head" ] || refuse "--release-commit $release_commit is not HEAD ($short)"
  if [ -n "$rb_ref" ] && git merge-base --is-ancestor HEAD "$rb_ref" 2>/dev/null; then push_branch="$release_branch"
  elif git merge-base --is-ancestor HEAD main 2>/dev/null; then
    [ -z "$rb_ref" ] || refuse "release commit $short is on main but not on $release_branch; $from_branch"
  else refuse "release commit $short is not contained in main or $release_branch"; fi
elif [ "$branch" = main ]; then
  [ -z "$rb_ref" ] || refuse "HEAD is main, but $from_branch"
elif [ "$branch" = "$release_branch" ]; then
  push_branch="$branch"
elif [[ "$branch" =~ ^release/[0-9]+\.[0-9]+\.x$ ]]; then
  push_branch="$branch"
  refuse "HEAD is $branch ($short), the maintenance branch of ${branch#release/}, not of $version (that is $release_branch)"
else
  refuse "HEAD is ${branch:-detached} ($short), not main or $release_branch (or pass --release-commit <sha> for a commit of either)"
fi
grep -qxF "origin/$push_branch" <<< "$(git branch -r --contains HEAD --format='%(refname:short)' 2>/dev/null)" \
  || echo "  note: $short is not on origin/$push_branch yet; push $push_branch before the tag (step 6)"
# a branch tip behind origin would release an older commit than the branch has (a --release-commit names its commit on
# purpose, an older one included)
if [ -z "$release_commit" ] && [ -n "$branch" ] && git show-ref -q --verify "refs/remotes/origin/$branch"; then
  behind=$(git rev-list --count "HEAD..refs/remotes/origin/$branch" 2>/dev/null || echo 0)
  [ "$behind" = 0 ] || refuse "local $branch is behind origin by $behind commit(s); pull first (it would release $short, older than origin/$branch)"
fi
if git rev-parse -q --verify "refs/tags/v$version" >/dev/null; then
  [ "$(git rev-parse "v$version^{commit}")" = "$head" ] || refuse "tag v$version exists and names another commit"
fi
if ! grep -qE "^## \[$version\]" CHANGELOG.md; then
  refuse "CHANGELOG.md has no '## [$version]' section (move [Unreleased] under the version)"
# a maintenance branch prepares the section before the date is known (docs/release.md): a placeholder must not ship
elif ! grep -qE "^## \[$version\] - [0-9]{4}-[0-9]{2}-[0-9]{2}$" CHANGELOG.md; then
  refuse "CHANGELOG.md: '$(grep -E "^## \[$version\]" CHANGELOG.md | head -1)' has no release date (## [$version] - YYYY-MM-DD)"
fi
# the tree is the line of $version (docs/release.md, "Every release", step 2): every Gradle and sample version fallback is
# <X.Y.Z>-SNAPSHOT of it, and for a final version the README, docs/install.md, the iOS guide, the quickstart and llms-small.txt name it as the version to depend on. A
# release commit made without that step would ship README coordinates of the previous version, or be another line's tree.
base="${version%%-*}"
# the listed files must have a fallback (a lost one is refused too); a build file that is not listed yet, such as a new
# sample's, is found by its getOrElse("X.Y.Z-SNAPSHOT") and checked as well (with -Pkuicksilver.fromMavenLocal=true a
# stale fallback resolves whatever old snapshot is in ~/.m2)
fallbacks=(build-logic/src/main/kotlin/kuicksilver.kmp.gradle.kts build-logic/src/main/kotlin/kuicksilver.release.gradle.kts
    kuicksilver-bom/build.gradle.kts samples/realtime-telemetry/build.gradle.kts samples/ios/shared/build.gradle.kts
    samples/ios/kuicksilver-swift/build.gradle.kts samples/compose-demo/build.gradle.kts samples/kq-cli/build.gradle.kts
    samples/http3-server/build.gradle.kts samples/webtransport-chat/build.gradle.kts)   # the tools read the default (tools/release/version.py default), no fallback of their own
while IFS= read -r f; do
  case " ${fallbacks[*]} " in *" $f "*) ;; *) fallbacks+=("$f") ;; esac
done < <(git grep -lE 'getOrElse\("[0-9]+\.[0-9]+\.[0-9]+-SNAPSHOT"\)' -- '*.gradle.kts' 2>/dev/null || true)
for f in "${fallbacks[@]}"; do
  have=$(grep -ohE '[0-9]+\.[0-9]+\.[0-9]+-SNAPSHOT' "$f" 2>/dev/null | sort -u | tr '\n' ' ' || true)
  [ "$have" = "$base-SNAPSHOT " ] || refuse "$f names ${have:-no X.Y.Z-SNAPSHOT version }instead of $base-SNAPSHOT: this tree is not the $base line (the commit that prepares $version sets every fallback)"
done
if [ "$base" = "$version" ]; then
  for f in README.md docs/install.md docs/guide/ios.md docs/guide/quickstart.md llms-small.txt; do   # coordinates, the SwiftPM package version and xcframework URL, "X.Y.Z is on Maven Central"
    have=$(grep -oE 'io\.kuicksilver:kuicksilver-[a-z0-9-]+:[0-9][-.A-Za-z0-9]*|releases/download/v[0-9][-.A-Za-z0-9]*/|kuicksilver-swift", \.upToNextMinor\(from: "[0-9][-.A-Za-z0-9]*"|[0-9]+\.[0-9]+\.[0-9]+[-.A-Za-z0-9]* is on Maven Central' "$f" 2>/dev/null \
      | sed -E 's/^io\.kuicksilver:kuicksilver-[a-z0-9-]+://; s/^releases\/download\/v([^/]*)\/$/\1/; s/^kuicksilver-swift", \.upToNextMinor\(from: "([^"]*)"$/\1/; s/ is on Maven Central$//' | sort -u | tr '\n' ' ' || true)
    [ "$have" = "$version " ] || refuse "$f names ${have:-no version }instead of $version (the commit that prepares $version sets the coordinates)"
  done
  # while a version is prepared on main, the README and docs/install.md say so; the release commit of that version removes it
  # (docs/release.md). Read as one line without Markdown's marks: the words may be on two lines, the version in bold
  v="${version//./\\.}"
  for f in README.md docs/install.md docs/guide/quickstart.md llms-small.txt; do
    if sed -E 's/^> ?//; s/[*`]//g' "$f" 2>/dev/null | tr -s '\n ' ' ' \
        | grep -E "release in preparation|(^|[^0-9.])$v is (still )?in preparation|[Uu]ntil $v is on Maven Central" >/dev/null; then
      refuse "$f still calls $version the release in preparation (\"release in preparation\" or \"Until $version is on Maven Central\"): the release commit removes that note"
    fi
  done
fi
# the Swift package (tools/release/swift-package.sh): what could fail at the end of the release fails now instead, before
# hours of building: the clone, a tag <version> already there, the manifest rendered and read back by SwiftPM (a dry run
# may be offline: a new repository, warnings)
swift_prep=("$version"); [ "$dry" = 1 ] && swift_prep+=(--dry-run)
if swift_out=$(bash tools/release/swift-package.sh prepare "${swift_prep[@]}" 2>&1); then
  grep -E 'WARN|prepared:' <<< "$swift_out" | sed 's/^ */  Swift package: /'
  problems=$((problems + $(grep -c 'WARN' <<< "$swift_out" || true)))
else refuse "the Swift package cannot be prepared: $( (grep -E 'REFUSED|FAIL' <<< "$swift_out" || printf '%s\n' "$swift_out") | tail -1 | sed 's/^REFUSED: //')"; fi
# the local gate: tools/ci/local-matrix.sh writes build/ci/gate/<commit>.stamp at its end
stamp="build/ci/gate/$head.stamp"
gate() { sed -n "s/^$1=//p" "$stamp" 2>/dev/null | head -1; }
if [ ! -f "$stamp" ]; then
  refuse "no local gate for $short: run tools/ci/local-matrix.sh --with-interop --with-windows on this commit ($stamp)"
else
  [ "$(gate result)" = pass ] || refuse "the local gate of $short did not pass ($(gate failed) failed step(s), tree $(gate tree); $stamp)"
  # a run of some steps (--only, --from) writes <commit>.partial, never the stamp; a stamp that does not say it ran every
  # step (selection=all, written by every full run) is refused all the same: a copied or older record is no gate
  [ "$(gate selection)" = all ] || refuse "the local gate record of $short does not say it ran every step (selection=$(gate selection); a run with --only or --from ran only some steps and is no gate)"
  for o in skip_android skip_docker; do [ "$(gate "$o")" = 0 ] || refuse "the local gate of $short ran with --${o//_/-}"; done
  for o in with_interop with_windows; do [ "$(gate "$o")" = 1 ] || refuse "the local gate of $short ran without --${o//_/-}"; done
  echo "  local gate: $(gate steps) steps passed on $short ($(gate finished))"
fi
# toolchains pinned in gradle/toolchains.toml (the CI setup action installs exactly these)
drift() { if [ "$allow_drift" = 1 ]; then echo "  WARN: $*"; else refuse "$* (or --allow-toolchain-drift)"; fi; }
ndk_pin=$(sed -n 's/^ndk = "\(.*\)".*/\1/p' gradle/toolchains.toml); xcode_pin=$(sed -n 's/^xcode = "\(.*\)".*/\1/p' gradle/toolchains.toml)
ndk_dir="${ANDROID_NDK_ROOT:-$HOME/Library/Android/sdk/ndk/$ndk_pin}"
[ "$(sed -n 's/^Pkg.Revision *= *//p' "$ndk_dir/source.properties" 2>/dev/null)" = "$ndk_pin" ] \
  || drift "NDK $ndk_pin is not installed (sdkmanager --install 'ndk;$ndk_pin'); the Android libraries would use $(ls "$HOME/Library/Android/sdk/ndk" 2>/dev/null | sort -V | tail -1)"
xcode_have=$(xcodebuild -version 2>/dev/null | sed -n 's/^Xcode //p')
[ "$xcode_have" = "$xcode_pin" ] || drift "Xcode $xcode_have is selected, gradle/toolchains.toml pins $xcode_pin (xcode-select -s)"
# the Android SDK for the AAR publications: local.properties (sdk.dir) or ANDROID_HOME, else the default macOS location
if ! grep -qs '^sdk.dir=' local.properties && [ -z "${ANDROID_HOME:-}${ANDROID_SDK_ROOT:-}" ]; then
  [ -d "$HOME/Library/Android/sdk" ] && export ANDROID_HOME="$HOME/Library/Android/sdk" || refuse "no Android SDK (sdk.dir in local.properties or ANDROID_HOME)"
fi
# the privacy pre-push hook of this checkout (tools/hooks/pre-push, docs/process.md): the tag and branch pushes that follow
# a release go through it, so it must be the repository's own and have the maintainer's names to look for
release_key_uids() { # the user IDs of the pinned release key (tools/release/kuicksilver-release-key.asc), in a keyring of its own
  local h out; h=$(mktemp -d /tmp/ksl-gpg.XXXXXX); chmod 700 "$h"
  out=$(gpg --homedir "$h" --batch --with-colons --show-keys tools/release/kuicksilver-release-key.asc 2>/dev/null || true)
  gpgconf --homedir "$h" --kill all >/dev/null 2>&1 || true; rm -rf "$h"
  awk -F: '/^fpr/ && !f { f = $10 } /^uid/ { u[++n] = $10 } END { if (f == "22C1F2E4FCE94B28EB2C7DB0492ABD95C8D0EC68") for (i = 1; i <= n; i++) print u[i] }' <<< "$out"
}
hooks_dir=$(git config core.hooksPath || true); [ -n "$hooks_dir" ] || hooks_dir="$(git rev-parse --git-common-dir)/hooks"
if ! cmp -s "$hooks_dir/pre-push" tools/hooks/pre-push || [ ! -x "$hooks_dir/pre-push" ]; then
  refuse "the privacy pre-push hook is not installed: ln -sf ../../tools/hooks/pre-push \"\$(git rev-parse --git-common-dir)/hooks/pre-push\" (docs/process.md)"
elif [ -z "$(git config --get-all kuicksilver.privacy.names || true)" ]; then
  refuse "no kuicksilver.privacy.names in git config: the pre-push hook and the scans need the maintainer's names (docs/process.md)"
elif [ -z "$(git config kuicksilver.privacy.identity || true)" ]; then
  refuse "no kuicksilver.privacy.identity in git config: the pre-push hook needs the one identity it allows (docs/process.md)"
elif [ "$(git config user.name || true) <$(git config user.email || true)>" != "$(git config kuicksilver.privacy.identity)" ]; then
  refuse "git config user.name/user.email of this checkout is not kuicksilver.privacy.identity: its commits would carry another identity and the pre-push hook refuse them"
elif [ -z "$(git config kuicksilver.privacy.tagger || true)" ]; then
  refuse "no kuicksilver.privacy.tagger in git config: the identity of the release key that release tags carry (docs/process.md)"
elif ! release_key_uids | grep -qxF "$(git config kuicksilver.privacy.tagger)"; then
  refuse "kuicksilver.privacy.tagger '$(git config kuicksilver.privacy.tagger)' is not a user ID of the release key 22C1F2E4…C8D0EC68 (tools/release/kuicksilver-release-key.asc): GitHub would not show the tags as Verified"
else echo "  privacy pre-push hook: installed, commits by $(git config kuicksilver.privacy.identity), tags by $(git config kuicksilver.privacy.tagger)"; fi
# release tags carry the release key's identity, commits keep the checkout's: the printed tag commands set it per command
tagger=$(git config kuicksilver.privacy.tagger || true); tagger_name="${tagger% <*}"; tagger_email="${tagger##*<}"; tagger_email="${tagger_email%>}"
tag_id=(-c "user.name=$tagger_name" -c "user.email=$tagger_email")
# credentials and signing: presence only, values are never read into this script's output
gp="${GRADLE_USER_HOME:-$HOME/.gradle}/gradle.properties"
has() { local v="ORG_GRADLE_PROJECT_$1"; [ -n "${!v:-}" ] || grep -qE "^[[:space:]]*$(printf '%s' "$1" | sed 's/\./\\./g')[[:space:]]*[=:][[:space:]]*[^[:space:]]" "$gp" 2>/dev/null; }
signed=0
if has signingInMemoryKey && has signingInMemoryKeyId && has signingInMemoryKeyPassword; then signed=1
elif has signing.keyId && has signing.password && has signing.secretKeyRingFile; then
  ring=$(sed -n 's/^[[:space:]]*signing\.secretKeyRingFile[[:space:]]*[=:][[:space:]]*//p' "$gp" 2>/dev/null | tail -1)
  if [ -z "$ring" ] || [ -f "$ring" ]; then signed=1; else refuse "signing.secretKeyRingFile in $gp names a missing file"; fi
fi
grep -qE '^[[:space:]]*kuicksilver\.sign[[:space:]]*=[[:space:]]*false' "$gp" gradle.properties 2>/dev/null && refuse "kuicksilver.sign=false is set in a gradle.properties"
[ "$signed" = 1 ] && echo "  signing key: configured" || refuse "no signing key (signing.keyId/password/secretKeyRingFile or signingInMemoryKey*) in $gp or the environment"
if [ "$gh" = 1 ]; then   # nothing goes to Central: the token is not looked at, and Gradle gets none from the environment
  unset ORG_GRADLE_PROJECT_mavenCentralUsername ORG_GRADLE_PROJECT_mavenCentralPassword
  echo "  Central Portal token: not read (--github-prerelease uploads nothing to Maven Central)"
elif has mavenCentralUsername && has mavenCentralPassword; then echo "  Central Portal token: configured"
else [ "$dry" = 1 ] && echo "  Central Portal token: not configured (not needed for a dry run)" || refuse "no mavenCentralUsername/mavenCentralPassword in $gp or the environment"; fi
if [ "$unsigned" = 1 ]; then
  [ "$dry" = 1 ] || { echo "REFUSED: --unsigned is for --dry-run only" >&2; exit 1; }
  signed=0; echo "  --unsigned: the local publication is not signed"
fi
sign_args=(); [ "$signed" = 1 ] || sign_args=(-Pkuicksilver.sign=false)
# --github-prerelease: Gradle gets the Central token empty (over any gradle.properties) and cannot run the Central upload
[ "$gh" = 1 ] && sign_args+=(-PmavenCentralUsername= -PmavenCentralPassword= -x publishToMavenCentral)
P=(-Pkuicksilver.version="$version" -Pkuicksilver.openssl.prebuilt=true -x :kuicksilver-native:buildJniHost ${sign_args[@]+"${sign_args[@]}"})

# ------------------------------------------------------------------------------------------------------------- 2. OpenSSL
echo "-- OpenSSL $ossl (all twelve targets rebuilt from the verified tarball)"
step "openssl: fetch and verify"                               bash tools/openssl/fetch.sh
# security review 2026-10-14, finding 3: nothing of build/openssl (a worktree's own, or downloaded by CI) or of the build
# cache is trusted for a release; -Pkuicksilver.openssl.prebuilt=true below then reuses exactly these builds, after checking
# their provenance.txt (openssl.gradle.kts)
export KSL_OPENSSL_FRESH=1
rm -rf build/openssl build/openssl-prefixed
for t in linux-x64 linux-arm64 mingw-x64; do   # Docker, one container at a time
  step "openssl: build $t (Docker)"                            once_more nice -n 10 bash tools/openssl/build-docker.sh "$t"
  step "openssl: no-sslkeylog ($t)"                            bash tools/check/keylog-disabled.sh "build/openssl/$t/include"
  step "openssl: no FIPS provider ($t)"                        bash tools/check/openssl-no-fips.sh "$t"
done
for t in macos-arm64 macos-x64 ios-arm64 ios-sim-arm64 android-arm64 android-x86_64 android-arm linux-x64-kn linux-arm64-kn; do
  step "openssl: build $t"                                     nice -n 10 bash tools/openssl/build.sh "$t"
  step "openssl: no-sslkeylog ($t)"                            bash tools/check/keylog-disabled.sh "build/openssl/$t/include"
  step "openssl: no FIPS provider ($t)"                        bash tools/check/openssl-no-fips.sh "$t"
done

# SwiftPM: the release asset the Swift package points at, from the OpenSSL just built
echo "-- Kuicksilver.xcframework (SwiftPM)"
xcf="$out/Kuicksilver.xcframework.zip"
step "xcframework: build, layout, SwiftPM checksum"            bash tools/release/xcframework.sh "$version"
xcf_sum=$(sed -n 's/^checksum \([0-9a-f]\{64\}\)$/\1/p' "$logs/$(printf '%02d' $n).log" | tail -1)
[[ "$xcf_sum" =~ ^[0-9a-f]{64}$ ]] || { echo "FAIL: no checksum in the xcframework log" >&2; exit 1; }
echo "     $xcf: $(wc -c < "$xcf" | tr -d ' ') bytes, checksum $xcf_sum"

# ------------------------------------------------------------------------------------------------------- 3. JNI libraries
echo "-- JNI libraries (ksl ABI $abi)"
classifiers="osx-aarch_64 osx-x86_64 linux-x86_64 linux-aarch_64 windows-x86_64"
lib_of() { case "$1" in osx-*) echo "libksl_${abi}_${1/-/_}.dylib" ;; linux-*) echo "libksl_${abi}_${1/-/_}.so" ;; windows-*) echo "libksl_${abi}_${1/-/_}.dll" ;; esac; }
build_jni() { # <classifier> <out dir, relative to the repository>: tools/build-jni.sh where CI builds it
  local cls="$1" o="$2"; rm -rf "$o"
  case "$cls" in
    osx-*) bash tools/build-jni.sh "$cls" "$root/$o" ;;
    linux-x86_64)   docker_jni linux/amd64 kuicksilver-openssl-linux-x64 "$cls" "$o" ;;
    linux-aarch_64) docker_jni linux/arm64 kuicksilver-openssl-linux-arm64 "$cls" "$o" ;;
    windows-x86_64) nice -n 10 bash tools/ci/jni-windows.sh "$o" ;;   # includes its export and export-directory checks
  esac
}
docker_jni() { # as tools/ci/docker-jvm.sh step 1: manylinux2014 gcc 10 and the JNI headers of the image's OpenJDK
  nice -n 10 bash tools/ci/docker-run.sh "$1" "$2" "set -e; [ -d /usr/lib/jvm/java/include ] || yum -q -y install java-11-openjdk-devel >/dev/null 2>&1 || true
    CC=/opt/rh/devtoolset-10/root/usr/bin/gcc JAVA_HOME=/usr/lib/jvm/java bash tools/build-jni.sh $3 $4"
}
check_lib() { # <classifier> <dir>: the checks CI runs on that library, plus its imports and the OpenSSL inside
  local cls="$1" d="$2" lib; lib=$(lib_of "$cls"); local f="$d/$cls/$lib" r="$d/resources/META-INF/native"
  [ -f "$f" ] || { echo "FAIL: $f missing"; return 1; }
  cmp -s "$f" "$r/$lib" || { echo "FAIL: $r/$lib differs from $f"; return 1; }
  [ "$(awk -v l="$lib" '$2 == l || $2 == "*"l {print $1}' "$r/manifest.sha256")" = "$(sha "$f")" ] || { echo "FAIL: manifest.sha256 does not match $lib"; return 1; }
  echo "OK: manifest.sha256 matches $lib"
  # the pinned OpenSSL inside, no sanitizer/coverage instrumentation or debug sections, the export whitelist
  local plat=windows; case "$cls" in osx-*) plat=macos ;; linux-*) plat=linux ;; esac
  bash tools/check/native-release.sh "$f" "$plat" || return 1
  local deps bad
  case "$cls" in
    osx-*)
      local want; want=$([ "$cls" = osx-aarch_64 ] && echo arm64 || echo x86_64)
      [ "$(lipo -archs "$f")" = "$want" ] || { echo "FAIL: $lib is $(lipo -archs "$f"), not $want"; return 1; }
      deps=$(otool -L "$f" | tail -n +2 | awk '{print $1}' | grep -vx "$(otool -D "$f" | tail -1)")   # minus its own install name
      bad=$(printf '%s\n' "$deps" | grep -vE '^(/usr/lib/libSystem\.B\.dylib|/usr/lib/libobjc\.A\.dylib|/System/Library/Frameworks/[A-Za-z]+\.framework/.*)$' || true) ;;
    linux-*)
      bash tools/check/glibc-floor.sh "$f" 2.17 || return 1
      deps=$("$(ksl_llvm_tool llvm-readelf)" -d "$f" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
      bad=$(printf '%s\n' "$deps" | grep -vE '^(libc\.so\.6|libm\.so\.6|libpthread\.so\.0|libdl\.so\.2|libresolv\.so\.2|ld-linux.*)$' || true) ;;
    windows-*)   # tools/ci/jni-windows.sh already ran the export whitelist and the export-directory check inside its container
      deps=$("$(ksl_llvm_tool llvm-objdump)" -p "$f" | sed -n 's/^ *DLL Name: *//p')
      bad=$(printf '%s\n' "$deps" | grep -viE '^(kernel32|msvcrt|ws2_32|crypt32|bcrypt|dnsapi|advapi32|user32|api-ms-win-crt-[a-z-]+-l1-1-0)\.dll$' || true) ;;
  esac
  [ -z "$(printf '%s' "$bad" | tr -d '[:space:]')" ] || { echo "FAIL: $lib imports $(echo $bad)"; return 1; }
  echo "OK: $lib imports only $(echo $deps)"
}
mkdir -p "$art"
for cls in $classifiers; do
  d="$art/jni-$cls"
  if [ "$resume" = 1 ] && [ "$(cat "$d/.built-for" 2>/dev/null)" = "$head $ossl" ]; then
    echo "     jni $cls: reused (built and checked for $short by an earlier run)"; continue
  fi
  rm -f "$d/.built-for"
  step "jni: build $cls"                                       build_jni "$cls" "$d"
  step "jni: check $cls"                                       check_lib "$cls" "$d"
  echo "$head $ossl" > "$d/.built-for"
done
step "jni: collect the five libraries"                         bash tools/ci/collect-jni.sh "$art"

# ---------------------------------------------------------------------------------------------------------------- 4. jar
echo "-- kuicksilver-native jar"
jar="kuicksilver-native/build/libs/kuicksilver-native-jvm-$version.jar"
step "jvm: jar with every JNI library"                         "${G[@]}" "${P[@]}" :kuicksilver-native:jvmJar
step "jvm: jar lists all five libraries"                       bash tools/ci/collect-jni.sh --check-jar "$jar"
check_jar() { # the libraries in the jar are the collected ones; the manifest names the pinned OpenSSL and this commit
  local dst=kuicksilver-native/build/jni/resources/META-INF/native e mf
  for e in $(cd "$dst" && ls libksl_* manifest.sha256); do
    [ "$(unzip -p "$jar" "META-INF/native/$e" | sha)" = "$(sha "$dst/$e")" ] || { echo "FAIL: META-INF/native/$e in the jar differs from $dst/$e"; return 1; }
    echo "OK: META-INF/native/$e"
  done
  [ "$(unzip -l "$jar" 'META-INF/native/*' | grep -c 'META-INF/native/libksl_')" = 5 ] || { echo "FAIL: not exactly five libraries in the jar"; return 1; }
  mf=$(unzip -p "$jar" META-INF/MANIFEST.MF | tr -d '\r'); echo "$mf"
  printf '%s\n' "$mf" | grep -qx "OpenSSL-Version: $ossl" || { echo "FAIL: manifest OpenSSL-Version is not $ossl"; return 1; }
  printf '%s\n' "$mf" | grep -qx "Ksl-ABI: $abi" || { echo "FAIL: manifest Ksl-ABI is not $abi"; return 1; }
  printf '%s\n' "$mf" | grep -qx "Ksl-Revision: $short" || { echo "FAIL: manifest Ksl-Revision is not $short"; return 1; }
}
step "jvm: jar libraries and manifest"                         check_jar
echo "     $jar: $(wc -c < "$jar" | tr -d ' ') bytes, sha256 $(sha "$jar")"

if [ "$repro" = 1 ]; then
  echo "-- reproducibility (second build, compared byte for byte; reported, never fatal)"
  repro_libs() {
    local cls lib a b rc=0
    for cls in $classifiers; do
      lib=$(lib_of "$cls"); a="$art/jni-$cls/$cls/$lib"; b="$out/repro/jni-$cls/$cls/$lib"
      build_jni "$cls" "$out/repro/jni-$cls" >/dev/null 2>&1 || { echo "FAIL $cls: second build failed"; rc=1; continue; }
      if cmp -s "$a" "$b"; then echo "SAME $cls $lib $(sha "$a")"; else echo "DIFF $cls $lib $(sha "$a") vs $(sha "$b")"; rc=1; fi
    done; return $rc
  }
  repro_jar() {
    local first; first=$(sha "$jar"); cp "$jar" "$out/repro/first.jar"
    "${G[@]}" "${P[@]}" :kuicksilver-native:jvmJar --rerun >/dev/null || return 1
    if [ "$(sha "$jar")" = "$first" ]; then echo "SAME jar $first"; else echo "DIFF jar $first vs $(sha "$jar")"; return 1; fi
  }
  mkdir -p "$out/repro"
  if repro_libs > "$out/repro/libs.txt" 2>&1; then echo "     libraries: all five byte-identical"; else echo "     libraries: differences, see $out/repro/libs.txt"; fi
  sed 's/^/       /' "$out/repro/libs.txt"
  if repro_jar > "$out/repro/jar.txt" 2>&1; then echo "     jar: byte-identical"; else echo "     jar: differs, see $out/repro/jar.txt"; fi
  sed 's/^/       /' "$out/repro/jar.txt"
fi

# --------------------------------------------------------------------------------------------- 5. local publication and count
echo "-- publication into $out/m2 (count against the Central limits)"
rm -rf "$m2"
step "publish: publishToMavenLocal ($([ "$signed" = 1 ] && echo signed || echo unsigned))" "${G[@]}" "${P[@]}" -Dmaven.repo.local="$m2" publishToMavenLocal
set +e; count | tee "$out/count.txt"; within=${PIPESTATUS[0]}; set -e
[ "$within" = 0 ] || [ "$within" = 3 ] || { echo "FAIL: counting the publication"; exit 1; }
if [ "$within" = 3 ] && [ "$gh" = 1 ]; then echo "  note: above the Central limits (reported only: --github-prerelease uploads nothing to Central)"
elif [ "$within" = 3 ]; then
  [ "$allow_over" = 1 ] && echo "  WARN: above the Central limits (--allow-over-limit)" || refuse "the deployment is above the Central limits (ask central-support@sonatype.com, or --allow-over-limit within the 30 days of grace)"
fi
# security review 2026-10-14, findings 3 and 4: the Android and Kotlin/Native artifacts carry their own static OpenSSL
check_aar() {
  local aar; aar=$(ls "$m2"/io/kuicksilver/kuicksilver-native-android/"$version"/kuicksilver-native-android-"$version".aar 2>/dev/null | head -1)
  [ -n "$aar" ] || { echo "FAIL: no kuicksilver-native-android-$version.aar in $m2"; return 1; }
  bash tools/check/native-release.sh "$aar" aar
}
check_klibs() {
  local t k dir rc=0 n=0
  for t in iosarm64 iossimulatorarm64 macosarm64 linuxx64 linuxarm64 mingwx64; do
    k=$(ls "$m2"/io/kuicksilver/kuicksilver-native-"$t"/"$version"/*cinterop-ksl*.klib 2>/dev/null | head -1)
    [ -n "$k" ] || { echo "FAIL: no cinterop klib of kuicksilver-native-$t $version"; rc=1; continue; }
    dir="$out/klib-check/$t"; rm -rf "$dir"; mkdir -p "$dir/x"; unzip -q -o "$k" -d "$dir/x"
    find "$dir/x" -name 'lib*.a' -exec cp {} "$dir/" \;
    echo "== $t: $(basename "$k")"; bash tools/check/native-release.sh "$dir" archives || rc=1; n=$((n+1))
  done
  [ "$n" = 6 ] || rc=1; return $rc
}
step "android: AAR libksl.so (OpenSSL, exports, no sanitizers)"  check_aar
step "native: klib archives (OpenSSL, ksl_ prefix, no sanitizers)" check_klibs
# 0.2.0 and 0.2.1 were withdrawn for a build path in their Kotlin/Native artifacts: no published file (jar, AAR, klib, and
# what they hold: .so, .dll, .dylib, .a, cstubs.bc) and not the xcframework zip may name a home directory
step "privacy: no home-directory path in any artifact"          python3 -I tools/check/build-paths.py "$m2/io/kuicksilver" "$xcf"
# a Maven consumer imports the BOM and depends on kuicksilver-<m>-jvm: the BOM constrains every published artifact, no other
step "bom: constrains every published artifact, and only those"  python3 -I tools/check/bom-coverage.py "$m2/io/kuicksilver" "$version"
echo "     local repository for consumer checks: $m2 (bash tools/check/consumer-smoke.sh [--android] $version with KSL_MAVEN_REPO=$m2)"
# --github-prerelease: the publication as a Maven repository zip for the GitHub release, made before the provenance so
# that the provenance names it; scanned as the publication is
gh_assets=()
if [ "$gh" = 1 ]; then
  echo "-- Maven repository for the GitHub prerelease (instead of the Central deployment)"
  repo_zip="$out/kuicksilver-$version-maven-repository.zip"; repo_doc="$out/kuicksilver-$version-maven-repository.md"
  sums_file="$out/kuicksilver-$version-SHA256SUMS"
  rm -f "$repo_zip" "$repo_zip.asc" "$repo_doc" "$repo_doc.asc" "$sums_file" "$sums_file.asc"
  gr_args=(--version "$version" --m2 "$m2" --out-dir "$out" --time "$(git log -1 --format=%ct HEAD)"); [ "$signed" = 1 ] && gr_args+=(--signed)
  step "github: Maven repository zip (checksums, metadata, .asc)" python3 -I tools/release/github-repository.py pack "${gr_args[@]}"
  tail -1 "$logs/$(printf '%02d' $n).log" | sed 's/^/     /'
  step "privacy: no home-directory path in the repository zip"   python3 -I tools/check/build-paths.py "$repo_zip" "$repo_doc"
  gh_assets=("$repo_zip" "$repo_doc")
fi

# supply chain: for the GitHub release, never uploaded to Central (the count above stays what Central receives)
echo "-- SBOM and provenance (GitHub release files, not part of the Central deployment)"
sbom_zip="$out/kuicksilver-$version-sbom.zip"; prov="$out/kuicksilver-$version.intoto.jsonl"
stmt="$out/provenance/statement.json"; payload="$out/provenance/payload.json"; pae="$out/provenance/payload.pae"
rm -rf "$out/provenance"; mkdir -p "$out/provenance"
rm -f "$sbom_zip" "$sbom_zip.asc" "$prov" "$prov.asc" "$xcf.asc"
step "sbom: CycloneDX per publication, schema 1.6, archive"      "${G[@]}" "${P[@]}" sbomZip
echo "     $sbom_zip: $(unzip -Z1 "$sbom_zip" | wc -l | tr -d ' ') documents, sha256 $(sha "$sbom_zip")"
prov_args=(--version "$version" --m2 "$m2" --out "$stmt" --started "$started" --sbom-zip "$sbom_zip" --extra-subject "$xcf"
  --options "$given" --gate "$stamp")
for f in ${gh_assets[@]+"${gh_assets[@]}"}; do prov_args+=(--extra-subject "$f"); done
[ "$dry" = 1 ] && prov_args+=(--dry-run); [ "$signed" = 1 ] && prov_args+=(--signed)
step "provenance: in-toto statement, SLSA provenance v1"         python3 tools/release/provenance.py "${prov_args[@]}"
tail -1 "$logs/$(printf '%02d' $n).log" | sed 's/^/     /'
# the in-toto bundle (.intoto.jsonl, the name OpenSSF Scorecard recognises as provenance): one DSSE envelope whose
# signature is the release key's over the envelope's PAE
step "provenance: DSSE payload and PAE"                          python3 tools/release/dsse.py payload "$stmt" "$payload" "$pae"
if [ "$signed" = 1 ]; then
  step "sign: provenance envelope (release key, over the PAE)"   "${G[@]}" "${P[@]}" signReleaseFiles -Pkuicksilver.release.sign="$pae"
  step "sign: envelope signature by 22C1F2E4…C8D0EC68"           bash tools/release/verify-signature.sh "$pae"
  step "provenance: in-toto bundle, signed DSSE envelope"        python3 tools/release/dsse.py envelope "$payload" "$prov" --sig "$pae.asc" --keyid 22C1F2E4FCE94B28EB2C7DB0492ABD95C8D0EC68
  to_sign=("$prov" "$sbom_zip" "$xcf" ${gh_assets[@]+"${gh_assets[@]}"})
  step "sign: provenance, SBOM archive, xcframework$([ "$gh" = 1 ] && echo ", repository") (release key)" "${G[@]}" "${P[@]}" signReleaseFiles -Pkuicksilver.release.sign="$(IFS=,; echo "${to_sign[*]}")"
  step "sign: signatures by 22C1F2E4…C8D0EC68"                   bash tools/release/verify-signature.sh "${to_sign[@]}"
else
  step "provenance: in-toto bundle, unsigned DSSE envelope"      python3 tools/release/dsse.py envelope "$payload" "$prov"
  echo "     not signed (no key, or --unsigned): a release signs the envelope and the three files with the release key"
fi
# the SBOM archive and the provenance go to the GitHub release: they may not name a home directory either
step "privacy: no home-directory path in the SBOM and provenance" python3 -I tools/check/build-paths.py "$sbom_zip" "$prov" "$stmt" "$payload"

if [ "$gh" = 1 ]; then
  # the checksums of every asset of the GitHub prerelease, their signatures included; then the list itself signed
  assets=("$repo_zip" "$repo_doc" "$sbom_zip" "$prov" "$xcf")
  if [ "$signed" = 1 ]; then   # a signed run signed every asset above: a missing signature stops it
    for f in "${assets[@]}"; do [ -f "$f.asc" ] || { echo "FAIL: $f.asc is missing in a signed run" >&2; exit 1; }; assets+=("$f.asc"); done
  fi
  step "github: SHA256SUMS of the assets"                        python3 -I tools/release/github-repository.py sums --out "$sums_file" "${assets[@]}"
  if [ "$signed" = 1 ]; then
    step "sign: SHA256SUMS (release key)"                        "${G[@]}" "${P[@]}" signReleaseFiles -Pkuicksilver.release.sign="$sums_file"
    step "sign: SHA256SUMS signature by 22C1F2E4…C8D0EC68"        bash tools/release/verify-signature.sh "$sums_file"
    assets+=("$sums_file" "$sums_file.asc")
  else assets+=("$sums_file"); fi
  step "privacy: no home-directory path in SHA256SUMS"           python3 -I tools/check/build-paths.py "$sums_file"
  echo "     assets for the GitHub prerelease ($(printf '%s\n' "${assets[@]}" | wc -l | tr -d ' ') files):"
  sed 's/^/       /' "$sums_file"
fi

# the Swift package: its next commit, naming the zip above; signed, tagged and pushed by hand after the GitHub release
# (docs/release.md, step 6). Never fatal: the release is complete without it, and it can be made again by hand.
echo "-- Swift package kuicksilver/kuicksilver-swift (committed, not signed, tagged or pushed)"
swift_out="$out/kuicksilver-swift"
swift_args=("$version" "$xcf_sum" --source-commit "$head" --out "$swift_out"); [ "$dry" = 1 ] && swift_args+=(--dry-run)
swift_manual="tools/release/swift-package.sh finish $version $xcf_sum --source-commit $head"
n=$((n+1)); swift_log="$logs/$(printf '%02d' $n).log"
if bash tools/release/swift-package.sh finish "${swift_args[@]}" > "$swift_log" 2>&1; then
  printf '[%2d] %-58s%s\n' "$n" "swift package: commit $version" "ok"
  grep -E ' on (main|release/)|WARN' "$swift_log" | sed 's/^ */     /'
  swift_next=$(sed -n '/^  Swift package, once/,$p' "$swift_log")
  # what will be public (and its tag immutable): UTC dates, no home-directory path in any file
  step "swift package: UTC dates, no home-directory path"      bash tools/release/swift-package-check.sh files "$version" --package "$swift_out"
else
  printf '[%2d] %-58s%s\n' "$n" "swift package: commit $version" "FAILED (not fatal, see $swift_log)"
  tail -5 "$swift_log" | sed 's/^/     | /'
  swift_next="  Swift package: its commit failed ($swift_log). After fixing the cause, run
    $swift_manual
  and follow the commands it prints."
fi

# --------------------------------------------------------------------------------------------------------------- 6. upload
if [ "$gh" = 1 ]; then   # no upload: the GitHub prerelease and the Swift package by hand, the checks before the Swift tag
  if [ "$dry" = 1 ]; then
    echo; echo "dry run of $version (--github-prerelease) on $short complete: nothing uploaded$([ "$problems" -gt 0 ] && echo "; $problems precondition(s) a release would refuse (WARN above)")."
    exit 0
  fi
  cat <<NEXT

GitHub prerelease $version built and signed; nothing is uploaded, nothing goes to Maven Central. Next, by hand, in this
order (docs/release.md, "Prereleases on GitHub only"; the Swift package tag is immutable, so its checks come first):
  1. The Swift package against the local zip (an empty package, iOS Simulator and iOS builds):
       tools/release/swift-package-check.sh local $version
  2. The tag (UTC, like every commit and tag here):
       export TZ=UTC
       git $(printf '%q ' "${tag_id[@]}")tag -s v$version -m "Kuicksilver $version" $short && git push origin $push_branch v$version
  3. The GitHub release as a draft (not public yet, and pages.yml does not run):
       gh release create v$version --draft --prerelease --verify-tag --title "Kuicksilver $version" \\
         --notes-file <release notes linking https://github.com/kuicksilver/kuicksilver/blob/v$version/CHANGELOG.md#<its section> (at the tag: the final merges it away; a body takes at most 125,000 characters), with $repo_doc appended> \\
         $(printf '%s ' "${assets[@]}")
  4. The draft's zip against Package.swift (gh download, GitHub's digest, SHA-256), then publish it, then the public URL:
       tools/release/swift-package-check.sh remote $version --draft
       gh release edit v$version --draft=false
       tools/release/swift-package-check.sh remote $version
  5. Only then the Swift package (swift-package-check.sh prepush right before its push):
$swift_next
  6. From an empty package, exact: "$version":
       tools/release/swift-package-check.sh resolve $version
  7. Maven: from an empty Gradle project as $repo_doc says (download, shasum -a 256 -c, unzip, the file: repository).
NEXT
  exit 0
fi
if [ "$dry" = 1 ]; then
  echo; echo "dry run of $version on $short complete: nothing uploaded$([ "$problems" -gt 0 ] && echo "; $problems precondition(s) a release would refuse (WARN above)")."
  exit 0
fi
echo "-- upload"
# the source tarballs the build verified, attached to the GitHub release next to the six files (docs/release.md, step 6)
src_dir="${src_dir:-build/openssl-work/src}"
src_tars=$(ls "$src_dir"/openssl-*.tar.gz "$src_dir"/openssl-*.tar.gz.asc "$src_dir"/zlib-*.tar.gz "$src_dir"/zlib-*.tar.gz.asc \
  "$src_dir"/brotli-*.tar.gz 2>/dev/null | tr '\n' ' ' || true)
[ -n "$src_tars" ] || echo "  WARN: no source tarballs in $src_dir: attach the verified OpenSSL, zlib and brotli tarballs to the GitHub release by hand (docs/release.md, step 6)"
# the upload may fail on the network (the portal answers HTTP 408 to a slow upload of a large bundle): the next steps are
# printed all the same, with the browser upload in their place
n=$((n+1)); upload_log="$logs/$(printf '%02d' $n).log"
printf '[%2d] %-58s' "$n" "release: publishToMavenCentral (one deployment, not released)"
if "${G[@]}" "${P[@]}" publishToMavenCentral > "$upload_log" 2>&1; then upload_ok=1; echo "ok"
else upload_ok=0; echo "FAIL (see $upload_log)"; tail -15 "$upload_log" | sed 's/^/     | /'; fi
if [ "$upload_ok" = 1 ]; then
  first="Deployment uploaded; nothing is released yet. Next, by hand:"
  portal="  1. https://central.sonatype.com/publishing/deployments: the deployment of io.kuicksilver $version must read VALIDATED"
else
  first="The upload FAILED; nothing is released. If the portal answered HTTP 408 (a timeout on a large bundle), the bundle
may have arrived all the same: look before uploading again, since every deployment counts against the month's releases."
  portal="  1. https://central.sonatype.com/publishing/deployments: a deployment of io.kuicksilver $version is there? Use it.
     Only if there is none: https://central.sonatype.com/publishing, Publish Component, and the bundle the run left in
     build/publish/, io.kuicksilver-$version-*.zip, the newest one of this version (older bundles stay in that folder:
     check the name and the time). The deployment must read VALIDATED"
fi
if [ "$central_pre" = 1 ]; then
cat <<NEXT

$first
$portal
     (every module, every platform publication, the BOM, signatures and checksums). If it FAILED: Drop it, fix, run again
     (a dropped deployment still counts against the month's quota).
  2. Before Publish (a version on Central can never be removed): the Swift package against the local zip,
       tools/release/swift-package-check.sh local $version
  3. Press Publish. It reads PUBLISHING, then PUBLISHED (minutes); repo1.maven.org follows within about an hour.
  4. Consumer check from Central: tools/check/consumer-smoke.sh --central $version, and the Android app:
       tools/check/consumer-smoke.sh --central --android $version
  5. Only once the deployment reads PUBLISHED, the tag (UTC):
       export TZ=UTC
       git $(printf '%q ' "${tag_id[@]}")tag -s v$version -m "Kuicksilver $version" $short && git push origin $push_branch v$version
  6. The GitHub release as a draft prerelease, with notes that link the CHANGELOG section at the tag
     (https://github.com/kuicksilver/kuicksilver/blob/v$version/CHANGELOG.md#<its section>; at most 125,000 characters):
       gh release create v$version --draft --prerelease --verify-tag --title "Kuicksilver $version" --notes-file <notes> \\
         $sbom_zip $sbom_zip.asc $prov $prov.asc $xcf $xcf.asc $src_tars
     (the zip under exactly that name: the Swift package names it, with checksum $xcf_sum). Then the draft's zip against
     Package.swift, publish the draft, and the public URL:
       tools/release/swift-package-check.sh remote $version --draft
       gh release edit v$version --draft=false
       tools/release/swift-package-check.sh remote $version
  7. Only then the Swift package (its tag is immutable; swift-package-check.sh prepush right before its push):
$swift_next
  8. From an empty package, exact: "$version":
       tools/release/swift-package-check.sh resolve $version
  9. The documentation site of the prerelease (no /latest/): gh workflow run pages -f version=$version
 10. The release as a user checks it: tools/verify/verify-release.sh $version
NEXT
else
cat <<NEXT

$first
$portal
     (every module, every platform publication, the BOM, signatures and checksums). If it FAILED: Drop it, fix, run again.
  2. Press Publish. It reads PUBLISHING, then PUBLISHED (minutes); repo1.maven.org follows within about an hour.
  3. Consumer check from Central: tools/check/consumer-smoke.sh --central $version, and the Android app:
     tools/check/consumer-smoke.sh --central --android $version (docs/release.md, "Every release", step 5).
  4. Then, and only then: TZ=UTC git $(printf '%q ' "${tag_id[@]}")tag -s v$version -m "Kuicksilver $version" $short && git push origin $push_branch v$version,
     and the GitHub release from the tag with release notes that link the CHANGELOG section at the tag,
     https://github.com/kuicksilver/kuicksilver/blob/v$version/CHANGELOG.md#<its section> (a release body takes at most
     125,000 characters), with these files attached:
     $sbom_zip(.asc), $prov(.asc), $xcf(.asc)
     and the source tarballs: $src_tars
     (the zip under exactly that name: the Swift package names it, with checksum $xcf_sum).
  5. Once the GitHub release is published (the zip's URL resolves now), the Swift package:
$swift_next
  6. The release as a user checks it: tools/verify/verify-release.sh $version
NEXT
fi
[ "$upload_ok" = 1 ] || exit 1
