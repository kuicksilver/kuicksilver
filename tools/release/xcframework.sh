#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Kuicksilver.xcframework.zip for SwiftPM (docs/guide/ios.md, "Swift only"; docs/release.md, "Every release"): builds it
# from samples/ios/kuicksilver-swift with -Pkuicksilver.version=<version>, checks its layout (two slices, the privacy
# manifest and the licences in each framework, the dSYMs, the version in Info.plist), copies it to build/release/ and prints its SwiftPM
# checksum, which `swift package compute-checksum` must agree with.
#
# The checksum is what the Swift package kuicksilver/kuicksilver-swift names for the release (tools/release/swift-package.sh,
# called by local-release.sh with this zip). Any checkout directory gives the same zip: no commit hash, no timestamp,
# source paths relative to the checkout (-Xklib-relative-path-base in kuicksilver.kmp.gradle.kts, -Xdebug-prefix-map in
# the umbrella's build), so a rebuild of the tag can be compared with the release asset.
#
# Code signature: with KSL_CODESIGN_IDENTITY set, the xcframework is signed with `codesign` (Xcode checks the signature
# of an xcframework since Xcode 15) before it is zipped again the reproducible way (sorted entries, the fixed 1980-02-01
# times of Gradle's zip). The release identity is a self-signed code signing certificate; its SHA-256 fingerprint is in
# docs/verifying.md and pinned in tools/verify/verify-release.sh. A signature carries its signing time, so a rebuild of
# the tag matches the release by its unpacked files, the _CodeSignature/ directory left out, not by the zip bytes. Without the variable the
# zip is not signed and a note says so; --require-signature (the release) fails instead.
#
# Usage: tools/release/xcframework.sh <version> [--gradle-arg <arg>]... [--require-signature] [--dry-run]
#        tools/release/xcframework.sh --sign-zip <in.zip> <out.zip> [--dry-run]
#   --sign-zip         sign the xcframework inside an existing zip and write the signed zip (no build, no layout check)
#   --dry-run          print the build and signing commands and run neither
# Env: KSL_GRADLE  the Gradle launcher (default ./gradlew --max-workers=2), as for local-release.sh
#      KSL_CODESIGN_IDENTITY  the codesign identity (a certificate name or SHA-1 hash in the keychain; "-" signs ad hoc,
#                       for tests only: an ad-hoc signature names no certificate and verify-release.sh rejects it)
set -euo pipefail
start="$PWD"; root="$(cd "$(dirname "$0")/../.." && pwd)"; cd "$root"
version=""; extra=(); require_sig=0; dry=0; sign_in=""; sign_out=""
while [ $# -gt 0 ]; do case "$1" in
  --gradle-arg) extra+=("${2:?--gradle-arg <arg>}"); shift ;;
  --require-signature) require_sig=1 ;;
  --dry-run) dry=1 ;;
  --sign-zip) sign_in="${2:?--sign-zip <in.zip> <out.zip>}"; sign_out="${3:?--sign-zip <in.zip> <out.zip>}"; shift 2
    case "$sign_in" in /*) ;; *) sign_in="$start/$sign_in" ;; esac
    case "$sign_out" in /*) ;; *) sign_out="$start/$sign_out" ;; esac ;;
  -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 0 ;;
  -*) echo "unknown option $1" >&2; exit 2 ;;
  *) [ -z "$version" ] || { echo "one version only" >&2; exit 2; }; version="$1" ;;
esac; shift; done
identity="${KSL_CODESIGN_IDENTITY:-}"

# sign_zip <in.zip> <out.zip>: the xcframework of in.zip signed with $identity, zipped again into out.zip
sign_zip() {
  local in="$1" out="$2" dir
  if [ "$dry" = 1 ]; then
    echo "dry run: codesign --force --timestamp=none --sign '${identity:-<KSL_CODESIGN_IDENTITY>}' Kuicksilver.xcframework (from $in)"
    echo "dry run: codesign --verify --strict Kuicksilver.xcframework; zip it again into $out"
    return 0
  fi
  [ -n "$identity" ] || { echo "FAIL: KSL_CODESIGN_IDENTITY is not set" >&2; return 1; }
  [ -f "$in" ] || { echo "FAIL: no $in" >&2; return 1; }
  command -v codesign > /dev/null || { echo "FAIL: codesign is not available (macOS only)" >&2; return 1; }
  # the zip comes from this build, but its entries are still checked before anything is extracted
  if unzip -Z1 "$in" | grep -qE '(^/|(^|/)\.\.(/|$))'; then echo "FAIL: $in has an absolute or '..' entry" >&2; return 1; fi
  dir=$(mktemp -d)
  unzip -q "$in" -d "$dir"
  [ -d "$dir/Kuicksilver.xcframework" ] || { rm -rf "${dir:?}"; echo "FAIL: no Kuicksilver.xcframework in $in" >&2; return 1; }
  [ "$identity" != "-" ] || echo "note: ad-hoc signature (KSL_CODESIGN_IDENTITY=-): for tests only, it names no certificate" >&2
  codesign --force --timestamp=none --sign "$identity" "$dir/Kuicksilver.xcframework" \
    || { rm -rf "${dir:?}"; echo "FAIL: codesign could not sign with '$identity'" >&2; return 1; }
  codesign --verify --strict "$dir/Kuicksilver.xcframework" \
    || { rm -rf "${dir:?}"; echo "FAIL: the new signature does not verify" >&2; return 1; }
  # the zip as Gradle writes it: sorted entries, directories included, every time 1980-02-01 00:00, the file modes kept
  python3 -I - "$dir" "$out" <<'PY' || { rm -rf "${dir:?}"; return 1; }
import os, sys, zipfile
src, out = sys.argv[1], sys.argv[2]
names = []
for base, dirs, files in os.walk(src):
    for d in dirs: names.append(os.path.relpath(os.path.join(base, d), src) + "/")
    for f in files: names.append(os.path.relpath(os.path.join(base, f), src))
with zipfile.ZipFile(out + ".tmp", "w", zipfile.ZIP_DEFLATED) as z:
    for n in sorted(names):
        p = os.path.join(src, n)
        if os.path.islink(p.rstrip("/")): sys.exit(f"FAIL: {n} is a symbolic link")
        info = zipfile.ZipInfo(n, (1980, 2, 1, 0, 0, 0))
        info.external_attr = (os.stat(p).st_mode & 0xFFFF) << 16
        if n.endswith("/"): z.writestr(info, b"")
        else:
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(p, "rb") as f: z.writestr(info, f.read())
os.replace(out + ".tmp", out)
PY
  rm -rf "${dir:?}"
}

if [ -n "$sign_in" ]; then
  [ -z "$version" ] || { echo "--sign-zip takes no version" >&2; exit 2; }
  sign_zip "$sign_in" "$sign_out"; exit $?
fi
python3 -I "$root/tools/release/version.py" check release "$version" 2>/dev/null || { echo "usage: $0 <X.Y.Z[-rcN]> (not '$version')" >&2; exit 2; }
if [ -n "${KSL_GRADLE:-}" ]; then read -r -a G <<< "$KSL_GRADLE"; else G=(./gradlew --max-workers=2); fi
if [ "$require_sig" = 1 ] && [ -z "$identity" ] && [ "$dry" = 0 ]; then
  echo "FAIL: --require-signature, and KSL_CODESIGN_IDENTITY is not set" >&2; exit 1
fi

built=samples/ios/kuicksilver-swift/build/spm/Kuicksilver.xcframework.zip
out=build/release/Kuicksilver.xcframework.zip
if [ "$dry" = 1 ]; then
  echo "dry run: ${G[*]} -p samples/ios --no-build-cache -Pkuicksilver.version=$version -Pkuicksilver.openssl.prebuilt=true ${extra[*]:+${extra[*]} }:kuicksilver-swift:zipKuicksilverXCFramework"
  if [ -n "$identity" ] || [ "$require_sig" = 1 ]; then sign_zip "$built" "$out"; else echo "dry run: not signed (KSL_CODESIGN_IDENTITY is not set)"; fi
  exit 0
fi
rm -f "$built" "$out"
# no build cache: the release takes nothing from earlier builds but what Gradle's own up-to-date checks vouch for
"${G[@]}" -p samples/ios --no-build-cache -Pkuicksilver.version="$version" -Pkuicksilver.openssl.prebuilt=true \
  ${extra[@]+"${extra[@]}"} :kuicksilver-swift:zipKuicksilverXCFramework
[ -f "$built" ] || { echo "FAIL: $built was not written" >&2; exit 1; }

# layout: what SwiftPM and Xcode need, and what docs/guide/ios.md promises
check_layout() {
  local list rc=0 s e plist v
  list=$(unzip -Z1 "$built")
  for e in Kuicksilver.xcframework/Info.plist \
      Kuicksilver.xcframework/ios-arm64/Kuicksilver.framework/Kuicksilver \
      Kuicksilver.xcframework/ios-arm64/Kuicksilver.framework/PrivacyInfo.xcprivacy \
      Kuicksilver.xcframework/ios-arm64/Kuicksilver.framework/LICENSE \
      Kuicksilver.xcframework/ios-arm64/Kuicksilver.framework/NOTICE \
      Kuicksilver.xcframework/ios-arm64/Kuicksilver.framework/licenses/LICENSE.openssl.txt \
      Kuicksilver.xcframework/ios-arm64/Kuicksilver.framework/licenses/LICENSE.zlib.txt \
      Kuicksilver.xcframework/ios-arm64/Kuicksilver.framework/licenses/LICENSE.brotli.txt \
      Kuicksilver.xcframework/ios-arm64-simulator/Kuicksilver.framework/LICENSE \
      Kuicksilver.xcframework/ios-arm64-simulator/Kuicksilver.framework/NOTICE \
      Kuicksilver.xcframework/ios-arm64-simulator/Kuicksilver.framework/licenses/LICENSE.openssl.txt \
      Kuicksilver.xcframework/ios-arm64-simulator/Kuicksilver.framework/licenses/LICENSE.zlib.txt \
      Kuicksilver.xcframework/ios-arm64-simulator/Kuicksilver.framework/licenses/LICENSE.brotli.txt \
      Kuicksilver.xcframework/ios-arm64/Kuicksilver.framework/Info.plist \
      Kuicksilver.xcframework/ios-arm64/dSYMs/Kuicksilver.framework.dSYM/Contents/Info.plist \
      Kuicksilver.xcframework/ios-arm64-simulator/Kuicksilver.framework/Kuicksilver \
      Kuicksilver.xcframework/ios-arm64-simulator/Kuicksilver.framework/PrivacyInfo.xcprivacy \
      Kuicksilver.xcframework/ios-arm64-simulator/dSYMs/Kuicksilver.framework.dSYM/Contents/Info.plist; do
    grep -qxF "$e" <<< "$list" || { echo "FAIL: $e is not in the zip" >&2; rc=1; }
  done
  # anything outside the xcframework (a stray file, an absolute or parent path) would be extracted next to the package
  s=$(grep -vE '^Kuicksilver\.xcframework/' <<< "$list" || true)
  [ -z "$s" ] || { echo "FAIL: entries outside Kuicksilver.xcframework/: $(tr '\n' ' ' <<< "$s")" >&2; rc=1; }
  ! grep -qE '(^|/)\.\.(/|$)' <<< "$list" || { echo "FAIL: a '..' entry in the zip" >&2; rc=1; }
  plist=$(mktemp); unzip -p "$built" Kuicksilver.xcframework/ios-arm64/Kuicksilver.framework/Info.plist > "$plist"
  v=$(plutil -extract CFBundleShortVersionString raw -o - "$plist" 2>/dev/null || true); rm -f "$plist"
  [ "$v" = "${version%%-*}" ] || { echo "FAIL: the framework's CFBundleShortVersionString is '$v', not ${version%%-*}" >&2; rc=1; }
  return $rc
}
check_layout
mkdir -p build/release
if [ -n "$identity" ]; then
  sign_zip "$built" "$out"
  unzip -Z1 "$out" | grep -qxF Kuicksilver.xcframework/_CodeSignature/CodeResources \
    || { echo "FAIL: the signed zip has no Kuicksilver.xcframework/_CodeSignature/CodeResources" >&2; exit 1; }
  built="$out"; check_layout
else
  echo "note: Kuicksilver.xcframework is not signed (KSL_CODESIGN_IDENTITY is not set)" >&2
  cp "$built" "$out"
fi
sum=$( (sha256sum "$out" 2>/dev/null || shasum -a 256 "$out") | cut -d' ' -f1)
# SwiftPM's own computation (a SHA-256 of the file today), run in an empty directory: it leaves a .build directory behind
spmdir=$(mktemp -d); spm=$(cd "$spmdir" && swift package compute-checksum "$root/$out" 2>/dev/null || true); rm -rf "${spmdir:?}"
if [ -n "$spm" ]; then
  [ "$spm" = "$sum" ] || { echo "FAIL: swift package compute-checksum says $spm, sha256 is $sum" >&2; exit 1; }
else
  echo "note: swift package compute-checksum is not available; the checksum is the file's SHA-256" >&2
fi
echo "$out: $(wc -c < "$out" | tr -d ' ') bytes"
echo "checksum $sum"

