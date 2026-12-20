#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Consumer smoke test : the published artifacts, not the composite build, must be enough for an application.
# Usage: tools/check/consumer-smoke.sh [version]   — after `./gradlew publishToMavenLocal [-Pkuicksilver.version=<version>]`.
#        tools/check/consumer-smoke.sh --central <version>   — after a release: the artifacts from Maven Central only.
#        tools/check/consumer-smoke.sh --android [version]   — an Android application from mavenLocal(): every published
#          AAR carries its Kotlin module index (tools/check/aar-kotlin-module.sh), then samples/compose-demo's debug APK
#          (:androidApp:assembleDebug, no includeBuild), whose TopLevelApi.kt imports top-level functions (quicClientConfig,
#          tlsConfig) from the AARs. Needs the Android SDK (ANDROID_HOME) with the demo's compileSdk.
#        tools/check/consumer-smoke.sh --central --android <version>   — the same after a release, from Maven Central only:
#          the AARs downloaded from repo1.maven.org for the gate, the debug APK built with --refresh-dependencies.
# Builds samples/realtime-telemetry's main source sets from mavenLocal() (its tests need kuicksilver-testing, which is not published).
# The modules are those that apply kuicksilver.publish (as tools/check/aar-kotlin-module.sh finds them), and kuicksilver-bom.
# Env: KSL_MAVEN_REPO  a local repository other than ~/.m2/repository (passed to Gradle as -Dmaven.repo.local), e.g. the
#      build/release/m2 of tools/release/local-release.sh, so a release candidate never lands in ~/.m2.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
modules=()
for b in "$root"/kuicksilver-*/build.gradle.kts; do
  if grep -q 'id("kuicksilver.publish")' "$b"; then modules+=("$(basename "$(dirname "$b")")"); fi
done
[ ${#modules[@]} -gt 0 ] || { echo "consumer-smoke.sh: no module applies kuicksilver.publish" >&2; exit 2; }
compose_android() { # <gradle args...>: samples/compose-demo's debug APK
  cd "$root/samples/compose-demo"
  # both Kotlin compilations run again, never from the build cache: Gradle's compile class path normalization ignores
  # resources, so an AAR that lost its module index (and only that) leaves an earlier compilation up to date
  ../../gradlew --max-workers=2 -q --no-build-cache "$@" \
    :composeApp:compileAndroidMain --rerun :androidApp:compileDebugKotlin --rerun :androidApp:assembleDebug
}
if [ "${1:-}" = --central ]; then
  if [ "${2:-}" = --android ]; then
    version="${3:?usage: consumer-smoke.sh --central --android <version>}"
    dl=$(mktemp -d); trap 'rm -rf "$dl"' EXIT
    aars=()
    for m in "${modules[@]}"; do
      a="$dl/$m-android-$version.aar"
      curl -fsSL --proto =https --proto-redir =https --retry 3 -o "$a" "https://repo1.maven.org/maven2/io/kuicksilver/$m-android/$version/$m-android-$version.aar" \
        || { echo "missing on Maven Central: io.kuicksilver:$m-android:$version" >&2; exit 1; }
      aars+=("$a")
    done
    bash "$root/tools/check/aar-kotlin-module.sh" "${aars[@]}"
    compose_android --refresh-dependencies -Pkuicksilver.fromMavenCentral=true -Pkuicksilver.version="$version"
    echo "consumer smoke: samples/compose-demo's Android app built from Maven Central with io.kuicksilver:*:$version"
    exit 0
  fi
  version="${2:?usage: consumer-smoke.sh --central [--android] <version>}"
  cd "$root/samples/realtime-telemetry"
  ../../gradlew --max-workers=2 -q --refresh-dependencies -Pkuicksilver.fromMavenCentral=true -Pkuicksilver.version="$version" compileKotlinJvm compileKotlinMacosArm64 jvmJar
  echo "consumer smoke: samples/realtime-telemetry built from Maven Central with io.kuicksilver:*:$version"
  exit 0
fi
android=false; [ "${1:-}" = --android ] && { android=true; shift; }
version="${1:-$(bash "$root/tools/docs/version-at.sh")}"   # the build's default (tools/release/version.py)
repo="${KSL_MAVEN_REPO:-$HOME/.m2/repository}"
for m in "${modules[@]}" kuicksilver-bom; do
  d="$repo/io/kuicksilver/$m/$version"
  [ -d "$d" ] || { echo "missing in mavenLocal: $m $version (run publishToMavenLocal)" >&2; exit 1; }
done
if $android; then
  aars=()
  for m in "${modules[@]}"; do
    a="$repo/io/kuicksilver/$m-android/$version/$m-android-$version.aar"
    [ -f "$a" ] || { echo "missing in mavenLocal: $a (run publishToMavenLocal)" >&2; exit 1; }
    aars+=("$a")
  done
  bash "$root/tools/check/aar-kotlin-module.sh" "${aars[@]}"
  compose_android ${KSL_MAVEN_REPO:+-Dmaven.repo.local="$KSL_MAVEN_REPO"} -Pkuicksilver.fromMavenLocal=true -Pkuicksilver.version="$version"
  echo "consumer smoke: samples/compose-demo's Android app built from mavenLocal() ($repo) with io.kuicksilver:*:$version"
  exit 0
fi
cd "$root/samples/realtime-telemetry"
../../gradlew --max-workers=2 -q ${KSL_MAVEN_REPO:+-Dmaven.repo.local="$KSL_MAVEN_REPO"} -Pkuicksilver.fromMavenLocal=true -Pkuicksilver.version="$version" compileKotlinJvm compileKotlinMacosArm64 jvmJar
echo "consumer smoke: samples/realtime-telemetry built from mavenLocal() ($repo) with io.kuicksilver:*:$version"
