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
# Builds samples/realtime-telemetry's main source sets from mavenLocal() (its tests need kuicksilver-testing, which is not published).
# Env: KSL_MAVEN_REPO  a local repository other than ~/.m2/repository (passed to Gradle as -Dmaven.repo.local), e.g. the
#      build/release/m2 of tools/release/local-release.sh, so a release candidate never lands in ~/.m2.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
if [ "${1:-}" = --central ]; then
  version="${2:?usage: consumer-smoke.sh --central <version>}"
  cd "$root/samples/realtime-telemetry"
  ../../gradlew --max-workers=2 -q --refresh-dependencies -Pkuicksilver.fromMavenCentral=true -Pkuicksilver.version="$version" compileKotlinJvm compileKotlinMacosArm64 jvmJar
  echo "consumer smoke: samples/realtime-telemetry built from Maven Central with io.kuicksilver:*:$version"
  exit 0
fi
android=false; [ "${1:-}" = --android ] && { android=true; shift; }
version="${1:-0.3.0-SNAPSHOT}"
repo="${KSL_MAVEN_REPO:-$HOME/.m2/repository}"
for m in native tls ktor-network quic http3 ktor-client ktor-server bom; do
  d="$repo/io/kuicksilver/kuicksilver-$m/$version"
  [ -d "$d" ] || { echo "missing in mavenLocal: kuicksilver-$m $version (run publishToMavenLocal)" >&2; exit 1; }
done
if $android; then
  aars=()
  for m in native tls ktor-network quic http2 http3 ktor-client ktor-server; do
    a="$repo/io/kuicksilver/kuicksilver-$m-android/$version/kuicksilver-$m-android-$version.aar"
    [ -f "$a" ] || { echo "missing in mavenLocal: $a (run publishToMavenLocal)" >&2; exit 1; }
    aars+=("$a")
  done
  bash "$root/tools/check/aar-kotlin-module.sh" "${aars[@]}"
  cd "$root/samples/compose-demo"
  # both Kotlin compilations run again, never from the build cache: Gradle's compile class path normalization ignores
  # resources, so an AAR that lost its module index (and only that) leaves an earlier compilation up to date
  ../../gradlew --max-workers=2 -q --no-build-cache ${KSL_MAVEN_REPO:+-Dmaven.repo.local="$KSL_MAVEN_REPO"} -Pkuicksilver.fromMavenLocal=true -Pkuicksilver.version="$version" \
    :composeApp:compileAndroidMain --rerun :androidApp:compileDebugKotlin --rerun :androidApp:assembleDebug
  echo "consumer smoke: samples/compose-demo's Android app built from mavenLocal() ($repo) with io.kuicksilver:*:$version"
  exit 0
fi
cd "$root/samples/realtime-telemetry"
../../gradlew --max-workers=2 -q ${KSL_MAVEN_REPO:+-Dmaven.repo.local="$KSL_MAVEN_REPO"} -Pkuicksilver.fromMavenLocal=true -Pkuicksilver.version="$version" compileKotlinJvm compileKotlinMacosArm64 jvmJar
echo "consumer smoke: samples/realtime-telemetry built from mavenLocal() ($repo) with io.kuicksilver:*:$version"
