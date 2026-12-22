<!--
Copyright 2026 The Kuicksilver Authors
SPDX-License-Identifier: Apache-2.0
-->

# Samples

Each directory here is a Gradle build of its own that depends on `io.kuicksilver:*` by coordinates, the way your project
would. What each one shows is in its README and in [this table](../README.md#see-it-work).

## Where the library comes from

- **This repository** (the default): `settings.gradle.kts` includes the repository root (`includeBuild("../..")`), and
  Gradle substitutes its modules for the coordinates. Run a sample from the repository root, for example
  `./gradlew -p samples/kq-cli jvmTest`.
- **Maven Local**, `-Pkuicksilver.fromMavenLocal=true`: the artifacts `./gradlew publishToMavenLocal` put in `~/.m2`,
  without the composite build.
- **Maven Central**, `-Pkuicksilver.fromMavenCentral=true` (the samples that have it): the published
  release only.

Choose the version of the last two with `-Pkuicksilver.version=<version>`, a published one for Maven Central
([Install](../docs/install.md#versions) names the newest); without it they take the one the sample's build script names, a
snapshot.

## Versions and copying a sample out

A sample's versions are in its own catalog, `gradle/libs.versions.toml`, which Gradle imports as `libs` without any
code in `settings.gradle.kts`. Nothing of a sample reads a file of the repository outside its directory but the
composite build of the default mode, so a sample copied out of the repository configures on its own with
`-Pkuicksilver.fromMavenLocal=true` or `-Pkuicksilver.fromMavenCentral=true` (or after you drop `includeBuild` from its
settings). Drop the `gradle/verification-*` links too: they point at the repository's dependency verification.

## For maintainers

CI builds every sample. `tools/check/consumer-smoke.sh --central` builds those with `kuicksilver.fromMavenCentral` against a
published release. The version each build script names (`getOrElse("...")`) is a literal kept by hand
([release.md](../docs/release.md#every-release)).

Kotlin, AGP, Ktor and coroutines are the repository's own versions, written again in each catalog, and so are the
version floors the repository's build pins for its tools (opentelemetry-api for Swift export, the Android plugin's
jose4j, jdom2 and httpclient). `tools/check/samples-versions.py` keeps them equal: it fails when a sample's catalog
differs from `gradle/libs.versions.toml` or from a floor of the repository's build scripts, when a sample script writes
a version instead of taking it from its catalog (the few that must, listed with a reason in
`tools/check/samples-versions.allow`), and when a sample reads the repository's catalog. After a version bump in the
repository, `python3 tools/check/samples-versions.py --write` copies it into the samples' catalogs.
