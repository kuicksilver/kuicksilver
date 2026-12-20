// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0

// An external-style consumer: it depends on io.kuicksilver:* by coordinates, and the composite build below substitutes
// the modules of this repository for them. A real application drops includeBuild and takes the published artifacts.
pluginManagement {
    repositories { gradlePluginPortal(); mavenCentral(); google() }
}
// -Pkuicksilver.fromMavenLocal=true builds the sample from the artifacts in ~/.m2 instead, -Pkuicksilver.fromMavenCentral=true
// from Maven Central only.
val fromMavenLocal = providers.gradleProperty("kuicksilver.fromMavenLocal").orNull == "true"
val fromMavenCentral = providers.gradleProperty("kuicksilver.fromMavenCentral").orNull == "true"
dependencyResolutionManagement {
    repositories {
        if (fromMavenLocal) mavenLocal()
        mavenCentral()
        google()
    }
    // Kotlin, AGP, Ktor and coroutines at the versions of the repository's own build (gradle/libs.versions.toml), so a
    // bump there moves every sample with it; a real application keeps a catalog of its own
    versionCatalogs {
        create("libs") {
            from(files("../../gradle/libs.versions.toml"))
            plugin("kotlin-multiplatform", "org.jetbrains.kotlin.multiplatform").versionRef("kotlin")
        }
    }
}
rootProject.name = "kq-cli"
if (!fromMavenLocal && !fromMavenCentral) includeBuild("../..")
