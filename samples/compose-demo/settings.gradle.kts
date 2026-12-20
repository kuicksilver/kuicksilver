// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0

// The Compose Multiplatform demo as an outside project would build it: `composeApp` (the shared UI and screen models,
// Android and iOS), `androidApp` (the Android application around it), `server` (the JVM demo server). They depend on
// io.kuicksilver:* by coordinates; the composite build below substitutes this repository's modules for them, as in
// samples/ios. A real application drops includeBuild and takes the published artifacts. Not published.
// In CI only (kuicksilver.centralMirror=true, set by .github/actions/setup): Google's mirror of Maven Central first,
// Central the fallback (../../settings.gradle.kts says why); never with -Pkuicksilver.fromMavenCentral=true, which tests
// Central itself. A real application leaves the mirror out.
pluginManagement {
    repositories {
        if (providers.gradleProperty("kuicksilver.centralMirror").orNull == "true" &&
            providers.gradleProperty("kuicksilver.fromMavenCentral").orNull != "true") {
            maven("https://maven-central.storage-download.googleapis.com/maven2/") {
                name = "MavenCentralMirror"
                // never a plugin marker (Central has some, the Plugin Portal all), the Plugin Portal's own
                // plugins or Google's own groups: Gradle asks the next repository only after a 404, so a 403,
                // 429 or 5xx the mirror answered for a module it does not have would fail the resolution
                mavenContent {
                    releasesOnly()
                    excludeModuleByRegex(".*", ".*\\.gradle\\.plugin")
                    excludeModule("org.jmailen.gradle", "kotlinter-gradle")
                    excludeModule("org.jetbrains.kotlinx", "kotlinx-benchmark-plugin")
                    // published to the Plugin Portal as other builds than Central's (another jar, another .module);
                    // gradle/verification-metadata.xml pins the Portal's
                    excludeModule("org.jetbrains.compose", "compose-gradle-plugin")
                    excludeModule("org.jetbrains.compose.hot-reload", "hot-reload-gradle-plugin")
                    excludeGroupByRegex("org\\.gradle\\.kotlin(\\..*)?")
                    excludeGroupByRegex("androidx\\..*")
                    excludeGroupByRegex("com\\.android(\\..*)?")
                    excludeGroupByRegex("com\\.google\\.android\\..*") // its subgroups (gms, material, ...); com.google.android itself (annotations) is Central's
                    excludeGroupByRegex("com\\.google\\.testing\\.platform(\\..*)?")
                }
            }
        }
        gradlePluginPortal()
        mavenCentral()
        google()
    }
}
// -Pkuicksilver.fromMavenLocal=true builds the demo from the artifacts in ~/.m2 instead, -Pkuicksilver.fromMavenCentral=true
// from Maven Central only (the Android consumer smoke tests of a release: `tools/check/consumer-smoke.sh [--central] --android`).
val fromMavenLocal = providers.gradleProperty("kuicksilver.fromMavenLocal").orNull == "true"
val fromMavenCentral = providers.gradleProperty("kuicksilver.fromMavenCentral").orNull == "true"
dependencyResolutionManagement {
    repositories {
        // io.kuicksilver only from there: a module missing in it fails the build instead of coming from Maven Central
        if (fromMavenLocal) exclusiveContent { forRepository { mavenLocal() }; filter { includeGroup("io.kuicksilver") } }
        if (providers.gradleProperty("kuicksilver.centralMirror").orNull == "true" && !fromMavenCentral) {
            maven("https://maven-central.storage-download.googleapis.com/maven2/") {
                name = "MavenCentralMirror"
                // never a plugin marker (Central has some, the Plugin Portal all), the Plugin Portal's own
                // plugins or Google's own groups: Gradle asks the next repository only after a 404, so a 403,
                // 429 or 5xx the mirror answered for a module it does not have would fail the resolution
                mavenContent {
                    releasesOnly()
                    excludeModuleByRegex(".*", ".*\\.gradle\\.plugin")
                    excludeModule("org.jmailen.gradle", "kotlinter-gradle")
                    excludeModule("org.jetbrains.kotlinx", "kotlinx-benchmark-plugin")
                    excludeGroupByRegex("org\\.gradle\\.kotlin(\\..*)?")
                    excludeGroupByRegex("androidx\\..*")
                    excludeGroupByRegex("com\\.android(\\..*)?")
                    excludeGroupByRegex("com\\.google\\.android\\..*") // its subgroups (gms, material, ...); com.google.android itself (annotations) is Central's
                    excludeGroupByRegex("com\\.google\\.testing\\.platform(\\..*)?")
                }
            }
        }
        mavenCentral()
        google()
    }
    // Kotlin, AGP, Ktor and coroutines at the versions of the repository's own build (gradle/libs.versions.toml), so a
    // bump there moves every sample with it; a real application keeps a catalog of its own
    versionCatalogs {
        create("libs") {
            from(files("../../gradle/libs.versions.toml"))
            // the demo's own: Compose Multiplatform (the library does not use it), 1.12.2, whose Gradle plugin pairs it with
            // Material 3 1.9.0 (ComposeBuildConfig)
            version("compose-multiplatform", "1.12.2")
            version("compose-material3", "1.9.0")
            plugin("jetbrains-compose", "org.jetbrains.compose").versionRef("compose-multiplatform")
            plugin("kotlin-multiplatform", "org.jetbrains.kotlin.multiplatform").versionRef("kotlin")
            plugin("kotlin-jvm", "org.jetbrains.kotlin.jvm").versionRef("kotlin")
            plugin("kotlin-compose", "org.jetbrains.kotlin.plugin.compose").versionRef("kotlin")
            plugin("android-application", "com.android.application").versionRef("agp")
            plugin("android-kotlin-multiplatform-library", "com.android.kotlin.multiplatform.library").versionRef("agp")
        }
    }
}
rootProject.name = "kuicksilver-compose-demo"

// The version floors of ../../settings.gradle.kts, for this build's own tool configurations (the composite build does not
// carry them over): the Android and Kotlin plugins ask for releases with known vulnerabilities (OSV), each floor is the
// first fixed release. None of these configurations reaches the app.
gradle.lifecycle.beforeProject {
    val constraints = dependencies.constraints
    configurations.configureEach {
        val floors = when {
            // GHSA-7r82-7xv7-xcpj: com.android.tools:sdklib asks for httpmime 4.5.6, which asks for httpclient 4.5.6
            name == "androidLintTool" || name.startsWith("unified-test-platform-") ->
                listOf("org.apache.httpcomponents:httpclient:4.5.14")
            // GHSA-ccrj-gw8r-854m, GHSA-rcgg-9c38-7xpx: org.jetbrains.kotlin:swift-export-embeddable asks for 1.41.0
            name == "swiftExportClasspath" -> listOf("io.opentelemetry:opentelemetry-api:1.67.0")
            else -> emptyList()
        }
        for (floor in floors) {
            dependencyConstraints.add(constraints.create(floor) { because("first release without the known vulnerabilities") })
        }
    }
}
include(":composeApp", ":androidApp", ":server")
if (!fromMavenLocal && !fromMavenCentral) includeBuild("../..")
