// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0

plugins {
    kotlin("jvm")
    application
}

val kuicksilver = rootProject.extra["kuicksilver"] as String

kotlin {
    jvmToolchain(21)
    compilerOptions {
        allWarningsAsErrors.set(true)
        optIn.add("io.kuicksilver.annotations.ExperimentalKuicksilverApi")
    }
}

dependencies {
    implementation(platform("io.kuicksilver:kuicksilver-bom:$kuicksilver"))   // one version for every Kuicksilver module
    implementation("io.kuicksilver:kuicksilver-ktor-server")
    implementation(libs.ktor.server.core)   // the repository's Ktor (the catalog of settings.gradle.kts)
    testImplementation(kotlin("test"))
}

tasks.test { useJUnitPlatform() }

// ./gradlew -p samples/compose-demo :server:run --args="--help"; :server:installDist for server/netem.sh
application {
    mainClass.set("io.kuicksilver.sample.compose.server.DemoServerKt")
}
