// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0

plugins {
    alias(libs.plugins.kotlin.multiplatform)
}

val kuicksilver = providers.gradleProperty("kuicksilver.version").getOrElse("0.3.0-SNAPSHOT")   // the version under test (of the BOM); the composite build substitutes it unless -Pkuicksilver.fromMavenLocal=true

kotlin {
    jvmToolchain(21)
    jvm {
        mainRun { mainClass.set("io.kuicksilver.sample.telemetry.MainKt") }
    }
    macosArm64()

    sourceSets {
        commonMain.dependencies {
            implementation(project.dependencies.platform("io.kuicksilver:kuicksilver-bom:$kuicksilver"))   // one version for every Kuicksilver module
            implementation("io.kuicksilver:kuicksilver-quic")
        }
        commonTest.dependencies {
            implementation(kotlin("test"))
            implementation("io.kuicksilver:kuicksilver-testing:$kuicksilver")   // a test fixture, not in the BOM
        }
    }
}

// Swift export, which this sample does not use, asks for opentelemetry-api 1.41.0 (GHSA-ccrj-gw8r-854m,
// GHSA-rcgg-9c38-7xpx). The repository's dependency verification covers this build, so it takes the first fixed release
// (the catalog's opentelemetry-api). The Kotlin plugin creates the configuration late, hence matching().
configurations.matching { it.name == "swiftExportClasspath" }.configureEach {
    dependencyConstraints.add(project.dependencies.constraints.create(libs.opentelemetry.api.get()))
}

// A test JVM out of heap exits at once and leaves a heap dump in build/test-heap-dumps, as the repository's modules do (the
// kuicksilver.test-jvm plugin of its build-logic, which this build of its own cannot apply): never a JVM that hangs a CI job.
tasks.withType<Test>().configureEach {
    val dumps = layout.buildDirectory.dir("test-heap-dumps").get().asFile
    val dumpPath = workingDir.toPath().relativize(dumps.toPath()).toString().replace(File.separatorChar, '/')
    jvmArgs("-XX:+ExitOnOutOfMemoryError", "-XX:+HeapDumpOnOutOfMemoryError", "-XX:HeapDumpPath=$dumpPath")
    doFirst { dumps.mkdirs() }
}
