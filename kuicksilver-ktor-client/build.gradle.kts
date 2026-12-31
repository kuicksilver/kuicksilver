// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0

// Ktor client engine: HttpClient(Kuicksilver) — HTTP/3, HTTP/2 and HTTP/1.1 over TLS 1.3, Alt-Svc discovery (docs/guide/ktor.md).
import java.util.Properties
import java.util.concurrent.TimeUnit

plugins {
    id("kuicksilver.kmp")
    id("kuicksilver.publish")
    id("kuicksilver.android-runtime-jars")
}
kotlin {
    // the device tests' network security config (src/androidDeviceTest/res/xml) needs Android resources; the library has none
    android {
        androidResources { enable = true }
        // ServiceLoader instantiates KuicksilverEngineContainer by name: an app shrinking with R8 must keep it (proguard.txt in the AAR)
        optimization { consumerKeepRules.publish = true; consumerKeepRules.file("consumer-rules.pro") }
    }
    sourceSets {
        commonMain.dependencies {
            api(project(":kuicksilver-http3"))
            api(project(":kuicksilver-http2"))
            api(project(":kuicksilver-ktor-network"))
            api(libs.ktor.client.core)
            implementation(libs.ktor.http.cio)
            implementation(libs.ktor.websockets)
        }
        commonTest.dependencies {
            implementation(project(":kuicksilver-testkit"))
            implementation(project(":kuicksilver-ktor-server"))   // the peer of the engine tests (test scope is outside the layer rule)
            implementation(libs.ktor.server.websockets)
            implementation(libs.ktor.server.sse)
        }
        jvmTest.dependencies {
            implementation(kotlin("test-junit5"))
            implementation(libs.netty.codec.http2) // H2InteropTest: an HTTP/2 server that is not ours
            implementation(libs.jazzer.junit) // the HTTPS record parser's fuzz target (fuzz/SvcbFuzzTest.kt)
        }
    }
}
tasks.named<Test>("jvmTest") {
    useJUnitPlatform()
    // the native test hooks (kuicksilver-tls/build.gradle.kts): the tests that lower a session's record limit
    dependsOn(":kuicksilver-native:buildTestHooksJni")
    val ext = if (System.getProperty("os.name").lowercase().contains("mac")) "dylib" else "so"
    systemProperty(
        "ksl.testhooks.lib",
        rootProject.projectDir.resolve("kuicksilver-native/build/test-hooks/jni/libksl_test_hooks.$ext").path,
    )
}
// Linux and Apple share the system socket calls of the tests' IPv6 loopback check (Ipv6Loopback.posix.kt); Windows has its
// own (mingwTest)
kotlin.sourceSets {
    val posixTest = create("posixTest") { dependsOn(getByName("nativeTest")) }
    getByName("appleTest").dependsOn(posixTest)
    getByName("linuxTest").dependsOn(posixTest)
}
// PublicH3VerdictsTest checks that the library still builds the messages it classifies, in the files of other modules it
// cites (PublicH3Verdicts.kt, PublicH3VerdictsTest.kt): those files are copied into the test's resources (source-sites/<path>)
// here, so the check runs wherever the test classes and resources are, not only in a whole checkout (the Windows JVM step
// mirrors the classpath alone). A citation is a string literal "<module>/src/<path>.kt:<line>" or ".kts:<line>", the path
// relative to the repository root (the line is a hint for the reader); a citation of a file that does not exist fails the
// task. A path built another way (concatenated, a variable) is not a citation and is not copied.
val sourceSiteCitation = Regex("\"([A-Za-z0-9_.-]+/src/[A-Za-z0-9_/.-]+\\.kts?):[0-9]+\"")
val sourceSitePaths: List<String> =
    listOf("PublicH3Verdicts.kt", "PublicH3VerdictsTest.kt").flatMap { name ->
        val text = providers.fileContents(layout.projectDirectory.file("src/jvmTest/kotlin/io/kuicksilver/ktor/client/publich3/$name")).asText.get()
        sourceSiteCitation.findAll(text).map { it.groupValues[1] }.toList()
    }.distinct().sorted()
val sourceSites = tasks.register<Sync>("sourceSites") {
    description = "Copies the source files PublicH3VerdictsTest checks into its resources"
    val root = isolated.rootProject.projectDirectory
    val sites = sourceSitePaths.associateWith { root.file(it).asFile }
    inputs.property("sites", sites.keys.toList())
    for ((path, source) in sites) from(source) { into("source-sites/${path.substringBeforeLast('/')}") }
    into(layout.buildDirectory.dir("generated/sourceSites"))
    doFirst {
        val missing = sites.filterValues { !it.isFile }.keys
        if (missing.isNotEmpty()) throw GradleException("PublicH3Verdicts cites files that do not exist: ${missing.joinToString()}")
    }
}
kotlin.sourceSets.getByName("jvmTest").resources.srcDir(sourceSites)
// the first screen of docs/guide/ktor.md without any opt-in (src/jvmFirstScreenTest, ADR-0026): compiled before the JVM tests
kotlin { jvm { val main = compilations.getByName("main"); compilations.create("firstScreenTest") { associateWith(main) } } }
tasks.named("jvmTest") { dependsOn("compileFirstScreenTestKotlinJvm") }
// the same rule for a JVM application that shrinks: R8 reads META-INF/proguard/ of a jar on its own, ProGuard users add the file
tasks.named<ProcessResources>("jvmProcessResources") { from("consumer-rules.pro") { into("META-INF/proguard"); rename { "kuicksilver-ktor-client.pro" } } }

// ---- Simulator host-interop harness (docs/guide/ios.md): `iosHostInteropTest` starts a host peer (HostPeerMain, jvmTest)
// before the simulator tests and stops it after; its control port reaches the simulator process as KSL_PEER_PORT, since simctl
// hands every SIMCTL_CHILD_* variable to the app without the prefix. A plain iosSimulatorArm64Test has no
// peer: it leaves HostInteropTest out and reports it as skipped (Kotlin/Native's test runner has no skip at run time, and a
// test that returned early would count as passed). tools/ci/step-tests.py knows which task runs the class.

/** The host peer process for one build: started by the first task that needs it, destroyed when the build ends. */
abstract class HostPeer : BuildService<HostPeer.Params>, AutoCloseable {
    interface Params : BuildServiceParameters {
        val classpath: ConfigurableFileCollection
        val java: RegularFileProperty
        val workDir: DirectoryProperty
        /** The main class to run; HostPeerMain unless set. */
        val mainClass: Property<String>
    }

    private var process: Process? = null
    private var port = 0

    /** Starts the peer once and answers its control port; fails when it does not listen within a minute. */
    @Synchronized fun start(): Int {
        if (process?.isAlive == true) return port
        val dir = parameters.workDir.get().asFile.apply { mkdirs() }
        val portFile = File(dir, "control-port").apply { delete() }
        val log = File(dir, "host-peer.log")
        val p =
            ProcessBuilder(
                parameters.java.get().asFile.path, "-cp", parameters.classpath.asPath,
                parameters.mainClass.getOrElse("io.kuicksilver.ktor.client.HostPeerMain"), portFile.path,
            ).redirectErrorStream(true).redirectOutput(log).start()
        process = p
        val deadline = System.nanoTime() + 60_000_000_000L
        while (!portFile.exists()) {
            if (!p.isAlive) throw GradleException("the host peer exited (${p.exitValue()}); see $log")
            if (System.nanoTime() > deadline) { stop(); throw GradleException("the host peer did not listen within 60 s; see $log") }
            Thread.sleep(100)
        }
        port = portFile.readText().trim().toInt()
        return port
    }

    /** Stops the peer (its own process only, by handle) and waits for it. */
    @Synchronized fun stop() {
        process?.let { p -> p.destroy(); if (!p.waitFor(10, TimeUnit.SECONDS)) p.destroyForcibly().waitFor() }
        process = null
    }

    override fun close() = stop()
}

val hostPeer = gradle.sharedServices.registerIfAbsent("kuicksilverHostPeer", HostPeer::class) {
    val jvmTest = kotlin.jvm().compilations.getByName("test")
    parameters.classpath.from(jvmTest.output.allOutputs, jvmTest.runtimeDependencyFiles)
    parameters.java.set(javaToolchains.launcherFor { languageVersion.set(JavaLanguageVersion.of(21)) }.map { it.executablePath })
    parameters.workDir.set(layout.buildDirectory.dir("host-peer"))
}

kotlin.iosSimulatorArm64 {
    testRuns.create("hostInterop") { setExecutionSourceFrom(binaries.getTest("DEBUG")) }
}

val hostInteropRun = tasks.named<org.jetbrains.kotlin.gradle.targets.native.tasks.KotlinNativeSimulatorTest>("iosSimulatorArm64HostInteropTest") {
    group = "verification"
    description = "Runs HostInteropTest on the iOS simulator against a host peer (Ktor h3/h1 and raw QUIC on 127.0.0.1 and ::1, both directions)"
    usesService(hostPeer)
    dependsOn("jvmTestClasses")
    filter.includeTestsMatching("*HostInteropTest*")
    outputs.upToDateWhen { false } // the peer is outside Gradle's inputs: always run
    // the value is read when the simulator process starts (a value set in doFirst arrives too late): the peer starts then
    environment("SIMCTL_CHILD_KSL_PEER_PORT", object { override fun toString() = hostPeer.get().start().toString().also { logger.lifecycle("host peer listens, control port $it") } }, false)
    doLast { hostPeer.get().stop() }
}
tasks.named<org.jetbrains.kotlin.gradle.targets.native.tasks.KotlinNativeSimulatorTest>("iosSimulatorArm64Test") {
    filter.excludeTestsMatching("*HostInteropTest*")
    doLast { logger.quiet("SKIPPED HostInteropTest: no peer on the host in this run (:kuicksilver-ktor-client:iosHostInteropTest starts one)") }
}
tasks.register("iosHostInteropTest") {
    group = "verification"
    description = "The simulator host-interop tests with the host peer running (alias of iosSimulatorArm64HostInteropTest)"
    dependsOn(hostInteropRun)
}

// ---- Android connection migration on an emulator (docs/guide/client-http3.md, "Connection migration"): `androidMigrationDeviceTest`
// starts AndroidMigrationPeerMain (jvmTest) on the host's 127.0.0.1, installs the device tests and runs
// ClientMigrationAndroidTest with the server's port, so the download crosses the emulator's own network to 10.0.2.2 (a
// server inside the device would be reached over its loopback whatever network a socket is bound to). Set ANDROID_SERIAL
// to pick the emulator; the test switches its default network off and on again.

val androidMigrationPeer = gradle.sharedServices.registerIfAbsent("kuicksilverAndroidMigrationPeer", HostPeer::class) {
    val jvmTest = kotlin.jvm().compilations.getByName("test")
    parameters.classpath.from(jvmTest.output.allOutputs, jvmTest.runtimeDependencyFiles)
    parameters.java.set(javaToolchains.launcherFor { languageVersion.set(JavaLanguageVersion.of(21)) }.map { it.executablePath })
    parameters.workDir.set(layout.buildDirectory.dir("android-migration-peer"))
    parameters.mainClass.set("io.kuicksilver.ktor.client.AndroidMigrationPeerMain")
}

val androidSdkDir: String? =
    rootProject.file("local.properties").takeIf { it.isFile }
        ?.let { f -> Properties().apply { f.inputStream().use { load(it) } }.getProperty("sdk.dir") }
        ?: System.getenv("ANDROID_HOME")

tasks.register("androidMigrationDeviceTest") {
    group = "verification"
    description = "Runs ClientMigrationAndroidTest on a connected emulator (ANDROID_SERIAL) against a server on the host (10.0.2.2)"
    usesService(androidMigrationPeer)
    dependsOn("jvmTestClasses", "installAndroidDeviceTest")
    outputs.upToDateWhen { false } // the peer and the device are outside Gradle's inputs: always run
    val adb = androidSdkDir?.let { "$it/platform-tools/adb" } ?: "adb"
    val log = layout.buildDirectory.file("android-migration-peer/instrument.log")
    doLast {
        val port = androidMigrationPeer.get().start()
        try {
            val p =
                ProcessBuilder(
                    adb, "shell", "am", "instrument", "-w",
                    "-e", "class", "io.kuicksilver.ktor.client.ClientMigrationAndroidTest",
                    "-e", "kslMigrationPeerPort", port.toString(),
                    "io.kuicksilver.ktor.client.test/androidx.test.runner.AndroidJUnitRunner",
                ).redirectErrorStream(true).redirectOutput(log.get().asFile).start()
            // bounded: a device that hangs (an instrumentation that never reports) must not hold the gate
            if (!p.waitFor(10, TimeUnit.MINUTES)) {
                p.destroyForcibly().waitFor()
                throw GradleException("ClientMigrationAndroidTest did not finish within 10 minutes; see ${log.get().asFile}")
            }
            val out = log.get().asFile.readText()
            logger.lifecycle(out)
            // a run with failures prints "FAILURES!!!"; one that crashed prints neither line
            if (!Regex("""OK \(\d+ tests?\)""").containsMatchIn(out)) {
                throw GradleException("ClientMigrationAndroidTest failed on the device; see ${log.get().asFile}")
            }
        } finally {
            androidMigrationPeer.get().stop()
        }
    }
}

// LiveEchTest (jvmTest): opt-in, it needs the network (a public ECH server and DNS over HTTPS); skipped unless
// -Pkuicksilver.liveEch=true
tasks.withType<Test>().configureEach {
    providers.gradleProperty("kuicksilver.liveEch").orNull?.let { systemProperty("kuicksilver.liveEch", it) }
}

// MixedDataTest (jvmTest): -Pkuicksilver.mixedData.minutes=<m> runs its long form for m minutes
tasks.withType<Test>().configureEach {
    providers.gradleProperty("kuicksilver.mixedData.minutes").orNull?.let { systemProperty("kuicksilver.mixedData.minutes", it) }
}

// The public HTTP/3 check (.github/workflows/public-h3.yml, weekly; docs/how-we-verify.md, "Public HTTP/3 servers"): PublicH3Main
// (jvmTest) against public deployments over the network, never part of `check` or `jvmTest` (its verdict logic is unit-tested
// there, PublicH3VerdictsTest). Writes summary.md, results.json and the qlog traces of failed checks to build/public-h3 (or
// -Pkuicksilver.publicH3.out=<dir>); fails when a verdict blames the client, not when a server changed or was unreachable.
// A JavaExec with no declared outputs is never up to date: every invocation runs the checks. Run it only where the network may
// be used for it (GitHub's runners), never in the release gate.
tasks.register<JavaExec>("publicH3Check") {
    group = "verification"
    description = "Checks the client against public HTTP/3 servers (network; not part of check)"
    val jvmTest = kotlin.jvm().compilations.getByName("test")
    classpath(jvmTest.output.allOutputs, jvmTest.runtimeDependencyFiles)
    mainClass.set("io.kuicksilver.ktor.client.publich3.PublicH3Main")
    javaLauncher.set(javaToolchains.launcherFor { languageVersion.set(JavaLanguageVersion.of(21)) })
    // read when the task runs, not when the build is configured
    val outDir = providers.gradleProperty("kuicksilver.publicH3.out").orElse(layout.buildDirectory.dir("public-h3").map { it.asFile.path })
    argumentProviders.add(CommandLineArgumentProvider { listOf(outDir.get()) })
    systemProperty("kuicksilver.version", project.version.toString()) // the User-Agent names it
}
