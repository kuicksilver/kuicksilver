// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0

// Ktor server engine: embeddedServer(Kuicksilver) — HTTP/1.1 (and opt-in HTTP/2) over TLS on TCP and HTTP/3 on UDP, on one port (docs/guide/ktor.md).
plugins {
    id("kuicksilver.kmp")
    id("kuicksilver.publish")
    id("kuicksilver.android-runtime-jars")
}
kotlin {
    // the device tests' network security config (src/androidDeviceTest/res/xml): the Kuicksilver client they use refuses
    // cleartext the app does not allow; the library has no Android resources of its own
    android { androidResources { enable = true } }
    sourceSets {
        commonMain.dependencies {
            api(project(":kuicksilver-http3"))
            api(project(":kuicksilver-http2")) // Http2Settings in the engine configuration (ADR-0017)
            api(project(":kuicksilver-ktor-network"))
            api(libs.ktor.server.core)
            implementation(libs.ktor.http.cio) // the HTTP/1.1 request parser (the connection pipeline is vendored, h1/ServerPipeline.kt)
        }
        commonTest.dependencies {
            implementation(libs.ktor.server.websockets)
            implementation(libs.ktor.websockets)
            // the vendored Ktor 3.6.0 engine contract suites: our client engine as the test client, and the plugins they install
            implementation(project(":kuicksilver-testkit"))
            implementation(project(":kuicksilver-ktor-client"))
            implementation(libs.ktor.server.sse)
            implementation(libs.ktor.server.status.pages)
            implementation(libs.ktor.server.partial.content)
            implementation(libs.ktor.server.hsts)
            implementation(libs.ktor.server.forwarded.header)
            implementation(libs.ktor.server.auto.head.response)
        }
        jvmTest.dependencies {
            implementation(kotlin("test-junit5"))
            implementation(libs.jazzer.junit) // the HTTP/1.1 request pipeline's fuzz target (fuzz/H1RequestFuzzTest.kt)
        }
    }
}
// the first screen of the server (src/jvmFirstScreenTest, ADR-0026) without any opt-in: compiled before the JVM tests
kotlin { jvm { val main = compilations.getByName("main"); compilations.create("firstScreenTest") { associateWith(main) } } }
tasks.named("jvmTest") { dependsOn("compileFirstScreenTestKotlinJvm") }
tasks.named<Test>("jvmTest") {
    useJUnitPlatform()
    // the native test hooks (kuicksilver-tls/build.gradle.kts): the tests that lower a session's record limit
    dependsOn(":kuicksilver-native:buildTestHooksJni")
    val ext = if (System.getProperty("os.name").lowercase().contains("mac")) "dylib" else "so"
    systemProperty(
        "ksl.testhooks.lib",
        rootProject.projectDir.resolve("kuicksilver-native/build/test-hooks/jni/libksl_test_hooks.$ext").path,
    )
    // -Pkuicksilver.browserTests=true runs ChromeWebTransportTest against an installed Chrome (docs/guide/ktor.md)
    providers.gradleProperty("kuicksilver.browserTests").orNull?.let { systemProperty("kuicksilver.browserTests", it) }
    // -Pkuicksilver.manualWebTransport=true (and .cert, .key, .port, .dir, .timeoutSeconds, .lbChange) runs ManualWebTransportServer
    // for a by-hand browser check (tools/interop/wt-firefox-manual.sh)
    for (name in listOf("", ".cert", ".key", ".port", ".dir", ".timeoutSeconds", ".lbChange")) {
        val key = "kuicksilver.manualWebTransport$name"
        providers.gradleProperty(key).orNull?.let { systemProperty(key, it) }
    }
}
