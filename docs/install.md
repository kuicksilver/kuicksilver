<!--
Copyright 2026 The Kuicksilver Authors
SPDX-License-Identifier: Apache-2.0
-->

# Install

How to add Kuicksilver to a JVM, Android, Kotlin Multiplatform, Swift or Kotlin/Native project, which module to pick,
and which Ktor versions it works with. The [README](../README.md) has the three-line version.

## Versions

**0.3.0-rc1**, a release candidate, is on Maven Central: to try 0.3.0 now, use `0.3.0-rc1` as the BOM version below
(and `exact: "0.3.0-rc1"` for the Swift package). The code of `main` after it:
[building from a checkout](#building-from-a-checkout).

0.2.0 and 0.2.1 are withdrawn (their Kotlin/Native artifacts contain a local build path; their removal from Maven
Central has been requested): use 0.3.0. The guides, the API reference and the snippets here describe **0.3.0**, the
release in preparation: every guide says "version `0.3.0-rc1` or newer", and features the guides mark as 0.3.0 (the HTTP/3
kill switch and `Http3Advertising`, certificate reload, the QUIC connection limits of the server engine, HTTP/2,
WebTransport, among others; see the [CHANGELOG](../CHANGELOG.md)) are not in 0.2.1.

## Gradle

Each block pins every Kuicksilver module with the bill of materials (`kuicksilver-bom`) and every Ktor module with
Ktor's (Kuicksilver needs Ktor 3.6.x, [below](#supported-ktor-versions)). A module brings the modules it is built on;
the native library (OpenSSL, version pinned in `gradle/openssl.toml`, and `ksl`) comes with `kuicksilver-native`, nothing needs to be installed on the
system. The imports of every snippet are at the top of each guide (for example
[Ktor engines: Imports](guide/ktor.md#imports)).

A JVM server (JVM 17 or newer; Kotlin 2.3 or newer):

```kotlin
// build.gradle.kts
plugins {
    kotlin("jvm") version "2.4.20"
    application
}
repositories { mavenCentral() }
dependencies {
    implementation(platform("io.kuicksilver:kuicksilver-bom:0.3.0"))
    implementation(platform("io.ktor:ktor-bom:3.6.1"))
    implementation("io.kuicksilver:kuicksilver-ktor-server")
    implementation("io.ktor:ktor-server-core")
}
// your main(), or io.kuicksilver.ktor.server.EngineMain with an application.conf (docs/guide/ktor.md)
application { mainClass.set("com.example.MainKt") }
```

An Android app with the Ktor client (`minSdk` 24; the AAR carries the native libraries for arm64-v8a, armeabi-v7a and
x86_64, the `INTERNET` and `ACCESS_NETWORK_STATE` permissions and its R8 rules). Size: the native library is the bulk of
what Kuicksilver adds; for arm64-v8a, `libksl.so` must stay under 3,550,000 bytes, which the release gate's Android size
step checks (`tools/check/size.sh`), and an app split per ABI ships one such library; the `kuicksilver-native` AAR with
its three ABIs was about 3.6 MB in the last measured release ([Why Kuicksilver](why-kuicksilver.md)):

```kotlin
// app/build.gradle.kts
dependencies {
    implementation(platform("io.kuicksilver:kuicksilver-bom:0.3.0"))
    implementation(platform("io.ktor:ktor-bom:3.6.1"))
    implementation("io.kuicksilver:kuicksilver-ktor-client")
    implementation("io.ktor:ktor-client-core")
}
```

Kotlin Multiplatform with iOS (Kotlin 2.4.x for Kotlin/Native; one static framework for all the app's Kotlin code,
[iOS guide](guide/ios.md)):

```kotlin
// shared/build.gradle.kts
kotlin {
    listOf(iosArm64(), iosSimulatorArm64()).forEach {
        it.binaries.framework { baseName = "Shared"; isStatic = true }
    }
    sourceSets.commonMain.dependencies {
        implementation(project.dependencies.platform("io.kuicksilver:kuicksilver-bom:0.3.0"))
        implementation(project.dependencies.platform("io.ktor:ktor-bom:3.6.1"))
        implementation("io.kuicksilver:kuicksilver-ktor-client")   // or kuicksilver-http3, kuicksilver-quic
    }
}
```

A Kotlin/Native program (`linuxX64`, `linuxArm64`, `macosArm64`, `mingwX64`; Kotlin 2.4.x), here with raw QUIC
([QUIC: A complete example](guide/quic.md#a-complete-example-custom-alpn-streams-and-datagrams)):

```kotlin
// build.gradle.kts
plugins { kotlin("multiplatform") version "2.4.20" }
repositories { mavenCentral() }
kotlin {
    linuxX64 { binaries.executable { entryPoint = "com.example.main" } }
    sourceSets.commonMain.dependencies {
        implementation(project.dependencies.platform("io.kuicksilver:kuicksilver-bom:0.3.0"))
        implementation("io.kuicksilver:kuicksilver-quic")
    }
}
```

## Swift only

**Not a supported way to build an app in 0.3.0.** An app with no Kotlin of its own adds one small Kotlin
Multiplatform module as its facade (as [`samples/ios`](../samples/ios/README.md) does) and uses Kuicksilver from there,
as above; a Swift-friendly API is planned for 0.4.0. The Swift package
[kuicksilver-swift](https://github.com/kuicksilver/kuicksilver-swift) (binary target `Kuicksilver.xcframework` of the
GitHub release) exists, but its API is the Objective-C header Kotlin/Native generates, which Swift cannot use safely as
it stands ([iOS guide, Swift only](guide/ios.md#swift-only-kuicksilverxcframework-and-swiftpm) says why). An app that
needs only an HTTP client can use Ktor's Darwin engine on `URLSession` instead
([iOS guide: Do you need Kuicksilver on iOS?](guide/ios.md#do-you-need-kuicksilver-on-ios)).

## Modules

| Artifact (`io.kuicksilver:`) | What it is | Guide |
|---|---|---|
| `kuicksilver-native` | the `ksl` C shim with OpenSSL inside (version pinned in `gradle/openssl.toml`), its JNI and cinterop bindings, the native loader | [architecture](architecture.md) |
| `kuicksilver-tls` | TLS configuration, trust (platform, private CA, SPKI pins, TOFU), TLS over any byte channel | [TLS](guide/tls.md) |
| `kuicksilver-ktor-network` | `Socket.tls()` / `Socket.tlsServer()` for ktor-network sockets | [TLS](guide/tls.md) |
| `kuicksilver-quic` | QUIC transport: streams, datagrams, migration, coroutine API and sans-IO core | [QUIC](guide/quic.md) |
| `kuicksilver-http3` | HTTP/3 and QPACK over `kuicksilver-quic` | [HTTP/3](guide/http3.md) |
| `kuicksilver-http2` | HTTP/2 and HPACK: a sans-IO core over any byte stream and its coroutine runtime (experimental, for the engines) | [architecture](architecture.md) |
| `kuicksilver-ktor-client` | `HttpClient(Kuicksilver)`: HTTP/3, and HTTP/2 or HTTP/1.1 over TLS, Alt-Svc discovery, racing, fallback | [Ktor client](guide/client.md) |
| `kuicksilver-ktor-server` | `embeddedServer(Kuicksilver)`: HTTP/1.1 and HTTP/2 over TLS on TCP and HTTP/3 on UDP, same port | [Ktor server](guide/server.md) |

Each module depends only on the layer directly below it (ADR-0005). `kuicksilver-testing` (network simulator and
in-memory UDP), `kuicksilver-bench`, `kuicksilver-interop`, `kuicksilver-soak`, `kuicksilver-engine-interop` and the
Dokka plugin `kuicksilver-dokka` live in this repository but are not published.

## Supported Ktor versions

**Ktor 3.6.x.** The engines use a few Ktor internals, so they check the Ktor version when a client engine is created
or a server engine starts (JVM and Android) and fail with a clear message on another major.minor;
`-Dkuicksilver.ktor.versionCheck=false` skips the check. On Kotlin/Native a mismatch fails at link time. New Ktor
minors are adopted in Kuicksilver releases; see [Supported Ktor versions](guide/ktor.md#supported-ktor-versions).

## Building from a checkout

For the code of `main` after the release candidate, build from a checkout of `main` and use `0.3.0-SNAPSHOT` as the BOM
version, with `mavenLocal()` in your repositories. `./gradlew publishToMavenLocal` publishes every target, so it needs everything
in [CONTRIBUTING.md](../CONTRIBUTING.md#building): Docker (OpenSSL and `libksl` for Linux and Windows), the Android NDK
and, on macOS, Xcode. For a JVM application,

```sh
./gradlew publishJvmPublicationToMavenLocal publishKotlinMultiplatformPublicationToMavenLocal :kuicksilver-bom:publishToMavenLocal
```

publishes only the JVM jars, the multiplatform metadata and the BOM: no Android AAR (no NDK) and no Kotlin/Native
klibs. The metadata still runs the C interop of every native target, so OpenSSL is still built for each of them (Docker,
and Xcode on macOS): there is no build without Docker today, not even for a JVM application, and the jar carries the native library of the machine that built it only (on an Apple Silicon Mac,
macOS arm64), so the application runs on that kind of machine alone. [Building from source](guide/building.md) covers
your own compiler and flags.

## Next

- A first client and server in one screen: [Quickstart](guide/quickstart.md).
- The Ktor client: [Ktor client engine](guide/client.md) (timeouts, HTTP/2, the pool) and
  [HTTP/3 in the Ktor client](guide/client-http3.md) (discovery modes `Auto`, `Preferred`, `H3Only`; `http3 { enabled = false }` for none);
  trust and pins: [TLS in the Ktor engines](guide/engine-tls.md).
- The Ktor server: one TLS connector serves HTTP/2 and HTTP/1.1 on TCP and HTTP/3 on UDP on the same port number, and
  advertises HTTP/3 with `Alt-Svc` ([Ktor server engine](guide/server.md)); open and forward both `443/tcp` and
  `443/udp`: [deploying the HTTP/3 server](guide/deployment.md).
- Coming from OkHttp, Retrofit or another Ktor engine:
  [Migrating from OkHttp and Retrofit](guide/migrating-from-okhttp.md),
  [Migrating from another Ktor engine](guide/migrating-ktor-engines.md).
- Raw QUIC (your own protocol, streams and datagrams): [QUIC](guide/quic.md); HTTP/3 without Ktor: [HTTP/3](guide/http3.md).
- Every option with its default: the [configuration reference](guide/configuration.md).
