# Install

How to add Kuicksilver to a JVM, Android, Kotlin Multiplatform, Swift or Kotlin/Native project, which module to pick,
and which Ktor versions it works with. The [README](https://github.com/kuicksilver/kuicksilver/blob/v0.3.0-rc1/README.md) has the three-line version.

## Versions

0.2.0 and 0.2.1 were removed from Maven Central, because their Kotlin/Native artifacts contained a local build path: use
0.3.0-rc1 or newer. The guides, the API reference and the snippets here describe **0.3.0**, the
release in preparation: every guide says "version `0.3.0-rc1` or newer", and features the guides mark as 0.3.0 (the HTTP/3
kill switch and `Http3Advertising`, certificate reload, the QUIC connection limits of the server engine, HTTP/2,
WebTransport, among others; see the [CHANGELOG](changelog.md)) are not in 0.2.1.

**0.3.0-rc1**, a release candidate, is on Maven Central: use `0.3.0-rc1` as the BOM version below. To build it yourself instead, use a checkout of `main` and use `0.3.0-SNAPSHOT` as the BOM version below,
with `mavenLocal()` in your repositories. `./gradlew publishToMavenLocal` publishes every target, so it needs everything
in [CONTRIBUTING.md](https://github.com/kuicksilver/kuicksilver/blob/v0.3.0-rc1/CONTRIBUTING.md#building): Docker (OpenSSL and `libksl` for Linux and Windows), the Android NDK
and, on macOS, Xcode. For a JVM application,

```sh
./gradlew publishJvmPublicationToMavenLocal publishKotlinMultiplatformPublicationToMavenLocal :kuicksilver-bom:publishToMavenLocal
```

publishes only the JVM jars, the multiplatform metadata and the BOM: no Android AAR (no NDK) and no Kotlin/Native
klibs. The metadata still runs the C interop of every native target, so OpenSSL is still built for each of them (Docker,
and Xcode on macOS): there is no build without Docker today, not even for a JVM application, and the jar carries the native library of the machine that built it only (on an Apple Silicon Mac,
macOS arm64), so the application runs on that kind of machine alone. [Building from source](building.md) covers
your own compiler and flags.

## Gradle

Each block pins every Kuicksilver module with the bill of materials (`kuicksilver-bom`) and every Ktor module with
Ktor's (Kuicksilver needs Ktor 3.6.x, [below](install.md#supported-ktor-versions)). A module brings the modules it is built on;
the native library (OpenSSL, version pinned in `gradle/openssl.toml`, and `ksl`) comes with `kuicksilver-native`, nothing needs to be installed on the
system. The imports of every snippet are at the top of each guide (for example
[Ktor engines: Imports](ktor.md#imports)).

A JVM server (JVM 17 or newer; Kotlin 2.3 or newer):

```kotlin
// build.gradle.kts
plugins {
    kotlin("jvm") version "2.4.20"
    application
}
repositories { mavenCentral() }
dependencies {
    implementation(platform("io.kuicksilver:kuicksilver-bom:0.3.0-rc1"))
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
its three ABIs was about 3.6 MB in the last measured release ([Why Kuicksilver](https://github.com/kuicksilver/kuicksilver/blob/v0.3.0-rc1/docs/why-kuicksilver.md)):

```kotlin
// app/build.gradle.kts
dependencies {
    implementation(platform("io.kuicksilver:kuicksilver-bom:0.3.0-rc1"))
    implementation(platform("io.ktor:ktor-bom:3.6.1"))
    implementation("io.kuicksilver:kuicksilver-ktor-client")
    implementation("io.ktor:ktor-client-core")
}
```

Kotlin Multiplatform with iOS (Kotlin 2.4.x for Kotlin/Native; one static framework for all the app's Kotlin code,
[iOS guide](ios.md)):

```kotlin
// shared/build.gradle.kts
kotlin {
    listOf(iosArm64(), iosSimulatorArm64()).forEach {
        it.binaries.framework { baseName = "Shared"; isStatic = true }
    }
    sourceSets.commonMain.dependencies {
        implementation(project.dependencies.platform("io.kuicksilver:kuicksilver-bom:0.3.0-rc1"))
        implementation(project.dependencies.platform("io.ktor:ktor-bom:3.6.1"))
        implementation("io.kuicksilver:kuicksilver-ktor-client")   // or kuicksilver-http3, kuicksilver-quic
    }
}
```

A Kotlin/Native program (`linuxX64`, `linuxArm64`, `macosArm64`, `mingwX64`; Kotlin 2.4.x), here with raw QUIC
([QUIC: A complete example](quic.md#a-complete-example-custom-alpn-streams-and-datagrams)):

```kotlin
// build.gradle.kts
plugins { kotlin("multiplatform") version "2.4.20" }
repositories { mavenCentral() }
kotlin {
    linuxX64 { binaries.executable { entryPoint = "com.example.main" } }
    sourceSets.commonMain.dependencies {
        implementation(project.dependencies.platform("io.kuicksilver:kuicksilver-bom:0.3.0-rc1"))
        implementation("io.kuicksilver:kuicksilver-quic")
    }
}
```

## Swift only

An app with no Kotlin of its own uses the Swift package
[kuicksilver-swift](https://github.com/kuicksilver/kuicksilver-swift), whose binary target is
`Kuicksilver.xcframework` of the GitHub release, from 0.3.0
([iOS guide, Swift only](ios.md#swift-only-kuicksilverxcframework-and-swiftpm)):

```swift
.package(url: "https://github.com/kuicksilver/kuicksilver-swift", exact: "0.3.0-rc1"),
```

## Modules

This has a page of its own: [Modules](modules.md).

## Supported Ktor versions

**Ktor 3.6.x.** The engines use a few Ktor internals, so they check the Ktor version when a client engine is created
or a server engine starts (JVM and Android) and fail with a clear message on another major.minor;
`-Dkuicksilver.ktor.versionCheck=false` skips the check. On Kotlin/Native a mismatch fails at link time. New Ktor
minors are adopted in Kuicksilver releases; see [Supported Ktor versions](ktor.md#supported-ktor-versions).

## Next

- A first client and server in one screen: [Quickstart](quickstart.md).
- The Ktor client: [Ktor client engine](client.md) (timeouts, HTTP/2, the pool) and
  [HTTP/3 in the Ktor client](client-http3.md) (discovery modes `Auto`, `Preferred`, `H3Only`; `http3 { enabled = false }` for none);
  trust and pins: [TLS in the Ktor engines](engine-tls.md).
- The Ktor server: one TLS connector serves HTTP/2 and HTTP/1.1 on TCP and HTTP/3 on UDP on the same port number, and
  advertises HTTP/3 with `Alt-Svc` ([Ktor server engine](server.md)); open and forward both `443/tcp` and
  `443/udp`: [deploying the HTTP/3 server](deployment.md).
- Coming from OkHttp, Retrofit or another Ktor engine:
  [Migrating from OkHttp and Retrofit](migrating-from-okhttp.md),
  [Migrating from another Ktor engine](migrating-ktor-engines.md).
- Raw QUIC (your own protocol, streams and datagrams): [QUIC](quic.md); HTTP/3 without Ktor: [HTTP/3](http3.md).
- Every option with its default: the [configuration reference](configuration.md).

---

Kuicksilver 0.3.0-rc1 documentation. All pages: [index.md](index.md).
