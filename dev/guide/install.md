# Install

How to add Kuicksilver to a JVM, Android, Kotlin Multiplatform or Kotlin/Native project. Which artifact you need is under
[Modules](modules.md), which version under [Versions](install.md#versions).

## Gradle

Nothing has to be installed on the system: OpenSSL is inside the library. Each block takes the versions of all Kuicksilver
modules from `kuicksilver-bom` and those of Ktor from Ktor's own; Kuicksilver needs [Ktor
3.6.x](install.md#supported-ktor-versions).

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
// your main(), or io.kuicksilver.ktor.server.EngineMain
// with an application.conf (docs/guide/server-config-file.md)
application { mainClass.set("com.example.MainKt") }
```

An Android app with the Ktor client (`minSdk` 24):

```kotlin
// app/build.gradle.kts
dependencies {
    implementation(platform("io.kuicksilver:kuicksilver-bom:0.3.0-rc1"))
    implementation(platform("io.ktor:ktor-bom:3.6.1"))
    implementation("io.kuicksilver:kuicksilver-ktor-client")
    implementation("io.ktor:ktor-client-core")
}
```

The AAR brings the native libraries for arm64-v8a, armeabi-v7a and x86_64, the `INTERNET` and `ACCESS_NETWORK_STATE`
permissions and its R8 rules. The native library is most of what it adds to an app: under 3,550,000 bytes for arm64-v8a
([Android guide](android.md)).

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

## Versions

**0.3.0-rc1**, a release candidate, is on Maven Central; the blocks above name it. These pages describe 0.3.0, the release
in preparation: what it adds to the candidate is in the [CHANGELOG](changelog-unreleased.md#unreleased), and until its release a
[build from a checkout](install.md#building-from-a-checkout) has it.

0.2.0 and 0.2.1 were removed from Maven Central, because their Kotlin/Native artifacts contained a local build path. What
to change when you come from them: [migrating from 0.2.x](configuration-migrating.md#migrating-from-02x).

## Modules

This has a page of its own: [Modules](modules.md).

## Swift only

**Not a supported way to build an app in 0.3.0.** An app with no Kotlin of its own adds one small Kotlin
Multiplatform module as its facade (as [`samples/ios`](https://github.com/kuicksilver/kuicksilver/blob/6f0667bf6051b897ec0b3e98bbdd43e128c0bd4a/samples/ios/README.md) does) and uses Kuicksilver from there,
as above; a Swift-friendly API is planned for 0.4.0. The Swift package
[kuicksilver-swift](https://github.com/kuicksilver/kuicksilver-swift) (binary target `Kuicksilver.xcframework` of the
GitHub release) exists, but its API is the Objective-C header Kotlin/Native generates, which Swift cannot use safely as
it stands ([iOS guide, Swift only](ios.md#swift-only-kuicksilverxcframework-and-swiftpm) says why). An app that
needs only an HTTP client can use Ktor's Darwin engine on `URLSession` instead
([iOS guide: Do you need Kuicksilver on iOS?](ios.md#do-you-need-kuicksilver-on-ios)).

## Supported Ktor versions

**Ktor 3.6.x.** The engines use a few Ktor internals, so they check the Ktor version when a client engine is created
or a server engine starts (JVM and Android) and fail with a clear message on another major.minor;
`-Dkuicksilver.ktor.versionCheck=false` skips the check. On Kotlin/Native a mismatch fails at link time. New Ktor
minors are adopted in Kuicksilver releases; see [Supported Ktor versions](ktor.md#supported-ktor-versions).

## Building from a checkout

For the code of `main` after the release candidate, build from a checkout of `main` and use `0.3.0-SNAPSHOT` as the BOM
version, with `mavenLocal()` in your repositories. `./gradlew publishToMavenLocal` publishes every target, so it needs everything
in [CONTRIBUTING.md](https://github.com/kuicksilver/kuicksilver/blob/6f0667bf6051b897ec0b3e98bbdd43e128c0bd4a/CONTRIBUTING.md#building): Docker (OpenSSL and `libksl` for Linux and Windows), the Android NDK
and, on macOS, Xcode. For a JVM application,

```sh
./gradlew publishJvmPublicationToMavenLocal publishKotlinMultiplatformPublicationToMavenLocal :kuicksilver-bom:publishToMavenLocal
```

publishes only the JVM jars, the multiplatform metadata and the BOM: no Android AAR (no NDK) and no Kotlin/Native
klibs. The metadata still runs the C interop of every native target, so OpenSSL is still built for each of them (Docker,
and Xcode on macOS): there is no build without Docker today, not even for a JVM application, and the jar carries the native library of the machine that built it only (on an Apple Silicon Mac,
macOS arm64), so the application runs on that kind of machine alone. [Building from source](building.md) covers
your own compiler and flags.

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

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
