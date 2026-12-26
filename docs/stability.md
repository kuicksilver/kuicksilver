<!--
Copyright 2026 The Kuicksilver Authors
SPDX-License-Identifier: Apache-2.0
-->

# Status and stability

**Kuicksilver 0.x is experimental, with no production users we know of. Do not use it in production yet.** The API can
change between any two 0.x releases, within the limits below.

What Kuicksilver 0.3.x promises: which API you can build on, what may still change, how the promise is checked, and
which platforms, Ktor versions and OpenSSL releases are covered. Kuicksilver is pre-1.0 ([README](../README.md),
[CHANGELOG](../CHANGELOG.md): Semantic Versioning, "before 1.0, any 0.x release may contain breaking changes"); this
page says how far below that ceiling each part of the API stays. From 1.0, Semantic Versioning holds in full: no
breaking change of the public API within 1.x. Which release carries what is the
[version policy](roadmap.md#version-policy).

0.2.0 and 0.2.1 were removed from Maven Central, because their Kotlin/Native artifacts contained a local build path. Use
0.3.0-rc1 or newer; what this page says of 0.2.x describes those releases as they were published.

## Stability levels

Every public declaration of a published module is at exactly one of these levels. The level is visible in the code:
the opt-in annotations live in `io.kuicksilver.annotations` (module `kuicksilver-native`, available to every module
above it).

| Level | How you recognise it | Patch release (0.3.x) | Minor release (0.4.0, …) |
|---|---|---|---|
| **Stable** | public, no opt-in annotation | binary and source compatible; behaviour changes only as bug fixes | may change before 1.0, but a removal goes through the deprecation cycle below where the change allows it, and every incompatible change is listed in the CHANGELOG |
| **Experimental** | `@ExperimentalKuicksilverApi` (opt-in, warning: "This API is experimental and may change.") | kept compatible unless a defect needs a change, which the CHANGELOG then lists | may change or be removed without a deprecation cycle |
| **Delicate** | `@DelicateKuicksilverApi` (opt-in, warning: "This API is delicate; read its documentation before use.") | as its stability level | as its stability level |
| **Internal** | `@InternalKuicksilverApi` (opt-in, **error**: "This API is internal to Kuicksilver.") | no promise | no promise |
| **Unpublished** | modules `kuicksilver-testing`, `kuicksilver-testkit`, `kuicksilver-interop`, `kuicksilver-bench`, `kuicksilver-soak`, `kuicksilver-engine-interop`, `kuicksilver-dokka`; `samples/` | not released | not released |

- **Stable** is the default for public API. `explicitApi()` is on in every module, so nothing becomes public by
  accident, and every public declaration carries KDoc that states its contract.
- **Experimental** is where new API starts ([CONTRIBUTING](../CONTRIBUTING.md): "it becomes stable after it has been
  used, in a later minor release"). Opt in per use site with `@OptIn(ExperimentalKuicksilverApi::class)` or for a
  module with `languageSettings.optIn("io.kuicksilver.annotations.ExperimentalKuicksilverApi")`. Some interfaces are
  stable to *use* but experimental to *implement* (`@SubclassOptInRequired`): `DatagramIo`, `CongestionController`
  (so `quicConfig { congestionController = { NewReno() } }` needs no opt-in), and the crypto provider interfaces `QuicCrypto`, `QuicTlsSession`, `PacketProtector`, `TokenKey`,
  `ResetKey` and `LoadBalancerKey`; the values an implementation returns (the `TlsEvent` and `DriveResult` classes, `IoCapabilities`) have
  experimental constructors for the same reason.
- **Delicate** is not a stability level of its own: it marks API that can weaken security when misused (a custom
  verifier, key logging, a live internal array). It combines with the others: `keylogFile` and `TrustConfig.Custom` are
  stable and delicate, `ConnectionCore.glitchByFrameType` is experimental and delicate.
- **Security-sensitive** is not a level either: `@SecuritySensitive` (`io.kuicksilver.annotations`, no opt-in, in the
  API documentation) marks every configuration option whose wrong value weakens security, opens a denial of service or
  leaks data (the threat model's reasoning); the [configuration reference](guide/configuration.md) shows it as 🔒.
  Such an option that can only weaken its default (`allowBareLf`, `allowMisdirectedHosts`, `pacFullWebSocketUrl`,
  `glitchProtection`, `allowToLoopback`, `rejectInitialFromReflectivePorts`, `refuseOwnAddresses`, `keylog`) is
  delicate as well.
- **Internal** declarations are public only because another Kuicksilver module needs them (the `Ksl` FFI facade,
  `KslUdpSocket`, the TCP session cache, `KtorVersionPolicy`, the soak probes). The opt-in is an error, they are left
  out of the ABI dumps, and they can change in any release.
- **Interfaces the library implements** are meant to be called, not implemented; a minor release may add members to
  them. Implement them only in test fakes. Since 0.3.0 the stable ones carry `@SubclassOptInRequired`, so a class that
  implements one must opt in to `ExperimentalKuicksilverApi`: `QuicConnection`, `QuicStream`, `QuicEndpoint`,
  `QuicPath`, `Http3Stream`, `Http3Response`, `Http3ServerRequest` and `Http3ResponseWriter`. The experimental ones
  (the WebTransport sessions and streams, `CapsuleStream`, `UdpTunnel`) need the opt-in for any use already.

- **Sealed hierarchies and enums grow.** A minor release may add a member to a sealed type or an enum the library
  produces (`PathEvent`, `QuicException.ConnectionLost`, `Http3Exception`, `DatagramSendResult`, `VerifyReason`,
  `TrustConfig`, `ProtocolReason`, `Http3Discovery`, …), listed in the CHANGELOG. Give a `when` over them an `else`
  branch rather than relying on exhaustiveness. Classes whose instances only the library creates (events, attempts,
  peer settings) have internal constructors, so new fields can be added.

**Deprecation cycle** (from [CONTRIBUTING](../CONTRIBUTING.md)): a stable declaration that goes away is first
`@Deprecated` at level `WARNING` with a `ReplaceWith`, then `ERROR`, then removed, with at least one minor release
between the steps. A change that cannot be expressed that way (a type that changes, a sealed hierarchy that gains a
member) is made in a minor release and listed under **Changed** in the CHANGELOG with "breaking". 0.2.0 has such
changes; see the CHANGELOG's "QUIC API (breaking, before 1.0)" entry and the new `PathEvent.SocketLost`, which an
exhaustive `when` over `PathEvent` must now handle.

Nothing is deprecated in 0.2.0. The two type aliases deprecated before 0.1.0, which was never published,
`io.kuicksilver.quic.PathChanged` (use `PathEvent.Changed`) and `io.kuicksilver.quic.wire.VersionProfile` (use
`io.kuicksilver.quic.VersionProfile`), are removed; 0.2.0 is the first release whose API this page binds.

**Security fixes** go to the latest 0.x release only ([SECURITY](../SECURITY.md), "Supported versions").

## How the promise is checked

- **Kotlin ABI dumps.** The Kotlin Gradle plugin's ABI validation (`abiValidation` in
  `build-logic/src/main/kotlin/kuicksilver.kmp.gradle.kts`) keeps a dump of the public ABI of every library module in
  `<module>/api/`: `api/jvm/<module>.api` (JVM), `api/android/<module>.api` (Android) and `api/<module>.klib.api` (the
  Kotlin/Native klibs of `iosArm64`, `iosSimulatorArm64`, `linuxArm64`, `linuxX64`, `macosArm64` and `mingwX64`,
  with Apple-only declarations in their own sections). The one filter excludes declarations annotated
  `@InternalKuicksilverApi` together with everything nested in an annotated top-level class (its companion object and
  nested types); experimental and delicate API is in the dumps, so its changes are reviewed too.
  `checkKotlinAbi` compares the build against the dumps and is part of each module's `check`, as is `checkInternalAbi`,
  which reads the compiled classes and fails when a JVM or Android dump lists a class that is, or is nested in, an
  `@InternalKuicksilverApi` class; the local gate (`tools/ci/local-matrix.sh`, with the module lists of
  `tools/ci/matrix.sh`; the hosted CI's `apple` job runs it too) runs it over every
  module, which needs the Apple, Android and Kotlin/Native toolchains together. An intended API change regenerates the dumps with
  `updateKotlinAbi` in the same commit, and reviewers read the `api/` diff. Before a release, `./gradlew
  checkKotlinAbi` must be green: the dumps are the contract of the version ([release.md](release.md)).
- **What the dumps do not catch**: behaviour, defaults and KDoc contracts. Those are covered by the module tests, the
  guides' code samples (`GuideSamplesTest`, kept in step by `tools/check/guide-sync.sh`) and the CHANGELOG entry every
  user-visible change needs.
- **What the last gate measured**: [reliability.md](reliability.md) is generated from the gate's artifacts (interop
  cells, fuzzing hours, soak trends, `negative_*` test counts). It reports observations, not promises.

## The native library ABI (`ksl`)

The C shim `ksl` (`kuicksilver-native/src/c/ksl.h`) has its own version, `KSL_ABI_VERSION`, **6 in 0.2.0, 7 in 0.3.0** (ABI 5 kept
identity keys in OpenSSL, ABI 6 added the early-data controls for 0-RTT and the live-object counters, ABI 7 the ICMP
hints for PMTUD: `ksl_udp_take_ptb`, `ksl_udp_emsgsize`, and a receive that no longer fails on a queued ICMP error; under 7 too,
additive, `ksl_icmp_ptb_build`, `ksl_icmp_open`, `ksl_icmp_send` and `ksl_icmp_close` for a CONNECT-UDP proxy's ICMP Packet Too
Big (RFC 9298 section 6.1, through a raw socket where the process may open one), `ksl_udp_take_unreachable` for a proxy's notice of an ICMP unreachable (section 3.1), `ksl_udp_refused` for the datagrams the system refused, `ksl_udp_send_src` and `ksl_udp_recv_dst` for the local address of a wildcard socket, `ksl_udp_sender` for
several sender threads on one socket, `ksl_udp_waiter_new`, `ksl_udp_wait`, `ksl_udp_waiter_wake` and `ksl_udp_waiter_free` for one thread that waits for many sockets, `ksl_dns_query` for one record type from the system resolver, `ksl_resolve`,
`ksl_addr_info` and `ksl_nat64_synthesize` for Happy Eyeballs (one address family per lookup, the state of a local
address, the platform's NAT64 synthesis), `ksl_chain_level` with
`KSL_OPT_LEVEL_AFTER_PAUSE` for the security level on the path a platform verifier built, `ksl_ctx_verify_chain_path`
for the path a chain re-verification built, `ksl_ctx_set_crls`, `ksl_ocsp_check`, `KSL_OPT_REVOCATION`,
`KSL_SET_OCSP_RESPONSE` and `KSL_GET_OCSP_STATUS` for certificate revocation, `KSL_OPT_ALPN_POLICY` for a TLS-over-TCP
server's ALPN requirements, `ksl_ctx_set_groups` with `KSL_GET_GROUP` for the key-exchange groups, `ksl_ctx_set_pins` and
`ksl_ssl_set_client_ca` for pins and a replaced client CA judged with the certificate, and `KSL_OPT_CERT_COMPRESSION` and `KSL_GET_CERT_COMPRESSION` for TLS certificate compression). It is bumped on
any incompatible change of the C interface. The Kotlin side expects one exact value (an internal constant of
`kuicksilver-native`), and the loader refuses any other: `KslException.AbiMismatch(native, kotlin)` with the message
"ksl ABI <n> in the native library, <m> expected", older or newer alike. On the JVM the check runs right after the
library is loaded and before `ksl_init`; on Android after `System.loadLibrary("ksl")`; on Kotlin/Native `ksl` is
linked statically, so a mismatch cannot normally happen. The outcome is cached for the process:
`KslLoader.ensureLoaded()` throws the same exception again and `KslLoader.availability()` reports
`NativeAvailability.Unavailable(NativeUnavailableReason.AbiMismatch, …)`.

The JVM library carries the ABI in its file name (`libksl_<abi>_<os>_<arch>`), and the jar manifest records it as
`Ksl-ABI`, so libraries of different releases never overwrite each other in the extraction directory. A mismatch in
practice means a library supplied from outside the jar (`-Dkuicksilver.native.path`, `-Dkuicksilver.native.system=true`)
that belongs to another release. `ksl` is not an API for applications: always take the native library from the
`kuicksilver-native` artifact of the same version.

## Kotlin version

The modules are compiled with **Kotlin 2.4.20** (no lower `apiVersion` or `languageVersion`) and depend on
`kotlin-stdlib` 2.4.20. An application on the JVM or Android needs a Kotlin compiler that reads 2.4 metadata: Kotlin
2.3 or newer (a compiler reads metadata one minor version ahead); Kotlin/Native and the klibs need Kotlin 2.4.x. A
minor release may raise this with the Kotlin it is built with, and says so in the CHANGELOG.

## Ktor versions

Kuicksilver 0.3.x supports **Ktor 3.6.x** (built and tested against 3.6.3). This holds for every module, not only the
engines: `kuicksilver-quic`, `kuicksilver-tls`, `kuicksilver-http3` and `kuicksilver-ktor-network` expose Ktor types in
their public API (`io.ktor.network.sockets.InetSocketAddress`, the `ByteReadChannel` / `ByteWriteChannel` of ktor-io;
the address type by design, ADR-0004) and depend on `ktor-network` and `ktor-io` 3.6 as `api`. Only the engines check the version at
runtime (below); a QUIC-only application that moves to another Ktor minor gets no check, and an incompatible change
surfaces as a link error (`NoSuchMethodError`). The engines use some Ktor internals and
vendor parts of Ktor CIO ([ktor-internal-api.md](ktor-internal-api.md)), so another major.minor is unsupported even
when it links. The check (in `kuicksilver-ktor-network`):

- **When.** Creating a client engine (`HttpClient(Kuicksilver)`, also when found through `ServiceLoader`) checks
  `ktor-client-core`, `ktor-http-cio`, `ktor-network`, `ktor-io` and `ktor-websockets`; starting a server engine
  (`start()`, not its construction) checks `ktor-server-core`, `ktor-http-cio`, `ktor-network` and `ktor-io`.
- **How, on the JVM and Android.** For a class of each artifact it reads `Implementation-Version` from the manifest
  of the jar that holds the class (falling back to the package's implementation version), when the title next to it
  (`Implementation-Title`) is that artifact's, and compares the first two components with `3.6`; patch and qualifier
  are ignored. A version that cannot be read (Android after dexing, shaded or repackaged jars, classes from a directory)
  passes silently.
- **On a mismatch** the engine fails with an `IllegalStateException`: "Kuicksilver's Ktor engines support Ktor 3.6.x,
  but <artifact> <version> is on the classpath. Align every io.ktor artifact to 3.6.x (for example with
  `platform("io.ktor:ktor-bom:3.6.<patch>")`), or, at your own risk, start the JVM with
  -Dkuicksilver.ktor.versionCheck=false (docs/guide/ktor.md, "Supported Ktor versions")."
- **Opting out.** The system property `kuicksilver.ktor.versionCheck=false` (case-insensitive; set it on the command
  line or with `System.setProperty` before the engine is created) skips the check. A real mismatch then fails later,
  if at all, with `NoSuchMethodError` or `AbstractMethodError`.
- **Kotlin/Native** has no runtime check: klibs are resolved at link time, and a Ktor with another ABI fails the link.
- **Upgrades.** A new Ktor minor is adopted in a Kuicksilver minor release; Ktor patch releases are accepted at once
  ([ktor.md, Supported Ktor versions](guide/ktor.md#supported-ktor-versions)).

## OpenSSL

Every artifact links OpenSSL statically; applications get OpenSSL fixes from Kuicksilver releases, not from their
operating system.

- **Branch.** OpenSSL 4.1.x from 0.3.0, and the 4.2 LTS branch once it is released (planned by OpenSSL for April 2027;
  [ADR-0019](adr/0019-openssl-4-and-ech.md)): Encrypted Client Hello needs OpenSSL 4, and 3.5 LTS has none. The pin,
  **4.1.1** today, is in `gradle/openssl.toml` together with the tarball's SHA-256 and the fingerprint of the OpenSSL
  release signing key; the build verifies both before compiling (`tools/openssl/fetch.sh`). Its libcrypto contains zlib and brotli for TLS
  certificate compression, pinned in `gradle/compression-libs.toml` and verified the same way (brotli, which signs no
  release, by its SHA-256, the tag and tree checked against the repository when the pin changes; [ADR-0025](adr/0025-zlib-and-brotli-in-libcrypto.md)).
  4.1 is supported by OpenSSL
  until 2027-11-23; the move to 4.2 LTS is made in a minor release
  ([version policy](roadmap.md#version-policy)). The CI job `openssl-next` (weekly, or
  `only=openssl-next` by hand; never required, never a source of release artifacts) builds the release named in
  `gradle/openssl-next.toml` on linux-x64 and macos-arm64 and runs the C tests and a JVM smoke test against it (the build
  scripts take that pin from `KSL_OPENSSL_PIN`, Gradle from `-Pkuicksilver.openssl.pin=gradle/openssl-next.toml`); it
  tracks the next 4.x release before the pin moves. One C test assertion depends on the major version: the 4.x GCM and
  ChaCha20-Poly1305 providers raise an error on a rejected AEAD tag, which allocates the error record's file and function
  names (freed by `ksl_open`), so "a rejected packet allocates nothing" holds on 3.5 and "at most two allocations" on 4.x.
- **System OpenSSL (Linux, `KSL_SYSTEM_OPENSSL` builds).** The accepted range is OpenSSL 3.5 up to the major version
  `KSL_SYSTEM_OPENSSL_MAX_MAJOR` (`kuicksilver-native/src/c/ksl_internal.h`), **3** by default: a `libssl.so.4` is
  refused with `KslException.Version` (`KSL_INIT_VERSION`), and the C test `negative_system4_0RefusedByDefault` keeps it
  so. OpenSSL 4.x is prepared but **not supported in 0.3.0**: building with `-DKSL_SYSTEM_OPENSSL_MAX_MAJOR=4` is the
  single switch that would open the range, and `tools/ci/system-openssl.sh` follows it (`KSL_SYSTEM_OPENSSL_MAX_MAJOR=4`
  selects the `libssl4` runtime package and soname `libssl.so.4`). Published artifacts never use a system OpenSSL. A
  system OpenSSL carries none of the patches of the bundled one (ADR-0019), so what they bring is absent: ECH, and RFC 9325
  section 7.2.1's sequence-number nonce for TLS 1.2 AES-GCM, which is met only with the bundled OpenSSL (the distribution's
  libssl starts the nonce at random, unique per key as RFC 5288 asks; [RFC 9325 §7.2.1](spec/rfc/9325.md#s7-2-1-gcm-nonce)).
- **Updates** follow the commitments in [SECURITY.md, OpenSSL](../SECURITY.md#openssl): a Kuicksilver release with the
  fixed OpenSSL within 72 hours of an OpenSSL advisory for a Critical or High issue reachable through Kuicksilver,
  within 7 days for a reachable Moderate or Low one, and in the next minor release for issues that are not reachable
  and for a non-security 4.1.x patch release, with a GitHub Security Advisory for each reachable issue. The releases for reachable issues are patch releases (0.X.Y) of the latest line
  ([version policy](roadmap.md#version-policy)).
- **Visibility.** The version stays visible in the native libraries; the JVM jar's manifest names it as
  `OpenSSL-Version` and `OpenSSL-SHA256`.
- **Symbols.** On Kotlin/Native and in the JNI libraries the OpenSSL inside cannot clash with another OpenSSL or
  BoringSSL in the same process (prefixed symbols on Kotlin/Native, a version script for JNI; ADR-0007).
- **FIPS.** Kuicksilver is **not FIPS-certified**: neither the library nor any artifact has a FIPS 140-2 or 140-3
  validation, and none is planned for 0.x. The bundled OpenSSL is built **without the FIPS provider**:
  `tools/openssl/configure-flags.txt` does not pass `enable-fips` (OpenSSL 3 leaves the provider disabled by default),
  `no-module` rules out any loadable provider, and the build makes only `libcrypto.a` and `libssl.a` (`make
  build_libs`). Each release build checks this from OpenSSL's own `configdata.pm` (`tools/check/openssl-no-fips.sh`), and
  the SBOM states it (`kuicksilver:openssl:fips-provider`). OpenSSL's FIPS validations cover only its FIPS provider,
  built and installed as the security policy of a validated release prescribes; nothing of that is in our artifacts.
  An application that needs FIPS-validated cryptography cannot get it from Kuicksilver.

## Platforms

Targets of every published module (`kuicksilver.kmp` convention plugin): `jvm`, Android (KMP Android library),
`linuxX64`, `linuxArm64`, `macosArm64`, `iosArm64`, `iosSimulatorArm64`, `mingwX64`. JS and Wasm are not targets;
`macosX64` was dropped (Intel Macs are served by the JVM and its JNI library).

The API is designed for Kotlin consumers: Kotlin/JVM, Android and Kotlin Multiplatform. Direct use from Java source is not
supported: members that take or return a value class such as `Duration` are not callable from Java, and suspend
functions need a `Continuation`. A Java application can still use Kuicksilver through a Kotlin module of its own.

The Android artifacts are built with AGP 9.3.3, inside the range Kotlin 2.4.20 documents as tested (up to 9.3.x);
the AGP version only affects the build, not consumers, who can use any AGP their Kotlin supports.

Apple targets are built and tested with Xcode 27.0 (`gradle/toolchains.toml`). Kotlin 2.4.20 officially lists Xcode 26.4;
every Apple suite, the simulator runs and the iOS sample passed on 27.0, and the pin follows the Kotlin compatibility
table once it lists Xcode 27. Apps that use Kotlin 2.4.20 may build with either.

| Platform | Requirements | How 0.3.0-rc1 was verified |
|---|---|---|
| JVM | JVM 17 or newer (bytecode 17; built with JDK 21). JNI libraries for Linux x86_64 and aarch64 (glibc 2.17+, manylinux2014; not musl), macOS arm64 and x86_64 (macOS 11+), Windows x86_64 | the JVM suites on macOS, on Linux in Docker, and on Windows in a local Windows 11 VM (Parallels) |
| Android | `minSdk` 24, `compileSdk` 35; arm64-v8a, armeabi-v7a, x86_64; libraries aligned for 16 KiB pages | device tests on the emulator (`androidConnectedCheck`), the AAR's size and 16 KiB page checks, its consumer keep rules (an R8 run over its classes) |
| `linuxX64`, `linuxArm64` | glibc of the Kotlin/Native sysroot (2.19 on x64, 2.25 on arm64); since 0.3.0 the system zlib (`libz.so.1`, for WebSocket permessage-deflate) | the native suites in Docker; the interop runner's native image (`linuxArm64`) |
| `macosArm64` | macOS 12 or newer (the Kotlin/Native default of Kotlin 2.4.20, and `SecTrustCopyCertificateChain` in the platform verifier) | the native suites on the macOS host |
| `iosSimulatorArm64` | iOS 15 or newer (the Kotlin/Native default, the OpenSSL build floor and `SecTrustCopyCertificateChain`) | the suites of every module on the simulator, and `iosHostInteropTest` against a peer on the host |
| `iosArm64` | iOS 15 or newer | compiled, linked and size-checked (`tools/check/ios-size.sh`, `ios-private-api.py`); **not yet run on a physical device** ([ios.md, Device checklist](guide/ios.md#device-checklist)) |
| `mingwX64` | ECN where the Windows version accepts `IP_ECN` (probed when the socket opens; verified on Windows 11) | the native suites in a local Windows 11 VM (Parallels) |

The hosted CI (`.github/workflows/build.yml`, on pushes and pull requests to `main` and `release/**`) runs the same
steps on GitHub's runners, except the QUIC Interop Runner, which it runs weekly. The
release gate is `tools/ci/local-matrix.sh`, which runs on a maintainer's machine, and releases are made from there with `tools/release/local-release.sh` ([release.md](release.md)). Platform limits that are part of the contract (how several loops share a port
outside Linux and Android, no GSO/GRO on Darwin, the Windows exclusive bind) are in [Limits per platform](#limits-per-platform)
below and the [QUIC guide](guide/quic.md#binding-an-endpoint-and-connecting).

### Limits per platform

QUIC client and server, HTTP/3, the Ktor client and server engines and TLS over TCP (`TlsConnection`, `Socket.tls()`)
work on every target above. What differs:

| Platform | Targets | Limits |
|---|---|---|
| JVM 17+ | Linux x86_64 / aarch64, macOS arm64 / x86_64, Windows x86_64 | Linux: glibc 2.17 or newer (the native library is built in manylinux2014; it needs `libresolv.so.2`, part of glibc, since 0.3.0); musl (Alpine) is not supported. macOS 11 or newer. Accelerated UDP everywhere: on Linux (GSO/GRO, ECN, DF), macOS (ECN, DF; no GSO/GRO) and Windows (USO/URO and ECN where the Windows version grants them, DF). `loops > 1` works on every platform: a socket per loop with `SO_REUSEPORT` on Linux, one socket shared by the loops in process on macOS and Windows ([Several loops on one port](guide/quic.md#several-loops-on-one-port)). The Windows JNI library is cross-built with mingw-w64; the JVM suites on Windows were verified in a local Windows 11 VM (Parallels), which the release gate uses (`tools/ci/local-matrix.sh --with-windows`); the hosted CI's `windows-jvm` job runs them on GitHub's Windows runners. |
| Android | `minSdk` 24; arm64-v8a, armeabi-v7a, x86_64 | Native libraries are aligned for 16 KiB pages; accelerated UDP as on Linux. |
| Kotlin/Native Linux | `linuxX64`, `linuxArm64` | glibc of the Kotlin/Native sysroot (2.19 on x64, 2.25 on arm64); the system zlib (`libz.so.1`) and `libresolv.so.2` (part of glibc), since 0.3.0. |
| Kotlin/Native Apple | `macosArm64`, `iosArm64`, `iosSimulatorArm64` (no `macosX64`: deprecated by Kotlin; the JVM on Intel Macs is served by the JNI library) | macOS 12 or newer, iOS 15 or newer. The server runs on the accelerated `ksl` socket (ADR-0006): ECN and DF, no GSO/GRO (Darwin has none), `loops > 1` shares one socket in process (Darwin has no `SO_REUSEPORT` flow hashing). The test suites of every module run on the iOS simulator (`iosSimulatorArm64Test`), and `:kuicksilver-ktor-client:iosHostInteropTest` runs the simulator against a peer on the host (Ktor HTTP/3 and HTTP/1.1, raw QUIC in both directions, IPv4 and IPv6); network following through `NWPathMonitor` (`followDefaultNetwork`) is in `appleMain`. Not yet verified on a physical device. |
| Kotlin/Native Windows | `mingwX64` | The server runs on the accelerated Winsock socket (`WSASendMsg`/`WSARecvMsg`; ECN where Windows accepts `IP_ECN`, probed when the socket opens and verified on Windows 11, USO/URO where granted), `loops > 1` shares one socket in process (exclusive bind, no `SO_REUSEPORT`). A `0.0.0.0` bind opens a dual-stack socket, as on Linux and Apple. `TrustConfig.Platform` verifies with CryptoAPI (the Windows root store, AIA, soft-fail revocation of the leaf). Cross-built on macOS/Linux and verified in a local Windows 11 VM (Parallels); the hosted CI's `windows` job runs the test executables on GitHub's Windows runners, and the release gate runs locally (`tools/ci/local-matrix.sh`). |

Not in 0.3.x: HTTP/3 server push (not planned), multipath (planned for 0.4.0, see the
[roadmap](roadmap.md#040-planned)). New in 0.3.0 (0.2.x had none of them): HTTP/2 (left out of 0.2.x by decision,
ADR-0009; in 0.3.0 the client speaks it and the server serves it, both on by default, ADR-0017 and ADR-0026),
WebTransport (experimental) and OpenSSL 4.x. 0-RTT is available as an opt-in, experimental API and is off by default (ADR-0015).

## What is experimental

Everything not listed here (and not internal) is stable. The list follows the annotations in the code; where a whole
type is experimental, so are its members.

### Configuration options

The configuration (the builders of every module and the blocks of the two Ktor engines, ADR-0026) is marked per
block: a block's class and the function or property that opens it carry the annotation, and every option inside an
experimental block is experimental. `expert { }` is experimental by definition, wherever it is. An experimental option
inside a stable block is allowed for two reasons only: its type is experimental (`network { dns }`, `tls {
keyExchangeGroups }`, `http3 { migration }`, ...), or it is a feature turned on separately that has an ADR of its own
(`http2 { priorKnowledge }` and `plainConnector { h2c }`, ADR-0018; `pool { coalescing }`, ADR-0018; `http3 {
connectUdp }`, ADR-0024; `http2 { repeatOffenderPenalty }`, ADR-0017). Each such exception is listed in
`tools/check/config-table.spec`, and the [configuration reference](guide/configuration.md) gives every option a
*Status* column (`stable`, `experimental`, `delicate` or both) that `tools/check/config-table.sh` checks against the
annotations; its [first screen](guide/configuration.md#first-screen), the options most applications set, is stable
throughout.

HTTP/2 is on by default since 0.3.0; its tuning API is experimental: `http2 { enabled }` is stable on both engines and
the client's `pingInterval` too; `http2 { settings { } }` (`Http2Settings`) and the server's `repeatOffenderPenalty` are
experimental.

Stabilized in 0.3.0 with the configuration: `KuicksilverLogger` (`Default`, the platform's logger; `None`, `Stderr`,
`platform(level)`, `stderr(level)`) and `LogLevel`, `Http3Discovery`, `ProxyProtocolConfig` and its builder,
`KuicksilverPlainConnector`, `FileAltSvcStore(file)` on the JVM and Android, `QuicConfig.toBuilder()`,
`QuicEndpointConfig.toBuilder()`, `QuicClientConfig.toBuilder()` and `QuicServerConfig.toBuilder()`. The readers of
`QuicConfig`, `QuicEndpointConfig`, `QuicClientConfig`, `QuicServerConfig`, `Http3Settings` and `Http2Settings` (their
properties) are internal: build a configuration with its DSL and change a copy with `toBuilder()`. `TlsConfig`
keeps public readers, which `TrustConfig.Custom` implementations use. `RateLimit`, `RaceHeadStart`, `KnownServers` and
`WebTransportProxyPolicy` are only used in experimental blocks and are experimental, and so are the types of experimental
options: `KeyExchangeGroups`, `CertificateCompression`, `RevocationPolicy`, `CertificateRevocationList`, `OcspStapling`,
`QuicLbConfig`, `QuicLbNonceReservation`, `FamilyDns`, `HttpsRecordSource` (and, on Android,
`HttpsRecordSource.followingPrivateDns`), `ProxyResolvers`, `ResolvedProxy`, `ProxyCredentials`, `ConnectUdpProxy` and
`H2cMode`.

### `kuicksilver-native`

| API | Feature |
|---|---|
| `KslLoader.availability()`, `KslLoader.isAvailable()`, `NativeAvailability`, `NativeUnavailableReason` | checking for the native library without catching exceptions |
| `ConnectionEndedException` (`PeerClosed`, `PeerUnresponsive`, `LocalClose`) | who ended a TCP connection under an HTTP/1.1 or HTTP/2 exchange |

### `kuicksilver-tls`

| API | Feature |
|---|---|
| `TlsIdentity.Reloadable`, `TlsIdentity.reloadable`, `TrustConfig.ReloadableCa`, `TrustConfig.reloadable` | rotating the server certificate and the client CA bundle without a restart |
| `EarlyDataState`, `QuicSessionTicket`, `EarlyDataAdmission`, `TlsEvent.SessionTicket`, `QuicTlsSession.earlyDataAccepted`, `resume`, `enableEarlyData`, `QuicCrypto.newSession(config, earlyData)` | 0-RTT: the client's mode and the plumbing between TLS and QUIC (ADR-0015) |
| `EchConfigList`, `EchKey`, `EchServerKeys` (`AutoCloseable`), `EchStatus`, `TlsException.EchRejected`, `TlsConfig.echConfigList`, `echGrease`, `echKeys` (the builder's `ech { configList, grease, keys }`), `TlsConnection.echStatus`, `QuicTlsSession.echStatus` | Encrypted Client Hello (RFC 9849) |
| `CertificateVerifier.verify(chain, serverName, role, context)`, `VerificationContext` (`hiddenName`, `echPublicName`) | what a custom verifier is told about the name it checks (RFC 9849 sections 6.1.7 and 10.7) |
| `VerifyReason.InvalidStatusResponse`, `WeakKey`, `WeakSignature`, `TlsConfig.revocation`, `ocspStapling` | revocation checks and OCSP stapling, and why a chain was refused |
| `TlsConnection.localCertificates`, `peerCertificateCompression`, `QuicTlsSession.localCertificates`, `peerCertificateCompression`, `Certificate.matchesHost` | the chain this side presented, the peer's certificate compression (RFC 8879), and host matching as the verifier does it |
| `QuicTlsDecisions.trustCommitPending`, `commitTrust`, `pendingCryptoBytes`, `SessionCache.takeQuic` / `putQuic` / `dropQuic`, `TlsConfig.alpnFallback` | driving a session from a transport of your own (`TrustConfig.Tofu` commits, CRYPTO data held, QUIC tickets in the cache) |
| `LoadBalancerKey` (to implement), `QuicCrypto.newLoadBalancerKey` | the block key of QUIC-LB connection IDs (draft-ietf-quic-load-balancers) |

### `kuicksilver-quic`

| API | Feature |
|---|---|
| `QuicClientConfig.earlyData`, `QuicServerConfig.acceptEarlyData`, `earlyDataContext`, `QuicEndpoint.connectEarly`, `QuicConnection.awaitHandshake`, `earlyDataAccepted`, `isHandshakeComplete`, `QuicStream.receivedEarly`, `ConnectionEvent.EarlyDataAccepted` / `EarlyDataRejected` / `SessionTicket`, `ConnectionCore.earlyDataAccepted` / `streamReceivedEarly`, `QuicException.ConnectionLost.ZeroRttRejected`, `QuicException.StreamError.EarlyDataRejected`, `ZeroRttOutcome` | 0-RTT |
| `QuicServerConfig.newTokenLifetime`, `newTokenReplayCapacity`, `QuicClientConfig.tokenStore`, `QuicTokenStore` (to implement), `MemoryTokenStore`, `EndpointStats.newTokensIssued` / `newTokensAccepted` / `newTokensRejected` | NEW_TOKEN address-validation tokens (RFC 9000 section 8.1.3) |
| `PreferredAddress`, `QuicServerConfig.preferredAddress`, `PathChangeReason.PreferredAddress` (`quicConfig { migration { followPreferredAddress } }` is stable) | the server's preferred address (RFC 9000 section 9.6) |
| `EndpointStats.ptbAccepted` / `ptbIgnored` (`quicConfig { pathMtu { icmpHints } }` is stable) | ICMP Packet Too Big and EMSGSIZE as DPLPMTUD hints (RFC 8899 section 4.6) |
| `CongestionController` (to implement), `Bbr` | pluggable congestion control and BBRv3 (`Cubic` and `NewReno` are stable) |
| `ConnectionCore`, `EndpointCore`, `QuicConnection.core`, `ConnectionEvent.TrustCommitRequested` | the sans-IO core used directly |
| `NetworkMigrator`, `MigrationEvent`, `QuicConnection.rebind` | automatic migration (`QuicConnection.migrate`, `addPath`, `probe`, `switchTo` are stable) |
| Android: `QuicConnection.followDefaultNetwork(connectivityManager, scope)`, `ConnectivityManager.defaultNetworks()`, `DatagramIo.open(local, network, prefer)` | following the default network on Android |
| Android: `qlogDirectory(context, name)` | a qlog directory in the app's cache directory |
| Apple: `QuicConnection.followDefaultNetwork(scope)`, `nwPathUpdates()`, `NwPathKey`, `NwInterfaceType`, `DatagramIo.open(local, interfaceIndex, prefer)` | following the default network on iOS and macOS |
| `PathFailureReason`, `PathValidationException`, the `reason` of `PathEvent.Failed` and `ConnectionEvent.PathFailed`, `MigrationRefusal`, `MigrationRefusedException` | why a path failed (`NoSpareConnectionId`, …) or was refused before anything was sent on it |
| `PathEvent.SocketLost`, `SocketDefunctException` | sockets the system took away (suspended iOS apps) |
| `DatagramIo` (to implement), `DatagramSender`, `DatagramPacketWriter`, `ConnectionStats.datagramsDroppedSocket` | custom socket and datagram plumbing |
| `QuicConnection.peerSupportsDatagrams` | whether the peer advertised `max_datagram_frame_size` above 0 (RFC 9221 section 3) |
| `QuicConnection.sendDatagram(data, policy, priority)`, `trySendDatagram(data, policy, priority)` | datagrams scheduled by RFC 9218 urgency |
| `QuicConnection.version`, `QuicConnection.ping()` | the QUIC version the connection negotiated (RFC 9368, RFC 9369), a PING that tests the path for liveness (RFC 9000 section 10.1.2) |
| `QuicStream.resetAt`, `QuicConnection.resetStreamAtEnabled` | RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset) |
| `QuicConnection.localCertificates`, `peerCertificateCompression` | the chain this side presented, the peer's certificate compression (RFC 8879) |
| `QuicException.ConnectionLost.ServerConnectionIdChanged` | a server that changed its Source Connection ID during the handshake (msquic's provisional one) |
| `QuicException.DontFragmentUnavailable`, `IpFamily`, `QuicEndpoint.noDontFragmentFamily`, `PacketBatch.localAddress` / `setLocalAddress` | sockets without the Don't Fragment bit (RFC 9000 section 14) and the local address of each datagram |
| `QuicEndpoint.updateLoadBalancer`, `quicEndpointConfig { loadBalancer }` (`QuicLbConfig`) | QUIC-LB connection IDs (draft-ietf-quic-load-balancers) |
| 24 `EndpointStats` counters from `connectionsActive` to `listenerFailures` and every counter after them (`newTokensIssued` to `datagramsSkippedNoDf`), `ConnectionListener` (with `onPathsUpdated`), `ConnectionInfo`, `PathInfo`, `ConnectionStats.idleTimeout`, `quicEndpointConfig { observability { connectionListener } }`, `AsyncQlogSink`, `QlogSink.logHeaderValues` | observability (`KuicksilverLogger`, `LogLevel`, `QlogSink`, `DirectoryQlogSink`, `observability { logger; qlog }`, `QuicConnection.stats`, `QuicEndpoint.stats` and the first `EndpointStats` counters, `initialsDropped` to `connectionsCreated`, are stable) |
| `QuicEndpoint.shutdown(grace, code, reason)` | graceful shutdown |
| `ConnectionCore.glitchByFrameType` (delicate) | glitch accounting per frame type |
| `QuicStream.sentFinalSize` / `receivedFinalSize`, `ConnectionEvent.StreamFinalSize`, `QuicStream.receivedOffset`, `QuicStream.sendReleased`, `ConnectionCore.maxSendBuffer` | the final size of each stream half, the highest offset received and the bytes the send buffer released (RFC 9000 sections 4.1, 4.5) |

### `kuicksilver-http3`

| API | Feature |
|---|---|
| `Http3Endpoint.connectEarly`, `Http3Request.allowEarlyData`, `http3Settings { earlyData }`, `Http3EarlyDataPolicy`, `Http3ServerRequest.receivedEarly` | 0-RTT |
| `Http3Endpoint.shutdown` | graceful shutdown (`Http3Endpoint.stats` is stable, its counters as in `kuicksilver-quic`) |
| `WebTransportSession`, `WebTransportBidiStream`, `WebTransportSendStream`, `WebTransportReceiveStream`, `WebTransportCloseInfo`, `WebTransportException`, `Http3ServerRequest.acceptWebTransport`, `isWebTransport`, `availableProtocols` | WebTransport over HTTP/3 (draft-ietf-webtrans-http3) |
| `ConnectUdp`, `Http3Connection.connectUdp`, `UdpTunnel`, `UdpProxy`, `UdpProxyConfig`, `UdpProxyTemplate`, `UdpTargetFilter`, `UdpProxyResolver`, `UdpProxyStats`, `PacketTooBigStatus` | CONNECT-UDP, proxying UDP in HTTP (RFC 9298) |
| `Capsule`, `CapsuleProtocol`, `CapsuleConfig`, `capsuleConfig { }`, `CapsuleStream`, `Http3Stream.useCapsuleProtocol` | the Capsule Protocol (RFC 9297) |
| `Http3Response.bodyReceived` | when the whole response body has arrived |
| `Http3Headers.neverIndexed`, `neverIndexNames`, `withNeverIndexed` | QPACK never-indexed field lines (RFC 9204 section 7.1.3) |
| `Http3Exception.RequestNotProcessed.neverSent` | whether a refused request can be sent again whatever its body |
| `Http3Endpoint.closeAndJoin`, `noDontFragmentFamily`, `updateLoadBalancer` | closing until the port is free, sockets without Don't Fragment, QUIC-LB keys at run time |

### `kuicksilver-http2`

The whole module is experimental in 0.3.0 (ADR-0017): `Http2Settings` (`http2Settings { }`), `RateLimit`, `Http2ErrorCode` and `Http2Exception` (what a
call over HTTP/2 fails with) are `@ExperimentalKuicksilverApi`; the coroutine runtime (`io.kuicksilver.http2.runtime`
connections and streams) is `@InternalKuicksilverApi`, for the engines only; the frame codec, HPACK, the message rules and
the connection core are internal.

### `kuicksilver-ktor-client`

| API | Feature |
|---|---|
| the blocks `http3 { earlyData { } stall { } webTransport { } expert { } }`, `http1 { }`, `proxies { }`, `tls { ech { } }` and the exceptions of the stable blocks (Status column of the [configuration reference](guide/configuration.md#ktor-client)) | 0-RTT, stall detection, WebTransport, HTTP/1.1 known servers, proxies, Encrypted Client Hello |
| `HttpClient.clearAlternativeServices`, `AltSvcStore.clear`, `AltSvcStore.networkId`, `AltSvcStore.originOf`, `Http3ConnectionMigration.networks` | removing Alt-Svc information with origin data (RFC 7838 section 9.4) and the network it was learned on (section 2.2) |
| `KuicksilverEventListener`, `ProtocolReason`, `observability { eventListener; connectionListener }` | observability (`observability { logger; qlog; protocolChoiceLogLevel }` is stable) |
| `http2 { priorKnowledge; settings { } }`, `FallbackReason.H2Refused` | h2c and HTTP/2 tuning (`http2 { enabled; pingInterval }` is stable) |
| `ProtocolDiagnostics`, `HttpResponse.kuicksilverDiagnostics`, `Throwable.kuicksilverDiagnostics`, `KuicksilverDiagnosticsKey`, `AlternativeSource`, `ConnectionSnapshot`, `QuicConnectionSnapshot`, `TcpConnectionSnapshot`, `QuicHandshakeProgress`, `ConnectFailure`, `ConnectStage` | which protocol and connection served a call and why, and where a connection setup failed |
| `HttpRequestBuilder.priority(urgency, incremental)`, `HttpRequestBuilder.priority`, `HttpResponse.updatePriority` | request priorities (RFC 9218) |
| `HttpRequestBuilder.neverIndex`, `HttpResponse.neverIndexedHeaders` | never-indexed field lines (RFC 7541 and RFC 9204 section 7.1.3) |
| `HttpClient.webTransport` | WebTransport sessions from the client |
| `HttpClient.closeHttp3Connections()` | taking every HTTP/3 connection of a client out of use at once |
| `ProxyException`, `ProxyTlsException` | what a call through a proxy fails with |

### `kuicksilver-ktor-server`

| API | Feature |
|---|---|
| the blocks `http3 { earlyData { } webTransport { } endpoint { expert { } } }` and the exceptions of the stable blocks (Status column of the [configuration reference](guide/configuration.md#ktor-server)) | 0-RTT, WebTransport, QUIC admission internals |
| `ApplicationRequest.receivedEarly` | 0-RTT |
| `KuicksilverServerEventListener`, `observability { connectionListener; eventListener }` | observability (`observability { logger; qlog }` is stable) |
| `http2 { settings { }; repeatOffenderPenalty }` | HTTP/2 tuning (HTTP/2 itself, `http2 { enabled }`, is stable and on by default) |
| `tls { echKeys }`; `EngineMain`'s `kuicksilver.tls.echKeys` | Encrypted Client Hello keys of a server (RFC 9849) |
| `engine.http3Advertising`, `http3Stats`, `http3Status` (`Http3Status`), `updateLoadBalancer` | run-time control of HTTP/3 |
| `Route.webTransport`, `sameHostOrigin`, `WEB_TRANSPORT_HANDLER_FAILED` | WebTransport sessions in routing |
| `ApplicationRequest.priority`, `priorityUpdates`, `ApplicationResponse.priority` | response priorities (RFC 9218) |
| `ApplicationRequest.neverIndexedHeaders`, `ApplicationResponse.neverIndex` | never-indexed field lines (RFC 7541 and RFC 9204 section 7.1.3) |
| `ApplicationRequest.proxyHeader`, `ProxyHeader`, `ProxyCommand`, `ProxyFamily`, `ProxyTransport`, `ProxyTlv`, `ProxySsl` | the PROXY protocol header of a connection (its TLVs, a LOCAL command) |

### `kuicksilver-ktor-network`

`TlsSocket.localCertificates` (the chain this side presented) is experimental. `TlsSocket`, `Socket.tls()` and
`Socket.tlsServer()` are stable; `bindTcp`, `connectTcp` and
`KtorVersionPolicy` are internal.

### Stable API with a stated limit

These are stable, but read their KDoc before relying on them:

- `quicEndpointConfig { loops }` above 1 throws `UnsupportedOperationException` without the accelerated socket (and no
  `runtime { io }`),
  and a QUIC server on Kotlin/Native needs the accelerated socket.
