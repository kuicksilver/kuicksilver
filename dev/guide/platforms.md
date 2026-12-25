# Platforms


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
| `iosArm64` | iOS 15 or newer | compiled, linked and size-checked (`tools/check/ios-size.sh`, `ios-private-api.py`); **not yet run on a physical device** ([ios.md, Device checklist](ios.md#device-checklist)) |
| `mingwX64` | ECN where the Windows version accepts `IP_ECN` (probed when the socket opens; verified on Windows 11) | the native suites in a local Windows 11 VM (Parallels) |

The hosted CI (`.github/workflows/build.yml`, on pushes and pull requests to `main` and `release/**`) runs the same
steps on GitHub's runners, except the QUIC Interop Runner, which it runs weekly. The
release gate is `tools/ci/local-matrix.sh`, which runs on a maintainer's machine, and releases are made from there with `tools/release/local-release.sh` ([release.md](https://github.com/kuicksilver/kuicksilver/blob/6f0667bf6051b897ec0b3e98bbdd43e128c0bd4a/docs/release.md)). Platform limits that are part of the contract (how several loops share a port
outside Linux and Android, no GSO/GRO on Darwin, the Windows exclusive bind) are in [Limits per platform](platforms.md#limits-per-platform)
below and the [QUIC guide](quic-connections.md#binding-an-endpoint-and-connecting).

## Limits per platform

QUIC client and server, HTTP/3, the Ktor client and server engines and TLS over TCP (`TlsConnection`, `Socket.tls()`)
work on every target above. What differs:

| Platform | Targets | Limits |
|---|---|---|
| JVM 17+ | Linux x86_64 / aarch64, macOS arm64 / x86_64, Windows x86_64 | Linux: glibc 2.17 or newer (the native library is built in manylinux2014; it needs `libresolv.so.2`, part of glibc, since 0.3.0); musl (Alpine) is not supported. macOS 11 or newer. Accelerated UDP everywhere: on Linux (GSO/GRO, ECN, DF), macOS (ECN, DF; no GSO/GRO) and Windows (USO/URO and ECN where the Windows version grants them, DF). `loops > 1` works on every platform: a socket per loop with `SO_REUSEPORT` on Linux, one socket shared by the loops in process on macOS and Windows ([Several loops on one port](quic-servers.md#several-loops-on-one-port)). The Windows JNI library is cross-built with mingw-w64; the JVM suites on Windows were verified in a local Windows 11 VM (Parallels), which the release gate uses (`tools/ci/local-matrix.sh --with-windows`); the hosted CI's `windows-jvm` job runs them on GitHub's Windows runners. |
| Android | `minSdk` 24; arm64-v8a, armeabi-v7a, x86_64 | Native libraries are aligned for 16 KiB pages; accelerated UDP as on Linux. |
| Kotlin/Native Linux | `linuxX64`, `linuxArm64` | glibc of the Kotlin/Native sysroot (2.19 on x64, 2.25 on arm64); the system zlib (`libz.so.1`) and `libresolv.so.2` (part of glibc), since 0.3.0. |
| Kotlin/Native Apple | `macosArm64`, `iosArm64`, `iosSimulatorArm64` (no `macosX64`: deprecated by Kotlin; the JVM on Intel Macs is served by the JNI library) | macOS 12 or newer, iOS 15 or newer. The server runs on the accelerated `ksl` socket (ADR-0006): ECN and DF, no GSO/GRO (Darwin has none), `loops > 1` shares one socket in process (Darwin has no `SO_REUSEPORT` flow hashing). The test suites of every module run on the iOS simulator (`iosSimulatorArm64Test`), and `:kuicksilver-ktor-client:iosHostInteropTest` runs the simulator against a peer on the host (Ktor HTTP/3 and HTTP/1.1, raw QUIC in both directions, IPv4 and IPv6); network following through `NWPathMonitor` (`followDefaultNetwork`) is in `appleMain`. Not yet verified on a physical device. |
| Kotlin/Native Windows | `mingwX64` | The server runs on the accelerated Winsock socket (`WSASendMsg`/`WSARecvMsg`; ECN where Windows accepts `IP_ECN`, probed when the socket opens and verified on Windows 11, USO/URO where granted), `loops > 1` shares one socket in process (exclusive bind, no `SO_REUSEPORT`). A `0.0.0.0` bind opens a dual-stack socket, as on Linux and Apple. `TrustConfig.Platform` verifies with CryptoAPI (the Windows root store, AIA, soft-fail revocation of the leaf). Cross-built on macOS/Linux and verified in a local Windows 11 VM (Parallels); the hosted CI's `windows` job runs the test executables on GitHub's Windows runners, and the release gate runs locally (`tools/ci/local-matrix.sh`). |

Not in 0.3.x: HTTP/3 server push (not planned), multipath (planned for 0.4.0, see the
[roadmap](https://github.com/kuicksilver/kuicksilver/blob/6f0667bf6051b897ec0b3e98bbdd43e128c0bd4a/docs/roadmap.md#040-planned)). New in 0.3.0 (0.2.x had none of them): HTTP/2 (left out of 0.2.x by decision,
ADR-0009; in 0.3.0 the client speaks it and the server serves it, both on by default, ADR-0017 and ADR-0026),
WebTransport (experimental) and OpenSSL 4.x. 0-RTT is available as an opt-in, experimental API and is off by default (ADR-0015).

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
