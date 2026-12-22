<!--
Copyright 2026 The Kuicksilver Authors
SPDX-License-Identifier: Apache-2.0
-->

<p align="center">
  <img src="docs/assets/kuicksilver.jpg" width="640" alt="Kuicksilver">
</p>

<h1 align="center">Kuicksilver</h1>

<p align="center">
  <b>QUIC and HTTP/3 for Kotlin Multiplatform</b>, written in Kotlin, with Ktor client and server engines.
</p>

<p align="center">
  <a href="https://github.com/kuicksilver/kuicksilver/actions/workflows/build.yml?query=branch%3Amain"><img alt="Build" src="https://github.com/kuicksilver/kuicksilver/actions/workflows/build.yml/badge.svg?branch=main"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
  <a href="gradle/libs.versions.toml"><img alt="Kotlin 2.4" src="https://img.shields.io/badge/Kotlin-2.4-7F52FF?logo=kotlin&logoColor=white"></a>
  <a href="docs/guide/ktor.md"><img alt="Ktor 3.6" src="https://img.shields.io/badge/Ktor-3.6-087CFA"></a>
  <img alt="Platforms" src="https://img.shields.io/badge/platforms-JVM%20%7C%20Android%20%7C%20iOS%20%7C%20macOS%20%7C%20Linux%20%7C%20Windows-555">
  <a href="docs/spec/interop.md"><img alt="Interop: msquic, ngtcp2, picoquic, quic-go, quiche, quinn" src="https://img.shields.io/badge/interop-6%20QUIC%20stacks-2EA44F"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/kuicksilver/kuicksilver"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/kuicksilver/kuicksilver/badge"></a>
  <a href="https://www.bestpractices.dev/projects/16654"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/16654/badge"></a>
</p>

Kuicksilver is QUIC, HTTP/3 and TLS in Kotlin, the same code on the JVM, Android, iOS, macOS, Linux and Windows, with
drop-in Ktor client and server engines.

> **Status: 0.x, experimental, no production users we know of. Do not use it in production yet.** The API can change between any two 0.x releases
> ([stability](docs/stability.md)). 0.2.0 and 0.2.1 were removed from Maven Central; this README describes 0.3.0,
> the release in preparation. Its release candidate, **0.3.0-rc1**, is on Maven Central: to try it now, use
> `0.3.0-rc1` as the BOM version below ([Install](docs/install.md#versions)). Try it, and tell us what breaks.

## See it work

Each sample is a Gradle build of its own that takes the library by coordinates, the way your project would; the commands
run from the repository root. CI builds every one of them. How a sample takes the library, keeps its versions and builds
when copied out: [samples/README.md](samples/README.md).

**[compose-demo](samples/compose-demo/README.md)**, Android and iOS: a download over Kuicksilver's HTTP/3 keeps going when
the phone moves from Wi-Fi to the mobile network, while the same download over TCP next to it (OkHttp on Android) breaks.
The release gate checks it on an Android emulator (`MigrationDemoAndroidTest`): the default network goes off at 30 % of a
20 MiB download, and the HTTP/3 download must complete after a `connectionMigrated` event while the OkHttp one must fail.
On a phone it is the manual check in the sample's README; the iOS app has the same screen, but the simulator has no
mobile network, so the switch has not been shown on iOS. The app also compares the two under packet loss and shows why
a request did not use HTTP/3. Guide: [connection
migration](docs/guide/client-http3.md#connection-migration).

<!-- GIF: the compose-demo Migration screen, recorded on an Android emulator with the Wi-Fi to mobile-data switch simulated
(adb shell svc wifi disable). Put it at docs/assets/compose-demo-migration.gif and replace this comment with a centred
image of it (width 320; alt text: "compose-demo: the HTTP/3 download survives a switch from Wi-Fi to mobile data, the TCP
one fails") captioned "Recorded on an Android emulator; the network switch is simulated with adb shell svc wifi disable."
Then drop the entry for that file from tools/check/doc-refs.allow. -->

| Sample | What you see | Run it | Guide |
|---|---|---|---|
| [compose-demo](samples/compose-demo/README.md) | HTTP/3 surviving a network switch next to TCP failing; HTTP/3 against TCP under netem loss; why a request was not HTTP/3 | `./gradlew -p samples/compose-demo :server:run`, then `:androidApp:installDebug` | [connection migration](docs/guide/client-http3.md#connection-migration) |
| [`kq`](samples/kq-cli/README.md) | a curl-like native command line: `kq get -v` prints which protocol served each request and why, the QUIC handshake, RTT and 0-RTT | `./gradlew -p samples/kq-cli linkReleaseExecutableMacosArm64`, then its README's two terminals | [observability](docs/guide/observability.md) |
| [http3-server](samples/http3-server/README.md) | a Ktor server from `EngineMain` and `application.conf`: HTTP/3, HTTP/2 and HTTP/1.1 on one port, `Alt-Svc`, PEM files reloaded, the PROXY protocol | `samples/http3-server/certs/gen.sh && ./gradlew -p samples/http3-server run` | [configuration file](docs/guide/server-config-file.md), [deployment](docs/guide/deployment.md) |
| [webtransport-chat](samples/webtransport-chat/README.md) | a chat room over WebTransport: messages on a stream, typing indicators as datagrams, a graceful stop every member sees | `./gradlew -p samples/webtransport-chat jvmRun --args="server 4433"`, then a client per member | [WebTransport](docs/guide/realtime.md#webtransport-over-http3-experimental) |
| [realtime-telemetry](samples/realtime-telemetry/README.md) | raw QUIC: a control stream, readings as datagrams where only the latest counts, media on its own streams, a switch to a new socket on the same connection | `./gradlew -p samples/realtime-telemetry jvmRun --args="server 4433"`, then the client | [QUIC](docs/guide/quic.md#a-complete-example-custom-alpn-streams-and-datagrams) |
| [iOS app](samples/ios/README.md) | SwiftUI over a Kotlin facade: HTTP/3 GETs through one `HttpClient(Kuicksilver)`, a QUIC echo that moves to a new socket, a QUIC server in the app | open `samples/ios/KuicksilverSample.xcodeproj` in Xcode, Run | [iOS](docs/guide/ios.md) |

## Features

What you get, with the standards behind it; every row of [RFC compliance](docs/spec/rfc-compliance.md) names its tests.
*exp.*: experimental API (`@ExperimentalKuicksilverApi`, [stability](docs/stability.md)).

| Area | What you get |
|---|---|
| QUIC | QUIC v1 (RFC 9000, 9001) and v2 (RFC 9369) with compatible version negotiation (RFC 9368); connection migration (RFC 9000 section 9; *exp.* in the Ktor client), address tokens (NEW_TOKEN), path MTU discovery (RFC 8899), ECN, QUIC-LB connection IDs (draft-ietf-quic-load-balancers-21, *exp.*), RESET_STREAM_AT (*exp.*) ([QUIC guide](docs/guide/quic.md)) |
| Recovery and congestion control | loss detection and PTO (RFC 9002), CUBIC with HyStart++ (RFC 9438, 9406) by default, NewReno, BBRv3 (*exp.*), all paced ([congestion control](docs/guide/quic.md#congestion-control)) |
| Datagrams | QUIC DATAGRAM frames (RFC 9221) and HTTP datagrams (RFC 9297) ([datagrams](docs/guide/quic.md#datagrams-rfc-9221)) |
| TLS | TLS 1.3 (RFC 9846) and, over TCP, TLS 1.2 (RFC 5246, as RFC 9325 recommends it); host name checks (RFC 9525), SPKI pins on top of the validated chain, OCSP stapling and must-staple (RFC 6960, 7633), certificate compression (RFC 8879), Encrypted Client Hello (RFC 9849, client and server, *exp.*) ([TLS guide](docs/guide/tls.md)) |
| 0-RTT | opt-in on both sides and replay-guarded (RFC 9001 section 4.6, RFC 8470) (*exp.*, [0-RTT](docs/guide/zero-rtt.md)) |
| HTTP/3 | RFC 9114 with QPACK (RFC 9204), priorities (RFC 9218) and Extended CONNECT (RFC 9220) ([HTTP/3 guide](docs/guide/http3.md)) |
| HTTP/2 | RFC 9113 with HPACK (RFC 7541), over TLS by default and h2c on request (*exp.*); the server passes all 146 h2spec cases ([client](docs/guide/client.md#http2-on-the-client), [server](docs/guide/server.md#http2-on-the-server)) |
| HTTP/1.1 | RFC 9112 and RFC 9110 in both engines, CONNECT tunnels (RFC 9110, 9931) |
| WebSockets | RFC 6455 over HTTP/1.1, HTTP/2 (RFC 8441) and HTTP/3 (RFC 9220), permessage-deflate (RFC 7692) ([Ktor engine pages](docs/guide/ktor.md#the-engine-pages)) |
| WebTransport | draft-ietf-webtrans-http3-17 over HTTP/3; servers also take drafts 16, 14 and 02 (browsers), clients also offer 16 and 02 (*exp.*, [WebTransport](docs/guide/http3.md#webtransport-experimental)) |
| CONNECT-UDP | RFC 9298 (MASQUE) over HTTP/3: the proxy, and HTTP/3 or QUIC through a proxy (*exp.*, [proxy](docs/guide/http3.md#connect-udp-experimental), [client](docs/guide/client-proxies.md#http3-through-a-connect-udp-proxy-experimental)) |
| Ktor engines | one client and one server engine for HTTP/3, HTTP/2 and HTTP/1.1; the client discovers HTTP/3 through Alt-Svc (RFC 7838), races it against TCP (RFC 8305) and falls back on a broken or stalled one; the server serves all three on one port and reads the PROXY protocol v1 and v2 ([Ktor engines](docs/guide/ktor.md), [racing and fallback](docs/guide/client-http3.md#racing-and-fallback)) |
| Proxies | HTTP and `https://` proxies, SOCKS5 (RFC 1928, 1929), the system's proxy settings by default, PAC and WPAD where the system has them; the `proxies { }` block is *exp.* ([proxies](docs/guide/client-proxies.md)) |
| HTTPS records | the client uses an origin's HTTPS records (RFC 9460) and their `ech` parameter (RFC 9848), opt-in (*exp.*, [HTTPS records](docs/guide/client-http3.md#https-records-experimental)) |
| Observability | qlog per connection (draft-ietf-quic-qlog) with HTTP/3 and QPACK events, loggers; per-call diagnostics: which protocol, why, which connection (*exp.*) ([qlog](docs/guide/quic.md#qlog), [observability](docs/guide/observability.md)) |
| Platforms | JVM 17+, Android (`minSdk` 24), iOS 15+, macOS 12+, Linux and Windows, the same code on each ([platforms](#platforms)) |

Not supported, or with limits:

- Server push, in HTTP/3 and HTTP/2: not planned ([RFC 9114](docs/spec/rfc/9114.md#s4-6-server-push),
  [RFC 9113](docs/spec/rfc/9113.md#s8-4-server-push)).
- QUIC multipath: planned for 0.4.0 ([multipath](docs/spec/rfc/draft-ietf-quic-multipath.md#multipath)).
- CONNECT-UDP over HTTP/1.1 and HTTP/2, ECH split mode and `status_request_v2`: not planned
  ([RFC 9298](docs/spec/rfc/9298.md#s3-2-http1-and-http2), [RFC 9849](docs/spec/rfc/9849.md#split-mode),
  [RFC 6961](docs/spec/rfc/6961.md#status-request-v2)); SOCKS5 GSSAPI: 0.4.0 ([RFC 1928](docs/spec/rfc/1928-1929.md#s3-gssapi)).
- Subsets, each with what is left: ECH ([RFC 9849](docs/spec/rfc/9849.md#ech)), path MTU probing
  ([RFC 8899](docs/spec/rfc/8899.md#s3-probing-black-holes-ptb-timers)), the transport's priority scheduler
  ([RFC 9218](docs/spec/rfc/9218.md#priorities-transport-part-the-scheduler)), a WebSocket client through a proxy
  ([RFC 6455](docs/spec/rfc/6455.md#s4-1-connecting-through-a-proxy)).
- No JS or Wasm targets; no musl (Alpine) on the JVM; iOS not yet run on a physical device
  ([stability: platforms](docs/stability.md#platforms)).
- 0.x: the API can change between minor releases ([stability](docs/stability.md)).

## Add it

New here? The [Quickstart](docs/guide/quickstart.md) is one screen: the dependencies, a first client call, a first
HTTP/3 server with a local test certificate, and what you get by default.

```kotlin
implementation(platform("io.kuicksilver:kuicksilver-bom:0.3.0"))
implementation(platform("io.ktor:ktor-bom:3.6.1"))
implementation("io.kuicksilver:kuicksilver-ktor-client")   // or kuicksilver-ktor-server, kuicksilver-http3, kuicksilver-quic
```

Nothing to install on the system: OpenSSL is built into the library (version pinned in `gradle/openssl.toml`); on Linux,
Kotlin/Native programs use glibc's libresolv and zlib. Android, iOS and Kotlin/Native setups (a Swift app without Kotlin is not supported in 0.3.0), and the module list:
[docs/install.md](docs/install.md).

## Swap the Ktor engine

```kotlin
// client: was HttpClient(OkHttp) or HttpClient(CIO); name the engine, HttpClient() alone may pick another one
val client = HttpClient(Kuicksilver)   // io.kuicksilver.ktor.client.Kuicksilver: HTTP/2 or HTTP/1.1 first, HTTP/3 once the server announces it

// server: was embeddedServer(Netty, port = 8443, module = Application::module)
embeddedServer(Kuicksilver, configure = {   // io.kuicksilver.ktor.server.Kuicksilver
    tls { pemFiles("/etc/tls/fullchain.pem", "/etc/tls/privkey.pem") }   // the key unencrypted PKCS#8
    tlsConnector { port = 8443 }   // HTTP/1.1, HTTP/2 and HTTP/3 on one port
}, module = Application::module).start(wait = true)
```

Your routes, plugins and client calls stay as they are ([Migrating from another Ktor
engine](docs/guide/migrating-ktor-engines.md)); an app on OkHttp or Retrofit without Ktor: [Migrating from OkHttp and
Retrofit](docs/guide/migrating-from-okhttp.md). Discovery modes, trust and pins, HTTP/2, WebSockets and WebTransport: the
[Ktor engine pages](docs/guide/ktor.md#the-engine-pages). Open both `8443/tcp` and `8443/udp`: [deploying the HTTP/3
server](docs/guide/deployment.md).

Working apps: [See it work](#see-it-work).

## Platforms

| Platform | Targets | Ktor client and server, HTTP/3, QUIC, TLS | How it is tested |
|---|---|---|---|
| JVM 17+ | Linux x86_64 and aarch64 (glibc 2.17+), macOS arm64 and x86_64, Windows x86_64 | yes | every module's suite on macOS arm64 (the x86_64 library is built, not run), on Linux x64 and arm64 (Docker) and on Windows (a Windows 11 VM and GitHub's runners) |
| Android | `minSdk` 24; arm64-v8a, armeabi-v7a, x86_64 | yes | device tests on emulators (API 24 and 35); not on a physical phone in the gate |
| iOS | `iosArm64`, `iosSimulatorArm64` (iOS 15+) | yes | every module's suite on the simulator; **not yet run on a physical device** |
| macOS | `macosArm64` (macOS 12+) | yes | every module's suite on the host |
| Linux | `linuxX64`, `linuxArm64` (Kotlin/Native) | yes | every module's suite in Docker, and the interop image (`linuxArm64`) |
| Windows | `mingwX64` (Kotlin/Native) | yes | test executables on GitHub's Windows runners |

JS and Wasm are not targets. Accelerated UDP, several loops per port and other limits differ by platform:
[stability.md, Platforms](docs/stability.md#platforms).

## Why, and why not

- [Why Kuicksilver, and why not](docs/why-kuicksilver.md): against Cronet, URLSession, OkHttp, Netty QUIC, quiche and
  quic-go, where it is better and where it is worse.
- [How we verify](docs/how-we-verify.md): RFC tables, fuzzing, the release gate on every platform, interop, and the
  numbers we have.
- [Why QUIC](docs/why-quic.md): HTTP/3 against HTTP/1.1 and HTTP/2 under delay, loss and an address change, measured.

## Security model in one line

Host names are always verified and pins are checked on top of the validated chain, never instead of it; 0-RTT is off
unless both sides opt in, and then guarded against replay (ADR-0015); packet keys and TLS secrets stay in native memory; OpenSSL is a pinned, signature-checked release
(version in `gradle/openssl.toml`) built by this repository. The full model is in [docs/spec/threat-model.md](docs/spec/threat-model.md), and
vulnerabilities are reported privately as described in [SECURITY.md](SECURITY.md).

Supply chain: every artifact on Maven Central is signed with the release key (`22C1F2E4FCE94B28EB2C7DB0492ABD95C8D0EC68`),
and `tools/verify/verify-release.sh <version>` checks those signatures, the SBOM and provenance of the GitHub release
(from 0.2.1) and the Swift package's xcframework (from 0.3.0), and rebuilds from the signed tag the native libraries that are reproducible on your host, comparing them
byte for byte with the published ones. What is and is not reproducible yet: [docs/verifying.md](docs/verifying.md).

## Documentation

- [kuicksilver.github.io/kuicksilver](https://kuicksilver.github.io/kuicksilver/): the guide and the API reference
  (Dokka) of every release from 0.3.0-rc1 on; until then, the guides in `docs/guide` and the KDoc in the sources.
- Guides: [quickstart](docs/guide/quickstart.md), [install](docs/install.md), the [Ktor engines](docs/guide/ktor.md) and
  their task pages, [0-RTT](docs/guide/zero-rtt.md), [migrating from OkHttp and
  Retrofit](docs/guide/migrating-from-okhttp.md), [TLS](docs/guide/tls.md), [QUIC](docs/guide/quic.md),
  [HTTP/3](docs/guide/http3.md), [deploying the HTTP/3 server](docs/guide/deployment.md),
  [iOS](docs/guide/ios.md), [publishing on the App Store](docs/guide/app-store.md), [building from
  source](docs/guide/building.md), the [configuration reference](docs/guide/configuration.md) (every option with its
  default) and [troubleshooting](docs/guide/troubleshooting.md).
- Policies: [API stability and platforms](docs/stability.md), [roadmap](docs/roadmap.md), [verifying a
  release](docs/verifying.md), [how a change is checked](docs/process.md), [OpenSSF Best Practices
  answers](docs/openssf-best-practices.md).
- Evidence: [RFC compliance](docs/spec/rfc-compliance.md) (one row per requirement, details per RFC in
  [docs/spec/rfc/](docs/spec/rfc/)), [interop results](docs/spec/interop.md), [compatibility
  shims](docs/spec/compat-shims.md), [reliability signals](docs/reliability.md), [benchmarks](docs/benchmarks.md),
  [threat model](docs/spec/threat-model.md).
- Samples, each a Gradle build of its own that takes the library by coordinates: [`kq`](samples/kq-cli/README.md), a
  curl-like command line on the client engine built as a native executable, an [HTTP/3 Ktor server in about twenty
  lines](samples/http3-server/README.md) (TLS, Alt-Svc, HTTP/2 and HTTP/1.1 on the same port, the PROXY protocol), a
  [WebTransport chat](samples/webtransport-chat/README.md) (Ktor server and a common-code client: streams for messages,
  datagrams for typing indicators), a [real-time QUIC application](samples/realtime-telemetry/README.md) (streams,
  datagrams, connection migration), a [Compose Multiplatform demo](samples/compose-demo/README.md) (a download that
  survives a switch from Wi-Fi to the mobile network) and an [iOS app](samples/ios/README.md).
- Internals: [architecture](docs/architecture.md), [decision records](docs/adr/README.md).
- Short introductions in [Russian](https://kuicksilver.github.io/kuicksilver/ru/) and
  [Chinese](https://kuicksilver.github.io/kuicksilver/zh/); the rest of the documentation is in English.
- For language models and the tools around them ([llmstxt.org](https://llmstxt.org)): [llms.txt](llms.txt), the index;
  [llms-small.txt](llms-small.txt), a short reference; [llms-full.txt](llms-full.txt), every guide page in one file. The
  site serves them at its root as well.
- Questions, ideas and what you built: [GitHub Discussions](https://github.com/kuicksilver/kuicksilver/discussions);
  bugs: [issues](https://github.com/kuicksilver/kuicksilver/issues/new/choose).
- [CHANGELOG.md](CHANGELOG.md), [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md),
  [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [GOVERNANCE.md](GOVERNANCE.md) (roles, decisions, access continuity).

A note on the name `ksl`: it is this project's C shim between Kotlin and OpenSSL (`kuicksilver-native/src/c/ksl.h`).
It is unrelated to `fuzz/ksl.cc` in ngtcp2, which is a data structure of that project.

## License

Kuicksilver is licensed under the [Apache License 2.0](LICENSE). Its binaries statically link OpenSSL (version pinned in
`gradle/openssl.toml`), which is also Apache-2.0 licensed; see [NOTICE](NOTICE) and [licenses/LICENSE.openssl.txt](licenses/LICENSE.openssl.txt). OpenSSL's
libcrypto contains zlib ([zlib License](licenses/LICENSE.zlib.txt)) and brotli ([MIT](licenses/LICENSE.brotli.txt)) for TLS
certificate compression.
Parts of the Ktor engines and their tests are adapted from Ktor 3.6.0 (Apache-2.0), with per-file attribution.
