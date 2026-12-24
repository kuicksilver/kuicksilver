# Samples

Each sample is a Gradle build of its own that takes the library by coordinates, the way your project would; the commands
run from the repository root. How a sample takes the library, keeps its versions and builds
when copied out: [samples/README.md](samples.md).

**[compose-demo](https://github.com/kuicksilver/kuicksilver/blob/d12cd624947b494e5098fbbab9dae5378a954622/samples/compose-demo/README.md)**, Android and iOS: a download over Kuicksilver's HTTP/3 keeps going when
the phone moves from Wi-Fi to the mobile network, while the same download over TCP next to it (OkHttp on Android) breaks.
It has been seen on an Android emulator; the sample's README says how to try it on a phone. The iOS app has the same
screen, but the simulator has no mobile network, so the switch has not been shown on iOS. The app also compares the two under packet loss and shows why
a request did not use HTTP/3. Guide: [connection
migration](client-http3.md#connection-migration).

| Sample | What you see | Run it | Guide |
|---|---|---|---|
| [compose-demo](https://github.com/kuicksilver/kuicksilver/blob/d12cd624947b494e5098fbbab9dae5378a954622/samples/compose-demo/README.md) | HTTP/3 surviving a network switch next to TCP failing; HTTP/3 against TCP under netem loss; why a request was not HTTP/3 | `./gradlew -p samples/compose-demo :server:run`, then `:androidApp:installDebug` | [connection migration](client-http3.md#connection-migration) |
| [`kq`](https://github.com/kuicksilver/kuicksilver/blob/d12cd624947b494e5098fbbab9dae5378a954622/samples/kq-cli/README.md) | a curl-like native command line: `kq get -v` prints which protocol served each request and why, the QUIC handshake, RTT and 0-RTT | `./gradlew -p samples/kq-cli linkReleaseExecutableMacosArm64`, then its README's two terminals | [observability](observability.md) |
| [http3-server](https://github.com/kuicksilver/kuicksilver/blob/d12cd624947b494e5098fbbab9dae5378a954622/samples/http3-server/README.md) | a Ktor server from `EngineMain` and `application.conf`: HTTP/3, HTTP/2 and HTTP/1.1 on one port, `Alt-Svc`, PEM files reloaded, the PROXY protocol | `samples/http3-server/certs/gen.sh && ./gradlew -p samples/http3-server run` | [configuration file](server-config-file.md), [deployment](deployment.md) |
| [webtransport-chat](https://github.com/kuicksilver/kuicksilver/blob/d12cd624947b494e5098fbbab9dae5378a954622/samples/webtransport-chat/README.md) | a chat room over WebTransport: messages on a stream, typing indicators as datagrams, a graceful stop every member sees | `./gradlew -p samples/webtransport-chat jvmRun --args="server 4433"`, then a client per member | [WebTransport](realtime.md#webtransport-over-http3-experimental) |
| [realtime-telemetry](https://github.com/kuicksilver/kuicksilver/blob/d12cd624947b494e5098fbbab9dae5378a954622/samples/realtime-telemetry/README.md) | raw QUIC: a control stream, readings as datagrams where only the latest counts, media on its own streams, a switch to a new socket on the same connection | `./gradlew -p samples/realtime-telemetry jvmRun --args="server 4433"`, then the client | [QUIC](quic.md#a-complete-example-custom-alpn-streams-and-datagrams) |
| [iOS app](https://github.com/kuicksilver/kuicksilver/blob/d12cd624947b494e5098fbbab9dae5378a954622/samples/ios/README.md) | SwiftUI over a Kotlin facade: HTTP/3 GETs through one `HttpClient(Kuicksilver)`, a QUIC echo that moves to a new socket, a QUIC server in the app | open `samples/ios/KuicksilverSample.xcodeproj` in Xcode, Run | [iOS](ios.md) |

## Where the library comes from

- **This repository** (the default): `settings.gradle.kts` includes the repository root (`includeBuild("../..")`), and
  Gradle substitutes its modules for the coordinates. Run a sample from the repository root, for example
  `./gradlew -p samples/kq-cli jvmTest`.
- **Maven Local**, `-Pkuicksilver.fromMavenLocal=true`: the artifacts `./gradlew publishToMavenLocal` put in `~/.m2`,
  without the composite build.
- **Maven Central**, `-Pkuicksilver.fromMavenCentral=true` (the samples that have it): the published
  release only.

Choose the version of the last two with `-Pkuicksilver.version=<version>`, a published one for Maven Central
([Install](install.md#versions) names the newest); without it they take the one the sample's build script names, a
snapshot.

## Versions and copying a sample out

A sample's versions are in its own catalog, `gradle/libs.versions.toml`, which Gradle imports as `libs` without any
code in `settings.gradle.kts`. Nothing of a sample reads a file of the repository outside its directory but the
composite build of the default mode, so a sample copied out of the repository configures on its own with
`-Pkuicksilver.fromMavenLocal=true` or `-Pkuicksilver.fromMavenCentral=true` (or after you drop `includeBuild` from its
settings). Drop the `gradle/verification-*` links too: they point at the repository's dependency verification.

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
