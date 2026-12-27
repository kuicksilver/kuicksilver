# QUIC with Kuicksilver

**What this page is for.** It explains the QUIC layer on its own: configuring, binding an endpoint, opening streams, and the
transport features (0-RTT, migration, congestion control, load balancing, datagrams, qlog). For HTTP/3 see
[HTTP/3](http3.md); for Ktor see [Ktor engines](ktor.md).

**Before you start**

- Dependency: `io.kuicksilver:kuicksilver-quic:0.3.0-rc1` or newer (it brings `kuicksilver-tls`).
  Built with Kotlin 2.4.20: JVM and Android need Kotlin 2.3 or newer, Kotlin/Native 2.4.x
  ([Kotlin version](stability.md#kotlin-version)).
- Platforms: JVM 17 or newer, Android `minSdk` 24, iOS 15, macOS 12 (macOS 11 on the JVM), Linux, Windows
  ([Platforms](platforms.md)).
- A `TlsConfig` with ALPN set: a server needs an identity (certificate chain and private key), a client needs a trust
  configuration ([TLS: Configuration](tls.md#configuration)).

**Minimal example.** [A complete example](#a-complete-example-custom-alpn-streams-and-datagrams) runs both sides of an
application protocol of your own (its ALPN, a stream, datagrams) with every value defined;
[Binding an endpoint and connecting](quic-connections.md#binding-an-endpoint-and-connecting) opens a connection;
[Opening a stream and echoing](quic-connections.md#opening-a-stream-and-echoing) and [Accepting on the server](quic-connections.md#accepting-on-the-server) are
the two sides of an echo.

<a id="imports"></a>
**Imports.** The code blocks on this page start after their imports; these are the imports they use, and the test that
compiles them fails when a name moves. `InetSocketAddress` is ktor-network's `io.ktor.network.sockets.InetSocketAddress`
on every target, not `java.net.InetSocketAddress`. Experimental API needs `@file:OptIn(ExperimentalKuicksilverApi::class)`
or the module-wide opt-in ([stability](stability.md#stability-levels)). The Android and Apple samples under
[Network changes](quic-transport.md#network-changes) also use `io.kuicksilver.quic.followDefaultNetwork` (one extension per platform), and
[Testing your application](quic-operations.md#testing-your-application) uses `io.kuicksilver.testing.MemoryNetwork` of the unpublished
`kuicksilver-testing` module (see there).

```kotlin
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.LineEnding
import io.ktor.utils.io.discard
import io.ktor.utils.io.readLine
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.ConnectionAdmission
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.ConnectionInfo
import io.kuicksilver.quic.ConnectionListener
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.Datagram
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.DatagramPolicy
import io.kuicksilver.quic.DatagramSendResult
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.EndpointCore
import io.kuicksilver.quic.KuicksilverLogger
import io.kuicksilver.quic.LogLevel
import io.kuicksilver.quic.MemoryTokenStore
import io.kuicksilver.quic.NetworkMigrator
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.PathEvent
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicLbConfig
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.VersionProfile
import io.kuicksilver.quic.incomingConnections
import io.kuicksilver.quic.incomingStreams
import io.kuicksilver.quic.qlog.AsyncQlogSink
import io.kuicksilver.quic.qlog.DirectoryQlogSink
import io.kuicksilver.quic.quicClientConfig
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.quicEndpointConfig
import io.kuicksilver.quic.quicServerConfig
import io.kuicksilver.quic.rebind
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.EarlyDataState
import io.kuicksilver.tls.KslQuicCrypto
import io.kuicksilver.tls.TlsIdentity
import io.kuicksilver.tls.TlsRole
import io.kuicksilver.tls.TrustConfig
import io.kuicksilver.tls.VerifyReason
import io.kuicksilver.tls.VerifyResult
import io.kuicksilver.tls.tlsConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.supervisorScope
import kotlinx.io.IOException
import kotlinx.io.buffered
import kotlinx.io.files.Path
import kotlinx.io.files.SystemFileSystem
import kotlinx.io.readString
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
```

Kuicksilver's QUIC layer (`io.kuicksilver:kuicksilver-quic`) implements QUIC v1 (RFC 9000/9001/9002) and, when
configured, the compatible version negotiation of RFC 9368/9369 towards QUIC v2 (RFC 9369). There are two levels of
API: a coroutine wrapper (`QuicEndpoint`/`QuicConnection`/`QuicStream`) for applications, and a sans-IO core
(`ConnectionCore`/`EndpointCore`) for callers with their own event loop (ADR-0004). The code blocks below compile and
run as `GuideSamplesTest` and `OwnLoopGuideSamplesTest` (`kuicksilver-quic/src/jvmTest`).

## A complete example: custom ALPN, streams and datagrams

Two programs that speak a protocol of their own over QUIC, without HTTP: the server runs on the JVM (or on Kotlin/Native
Linux, Apple or Windows, which serve on the accelerated socket), the client on any target, a Kotlin/Native executable
included. Both name the same ALPN; the client verifies the server against a private CA. The block is common code: a
test compiles it for the JVM and every Kotlin/Native target and runs it with the common tests.

```kotlin
val dir = "/etc/my-proto"   // where the PEM files are
// the PEM files, read with kotlinx-io: common code, the same on every target
val chainPem = SystemFileSystem.source(Path(dir, "fullchain.pem")).buffered().use { it.readString() }   // leaf first
val keyPem = SystemFileSystem.source(Path(dir, "privkey.pem")).buffered().use { it.readString() }       // PKCS#8
val caPem = SystemFileSystem.source(Path(dir, "ca.pem")).buffered().use { it.readString() }             // the client trusts it
val scope = CoroutineScope(Dispatchers.Default)
// ALPN: both sides list it, or the handshake ends with no_application_protocol (120)
val myProtocol = listOf("my-proto/1")
// the server: JVM, or Kotlin/Native on Linux, Apple and Windows
val serverTls = tlsConfig(TlsRole.Server) {
    alpn = myProtocol
    identity = TlsIdentity.fromPem(chainPem, keyPem.toCharArray())
}
val server = QuicEndpoint.bind(
    InetSocketAddress("0.0.0.0", 4433),
    quicEndpointConfig { this.server = quicServerConfig(serverTls) { quic = quicConfig { maxIdleTimeout = 30.seconds } } },
)
val serving = scope.launch {
    server.incomingConnections().collect { connection ->
        launch {
            // datagrams: each one sent back as it comes
            try {
                connection.datagrams.collect { d: Datagram -> connection.sendDatagram(d.data) }
            } catch (e: IOException) { /* the flow ends with the connection's QuicException.ConnectionLost */ }
        }
        launch {
            // streams: one line in, one line out (the flow completes when the connection ends)
            connection.incomingStreams().collect { stream ->
                launch {
                    try {
                        val line = stream.input.readLine(LineEnding.Lenient) ?: return@launch
                        stream.output.writeStringUtf8("echo: $line\n")
                        stream.output.flushAndClose()
                    } catch (e: IOException) { /* the client reset the stream or left */ }
                }
            }
        }
    }
}
// the client: any target, Kotlin/Native included
val clientTls = tlsConfig(TlsRole.Client) {
    serverName = "server.test"   // SNI, and the name the server's certificate must carry
    alpn = myProtocol
    trust = TrustConfig.AnchoredCa(Certificate.parsePem(caPem))   // a private CA; TrustConfig.Platform for a public one
}
val client = QuicEndpoint.bind(InetSocketAddress("0.0.0.0", 0))
val connection = client.connect(InetSocketAddress("server.test", 4433), quicClientConfig(clientTls))
val stream = connection.openBidi()
stream.output.writeStringUtf8("ping\n")
stream.output.flushAndClose()
val reply: String? = stream.input.readLine(LineEnding.Lenient)    // "echo: ping"
connection.sendDatagram("tick".encodeToByteArray())               // a ByteArray out; datagrams are never retransmitted
val echoed: Datagram = connection.datagrams.first()               // a Datagram in; its payload is echoed.data, a ByteArray
connection.close(code = 0, reason = "done")
client.close()
```

- **ALPN.** Any non-empty list of protocol names; the server picks the first of its own that the client offers. Without
  a common one the server closes with the TLS alert `no_application_protocol` (120) and the client sees
  `TransportClosed(code = 0x0178)` ([troubleshooting](troubleshooting-connections.md#the-handshake-fails-with-an-alpn-mismatch)).
- **Names.** `connect` resolves a host name in the `InetSocketAddress` once, through the system resolver, and uses the
  first address; `serverName` in the TLS configuration is what goes into SNI and what the certificate is checked against,
  so connecting to an IP literal with `serverName` set works. The lookup runs off the calling thread, and cancelling `connect`
  or closing the endpoint ends the wait; `handshakeTimeout` counts from its answer. On the JVM and Android the lookup comes
  earlier: the `InetSocketAddress` constructor resolves the name on the thread that builds the address.
- **Reading lines.** `readLine(LineEnding.Lenient)` (ktor-io) reads one line and accepts both `\n` and `\r\n`; it returns
  null at the end of the stream. The other samples on this page and the README read the same way.
- **Datagrams.** `sendDatagram` takes a `ByteArray`; `datagrams` is a `Flow<Datagram>` whose `data` is the payload. Both
  sides support datagrams by default; see [Datagrams](quic-extensions.md#datagrams-rfc-9221) for the queues, the size limit and what
  `trySendDatagram` answers.

A Kotlin/Native executable for this client needs nothing beyond the dependency; the klib carries OpenSSL and `ksl`
statically. On Linux the binary needs glibc, the system zlib (`libz.so.1`) and `libresolv.so.2` where it runs
([Platforms](platforms.md)). Replace `0.3.0` with the version you use:

```kotlin
// build.gradle.kts
plugins {
    kotlin("multiplatform") version "2.4.20"   // Kotlin/Native consumers need Kotlin 2.4.x
}
repositories { mavenCentral() }
kotlin {
    jvm()                                      // the server
    linuxX64 { binaries.executable { entryPoint = "com.example.main" } }
    macosArm64 { binaries.executable { entryPoint = "com.example.main" } }
    sourceSets.commonMain.dependencies {
        implementation(project.dependencies.platform("io.kuicksilver:kuicksilver-bom:0.3.0-rc1"))
        implementation("io.kuicksilver:kuicksilver-quic")
    }
}
```

`./gradlew linkReleaseExecutableLinuxX64` writes `build/bin/linuxX64/releaseExecutable/<project>.kexe`.

## Configuration

A `QuicConfig` is immutable; build it with the `quicConfig` DSL. It carries the transport settings
(windows, idle timeout, versions, congestion controller, migration, resource limits); TLS identity and trust come from the usual `TlsConfig`
(`docs/guide/tls.md`). The configs that wrap it have DSL entry points of their own: `quicClientConfig(tls) { }`,
`quicServerConfig(tls) { }` and `quicEndpointConfig { }` (each `Builder` stays available). Every option with its default
and range is in the [configuration reference](configuration.md).

```kotlin
val quic = quicConfig {
    maxIdleTimeout = 30.seconds
    flowControl { initialStreamWindow = 512 * 1024L }
    maxBidiStreams = 100
    versions = listOf(VersionProfile.V1)   // preference order; listOf(VersionProfile.V2, VersionProfile.V1) opts into v2 (RFC 9368/9369)
    expert { greaseQuicBit = true }                    // RFC 9287
}
```

QUIC is stricter than TLS over TCP about the `TlsConfig` it accepts (RFC 9001 section 4): TLS 1.3 only, a non-empty
`alpn` list, and no `TLS_AES_128_CCM_8_SHA256`. Building a `QuicClientConfig` or
`QuicServerConfig` from a config that breaks one of these throws `TlsException.Config` right away, not at the first
`connect`.

`initialRtt` is the round-trip time assumed before the first sample (default 333 ms, RFC 9002 §6.2.2; allowed range
(0, 10 s]). Until an ACK gives a real sample, a lost flight is resent after a PTO of 3 x `initialRtt`, doubling each
time: 1 s, 2 s, 4 s at the default, so a handshake under heavy loss gets three retransmissions within a peer's typical
10 s handshake timeout. A lower value repairs a lost first flight sooner at the price of spurious retransmissions when
the real RTT is longer (quic-go starts at 100 ms: 300 ms, 600 ms, 1.2 s ...). Consider lowering it when the peers use
`X25519MLKEM768` (each first flight spans two datagrams, so a loss is twice as likely) or for mobile clients on lossy
radio links with modest RTTs; keep the default for satellite or other long-RTT paths. It also sets the floor of a path
validation, max(3 x PTO, 6 x `initialRtt`) (RFC 9000 §8.2.4).

```kotlin
val lossyMobile = quicConfig { expert { initialRtt = 100.milliseconds } }
```

Flow control: each stream starts with a receive window of `initialStreamWindow` (default 512 KiB) and the connection
with `initialConnectionWindow` (768 KiB). A window is updated each time the application has read a quarter of it and
doubles, up to `maxStreamWindow` (6 MiB) / `maxConnectionWindow` (15 MiB), only while the application reads a whole
window in less than four smoothed RTTs, that is faster than the window lets the peer send (quic-go's auto-tuning
rule); the connection window stays at least 1.5 x the largest stream window. A busy reader's window settles at 4–8 x
the bandwidth-delay product, a slow reader keeps the initial window, and the ceilings bound the unread data one
connection can hold. A client's connection window also moves past data the application has not read yet, until
`maxConnectionWindow` is unread in all, so streams that wait for their reader do not stop the connection's others; a
server's follows the reading alone. Out of the windows HTTP/3 takes at most 144 KiB of a body the application does not read, and at most
224 KiB ahead of one it reads (more only when one read waits for more bytes at once). The defaults are quic-go's.
A sender blocked by a window repeats `DATA_BLOCKED` / `STREAM_DATA_BLOCKED` while it stays blocked, and the receiver
answers a stale report with its current limit, so a lost window update costs a few PTOs, not a stall. The repeats come
1, 2, 4 and then 8 PTOs apart for the first 32, then twice as far apart each time, up to a third of the idle timeout
(the smaller of both sides' `maxIdleTimeout`; 10 s when both are zero). They are acknowledged, so a connection blocked
because its peer stopped reading stays open, at the cost of about three small packets per idle period (about 95 in 10
minutes with the default 30 s); bound such a wait in the application if it must not last. A report at a new limit goes
out at once and starts the fast gaps again.

A client that prefers v2 but must start in v1 (the widely deployed version) sets `expert { initialVersion = VersionProfile.V1 }`
with `versions = listOf(VersionProfile.V2, VersionProfile.V1)`: the first flight is v1, the server upgrades it through
compatible version negotiation (RFC 9368 section 2.3).

Such a client does not resume against a server that upgrades it. Session tickets and NEW_TOKEN tokens belong to the version
the connection ended up with, and a client may not start a connection of another version with them (RFC 9369 section 5):
each connection starts in v1 with a ticket and a token for v2, so it runs a full handshake, without 0-RTT and without
skipping a Retry. `connectEarly` then sends no early data, and under `EarlyDataState.Required` it fails with
`ZeroRttRejected`. Where resumption matters more, leave `initialVersion` unset: the client starts in v2, the version of its
tickets, at the price of one more round trip (a Version Negotiation) with a server that speaks only v1. With such a server
it never resumes either, for the same reason: the connection starts in v2, and that server's tickets and tokens are for v1.

A server for HTTP/3 keeps v1 in its `versions`: `h3` in Alt-Svc or DNS does not say which QUIC versions it means, and some
clients speak only v1 (RFC 9369 section 4).

Which version a connection ended up with is `QuicConnection.version` (experimental, 0.3.0): `VersionProfile.V1` or
`VersionProfile.V2`, null until the handshake settled it. With more than one version configured it can differ from the
one the client's first flight offered, so read it rather than `versions` or `initialVersion`. It is set before
`awaitHandshake()` returns and before `onHandshakeCompleted` (a server's 0-RTT connection: when it accepted the early
data), never changes afterwards and stays readable after the close; `ConnectionInfo.version` is the same value for a
connection listener, and the Ktor client's `QuicConnectionSnapshot.version` carries it per call.

## The parts of this page

- [QUIC connections and streams](quic-connections.md): Binding an endpoint and connecting; Opening a stream and echoing; Accepting on the server; 0-RTT (opt-in, experimental); Address tokens (NEW_TOKEN); Serving many connections
- [QUIC transport: congestion, paths and resets](quic-transport.md): Congestion control; Path MTU; ECN; Key update; Stateless reset; Migration and paths; Network changes; Glitch protection
- [QUIC servers: ports, load balancers and limits](quic-servers.md): Several loops on one port; Behind a load balancer; Admission and endpoint limits
- [QUIC reliable reset and datagrams](quic-extensions.md): Reliable stream reset (experimental); Datagrams (RFC 9221)
- [QUIC testing, errors, shutdown and qlog](quic-operations.md): Testing your application; Lifecycle and errors; Observability; Graceful shutdown; qlog; The sans-IO core directly

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
