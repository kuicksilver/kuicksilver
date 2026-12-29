# Architecture

This document describes the high-level architecture of Kuicksilver. If you want to find your way around the code, read
it first. Decisions and their reasons live in the ADRs (`docs/adr/`, one decision per file); the RFC coverage is in
`docs/spec/rfc-compliance.md`, the threat model in `docs/spec/threat-model.md`, the orders of a path's validation in
`docs/spec/path-validation.md`, the user guides in `docs/guide/`.

## Bird's Eye View

Kuicksilver is a Kotlin Multiplatform network stack: QUIC v1 and v2 (RFC 9000/9001/9002/9369, datagrams of RFC 9221,
path MTU discovery of RFC 8899), HTTP/3 with QPACK (RFC 9114/9204, priorities of RFC 9218, Extended CONNECT of
RFC 9220, HTTP datagrams of RFC 9297), Ktor client and server engines over it, and TLS 1.3 (TLS 1.2 as an opt-in for TCP peers) over OpenSSL 4.1,
on the JVM, Android and Kotlin/Native (Linux, Apple, Windows).

On input, the stack gets UDP datagrams (QUIC) or TCP bytes (TLS) and calls from the application; on output, it sends
datagrams or bytes and hands the application streams, datagrams and events. Everything that can be Kotlin is Kotlin:
the QUIC state machine, loss recovery, congestion control, streams, paths, the coroutine API. Native code is limited
to what cannot be done safely or fast in Kotlin: OpenSSL (TLS handshake, AEAD, header protection, certificate chains)
and batched UDP. It sits behind one small C shim, `ksl`, used both through JNI and through cinterop (ADR-0001,
ADR-0003).

Two properties shape the code more than anything else:

- **The QUIC core is sans-IO** (ADR-0004). `ConnectionCore` and `EndpointCore` never touch a socket, a clock or a
  coroutine: datagrams come in through `handleDatagram`, go out through `poll`, time is a parameter, randomness is
  a parameter whose default is OpenSSL's CSPRNG. That makes the core deterministic, which the network simulator and the fuzzers rely on.
- **Every layer sees only the layer directly below it** (ADR-0005): `kuicksilver-ktor-client` / `kuicksilver-ktor-server`
  → `kuicksilver-http3` → `kuicksilver-quic` → `kuicksilver-tls` → `kuicksilver-native` (the Ktor engines also use
  `kuicksilver-ktor-network` for HTTP/1.1 over TLS; `kuicksilver-http2`, HTTP/2 for the engines, sits on
  `kuicksilver-native` only, ADR-0017). The transport depends on the `QuicCrypto` interface, not on
  OpenSSL (ADR-0002); the engines see the transport only through `Http3Endpoint` (ADR-0014).

## Entry Points

- `QuicEndpoint.bind(local, config)` (`kuicksilver-quic`, `QuicEndpoint.kt`) — the coroutine API: an endpoint loop that
  owns a socket and its connections; `connect`, `accept`, then `QuicConnection` and `QuicStream`.
- `ConnectionCore.client(...)` / `EndpointCore` (`ConnectionCore.kt`, `EndpointCore.kt`) — the sans-IO level for callers
  with their own event loop (`@ExperimentalKuicksilverApi`).
- `TlsConnection.client/server(transportIn, transportOut, config)` (`kuicksilver-tls`, `TlsConnection.kt`) — TLS over
  any pair of ktor-io channels; `Socket.tls(config)` (`kuicksilver-ktor-network`) wraps a ktor-network socket.
- `tlsConfig(role) { }` (`TlsConfig.kt`) and `quicConfig { }`, `quicClientConfig`, `quicServerConfig`,
  `quicEndpointConfig` (`QuicConfig.kt`, `QuicDsl.kt`) — all configuration is immutable and validated when built.
- `Http3Endpoint.bind/connect` (`kuicksilver-http3`, `Http3Endpoint.kt`) — HTTP/3 connections: `Http3Connection.request`
  on the client, `acceptRequest` on the server, Extended CONNECT streams, HTTP datagrams.
- `HttpClient(Kuicksilver)` (`kuicksilver-ktor-client`, `KuicksilverEngine.kt`) and `embeddedServer(Kuicksilver)`
  (`kuicksilver-ktor-server`, `KuicksilverApplicationEngine.kt`, with `TcpListener.kt` and `Http3Listener.kt`) — the
  Ktor engines: HTTP/1.1 and HTTP/2 over TLS and HTTP/3 on one port, Alt-Svc discovery, racing and fallback on the client.
- `ksl.h` (`kuicksilver-native/src/c`) — the whole native surface, with `KSL_ABI_VERSION`.

## Code Map

### `kuicksilver-native`

The C shim `ksl` (`src/c/ksl_*.c`, one header `ksl.h`), its JNI binding (`src/jni`), its cinterop definition
(`src/nativeInterop/cinterop/ksl.def`) and the Kotlin facade `Ksl` (`src/commonMain/.../native/Ksl.kt`, with `actual`s
per platform). Also `PacketBuffer` (a native-memory buffer: direct `ByteBuffer` on the JVM, `nativeHeap` on Native),
`KslLoader`, the opt-in annotations (`io.kuicksilver.annotations`) and `ConnectionEndedException` (`io.kuicksilver.io`:
who ended a TCP connection, shared by `kuicksilver-http2`, `kuicksilver-ktor-network` and the client engine, ADR-0017
clarification 2026-11-26), for which the module depends on `kotlinx-io-core` with `api`. OpenSSL is built from a pinned, signature-checked
tarball by `tools/openssl`, with zlib and brotli compiled into its libcrypto for TLS certificate compression (ADR-0025),
and its symbols are prefixed on Kotlin/Native (`tools/prefix`, ADR-0007).

**Architecture Invariant:** no upcalls from C into Kotlin. When OpenSSL needs a decision (a certificate verdict), `ksl`
pauses the handshake and returns; Kotlin resumes it later (ADR-0012). Packet keys and the endpoint's Retry and reset keys
never leave native memory; Kotlin holds handles.

**Architecture Invariant:** errors are kept in the object that failed, not in thread-local state, because coroutines
move between OS threads.

**API Boundary:** `Ksl` is `@InternalKuicksilverApi`; applications never call it.

### `kuicksilver-tls`

TLS configuration and sessions (`io.kuicksilver.tls`; TLS 1.3, TLS 1.2 as an opt-in on TCP): `TlsConfig`, `TlsIdentity`, `Certificate`, `TrustConfig`
and verification (`Verification.kt`, `PlatformVerifier.*.kt` per platform), `TlsConnection` (TLS over TCP), `KslCrypto`,
keylog sinks; and the interfaces QUIC needs: `QuicCrypto`, `QuicTlsSession`, `PacketProtector`, with the OpenSSL
implementation `KslQuicCrypto`.

**Architecture Invariant:** the host name is always checked by one matcher (RFC 9525) on every platform; it can be
replaced (`TrustConfig.ExpectedName`) but never disabled, and a pin is checked in addition to the base trust, never
instead of it (ADR-0011).

**Architecture Invariant:** `SSLKEYLOGFILE` is never read implicitly; secrets leave the process only through an explicit
`KeylogSink`.

**API Boundary:** `TlsConfig`, `TrustConfig`, `TlsIdentity`, `Certificate`, `TlsConnection` and `TlsException` are for
applications; `QuicTlsSession`, `PacketProtector` and the key types serve the transport.

### `kuicksilver-quic`

The QUIC transport (`io.kuicksilver.quic`). The core packages are `wire` (packet and frame codecs, transport
parameters, version profiles), `crypto` (packet protection), `recovery` (ACK tracking, loss detection, RTT, pacing, BBR's delivery-rate sampling),
`flow` (flow control), `stream` (stream state and reassembly), `core` (handshake driver, packet builder and receiver,
paths, key phases, ECN, PMTUD, the glitch bucket) and `endpoint` (connection-ID routing, Retry tokens, stateless reset,
admission; `ResetTokenIndex.kt` is the routing table for stateless-reset tokens, `CidRoute.kt` the connection-ID issuance and
QUIC-LB route encoding (`CidRoute`, `ByteRoute`, `QuicLbRoute`), `DispatchRoute.kt` the datagram-to-loop route).
`ConnectionCore` and `EndpointCore` sit on top of them: `ConnectionCore.kt` holds the connection's state and public API, its
internal transitions are extension functions in `core/ConnectionCore.handshake.kt`, `ConnectionCore.paths.kt`,
`ConnectionCore.close.kt`, `ConnectionCore.timers.kt`, `ConnectionCore.input.kt` (what runs after each input),
`ConnectionCore.deadlines.kt` (the earliest deadline and `onTimeout`), `ConnectionCore.stats.kt` (memory accounting and the
fuzzing probe) and `ConnectionCore.server.kt` (the server constructor); the receive path is
`core/PacketReceiver.kt` (headers, keys, decryption) plus `core/FrameDispatcher.kt` (frames to the connection);
`EndpointCore.admission.kt` decides queued Initials. `runtime` turns the core into the coroutine API:
`EndpointLoop` (one loop, one socket, a timer heap; split into `EndpointLoop.receive.kt`, `.send.kt`, `.tokens.kt` for the
token and ticket store and `.preferred.kt` for the preferred-address socket), `LoopGroup` (several loops on one port: a
socket each with `SO_REUSEPORT` on Linux and Android, else one socket whose `runtime/SocketDispatcher.kt` hands each loop
its datagrams through a
`LoopInbox`, routed by `endpoint/DispatchRoute.kt`), `ConnectionRuntime`
(`QuicConnection`: lifecycle, paths, datagrams), `StreamRuntime` with its ktor-io channels (`StreamChannels.kt`)
and datagram queues. `DatagramIo` is the socket abstraction, with the accelerated `KslDatagramIo` (batched UDP with ECN and DF
through `ksl`, GSO/GRO on Linux, USO/URO on Windows where granted; Linux, Android, Apple, Windows) and the portable NIO or
ktor-network sockets as the fallback (ADR-0006).

**Architecture Invariant:** the core packages import no coroutines, no sockets, no clocks and no default randomness;
`tools/check/sans-io.sh` enforces it. Only `runtime` and the coroutine-level files know about them.

**Architecture Invariant:** a connection is touched only by the endpoint loop that owns it (a single-threaded
dispatcher). Application calls become commands queued to the loop; there are no locks on connection state. Nothing
blocks on the loop's thread except a socket wait of at most 1 ms (and never past its next timer) while datagrams keep
coming (`runtime/BatchReceiver.kt`; not on Windows; datagrams the socket drops, such as empty ones, do not extend it),
and only on the loop's own dispatcher, where it starts none while a task other than a stream reader's or the timer's
is queued (`runtime/LoopDispatcher.kt` counts them): on one the caller supplies (a UI one, or one shared by two
endpoints) the loop takes what is queued and never waits.

**Architecture Invariant:** an idle timer closes a connection only after the loop drained its sockets: a connection whose
idle deadline passed is held with all its timers while each receiver interrupts its receive in flight, takes what its
socket holds without waiting (at most 64 datagrams) and the loop processes it (`runtime/EndpointLoop.idle.kt`,
`runtime/BatchReceiver.kt`; RFC 9000 section 10.1); a hold ends after 500 ms whatever the receivers did. The receiver
stays the socket's only reader.

**Architecture Invariant:** memory per connection is bounded by explicit ceilings (windows, queues, ranges), each refused
before allocation; there is no separate byte budget.

**Architecture Invariant:** per-path state is bounded whatever the number of addresses a peer uses: at most four paths, and
every congestion controller a stored packet or a lost-packet record refers to is a live path's or one of at most four retired
ones (A1); a server makes at most `newPathBurst + floor(T / 1 s)` paths for new client addresses over any interval T (B1),
refusing a packet beyond that before its frames, unacknowledged.

**API Boundary:** `QuicEndpoint`, `QuicConnection`, `QuicStream`, `QuicPath`, the configs and `QuicException` are the
stable surface; `ConnectionCore`, `EndpointCore`, `CongestionController` and `DatagramSender` are
`@ExperimentalKuicksilverApi`; implementing `DatagramIo` needs the same opt-in.

### `kuicksilver-ktor-network`

`Socket.tls(config)` and `Socket.tlsServer(config)` for ktor-network sockets. It depends on `kuicksilver-tls` only.
`connectTcp`/`bindTcp` (`@InternalKuicksilverApi`) open the engines' TCP sockets: ktor-network's on the JVM and Android, on
Kotlin/Native a socket of this module on ktor-network's selector (`TcpSockets.native.kt` over the system calls of
`TcpSys.kt`: `posixMain` for Linux and Apple, `mingwMain`) instead of ktor-network's own bind and connect, because of a
Ktor 3.6 issue reported as [KTOR-10017](https://youtrack.jetbrains.com/issue/KTOR-10017) (security, under coordinated
disclosure).

### `kuicksilver-http3`

HTTP/3 and QPACK (`io.kuicksilver.http3`). `frame` holds the sans-IO frame and SETTINGS codecs, `qpack` the encoder and
decoder with the dynamic table (blocked streams, Section Acknowledgment and Stream Cancellation, Insert Count
Increment), `message` the field and pseudo-header rules (RFC 9114 section 4), the `Priority` field, the Capsule parser and the
CONNECT-UDP template, target syntax and address classes (RFC 9298), `connectudp` the CONNECT-UDP proxy and client tunnel
(`UdpProxyImpl.kt`, `UdpTunnelImpl.kt`; ADR-0024), `runtime` the
connection (`H3Session`: control and QPACK streams, GOAWAY, PRIORITY_UPDATE, datagram demultiplexing; its extension
files are `H3Session.control.kt`, `H3Session.critical.kt` and `H3Session.shutdown.kt`) and the request
streams (HEADERS/DATA/trailers with backpressure, 1xx, Extended CONNECT: `ServerRequestStream.kt` reads requests and
writes responses, `ClientRequestStream.kt` writes requests and reads responses, `RequestStream.kt` holds the body pump
both share). The public API is
`Http3Endpoint`, `Http3Connection`, `Http3Request`/`Http3Response`, `Http3ServerRequest`, `Http3Stream`, `Http3Settings`
and `Http3Exception`, and for CONNECT-UDP `UdpProxy`, `UdpProxyConfig`, `UdpProxyTemplate`, `UdpTunnel` and
`Http3Connection.connectUdp`. Every HTTP/3 resource bound (field section size, blocked streams, buffered PRIORITY_UPDATEs, frame
length never pre-allocated) lives here.

### `kuicksilver-http2`

HTTP/2 (RFC 9113) and HPACK (RFC 7541) as a sans-IO core (`io.kuicksilver.http2`, ADR-0017), without QUIC or TLS: the
engines bring the TLS socket. `frame` holds the frame codec (`FrameDecoder` checks a frame's declared length against the
local maximum before it buffers anything, and streams unknown frames past without buffering them), `hpack` the encoder
and decoder with the dynamic table and the generated static and Huffman tables (`tools/http/gen-tables.py`), and `core`
the connection (`H2ConnectionCore`, with `H2ConnectionCore.frames.kt` and `H2ConnectionCore.close.kt`: the preface,
SETTINGS and their acknowledgement deadline, stream states, flow control
with WINDOW_UPDATE only after the application consumed the data and window auto-tuning, PING, two-phase GOAWAY) and every
per-connection limit against floods (`H2Limits.kt`: CONTINUATION frames and bytes, queued control frames, empty DATA
frames, a glitch budget, a server's budget for the client's stream resets). Field lists are HPACK-encoded when `poll`
writes them, so the encoder follows the wire order. Bytes go in through `receive` and out through `poll`; time is a
parameter. `message` holds the RFC 9113 section 8 field and message rules (a port of `kuicksilver-http3`'s, checked
against the shared `tools/vectors/http-fields.json`). `runtime` (not sans-IO) drives one core per connection over ktor-io
byte channels for the engines: a reader, a writer and a timer coroutine, every core call under one lock, events
dispatched in order; response bodies credit the peer as the application reads them. The public API is `Http2Settings`,
`Http2ErrorCode` and `Http2Exception`; the runtime is `@InternalKuicksilverApi`.

### `kuicksilver-ktor-client`, `kuicksilver-ktor-server`

The Ktor engines (`io.kuicksilver.ktor.client`, `io.kuicksilver.ktor.server`). The client runs HTTP/1.1 over
`TlsConnection` (`h1`: a vendored CIO parser, a connection pool), HTTP/2 on the same TCP path when the server picks
`h2` in ALPN (`h2`: `H2Pool`, one multiplexed connection per route holding one slot of the TCP pool, and `H2Exchange`
over the `kuicksilver-http2` runtime) and HTTP/3 over `Http3Endpoint` (`h3`: `H3Pool`), with
`Http3Discovery` (`Auto` learns `Alt-Svc`, `Preferred`, `H3Only`; `http3 { enabled = false }` turns HTTP/3 off), a connection race (`ProtocolRace`), a
broken-alternative memory (`BrokenAltSvc`), stall detection on HTTP/3 connections (`H3StallMonitor`) and fallback
rules that never replay a consumed body. The server serves
HTTP/1.1 and HTTP/2 over TLS (and, opt-in, h2c) on TCP and HTTP/3 on UDP on the same port (`KuicksilverApplicationEngine` starts and stops the
listeners, `TcpListener.kt` (`TcpServer`, started by `startTcp`) holds the TCP/TLS accept loop, `Http3Listener.kt` the HTTP/3 one; `H3Call` maps requests into Ktor's model, `WebSocketOverH3`
implements RFC 9220), advertises `Alt-Svc`, and stops gracefully with GOAWAY. Neither engine sees `kuicksilver-quic`
directly (ADR-0014).

**Architecture Invariant:** a resource produced inside a `coroutineScope`/`withContext`/`withTimeout(OrNull)` block (or
an `async`/`select`) is recorded, as soon as it exists, where code outside the scope sees it (a variable or its owner),
and that code releases it when the scope throws.

### `kuicksilver-testing`

The deterministic network simulator for the sans-IO core (`Simulator`, `SimLink`, `LinkParams`, invariants checked
after every step) and `MemoryNetwork`, an in-memory UDP network with bounded per-socket receive buffers that runs whole
applications without sockets. The simulator's timers are exact by default; `TimerModel` makes them fire as a real loop's do, waits
rounded up to whole milliseconds and late by a seeded amount, for the faults only a late timer shows (a pacer that loses
rate). Not published yet.

### `kuicksilver-testkit`

What the tests of the other modules run a component's time on, used from test source sets only and not published.
`virtualTest` runs a test and its components in the virtual time of `kotlinx-coroutines-test`: for components whose network
is in memory, no deadline waits for the wall clock, and a loaded machine changes nothing. `steppedTest` gives a component
real threads and a clock that moves only when the test moves it: for the engines, whose sockets are real. Both hand the
dispatcher and the clock over as one object, `RuntimeSeams` (`kuicksilver-tls`, internal), so a component never waits by
one time and measures by another. Two traps have a check that is a help, not a proof:

- Virtual time does not wait for work on another thread, so a deadline can pass at once while it runs. A `virtualTest` fails
  when it sees a coroutine of the test on another dispatcher: on every platform one that comes back to the test's, on the JVM
  and Android also one that only has the `RuntimeSeams` in its context. What runs in a scope that has nothing of the test (a
  process-wide object's, `GlobalScope`'s) is not seen, nor on Kotlin/Native a coroutine that never comes back. Such a place
  takes the `RuntimeSeams` itself, as the name lookup of an endpoint does.
- Work the test leaves behind runs to its end in virtual time. One that has none, such as a periodic timer, is cancelled after
  ten minutes of it and fails the test.

It also has the bytes for tests that look for corrupted data: `SourcedBytes` computes each byte from a connection, a stream
and an offset, and its check says of a wrong byte whose it is and from which offset, or that it is nobody's.
`forEachSeed` and `withSeed` name the seed a failure came with; `-Pkuicksilver.test.seed=<n>` runs that one again.
`SeededPath` is a network that loses, doubles, delays and reorders datagrams by its seed; the memory networks of the QUIC
and HTTP/3 tests take one (`path`).

### `kuicksilver-interop`, `kuicksilver-bench`, `samples/`

The QUIC Interop Runner endpoint (`kuicksilver-interop`, Docker image in `tools/interop`), the engine interop bench
(`kuicksilver-engine-interop`, JVM tests only: the Ktor engines against other HTTP implementations in one process,
[interop.md](spec/interop.md#engine-interop-the-ktor-engines-against-other-http-stacks-jvm-2026-11-13)), benchmarks and allocation
gates (`kuicksilver-bench`), and the samples, each a separate Gradle build that consumes the library as an outside
project would: `samples/realtime-telemetry` (kuicksilver-quic), `samples/webtransport-chat` (WebTransport through both
Ktor engines), `samples/http3-server` (the Ktor server engine from `EngineMain`), `samples/compose-demo` (Android and
iOS), and `samples/ios`, an Xcode app over the library's XCFramework ([iOS guide](guide/ios.md)).

### Where the 0.3.0 features live

A feature that spans modules, by the files to start from (paths under `src/commonMain/kotlin/io/kuicksilver/` of the
module unless a source set is named):

| Feature | Start here |
|---|---|
| WebTransport (draft-ietf-webtrans-http3) | `kuicksilver-http3`: `http3/WebTransport.kt` (the API), `http3/webtransport/` (sessions, streams, flow control, fairness, error codes); the engines: `ktor/client/WebTransportClient.kt`, `ktor/server/WebTransportRouting.kt` |
| Encrypted Client Hello (RFC 9849) | `kuicksilver-native/src/c/ksl_ech.c` (OpenSSL's ECH API); `kuicksilver-tls`: `tls/Ech.kt` (configuration lists, server keys, status); `kuicksilver-ktor-client`: `ktor/client/Ech.kt` (the engine's `tls { ech { } }`) |
| HTTPS records (RFC 9460, 9848) | `kuicksilver-ktor-client`: `ktor/client/HttpsRecordSource.kt`, `ktor/client/dns/` (DNS message, SVCB parsing, the record cache); `src/androidMain/.../HttpsRecordPrivateDns.android.kt` |
| qlog | `kuicksilver-quic`: `quic/QlogSink.kt`, `quic/QlogRecorder.kt`, `quic/qlog/` (writer, frames, the directory and async sinks); `kuicksilver-http3`: `http3/runtime/H3Qlog.kt` (HTTP/3 and QPACK events) |
| Client proxies: HTTP, `https://`, SOCKS5, system settings, PAC | `kuicksilver-ktor-client`: `ktor/client/Proxy.kt` and `ProxyResolver.kt` (common), one `ProxyResolver.<platform>.kt` per source set, `ktor/client/h1/Socks5.kt`; PAC and WPAD on Apple platforms: `src/appleMain/.../ktor/client/pac/` |
| CONNECT-UDP (RFC 9298) | `kuicksilver-http3`: `http3/connectudp/` (`UdpProxyImpl.kt`, `UdpTunnelImpl.kt`; ADR-0024); the client's proxy: `ktor/client/ConnectUdpProxy.kt` |
| PROXY protocol v1 and v2 (server) | `kuicksilver-ktor-server`: `ktor/server/ProxyProtocolCodec.kt` (the codec), `ProxyProtocol.kt` (configuration, trusted sources), `ProxyHeader.kt` (what a call sees) |
| BBRv3 and QUIC-LB | `kuicksilver-quic`: `quic/Bbr.kt`; `quic/QuicLbConfig.kt` and `quic/endpoint/QuicLb.kt` |

The largest files, where a change usually lands: `ktor/client/h3/H3Pool.kt` (HTTP/3 connections of the client, the
race, fallback and stall detection), `ktor/client/h1/H1Pool.kt` (TCP connections: HTTP/1.1, HTTP/2, proxies),
`ktor/client/KuicksilverEngine.kt` (a call from Ktor to a pool), `tls/TlsConnection.kt` (TLS over a byte channel),
`quic/stream/StreamManager.kt`, `quic/core/ConnectionCore.paths.kt` (paths and migration), `http2/runtime/H2Runtime.kt`
and `ktor/server/h1/ServerPipeline.kt`.

## Cross-Cutting Concerns

**Errors.** Every QUIC failure an application sees is a `QuicException` (a `kotlinx.io.IOException`, copyable for
coroutines); a lost connection is one `ConnectionLost` reason that every waiter of that connection receives. TLS failures
are `TlsException` (on the JVM an `SSLException`). Configuration errors are thrown when a config is built, not at the
first packet. `CancellationException` is never wrapped.

**Threads.** Coroutines guarantee sequential execution, not one OS thread; every rule is phrased as "one owner at a
time". OpenSSL objects are owned by one loop; immutable contexts are shared. A map that several threads read and replace
is a `SharedMap` (`kuicksilver-native`, `native/SharedMap.kt`), and a constant map read on several threads is made with
`sharedSnapshot()`: Kotlin/Native's `HashMap` creates its `entries`, `keys` and `values` views on first use without
synchronisation, so copies of one immutable map on two threads at once crashed the process; each snapshot's views are made
before it is shared. A short section under a lock (`SpinLock`) needs neither.

**Buffers.** On the hot path (receive → decrypt → frames → ACK → send) the steady state allocates nothing;
`kuicksilver-bench` holds the gate. Native code receives addresses and lengths, never copies of Kotlin arrays.

**Testing.** Unit and property tests per package; RFC test vectors; the simulator (seeded, reproducible) for loss,
reordering, MTU black holes, NAT rebinding and migration; Jazzer fuzz targets for every parser; the QUIC Interop Runner
against other implementations; negative security controls named `negative_*` after the threat model.

**0-RTT invariant.** Every piece of state that exists before the server answers a client's 0-RTT is settled by the
answer or by the end of the connection: once a client knows whether its 0-RTT was accepted, or its connection ended
first, nothing is held back for the answer (`StreamManager.heldUntilAnswer`, the one queue for events that stand only if
the server takes the 0-RTT carrying them, settled by the answer and by the end of the connection; the `zeroRttHeld`
entry of `ConnectionCore.sizesForTest` counts it with the streams its events name. The final sizes of the client's own
streams and their `StreamFinished` after them are held there; a hold added later must go through it too rather than a
list of its own); no client
0-RTT packet is sealed after the 1-RTT key arrived or numbered above the first 1-RTT packet; while the client runs on
the remembered transport parameters, up to the moment it settles the server's answer, no limit it uses and nothing it
sent exceeds them, however high the server's new ones; after a rejection no 0-RTT packet is left in the sent history, so
none in flight, in a congestion controller or in loss detection (`ConnectionCore.recoveryViolationForTest` checks that
bytes in flight and every controller agree with the history), and none of the dropped streams is left in the stream
manager — no stream, send limit, queued frame or event, connection credit or buffered byte
(`StreamManager.zeroRttResidueForTest`); the rejection reaches the application once, as `EarlyDataRejected` or as a
`ZeroRttRejected` close; no event names a stream after its `StreamFinished` or a stream the rejection dropped; and in
the runtime every stream opened before a rejection is failed and done, after an acceptance no wrapper stays for a stream
that retired before it with its reset unacknowledged (`StreamManager.retiredAndOfferedForTest`), and no Deferred, channel
or STOP_SENDING watcher of a stream or a connection waits once it is gone. The fuzz target `ZeroRttFuzzTest.zeroRttConnection`
(`ZeroRttConnectionFuzz`) checks the core part after every round of every outcome — accepted, rejected (another
application context, lower limits, `Required`, another ALPN, a server without 0-RTT), no answer — alone or after a Retry
or a Version Negotiation; `ZeroRttConnectionSeededTest` runs a fixed seed set of it in `jvmTest`,
`ZeroRttRuntimeSeededTest` the runtime part, and `ZeroRttInvariantControlsTest` holds one negative control per check.

**Architecture checks.** `checkLayerDependencies` (module dependencies), `tools/check/sans-io.sh` and
`tools/check/quic-imports.sh` (QUIC core rules), `checkKotlinAbi` (public ABI dumps in each module's `api/`),
`checkSpdxHeaders`, and the native checks in `tools/check` (exported symbols, glibc floor, keylog disabled, page alignment,
size).
