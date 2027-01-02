# Low-level options, properties and fixed limits

Part of [Configuration reference](configuration.md).

## Low level

The builders of the protocol modules. The Ktor engines take the same builders in their `http3 { quic { } }`,
`http3 { settings { } }` and `http2 { settings { } }` blocks, minus what they derive; there the client and the server
refuse the derived options named in [`engine { http3 { } }`](configuration-ktor.md#ktor-client) and [`configure { http3 { } }`](configuration-ktor.md#ktor-server).
The immutable objects (`QuicConfig`, `QuicEndpointConfig`, `Http3Settings`, `Http2Settings`) are read by the library
only: build them with the DSL and copy them with `toBuilder()`.

### `quicConfig { }`

`QuicConfig.Builder`: transport settings of a connection; `QuicConfig.Default` for all defaults, `toBuilder()` to change
one value of an existing config. The options most applications touch are at the top, tuning is in `flowControl { }`,
`pathMtu { }`, `datagrams { }` and `migration { }`, RFC knobs in `expert { }`. The connection ID length and the qlog sink
are the endpoint's ([`quicEndpointConfig { }`](#quicendpointconfig--)). Guide: [QUIC](quic.md#configuration).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `maxIdleTimeout` | `Duration?` | 30 s | 0.2.0 | stable | | our `max_idle_timeout`; the connection closes silently after the smaller of both peers' values (never below 3 x PTO) without traffic, with `ConnectionLost.Timeout(TimeoutKind.Idle)`; `null` advertises none and leaves the timeout to the peer; positive, finite and whole milliseconds otherwise (0.2: `Duration.ZERO` for none) |
| `handshakeTimeout` | `Duration` | 10 s | 0.2.0 | stable | | a connection whose handshake has not completed by then closes with `TimeoutKind.Handshake`; positive (`Duration.INFINITE` leaves only the idle timeout); the Ktor client derives it from `connectTimeout` |
| `keepAlive` | `Duration?` | `null` (off) | 0.2.0 | stable | | PING interval while the application is quiet; positive and finite, at most 3/4 of `maxIdleTimeout` (any, when that is `null`); PINGs go out at least every half of the effective idle timeout, so a peer with a shorter timeout does not close the connection |
| `maxBidiStreams` | `Long` | 100 | 0.2.0 | stable | | bidirectional streams the peer may have open at once (`initial_max_streams_bidi`), 0..2^60, raised by MAX_STREAMS as streams close; a stream counts as closed once the application took it from `acceptStream()` and consumed it. For HTTP/3, the requests a client may have open at once; an HTTP/3 server (`Http3Endpoint.bind`, the Ktor server) refuses less than 100 (RFC 9114 section 6.1) |
| `versions` | `List<VersionProfile>` | `listOf(VersionProfile.V1)` | 0.2.0 | stable | | versions in preference order, non-empty, no duplicates; `listOf(V2, V1)` opts into QUIC v2 (RFC 9368/9369) |
| `congestionController` | `() -> CongestionController` | `{ Cubic() }` | 0.2.0 | stable | | controller of each path, a fresh instance per call: `Cubic` (CUBIC with HyStart++), `NewReno`, `Bbr` (*experimental*) ([Congestion control](quic-transport.md#congestion-control)) |

### `quicConfig { flowControl { } }`

`QuicConfig.Builder.FlowControl`: receive windows and the send buffer.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `initialStreamWindow` | `Long` (bytes) | 524 288 (512 KiB) | 0.3.0 | stable | | receive window of each stream at its start (`initial_max_stream_data_*`), 1..`maxStreamWindow`; doubles while the application reads a whole window in under four RTTs. HTTP/3 (`Http3Endpoint`, both Ktor engines) refuses less than 1024 (RFC 9114 section 6.2) |
| `initialConnectionWindow` | `Long` (bytes) | 786 432 (768 KiB) | 0.3.0 | stable | | receive window of the connection at its start (`initial_max_data`), 1..`maxConnectionWindow`; kept at least 1.5 x the largest stream window |
| `maxStreamWindow` | `Long` (bytes) | 6 291 456 (6 MiB) | 0.3.0 | stable | | ceiling of a stream's receive window, at least `initialStreamWindow`, at most 2^30 (1 GiB: a stream's unread data is held in one buffer): the most unread data one stream holds |
| `maxConnectionWindow` | `Long` (bytes) | 15 728 640 (15 MiB) | 0.3.0 | stable | | ceiling of the connection's receive window, at least `initialConnectionWindow`, at most 2^60 (`QuicConfig.MAX_WINDOW`); on a client also the most data the streams of one connection hold unread before its other streams wait for credit; the Ktor engines raise the default to fit their WebTransport sessions, and refuse sessions whose need exceeds 2^60 |
| `maxSendBuffer` | `Long` (bytes) | 4 194 304 (4 MiB) | 0.3.0 | stable | | unacknowledged send data the connection buffers over all streams, 1..2^30 (1 GiB); writers wait beyond it; the memory allocated for it stays within five times this size plus 4 KiB per stream; a write takes no byte beyond the peer's credit for the stream or the connection, so a stalled stream never fills it |

### `quicConfig { pathMtu { } }`

`QuicConfig.Builder.PathMtu`: datagram sizes ([Path MTU](quic-transport.md#path-mtu)).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `maxReceive` | `Int` (bytes) | 1452 | 0.3.0 | stable | | advertised `max_udp_payload_size`, 1200..65 527 (a `QuicEndpoint` refuses more than 1500 at `bind`/`connect`), and a ceiling of the datagrams sent: `initial` and DPLPMTUD stay at or below it |
| `initial` | `Int` (bytes) | 1200 | 0.3.0 | stable | | the datagram size the connection's first path starts with, Initial padding included, on a socket that sets DF (1200 elsewhere), 1200..65 527 (less is refused, RFC 9000 section 14); lowered to `maxSend`, `maxReceive` and the peer's limit; black-hole detection drops it to 1200 when the path does not carry it; with `discovery = false` also the ceiling ([Tunnels and NAT paths](quic-transport.md#tunnels-and-nat-paths-wireguard)) |
| `maxSend` | `Int` (bytes) | 65527 | 0.3.0 | stable | | the largest datagram sent, initial size and probes included (RFC 8899 section 4.4 MAX_PLPMTU), 1200..65 527; not advertised; 1372 inside WireGuard |
| `discovery` | `Boolean` | `true` | 0.3.0 | stable | | DPLPMTUD (RFC 8899) on sockets that set DF, from `initial` upwards; `false` keeps `initial` as the ceiling, with black-hole detection when it is above 1200 |
| `icmpHints` | `Boolean` | `true` | 0.3.0 | stable | | validated ICMP Packet Too Big (Linux, Android) and EMSGSIZE speed up DPLPMTUD as hints; a lower size drops the MTU to 1200 only until a probe of the old size is acknowledged |

### `quicConfig { datagrams { } }`

`QuicConfig.Builder.Datagrams`: unreliable datagrams (RFC 9221, [Datagrams](quic-extensions.md#datagrams-rfc-9221)).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `maxFrameSize` | `Long?` | 65 535 | 0.3.0 | stable | | our `max_datagram_frame_size`, 1..65 535; `null` does not advertise it and refuses DATAGRAM frames (no datagrams; 0.2: `maxDatagramFrameSize = 0`) |
| `receiveQueue` | `Int` | 128 | 0.3.0 | stable | | received datagrams held for the application, at least 1; a full queue drops the oldest. As many again per HTTP/3 stream, WebTransport session or CONNECT-UDP tunnel, and at most 4 × as many for all streams together besides the newest of each, which always stays. Raise it for bursts that come while the reader is still starting |
| `sendQueue` | `Int` | 32 | 0.3.0 | stable | | datagrams queued for sending, at least 1; as many again, per HTTP/3 stream or session, for senders that wait instead of dropping, and at most 4 × as many of those for all streams together (one per stream is always possible) |
| `sendQueueBytes` | `Long` (bytes) | 1 048 576 (1 MiB) | 0.3.0 | stable | | byte ceiling of the same queue, and again, per HTTP/3 stream or session, of what waits instead of being dropped, 4 × that for all streams together; whichever limit is reached first applies the `DatagramPolicy` |

### `quicConfig { migration { } }`

`QuicConfig.Builder.Migration` (RFC 9000 section 9, [Migration and paths](quic-transport.md#migration-and-paths)).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `allow` | `Boolean` | `true` | 0.3.0 | stable | | server: follow a client to a new address; `false` advertises `disable_active_migration` and drops datagrams from other addresses |
| `allowToLoopback` | `Boolean` | `false` | 0.3.0 | delicate | 🔒 | server: accept a move to a loopback or link-local address from a connection that did not start on one (such a "client" is a reflection target) |
| `followPreferredAddress` | `Boolean` | `true` | 0.3.0 | stable | | client: move to the server's preferred address after the handshake, once the path there is validated (RFC 9000 section 9.6) |

### `quicConfig { expert { } }`

`QuicConfig.Builder.Expert`, *experimental*: RFC knobs and interop switches. The Ktor engines derive `resetStreamAt`
and `cancelErrorCode` and refuse them; they raise the default of `maxUniStreams` (and of `maxBidiStreams`) to fit their
WebTransport sessions, and keep an explicit value.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `maxUniStreams` | `Long` | 100 | 0.3.0 | experimental | | unidirectional streams the peer may have open at once (`initial_max_streams_uni`), 0..2^60; HTTP/3 needs at least 3 (RFC 9114 section 6.2): `Http3Endpoint` refuses less |
| `maxAckDelay` | `Duration` | 25 ms | 0.3.0 | experimental | | our `max_ack_delay`, 0..2^14-1 ms in whole milliseconds (advertised and used as the ACK deadline alike) |
| `ackDelayExponent` | `Int` | 3 | 0.3.0 | experimental | | our `ack_delay_exponent`, 0..20 |
| `activeConnectionIdLimit` | `Int` | 4 | 0.3.0 | experimental | | our `active_connection_id_limit`, at least 2: connection IDs of the peer kept for migration and rotation |
| `initialVersion` | `VersionProfile?` | `null` (the first of `versions`) | 0.3.0 | experimental | | the version of a client's first flight, one of `versions`: prefer v2 while starting in v1 (RFC 9368); a server that upgrades it then gets no resumption and no 0-RTT from this client (RFC 9369 section 5) |
| `initialRtt` | `Duration` | 333 ms | 0.3.0 | experimental | | RTT assumed before the first sample, in (0, 10 s]: the first PTO is 3 x this and a path validation lasts at least 6 x this; a client endpoint replaces it with the last smoothed RTT to the same server address ([fixed limits](#fixed-limits)) |
| `cancelErrorCode` | `Long` | 0 | 0.3.0 | experimental | | code of the STOP_SENDING / RESET_STREAM sent when a stream channel is cancelled, or when a peer stream is given up before it was accepted, 0..2^62-1; HTTP/3 uses its own codes (left at 0, `Http3Endpoint` makes it `H3_REQUEST_REJECTED` on a server and `H3_REQUEST_CANCELLED` on a client) |
| `greaseQuicBit` | `Boolean` | `true` | 0.3.0 | experimental | | send the fixed bit randomly when the peer allows it (RFC 9287) |
| `glitchProtection` | `Boolean` | `true` | 0.3.0 | experimental, delicate | 🔒 | close a connection whose peer keeps making us do useless work ([Glitch protection](quic-transport.md#glitch-protection)) |
| `resetStreamAt` | `Boolean` | `false` | 0.3.0 | experimental | | advertise `reset_stream_at`: `QuicStream.resetAt` keeps a stream's first bytes when the peer advertised it too; `Http3Endpoint` turns it on for WebTransport |

### `quicClientConfig(tls) { }` and `quicServerConfig(tls) { }`

Pair a `TlsConfig` with a `QuicConfig`. `build()` throws `IllegalArgumentException` for a `TlsConfig` of the wrong role and
`TlsException.Config` for one QUIC cannot use: TLS 1.2 allowed, an empty `alpn` or `TLS_AES_128_CCM_8_SHA256`. An endpoint
applies its connection ID length and qlog sink to the `quic` of its server and of each client connection. `toBuilder()`
copies a built one; its readers are internal.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `tls` (constructor) | `TlsConfig` | | 0.2.0 | stable | | name to verify, trust, ALPN; identity on a server |
| `quic` | `QuicConfig` | `QuicConfig.Default` | 0.2.0 | stable | | transport settings |
| client `earlyData` | `EarlyDataState` | `EarlyDataState.Disabled` | 0.2.0 | experimental | 🔒 | keep the server's session tickets (per endpoint, single use) and send 0-RTT through `QuicEndpoint.connectEarly`; `Required` fails the connection with `ZeroRttRejected` when 0-RTT is refused or impossible ([0-RTT](quic-connections.md#0-rtt-opt-in-experimental)) |
| client `tokenStore` | `QuicTokenStore?` | `null` | 0.3.0 | experimental | 🔒 | keep the servers' NEW_TOKEN tokens and present one on the next connection to the same server name and port: no Retry round trip; links those connections ([Address tokens](quic-connections.md#address-tokens-new_token)) |
| server `acceptEarlyData` | `Boolean` | `false` | 0.3.0 | experimental | 🔒 | accept 0-RTT: fresh tickets only (the ticket's age within a 10 s window), once per ticket, only for the configuration that issued it; not with client certificates (0.2: `earlyData`) |
| server `earlyDataContext` | `ByteArray?` | `null` | 0.2.0 | experimental | | application settings bound into tickets, at most 256 bytes (`Http3Endpoint` puts its SETTINGS here) |
| server `newTokenLifetime` | `Duration?` | 24 hours | 0.3.0 | experimental | 🔒 | how long the NEW_TOKEN tokens this server issues validate a returning client's address, at most 7 days; `null` issues none |
| server `newTokenReplayCapacity` | `Int` | 1 048 576 | 0.3.0 | experimental | | the most NEW_TOKEN tokens the replay register holds per lifetime, 1..16 777 216 (32 bytes each); it starts at 128 KiB and doubles with its load up to this; once full a returning client's token counts as absent |
| server `preferredAddress` | `PreferredAddress?` | `null` | 0.3.0 | experimental | | also listen on these addresses (one per family) and offer them in `preferred_address` |

### `quicEndpointConfig { }`

`QuicEndpointConfig.Builder`: the endpoint that owns a socket and its connections; `QuicEndpointConfig.Default` (a
client-only endpoint), `toBuilder()`. The one place for the connection ID length and the qlog sink. Guide:
[Admission and endpoint limits](quic-servers.md#admission-and-endpoint-limits).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `server` | `QuicServerConfig?` | `null` | 0.2.0 | stable | | the server side; `null` is a client-only endpoint, which admits no connection |
| `connectionIdLength` | `Int` (bytes) | 8 | 0.2.0 | stable | | length (4..20) of every connection ID the endpoint issues, applied to every connection's `QuicConfig`; with a `loadBalancer` it must be the load balancer's |
| `loops` | `Int` | 1 | 0.2.0 | stable | | endpoint loops sharing the port, 1..255; more than 1 needs a `server` and no `runtime { dispatcher }` ([Several loops on one port](quic-servers.md#several-loops-on-one-port)) |
| `maxConnections` | `Int` | 10 000 | 0.2.0 | stable | 🔒 | beyond this many connections a new client is refused with CONNECTION_REFUSED, counted over the whole endpoint, all loops; at least 1. The last quarter of the places (at most 256) asks an unvalidated client for a Retry first |
| `maxConnectionsPerIp` | `Int?` | 256 | 0.2.0 | stable | 🔒 | connections one client IP may hold, ports ignored, over the whole endpoint; `null` for no limit; the excess is refused, and the last places are kept for validated clients, the same way; the first refusal logs one warning (then at most one every 5 minutes) |
| `acceptQueue` | `Int` | 128 | 0.2.0 | stable | | handshaken connections waiting for `accept()`, over all loops, at least 1; while full, a new client is refused statelessly with CONNECTION_REFUSED |
| `maxConnectionLifetime` | `Duration?` | `null` (none) | 0.2.0 | stable | | server connections older than this close with NO_ERROR; over HTTP/3 (`Http3Endpoint`) they get GOAWAY at this age and close as long again after it, 5 minutes at most |
| `admission` | `ConnectionAdmission` | `ConnectionAdmission.default()` | 0.2.0 | stable | 🔒 | decides per new client Initial: `Allow`, `Retry`, `Drop` or `Close(code)`; `default(maxInflightHandshakes = 256, maxHandshakeBufferBytes = 8 MiB)` asks an unvalidated client for a Retry above either |
| `loadBalancer` | `QuicLbConfig?` | `null` | 0.3.0 | experimental | | QUIC-LB server connection IDs (draft-ietf-quic-load-balancers-21); needs a `server`, `connectionIdLength` = 1 + server ID + nonce and at least 8; change with `QuicEndpoint.updateLoadBalancer` ([Behind a load balancer](quic-servers.md#behind-a-load-balancer)) |

### `quicEndpointConfig { observability { } }`

`QuicEndpointConfig.Builder.Observability` ([Observability](quic-operations.md#observability)).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `logger` | `KuicksilverLogger` | `KuicksilverLogger.Default` | 0.3.0 | stable | | the endpoint's diagnostics: the platform's logger at warnings and up by default; `KuicksilverLogger.None`, `KuicksilverLogger.stderr(LogLevel.Debug)` or your own (0.2: `KuicksilverLogger.Stderr` by default) |
| `qlog` | `QlogSink?` | `null` | 0.3.0 | stable | | a qlog trace per connection of the endpoint ([qlog](quic-operations.md#qlog)); a failing sink stops tracing for that connection only |
| `connectionListener` | `ConnectionListener?` | `null` | 0.3.0 | experimental | | lifecycle callbacks of every connection, on the loop |

### `quicEndpointConfig { runtime { } }`

`QuicEndpointConfig.Builder.Runtime`.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `dispatcher` | `CoroutineDispatcher?` | `null` (`Dispatchers.Default.limitedParallelism(1)`) | 0.3.0 | stable | | the single-threaded dispatcher of the endpoint loop; must stay `null` with `loops > 1`. Only on its own dispatcher does the loop also wait up to 1 ms for the next datagrams (not on Windows). A supplied dispatcher is used through `limitedParallelism(1)`, so the loop's tasks never run two at a time on one with several threads; `Dispatchers.Unconfined` is refused at bind |
| `io` | `(suspend (InetSocketAddress) -> DatagramIo)?` | `null` (`DatagramIo.open`) | 0.3.0 | experimental | | how the loop opens its socket; `MemoryNetwork.open` runs the endpoint in memory ([Testing](quic-operations.md#testing-your-application)) |
| `crypto` | `QuicCrypto` | `KslQuicCrypto` | 0.3.0 | experimental | | TLS and packet protection (OpenSSL through `ksl`) |

### `quicEndpointConfig { expert { } }`

`QuicEndpointConfig.Builder.Expert`, *experimental*: admission internals; the server engine's
`http3 { endpoint { expert { } } }` sets them, next to its connection ID length.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `initialAdmissionQueue` | `Int` | 1024 | 0.3.0 | experimental | | new Initials queued for admission per receive batch, at least 1; more are dropped |
| `rejectInitialFromReflectivePorts` | `Boolean` | `true` | 0.3.0 | experimental, delicate | 🔒 | drop Initials from source ports 53, 123, 1900, 5353 and 11211 (reflection attacks) |
| `statelessPerAddressPerSecond` | `Int` | 8 | 0.3.0 | experimental | 🔒 | stateless answers (Retry, Version Negotiation, Stateless Reset, refusals) per client address per second, at least 1; Stateless Resets are counted apart, under the same limit |
| `statelessTotalPerSecond` | `Int` | 1000 | 0.3.0 | experimental | 🔒 | stateless answers per second over all addresses, at least 1; Stateless Resets are counted apart, under the same limit |

### Other QUIC options

| Where | Option | Default | What it does |
|---|---|---|---|
| `QuicConnection.openBidi`, `openUni` | `priority: StreamPriority` | `StreamPriority.Default` (`urgency = 3`, `incremental = false`; urgency 0..7) | send order between streams (RFC 9218 levels) |
| `QuicConnection.sendDatagram`, `trySendDatagram` | `policy: DatagramPolicy` | `DropOldest` | `DropOldest`, `LatestWins(key)` or `Reject` when the send queue is full |
| `DatagramIo.open(local, prefer)` | `prefer: IoPreference` | `Accelerated` | `Accelerated`: the `ksl` socket where it exists, `Portable`: NIO on the JVM, `ktor-network` on Kotlin/Native |
| `Cubic(maxDatagramSize, hystart)`, `NewReno(maxDatagramSize)` | | 1200, `true` | the stable congestion controllers |
| `Bbr(maxDatagramSize, random)` (*experimental*) | | 1200, `null` (jitter from send and ACK times) | BBRv3 ([Choosing a congestion controller](quic-transport.md#choosing-a-congestion-controller)) |
| `DirectoryQlogSink(directory)`, `DirectoryQlogSink(directory, maxOpenTraces, maxTotalBytes, logHeaderValues)` (*experimental*) | | 256 open traces, 1 GiB in all, `logHeaderValues = false` | one `<odcid>_<client\|server>_<random>.sqlog` file per connection, created exclusively, never through a link; creates the directory owner-only and refuses one another user could change; `logHeaderValues` writes HTTP field values into the trace ([HTTP/3: qlog](http3.md#qlog)) |
| `qlogDirectory(context, name)` (Android, *experimental*) | | `name = "kuicksilver-qlog"` | a `DirectoryQlogSink` in the app's cache directory, created owner-only at once; API 26 and up |
| `AsyncQlogSink(delegate, queueCapacity, sampleEvery, dispatcher)` (*experimental*) | | 8192 records, 1 (every connection), `Dispatchers.IO.limitedParallelism(1)` | runs a sink off the endpoint loop; a full queue drops records (`dropped`) |
| `QlogSink.logHeaderValues` (*experimental*) | | `false` | HTTP/3 events carry header and trailer values; otherwise `[redacted]` except `:method`, `:scheme`, `:status`, `:protocol` (threat model 3.26) |
| `NetworkMigrator(connection, networks, openIo, scope)` (*experimental*) | | no defaults; client connections only | follows a `Flow` of networks ([Network changes](quic-transport.md#network-changes)) |
| `QuicConnection.rebind(local, prefer)` (*experimental*) | | `null` (loopback of a loopback peer's family, else the wildcard of the peer's family), `Accelerated` | moves the connection to a fresh socket |
| `followDefaultNetwork(connectivity, scope, local, prefer)` (Android), `followDefaultNetwork(scope, local, prefer)` (Apple) (*experimental*) | | `null`, `Accelerated` | a started `NetworkMigrator` on the default network |
| `QuicEndpoint.shutdown(grace, code, reason)` (*experimental*) | | `code = 0`, `reason = "shutdown"` | graceful shutdown ([Graceful shutdown](quic-operations.md#graceful-shutdown)) |

### `tlsConfig(role) { }`

`TlsConfig.Builder` (`tlsConfig(TlsRole.Client / TlsRole.Server) { }`); errors are `TlsException.Config`. One `TlsConfig`
drives QUIC, TLS over TCP and `Socket.tls()`; its properties stay readable (a `TrustConfig.Custom` reads them). Guide:
[TLS](tls.md#configuration).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `alpn` | `List<String>` | empty | 0.2.0 | stable | | ALPN protocol IDs in preference order, each 1..255 UTF-8 bytes, the list at most 255 bytes on the wire; QUIC needs at least one; a server over TCP selects without `h3` (QUIC only), and `h3` alone refuses every TCP client. The Ktor engines derive it |
| `serverName` | `String?` | `null` | 0.2.0 | stable | | SNI and the name the certificate must match; a client needs it (or `TrustConfig.ExpectedName`); an IP literal is verified but never sent as SNI; servers ignore it. The Ktor client derives it from the URL |
| `versions` | `TlsVersions` | `TlsVersions.Tls13` | 0.2.0 | stable | 🔒 | TLS 1.3 is the default (RFC 9852); `Tls12And13` allows TLS 1.2 over TCP under the RFC 9325 profile as narrowed by RFC 10015 (ECDHE and AEAD only); renegotiation is always refused; QUIC: `Tls13` only |
| `cipherSuites` | `CipherSuites` | `CipherSuites.Default` (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305) | 0.2.0 | stable | 🔒 | TLS 1.3 suites in preference order, at least one; QUIC refuses `TLS_AES_128_CCM_8_SHA256` |
| `identity` | `TlsIdentity?` | `null` | 0.2.0 | stable | 🔒 | certificate chain and key; a server needs one or an `sniSelector`; `TlsIdentity.reloadable(...)` for one replaced at run time ([TLS guide](tls.md#rotating-the-server-certificate)) |
| `trust` | `TrustConfig` | `TrustConfig.Platform` | 0.2.0 | stable | 🔒 | how the peer is verified ([TrustConfig](#trustconfig)); with `clientAuth` other than `None`: `AnchoredCa` or `ReloadableCa`, optionally under `Pinned` |
| `clientAuth` | `ClientAuth` | `ClientAuth.None` | 0.2.0 | stable | 🔒 | servers only: `None`, `Optional` or `Required` client certificates |
| `sniSelector` | `(suspend (ClientHelloInfo) -> ServerTlsOverride?)?` | `null` | 0.2.0 | stable | | servers, TCP and QUIC: picks a `ServerTlsOverride(identity, alpn, clientAuth, trust)` per ClientHello; `null` with SNI: `unrecognized_name`, without SNI: the default `identity` (none: `missing_extension`) ([TLS guide](tls.md#certificate-per-name-sni)) |
| `sessionTickets` | `SessionTicketConfig` | `SessionTicketConfig.Default` | 0.2.0 | stable | 🔒 | the keys and lifetime of a TLS-over-TCP server's tickets and of a QUIC server with `acceptEarlyData` (the only QUIC servers that issue tickets) |
| `keylog` | `KeylogSink?` | `null` | 0.2.0 | delicate | 🔒 | TLS secrets as RFC 9850 key log lines ([Key logging](tls.md#key-logging)) |
| `handshakeTimeout` | `Duration` | 10 s | 0.2.0 | stable | | TLS over TCP only (QUIC uses `QuicConfig.handshakeTimeout`); positive (`Duration.INFINITE`: no deadline); the Ktor client sets no deadline of its own here: its connect timeout bounds the handshake |
| `revocation` | `RevocationPolicy` | `RevocationPolicy.StapledIfPresent` | 0.3.0 | experimental | 🔒 | clients: how the OCSP response the server staples is checked: `Off`, `StapledIfPresent` (soft-fail without one), `RequireStapled` (only with a trust `ksl` verifies: `AnchoredCa`, `Platform` on Linux Native); a must-staple certificate needs one under every policy but `Off` (RFC 7633); a failed staple check is alert 113, a configured CRL gives 44, 45, 42, 51, 48 or 46 ([Certificate revocation](tls.md#certificate-revocation)) |
| `ocspStapling` | `OcspStapling?` | `null` | 0.3.0 | experimental | | servers: the OCSP response stapled when the client asks and it is for the leaf sent and fresh; `update` replaces it at run time |
| `keyExchangeGroups` | `KeyExchangeGroups` | `KeyExchangeGroups.Default` (X25519MLKEM768, X25519, P-256, X448, P-384, P-521; client shares for the first two) | 0.3.0 | experimental | 🔒 | 1 to 8 groups, most preferred first, no duplicates, 1 to 4 key shares from the list (clients only); with `Tls12And13` at least one elliptic curve; a server picks by its own order, a group the client sent a share for first, else a HelloRetryRequest ([Key exchange groups](tls.md#key-exchange-groups)) |
| `certificateCompression` | `Boolean` | `true` | 0.3.0 | stable | | TLS certificate compression (RFC 8879), TLS 1.3 only: offers brotli, then zlib, and sends the chain compressed when the peer offers one of them; a session that staples OCSP sends it uncompressed; `false`: no offer, and a compressed certificate from the peer is `unexpected_message` ([Certificate compression](tls.md#certificate-compression)) |

### `tlsConfig(role) { ech { } }`

`TlsConfig.Builder.Ech`, *experimental*: Encrypted Client Hello (RFC 9849, [Encrypted Client Hello](tls.md#encrypted-client-hello)).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `configList` | `EchConfigList?` | `null` | 0.3.0 | experimental | | clients: the configurations offered (an HTTPS record's `ech` parameter, RFC 9848, or out of band); not with `versions = Tls12And13`; unusable ECHConfigs are ignored one by one; a rejection fails with `TlsException.EchRejected` and its `retryConfigs` |
| `grease` | `Boolean` | `true` | 0.3.0 | experimental | | clients: GREASE ECH where no configuration is offered (RFC 9849 section 6.2.1) |
| `keys` | `EchServerKeys?` | `null` | 0.3.0 | experimental | 🔒 | servers: the ECH keys (shared mode), 1 to 16, at least one for `retry_configs`; `rotate` replaces them for new handshakes |

### `tlsConfig(role) { expert { } }`

`TlsConfig.Builder.Expert`, *experimental*.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `genericAlerts` | `Boolean` | `false` | 0.3.0 | experimental | | send `handshake_failure` instead of the specific alert; a failed stapled OCSP check is still sent as `bad_certificate_status_response` (113) |
| `alpnFallback` | `String?` | `null` | 0.3.0 | experimental | | servers, TLS over TCP (QUIC ignores it), 1..255 UTF-8 bytes, not `h3`: the protocol a client without ALPN speaks (`http/1.1` for HTTP, RFC 9113 section 3.3); such a client is refused with `no_application_protocol` (120) where the protocols in effect leave it out; null: it completes without ALPN |

### `SessionTicketConfig(…)`

`SessionTicketConfig(keys, rotateEvery, ticketLifetime)`:

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `keys` (constructor) | `List<ByteArray>?` | `null` (generated in the process) | 0.2.0 | stable | 🔒 | explicit ticket keys, 1 to 64 entries of 80 bytes, shared by the servers of one fleet; a QUIC server with them accepts no 0-RTT in its first 20 seconds ([0-RTT](zero-rtt.md)) |
| `rotateEvery` | `Duration` | 1 day | 0.2.0 | stable | | how often the active ticket key is replaced, positive, at most 7 days |
| `ticketLifetime` | `Duration` | 12 hours | 0.2.0 | stable | | how long a ticket stays valid, at least 1 s, at most `rotateEvery / 2` |

The keys stay in native memory: generated keys never reach Kotlin, explicit keys are copied there when the configuration
is built and the given arrays are zeroed (keep the keys in your secret store, not in the arrays). An array therefore serves
once: share one `SessionTicketConfig` object between servers and connectors, or read the key again for each. A key with 16
zero bytes at its name, its AES key or its HMAC key (an array used before, or filled in part) is refused with
`TlsException.Config`, and so is a list in which two keys have the same name (the first 16 bytes), of which the second
would never decrypt a ticket.

### TrustConfig

Guide: [TLS: Trust](tls.md#trust).

| Variant | Parameters (defaults) | Checks | What it does |
|---|---|---|---|
| `TrustConfig.Platform` | | Linux Native: a CA store must exist when the client config is built | the operating system's verifier ([Platform trust](tls.md#platform-trust)) |
| `TrustConfig.AnchoredCa(roots)` | `roots: List<Certificate>` | at least one root | only these roots, verified inside `ksl`; with `ReloadableCa`, the only trust for client certificates |
| `TrustConfig.fromPem(pem)`, `TrustConfig.fromPemFile(path)` | `pem: String`, `path: String` | at least one `CERTIFICATE` block; no private key or encrypted block; a file at most 1 MiB | an `AnchoredCa` of the PEM's certificates ([Your own CA](engine-tls.md#your-own-ca)); it replaces the platform's roots |
| `TrustConfig.reloadable(initial)` (*experimental*) | `initial: AnchoredCa` | servers only; `reload` refuses a bundle with no certificate valid now | a `ReloadableCa`: client certificates verified against the `AnchoredCa` current when the handshake starts; `reload(next)` rotates it ([Rotating the client CA](tls.md#rotating-the-client-ca)) |
| `TrustConfig.ExpectedName(name, base)` | `base = Platform` | non-blank `name`; `base` is `Platform`, `AnchoredCa` or `Custom` | verify another name than the one connected to (proxies) |
| `TrustConfig.Pinned(pins, scope, base)` | `scope = PinScope.Leaf`, `base = Platform` | at least one pin; not around `Tofu`, `Custom` or another `Pinned` | SPKI pins checked on top of `base`; `PinScope.AnyInValidatedChain` matches any certificate of the validated chain |
| `TrustConfig.Tofu(store)` | `store: TofuStore` | clients only | trust on first use |
| `TrustConfig.Custom(verifier)` (*delicate*) | `verifier: CertificateVerifier` | clients only | your verifier decides; the name check still runs |
| `TrustConfig.fromTrustManager(trustManager)` | | JVM only | a `javax.net.ssl.X509TrustManager` as a verifier |

Pins are written `SpkiSha256.parse("sha256/<base64>")` (32 bytes). Certificates come from `Certificate.parsePem` or
DER.

### Identities and key logging

| API | Parameters (defaults) | What it does |
|---|---|---|
| `TlsIdentity.fromPem(chainPem, keyPem, password)` | `password = null` (encrypted keys are refused) | chain plus one PKCS#8 key; `keyPem` is zeroed and the key lives in OpenSSL only |
| `TlsIdentity.fromDer(chain, keyDer)` | | the same from DER; `keyDer` is zeroed |
| `TlsIdentity.fromKeyStore(keyStore, alias, password)`, `fromPkcs12(bytes, password)` | | JVM only; `password` is only read and stays yours to wipe |
| `keylogFile(path)` (*delicate*) | | a 0600 key log file, refused for links, foreign owners and file systems without POSIX permissions |
| `keylogFile(context, name)` (Android, *delicate*) | `name = "kuicksilver-keylog.txt"` | in the app's files; `null` in a non-debuggable build |
| `keylogFromEnvironment()` (*delicate*) | | `SSLKEYLOGFILE`, read only when called |

### `http3Settings { }`

`Http3Settings.Builder`: what we advertise in SETTINGS (RFC 9114 section 7.2.4) and our own limits; `Http3Settings.Default`,
`toBuilder()`. Guide: [HTTP/3](http3.md). The Ktor engines derive `enableConnectProtocol`, `h3Datagram` and (the server)
`earlyData`.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `maxFieldSectionSize` | `Long` (bytes) | 65 536 (64 KiB) | 0.2.0 | stable | 🔒 | largest decoded header or trailer section we accept, 1..2^30 (and so the longest single field; above it: 431, the connection lives), advertised as `SETTINGS_MAX_FIELD_SECTION_SIZE`; a connection reads at most 8 times this of HEADERS frames at once; interim (1xx) responses are bounded by it too |
| `maxHeaderBlockTime` | `Duration` | 10 s | 0.3.0 | stable | 🔒 | how long one field section (a HEADERS frame) may take to arrive, from its frame header; a server also counts a request head from its stream's first byte; a late request head is rejected with `H3_REQUEST_REJECTED`, other late sections cancel their request; the Ktor server bounds it by `requestHeaderTimeout` |
| `enableConnectProtocol` | `Boolean` | `false` | 0.2.0 | stable | | advertise Extended CONNECT (RFC 9220), for the raw HTTP/3 API |
| `h3Datagram` | `Boolean` | `true` | 0.2.0 | stable | | `SETTINGS_H3_DATAGRAM` (always sent); `Http3Endpoint` sends 0 when `quicConfig { datagrams { maxFrameSize = null } }` |
| `earlyData` | `Http3EarlyDataPolicy` | `WaitForHandshake()` | 0.2.0 | experimental | 🔒 | server: what happens to requests that arrive in 0-RTT (only with `acceptEarlyData`): `WaitForHandshake(replayable)` or `Reject425(replayable)` ([HTTP/3 0-RTT](http3.md#0-rtt-opt-in-experimental)) |

### `http3Settings { qpack { } }`

`Http3Settings.Builder.Qpack`: QPACK header compression (RFC 9204), dynamic tables off by default.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `maxTableCapacity` | `Long` (bytes) | 0 | 0.3.0 | stable | | `SETTINGS_QPACK_MAX_TABLE_CAPACITY` we advertise, 0..2^30: the dynamic table the peer's encoder may use |
| `blockedStreams` | `Long` | 0 | 0.3.0 | stable | | `SETTINGS_QPACK_BLOCKED_STREAMS` we advertise, 0..65 535 |
| `encoderMaxTableCapacity` | `Long` (bytes) | 4096 | 0.3.0 | stable | | ceiling of our own encoder's dynamic table, under what the peer allows, 0..2^30 |
| `enableDynamicTable()` | function | | 0.3.0 | stable | | sets `maxTableCapacity = 4096` and `blockedStreams = 16` |

### `http3Settings { webTransport { } }`

`Http3Settings.Builder.WebTransport`, *experimental*: WebTransport over HTTP/3 (draft-ietf-webtrans-http3-17, with the
draft-16 SETTINGS other libraries use and the draft-02 and draft-14 SETTINGS browsers use). The Ktor server sets it from
`http3 { webTransport { } }`; the Ktor client derives `enabled` and `maxSessions` and takes the three limits from here.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `enabled` | `Boolean` | `false` | 0.3.0 | experimental | | speak WebTransport; needs `enableConnectProtocol` and `h3Datagram`; `Http3Endpoint.bind` refuses it without QUIC datagrams and turns `resetStreamAt` on with it |
| `maxSessions` | `Int` | 4 | 0.3.0 | experimental | | sessions one connection carries at once when both sides use WebTransport flow control (draft-17 section 5.1), 1..65 535; a server refuses a CONNECT beyond it with `H3_REQUEST_REJECTED`, a client opens another connection; times the per-session limits it must fit the QUIC connection's stream limits and largest window |
| `initialMaxStreamsBidi` | `Long` | 24 | 0.3.0 | experimental | | bidirectional streams the peer may open in each session (`SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI`), 0..2^60; with all three limits 0 we declare no WebTransport flow control and a connection carries one session |
| `initialMaxStreamsUni` | `Long` | 24 | 0.3.0 | experimental | | the same for unidirectional streams |
| `initialMaxData` | `Long` (bytes) | 3 932 160 | 0.3.0 | experimental | | stream body bytes the peer may send in each session (`SETTINGS_WT_INITIAL_MAX_DATA`), 0..2^62-1; raised by WT_MAX_DATA as their bytes are consumed; read the streams concurrently (a strictly sequential reader under a tight limit can stall) |

### `http3Settings { expert { } }`

`Http3Settings.Builder.Expert`, *experimental*.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `grease` | `Boolean` | `true` | 0.3.0 | experimental | | send a reserved setting, frame and stream type (RFC 9114 section 7.2.8) |
| `maxEarlyPriorityUpdates` | `Int` | 32 | 0.3.0 | experimental | 🔒 | PRIORITY_UPDATE frames remembered for streams not yet open (RFC 9218 section 7), at least 0 |
| `glitchProtection` | `Boolean` | `true` | 0.3.0 | experimental, delicate | 🔒 | close with `H3_EXCESSIVE_LOAD` a peer that floods useless frames (unknown frame types; reserved and empty DATA frames beyond the first 8 of a stream) |

Endpoint and request parameters:

| API | Parameters (defaults) |
|---|---|
| `Http3Endpoint.bind(local, config, settings)` | `config = QuicEndpointConfig.Default`, `settings = Http3Settings.Default`; the server's TLS must offer ALPN `h3` |
| `Http3Endpoint.connect(remote, tls, quic, settings)` | `quic = QuicConfig.Default`, `settings = Http3Settings.Default`; `tls` must offer ALPN `h3` |
| `Http3Endpoint.connectEarly(remote, tls, quic, settings, earlyData)` (*experimental*) | as `connect`, `earlyData = EarlyDataState.Allowed` (not `Disabled`) |
| `Http3Endpoint.shutdown(grace, code, reason)` (*experimental*) | `code = H3_NO_ERROR`, `reason = "shutdown"` |
| `http3Request(method, authority, path) { ... }` (`Http3Request.Builder`) | `scheme = "https"`, `headers = Http3Headers.Empty`, `body = null` (no body), `trailers = null`, `priority = null` (the default `u=3`), `protocol = null`, `onInformational = null`, `allowEarlyData = false` (*experimental*; GET, HEAD and OPTIONS without a body only) |

### `capsuleConfig { }`

`CapsuleConfig.Builder`, *experimental*: how an Extended CONNECT stream speaks the Capsule Protocol (RFC 9297 section 3)
once `Http3Stream.useCapsuleProtocol(config)` is called; the constructor, `capsuleConfig { }`, `toBuilder()`. Guide:
[HTTP/3, capsules](http3.md#capsules-experimental).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `knownTypes` | `Set<Long>` | empty | 0.3.0 | experimental | | capsule types delivered in `CapsuleStream.capsules`, each 0..2^62-1; other types are skipped as their bytes arrive. DATAGRAM (0x00) always goes to `datagrams` |
| `maxCapsuleLength` | `Int` (bytes) | 65 536 (64 KiB) | 0.3.0 | experimental | | longest capsule of a known type, 1..1 048 576; a longer one resets and stops the stream with `H3_MESSAGE_ERROR` |
| `maxDatagramLength` | `Int` (bytes) | 65 536 (64 KiB) | 0.3.0 | experimental | | longest DATAGRAM capsule, 1..1 048 576; a longer one is dropped without being buffered |
| `datagramFallback` | `Boolean` | `true` | 0.3.0 | experimental | | send datagrams as DATAGRAM capsules when HTTP/3 datagrams are unsupported (either side's `SETTINGS_H3_DATAGRAM` is 0, or the peer's SETTINGS have not arrived yet); a datagram too large for QUIC never falls back |
| `receiveQueue` | `Int` | 16 | 0.3.0 | experimental | | received capsules held for the collector, 1..4096; when full, reading the stream pauses |
| `sendQueue` | `Int` | 32 | 0.3.0 | experimental | | capsules waiting to be written, 1..4096; when full, `send` suspends and a fallback `trySendDatagram` answers `QueueFull` |
| `terminalTypes` | `Set<Long>` | empty | 0.3.0 | experimental | | among `knownTypes`, not DATAGRAM: a capsule of such a type must be the stream's last; any byte after it resets the stream with `H3_MESSAGE_ERROR` (WebTransport's WT_CLOSE_SESSION) |

### `UdpProxyConfig(…)`

`UdpProxyConfig(...)`, *experimental* (constructor parameters, immutable): how a `UdpProxy` serves CONNECT-UDP (RFC 9298);
a bad value throws `IllegalArgumentException` when the object is built. Guide:
[HTTP/3, CONNECT-UDP](http3.md#connect-udp-experimental); threats and limits: threat model 3.29.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `pathTemplate` | `String` | `ConnectUdp.WELL_KNOWN_PATH` | 0.3.0 | experimental | | a path and query URI Template with `target_host` and `target_port` once each: the path a request must have; another shape is answered 404, an invalid value 400 |
| `targetFilter` | `UdpTargetFilter` | `UdpTargetFilter.PublicOnly` | 0.3.0 | experimental | 🔒 | which resolved addresses and ports may be reached; a refusal is 403 with `destination_ip_prohibited`, before a socket is opened |
| `resolver` | `UdpProxyResolver` | `UdpProxyResolver.System` | 0.3.0 | experimental | | resolves a `target_host` that is a DNS name |
| `resolveTimeout` | `Duration` | 5 s | 0.3.0 | experimental | | a resolution that takes longer is answered 504 with `dns_timeout` |
| `idleTimeout` | `Duration` | 2 min | 0.3.0 | experimental | | at least 2 min: a tunnel without a datagram either way is closed, socket and stream (RFC 9298 section 3.1) |
| `linkMtu` | `Int` (bytes) | 1500 | 0.3.0 | experimental | | 1280..65 535; UDP payloads above `linkMtu - 28` (IPv4) or `- 48` (IPv6) are dropped rather than sent fragmented |
| `maxTunnels` | `Int` | 4096 | 0.3.0 | experimental | 🔒 | tunnels at once; one more is answered 503 with `connection_limit_reached` |
| `maxTunnelsPerClient` | `Int` | 64 | 0.3.0 | experimental | 🔒 | tunnels at once per client (an IPv4 address or an IPv6 `clientIpv6Prefix`); one more is answered 429 |
| `clientIpv6Prefix` | `Int` | 64 | 0.3.0 | experimental | 🔒 | 1..128: the prefix an IPv6 client is known by for its limits |
| `clientPackets` | `RateLimit` | `RateLimit(50000, 5000)` | 0.3.0 | experimental | 🔒 | UDP payloads per second all of a client's tunnels together send to targets, and the burst, on top of each tunnel's `packets` |
| `packets` | `RateLimit` | `RateLimit(20000, 2000)` | 0.3.0 | experimental | 🔒 | UDP payloads per second a tunnel sends to its target, and the burst; more are dropped |
| `unansweredLimit` | `Int` | 256 | 0.3.0 | experimental | 🔒 | payloads a client sends to a target before it answers once, counted across the client's tunnels; later ones are dropped until it does; 0 turns it off |
| `refuseOwnAddresses` | `Boolean` | `true` | 0.3.0 | experimental, delicate | 🔒 | refuse the proxy's own addresses as targets; 403 with `destination_ip_prohibited` |
| `requireCapsuleProtocolField` | `Boolean` | `true` | 0.3.0 | experimental | | a request without `capsule-protocol: ?1` is answered 400 |
| `proxyName` | `String` | `"proxy"` | 0.3.0 | experimental | | a Structured Field token: the proxy's name in the `proxy-status` of its refusals (RFC 9209) |
| `packetTooBig` | `Boolean` | `true` | 0.3.0 | experimental | | answer a target payload too large for the client's DATAGRAM frames with an ICMP Packet Too Big (RFC 9298 section 6.1) where the process may open a raw ICMP socket (Linux and Android with `CAP_NET_RAW`); without the privilege the payload is only dropped |
| `socketFactory` | `suspend (InetSocketAddress) -> DatagramIo` | `{ DatagramIo.open(it) }` | 0.3.0 | experimental | | opens a tunnel's UDP socket on a wildcard address of the target's family |
| `socketOpenTimeout` | `Duration` | 5 s | 0.3.0 | experimental | | a `socketFactory` call that takes longer is given up on: that family failed, the other is tried, else 502; `Duration.INFINITE` turns the bound off |

`RateLimit(perSecond, burst)` (*experimental*) is a token bucket: `perSecond` sustained, `burst` at once, both at least 1.

### `http2Settings { }`

`Http2Settings.Builder`, *experimental* (`http2Settings { }`, `Http2Settings.Default`, `toBuilder()`): the local side of an
HTTP/2 connection. The Ktor engines take it in `http2 { settings { } }`. Byte and stream counts are `Long`; `build()` refuses
a value its SETTINGS field cannot hold. Guide: [HTTP/2 on the client](client.md#http2-on-the-client),
[on the server](server.md#http2-on-the-server); limits against floods: threat model 3.23.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `headerTableSize` | `Long` (bytes) | 4096 | 0.3.0 | experimental | | `SETTINGS_HEADER_TABLE_SIZE`, 0..65 536: the HPACK dynamic table the peer may use towards us |
| `maxConcurrentStreams` | `Long` | 100 | 0.3.0 | experimental | 🔒 | `SETTINGS_MAX_CONCURRENT_STREAMS`, 0..2^31 - 1: streams the peer may have open towards us, and the most requests of one connection whose handlers run at once: a handler still counts after its stream ended or was reset, and a further request waits for one to finish |
| `initialStreamWindow` | `Long` (bytes) | 524 288 (512 KiB) | 0.3.0 | experimental | | `SETTINGS_INITIAL_WINDOW_SIZE`, 0..2^31 - 1: the receive window each stream starts with |
| `maxStreamWindow` | `Long` (bytes) | 6 291 456 (6 MiB) | 0.3.0 | experimental | | the largest a stream's receive window grows to while the application reads faster than the window |
| `initialConnectionWindow` | `Long` (bytes) | 786 432 (768 KiB) | 0.3.0 | experimental | | the connection's receive window, at least 65 535 |
| `maxConnectionWindow` | `Long` (bytes) | 15 728 640 (15 MiB) | 0.3.0 | experimental | | the largest the connection's receive window grows to, at most 2^31 - 1; on a client also the most content the responses of one connection hold unread before its other requests wait for credit |
| `maxFrameSize` | `Long` (bytes) | 16 384 | 0.3.0 | experimental | | `SETTINGS_MAX_FRAME_SIZE`, 16 384..16 777 215: the largest frame payload we accept |
| `maxFieldSectionSize` | `Long` (bytes) | 65 536 (64 KiB) | 0.3.0 | experimental | 🔒 | `SETTINGS_MAX_HEADER_LIST_SIZE`, 1..2^30 - 1: the largest field section we decode (name + value + 32 per field, as HTTP/3 counts its `maxFieldSectionSize`); a larger one fails only its stream, its compressed form is buffered up to twice this, beyond that the connection ends |
| `settingsAckTimeout` | `Duration` | 10 s | 0.3.0 | experimental | | how long our SETTINGS may go unacknowledged before the connection ends with `SETTINGS_TIMEOUT` |
| `maxHeaderBlockTime` | `Duration` | 10 s | 0.3.0 | experimental | 🔒 | how long one field block (HEADERS and its CONTINUATION frames) may take to arrive; the Ktor server bounds it by `requestHeaderTimeout` |

### `http2Settings { floodLimits { } }`

`Http2Settings.Builder.FloodLimits`, *experimental*: every limit ends the connection with `ENHANCE_YOUR_CALM` when the peer
passes it.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `maxContinuationFrames` | `Int` | 8 | 0.3.0 | experimental | 🔒 | CONTINUATION frames allowed in one field block; at most `FloodLimits.MAX_CONTINUATION_FRAMES`, 800 (100 times that) |
| `maxControlFramesQueued` | `Int` | 10 000 | 0.3.0 | experimental | 🔒 | control frames (SETTINGS and PING acknowledgements, RST_STREAM, WINDOW_UPDATE) queued for the peer; at most `FloodLimits.MAX_CONTROL_FRAMES_QUEUED`, 100 000 |
| `maxEmptyFrames` | `Int` | 100 | 0.3.0 | experimental | 🔒 | DATA frames in a row with no content and no END_STREAM; at most 10 000 (`MAX_EMPTY_FRAMES`) |
| `resets` | `RateLimit` | `RateLimit(33, 1000)` | 0.3.0 | experimental | 🔒 | a server's budget for the client's RST_STREAM frames (Rapid Reset): 33 a second, 1000 at once, as nghttp2; at most `FloodLimits.MAX_RESETS`, `RateLimit(3300, 100000)` (100 times that), above which it would no longer bound a flood |
| `glitches` | `RateLimit` | `RateLimit(330, 10000)` | 0.3.0 | experimental | 🔒 | the glitch budget (PRIORITY and PRIORITY_UPDATE beyond four for each request, unknown frame types, SETTINGS after the preface, empty DATA, an unanswered-data PING, every stream error the peer causes), as nghttp2; at most `FloodLimits.MAX_GLITCHES`, `RateLimit(33000, 1000000)` |

### ktor-network

`Socket.tls(config, context)` and `Socket.tlsServer(config, context)` take a `TlsConfig` of the matching role (and a
`CoroutineContext`, empty by default); everything else comes from the `TlsConfig`.

## System properties and environment variables

| Name | Kind | Default | What it does |
|---|---|---|---|
| `kuicksilver.ktor.versionCheck` | JVM / Android system property | checked | `false` skips the Ktor 3.6.x check of the engines ([stability](stability.md#ktor-versions)) |
| `kuicksilver.native.workdir` | JVM system property | `<java.io.tmpdir>/kuicksilver-native-<user>` | where `libksl` is extracted; must be a private directory of this user |
| `kuicksilver.native.path` 🔒 | JVM system property | unset | load `libksl` from this file, without the hash check |
| `kuicksilver.native.system` 🔒 | JVM system property | unset | `true` loads `ksl` with `System.loadLibrary`, without the hash check |
| `SSL_CERT_FILE`, `SSL_CERT_DIR` 🔒 | environment, Linux Kotlin/Native | unset | the CA store of `TrustConfig.Platform`; when set, they replace the distribution paths ([Linux trust store](tls.md#linux-trust-store)) |
| `SSLKEYLOGFILE` 🔒 | environment | | never read implicitly; `keylogFromEnvironment()` reads it on request. A `libksl` built against the system OpenSSL (Linux) refuses to load while it is set |

## Fixed limits

Not configurable, listed so you can plan around them:

| Limit | Value |
|---|---|
| Client endpoint's RTT memory | the last smoothed RTT (1 ms..10 s) of connections that ended on the endpoint's own socket, per server address and port, at most 256 addresses (least recently stored dropped); replaces `expert { initialRtt }` for the next connection to that address |
| PMTUD | base 1200 bytes, 20-byte steps, 3 probes per size, a new search every 10 minutes, a 60 s pause after a black hole unless one probe of the old size, sent once the peer answers again, gets through |
| Retry tokens | valid for 10 s |
| Glitch bucket | 1000 tokens, 33 back per second (QUIC and HTTP/3) |
| Connection ID rotation | every migration and every 10 000 1-RTT packets |
| Reassembly | 256 gaps per stream, 4096 per connection |
| qlog per connection | 64 MiB; after that the connection is not traced further; at most 4096 HTTP/3 events queued for the endpoint loop (more are dropped) |
| TCP client session cache | 384 sessions (six tickets for each of 64 origins) per Ktor client engine (one process-wide cache for `Socket.tls` and `TlsConnection.client`) |
| Alt-Svc | 8 alternatives per origin, 1000 origins; default `ma` 86 400 s; broken marks 5 min doubling up to 2 days |
| Ktor client race head start | 100 ms..2 s when derived from the RTT |
| Datagram slots of `QuicEndpoint` | 1500 bytes (hence the `pathMtu { maxReceive }` ceiling) |
| Portable JVM socket buffers | 8 MiB send and receive |
| QUIC per-address warning | at most one line every 5 minutes per endpoint |

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
