<!--
Copyright 2026 The Kuicksilver Authors
SPDX-License-Identifier: Apache-2.0
-->

# Troubleshooting

**What this page is for.** It lists the symptoms you may see with Kuicksilver (an exception, a log line, a counter that does
not move), what causes each one and what to do about it.

**Before you start**

- Words such as origin, alternative, route or race: the [glossary](glossary.md).
- Have the exact text or code of the failure: the exception type and message, the log line, or the counter name.
- Know the module you use (QUIC, HTTP/3, the Ktor client or server) and its version. The entries describe 0.3.0 behaviour;
  some entries name the release that changed the behaviour ("since 0.2.1", "since 0.3.0"); the CHANGELOG lists every change.
- A logger or a counter helps more than guessing; [Getting more information](#getting-more-information) shows how to turn them on.

**How to use this page.** Search the page for the exact text, or find it in [Find your symptom](#find-your-symptom); the
table sends you to the entry. Every option named here is listed with its default in the
[configuration reference](configuration.md).

Symptoms you may see with Kuicksilver, what causes them and what to do. Names of types, options and messages are the
ones in the code; a message shown as `"…"` is the exception's or log line's text with the variable parts in angle
brackets. Every option is listed with its default in the [configuration reference](configuration.md).

Start with [Getting more information](#getting-more-information): most questions are answered faster by a log line, a
counter or a qlog trace than by guessing.

## Find your symptom

Search this page for the exact text or code you see; the table sends you to the entry.

| What you see | Entry |
|---|---|
| `"Handshake timeout after 10s"`, `ConnectionLost.Timeout` with `TimeoutKind.Handshake`, `fallback = HandshakeTimeout` | [handshake timeout](#connect-fails-with-handshake-timeout-after-10s) |
| `ConnectionLost.ServerConnectionIdChanged`, `fallback = ServerConnectionIdChanged`; HTTP/3 to an msquic server (IIS, Kestrel on Windows) works on the first connection and falls back to TCP on resumed ones | [msquic servers](#msquic-servers-and-a-large-clienthello) |
| `TransportClosed(code = 0x02)`, `CONNECTION_REFUSED`, `fallback = Refused` | [CONNECTION_REFUSED](#connect-fails-at-once-with-transportclosedcode--0x02) and [refusals and limits](#connections-are-refused-or-dropped) |
| `TlsException.Verify`, `VerifyReason.UnknownIssuer`, TLS alert 48 (`TransportClosed(code = 0x0130)`), alerts 42, 45 | [certificate errors](#the-handshake-fails-with-a-certificate-error) |
| `no_application_protocol`, TLS alert 120 (`TransportClosed(code = 0x0178)`), `the server chose ALPN`, `ALPN h3 required` | [ALPN mismatch](#the-handshake-fails-with-an-alpn-mismatch) |
| `"Idle timeout after 30s"`, `StatelessReset`, `ApplicationClosed` | [connections that end](#connections-that-end) |
| `ConnectionLost.ZeroRttRejected`, `StreamError.EarlyDataRejected`, `fallback = ZeroRttRejected` | [0-RTT is rejected](#0-rtt-is-rejected) |
| `NoViablePath` with "is the unspecified address" | [connecting to 0.0.0.0](#connecting-to-0000-or--fails) |
| `NoViablePath` with "is an IPv6 link-local address, which needs a zone" | [link-local addresses](#connecting-to-an-ipv6-link-local-address-fails) |
| `Http11RequiredException`, `fallback = H2Refused`, `Http2Exception` | [HTTP/2 failures](#calls-over-http2-fail-or-a-server-misbehaves-with-http2) |
| a Ktor client SSE session (`client.sse {}`, `serverSentEventsSession()`) that gets no events and ends without an error over HTTP/3 | [SSE sessions without events](#an-sse-session-gets-no-events-over-http3) |
| responses come over HTTP/2 or HTTP/1.1, never HTTP/3 | [another engine](#httpclient-uses-another-engine), then [the client never uses HTTP/3](#the-ktor-client-never-uses-http3-or-stops-using-it) |
| `response.kuicksilverDiagnostics` is `null` | [another engine](#httpclient-uses-another-engine) |
| `kuicksilverDiagnostics.fallback`, `ProtocolReason`, `FallbackReason` (every value) | [the client never uses HTTP/3](#the-ktor-client-never-uses-http3-or-stops-using-it) |
| `EndpointStats.connectionsRefused*`, `initialsDropped`, `statelessRateLimited` | [refusals and limits](#connections-are-refused-or-dropped) |
| `421 Misdirected Request` from the Ktor server, `"421 Misdirected Request for <host>: …"` in its debug log | [the server answers 421](#the-server-answers-421-misdirected-request) |
| `431 Request Header Fields Too Large` from the Ktor server, "The request head has more than <n> field lines" | [the server answers 431](#the-server-answers-431-request-header-fields-too-large) |
| a warning ending "it is not a trusted source of the PROXY protocol", `connectionRefused` with `PROXY protocol header`, a server behind a load balancer that resets every connection | [the PROXY protocol](#a-proxy-protocol-connector-resets-connections) |
| `QuicStalledException`, `fallback = QuicStalled`, `"HTTP/3 connection stalled"` | [stalled HTTP/3 connections](#calls-fail-with-quicstalledexception-or-fall-back-with-quicstalled) |
| `ConnectTimeoutException` on the Ktor client | [requests wait and then fail](#requests-wait-and-then-fail-with-connecttimeoutexception) |
| `SocketTimeoutException` on the Ktor client without `HttpTimeout` (0.3.0), `Socket timeout has expired` | [calls fail with `SocketTimeoutException`](#calls-fail-with-sockettimeoutexception-after-10-s) |
| `PinMismatch(host=…, chain=[…])`, "tls { pins { add(…) } }: … is not a pin", "not a host pattern", "two sources of pins" | [certificate errors](#the-handshake-fails-with-a-certificate-error) and [pins refused](#tls--pins----is-refused) |
| `TrustConfig.fromPem` or `fromPemFile`: "holds no certificate", "holds a private key", "encrypted PEM block", "contains a private key" | [`fromPemFile` refuses the file](#trustconfigfrompemfile-refuses-the-file) |
| a failed Ktor client call: over QUIC or TCP? `kuicksilverDiagnostics` on the exception, `connectFailed`, `ConnectFailure` | [which transport failed](#a-ktor-client-call-failed-over-which-transport) |
| the client fails against a server with `protocol_version` or `handshake_failure` | [a server that speaks TLS 1.2 only](#the-client-cannot-connect-to-a-server-that-speaks-tls-12-only) |
| a TLS 1.2 client refused with `protocol_version` or `handshake_failure`, `kuicksilver.tls.versions` refused | [TLS 1.2 clients](#a-tls-12-client-cannot-connect-to-the-server) |
| `KslException.NativeLoad`, `Unavailable` | [native library](#kslexceptionnativeload-or-kslloaderavailability-is-unavailable) |
| `QuicException.DontFragmentUnavailable`, "QUIC not used: the UDP socket cannot set Don't Fragment", `fallback = QuicUnavailable` | [QUIC is not used without Don't Fragment](#quic-is-not-used-dontfragmentunavailable) |
| the server does not start: "<key> is not a Kuicksilver key", "<key> was replaced in 0.3.0 by <key>", "use off instead of 0" | [configuration keys refused](#the-server-refuses-to-start-with-a-key-of-applicationconf) |
| `IllegalArgumentException` "… is derived by the engine (…); remove it" | [derived options](#the-engine-refuses-an-option-is-derived-by-the-engine) |
| the engine does not start: "… must be …", "… are two sources of one identity: set one", "proxyProtocol { } needs at least one trusted source: trust(...)" | [configuration refused](#the-engine-refuses-its-configuration) |
| `TlsException.Config` "expected exactly one PKCS#8 PRIVATE KEY block" | [the private key is refused](#the-servers-private-key-is-refused) |
| clients get HTTP/2 where they got HTTP/1.1, WebSockets arrive over HTTP/2 | [HTTP/2 after upgrading](#http2-instead-of-http11-after-upgrading) |
| the warning "QUIC per-IP limit (<n>) reached for <address>; …" | [the per-IP limit](#quic-per-ip-limit-reached) |
| the client's warning "HTTP/3 to <origin> failed (<reason>); using TCP for <duration>. See response.kuicksilverDiagnostics" | [the client never uses HTTP/3](#the-ktor-client-never-uses-http3-or-stops-using-it) |
| the server's error "accepting ended, the listener is closed", "accepting ended by a cancellation not the server's", "accepting failed", "the TCP selector died"; one TCP port refuses connections while the others work; the client's error "the TCP selector died" | [a TCP connector stops accepting](#a-tcp-connector-stops-accepting) |
| `unrecognized_name`, `missing_extension` or `internal_error` from a server with an `sniSelector` | [SNI selector failures](#the-handshake-fails-with-unrecognized_name-missing_extension-or-internal_error-server-with-an-sniselector) |
| `TlsException.Protocol` (with `openSslCode`), `TlsException.AlertReceived` | [other TLS failures](#the-handshake-fails-with-tlsexceptionprotocol-or-alertreceived) |
| `wrong version number`, `packet length too long`, `http request`, `https proxy request`, `unexpected eof while reading`; "the peer does not speak TLS on this port", "a plain HTTP request on a TLS port" | [a peer that does not speak TLS](#a-peer-that-does-not-speak-tls-on-that-port) |
| `TlsException.Config`, `QuicClientConfig` or `QuicServerConfig` cannot be built | [configuration cannot be built](#quicclientconfig-or-quicserverconfig-cannot-be-built) |
| `"Idle timeout after 30s"` | [idle timeout](#idle-timeout-after-30s) |
| `StatelessReset`, `ApplicationClosed` | [stateless reset or application close](#statelessreset-or-applicationclosed) |
| `TransportClosed` with `PROTOCOL_VIOLATION`, `FRAME_ENCODING_ERROR` or another protocol error | [protocol errors](#transportclosed-with-a-protocol-error) |
| `PathValidationException`, `MigrationRefusedException` from `migrate` or `addPath` | [`migrate` throws](#migrate-throws-pathvalidationexception) |
| `NetworkMigrator` reports `Failed` or `SourceFailed` | [the migrator fails](#networkmigrator-reports-failed-or-sourcefailed) |
| `PathEvent.SocketLost` after an iOS app comes back from the background | [iOS socket lost](#patheventsocketlost-after-an-ios-app-comes-back) |
| transfers that stall over a VPN or tunnel | [MTU black hole](#transfers-stall-over-a-vpn-or-tunnel-mtu-black-hole) |
| throughput far below the link | [throughput](#throughput-is-far-below-the-link) |
| the accelerated socket (GSO/GRO, USO/URO) not used | [the accelerated socket](#the-accelerated-socket-is-not-used) |
| a QUIC-LB configuration refused | [QUIC-LB](#a-quic-lb-configuration-is-refused) |
| `UnsupportedOperationException` for `loops > 1`; datagrams lost with `loops > 1` on macOS or Windows | [`loops > 1`](#unsupportedoperationexception-for-loops--1) and [lost datagrams](#datagrams-lost-with-loops--1-on-macos-or-windows) |
| something that happens on one OS only: Windows, macOS and iOS, Android (ABIs, cleartext, R8, API 24 and 25) | [Windows](#windows), [macOS and iOS](#macos-and-ios), [Android](#android) |
| Linux on musl (Alpine), `NoLibraryForPlatform` | [musl and Alpine](#the-native-library-does-not-load-on-alpine-or-another-musl-linux) |
| the engine does not start: a Ktor version error | [Ktor version](#the-engine-fails-to-start-with-a-ktor-version-error) |
| QUIC misbehaves in production only | [QUIC in production](#quic-misbehaves-in-production) |
| requests go through a proxy, or not, unexpectedly; `ProxyException`, `ProxyTlsException` | [proxy selection](#requests-go-through-a-proxy-or-not-unexpectedly) and [`ProxyTlsException`](#requests-through-an-https-or-connect-udp-proxy-fail-with-proxytlsexception) |
| `H3Only` requests time out | [`H3Only` timeouts](#h3only-requests-time-out) |
| a chunked body fails with "Whitespace before the end of a chunk size line" | [chunk size lines](#a-chunked-body-fails-with-whitespace-before-the-end-of-a-chunk-size-line) |
| `RequestBodyConsumedException` | [`RequestBodyConsumedException`](#requestbodyconsumedexception) |
| the server serves HTTP/1.1 or HTTP/2 but no HTTP/3 | [no HTTP/3 from the server](#the-server-serves-http11-or-http2-but-no-http3) |
| any other exception type of Kuicksilver | [Exception types](#exception-types) |

## Getting more information

| Tool | How to turn it on | What it tells you |
|---|---|---|
| Logger | `quicEndpointConfig { observability { logger = KuicksilverLogger.platform(LogLevel.Debug) } }`; Ktor client and server `observability { logger = … }` (default: the platform's logger at `Warn`, `KuicksilverLogger.Default`; the Ktor server's default is its `environment.log`) | `Debug`: each connection's lifecycle (`"<client\|server> connection <id> opened, peer <address>"`, `"connection <id> handshake complete, ALPN <alpn>"`, `"connection <id> path changed (<reason>): <old> -> <new>"`, `"connection <id> closed[ before its handshake completed]: <reason>"`); `Info`: an endpoint shutting down or closing; `Warn`: degradations such as the fallback to the portable socket; `Error`: an endpoint loop that died, a task of it or code of yours that threw. Lines of `KuicksilverLogger.stderr(level)` start with `kuicksilver: <LEVEL>` |
| Connection listener | `quicEndpointConfig { observability { connectionListener } }` (Ktor client and server: `observability { connectionListener }`) | `onOpened`, `onHandshakeCompleted`, `onZeroRtt`, `onPathChanged`, `onPathsUpdated` (paths and their connection IDs, `ConnectionInfo.paths`) and `onClosed` with the `QuicException.ConnectionLost` reason |
| Endpoint counters | `QuicEndpoint.stats` / `Http3Endpoint.stats` (`EndpointStats`); Ktor server `engine.http3Stats` | refusals (`connectionsRefusedAcceptQueue`, `connectionsRefusedAdmission`, `connectionsRefusedLimits`, `connectionsRefusedShutdown`, `initialsDropped`), failed handshakes (`handshakesFailedTimeout`, `handshakesFailedTls`, `handshakesFailedOther`), 0-RTT, datagrams dropped at the socket or in a queue, path validations, failures the endpoint took itself (`uncaughtFailures`: a task of ours or code of yours, `sendFailures`, `listenerFailures`) |
| Connection counters | `QuicConnection.stats` (`ConnectionStats`) | `smoothedRtt`, `minRtt`, `cwnd`, `bytesInFlight`, `lostPackets`, `ptoCount`, `pathMtu`, `ecnState`, `datagramsDropped`, `datagramsDroppedSend`, `datagramsDroppedSocket`, `glitchTokensSpent`, `authenticationFailures`, `invalidResets` |
| qlog | `quicEndpointConfig { observability { qlog = AsyncQlogSink(DirectoryQlogSink(dir)) } }`; Ktor client and server `observability { qlog = … }`; on Android `qlogDirectory(context)` (API 26 and up) gives a sink in the app's cache directory | one `<odcid>_<client\|server>_<random>.sqlog` file (JSON-SEQ) per connection, in a directory only this user can change, readable with qvis; `ConnectionInfo.id` and the logger's `<id>` are the same original destination connection ID |
| Ktor client events | `engine { observability { eventListener = object : KuicksilverEventListener() { … } } }` | why a protocol was chosen (`protocolSelected` with a `ProtocolReason`), the race (`raceEnded`), `altSvcUsed`, `altSvcMarkedBroken`, `fallback`, `retry`, pool reuse, `connectFailed` (a TCP, proxy, TLS or QUIC setup that failed, with its address) |
| Ktor client diagnostics | `response.kuicksilverDiagnostics`, `exception.kuicksilverDiagnostics`; the engine logger at `Info` | per call: the protocol and `transport`, why not HTTP/3 (`FallbackReason`), the alternative, the race, the `connection` (QUIC: path, connection IDs, RTT, moves during the call; TCP: addresses, ALPN), the failed setups; one log line per such call |
| Ktor server events | `observability { eventListener = object : KuicksilverServerEventListener() { … } }` | connections per protocol, `tlsHandshakeFailed`, requests with their failure |
| Key log | `tlsConfig(…) { keylog = keylogFile(path) }` (`@DelicateKuicksilverApi`) | TLS secrets for Wireshark; see [Key logging is refused](#key-logging-is-refused) |

The logger (`KuicksilverLogger`, the engines' `observability { logger }`) and qlog are stable; the listeners, the Ktor
client's `kuicksilverDiagnostics` and the newer `EndpointStats` counters are experimental API (`@ExperimentalKuicksilverApi`,
see [stability](../stability.md)); `QuicConnection.stats` and the first `EndpointStats` counters are stable. None of it costs
anything per packet. Details: [QUIC: Observability](quic.md#observability),
[QUIC: qlog](quic.md#qlog), [Observability](observability.md).

A failed connection's cause is always a `QuicException`: `QuicConnection.closed` completes with it, and every waiting
call (`openBidi`, `acceptStream`, the stream channels, `sendDatagram`) fails with the same reason (on the JVM a copy may
carry the receiving stack). Look at its type and fields before its message.

## Connecting

### `connect` fails with "Handshake timeout after 10s"

`QuicException.ConnectionLost.Timeout` with `kind = TimeoutKind.Handshake`: nothing the handshake needed came back
within `QuicConfig.handshakeTimeout` (10 s).

**Which timeout fired.** A raw QUIC `connect` has one timer, `QuicConfig.handshakeTimeout`, which on a resumption also
covers the check of the remembered certificate chain before the first packet (the message says so when it did not finish
in time). The Ktor client has two for an
HTTP/3 setup, and the earlier one ends it: the connect timeout (`HttpTimeout`'s `connectTimeoutMillis`, else the engine's
`connectTimeout`, 10 s) and the QUIC handshake timer, which the engine sets to its own `connectTimeout` (since 0.3.0;
`http3 { quic { handshakeTimeout } }` is refused as derived). Either way the response's diagnostics say
`fallback = HandshakeTimeout`; `h3Failure` tells them apart: a `ConnectTimeoutException` is the connect timeout, a
`QuicException.ConnectionLost.Timeout` (`h3Failure=Timeout` in the engine's log line) is the handshake timer. In `H3Only`
mode the call fails with that exception itself. On the server, `EndpointStats.handshakesFailedTimeout` counts handshakes
its own `handshakeTimeout` ended (the Ktor server sets it with `http3 { quic { handshakeTimeout } }`).

**Finding the cause, in order.** Each step rules out a row of the table below:

1. Does TCP work to the same host and port (`curl -sI https://host:port/`)? If not, the host or the port is wrong, or the
   server is down: this is not a QUIC problem.
2. Does `curl --http3-only -sI https://host:port/` connect from the same network as the client? If it does, the problem is
   the client's network or its configuration (a VPN, a proxy, `http3 { enabled = false }`); if it does not, go on.
3. Does UDP reach the server? `sudo tcpdump -ni any udp port <port>` on the server, or `EndpointStats.datagramsReceived`
   (Ktor server: `engine.http3Stats`) while the client tries. Nothing arrives: a firewall, a security group, a missing
   UDP port mapping or load balancer listener (first row).
4. Initials arrive: are they refused or dropped? `connectionsRefusedLimits`, `initialsDropped` and `statelessRateLimited`
   growing point at the limits (second row, and source NAT below).
5. The server answers (`datagramsSent` grows, `tcpdump` shows packets going out): does the client get them? Compare the
   source address of the answers with the address the client sent to (reply addresses below), and look for a tunnel with
   a small MTU on the path.
6. The handshake starts and stalls: a qlog of both sides ([QUIC: qlog](quic.md#qlog)) shows where, for instance
   retransmitted Initials (loss) or a long pause after the server's certificate (the platform verifier).

| Cause | How to tell | Fix |
|---|---|---|
| UDP is blocked between client and server (corporate firewall, captive portal, a cloud security group open for TCP 443 only) | the server's `EndpointStats.datagramsReceived` does not move; TCP to the same port works; the Ktor client's `kuicksilverDiagnostics.fallback` is `HandshakeTimeout`, later `BrokenAlternative` | open UDP on the port ([Deploying the HTTP/3 server](deployment.md#firewalls-and-security-groups)); with the Ktor client use `Http3Discovery.Auto` or `Preferred`, which fall back to TCP ([The Ktor client never uses HTTP/3](#the-ktor-client-never-uses-http3-or-stops-using-it)) |
| The server refuses without an answer: `maxConnections` (10 000) or `maxConnectionsPerIp` (256) reached, with more clients than the stateless rate limits answer (each of the others fails at once with CONNECTION_REFUSED) | server `EndpointStats.connectionsRefusedLimits`, `statelessRateLimited` (Ktor server: `engine.http3Stats`) | raise the limits in `quicEndpointConfig { }` (Ktor server: `http3 { endpoint { maxConnections, maxConnectionsPerIp } }`) or spread the load |
| Wrong address or port, nothing listening | no server traffic at all; on Kotlin/Native a QUIC server needs the accelerated socket | check `QuicEndpoint.localAddress` on the server and the address the client resolved |
| Heavy loss on the first flight (radio links, a peer using `X25519MLKEM768`, whose first flights span two datagrams) | the qlog shows Initial retransmissions at 1 s, 2 s, 4 s | lower `quicConfig { expert { initialRtt } }` (default 333 ms, at most 10 s), see [QUIC: Configuration](quic.md#configuration); a client endpoint that already finished a connection to the same server address starts from its last smoothed RTT on its own |
| The client's platform verifier waits on slow OCSP or AIA fetches (`TrustConfig.Platform` on Apple and Windows) | the handshake stalls after the server's certificate arrives (qlog) | allow the verifier's network access, or verify against `AnchoredCa` |
| The server's answers leave from another address than the one the client sent to (a host with several addresses, a floating IP, a VIP for direct server return, with the portable socket or before 0.3.0) | `tcpdump` on the server shows answers whose source differs from the destination of the client's Initials; TCP to the same address works | bind the connector's `host` to that address, or use the accelerated socket ([Deploying: Reply addresses](deployment.md#reply-addresses)) |
| Many clients behind one source address (a source NAT, `kube-proxy` with `externalTrafficPolicy: Cluster`, a UDP proxy) hit the stateless answer limit, 8 per second per address | `statelessRateLimited` grows while Retry packets or refusals are due; only some clients fail | keep the client addresses (`externalTrafficPolicy: Local`), or raise `http3 { endpoint { expert { statelessPerAddressPerSecond } } }` (experimental) ([Deploying: Kubernetes](deployment.md#kubernetes)) |
| A tunnel or link on the path drops 1200-byte UDP datagrams (every client Initial datagram is at least 1200 bytes, RFC 9000 section 14.1) | small UDP gets through, `tcpdump` on the client shows Initials going out and nothing back, or the server sees none | fix the tunnel's MTU: QUIC cannot run below 1200 bytes; after the handshake a smaller path is [black-hole detection](#transfers-stall-over-a-vpn-or-tunnel-mtu-black-hole)'s case |
| The server's UDP port is closed and the network answers with ICMP unreachable | `tcpdump` on the client shows the ICMP answer | the server's listener ([The server serves HTTP/1.1 or HTTP/2 but no HTTP/3](#the-server-serves-http11-or-http2-but-no-http3)); Kuicksilver does not report ICMP yet, so the client waits for its timeout (`fallback = UdpUnreachable` is reserved for it) |

With `ConnectionLost.VersionNegotiation` instead ("version negotiation failed: server offers [<versions>], we support
[<versions>]") the server speaks none of `QuicConfig.versions`; add `VersionProfile.V2` or `V1` as the server expects.

### msquic servers and a large ClientHello

msquic servers (IIS, .NET Kestrel on Windows) with a ClientHello of 3 or more datagrams (resumption with ML-KEM and ECH
GREASE): QUIC fails per RFC 9000 section 7.3 (msquic#4905); requests go over TCP.

**Why.** Before its listener has the whole ClientHello, msquic acknowledges what it has from a provisional Source
Connection ID, the client's own Destination Connection ID; then it sends the ServerHello from a new one and names that one
in `initial_source_connection_id` (msquic#3762, #4905). RFC 9000 section 7.2 makes the client keep the first server SCID
and discard every later packet with another, and section 7.3 holds the server's transport parameter to that first SCID, so
the handshake cannot complete. The client does not wait for its handshake timeout: the first switched packet that decrypts
and carries handshake data ends the attempt at once, silently, with `QuicException.ConnectionLost.ServerConnectionIdChanged`
(about two round trips after the first Initial). quic-go, ngtcp2, quinn, picoquic, neqo and OpenSSL's client fail such a
handshake too (by their timeouts); until 0.3.0 Kuicksilver let it through.

**When.** A first connection's ClientHello (X25519MLKEM768) fits 2 datagrams, and msquic answers it whole. A resumed
connection's ClientHello adds the pre-shared key and a GREASE ECH extension sized like a real offer (RFC 9849 section
6.2.1), about 2.4 KB, which takes 3; a lost ClientHello datagram does it too. The Ktor client resumes QUIC connections only
with `http3 { earlyData { enabled = true } }`, so without it only a lost datagram makes this happen.

**What you see** with the Ktor client (`Auto`, `Preferred` or `http3 { hints }`):

- With `http3 { earlyData { enabled = true } }` (opt-in) the resumed connection is handed out at once and wins the race, and a GET
  goes early. The switched ServerHello ends it about two round trips in, and the call is served without waiting for a
  timeout, over TCP (`fallback = ServerConnectionIdChanged`, `h3Failure` the exception) or over a fresh full HTTP/3
  handshake when that wins. When the failed handshake offered resumption (`ServerConnectionIdChanged.resumptionOffered`),
  the alternative is not marked broken: the engine drops the host's session tickets and stops
  resuming to it (no 0-RTT) for 5 minutes, doubling at each new failure up to 2 days and forgotten when the network
  changes, so the next calls use HTTP/3 with full handshakes, whose ClientHello msquic answers. Before the early end such a
  call waited for min(handshakeTimeout, connectTimeout), 10 s by default.
- Without `earlyData` (a lost ClientHello datagram): the default race starts HTTP/3 first and TCP after a head start of
  1.5 × the smoothed RTT, clamped to 100 ms..2 s, so the call is served over TCP with little extra wait, as
  `fallback = ServerConnectionIdChanged` when QUIC failed first or `fallback = H3NotReady` with `h3Failure = null` when TCP
  won. A full handshake that fails so marks the alternative broken as any other failure does (5 minutes, doubling up to
  2 days): not resuming would change nothing there.
- `H3Only` fails the call with `ServerConnectionIdChanged` once the attempt ends; the raw QUIC API fails `connect` with it.

Interop: [msquic's provisional SCID](../spec/interop.md#msquics-provisional-scid-the-cells-expected-red-2026-11-21).

### `connect` fails at once with `TransportClosed(code = 0x02)`

"transport closed by Peer: code 0x2": the server refused with CONNECTION_REFUSED. A Kuicksilver server does that
statelessly when its accept queue is full (`QuicEndpointConfig.acceptQueue`, 128 connections waiting for `accept()`)
or while it shuts down (`QuicEndpoint.shutdown`, the Ktor server's `stop`). A handshake that completes into a full
queue is closed with the reason "accept queue full". The server counts them in `connectionsRefusedAcceptQueue` and
`connectionsRefusedShutdown`.

Fix on the server: accept faster (one coroutine per connection, `incomingConnections()`), or raise `acceptQueue` for
bursty arrivals. On the client, retry after a delay; during a shutdown, connect to another instance. The Kuicksilver Ktor
client does this by itself: the call falls back to TCP (`fallback = Refused`), the alternative is not marked
broken, and the next call tries HTTP/3 again ([Racing and fallback](client-http3.md#racing-and-fallback)).

### The handshake fails with a certificate error

The client closes with a TLS alert: `TransportClosed(code = 0x0100 + alert, initiator = Local)` whose `cause` is a
`TlsException.Verify` with a `reason: VerifyReason`; over TCP you get the `TlsException.Verify` itself (on the JVM a
`javax.net.ssl.SSLException`). The server sees `TransportClosed(initiator = Peer)` with a `TlsException.AlertReceived`
("TLS alert received from the peer: <description> (<code>)") and counts it in `handshakesFailedTls`.

Decide on `reason`, not on the message text ("certificate verification failed: <reason>", for example
`Expired` or `HostnameMismatch(expected=…, presented=[…])`). Since 0.3.0 the message adds, in parentheses, what the chain
shows and the usual fix: the leaf's DNS names ("leaf for <names>": at most three, then "…"; each cut to 64 characters,
any character that is not printable ASCII shown as `?`), how many certificates came ("<n> certificates presented"),
the leaf's validity window for `Expired` and `NotYetValid` ("leaf valid <from> to <to>", in UTC) and, for
`UnknownIssuer`, `HostnameMismatch`, `PinMismatch`, the date reasons and `NoCertificate`, the fix of the table below.
The `<reason>` before the parentheses is the reason's own text as it stands: the names of `HostnameMismatch` and the
text of `Custom` come unchanged from the certificate and the verifier.

| `VerifyReason` | Alert | Usual cause and fix |
|---|---|---|
| `UnknownIssuer` | 48 | the chain does not lead to a trusted root: a private CA without `TrustConfig.AnchoredCa`, a server that does not send its intermediates, the JVM's `cacerts` lacking a corporate root (the JVM verifier uses the JDK store, not the OS store). Also the fallback for platform failures without a better mapping |
| `HostnameMismatch(expected, presented)` | 42 | the certificate's names (`presented`) do not include `serverName`; connecting by IP literal to a certificate without that IP is the common case. Fix the name, or use `TrustConfig.ExpectedName` behind a proxy; the check cannot be disabled. With ECH: the server rejected the offered configuration, and its certificate does not cover that configuration's `public_name`, so its newer keys cannot be trusted; an outdated `tls { ech { configLists } }` entry does this: update or remove it ([Encrypted Client Hello](engine-tls.md#encrypted-client-hello-experimental)) |
| `PinMismatch(chainPins, host)` | 42 | no pin of the host's `tls { pins { } }` (or of `TrustConfig.Pinned`) matches the validated chain, or a `TrustConfig.Tofu` key changed; the message is `PinMismatch(host=<host>, chain=[<pins>])`: `host` is the request's host whose pins failed, `chainPins` what the chain has, leaf first, in the `sha256/` text. Under the default `PinScope.Leaf` only the leaf's pin counts, even when the chain also holds a pinned CA key (`scope = PinScope.AnyInValidatedChain` for OkHttp's rule). Rotate pins before rotating keys |
| `Expired`, `NotYetValid` | 45 | certificate dates, or a wrong device clock |
| `Revoked`, `UnknownRevocationStatus` | 44, 48 | the platform verifier's revocation policy (JVM PKIX, Apple, Windows soft-fail on the leaf) |
| `InvalidPurpose` | 43 | the key usage or extended key usage forbids TLS server (or client) authentication |
| `BadSignature`, `BadEncoding`, `NoCertificate` | 42 | a damaged chain, or a server that requires a client certificate the client did not configure (`identity`; the Ktor client's `tls { identity }`). The client then gets the server's alert, a `TlsException.AlertReceived` with `description` `certificate_required` and `code` 116 under TLS 1.3, whatever the timing: a call over HTTP/2 fails with `Http2Exception.ConnectionClosed` "the connection was lost: <cause>" (the alert as its cause), one over HTTP/1.1 with the `TlsException` itself, one over HTTP/3 with `TransportClosed(code = 0x0174)` whose `cause` is the alert |
| `CertificateTransparency` | 46 | Android's CT policy rejected the chain |
| `Custom(text)` | 46 | your `CertificateVerifier` or the platform said `text` |

Linux Kotlin/Native without a CA store (distroless or `scratch` images) fails earlier, when the client configuration
is built: `TlsException.Config` "invalid TLS configuration: <native message>", the native message being "ksl: no CA
certificates for TrustConfig.Platform; searched <paths>; install ca-certificates, set SSL_CERT_FILE or SSL_CERT_DIR, or
use AnchoredCa". When `SSL_CERT_FILE` or
`SSL_CERT_DIR` is set, only those are searched ([TLS: Linux trust store](tls.md#linux-trust-store)).

### The handshake fails with `TlsException.Protocol` or `AlertReceived`

`TlsException.Protocol` is a TLS failure that is neither a certificate nor a configuration problem: OpenSSL (or the
library's own TLS code) refused something in the handshake or a record. Its `openSslCode` is `(lib shl 16) or reason`
when OpenSSL gave one; the message carries OpenSSL's text. `TlsException.AlertReceived` means the peer sent a fatal
alert: the peer refused, and its own log says why. Common causes:

- No common cipher suite, group or signature algorithm: the client offers TLS 1.3, and TLS 1.2 only with ECDHE and AEAD
  suites ([a server that speaks TLS 1.2 only](#the-client-cannot-connect-to-a-server-that-speaks-tls-12-only)).
- Something between client and server that rewrites or cuts TLS (a middlebox, a proxy that is not a CONNECT proxy).
- A certificate or key the peer cannot use (a key type or curve it does not support).

Turn on the `Debug` logger and look at the handshake lines, or capture the handshake with key logging
([Getting more information](#getting-more-information)).

#### A peer that does not speak TLS on that port

Over TCP, when OpenSSL's text names only the record layer, the message adds in parentheses what it usually means
(0.3.0). `openSslCode` stays OpenSSL's: `openSslCode ushr 16` is 20 (the SSL library) and `openSslCode and 0xffff` the
reason below. Decide on the code, not on the text.

| OpenSSL's text (reason) | Hint in the message | Usual cause and fix |
|---|---|---|
| `wrong version number` (267), `packet length too long` (198) | "the peer does not speak TLS on this port: a plain HTTP or other non-TLS service, or a wrong port" | an `https://` URL for a plain-HTTP port, or a wrong port; on the client. Use `http://`, or the port that serves TLS |
| `http request` (156) | "a plain HTTP request on a TLS port: the client used http:// for an https:// port" | on the server: a client sent `GET`, `POST`, `HEAD` or `PUT` where a ClientHello belongs. The client must use `https://` |
| `https proxy request` (155) | "an HTTP proxy request on a TLS port: the client uses this server as its proxy" | on the server: a client sent `CONNECT`; its proxy setting names this server |
| `unexpected eof while reading` (294) | "the peer closed the connection without a TLS alert: a middlebox, or a service that does not speak TLS" | a firewall or middlebox that cuts TLS, or a service that closes on bytes it does not understand. A proxy in the path: see [proxy selection](#requests-go-through-a-proxy-or-not-unexpectedly) |

### The handshake fails with an ALPN mismatch

QUIC needs both sides to agree on an application protocol (RFC 9001 section 8.1). Without a common one the server
closes with the TLS alert `no_application_protocol` (120): the client sees `TransportClosed(code = 0x0178, initiator =
Peer)`, and the server counts it in `handshakesFailedTls`.

| Where | What you see | Cause and fix |
|---|---|---|
| Ktor client, `fallback = TlsFailure` | the HTTP/3 attempt fails, the call goes over TCP | the server does not speak `h3` on that UDP port (another QUIC service, an HTTP/3 proxy for other protocols, or a server without HTTP/3); the Ktor engines offer `h3` themselves, check what runs on the port |
| `Http3Endpoint.connect` with your own `TlsConfig` | `IllegalArgumentException` `"the TLS configuration must offer ALPN \"h3\""` | add `h3` to `TlsConfig.alpn` (also `Http3Endpoint.bind`: `"the server TLS configuration must offer ALPN \"h3\""`) |
| Raw `QuicEndpoint` against an HTTP/3 server | `no_application_protocol`, or the server closes with "ALPN h3 required" | the client's `TlsConfig.alpn` must list `h3`; an `alpn` that is empty is refused when the config is built |
| Server accepts the connection but closes it at once with "ALPN h3 required" | `Http3Endpoint.accept` only keeps connections that negotiated `h3` | your client offered another protocol; use `Http3Endpoint.connect` or add `h3` |
| `Http3Endpoint.connect` fails with `"the server chose ALPN \"<alpn>\", not \"h3\""` | the HTTP/3 session ends with `GENERAL_PROTOCOL_ERROR` when the server picked another protocol | the server's `TlsConfig.alpn` lists it ahead of `h3` for this client; the order is the server's preference |
| HTTP/3 to one name of a Kuicksilver server with an `sniSelector` | `no_application_protocol` for that name only, and no `Alt-Svc` on its TCP responses | the selector's answer for the name sets `alpn` without `h3`: the name is restricted to the protocols listed. Add `h3` to the list, or leave `alpn` out |
| HTTPS over TCP to one name of a Kuicksilver server with an `sniSelector` | `TlsException.AlertReceived` with `no_application_protocol` (120) for that name only | the selector's answer for the name sets `alpn = listOf("h3")`: the name is served over HTTP/3 only (TLS over TCP never negotiates `h3`). Add `h2` or `http/1.1` to the list |
| A Kuicksilver server answers a ClientHello with `decode_error` (50) | `TlsException.AlertReceived` with code 50 before the server's first flight | the ClientHello's ALPN extension is malformed (RFC 7301 section 3.1: an empty list, an empty name, or lengths that do not add up). Fix the client's ALPN encoding |
| A TLS client without ALPN (an old HTTP/1.1 client, `openssl s_client` without `-alpn`) to a Kuicksilver server | `no_application_protocol` (120) for some names only, or every name of a plain `TlsConfig` server | the protocols in effect for the name leave out the server's `alpnFallback` (`http/1.1` on the Ktor connector): a client without ALPN can only speak HTTP/1.1 (RFC 9113 section 3.3). Add `http/1.1` to the selector's answer (or to `alpn`), or have the client offer `h2` |
| Over TCP (Ktor client) | HTTP/1.1 where HTTP/2 was expected | the server did not pick `h2`: it is not offered by the server (`http2 { enabled = false }` on the Kuicksilver server; on by default since 0.3.0), or `http2 { enabled = false }` on the client |

### The handshake fails with `unrecognized_name`, `missing_extension` or `internal_error` (server with an `sniSelector`)

A server whose `TlsConfig` (or Ktor `tlsConnector`) has an `sniSelector` ends a handshake itself in three cases; a QUIC
client sees `TransportClosed(initiator = Peer)` with the code, a TCP client `TlsException.AlertReceived`:

| Code (QUIC) | Alert | Cause and fix |
|---|---|---|
| 0x0170 | `unrecognized_name` (112) | the selector answered `null` for the ClientHello's server name: it does not serve that name. Add it, or answer with a default identity |
| 0x016d | `missing_extension` (109) | the ClientHello had no server name (the client connected to an address), the selector answered `null` and the server has no `identity` of its own. Give the server one, answer `serverName == null` too, or connect by name |
| 0x0150 | `internal_error` (80) | QUIC only: the selector threw, or its override does not suit QUIC (an empty `alpn`). The client reads no detail; the server's failure carries the exception as its cause |

### Connections are refused or dropped

A server endpoint answers a new client in one of three ways: it accepts, it refuses with CONNECTION_REFUSED (0x2, the
client knows at once), or it drops the Initial silently (the client waits for its handshake timeout). The counters of
`QuicEndpoint.stats` / `Http3Endpoint.stats` (`EndpointStats`) tell which:

| Counter | The client sees | Cause | Action |
|---|---|---|---|
| `connectionsRefusedAcceptQueue` | `TransportClosed(code = 0x02)` | `acceptQueue` (128) handshaken connections wait for `accept()` | accept faster, or raise `acceptQueue` (Ktor server: `http3 { endpoint { acceptQueue } }`) |
| `connectionsRefusedShutdown` | `TransportClosed(code = 0x02)` | `QuicEndpoint.shutdown` (the Ktor server's `stop`) is running | connect to another instance; wait for the new one |
| `connectionsRefusedLimits` | `CONNECTION_REFUSED` (0x02); past the stateless rate limits nothing, then "Handshake timeout after 10s" | `maxConnections` (10 000) or `maxConnectionsPerIp` (256) reached (Ktor server: `http3 { endpoint { maxConnections, maxConnectionsPerIp } }`; the per-IP refusal logs a [warning](#quic-per-ip-limit-reached)) | raise the limit in `quicEndpointConfig { }` (Ktor server: [QUIC connection limits](deployment.md#quic-connection-limits)), or find the client that holds the connections; a NAT puts many users behind one IP |
| `initialsDropped` | nothing, then "Handshake timeout after 10s" (`CONNECTION_REFUSED` for a connection that could not be set up) | `expert { initialAdmissionQueue }` overflow, an Initial from a reflective source port (53, 123, 1900, 5353, 11211), the admission policy's `Drop`, or a connection that could not be set up (a closed `TlsIdentity`): the log has its warning | raise the queue, or fix what the warning's cause names |
| `connectionsRefusedAdmission` | nothing, or the `ConnectionAdmission` close code | your `ConnectionAdmission` said `Drop` or `Close(code)`, or the Ktor server is in `Drain` (it refuses new QUIC clients through its admission policy: `TransportClosed(code = 0x02)`); the default asks an unvalidated client for a Retry (it does not drop it) above 256 handshakes in flight or 8 MiB of handshake data | check the admission policy and its `maxInflightHandshakes` |
| `statelessRateLimited` | nothing | Retry, Version Negotiation, Stateless Reset or refusals withheld by `expert { statelessPerAddressPerSecond }` (8) or `expert { statelessTotalPerSecond }` (1000) | a flood or a scan; when real clients are hit, raise the limits in `quicEndpointConfig { expert { } }` (Ktor server: `http3 { endpoint { expert { } } }`, experimental), or better make clients reach the server from their own addresses ([Deploying: Kubernetes](deployment.md#kubernetes)) |
| `invalidTokens`, `retriesSent` | `INVALID_TOKEN` | a Retry token that expired, came from another address or had made its one connection already (the client moved, or a load balancer sent the second Initial to another server) | keep a client's packets on one server; see [Deploying](deployment.md) |

The Ktor engines have their own limits: the client waits for a free connection beyond `pool { maxConnections }` or
`pool { maxConnectionsPerRoute }` and fails with `ConnectTimeoutException` when the connect timeout runs out first ([requests wait and then fail](#requests-wait-and-then-fail-with-connecttimeoutexception)).

### `QuicClientConfig` or `QuicServerConfig` cannot be built

`TlsException.Config` from `build()` means the `TlsConfig` cannot carry QUIC (RFC 9001 section 4): "QUIC requires TLS
1.3 only", "QUIC requires a non-empty ALPN list" or "TLS_AES_128_CCM_8_SHA256 is not allowed in QUIC". A client without a reference identity fails with "a client needs serverName
(or ExpectedName) as the reference identifier". `IllegalArgumentException` from a builder names the value out of range,
for example "keepAlive must be at most 3/4 of maxIdleTimeout" or "expert { initialRtt } must be positive and at most 10 s".
Since 0.3.0 the connection ID length is the endpoint's alone (`quicEndpointConfig { connectionIdLength }`): the
endpoint gives it to its server's and its connections' `QuicConfig`, so the two cannot disagree any more.

## Connections that end

### "Idle timeout after 30s"

`ConnectionLost.Timeout` with `kind = TimeoutKind.Idle`: nothing arrived for the idle timeout both peers agreed on, the
smaller of our `QuicConfig.maxIdleTimeout` (30 s) and the peer's, never below 3 x PTO; `duration` is that value. No
CONNECTION_CLOSE is sent.

- **A quiet but wanted connection** (a push channel waiting for events): set `quicConfig { keepAlive }` to a PING interval
  of at most 3/4 of `maxIdleTimeout`, for example `keepAlive = 10.seconds`; PINGs then go out at least every half of the
  effective idle timeout, also when the peer's is shorter. A NAT on the path may forget an idle UDP mapping sooner than
  30 s; keep-alive covers that too.
- **The peer's timeout is shorter**: the effective value is the minimum; raise it on both sides, or keep the connection busy with `keepAlive`. The Ktor engines take it as
  `http3 { quic { maxIdleTimeout } }` (`kuicksilver.http3.quic.maxIdleTimeout` with `EngineMain`).
- **The peer vanished** (a server restarted without a Stateless Reset, a phone lost coverage): the timeout is the
  intended outcome. A client that follows networks ([Network changes](quic.md#network-changes)) survives a change of
  network instead.
- **A stalled sender**: if the application had data to send, check `QuicConnection.stats` (`cwnd`, `bytesInFlight`,
  `ptoCount`) and the qlog; report the trace if the connection stopped sending with credit available.

`maxConnectionLifetime` on the server endpoint ends connections deliberately: `TransportClosed(code = 0)` with the
reason "connection lifetime reached". Over HTTP/3 the connection gets GOAWAY at that age, and this close only ends what is
still running as long again after it (5 minutes at most). The Ktor client's `idleTimeout` (5 minutes) is a separate pool timer that closes
unused connections on the client side.

### `StatelessReset` or `ApplicationClosed`

- `ConnectionLost.StatelessReset` ("stateless reset received"): the peer lost the connection's state and could still
  prove it was the endpoint that issued the connection ID (RFC 9000 section 10.3), for example a peer that keeps its
  reset key across a restart. Reconnect. A Kuicksilver peer cannot do that after a restart, and neither can another
  instance behind a load balancer: reset tokens come from a key of the endpoint that issued the connection
  ([QUIC: Stateless reset](quic.md#stateless-reset)). Such an endpoint may answer with a Stateless Reset (only to a short-header packet whose
  connection ID has its format and loop index, or with QUIC-LB its configuration and server ID, and within its stateless rate limit), but its token does not match, so the client ignores it (counted in `ConnectionStats.invalidResets`), and the connection ends with
  "Idle timeout" instead ([Idle timeout](#idle-timeout-after-30s)). Behind a load balancer, keep each client on one instance
  ([Deploying the HTTP/3 server: Connection IDs and several instances](deployment.md#connection-ids-and-several-instances)),
  or let a QUIC-LB load balancer route by connection ID ([QUIC: Behind a load balancer](quic.md#behind-a-load-balancer)).
- `ConnectionLost.ApplicationClosed` ("application closed by <Local|Peer>: code <n> (<reason>)"): an application
  `close(code, reason)`. Over HTTP/3, `Http3Exception.fromQuic(e)` reads the code as an HTTP/3 error
  (`Http3Exception.Protocol` with an `Http3ErrorCode`, `H3_NO_ERROR` after a graceful GOAWAY).

### `TransportClosed` with a protocol error

"transport closed by <Local|Peer>: code 0x<code> (<reason>)". `code` is a `TransportError` (RFC 9000 section 20),
`frameType` the frame that triggered it (0 if none), `initiator` who detected it.

| Code | Typical reason | Meaning |
|---|---|---|
| 0x03 `FLOW_CONTROL_ERROR` | "data beyond the flow control limit: <end> > <limit>" | the peer sent beyond the window we granted: a peer bug |
| 0x04 `STREAM_LIMIT_ERROR` | "stream <id> exceeds the limit of <n>" | the peer opened more streams than `maxBidiStreams` / `maxUniStreams` allowed |
| 0x0a `PROTOCOL_VIOLATION` | "excessive peer activity (<frame types>)" | glitch protection: the peer kept sending frames that do no work ([QUIC: Glitch protection](quic.md#glitch-protection)); `glitchProtection = false` turns it off for a peer you trust |
| 0x0f `AEAD_LIMIT_REACHED` | "AEAD integrity limit reached", "AEAD confidentiality limit reached without a possible key update" | too many forged packets, or a peer that never allowed a key update |
| 0x0100 + alert | the TLS message | see [certificate errors](#the-handshake-fails-with-a-certificate-error) |

`ConnectionLost.Internal` is a bug, a `TofuStore` that failed to store a key, or a failing endpoint loop. The peer gets a
CONNECTION_CLOSE with `INTERNAL_ERROR` (0x01, reason "internal error"); the exception itself stays on your side. When the
loop itself died nothing is sent, and the peer sees an idle timeout. A loop that died is logged at `Error` ("endpoint <address> loop <n>: <what>; closing the
endpoint"). An exception that ended a single task of the loop does not end the endpoint: it is counted in
`EndpointStats.uncaughtFailures` and logged at `Error` with its stack trace ("endpoint <address> loop <n>: a task of the
loop failed and was dropped: <exception>"), at most one line a minute per loop. Please report either with the stack trace
of its `cause`.

The same counter and level also cover your own code that the library calls: a completion handler (`invokeOnCompletion` of a
`Deferred` of the library: `closed`, a stream's final sizes, `trailers`, `bodyReceived`) and the `cancel` of a request body
that is a channel of your own making. When one throws, the line says "endpoint <address> loop <n>: the application's own
code failed (a completion handler attached to a connection or a stream, or a request body's cancel): <exception>", at most
once a minute per loop whatever the line above did. The connection goes on. The fix is in the code its stack trace names.

### 0-RTT is rejected

- `StreamError.EarlyDataRejected` on a stream opened before the handshake completed: the server rejected 0-RTT, and the
  client reset every such stream (RFC 9001 section 4.6.2); nothing of it reached the server. Send it again on a new
  stream after `awaitHandshake()` (the HTTP/3 client does this itself for its early requests).
- `ConnectionLost.ZeroRttRejected` ("0-RTT rejected"): the server rejected 0-RTT and chose another ALPN than the ticket's,
  or the client asked for `EarlyDataState.Required` and got no 0-RTT. Retry on a new connection with `connectEarly` off
  or `Allowed`.
- 0-RTT never happens: the server needs `QuicServerConfig.acceptEarlyData = true` (Ktor server
  `http3 { earlyData { enabled = true } }`), the Ktor client `http3 { earlyData { enabled = true } }`; a server
  that asks for client certificates cannot accept 0-RTT (building a `QuicServerConfig` with `acceptEarlyData = true` and a
  `clientAuth` other than `None` throws `IllegalArgumentException` "acceptEarlyData cannot be combined with client
  certificates", and the Ktor server's start fails the same way); a ticket is single-use and lives in the endpoint (or Ktor engine) that received
  it, and a server whose configuration changed (ALPN, transport limits, HTTP/3 SETTINGS) refuses old tickets. The
  counters `zeroRttOffered`, `zeroRttAccepted` and `zeroRttRejected`, and `ConnectionListener.onZeroRtt`, show the
  outcome. When 0-RTT can help at all, and how to check it with the Ktor client: [0-RTT](zero-rtt.md).

## Migration and network changes

### `migrate` throws `PathValidationException`

`PathValidationException` is an `IllegalStateException` with a `reason: PathFailureReason`; the connection stays on
its old path and the new socket is closed.

| `reason` | Message | Cause and fix |
|---|---|---|
| `ValidationTimeout` | "path validation failed" | no `PATH_RESPONSE` within max(3 x PTO, 6 x `initialRtt`): the new network cannot reach the server (a captive portal, no route, UDP blocked there); or the server refused the move because the client moved too often in a short time (a Kuicksilver server permits three new addresses at once while the old path carries traffic, a fourth once it has been quiet for a PTO, then one per second): the connection stays where it was, and a retry succeeds within one to two seconds |
| `NoSpareConnectionId` | "path validation failed: no spare connection ID from the peer" | the network changed before the server's spare connection IDs arrived (right after the handshake) and none came in time; retry, which `NetworkMigrator` does on its own as soon as one arrives |

`migrate` and `addPath` also throw `IllegalStateException` for "only a client migrates (RFC 9000 section 9)",
"migration before the handshake is confirmed (RFC 9000 section 9)", "the peer advertised disable_active_migration"
(reconnect instead) and "at most 4 paths". When the active path fails and no other validated path remains, the
connection ends with `ConnectionLost.NoViablePath` ("no viable path"). The same reasons arrive as
`PathEvent.Failed.reason` and `ConnectionEvent.PathFailed.reason`.

### `NetworkMigrator` reports `Failed` or `SourceFailed`

`MigrationEvent.Failed(network, cause)`: the migration to `network` failed (the causes above, or `openIo` threw); the
connection stays where it was. `MigrationEvent.SourceFailed(cause)` is the last event: the network flow threw (on
Android, `TooManyRequestsException` when the app registers more than about 100 network callbacks; `followDefaultNetwork`
shares one callback per `ConnectivityManager` to avoid it). `NetworkLost` means no network for now; the connection
waits for its idle timeout. Android needs `ACCESS_NETWORK_STATE`, which the `kuicksilver-quic` AAR declares.

### `PathEvent.SocketLost` after an iOS app comes back

iOS reclaims the sockets of a suspended app; `sendmsg`/`recvmsg` then fail with `ENOTCONN`, `EBADF`, `EPIPE` or
`ENOTSOCK`, and a vanished interface with `ENETDOWN`, `ENETUNREACH` or `EHOSTUNREACH`. Kuicksilver turns these into
`SocketDefunctException`, stops using the socket and reports `PathEvent.SocketLost(path, cause)`; the connection is not
closed. Call `QuicConnection.rebind()` (or let `followDefaultNetwork` / `NetworkMigrator` do it). A client endpoint whose
own socket is gone refuses new connections with `SocketDefunctException` "the endpoint's socket is gone: bind a new
endpoint"; bind a new `QuicEndpoint`. The Ktor client engine does this by itself: it ends such a pooled connection (or
moves it, with `http3 { migration }`) and opens the next one from a new socket. A server endpoint's socket loss ends the endpoint. Details:
[QUIC: Suspended apps and lost sockets](quic.md#suspended-apps-and-lost-sockets).

## Throughput and packet size

### Transfers stall over a VPN or tunnel (MTU black hole)

DPLPMTUD raises the packet size above 1200 bytes only on sockets that set DF. A path that silently drops large packets
(a tunnel with a small MTU that does not send ICMP) is detected: three lost packets above 1200 bytes with none as large
delivered since, or two PTOs in a row while a large packet is unanswered, bring the connection back to 1200 and pause the
search for 60 s, unless one probe of the old size gets through once the peer answers again
([QUIC: Path MTU](quic.md#path-mtu)). Each drop costs a few round trips.

- Watch `ConnectionStats.pathMtu`, `ConnectionEvent.MtuUpdated` and the qlog.
- On a path you know is constrained, set `quicConfig { pathMtu { discovery = false } }` (stays at 1200) or lower
  `pathMtu { maxSend }` (1372 inside WireGuard; [QUIC: Tunnels and NAT paths](quic.md#tunnels-and-nat-paths-wireguard)).
- `pathMtu` stuck at 1200 on a healthy path means the socket has no DF: the portable socket is in use
  ([the accelerated socket is not used](#the-accelerated-socket-is-not-used)).

### Throughput is far below the link

- **Loss-based collapse** on lossy paths (radio, long-haul): try `quicConfig { congestionController = { Bbr() } }`
  (experimental; [QUIC: Choosing a congestion controller](quic.md#choosing-a-congestion-controller)).
- **Receive windows**: a slow reader keeps the initial windows (512 KiB per stream, 768 KiB per connection); they grow
  to `maxStreamWindow` (6 MiB) and `maxConnectionWindow` (15 MiB) only while the application reads a whole window in
  under four RTTs. A client that leaves responses unread stops the connection's other requests only once 15 MiB
  (`maxConnectionWindow`) are unread in all: read or cancel them. On a long fat path, raise `initialStreamWindow` / `initialConnectionWindow` and the maxima.
- **Send buffer**: `maxSendBuffer` (4 MiB) bounds unacknowledged data per connection; writers wait beyond it. The memory
  behind it follows: at most as much again is kept allocated once the data was acknowledged. A write
  takes no byte beyond the peer's flow-control credit (its MAX_STREAM_DATA for the stream, its MAX_DATA for the
  connection), so a peer that stops reading one stream (without STOP_SENDING) holds that stream's writer only, and a
  `flush()` of more than the peer's credit waits for the peer to read.
- **The socket refuses datagrams**: a rising `ConnectionStats.datagramsDroppedSocket` (or `EndpointStats.datagramsDroppedSocket`)
  means the host, not the network, loses them: the send buffer is full, or the system refuses single datagrams (a firewall,
  a missing route, a local address that left the host after a renumbering, a size above the MTU the system knows, which a
  few path MTU probes may meet). For a refusal other than the size the logger says at `Warn`, once per errno and
  socket (at most eight lines per socket): "the system refused to send a datagram on the UDP socket <address> (errno <n>)".
  One line need not concern every client: an ICMP error about a single peer can cause it too.
- **ECN**: `ConnectionStats.ecnState` is `Failed` when a path bleached or mangled marks; that is harmless, ECN is just off.

### Connecting to 0.0.0.0 or :: fails

`NoViablePath` with "the connect target ... is the unspecified address": `0.0.0.0` and `::` are what a server binds to listen on
every address of its host; they name no host to connect to (RFC 1122 section 3.2.1.3, RFC 4291 section 2.5.2). Connect to an
address of the server, `127.0.0.1` or `::1` when it runs on the same host. The usual way in is
`connect(server.localAddress)` with a server bound to `0.0.0.0`: take the port from it, not the address. `connect` ran into the
handshake timeout there before 0.3.0.

### Connecting to an IPv6 link-local address fails

`NoViablePath` with "the connect target ... is an IPv6 link-local address, which needs a zone (interface)": the accelerated
socket's addresses carry no zone, so it can neither send to `fe80::/10` nor answer it. `connect` ran into the handshake timeout
there before 0.3.0. Use a global, unique local (`fd00::/8`) or IPv4 address of the peer.

## Platforms

### The accelerated socket is not used

The accelerated `ksl` socket brings batching, ECN, DF (so PMTUD) and, on Linux, GSO/GRO. When it cannot open, an endpoint
on the JVM or Android uses the portable NIO socket: MTU 1200, no ECN marks read, one datagram per call. Kotlin/Native has
no such second socket: QUIC is not used there ([below](#quic-is-not-used-dontfragmentunavailable)).

- When a bind of the accelerated socket is refused, the logger says once per process at `Warn`: "accelerated UDP socket
  refused on <address> (<reason>); using the portable socket". The reason is the failing system call and its error
  ("<step>: <strerror>", on Windows "<step>: WSA error <n>"). A port that is in use is no such refusal: the bind fails
  with it, and a server on port 0 tries another pair of ports.
- When the one-time loopback probe fails, for example because a sandbox refuses every `bind`, the same once-per-process
  warning reads "accelerated UDP socket unavailable (<reason>); using the portable socket". Without a logger line (a
  `KuicksilverLogger.None` endpoint), tell by `QuicConnection.stats.pathMtu` staying at 1200 and `ecnState` never
  reaching `Capable`.
- A QUIC server on Kotlin/Native needs the accelerated socket; without it `bind` with a `server` throws
  `UnsupportedOperationException` ("a QUIC server on Kotlin/Native needs the accelerated ksl socket (Linux, Apple,
  Windows), which is unavailable here"), not `DontFragmentUnavailable`: the portable socket, client-only there (and
  without Don't Fragment), is not tried; the once-per-process warning then ends in "no QUIC server without it". An
  accelerated socket the system gave no DF (a seccomp filter) fails it with `QuicException.DontFragmentUnavailable`. In
  both cases the Ktor server serves HTTP/1.1 and HTTP/2 only, logging "HTTP/3 is not served on port <port>: <reason>"
  (`http3Status` names the exception). A UDP port in use fails the bind with the bind's own `IOException`, as on the
  JVM: a Ktor server on a fixed port fails its start, one on port 0 tries another TCP and UDP pair.

### QUIC is not used (`DontFragmentUnavailable`)

QUIC is used only on a UDP socket that sets the Don't Fragment bit (RFC 9000 section 14). Where it cannot,
`DatagramIo.open` and `QuicEndpoint.bind` throw `QuicException.DontFragmentUnavailable` ("QUIC not used: the UDP socket
cannot set Don't Fragment (RFC 9000 section 14) <on any traffic>: <why>"), a Ktor server serves HTTP/1.1 and HTTP/2 only
(`KuicksilverApplicationEngine.http3Status` says why), and the Ktor client sends the call over TCP at once
(`fallback = QuicUnavailable`). Where only one address family lacks it, nothing is sent to that family: the connection
ends with `TransportClosed` (NO_VIABLE_PATH) caused by the error, a server drops that family's Initials and a Ktor server
sends no `Alt-Svc` to its clients (`http3Status` names `notServedFamily`; `QuicEndpoint.noDontFragmentFamily`).

- The JVM without the `ksl` native library below JDK 19 (no `IP_DONTFRAGMENT`): load `ksl`
  ([native library](#kslexceptionnativeload-or-kslloaderavailability-is-unavailable)) or use JDK 19 or later. QUIC with
  kuicksilver's TLS needs `ksl` anyway.
- The system refuses both DF modes (probe and DO), for example a seccomp filter or a sandboxed network stack: allow
  `setsockopt` of `IP_MTU_DISCOVER` / `IPV6_MTU_DISCOVER`.
- Kotlin/Native when the accelerated socket cannot open: the portable `ktor-network` socket cannot set DF.
- Without `ksl` on Linux and Windows, an IPv6-bound dual-stack socket has no DF for IPv4-mapped traffic: IPv4
  destinations are refused, IPv6 works.

### A QUIC-LB configuration is refused

`QuicEndpointConfig.Builder.build()` refuses a `loadBalancer` whose `1 + serverId + nonceLength` differs from
`connectionIdLength` ("loadBalancer connection IDs are N bytes…"), a `connectionIdLength` below 8, an endpoint without a
server, and a plaintext configuration (no `key`) next to a `preferredAddress`. `updateLoadBalancer` throws
`IllegalStateException` on an endpoint built without `loadBalancer` (the Ktor engine: without `http3 { endpoint { loadBalancer } }`), and
`IllegalArgumentException` for another length, for a server ID this endpoint used in clear that is now encrypted, or the
other way round (draft-ietf-quic-load-balancers-21 section 9.7: give the encrypted configuration other server IDs), and for
a `configId` the current or previous configuration still holds with another key, server ID or nonce length ("configId N
still names the configuration before it": use another codepoint, or wait one more change). `EndpointStats.loadBalancerNoncesExhausted`
above 0, with the `Warn` line "QUIC-LB: the nonces of configuration … are spent", means the endpoint issues unroutable IDs:
roll out a configuration with a new key. `loadBalancerReservationFailures` above 0, with the `Warn` line "QUIC-LB: the nonce
reservation could not be stored", means `QuicLbNonceReservation.load` or `advance` threw (a full disk, say), or other processes moved the mark at every try:
fix the store; it is retried after a back-off. An `advance` that always answers false (a `load` that gives an old mark, say) ends
here too. `IllegalArgumentException` "every configuration with this key … must bring the same
nonceReservation" means two configurations of one key (or, in clear, one nonce length) disagree about the reservation. "this nonceReservation already keeps the nonce counter of another key or nonce length" means
the opposite, one reservation for two of them: give each key and nonce length its own instance and store. "QuicLbNonceReservation.load() gave …"
means the store answered a mark below 0, which was never stored: it is damaged, so repair it, or roll out a new key with a new store. "a plaintext configuration needs a nonceReservation" and "an encrypted configuration needs a nonceReservation too" mean a `QuicLbConfig` without a reservation:
no nonce may repeat across restarts (draft section 9.6), so give it a `QuicLbNonceReservation`. See [QUIC: Behind a load balancer](quic.md#behind-a-load-balancer).

### `UnsupportedOperationException` for `loops > 1`

Since 0.3.0 `loops > 1` runs on every platform: where the kernel does not balance `SO_REUSEPORT` sockets (macOS, iOS,
Windows) or with a custom `io`, the loops share one socket ([QUIC: Several loops on one port](quic.md#several-loops-on-one-port)).
`bind` still throws "loops > 1 needs the accelerated transport, which cannot serve ..." where the accelerated socket cannot
be used and no `io` is given; the message ends with the reason: the socket is unavailable in this process (a sandbox that
refuses `bind`, a platform without `ksl_udp`), the system grants it no Don't Fragment, or an older `libksl`
(`kuicksilver.native.path`) cannot open a Ktor connector's `0.0.0.0` for IPv4 alone (load the matching one). Otherwise use `loops = 1` there (Ktor server:
`http3 { endpoint { loops = 1 } }`), or several processes behind a QUIC-aware load balancer (a QUIC-LB one: [QUIC: Behind a load balancer](quic.md#behind-a-load-balancer))
([Deploying the HTTP/3 server: Connection IDs and several instances](deployment.md#connection-ids-and-several-instances)).

### Datagrams lost with `loops > 1` on macOS or Windows

`EndpointStats.datagramsDispatchDropped` above 0: a loop fell more than 512 datagrams behind the socket's receiver (more
loops than cores, a blocking call on the loop, a flood of one loop's connection IDs). Its peers retransmit; the other
loops are not held up. Use fewer loops than cores and keep blocking work off the endpoint's dispatchers.

### Windows

- The accelerated socket is Winsock with `SO_EXCLUSIVEADDRUSE`: a port another socket holds is refused, and one socket serves the
  port: `loops` above 1 share it ([Several loops on one port](quic.md#several-loops-on-one-port)). ECN needs a Windows that accepts `IP_ECN` (probed when the socket opens, verified on Windows 11); USO/URO are used where Windows grants them
  (`DatagramIo.capabilities` tells).
- A wildcard bind of a QUIC endpoint (`0.0.0.0` or `::`) is dual-stack; on a host without IPv6, `0.0.0.0` falls back to an
  IPv4 socket. A Ktor server connector on `0.0.0.0` takes IPv4 clients alone.
- `TrustConfig.Platform` verifies with CryptoAPI and the Windows root store, fetching missing intermediates through
  AIA; a revoked leaf is `Revoked`, an unknown revocation status is ignored.
- A server must be allowed through the Windows firewall for inbound UDP and TCP on its port
  ([Deploying the HTTP/3 server](deployment.md#firewalls-and-security-groups)).
- `keylogFile` on the JVM is refused (Windows has no POSIX permission view); on Kotlin/Native the file is only
  created ([key logging is refused](#key-logging-is-refused)).

### macOS and iOS

- **App Sandbox (macOS)**: a client needs `com.apple.security.network.client`, an app that accepts connections (a
  QUIC endpoint with `server`, the Ktor server) also `com.apple.security.network.server`. Test the signed, sandboxed
  build: a refused bind may only show as the [portable-socket symptoms](#the-accelerated-socket-is-not-used).
  [Publishing on the App Store](app-store.md#4-infoplist-and-entitlements) has the entitlement templates.
- **Local network (iOS 14+, macOS 15+)**: talking to LAN devices needs `NSLocalNetworkUsageDescription` (and
  `NSBonjourServices` for Bonjour); without it the system blocks the traffic. Loopback and Internet traffic need
  neither.
- **App Transport Security** does not apply to Kuicksilver's own sockets.
- One socket per port (several loops share it); no GSO/GRO on Darwin.
- See [iOS](ios.md#networking-rules-on-ios) for NAT64, backgrounding and the device checklist.

### Android

`INTERNET` (declared by the `kuicksilver-native` AAR) and `ACCESS_NETWORK_STATE` (by `kuicksilver-quic`, for
`followDefaultNetwork`) come with the libraries. Doze and app standby cut network access whatever Kuicksilver does; a
frozen background process reconnects when it runs again.

Code shrinking (R8, `isMinifyEnabled` or `optimization { enable = true }`): `libksl`'s `JNI_OnLoad` finds the natives
of `io.kuicksilver.native.KslNative` and the field `PacketBuffer.buffer` by name, so R8 must neither remove nor rename
them. The `kuicksilver-native` AAR carries these rules as `proguard.txt`, and R8 applies them without any setup (since
0.2.1; with 0.2.0 a minified release build failed to load the library, `KslLoader.availability()` answered
`Unavailable` with `LoadFailed`, while debug builds worked). A build that ignores consumer rules from dependencies
copies the `proguard.txt` of every `io.kuicksilver` AAR into its own rules, verbatim. As of 0.3.0 they are the two
blocks below (`kuicksilver-native`: the JNI names), the `ServiceLoader` rule further down (`kuicksilver-ktor-client`),
and four blocks that keep helpers out of R8's inlining, so that no loop Android 7 (API 24 and 25) can deoptimize into
a GC abort comes back ([ART 7 loops](../spec/art7-deopt-loops.md); they matter only there, not on the JVM):

```proguard
-keep,includedescriptorclasses class io.kuicksilver.native.KslNative {
    native <methods>;
}
-keep class io.kuicksilver.native.PacketBuffer {
    java.nio.ByteBuffer buffer;
}
```

The four Android 7 blocks (`kuicksilver-quic`, then `kuicksilver-ktor-client`):

```proguard
-keepclassmembers,allowobfuscation,allowshrinking class io.kuicksilver.quic.qlog.AsyncQlogSink {
    private void perform(...);
    private void closeLive(...);
}
-keepclassmembers,allowobfuscation,allowshrinking class io.kuicksilver.ktor.client.KuicksilverEngine {
    private *** takeAltSvcFrames();
    private *** learnAltSvcFrameBatch(...);
    private *** finishAltSvcFrames(...);
}
-keepclassmembers,allowobfuscation,allowshrinking class io.kuicksilver.ktor.client.EngineEvents {
    *** deliver(...);
}
-keepclassmembers,allowobfuscation,allowshrinking class io.kuicksilver.ktor.client.h3.H3PoolKt {
    *** h3FailureFacts(...);
    *** h3RequestMark(...);
}
```

A JVM application that shrinks its jar (ProGuard in a Compose Desktop release build, R8 for a server) needs the JNI and
`ServiceLoader` rules, not the Android 7 blocks. The `kuicksilver-native` jar carries them as `META-INF/proguard/kuicksilver-native.pro`, which R8 reads by
itself; with ProGuard, add the lines above to its configuration unless your setup applies rules embedded in jars.

The Ktor client engine is found by `HttpClient()` (without an engine argument) through `ServiceLoader`, which creates
`io.kuicksilver.ktor.client.KuicksilverEngineContainer` by name. The `kuicksilver-ktor-client` AAR and jar carry its keep
rule in the same way (`proguard.txt`, `META-INF/proguard/kuicksilver-ktor-client.pro`; since 0.2.1). Without it, a
shrunk JVM application lost the class and its `META-INF/services` entry, and `HttpClient()` picked another engine or
none. With ProGuard, or a build that ignores embedded rules, add:

```proguard
-keep class io.kuicksilver.ktor.client.KuicksilverEngineContainer {
    public <init>();
}
```

Other Android failures ([Android](android.md) has the setup):

- **`KslException.NativeLoad` because the system loader cannot find `libksl.so`** (`NoLibraryForPlatform`): the APK has no `libksl.so` for the
  device's ABI. The AAR ships `arm64-v8a`, `armeabi-v7a` and `x86_64`; there is none for 32-bit `x86` (use an `x86_64`
  or `arm64` emulator image), and an `abiFilters` or ABI split can drop a shipped one. `LoadFailed` on Android is any
  other `dlopen` failure, with its text (a library that needs another one that is missing, a damaged file).
- **An `http://` request fails** although the server answers: the app's Network Security Config does not permit
  cleartext to that host (with `targetSdk` 28 and up nothing is permitted by default). Permit the host in the Network
  Security Config, or use `https://`.
- **A user-installed CA (a debugging proxy's) is not trusted:** Android trusts user CAs only where the Network Security
  Config says so, typically in `<debug-overrides>`, and only with the default `TrustConfig.Platform`; another
  `TrustConfig` ignores the Network Security Config.
- **A native abort in the GC on Android 7.0 or 7.1** (ART's log says it tried to mark an object not contained by any
  space) in a debug build:
  ART 7 deoptimizes loops of the debug dex that the release dex does not have. Test API 24 and 25 with a release build
  ([Android: Android 7.0 and 7.1](android.md#android-70-and-71-api-24-and-25)); report an abort that a release build
  shows.

## Native library

### The native library does not load on Alpine or another musl Linux

The JVM jar's Linux libraries are built against glibc 2.17 (manylinux2014); musl is not supported, so on Alpine the
library is not found or does not load (`NoLibraryForPlatform`, or `NativeLoad` with a linker error). Use a glibc base
image (Debian or Ubuntu slim, Red Hat UBI, distroless `java` images) ([Platforms](../stability.md#platforms)).

### `KslException.NativeLoad` or `KslLoader.availability()` is `Unavailable`

Check once at startup with `KslLoader.isAvailable()` / `availability()` (experimental) instead of catching the
exception from the first connection. `NativeUnavailableReason`:

| Reason | Message (in `KslException.NativeLoad`, "cannot load libksl for <platform>/<classifier>: <reason>") | Fix |
|---|---|---|
| `NoLibraryForPlatform` | "resource META-INF/native/<name> not on the classpath" | the JVM jar has no library for this OS and CPU (see [stability: Platforms](../stability.md#platforms)); musl (Alpine) is not supported |
| `LoadFailed` | the `UnsatisfiedLinkError` text "…; if the work directory is mounted noexec set -Dkuicksilver.native.workdir" | the extraction directory (`<java.io.tmpdir>/kuicksilver-native-<user>`) is `noexec`: point `-Dkuicksilver.native.workdir` at an executable directory you own |
| `LoadFailed` | "Native Library <file> already loaded in another classloader" | two class loaders of one JVM (two web applications, two plugins) load the same file through `-Dkuicksilver.native.path` or `-Dkuicksilver.native.system=true`, which the JVM allows one of them only: leave the property out, then each takes a copy of its own from the jar, or put `kuicksilver-native` in a class loader they share |
| `IntegrityMismatch` | "work directory <dir> is a symbolic link / is not a directory / is owned by <owner>, not by this user / keeps group/other permissions … / cannot be read: …; set -Dkuicksilver.native.workdir to a directory only you own" (a `-Dkuicksilver.native.workdir`; the default directory is replaced by a new private one instead, with a warning), or "sha256 mismatch for <file>: resource was tampered with or corrupted", "duplicate native resources with different content on the classpath" | use a private directory; remove the second, different copy of `kuicksilver-native` from the classpath (two Kuicksilver versions) |
| `AbiMismatch` | `KslException.AbiMismatch` "ksl ABI <n> in the native library, <m> expected" | the native library belongs to another Kuicksilver release, usually through `-Dkuicksilver.native.path` or `-Dkuicksilver.native.system=true`; use the library of the same version ([stability](../stability.md#the-native-library-abi-ksl)) |

`KslException.Version` ("OpenSSL <found> found, OpenSSL 3.5+ (not 4.x) required") and `KslException.MissingSymbol`
appear only with a library built against a system OpenSSL, as does `KslException.NativeLoad` "SSLKEYLOGFILE is set and
the system libssl may honour it; unset it (keylog)": such a library refuses to load while `SSLKEYLOGFILE` is set. The outcome of the first load attempt is cached for the
process: fix the cause and restart.

The loader also logs warnings, and loads anyway. They go to the `System.Logger` named `io.kuicksilver.native` at
`WARNING`: with no logging setup that is `java.util.logging`, which prints them on standard error; an application whose
logging framework provides a `System.LoggerFinder` (for example through an SLF4J or Log4j bridge) gets them there:

- "native library work directory <dir>: <parent> is writable by others without the sticky bit / is writable by its
  group without the sticky bit / belongs to <owner>, not to this user or root, so another user could replace the library
  before it is loaded": a directory above `<java.io.tmpdir>/kuicksilver-native-<user>` lets another user rename the work
  directory, and neither `$XDG_RUNTIME_DIR` nor the user's cache directory could be used instead (a Kubernetes `emptyDir`
  mounted at `/tmp` is world-writable without the sticky bit). Set `-Dkuicksilver.native.workdir` to a directory below
  ones only you or root can write to; on a volume no other user's process can reach the warning is harmless.
- "work directory <dir> is a symbolic link … ; this process uses the new private directory <dir> instead": the default
  directory exists but is not usable (another user created it, or it is a link); a new private directory for this
  process is used. It is removed at exit, or on Windows, where a loaded library cannot be deleted, by a later start
  (directories `kuicksilver-native-<user>-*` of this user untouched for ten minutes; never below a directory
  another user could rename them in, and on Linux without following a link). Remove the old directory if you
  created it yourself.
- "work directory <dir> is owned by <owner>, not by this user; another user may be able to replace the library" (or "is a
  junction", "keeps group/other permissions for <names>"): Windows, a `-Dkuicksilver.native.workdir` that is not private
  to this user. Point it at a directory of your own.

## Exception types

Every exception type of Kuicksilver, and where this page or the guides cover it. All of them but `KslException`'s
`KslException` (a `RuntimeException`), `MigrationRefusedException` and `PathValidationException` (both
`IllegalStateException`s) are `IOException`s.

| Type | What it means | Entry |
|---|---|---|
| `TlsException.Verify`, `.Config`, `.Protocol`, `.AlertReceived` | the certificate check, a TLS configuration, a TLS protocol failure, the peer's alert | [certificate errors](#the-handshake-fails-with-a-certificate-error), [configuration](#quicclientconfig-or-quicserverconfig-cannot-be-built), [other TLS failures](#the-handshake-fails-with-tlsexceptionprotocol-or-alertreceived) |
| `TlsException.EchRejected` | the server rejected Encrypted Client Hello; its `retryConfigs` are for one retry on a new connection | [Encrypted Client Hello](engine-tls.md#encrypted-client-hello-experimental) |
| `PacketProtectionException` | a QUIC packet whose authentication tag did not verify; the transport discards the packet (`PacketProtection.kt`), an application never sees it | none needed |
| `QuicException.ConnectionLost`, `TransportClosed`, `StatelessReset`, `ApplicationClosed` | the connection ended | [Connections that end](#connections-that-end) |
| `QuicException.Stopped` | the peer sent STOP_SENDING on a stream (`code` is its application code), or this side stopped reading | [QUIC](quic.md) |
| `QuicException.DatagramTooLarge`, `DatagramUnsupported` | `sendDatagram` above `maxDatagramSize`, or on a connection where one side turned datagrams off | [QUIC](quic.md) |
| `QuicException.EndpointClosing` | `connect` or `accept` after the endpoint's `close()` | [QUIC](quic.md) |
| `QuicException.DontFragmentUnavailable`, `QuicStalledException` | QUIC unusable on this socket; a stalled connection | [Don't Fragment](#quic-is-not-used-dontfragmentunavailable), [stalled](#calls-fail-with-quicstalledexception-or-fall-back-with-quicstalled) |
| `MigrationRefusedException`, `PathValidationException` | a new path refused before anything was sent; a path that did not validate | [`migrate` throws](#migrate-throws-pathvalidationexception) |
| `Http3Exception.RequestNotProcessed` | the server did not process the request (GOAWAY, H3_REQUEST_REJECTED), or, with `neverSent`, nothing of it was sent (the connection was idle past its timeout or dropped by the server before the request opened a stream, an Extended CONNECT or WebTransport session on a connection that ended before the server's SETTINGS or the CONNECT); safe to send again on a new connection | [HTTP/3](http3.md) |
| `Http3Exception.MessageError` | a malformed message: the stream was reset with H3_MESSAGE_ERROR, the connection lives on | [HTTP/3](http3.md) |
| `Http3Exception.Qpack`, `Settings`, `ConnectRejected` | a QPACK error (the connection closes); a setting the operation needs is missing; an Extended CONNECT answered with a non-2xx `status` | [HTTP/3](http3.md) |
| `Http2Exception`, `Http11RequiredException` | HTTP/2 failures | [HTTP/2 failures](#calls-over-http2-fail-or-a-server-misbehaves-with-http2) |
| `WebTransportException.SessionClosed` | the session is over (either side closed it, its CONNECT stream ended, or the connection was lost); `session.closed` says how | [Realtime: WebTransport](realtime.md) |
| `WebTransportException.StreamReset`, `StreamStopped` | the peer reset a stream or asked to stop sending; `code` is null for a code outside the WebTransport range or above 255 on draft-02 | [Realtime: WebTransport](realtime.md) |
| `WebTransportException.Alpn`, `ConnectionFull`, `FlowControl`, `Timeout` | the server chose a protocol not offered; no room for one more session on the connection (another connection can take it); the peer broke flow control; a handshake step had no answer within ten seconds | [Realtime: WebTransport](realtime.md) |
| `ConnectionEndedException` (`PeerClosed`, `PeerUnresponsive`, `LocalClose`) | the TCP connection under an HTTP/1.1 or HTTP/2 exchange ended, and who ended it | [Who ended the connection](observability.md#who-ended-the-connection) |
| `WebSocketFrameCutException` | a WebSocket's writer stopped inside a frame (a cancelled session): the connection or stream is reset; over TLS and HTTP/1.1 it ends with `internal_error` or `close_notify` behind the cut frame | [Realtime](realtime.md) |
| `ProxyException`, `ProxyTlsException` | a proxy refused or failed the connection (`replyCode`: the SOCKS5 reply or the CONNECT status); TLS to an `https://` proxy failed | [proxies](#requests-go-through-a-proxy-or-not-unexpectedly) |
| `KslException.NativeLoad`; `KslError` | the native library did not load; `KslError` is the native error snapshot an exception's message is built from | [native library](#kslexceptionnativeload-or-kslloaderavailability-is-unavailable) |

## Ktor engines

### The engine fails to start with a Ktor version error

`IllegalStateException`: "Kuicksilver's Ktor engines support Ktor 3.6.x, but <artifact> <version> is on the classpath.
…". Creating `HttpClient(Kuicksilver)` checks `ktor-client-core`, `ktor-http-cio`, `ktor-network`, `ktor-io` and
`ktor-websockets`; starting the server checks `ktor-server-core`, `ktor-http-cio`, `ktor-network` and `ktor-io`. Align every `io.ktor` dependency to 3.6.x, best with
`platform("io.ktor:ktor-bom:3.6.<patch>")`, and look for a library that pulls a newer Ktor
(`./gradlew dependencies`). `-Dkuicksilver.ktor.versionCheck=false` skips the check at your own risk
([Ktor: Supported Ktor versions](ktor.md#supported-ktor-versions)). On Android this error never appears: the check
cannot read a version from dex classes, and a wrong Ktor shows up later as `NoSuchMethodError` or
another linkage error; hold Ktor at 3.6.x in the build instead (same section).

### The server refuses to start with a key of application.conf

Since 0.3.0 every key under `kuicksilver.` must be one `EngineMain` knows: a key is the path of its option in the
server's DSL (`kuicksilver.http3.endpoint.maxConnections` is `http3 { endpoint { maxConnections } }`), and the list of
keys is in the [configuration reference](configuration.md#hocon-keys). Anything else stops the start with an
`IllegalArgumentException` that names the key, instead of leaving a misspelt option at its default without a word:

- "<key> was replaced in 0.3.0 by <key>": a key of 0.2.x or of an earlier 0.3.0 snapshot. Rename it as the message says
  (the whole table is in [Migrating from 0.2.x](configuration.md#migrating-from-02x)); the old key is never read, there
  are no aliases. The 0.2.x switch `kuicksilver.http3 = true` gets "kuicksilver.http3 = true|false was replaced in 0.3.0
  by kuicksilver.http3.enabled": HOCON cannot hold `kuicksilver.http3` as a value and as a block at once, so it is
  `kuicksilver.http3.enabled` now (or `kuicksilver.http3 { enabled = true }`). If one file has both, HOCON keeps the
  later definition, so search the file for the old line.
- "<key> is not a Kuicksilver key[; did you mean <key>?]": a misspelt or invented key; the hint is the closest known
  key (a renamed key or a known one within three edits, or the known key with the same last name). An `application.conf`
  among the application's resources is loaded with the JVM's system properties laid over it, so a `-Dkuicksilver.…` that
  is neither a key nor one of the library's
  [system properties](configuration.md#system-properties-and-environment-variables) is refused there as well.
- "<key> is a system property of the JVM, not a key of the configuration: start the JVM with -D<key>=...": one of the
  library's system properties (`kuicksilver.native.workdir`, say) stands in the file or in `-P:`, where nothing reads it.
- "<key>: use off instead of 0": "none" or "no limit" is `off` for the keys that have one (`tls.reloadInterval`,
  `http2.repeatOffenderPenalty`, `http3.endpoint.maxConnectionsPerIp`, `http3.quic.maxIdleTimeout`,
  `http3.quic.keepAlive`, `tcp.maxConnectionsPerIp`); `0` there was "off" for some keys in 0.2.x and is refused.

`application.yaml` takes the same keys and fails the same way. Keys of your own belong outside `kuicksilver.`.

### The engine refuses an option: "is derived by the engine"

`IllegalArgumentException` "<block> is derived by the engine (<reason>); remove it", when the client engine is created
or the server starts: the block sets an option whose value follows from another one, which the engine sets itself
(since 0.3.0). Remove the assignment; the reason in parentheses says where the value comes from.

| Engine | Derived option | Its source |
|---|---|---|
| client | `http3 { quic { handshakeTimeout } }` | the engine's `connectTimeout` |
| client and server | `http3 { quic { expert { resetStreamAt } } }` | on for WebTransport |
| client and server | `http3 { quic { expert { cancelErrorCode } } }` | HTTP/3 resets streams with its own codes |
| client and server | `http3 { settings { enableConnectProtocol } }` | on for WebSockets and WebTransport (the server: and CONNECT-UDP) |
| client and server | `http3 { settings { h3Datagram } }` | follows the QUIC datagrams |
| client | `http3 { settings { webTransport { enabled, maxSessions } } }` | `http3 { webTransport { } }`; the per-session limits `initialMaxStreamsBidi`, `initialMaxStreamsUni` and `initialMaxData` stay the client's to set here |
| server | `http3 { settings { webTransport { } } }` | `http3 { webTransport { } }` |
| client and server | `http3 { settings { earlyData } }` | the server's `http3 { earlyData { policy } }`; the client's 0-RTT is `http3 { earlyData { enabled } }` |

The client also refuses `http3 { enabled = false }` together with `discovery = Http3Discovery.H3Only` ("http3 {
discovery = H3Only } needs http3 { enabled }: with HTTP/3 off no request could be sent").

### The engine refuses its configuration

A value out of range fails as soon as it is assigned in the DSL (or, from `application.conf`, when the server starts), and
a combination of options when the client engine is created or the server starts, with an `IllegalArgumentException` that names the option by its block path and says what it takes:
"tcp { maxConnectionsPerIp } must be at least 1, or null (off)", "tls { reloadInterval } must be at least 1 second, or
null". The ranges are in the [configuration reference](configuration.md). Two refusals are about combinations:

- "tls { identity } and tls { pemFiles(...) } are two sources of one identity: set one", and the same for
  `tls { clientTrust }` and `tls { clientCaFile(...) }` ("are two sources of one trust: set one"): keep the one you
  mean. `pemFiles` with `reloadInterval` is the one that picks up renewed files.
- "proxyProtocol { } needs at least one trusted source: trust(...)": a connector that reads the PROXY protocol must
  name the load balancers allowed to send it ([Behind a proxy or load balancer](server-proxies.md#proxy-protocol)).
- "socketTimeout must be at least 1 ms or null (none)": the client's `engine { socketTimeout }`; `null` turns it off.
- The client's pins: [`tls { pins { } }` is refused](#tls--pins----is-refused).

### `tls { pins { } }` is refused

The client's per-host pins are checked when they are added (`add`) and when the client engine is created, each with an
`IllegalArgumentException`:

- "<pin> is a sha1/ pin, which is not supported": OkHttp also takes SHA-1 pins; use the
  `sha256/` pin of the same key (OkHttp's pin failure message prints both).
- "… is not a pin: expected sha256/ and the base64 of 32 bytes": a pin with another prefix, damaged base64 or the wrong
  length.
- "… not a host pattern: …", the reason after it: a non-ASCII name (write its A-labels, `xn--…`), an `xn--` label that is
  not valid Punycode, a `*` anywhere but a leading `*.` or `**.`, a wildcard in front of an IP literal, or a name the TLS
  layer would not take as a server name (an empty label, a label over 63 characters, `_`, a hyphen first or last, a last
  label of digits only, an IPv6 zone).
- "… needs at least one pin": `add` without pins.
- "<block> and <block> are two sources of pins": use `pins { }` for pins per host,
  or `Pinned` for every host of the client, not both. The same for `proxies { tls { } }`.
- "<block> cannot be combined with trust = <trust>": pins never sit on `TrustConfig.Tofu` or `TrustConfig.Custom`
  (also inside `ExpectedName`), which decide alone (ADR-0011).

With pins configured, a request whose host the TLS layer cannot take as a server name (`https://127.1/`, `2130706433`, a
name with `_`) fails with `TlsException.Config` ("invalid host name …" and the like) instead of going unpinned: pins fail
closed, never open. (A non-ASCII host is refused with an `IOException` with or without pins.) The zone of an IPv6 address
does not count: `https://[fe80::1%25en0]/` meets the pins of `fe80::1`.

### `TrustConfig.fromPemFile` refuses the file

`TrustConfig.fromPem(text)` and `fromPemFile(path)` take CA certificates (`-----BEGIN CERTIFICATE-----` blocks) only:

| Message | Meaning and fix |
|---|---|
| `TlsException.Config` "… holds no certificate (-----BEGIN CERTIFICATE-----): only "X509 CRL" blocks" (or "no PEM block at all") | the file has other blocks, or is DER (binary): convert with `openssl x509 -inform der -in ca.der -out ca.pem` |
| `TlsException.Config` "<what> holds a private key; a trust anchor is a CA certificate" | a key instead of (or next to) the certificate: pass the CA's certificate; a key never goes into a client |
| `TlsException.Config` "… holds an encrypted PEM block (a password-protected key); …" | an `ENCRYPTED PRIVATE KEY` or a legacy key with `Proc-Type: 4,ENCRYPTED`: the same mistake, password-protected |
| `IOException` "<path> contains <kind> private key; it must hold <what> only" (kind "a" or "an encrypted"; what "CA certificates") | the same from a file, refused before the library makes a `String` of it |
| `IOException` "<path> is larger than 1048576 bytes" | a CA file is a few KiB; a larger one is not a CA bundle |
| `TlsException.Config` "malformed PEM: …", "malformed certificate DER", "unterminated PEM block CERTIFICATE", each ending in "(CERTIFICATE block N)" | a damaged or cut file; N (from 1) is the block to look at |
| `TlsException.Config` "malformed certificate DER: <count> after the certificate …" (count "1 byte", "2 bytes"; the block named as above) | a block holds more than one DER certificate (bytes appended after it, two certificates base64-encoded as one): give each certificate its own block |
| `TlsException.Config` "invalid TLS configuration: …" with "ksl: bad certificate chain: empty, an entry not exactly one DER certificate, or bad framing" or "ksl: bad roots: an entry not exactly one DER certificate, or bad framing" | the same for certificates handed over as `Certificate(der)`, found when a context takes them: each `der` must be exactly one certificate |

A client with your CA fails on every public host with `UnknownIssuer`: the CA replaces the platform's roots
([Your own CA](engine-tls.md#your-own-ca)).

### The server's private key is refused

`TlsException.Config` "expected exactly one PKCS#8 PRIVATE KEY block" when the server starts, from `tls { pemFiles(…) }`,
`TlsIdentity.fromPem` or the `kuicksilver.tls.privateKey` key: the key file is not an unencrypted PKCS#8 key. Its first
line must be `-----BEGIN PRIVATE KEY-----`. A key in the older formats (`BEGIN EC PRIVATE KEY`, `BEGIN RSA PRIVATE KEY`)
converts once, without a passphrase on the result:

```sh
openssl pkcs8 -topk8 -nocrypt -in key.pem -out privkey.pem
```

An encrypted key (`BEGIN ENCRYPTED PRIVATE KEY`) is not supported: decrypt it the same way, and protect the file with
its permissions instead. The same message comes when the file holds two keys.

### HTTP/2 instead of HTTP/1.1 after upgrading

Since 0.3.0 the server engine serves HTTP/2 on its TLS connectors by default: their ALPN offers `h2`, then `http/1.1`,
so every client that offers both (browsers, curl, OkHttp, the JDK's client, Kuicksilver's) gets HTTP/2 where 0.2 gave
it HTTP/1.1 ([HTTP/2 on the server](server.md#http2-on-the-server)). Plain connectors and h2c are unchanged. Signs
of it: `call.request.httpVersion` is `HTTP/2`, access logs and metrics show `h2`
(`HTTP_2_0` in `connectionOpened` of the server's event listener).

- To serve HTTP/1.1 alone again, for a middlebox or a client whose HTTP/2 is broken: `http2 { enabled = false }`
  (`kuicksilver.http2.enabled = false` with `EngineMain`).
- WebSockets come over HTTP/2 with it (RFC 8441, Extended CONNECT): a browser's `wss://` opens on its HTTP/2 connection
  to the origin. A proxy in front that does not know RFC 8441 breaks those WebSockets; turn them off with
  `webSockets { overHttp2 = false }` (`kuicksilver.webSockets.overHttp2 = false`), and they go over HTTP/1.1 again
  ([WebSockets over HTTP/2](realtime.md#websockets-over-http2)).
- A client without the certificate a server with `tls { clientAuth = ClientAuth.Required }` asks for sees the refusal
  differently over HTTP/2: the Ktor client's call fails with `Http2Exception.ConnectionClosed` carrying the TLS alert, where over HTTP/1.1 it failed with
  the `TlsException` itself.

### QUIC per-IP limit reached

The server logs "QUIC per-IP limit (<n>) reached for <address>; behind NAT or kube-proxy set …" (at `Warn`, the first
time and then at most once every 5 minutes per endpoint) when a client address already holds the most QUIC connections
one address may hold (256 by default) and a new client from it is refused: that client gets CONNECTION_REFUSED (0x02) and, if
it can, falls back to TCP at once. Behind a NAT, a carrier-grade NAT or Kubernetes `kube-proxy` with
`externalTrafficPolicy: Cluster` many clients share one address: raise the limit or turn it off with
`http3 { endpoint { maxConnectionsPerIp = null } }` (`kuicksilver.http3.endpoint.maxConnectionsPerIp = off`); where the
server sees real client addresses, keep it, since it stops one address from taking every connection slot
([Deploying: QUIC connection limits](deployment.md#quic-connection-limits)). `EndpointStats.connectionsRefusedLimits`
(Ktor server: `engine.http3Stats`) counts these refusals.

### `HttpClient()` uses another engine

Responses come over HTTP/2 or HTTP/1.1 and never HTTP/3, the engine logs nothing, and `response.kuicksilverDiagnostics`
is `null`: the request did not go through Kuicksilver. `HttpClient()` without an engine argument takes the engine Ktor
finds first, through `ServiceLoader` on the JVM and Android: OkHttp's and the Android engine (priority 1.0) come before
Kuicksilver (0.5), which comes before CIO (0.0); on Kotlin/Native Ktor's engine list decides. An app that has
`ktor-client-okhttp` or `ktor-client-android` among its dependencies, even only through another library, gets that
engine.

Pass the engine: `HttpClient(Kuicksilver)` (`io.kuicksilver.ktor.client.Kuicksilver`), everywhere a client is created,
including the clients of libraries that accept an `HttpClient`. To see which engine a client has, print
`client.engine`. A shrunk JVM application that lost Kuicksilver's `ServiceLoader` entry has the same symptom
([the keep rules](#android)).

### The Ktor client never uses HTTP/3, or stops using it

Go through these in order:

1. **Is it Kuicksilver?** `response.kuicksilverDiagnostics` is `null` for another engine: [`HttpClient()` uses another
   engine](#httpclient-uses-another-engine).
2. **Is it the first request to the host?** In the default `Auto` mode the first request goes over TCP and learns the
   server's `Alt-Svc`; the next one races HTTP/3 against the TCP connection already open, and HTTP/3 serves the requests
   once its connection is up. `fallback` is `NoAlternative`, then `H3NotReady`: both are normal.
3. **Does the server announce HTTP/3?** `curl -sI https://<host>/ | grep -i alt-svc` must show `h3=":<port>"`. A proxy or
   CDN in front may strip it; an alternative on an unprivileged port (1024 and up) is ignored for an origin on a
   privileged one ([Discovery and Alt-Svc](client-http3.md#discovery-and-alt-svc)).
4. **Does a proxy apply?** `fallback = Proxy`: HTTP/3 never goes through an HTTP or SOCKS proxy (an emulator's or a
   debugging proxy's settings count) ([proxies](#requests-go-through-a-proxy-or-not-unexpectedly)).
5. **Does UDP get through?** `fallback = HandshakeTimeout`, later `BrokenAlternative`: a firewall, VPN or security group
   blocks UDP to the port. `curl --http3-only https://<host>/` from the same network tells.

Every response says why: `response.kuicksilverDiagnostics?.fallback` is a `FallbackReason` (`HandshakeTimeout` when UDP
is blocked, `NoAlternative` without `Alt-Svc`, `BrokenAlternative`, `TlsFailure`, ...), with what to check for each in
the `FallbackReason` table below; with
`engine { observability { logger = KuicksilverLogger.platform(LogLevel.Info) } }` the engine logs one line per call that
HTTP/3 could have served and did not (at `observability { protocolChoiceLogLevel }`, `Info` by default, which the
default logger at `Warn` leaves out; `engine { observability { protocolChoiceLogLevel = LogLevel.Warn } }` instead
logs those lines at `Warn`, so the default logger shows them). An origin whose responses advertise no HTTP/3 gets one line of its own, on its
first call: "<origin>: no usable HTTP/3 alternative, using <protocol>" means the server sends no `Alt-Svc`, while
a line with `HandshakeTimeout` or `marked broken` means it announces HTTP/3 and the client cannot reach it. The
first time an alternative is marked broken on a network the engine also logs one warning that the default logger shows:
"HTTP/3 to <origin> failed (<reason>); using TCP for <duration>. See response.kuicksilverDiagnostics"; after it the
alternative is skipped for that long, and the next warning comes only after a network change. The event
listener tells the same story as it happens; check `KuicksilverEventListener.protocolSelected`'s `ProtocolReason`:

| Reason | Meaning and fix |
|---|---|
| `Configuration` | the configuration decided: `http3 { enabled = false }` sends the call over TCP; `discovery = Http3Discovery.H3Only` sends it over HTTP/3 (it is not a reason HTTP/3 was left out) |
| `NotSecure` | the URL is not `https` (or `wss`): HTTP/3 needs TLS |
| `Proxy` | a proxy applies to the URL: HTTP/3 never goes through one (QUIC is UDP); exempt the host from the proxy for HTTP/3 |
| `Http3Disabled` | `http3 { allowed }` returned false: check the remote configuration behind it |
| `NoAlternative` | `Auto` mode and the origin has not announced `h3` in `Alt-Svc` yet, or the entry expired; the first request always goes over TCP (HTTP/2 or HTTP/1.1). Use `http3 { hints }` or `Preferred` for origins you know speak HTTP/3, and `FileAltSvcStore` to keep alternatives across restarts |
| `BrokenAlternative` | HTTP/3 to this origin failed while TCP worked (UDP blocked, a QUIC error), so the alternative is skipped for 5 minutes, doubling per repeat up to 2 days; `altSvcMarkedBroken` reported it. Set `network { networkId }` so a network change forgets the marks |
| `Race` | the race went to TCP: QUIC did not finish within its head start (1.5 x the origin's smoothed RTT, 250 ms without history, 100 ms..2 s; `http3 { expert { raceHeadStart } }` overrides it), and (since 0.3.0) on a network where QUIC was never seen working TCP starts after 10 ms. The QUIC setup goes on and serves the next requests |
| `ExistingConnection` | an HTTP/3 connection to the origin was already open and carries the call |
| `WebSocket` | a WebSocket goes over TCP until the origin has an HTTP/3 connection that allows Extended CONNECT (RFC 9220): over an HTTP/2 connection of the origin that is open already and whose server allows Extended CONNECT (RFC 8441; `response.version` is `HTTP_2_0`), else over HTTP/1.1 |
| `Fallback` | HTTP/3 failed for this request and it is repeated over TCP; `fallback` says why ([the `FallbackReason` table](#the-ktor-client-never-uses-http3-or-stops-using-it)) |
| `HttpsRecord` | an endpoint of the origin's HTTPS record (`network { httpsRecords }`) that offers one transport only: TCP (its ALPN set has no `h3`), or HTTP/3 without TCP (`no-default-alpn`), so nothing raced |
| `AltSvcStoreFailed` | your `AltSvcStore` threw as the call read the origin's alternatives (the log has one Warn, "the Alt-Svc store threw while a request read or changed its alternatives"), or while the engine recorded the network (the log has one Warn, "the Alt-Svc store threw while it was recorded"): `Auto` calls go on without Alt-Svc until the store works (over TCP; with `network { httpsRecords }` to the endpoints of the origin's HTTPS records first; `FallbackReason` is `Configuration`); `H3Only`, `Preferred` and hinted calls and WebTransport sessions, which read no Alt-Svc, go on as usual. Fix the store |

`response.kuicksilverDiagnostics?.fallback` (`FallbackReason`, also `fallback=` in the engine's log line) names the cause
when a call that could have used HTTP/3 went over TCP; `null` when it went over HTTP/3. Every value:

| `FallbackReason` | Cause and action |
|---|---|
| `NotSecure` | an `http://` or `ws://` URL; HTTP/3 needs TLS |
| `Proxy` | a proxy applies; exempt the host for HTTP/3 |
| `Configuration` | `http3 { enabled = false }`; or your `AltSvcStore` threw as it was read or while the network was recorded (`ProtocolReason.AltSvcStoreFailed`, see the reasons above): fix the store |
| `Http3Disabled` | `http3 { allowed }` returned false |
| `NoAlternative` | `Auto` mode without `Alt-Svc` for the origin yet: the first call to an origin always goes over TCP; or the server sends none, a proxy strips it, or it names an unprivileged port for a privileged origin. See `http3 { hints }`, `Preferred`, `FileAltSvcStore` |
| `MisdirectedRequest` | the HTTP/3 alternative answered 421; it was dropped from the origin's alternatives (RFC 7838 section 6) and the call went over TCP. The server's virtual host does not cover this authority on that port |
| `BrokenAlternative` | HTTP/3 failed earlier on this network while TCP worked; skipped for 5 minutes, doubling |
| `WebSocket` | a WebSocket without an Extended CONNECT HTTP/3 connection |
| `HandshakeTimeout` | QUIC got no answer within the handshake or connect timeout: UDP to the port is blocked (a firewall, a VPN, a cloud security group open for TCP only), see [handshake timeout](#connect-fails-with-handshake-timeout-after-10s) |
| `UdpUnreachable` | not produced in 0.3.0; a blocked UDP port shows as `HandshakeTimeout` |
| `QuicUnavailable` | this host's UDP socket cannot set Don't Fragment, so QUIC is not used: [QUIC is not used without Don't Fragment](#quic-is-not-used-dontfragmentunavailable) |
| `H3NotReady` | TCP won the race before HTTP/3 answered; not a failure, the QUIC setup goes on |
| `Refused` | the server closed the connection during setup without a TLS alert, or version negotiation failed. CONNECTION_REFUSED (0x2: the server is draining, stopping or its accept queue is full) and INVALID_TOKEN (0xb: another instance sent the Retry) are transient, the next call tries HTTP/3 again ([refusals](#connections-are-refused-or-dropped)). Any other code marks the alternative broken |
| `TlsFailure` | a TLS alert or a local verification failure in the QUIC handshake: [certificate errors](#the-handshake-fails-with-a-certificate-error), [ALPN mismatch](#the-handshake-fails-with-an-alpn-mismatch) |
| `Http3Error` | the HTTP/3 connection failed as a whole: an HTTP/3 or QPACK error, a stateless reset, an idle timeout, no viable path |
| `ZeroRttRejected` | the server rejected 0-RTT: [0-RTT is rejected](#0-rtt-is-rejected) |
| `GoAway` | the server did not process the request (GOAWAY, `H3_REQUEST_REJECTED`) on any attempt |
| `StreamFailed` | one request stream failed (reset, malformed response) and the idempotent request was repeated over TCP |
| `Other` | any other HTTP/3 failure; `h3Failure` has the exception |
| `QuicStalled` | the HTTP/3 connection stopped carrying packets under the request (a network that cuts UDP flows): the connection was closed, the request went over TCP, and the alternative was marked broken if TCP worked meanwhile: [stalled HTTP/3 connections](#calls-fail-with-quicstalledexception-or-fall-back-with-quicstalled) |
| `H2Refused` | the server answered HTTP/2 with `HTTP_1_1_REQUIRED`: [HTTP/2 failures](#calls-over-http2-fail-or-a-server-misbehaves-with-http2) |
| `ServerConnectionIdChanged` | the server switched its Source Connection ID during the QUIC handshake (an msquic server given a ClientHello of 3 or more datagrams): this call went over TCP at once; after a resumed handshake the next ones use HTTP/3 without resumption (no 0-RTT) for a while, after a full one the alternative is marked broken: [msquic servers](#msquic-servers-and-a-large-clienthello) |

An alternative on an unprivileged port (1024 and up) is ignored for an origin on a privileged port, and only `h3`
alternatives over verified TLS count ([Discovery and Alt-Svc](client-http3.md#discovery-and-alt-svc)).

### QUIC misbehaves in production

When HTTP/3 causes trouble on some networks or after a release and you need it off before a fix ships, flip
`http3 { allowed }` from your remote configuration and, to drop the open connections at once, call
`client.closeHttp3Connections()`: requests go over TCP (HTTP/2 or HTTP/1.1) from the next one on, calls in flight finish, and switching
back needs no warm-up ([Turning HTTP/3 off remotely](client-http3.md#turning-http3-off-remotely)). Clients in
`H3Only` mode fail instead of using TCP. Before that, `response.kuicksilverDiagnostics` and a qlog trace
([Getting more information](#getting-more-information)) usually tell what goes wrong.

### Calls fail with `QuicStalledException`, or fall back with `QuicStalled`

The HTTP/3 connection under the call stopped carrying packets in both directions: its probe timeouts went unanswered and
nothing came back from the server for `http3 { stall { minSilence } }` (2 s), or a 0-RTT request got no answer at all ([Stalled
HTTP/3 connections](client-http3.md#stalled-http3-connections)). Networks that cut UDP flows do this: a firewall or NAT that
drops a UDP flow after its first packets or after a few seconds, a VPN, a captive portal. The engine drained the
connection and, when TCP reached the origin while it stayed silent, marked the alternative broken (5 minutes, doubling at
each new stall on this network; a network that was gone altogether marks nothing). An idempotent
request without a response yet went over TCP at once (`fallback = QuicStalled`); a POST, a streamed body, or a response
body under way waited `stall { abandonAfter }` (10 s) for the path to come back and then failed with `QuicStalledException`,
which the application may retry (the next call goes over TCP).

- One stall now and then is the detection working. Many on one network: QUIC does not work there; the broken mark
  already keeps the calls on TCP, and `network { networkId }` makes a new network start afresh.
- On a path with very long RTTs or long loss bursts, raise `stall { minSilence }` or `stall { probeTimeouts }`; for outages
  longer than 10 s that should not fail a POST (a slow handover), raise `stall { abandonAfter }`.
- A qlog trace (`observability { qlog }`) shows the probe timeouts (`pto_count`) and the silence.
- `http3 { stall { enabled = false } }` waits for the QUIC idle timeout instead, as before 0.3.0.

### Requests go through a proxy, or not, unexpectedly

Since 0.3.0 the Ktor client follows the platform's proxy settings by default (`proxies { resolver = ProxyResolvers.System }`), so a
request may go through a proxy you did not configure in code, over HTTP/1.1, or HTTP/2 inside the tunnel (`protocolSelected` reports
`ProtocolReason.Proxy`). Set `proxies { resolver = ProxyResolvers.None }` to connect directly, exempt the host in the
settings (`no_proxy`, the OS bypass list), or set `proxy` explicitly. On macOS, iOS and Windows a proxy
auto-configuration (a PAC URL or script, or WPAD) is run (on Apple platforms by the engine itself, on Windows by
WinHTTP), and a lookup waits for it at most 5 seconds; one that cannot be fetched or run in that time makes the engine
log one warning ("proxy auto-configuration (PAC or WPAD) script that could not be fetched or run") and those requests
use the next setting (on Windows the fixed proxy), else connect directly. On Windows, when automatic detection finds no
script, the engine logs that once at Info level instead ("detect the proxy automatically (WPAD), and no proxy
auto-configuration script was found"), as detection is on by default there: those requests use the fixed proxy setting,
if any, else connect directly, and detection runs again after 5 minutes.
Set `proxy` or a `proxies { resolver }` of your own to decide the route yourself.
A request that fails with `UnsupportedOperationException` ("the proxy URL's scheme is not supported") has a proxy
setting the engine cannot use, such as `socks4://`; it is never bypassed. The message does not name the scheme a proxy
URL from the environment gave: a user name before `://` reads as one.

### Requests through an `https://` or CONNECT-UDP proxy fail with `ProxyTlsException`

The TLS handshake with the proxy itself failed (over TCP to an `https://` proxy, over QUIC to a `proxies { connectUdp }` proxy);
the proxy processed nothing of the request. Its `cause` says why: a
`TlsException.Verify` whose `reason` is `HostnameMismatch` means the proxy's certificate does not name the proxy's host
as configured (an address where the certificate names a host, or the reverse; the origin's `ExpectedName` and pins do
not apply to the proxy), another reason that its chain is not trusted: the proxy's trust is the engine's `tls { trust }`
without pins unless `proxies { tls { trust = ... } }` says otherwise, so a proxy under a corporate CA needs that CA there.
An alert or a closed connection usually means the proxy does not speak TLS on that port (an `http://` proxy named as
`https://`); `AlertReceived` with certificate_required (116) means the proxy wants a client certificate, which only
`proxies { tls { identity = ... } }` gives (the engine's `tls { identity }` is the origin's). TLS 1.3 sends that alert
after the client's side of the handshake completed, so it can come while the CONNECT, the CONNECT-UDP request or, for
an `http://` origin through an `https://` proxy, the request itself (in the absolute form) is under way; it is still
this exception, and the call's answer. From a CONNECT-UDP proxy, no_application_protocol (120)
means that it does not offer `h3`. The QUIC hop to a CONNECT-UDP proxy is always TLS 1.3, whatever
`proxies { tls { versions } }` allows over TCP. A failure of the origin's TLS behind the proxy is a `TlsException`, not a `ProxyTlsException`.

### A Ktor client call failed: over which transport?

`e.kuicksilverDiagnostics` on the exception says it ([Why did this call fail?](observability.md#why-did-this-call-fail)):
`transport` is `Quic` or `Tcp`, `h3Failure` is HTTP/3's failure when TCP came after it, and `connectFailures` names each
setup that failed with its stage and address (a QUIC one also with `quicProgress`: `NoPacketReceived` is UDP blocked or
a silent server, `HandshakeStarted` a server that answered and then stopped), and a connect timeout as one failure per
attempt it cut short, or as `NameLookup`, `PoolWait` or `H2DialWait` when the time went to waiting before any address
was tried (`PoolWait`: raise `pool { maxConnectionsPerRoute }`, or find the calls holding the connections): a `TlsHandshake` failure with `TlsException.AlertReceived`
(`protocol_version` or `handshake_failure`) is a client set to TLS 1.3 only (`TlsVersions.Tls13`) or an ECH host (always
TLS 1.3) meeting a TLS 1.2 server, or a server that speaks neither TLS 1.2 with the client's suites nor TLS 1.3 ([a server
that speaks TLS 1.2 only](#the-client-cannot-connect-to-a-server-that-speaks-tls-12-only)); `TcpConnect` failures for every address mean nothing listens there or a
firewall rejects it; a `QuicHandshake` timeout is UDP blocked ([handshake timeout](#connect-fails-with-handshake-timeout-after-10s)).
It is null on a connection's failure met while reading a response body (the instance every request on the connection
gets carries no call's diagnostics) and on a cancellation; `callFailed` has the request's own diagnostics in its
attributes.

### `H3Only` requests time out

With `Http3Discovery.H3Only` there is no fallback: when UDP is blocked the call fails with Ktor's
`ConnectTimeoutException` (the engine's `connectTimeout`, 10 s, or `HttpTimeout`'s connect timeout) or the QUIC
`ConnectionLost.Timeout` ("Handshake timeout after 10s"), whichever comes first. Use `Preferred` where TCP must remain
possible.

### Requests wait and then fail with `ConnectTimeoutException`

HTTP/1.1 requests beyond `pool { maxConnectionsPerRoute }` (100) or `pool { maxConnections }` (1000) wait in FIFO order and share
the connect timeout. Over HTTP/2 a request waits only when every connection of its route is at the server's
SETTINGS_MAX_CONCURRENT_STREAMS and the route has no room for another connection. A pile-up usually means response bodies that are never read or closed, which keep their
connections. Read or cancel every body; raise the limits only for real concurrency. HTTP/3 requests instead wait for
the server's stream credit (MAX_STREAMS) until the request or socket timeout
([Connection pool](client.md#connection-pool)).

A WebSocket over HTTP/1.1 fails with `ConnectTimeoutException` ("The WebSocket was not connected within the connect
timeout") when the server accepted the connection but did not answer the opening handshake within the connect timeout.
WebSockets to one IP address connect one at a time (RFC 6455 section 4.1), so the next one to that address waited for
this one until then. That queue does not count against the connect timeout of the WebSockets in it: many WebSockets
started at once to one address connect one after another, bounded only by each call's request timeout (`HttpTimeout`)
or its cancellation.

### Calls fail with `SocketTimeoutException` after 10 s

Since 0.3.0 the client has a socket timeout of its own, `engine { socketTimeout }`, 10 s as OkHttp's read and write
timeouts: a call that makes no progress for that long, in either direction, fails with Ktor's `SocketTimeoutException`
("Socket timeout has expired [url=…, socket_timeout=…] ms"), also without `HttpTimeout`. A server that takes longer
than that before it answers, or pauses longer inside a body, needs a longer value:

- for every call, `engine { socketTimeout = 30.seconds }` (`null`: none);
- for one call, `timeout { socketTimeoutMillis = 60_000 }` on the request (with `HttpTimeout` installed or not), or
  `HttpTimeoutConfig.INFINITE_TIMEOUT_MS` for none: a long poll, a report that takes a minute to build.

A download or upload that keeps moving never trips it, however long it takes. WebSockets, SSE (Ktor's `SSE` plugin, and a
`text/event-stream` body the request's `Accept` asked for) and WebTransport sessions are left alone unless a per-request
`timeout { }` sets a value. `HttpTimeout`'s `socketTimeoutMillis` always wins over the engine's
([Timeouts](client.md#timeouts)). Over HTTP/3 a stall stops the timer and fails the call with `QuicStalledException` at
`stall { abandonAfter }` instead ([stalled HTTP/3 connections](#calls-fail-with-quicstalledexception-or-fall-back-with-quicstalled)).

Known issue of 0.3.0 snapshots: Ktor's `SSE` plugin received no events over HTTP/2 and HTTP/3 (the raw body arrived);
fixed in 0.3.0.

### The client cannot connect to a server that speaks TLS 1.2 only

The client offers TLS 1.2 and 1.3 by default, so a TLS 1.2 server works, unless:

- the client is set to TLS 1.3 only (`tls { versions = TlsVersions.Tls13 }`), or the host has an Encrypted Client Hello
  configuration (`tls { ech { } }`, or one from its HTTPS record), which makes its connections TLS 1.3 only: the server
  answers `protocol_version`. Allow TLS 1.2 again for a client that must reach it, or give that server a client of its
  own;
- the server offers only suites outside the client's TLS 1.2 profile (CBC suites, static RSA key exchange, finite-field
  DHE): the handshake fails with `handshake_failure`. Only the server's configuration fixes that; the profile is fixed
  ([TLS versions on the client](engine-tls.md#tls-versions-on-the-client)).

HTTP/3 needs TLS 1.3, so such a server is reached over TCP only.

### A TLS 1.2 client cannot connect to the server

A client without TLS 1.3 (an older Android or JDK, an embedded HTTP stack, some scanners) gets a `protocol_version`
alert: a TLS connector speaks TLS 1.3 only unless it allows TLS 1.2 with `tls { versions = TlsVersions.Tls12And13 }`, the
`EngineMain` key `kuicksilver.tls.versions = tls12And13`, or Ktor's `enabledProtocols = listOf("TLSv1.2", "TLSv1.3")`
([TLS 1.2 on the server](engine-tls.md#tls-12-on-the-server)). A TLS 1.2 client that still gets `handshake_failure` offers
none of the profile's suites (only CBC, SHA-1 or static RSA ones), offers only RSA suites to a server with an ECDSA
certificate, or leaves out Extended Master Secret: these are refused on purpose (RFC 9325 sections 3.5, 4.1 and 4.2).
At startup, "tls { versions } (kuicksilver.tls.versions) does not apply to <connector>: use ktor.security.ssl.enabledProtocols there"
means the option was set for a port Ktor's own `sslConnector` (`-sslPort`) serves: set `ktor.security.ssl.enabledProtocols` for that port instead (the other settings of `tls { }` that connector has
nothing for, `cipherSuites` or `sniSelector` for example, are refused the same way, each named in the message); and "the Kuicksilver engine serves
[TLSv1.3] or [TLSv1.2, TLSv1.3]" means `enabledProtocols` asked for TLS 1.2 alone or an older version.

### A chunked body fails with "Whitespace before the end of a chunk size line"

The peer wrote a chunk-size line with SP or HTAB right before its CRLF (`5 \r\n`). RFC 9112 section 7.1 allows
whitespace in that line only before the `;` of a chunk extension and around its `=`; since 0.3.0 both engines refuse
any other (the server with 400, the client by failing the response), because a recipient that reads such a line
otherwise than an intermediary is open to request smuggling. Fix the peer: it is out of the grammar, even where other
implementations tolerate it.

### `RequestBodyConsumedException`

(`H3BodyConsumed` before 0.3.0.) "421 Misdirected Request from the alternative, and the request body was already consumed": a streamed
`ReadChannelContent` body that HTTP/3 already read cannot be replayed on another connection. The same holds over HTTP/2
for a request the server did not process (GOAWAY, REFUSED_STREAM) or answered with HTTP_1_1_REQUIRED. Send bodies the
engine can replay (bytes, a `WriteChannelContent` writer) when such retries matter.

### Calls over HTTP/2 fail, or a server misbehaves with HTTP/2

The client offers HTTP/2 to every `https://` server over TCP since 0.3.0 ([HTTP/2 on the
client](client.md#http2-on-the-client)). A server or middlebox whose HTTP/2 is broken shows as `Http2Exception` failures
(`StreamReset`, `ConnectionClosed`, `MalformedMessage`) where HTTP/1.1 worked before. `engine { http2 { enabled = false } }`
offers only `http/1.1` again, as in 0.2; report the server's behaviour (with the `Http2Exception` and its code).

- A server that answers HTTP_1_1_REQUIRED is honoured: the route offers only `http/1.1` for 5 minutes, doubling up to
  2 days at each new refusal, and the request goes again over HTTP/1.1 when that is safe (idempotent with a body that
  can be sent again, or not processed). Otherwise, a POST say, the call fails with `Http11RequiredException`: send it
  again and it goes over HTTP/1.1. `ProtocolDiagnostics.fallback` is `H2Refused`
  for those calls, and the diagnostics line says `fallback=H2Refused` with the HTTP/3 reason as `h3Fallback=`.
- `Http2Exception.MalformedMessage`: the server's response broke RFC 9113 section 8 (a connection-specific field such as
  `transfer-encoding` or `connection`, an uppercase field name, a content-length that does not match the body). Fix the
  server; the engine does not accept such responses over HTTP/2.
- `Http2Exception.FieldSectionTooLarge`: the response's header fields exceed `http2 { settings { maxFieldSectionSize } }`
  (64 KiB); raise it only for a server you trust. When its message names the request, the request's fields
  exceed what the server allows, and it was not sent.
- `Http2Exception.ConnectionClosed` mentioning PING: `pingInterval` is set and the server did not answer a PING within
  it; raise the interval or leave it at `null` (no PINGs, the default).

### An SSE session gets no events over HTTP/3

A Ktor client before 0.3.0: its SSE sessions over HTTP/3 got no events (at most those that arrived with the response) and
ended without an error, while the same session over HTTP/1.1, or the same stream read as a plain body, worked. The engine
released the response's stream as soon as Ktor completed the call, which the `SSE` plugin does before the session reads.
Fixed in 0.3.0: a session holds its stream until it ends, over HTTP/3 and HTTP/2 alike ([Server-sent
events](realtime.md#server-sent-events)). On 0.2, `engine { http3 { discovery = Http3DiscoveryMode.H1Only } }` keeps a
client on HTTP/1.1; it applies to every request of that client, so give SSE a client of its own with it and keep HTTP/3
for the rest.

### The server serves HTTP/1.1 or HTTP/2 but no HTTP/3

The server logs why:

- "HTTP/3 is not served on port <port>: <reason>": the platform cannot run a QUIC server here.
- "HTTP/3 is not served: no TCP + UDP pair free on one port number after 16 attempts (<refusals>)": `port = 0`, and
  neither the twins of the TCP and UDP ports the OS picked nor the numbers the server chose at random were free. The
  refusals name each side's numbers and the system's error. On Windows an access refusal (WSAEACCES) may be a reserved block of ports:
  `netsh int ipv4 show excludedportrange tcp` (or `udp`) lists them.
- A fixed port whose UDP side is taken fails the start instead.

Without HTTP/3 the server sends no `Alt-Svc`. Also check `http3 { enabled }` (on by default), that a firewall passes UDP to the port, and
that `http3 { altSvc }` is on so clients learn about HTTP/3 ([Deploying the HTTP/3 server](deployment.md) has a checklist for
the network in front of the server). `Alt-Svc: clear` instead of `h3=…`, or new QUIC clients refused with
CONNECTION_REFUSED (0x2) while TCP answers, mean `engine.http3Advertising` is `Clear` or `Drain`
([Turning HTTP/3 off on the server](server.md#turning-http3-off-on-the-server)).

### The server answers `421 Misdirected Request`

Since 0.3.0 a TLS connector answers 421 to a request whose host the certificate of its connection does not name, and
the application never sees the request (neither routing nor plugins such as CallLogging) (RFC 9110 section 7.4 requires the rejection). Browsers that reuse a connection
for another host retry on a new connection and need nothing; the other causes are configuration. The engine logs each 421
at debug level with the reason:

- "421 Misdirected Request for <host>: the certificate of this connection does not name it": the certificate's
  subjectAltName must list every host and address clients use, `localhost`, `127.0.0.1` and the server's IP addresses
  included (as IP entries: a DNS entry `127.0.0.1` does not count). Wildcards cover one label (`*.example.com` covers
  `api.example.com`, not `example.com` or `a.b.example.com`), and the subject CN is never used. Clients that pin the
  key or use `TrustConfig.ExpectedName` to accept a certificate that names something else get 421 too: reissue the
  certificate with the name they connect to.
- "421 Misdirected Request for <host>: the sniSelector chose this connection's TLS settings for another name": with an
  `sniSelector`, a request must be for the connection's SNI name, or an address when the client sent no SNI. A client
  that sends one name in TLS and another in `Host` (some test tools, `curl --resolve` set up for another name) gets this;
  send the same name in both. The same holds over HTTP/3, whose handshake the same selector chose for.
- "421 Misdirected Request for <host>: an https request over a plain connection": a plain connector received
  `GET https://… HTTP/1.1`. Send origin-form requests, or terminate TLS here.
- "421 Misdirected Request for <host>: not a valid host name or address": an internationalised name must arrive as an
  A-label (`xn--…`).

Only when every client of a connector is a trusted gateway, such as a TLS-terminating proxy that re-encrypts with an
internal certificate or forwards absolute `https://` targets, turn the check off for that connector:
`tlsConnector { allowMisdirectedHosts = true }` or `plainConnector { allowMisdirectedHosts = true }` (both
`@DelicateKuicksilverApi`; `kuicksilver.connector.allowMisdirectedHosts` for the deployment port)
([Misdirected requests](server-proxies.md#misdirected-requests)). Never set it on a connector that clients reach directly.

### The server answers `431 Request Header Fields Too Large`

Since 0.3.0 an HTTP/1.1 request head with more field lines than `http1 { maxFieldLines }` (100 by default) is answered
431 with the text "The request head has more than <n> field lines", and the connection closes; the application never
sees the request (RFC 9110 section 5.4, RFC 6585 section 5). A head larger than `http1 { maxRequestHeadSize }` (64 KiB)
gets the same status. Browsers send a few dozen lines, so the usual cause is a client or proxy in front that adds many
fields of its own. Raise the limit only as far as those clients need: `http1 { maxFieldLines = 200 }` (1..1,000), or
`kuicksilver.http1.maxFieldLines` in application.conf ([Configuration](configuration.md)). HTTP/2 and HTTP/3 requests
have the same limit, `http2 { maxFieldLines }` and `http3 { maxFieldLines }` (100 by default; the `cookie` fields a
client splits count as one): a request with more gets 431 on its stream and the connection serves the others. Their
field sections are bounded by size as well (`maxFieldSectionSize` of `http2 { settings { } }` and `http3 { settings { } }`).

### A TCP connector stops accepting

The server logs an ERROR "<connector>: accepting ended, the listener is closed: …", "<connector>: accepting ended by a
cancellation not the server's, the listener is closed: …", "<connector>: accepting failed, the listener is closed: …" or
"<connector>: the TCP selector died, the connector accepts no more connections: …", and that port refuses new
connections while the server and its other connectors keep running. The connector's accept loop met a failure it cannot
recover from: on the JVM and Android, the ktor-network selector its sockets wait on closed or its selection loop failed
(the error names the cause), and the connections on it fail too. A connector at `tcp { maxConnections }` when its
selector dies waits for a free slot first: its listener stays open until a connection ends, then closes. The connector
is not reopened; restart the server.

The Ktor client logs the ERROR "the TCP selector died, the engine's TCP connections fail from now on: …" through its
`observability { logger }` when the same happens to its selector: every TCP connection of that engine fails from then on
(HTTP/3 is not affected). Close that `HttpClient` and create a new one. Earlier builds let such a failure reach the thread's uncaught exception handler, which kills an
Android process. A health check that probes one port does not see the others: probe each TCP port the server listens on.

### A PROXY protocol connector resets connections

A connector with `proxyProtocol { }` serves only connections that start with a PROXY protocol header from one of the
sources its `trust(...)` names ([PROXY protocol](server-proxies.md#proxy-protocol)).

| Cause | How to tell | Fix |
|---|---|---|
| The proxy's address is not among the `trust(...)` sources (`kuicksilver.connector.proxyProtocol.trustedSources`) (a new load balancer node, an IPv6 address, an address after SNAT) | a warning "Refused a connection from <address>" ending "it is not a trusted source of the PROXY protocol", `connectionRefused` with `PROXY protocol untrusted source` | add the address the server sees (the warning names it) or its block |
| The proxy sends no header (PROXY protocol not turned on there, a health check without it) | `connectionRefused` with `PROXY protocol header`; the debug log "the connection does not start with a PROXY protocol header" | turn it on in the proxy (HAProxy `send-proxy` or `send-proxy-v2`, nginx `proxy_protocol on`, AWS NLB target group attribute) for traffic and checks alike |
| A version 2 header larger than `maxHeaderSize` (many or large TLVs) | the debug log "a PROXY protocol version 2 header of <n> bytes, over the limit of <max>" | raise `maxHeaderSize` (at most 65 551) |
| The header takes longer than `headerTimeout` | the debug log "no complete PROXY protocol header within <duration>" | a proxy sends it at once; check what sits between the proxy and the server |
| Clients reach the port directly, not through the proxy | `connectionRefused` with `PROXY protocol untrusted source` for client addresses | intended: only the proxy may connect; serve direct clients on another connector |

## Key logging is refused

`keylogFile(path)` (`@DelicateKuicksilverApi`) refuses with `IllegalArgumentException` a path that is a symbolic link
or not a regular file, a file with other hard links or owned by another user, and a file system without POSIX
permissions ("keylog file <path>: the file system has no POSIX permissions, refusing to log secrets there", which
includes the JVM on Windows); on Android below API 26 "… java.nio.file is unavailable (Android below API 26), refusing
to log secrets there". Kotlin/Native says "keylog file <path> refused: not a regular file of this user, a symlink, or
not writable". On Android, `keylogFile(context)` returns `null` in a non-debuggable build. Use a fresh path in a
directory only you can write. `SSLKEYLOGFILE` is never read implicitly; `keylogFromEnvironment()` reads it when you
ask ([TLS: Key logging](tls.md#key-logging)).
