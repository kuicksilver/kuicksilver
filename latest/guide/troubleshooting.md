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
| `"Handshake timeout after 10s"`, `ConnectionLost.Timeout` with `TimeoutKind.Handshake`, `fallback = HandshakeTimeout` | [handshake timeout](troubleshooting-connections.md#connect-fails-with-handshake-timeout-after-10s) |
| `ConnectionLost.ServerConnectionIdChanged`, `fallback = ServerConnectionIdChanged`; HTTP/3 to an msquic server (IIS, Kestrel on Windows) works on the first connection and falls back to TCP on resumed ones | [msquic servers](troubleshooting-connections.md#msquic-servers-and-a-large-clienthello) |
| `TransportClosed(code = 0x02)`, `CONNECTION_REFUSED`, `fallback = Refused` | [CONNECTION_REFUSED](troubleshooting-connections.md#connect-fails-at-once-with-transportclosedcode--0x02) and [refusals and limits](troubleshooting-connections.md#connections-are-refused-or-dropped) |
| `TlsException.Verify`, `VerifyReason.UnknownIssuer`, TLS alert 48 (`TransportClosed(code = 0x0130)`), alerts 42, 45 | [certificate errors](troubleshooting-connections.md#the-handshake-fails-with-a-certificate-error) |
| `no_application_protocol`, TLS alert 120 (`TransportClosed(code = 0x0178)`), `the server chose ALPN`, `ALPN h3 required` | [ALPN mismatch](troubleshooting-connections.md#the-handshake-fails-with-an-alpn-mismatch) |
| `"Idle timeout after 30s"`, `StatelessReset`, `ApplicationClosed` | [connections that end](troubleshooting-connections.md#connections-that-end) |
| `ConnectionLost.ZeroRttRejected`, `StreamError.EarlyDataRejected`, `fallback = ZeroRttRejected` | [0-RTT is rejected](troubleshooting-connections.md#0-rtt-is-rejected) |
| `Http11RequiredException`, `fallback = H2Refused`, `Http2Exception` | [HTTP/2 failures](troubleshooting-platforms.md#calls-over-http2-fail-or-a-server-misbehaves-with-http2) |
| a Ktor client SSE session (`client.sse {}`, `serverSentEventsSession()`) that gets no events and ends without an error over HTTP/3 | [SSE sessions without events](troubleshooting-platforms.md#an-sse-session-gets-no-events-over-http3) |
| responses come over HTTP/2 or HTTP/1.1, never HTTP/3 | [another engine](troubleshooting-platforms.md#httpclient-uses-another-engine), then [the client never uses HTTP/3](troubleshooting-platforms.md#the-ktor-client-never-uses-http3-or-stops-using-it) |
| `response.kuicksilverDiagnostics` is `null` | [another engine](troubleshooting-platforms.md#httpclient-uses-another-engine) |
| `kuicksilverDiagnostics.fallback`, `ProtocolReason`, `FallbackReason` (every value) | [the client never uses HTTP/3](troubleshooting-platforms.md#the-ktor-client-never-uses-http3-or-stops-using-it) |
| `EndpointStats.connectionsRefused*`, `initialsDropped`, `statelessRateLimited` | [refusals and limits](troubleshooting-connections.md#connections-are-refused-or-dropped) |
| `421 Misdirected Request` from the Ktor server, `"421 Misdirected Request for <host>: …"` in its debug log | [the server answers 421](troubleshooting-platforms.md#the-server-answers-421-misdirected-request) |
| a warning ending "it is not a trusted source of the PROXY protocol", `connectionRefused` with `PROXY protocol header`, a server behind a load balancer that resets every connection | [the PROXY protocol](troubleshooting-platforms.md#a-proxy-protocol-connector-resets-connections) |
| `QuicStalledException`, `fallback = QuicStalled`, `"HTTP/3 connection stalled"` | [stalled HTTP/3 connections](troubleshooting-platforms.md#calls-fail-with-quicstalledexception-or-fall-back-with-quicstalled) |
| `ConnectTimeoutException` on the Ktor client | [requests wait and then fail](troubleshooting-platforms.md#requests-wait-and-then-fail-with-connecttimeoutexception) |
| `SocketTimeoutException` on the Ktor client without `HttpTimeout` (0.3.0), `Socket timeout has expired` | [calls fail with `SocketTimeoutException`](troubleshooting-platforms.md#calls-fail-with-sockettimeoutexception-after-10-s) |
| `PinMismatch(host=…, chain=[…])`, "tls { pins { add(…) } }: … is not a pin", "not a host pattern", "two sources of pins" | [certificate errors](troubleshooting-connections.md#the-handshake-fails-with-a-certificate-error) and [pins refused](troubleshooting-platforms.md#tls--pins----is-refused) |
| `TrustConfig.fromPem` or `fromPemFile`: "holds no certificate", "holds a private key", "encrypted PEM block", "contains a private key" | [`fromPemFile` refuses the file](troubleshooting-platforms.md#trustconfigfrompemfile-refuses-the-file) |
| a failed Ktor client call: over QUIC or TCP? `kuicksilverDiagnostics` on the exception, `connectFailed`, `ConnectFailure` | [which transport failed](troubleshooting-platforms.md#a-ktor-client-call-failed-over-which-transport) |
| the client fails against a server with `protocol_version` or `handshake_failure` | [a server that speaks TLS 1.2 only](troubleshooting-platforms.md#the-client-cannot-connect-to-a-server-that-speaks-tls-12-only) |
| a TLS 1.2 client refused with `protocol_version` or `handshake_failure`, `kuicksilver.tls.versions` refused | [TLS 1.2 clients](troubleshooting-platforms.md#a-tls-12-client-cannot-connect-to-the-server) |
| `KslException.NativeLoad`, `Unavailable` | [native library](troubleshooting-platforms.md#kslexceptionnativeload-or-kslloaderavailability-is-unavailable) |
| `QuicException.DontFragmentUnavailable`, "QUIC not used: the UDP socket cannot set Don't Fragment", `fallback = QuicUnavailable` | [QUIC is not used without Don't Fragment](troubleshooting-platforms.md#quic-is-not-used-dontfragmentunavailable) |
| the server does not start: "<key> is not a Kuicksilver key", "<key> was replaced in 0.3.0 by <key>", "use off instead of 0" | [configuration keys refused](troubleshooting-platforms.md#the-server-refuses-to-start-with-a-key-of-applicationconf) |
| `IllegalArgumentException` "… is derived by the engine (…); remove it" | [derived options](troubleshooting-platforms.md#the-engine-refuses-an-option-is-derived-by-the-engine) |
| the engine does not start: "… must be …", "… are two sources of one identity: set one", "proxyProtocol { } needs at least one trusted source: trust(...)" | [configuration refused](troubleshooting-platforms.md#the-engine-refuses-its-configuration) |
| `TlsException.Config` "expected exactly one PKCS#8 PRIVATE KEY block" | [the private key is refused](troubleshooting-platforms.md#the-servers-private-key-is-refused) |
| clients get HTTP/2 where they got HTTP/1.1, WebSockets arrive over HTTP/2 | [HTTP/2 after upgrading](troubleshooting-platforms.md#http2-instead-of-http11-after-upgrading) |
| the warning "QUIC per-IP limit (<n>) reached for <address>; …" | [the per-IP limit](troubleshooting-platforms.md#quic-per-ip-limit-reached) |
| the client's warning "HTTP/3 to <origin> failed (<reason>); using TCP for <duration>. See response.kuicksilverDiagnostics" | [the client never uses HTTP/3](troubleshooting-platforms.md#the-ktor-client-never-uses-http3-or-stops-using-it) |
| the server's error "accepting ended, the listener is closed", "accepting ended by a cancellation not the server's", "accepting failed", "the TCP selector died"; one TCP port refuses connections while the others work; the client's error "the TCP selector died" | [a TCP connector stops accepting](troubleshooting-platforms.md#a-tcp-connector-stops-accepting) |

## Getting more information

| Tool | How to turn it on | What it tells you |
|---|---|---|
| Logger | `quicEndpointConfig { observability { logger = KuicksilverLogger.platform(LogLevel.Debug) } }`; Ktor client and server `observability { logger = … }` (default: the platform's logger at `Warn`, `KuicksilverLogger.Default`; the Ktor server's default is its `environment.log`) | `Debug`: each connection's lifecycle (`"<client\|server> connection <id> opened, peer <address>"`, `"connection <id> handshake complete, ALPN <alpn>"`, `"connection <id> path changed (<reason>): <old> -> <new>"`, `"connection <id> closed[ before its handshake completed]: <reason>"`); `Info`: an endpoint shutting down or closing; `Warn`: degradations such as the fallback to the portable socket; `Error`: an endpoint loop that died. Lines of `KuicksilverLogger.stderr(level)` start with `kuicksilver: <LEVEL>` |
| Connection listener | `quicEndpointConfig { observability { connectionListener } }` (Ktor client and server: `observability { connectionListener }`) | `onOpened`, `onHandshakeCompleted`, `onZeroRtt`, `onPathChanged`, `onPathsUpdated` (paths and their connection IDs, `ConnectionInfo.paths`) and `onClosed` with the `QuicException.ConnectionLost` reason |
| Endpoint counters | `QuicEndpoint.stats` / `Http3Endpoint.stats` (`EndpointStats`); Ktor server `engine.http3Stats` | refusals (`connectionsRefusedAcceptQueue`, `connectionsRefusedAdmission`, `connectionsRefusedLimits`, `connectionsRefusedShutdown`, `initialsDropped`), failed handshakes (`handshakesFailedTimeout`, `handshakesFailedTls`, `handshakesFailedOther`), 0-RTT, datagrams dropped at the socket or in a queue, path validations, internal failures (`uncaughtFailures`, `sendFailures`, `listenerFailures`) |
| Connection counters | `QuicConnection.stats` (`ConnectionStats`) | `smoothedRtt`, `minRtt`, `cwnd`, `bytesInFlight`, `lostPackets`, `ptoCount`, `pathMtu`, `ecnState`, `datagramsDropped`, `datagramsDroppedSend`, `datagramsDroppedSocket`, `glitchTokensSpent`, `authenticationFailures`, `invalidResets` |
| qlog | `quicEndpointConfig { observability { qlog = AsyncQlogSink(DirectoryQlogSink(dir)) } }`; Ktor client and server `observability { qlog = … }`; on Android `qlogDirectory(context)` (API 26 and up) gives a sink in the app's cache directory | one `<odcid>_<client\|server>_<random>.sqlog` file (JSON-SEQ) per connection, in a directory only this user can change, readable with qvis; `ConnectionInfo.id` and the logger's `<id>` are the same original destination connection ID |
| Ktor client events | `engine { observability { eventListener = object : KuicksilverEventListener() { … } } }` | why a protocol was chosen (`protocolSelected` with a `ProtocolReason`), the race (`raceEnded`), `altSvcUsed`, `altSvcMarkedBroken`, `fallback`, `retry`, pool reuse, `connectFailed` (a TCP, proxy, TLS or QUIC setup that failed, with its address) |
| Ktor client diagnostics | `response.kuicksilverDiagnostics`, `exception.kuicksilverDiagnostics`; the engine logger at `Info` | per call: the protocol and `transport`, why not HTTP/3 (`FallbackReason`), the alternative, the race, the `connection` (QUIC: path, connection IDs, RTT, moves during the call; TCP: addresses, ALPN), the failed setups; one log line per such call |
| Ktor server events | `observability { eventListener = object : KuicksilverServerEventListener() { … } }` | connections per protocol, `tlsHandshakeFailed`, requests with their failure |
| Key log | `tlsConfig(…) { keylog = keylogFile(path) }` (`@DelicateKuicksilverApi`) | TLS secrets for Wireshark; see [Key logging is refused](troubleshooting-platforms.md#key-logging-is-refused) |

The logger (`KuicksilverLogger`, the engines' `observability { logger }`) and qlog are stable; the listeners, the Ktor
client's `kuicksilverDiagnostics` and the newer `EndpointStats` counters are experimental API (`@ExperimentalKuicksilverApi`,
see [stability](stability.md)); `QuicConnection.stats` and the first `EndpointStats` counters are stable. None of it costs
anything per packet. Details: [QUIC: Observability](quic-operations.md#observability),
[QUIC: qlog](quic-operations.md#qlog), [Observability](observability.md).

A failed connection's cause is always a `QuicException`: `QuicConnection.closed` completes with it, and every waiting
call (`openBidi`, `acceptStream`, the stream channels, `sendDatagram`) fails with the same reason (on the JVM a copy may
carry the receiving stack). Look at its type and fields before its message.

## The parts of this page

- [Troubleshooting connections](troubleshooting-connections.md): Connecting; Connections that end; Migration and network changes; Throughput and packet size
- [Troubleshooting platforms and the native library](troubleshooting-platforms.md): Platforms; Native library; Ktor engines; Key logging is refused

---

Kuicksilver 0.3.0-rc1 documentation. All pages: [index.md](index.md).
