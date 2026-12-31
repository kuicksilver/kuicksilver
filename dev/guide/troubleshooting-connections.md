# Troubleshooting connections

Part of [Troubleshooting](troubleshooting.md).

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
6. The handshake starts and stalls: a qlog of both sides ([QUIC: qlog](quic-operations.md#qlog)) shows where, for instance
   retransmitted Initials (loss) or a long pause after the server's certificate (the platform verifier).

| Cause | How to tell | Fix |
|---|---|---|
| UDP is blocked between client and server (corporate firewall, captive portal, a cloud security group open for TCP 443 only) | the server's `EndpointStats.datagramsReceived` does not move; TCP to the same port works; the Ktor client's `kuicksilverDiagnostics.fallback` is `HandshakeTimeout`, later `BrokenAlternative` | open UDP on the port ([Deploying the HTTP/3 server](deployment.md#firewalls-and-security-groups)); with the Ktor client use `Http3Discovery.Auto` or `Preferred`, which fall back to TCP ([The Ktor client never uses HTTP/3](troubleshooting-reference.md#the-ktor-client-never-uses-http3-or-stops-using-it)) |
| The server refuses without an answer: `maxConnections` (10 000) or `maxConnectionsPerIp` (256) reached, with more clients than the stateless rate limits answer (each of the others fails at once with CONNECTION_REFUSED) | server `EndpointStats.connectionsRefusedLimits`, `statelessRateLimited` (Ktor server: `engine.http3Stats`) | raise the limits in `quicEndpointConfig { }` (Ktor server: `http3 { endpoint { maxConnections, maxConnectionsPerIp } }`) or spread the load |
| Wrong address or port, nothing listening | no server traffic at all; on Kotlin/Native a QUIC server needs the accelerated socket | check `QuicEndpoint.localAddress` on the server and the address the client resolved |
| Heavy loss on the first flight (radio links, a peer using `X25519MLKEM768`, whose first flights span two datagrams) | the qlog shows Initial retransmissions at 1 s, 2 s, 4 s | lower `quicConfig { expert { initialRtt } }` (default 333 ms, at most 10 s), see [QUIC: Configuration](quic.md#configuration); a client endpoint that already finished a connection to the same server address starts from its last smoothed RTT on its own |
| The client's platform verifier waits on slow OCSP or AIA fetches (`TrustConfig.Platform` on Apple and Windows) | the handshake stalls after the server's certificate arrives (qlog) | allow the verifier's network access, or verify against `AnchoredCa` |
| The server's answers leave from another address than the one the client sent to (a host with several addresses, a floating IP, a VIP for direct server return, with the portable socket or before 0.3.0) | `tcpdump` on the server shows answers whose source differs from the destination of the client's Initials; TCP to the same address works | bind the connector's `host` to that address, or use the accelerated socket ([Deploying: Reply addresses](deployment.md#reply-addresses)) |
| Many clients behind one source address (a source NAT, `kube-proxy` with `externalTrafficPolicy: Cluster`, a UDP proxy) hit the stateless answer limit, 8 per second per address | `statelessRateLimited` grows while Retry packets or refusals are due; only some clients fail | keep the client addresses (`externalTrafficPolicy: Local`), or raise `http3 { endpoint { expert { statelessPerAddressPerSecond } } }` (experimental) ([Deploying: Kubernetes](deployment.md#kubernetes)) |
| A tunnel or link on the path drops 1200-byte UDP datagrams (every client Initial datagram is at least 1200 bytes, RFC 9000 section 14.1) | small UDP gets through, `tcpdump` on the client shows Initials going out and nothing back, or the server sees none | fix the tunnel's MTU: QUIC cannot run below 1200 bytes; after the handshake a smaller path is [black-hole detection](#transfers-stall-over-a-vpn-or-tunnel-mtu-black-hole)'s case |
| The server's UDP port is closed and the network answers with ICMP unreachable | `tcpdump` on the client shows the ICMP answer | the server's listener ([The server serves HTTP/1.1 or HTTP/2 but no HTTP/3](troubleshooting-reference.md#the-server-serves-http11-or-http2-but-no-http3)); Kuicksilver does not report ICMP yet, so the client waits for its timeout (`fallback = UdpUnreachable` is reserved for it) |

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

Interop: [msquic's provisional SCID](https://github.com/kuicksilver/kuicksilver/blob/1c4189ee1e6e0c7ad5d4e9f3024425d262cf3965/docs/spec/interop.md#msquics-provisional-scid-the-cells-expected-red-2026-11-21).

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
  suites ([a server that speaks TLS 1.2 only](troubleshooting-reference.md#the-client-cannot-connect-to-a-server-that-speaks-tls-12-only)).
- Something between client and server that rewrites or cuts TLS (a middlebox, a proxy that is not a CONNECT proxy).
- A certificate or key the peer cannot use (a key type or curve it does not support).

Turn on the `Debug` logger and look at the handshake lines, or capture the handshake with key logging
([Getting more information](troubleshooting.md#getting-more-information)).

#### A peer that does not speak TLS on that port

Over TCP, when OpenSSL's text names only the record layer, the message adds in parentheses what it usually means
(0.3.0). `openSslCode` stays OpenSSL's: `openSslCode ushr 16` is 20 (the SSL library) and `openSslCode and 0xffff` the
reason below. Decide on the code, not on the text.

| OpenSSL's text (reason) | Hint in the message | Usual cause and fix |
|---|---|---|
| `wrong version number` (267), `packet length too long` (198) | "the peer does not speak TLS on this port: a plain HTTP or other non-TLS service, or a wrong port" | an `https://` URL for a plain-HTTP port, or a wrong port; on the client. Use `http://`, or the port that serves TLS |
| `http request` (156) | "a plain HTTP request on a TLS port: the client used http:// for an https:// port" | on the server: a client sent `GET`, `POST`, `HEAD` or `PUT` where a ClientHello belongs. The client must use `https://` |
| `https proxy request` (155) | "an HTTP proxy request on a TLS port: the client uses this server as its proxy" | on the server: a client sent `CONNECT`; its proxy setting names this server |
| `unexpected eof while reading` (294) | "the peer closed the connection without a TLS alert: a middlebox, or a service that does not speak TLS" | a firewall or middlebox that cuts TLS, or a service that closes on bytes it does not understand. A proxy in the path: see [proxy selection](troubleshooting-reference.md#requests-go-through-a-proxy-or-not-unexpectedly) |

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
| `connectionsRefusedLimits` | `CONNECTION_REFUSED` (0x02); past the stateless rate limits nothing, then "Handshake timeout after 10s" | `maxConnections` (10 000) or `maxConnectionsPerIp` (256) reached (Ktor server: `http3 { endpoint { maxConnections, maxConnectionsPerIp } }`; the per-IP refusal logs a [warning](troubleshooting-reference.md#quic-per-ip-limit-reached)) | raise the limit in `quicEndpointConfig { }` (Ktor server: [QUIC connection limits](deployment.md#quic-connection-limits)), or find the client that holds the connections; a NAT puts many users behind one IP |
| `initialsDropped` | nothing, then "Handshake timeout after 10s" (`CONNECTION_REFUSED` for a connection that could not be set up) | `expert { initialAdmissionQueue }` overflow, an Initial from a reflective source port (53, 123, 1900, 5353, 11211), the admission policy's `Drop`, or a connection that could not be set up (a closed `TlsIdentity`): the log has its warning | raise the queue, or fix what the warning's cause names |
| `connectionsRefusedAdmission` | nothing, or the `ConnectionAdmission` close code | your `ConnectionAdmission` said `Drop` or `Close(code)`, or the Ktor server is in `Drain` (it refuses new QUIC clients through its admission policy: `TransportClosed(code = 0x02)`); the default asks an unvalidated client for a Retry (it does not drop it) above 256 handshakes in flight or 8 MiB of handshake data | check the admission policy and its `maxInflightHandshakes` |
| `statelessRateLimited` | nothing | Retry, Version Negotiation, Stateless Reset or refusals withheld by `expert { statelessPerAddressPerSecond }` (8) or `expert { statelessTotalPerSecond }` (1000) | a flood or a scan; when real clients are hit, raise the limits in `quicEndpointConfig { expert { } }` (Ktor server: `http3 { endpoint { expert { } } }`, experimental), or better make clients reach the server from their own addresses ([Deploying: Kubernetes](deployment.md#kubernetes)) |
| `invalidTokens`, `retriesSent` | `INVALID_TOKEN` | a Retry token that expired, came from another address or had made its one connection already (the client moved, or a load balancer sent the second Initial to another server) | keep a client's packets on one server; see [Deploying](deployment.md) |

The Ktor engines have their own limits: the client waits for a free connection beyond `pool { maxConnections }` or
`pool { maxConnectionsPerRoute }` and fails with `ConnectTimeoutException` when the connect timeout runs out first ([requests wait and then fail](troubleshooting-reference.md#requests-wait-and-then-fail-with-connecttimeoutexception)).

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
  intended outcome. A client that follows networks ([Network changes](quic-transport.md#network-changes)) survives a change of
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
  ([QUIC: Stateless reset](quic-transport.md#stateless-reset)). Such an endpoint may answer with a Stateless Reset (only to a short-header packet whose
  connection ID has its format and loop index, or with QUIC-LB its configuration and server ID, and within its stateless rate limit), but its token does not match, so the client ignores it (counted in `ConnectionStats.invalidResets`), and the connection ends with
  "Idle timeout" instead ([Idle timeout](#idle-timeout-after-30s)). Behind a load balancer, keep each client on one instance
  ([Deploying the HTTP/3 server: Connection IDs and several instances](deployment.md#connection-ids-and-several-instances)),
  or let a QUIC-LB load balancer route by connection ID ([QUIC: Behind a load balancer](quic-servers.md#behind-a-load-balancer)).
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
| 0x0a `PROTOCOL_VIOLATION` | "excessive peer activity (<frame types>)" | glitch protection: the peer kept sending frames that do no work ([QUIC: Glitch protection](quic-transport.md#glitch-protection)); `glitchProtection = false` turns it off for a peer you trust |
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
[QUIC: Suspended apps and lost sockets](quic-transport.md#suspended-apps-and-lost-sockets).

## Throughput and packet size

### Transfers stall over a VPN or tunnel (MTU black hole)

DPLPMTUD raises the packet size above 1200 bytes only on sockets that set DF. A path that silently drops large packets
(a tunnel with a small MTU that does not send ICMP) is detected: three lost packets above 1200 bytes with none as large
delivered since, or two PTOs in a row while a large packet is unanswered, bring the connection back to 1200 and pause the
search for 60 s, unless one probe of the old size gets through once the peer answers again
([QUIC: Path MTU](quic-transport.md#path-mtu)). Each drop costs a few round trips.

- Watch `ConnectionStats.pathMtu`, `ConnectionEvent.MtuUpdated` and the qlog.
- On a path you know is constrained, set `quicConfig { pathMtu { discovery = false } }` (stays at 1200) or lower
  `pathMtu { maxSend }` (1372 inside WireGuard; [QUIC: Tunnels and NAT paths](quic-transport.md#tunnels-and-nat-paths-wireguard)).
- `pathMtu` stuck at 1200 on a healthy path means the socket has no DF: the portable socket is in use
  ([the accelerated socket is not used](troubleshooting-platforms.md#the-accelerated-socket-is-not-used)).

### Throughput is far below the link

- **Loss-based collapse** on lossy paths (radio, long-haul): try `quicConfig { congestionController = { Bbr() } }`
  (experimental; [QUIC: Choosing a congestion controller](quic-transport.md#choosing-a-congestion-controller)).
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

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
