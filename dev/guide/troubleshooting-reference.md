# Exceptions, Ktor engines and key logging

Part of [Troubleshooting](troubleshooting.md).

## Exception types

Every exception type of Kuicksilver, and where this page or the guides cover it. All of them but `KslException`'s
`KslException` (a `RuntimeException`), `MigrationRefusedException` and `PathValidationException` (both
`IllegalStateException`s) are `IOException`s.

| Type | What it means | Entry |
|---|---|---|
| `TlsException.Verify`, `.Config`, `.Protocol`, `.AlertReceived` | the certificate check, a TLS configuration, a TLS protocol failure, the peer's alert | [certificate errors](troubleshooting-connections.md#the-handshake-fails-with-a-certificate-error), [configuration](troubleshooting-connections.md#quicclientconfig-or-quicserverconfig-cannot-be-built), [other TLS failures](troubleshooting-connections.md#the-handshake-fails-with-tlsexceptionprotocol-or-alertreceived) |
| `TlsException.EchRejected` | the server rejected Encrypted Client Hello; its `retryConfigs` are for one retry on a new connection | [Encrypted Client Hello](engine-tls.md#encrypted-client-hello-experimental) |
| `PacketProtectionException` | a QUIC packet whose authentication tag did not verify; the transport discards the packet (`PacketProtection.kt`), an application never sees it | none needed |
| `QuicException.ConnectionLost`, `TransportClosed`, `StatelessReset`, `ApplicationClosed` | the connection ended | [Connections that end](troubleshooting-connections.md#connections-that-end) |
| `QuicException.Stopped` | the peer sent STOP_SENDING on a stream (`code` is its application code), or this side stopped reading | [QUIC](quic.md) |
| `QuicException.DatagramTooLarge`, `DatagramUnsupported` | `sendDatagram` above `maxDatagramSize`, or on a connection where one side turned datagrams off | [QUIC](quic.md) |
| `QuicException.EndpointClosing` | `connect` or `accept` after the endpoint's `close()` | [QUIC](quic.md) |
| `QuicException.DontFragmentUnavailable`, `QuicStalledException` | QUIC unusable on this socket; a stalled connection | [Don't Fragment](troubleshooting-platforms.md#quic-is-not-used-dontfragmentunavailable), [stalled](#calls-fail-with-quicstalledexception-or-fall-back-with-quicstalled) |
| `MigrationRefusedException`, `PathValidationException` | a new path refused before anything was sent; a path that did not validate | [`migrate` throws](troubleshooting-connections.md#migrate-throws-pathvalidationexception) |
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
| `KslException.NativeLoad`; `KslError` | the native library did not load; `KslError` is the native error snapshot an exception's message is built from | [native library](troubleshooting-platforms.md#kslexceptionnativeload-or-kslloaderavailability-is-unavailable) |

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
keys is in the [configuration reference](configuration-ktor.md#hocon-keys). Anything else stops the start with an
`IllegalArgumentException` that names the key, instead of leaving a misspelt option at its default without a word:

- "<key> was replaced in 0.3.0 by <key>": a key of 0.2.x or of an earlier 0.3.0 snapshot. Rename it as the message says
  (the whole table is in [Migrating from 0.2.x](configuration-migrating.md#migrating-from-02x)); the old key is never read, there
  are no aliases. The 0.2.x switch `kuicksilver.http3 = true` gets "kuicksilver.http3 = true|false was replaced in 0.3.0
  by kuicksilver.http3.enabled": HOCON cannot hold `kuicksilver.http3` as a value and as a block at once, so it is
  `kuicksilver.http3.enabled` now (or `kuicksilver.http3 { enabled = true }`). If one file has both, HOCON keeps the
  later definition, so search the file for the old line.
- "<key> is not a Kuicksilver key[; did you mean <key>?]": a misspelt or invented key; the hint is the closest known
  key (a renamed key or a known one within three edits, or the known key with the same last name). An `application.conf`
  among the application's resources is loaded with the JVM's system properties laid over it, so a `-Dkuicksilver.…` that
  is neither a key nor one of the library's
  [system properties](configuration-low-level.md#system-properties-and-environment-variables) is refused there as well.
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
([the keep rules](troubleshooting-platforms.md#android)).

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
| `HandshakeTimeout` | QUIC got no answer within the handshake or connect timeout: UDP to the port is blocked (a firewall, a VPN, a cloud security group open for TCP only), see [handshake timeout](troubleshooting-connections.md#connect-fails-with-handshake-timeout-after-10s) |
| `UdpUnreachable` | not produced in 0.3.0; a blocked UDP port shows as `HandshakeTimeout` |
| `QuicUnavailable` | this host's UDP socket cannot set Don't Fragment, so QUIC is not used: [QUIC is not used without Don't Fragment](troubleshooting-platforms.md#quic-is-not-used-dontfragmentunavailable) |
| `H3NotReady` | TCP won the race before HTTP/3 answered; not a failure, the QUIC setup goes on |
| `Refused` | the server closed the connection during setup without a TLS alert, or version negotiation failed. CONNECTION_REFUSED (0x2: the server is draining, stopping or its accept queue is full) and INVALID_TOKEN (0xb: another instance sent the Retry) are transient, the next call tries HTTP/3 again ([refusals](troubleshooting-connections.md#connections-are-refused-or-dropped)). Any other code marks the alternative broken |
| `TlsFailure` | a TLS alert or a local verification failure in the QUIC handshake: [certificate errors](troubleshooting-connections.md#the-handshake-fails-with-a-certificate-error), [ALPN mismatch](troubleshooting-connections.md#the-handshake-fails-with-an-alpn-mismatch) |
| `Http3Error` | the HTTP/3 connection failed as a whole: an HTTP/3 or QPACK error, a stateless reset, an idle timeout, no viable path |
| `ZeroRttRejected` | the server rejected 0-RTT: [0-RTT is rejected](troubleshooting-connections.md#0-rtt-is-rejected) |
| `GoAway` | the server did not process the request (GOAWAY, `H3_REQUEST_REJECTED`) on any attempt |
| `StreamFailed` | one request stream failed (reset, malformed response) and the idempotent request was repeated over TCP |
| `Other` | any other HTTP/3 failure; `h3Failure` has the exception |
| `QuicStalled` | the HTTP/3 connection stopped carrying packets under the request (a network that cuts UDP flows): the connection was closed, the request went over TCP, and the alternative was marked broken if TCP worked meanwhile: [stalled HTTP/3 connections](#calls-fail-with-quicstalledexception-or-fall-back-with-quicstalled) |
| `H2Refused` | the server answered HTTP/2 with `HTTP_1_1_REQUIRED`: [HTTP/2 failures](#calls-over-http2-fail-or-a-server-misbehaves-with-http2) |
| `ServerConnectionIdChanged` | the server switched its Source Connection ID during the QUIC handshake (an msquic server given a ClientHello of 3 or more datagrams): this call went over TCP at once; after a resumed handshake the next ones use HTTP/3 without resumption (no 0-RTT) for a while, after a full one the alternative is marked broken: [msquic servers](troubleshooting-connections.md#msquic-servers-and-a-large-clienthello) |

An alternative on an unprivileged port (1024 and up) is ignored for an origin on a privileged port, and only `h3`
alternatives over verified TLS count ([Discovery and Alt-Svc](client-http3.md#discovery-and-alt-svc)).

### QUIC misbehaves in production

When HTTP/3 causes trouble on some networks or after a release and you need it off before a fix ships, flip
`http3 { allowed }` from your remote configuration and, to drop the open connections at once, call
`client.closeHttp3Connections()`: requests go over TCP (HTTP/2 or HTTP/1.1) from the next one on, calls in flight finish, and switching
back needs no warm-up ([Turning HTTP/3 off remotely](client-http3.md#turning-http3-off-remotely)). Clients in
`H3Only` mode fail instead of using TCP. Before that, `response.kuicksilverDiagnostics` and a qlog trace
([Getting more information](troubleshooting.md#getting-more-information)) usually tell what goes wrong.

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
firewall rejects it; a `QuicHandshake` timeout is UDP blocked ([handshake timeout](troubleshooting-connections.md#connect-fails-with-handshake-timeout-after-10s)).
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

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
