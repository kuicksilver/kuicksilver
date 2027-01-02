# Configuring the Ktor client and server

Part of [Configuration reference](configuration.md).

## Ktor client

`HttpClient(Kuicksilver) { engine { … } }` (`KuicksilverEngineConfig`): `connectTimeout`, `socketTimeout` and
`allowNonAsciiFieldValues` at the top,
everything else in the blocks `tls { ech { } }`, `http3 { earlyData { } stall { } webTransport { } quic { } settings { } expert { } }`,
`http2 { settings { } }`, `http1 { }`, `pool { }`, `network { }`, `proxies { tls { } }`, `webSockets { }` and
`observability { }`. Values are checked when the engine is created. Guide: [Client](client.md).

### `engine { }`

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `connectTimeout` | `Duration` | 10 s | 0.2.0 | stable | | the time one connection may take to set up when `HttpTimeout` sets no `connectTimeoutMillis`: name resolution, the wait for a pool slot, and TCP + TLS or the QUIC handshake. A call that tries several connections can take a multiple of it: [what it covers](client.md#what-the-connect-timeout-covers). Fails with `ConnectTimeoutException` |
| `socketTimeout` | `Duration?` | 10 s (0.3.0; was none) | 0.3.0 | stable | | the time without progress on a call, in either direction, when `HttpTimeout` sets no `socketTimeoutMillis` (its `INFINITE_TIMEOUT_MS`: none for a request). Fails with `SocketTimeoutException`. By default not applied to WebSockets, SSE and WebTransport, and it stands still during an HTTP/3 stall: [timeouts](client.md#timeouts). `null` for none; at least 1 ms |
| `allowNonAsciiFieldValues` | `Boolean` | `true` | 0.3.0 | stable | | whether a request header may have a value with characters outside ASCII, sent as UTF-8 over HTTP/1.1, HTTP/2 and HTTP/3 (WebSocket and WebTransport handshakes included). `false`: such a request fails with `IllegalArgumentException` before anything of it is sent. Received values are read as ever: [Client](client.md) |
| `proxy` (Ktor) | `ProxyConfig?` | `null` | 0.2.0 | stable | | an explicit proxy: TCP through it (HTTP/1.1, or HTTP/2 inside the tunnel; CONNECT for `https` and WebSockets, absolute form for `http`; SOCKS5 CONNECT with the proxy resolving names); off the JVM an `https://` proxy URL is TLS to the proxy; HTTP/3 is never proxied. Other proxies come from `proxies { resolver }` |

`pipelining` and `threadsCount` (from Ktor's `HttpClientEngineConfig`) are not used.

### `engine { tls { } }`

`ClientTlsConfig`: the TLS of every connection, HTTP/3 and TCP alike (the fallback keeps the same trust and pins), and the
base of `proxies { tls { } }`. The engine derives ALPN (`h3`, or `h2` and `http/1.1`), the server name (the URL's host;
verify another name with `TrustConfig.ExpectedName`) and the handshake deadline (the connect timeout).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `trust` | `TrustConfig` | `TrustConfig.Platform` | 0.3.0 | stable | 🔒 | how the server is verified ([TrustConfig](configuration-low-level.md#trustconfig)); your own CA: `TrustConfig.fromPemFile(path)` |
| `pins { }` | `HostPinsConfig` block | none | 0.3.0 | stable | 🔒 | certificate pins per host, as OkHttp's `CertificatePinner` ([`engine { tls { pins { } } }`](#engine--tls--pins----)); not together with `trust = TrustConfig.Pinned(…)` |
| `identity` | `TlsIdentity?` | `null` | 0.3.0 | stable | 🔒 | the client certificate, sent when a server asks for one ([Mutual TLS](engine-tls.md#mutual-tls-client-certificates)) |
| `versions` | `TlsVersions` | `TlsVersions.Tls12And13` (0.3.0; was `Tls13`) | 0.3.0 | stable | 🔒 | the TLS versions offered over TCP and to an `https://` proxy: TLS 1.3, or TLS 1.2 with a server without 1.3, under the RFC 9325 profile (ECDHE and AEAD only, Extended Master Secret, no renegotiation: a server's request ends an HTTP/2 connection, RFC 9113 section 9.2.1), as OkHttp and the browsers; `Tls13` refuses a TLS 1.2-only server; QUIC and every connection that offers ECH are TLS 1.3 only |
| `cipherSuites` | `CipherSuites` | `CipherSuites.Default` | 0.3.0 | stable | 🔒 | TLS 1.3 suites in preference order |
| `keyExchangeGroups` | `KeyExchangeGroups` | `KeyExchangeGroups.Default` | 0.3.0 | experimental | 🔒 | key-exchange groups and the key shares sent ([`tlsConfig(role) { }`](configuration-low-level.md#tlsconfigrole--)) |
| `revocation` | `RevocationPolicy` | `RevocationPolicy.StapledIfPresent` | 0.3.0 | experimental | 🔒 | how the OCSP response the server staples is checked ([Certificate revocation](tls.md#certificate-revocation)) |
| `certificateCompression` | `Boolean` | `true` | 0.3.0 | stable | | TLS certificate compression (RFC 8879) |
| `keylog` | `KeylogSink?` | `null` | 0.3.0 | delicate | 🔒 | the handshake secrets as RFC 9850 key log lines; keep it null in production: anyone who reads the sink can decrypt the traffic ([Key logging](tls.md#key-logging)) |

### `engine { tls { ech { } } }`

`EchClientConfig`, *experimental* (guide: [Encrypted Client Hello](engine-tls.md#encrypted-client-hello-experimental)). A
connection offers the `configLists` entry of its host, else the `ech` of the HTTPS record of its endpoint when this client can use it, else GREASE ECH;
over TCP and QUIC alike, TLS 1.3 only.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `configLists` | `Map<String, EchConfigList>` | empty | 0.3.0 | experimental | | ECHConfigLists given out of band, by request host: every connection for that origin offers it (directly, to an `Alt-Svc` alternative, inside a proxy tunnel), also when the host's HTTPS records have an `ech` of their own; a key no request's host can equal (a port, a scheme, a wildcard, a Unicode name), or an IP address, fails the engine's creation; those connections are TLS 1.3 only whatever `tls { versions }` says (RFC 9849 section 6.1) |
| `grease` | `Boolean` | `true` | 0.3.0 | experimental | | GREASE ECH on every TLS connection that offers no configuration (RFC 9849 section 6.2.1) |
| `fromHttpsRecords` | `Boolean` | `true` | 0.3.0 | experimental | | offer the `ech` parameter of the origin's HTTPS records (RFC 9848) for a host without a `configLists` entry; `network { httpsRecords }` must look them up. With or without an entry: no ClientHello before the records resolved (section 5.3), and no fallback to a connection without them when every endpoint has `ech` (section 5.1, SVCB-reliant); an endpoint whose `ech` cannot be used is left out when another of the records has a usable one, also one for a protocol the request does not use (with no `configLists` entry for the host); no effect in a build without ECH; those connections are TLS 1.3 only |

### `engine { tls { pins { } } }`

`HostPinsConfig`: SPKI pins per host on top of `trust` (guide: [Certificate pinning](engine-tls.md#certificate-pinning)).
A host's pins are those of every pattern that matches the request URL's host; its connections then verify as
`TrustConfig.Pinned(pins, scope, base = trust)`, over HTTP/3, HTTP/2 and HTTP/1.1, to `Alt-Svc` alternatives and inside
proxy tunnels; coalescing joins only hosts with the same pins. `proxies { tls { pins { } } }` pins the proxy's host. Refused
when the engine is created: together with `trust = TrustConfig.Pinned(…)`, and on `Tofu` or `Custom`.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `add(pattern, pins)` | function | | 0.3.0 | stable | 🔒 | pins (`"sha256/<base64>"` text or `SpkiSha256`) for the hosts `pattern` matches: a host, `*.` for one label, `**.` for any number (none included), or an IP literal, as OkHttp's; the name as the TLS layer takes a server name (ASCII LDH, IDNs as their `xn--` A-labels, no `_`), compared without case, OWS or one trailing dot; calls add up; a non-ASCII or bad pattern, a wildcard in front of an IP literal, a `sha1/` pin or no pin is refused |
| `scope` | `PinScope` | `PinScope.Leaf` | 0.3.0 | stable | 🔒 | which certificates of the validated chain a pin may match: the leaf, or `AnyInValidatedChain` (OkHttp's rule) |

### `engine { http3 { } }`

`Http3ClientConfig` (guide: [HTTP/3 on the client](client-http3.md#http3-on-the-client)). Its `quic { }` block is a
[`quicConfig { }`](configuration-low-level.md#low-level) for the HTTP/3 connections: the engine derives and refuses `handshakeTimeout`
(`connectTimeout`), `expert { resetStreamAt }` and `expert { cancelErrorCode }`; `flowControl { initialStreamWindow }`
must be at least 1024 (RFC 9114 section 6.2); `maxBidiStreams` and
`expert { maxUniStreams }` (at least 3, RFC 9114 section 6.2) stay settable, and left alone default to 100 raised to fit
`webTransport { maxSessionsPerConnection }` sessions at the limits of `settings { webTransport { } }`
(`max(100, sessions x (initialMaxStreamsBidi + 1))`, `max(100, 3 + sessions x initialMaxStreamsUni)`), as does
`flowControl { maxConnectionWindow }` (`max(15 MiB, sessions x initialMaxData)`); a WebTransport session on explicit
limits its sessions do not fit fails, naming these options. Its
`settings { }` block is an [`http3Settings { }`](configuration-low-level.md#low-level): the engine derives and refuses `enableConnectProtocol`,
`h3Datagram`, `webTransport { enabled; maxSessions }` and `earlyData` (a server's policy); the per-session WebTransport
limits `webTransport { initialMaxStreamsBidi; initialMaxStreamsUni; initialMaxData }` are the client's to set there.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `enabled` | `Boolean` | `true` | 0.3.0 | stable | | `false`: every request goes over TCP (HTTP/2 or HTTP/1.1); with `discovery = H3Only` the engine's creation fails |
| `discovery` | `Http3Discovery` | `Http3Discovery.Auto` | 0.2.0 | stable | | `Auto` (TCP first, HTTP/3 after `Alt-Svc`), `Preferred` (HTTP/3 first, TCP fallback), `H3Only` (no TCP); proxied requests never use HTTP/3 |
| `hints` | `Set<HostPort>` | empty | 0.3.0 | stable | | origins known to speak HTTP/3 (Cronet's `addQuicHint`): HTTP/3 from their first request, as `Preferred`; `HostPort(host, port)` compares hosts, not their spelling: case, a final dot, the form of an IP address and an IPv6 zone make no difference |
| `altSvcStore` | `AltSvcStore` | `InMemoryAltSvcStore()` | 0.2.0 | stable | | where alternatives live; `FileAltSvcStore(path)` keeps them across restarts (on the JVM and Android also `FileAltSvcStore(file)` with a `java.io.File`, from API 24) |
| `allowed` | `() -> Boolean` | `{ true }` | 0.3.0 | stable | | kill switch read once per `https://` request and `webTransport` call: false sends a request over TCP, HTTP/2 included (`H3Only` requests and `webTransport` fail with `UnsupportedOperationException`); a switch that throws allows HTTP/3 and is logged at most once per 5 minutes ([Turning HTTP/3 off remotely](client-http3.md#turning-http3-off-remotely)) |
| `migration` | `Http3ConnectionMigration?` | `null` (connections stay on the network they were opened on) | 0.3.0 | experimental | | pooled HTTP/3 connections follow the network (RFC 9000 section 9): `Http3ConnectionMigration.followDefaultNetwork(connectivity)` on Android, `followDefaultNetwork()` on iOS and macOS; while `network { networkId }` is not set, its networks are the engine's network ([Connection migration](client-http3.md#connection-migration)) |

### `engine { http3 { earlyData { } } }`

`ClientEarlyDataConfig`, *experimental* ([0-RTT](zero-rtt.md), ADR-0015).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `enabled` | `Boolean` | `false` | 0.3.0 | experimental | 🔒 | 0-RTT for GET, HEAD and OPTIONS without a body on resumed HTTP/3 connections; a 425 Too Early is retried once. Early requests can be replayed by an attacker: only for servers whose safe methods have no side effects |

### `engine { http3 { stall { } } }`

`StallConfig`, *experimental*: stall detection on the HTTP/3 connections the engine chose over TCP
([Stalled HTTP/3 connections](client-http3.md#stalled-http3-connections)).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `enabled` | `Boolean` | `true` | 0.3.0 | experimental | | a path that stopped carrying packets drains the connection, marks the alternative broken when TCP still reaches the origin (one TCP connection, closed at once, finds that out) and sends the request over TCP when it may be repeated (`fallback = QuicStalled`), else lets it wait `abandonAfter` for the path to come back and then fails it with `QuicStalledException`; a quiet watched connection sends PINGs (at most every half of the idle timeout in force), which keep it open past `maxIdleTimeout` while a response is outstanding (RFC 9114 section 5.1) and wake a mobile radio; `false` waits for the QUIC idle timeout and sends no PING |
| `probeTimeouts` | `Int` | 3 | 0.3.0 | experimental | | probe timeouts in a row without an acknowledgement (RFC 9002 section 6.2) before a connection may count as stalled; 1..10 |
| `minSilence` | `Duration` | 2 s | 0.3.0 | experimental | | the least time without any packet from the server, from the first unanswered probe timeout (before the handshake: without any answer at all, after two probe timeouts); 100 ms..60 s |
| `abandonAfter` | `Duration` | 10 s | 0.3.0 | experimental | | how long work that may not be repeated waits on a stalled connection for the path to come back (a handover, Wi-Fi roaming) before it fails with `QuicStalledException`; 100 ms..10 min |

### `engine { http3 { webTransport { } } }`

`ClientWebTransportConfig`, *experimental* ([WebTransport on the client](realtime.md#webtransport-on-the-client-experimental)).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `maxSessions` | `Int` | 64 | 0.3.0 | experimental | | WebTransport sessions open at once on the client, over all its connections (they share the pooled ones); at least 1; one more fails at once with `IllegalStateException` |
| `maxSessionsPerConnection` | `Int` | 4 | 0.3.0 | experimental | | sessions on one connection when flow control is on (draft-ietf-webtrans-http3-17 section 5.1), 1..65 535: the client opens another connection instead of putting more on one |
| `proxyPolicy` | `WebTransportProxyPolicy` | `WebTransportProxyPolicy.Refuse` | 0.3.0 | experimental | 🔒 | what a `webTransport` call does when a proxy applies to its URL: `Refuse` (fails with `UnsupportedOperationException`), `BypassHttpProxy` (connects directly past an HTTP or SOCKS proxy), `BypassConnectUdpProxy` (directly past a CONNECT-UDP proxy, exposing the client's address to the origin), `BypassAll` |

### `engine { http3 { expert { } } }`

`Http3ClientExpert`, *experimental*: the HTTP/3 options few applications change.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `raceHeadStart` | `RaceHeadStart` | `RaceHeadStart.Adaptive` | 0.3.0 | experimental | | head start of HTTP/3 over TCP in a race on a network where QUIC was confirmed (10 ms elsewhere): `Adaptive` (1.5 x the origin's smoothed RTT, kept for an hour on its network; 250 ms without one, 100 ms..2 s), `Fixed(delay)` (10 ms..2 s, RFC 8305 section 5), `NoRace` (TCP only after HTTP/3 failed, on every network) |
| `clearAltSvcOnNetworkChange` | `Boolean` | `true` | 0.3.0 | experimental | | drop alternatives without `persist=1` when the network changes (`network { networkId }`, else the networks `http3 { migration }` follows; with `networkId` also across restarts, RFC 7838 section 2.2); `false` keeps them |
| `connectionIdLength` | `Int` (bytes) | 8 | 0.3.0 | experimental | | length (4..20) of the connection IDs the engine's QUIC endpoints issue |
| `dispatcher` | `CoroutineDispatcher?` | `null` (a one-thread view of `Dispatchers.Default` per endpoint) | 0.3.0 | experimental | | the single-threaded dispatcher of the engine's QUIC endpoint loops |

### `engine { http2 { } }`

`Http2ClientConfig` (guide: [HTTP/2 on the client](client.md#http2-on-the-client)). Its `settings { }` block
(*experimental*) is an [`http2Settings { }`](configuration-low-level.md#low-level): our windows, SETTINGS and the limits held against the server
(its `maxConcurrentStreams` is what the server may open towards us, which a client never uses).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `enabled` | `Boolean` | `true` | 0.3.0 | stable | | offer `h2` and `http/1.1` in ALPN on every `https://` connection over TCP; `false` offers only `http/1.1`, as in 0.2 |
| `pingInterval` | `Duration?` | `null` (no PINGs) | 0.3.0 | stable | | a PING this often on every HTTP/2 connection; one still unanswered at the next ends the connection and fails its calls; at least 100 ms |
| `priorKnowledge` | `Set<HostPort>` | empty | 0.3.0 | experimental | 🔒 | the `http://` origins whose requests go over h2c, HTTP/2 over cleartext TCP with prior knowledge (RFC 9113 section 3.3): the preface at once, no fallback to HTTP/1.1, never for `https://`; cleartext, so only servers on a trusted network ([h2c on the client](client.md#h2c-on-the-client)) |

### `engine { http1 { } }`

`Http1ClientConfig`, *experimental*.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `knownServers` | `KnownServers` | `KnownServers.None` | 0.3.0 | experimental | | servers known to handle HTTP/1.1 (RFC 9112 section 6.1 user configuration): a chunked request body goes to them at once, without the first-contact `OPTIONS` probe; `All`, or `Listed(setOf(HostPort(...)))` (the origin, or for plain `http` through an HTTP proxy the proxy) |

### `engine { pool { } }`

`PoolConfig` (guide: [Connection pool](client.md#connection-pool)).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `maxConnections` | `Int` | 1000 | 0.3.0 | stable | | TCP connections (HTTP/1.1 and HTTP/2) of the engine, idle ones included; requests beyond it wait (FIFO, within the connect timeout), and an idle connection of another route is closed to make room: the oldest beyond `maxIdleConnectionsPerRoute`, else the oldest of all |
| `maxConnectionsPerRoute` | `Int` | 100 | 0.3.0 | stable | | TCP connections to one route (scheme, host, port, proxy); an HTTP/2 connection counts once however many requests it carries |
| `maxIdleConnectionsPerRoute` | `Int` | 8 | 0.3.0 | stable | | idle HTTP/1.1 keep-alive connections kept per route for `idleTimeout`; those beyond it stay reusable for 5 to 10 s, then the ones idle for longest are closed; not a connection limit; 0 keeps none, and requests say `Connection: close` ([Connection pool](client.md#connection-pool)) |
| `idleTimeout` | `Duration` | 5 min | 0.3.0 | stable | | idle HTTP/1.1 connections, and HTTP/2 and HTTP/3 connections without requests, are closed after this; for HTTP/3 the effective value is the smaller of this and `http3 { quic { maxIdleTimeout } }` (30 s) unless `quic { keepAlive }` is set |
| `maxConnectionLifetime` | `Duration?` | `null` (no limit) | 0.3.0 | stable | | age after which a connection takes no new requests; a finite value spreads load after DNS or load-balancer changes |
| `coalescing` | `Boolean` | `false` | 0.3.0 | experimental | 🔒 | an `https` request may go on another origin's HTTP/2 or HTTP/3 connection whose certificate passes every check for its host and whose address and port its host resolves to (RFC 9113 section 9.1.1, RFC 9114 section 3.3; ADR-0018); a 421 sends it once more on a connection of its own; never through a proxy, for a WebSocket, over h2c, under `Tofu` or under `ExpectedName` ([Connection coalescing](client.md#connection-coalescing-experimental)) |

### `engine { network { } }`

`ClientNetworkConfig`: name resolution and connection racing.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `dns` | `Dns` | `Dns.System` | 0.3.0 | experimental | 🔒 | resolves host names (the origin's, an alternative's, an HTTPS record target's, a proxy's; never an IP literal, never the origin's behind an HTTP or `socks5h` proxy); the answer is sorted by RFC 6724 and raced with Happy Eyeballs; bounded by the connect timeout; SNI and certificate checks use the host name, never the answer ([Name resolution](client.md#name-resolution-experimental)) |
| `httpsRecords` | `HttpsRecordSource` | `HttpsRecordSource.Off` | 0.3.0 | experimental | | HTTPS resource records (RFC 9460) as a source of HTTP/3 and of ECH in `Auto`: `System` (the OS resolver) or `Exchange { query -> response }` (your DNS-over-HTTPS client); an `http://` request to an origin with usable records gets a `307` to its `https` URL ([HTTPS records](client-http3.md#https-records-experimental)) |
| `httpsRecordWait` | `Duration` | 50 ms | 0.3.0 | experimental | | how long a request waits for the HTTPS records after the origin's addresses resolved; 50 ms (RFC 9460 section 5.1) to 1 s |
| `happyEyeballsDelay` | `Duration?` | 250 ms | 0.3.0 | stable | | Happy Eyeballs (RFC 8305) for the TCP and QUIC connects: the delay before the next address is tried while earlier attempts are pending; 100 ms..2 s, or `null` to try one address after another, which lets one silent address use up the connect timeout ([Happy Eyeballs](client.md#happy-eyeballs)) |
| `networkId` | `(() -> String?)?` | `null` (not set) | 0.3.0 | stable | | identifies the current network; a change forgets broken marks, QUIC confirmation, RTTs, the addresses that answered QUIC, HTTPS records and alternatives without `persist=1`, closes idle TCP connections and reuses none of those in use; while it is not set, the networks `http3 { migration }` follows take its place, and without either the engine sees no network change; called at the start of every request, one at a time: return quickly and make no request with this client from it (it would wait for itself) |

### `engine { proxies { } }`

`ProxiesConfig`, *experimental*; Ktor's `proxy` on the engine configuration names an explicit proxy, which always wins
(guide: [Proxies](client-proxies.md#proxies)).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `resolver` | `ProxyResolver` | `ProxyResolvers.System` | 0.3.0 | experimental | 🔒 | the proxy for requests `proxy` does not cover, per scheme, host and port (kept 30 s): `System` (the platform's settings), `Environment` (`https_proxy`, `no_proxy`...), `None` or your own; each lookup is bounded by `connectTimeout`; loopback is always direct with the built-ins |
| `credentials` | `ProxyCredentials?` | `null` | 0.3.0 | experimental | 🔒 | for the explicit `proxy` only (a resolver's proxy carries its own): SOCKS5 username/password (RFC 1929) or `Proxy-Authorization: Basic` on an HTTP proxy's CONNECT and absolute-form requests; in clear to an `http://` or SOCKS5 proxy, only inside TLS to an `https://` one |
| `tls { }` | `ClientTlsConfig` block | the engine's `tls { }` trust without what names the origin, no identity | 0.3.0 | experimental | 🔒 | the TLS of connections to an `https://` proxy and to a `connectUdp` proxy; the server name is the proxy's host and ALPN `http/1.1` (`h3` to a CONNECT-UDP proxy); an `ech { configLists }` entry for the proxy's host is offered to it |
| `connectUdp` | `ConnectUdpProxy?` | `null` | 0.3.0 | experimental | 🔒 | a CONNECT-UDP proxy (RFC 9298, MASQUE) for HTTP/3: the `https` requests it applies to go over HTTP/3 inside a UDP tunnel through it, never over TCP or directly ([HTTP/3 through a CONNECT-UDP proxy](client-proxies.md#http3-through-a-connect-udp-proxy-experimental)) |
| `pacFullWebSocketUrl` | `Boolean` | `false` | 0.3.0 | experimental, delicate | 🔒 | with `ProxyResolvers.System` on Apple platforms and Windows: the PAC script the system settings name gets a `wss://` URI whole, path and query included (RFC 6455 section 4.1); off, every script gets `wss://host[:port]/` only, as browsers give it (CVE-2016-3763, CVE-2016-5134) |

### `engine { webSockets { } }`

`ClientWebSocketsConfig`.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `maxMessageSize` | `Long` (bytes) | 16 777 216 (16 MiB) | 0.3.0 | stable | 🔒 | the largest WebSocket frame, and message once reassembled, the client takes (RFC 6455 section 10.4), over HTTP/1.1, HTTP/2 and HTTP/3; a frame whose header claims more, or that takes its message past it, closes the connection with 1009 before its payload is read; a compressed message is held to the smaller of this and `PerMessageDeflate`'s `maxInflatedMessageSize`, counted as it inflates; at least 1 |

### `engine { observability { } }`

`ClientObservability` (guide: [Observability](observability.md)).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `logger` | `KuicksilverLogger` | `KuicksilverLogger.Default` | 0.3.0 | stable | | the engine's and its QUIC endpoints' diagnostics; `Default` is the platform's logger at warnings and up (SLF4J on the JVM, Logcat on Android, `NSLog` on Apple platforms, standard error elsewhere); `KuicksilverLogger.platform(LogLevel.Info)`, `KuicksilverLogger.Stderr`, `None` or your own |
| `protocolChoiceLogLevel` | `LogLevel?` | `LogLevel.Info` | 0.3.0 | stable | | level of the logger's line for a call HTTP/3 could have served but did not, which the default logger (warnings and up) leaves out; calls over HTTP/3 or never meant for it are logged at `Debug`, but the first call to each origin whose response advertised no HTTP/3 also gets one line at this level ("no usable HTTP/3 alternative"); `null` writes none ([Why did this request not use HTTP/3?](observability.md#why-did-this-request-not-use-http3)). The first alternative marked broken on a network is one warning line whatever this says |
| `qlog` | `QlogSink?` | `null` | 0.3.0 | stable | | a qlog trace per HTTP/3 connection; wrap a file sink in `AsyncQlogSink` |
| `eventListener` | `KuicksilverEventListener?` | `null` | 0.3.0 | experimental | | call, protocol, race, Alt-Svc, DNS and pool events |
| `connectionListener` | `ConnectionListener?` | `null` | 0.3.0 | experimental | | lifecycle of every QUIC connection of the engine |

## Ktor server

`embeddedServer(Kuicksilver, configure = { … })` (`KuicksilverApplicationEngine.Configuration`): `requestHeaderTimeout`
and `allowNonAsciiFieldValues` at the top, everything else in the blocks `tls { }`, `tlsConnector { tls { } proxyProtocol { } }`,
`plainConnector { proxyProtocol { } }`, `http1 { }`, `http2 { settings { } }`,
`http3 { earlyData { } webTransport { } quic { } settings { } endpoint { expert { } } }`, `webSockets { }`, `tcp { }`
and `observability { }`. Values are checked when the server starts. Guide: [Server](server.md).

### `configure { }`

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `requestHeaderTimeout` | `Duration` | 30 s | 0.3.0 | stable | 🔒 | the time a client has to send a complete request head on every protocol: over HTTP/1.1 from the accepted connection (TLS handshake included) or the end of the previous response, then `408 Request Timeout` and close when part of a head arrived, a close without a response when nothing did; it also bounds `maxHeaderBlockTime` of `http2 { settings { } }` and `http3 { settings { } }` and the PROXY protocol header's wait (a connector with `proxyProtocol { }` needs at least 3 s) |
| `allowNonAsciiFieldValues` | `Boolean` | `true` | 0.3.0 | stable | | whether a response header may have a value with characters outside ASCII, sent as UTF-8 over HTTP/1.1, HTTP/2 and HTTP/3 (WebSocket and WebTransport handshakes included). `false`: setting one throws `IllegalArgumentException`, and the client gets a 500. Received values are read as ever: [Server](server.md) |
| `shutdownGracePeriod`, `shutdownTimeout` (Ktor) | | Ktor's | 0.2.0 | stable | | `stop` sends GOAWAY and shuts the HTTP/3 endpoints down with the grace period ([Graceful stop](server.md#graceful-stop)) |

Ktor's `connectionGroupSize`, `workerGroupSize` and `callGroupSize` are not used: calls run on `Dispatchers.IO` (64
threads, or as many as the JVM has cores if that is more; on Kotlin/Native on 64 threads beside those of
`Dispatchers.IO`), and the engine's own work (sockets, protocols, deadlines, the stop) on threads that are not counted
among those, so handlers that block all of them hold up only other calls. Ktor's own connectors (`port = …`,
`connector { }`) serve TLS once `tls { }` has an identity, and bind as Ktor says (`0.0.0.0` by default). The
deployment port of `EngineMain` without `ktor.deployment.host` (or `-host`) binds every interface as a
`tlsConnector { }` without a `host` does ([HOCON keys](#hocon-keys)). A connector bound to `::` is reported with that host, so Ktor
logs `Responding at https://:::443` for `[::]:443`; `resolvedConnectors()` keeps the bare `::`, which socket APIs take
back.

On the running engine (*experimental*):

| API | Default | What it does |
|---|---|---|
| `engine.http3Advertising` | `On` | `On`; `Clear` (`Alt-Svc: clear` on HTTP/1.1, HTTP/2 and HTTP/3 responses and in HTTP/2 ALTSVC frames, HTTP/3 still served); `Drain` (`clear`, GOAWAY to live HTTP/3 connections, new QUIC connections refused); read per response and per new client ([Turning HTTP/3 off on the server](server.md#turning-http3-off-on-the-server)) |
| `engine.http3Stats` | empty before the start | the QUIC endpoint counters of every HTTP/3 listener: datagrams, drops, refusals by admission, limits and the accept queue, handshakes ([Observability](deployment.md#observability)) |
| `engine.updateLoadBalancer(next)` | | changes `http3 { endpoint { loadBalancer } }` on the running engine |

### `configure { tls { } }`

`ServerTlsConfig`: the TLS of every TLS connector and of Ktor's own connectors; HTTP/3 on the UDP twin of a port shares it
(QUIC is TLS 1.3 only). A connector's own `tlsConnector { tls { } }` block overrides any of it for that connector: what it
does not set is the engine's, and an identity or a trust set there replaces the engine's, whichever way either was given.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `identity` | `TlsIdentity?` | `null` | 0.3.0 | stable | 🔒 | the certificate chain and key, for TCP and QUIC; a `TlsIdentity.Reloadable` can be replaced at run time ([Certificate rotation](engine-tls.md#certificate-rotation)); setting it in a block that called `pemFiles` fails |
| `pemFiles(certificateChain, privateKey)` | function | | 0.3.0 | stable | 🔒 | reads the chain (PEM, leaf first) and the unencrypted PKCS#8 key (`-----BEGIN PRIVATE KEY-----`) now, as `identity`; with `reloadInterval` the engine watches both files; a file larger than 1 MiB, a damaged one, an encrypted key or a key that does not match the chain is refused |
| `reloadInterval` | `Duration?` | `null` (read once) | 0.3.0 | stable | | how often the files of `pemFiles`, `clientCaFile` and `ocspStaplingFile` are checked; a new chain is applied once two reads a second apart agree and the key matches it, a failure keeps what is in use and is retried; needs `pemFiles` (the start fails without), except the engine's interval a connector's block inherits: next to an `identity` of its own it serves that block's `clientCaFile` and `ocspStaplingFile`; a connector's own interval also watches the files it inherits from an engine block without one ([server](server.md#tls-on-443-and-a-cleartext-port)); at least 1 s |
| `clientAuth` | `ClientAuth` | `ClientAuth.None` | 0.3.0 | stable | 🔒 | ask for (`Optional`) or require (`Required`) client certificates; other than `None` it needs `clientTrust` or `clientCaFile` ([Mutual TLS](engine-tls.md#mutual-tls-client-certificates)) |
| `clientTrust` | `TrustConfig?` | `null` | 0.3.0 | stable | 🔒 | verifies client certificates: `AnchoredCa` or `ReloadableCa` (rotated for TCP and QUIC alike), optionally under `Pinned` |
| `clientCaFile(path)` | function | | 0.3.0 | stable | 🔒 | reads the CA certificates client certificates are verified against from a PEM file now, as `clientTrust`; watched with `reloadInterval`; a file that holds a private key is refused |
| `versions` | `TlsVersions` | `TlsVersions.Tls13` | 0.3.0 | stable | 🔒 | `Tls12And13` serves TLS 1.2 clients over TCP too, under the RFC 9325 profile (ECDHE and AEAD only, Extended Master Secret, no renegotiation); HTTP/3 stays TLS 1.3 ([TLS 1.2 on the server](engine-tls.md#tls-12-on-the-server)) |
| `cipherSuites` | `CipherSuites` | `CipherSuites.Default` | 0.3.0 | stable | 🔒 | TLS 1.3 suites in preference order |
| `sniSelector` | `(suspend (ClientHelloInfo) -> ServerTlsOverride?)?` | `null` | 0.3.0 | stable | | identity per SNI name over TCP and HTTP/3: an answer's `alpn` without `h3` keeps that name off HTTP/3 and out of `Alt-Svc`, one of `h3` alone keeps it off TCP ([Certificate per name](engine-tls.md#certificate-per-name-sni)) |
| `sessionTickets` | `SessionTicketConfig` | `SessionTicketConfig.Default` | 0.3.0 | stable | 🔒 | session ticket keys and lifetimes of TLS resumption on TCP and of the QUIC side's tickets ([`SessionTicketConfig(…)`](configuration-low-level.md#low-level)) |
| `keyExchangeGroups` | `KeyExchangeGroups` | `KeyExchangeGroups.Default` | 0.3.0 | experimental | 🔒 | the server's key-exchange groups for TCP and HTTP/3, in its order of preference; no key shares; with `Tls12And13` at least one elliptic curve, and a TLS 1.2 client's P-256 certificate needs `secp256r1` ([Key exchange groups](tls.md#key-exchange-groups)) |
| `ocspStapling` | `OcspStapling?` | `null` | 0.3.0 | experimental | | the OCSP response stapled on TCP and QUIC; `update` replaces it at run time ([Certificate revocation](tls.md#certificate-revocation)) |
| `ocspStaplingFile(path)` | function | | 0.3.0 | experimental | | reads a DER `OCSPResponse` (at most 1 MiB) now, as `ocspStapling`; re-read every `reloadInterval`, or hourly without one; whether it is stapled is logged |
| `echKeys` | `EchServerKeys?` | `null` | 0.3.0 | experimental | 🔒 | Encrypted Client Hello keys (RFC 9849, shared mode) of TCP and HTTP/3; `rotate` replaces them for new handshakes; the identity must cover the keys' `public_name` ([Encrypted Client Hello on the server](engine-tls.md#encrypted-client-hello-on-the-server)) |
| `keylog` | `KeylogSink?` | `null` | 0.3.0 | delicate | 🔒 | the handshake secrets of TCP and QUIC connections as RFC 9850 key log lines; keep it null in production |

### `configure { tlsConnector { } }`

`KuicksilverTlsConnector.Builder`: a TLS connector, HTTP/2 and HTTP/1.1 over TLS on TCP and HTTP/3 on UDP on the same port
([HTTP/3 on the server](server.md#http3-on-the-server)). It needs an identity, from the engine's `tls { }` or its own.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `host` | `String?` | `null` (every interface, IPv6 and IPv4) | 0.2.0 | stable | | the address to bind, for TCP and UDP alike; `null` binds `::` with one dual-stack socket per protocol (an IPv4 client arrives as an IPv4-mapped address, and `call.request.local` reports it as the IPv4 address it is), or `0.0.0.0` where the host has no IPv6 (logged at Info); `"0.0.0.0"` keeps IPv4 alone, for TCP and UDP on every platform (0.2: `"0.0.0.0"` by default) |
| `port` | `Int` | 443 | 0.2.0 | stable | | TCP port and UDP port of HTTP/3, 0..65 535; 0 picks a free pair (`resolvedConnectors()`) |
| `proxyProtocol { }` | block | none | 0.3.0 | stable | 🔒 | the PROXY protocol on the TCP side ([below](#configure--tlsconnector--proxyprotocol----)) |
| `allowMisdirectedHosts` | `Boolean` | `false` | 0.3.0 | delicate | 🔒 | `true` turns off the `421 Misdirected Request` for hosts the connection's certificate does not name (RFC 9110 section 7.4), on HTTP/1.1, HTTP/2 and HTTP/3: only for connectors whose every client is a trusted gateway ([Misdirected requests](server-proxies.md#misdirected-requests)) |

`tls { }` on the connector takes the [`configure { tls { } }`](#ktor-server) options for this connector only.

### `configure { plainConnector { } }`

`KuicksilverPlainConnector.Builder`: Ktor's `connector { }` with the options below. **Plain only while the engine's
`tls { }` has no identity:** with `identity` or `pemFiles(…)` there, the engine serves `plainConnector { }` and Ktor's
`connector { }` with TLS, HTTP/3 on the same UDP port and `Alt-Svc`, as it does every connector. For TLS on one port and
cleartext on another (an HTTP-to-HTTPS redirect, an ACME HTTP-01 challenge), give the identity to the `tlsConnector`
alone: [Server: TLS on 443 and a cleartext port](server.md#tls-on-443-and-a-cleartext-port).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `host` | `String?` | `null` (every interface, IPv6 and IPv4) | 0.3.0 | stable | | the address to bind; `null` binds `::` dual-stack, or `0.0.0.0` where the host has no IPv6; `"0.0.0.0"` keeps IPv4 alone |
| `port` | `Int` | 80 | 0.3.0 | stable | | TCP port, 0..65 535; 0 picks a free one |
| `allowMisdirectedHosts` | `Boolean` | `false` | 0.3.0 | delicate | 🔒 | `true` serves absolute-form `https://` targets, which a plain connection otherwise answers `421 Misdirected Request` (RFC 9110 section 7.4); only for connectors whose every client is a trusted gateway |
| `h2c` | `H2cMode` | `H2cMode.Off` | 0.3.0 | experimental | 🔒 | HTTP/2 over cleartext TCP with prior knowledge (RFC 9113 section 3.3, ADR-0018): `WithHttp11` serves HTTP/1.1 and h2c, told apart by the client preface; `Only` serves h2c alone; `Upgrade: h2c` is never taken; cleartext, so only behind a trusted network or proxy; a connector the engine's `tls { }` identity makes TLS refuses it at start ([h2c on the server](server.md#h2c-on-the-server)) |
| `proxyProtocol { }` | block | none | 0.3.0 | stable | 🔒 | the PROXY protocol on this connector ([below](#configure--tlsconnector--proxyprotocol----)) |

### `configure { tlsConnector { proxyProtocol { } } }`

`ProxyProtocolConfig.Builder`, on either connector (`plainConnector { proxyProtocol { } }` too): every TCP connection must
start with a PROXY protocol header (v1 or v2) from one of the trusted sources, before the ClientHello; its client becomes
`call.request.origin`, and `tcp { maxConnectionsPerIp }` then counts the proxy. HTTP/3 takes none
([PROXY protocol](server-proxies.md#proxy-protocol)).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `trust(vararg sources)` | function | | 0.3.0 | stable | | adds the TCP peers allowed to send the header: IPv4 or IPv6 addresses or CIDR blocks (`10.0.0.0/8`, `2001:db8::/32`) without bits past the prefix or zone IDs; at least one; any other peer is closed at accept. IPv4 peers match IPv4 blocks only, also when reported as IPv4-mapped IPv6 |
| `headerTimeout` | `Duration` | 5 s | 0.3.0 | stable | | the whole header must arrive within it, counted from accept; at least 3 s ("to cover a TCP retransmit"), and cut to what is left of `requestHeaderTimeout` |
| `maxHeaderSize` | `Int` (bytes) | 4096 | 0.3.0 | stable | | the longest version 2 header taken, 232..65 551 (its length field is checked before the rest is read); version 1 is at most 107 bytes |

### `configure { http1 { } }`

`Http1ServerConfig`.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `allowBareLf` | `Boolean` | `false` | 0.3.0 | delicate | 🔒 | let a bare LF (no CR before it) end a line of an HTTP/1.1 request head or trailer section (RFC 9112 section 2.2 MAY); by default such a request gets 400 and the connection closes, since a proxy in front that reads the LF as part of a line would frame the request otherwise (section 11.2) |
| `maxRequestHeadSize` | `Int` | `65_536` | 0.3.0 | stable | 🔒 | the largest HTTP/1.1 request head in bytes (request line, field lines, line ends); a larger one gets 431 and the connection closes; 1,024..1,048,576. Raise it together with `maxFieldSectionSize` of `http2 { settings { } }` and `http3 { settings { } }`; one line is at most 8,192 bytes whatever this says |
| `maxRequestLineSize` | `Int` | `8_192` | 0.3.0 | stable | 🔒 | the longest HTTP/1.1 request line in bytes; a longer one gets 414 (501 when the method alone is that long) and the connection closes; 256..8,192, and 8,192 is the most the parser reads, so this only lowers the limit |
| `maxFieldLines` | `Int` | `100` | 0.3.0 | stable | 🔒 | the most field lines of an HTTP/1.1 request head; a head with more gets 431 and the connection closes; 1..1,000 |

### `configure { http2 { } }`

`Http2ServerConfig` (guide: [HTTP/2 on the server](server.md#http2-on-the-server)). Its `settings { }` block
(*experimental*) is an [`http2Settings { }`](configuration-low-level.md#low-level) for every HTTP/2 connection, `maxHeaderBlockTime` bounded by
`requestHeaderTimeout`.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `enabled` | `Boolean` | `true` | 0.3.0 | stable | | serve HTTP/2 on the TLS connectors: ALPN offers `h2`, then `http/1.1`, so a client that offers both gets HTTP/2 (TLS 1.3, and TLS 1.2 with `tls { versions = Tls12And13 }`); `false` keeps HTTP/1.1 alone, as in 0.2. Plain connectors serve h2c only with their own `h2c` |
| `repeatOffenderPenalty` | `Duration?` | `null` (off) | 0.3.0 | experimental | 🔒 | an address whose HTTP/2 connections end in a flood limit three times within a minute has its TCP connections closed at accept for this long (IPv6 by its /56); only for a server that sees real client addresses, never behind a NAT or a source-rewriting load balancer |
| `maxFieldLines` | `Int` | `100` | 0.3.0 | stable | 🔒 | the most fields of an HTTP/2 request's header section (pseudo-header fields not counted, split `cookie` fields as one); a request with more gets 431 on its stream, the connection stays; 1..1,000 |

### `configure { http3 { } }`

`Http3ServerConfig` (guide: [HTTP/3 on the server](server.md#http3-on-the-server)): HTTP/3 on the UDP twin of every TLS
connector's port. Its `quic { }` block is a [`quicConfig { }`](configuration-low-level.md#low-level): the engine derives and refuses
`expert { resetStreamAt }` (on with WebTransport) and `expert { cancelErrorCode }`; `flowControl { initialStreamWindow }`
must be at least 1024 (RFC 9114 section 6.2); `maxBidiStreams` (at least 100, RFC 9114 section 6.1) and
`expert { maxUniStreams }` (at least 3, RFC 9114 section 6.2) stay settable, and left alone default to 100 raised to fit
the `webTransport { }` sessions (`max(100, maxSessionsPerConnection x (initialMaxStreamsBidi + 1))`,
`max(100, 3 + maxSessionsPerConnection x initialMaxStreamsUni)`), as does `flowControl { maxConnectionWindow }`
(`max(15 MiB, maxSessionsPerConnection x initialMaxData)`); an explicit value they do not fit in fails the start. Its
`settings { }` block is an [`http3Settings { }`](configuration-low-level.md#low-level), `maxHeaderBlockTime` bounded by `requestHeaderTimeout`: the
engine derives and refuses `enableConnectProtocol` (from `webSockets { overHttp3 }`, `webTransport { enabled }` and
`connectUdp`), `h3Datagram`, `webTransport { }` and `earlyData`. The start logs at Info that an advertised HTTP/3 needs its
UDP port open.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `enabled` | `Boolean` | `true` | 0.3.0 | stable | | serve HTTP/3 on every TLS connector |
| `altSvc` | `Boolean` | `true` | 0.3.0 | stable | | add `Alt-Svc: h3=":<port>"; ma=86400` to HTTP/1.1 and HTTP/2 responses over TLS, and on HTTP/2 also send it as an ALTSVC frame per origin, refreshed every 12 hours (RFC 7838 sections 3, 4; not when the application set its own, not on 421); `engine.http3Advertising` changes it at run time |
| `altSvcPort` | `Int?` | `null` | 0.3.0 | experimental | | the UDP port the engine's `Alt-Svc` names, when clients reach HTTP/3 on another port than the bound one (a container or NAT port mapping: 8443 inside, 443 outside); `null` for the connector's own port. Only what is advertised changes; the engine's rules for when to advertise stay |
| `altSvcMaxAge` | `Duration` | 86400 s | 0.3.0 | stable | | the `ma` of the engine's `Alt-Svc`: how long a client may remember HTTP/3 after the last response that announced it; whole seconds, at least 1 |
| `required` | `Boolean` | `false` | 0.3.0 | stable | | fail the start when a TLS connector cannot serve HTTP/3 (no QUIC server on the platform, no Don't Fragment, no free TCP and UDP pair), instead of starting on HTTP/2 and HTTP/1.1 with a warning; also refuses `enabled = false` and a server without a TLS connector |
| `maxFieldLines` | `Int` | `100` | 0.3.0 | stable | 🔒 | the most fields of an HTTP/3 request's header section (pseudo-header fields not counted, split `cookie` fields as one); a request with more gets 431 on its stream, the connection stays; 1..1,000 |
| `idleTimeout` | `Duration?` | 45 s | 0.3.0 | experimental | | how long an HTTP/3 connection stays open without a request before it gets GOAWAY and is closed (a request in flight, a WebSocket, a WebTransport session or a tunnel is never idle), and how long a request body may send no byte before the handler's read fails and the client gets 408; `null` turns both off. Not the QUIC idle timeout (`quic { maxIdleTimeout }`), which a client's PINGs keep from firing |
| `connectUdp` | `Boolean` | `false` | 0.3.0 | experimental | 🔒 | take CONNECT-UDP requests (RFC 9298, ADR-0024) into the pipeline for `connectUdp(proxy)` routes; without it they are answered 501 ([CONNECT-UDP over HTTP/3](server.md#connect-udp-over-http3-experimental)) |

### `configure { http3 { earlyData { } } }`

`ServerEarlyDataConfig`, *experimental* ([0-RTT](zero-rtt.md), ADR-0015).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `enabled` | `Boolean` | `false` | 0.3.0 | experimental | 🔒 | accept 0-RTT on HTTP/3: only the requests `policy` declares replayable run before the handshake completes; not with client certificates |
| `policy` | `Http3EarlyDataPolicy` | `WaitForHandshake()` | 0.3.0 | experimental | 🔒 | `WaitForHandshake(replayable)` (the others wait for the handshake) or `Reject425(replayable)`; `replayable` admits GET, HEAD and OPTIONS by default. It also decides over HTTP/1.1, HTTP/2 and HTTP/3 which requests a gateway marked `Early-Data` run; the others get 425 |

### `configure { http3 { webTransport { } } }`

`ServerWebTransportConfig`, *experimental* ([WebTransport](realtime.md#webtransport-over-http3-experimental)): WebTransport over
HTTP/3 (draft-ietf-webtrans-http3-17) to `webTransport(path) { }` routes. It turns on Extended CONNECT, H3_DATAGRAM and
RESET_STREAM_AT and needs QUIC datagrams.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `enabled` | `Boolean` | `false` | 0.3.0 | experimental | | serve WebTransport |
| `maxSessionsPerConnection` | `Int` | 4 | 0.3.0 | experimental | | sessions a client may open on one connection (`SETTINGS_WT_MAX_SESSIONS`); one more is refused with `H3_REQUEST_REJECTED` |
| `initialMaxStreamsBidi` | `Long` | 24 | 0.3.0 | experimental | | bidirectional streams a client may open in one session at first (`SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI`) |
| `initialMaxStreamsUni` | `Long` | 24 | 0.3.0 | experimental | | unidirectional streams a client may open in one session at first |
| `initialMaxData` | `Long` (bytes) | 3 932 160 | 0.3.0 | experimental | | bytes a client may send in one session at first, over all its streams (`SETTINGS_WT_INITIAL_MAX_DATA`) |

### `configure { http3 { endpoint { } } }`

`ServerEndpointConfig`: the QUIC endpoint of each HTTP/3 listener (one per TLS connector). Its `expert { }` block
(*experimental*, below) holds the connection ID length and the endpoint's admission internals.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `loops` | `Int` | 1 | 0.3.0 | stable | | endpoint loops on the UDP port: a socket each with `SO_REUSEPORT` on Linux and Android, one socket routed in process elsewhere ([Several loops on one port](quic-servers.md#several-loops-on-one-port)) |
| `maxConnections` | `Int` | 10 000 | 0.3.0 | stable | 🔒 | QUIC connections each listener holds over all its loops, handshakes included; beyond it a new client is refused with CONNECTION_REFUSED (`EndpointStats.connectionsRefusedLimits`) |
| `maxConnectionsPerIp` | `Int?` | 256 | 0.3.0 | stable | 🔒 | QUIC connections of one client IP on each listener, over all its loops, ports ignored; `null` turns the limit off. Beyond it a new client is refused with CONNECTION_REFUSED, and a warning is logged. Raise it when many clients share one address (NAT, kube-proxy, a UDP load balancer): [QUIC connection limits](deployment.md#quic-connection-limits) |
| `acceptQueue` | `Int` | 128 | 0.3.0 | stable | | handshaken QUIC connections waiting for the HTTP/3 accept loop on each listener; while full, a new client is refused with CONNECTION_REFUSED (`EndpointStats.connectionsRefusedAcceptQueue`) |
| `admission` | `ConnectionAdmission` | `ConnectionAdmission.default()` | 0.3.0 | stable | 🔒 | admission of new QUIC connections: the default asks for a Retry above 256 handshakes in flight or 8 MiB of their buffers; `ConnectionAdmission.AlwaysRetry` validates every address first |
| `maxConnectionLifetime` | `Duration?` | `null` (no limit) | 0.3.0 | stable | | a server connection older than this gets GOAWAY: its requests in flight finish, new ones go to another connection; what still runs on it as long again after that, at most 5 minutes, is cut (NO_ERROR) |
| `loadBalancer` | `QuicLbConfig?` | `null` | 0.3.0 | experimental | | QUIC-LB connection IDs of every listener (draft-ietf-quic-load-balancers-21); `engine.updateLoadBalancer(next)` changes it on the running engine ([Behind a load balancer](quic-servers.md#behind-a-load-balancer)) |

### `configure { http3 { endpoint { expert { } } } }`

`ServerEndpointExpert`, *experimental*: the connection ID length of the listeners, and the admission internals of
[`quicEndpointConfig { expert { } }`](configuration-low-level.md#low-level), which these options set.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `connectionIdLength` | `Int` (bytes) | 8 | 0.3.0 | experimental | | length (4..20) of the connection IDs the listeners issue; with `loadBalancer` the QUIC-LB configuration's, and setting it fails the start (`... is derived by the engine`) |
| `initialAdmissionQueue` | `Int` | 1024 | 0.3.0 | experimental | | new Initials queued for admission per receive batch, at least 1; more are dropped |
| `rejectInitialFromReflectivePorts` | `Boolean` | `true` | 0.3.0 | experimental, delicate | 🔒 | drop Initials from source ports 53, 123, 1900, 5353 and 11211 (reflection attacks) |
| `statelessPerAddressPerSecond` | `Int` | 8 | 0.3.0 | experimental | 🔒 | stateless answers (Retry, Version Negotiation, Stateless Reset, refusals) per client address per second, at least 1; Stateless Resets are counted apart, under the same limit |
| `statelessTotalPerSecond` | `Int` | 1000 | 0.3.0 | experimental | 🔒 | stateless answers per second over all addresses, at least 1; Stateless Resets are counted apart, under the same limit |

### `configure { webSockets { } }`

`ServerWebSocketsConfig`.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `overHttp2` | `Boolean` | `true` | 0.3.0 | stable | | with HTTP/2 on: advertise `SETTINGS_ENABLE_CONNECT_PROTOCOL` and serve RFC 8441 WebSockets (Extended CONNECT) to `webSocket {}` routes; browsers' `wss://` then comes over HTTP/2; `false` leaves WebSockets on HTTP/1.1 ([WebSockets over HTTP/2](realtime.md#websockets-over-http2)) |
| `overHttp3` | `Boolean` | `true` | 0.3.0 | stable | | accept RFC 9220 WebSockets over HTTP/3; with `false` a WebSocket CONNECT gets 501 |
| `maxMessageSize` | `Long` (bytes) | 16 777 216 (16 MiB) | 0.3.0 | stable | 🔒 | the largest WebSocket frame, and message once reassembled, the server takes from a client (RFC 6455 section 10.4), over HTTP/1.1, HTTP/2 and HTTP/3; a frame whose header claims more, or that takes its message past it, closes the connection with 1009 before its payload is read; at least 1 |

### `configure { tcp { } }`

`TcpLimitsConfig`: the TCP connections of every connector, HTTP/1.1 and HTTP/2 alike: their idle timeout and limits
([Connection limits](server.md#connection-limits)).

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `idleTimeout` | `Duration` | 45 s | 0.3.0 | stable | | a TCP connection without requests for this long is closed: an HTTP/1.1 one both directions, an HTTP/2 one after GOAWAY (HTTP/1.1: counted from the end of the last handler, so work a handler does after its response is not cut); a response the client's socket takes nothing of ends the connection after the longer of this and 5 minutes; a request body that sends no byte for this long fails the handler's read (HTTP/1.1: 408 and close). `EngineMain` sets it from `ktor.deployment.connectionIdleTimeoutSeconds`; HTTP/3 has `http3 { quic { maxIdleTimeout } }` |
| `maxConnections` | `Int` | 10 000 | 0.3.0 | stable | 🔒 | TCP connections (TLS handshakes included) each connector holds at once, one whose client is gone until its last handler has ended; at the limit it stops accepting and the OS backlog holds new clients; keep it below `ulimit -n`; at least 1 |
| `maxConnectionsPerIp` | `Int?` | `null` (off) | 0.3.0 | stable | 🔒 | TCP connections of one client address (IPv6 whole; IPv4-mapped as IPv4) on a connector; one over it is reset at accept, before TLS, and reported to `connectionRefused`; behind a proxy, load balancer, SNAT or NAT every client shares one address, so turn it on (256, say) only when the server faces clients directly; with `proxyProtocol` the address is the proxy's. Off by default, unlike QUIC's (256): the TCP handshake proves the address before any state is kept, and proxies in front of TCP are common |

### `configure { observability { } }`

`ServerObservability`.

| Option | Type | Default | Since | Status | 🔒 | Description |
|---|---|---|---|---|---|---|
| `logger` | `KuicksilverLogger` | `ServerObservability.ApplicationLog` | 0.3.0 | stable | | where the engine's diagnostics go: listeners, TCP, HTTP/1.1, HTTP/2 and HTTP/3 connections, the watched TLS files and the HTTP/3 endpoints ([Observability](quic-operations.md#observability)); `ApplicationLog` is Ktor's `environment.log`; a warning about one call's answer goes to the application's log either way |
| `qlog` | `QlogSink?` | `null` | 0.3.0 | stable | | a qlog trace per HTTP/3 connection; wrap a file sink in `AsyncQlogSink` |
| `connectionListener` | `ConnectionListener?` | `null` | 0.3.0 | experimental | | lifecycle of every QUIC connection of the listeners |
| `eventListener` | `KuicksilverServerEventListener?` | `null` | 0.3.0 | experimental | | connection and request events over HTTP/1.1, HTTP/2 and HTTP/3 |

## HOCON keys

`EngineMain` (`mainClass = io.kuicksilver.ktor.server.EngineMain`) reads `application.conf`; the same keys work in
`application.yaml`. A key is the path of its option in the server's DSL under `kuicksilver.`, with three exceptions: the
TLS files (`kuicksilver.tls.certificateChain`, `privateKey`, `clientCa`, `ocspStapling`, `echKeys`), the
`kuicksilver.connector` block for the deployment port (a Ktor connector, which has no DSL block) and Ktor's own
`ktor.deployment.connectionIdleTimeoutSeconds`. Guide: [EngineMain and configuration keys](server-config-file.md#enginemain-and-configuration-keys).
Without `ktor.deployment.host` (and `-host`) the deployment port binds every interface of both families, as a
`tlsConnector { }` without a `host`: one dual-stack socket per protocol on `::`, or `0.0.0.0` where the host has no IPv6
(logged at Info); Ktor's own engines bind `0.0.0.0` there. An explicit `ktor.deployment.host = "0.0.0.0"` keeps IPv4 alone.

```hocon
ktor.deployment.port = 443                                               # no host: every interface, IPv6 and IPv4
ktor.application.modules = [ com.example.ApplicationKt.module ]
kuicksilver.tls {
    certificateChain = "/etc/letsencrypt/live/example.com/fullchain.pem"
    privateKey       = "/etc/letsencrypt/live/example.com/privkey.pem"   # unencrypted PKCS#8
    reloadInterval   = 1h
    # versions = tls12And13                                            # old clients without TLS 1.3
}
# kuicksilver.http3.endpoint.maxConnectionsPerIp = off                   # behind a NAT or kube-proxy
```

Values: `true` or `false` for a switch (nothing else); a duration as `Duration.parse` reads it (`30s`, `1h`, `PT30S`),
in whole milliseconds (`1.5ms` is refused); an enumeration's names in any case; `off` for "none" or "no limit" where an option has one, and `0` there is refused
(`kuicksilver.tcp.maxConnectionsPerIp: use off instead of 0`). A value goes to the same option as the DSL and passes the
same checks; a refusal names the key. Every key under `kuicksilver.` must be one of these: an unknown key fails the start
(`kuicksilver.http3.quic.maxConnections is not a Kuicksilver key; did you mean kuicksilver.http3.endpoint.maxConnections?`),
and a key of 0.2.x or of an earlier 0.3.0 snapshot names the key that replaced it
([Migrating from 0.2.x](configuration-migrating.md#migrating-from-02x)). No old key is read. The library's own
[system properties](configuration-low-level.md#system-properties-and-environment-variables) are not keys: give them to the JVM with `-D`, which
goes with every form of the configuration; in the file they are refused.

| Key | Value | Default | Since | Sets |
|---|---|---|---|---|
| `kuicksilver.requestHeaderTimeout` | a duration | 30 s | 0.3.0 | `requestHeaderTimeout` |
| `kuicksilver.allowNonAsciiFieldValues` | `true` or `false` | `true` | 0.3.0 | `allowNonAsciiFieldValues` |
| `kuicksilver.tls.certificateChain` | a PEM file, leaf first | | 0.2.0 | with `privateKey`: `tls { pemFiles(…) }`, and the deployment port serves TLS and HTTP/3 |
| `kuicksilver.tls.privateKey` | a PEM file, unencrypted PKCS#8 | | 0.2.0 | with `certificateChain` |
| `kuicksilver.tls.reloadInterval` | a duration, or `off` | `off` | 0.3.0 | `tls { reloadInterval }`: how often the TLS files are checked for a renewed certificate, CA bundle or OCSP response |
| `kuicksilver.tls.clientAuth` | `none`, `optional` or `required` | `none` | 0.3.0 | `tls { clientAuth }`; other than `none` needs `clientCa` (and the other way round) |
| `kuicksilver.tls.clientCa` | a PEM file of CA certificates | | 0.3.0 | `tls { clientCaFile(…) }` |
| `kuicksilver.tls.versions` | `tls13` or `tls12And13` | `tls13` | 0.3.0 | `tls { versions }` |
| `kuicksilver.tls.keyExchangeGroups` | a list of `KeyExchangeGroups` names, the most preferred first, or one string of them separated by `:` or `,` | the default groups | 0.3.0 | `tls { keyExchangeGroups }` |
| `kuicksilver.tls.ocspStapling` | a DER OCSP response file | | 0.3.0 | `tls { ocspStaplingFile(…) }` |
| `kuicksilver.tls.echKeys` | a list of ECH key PEM files, or one comma-separated string | | 0.3.0 | `tls { echKeys }`, read at startup |
| `kuicksilver.connector.allowMisdirectedHosts` | `true`/`false` | `false` | 0.3.0 | `allowMisdirectedHosts` of the deployment port |
| `kuicksilver.connector.h2c` | `off`, `withHttp11` or `only` | `off` | 0.3.0 | h2c on the cleartext deployment port; refused with the TLS files |
| `kuicksilver.connector.proxyProtocol.trustedSources` | a list, or one comma-separated string, of addresses and CIDR blocks | | 0.3.0 | turns the PROXY protocol on for the deployment port: `proxyProtocol { trust(…) }` |
| `kuicksilver.connector.proxyProtocol.headerTimeout` | a duration | 5 s | 0.3.0 | `proxyProtocol { headerTimeout }`; needs `trustedSources` |
| `kuicksilver.connector.proxyProtocol.maxHeaderSize` | bytes, 232..65 551 | 4096 | 0.3.0 | `proxyProtocol { maxHeaderSize }`; needs `trustedSources` |
| `kuicksilver.http1.allowBareLf` | `true`/`false` | `false` | 0.3.0 | `http1 { allowBareLf }` |
| `kuicksilver.http1.maxRequestHeadSize` | bytes, 1024..1 048 576 | 65 536 | 0.3.0 | `http1 { maxRequestHeadSize }` |
| `kuicksilver.http1.maxRequestLineSize` | bytes, 256..8192 | 8192 | 0.3.0 | `http1 { maxRequestLineSize }` |
| `kuicksilver.http1.maxFieldLines` | 1..1000 | 100 | 0.3.0 | `http1 { maxFieldLines }` |
| `kuicksilver.http2.enabled` | `true`/`false` | `true` | 0.3.0 | `http2 { enabled }` |
| `kuicksilver.http2.repeatOffenderPenalty` | a duration, or `off` | `off` | 0.3.0 | `http2 { repeatOffenderPenalty }` |
| `kuicksilver.http2.maxFieldLines` | 1..1000 | 100 | 0.3.0 | `http2 { maxFieldLines }` |
| `kuicksilver.http3.enabled` | `true`/`false` | `true` | 0.3.0 | `http3 { enabled }` |
| `kuicksilver.http3.altSvc` | `true`/`false` | `true` | 0.3.0 | `http3 { altSvc }` |
| `kuicksilver.http3.idleTimeout` | a duration, or `off` | 45 s | 0.3.0 | `http3 { idleTimeout }` |
| `kuicksilver.http3.altSvcPort` | 1..65535 | the connector's port | 0.3.0 | `http3 { altSvcPort }` |
| `kuicksilver.http3.altSvcMaxAge` | a duration in whole seconds | 24 h | 0.3.0 | `http3 { altSvcMaxAge }` |
| `kuicksilver.http3.required` | `true`/`false` | `false` | 0.3.0 | `http3 { required }` |
| `kuicksilver.http3.maxFieldLines` | 1..1000 | 100 | 0.3.0 | `http3 { maxFieldLines }` |
| `kuicksilver.http3.earlyData.enabled` | `true`/`false` | `false` | 0.3.0 | `http3 { earlyData { enabled } }` (the policy is code only) |
| `kuicksilver.http3.endpoint.loops` | 1..255 | 1 | 0.3.0 | `http3 { endpoint { loops } }` |
| `kuicksilver.http3.endpoint.maxConnections` | at least 1 | 10 000 | 0.3.0 | `http3 { endpoint { maxConnections } }` |
| `kuicksilver.http3.endpoint.maxConnectionsPerIp` | at least 1, or `off` | 256 | 0.3.0 | `http3 { endpoint { maxConnectionsPerIp } }` |
| `kuicksilver.http3.endpoint.acceptQueue` | at least 1 | 128 | 0.3.0 | `http3 { endpoint { acceptQueue } }` |
| `kuicksilver.http3.endpoint.expert.connectionIdLength` | bytes, 4..20 | 8 | 0.3.0 | `http3 { endpoint { expert { connectionIdLength } } }` |
| `kuicksilver.http3.quic.maxIdleTimeout` | a duration, or `off` (none advertised) | 30 s | 0.3.0 | `http3 { quic { maxIdleTimeout } }` |
| `kuicksilver.http3.quic.handshakeTimeout` | a positive duration | 10 s | 0.3.0 | `http3 { quic { handshakeTimeout } }` |
| `kuicksilver.http3.quic.keepAlive` | a duration, at most 3/4 of the idle timeout, or `off` | `off` | 0.3.0 | `http3 { quic { keepAlive } }`: PINGs that keep a quiet connection (and a NAT's mapping) open |
| `kuicksilver.http3.quic.maxBidiStreams` | 100..2^60 | 100 | 0.3.0 | `http3 { quic { maxBidiStreams } }`: concurrent requests per connection, at least 100 (RFC 9114 section 6.1) |
| `kuicksilver.http3.quic.pathMtu.maxReceive` | bytes, 1200..1500 (the endpoint's datagram slots) | 1452 | 0.3.0 | `http3 { quic { pathMtu { maxReceive } } }` |
| `kuicksilver.http3.quic.pathMtu.initial` | bytes, 1200..65 527 | 1200 | 0.3.0 | `http3 { quic { pathMtu { initial } } }` |
| `kuicksilver.http3.quic.pathMtu.maxSend` | bytes, 1200..65 527 | 65 527 | 0.3.0 | `http3 { quic { pathMtu { maxSend } } }` ([Tunnels and NAT paths](quic-transport.md#tunnels-and-nat-paths-wireguard)) |
| `kuicksilver.http3.quic.pathMtu.discovery` | `true`/`false` | `true` | 0.3.0 | `http3 { quic { pathMtu { discovery } } }` |
| `kuicksilver.http3.quic.migration.allow` | `true`/`false` | `true` | 0.3.0 | `http3 { quic { migration { allow } } }` |
| `kuicksilver.http3.quic.expert.maxUniStreams` | at least 3 (RFC 9114 section 6.2) | 100, raised for WebTransport | 0.3.0 | `http3 { quic { expert { maxUniStreams } } }` |
| `kuicksilver.webSockets.overHttp2` | `true`/`false` | `true` | 0.3.0 | `webSockets { overHttp2 }` |
| `kuicksilver.webSockets.overHttp3` | `true`/`false` | `true` | 0.3.0 | `webSockets { overHttp3 }` |
| `kuicksilver.webSockets.maxMessageSize` | bytes, at least 1 | 16 777 216 | 0.3.0 | `webSockets { maxMessageSize }` |
| `kuicksilver.tcp.maxConnections` | at least 1 | 10 000 | 0.3.0 | `tcp { maxConnections }` |
| `kuicksilver.tcp.maxConnectionsPerIp` | at least 1, or `off` | `off` | 0.3.0 | `tcp { maxConnectionsPerIp }` |
| `ktor.deployment.connectionIdleTimeoutSeconds` (Ktor) | seconds | 45 | 0.2.0 | `tcp { idleTimeout }` |

The `kuicksilver.tls.*` keys other than the two files need `certificateChain` and `privateKey`, and
`kuicksilver.connector.proxyProtocol.headerTimeout` and `maxHeaderSize` need `trustedSources`: the start fails otherwise.

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
