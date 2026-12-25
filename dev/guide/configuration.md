# Configuration reference

**What this page is for.** It is the reference for every Kuicksilver option: where it is set, its type, default, the
release that introduced it, its stability and whether a wrong value weakens security. Use it to look up one option; the
guides explain how options work together.

**Before you start**

- Options belong to the modules `io.kuicksilver:kuicksilver-quic`, `-tls`, `-http3`, `-http2`, `-ktor-client` and
  `-ktor-server` (version `0.3.0-rc1` or newer; `io.kuicksilver:kuicksilver-bom` pins the modules to one version). A module
  brings along the modules it is built on, so you add the highest one you use.
- Built with Kotlin 2.4.20: JVM and Android need Kotlin 2.3 or newer, Kotlin/Native 2.4.x
  ([Kotlin version](stability.md#kotlin-version)). The engine options need Ktor 3.6.x
  ([Ktor: Supported Ktor versions](ktor.md#supported-ktor-versions)).
- Coming from 0.2.x or a 0.3.0 snapshot: [Migrating from 0.2.x](configuration-migrating.md#migrating-from-02x) maps every old name to its new place.

**How to use this page.** Start with the [first screen](#first-screen): the few options most applications set, all
stable. Every other option sits in a block, and the heading of its section is the block's path in the DSL
(`engine { http3 { stall { } } }`): [Ktor client](configuration-ktor.md#ktor-client), [Ktor server](configuration-ktor.md#ktor-server), the
[configuration-file keys](configuration-ktor.md#hocon-keys) of `EngineMain`, and the [low-level](configuration-low-level.md#low-level) builders that the engines' `quic { }`
and `settings { }` blocks also take. A minimal working setup is in [Server](server.md) and
[Client](client.md).

**The columns.** *Since* names the release that introduced the option under this name and in this block (`0.3.0`: first
published in 0.3.0-rc1; an option that moved to a block in 0.3.0 is `0.3.0`). *Status* is the option's stability
([stability](stability.md)): `experimental` needs `@OptIn(ExperimentalKuicksilverApi::class)`, `delicate`
`@OptIn(DelicateKuicksilverApi::class)` (an option that can only weaken a default). Experimental status goes by block: an
experimental block makes everything in it experimental, `expert { }` is always experimental, and an experimental option
inside a stable block is one whose type is experimental or a feature with an ADR of its own (each such exception is listed in
`tools/check/config-table.spec`). 🔒 marks an option whose wrong value weakens security, opens a denial of service or leaks
data (`@SecuritySensitive`, [threat model](https://github.com/kuicksilver/kuicksilver/blob/6f0667bf6051b897ec0b3e98bbdd43e128c0bd4a/docs/spec/threat-model.md)): read its description before you change it.

All configuration objects are immutable and validated when built: a builder's `build()` (or the DSL function around it),
the creation of the client engine or the start of the server throws `IllegalArgumentException` naming the first value out
of range by its block path, or `TlsException.Config` for a TLS setting. What an engine derives from other options
(ALPN, the connection ID length, the HTTP/3 stream minimum, Extended CONNECT...) cannot be set in its blocks: an
assignment fails with `... is derived by the engine (<why>); remove it`. Problems that only show at run time are in
[troubleshooting](troubleshooting.md). `tools/check/config-table.sh` checks every public option of the configuration
classes against these tables: defaults, releases, status and 🔒 included.

Contents: [first screen](#first-screen) · [where options are set](#where-each-option-is-set) · [Ktor client](configuration-ktor.md#ktor-client) ·
[Ktor server](configuration-ktor.md#ktor-server) · [HOCON keys](configuration-ktor.md#hocon-keys) · [low level](configuration-low-level.md#low-level) (QUIC, TLS, HTTP/3, HTTP/2) ·
[system properties and environment variables](configuration-low-level.md#system-properties-and-environment-variables) · [fixed limits](configuration-low-level.md#fixed-limits) ·
[migrating from 0.2.x](configuration-migrating.md#migrating-from-02x)

## First screen

The options most applications set, one table per engine. All of them are stable: none needs an opt-in. Everything else
keeps a sound default.

### First screen: Ktor client

`HttpClient(Kuicksilver) { engine { … } }`; with no options at all the first request to a host goes over TCP (HTTP/2 or
HTTP/1.1) and HTTP/3 follows once the server announced it with `Alt-Svc`.

Without configuring anything, the client falls back to TCP when HTTP/3 fails, speaks HTTP/2 or HTTP/1.1 over TCP, offers
TLS 1.2 and 1.3 with the platform's trust store (TLS 1.2 with ECDHE key exchange and AEAD ciphers only; TLS 1.3 only is
`tls { versions = TlsVersions.Tls13 }`), tries IPv6 and IPv4 addresses (Happy Eyeballs), logs warnings and up through the
platform's logger (SLF4J on the JVM, standard error when no SLF4J binding is on the class path; Logcat on Android; `NSLog`
on Apple platforms), and keeps 0-RTT and connection migration off.

| Option | Type | Default | Status | What it is for |
|---|---|---|---|---|
| `engine { connectTimeout }` | `Duration` | 10 s | stable | the connect timeout (TCP + TLS, or the QUIC handshake) when `HttpTimeout` sets none |
| `engine { socketTimeout }` | `Duration?` | 10 s | stable | the time without progress on a call, in either direction, when `HttpTimeout` sets none (OkHttp's read and write timeouts); `null` for none; leaves WebSocket and SSE sessions alone, while `HttpTimeout`'s value, even a client-wide one, cuts a quiet SSE session ([Timeouts](client.md#timeouts)) |
| `engine { http3 { hints } }` | `Set<HostPort>` | empty | stable | your own API's origins: HTTP/3 from their first request |
| `engine { http3 { altSvcStore } }` | `AltSvcStore` | in memory | stable | `FileAltSvcStore(File(context.filesDir, "altsvc.tsv"))` remembers HTTP/3 across restarts |
| `engine { http3 { allowed } }` | `() -> Boolean` | `{ true }` | stable | a remote kill switch for HTTP/3 |
| `engine { http3 { enabled } }` | `Boolean` | `true` | stable | `false`: TCP only |
| `engine { http3 { discovery } }` | `Http3Discovery` | `Auto` | stable | `Preferred` tries HTTP/3 first for every origin, `H3Only` never uses TCP |
| `engine { tls { trust } }` | `TrustConfig` | `Platform` | stable | your own CA (`TrustConfig.fromPemFile(path)`); pins per host go in `tls { pins { } }` |
| `engine { tls { identity } }` | `TlsIdentity?` | `null` | stable | a client certificate (mTLS) |
| `engine { observability { logger } }` | `KuicksilverLogger` | `KuicksilverLogger.Default` (the platform's, warnings and up) | stable | `KuicksilverLogger.platform(LogLevel.Info)` while you debug "why not HTTP/3" |

On a phone, `http3 { migration = Http3ConnectionMigration.followDefaultNetwork(connectivity) }` keeps HTTP/3 connections
across a switch between Wi-Fi and the mobile network; it is experimental (its type is), so it is not on this screen.
Certificate pins per host are `tls { pins { add("api.example.com", pin, backupPin) } }`
([`engine { tls { pins { } } }`](configuration-ktor.md#engine--tls--pins----)), and a server or middlebox whose HTTP/2 is broken gets
`http2 { enabled = false }`.

### First screen: Ktor server

`embeddedServer(Kuicksilver, configure = { … })`; one `tlsConnector { }` serves HTTP/2 and HTTP/1.1 on TCP and HTTP/3 on
UDP on the same port.

Without configuring anything but the certificate, the server speaks HTTP/2 and HTTP/1.1 on TCP and HTTP/3 on UDP of the
same port, announces HTTP/3 with `Alt-Svc`, allows TLS 1.3 only (TLS 1.2 for old clients: `tls { versions }`), logs through
Ktor's application log, and keeps 0-RTT and WebTransport off. A `tlsConnector` without a `host` listens on every
interface, IPv6 and IPv4; Ktor's own `embeddedServer(..., port = ...)` connector listens on IPv4 `0.0.0.0` only,
so `[::1]` does not reach it.

| Option | Type | Default | Status | What it is for |
|---|---|---|---|---|
| `configure { tls { pemFiles(certificateChain, privateKey) } }` | function | | stable | the certificate chain and the unencrypted PKCS#8 key, from files (certbot) |
| `configure { tls { reloadInterval } }` | `Duration?` | `null` | stable | picks up a renewed certificate (`1.hours`) |
| `configure { tls { identity } }` | `TlsIdentity?` | `null` | stable | the certificate from code instead of files |
| `configure { tls { versions } }` | `TlsVersions` | `Tls13` | stable | `Tls12And13` for old clients without TLS 1.3 |
| `configure { tlsConnector { port } }` | `Int` | 443 | stable | TCP and UDP port; open both in the firewall |
| `configure { tlsConnector { host } }` | `String?` | `null` (every interface, IPv6 and IPv4: `::`, logged by Ktor as `https://:::443`) | stable | one address only |
| `configure { http2 { enabled } }` | `Boolean` | `true` | stable | `false` for a middlebox that breaks HTTP/2 |
| `configure { http3 { endpoint { maxConnectionsPerIp } } }` | `Int?` | 256 | stable | `null` behind a NAT or kube-proxy, where clients share one address |
| `configure { tcp { maxConnectionsPerIp } }` | `Int?` | `null` | stable | 256 for a server that faces its clients directly |
| `configure { observability { logger } }` | `KuicksilverLogger` | `ServerObservability.ApplicationLog` (Ktor's `environment.log`) | stable | the engine's diagnostics elsewhere |

Behind an L4 load balancer that sends the PROXY protocol: `tlsConnector { proxyProtocol { trust("10.0.0.0/8") } }`. The
same server from `application.conf`: [HOCON keys](configuration-ktor.md#hocon-keys).

## Which setting controls what

Some goals have several settings that look alike. Each does one thing:

| Goal | Setting | What it does |
|---|---|---|
| HTTP/3 off on the client | `engine { http3 { enabled = false } }` | TCP only, fixed when the client is created |
| | `engine { http3 { allowed } }` | asked before each request: a remote kill switch; `client.closeHttp3Connections()` (experimental) drops the open ones ([Turning HTTP/3 off remotely](client-http3.md#turning-http3-off-remotely)) |
| | `engine { http3 { discovery } }` | when HTTP/3 is tried: after `Alt-Svc` (`Auto`), first (`Preferred`), only (`H3Only`) |
| HTTP/3 off on the server | `http3 { enabled = false }` | no UDP listener at all |
| | `http3 { altSvc = false }` | HTTP/3 is served but not announced (a load balancer announces it, or nobody) |
| | `engine.http3Advertising` | at run time: announce, clear the announcement, drain ([Turning HTTP/3 off on the server](server.md#turning-http3-off-on-the-server)) |
| Connections per client address | `http3 { endpoint { maxConnectionsPerIp } }` (256) | QUIC connections; `null` behind a NAT or kube-proxy, where clients share one address |
| | `tcp { maxConnectionsPerIp }` (`null`) | TCP connections; 256 for a server that faces its clients directly ([Connection limits](server.md#connection-limits)) |
| Connect timeout | `HttpTimeout`'s `connectTimeoutMillis` | wins when set |
| | `engine { connectTimeout }` (10 s) | used when `HttpTimeout` sets none; bounds the QUIC and TLS handshakes too |
| Time without progress on a call | `HttpTimeout`'s `socketTimeoutMillis` | wins when set (`INFINITE_TIMEOUT_MS`: none for that request) |
| | `engine { socketTimeout }` (10 s) | used when `HttpTimeout` sets none; not on WebSocket sessions, SSE and WebTransport ([Timeouts](client.md#timeouts)) |
| | `http3 { quic { maxIdleTimeout } }`, `http2 { pingInterval }` | watch the connection, not a call: a dead connection fails every call on it with its own error |
| Certificate pins | `engine { tls { pins { } } }` | per host, OkHttp's patterns |
| | `engine { tls { trust = TrustConfig.Pinned(…) } }` | every host of the client; not together with `pins { }` |
| Idle connections | client `pool { idleTimeout }` (5 min) | pooled connections without requests are closed after this |
| | `http3 { quic { maxIdleTimeout } }` (30 s) | QUIC's own idle timeout, negotiated with the peer: an HTTP/3 connection closes after the smaller of this and `pool { idleTimeout }` unless `quic { keepAlive }` is set |
| | server `tcp { idleTimeout }` (45 s) | TCP connections without requests (`ktor.deployment.connectionIdleTimeoutSeconds` in `EngineMain`) |
| | server `requestHeaderTimeout` (30 s) | the time for a complete request head, on every protocol |
| Keeping a quiet connection alive | `http3 { quic { keepAlive } }` | QUIC PINGs |
| | `engine { http2 { pingInterval } }` | HTTP/2 PINGs, which also detect a dead connection |
| | Ktor's `WebSockets { pingIntervalMillis }` | WebSocket pings |

## Where each option is set

The DSL path of an option and its configuration-file key are the same (`http3 { endpoint { maxConnections } }` is
`kuicksilver.http3.endpoint.maxConnections`); the low-level builders are the same in both engines.

| Object | Kotlin API | Ktor client | Ktor server | `EngineMain` keys |
|---|---|---|---|---|
| [`QuicConfig`](configuration-low-level.md#low-level) | `quicConfig { }` | `engine { http3 { quic { } } }` | `http3 { quic { } }` | `kuicksilver.http3.quic.*` (some options) |
| [`QuicEndpointConfig`](configuration-low-level.md#low-level) | `quicEndpointConfig { }` | `http3 { expert { connectionIdLength; dispatcher } }`, `observability { }` | `http3 { endpoint { } }` (with `expert { connectionIdLength; … }`), `observability { }` | `kuicksilver.http3.endpoint.*` |
| [`TlsConfig`](configuration-low-level.md#low-level) | `tlsConfig(role) { }` | `engine { tls { } }`, `proxies { tls { } }` | `tls { }`, `tlsConnector { tls { } }` | `kuicksilver.tls.*` |
| [`Http3Settings`](configuration-low-level.md#low-level) | `http3Settings { }` | `engine { http3 { settings { } } }` | `http3 { settings { } }` | |
| [`Http2Settings`](configuration-low-level.md#low-level) | `http2Settings { }` | `engine { http2 { settings { } } }` | `http2 { settings { } }` | |

## The parts of this page

- [Configuring the Ktor client and server](configuration-ktor.md): Ktor client; Ktor server; HOCON keys
- [Low-level options, properties and fixed limits](configuration-low-level.md): Low level; System properties and environment variables; Fixed limits
- [Migrating the configuration from 0.2.x](configuration-migrating.md): Migrating from 0.2.x

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
