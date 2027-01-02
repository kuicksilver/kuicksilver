# Ktor client engine

**What this page is for.** What `HttpClient(Kuicksilver)` does and how to tune it: the mobile first screen,
timeouts, HTTP/2, h2c, the connection pool and coalescing, Happy Eyeballs and name resolution.

**Before you start**

- Words such as origin, alternative, route or race: the [glossary](glossary.md).
- The first client: [Quickstart](quickstart.md#4-run-the-client). The options most clients set:
  [configuration: first screen](configuration.md#first-screen-ktor-client).
- The imports of the code blocks: [Ktor engines: Imports](ktor.md#imports).
- Related pages: how the client finds and uses HTTP/3 in [HTTP/3 in the Ktor client](client-http3.md); pins and client
  certificates in [TLS in the Ktor engines](engine-tls.md); [proxies](client-proxies.md); why a request did not use HTTP/3
  in [Observability and diagnostics](observability.md).

## First screen

The most common client configures nothing: `HttpClient(Kuicksilver)` ([Minimal example](ktor.md#minimal-example)). Its
timeouts are OkHttp's: 10 s to connect (`engine { connectTimeout }`) and 10 s without progress on a call
(`engine { socketTimeout }`, [Timeouts](#timeouts)), and no limit on a whole call. Ktor's `HttpTimeout` sets its own
values, which win. Create the client once and share it: it holds the connections, what it learned from `Alt-Svc` and the
TLS session tickets:

```kotlin
val client = HttpClient(Kuicksilver) {
    engine {
        http3 { discovery = Http3Discovery.Auto }    // the default: TCP first, HTTP/3 after Alt-Svc
    }
    install(HttpTimeout) { connectTimeoutMillis = 5_000; socketTimeoutMillis = 15_000 }
}
```

A mobile app talking to its own API adds a handful of options, all stable but `migration`. `context` is the app's
Android `Context`, `connectivity` the system's `ConnectivityManager` (from the application context: the client lives as
long as the process, so build it once in your `Application` or DI scope, never per Activity, which it would keep alive) and `remoteConfig` your own remote configuration;
`followDefaultNetwork` is an Android-only extension (the iOS and macOS one takes no argument):

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // only for http3 { migration }
import io.kuicksilver.ktor.client.followDefaultNetwork

val connectivity = context.applicationContext.getSystemService(ConnectivityManager::class.java)
val client = HttpClient(Kuicksilver) {
    engine {
        connectTimeout = 10.seconds
        socketTimeout = 10.seconds                                                   // no progress this long fails the call
        http3 {
            hints = setOf(HostPort("api.example.com", 443))                         // HTTP/3 from the first request
            altSvcStore = FileAltSvcStore(File(context.filesDir, "altsvc.tsv"))     // remember HTTP/3 across restarts
            allowed = { remoteConfig.http3Enabled }                                  // remote kill switch
            migration = Http3ConnectionMigration.followDefaultNetwork(connectivity)  // Wi-Fi <-> LTE without a reset
        }
        observability { logger = KuicksilverLogger.platform(LogLevel.Info) }         // while you debug "why not HTTP/3"
    }
}
```

The default logger, `KuicksilverLogger.Default`, is the platform's (SLF4J on the JVM, Logcat on Android, `NSLog` on Apple
platforms, standard error elsewhere) at warnings and up: the line per call that says why HTTP/3 was not used is Info
([Why did this request not use HTTP/3?](observability.md#why-did-this-request-not-use-http3)), hence the `LogLevel.Info`
logger while you debug. On the JVM without an SLF4J binding on the class path, the lines go to standard error instead. Every option, with its block, type, default and stability, is in the [configuration
reference](configuration-ktor.md#ktor-client).

**A private CA is a separate client.** A trust other than the platform's holds for every host the client talks to: a
client that trusts only your CA fails on every public host (`UnknownIssuer`). Give your internal API a client of its own:

```kotlin
val internal = HttpClient(Kuicksilver) {
    engine { tls { trust = TrustConfig.fromPem(caPem) } }   // caPem: your CA's PEM text; TrustConfig.fromPemFile(path) for a file
}
```

## Timeouts

| Timeout | Default | Set with | Fails with |
|---|---|---|---|
| connect (name resolution, the wait for a pool slot, TCP + TLS or the QUIC handshake) | 10 s | `HttpTimeout`'s `connectTimeoutMillis`, else `engine { connectTimeout }` | `ConnectTimeoutException`, whose message names the timeout that fired (`connect_timeout=500 ms`) |
| socket: time without progress on a call, in either direction | 10 s | `HttpTimeout`'s `socketTimeoutMillis`, else `engine { socketTimeout }` (`null`: none) | `SocketTimeoutException` |
| request (one request, redirects and retries each start it again) | none | `HttpTimeout`'s `requestTimeoutMillis` | `HttpRequestTimeoutException` |

The socket timeout is an inactivity timeout, as Ktor defines it ("maximum time of inactivity between two data packets")
and as OkHttp's `readTimeout` and `writeTimeout` are: while the request body goes out and the response head is awaited,
every piece of the body the connection takes and every byte of the response that arrives restarts it, so an upload or a
download that keeps moving never times out however long it takes, and one that stalls (the server stops reading or
answering, the application stops writing) fails that long after its last progress. Over HTTP/2 and HTTP/3 an upload that waits for its
turn behind another one on the same connection does not time out while the server reads that one. Every read of the
response body then has it on its own; what is left of the upload has none once the response head is there. `HttpTimeout`'s
value wins when set, for the client or for one request
(`timeout { socketTimeoutMillis = HttpTimeoutConfig.INFINITE_TIMEOUT_MS }` turns it off for that request).

- **Left alone by default:** WebSockets (the opening handshake is bounded by the connect timeout, the session by its
  pings), SSE (requests of Ktor's `SSE` plugin, and a `text/event-stream` response to a request whose `Accept` asked for
  it) and WebTransport sessions. An event stream nobody asked for keeps the timeout: a server cannot turn it off by its
  choice of `Content-Type`.
- **`HttpTimeout`'s socket timeout reaches them, also the client-wide one:** Ktor's plugin copies a client-wide
  `socketTimeoutMillis` to every request, WebSocket and SSE ones included (only its request timeout leaves them out), as
  if each request had set it. An SSE session then fails with `SocketTimeoutException` once its events are further apart
  than that; a WebSocket's opening handshake is bounded by it, a quiet WebSocket session is never cut. To keep a client-wide
  socket timeout off quiet event streams, set it as `engine { socketTimeout }` instead of in `HttpTimeout`, or turn it
  off on the session's request: `client.sse(url, request = { timeout { socketTimeoutMillis =
  HttpTimeoutConfig.INFINITE_TIMEOUT_MS } }) { … }`.
- **A long poll** whose server holds the answer longer than 10 s sets its own on the request:
  `timeout { socketTimeoutMillis = 60_000 }`.
- **The connection's own watches** do not change it. QUIC's idle timeout (`http3 { quic { maxIdleTimeout } }`, 30 s) and
  HTTP/2 PINGs (`http2 { pingInterval }`) end a dead connection and fail every call on it with the connection's error;
  the socket timeout ends one call that made no progress, on a connection that may be alive. With the defaults the socket
  timeout fires first. On an HTTP/3 connection whose stall detection declared a stall (`http3 { stall { } }`), the socket
  timeout stands still while the stall lasts, for the request and for its response body: a request that may be repeated
  goes over TCP at once, any other work waits for the path up to `stall { abandonAfter }` and then fails with
  `QuicStalledException`; when the path comes back the socket timeout starts over. A socket timeout that runs out as a
  stall is being declared has the `QuicStalledException` as its `cause`.

### What the connect timeout covers

`HttpTimeout`'s `connectTimeoutMillis` when set, else `engine { connectTimeout }`. It counts per connection, so a call that
sets up several can take a multiple of it:

- **Without HTTPS records** an HTTP/3 race and its fallback to TCP each get it.
- **With HTTPS records** ([experimental](client-http3.md#https-records-experimental)) their resolution and their endpoints
  share twice the timeout, each endpoint gets at most the timeout, and the origin after them gets it again for each
  setup. In all that is at most twice the timeout plus the origin's setups, by mode
  ([endpoint selection](https://github.com/kuicksilver/kuicksilver/blob/4d2b053d625930124022e64e0a5fdf212b9dadbc/docs/spec/endpoint-selection.md#budgets)): up to 5 times for `Auto` and `H3Only`; 10 times for
  `Preferred` (HTTP/3, then TCP); none for an origin whose every endpoint has `ech`; for a WebTransport session once for
  all its connections, and 10 s each for SETTINGS and the CONNECT per try, up to five tries.
- **To bound the whole call**, set `HttpTimeout`'s `requestTimeoutMillis`: it has no default.
- **A WebSocket over HTTP/1.1** also waits at most this long for the answer to its opening handshake
  (`ConnectTimeoutException`).
- **The QUIC and TLS handshakes** are bounded by it too. TLS over TCP, to the origin or to an `https://` proxy, has no
  deadline besides it, so a handshake that takes too long is a `ConnectTimeoutException`.

## Android and iOS

- **Android.** The whole setup on one page: [Android](android.md). `minSdk` 24; the AAR carries the native library for arm64-v8a, armeabi-v7a and x86_64, the `INTERNET`
  and `ACCESS_NETWORK_STATE` permissions (merged into your manifest) and its R8 rules (applied by R8 as consumer rules,
  nothing to add: [troubleshooting: Android](troubleshooting-platforms.md#android)). `http://` follows the app's Network Security
  Config, and so does the default trust (`TrustConfig.Platform`), its `<pin-set>` included; another `TrustConfig` does
  not read the Network Security Config's anchors or pins. Keep HTTP/3 alive across a switch between Wi-Fi and the mobile
  network with `http3 { migration = Http3ConnectionMigration.followDefaultNetwork(connectivity) }`
  ([Connection migration](client-http3.md#connection-migration)), and remember alternatives across app restarts with a
  `FileAltSvcStore`. A runnable Android and iOS app that uses the client engine is
  [compose-demo](https://github.com/kuicksilver/kuicksilver/blob/4d2b053d625930124022e64e0a5fdf212b9dadbc/samples/compose-demo/README.md): a Compose Multiplatform app (its `androidApp` and iOS targets)
  with a small server; its README says how to start the server and install the app on an emulator or a phone.
- **iOS.** Through Kotlin Multiplatform (a static framework), with Swift calling a Kotlin facade of yours; first decide
  whether you need Kuicksilver there at all: [iOS](ios.md#do-you-need-kuicksilver-on-ios). App Transport Security does
  not apply to Kuicksilver's own sockets ([App Store](app-store.md)); `followDefaultNetwork()` follows the default path
  as on Android. What a suspension does to calls, pooled connections and the engine's socket:
  [iOS: App lifecycle](ios.md#app-lifecycle).

## Closing the client

`client.close()` returns at once: the calls in flight finish, then the engine closes its pools, its UDP endpoints (every
QUIC connection on them, with its CONNECTION_CLOSE) and its selector in the background. An app that exits right after,
and wants its qlog traces complete, waits for that with the usual Ktor engine idiom,
`client.engine.coroutineContext.job.join()` (0.3.0). The join first waits for every call in flight: a response body
until it is read or cancelled, a WebSocket or SSE session until it is closed. Only then are the endpoints closed, and the
join returns once every one of them finished closing, which includes `close()` on the qlog trace of every connection.
An `AsyncQlogSink` writes on its own coroutine, so `flush()` it after the join to have the files written. The join has no
bound of its own: a body nobody reads or a session nobody closes holds it for as long as it stays open, so wrap the join
in `withTimeout` where the exit must not wait for them.

## HTTP/2 on the client

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
val client = HttpClient(Kuicksilver) {
    engine {
        http2 {
            pingInterval = 30.seconds                           // a keep-alive PING; null (the default): none
            settings { initialStreamWindow = 1 shl 20 }  // our windows and limits (threat model 3.23)
        }
    }
}
```

Every `https://` connection over TCP offers `h2` and `http/1.1` in ALPN (RFC 9113 section 3.2); when the server picks
`h2` the responses report `HttpProtocolVersion.HTTP_2_0` and one connection per route carries the requests as streams.
This holds directly, through an HTTP CONNECT tunnel and through SOCKS5 (ALPN is inside the TLS session with the origin,
as with OkHttp), in every `http3 { discovery }` mode but `H3Only`, with `http3 { enabled = false }`, and whatever `http3 { allowed }` says: the HTTP/3 kill
switch does not turn HTTP/2 off. `http2 { enabled = false }` offers only `http/1.1`, as in 0.2. The `http2` block is stable; `priorKnowledge` (h2c) and
`settings { }` are experimental.

- **Not HTTP/2.** `http://`, unless its origin is listed for h2c ([h2c on the client](#h2c-on-the-client)). A WebSocket opens no HTTP/2 connection of its own: see
  WebSockets below. No server push (the client sends SETTINGS_ENABLE_PUSH = 0; a PUSH_PROMISE
  ends the connection), and no connection coalescing across origins unless turned on ([Connection
  coalescing](#connection-coalescing-experimental)). `priority(...)` goes as the end-to-end `priority`
  field, with an RFC 7540 weight in the HEADERS until the server says it ignores those (RFC 9218 section 2.1.1).
- **Repeats.** A request the server did not process, a stream above a GOAWAY's last stream or refused with
  REFUSED_STREAM (RFC 9113 section 8.7), goes again on another stream or connection, at most twice, whatever its
  method; a streamed body already consumed fails the call with `RequestBodyConsumedException` instead. A server that answers
  HTTP_1_1_REQUIRED makes its route offer only `http/1.1` for 5 minutes (doubling up to 2 days at each new refusal):
  `ProtocolDiagnostics.fallback` says `H2Refused`. The request itself goes again over HTTP/1.1 only when the server did
  not process it, or when it is idempotent with a body that can be sent again (a GET, say); a POST the server may have
  processed is not sent twice: that call fails with `Http11RequiredException`, and the application can send it again,
  which then goes over HTTP/1.1. Any other HTTP/2 failure fails
  the call with `Http2Exception` (`StreamReset`, `ConnectionClosed`, `MalformedMessage`, `FieldSectionTooLarge`); there
  is no silent repeat over HTTP/1.1.
- **Never-indexed fields** (RFC 7541 sections 6.2.3 and 7.1.3, experimental): `neverIndex("x-api-key")` in the request
  builder sends the named fields as literals never indexed (the engine does so on its own for every `authorization`
  and `proxy-authorization` value, and for `cookie` values under 20 bytes; over HTTP/3 for every `cookie` value), and `response.neverIndexedHeaders` lists the response fields
  the server sent so. A proxy built on both engines keeps the representation by passing those names to `neverIndex` on
  the message it forwards. Over HTTP/3 the same API carries QPACK's 'N' bit (RFC 9204 section 4.5.4); over HTTP/1.1 the
  list is empty and `neverIndex` changes nothing.
- **Responses** are checked against RFC 9113 section 8: a malformed one (an invalid field, a content-length that does
  not match the content) fails with `Http2Exception.MalformedMessage`. A response field section above
  `settings { maxFieldSectionSize }` (64 KiB) fails its call, not the connection.
- **Flow control follows the application's reading**: the server gets window back as the body is read, so a body the
  application does not read stops the server at the stream window (512 KiB, growing to 6 MiB while the application
  keeps up) instead of filling memory. The other requests on the connection go on meanwhile, until the unread bodies of
  the connection together hold `settings { maxConnectionWindow }` (15 MiB): from then on every response on it waits for
  one of them to be read or cancelled.
- **No wait for the server's SETTINGS.** The request that opens a connection goes out right after our preface (RFC 9113
  §3.4), saving a round trip on every new connection. It is the only one before the server's SETTINGS: other requests for
  the route wait for them and then open streams within their SETTINGS_MAX_CONCURRENT_STREAMS, so a burst never meets a
  server's refusal (REFUSED_STREAM, or PROTOCOL_ERROR, which §5.1.2 also allows and which would fail the call).
- **Deadlines.** The server's SETTINGS (its preface) must arrive within what the connect timeout left after TCP and TLS,
  else the connection ends with SETTINGS_TIMEOUT: the call fails with `ConnectTimeoutException` when its request had no
  content or the content had not started, else with `Http2Exception.ConnectionClosed` (a request whose body went out is
  not one that never left). Ours must be acknowledged within `settings { settingsAckTimeout }` (10 s) of the server's
  preface. A connection quiet for 10 s is checked with a PING before it takes a
  request (half the connect timeout at most, 5 s; one PING per connection, shared by the requests that wait); one that
  does not answer takes no new request and the request goes to a new connection. Calls still running on it are not cut:
  the connection gets GOAWAY and closes once they are done (or closes at once when none run). With
  `pool { maxConnectionsPerRoute = 1 }` such a connection keeps the route's only slot until those calls end, and new requests
  wait for it within their connect timeout. Within an exchange, a response that does not come or stops, and a send window
  that stays shut before the response head came, are bounded by the socket timeout (`HttpTimeout`); once the head is there
  the reads of the response decide, so a server may answer first and take the rest of the upload later, as over HTTP/1.1
  and HTTP/3. With `pingInterval` a connection whose PING is still unanswered at the next one is closed and its
  calls fail; with neither, a connection that dies mid-exchange holds the call until TCP gives up, as over HTTP/1.1.
- **TLS 1.2.** The client allows TLS 1.2 by default ([TLS versions on the client](engine-tls.md#tls-versions-on-the-client))
  and offers `h2` there too, so a server without TLS 1.3 gets HTTP/2 over TLS 1.2 under RFC 9113 section 9.2: SNI from the URL's host, no TLS compression, and
  the TLS 1.2 suites of the profile, ECDHE with an AEAD (`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` with P-256 among them),
  none of which section 9.2.2 prohibits. Renegotiation stays refused: a server that asks for one (a HelloRequest) ends
  the connection with PROTOCOL_ERROR (section 9.2.1) and the calls on it fail with `Http2Exception.ConnectionClosed`
  (`code == PROTOCOL_ERROR`, `byPeer == false`); over HTTP/1.1 the renegotiation is refused and the connection goes on.
- **Events and diagnostics.** `protocolSelected` comes once the connection is in hand and names its protocol
  (`HTTP_2_0`), then `connectionAcquired(HTTP_2_0, reused)`; the race reports `raceEnded(winner = HTTP_2_0)`; and
  `ProtocolDiagnostics.protocol` is `HTTP_2_0` (its `fallback` still says why HTTP/3 was not used).
- **WebSockets** (RFC 8441). A `wss://` WebSocket goes over HTTP/2 when its origin has an HTTP/2 connection already
  (opened by an earlier request, as in Chromium) whose server enabled Extended CONNECT (SETTINGS_ENABLE_CONNECT_PROTOCOL
  = 1, section 3): an Extended CONNECT with `:protocol = websocket` on a new stream, without `Sec-WebSocket-Key`,
  `Connection` and `Upgrade` (section 5); the session's `call.response.version` is `HTTP_2_0`. A connection whose
  server's SETTINGS have not arrived yet is waited for, at most 1 s (within the connect timeout), before the WebSocket
  decides (section 3: a client "MAY use the Extended CONNECT" only "upon receipt of SETTINGS_ENABLE_CONNECT_PROTOCOL with a
  value of 1"); without them by then it goes
  over HTTP/1.1. Otherwise (no HTTP/2 connection, a server without
  the setting, a connection without a free stream, HTTP_1_1_REQUIRED) the WebSocket opens a connection of its own that
  offers `http/1.1` only and upgrades as in 0.2; a WebSocket never opens an HTTP/2 connection. A 2xx answer opens the
  session after its `Sec-WebSocket-Extensions` and `Sec-WebSocket-Protocol` were checked against the offer (an extension
  or a subprotocol not offered fails the handshake with `WebSocketException`, RFC 6455 section 4.1); any other answer
  fails it as an HTTP/1.1 answer without 101 does. The frames go within the server's flow-control windows (a send stall
  is bounded by the socket timeout) and come in through the stream's own window. A session that ends in order sends its
  END_STREAM only after the server's (at most 5 s after both Closes, then anyway; the stream is reset with CANCEL only
  when the server's END_STREAM has not come 5 s after that); a handshake refused here resets the stream with CANCEL, and a call that failed or
  was cancelled once the session was open closes it with a Close (1001 Going Away, or the application's own code) as one
  cancelled after its Close does (see [HTTP/3 on the client](client-http3.md#http3-on-the-client)). As over HTTP/1.1, one WebSocket per remote host
  is in its handshake at a time (RFC 6455 section 4.1).

## h2c on the client

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
val client = HttpClient(Kuicksilver) {
    engine {
        http2 {
            // these http:// origins speak HTTP/2 over cleartext TCP (h2c, prior knowledge); every other stays HTTP/1.1
            priorKnowledge = setOf(HostPort("backend.internal", 8080))
        }
    }
}
```

An `http://` request whose origin (host and port as in the URL) is in `http2 { priorKnowledge }` goes over HTTP/2 on
cleartext TCP (RFC 9113 section 3.3, experimental; [ADR-0018](https://github.com/kuicksilver/kuicksilver/blob/4d2b053d625930124022e64e0a5fdf212b9dadbc/docs/adr/0018-h2c-and-coalescing-in-030.md)): the client
connection preface right after the TCP connect, no TLS, no ALPN, never `Upgrade: h2c` (deprecated by section 3.1). The
list is per origin, where OkHttp's `Protocol.H2_PRIOR_KNOWLEDGE` turns a whole client to h2c: the application names the
servers it knows, and every other `http://` request stays HTTP/1.1. Nothing is learned (section 3.3: a server that once
spoke h2c may not again), and a listed origin does not have to be on loopback; the per-origin opt-in is the gate, as
grpc-go's `insecure.NewCredentials()` is per channel.

- **No fallback.** A listed server that speaks HTTP/1.1 only, or a TLS port, fails the call (its answer is no SETTINGS
  frame); only a server that ends the connection with HTTP_1_1_REQUIRED gets HTTP/1.1, as over TLS.
- **Never for `https://`** (section 3.3: HTTP/2 over TLS "MUST use protocol negotiation in TLS"), and never HTTP/3: an
  `http://` origin learns no alternative, neither from `Alt-Svc` fields nor from ALTSVC frames on an h2c connection.
  With `network { httpsRecords }` an HTTPS record still upgrades the request to `https://` first (RFC 9460 section 9.5).
- **Proxies.** Through an HTTP proxy the h2c connection goes in a CONNECT tunnel (an absolute-form request would be
  HTTP/1.1), as OkHttp does; through SOCKS5 as any other connection. The tunnel is a CONNECT to the origin's cleartext
  port (80, say), which many proxies refuse (squid's default `SSL_ports` allows CONNECT to 443 only): such a proxy fails
  the call with its answer to the CONNECT. `Proxy-Authorization` goes on the CONNECT only, never on the HTTP/2 stream. The pool keeps h2c connections per route (origin
  and proxy), apart from the `https://` ones of the same host.
- **The rest is HTTP/2 on the client**: one multiplexed connection per route, repeats, deadlines (the server's SETTINGS
  within the connect timeout), `pingInterval`, `settings` and diagnostics (`HTTP_2_0`; `fallback` says `NotSecure`,
  why not HTTP/3). A `ws://` WebSocket to a listed origin goes as an Extended CONNECT (`:scheme http`, RFC 8441 section
  5) on the origin's h2c connection; with none open, the WebSocket opens it (pooled for the requests after it) and waits
  for its SETTINGS (at most 1 s): an h2c-only server has no HTTP/1.1 Upgrade to offer. A server whose SETTINGS do not
  allow Extended CONNECT (section 3) gets the HTTP/1.1 Upgrade on a connection of its own, as over TLS.
- **Cleartext** (CWE-319): list only servers on a trusted network or behind a sidecar that protects the hop. On Android
  the app's cleartext policy applies as to any `http://` request.

## Connection pool

```kotlin
val client = HttpClient(Kuicksilver) {
    engine {
        pool {
            maxConnections = 1000              // TCP connections (HTTP/1.1, HTTP/2) of the engine, idle ones included
            maxConnectionsPerRoute = 100       // ... to one route (scheme, host, port, proxy)
            maxIdleConnectionsPerRoute = 8     // idle keep-alive connections kept per route
            idleTimeout = 5.minutes            // idle HTTP/1.1, HTTP/2 and HTTP/3 connections are closed after this
            maxConnectionLifetime = null       // age after which a connection takes no new requests; null: none
        }
    }
}
```

| Setting | Default | Compared with |
|---|---|---|
| `maxConnections` | 1000 | CIO `maxConnectionsCount` 1000; OkHttp `Dispatcher.maxRequests` 64 (requests, not sockets) |
| `maxConnectionsPerRoute` | 100 | CIO `endpoint.maxConnectionsPerRoute` 100; OkHttp `maxRequestsPerHost` 5 |
| `maxIdleConnectionsPerRoute` (idle per route) | 8 | OkHttp `ConnectionPool` 5 idle in all; Java's `HttpClient` and Apache HttpClient 5 have no such limit |
| `idleTimeout` | 5 min | OkHttp keep-alive 5 min; CIO `keepAliveTime` 5 s |
| `maxConnectionLifetime` | null (none) | neither OkHttp nor CIO has one |

The limits are CIO's, so moving from CIO changes nothing; they guard against a runaway caller rather than shape traffic
(OkHttp's lower numbers limit requests, and HTTP/2 multiplexes behind them). The idle timeout is OkHttp's: long enough
to reuse a connection across bursts, short enough that a forgotten client does not hold sockets for long. A connection
the server closed meanwhile is detected when it is taken from the pool and replaced. When the close is only seen after a
request went out on it, an idempotent request goes once more, on a new connection: the route's other idle ones are closed.

- **Requests in parallel over HTTP/1.1.** Every request in flight needs a connection of its own, and between two rounds of
  them all are idle for an instant. So the idle connections beyond `maxIdleConnectionsPerRoute` are not closed at once: they
  stay reusable for 5 seconds at least and 10 at most, then those idle for longest are closed down to the limit. 32 requests
  in parallel, round after round, use the same 32 connections; within 10 seconds of the last round 8 are left, and
  `idleTimeout` ends those. If your rounds are more than 5 seconds apart and larger than the limit, raise it to their size.
  What bounds the connections open to a server is `maxConnectionsPerRoute`.
- **No idle connections.** With `maxIdleConnectionsPerRoute = 0` every HTTP/1.1 connection closes after its exchange, also
  when another request waits for one. The request says so (`Connection: close`, added to the options of a `Connection`
  header of your own), so the server closes too. A streamed body, or one in memory above 64 KiB, goes without it: a server
  that reads `close` may close as soon as it has answered, and an upload still under way would be cut. WebSocket handshakes
  do not carry it either.
- **HTTP/1.1 limits.** A request beyond `maxConnectionsPerRoute` or `maxConnections` waits, in arrival order, for a
  connection to come back or close; waiting and connecting share the connect timeout, so a request that waits too long
  fails with `ConnectTimeoutException`, as with CIO (`HttpTimeout`'s request timeout, if shorter, ends it first with
  `HttpRequestTimeoutException`). A full route does not hold up requests to other routes, and when only the total is
  exhausted an idle connection of another route is closed to make room: the oldest of the routes with more than
  `maxIdleConnectionsPerRoute`, else the oldest of all, HTTP/1.1 or HTTP/2. A cancelled or
  timed-out waiter leaves the queue without taking or losing a slot. WebSocket connections hold their slot while open.
- **HTTP/2.** One connection per route while it has a free stream under the server's SETTINGS_MAX_CONCURRENT_STREAMS;
  it counts once toward `maxConnectionsPerRoute` and `maxConnections` however many requests it carries. When it is
  full a second one opens, within those limits; at the limits a request waits for a free stream within the connect
  timeout. A request not yet written when the server lowers that number below what is open is treated the same.
  Requests that start together toward a new origin open one connection: one connects while the others wait for it (ALPN is known only after the TLS handshake) and use it when it is HTTP/2, or connect on their own when it is
  HTTP/1.1; an origin last seen on HTTP/1.1 does not make them wait. A connection
  without requests for `idleTimeout`, or past `maxConnectionLifetime`, is sent GOAWAY and closes once its requests are
  done; a server's GOAWAY moves new requests to a new connection.
- **HTTP/3.** One QUIC connection per origin carries all requests, also when the origin is reached under several
  names (its host, an `Alt-Svc` alternative, an HTTPS-record target) that resolve to the same address and port: as RFC
  9114 section 3.3 asks, a second name finds the connection already there and shares it. Origins share one only with
  `pool { coalescing }` ([Connection coalescing](#connection-coalescing-experimental)). When the server's MAX_STREAMS
  credit is used up, a request waits for the next credit on that connection instead of failing or opening another
  connection; the request timeout bounds the wait (`HttpRequestTimeoutException`), and so does the socket timeout,
  which covers the time without progress until the response head. A connection without requests for `idleTimeout` is closed (QUIC's
  own idle timeout, `http3 { quic { maxIdleTimeout } }` (30 s) and the server's, may end it first: the effective idle time
  of an HTTP/3 connection is the smaller of the two unless `http3 { quic { keepAlive } }` is set); one past `maxConnectionLifetime` takes
  no new requests and closes once its requests are done. Every close the client chooses sends the server a GOAWAY first.
- **Cleanup.** A background task of the engine closes expired connections; it sleeps until the next expiry, at most
  `idleTimeout` and at most a minute, and stops when the client closes. Per-origin bookkeeping lives only while an
  origin has connections or waiting requests, so a client that talks to many origins does not grow without bound.

## Connection coalescing (experimental)

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
val client = HttpClient(Kuicksilver) {
    engine {
        // another origin's HTTP/2 or HTTP/3 connection may carry a request when its certificate passes every check
        // for the request's host and that host resolves to its address (off by default)
        pool { coalescing = true }
    }
}
```

With `pool { coalescing = true }` (off by default; [ADR-0018](https://github.com/kuicksilver/kuicksilver/blob/4d2b053d625930124022e64e0a5fdf212b9dadbc/docs/adr/0018-h2c-and-coalescing-in-030.md)) a request for
one `https` origin may go on an open HTTP/2 or HTTP/3 connection of another origin, as RFC 9113 section 9.1.1 and RFC 9114
section 3.3 allow: two names behind one wildcard certificate or one CDN certificate then share a connection, a handshake
and a congestion window. A request goes there only when both conditions of RFC 9110 section 4.3.3 hold:

- **The address.** The request's host resolves now (through `network { dns }`, NAT64 synthesis included) to the address and port the
  connection is connected to; over HTTP/3 the name is that of the request's own HTTP/3 endpoint (the origin, an
  `Alt-Svc` alternative or an HTTPS-record target). It is checked for every request, so a DNS answer that changed takes
  the next request elsewhere. Another port is another destination.
- **The certificate.** The chain the server presented passes every check a new connection to the request's host would
  make ("The certificate presented by the server MUST satisfy any checks that the client would perform when forming a
  new TLS connection for the host in the URI", RFC 9113 section 9.1.1): the `tls { trust }` (anchors, CRLs, validity now; the
  platform's verifier or a `Custom` verifier is asked about the new host), the pins, the name (a `*.example.com` covers
  one label, `example.com` and `a.b.example.com` not; an address literal needs an iPAddress entry), the security level
  and the staple (under `RequireStapled`, or for a must-staple certificate, the connection's server must have stapled an
  OCSP response that is still fresh). Checked once per connection and host; when the connection's ECH was accepted, or
  the host has an ECH configuration, the platform's verifier makes no network request about the host (RFC 9849 section
  10.7). A certificate that fails for the new host alone (it does not name it, a custom verifier refuses it) leaves the
  connection to its own origin; one that fails for the connection's own origin as well (expired, revoked, a stale staple)
  retires it: its requests finish, every origin's next request opens a new connection (RFC 9114 section 3.3), and one
  Warn line of the engine's `observability { logger }` per connection says why (the reason for the connection's own origin, and what the new
  host met). That line names both hosts, as an audit log needs (RFC 9110 section 4.3.4); filter it in your `logger` if
  host names must stay out of your logs.

A server that does not serve the host on that connection answers 421 (Misdirected Request; our server does for a host
its certificate does not name, and for any name but the SNI on a connection an `sniSelector` set up). The request then
goes once more, whatever its method, on a connection of its own origin (RFC 9110 section 15.5.20), and the connection
takes no further request of that host; a streamed body that the first attempt consumed fails the call with
`RequestBodyConsumedException` instead. A 421 on the origin's own connection is the call's answer. `ProtocolDiagnostics.attempts` counts
both attempts and the listener gets `retry`.

Never coalesced: requests through a proxy and connections through one (`proxy`, `proxies { resolver }`,
`proxies { connectUdp }`), so
a request the application routes through a proxy never takes a direct connection and the other way round; h2c; WebSockets
and WebTransport sessions; `TrustConfig.Tofu` (a key is remembered for a name only from a handshake with that name) and
`TrustConfig.ExpectedName`, also under `Pinned` (the certificate does not have to name the host; RFC 9110 section 4.3.3
attributes authority only to a certificate that does); an
HTTP/3 connection still in its handshake (0-RTT); an HTTP/2 connection without a free stream (the request opens its own
instead of waiting). Coalescing never brings HTTP/3 to a request that would not use it: over HTTP/3 it only spares the
handshake of a request that has an HTTP/3 endpoint of its own. Session tickets stay per origin (a coalesced request
resumes nothing and stores nothing), and the client certificate is the engine's `tls { identity }` for every origin. An ALTSVC
frame on a request stream of a connection that carried another origin is ignored (it does not say whose it is); each
response's `Alt-Svc` field is learned for its own origin. On an HTTP/2 connection other origins may share, `cookie` is
always sent as a literal HPACK never indexes (RFC 7541 section 7.1: a shared compression table lets one origin's
requests probe another's values), which costs the compression of longer cookies there. No ORIGIN frame (RFC 8336) is
used. `ProtocolDiagnostics.reason` says how HTTP/3 was chosen, not whether the connection is shared: a coalesced HTTP/3
request reports the path that led to HTTP/3 (`Race`, `HttpsRecord`, `Configuration`, ...), never `ExistingConnection`
(that one means a connection of the request's own origin), and its `connection` is the snapshot of the shared
connection.

Turn it on where the servers behind a shared certificate are one service, or answer 421 for the names they do not
serve: a TLS-terminating middlebox that picks the back end by SNI and does neither sends the request to the wrong back
end (RFC 9113 section 9.1.1), and a trust mistake then reaches every origin the connection carries. OkHttp and browsers
coalesce by default; Go's `net/http` and curl do not.

## Happy Eyeballs

Every connection the engine makes to a host name, HTTP/1.1 and HTTP/2 over TCP, HTTP/3 over QUIC, to the origin, to an
alternative and to an HTTP proxy, follows Happy Eyeballs version 2 (RFC 8305; details and the RFC text in
[RFC 8305](https://github.com/kuicksilver/kuicksilver/blob/4d2b053d625930124022e64e0a5fdf212b9dadbc/docs/spec/rfc/8305.md)):

- **Resolution.** With the system's resolver (the default; `network { dns }` sets [your own](#name-resolution-experimental)), the
  name's IPv6 (AAAA) and IPv4 (A) addresses are asked for separately, IPv6 first: one `getaddrinfo`
  per family on two threads, on the JVM and Android through Kuicksilver's native library, since `InetAddress` asks for
  both at once. The first IPv6 answer starts a connection at once; an IPv4 answer that comes first waits up to 50 ms for
  the IPv6 one (the Resolution Delay), and goes ahead at once when the IPv6 answer is empty or failed. An answer that
  comes while connections are being tried joins them. On the JVM, an application that installed its own resolver
  (`InetAddressResolverProvider`, `jdk.net.hosts.file`) keeps it: lookups go through `InetAddress` then, both families in
  one call. `java.net.preferIPv4Stack=true` leaves IPv6 out. At most 8 lookups of each family run at once, so a network
  that drops AAAA queries does not hold up the A lookups of other names. `localhost` and the names under it
  (`app.localhost`) are never looked up: they are `::1` and `127.0.0.1` on every platform (RFC 6761 section 6.3), and
  are not sent to a resolver installed in the JDK either (`InetAddressResolverProvider`, `jdk.net.hosts.file`), nor to a
  `network { dns }` of your own, nor to an HTTPS record source (as curl and Chromium answer them). Android's hosts file has `localhost` for IPv4 only, so a separate
  IPv6 query for it would go to the network's DNS server.
- **Order.** The addresses are sorted by RFC 6724's destination address selection, the engine's own on every platform
  (also for the addresses of an [HTTPS record](client-http3.md#https-records-experimental)): an address without a usable source
  address (no IPv6 route, say) goes last, then matching scope and label, the policy table's precedence (native IPv6
  before IPv4 before 6to4 and Teredo), native transport before a tunnel, and the longest prefix shared with the source.
  The two families then alternate, starting with the first one in the sorted list. `java.net.preferIPv6Addresses` no
  longer decides the order.
- **Attempts.** One attempt at a time: the next one starts when `network { happyEyeballsDelay }` (250 ms) has passed since the
  last one started, or as soon as an attempt failed, but never within 10 ms of the last start. The first connection
  wins; the other attempts are cancelled, and one that connected anyway is closed. So an address that drops connection
  attempts silently costs 250 ms, not the request's connect timeout, which bounds all attempts together.
  `happyEyeballsDelay` takes 100 ms to 2 s, or null to try one address after another: then only a failure starts the next
  attempt, so an address that drops them silently takes the whole connect timeout and the request fails without a try at
  the next address, over TCP and HTTP/3. RFC 8305 (section 5) recommends an upper bound of 2 s, so leave it set unless
  a second connection attempt must never run beside the first.
- **What counts as connected.** Over TCP, the TCP handshake: the first address that accepts the connection is the one, and the
  TLS handshake runs there alone. If that server then refuses TLS, shows a certificate that is not accepted or never answers,
  the call fails (a server that never answers: with `ConnectTimeoutException`) and no other address is tried. Over HTTP/3
  the QUIC handshake counts, TLS included, so an address that fails there or stays silent leaves the race to the others.
  An origin whose addresses are not equally healthy above TCP is best repaired in its DNS.
- **HTTP/3.** QUIC handshakes race over the addresses in the same way, so a family that drops UDP costs one attempt
  delay, also with `Http3Discovery.H3Only`; a cancelled handshake closes its connection. An address the host has no route
  to costs no delay: the next one does not wait for it, and it does not hold back a failure. Once an address that could
  be reached has failed, no other attempt runs and no address or lookup is left, such attempts get 250 ms more; one whose
  address has a route by then goes on like any other, else the setup fails with what the reached addresses answered. With `http3 { earlyData { enabled } }`
  the engine remembers which addresses completed a QUIC handshake on this network. Such an address goes before new ones that
  the rules above rank the same up to the longest prefix, so a new address of a higher rank (IPv6 beside IPv4) is still
  tried first. When its turn comes and there is a session ticket for the server, it can send 0-RTT at once and wins the race
  there: its requests go out early, and if its handshake then fails they fail and fall back as any HTTP/3 failure does, and
  the next setup races the addresses again. Any other address has to complete its handshake to win, and does not use the
  ticket while the race has one that completed a handshake, or while the lookup that may bring the address of the server's
  last handshake has not answered (it starts all the same, with a full handshake). A name that answers with a new address
  resumes there, but its first requests wait for the handshake. One that sent nothing back while another answered goes last for
  5 minutes, and one that completed a handshake counts for an hour after its last one. Both are forgotten on a network
  change the engine sees (`network { networkId }` or `http3 { migration }`), and
  hold only while the system sends to the address from the same source address, so not through another interface. When
  every address fails, a server's CONNECTION_REFUSED counts as a refusal (no broken mark) only when every address with a
  route, and every other one that answered, refused.
  The [h3/h1 race](client-http3.md#racing-and-fallback) runs on top: each side races the addresses of the request's one
  resolution. An `Alt-Svc` alternative's host and an HTTPS record's endpoint are raced the same way, and
  [connection migration](client-http3.md#connection-migration) follows the connection that won.
- **IPv6-only networks (NAT64).** When the host has a global IPv6 address and no IPv4 route (464XLAT, as Android's
  clatd and iOS on cellular run it, gives one, and the engine then leaves IPv4 to the platform), an IPv4 address the
  host has no route to (an IPv4 literal, or a name with IPv4 addresses only) is reached through the network's NAT64:
  on Apple platforms with the system's own synthesis (`getaddrinfo` of the literal, Apple's documented way, so an iPhone
  on a NAT64 Wi-Fi uses the prefixes iOS knows), elsewhere with the prefix of an AAAA query for `ipv4only.arpa` (RFC
  7050), asked only once an address needs it, cached for its TTL (at least a minute, refreshed in the background before
  it ends, 30 s between failed queries) and forgotten on a new `network { networkId }` or a new IPv6 network. Addresses with a route
  (a LAN, a VPN, loopback) are used as they are, and the Well-Known Prefix `64:ff9b::/96` never carries a private
  address (RFC 6052). The engine then asks for a name's IPv4 addresses only when the IPv6 answer is empty, or 2 s after
  the last IPv6 attempt started without a connection (a broken AAAA record). On Android (API 30) the engine takes the
  prefix Android knows (`LinkProperties.getNat64Prefix`) when the application gave it a `ConnectivityManager` through
  `Http3ConnectionMigration.followDefaultNetwork(connectivity)` or `HttpsRecordSource.followingPrivateDns(connectivity)`;
  otherwise, where it runs no 464XLAT, the `ipv4only.arpa` query goes through its resolver.
- **Caching.** An answer is kept as long as the JDK's own cache would keep it (`networkaddress.cache.ttl`, 30 s, and
  `networkaddress.cache.negative.ttl`, 10 s by default; 2 s on Android), at most 1000 names and families, and no longer when the
  host slept meanwhile; on Kotlin/Native the system resolver's cache does it.

## Name resolution (experimental)

The engine resolves host names with the system's resolver (`Dns.System`, the default, described under
[Happy Eyeballs](#happy-eyeballs)). `network { dns }` replaces it with a resolver of your own, as OkHttp's `Dns` does: another DNS
server (DNS over HTTPS through a client you trust), fixed addresses for some names, or a policy of your own. Whatever it
answers, the engine connects to with Happy Eyeballs over TCP (HTTP/1.1, HTTP/2) and QUIC (HTTP/3).

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
// fixed addresses for some names, the system's resolver for the rest
val fixed = mapOf("api.example.test" to listOf(IpAddress.parse("192.0.2.10"), IpAddress.parse("2001:db8::10")))
val client = HttpClient(Kuicksilver) {
    engine {
        network { dns = Dns { name -> fixed[name] ?: Dns.System.lookup(name) } }
    }
}
// a blocking resolver (here the JDK's; an OkHttp Dns alike) runs on threads of its own
val blocking = HttpClient(Kuicksilver) {
    engine {
        network { dns = Dns.blocking { name -> java.net.InetAddress.getAllByName(name).map { IpAddress.of(it) } } }
    }
}
```

The contract (the KDoc of `Dns` has it in full):

- **Suspending, not blocking.** `lookup` is called in the call's coroutine on the engine's dispatcher and must not block
  it. `Dns.blocking { }` runs a blocking resolver on a pool of its own (8 threads by default, shared by all of them, or the
  dispatcher you give it): a lookup that never returns holds one of those threads, never the engine's. The default pool
  is shared by every `Dns.blocking` resolver of the process, every engine's: 8 lookups that hang hold it whole, and the
  others wait behind them until their calls time out. Give a resolver that may hang a dispatcher of its own. A call that
  gives up takes its lookup off the queue when it has not started.
- **Within the connect timeout.** The lookup is part of connecting: the connect timeout bounds it with the rest, and the
  call then fails with Ktor's `ConnectTimeoutException`; a cancelled call cancels its lookup. A blocking lookup cannot be
  interrupted: the call stops waiting and the lookup ends on its thread. A `CancellationException` your resolver throws
  on its own (its own `withTimeout`) counts as a failed lookup.
- **Failures.** An exception, an empty list, or a list without a usable address fails the connection as a name that does
  not resolve does (an `IOException`: "could not be resolved", with your exception as the cause, or "resolved to no
  address").
- **Order and families.** The engine sorts the answer by RFC 6724 and alternates the families (RFC 8305 section 4 makes
  the sort a MUST), as it does the system's: your order only breaks ties. A plain `Dns` answers both families in one
  call; implement `FamilyDns` to answer IPv6 and IPv4 separately, so that the race can start on the first answer
  (RFC 8305 section 3). Duplicates are dropped, an IPv4-mapped address counts as IPv4, and at most 32 addresses of each
  family are kept. On an IPv6-only network with NAT64 the IPv4 answers are synthesized as the system's are.
- **Never a destination.** 0.0.0.0/8, `::`, multicast and 255.255.255.255 in an answer, yours or the system's, are
  dropped: a connect to
  0.0.0.0 reaches the device's own listeners on Linux and macOS, and RFC 9293 makes a TCP open to a multicast address an
  error.
- **Literals.** An IP address in the URL is connected to as it is, unless no connection may go there (`0.0.0.0`,
  `[::]`, a multicast group, 255.255.255.255): that call fails with an `IOException`. Your resolver gets host names only.
  A host with the form of an IPv4 address that is not a dotted quad is not a host name (RFC 1123): `127.1` is 127.0.0.1,
  and one that platforms read differently (`010.0.0.1`, octal to some, decimal to others) fails the call without a
  lookup, with the system's resolver too.
- **Once per request.** Each name is asked once per request, both sides of the HTTP/3 and TCP race and a fallback
  included; the engine caches nothing across requests, so caching and TTLs are your resolver's.
- **Proxies.** Your resolver is asked for a proxy's name. Behind an HTTP proxy and `socks5h` the origin's name goes to
  the proxy and is never resolved here; through `socks5` it is resolved here and the proxy gets the addresses.
- **HTTP/3 and Alt-Svc.** An `Alt-Svc` alternative's host and an HTTPS record's target are resolved by it too; the A and
  AAAA records an HTTPS answer carries are used first, and your resolver is asked for the families they lack. HTTPS
  records themselves come from `network { httpsRecords }`; the NAT64 prefix discovery and a PAC script's `dnsResolve` stay with
  the system.
- **Identity.** Your answers decide where the engine connects, never whom it trusts there: TLS sends the URL's host
  name as SNI and verifies the certificate and the pins against that name over TCP and QUIC, whatever address your
  resolver gave. Connections are pooled per origin, never per address, and no connection is shared across origins.

## Behaviour reference

How the engine behaves in detail, for when a guide above is not enough.

- `https://` and `wss://` go over TLS (1.3, or 1.2 over TCP with a server without 1.3) with the same `tls { }` (trust, client certificate, versions, suites) whatever
  the protocol;
  SNI and verification use the URL's host. Over TCP, `https://` is HTTP/2 when the server picks `h2` in ALPN and
  HTTP/1.1 otherwise ([HTTP/2 on the client](#http2-on-the-client)). `http://` and `ws://` are plain HTTP/1.1 over TCP. On Android they follow
  the app's Network Security Configuration as OkHttp does: a host for which `NetworkSecurityPolicy.isCleartextTrafficPermitted`
  is false (every host by default from `targetSdk` 28) is refused before any connection with an `IOException`
  "CLEARTEXT communication to <host> not permitted by network security policy". The policy matches strings, so it is
  asked about one spelling per address, and `<host>` in that message is this spelling: an IPv4 address in any form
  inet_aton reads alike on every platform (`127.1`, `2130706433`) as its dotted quad (`127.0.0.1`); an IPv6 literal in
  the text RFC 5952 recommends (`[0:0:0:0:0:0:0:1]` as `::1`), without its zone, so a rule for `fe80::1` holds on every
  link and a `<domain>` written with a zone never matches; an IPv4-mapped literal (`[::ffff:192.0.2.1]`) as its dotted
  quad (`192.0.2.1`), the address the connection goes to; and a name as it is. Write `<domain>` entries in these
  spellings. A host that can be in none of them fails before the policy is asked, with an `IOException` of its own: an
  IP literal that is no IPv6 address ("not an IP address"), an IPv4 form that platforms read differently (`010.0.0.1`),
  a host beginning with a dot, a name with a character no host name has (a control character, a space, `/`, `@` and
  the like; an underscore is taken), and a name with non-ASCII characters: the engine does not map an internationalised name
  to its A-label, so the URL must carry the A-label (`xn--...`), as the `<domain>` entry does.
- The path and query of a request go out in the characters RFC 3986 gives them: Ktor keeps a query in a URL string as it
  was typed, and the engine percent-encodes what has no place there (`?q=a|b` is sent as `?q=a%7Cb`). Ktor's Digest
  authentication does not see this: it computes its `uri` and hash from the query as typed, and a server that compares
  them with the request it received refuses it. With Digest, encode such a query yourself, or set it with
  `parameter(name, value)`, which encodes it.
- HTTP/1.1 requests are written and response bodies read with Ktor's CIO code (vendored, see `docs/ktor-internal-api.md`):
  chunked bodies, `Expect: 100-continue`, keep-alive with `pool { maxIdleConnectionsPerRoute }` idle connections kept per route
  (a pooled connection the server already closed is replaced once, transparently, for idempotent requests; a POST
  that failed on one is reported, never sent again). Requests on one connection are
  sequential; `pipelining` is not used. Limits and idle cleanup: see [Connection pool](#connection-pool). A response head (status
  line and header fields) is limited to 64 KiB, the same as the HTTP/3 field section, with no other limit on a single line,
  and to 2,048 header lines (as many as such a field section can hold), and the interim (1xx) responses
  skipped before the final one to 64 KiB in all, however many they are (RFC 9110 section 15.2); beyond any of them the
  request fails with Ktor's `ParserException` and the connection is closed. A chunked response body must follow RFC
  9112 section 7.1 exactly, as on the server: a chunk-size line with whitespace right before its CRLF (`5 \r\n`, which
  Go's net/http and nginx tolerate) fails the response with "Whitespace before the end of a chunk size line" since
  0.3.0. A proxy's response to `CONNECT` has the same
  limits.
- A request header no protocol can carry (a name that is no token, a value with a control character other than tab, a
  `Content-Length` that is not only digits) fails the request with `IllegalArgumentException` before anything is sent, over
  HTTP/1.1, HTTP/2 and HTTP/3 alike. A value may have characters outside ASCII: they are sent as UTF-8, and a received value
  is read as UTF-8, or as ISO-8859-1 when it is not that (RFC 9110 section 5.5 allows the octets and names no encoding, so
  a server may read them differently). `allowNonAsciiFieldValues = false` makes a request with such a value fail in the same
  way; what is received does not change.
- Requests go through a proxy when one applies (by default the platform's proxy settings): TCP only (HTTP/1.1, or HTTP/2
  inside the tunnel), see [Proxies](client-proxies.md#proxies).
- Timeouts: see [Timeouts](#timeouts).
- Capabilities: `HttpTimeoutCapability`, `WebSocketCapability`, `WebSocketExtensionsCapability`, `SSECapability`; no
  Unix sockets. How the engine checks WebSocket handshakes and frames: [WebSockets: behaviour
  reference](realtime.md#behaviour-reference).
- `HttpClient()` without an engine finds Kuicksilver through `ServiceLoader` on the JVM with priority 0.5 (below OkHttp
  and the platform engines at 1.0, above CIO at 0.0) and through Ktor's engine list on Kotlin/Native.

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
