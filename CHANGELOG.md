<!--
Copyright 2026 The Kuicksilver Authors
SPDX-License-Identifier: Apache-2.0
-->

# Changelog

What changed in each release of Kuicksilver, newest first. Before 1.0, any 0.x release may contain breaking changes.

The format is based on [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- QUIC guide: "The sans-IO core directly" has a complete event loop for a client (`ConnectionCore`) and one for a server
  (`EndpointCore`), both run by a test as printed. The loop shown before ran the timers only when no datagram had come, so
  a peer that never paused kept loss detection, the handshake timeout and the idle timeout from running, and it never
  freed the connection. If you copied it, run `onTimeout` whenever `nextTimeoutOrNever()` has passed, also after a datagram.
- QUIC: `ConnectionCore.client`, `ConnectionCore.server` and `EndpointCore` take their random source as an optional
  parameter: the default is OpenSSL's CSPRNG. The guide's sample passed `kotlin.random.Random`, whose output, connection
  IDs among it, can be predicted. If you copied it, drop the argument: `ConnectionCore.client(quic, tls, KslQuicCrypto,
  remote, now = now)`.
- QUIC: `ConnectionCore.release()` frees what a connection holds in native memory (its TLS session, its keys, session
  tickets nobody took) in any state. An event loop of your own that gave up a connection before it was closed, such as a
  cancelled handshake, had no way to do it, and the memory stayed allocated until the process ended.
- Server guide: "Signals and exit codes", what a Kotlin/Native process does on SIGTERM, Ctrl-C and SIGHUP where it differs
  from the JVM (several servers, `start(wait = false)`, during the start, exit codes, `exitProcess`).
- Server guide: a module that has to give up throws; `exitProcess` in it hangs the process on the JVM, with any Ktor engine.
- Server guide: "Stopping a Kotlin/Native server". Ktor closes the application there before it stops the engine, so calls
  in flight lose what the application closes; a subscriber, for Kotlin/Native only, that gives the order of the JVM, and where not
  to call `stop`.
- Server and deployment guides: how long a process can take to end on SIGTERM, which is more than `shutdownTimeout` (up to
  twice that and 1 s on the JVM), with values that fit `docker stop` and Kubernetes.
- Deployment guide, "Several servers behind one name": what instances may share (session ticket keys, ECH keys, QUIC-LB
  stores), the order in which to roll out a new key or turn HTTP/3 on, and what 0-RTT asks of them.
- QUIC, sans-IO core: `DatagramSender.pendingBytes()`, optional: how many payload bytes wait to be sent. A sender of your own that
  sends much data should answer it. Without an answer one datagram counts, so while pacing holds the rest back the sender looks as if it
  had little to send, and its congestion window grows slowly. The datagram API of `QuicConnection` answers it by itself.
- Ktor engines: `allowNonAsciiFieldValues` on the client and on the server (`kuicksilver.allowNonAsciiFieldValues` for
  `EngineMain`), `true` by default. With `false`, a header value with characters outside ASCII is refused before anything is
  written, over HTTP/1.1, HTTP/2 and HTTP/3 and in WebSocket and WebTransport handshakes, with an exception that names the
  header and not its value; receiving does not change.
- QUIC qlog: `transport:version_information` (quic-events-04 section 5.1) with the client's and the server's version lists
  and the chosen version, on both roles once the version is settled, and on a client for a Version Negotiation packet it
  acts on. Before, no record named the QUIC version.
- QUIC guide and the KDoc of `initialVersion`: a client that starts in QUIC v1 and is upgraded to v2 does not resume and
  sends no 0-RTT, since its tickets and tokens belong to v2 (RFC 9369 section 5).
- Changelog: a release starts with its highlights, each linked to its guide page, here and on the documentation site.
- Documentation site: the landing pages lead to a quickstart that runs, the search puts the page about a term first and
  finds pages by what they are about, and a release's date is the day of its tag.
- Bug reports: CONTRIBUTING.md has a "Reporting bugs" section (the version, platform, engine and protocol, a minimal
  reproducer, qlog and key logs of test connections only with private data removed, vulnerabilities through
  SECURITY.md), `llms.txt` points agents and users to it, since an issue opened through the API or by an agent skips
  the issue forms, and a workflow (`.github/workflows/triage.yml`) labels every new issue `triage`, creating the
  label first if the repository lacks it. The bug form asks for the engine and protocol.
- RFC compliance in three views from one source: each requirement of a note in `docs/spec/rfc/` is a short structured block (clause, level, status, release, code, tests, open item), from which the summary rows of `docs/spec/rfc-compliance.md`, `docs/spec/rfc-compliance.json`, `llms-spec.txt` and the documentation site's new RFC pages (an index with a status bar per RFC, and a page per RFC with one compact line per requirement, status and level filters, and its code by file and tests by class on demand, linked at the release tag) are generated; RFC 9000 and RFC 7838 come first, with a new note on RFC 6761 section 6.3 (localhost names, every item of it at its own BCP 14 level; a statement without a keyword is level "none"), which records that the CONNECT-UDP proxy still looks up localhost target names. RFC 9000 section 14 (DF bit, path MTU) is now partial instead of met: on Apple before Darwin 24 (macOS 12 to 14, iOS 15 to 17) whether DF covers IPv4-mapped traffic is unverified. The rest of the notes follow.
- Documentation site, "How we verify" › Engine interop: an interop matrix in the shape of the QUIC Interop Runner's site — Kuicksilver as client against each peer's server and as server against each peer's client, a cell per test case (passed, failed, unsupported, not run) linked to its CI run, a filter for rows with a failure, and a per-peer summary of passed cases with the run's date.
- Documentation site, "How we verify" › Public HTTP/3 servers: the latest weekly results of the Ktor client against six
  public deployments (HTTP/3, Alt-Svc, 0-RTT, migration, ECH), with the run they come from and the reason of every check
  that did not pass.
- Documentation site, interop matrix: a cell links to its logs in the CI artifact, a failed cell keeps the end of its output on the page (it outlives the artifact), the cells CI requires (`tools/interop/required.json`) are outlined, a cell run again counts once with its last result, and a release or development page whose commit had no interop run shows the newest weekly run's cells, labelled with that run's commit and date.
- Documentation site: the tables of the RFC, interop, platform and other "How we verify" pages sort by any column (a button in each column head, announced with `aria-sort`), and the RFC and interop tables filter by text; without JavaScript they read as before.
- Documentation site: the version menu lists the development build of `main` (with its commit), the newest prerelease while it is newer than the latest release, and the releases, in labelled groups (older prereleases stay on the landing page); every page's header says what its version is (final, latest, prerelease, or `main` at a commit) and, on any but the latest release, links the same page of the latest release.
- Documentation site: the landing page's feature links open the latest release's guide pages on the site, no longer the Markdown on GitHub's main branch.
- Documentation site: the search also finds the inline code of every section (exception names such as `ConnectionLost.Timeout`, error messages such as "Handshake timeout after 10s", option and property names) and leads to that section.
- Documentation site: a Platforms page in the guide ("Operations and platforms"), made from the Platforms section of `docs/stability.md` and linked both ways with the "How we verify" platform matrix; the guide's links to that section open it.
- Documentation site: the QUIC, configuration and troubleshooting guides are shown as an overview and shorter parts (`docs/guide/nav.toml` `[[split]]`); the Markdown stays one file, and a link to a section that moved (from another page, the KDoc or an older bookmark) still lands: the overview keeps its id and sends it on to the part.
- Documentation site: the "How we verify" RFC summary links the version's RFC compliance pages, where every requirement is listed with its code and tests.
- Documentation site: a "How we verify" page of a version without CI results links the same page of the development build, which has the newest ones.
- Documentation site: "RFC 9000 section 9.6" and the like in the guide's text link the RFC compliance page of that RFC, at the first requirement of that section, for every RFC that has one.
- Documentation site: the guide's index page shows the dependency block of its version (a development build says it is not on Maven Central) and says in one line what each page answers.
- Documentation site: pages for Install, Which module, Samples, Status and stability and the changelog (one page per release), made from `docs/install.md`, `README.md`, `samples/README.md`, `docs/stability.md` and `CHANGELOG.md`; they are in the search and the sidebar, the changelog also in the header.
- Documentation site, for programs that read Markdown: every guide page is also there as Markdown, at the page's
  address with .md for .html (announced with `<link rel="alternate" type="text/markdown">`), per version, with the version
  to install and its links resolved.
- Documentation site: `llms.txt`, `llms-small.txt`, `llms-full.txt` and `llms-spec.txt` per version, their links to the
  pages of that version; those at the site's root are the latest release's. `llms.txt` lists the short file first and says
  how big the full one is.
- Documentation site: the sidebar is grouped by task (Get started, Ktor client, Ktor server, Platforms, Protocols, Operations, Migrating, Reference) and lists the RFC compliance pages; no page changed its address.
- Documentation site: the development snapshot's banner names the short commit hash (the full one in its tooltip and, on guide and API pages, a link to the commit), so it fits a phone line.
- Documentation site: when the latest release has no "How we verify" pages, the landing page links those of the development snapshot, marked "(dev)".
- Documentation site: the API reference has the header of the other pages (get started, guide, verification, changelog, version menu) above Dokka's own bar.
- Troubleshooting: "Find your symptom" now reaches every entry; new entries for `TlsException.Protocol` and
  `AlertReceived` and for musl (Alpine) Linux; an "Exception types" table names every public exception type.
- OkHttp migration guide: a WebSockets section (`newWebSocket` and its listener as one coroutine block, the protocol,
  the 16 MiB message limit, pings), an Errors table mapping OkHttp's exceptions to Kuicksilver's and Ktor's, and the
  caveat that `PinScope` holds for every pattern of a client (also in the TLS guide).
- Realtime guide: "From a browser", what a browser asks of a WebTransport server (certificate hashes, origin, stream
  codes up to 255 on draft-02, Safari's `createWritable()` for datagrams) and the page side of the echo route.
- Guide: an [Android](docs/guide/android.md) page with the whole setup on one screen (dependencies, Ktor held at 3.6.x,
  one client per process, the Network Security Config and debugging proxies, R8, ABIs, Android 7, checking HTTP/3), and
  troubleshooting entries for a missing ABI, refused cleartext, user CAs and a debug build's GC abort on Android 7. The
  manual keep rules list every block the AARs carry. compose-demo has a minified release build type.
- `tools/release/xcframework.sh` can code-sign `Kuicksilver.xcframework` (identity in `KSL_CODESIGN_IDENTITY`,
  `--require-signature`, `--dry-run`, `--sign-zip`), and `tools/verify/verify-release.sh` checks on macOS that a
  signature seals the xcframework and was made with the pinned certificate. 0.3.0 releases are not code-signed (no
  certificate is pinned, the check reports `SKIPPED`): the signature comes with the Swift path in 0.4.0.
- HTTP/3: `Http3Endpoint.connect(remote, config: QuicClientConfig, settings)` and the same form of `connectEarly`
  take a whole QUIC client configuration, so its client options reach the connection: an HTTP/3 client can now keep
  and present NEW_TOKEN tokens (`QuicClientConfig.Builder.tokenStore`, RFC 9000 section 8.1.3) and skip a server's
  Retry round trip. The (tls, quic, settings) forms are unchanged and delegate to it.
- Ktor server: `http3 { altSvcPort }` and `http3 { altSvcMaxAge }` set the port and the `ma` of the engine's `Alt-Svc`
  (the field, the HTTP/2 ALTSVC frame, whose refresh follows the `ma`, and the start's log line). Behind a container or
  NAT port mapping the engine advertised the port it had bound, and the only way round was an interceptor of the
  application's, which lost the engine's rules for when not to advertise (a name without `h3`, a family without Don't
  Fragment, a 421, `http3Advertising`). `altSvcPort` is experimental; EngineMain: `kuicksilver.http3.altSvcPort`,
  `kuicksilver.http3.altSvcMaxAge`.
- Ktor server: `http3 { required = true }` (`kuicksilver.http3.required`) fails the start when a TLS connector cannot
  serve HTTP/3, with the reason; without it the server starts on HTTP/2 and HTTP/1.1 with a warning, as before, and a
  health check over TCP does not show the loss. The KDoc of `endpoint { loops }` said such a connector serves "HTTP/1.1
  only": it serves HTTP/2 too.
- API reference: `QuicEndpoint`, `QuicEndpoint.accept`, `Http3Connection.request` and the two `Kuicksilver` engine
  factories (client and server) show a sample (`@sample`). The samples and the code of the module pages are compiled
  with each module's tests on every target, and `tools/check/guide-sync.sh` compares the module pages' code with them.
- Troubleshooting: the hint a TCP TLS failure's message carries for OpenSSL's record-layer texts ("wrong version
  number", "http request", ...) and what `TlsException.Verify`'s message adds, each with its usual cause.
- QUIC: `ConnectionStats.newPathsRefused` (packets from new client addresses a server refused a path) and
  `ConnectionStats.packetsAbandoned` (packets of a retired congestion controller taken out of flight), both
  experimental.
- QUIC server: `ConnectionListener.onRefused(remote, reason)` reports the clients the admission path turns away
  before they become connections, with a `RefusalReason` (invalid Retry token, shutdown, the connection, per-IP and
  accept-queue limits, the admission policy; a Retry or a Version Negotiation packet is no refusal); at most
  `ConnectionListener.MAX_REFUSALS_REPORTED_PER_SECOND` a second per loop, the rest counted in
  `EndpointStats.connectionsRefusedUnreported`. Reporting only: what the client is sent does not change. The Ktor
  server reports them as `connectionRefused` with `HTTP_3_0`, as a TCP connector reports its refusals. All
  experimental.

### Changed

- Ktor client: the system's proxy settings and a PAC script are asked about a host in one spelling: an address as
  browsers write it (`10.1` is `10.0.0.1`, an IPv6 address in the text RFC 5952 recommends, without a zone), an
  IPv4-mapped one as IPv4, a name in lower case without a final dot. An exception or an `http.nonProxyHosts` entry
  written that way holds for every spelling in a URL. One written another way (`[2001:db8:0:0:0:0:0:1]`,
  `git.corp.test.`) matched a URL with that same spelling and matches none now: write it as above.
- Ktor 3.6.3 (was 3.6.1). Its fixes that reach an application on these engines: a redirect to another host no longer
  carries the `Cookie` header and other sensitive headers (KTOR-9905), a crash at start on Android that 3.6.1 brought is gone
  (KTOR-10160), and installing two WebSocket extensions that use the same RSV bit fails at once (KTOR-3145). Ktor's own
  suites for HTTP/1.1 framing and request smuggling now run against the server engine. Over HTTP/3, a 204 or 205 with
  content that a route gives to a CONNECT it does not accept still goes out as a whole 501: with Ktor 3.6.2 and later its
  stream was reset. Applications on an earlier Ktor
  3.6.x keep working: Kuicksilver supports Ktor 3.6.x.
- TLS over TCP: a connection whose application cancelled its output, or failed halfway through it, now ends with
  `close_notify` and a FIN where OpenSSL has no error alert to send: from a TLS 1.3 client and a TLS 1.2 server (RFC 9846
  section 6.1: "Each party MUST send a "close_notify" alert before closing its write side of the connection, unless it has
  already sent some error alert"). The peer saw a reset without either. A TLS 1.3 server and a TLS 1.2 client still send
  `internal_error`; so does the Ktor client over TLS 1.2 for a request body that was cut and for an HTTP/1.1 WebSocket cut
  inside a frame or with frames still queued at its close wait, where it reset the connection. A peer reads `close_notify`
  as the clean end of the TLS stream, so what shows that a message was cut is its own framing, which does not change:
  HTTP/1.1 sends no last chunk or stays short of its Content-Length, HTTP/2 resets the stream, a WebSocket frame stays
  incomplete. A protocol that only the end of the connection delimits needs an end mark of its own (docs/guide/tls.md).
  Among the ends that are still resets: an explicit `abort()`, a transport that failed, a peer that does not read within
  the bound, a stop past its grace, a `TlsSocket` whose coroutine context was cancelled, and a session that holds part of
  a handshake message of the peer.
- Ktor server on the JVM (breaking): `tls { cipherSuites }`, `tls { sniSelector }`, `tls { sessionTickets }` and
  `tls { keylog }` next to Ktor's own `sslConnector` (`-sslPort`) fail the start with `TlsException.Config` naming them,
  as the other settings that connector cannot express already did. They were dropped without a word, and the port served
  the default cipher suites and one certificate for every name. Serve the port with a `tlsConnector`, or put the
  setting into the `tls { }` of the `tlsConnector` it is for.
- QUIC (breaking), only for code that drives a `ConnectionCore` or an `EndpointCore` in an event loop of its own:
  - a client with `TrustConfig.Tofu` gets `ConnectionEvent.TrustCommitRequested` at a first contact. Run
    `event.session.commitTrust()` and pass what it threw, or null, to `ConnectionCore.resumeTrustCommit`;
    `HandshakeCompleted` comes after that. Without an answer the connection ends at the handshake timeout. Until now nothing
    asked for the commit, so the server's key was never stored and every later contact was a first one again. Only a
    commit that returned counts: after a store that failed, a cancelled call or another key in the store,
    `resumeTrustCommit(null)` throws, and `commitTrust()` can be called again (it asks the store again, and reports another
    key again). Until the answer `openStream` and `writeStream` throw `IllegalStateException`: send the first request at
    `HandshakeCompleted`, as before.
  - the `session` of `VerifyRequested` and `SniRequested` is a `QuicTlsDecisions`, with what the event asks for
    (`verifyPeer`, `selectSni`, `commitTrust`) and none of the calls that drive the handshake, which belong to the connection.
  - once the connection ended, `openStream` returns -1 and `writeStream` takes nothing; after the loop took the `Closed`
    event, `writeStream`, `addPath`, `probePath` and a `readStream` with nothing left to read throw `IllegalStateException`.
    They answered as on a live connection, so a loop could go on writing for ever. What arrived before the end stays readable.
  - `EndpointCore.dirtyConnections` and `connections()` return copies, so a loop can `remove` connections while it walks
    them. Take `dirtyConnections`, call `clearDirty()`, then serve the connections: one marked meanwhile is in the next list.
  - `EndpointCore.connect` refuses `EarlyDataState.Required`, which it cannot meet (it takes no session ticket): use
    `QuicEndpoint` for 0-RTT, or set `Allowed` or `Disabled`.
  - After `EndpointCore.close()`, `connect` throws `IllegalStateException` and datagrams are dropped.
  - `poll` and `pollStateless` refuse a `PacketBatch` whose slots hold less than 1200 bytes.
  - `EndpointCore.remove` releases the connection it takes out, one that is not closed yet too. Drop a call that freed it
    another way; to go on with a connection, do not remove it.
  - `ConnectionCore.server` needs `@OptIn(DelicateKuicksilverApi::class)`: it leaves routing, limits, Retry and Stateless
    Reset to you. Serve with an `EndpointCore`, which does them.
  - `EndpointCore.acceptBacklog` is internal: remove the assignment; `nextAccepted()` keeps the count.
- QUIC (breaking): `ConnectionCore.resumeVerify` and `ConnectionCore.resumeSni` take the time of the call, `now`, as every
  other entry point of the core does. Only code that drives a `ConnectionCore` itself calls them.
- Documentation site: the landing page says what the library is, that it is experimental, the dependency to install and where to go for Android, iOS, the Ktor client and the Ktor server; the full feature table stays in the README. The header links the quickstart.
- Quickstart: one path from the dependency block to the client's output, each program in one block with its imports; the parts about certbot, the engines' defaults, the server's log and key formats are in the deployment, configuration, server and troubleshooting guides.
- Ktor client engine, HTTP/1.1: a response head, an interim one and a proxy's answer to CONNECT may have at most 2,048
  header lines, as many as the 64 KiB header section of HTTP/2 and HTTP/3 can hold; with more the call fails with
  `ParserException` and the connection closes.
- Internal: the engines' rate-limited warnings (the client's failing network check and `http3 { allowed }`
  switch, the server's accept failures and refusals at accept) share one rate limit, `RateLimitedLog` in
  `kuicksilver-ktor-network`; the HTTP/3 hand-off queue takes the library's `SpinLock` instead of a lock of its own; and
  constants kept twice (the cause-chain depth of both engines, the WebSocket `:protocol` of both server upgrades, the
  WebSocket frame header and control limits and the permessage-deflate tail of both frame guards, the client's route
  memory bound) are kept once. No behaviour change.
- Ktor client: the repeats after a 417 to `Expect: 100-continue` (RFC 9110 section 10.1.1) and after a 421 to a
  coalesced request (section 15.5.20) follow one table for HTTP/1.1, HTTP/2 and HTTP/3, and the `retry` event's cause
  for them is the same type on every protocol. Over HTTP/1.1 the cause of the repeat after a 417 was an
  `IllegalStateException` of its own, and HTTP/2 and HTTP/3 each had their own 421 type.
- Every published module depends on `kuicksilver-bom` as a platform, so Gradle aligns all Kuicksilver modules of an
  application to one version (the highest present). The modules call each other through internal declarations that
  may change in any release; a mix of versions failed at the first call (`NoSuchMethodError` on the JVM, an IR linkage
  error on Native) instead of resolving to one version.
- Ktor server: a TCP connection (HTTP/1.1 or HTTP/2) that fails for anything but an I/O failure is logged at Warn with
  its stack trace ("TCP connection (HTTP/1.1 or HTTP/2) on port 8080 failed: …"); such a failure stands for a bug of the
  engine. It was logged at Debug like a reset or a cut connection, which stay at Debug.
- Ktor server: a failed TCP TLS handshake is logged at Debug with the client's address, the port and the reason
  ("TLS handshake with 192.0.2.7 on port 8443 failed: …"); with the new TLS hints an http:// request to a TLS port reads
  "a plain HTTP request on a TLS port". The engine logged nothing at any level, so a server-side TLS problem needed an
  event listener to be seen.
- Timeout messages: a QUIC handshake timeout names the peer and says whether anything came back: "Handshake timeout
  after 10s: to 192.0.2.1:443, no packet came back from the server (UDP blocked on this network, or no QUIC server on
  that port)", or that the server answered and the handshake stalled. The Ktor client's `ConnectTimeoutException` says
  when the connect timeout was spent waiting for a free connection of the route (`pool { maxConnectionsPerRoute }`),
  for another request's HTTP/2 connect, or in the name lookup, so a full pool is not taken for a dead network.
  `kind`, `duration` and the exception types are unchanged.
- QUIC messages: `QuicException.ConnectionLost.TransportClosed` names the transport error after its code, and for a
  CRYPTO_ERROR the TLS alert: "transport closed by Peer: code 0x178 CRYPTO_ERROR no_application_protocol" where it said
  "code 0x178" only. `code` is unchanged.
- TLS messages: a TCP TLS failure whose OpenSSL text names only the record layer says what it usually means, after
  OpenSSL's own text: "wrong version number" and "packet length too long" (the peer does not speak TLS on that port),
  "http request" (http:// to an https:// port, on the server), "https proxy request" and "unexpected eof while reading".
  `TlsException.Verify` adds to "certificate verification failed: <reason>" the leaf's names, how many certificates
  came, the leaf's validity window for `Expired` and `NotYetValid`, and the usual fix of `UnknownIssuer`,
  `HostnameMismatch`, `PinMismatch`, the date reasons and `NoCertificate`. `openSslCode` and `reason` are unchanged;
  decide on them, not on the text.
- QUIC: `quicConfig { congestionController = { NewReno() } }` needs no opt-in any more. The option is stable, but its
  type, `CongestionController`, was experimental as a whole, so every use asked for `ExperimentalKuicksilverApi` (and a
  build with warnings as errors failed). The interface is now stable to use and stays experimental to implement
  (`@SubclassOptInRequired`), as docs/stability.md describes; `Bbr` stays experimental.
- QUIC and HTTP/3: the stable interfaces the library implements (`QuicConnection`, `QuicStream`, `QuicEndpoint`,
  `QuicPath`, `Http3Stream`, `Http3Response`, `Http3ServerRequest`, `Http3ResponseWriter`) carry
  `@SubclassOptInRequired(ExperimentalKuicksilverApi::class)`: a class that implements one (a test fake) gets the opt-in
  warning that says a minor release may add members. Binary compatible; calling them needs no opt-in.
- Ktor client (breaking): the engine now throws `RequestBodyConsumedException` where it threw `H3BodyConsumed`: when
  it would have sent a request again but the streamed body was already consumed. Since 0.3.0 that happens over HTTP/2
  as well (a request the server did not process, a coalesced 421, HTTP_1_1_REQUIRED), so the old name no longer said
  what it is. `H3BodyConsumed` stays, deprecated, as the supertype of the new class: `catch (e: H3BodyConsumed)` keeps
  working, also in code compiled against 0.2. Breaking: the constructor of `H3BodyConsumed` is internal now (only the
  engine can know that a body was consumed), so code that made one itself no longer compiles or links.
- Ktor server, HTTP/3: a connection without a request gets GOAWAY and is closed after `http3 { idleTimeout }`, 45 s by
  default, as an idle HTTP/2 connection is after `tcp { idleTimeout }`. QUIC's idle timeout does not end such a
  connection when the client keeps it alive: every PING restarts it, so a client that never sent a request held its
  connection, and its place under `http3 { endpoint { maxConnections } }`, for as long as it liked. A request in flight
  is never idleness: a long response, a WebSocket, a WebTransport session or a CONNECT-UDP tunnel keeps its connection.
  **Behaviour change**: a client that kept an HTTP/3 connection warm with PINGs alone is now asked to go away after
  45 s without a request; `http3 { idleTimeout = null }` (`kuicksilver.http3.idleTimeout = off`) keeps the old
  behaviour. The option is experimental.
- QUIC-LB (experimental): `QuicLbConfig` refuses a configuration without a `nonceReservation`, with a key as well as
  in clear (IllegalArgumentException). draft-ietf-quic-load-balancers-21 section 9.6: "the server MUST NOT reuse a
  nonce until it switches to a configuration with new keys", and a process knows nothing of the nonces the last one drew
  under the same key. Until now an encrypted configuration could run without one, and the rule then held only if every
  process start was given a key no earlier one had used. **Breaking** for a configuration that relied on that: give it
  a `QuicLbNonceReservation` (a durable high-water mark, one store per key).
- QUIC-LB (experimental): `QuicLbNonceReservation.store(mark)` is gone, and `advance(from, to): Boolean` takes its place.
  **Breaking** for implementers of the interface: store `to`, durably, only while the stored mark still is `from`, as one
  atomic step (a file lock around the comparison and the write, a database's conditional update), and return true;
  otherwise store nothing and return false. `load()` and `secret()` stay. The QUIC guide has a file store to start from.
- Contributing, negative controls: a test named `negative_<what>` is a negative control, a test that fails when the
  check it covers is removed; the security checks' controls are listed in the threat model, the others in
  `tools/check/negative-controls.lock`, and `tools/check/negative-controls.py` fails on a `negative_*` test in neither
  (the rule said every such test was in the threat model, which named about a quarter of them). It reads the C tests'
  `CHECK`, `EXPECT_FAIL` and table-row labels as well as `SECTION`s, and fails on a name the threat model lists that
  is no test, or that it qualifies with a class that does not declare it. The threat model now places, by section, the
  1,442 controls of its security checks that its text does not name (139 of them C labels): one line each in
  `tools/check/negative-controls.sections`, written out as `docs/spec/threat-model-controls.md` with a count line in
  each section; the lock keeps the 1,388 others.
- Tests: the test PKI (`TestCerts.kt`) has one source, the DER files and the Kotlin file `tools/certs/gen-testcerts.sh`
  writes; `tools/check/testcerts-sync.py` checks the ten copies in the other modules against it (four were hand copies
  nothing checked) and `--write` derives them.
- Samples: every sample build takes its versions from a catalog of its own (`gradle/libs.versions.toml`, imported as
  `libs`), so a sample copied out of the repository configures from Maven Local or Central, instead of literals copied
  by hand; `tools/check/samples-versions.py` keeps the versions it shares with the repository's build (Kotlin, AGP,
  Ktor, kotlinx-coroutines, the opentelemetry-api, jose4j, jdom2 and httpclient floors) equal to it and fails on a
  version a sample script writes itself ([samples/README.md](samples/README.md)). The samples depend on the Kuicksilver
  modules through `platform("io.kuicksilver:kuicksilver-bom")`, as the install guide recommends. `kq -v` names the QUIC versions the
  engine's configuration offers when a connection reports none (it named a list of its own).

### Fixed

- QUIC and HTTP/3 on the JVM and Android: an endpoint's loop waited for datagrams on a thread of `Dispatchers.Default`, and
  the coroutines it had just woken could stay queued behind that wait for up to a millisecond each. Sending a body piece by
  piece suffered most: on macOS over loopback, a 1 MiB response took 110 ms and 56 ms of CPU, now 6 ms and 7 ms. The loop
  takes its thread from `Dispatchers.IO` now. An endpoint with a `dispatcher` of yours was not affected, nor one with
  several `loops` on macOS and Windows. Code of yours that uses a raw QUIC or WebTransport stream on `Dispatchers.IO` can
  still meet that wait.
- HTTP/3: the header of a frame was handed to the connection, and often sent, apart from its payload: about 128 packets of a
  few bytes more per MiB of a body. Header and payload now go together.
- Client, HTTP/3: a call that failed right after the response's head, such as one a validator refused, could reset its request and stop
  a response that had already come whole. It now looks at the stream itself, and a request handed over whole is sent to its end
  (RFC 9114 section 4.1).
- WebSocket: when the connection is lost while frames are being written, the messages and the Close code that came before
  are still delivered. They were dropped over HTTP/2 and HTTP/3 and in the HTTP/1.1 client, on Kotlin/Native also those
  already received. `KuicksilverEventListener.webSocketFailed` still reports the loss, once the input has ended.
  (With a bounded `incoming` queue, an application that is far behind must read on within a few seconds of the loss.) A
  server logs the loss at debug level.
- WebSocket on the JVM and Android: a session's `flush()`, and Ktor's `close()` which calls it, could wait for ever when
  the connection was lost while its frames were being written: Ktor's writer drops the request with the failed write. It
  now returns, in the client and the server; a client session that was closing held its resources for 5 s.
- Ktor client, HTTP/2: a request body is sent also when the server's response head came before the body started, from a
  server that answers while it reads (RFC 9113 section 8.1), such as a proxy or a two-way exchange. The body was left out
  without an error, so the server waited for it until its timeout; on a slow machine this could happen to any such request. With
  `Expect: 100-continue` a final answer still leaves the body unsent, unless a `100 Continue` came before it: the server then
  waits for the body. HTTP/1.1 and HTTP/3 were not affected.
- Ktor client over HTTP/1.1: many requests in parallel reuse their connections. A connection was closed as soon as its
  request was done if its origin had `pool { maxIdleConnectionsPerRoute }` idle ones already, so between two rounds of
  requests most were closed and dialled again: 24,000 requests, 32 at a time, opened up to 4,000 connections, each with its
  TCP and TLS handshake. Idle connections beyond the limit now stay reusable for 5 seconds at least and 10 at most; then those
  idle for longest are closed down to it. The limit is 8 by default (was 4), and `maxConnectionsPerRoute` still bounds what
  is open. A request that waits because its own origin is at that bound no longer makes other origins close their connections,
  and under a full `maxConnections` an origin with idle connections beyond the limit gives one up before any other does.
- Ktor client over HTTP/1.1: `pool { maxIdleConnectionsPerRoute = 0 }` closes every connection after its exchange, as
  documented. Before, a request that waited for a connection got the used one. Requests now say `Connection: close` (RFC 9112
  section 9.6), next to the options of a `Connection` header of your own; WebSocket handshakes and requests whose body is
  streamed or larger than 64 KiB do not, since a server may close on it before such an upload has ended.
- Ktor client: a request body from a `ByteReadChannel` of your own whose `awaitContent` returns true with nothing to read keeps its
  declared length. Over HTTP/2 a body of the right length failed as too short and one a byte too long went out; over HTTP/1.1 a
  body of the right length failed as too long. Such a wait, whatever it returns, no longer counts as progress for the socket
  timeout either, nor as content taken, which kept a streamed body from being repeated after a 421. A body closed in such a wait
  ends or fails at once.
- HTTP/2, client and server: received content is stored once on its way to the reader. Each DATA frame was gathered in one array
  and copied into a second, so a download or an upload allocated its size once more than it had to.
- HTTP/2 and HTTP/3, client and server: sending a body takes the memory its content needs. Each stream had a buffer of 16 KiB
  for any body, however small, and an HTTP/3 stream another one to receive. The frames on the wire stay the same. HTTP/2 also
  copies what it sends one time less.
- Ktor server: an HTTP/1.1 request no longer costs an 8 KiB buffer segment, nor a connection's look for HTTP/2 without TLS. The checks of
  the request head read ahead through a view that was never closed, and kotlinx-io does not take a segment back into its pool
  while such a view holds it, so each request left one to the garbage collector.
- QUIC: a long download no longer ends with PROTOCOL_VIOLATION "excessive peer activity (0x1=…)" when the receiving peer adds a PING
  to some of its acknowledgements, as RFC 9000 section 13.2.4 suggests (seen with Netty's quiche client, 32 downloads of 1 MiB at
  once). Glitch protection allowed two PING-only packets per RTT, and at a high rate more fall into one. Now such a packet is free
  for each packet of ours the peer acknowledged; PINGs that go with no progress are limited by time, at a short RTT more
  tightly than before. Those padded to 1200 bytes, which probe the path, have a larger allowance of their own
- QUIC: a peer that reports the same `STREAMS_BLOCKED` limit again and again (one per stream it could not open, or a
  report resent after a loss) no longer spends glitch tokens within a wide allowance, which now also bounds
  `DATA_BLOCKED`, `STREAM_DATA_BLOCKED`, `MAX_STREAMS`, and a `MAX_DATA` or `MAX_STREAM_DATA` that raises its limit by
  less than 1024 bytes or not at all. Streams opened, messages sent and limits raised add to the allowance, so it does
  not limit a busy connection. A `STREAMS_BLOCKED` below the limit we granted is answered once per RTT, whatever limits
  the reports name
- HTTP/3 and HTTP/2 servers: up to four `PRIORITY_UPDATE` (HTTP/2: also `PRIORITY`) frames per request cost no glitch token. With each
  one counted, a client that signals the priority of every request was disconnected above 33 requests a second over HTTP/3
  and 330 over HTTP/2, once the initial budget was spent
- QUIC client: a handshake no longer stalls until its timeout when part of the ClientHello is lost and the server sends PINGs (seen
  with neqo's server on a path that corrupts 30 % of the packets). The client's answers, Initial packets that only acknowledge, are
  filled to 1200 bytes and so count in flight, but nobody acknowledges them: they filled the congestion window, so the lost data
  could not go again, and each put the probe timeout off. Now the lost data goes in the place of the padding, the probe timeout
  counts from the last packet that asks for an acknowledgment, and an occasional PING among them gets them acknowledged
- QUIC server: with its handshake data waiting for the congestion window, an Initial packet that only acknowledges is no longer
  padded to 1200 bytes, which counted against the window and the limit for an address not validated yet
- Ktor server: with `port = 0` a TLS connector could still start without HTTP/3 where the OS hands out both TCP and UDP ports
  one after the other (Windows): the twins of all 16 numbers it picked could be in use or in a reserved block. Every
  third attempt now takes a random number from 49152 to 65535 for both sides. When all attempts fail, the warning names the
  refused numbers and their errors.
- HTTP/3 and WebTransport: `sendDatagram` (of `Http3Stream`, `CapsuleStream`, `WebTransportSession`, and `send` of a
  CONNECT-UDP tunnel) waits for room, as its documentation says. It dropped the oldest waiting datagram instead: of 200 sent
  in a burst some 150 never left, and nothing told so. **A call may now suspend** until earlier datagrams of the same stream
  or session left. A loop that must not wait, such as one that also reads, uses `trySendDatagram`, which drops as before.
- QUIC: `stats.datagramsDroppedSend` counts every datagram dropped on the sending side, once. Before, it missed those dropped
  because a queue was full or because `LatestWins` replaced them, so it stayed at 0 under a burst.
- QUIC: a datagram accepted under `DatagramPolicy.Reject` is no longer dropped by datagrams sent under another policy or by
  several senders waiting at once, and a flood of one stream no longer keeps another stream's sender waiting.
  Such datagrams have room of their own (`datagrams { sendQueue, sendQueueBytes }` again, per stream or session, and at most
  four times that for a connection).
- HTTP/3 and WebTransport: datagrams that were still queued when a stream was reset or ended were sent after its RESET_STREAM or
  FIN, which RFC 9297 section 2.1 forbids. A stream's FIN now leaves behind them, after at most 2 s; a reset, or a session's `close`, drops them, and
  `stats.datagramsDroppedSend` counts them.
- HTTP/3, WebTransport and CONNECT-UDP: each stream, session or tunnel keeps as many received datagrams for a reader that is late as
  `quicConfig { datagrams { receiveQueue } }` says, 128 by default. It kept 32 (a tunnel 64) whatever the setting was, so of a
  burst of 200 a session that was slow to start lost most. All streams of a connection together keep at most four times that
  besides the newest datagram of each; the oldest one of the stream that holds the most goes first.
- HTTP/3 and WebTransport: `stats.datagramsDropped` also counts, once each, the received datagrams that HTTP/3 drops for want of room, or
  since their stream had ended, is unknown or did not come in time. Before, only the connection's own queue counted. Not counted are datagrams
  nobody read, those still waiting when the connection ends, and those that end a stream or the connection with an error.
- QUIC guide and KDoc: `trySendDatagram` on a closed connection answers `Closed`; the text still said that it throws.
- Ktor server, HTTP/2: a client that resets its request ends the call as cancelled whatever the handler does at that moment. A
  handler that sent or read right then could get `Http2Exception.StreamReset` while its call was still active; the engine then tried
  an error response, and a request whose body the client cut could reach `requestEnded` without a cause. Now nothing of the reset
  reaches the handler before its call is cancelled, and what it gets then is a `CancellationException`. With its call cancelled, these
  may still get `StreamReset`: the writer of `respondBytesWriter`, a writer of WebSocket frames, a handler that runs in
  `NonCancellable`, and one that reads the body again after it caught the cancellation. A failure of the response's own (its
  source, its length, a client that takes nothing) is reported as before, but a source that fails with an `IOException` after
  the reset has cancelled the call ends as that cancellation, with a declared length too.
- Ktor server, HTTP/2: a request with `Expect: 100-continue` whose head ends the stream gets no `100 Continue`: there is no content to
  ask for. One without a `content-length` got it.
- Ktor server, HTTP/3: a client that abandons its request (STOP_SENDING on the response, a reset, the connection's end, an error of
  its own that closes the connection) ends the call as cancelled whatever the handler does at that moment. A handler that sent
  or read right then could get an `Http3Exception` while its call was still active; the call then failed with it, and one whose
  request broke the protocol could reach `requestEnded` without a cause. The `CancellationException` a handler gets has the
  client's code as its cause, which it had not; it says so when the server closed the connection itself. A read of the body may
  still end with the `Http3Exception`, the call being cancelled by then. A failure of the response's own (its source, its
  length) is reported as before.
- Server, HTTP/2: a client that has the whole response no longer cancels a handler that goes on after its `respond` when it resets
  a request it had not finished (the client of this library resets such an upload) or closes the connection, as over HTTP/3 and
  HTTP/1.1. A read of the rest of the request's body still fails. The response is whole once the transport has taken its end; a
  client that leaves while the server is still handing it over cancels the handler if that fails or stalls for the send-stall
  deadline. `H2ServerStream.invokeOnFailure` and `failed` leave such a failure out; `failure` has it.
- Ktor server, HTTP/2: an `IOException` of the application's own in `respondBytesWriter`, thrown after the client's reset has cancelled
  the call, stays the call's failure, as over HTTP/3. It was replaced by the reset, as one still is that has the failed write or the
  cancellation among its causes; over HTTP/1.1 an `IOException` that wraps the cancellation stays the call's failure.
- Server, HTTP/3: a client that closed the connection the moment it had the whole of a response whose content the application
  streamed (`respondBytesWriter`, a channel) could cancel the call as abandoned. The response counts as complete, as one sent
  from bytes did.
- Android 7.0 and 7.1, a debug build: a GC abort ("Tried to mark 0xebadde09") under the read loop of an HTTP/2 connection. It
  is a fault of that Android version's runtime, seen once in the device tests; its likely cause, calls in that loop, is
  out of it. By the audit in `docs/spec/art7-deopt-loops.md` a release build has no such place there. The same abort, seen
  once under the write loop of a TCP socket: that loop and the one that relays a TLS socket's input make no such calls now.
- QUIC: a stream that the peer opens in the datagram that ends the connection is accepted, and its bytes are read, like a stream of
  the datagram before: in the packet of the CONNECTION_CLOSE, in one that ends in an error, or in a packet handled together with
  such a one. Until now `acceptStream` failed with the connection's error, and an event loop of your own on `ConnectionCore` got
  the stream's events after `ConnectionEvent.Closed`, where it may have stopped reading them.
- QUIC, sans-IO core: `ConnectionEvent.Closed` is raised once, as documented. A connection that was closing raised a second one, with
  another reason, when a Stateless Reset came or an internal failure met it.
- HTTP/3: what a tunnel's peer sent right before it closed the connection, without a FIN, is delivered. When the bytes came
  together with the CONNECTION_CLOSE they were dropped: a WebTransport session ended with code 0 instead of the peer's
  `WT_CLOSE_SESSION`, and a WebSocket over HTTP/3 lost the Close frame. A reader of a CONNECT stream (WebSocket, WebTransport,
  CONNECT-UDP) now gets the bytes the stream held when the connection was lost (up to about 80 KiB), then the connection's
  error. A Ktor server's WebSocket handler is cancelled at the loss, as before, and may end before it reads them. The body of any other
  request or response still fails at once when it is cut short.
- HTTP/3 client: the end of a call no longer cuts off an upload the server answered early. A server may answer before it has
  read the whole request, and the client sent RESET_STREAM with `H3_REQUEST_CANCELLED` at the end of the call as long as the
  request's last packet was not acknowledged, so the server could lose the rest. When a call ends with its whole response in
  hand (the body read to its end or its `Content-Length`; no content, as for HEAD, 204 and 304; or a response that came whole,
  read or not), a request that was handed to the connection whole is now sent to its end and closed normally, also when the
  call failed or was cancelled. It is reset only when nothing of it moves for `pool { idleTimeout }`, at most 5 minutes and at
  least eight probe timeouts. A server that has the whole request and does not end its response is stopped after 1 s (or eight
  probe timeouts, when longer). Still reset, as before: a request of which a part is not handed over when the call ends,
  because its body is still being produced or because it waits for the server's flow control or for room in the send buffer (a
  body in memory too); and one whose call ended with content of the response unread and the response not whole. On the raw API
  `Http3Response.cancel()` sends nothing once the response's end was reached and all of the request has left.
- HTTP/3 client: a connection the client closes of its own accord (idle, past `maxConnectionLifetime`,
  `closeHttp3Connections()`, or after the server's GOAWAY) stays open while the server still acknowledges the data of such an
  upload, at most 5 minutes, and closes after 1 s (or eight probe timeouts, when longer) in which it acknowledged no stream
  data or datagram. After a GOAWAY it was closed as soon as the last call ended, else 1 s after the close began, and a lost
  packet with the end of an upload was never sent again. `HttpClient.close()` waits 1 s in all, as before, now also for the
  connections it was already closing, which it cut off at once. Within these bounds the client also waits for the server to
  end the stream of such an upload, for 1 s (or eight probe timeouts, when longer) once it has acknowledged all of it: a
  server's handler that had not read all of what its transport had acknowledged was cancelled by the close, and lost the rest.
- HTTP/2 client: a call whose response is complete but for an END_STREAM that the server sends in a frame of its own (a body
  read to its `Content-Length`, or no content, as for HEAD, 204 and 304) no longer ends with RST_STREAM when its request was
  handed over whole: that dropped the request's DATA still queued. The stream ends with the server's END_STREAM, or is reset
  1 s after the call ended and the request was written, or when a request still being written does not move for
  `pool { idleTimeout }` (3 s to 5 minutes). `HttpClient.close()` waits 1 s for such a stream also on a connection past its lifetime, which it cut off at once.
- HTTP/3 server: a response whose end had just been handed to the connection when its handler was cancelled is complete. It was
  reset and counted as abandoned, and a client that had not received its last packet lost the response.
- Testing (`kuicksilver-testing`, not published): a `MemoryNetwork` socket on `0.0.0.0` or `::` behaves as a real one. It takes
  what is sent to its port at any address, reports that address and answers from it; until now it could be reached only as
  `0.0.0.0` itself, which no real client can do. New `open(local, capabilities)` (`@ExperimentalKuicksilverApi`) makes a socket
  that carries ECN marks and takes several datagrams per receive.
- Testing (`kuicksilver-testing`, not published): the simulator applies `LinkParams.jitter` on a link with a bandwidth limit too,
  where it did nothing, and refuses `EcnMarking.Bleach` and `CeRate` when its endpoints mark no datagram (the default
  capabilities): such a run looked like a test of ECN and was none.
- `QuicEndpoint.connect` and `Http3Endpoint.connect` to `0.0.0.0` or `::` fail at once with `ConnectionLost.NoViablePath` and
  a message that says why. These addresses are for binding and name no host. Until now the call waited for the handshake timeout
  (10 s) and blamed the network. If you connect to `server.localAddress` of a server bound to `0.0.0.0`, use `127.0.0.1` and
  its port. The Ktor client engine refused such addresses already, over TCP too.
- QUIC on the JVM with the portable socket (`IoPreference.Portable`, or where the accelerated one is not available): a
  datagram the system refuses to send is lost alone. Until now it took the rest of its group with it, which could hold
  datagrams for other clients, and those already sent were counted in `datagramsDroppedSocket` too.
  `EndpointStats.sendFailures` now counts such a group only when nothing of it left, as with the accelerated socket.
- QUIC on Linux and Android: when the system refuses a group of datagrams for their size (a link narrower than expected), the
  group is sent one datagram at a time. It was tried again as an ever shorter group before each datagram, which cost up to
  twice the system calls.
- QUIC server: a download no longer dies when the client's network address changes and one datagram is lost. The server
  checks a new address with a PATH_CHALLENGE; if that one datagram was lost while the client only acknowledged, the data
  used up everything the server may send to an unchecked address (three times what it received) and the check was never
  repeated. The download slowed to a trickle and the connection ended with `NoViablePath` some seconds later. The repeat now
  goes out before the data.
- QUIC server: a client whose address changes before it read the server's first reply gets that reply at the new address
  with its next datagram, also when the server had no budget to send there before; until now it could wait for a later, doubled
  retransmission timer.
- QUIC, `ConnectionCore` and `EndpointCore` in an event loop of your own: a certificate verdict that comes after the
  connection ended (`resumeVerify`) is ignored instead of throwing, and `EndpointCore.pollStateless` no longer leaves the ECN
  mark and the path of an earlier datagram in a slot it fills. The documentation of `openStream`, `writeStream`,
  `readStream`, `nextAccepted`, `Closed` and `PacketBatch.count` says what they do.
- Ktor server: a stop that runs out its time returns once the listeners are closed. The HTTP/3 endpoints were closed without
  waiting for them, so with a call still in flight a new server on the same port could fail with "Address already in use",
  and on the JVM a process that ended on SIGTERM could leave empty qlog files. This holds for every pair of grace period and
  timeout, the same value for both included, and for a second stop. The wait is at most 1 s beyond the timeout. The stop also
  waits for what an `AsyncQlogSink` still holds.
- Ktor server: a start that a stop cancels (its grace period is over) as the last connector comes up fails as any other
  cancelled start. `startSuspend` could return, and `ServerReady` be raised, while the server was already closing its ports. A
  start that fails also writes the qlog traces of the connections it had, with an `AsyncQlogSink`.
- Ktor server: an engine stopped before its start opens no port. SIGTERM while the modules load, or a stop after a module
  failed, bound the ports for a moment and closed them again. A start after such a stop returns at once, with a warning in
  the log.
- Ktor server: a stop whose caller is cancelled (`engine.stopSuspend` in a handler whose client goes away) keeps its bounds:
  the calls in flight get the grace period, what is left is cut at its end, and the listeners are closed. Before, it went on
  without a deadline, so an HTTP/1.1 or HTTP/2 call that never ended kept the server from ending.
- QUIC-LB (experimental): two processes that overlap on one `nonceReservation` store, as in a rolling update, no longer
  repeat connection IDs, and the stored mark never goes down, provided that the store's `advance(from, to)` is one atomic step
  and that both processes run this version (stop one of 0.3.0-rc1 before the new one starts). `load()` is read before each
  block is stored. The guide says that each server ID has a store of its own, which moves with it: an empty store repeats the
  connection IDs of before, so a lost one asks for a new key.
- Ktor client: an HTTP/3 setup the server closes with `INVALID_TOKEN` (it could not open its Retry token: another instance
  behind the name sent the Retry, or the server restarted) no longer marks the alternative broken for 5 minutes. The call
  falls back to TCP once and the next one tries HTTP/3 again, as after `CONNECTION_REFUSED`.
- QUIC server: Stateless Resets have a rate budget of their own, under the same limits (`expert { statelessPerAddressPerSecond }`,
  `{ statelessTotalPerSecond }`). They shared one with Retry, Version Negotiation and refusals, so after a crash the packets of
  the lost connections could use it up and a new client waited for its Retry until it sent its Initial again.
- `SessionTicketConfig(keys = …)`: a list in which two keys have the same name (their first 16 bytes) is refused with
  `TlsException.Config`. A ticket finds its key by name, so tickets of the second one resumed nothing.
- QUIC: uploads and downloads lose less speed to late timers. The operating system and the coroutine timer wake a sender
  1 to 16 ms late, longer than a burst lasts above about 100 Mbit/s, and that time was lost whenever acknowledgments came in
  batches (Wi-Fi) or the data in portions. Simulated at 300 Mbit/s and 20 ms with batches of 4 ms: CUBIC 85 -> 288 Mbit/s and BBR
  50 -> 274 with timers up to 1 ms late, 34 -> 138 and 3 -> 106 with timers up to 16 ms late. A burst is still at most the initial
  congestion window at the start, after a pause and on a new path. Larger ones, up to 64 KiB, go only to make up for a late timer
  and only on a path that took the smaller ones whole; a loss there ends them for a while (RFC 9002 section 7.7).
- QUIC, `congestionController = { Bbr() }`: with late timers the rate no longer falls further and further during a transfer
  (simulated at 50 Mbit/s: from 30 to 10 Mbit/s within 40 s, and to 2 with a timer of 16 ms).
- QUIC: a poll of `ConnectionCore` that filled its `PacketBatch` left the rest waiting for the peer's next packet. `nextTimeout()` is
  now due at once after a full batch, whatever is left to send, so a loop of your own keeps its speed with a small batch (2 MB
  at a round trip of 100 ms took 3 min 35 s with one slot, 0.9 s with 64), and the KDoc of `poll` states the rule.
- QUIC: a `CongestionController` of your own whose `sendQuantum` is smaller than one datagram (1200 on a path that carries 1452,
  or 0) stopped the connection. At least one datagram goes now, and the KDoc states the minimum.
- QUIC: an application that writes a little at a time, say 60 kB every 40 ms, no longer grows its congestion window without
  using it. In 0.3.0-rc1 a wait for the pacer counted as a full window however little data waited, so the window reached
  megabytes and the next large write could overrun the network (RFC 9002 section 7.8). 0.2.1 did not have this.
- QUIC server, `versions` with both QUIC versions: after a HelloRetryRequest the version and the client's transport
  parameters stay those of the first ClientHello. They were taken again from the second one; when that one led to another
  version, a packet protection key stayed allocated after the connection. A second ClientHello that differs from the first in
  its transport parameters or its server name (over TCP too) now ends the handshake with `illegal_parameter` (RFC 9846
  section 4.2.2). After a HelloRetryRequest the server also closes with `missing_extension` when either ClientHello has no
  transport parameters, and with PROTOCOL_VIOLATION when the second one has a session ID (RFC 9001 sections 8.2, 8.4).
- QUIC client, `versions` with both QUIC versions: after a Version Negotiation packet the server's version list is checked
  against the version the client then started in (RFC 9368 section 4), not the one the connection ended in. A server that
  upgraded the connection back to the first version, which it would not have refused, passed the check; the connection now
  fails with VERSION_NEGOTIATION_ERROR.
- HTTP/2 server: a response head or trailers above the client's `SETTINGS_MAX_HEADER_LIST_SIZE` fail with
  `Http2Exception.FieldSectionTooLarge` instead of an internal exception. Over HTTP/3 the Ktor server no longer reports a
  call with such a head to its plugins as 499 (the client left), but as 500.
- HTTP/3 client: after a rejected 0-RTT the `SETTINGS_MAX_FIELD_SECTION_SIZE` remembered from the earlier connection no
  longer fails requests that go out before the server's new SETTINGS arrive.
- HTTP/3 client: a request that waits for its stream while the server's SETTINGS arrive is held to their
  `SETTINGS_MAX_FIELD_SECTION_SIZE`, as one that starts later is.
- HTTP/2, client and server: the bound on a peer that takes nothing of a body (the client's socket timeout, the server's
  send-stall deadline) no longer starts again when the peer raises its window and takes it back in one SETTINGS frame; only
  window the body can use counts as progress.
- HTTP/2 client: a server that lowers `SETTINGS_MAX_CONCURRENT_STREAMS` while requests still wait to be written no longer
  gets them above the new limit (RFC 9113 section 5.1.2), which some servers answer by ending the connection with every
  request on it. Such a request was not sent, so it goes on another connection, or waits for a free stream within the
  connect timeout, whatever its method, at most twice. If its streamed body has already been read from, it fails with
  `RequestBodyConsumedException`.
- QUIC: a UDP port in use no longer logs "accelerated UDP socket refused ... no QUIC server without it" at `Warn`. A
  server on port 0 tries another pair of ports then, and serves HTTP/3; the once-per-process warning is kept for an
  accelerated socket that was refused itself.
- Ktor client: WebSockets to one address in several spellings connect one after the other also through a proxy that
  resolves names, as RFC 6455 section 4.1 asks for one remote host.
- Ktor client: an IPv6 address has one HTTP/3 connection, one mark as a broken alternative and one resumption backoff
  however a URL spells it (`https://[2001:db8::1]/`, `https://[2001:DB8:0::1]/`), as its HTTP/1.1 and HTTP/2
  connections had. Diagnostics and log lines write an IPv6 alternative in brackets (`[2001:db8::1]:443`).
- Ktor client: `HostPort` (`http3 { hints }`, `http2 { priorKnowledge }`, `http1 { knownServers }`) compares hosts, not
  spellings: `HostPort("2001:db8::1", 443)` covers `https://[2001:db8::1]/`, which it did not without the brackets, and
  another form of an address or a final dot of a name makes no difference.
- Ktor client on Windows: an entry of the system's proxy bypass list covers its host however the URL spells it, as an
  entry of `no_proxy` does (`git.corp.test.`, `10.1` and `[::ffff:10.0.0.1]` for `10.0.0.1`, an IPv6 address in
  another spelling), and an entry may have an IPv6 address in brackets.
- Ktor client: in a build without ECH (a system OpenSSL) the `ech` parameter of HTTPS records is ignored: a request whose
  endpoints all have one falls back to the origin, and does not wait for the records longer than
  `network { httpsRecordWait }` (RFC 9848 section 5.1 is for ECH-capable clients).
- QUIC: an exception that ends a task of the endpoint's loop is logged at `Error` with its stack trace, at most one line a
  minute per loop. It was only counted in `EndpointStats.uncaughtFailures`, so a report could not say what had failed. That
  counter now also has the completion handlers of the application that threw; the line says which of the two it was.
- QUIC: a socket whose `close()` throws, or a completion handler the application attached to `QuicConnection.closed` or to a
  stream's final size that does, is logged and affects nothing else (a handler is also counted, with at most one line a minute
  per loop). After a path's socket failed to close, the endpoint ran no timer any more, so connects and connections on it
  waited without end, and a handler that threw could end the connection, or keep its streams and waiting calls from learning of
  its end. An endpoint loop that dies now always closes the endpoint and tells every connection and every connect under way.
- HTTP/3: a completion handler the application attached to `Http3Connection.closed`, to a message's `trailers` or
  `bodyReceived` or to `WebTransportSession.closed` may throw without effect on the connection; the endpoint logs and counts
  it (`EndpointStats.uncaughtFailures`). The close that tells the peer of a connection error, and the end of a WebTransport
  session's streams, could be skipped. The Ktor server's warning of a peer without WebTransport credit is covered too.
- HTTP/3: a request body whose channel throws from `cancel` no longer replaces the request's own failure; it is logged and
  counted like a completion handler that throws. In `kuicksilver-ktor-client` such a body kept an HTTP/2 stream from being given
  back.
- HTTP/3: a CONNECT-UDP proxy's socket whose `close()` throws is logged by the endpoint, at most one line a minute. The failure
  was dropped without a trace.
- `kuicksilver-ktor-client`: a logger that throws no longer fails a request at the warning of a proxy resolver or of a failed
  network check, and on Apple platforms a failure inside a native function of a proxy auto-configuration script is the
  script's error; it ended the process.
- `kuicksilver-ktor-client`: the warning for a failed background task names the task; it said "connection migration failed"
  whatever had failed.
- TLS on Apple platforms: a failure while the answer of the platform's trust evaluation is read rejects the certificate chain.
  It ended the process.
- `kuicksilver-ktor-client`: an error while an expired idle connection is closed is logged, the other expired ones are closed
  and the next pass goes on. It ended the engine's background eviction, and idle connections of both pools then stayed open
  until the client closed.
- `kuicksilver-ktor-server`: an application log (`environment.log`) that throws no longer fails the engine's start, ends a
  listener's accept loop or ends the watch of the certificate, client CA and OCSP files; its exception is dropped, as that of
  an `observability { logger }` already was. A check of those files that fails in a way the watcher does not expect is logged
  as a warning, once for a row of the same failure, and tried again.
- `kuicksilver-ktor-server`: the version check at startup covers `ktor-http` too, whose internals the engine uses; another
  minor version of it was not reported at startup and could fail while a request was served.
- TLS, Apple platforms: the platform verifier could crash the process (a segmentation fault inside Security.framework)
  when the answer to a certificate evaluation came on another thread before `SecTrustEvaluateAsyncWithError` had returned:
  the answer released the `SecTrust` that call was still using. The verifier now holds it until both are done. Seen twice
  on the iOS simulator; 0.2.0, 0.2.1 and 0.3.0-rc1 have the same code.
- TCP sockets (`kuicksilver-ktor-network`): when the application stops reading a connection (it cancels the read channel) while
  a response is still being sent, bytes the peer sends meanwhile no longer reset the connection and cut the response. The socket
  shuts its receiving direction down only at the peer's end; until then it reads and drops up to 256 KiB of what the peer still
  sends and leaves the rest to flow control. As before, a close with input unread past that limit, and bytes that arrive after
  the close, can still reset the connection.
- QUIC: a peer that stalls for a moment while its socket overflows no longer holds the connection at 1200-byte packets for a
  minute. The lost packets look like a path that stopped carrying large ones, so the size drops to 1200; one probe of the old
  size now follows as soon as the peer answers again, and restores it when it gets through. When it is lost, or the path loses
  its large packets again within a minute, the 60 s pause stands (RFC 8899 sections 4.3, 5.2 and 5.3.3).
- QUIC server: a handshake whose packets are lost recovers sooner. When a client's Initial packet shows that it still waits for
  the ServerHello (it repeats the ClientHello, or is a PING because the ClientHello was acknowledged), the server sends all of
  the unacknowledged ServerHello again at once, both packets of it with an ML-KEM key share, and the oldest Handshake packet
  with it, up to three times per connection and within the anti-amplification limit and the congestion window (RFC 9002
  sections 6.2.3 and 7). It answered with an ACK alone until its probe timeout, which backs off under repeated loss, so a
  client with a short handshake timeout gave up first.
- Ktor client: `close()` does not wait for the handshake of a 0-RTT connection whose server went silent. The engine noted in the
  background whether QUIC works, and its cleanup (sockets, sessions) waited for that up to the connect timeout.
- Ktor server: Ktor's plugins (`MicrometerMetrics`, `CallLogging`, any `ResponseSent` hook) hear once of the end of every
  call, over HTTP/1.1, HTTP/2 and HTTP/3, also of one that ends without a response or whose response is cut. A call cancelled
  with no response written for it is reported with the status 499, in `requestEnded` too; that status is never sent, and
  `StatusPages` is not asked for an answer to it.
- Ktor server: the application's pipeline, its `Setup` and `Monitoring` interceptors included, runs once for a call whose
  error response fails too.
- HTTP/3: every close with `H3_NO_ERROR` carries a GOAWAY, in the packet of the CONNECTION_CLOSE (RFC 9114 sections 3.3 and
  5.3): `Http3Connection.close()`, `Http3Endpoint.close()` and the close a client makes once a stopping server left it idle.
  The other side learns which requests were taken, and a Kuicksilver client fails a request the server never saw with
  `RequestNotProcessed`, so it can be sent again on a new connection. The close still waits for nothing.
- QUIC: `QuicEndpoint.closeAndJoin()` and `shutdown()` called while another call closes the endpoint return once the endpoint
  is closed and its port is free, as the first call does; they could return just before the work began. With several loops,
  the second call no longer closes some connections with code 0 in place of the first call's code.
- Ktor server: a response whose source is cancelled while the call goes on (a `ByteReadChannel` of a cancelled upstream call,
  a writer that cancels its own channel) fails the call with an `IOException` that carries the cancellation, over HTTP/1.1,
  HTTP/2 and HTTP/3 alike. Over HTTP/2 it looked like a cancelled call; a writer that cancelled its channel over HTTP/1.1 was
  reported nowhere. The response is cut, as before.
- Ktor server, HTTP/1.1: a call whose response failed by itself (a source that broke or was cancelled) could end with "the
  client is gone" as the `cause` of `requestEnded`: the engine cuts the connection for such a response, and could take its own
  cut for the client's leaving before the failure had reached the call. The call now ends with what failed its response.
- Ktor server: a call that a coroutine of its own (`call.launch`) failed while the client waited is reported with that failure
  and the status 500, over HTTP/1.1, HTTP/2 and HTTP/3, and the failure is logged as one the handler throws. It was reported as a call whose
  client left (499), with its cancellation as the `cause` of `requestEnded`, and logged at debug at most.
- Ktor server: a WebTransport session cut before its close (the CONNECT stream reset or stopped, the connection lost) always
  fails its call. A handler that returned before the call's cancellation came, or whose client reset or stopped the CONNECT
  stream while its connection went on, left `requestEnded` without a cause.
- Ktor server: a response to an HTTP/1.0 request says `Connection: keep-alive` whenever the connection goes on after it: also
  the 500 that replaces a final 1xx, a response with a `Connection` field of the application's, and one to a request that
  lists `keep-alive` among other options (RFC 9112 section 9.3).
- Ktor client: `FamilyDns.lookup(host)` returns the addresses of one family when the other family's lookup ends with a
  `CancellationException` of its own (a timeout inside it), and fails with an `IOException` when both do. It failed with that
  cancellation.
- Ktor client: a new HTTP/3 connection no longer waits `happyEyeballsDelay` (250 ms) for an address the host has no route to,
  as an IPv6 address on a host without IPv6 whose answer came first; the next address is tried at once.
- Ktor client: when every address with a route failed (a refused certificate, a refused connection), an HTTP/3 setup no longer
  waits until the connect timeout for an address the host has no route to: such an attempt gets 250 ms more from the
  moment nothing else runs or is left to try, goes on if its address has a route by then, and ends otherwise. The fallback to
  TCP starts then, `RaceHeadStart.NoRace` included, and the failure reported is the one of an address with a route or
  that answered, over TCP too. It was a `ConnectTimeoutException` that hid the cause.
- Ktor client: IPv4-mapped addresses (`::ffff:192.0.2.1`) and duplicates among the addresses an HTTPS answer carried are
  dropped, as from any other answer; a host given in both forms was tried twice. The RFC 6724 sort takes an IPv4-mapped address as IPv4 in
  Rule 9 too: with both forms in one list the result depended on the order the addresses came in.
- Client guide, "Happy Eyeballs": which address a connection ends up at. Over TCP the first one that accepts the connection,
  so a TLS failure or a silent server there ends the call; over HTTP/3 the race goes on, as its handshake includes TLS.
- `happyEyeballsDelay`'s KDoc and the client guide say what `null` costs: an address that drops connection attempts silently
  takes the whole connect timeout, and the request fails without a try at the next address.
- Ktor client with `happyEyeballsDelay = null`: an address that arrives while only attempts without a route are pending is
  tried at once over HTTP/3. On an IPv6-only network the IPv4 answer asked for as a last resort was never used then.
- Ktor client: an HTTP/3 attempt at an address without a route that ends because every other address failed is reported by
  `KuicksilverEventListener.connectFailed` and in `ProtocolDiagnostics.connectFailures`, with a cause that says so.
- Ktor client with `http3 { migration }`: an HTTP/3 connection whose socket goes just as the first network becomes known is
  moved to a new socket with the calls it carries. The pool could end it while the migrator was replacing the socket.
- Ktor client: `Http3ConnectionMigration.networks` that ends with a `CancellationException` of its own (a `callbackFlow` that
  calls `cancel(...)`) counts as a source that failed: it is logged, and the client keeps no HTTPS records any more. A hook
  whose `start` throws one is logged too.
- Ktor client with `network { httpsRecords }`: a request that an open connection of its origin can take waits for the HTTPS
  records `httpsRecordWait` (50 ms) at most, and not at all when the records or `Alt-Svc` led to an open HTTP/3 connection. With ECH from the records (the default) or a protected source, every request waited for the lookup, up to
  the connect timeout, and a protected lookup that failed also failed requests beside a healthy connection. A new connection
  still waits for the records.
- Ktor client with `network { httpsRecords }`: a resolver that answers for one address family and drops the other family's
  queries and the HTTPS ones no longer holds an `http` request, or an `https` one without ECH from the records, until the
  connect timeout; it goes on `httpsRecordWait` after the first family's addresses.
- Ktor client: A and AAAA records that come with an HTTPS record (`HttpsRecordSource.Exchange`) are used at once. While the
  system's lookup of the same name was still out, or had failed, the request waited for it or failed with it.
- Name lookups through the system's resolver (`HttpClient(Kuicksilver)` and the engine's proxies): one that still waits for
  a thread when its last request gave up never runs, so names nobody waits for hold up no other. On the JVM a kept answer
  also ages while the host sleeps.
- Ktor client: after a network change the engine sees (`network { networkId }`, or the networks `http3 { migration }`
  follows) new requests go on new TCP connections. Idle HTTP/1.1 and HTTP/2 connections are closed, those in use finish
  their calls and are not reused, and no request waits for a connect that began on the old network. Before, requests went
  on the old network's connections and waited for the socket timeout, one connection after another. A pooled HTTP/1.1
  connection that stays silent for a whole socket timeout now takes the route's other idle connections with it.
- Ktor client: a request that an HTTPS record sends to one endpoint of an origin no longer waits for, or fails with, another
  request's connect to a different endpoint of it.
- Ktor client: when `pool { maxConnections }` is reached, the connection idle for longest is closed to make room whether it
  carries HTTP/1.1 or HTTP/2. Idle HTTP/2 connections kept their slots for `idleTimeout`, and requests to a new origin
  failed with `ConnectTimeoutException` meanwhile. With thousands of routes waiting, a freed connection no longer costs a
  search of all of them.
- Ktor client: a connection idle for longer than `pool { idleTimeout }` is not handed out, also when the engine's cleanup
  runs late, as after an app was suspended; and the one repeat of an idempotent request whose pooled connection turned out
  closed goes on a new connection, not on another that has been idle as long.
- Ktor client: the time a device sleeps counts toward `pool { idleTimeout }` and `maxConnectionLifetime` on the JVM too, and
  toward the 10 s of quiet after which an HTTP/2 connection is checked with a PING before it takes a request, on every
  platform. A laptop that woke up used connections its servers had closed hours before.
- Ktor client: the TLS session tickets an `https` origin gives over TCP stay on their route, as over HTTP/3: direct
  connections and the tunnels of each HTTP, `https://` or SOCKS5 proxy keep their own, so a connection through a proxy
  resumes no session of a direct one or of another proxy's (RFC 9846 appendix C.4). The first connection of each route makes
  a full handshake; equal credentials are one route, also when a resolver builds them anew for every answer. The
  tickets of the 16 proxy routes used last are kept, for CONNECT-UDP proxies too.
- Ktor client: what the engine remembers of the paths to its servers ends with the network and in time (RFC 8305 section 4).
  The RTT that sets HTTP/3's head start in the race with TCP (1.5 x it) is forgotten when the network changes and not
  used through another interface; it was kept until the origin's next connection. It and, with `http3 { earlyData { enabled } }`,
  the addresses that answered QUIC count for an hour after the last completed handshake, so a client that sets neither
  `network { networkId }` nor `http3 { migration }` does not go by an earlier network either: after that hour an address wins
  with a completed handshake again before requests go early.
- Ktor client: with `http3 { earlyData { enabled } }` a resumed HTTP/3 connection no longer goes to an address that never
  answered. The first address of the name (IPv6 as a rule) could send 0-RTT and won the address race before the server had
  said anything, so on a host whose IPv6 leads nowhere every request after a reconnect waited for the connect timeout and
  failed (`H3Only`) or fell back to TCP. Now only an address that completed a handshake before on this network is used
  without a race, addresses used before go before new ones that rank the same, and one that stayed silent goes last
  (RFC 8305 section 4, RFC 6724 section 6 Rule 1). What was learned from one source address is not used from another. The
  server's single-use ticket is kept for the address that answered, also while the lookup that brings it is still out.
- Ktor client, HTTP/3: an upload that waits for its turn behind another one of its connection (RFC 9218 section 10) no
  longer fails with `SocketTimeoutException` while the server reads that one, as over HTTP/2: the timeout runs while the
  server holds the upload back, giving it no flow-control credit, or acknowledges nothing. An upload whose bytes the
  connection had taken whole counted as idle from then on.
- Ktor client, HTTP/3 with ECH and `earlyData`: a server that rejects the ECH configuration of a resumed connection gets
  the retry with its retry configurations (RFC 9849 section 6.1.6) also where the engine waits for the handshake before it
  chooses HTTP/3: at an HTTPS record's endpoint without TCP, with `H3Only`, and on a network where QUIC has not been seen
  working. The endpoint counted as failed there, and a call with no other endpoint failed.
- Ktor client, WebSockets with `network { httpsRecords }`: a call that is cancelled or runs out of its connect timeout
  while it waits for the host's addresses gives the connection opened for it back to the pool. It kept the connection's
  slot (`pool { maxConnections, maxConnectionsPerRoute }`) and socket until the client was closed.
- Ktor client, WebSockets over HTTP/1.1, HTTP/2 and HTTP/3: a connection whose input is cancelled while the close waits for
  the server's end counts as ended, so the close goes on in order (over TLS with close_notify). The cancellation was taken
  for the close's own, and the connection was reset.
- Ktor client: a stalled HTTP/3 connection (`http3 { stall { } }`) marks its alternative broken only when TCP reaches the
  origin while the connection stays silent. A network that was gone altogether for a few seconds (no coverage, a device
  whose traffic the system holds back) no longer turns HTTP/3 off for 5 minutes, doubling at each such outage. The engine
  opens one TCP connection to the origin after a stall, closed at once, to find that out; until then the calls go over TCP.
- Ktor client: after a network change (`network { networkId }`, or the networks `http3 { migration }` follows) an HTTP/3
  setup or connection of the network before marks no alternative broken any more: the mark stood against the new network,
  where HTTP/3 had not been tried, for 5 minutes or more. A connection that served a call since the change counts for the
  new network.
- Ktor client: a 421 from an HTTP/3 alternative to a WebSocket's Extended CONNECT removes the alternative (RFC 7838 section
  6), as one to a request does, and `http3Fallback` says `MisdirectedRequest`. The alternative stayed, and each later
  WebSocket asked it again.
- Ktor client, HTTPS records: an endpoint whose HTTP/3 and TCP connections both failed is marked broken only once another
  endpoint or the origin served the call, as an endpoint with HTTP/3 alone, and not when its name did not resolve. A call
  made while the device had no network marked it, and HTTP/3 stayed off for 5 minutes and more after the network was back.
- Ktor client, HTTPS records: while a cached HTTP/3 alternative is marked broken, a call goes to the records' endpoints in
  their order (RFC 9460 section 3) and over HTTP/3 where they offer it. It went over TCP to the first endpoint with TCP, or
  to the origin, past endpoints whose HTTP/3 worked.
- Ktor client, HTTPS records: when a cached HTTP/3 alternative answers 421, the call goes on to the records' endpoints in
  their order (RFC 9460 section 3), the one that would have been the alternative's TCP side included. It was left out, and
  with ECH in every record the call could fail for want of an endpoint.
- Ktor client: an application's `AltSvcStore` that throws while a call reads, learns or removes alternatives no longer fails
  the call, whose response had already come: the call goes on as without a stored alternative, with a warning in the log at
  most once per 5 minutes. When the store could not be read the call's `ProtocolReason` is `AltSvcStoreFailed`.
- Ktor client: a 421 from an HTTP/3 alternative removes every entry of the origin that names it (RFC 7838 section 6). A
  header that listed it twice, with another `persist` or with the origin's own host written out, kept the second one.
- Ktor client, `FileAltSvcStore`: `clear()`, `remove()` and `clearAlternativeServices` remove from the file all it holds
  (RFC 7838 section 9.4), also records the store did not take when it read the file (expired ones, for example) and what a
  failed write had left. They wrote nothing when the store had nothing in memory. `clearAlternativeServices` now returns
  false, with a warning in the log, when the file could not be written, and an alternative whose write failed is written
  again when the origin repeats it.
- Ktor client: the backoff of a broken alternative doubles once per failed trial, however many calls shared the failed
  connection: 5 minutes the first time, also when many requests were waiting for it, and `altSvcMarkedBroken` is emitted
  once. Each of those calls raised it one level, so a page's requests together could keep an origin off HTTP/3 for days.
- TLS, JVM with ECH: the offline check of a server whose name ECH hid finds a valid chain whatever the order of the
  certificates the server sent and whichever of them are extra (an old and a new certificate of one intermediate,
  cross-certificates; RFC 9846 section 4.5.1), within a fixed bound on its work. It followed the first issuer that fitted
  and refused the server when that one led nowhere.
- TLS and QUIC, `TrustConfig.Tofu`: connections that make their first contact with a name at the same time end with one
  key for it. The first to complete its handshake stores its key; another must have the same key, or it fails with
  `VerifyReason.PinMismatch`, and the stored key stays. `TofuStore.get` is therefore called a second time right before
  `put`. A store that several processes or instances write to must refuse a `put` for a name that has another pin.
  When it does, `get` is asked once more and the connection fails with `PinMismatch` too.
- TLS: the handshake's deadline and a cancellation no longer wait for a platform verifier that is waiting for the network
  (Windows' chain building, a JDK trust manager that checks revocation, a manager given to
  `TrustConfig.fromTrustManager`). The attempt fails when its time is up, and the verifier's call ends by itself, on
  threads that platform verifications have apart from all other work. The guide also said that the 10 s budget on Windows
  covers every fetch: it covers those of revocation, not of a missing intermediate.
- TLS, JVM: `TlsIdentity.fromKeyStore` and `fromPkcs12` leave the password array as it was. They zeroed it, so a second
  alias, or a renewed bundle loaded with the same array, failed with a wrong password. Code that relied on the wipe must
  now zero the array itself.
- TLS, Android and JVM: why the platform's trust manager refused a chain is read from the exceptions it throws, not from
  the words of the message. On Android an expired or not yet valid certificate now fails with `VerifyReason.Expired` or
  `NotYetValid` and the alert `certificate_expired` (RFC 9846 section 6.2), a revoked one with `Revoked`; they were
  `UnknownIssuer`. A certificate's own text, its subject for example, has no say in the reason on either platform.
- TLS: `Certificate.matchesHost` no longer drops a trailing dot from a certificate's dNSName entry. It now gives the answer
  a new handshake with that host would give for every certificate, which a connection used for a further host must meet
  (RFC 9113 section 9.1.1): no host matched only there any more.
- TLS: `Certificate.matchesHost` ignores the case of ASCII letters only (RFC 9525 section 6.3). A dNSName entry with a
  character outside ASCII matches no host, as in OpenSSL's matcher, which decides during the handshake.
- Ktor server engine, HTTP/1.1: a handler has answered in full from the moment the last bytes of its response are handed
  to the connection, so it runs to its end whatever its client does from then on, as over HTTP/2 and HTTP/3. A response
  with a Content-Length ends with the last byte of that length, one without content with its head: the next response on
  the connection no longer waits for a content writer that works on after its last byte. Bytes written past the length
  after that fail the writer and leave the response as it went out. The flush of the last bytes waits until the
  client reads on or resets, or the send stall (5 minutes, or the idle timeout if that is longer) runs out; an input
  that fails alone does not end it.
- JVM and Android: the descriptor of a TCP socket, of a listener and of the portable UDP socket is closed only while no
  thread is inside a system call on it: a close that meets one takes effect as that call returns, and no further call
  starts. A cancelled receive on the portable UDP socket leaves the socket open.
- HTTP/2, both engines: where the peer's connection-level flow-control window limits the sending, the window it gives
  back goes to the streams in the order of RFC 9218 section 10, as over HTTP/3: the most urgent first, incremental ones
  in turn, a tunnel with its share. A stream that waits behind others there is not taken for one the peer holds up.
- HTTP/2, both engines: an incremental response (or request body, or tunnel) that starts takes its turn behind those of
  its urgency already being sent, not ahead of them all (RFC 9218 section 10, "sharing bandwidth among them"). A long
  response no longer waits while short ones keep coming.
- Ktor server, HTTP/2: a request that keeps to SETTINGS_MAX_CONCURRENT_STREAMS is no longer refused with REFUSED_STREAM
  because handlers of requests that are over (cancelled by the client, or answered while the handler still works) take
  up the limit: only open and half-closed streams count (RFC 9113 section 5.1.2). It waits, with its content, until one
  of them returns; handlers never pass the limit, as before. With the Ktor client, calls cancelled on a full connection
  made the next ones fail over to another connection, or fail when their streamed body was used up.
- Ktor client, HTTP/2: a request keeps its place in the server's SETTINGS_MAX_CONCURRENT_STREAMS until its last frame is
  written, as the server counts it (RFC 9113 section 5.1.2, "Endpoints MUST NOT exceed the limit set by their peer"). A
  response that came whole before the request's end went out freed the place too early, and the next request could reach
  the server above its limit and be refused.
- HTTP/2, both engines: a connection that ends because the peer sent GOAWAY and its last stream is done now answers with
  a GOAWAY of its own, naming the last stream it took, before it closes (RFC 9113 section 6.8, SHOULD); it closed
  without one.
- QUIC: an endpoint on an application's own `DatagramIo` honours that socket's `noDontFragmentFamily`: nothing is sent to
  the family without Don't Fragment (RFC 9000 section 14), a connection to it fails with
  `QuicException.DontFragmentUnavailable`, its client Initials are dropped, and `QuicEndpoint.noDontFragmentFamily` names
  it. Only the library's own sockets were asked before.
- QUIC: a write that finds no flow-control credit on a quiet connection sends its `STREAM_DATA_BLOCKED` or `DATA_BLOCKED`
  at once (RFC 9000 sections 19.12 and 19.13); the frame waited for the next packet, and its repeats with it.
- QUIC: a sender blocked by the peer's flow control repeats its `DATA_BLOCKED` / `STREAM_DATA_BLOCKED` as long as it is
  blocked (RFC 9000 section 4.1), also when the writer the limit was first reported for gave up and another one waits at
  the same limit, and when the block began before the handshake was confirmed. The repeats stopped for good then, so a
  connection with a waiting writer could close as idle.
- QUIC: a read of `QuicStream.input` that waits for more than 64 KiB at once (`awaitContent(min)`, ktor's `peek(count)`,
  the JVM's `read(min)`) gets the bytes that arrived before it was called. It took 64 KiB and waited for another packet,
  so with everything received it never returned, and after a lost connection it failed although all its bytes were there.
- QUIC: a cancelled application call (a write under `withTimeout`, a cancelled request) on a socket whose send waits for
  room (the portable JVM and Android socket, an application's own `DatagramIo`) no longer cuts short the send round it
  runs for every connection of its endpoint loop: another connection could be left without its timers, so neither a loss
  probe nor the idle timeout ran for it until its next packet or call. The bytes such a call had already handed over
  are sent too.
- QUIC: what a connection's send queue keeps for datagram groups is bounded by the datagrams that wait in it.
- QUIC: handshakes in flight from addresses nobody proved never fill `maxConnections` or `maxConnectionsPerIp`. The last
  quarter of the places of each (at least one, at most 256) goes only to clients whose address a Retry or NEW_TOKEN token
  validated; another client gets a Retry there, one more round trip, whatever the `ConnectionAdmission` policy allows
  (RFC 9000 section 8.1). With a limit of 1 every client without a token is asked for a Retry.
- QUIC: a new client beyond `maxConnections` or `maxConnectionsPerIp` is refused at once with CONNECTION_REFUSED, as for a
  full accept queue and under the same stateless rate limits (RFC 9000 section 5.2.2: "it SHOULD send an Initial packet
  containing a CONNECTION_CLOSE frame with error code CONNECTION_REFUSED"), so an HTTP/3 client falls back to TCP without
  waiting for its handshake timeout. `EndpointStats.connectionsRefusedLimits` counts these refusals; `initialsDropped`
  no longer does.
- QUIC: the token of a Retry makes one connection. Its connection ID is the ID the Retry carried, which no later
  connection may use (RFC 9000 section 10.3.2), so an Initial with a token that made its connection already is refused with
  INVALID_TOKEN. An attempt that made no connection leaves its token usable.
- QUIC and HTTP/3, 0-RTT: `QuicStream.receivedEarly` is true for every stream with data from 0-RTT packets once that data
  can be read, so every HTTP/3 request in early data that is not safe to repeat waits for the handshake, or gets 425, as
  `Http3EarlyDataPolicy` says (RFC 8470 section 3, RFC 9846 section 8).
- QUIC: `QuicConnection.negotiatedAlpn` may be read from any thread at any time, as its other properties: it is null until
  the handshake settled it, and then stays, also after the connection closed.
- QUIC: a client's connection that cannot be set up on a server (its TLS session cannot be made, for example because the
  `TlsIdentity` was closed; its keys or an allocation fail) costs only that attempt. The client is refused with
  CONNECTION_REFUSED (RFC 9000 section 5.2.2), `EndpointStats.initialsDropped` counts it, the logger gets a warning with
  the cause at most once per 5 minutes, and the endpoint, its connections and the clients behind it go on, as
  `TlsIdentity.close` says ("running connections are not affected").
- QUIC and Ktor client: the time a device sleeps counts as idle (RFC 9000 section 10.1). The endpoint's timers ran on a clock
  that stands still in deep sleep on Android and while a Linux or macOS host is suspended, so a connection the server had
  dropped long ago looked alive after the wake-up: the next request went into it, waited, and could mark HTTP/3 broken for
  5 minutes. The idle and keep-alive timers now count the time a second clock says the device slept (Android
  `elapsedRealtimeNanos`, Linux `CLOCK_BOOTTIME`, Apple `mach_continuous_time`, Windows the performance counter; on the JVM
  the host's, through `libksl`); round trips and retransmission timeouts are still measured on the time awake, on
  Kotlin/Native for Apple too now. `openBidi` and `openUni` on a connection past its idle timeout wait for the endpoint's
  decision instead of handing out a stream that is never sent. An HTTP/3 request that finds its connection ended so fails
  with `RequestNotProcessed` with `neverSent`, and the Ktor engine sends it on a new connection, whatever its method and
  body. The client's HTTP/3 and HTTP/1.1 pools count sleep in both the idle time and the lifetime of a connection, the
  HTTP/2 pool in the lifetime only; on the JVM all of them stay on `System.nanoTime`.
- QUIC on Kotlin/Native: `QuicEndpoint.connect`, `connectEarly` and `bind` with a host name no longer hold the calling thread
  while the system resolver looks the name up (on iOS, the main thread for the resolver's whole timeout), and a cancelled
  call, a `withTimeout` or the endpoint's close ends the wait at once.
- QUIC server with `loops > 1` on Linux and Android: a Stateless Reset from the peer of a connection reaches that
  connection whichever loop's socket the kernel hands it to (RFC 9000 section 10.3.1). It ended a connection only when it
  arrived on the socket of the connection's own loop; else the connection waited for its idle timeout.
- QUIC: several collectors of `QuicConnection.datagrams` all keep receiving. When one took a datagram and ended (`first()`), was
  cancelled, or worked on it for long, the others were not woken for the datagrams after it.
- QUIC-LB (experimental): one `QuicLbNonceReservation` serves one key and nonce length (in clear, one nonce length), as its
  store holds one mark. An instance that another key or nonce length uses in the process is refused with
  `IllegalArgumentException`; the documentation suggested one file per key, with which a key used with two nonce lengths
  could repeat nonces after a restart (draft-ietf-quic-load-balancers-21 section 9.6). Give each its own store. A stored
  mark below 0 is refused as well, naming `load()`; it restarted the counter at 0.
- QUIC-LB (experimental): a connection that was short of connection IDs because the nonce reservation could not be stored gets
  the missing ones once the store works again (RFC 9000 section 5.1.1). It kept what it had, so a client left with no
  spare ID could not migrate.
- QUIC: a NEW_CONNECTION_ID with a known connection ID and a larger Retire Prior To retires the IDs below that value, as RFC
  9000 section 5.1.2 asks ("MUST stop using the corresponding connection IDs and retire them"). A peer that repeats a lost
  frame with its current value (quinn, picoquic) had it taken for a mere repeat.
- QUIC server: a client that probes a new path before it moves there gets a NEW_TOKEN token for its new IP (RFC 9000 section
  9.3), as one that moves first does.
- QUIC: the closing period of a connection that ends with a certificate verdict, a refused server name, a refused
  datagram, a full accept queue or the loss of a preferred-address socket runs from that moment, at least three PTOs (RFC
  9000 section 10.2), so the CONNECTION_CLOSE is repeated for a peer that missed it.
- QUIC: the ACK Delay of a packet that waited for its decryption keys counts from its arrival, 0-RTT held until the
  client's Initial came included (RFC 9000 section 13.2.5), and its acknowledgement is due `max_ack_delay` after that.
- QUIC: a preferred-address socket that refuses a datagram of 1200 bytes, or has lost Don't Fragment, ends the connection that
  moved there with NO_VIABLE_PATH at once, as the endpoint's own socket does (RFC 9000 section 14); a path still being
  validated there is given up and the connection goes on where it was. A failed ECN validation there turns the marking off on
  that socket only.
- QUIC: `openBidi()` and `openUni()` at the peer's stream limit send STREAMS_BLOCKED at once (RFC 9000 section 4.6). On a quiet
  connection it waited for the next packet, and so did the opener when the peer held credit back.
- QUIC: the congestion controller a path starts anew with (after a NAT rebinding that did not validate, after a Version
  Negotiation) counts in the datagram size the path has, not in 1200 bytes (RFC 9002 section 7.2).
- QUIC: a connection that moves off a dead path probes the new one after one PTO. The backoff of the old path's unanswered
  probes went along, and the first probe on the new path could come after the idle timeout.
- QUIC: a connection that fails inside (`ConnectionLost.Internal`), or whose trust-on-first-use key was not stored (the
  `TofuStore` failed or did not answer within the handshake timeout), tells its peer with a CONNECTION_CLOSE of
  `INTERNAL_ERROR` (RFC 9000 sections 10.3 and 11.1). The peer kept the connection until its idle timeout. The exception's
  text is not sent.
- QUIC: a `CancellationException` out of the application's `DatagramPolicy.LatestWins` key ends the connection with
  `ConnectionLost.Internal`, as any other exception does. The connection stayed open and sent no datagram any more.
- QUIC client: the check of the remembered certificate chain before a resumption (a custom verifier, a revocation check,
  the platform's trust) ends with `QuicConfig.handshakeTimeout`, as in a full handshake and over TCP, and its time comes
  out of the handshake's. `connect` and `connectEarly` end with `ConnectionLost.Timeout`; they waited as long as the
  verifier did.
- `AsyncQlogSink`: a `delegate` that throws a `CancellationException` ends the trace of its connection only, as with any
  other exception, and a `dispatcher` the application closed ends the sink the next time its writer has something to do:
  open traces are closed, `open` returns null and nothing queues any more. The writer stopped for good, while records
  queued and `flush` waited. `flush` after `close` waits until the queue is written and every trace closed; it returned
  at once.
- QUIC-LB: `updateLoadBalancer` sends the new connection IDs at once also on connections without traffic of their own, on
  every loop of a group, and when its caller is cancelled after the change (draft-ietf-quic-load-balancers-21 section
  3.1). They waited for the connection's next packet or timer; a loop that was busy for longer than 5 s, for its next
  datagram.
- QUIC client: a Version Negotiation packet that lists no version, or a truncated one, is ignored (RFC 8999 section 6).
- Ktor server: a stop closes the WebSockets still open, over HTTP/1.1, HTTP/2 and HTTP/3, with a Close frame that says 1001
  (Going Away, RFC 6455 section 7.4.1) and an end in order, a quarter of the grace period before its end (a second at
  most). It cut them at the end of the period, so clients saw a reset (1006).
- Ktor server: a response the application streams (`respondBytesWriter`, `respondOutputStream` and the like) over HTTP/2 and
  HTTP/3 returns to the handler once its content has gone out, and throws when it did not go out whole, as over HTTP/1.1:
  the client cut it or stopped taking it, or the content did not match its `Content-Length` (also logged as a warning). The
  writer's last bytes were sent after the handler had gone on, and such a failure was reported nowhere:
  `KuicksilverServerEventListener.requestEnded` had no cause. A handler's own timeout around the response cuts it, as it
  does for `respondBytes`.
- HTTP/3: `Http3ResponseWriter.finish()` after `output` was closed no longer fails for a response that had gone out whole
  when the client closed the connection before the call.
- Ktor server: a response says its length once and right, by one rule over HTTP/1.1, HTTP/2 and HTTP/3. The application's
  `Content-Length` next to the equal one Ktor adds goes out as one line over HTTP/2 and HTTP/3 too (RFC 9110 section
  5.3); two that disagree fail the response before its head. With Ktor's Compression, a `Content-Length` the application
  set no longer cuts the compressed response over HTTP/2, HTTP/3 and HTTP/1.0: it is left out, as over HTTP/1.1. Next to
  uncompressed content without a length of its own (`respondBytesWriter` without `contentLength`) it still goes out over
  HTTP/2, HTTP/3 and HTTP/1.0, where an HTTP/1.0 connection can now go on after it; pass `contentLength` to declare the
  length over HTTP/1.1 too.
- Ktor server, HTTP/1.1: content with a transfer coding the application applied itself (`Transfer-Encoding` appended with
  `safeOnly = false`) is framed: streamed content is chunked over that coding, other content ends with the connection, which
  the head announces (RFC 9112 section 6.1). It went out raw and the connection went on. `chunked` is named once, also when
  the application names it itself.
- Ktor server: with AutoHeadResponse, the response to HEAD for a streamed or compressed resource has no `Content-Length`
  (RFC 9110 section 8.6); it said `Content-Length: 0`, over every protocol.
- Ktor server: a 205 (Reset Content) goes out with `Content-Length: 0` and without content over HTTP/1.1, HTTP/2 and HTTP/3,
  whatever the application answers it with (RFC 9110 section 15.3.6).
- Ktor server, HTTP/2: a response without content whose `Content-Length` is above 0 is no longer sent as complete: its stream
  is reset with INTERNAL_ERROR before the head (RFC 9113 section 8.1.1), as over HTTP/1.1 and HTTP/3.
- HTTP/3: a 205 (Reset Content) goes out without content (RFC 9110 section 15.3.6: "a server MUST NOT generate content in a
  205 response"): what the application writes to its `Http3ResponseWriter` is dropped, as for a 204 or a 304, and a 205
  with a `content-length` other than 0 is refused.
- Ktor server, HTTP/3: a response, a WebSocket or a CONNECT-UDP tunnel waits for a client that takes nothing of it no
  longer than the send-stall time HTTP/1.1 and HTTP/2 have (the longer of `http3 { idleTimeout }` and 5 minutes without
  progress): the stream is then reset with `H3_REQUEST_CANCELLED` (RFC 9114 section 4.1.1) and the call ends. The time
  also bounds the answers the HTTP/3 layer makes itself; any progress starts it again. The time a response waits for its
  turn behind others the client takes (RFC 9218 section 10), or for the send buffer or the connection credit they use, is
  not counted, as over HTTP/2; credit the client raises once it is spent is progress.
- Ktor server, WebSockets over HTTP/3: a client whose side of the stream ended while the server's close waited for it is
  not sent a STOP_SENDING any more, however it ended. When the stream's input was cancelled meanwhile, one went out.
- Ktor server: response content that somebody else cancels just as the response reads it is content that failed, over
  every protocol. Once all of the declared length was sent the response is complete, as with any other failure; it ended
  as if the call had been cancelled.
- Ktor server, HTTP/3: `respondBytesWriter`, `respondOutputStream` and other written content do not run for a response
  without content (to HEAD, a 204, a 304), as over HTTP/1.1 and HTTP/2: the response ends after its head.
- Ktor server, HTTP/3 and HTTP/1.1: the memory a `respondBytes` holds besides the application's array is bounded: the
  array goes out in pieces of 16 KiB, with about 2 MiB queued at most, as over HTTP/2.
- HTTP/3: a response or a tunnel whose application gives it up (its output cancelled with a cause, a handler cancelled in
  `respondBytes`) resets its stream with `H3_REQUEST_CANCELLED` at once (RFC 9114 section 4.1.1), also while the client
  takes nothing of it.
- Ktor server and `Http3Endpoint`: an HTTP/3 connection that reaches `maxConnectionLifetime` gets GOAWAY (RFC 9114 section
  5.2), so its requests in flight finish and clients send new ones on another connection. It was cut at that age with its
  requests on it. What still runs as long again after it, 5 minutes at most, is cut as before.
- Ktor server: the HTTP/3 answers written below a call carry `Date` too (RFC 9110 section 6.6.1): the 431 for a field section
  over the limits, the 425 for early data, the 400 for a malformed CONNECT, and the 200 or refusal of a CONNECT-UDP tunnel.
- Ktor server: handlers that block their threads (JDBC, `runBlocking`, a blocking stream over the request body) hold up
  only other calls. Calls run on `Dispatchers.IO` (64 threads) as before, on Kotlin/Native on 64 threads beside it; the
  protocols, the deadlines, the frame loops of WebSocket sessions and the stop have threads that are not counted among
  those. With every call thread blocked, request bodies and their deadlines still reach the handlers, connections are
  accepted and kept alive, and `EmbeddedServer.stop` keeps to its timeout, on Kotlin/Native the one a signal starts
  included. Ktor's `EmbeddedServer.stopSuspend`, and on Kotlin/Native its `stop` too, still wait while application code
  blocks every thread of `Dispatchers.IO` itself, and on Kotlin/Native `stop` also for a coroutine in the `Application`'s
  scope that blocks its thread; the guide (Graceful stop) says what to call then.
- Ktor engines, TCP: the sockets' read and write loops and their selectors run on threads that are not counted among
  `Dispatchers.IO`'s 64, so an application that blocks all of those delays no connection's bytes.
- QUIC: an application that blocks every thread of `Dispatchers.IO` no longer delays the receive of its endpoints: a
  socket an endpoint reads has a receive thread of its own, so its packets are acknowledged and restart the idle timer
  (RFC 9000 sections 13.2.1 and 10.1). A socket from `DatagramIo.open` shares 64 threads with the others of its kind.
- TLS and QUIC clients: a cached session ticket ends 7 days after it came (RFC 9846 section 4.7.1), whatever the wall clock
  does meanwhile: its age is counted on the boot clock too, and a clock set back by more than a minute ends the ticket.
  `QuicTlsSession.resume` refuses an older ticket its holder kept.
- TLS and QUIC clients that share a session cache: a session made under `RevocationPolicy.Off`, for which no staple was
  asked, resumes only under `Off`. A client with another policy makes a full handshake and checks the server's staple.
- QUIC: the memory a path's validation packets hold is bounded. PATH_CHALLENGE and PATH_RESPONSE still leave with the
  congestion window full, up to 32 unacknowledged packets per congestion controller; past that they wait for the window,
  an acknowledgement or a PTO probe, as RFC 9000 section 8.2.2 allows ("unless constrained by congestion control"), and
  the limits on the responses that wait (glitch tokens, 1024 at most) apply to them. With more than 256 such packets
  unacknowledged over the connection, whatever room the windows have, it closes with PROTOCOL_VIOLATION (section 21.9).
- QUIC: a frame that finds no room in the packet (a DATAGRAM larger than the anti-amplification budget of an address not
  validated yet) no longer lets several packets with nothing but an ACK leave in its place: one at most for each
  ack-eliciting packet received (RFC 9000 section 13.2.1), and the budget stays for what fits.
- QUIC: `QuicPath.probe()` and `switchTo()` on a connection that ended throw its `ConnectionLost`, as every other call
  does, and a probe or a `migrate` waiting when the connection ends fails with that reason at once.
- QUIC: a cancelled `migrate`, `rebind` or `addPath` (a `withTimeout` shorter than the path validation) leaves neither
  the new path nor its socket behind. Three such calls used up the connection's four paths, and every later migration
  failed with "at most 4 paths". Once the connection switched, a cancelled `migrate` returns the change and `rebind`
  closes the path it left.
- QUIC: a `NetworkMigrator` ends quietly with its connection in every state, the wait for a spare connection ID included:
  its job completes and the scope it was started in goes on. An `openIo` that throws a `CancellationException` of its own
  (a timeout inside it) is reported as `MigrationEvent.Failed`; it ended the migration without an event.
- QUIC: `NetworkMigrator` replaces a lost socket whatever the order of the loss and the network's changes. A loss during a
  move to another network leaves that move going (it was cancelled and not started again), a loss after a failed move
  tries that network once more, and a socket lost while there was no network, or before the first one was known, is
  replaced on the next network, also when the same one returns. The connection stayed on the dead socket until its idle
  timeout.
- TLS: a `CompressedCertificate` that does not decompress, or announces more than the certificate list may hold, is a
  `TlsException.Protocol` with OpenSSL's code and text, for the alert RFC 8879 section 4 asks for, `bad_certificate`. It was
  reported as `TlsException.Verify(BadSignature)`, though no certificate had been read and no signature checked; a server
  certificate that does not parse was too, and is `VerifyReason.BadEncoding` now, as documented.
- TLS over TCP: a certificate that misses the pins is refused while it is verified, under every trust, version and role:
  the peer reads `bad_certificate` (42), or `handshake_failure` with `genericAlerts` (RFC 9846 section 6.2, RFC 5246
  section 7.2.2), and its handshake fails, except a TLS 1.3 client's: that one is complete before the server sees the
  client's certificate (RFC 9846 section 2), so the client learns of the refusal from its next read. A client certificate
  is held to a client CA reloaded before it came in the same step. Over a CA OpenSSL verifies, and on Linux Native's
  `Platform`, both were checked once the handshake had completed. What is accepted has not changed.
- TLS over TCP: a cached session is offered only after the server's chain passed `trust` again with the platform's verifiers
  and `Custom` too, as with `AnchoredCa` (they were asked once the resumed handshake had completed). A verifier's no now
  means a full handshake, and what the server presents decides; it was a `TlsException.Verify`. The verifier is therefore
  asked before the ClientHello when there is a cached session.
- TLS over TCP: a peer whose certificate is refused only once the handshake completed (another connection stored another
  `Tofu` key meanwhile, or the client CA was reloaded after the certificate was verified) gets the certificate's alert, as
  over QUIC, or `handshake_failure` with `genericAlerts`. It got `close_notify`, so a client whose handshake had succeeded
  read an empty, complete stream. OpenSSL can send no alert there for a TLS 1.3 client and a TLS 1.2 server, which still end
  with `close_notify`. When the alert is cut short, `transportOut` is cancelled with a `TlsException` instead of closed, and
  its owner resets the transport; a deadline that passes over it no longer hides the refusal it was sent for.
- TLS over TCP: a handshake given up says so (RFC 9846 section 6.1): when its deadline passes or its caller or its `context`
  is cancelled, the peer gets `user_canceled` and `close_notify` while the handshake is in plaintext (also from a server
  that still waits for the ClientHello), `internal_error` while the certificate is under verification or, once the
  handshake completed, from a TLS 1.3 server and a TLS 1.2 client, `close_notify` from the other two; a `TofuStore` that
  fails is reported the same way. In the other states `transportOut` is cancelled with a `TlsException`, so that its owner
  can reset the transport: between the ServerHello and the end of a TLS 1.3 handshake, and between this side's
  ChangeCipherSpec and the end of a TLS 1.2 one, OpenSSL can send nothing, nor can a side whose flight of more than about
  17 KiB stopped inside a record. The transport ended in order with neither an alert nor `close_notify` in all of these
  cases. The engines' own sockets are reset; ktor-network's (`aSocket(...).tcp()` under `Socket.tls`) may still end with a
  FIN. The end waits for room on the transport for 1 s at most, and `Socket.tls` reads what the peer still sends before it
  closes unless the deadline passed waiting for a silent peer or the call or its `context` was cancelled.
- TLS over TCP: cancelling the `context` of `TlsConnection.client` or `server` ends a handshake at once, whatever it waits
  for: the peer, a verifier, a `TofuStore`, an `sniSelector`, room on the transport. Code of the application that must
  finish there needs `NonCancellable`, as under a cancelled call.
- TLS over TCP: a peer's `close_notify` after a `user_canceled` (RFC 9846 section 6.1) ends `TlsConnection.input` cleanly
  under TLS 1.3, and a handshake it cancels fails with a message that says so; both were reported as a truncation.
- TLS over TCP: what the peer sent before this side's writes failed stays readable: `TlsConnection.input` delivers it, then
  the failure. A server that answers early and closes under a request body still being written (413, 401) had its answer
  dropped with the first failed write. An output the application cancels with a cause ends `input` with that cause; where
  this side can send its alert, what was not decrypted by then is not read any more (RFC 9846 section 6.2).
- TLS over TCP: a transport or an output that fails with a `CancellationException` of someone else (the socket's owner was
  cancelled, the application cut its stream with one) fails the connection as any other failure does: `input` and
  `output` of a `TlsConnection` end with a `TlsException`, and so does a handshake. Such a cancellation ended the pump
  that met it and left the channels open, so a writer of a long body waited for good.
- TLS over TCP: `TlsConnection.shutdown()` releases the native session also when its caller is cancelled while it runs, or
  was cancelled before (`finally { tls.shutdown() }`); the connection stayed open then, and its native session with it.
- Ktor server: an exception from a subscriber of `ApplicationStopPreparing` is logged, and the calls in flight keep their
  grace period. It ended the graceful stop at once, cut them, and left the server's coroutine uncaught, which ends a
  Kotlin/Native process.
- Ktor server: a start that fails, or that is stopped before it is done, has closed the TCP socket and the HTTP/3 endpoint
  of every connector when it returns, those that were still binding included. A UDP port could stay bound for the life of
  the process, and the next start in it failed with "address already in use".
- Ktor server: the HTTP/3 accept loop starts once its listener is registered, so a client that finished its handshake
  while the server was still starting is served whatever the threads' timing.
- Ktor server: with several TLS connectors, the HTTP/3 side of each always has its own connector's TLS (identity, client
  certificate policy and trust, `sniSelector`, ECH keys). The connectors bind at the same time and shared one endpoint
  configuration while they did, so one could start HTTP/3 with another's. The configuration is now made per connector
  before any of its ports is bound, and one that QUIC refuses fails the start there.
- Ktor server, `EngineMain`: `kuicksilver.tls.clientAuth` without `kuicksilver.tls.certificateChain` and `privateKey`
  fails the start, as every other `kuicksilver.tls` key does. It was not read, so a port served with Ktor's `-sslPort`
  asked for no client certificate although the key said `required`; there, set `ktor.security.ssl.trustStore`.
- Ktor server: a connector with an `identity` of its own (`tlsConnector { tls { identity } }`) starts next to an engine
  whose `tls { }` has `pemFiles` and `reloadInterval`. The interval the connector's block inherits asks for no `pemFiles`
  there: it serves the block's own `clientCaFile` and `ocspStaplingFile`. Such a start failed with "watches the files of".
- HTTP/2, client and server: the time a body waits for its turn behind other streams of its connection (RFC 9218 section
  10) no longer counts as a stall of the peer. Of two large uploads on one connection the second failed with
  `SocketTimeoutException` once the first had kept the uplink busy for the socket timeout (10 s by default), and a
  response behind a longer or more urgent one was reset at the server's send-stall deadline, though the peer read all along.
  Both bounds now run only while the peer holds the stream back: no flow-control window for it, or a connection that takes
  nothing. The end of a body whose last bytes wait for window has the same bound, whatever other streams send meanwhile.
- Ktor server, HTTP/2: a handler that cancels the request body, or closes `call.receiveStream()` (`use { }`), before the
  client ended the request still answers. The cancel only says that no more of the request is wanted: what the client
  sends of it is dropped, the response goes out whole, and a client that still sends then is stopped with RST_STREAM
  NO_ERROR (RFC 9113 section 8.1), as over HTTP/1.1 and HTTP/3. Before, the stream was reset with CANCEL, the handler was
  cancelled and its response was lost.
- HTTP/2, client and server: a body ends in order only when all of its content was delivered. A message that turned out
  malformed (RFC 9113 section 8.1.1), or whose stream failed, fails the read of its body with that reason. A body read
  after its call gave the stream back, with content still unread, fails too, and a read that waits at that moment ends.
- Ktor server engine: a TCP connection keeps its place among `tcp { maxConnections }` and `tcp { maxConnectionsPerIp }` until
  its last handler has ended, not only until its socket is released, so the limits also bound the handlers that work on
  after their response when the client is gone, over HTTP/1.1 and HTTP/2.
- Ktor server engine, HTTP/1.1: a small rest of a request body is dropped and the connection goes on also when something the
  handler left behind (a copy of the body in another scope) lets go of the body, or still reads it, once the handler ended.
- Guides: the server guide and the migration guide say that a handler is cancelled by default when its client is gone, over
  HTTP/1.1, HTTP/2 and HTTP/3 (CIO and Netty mostly let it finish), and how to protect work that has to be finished.
- Ktor server engine: an HTTP/1.1 handler that has not decided yet on the upgrade its client offered is cancelled when the
  client is gone, as every other handler that has not answered.
- Ktor server engine: Ktor's `HttpRequestLifecycle` plugin works over HTTP/1.1: with `cancelCallOnClose = true` a call is
  cancelled when its client closes the connection in order while the handler has not answered yet, as with the CIO and
  Netty engines. The option had no effect there. Without the plugin nothing changes: such a close may be a half-close
  (RFC 9112 section 9.6), and the handler runs on.
- Ktor server engine: the policy set with `http3 { earlyData { policy } }` decides over HTTP/1.1 and HTTP/2, too, which
  requests marked `Early-Data` by a gateway (RFC 8470 section 5.1) run and which get `425 Too Early`; over TCP the method
  alone decided (GET, HEAD, OPTIONS), whatever the policy. A policy that throws for such a request has not admitted it.
- Ktor server engine, PROXY protocol version 1: an IPv4-mapped address in a `TCP6` line is taken as `inet_ntop` writes it
  (`::ffff:192.0.2.1`), which is what a proxy with one dual-stack listener sends for its IPv4 clients; their connections were
  refused, while the same address in version 2 was not. The IPv4 part takes no leading zeros, and other addresses with a
  dotted part are still refused.
- Ktor server engine, PROXY protocol: `call.request.origin` reports an IPv4 client that the proxy names in the IPv4-mapped form
  (`::ffff:192.0.2.1`, from a proxy with a dual-stack listener) as the IPv4 address it is, `192.0.2.1`, as for a client that
  connects to the server itself, so one access list, limit or log search fits both; the same for the origin's local
  address. `call.request.proxyHeader` keeps the addresses as the proxy sent them.
- Ktor server engine, PROXY protocol: the policy of `http3 { earlyData { policy } }` gets the client the header names as the
  request's `remoteAddress` when it decides over HTTP/1.1 and HTTP/2 (a request a gateway marked `Early-Data`); it got the proxy's.
- Ktor server engine, PROXY protocol: on a host where HTTP/3 is served to one address family only, `Alt-Svc` is left out by
  the family of the client the header names, not by the proxy's.
- Ktor server engine, PROXY protocol: the debug line of a failed TLS handshake names the client the header names next to the
  proxy. The engine's log lines spell a TCP peer's or client's IPv6 address as `call.request.origin` does (`2001:db8::1`, not all
  eight groups). The KDoc of `KuicksilverServerEventListener` says whose address each event carries: the TCP peer's, the proxy's, for
  every connection event; the client is in the calls of `requestStarted` and `requestEnded`.
- Ktor server engine, PROXY protocol version 2: a CRC32c in a header that names no client (LOCAL, or the family AF_UNSPEC) is
  verified too, and a mismatch closes the connection, as section 2.2.3 of the specification asks for every header that carries
  one. Any other LOCAL header is accepted as before, whatever addresses its block holds.
- Ktor server engine, HTTP/1.1: a response with `OutgoingContent.NoContent` that declares a `Content-Length` above 0 is refused
  like any content that does not match its length (RFC 9110 section 8.6): the connection ends after the responses before it.
  It went out with that length and no content, so the client waited, or read the next response as this one's content. HEAD
  and 304 responses keep the length they declare.
- Ktor server engine, HTTP/1.1: a 1xx status the application gives as its final response (`call.respond` with 102, or with
  101 outside an upgrade) goes out as `500 Internal Server Error` without content, with a warning in the application log, as
  over HTTP/2. Sent as it was, it left the client waiting for a final response (RFC 9110 section 15.2).
- Ktor server engine, HTTP/1.1: an upgraded connection (a WebSocket) closes in stages on every connector: after its handler
  the server ends its side at once, then reads and drops what the client still sends until the client ends its side, for
  2 s at most (3 s over TLS), so a reset cannot take the server's last Close frame (1009, 1002) with it (RFC 6455
  sections 5.5.1 and 7.1.1, RFC 9112 section 9.6).
- Ktor server engine, HTTP/1.1: a handler that gives its request body up early (`receiveStream().use { }` that stops
  reading, `receiveChannel().cancel()`, a copy that runs out of time in `withTimeoutOrNull`) is treated like one that leaves
  it unread: the rest is dropped and the connection goes on, or, when more than 256 KiB are still to come, the response
  says `Connection: close` and the close is staged, so the client gets the response. Before, the engine took it for a client
  that had gone: the connection closed at once without announcing it, and a cancelled read ended the handler as well.
- Ktor server engine, HTTP/1.1: whether the connection goes on after a request body the handler left unread is decided once,
  by what is still to come when the response starts (at most 256 KiB), and the response says so (RFC 9112 section 9.6).
  Unread bytes that had already arrived counted against the limit after the response, so a connection could close although
  its response had not said `Connection: close`.
- Ktor server engine, HTTP/1.1: every response the pipeline has queued ends with its connection, one whose request had no
  handler yet included, so a connection's socket and its place in the limits are released as soon as its last handler ends.
- Ktor server engine, HTTP/1.1: a handler that has given its whole response is no longer cancelled when the client then goes
  away, stops reading a later response or breaks the framing of the rest of the request's body, as over HTTP/2 and HTTP/3;
  its call ends without a cause in `requestEnded`. The output of a connection that closes also ends right after its last
  response, not after what the handler does then.
- Ktor server engine, HTTP/1.1: `tcp { idleTimeout }` no longer cancels a handler that is still running after its response
  (a job finished in the background, an upload answered at its start and still read). A connection is idle only while no
  handler runs, so the timeout counts from the end of the last one.
- Documentation site: the install snippets of every page name a version that is on Maven Central: a release's pages that
  release, the development snapshot's the newest one (`tools/docs/published-version`), and the site's check fails on
  another; the published 0.3.0-rc1 pages are corrected too.
- Documentation site: an option table of the configuration reference has the description below the option, across the page,
  instead of in a narrow column; the longest descriptions moved to the guide pages they belong to (what the connect timeout
  covers is now a section of the Ktor client guide). Security-sensitive options have a lock icon with a text for screen readers.
- Documentation site, on a phone without JavaScript: the list of guide pages is closed, so a page starts with its text.
- Documentation site, on a phone: option tables show each option as a card with its default and description, the Copy
  button no longer covers the code, and the page does not jump while it loads.
- Documentation site: the version menu is on the Russian and Chinese start pages, names the version on every start page,
  says when a version lacks the page and then leads to the nearest one, and is in the API reference, whose pages of
  every version now lead back to the guide. An unknown address shows a page of the site; the sidebar shows the current
  page; a search that could not load says so; logs of the interop matrix are linked where a signed-out reader can go.
- Ktor client engine, HTTP/3 through a CONNECT-UDP proxy: when the proxy announces that it is going away (GOAWAY on its
  connection), the next request opens a tunnel over a new connection to the proxy, and the requests in the old tunnel
  finish there. Before, the client went on using the old tunnel until the proxy cut it, with every request on it. If no
  new tunnel can be opened, the old one is used while it lasts.
- Ktor client engine: a pooled HTTP/3 connection whose UDP socket is gone (iOS takes the sockets of a suspended app, a
  network interface goes away) carries no new request: the next one opens a new connection over HTTP/3 from a new
  socket. Before, a request after a pause shorter than the idle timeout went onto the dead connection, waited for the
  stall detection (or, with `H3Only`, for the idle timeout), and `Auto` marked the alternative broken for minutes. Calls
  in flight on such a connection now fail, or fall back, at once and without a broken mark, unless `http3 { migration }`
  moves the connection to a new socket; the same goes for WebTransport sessions and tunnels through a CONNECT-UDP proxy.
- Ktor client engine: `pool { maxConnectionLifetime }` holds for every HTTP/3 connection. An endpoint of HTTPS records
  reached over QUIC alone (`H3Only`, or a record with `no-default-alpn`) went on using its connection past the lifetime
  for as long as requests kept coming; and with a TCP alternative the request that replaced an expired connection set up
  the new one without the protocol race, so on a network that had stopped carrying UDP it waited for the whole connect
  timeout before TCP.
- Ktor client engine, HTTP/3: every connection the pool closes gets a GOAWAY first (RFC 9114 section 3.3), an idle one, one
  past `pool { maxConnectionLifetime }`, a replaced one after its last request, and all of them when the client closes; only
  `closeHttp3Connections()` sent one. `closeHttp3Connections()` now also reaches a connection that a new one replaced and
  that still carries a request: it gets the GOAWAY and no further request.
- Ktor client engine, HTTP/3: a connection the pool leaves because a request goes to another one finishes its requests, and
  the client closes it after the last, as it does every replaced connection. With `pool { coalescing }` a request that goes
  again from another origin's connection gets a connection of its own origin.
- Ktor client engine, WebTransport: a timeout of the application's own around `HttpClient.webTransport` (`withTimeout`,
  `withTimeoutOrNull`) ends the session's call as a cancellation while it sets up a further connection. It was reported
  as a `ConnectTimeoutException`, which another session waiting for the same connection failed with too; that session now
  sets up a connection of its own.
- Ktor client engine: an `OPTIONS` request to a URL without a path and query (`https://host`) goes out as the server-wide
  request it names, `*`, over every protocol (RFC 9112 section 3.2.4, RFC 9113 section 8.3.1, RFC 9114 section 4.3.1); to
  a plain HTTP proxy it is the URI with an empty path. It went out as `/`, which asks about that one resource;
  `https://host/` still does. A `webTransport` URL with a query and no path (`https://host?a=1`) opens `/?a=1`; it was
  refused as malformed.
- HTTP/3: a datagram for a request without datagram semantics that arrives after the peer's direction of the stream was
  reset or stopped is dropped (RFC 9297 section 2.1), and the response in progress goes out whole.
- HTTP/3: the header rules of the Capsule Protocol (RFC 9297 section 3.2) are checked before anything is answered or
  sent. `UdpProxy.serve` refuses a request with `content-length` or `content-type` with 400 before it opens a socket, also
  with `requireCapsuleProtocolField = false`; `acceptWebTransport` and the client's `webTransport` throw
  `IllegalArgumentException` for such headers of our own, with nothing sent. The peer saw a 200, or a CONNECT, and then a
  reset.
- `Http3Endpoint.shutdown(grace)` sends GOAWAY on every live connection, as the guides say (RFC 9114 section 5.2), so
  clients stop sending requests, finish the running ones and leave before the grace ends. The application had to call
  `Http3Connection.goAway()` on each connection itself; doing so still works.
- HTTP/3: a client stream that is given up before its request was written carries `H3_REQUEST_CANCELLED`, and a
  connection on which HTTP/3 did not start (a cancelled `Http3Endpoint.connect` too) closes with `H3_NO_ERROR`. Both
  carried QUIC's default code 0, which HTTP/3 does not define.
- HTTP/3 client: `H3_REQUEST_REJECTED` means "not processed" (`Http3Exception.RequestNotProcessed`) on a request's stream
  only. The requests of a connection the server closes with that code fail as on any closed connection
  (`Http3Exception.Protocol`, `H3_NO_ERROR`, RFC 9114 section 8), and the Ktor client repeats none because of it.
- HTTP/3: a peer's unidirectional streams of unknown types count against the limit on useless work (`glitchProtection`),
  as unknown frames do (RFC 9114 section 10.5). The first 8 of reserved (GREASE) types on a connection are free.
- HTTP/3: the memory unread message bodies hold is bounded by the connection's receive window plus, per stream, at most
  144 KiB of a body the application does not read and 224 KiB ahead of one it reads (more only when one read waits for
  more bytes at once). The window's credit goes back as the
  application reads.
- HTTP/3: an exchange that ends early leaves nothing behind: the request's body fails with the code the stream was ended
  with, and its reader inside the library ends, also when the application had stopped reading the body.
  `Http3ServerRequest.awaitAbandoned` returns on a client's reset in that state too.
- HTTP/3 server: a response that fails midway ends both directions of its stream (`H3_REQUEST_CANCELLED`, RFC 9114
  section 4.1.1), so the client stops uploading.
- HTTP/3: the HEADERS frames of a server's exchange go out whole and one after another, in the order they were asked for.
  An interim response is written to its end whatever becomes of the caller of `sendInformational`, and the final response,
  or the 431 for trailers above the limit, waits for it.
- HTTP/3: `CapsuleStream.close()` throws the write's error when a queued capsule could not be handed to the transport, as
  it documents: it waits for the stream's writer.
- HTTP/3: a request or response whose application side fails with an exception of another QUIC connection (a relay that
  sends on a body it receives) is abandoned as one that fails with any other exception: the stream is reset with
  H3_REQUEST_CANCELLED and `request` fails with an IOException that has it as the cause. Before, the exception was taken
  for the stream's own transport failure: nothing was reset, and `request` waited for a response until the server or the
  connection gave up. A WebTransport stream's cancelled output is reset the same way. A throwing
  `Http3Request.onInformational` now abandons the request both ways too (RFC 9114 section 4.1.1), where its stream stayed
  open and unread.
- Documentation of `PerMessageDeflate`: `maxInflatedMessageSize` bounds one message, not what a session holds. Messages the
  application has not read wait in Ktor's `incoming` queue, unlimited by default; the guide and the KDoc now say so, count
  them in the memory of a connection, and bound the queue in their samples with `channels { incoming = bounded(n) }`.
- Ktor engines: a compressed WebSocket message keeps the RSV2 and RSV3 bits of another negotiated extension when the engine
  decompresses it (RFC 7692 section 6.2: only RSV1 is cleared). Without them that extension took the message for one it
  had not transformed.
- Ktor client engine: a WebSocket's Close goes out also when the session's outgoing channel is full (a bounded one, Ktor's
  `channels { outgoing = bounded(n) }`): it is queued as soon as there is room, within the close wait. A call cancelled
  under backpressure ended the connection without a Close, and after a `trySend` or a cancelled `send` of a Close that
  found no room a later one was dropped.
- Ktor engines: a `Sec-WebSocket-Extensions` value outside the grammar of RFC 6455 section 9.1 (an empty parameter as in
  `permessage-deflate;`, an empty field, a quoted value that is not a token or does not end) fails the WebSocket handshake: with
  `WebSocketException` in the client, with 400 from the server. It was read as if it were valid. An extension that names
  such a parameter of its own no longer negotiates.
- Ktor server engine: `Sec-WebSocket-Extensions` and `Sec-WebSocket-Protocol` split over several request fields are read
  as one list (RFC 6455 sections 11.3.2 and 11.3.4). Ktor reads the first field only, so an extension or a subprotocol
  offered in a later one was not seen.
- Ktor server engine: the engine removes the masking of every WebSocket frame a client sends, data and control, whatever
  the masking key, and hands the frame to the session unmasked (RFC 6455 section 6.2).
- Ktor engines: a WebSocket's output is ended by one coroutine at a time. The end of a session whose job was cancelled
  is carried out like any other, whatever the engine's own Pongs are doing, and the engines end the transport only once
  the coroutine that writes Pongs is over.
- Ktor engines, WebSocket compression with an extension other than `PerMessageDeflate` (Ktor's
  `WebSocketDeflateExtension` on the JVM and Android, or an application's own): sessions that send both binary and text
  messages work with context takeover. The engine inflates what such an extension compressed on the side, to check that
  text is UTF-8, and left compressed binary messages out: a text that referred back into one (RFC 7692 section 7.2.2) was
  refused with `ProtocolViolationException`, or the next text failed and the connection was reset. A compressed message
  that does not inflate at all still passes, and no compressed text is checked after it.
- Ktor client engine, HTTP/1.1: the body of a request with `Expect: 100-continue` waits for the server's `100 Continue` for
  1 s at most, whatever else the server sends in that time (RFC 9110 section 10.1.1).
- Ktor client engine, HTTP/1.1: a request body of bytes or text above 64 KiB is sent while the response is read, as a
  streamed one is (RFC 9112 section 9.5). A server that answers early (413, 401) and stops reading now gives the call its
  answer; the call ended with a timeout or a write failure. Such a body also restarts the socket timeout as it moves, so
  a large upload over a slow network no longer runs into it, and it is written in pieces instead of being copied whole
  into the connection's buffer.
- Ktor client engine, HTTP/1.1: a call that is cancelled, times out or fails right after its connection went back to the
  pool leaves that connection alone. Such a call closed it, and the idle connection was lost or the next request, which
  already used it, failed. A failure of a call's own `ResponseAdapter` on a reused connection no longer repeats the
  request, and `connectionReleased` is reported once for every `connectionAcquired` (a call that failed while its
  connection waited for the end of an upload reported it twice).
- Ktor client engine, HTTP/1.1: a response header line may be as long as the limit of the whole head allows (64 KiB), as the
  guide says and as over HTTP/2 and HTTP/3. The engine now reads the head with a parser of its own; Ktor's failed a line
  above 8 KiB (a long `Content-Security-Policy` or `Link`) with "Line exceeds limit of 8192 bytes", also in a proxy's
  answer to CONNECT. Header lines of one name spelled in different cases keep all their values, in order.
- Ktor client engine: a request's `Content-Length` is the length of what it sends (RFC 9110 section 8.6), also when its
  fields name another one (copied from another request). Bytes, a text or any content that says its length go out with
  that length; over HTTP/1.1 the application's field was sent instead and such a call failed. Bytes that do not say their
  length are asked for once in a call and measured: they were chunked over HTTP/1.1 and went without the field over HTTP/2
  and HTTP/3. A request without content goes out with `Content-Length: 0` where its method defines content (POST, PUT,
  PATCH), and without the field in a GET, HEAD, DELETE, OPTIONS, TRACE or CONNECT, over every protocol; HTTP/2 and HTTP/3
  sent 0 with each of them, a WebSocket's CONNECT included, and HTTP/1.1 with a DELETE. Its connection stays usable for the
  next request. A field states the length only of a content that does not say it; the content is held to it, the same
  length given twice goes out once, and a value that is no number, several that differ, or one of 10^18 or more fail the
  call with `IllegalArgumentException` before any connection. A `Content-Length` in the content's own headers now counts
  over HTTP/1.1 as over HTTP/2 and HTTP/3, instead of a chunked body.
- Ktor client engine: the path and query of a request go out in the characters RFC 3986 gives them, the same over HTTP/1.1,
  HTTP/2 and HTTP/3. Ktor keeps a URL's query as it was typed; a space, `|`, `"`, `{`, `[` or a letter outside ASCII in it
  is now percent-encoded (UTF-8), and an escape that is there already stays as written. Before, such a query went out as
  typed (a strict server answers 400 or a redirect), or HTTP/2 and HTTP/3 refused it. A control character in the path or
  query, or a method that is no token, fails the call with `IllegalArgumentException` before any connection. A
  WebSocket's URL reaches a PAC script or the JVM's `ProxySelector` the same way: the selector lost the path of a URL
  with such a query. With Ktor's Digest authentication encode such a query yourself (see the client guide).
- Ktor client engine: the cookies of a request always go out joined with "; ", over HTTP/1.1, HTTP/2 and HTTP/3. Several
  values given under a name spelled another way than `Cookie` (`cookie`, as copied from an HTTP/2 or HTTP/3 request), or
  one in the request and one in its content's headers, were joined with a comma, which RFC 9113 section 8.2.3 says a
  Cookie field does not use as a separator.
- HTTP/3: `CapsuleStream.close()` returns once the FIN was sent, with every capsule before it, so the `withTimeout` and
  `reset` its documentation asks for bound the whole end of the stream.
- CONNECT-UDP proxy, Linux and Android: an ICMP port unreachable from the target closes the tunnel (RFC 9298 section 3.1)
  also at a high payload rate. Its quote is compared with the payloads of the last two seconds (the latest 8192 at most)
  and it is looked for after every receive.
- CONNECT-UDP proxy: a request whose `UdpProxyConfig.resolver` throws a CancellationException of its own is answered, 504
  with `dns_timeout` for the resolver's own `withTimeout`, else 502 with `dns_error`, and counted as refused (RFC 9298
  section 3.1). A tunnel whose `socketFactory` socket throws one from `receive` or `send` ends as with any other socket
  failure.
- HTTP/3: the never-indexed marks of the headers given to `connectUdp`, `webTransport` and `acceptWebTransport`
  (`Http3Headers.withNeverIndexed`, or received with the bit) are kept, so those field lines go as literals with QPACK's
  'N' bit (RFC 9204 section 7.1.3), beside the fields these calls add.
- Kotlin/Native: a crash (SIGSEGV) under concurrent use. Tables that several threads read and replace (the client engine's
  stalled HTTP/3 connections, resumption backoff, ECH routes and pending ALTSVC frames, the server's HTTP/2 ALTSVC record,
  `MemoryNetwork`'s sockets) were immutable maps copied on write; Kotlin/Native's `HashMap` makes its `entries`, `keys` and
  `values` views on first use without synchronisation, so two threads copying the same map at once could read a view whose
  map was not yet set. The same held for one map read by several threads at once: an HTTPS record (DNS) answer that every
  request waiting for the same name reads, most often with the DNS cache off. Every such map now has its views made on the
  thread that builds it, before any other thread can see it, as do the constant maps read on every handshake (key-exchange
  group names, the HTTP/3 settings kept for 0-RTT) and the unknown settings of `Http3PeerSettings`. The JVM and Android
  were not affected.
- Ktor server engine, HTTP/3: a handler that had answered in full is no longer cancelled when the client closes the
  connection as soon as it has the response. The response counted as complete only once its final flush had returned,
  a little after its FIN was the transport's, and a close the client sent in between was taken for an abandoned
  request: the handler was cancelled and `requestEnded` reported the 200 with a cause. A connection's end (or a
  STOP_SENDING) that meets the final flush now waits for it, and the response is complete if the FIN went out (RFC
  9114 section 4.1); a STOP_SENDING or an H3_NO_ERROR reset of the request in that window no longer counts against the
  client's reset budget either. HTTP/2 ends our side of a stream in the same step that queues its END_STREAM, so a
  connection that ends just after a body's END_STREAM was queued no longer fails a stream complete both ways (whose
  handler the engine then cancelled). Nothing changes on the wire.
- Native layer, input validation: each entry of a framed certificate list (identity chains, roots,
  `ksl_ctx_verify_chain*`, the OCSP check's chain) must be exactly one DER certificate (RFC 5280 section 4.1); bytes after
  the certificate inside an entry now refuse the list, as the CRL list, `ksl_pkey_new` and an issuer candidate already
  did. `ksl_sign`, `ksl_verify` and `ksl_spki_sha256` (`KslCrypto.sign`, `verify`, `spkiSha256`) likewise take exactly
  one DER key, SubjectPublicKeyInfo or certificate, and refuse an empty input or a length above `LONG_MAX` before parsing
  (on Windows, where `long` is 32 bits, a longer length reached the parser cut to another value).
- TLS: `Certificate.parsePem` refuses a `CERTIFICATE` block with bytes after its certificate with `TlsException.Config`
  ("malformed certificate DER: 1 byte after the certificate", naming the block), and every message about a block (bad
  base64, an unterminated block, DER it cannot read) now names the block (1-based); the fields of a `Certificate(der)`
  with bytes after it fail the same way. Before, such a certificate passed both and failed only when a context took it,
  as a native error.
- TLS, input validation: a chain given to `QuicTlsSession.verifyPeer` (and so any verifier's own input) with a
  certificate whose outer encoding is not exactly one DER object (bytes after it, or a longer outer length than DER's) is refused as
  `VerifyReason.BadEncoding` under every trust, before a platform or application verifier is asked; the JDK and
  Android verifiers read only the certificate at the start and verified that prefix. In a handshake OpenSSL already
  refuses a certificate with bytes after it with `decode_error` (50).
- Linux and Android, the accelerated socket: an ICMP error the system reports is a dropped datagram for the receive and
  one more try for the send, whatever its type. A receive the system refuses for good (`EACCES` from a security policy)
  still ends the endpoint with that error, on macOS and iOS too, where a lasting unreachable error was read
  again and again until the receive's timeout.
- Linux and Android, the accelerated socket: UDP GSO stays on when a batched send meets an error that says nothing about
  it (a local firewall rule for one destination, an interface that is down for a moment, memory running out); that batch
  goes out datagram by datagram and the next one uses GSO again, as on Windows.
- macOS, a server on `0.0.0.0` or `::`: it answers from an address added as an alias with a `255.255.255.255` netmask (the
  usual form for a further address of the same subnet). The address was taken for a broadcast address, so replies left from
  the interface's main address and a client of the alias dropped them (RFC 9000 section 9).
- Android: `KslLoader.availability()` answers `NoLibraryForPlatform` when the APK has no `libksl.so` for the device's
  ABI. Current Android versions report that with the dynamic linker's text, which was taken for `LoadFailed`.
- Native layer, `ksl_udp`: a send on a sender clone after its socket's shutdown now fails with `EPIPE` on Linux, Android
  and Apple (what those systems give a send on a socket shut down), as it fails with `WSAESHUTDOWN` on Windows; it was
  `ESHUTDOWN`, which the POSIX socket-lost classifiers do not count, so the same condition was `PathEvent.SocketLost` on
  Windows and a plain `KslException.Internal` elsewhere. A failed open step is classified alike on every platform: a
  refused `IPV6_V6ONLY` (or no Don't Fragment) is `KSL_E_NOT_SUPPORTED` on Linux and Apple too (it was `KSL_E_BAD_ARG`,
  which means a caller error), and a send on a socket shut down sets the sent count to 0 there as on Windows.
- Local gate: skips are counted per test task. `tools/ci/step-tests.py` writes each task's tests and skips into the
  gate record, and a task listed in `tools/ci/test-skips.lock` fails its step when it skips more than its ceiling.
  Before, only the step's total was printed, and a test that started to skip passed. The lock starts empty: its
  ceilings come from a passing gate run. A task of the root project of a build run with `-p` (`:jvmTest`) is now
  checked for fresh results too; before, it was not taken for a test task at all. So is a sample's step
  (`cd samples/<name> && ../../gradlew jvmTest`), as the runner `samples/<name>:jvmTest`; while the lock has no
  ceilings, the gate says so once before step 1.
- Pins: the JDK is written once, as `jdk` of `[jvm]` in `gradle/toolchains.toml`. Build-logic's `jvmToolchain`, the
  CI setup action and `perf.yml` read it, and `tools/check/pins.sh` fails on any `jvmToolchain`,
  `JavaLanguageVersion.of`, `java-version` or `eclipse-temurin` tag of another version. The Temurin and Ubuntu 24.04
  image digests live in `tools/ci/matrix.sh`, which the scripts source; `pins.sh` fails on an image tag pinned to two
  digests, on an image a Dockerfile takes with `COPY --from=` or `RUN --mount=from=` (continued lines joined,
  `ONBUILD` too) without a digest, and on a
  `pip install` without `--require-hashes` (a continued command read as one line and cut at `&&`, `||`, `;` and `|`,
  a `--require-hashes` in a comment not counted, global options with their values before `install`), Dockerfiles,
  Containerfiles and `.clusterfuzzlite/` included. Every scan fails closed: a scan whose command fails (a parse error,
  an unreadable file) fails the run, where it used to read as a scan that found nothing and print "pins OK". It has
  negative controls now (`pins-test.sh`), one per scan.
  `docs/process.md` gets the missing rows for `test-reads.py` and `rfc-blocks.py`, and `lint-gates-test.sh` checks
  that the table has a row for every repository check and none for a check that is gone.
- Local gate: step 3 runs every group of `tools/ci/lint-gates.sh` in one call. It ran three groups and copied the
  rest by hand as 18 steps, which had drifted from the hosted lint job: the translation checks, the OpenSSL patch and
  step-tests controls, shell syntax and shellcheck ran only in CI, and `gen-field-vectors.py --check` only locally. The
  gate has 68 steps now (73 for a release). Negative controls that nothing ran are in the list
  (`sans-io-test.sh`, `check-perf-test.sh`, `interop-image-gate-test.sh`, `build-paths-test.sh`,
  `sentinel-slow-test.sh`) or in the gate's reproducibility step (`prebuilt-test.sh`); the local gate runs the site
  tools' tests as CI does; `lint-gates-test.sh` fails on a tracked `*-test.sh` that nothing runs, and
  `docs/process.md` says which checks only the local gate runs and why.
- Privacy checks: one matcher (`tools/check/privacy.py`) for the pre-push hook, `tracked-files.py` and
  `build-paths.py`. The hook searched only the lines a commit added, as `git show` prints them, so a binary file (a
  `.pyc` naming the checkout's path, a fuzz input holding a name) was never searched; it now searches the whole
  content of each binary file a commit adds or changes. The three had their own name patterns (a name next to a digit
  or `_` passed two of them), their own home-directory rules (the hook matched only the current user's home) and two
  lists of generic and placeholder accounts. A configured name is found anywhere, also inside a longer word, as the
  old hook did. The hook also reads UTF-16 text, zip and jar entries (also a zip after other bytes) and every member
  of a gzip stream or a zlib stream in a binary file; the UTF-16 decoding is the one `build-paths.py` uses. It fails
  closed: content it cannot read to its end (a zip or gzip bomb past 256 MiB, more than 100000 entries, an archive
  nested more than two deep, a corrupt, truncated or encrypted entry or stream, a zip local header that no central
  directory lists, an entry whose sizes in the directory do not match its data, bytes after the last gzip member) is
  refused as "not fully scanned", and what a corrupt stream gave before the error is still searched; what lies before
  or after a zip is read too. The paths a commit changes are searched too, and a merge against its first parent (an
  evil merge's own binary passed). `docs/process.md` states the threat model, accidental leaks, and the hand-crafted
  cases left open.
- Repository checks: one base commit for every check that compares a branch with where it started
  (`tools/check/gitbase.py`: `KSL_BASE`, else the merge base with `origin/main`, else with `main`). The base was
  computed five ways: `test-sleeps.py` used the merge base with a local `main` only, else `HEAD`, so in the hosted lint
  job, whose checkout has no local `main`, a test file renamed or split on the branch without `--update` passed
  locally and failed in CI (or the other way round); `fuzz-formats.py` and `race-repeat.sh` took a local `main` before
  `origin/main`, and `fuzz-formats.py` ignored an empty base CI set to mean none. `KSL_FUZZ_FORMATS_BASE` and
  `KSL_LEAK_ALLOW_BASE` are replaced by `KSL_BASE`, which `lint-gates.sh` exports to every check;
  `tools/check/gitbase-test.sh` refuses a merge base computed anywhere else.
- Release tooling: one version grammar and one version source. The development site of each main build (build.yml),
  the local gate's site step and `tools/check/consumer-smoke.sh` named `0.3.0-SNAPSHOT` by hand, so after main moved to
  the next line they would have built and looked for the old version; they now read the build's default through
  `tools/release/version.py default` (`tools/docs/version-at.sh`). The version form was checked in about ten places
  with two grammars: `local-release.sh`, `release.yml`, `pages.yml`, `interop-image-gate.sh`, the Swift package
  scripts, `xcframework.sh` and `github-repository.py` took a leading zero (`01.4.0`), which the site then refused,
  and `verify-release.sh` took any suffix. All of them now take the form from `tools/release/version.py` (X.Y.Z,
  -alphaN/-betaN/-rcN with N from 1, -SNAPSHOT; no leading zero), and the lint gates refuse a copy of it
  (`version.py scan`, negative controls in `tools/release/version-test.sh`). The `release` workflow's gate also
  refuses a version that is not of the commit's line (`version.py base`).
- Ktor client, HTTP/1.1: a 417 to `Expect: 100-continue` that comes after the body went out (after the server's
  100 Continue, or after the 1 s wait for it) has the request repeated without the expectation when the body can be
  made again (bytes or a writer), as over HTTP/2 and HTTP/3, on a fresh connection (RFC 9110 section 10.1.1, SHOULD).
  Before, HTTP/1.1 repeated only a request whose body it had not sent. One body rule now decides for the three
  protocols. The 417 that is dropped for the repeat is ended whole, as over HTTP/2 and HTTP/3: its body is cancelled
  (a body over the response channel's 1 MB held the repeat until its timeout) and the first attempt's body writer
  stops instead of sending on into the 417's connection.
- Ktor server, HTTP/1.1: a malformed chunked request body gets 400 and the connection's close also when the handler
  does not read the body (RFC 9112 sections 2.2 and 7.1, SHOULD); before, only a handler that read it answered 400,
  and the connection of one that did not stayed open until the handler ended. A request body the client cut short by
  ending its side (an incomplete message, section 8) cancels the request's handlers and closes the connection without
  a response; before, a handler that did not read the body held the connection open the same way.
- Ktor client and server, HTTP/1.1: one chunked-body decoder and one set of framing-field parsers for both engines
  (`kuicksilver-ktor-network`), where each engine had its own copy and the copies had drifted. A message cut short by the
  peer (RFC 9112 section 8: a chunked body without its last chunk, or cut in the CRLF after a chunk or in the trailer
  section; a body shorter than its Content-Length, section 6.3) now fails the same way on both: an `EOFException` whose
  cause is `ConnectionEndedException.PeerClosed`. The server threw a bare `EOFException`, and on both engines a cut after
  a chunk's data or inside the trailers came out as Ktor's "Not enough data available" without a cause.
- QUIC server with several loops (`http3 { endpoint { loops } }`): every loop of a group counts time from one origin, so
  the Retry and NEW_TOKEN tokens the loops share age by one clock wherever a client brings one back (RFC 9000 section
  8.1.3). Each loop counted from its own construction, so a loop built more than a second after another refused that
  loop's tokens as issued in the future, and a token of a later loop looked younger than it was.
- Ktor server: HTTP/2 and HTTP/3 requests have the field-line limit HTTP/1.1 had alone, `http2 { maxFieldLines }` and
  `http3 { maxFieldLines }` (100 by default, 1..1,000; `kuicksilver.http2.maxFieldLines`, `kuicksilver.http3.maxFieldLines`):
  a header section with more regular fields gets 431 on its stream before the application sees it (RFC 9113 section
  10.5.1, RFC 9114 section 4.2.2, RFC 9110 section 5.4), and the connection serves the client's other requests. Split
  `cookie` fields count as the one field they are joined into. Before, only the section's size bounded it.
- Ktor server, WebSockets over HTTP/2 and HTTP/3: the synthetic upgrade request a `webSocket {}` route sees is made by
  the same function as every other HTTP/2 and HTTP/3 call's headers, so its `Host` drops the userinfo of `:authority`
  as an ordinary call's does (RFC 9110 section 7.2: `uri-host [ ":" port ]`; it was copied raw) and its split `cookie`
  fields are joined by the one shared rule. Over HTTP/3 its `Sec-WebSocket-Key` is now the engine's own, as over
  HTTP/2: a key the client sent is replaced, so an application that reads it sees the engine's (Extended CONNECT uses
  no key, RFC 8441 section 5 and RFC 9220); before, the client's was passed through.
- Ktor client: the TLS server name is the origin's host in lower case on every transport, as HTTP/3 already kept it, so
  an HTTP/1.1 or HTTP/2 connection to `Example.COM` names the server as an HTTP/3 one does, and TCP connections to
  `Example.COM` and `example.com` share their session tickets (TCP and HTTP/3 keep separate ticket caches); the TCP route of a request (one HTTP/2 connection per origin, RFC 9113 section 9.1) is keyed by the origin as
  the client's other per-origin state keys it, so `https://[::1]/` and `https://[0:0::1]/` share one route.
- Ktor client, proxies: a CONNECT-UDP proxy or an `https://` proxy that refuses the client's certificate
  (`certificate_required`, or an alert about the certificate the client sent) after the client's side of the TLS 1.3
  handshake completed now fails the call with `ProxyTlsException` around that alert, as a refusal in the handshake does.
  Before, depending on the timing, a CONNECT-UDP proxy's refusal failed the call with
  `Http3Exception.RequestNotProcessed` ("Extended CONNECT not sent"), and with the origin's HTTPS records the call went
  on through the proxy to the origin, which met the same refusal; an `https://` proxy's refusal surfaced as a closed
  channel with the alert as its cause, not as the proxy's failure.
- HTTP/3: a connection no longer keeps the streams of its finished requests. The readers of the peer's streams that a
  lost connection lets finish stayed listed after they ended, until 64 piled up, so an idle connection held up to 63
  finished request streams with their buffers (1.3 KB each), and with the input's cause and its stack trace when the
  response completed before the request's FIN was read (the server's STOP_SENDING H3_NO_ERROR, RFC 9114 section 4.1).
  A reader now leaves the list when it ends.
- HTTP/3: a field section that needs QPACK dynamic-table inserts, encoded once the transport was lost but before
  the connection took note, or waiting for its inserts to be written then, now fails with the connection's error, as
  `Http3Connection.closed` reports it, instead of an `IllegalStateException` the API does not name. Both sides: a
  server answering a request right as the client closed the connection (as a client does once it has no exchange left
  after a GOAWAY), and a client's requests whose headers were being sent as the server closed it.
- Ktor client, HTTP/3 with `network { httpsRecords }`: a server that refuses the client's certificate
  (`certificate_required`, or an alert about the certificate the client sent) after the client's side of the QUIC
  handshake completed now fails the call, the WebSocket or the WebTransport session with that alert, as a refusal in the
  handshake does. Before, depending on the timing, the refusal could count as an unreachable endpoint, and the call
  went on to the next endpoint or the origin, where a WebSocket or a WebTransport session could then succeed; or a
  WebTransport session failed with "WebTransport CONNECT not sent" and no alert in its causes. At an endpoint that serves
  both QUIC and TCP, the call still goes on over that endpoint's TCP, and fails with the QUIC refusal when TCP cannot
  connect there. Any other alert still lets the call go on to the next endpoint.
- WebTransport: a session whose peer stops its CONNECT stream (STOP_SENDING) without a WT_CLOSE_SESSION or a FIN ends as
  an abrupt end by the peer: `closed` still reports code 0 and an empty reason, now with a
  `WebTransportException.SessionClosed` cause that names the peer's code ("the peer stopped the CONNECT stream with
  0x100"). Before, it had no cause and read as a clean close, unlike a peer's RESET_STREAM of the CONNECT stream, and the
  Ktor server took such a session as closed cleanly. A WT_CLOSE_SESSION or FIN that comes with the stop (Safari) still
  wins within its second, with no cause. Nothing changes on the wire. On the Ktor server, such a session's call now
  carries its cancellation in `requestEnded` when the client left under the close.
- Ktor server: a WebTransport session whose handler returned ends its call without a cause in `requestEnded`, also when
  the client leaves right after it read the session's close, before its own FIN: the engine's wait for that FIN was
  cancelled then, and the call was reported as failed with "the client abandoned the request", so a listener counted
  sessions that ended cleanly as abandoned. A session cut before its close (the connection lost under it) still reports
  its cancellation, and one whose handler threw its exception.
- Ktor client: a `SocketTimeoutException` names the socket timeout that fired, also when only the engine's own
  `socketTimeout` is set and `HttpTimeout` is not installed. Before, a call that stalled before its response head, in
  its response body or in its upload said `socket_timeout=unknown`: it used Ktor's `SocketTimeoutException(request,
  cause)`, which reads the plugin's value alone. The exception is still Ktor's
  `io.ktor.client.network.sockets.SocketTimeoutException`, with Ktor's message form.
- HTTP/3: an Extended CONNECT (a WebTransport session's, a WebSocket's, RFC 9220) on a connection that ends before the
  server's SETTINGS came, which the CONNECT waits for, fails with `RequestNotProcessed` with `neverSent`, as one on a
  connection that had ended when the CONNECT was due already did; before, it was the connection's own error. The Ktor
  client's WebTransport setup judged that error by `peerSettings` read after the failure, which SETTINGS applied just
  after the end could set, and then took a CONNECT that never went out for one that may have (RFC 9110 section 9.2.2):
  the session failed instead of going on another connection.
- Ktor client: with `network { httpsRecords }`, an SVCB-reliant call whose last endpoint times out with what the records
  phase had left fails as the phase running out: a WebTransport session with `ConnectTimeoutException`, a request with
  `IOException` "no endpoint of the HTTPS records of <host> could be reached within twice the connect timeout"
  (`docs/spec/endpoint-selection.md`, T2 and H3). Before, only a phase found spent before an endpoint counted, and a
  setup timeout, its budget truncated to whole milliseconds, could fire up to 1 ms before its deadline, so the outcome
  hung on that millisecond. Budgets become whole milliseconds rounded up now: no setup timer fires before its deadline.
- HTTP/2 client: a request whose body fails (another length than its `content-length`, a failing source) or that is
  cancelled before the connection's writer took its HEADERS now sends nothing at all, whatever the threads' timing; the
  stream was failed before it was reset, so a writer that ran in between could still send the HEADERS, followed by an
  RST_STREAM CANCEL, after the call had already failed (seen on a slow Android 7.0 emulator).
- HTTP/2 client: a server's PUSH_PROMISE on a request that was cancelled before its HEADERS were written is now a
  connection error of type PROTOCOL_ERROR (RFC 9113 sections 5.1 and 6.6). Once a later request closed such a stream
  (section 5.1.1), the server's DATA there is a stream error STREAM_CLOSED (section 6.1) and its HEADERS a connection
  error STREAM_CLOSED (section 5.1, "closed"), as on any stream closed without a reset of ours. Such a stream got no
  RST_STREAM, so the server never saw it; it was remembered as one we had reset, which made the client take the promise
  (and cancel the promised stream) and ignore the DATA and the HEADERS. DATA there before the client was done with the
  cancelled request ended the connection with PROTOCOL_ERROR instead, as if the stream were still idle to the server.
- Android: the AARs now carry the Kotlin module index (`META-INF/<module>.kotlin_module` in `classes.jar`), so top-level
  functions such as `quicClientConfig` and `tlsConfig` resolve from a Kotlin Android app; before, only classes did
  (reported in #1 by @bqv, thanks).
- Android: the AARs' classes are JVM 17 bytecode, as the JVM artifacts and `docs/guide/android.md` say; they were JVM 21,
  so an app compiled for a lower JVM target could not call the library's inline functions (`quicClientConfig`,
  `tlsConfig`).
- iOS guide: the dSYMs of `Kuicksilver.xcframework` hold the symbol table only, no DWARF: a crash report gets the
  Kotlin function of each frame, not its file and line. The guide said they named the sources; it now says what they give
  and why the release emits no debug information (it would carry the source paths of the toolchain and dependencies).
- BOM: `kuicksilver-bom` now also constrains every platform artifact of each module (`-jvm`, `-android`,
  `-iosarm64`, `-iossimulatorarm64`, `-macosarm64`, `-linuxx64`, `-linuxarm64`, `-mingwx64`), as ktor-bom does, so a
  Maven build that imports it and depends on `kuicksilver-<module>-jvm` gets the version managed; before, it constrained
  only the root artifacts and Maven reported the version missing. The release and CI check that the BOM names every
  published artifact and nothing else (`tools/check/bom-coverage.py`).
- QUIC: a server with migration off (`migration { allow = false }`, or the loopback and link-local rule) still read
  0-RTT packets from a client address other than the connection's; they are now dropped as 1-RTT ones are.
- QUIC: a path a server made while handling the datagrams queued for a new connection, before the endpoint described
  the connection's socket (the second client address of a handshake-time rebinding), kept the portable capabilities:
  no ECN validation and no DPLPMTUD on it (RFC 9000 sections 13.4.2 and 14.2). The socket's description now reaches
  every path already on it.
- QUIC: a 1-RTT packet that a server held until the end of the handshake was credited to its address's
  anti-amplification budget a second time when it was processed on a path made for it later (the path that held the
  address had gone with a handshake-time move), so the server could send more than three times what it had received
  from that address before validating it (RFC 9000 section 8.1: "MUST NOT send more than three times as many bytes as
  the number of bytes they have received"). Each received datagram now counts once.
- QUIC: the runtime remembered the peer addresses of at most eight paths between two drains of a connection's events;
  a further path dropped meanwhile reported the connection's address in its events instead of its own. The table now
  grows.
- QUIC: a server with four paths already could process a packet from a further client address and leave a PATH_CHALLENGE
  in it unanswered (the path for its response was found only after the frames ran); the server now decides before the
  frames whether such a packet gets a path, and refuses it unprocessed and unacknowledged when no path may give way, so
  every challenge it processes is answered on its own path (RFC 9000 section 8.2.2: "MUST respond", "on the network path
  where the PATH_CHALLENGE frame was received"). A refused address takes no glitch token and counts in
  `newPathsRefused`.
- QUIC: a PATH_RESPONSE owed on a path for which the endpoint had no unused connection ID of the peer's (a server whose
  paths held all the client's IDs when a further address probed it, until the client issued a new one), or for which
  an ID could not be retired after it, was dropped, and the peer's validation succeeded only if it challenged again in
  time. The response now waits for an ID it may use there and leaves with it (RFC 9000 section 8.2.2: "MUST respond";
  section 9.3: "it will not be able to send anything on the new path until the peer provides one"). A response beyond
  an unvalidated address's anti-amplification budget (section 8.1) likewise waits for the address's next datagram
  instead of being dropped.
- QUIC: while a server's path it had gone back to waited for a connection ID of the client's (RFC 9000 section 9.5), it
  sent nothing at all, so a PATH_RESPONSE owed on another path that held an ID of its own waited too, and a client
  moving there to recover saw its validation time out. Such responses and probes now leave with that path's own ID
  (section 8.2.2: "MUST respond").
- QUIC: `QuicPath.probe` on a server's path that waited for a connection ID of the client's started a validation whose
  PATH_CHALLENGE could not leave (RFC 9000 section 9.5), so the path failed after its validation period and the
  connection closed. The probe now waits for the ID, as the server's own re-validation there does, for up to the
  validation timeout. If none comes it returns false with `PathFailureReason.NoSpareConnectionId`, as a client's probe
  does. The path stays validated and active, and its `state` shows Validated throughout while the connection stays on it.
- QUIC: a probe of a server's path that waited for an ID could still give up with `NoSpareConnectionId` after the
  connection had left that path, which by then could send with an ID of its own. The probe now goes out from there: at
  once, with the section 9.3.3 re-validation of the path when one is under way or deferred, or when the connection
  returns to the path, and in every case only after the PTO gap: no sooner than a PTO after the path's last
  PATH_CHALLENGE (section 8.2.1). The path's `state` shows Validating meanwhile. A server's validation of a path with no
  ID to send with now fails with `NoSpareConnectionId` after the validation timeout, as a client's does, not with
  `ValidationTimeout` for a challenge that never left; it resumes by itself once an ID is usable there, as a new
  validation with a period of its own, and a wait in the middle of a validation never extends that validation's period.
- QUIC: every validation's first PATH_CHALLENGE now leaves no sooner than a PTO after the path's last one, and each
  repeat no sooner than a PTO after the challenge it repeats (RFC 9000 section 8.2.1): a validation started by a
  switch, by a probe, by a wait for an ID that ended, or the server's further validation of an address after one timed
  out sent at once before. The full-size validation an undersized challenge's answer calls for still starts at once.
  The gap is the PTO when the challenge leaves, and it is kept per address, also across a server's handshake-time
  move to a new client address.
- QUIC: a path validation's period now runs from its first PATH_CHALLENGE (RFC 9000 sections 8.2.1 and 8.2.4: the
  timeout "allows for multiple PTOs to expire prior to failing path validation"). A validation whose first challenge
  left later than its start (the PTO gap after the path's last challenge, or the anti-amplification limit) failed after
  two challenges, about two PTOs after the first. It now sends three, at 0, 1 and 2 PTOs from the first, before it
  fails, while the PTO allows: a first challenge held by the anti-amplification limit leaves with the datagram that
  raises the address's budget, however late in the period, and a PTO that grows after the first challenge moves the
  deadline with it, to the first challenge plus three times the larger PTO (section 8.2.4: "the current PTO"). The
  deadline is capped at the first challenge plus three times the validation timeout at that challenge (at least
  9.2 s, about 156 s with the largest max_ack_delay), so a peer that keeps raising the PTO cannot hold a validation
  open.
  A server's validation of a client address that sent too little for even one challenge (section 8.1) failed
  with `ValidationTimeout` for a challenge that never left. It now fails with the new
  `PathFailureReason.AntiAmplificationLimit`, still after the validation timeout.
- QUIC: `QuicPath.state` of the path a connection opened on read `Unknown` for the whole connection, on the client and
  on the server, although the completed handshake validated it (RFC 9000 section 8.1): the state changed only with a
  path event, and the core settles that path, and some others, without one: the deferred re-validation of the path a
  client left (section 9.3.3), and a path dropped to make room for a new one, whose runtime now closes at once. The
  state now follows the core's after every event drain; the first path gets no `PathEvent`, its `state` reads it.
- QUIC: when a client moved to another IP during the handshake, the server took the acknowledgement of its flight sent to
  the old IP as the first RTT sample of the estimator it had just started over for the new one; packets sent to an
  address before its RTT estimator starts over now give no sample (RFC 9000 section 9.4: packets sent on the old path
  "MUST NOT contribute to congestion control or RTT estimation for the new path").
- Ktor client, HTTP/3: a `417` to `Expect: 100-continue` repeats a request with a streamed body without the
  expectation when the stream had taken none of the body yet (RFC 9110 section 10.1.1, SHOULD), as HTTP/1.1 and HTTP/2
  do; the body is kept for the repeat in one decision against the sender's first read, as for a `421`. A kept body whose
  first sender does not end within the connect timeout fails the call with `RequestBodyConsumedException`. Before, every
  streamed body's `417` was the call's answer over HTTP/3. A call cancelled while the first sender of a kept body (after
  a `417` or a coalesced `421`) was still being waited for left the application's channel open; it is cancelled now.
- CONNECT-UDP proxy: a `target_host` of `localhost` or a name under it is the loopback addresses, asked of no resolver
  (RFC 6761 section 6.3), and so refused with `destination_ip_prohibited` by the default target filter. Before, the
  system's resolver was asked, its AAAA query could leave the host, and a public answer was connected to.
  `UdpProxyResolver.System` itself answers a localhost name `127.0.0.1` and `::1` without a lookup, so an application
  resolver that delegates to it sends none either.
- Ktor client: `localhost` and the names under it (`app.localhost`) are `::1` and `127.0.0.1` whatever resolver the
  application set (`network { dns }`), asked of no resolver and of no HTTPS record source (RFC 6761 section 6.3, as curl
  and Chromium do). Before, the proxy rules took them for loopback, but an application's resolver, DNS over HTTPS
  included, was asked for them at connect and could answer another address.
- Ktor client: the proxy rules (loopback, `no_proxy` ranges, the SOCKS target) read a host the way the connect path
  does. The client has one IP literal parser, ktor-network's dotted-decimal rules for IPv4 and ASCII hex groups without
  a sign for IPv6, and a numeric host every platform reads alike (`127.1`) is the address the request's resolution
  answers for it, and goes to a `socks5h` proxy as that address. A host that platforms read differently (`010.0.0.1`,
  `0x7f.1`, `4294967296`, IPv6 text that is no literal) fails every request and WebTransport session before any route,
  through a proxy too, as it already failed directly. An IPv4-mapped host meets the IPv4 `no_proxy` entries, and
  WinINet's `<local>` takes a dot-less number for no name. Before, a part with a leading zero counted as decimal to the
  `no_proxy` ranges, `127.1` was not loopback to them, the SOCKS target took `+1` for a number, and an https request
  through a proxy sent such a host on unchanged for the proxy to read its own way. A percent-encoded host
  (`%31%32%37.0.0.1`), a host with non-ASCII characters (`１２７.0.0.1`, `bücher.test`: the engine does not convert
  internationalised names, the URL carries the A-label) and an IPv6 zone that is not unreserved or percent-encoded
  ASCII text (`%00` included) fail the same way: Ktor keeps such a host as written, and a proxy could decode it to
  another host than the one the rules saw. A zone in a URL host (`[fe80::1%25en0]`, or `fe80::1%en0` as curl takes it) is a leniency for local use:
  RFC 9844 obsoletes zones in URIs, and a zone has meaning only on this host (RFC 4007), so the socket takes it decoded
  once and no request carries it (Host, `:authority`, `Alt-Used`); before, Host, `Alt-Used` and the CONNECT target sent
  it as written. An IPv6 host without brackets (a URL built with `URLBuilder(host = "::1")`) goes in them there too. A zoned address goes through no proxy (HTTP CONNECT, absolute-form, SOCKS5): the proxy would take it on
  its own link, so another node (RFC 4007 section 6); the request fails, as through CONNECT-UDP already.
- Ktor client: one clock for every expiry and backoff of the engine. The broken-alternative marks (an HTTP/3 alternative
  avoided after it failed while HTTP/1.1 worked), the resumption backoff after `ServerConnectionIdChanged`, the
  HTTP_1_1_REQUIRED routes, and the TTLs of the HTTPS records, the NAT64 prefix, the proxy answers and a WPAD detection
  that found nothing run on a boot clock, never stepped and counting sleep (Android `elapsedRealtimeNanos`, Linux
  `CLOCK_BOOTTIME`, Apple `mach_continuous_time`, Windows the performance counter); on the JVM on `System.nanoTime`, never
  stepped, so on a desktop that slept a backoff can only last longer, and a TTL also reads the wall clock and ends once
  either clock has seen it pass (RFC 1035 section 3.2.1). Before, a period ended on whichever of a monotonic clock and
  the wall clock passed it first, so a wall clock stepped forward (NTP, a user) ended it early: the alternative was
  tried again, or the next connection resumed to the host again; the TTLs took the larger of a monotonic and the wall
  clock's elapsed times, the HTTP_1_1_REQUIRED routes and the proxy caches a monotonic clock that stops in deep sleep on
  Android and iOS. The three backoffs share one schedule (5 minutes doubling to 2 days); the HTTP_1_1_REQUIRED routes,
  the proxy answers and a failed WPAD detection are now forgotten on a network change as the other backoffs are, and a
  proxy lookup, WPAD detection or name lookup still running across the change is neither joined by later requests nor
  kept. Every request and WebTransport session now looks at the network first (before, a TCP-only or proxied request and
  a WebTransport session did not), and one that comes while a change is applied waits for its clears, the flush of the
  HTTPS records on an update of the followed network with an unchanged value included; a `networkId` that throws fails no TCP-only or proxied request but is logged once per
  5 minutes (an HTTP/3 request, a WebTransport session and, with `network { httpsRecords }`, a request that goes
  through the origin's HTTPS records, over TCP alone included, fail on it, as HTTP/3 requests already did: the cached
  records may belong to another network, RFC 9460 section 12); an `AltSvcStore`
  that throws while the network is recorded sends `Auto` requests on without Alt-Svc, neither used nor
  learned (over TCP, or through the origin's HTTPS records when they are looked up, so an ECH-reliant origin keeps
  ECH; `ProtocolReason.AltSvcStoreFailed`, logged once per 5 minutes) until it works, while `H3Only`, `Preferred` and
  hinted requests and WebTransport sessions, which read no Alt-Svc, go on as usual; and with the networks `http3 { migration }` follows the first request may wait up to 200 ms for
  the first network after the engine starts, as HTTP/3 requests already did. The Alt-Svc `ma` freshness stays on the
  wall clock, which a stored entry needs across restarts, and ktor-network's kept name lookups (on the JVM and Android
  only: the JDK's `networkaddress.cache.ttl`, Android's 2 seconds) stay on `System.nanoTime`, as those platforms' own
  caches do.
- HTTP/2 and HTTP/3: `:scheme` is now compared case-insensitively (RFC 3986 section 3.1) and reaches the application in
  lowercase, so a request with `:scheme` `HTTPS` or `Http` gets the same `:authority` rules as `https` (no userinfo, an
  authority required); before, only the lowercase spelling did, and the userinfo could reach Ktor's `Host`. A `host`
  field with userinfo is malformed for every scheme, the server engines' `Host` made from `:authority` carries no
  userinfo, nor does the server's 421 debug log line, the HTTP/3 server engine's default `serverPort` follows `:scheme`
  in any case, the HTTP/2 and HTTP/3 clients send the scheme in lowercase, and our own trailers no longer carry `host`
  or `content-length` (RFC 9110 section 6.5.1). The Windows proxy setting `Http://host:port` now names that proxy
  instead of a host named `Http`.
- HTTP/3 CONNECT-UDP: a server's URI Template with a literal that reads as a `name=value` pair of a query expression
  before it (`{&x}&x=1`, `{?x}?x=1`) is now refused when it is parsed, as other templates a request cannot be matched
  against are; requests expanded from it got no match before.
- QUIC: a server's connection ID of the client that had followed a NAT rebinding to a second client address (RFC 9000
  section 9.5's MAY, the client's packets there carrying the same ID of ours) now follows it further only to addresses
  whose packets carry that same ID, also when a revert or a handshake-time move took it there. A later change of the
  client's ID on the active path, or a late packet with another ID of ours, let it reach an address where the client
  used that other ID, linking the addresses it went to; which ID the client uses on a path is now what its
  highest-numbered packet carried, not a late older one. A switch away from a revert that waited for an ID also no
  longer probes the reverted path with the ID kept there. A
  handshake-time move undone after the client's 1-RTT packets took the connection to the old address and back now goes
  to the path at that address instead of giving the active path the same address as another path (section 9.3.2).
- QUIC: after a server fell back from a failed path to another validated one (RFC 9000 section 9.3.2), it compared the
  connection ID of its own that a new client address showed with the one the client used on the failed path, not on the
  path now active: a NAT rebinding of the failed path then took the active path's connection ID of the client, which
  had only gone to another client address, and linked the two (section 9.5: "MUST NOT reuse a connection ID when sending
  to more than one destination address"). The comparison now follows every switch of the active path.
- QUIC: when one loss detection declares lost the packets of more than nine congestion controllers (a peer whose address
  changed many times, each new IP starting a new controller), every controller now takes its lost bytes out of flight and
  gets its congestion event (RFC 9002 appendix A.10); the tenth and later kept those bytes in flight for good. Persistent
  congestion of more than eight paths in one detection restarts each path's period and min_rtt. Grouping the lost packets
  by controller, the controllers' state before an ACK frame and the ECN verdict per path now take time linear in the
  packets, however many controllers and paths the peer made.
- HTTP/3: a server's graceful close (GOAWAY) no longer ends the connection while a response it sent in full still
  needs QPACK dynamic-table inserts the client has not acknowledged (RFC 9114 section 5.2, RFC 9204 section 2.1.4); it waits
  for them for at most 10 seconds, then closes as before.
- QUIC: an endpoint that finds the peer's CONNECTION_CLOSE in a packet it held until its keys were ready, the keys arriving
  as it prepares packets to send, no longer sends that round once it is draining (RFC 9000 section 10.2.2), and packets
  held behind that CONNECTION_CLOSE are no longer processed.
- QUIC: a session ticket whose remembered blob holds a parameters length near 2^31 now gives no 0-RTT, as any other
  malformed blob does, instead of an IllegalArgumentException on resumption.
- Native: the QUIC TLS callbacks no longer do pointer arithmetic on a CRYPTO buffer that does not exist yet (undefined
  behaviour in C; nothing was read through the pointer), which stopped every scheduled fuzzing run of the `ksl` parsers.
- Fuzzing: the wire oracle of the stateful HTTP/2 fuzz targets takes the promised stream of a server's PUSH_PROMISE out
  of idle, which closes the server's lower idle streams (RFC 9113 section 5.1.1), so the client's RST_STREAM that answers
  a frame on one of them (section 6.1) is no longer reported as a reset of an idle stream; it also rejects a WINDOW_UPDATE
  on a peer stream that was never used, and a RST_STREAM there that answers no frame of the peer's. The library's
  behaviour was already correct.
- Fuzzing: the HTTP/1.1 response target (`client.h1Response`) counts exactly the bytes the client engine took when a
  server's bytes come in pieces. It fed them through a Ktor `ByteChannel`, whose `availableForRead` does not count bytes
  flushed behind a read buffer that is not empty, so bytes still waiting in the channel were counted as taken and a
  response body (of Content-Length 0, say) on a reused connection seemed to take the start of the next response. Each
  piece now comes when the engine waits for more, from an input that knows what it handed over. The library's behaviour
  was already correct.
- Fuzzing: the HTTP/1.1 request target (`server.h1Request`) reads its own pass over the input past a request with an
  Upgrade field, as the server pipeline does when the upgrade is refused (RFC 9110 section 7.8: a server may ignore the
  field), and reads a CONNECT's body before it stops there. It stopped at either request without reading its body, so a
  reset over that body cut short after the handler had answered (or over the body of a request behind a refused
  upgrade) was reported as an unexpected one. The library's behaviour was already correct.
- Release and gate tooling: `local-release.sh` also refuses a tree whose `samples/http3-server` or
  `samples/webtransport-chat` snapshot fallback, or that of any other build file, is not the version's line. The
  planted-bug controls of the HTTP/1.1 and HTTP/3 fuzz targets match the code again (two anchors had drifted, so they
  stopped before any test ran); the lint job checks their anchors and the weekly fuzz workflow runs them. The local gate
  runs every test once per run (no up-to-date or build-cache reuse of test tasks) and fails a test step that ran no
  test in that run or fewer than its lane's floor in `tools/check/test-count.lock`; its record lists each test step's
  counts and skips. Tests that read the guides declare them as inputs, so a guide-only change runs them again. A
  `deadline-sites.allow` verdict holds only for the code it judged (a hash of the function).

- Server guides: the quickstart's dependencies had no SLF4J binding, so the server logged nothing; stopping on SIGTERM
  (Ktor's shutdown hook, `shutdownGracePeriod` and `shutdownTimeout`, 1000 and 5000 ms by default) was not described,
  and the text named `stop(500, 500)` as the default a running server gets. The guides now cover both, warn that an
  engine-level identity turns `plainConnector { }` and `connector { }` into TLS ones, show TLS on 443 next to a
  cleartext port, and map Netty's and CIO's settings in the migration page. The new snippets are compiled and run.
- iOS guide: it presented the Swift package (`Kuicksilver.xcframework`) as a way to build a Swift-only app, which its
  API does not allow (no `@Throws`, inline builders, an unreadable body). The guide now opens with the choice between
  Apple's own HTTP stack and Kuicksilver, documents the Kotlin Multiplatform path only, and gains sections on the app
  lifecycle (suspension, reclaimed sockets), trust from the app bundle and the Alt-Svc file; the Swift spelling of the
  version is `KuicksilverInfo.shared.VERSION`. The iOS sample makes its requests through one shared
  `HttpClient(Kuicksilver)`, with the raw `Http3Endpoint` GET kept as a low-level demo.
- QUIC guide: "Testing your application" recommended `MemoryNetwork` of `kuicksilver-testing` without saying that the
  module is not published; it now says so and leads with the `runtime { io }` hook an application can use itself.
- Guides: the quickstart promised that a wrong Ktor version fails when the engine is created, also on Android, where
  the check cannot read a version from dex classes and never fires. The guides now say so and show how to hold Ktor at
  3.6.x in an Android build (`enforcedPlatform` of the Ktor BOM).
- Guides and the compose-demo sample: the Android snippets took `ConnectivityManager` from a bare `context`, which in an
  Activity keeps the Activity alive for as long as the client; they use the application context, and every snippet
  keeps the Alt-Svc store in `filesDir` (`altsvc.tsv`), as `FileAltSvcStore`'s KDoc does.
- KDoc: `ConnectionDiagnostics` named the removed `http3 { connectionListener }` and the event listeners named
  `engine { eventListener }`; they now name `observability { connectionListener }` and `observability { eventListener }`.
- Guides and `socketTimeout`'s KDoc: they said Ktor's client-wide `HttpTimeout` skips WebSocket and SSE requests. Ktor
  copies its `socketTimeoutMillis` to them, so it bounds a WebSocket's opening handshake and cuts an SSE session whose
  events are further apart; a quiet WebSocket session is never cut. The guides now say so and how to keep the timeout
  off event streams, and tests pin both.
- Guides: the WebTransport echo route of the Ktor guide served one stream and returned, which closed the session and
  could reset the echo before it arrived; it now serves every stream until the client closes, and its sample test runs it
  against a client. The guides and `webTransport { }`'s KDoc say what the session's calls do once it is over and that a
  client offering no protocol is still accepted.
- JVM native loading: on a musl system (Alpine) the bundled library now fails before it is extracted, as
  `NativeUnavailableReason.NoLibraryForPlatform` with "musl libc (…) is not supported: the bundled library needs glibc
  2.17 or newer", as docs/guide/troubleshooting.md says. It was `LoadFailed` with a linker error and a hint about a
  noexec work directory, which could not help; that hint now comes only with a mapping refusal of the extracted file.
- Happy Eyeballs: the RFC 6724 destination sort asked the system for the source address of each destination with port
  0, which the JDK and the Apple and Windows kernels refuse for a UDP connect, so on the desktop JVM, macOS, iOS and
  Windows every source read as undefined and Rules 1, 2, 3, 5, 7 and 9 never decided (an IPv4-only host tried the
  IPv6 answers first). The probe now uses the discard port when the destination carries none (RFC 8305 section 4).
- Happy Eyeballs on the JVM and Android: the same sort asks for the source address of a link-local IPv6 destination with
  its zone (`fe80::1%eth0`), as Kotlin/Native did. Without it the address could count as unreachable and was tried last
  (RFC 6724 section 6, Rule 1), for a name that also has another address (mDNS on a local network).
- Ktor client: a TLS handshake over TCP, with the origin or an `https://` proxy, is bounded by the connect timeout alone
  (`connectTimeout`, or `HttpTimeout`'s), as documented. It ended after 10 s (`TlsConfig.handshakeTimeout`'s default)
  under any longer connect timeout, and as a `TlsException` or `ProxyTlsException` instead of `ConnectTimeoutException`.
- Ktor client on Android 7 to 9 (API 24 to 28): `HttpsRecordSource.ProtectedSystem` and `followingPrivateDns` no longer
  abandon requests there. The system resolver cannot be asked for HTTPS records below API 29, and this counted as a failed
  lookup over protected DNS: with strict Private DNS on Android 9 every request failed. Requests now go on without
  records, as documented and as with `HttpsRecordSource.System`.
- Ktor client: several `proxies { tls { } }` blocks add up, as every other block of the engine's configuration does. The
  last one replaced the ones before it, so trust, pins or versions a shared base configuration set for the proxy's
  connection were lost.
- Ktor client on Kotlin/Native: the per-host pins (`tls { pins { } }`) are made safe to read from several threads when the
  engine is created, as the other shared tables are; the first connections of an engine read them at once.
- TLS: the code that decides trust and is not the library's (the platform's verifier, a `CertificateVerifier`, a
  `TofuStore`, a server's `sniSelector`) sits behind one boundary. An exception from it is a refusal: the handshake
  ends with its alert (RFC 9846 section 4.5.2.4; `internal_error` for a selector) and fails with a `TlsException`, over
  TCP as it did over QUIC, also where a resumed session, a QUIC ticket or a connection about to be reused is verified
  again. A `CancellationException` of that code's own (a timeout inside a verifier) no longer reads as the caller's
  cancellation. A certificate the JVM's or Android's verifier cannot parse is `VerifyReason.BadEncoding`.
- TLS over TCP: the re-verification of a resumed session and a `TrustConfig.Tofu` first contact's `TofuStore.put` ran
  after the handshake's deadline had ended and could wait without bound; they are under `handshakeTimeout` now, as
  `TofuStore.put` documents.
- TLS, Apple platforms: the platform verifier releases the Security.framework objects of an evaluation on every path,
  also when no evaluation is started.
- TLS servers with client certificates: a session ticket also ends with the client certificate the session
  authenticated (its notAfter) and with the earliest nextUpdate of the configured CRLs, so a resumption is accepted no
  longer than a full handshake would be (RFC 9846 section 4.7.1). Sessions without a client certificate are unchanged.
- TLS clients: a session whose full handshake accepted a stapled OCSP response resumes only while that response is
  fresh under every kind of trust; under the platform's verifier, a custom one or Tofu it resumed for the life of the
  cached session.
- TLS on the JVM, Encrypted Client Hello: for a name ECH hid, the trust manager still decides on the path verified
  offline, so its own checks (the JDK's end-entity checks, `jdk.security.caDistrustPolicies`, a provider's policy) are
  no longer skipped, unless asking it could make a network request (the process set `com.sun.net.ssl.checkRevocation`,
  `com.sun.security.enableAIAcaIssuers` or `ocsp.enable`); `docs/spec/rfc/9849.md` section 10.7 records that case.
- TLS over TCP with a `KeylogSink`: the secrets of key updates (`CLIENT_TRAFFIC_SECRET_N`, `SERVER_TRAFFIC_SECRET_N`)
  reach the sink when they are made, so a capture stays readable past the first update; they stayed in the native
  session until it was freed. `ksl` keeps at most 64 KiB of key log lines its caller has not drained.
- `TlsConnection.keyUpdate` and `channelBinding` fail as documented (`TlsException.Protocol`, or
  `IllegalStateException` for a call in the wrong state) instead of with the native layer's `KslException.Internal`
  (a key update on TLS 1.2); a QUIC TLS session's `drive`, `nextEvent` and packet protector keep the same promise. A
  failure the native facade reports itself no longer reads as "not supported" (an allocation, a key that does not
  parse), and a `ksl` state error is no longer replaced by an OpenSSL error left queued by an earlier call.
- DNS (`KslDns`, HTTPS records and NAT64 discovery): a query waits for one of the four lookup slots inside its own
  timeout; with every slot held by a lookup stuck in the resolver, later queries waited for as long as the resolver
  took.
- TCP sockets on Kotlin/Native: `close()` is bounded like on the JVM (3 s for a connected socket, `setCloseTimeout`
  for others): a closed socket whose peer had stopped reading kept its descriptor for as long as the peer liked. A
  `close()` that lands while a channel is being opened no longer leaves the descriptor open.
- TCP sockets on the JVM: a `close()` that lands while the write channel is being opened ends the write loop; the
  socket's job never completed before.
- QUIC: a deadline could be reported that no timer serves. An owed acknowledgement and an owed keep-alive PING are
  sent with the next packet that can go, as before, and are reported as deadlines only while a timer or a poll can
  serve them. The pacer never names "now" as the time to come back (a refill time below a nanosecond rounded down to
  it), and a path MTU probe larger than the pacer's burst is no longer held for ever.
- QUIC, `expert { resetStreamAt }`: the bytes of a stream reset with RESET_STREAM_AT are credited to the connection's
  flow-control window once. The read that reached the Reliable Size counted its bytes twice, so the advertised
  MAX_DATA ran ahead of what was consumed.
- QUIC: a RESET_STREAM or RESET_STREAM_AT is not sent again once a copy of it was acknowledged (RFC 9000 section 3.1:
  no such frame from "Reset Recvd"). A copy that a PTO probe had repeated and whose first packet was declared lost
  after the acknowledgment went out a third time.
- QUIC: the end of a stream (FIN) is not sent again once it was acknowledged (RFC 9000 section 3.3: no STREAM frame
  from "Data Recvd"). A FIN queued again by a PTO or a loss still went out after the acknowledgment of another copy.
- QUIC: a lost end of a stream (FIN) is sent again ahead of new data of the same urgency, and in a PTO probe ahead of
  datagrams, as lost bytes are (RFC 9000 section 13.3 SHOULD). It was queued as new data, so a peer that had every byte
  could wait for the end of the stream as long as a stream with a lower ID had data.
- QUIC: the memory the streams' send buffers keep allocated is bounded over the whole connection, by five times
  `flowControl { maxSendBuffer }` plus 4 KiB for each stream, and by `maxSendBuffer` alone once everything was
  acknowledged. `ConnectionStats.memoryCeiling` counts it, with the bidirectional streams the peer may open.
- QUIC: a datagram of the largest size (`maxDatagramSize`) leaves also while the connection reports many ACK ranges (after
  losses in the other direction). It waited until the ranges were fewer; the ranges that only repeat what was
  acknowledged now leave it its room (RFC 9000 section 13.2.3).
- QUIC: a connection that sends only datagrams keeps its path MTU when single packets are lost. Three lost packets above
  1200 bytes, however far apart, put the MTU back to 1200 for 60 seconds unless a packet of exactly the path MTU was
  acknowledged in between, and a packet with a datagram never fills it. An acknowledged packet at least as large as the
  lost one now counts (RFC 8899 section 4.3).
- QUIC client: datagrams can be sent in 0-RTT. Until the server's transport parameters arrived, a connection from
  `connectEarly` answered `Unsupported(PeerDoesNotSupport)` with `maxDatagramSize` 0, although its ticket remembers the
  server's `max_datagram_frame_size`; that value now counts from the start (RFC 9000 section 7.4.1, RFC 9221 section 3).
- QUIC: data beyond the final size of a stream, or a reset with another final size, is FINAL_SIZE_ERROR also after
  the stream was closed (RFC 9000 section 4.5 SHOULD), for the 64 streams retired most recently; such frames were
  ignored. Late retransmissions within the final size are still ignored.
- QUIC: `flowControl { maxStreamWindow }` (and with it `initialStreamWindow`) and `flowControl { maxSendBuffer }` are
  at most 2^30 bytes (1 GiB), and a larger value is refused when the configuration is built. Values up to 2^60 and
  2^62 were accepted, but a stream's data is held in one buffer: with a stream window above 2 GiB, data the peer sent
  within its credit failed the connection with INTERNAL_ERROR. `maxConnectionWindow` keeps its bound of 2^60.
- QUIC server: an Initial packet whose Source Connection ID differs from the one of the connection's first Initial is
  discarded (RFC 9000 section 7.2 MUST); it was decrypted and processed.
- QUIC: a client connection made from an endpoint that also has a server configuration (every endpoint of several
  loops) acts on a Version Negotiation packet. The endpoint dropped all such packets, so the connection neither
  restarted in a version the server offers nor failed with `ConnectionLost.VersionNegotiation`; it ended by the
  handshake timeout.
- QUIC version 2: NEW_TOKEN tokens are bound to the QUIC version (RFC 9369 section 5 MUSTs). A server accepted a
  token that a connection of the other version had issued, and a client presented it. The server now authenticates
  the issuing connection's negotiated version with the token and checks it against the Initial's version; a token of
  another version counts as no token. The client keeps a token in its `QuicTokenStore` under a key that names the
  version for any version but 1 (`"<server name>:<port>/quic-6b3343cf"` for version 2; version 1 keeps
  `"<server name>:<port>"`), takes one only for the version a connection starts in, and drops it when Version
  Negotiation restarts the attempt in another version. Tokens a server issued before the upgrade no longer validate
  (they are treated as no token); a store that keys on the exact string needs no change.
- QUIC client: a HANDSHAKE_DONE frame that arrives before the client's handshake completed (a server must not send it
  before it has the client's Finished, RFC 9000 section 19.20) closes the connection with PROTOCOL_VIOLATION. It
  confirmed a handshake that then never completed, and `connect` waited for the idle timeout.
- QUIC: after the peer's CONNECTION_CLOSE nothing more of that datagram is applied (RFC 9000 section 10.2.2): frames
  behind it in the packet and packets coalesced behind that packet raised stream and datagram events after the
  connection had reported its end.
- QUIC: the verifier of the peer's certificate chain (`TrustConfig.Custom`, a platform verifier that waits on the
  network) is cancelled when its connection ends while it runs: a handshake that timed out, a `connect` that was
  cancelled, a close by the peer. It ran on, holding the chain and the TLS session, for a verdict nothing took.
- QUIC, `runtime { dispatcher }`: a dispatcher supplied for the endpoint loop is used through
  `limitedParallelism(1)`. It was taken on trust as single-threaded; on one with several threads the loop's tasks ran
  in parallel over state that has no locks. `Dispatchers.Unconfined` is now refused at bind with an
  IllegalArgumentException.
- QUIC congestion control: a larger path MTU no longer lifts a congestion window that sits below the minimum window
  of the new datagram size (RFC 8899 section 3 item 7: an update of the PLPMTU must not increase the window in
  bytes). BBR counted its 4-datagram floor in the new size from the next ACK on, and NewReno and CUBIC their
  2-datagram minimum from the next loss on, which raised such a window; the minimum now follows a larger size once
  the window has grown to it.
- QUIC: a copy of a `QuicException` (`createCopy()`: what coroutines' stack-trace recovery and a closed channel
  throw) names the exception it was made from in the new `QuicException.copiedFrom`, so the stack where the failure
  was found can still be read. Its `cause` is unchanged: the cause the original was created with.
- QUIC: an ACK frame with more ranges than its packet has room for carries the most recent ranges that fit (RFC 9000
  section 13.2.3). It was left out whole, so beside a large Initial token a client could send Initial packets of
  padding alone, acknowledging nothing; a packet with nothing to carry is no longer built.
- Ktor client: `HostPort` (`http3 { hints }`, `http2 { priorKnowledge }`, `KnownServers.Listed`) compares hosts
  without regard to case, as the connection pools do. A hint written `API.example.com` did not apply to a request for
  `https://api.example.com/`, nor the other way round.
- Ktor client: `FileAltSvcStore` no longer reads its file in its constructor. An application builds its client where
  it starts, on Android often on the main thread (`Application.onCreate`, dependency injection), where the read was
  a StrictMode disk-read violation and start-up time. The file is read at the store's first use, which in an engine is
  the first request's, on the engine's dispatcher. Nothing else changes: what the file holds is there from the first
  call on.
- Ktor client: `TE: trailers` set by the application is sent over HTTP/2 and HTTP/3 too (RFC 9113 section 8.2.2,
  RFC 9114 section 4.2 allow that one value). The engine dropped the field over both, so a server that reads it as
  "trailers arrive unharmed", as gRPC servers do, took the client for an intermediary that drops them. Other values
  of `TE` belong to HTTP/1.1 and are left out over HTTP/2 and HTTP/3. Over HTTP/1.1 a request with a `TE` field
  now names `TE` in its `Connection` field too (RFC 9110 section 10.1.4, MUST), added to the application's own
  `Connection` options when it set some.
- Ktor client: closing the client waits for TCP connections whose TLS session ended on a fatal alert. Such a
  connection sends its alert and then its FIN in a short task of its own, which ran outside everything the close
  waits for, so the engine could close the selector of its sockets while the alert or the FIN was still on its way.
  The task now belongs to the connection pool, whose close waits for it (within its bound) before the selector goes.
- Ktor client: the connection pools compare host names without regard to case (RFC 9110 section 4.2.3). A URL that
  spelled its host in another case (`https://EXAMPLE.com/` next to `https://example.com/`) got an HTTP/2 connection
  and an HTTP/3 connection of its own, against RFC 9113 section 9.1 and RFC 9114 section 3.3 (SHOULD NOT), its own
  idle HTTP/1.1 connections, and its own broken mark for an alternative. Over HTTP/3 the TLS server name is now sent
  in lower case.
- Ktor client, iOS: `HttpClient(Kuicksilver)` lost HTTP/3 for good once iOS had taken away the sockets of a
  suspended app. The engine binds its UDP endpoint once and kept it for its lifetime; after the suspension the pooled
  connections had idled out and the endpoint's socket was gone, so every new HTTP/3 connection failed at once with
  `SocketDefunctException`: an `H3Only` client failed every request, and an `Auto` client marked the alternative
  broken and stayed on TCP until the process restarted. A connection attempt that finds its endpoint's socket gone
  (or the endpoint ended) now makes the pool drop that endpoint, bind a new one and try once more, on every platform;
  the old endpoint is closed once no connection is left on it. Nothing needs to be done when the app returns to the
  foreground. `http3 { migration }` still moves the connections that are alive.
- Ktor client: a `Host` header the application set on a request is no longer sent over HTTP/1.1. The request's host
  is its URL's on every protocol: the `Host` line of HTTP/1.1 (RFC 9112 section 3.2: it MUST be identical to the
  target URI's authority) as the `:authority` of HTTP/2 and HTTP/3. Before, HTTP/1.1 sent the application's value
  while HTTP/2 and HTTP/3 dropped it, so one call could reach two different virtual hosts depending on what ALPN or
  the protocol race picked (and over TLS a host that differs from the SNI, which a strict server answers with 421).
  A `Host` header that names another authority than the URL's is reported once per client at `Warn`. **If you relied
  on overriding `Host` over HTTP/1.1, put the host into the URL** (and point the name at the address you want with
  `network { dns }`).
- Ktor client, HTTP/2: a request body is held to the `content-length` it is sent with, as over HTTP/1.1 and HTTP/3
  (RFC 9113 section 8.1.1). A body that ends early (a file that shrank, a source that closed without an error, a
  content whose `contentLength` is wrong) or has more bytes went out as a complete request: a strict server reset it
  with PROTOCOL_ERROR, which the call reported as the server's failure, and a lenient one could take the cut upload as
  whole. The call now fails with an `IllegalStateException` that names the length, the stream is reset with CANCEL,
  and no byte past the declared length is sent.
- Ktor client, WebSockets over HTTP/2 (RFC 8441) with `pool { coalescing }`: the handshake's `cookie` field is sent
  as a literal that is never indexed, as the fields of every other request on such a connection already are
  (RFC 7541 section 7.1, ADR-0018). The Extended CONNECT built its field list on its own and left the rule out.
- Ktor client: a request field whose name the application spelled in another case than the engine expects went out
  twice, or next to a field it excludes (RFC 9110 section 5.3, RFC 9112 section 6.2). With `content-length` in lower
  case, as in the fields a gateway copies from an HTTP/2 or HTTP/3 request, an HTTP/1.1 request carried two
  Content-Length lines, or Content-Length next to `Transfer-Encoding: chunked`, and an HTTP/2 or HTTP/3 request two
  `content-length` fields; a lower-case `content-type` came next to the body's own type, and a lower-case `expect`
  next to the engine's. Content-Length, Content-Type and Expect now go out once, whatever the case of the name.
- Ktor client, `Expect: 100-continue` over HTTP/2 and HTTP/3 (RFC 9110 section 10.1.1): the field is no longer sent
  on a request without content (a GET, an empty POST, a `defaultRequest` header), as over HTTP/1.1, and a
  `417 Expectation Failed` is answered by sending the request once more without the expectation when its content had
  not started (HTTP/2) or can be made again (bytes or a writer, HTTP/2 and HTTP/3). Before, the 417 was returned to the
  application, and HTTP/3 had no handling of the expectation at all.
- Ktor client, HTTP/2: a request whose body comes from a writer (`ChannelWriterContent`, multipart form data,
  `OutputStreamContent`) and is larger than a channel buffers did not end when the server stopped taking the body
  before all of it was sent: a refused stream (REFUSED_STREAM, a GOAWAY below the stream, a coalesced 421,
  HTTP_1_1_REQUIRED) that the engine repeats, or a final response that came before the body. The attempt's writer
  stayed suspended in the call's context, so the call's Job never completed: the call did not return, and the stream
  of the attempt that answered was not released. An HTTP/2 attempt now ends its own body channel whenever it stops
  reading it, as HTTP/3 does.
- Ktor client: a call that was already running when the client was closed could wait for ever instead of finishing,
  when it still had to connect and both HTTP/3 and TCP were candidates: with `RaceHeadStart.NoRace`, or when the TCP
  connection failed too. `close()` lets such calls finish, but the engine started their HTTP/3 connection setup in a
  background scope that `close()` had ended, and the protocol race took the resulting cancellation for its own and
  waited for a side that never reported. The setup now runs as long as its call is in flight, and a cancellation that
  one side of the race throws by itself counts as that side's failure; when both sides fail so, the call fails with
  an `IOException`, not with a cancellation its caller would take for its own.
- Ktor client: a call cancelled (a request timeout, a cancelled scope) while HTTP/3 and TCP were still connecting left
  its HTTP/3 connection setup without an owner. A setup that failed afterwards did not mark the alternative broken, so
  with `RaceHeadStart.NoRace` and a request timeout below the connect timeout every call timed out on a network that
  drops UDP and TCP was never tried; and `close()` waited for the setup, up to the connect timeout. The setup is now
  settled like one that lost its race (QUIC confirmed, or the alternative marked broken), and `close()` ends it.
- HTTP/3 client: a request whose body source failed (its channel closed with a cause, or cancelled with its writer's
  job) or whose `trailers` callback threw, before the response came, now fails at once with that failure, and its
  stream is abandoned in both directions with `H3_REQUEST_CANCELLED` (RFC 9114 section 4.1.1). The request used to
  reset only its sending half and go on waiting for a response: the caller got whatever the server made of the reset,
  or nothing until its own timeout, and an exception from the trailers callback disappeared. A response already
  returned to the caller is left to it, as before.
- HTTP/3 server: a response whose FIN could not be sent because the client had stopped or reset the stream no longer
  counts as sent in full, so that abandonment is counted (RFC 9114 section 10.5) and told to the handler.
- WebTransport: a session that ended is let go with its streams, also when it opened or wrote streams, while its
  connection lives on.
- WebTransport: the flow-control capsules that wait for a session's CONNECT stream are one of each type, the latest, so
  what a session holds for them is bounded.
- WebTransport: a stream whose opening waits for the peer's QUIC credit now ends with its session
  (draft-ietf-webtrans-http3 section 6).
- WebTransport, `reset(code, reliableOffset)` on a session without WebTransport flow control: an offset inside a chunk
  whose write waited for the peer's QUIC credit now goes at once when its bytes were already sent, the reset waits for
  no credit beyond its offset, and a reset or session end that takes over keeps the bytes sent.
- WebTransport, `reset(code, reliableOffset)` while the stream waits for the peer's QUIC credit: the credit that comes is
  used up to the offset and no further, with and without WebTransport flow control. Only a write the transport had
  already begun when the reset came can go beyond the offset, and the Reliable Size is exact then too.
- WebTransport: a second `reset(code, reliableOffset)` with a higher offset than one still waiting delivers every flushed
  byte up to its own offset, in place. Up to 16 KiB between the two offsets could be left out, with later bytes in their
  place, and a second call that came just as the first one's offset was reached could end the stream there with its own
  code. A first reset whose offset was reached now goes as asked, and the second then changes nothing.
- WebTransport: a `reset(code)` or session end that takes over from a waiting `reset(code, reliableOffset)` on another
  thread always ends the stream with its reset; a FIN could go before it.
- WebTransport, `reset(code, reliableOffset)` from another coroutine than the stream's writer no longer moves the
  writer's buffer under it, which could fail the writer with an unrelated exception or damage the bytes to keep. The
  offset covers the bytes written and flushed before the call: flush first what the peer must get.
- WebTransport client: an answer with several `WT-Protocol` lines selects no protocol (RFC 8941 section 4.2 combines
  them into one value, which is no Item). The client used to take the first line, or to close the session with
  `WT_ALPN_ERROR` when that one was not offered.
- WebTransport, `reset(code, reliableOffset)` with an offset at or below the bytes already sent: on a session without
  WebTransport flow control, with output still buffered, the stream was reset with code 0 in place of the
  application's code and the output failed with an `IllegalArgumentException`; with flow control, the reset was not
  sent while the stream waited for the peer's credit for bytes beyond the offset, which the peer might never give, so
  the stream and the credit it held stayed taken. The reset now goes at once with its code and Reliable Size.
- HTTP/3 server with WebTransport enabled, graceful shutdown: a request stream below the final GOAWAY id whose first
  packet was lost (the transport had opened it for a later stream that arrived) did not count as in flight, so the
  connection could close on idle before the request's retransmission arrived, and the client could not tell whether
  it had been processed (RFC 9114 section 5.2). Such a stream now keeps the idle close away until its request is
  answered, or until the header deadline after GOAWAY rejects it with `H3_REQUEST_REJECTED`.
- HTTP/3 server: a handler cancelled inside `respond` (or `acceptConnect`) after the response was claimed (the engine
  stops it when the client abandons the request; its own timeout) left the request registered and its stream with
  neither FIN nor reset until the connection ended, and a connection with such a request never closed on idle after
  `goAway()`. The response is now abandoned: the stream is reset with `H3_REQUEST_CANCELLED` (RFC 9114 section 4.1.1)
  and the request ends.
- HTTP/3: `goAway()` finishes its shutdown whatever becomes of its caller. A server's caller cancelled between the two
  GOAWAY frames (a stop with a deadline) left the connection taking requests with no final GOAWAY and no idle close,
  and calling `goAway()` again did nothing; a client's GOAWAY could be recorded as sent and never sent.
- HTTP/3: a connection error, and a close, always reach the peer as CONNECTION_CLOSE once the connection counts as
  closed. A coroutine cancelled between the two steps left the connection closed on our side only, and the peer learnt
  of it from its idle timeout.
- HTTP/3, QPACK: a header section that had waited for dynamic-table inserts stayed counted as a blocked stream after
  the inserts arrived, until all of it was read and decoded. With several large header sections still arriving, a
  peer that kept within `SETTINGS_QPACK_BLOCKED_STREAMS` (RFC 9204 section 2.1.2) could have its next blocked stream
  refused and the connection closed with `QPACK_DECOMPRESSION_FAILED`. A stream is now counted only while it waits.
- HTTP/3, QPACK with the dynamic table on: a request or response cancelled right after its header section was encoded
  (a caller's timeout, a handler the engine stopped) could lose the encoder-stream instructions of the inserts that
  section had made, or leave them unsent behind it. Our table then held entries the peer never got, every later insert
  had another index there (RFC 9204 section 3.2.4), and later messages decoded to wrong fields, stayed blocked or
  closed the connection with `QPACK_DECOMPRESSION_FAILED`. The instructions now belong to the connection from the
  moment the inserts are made: they are queued without suspending and written by one writer of the session, and the
  caller only waits for that write (so a section still follows its own instructions).
- HTTP/3: a cancelled request sends its STOP_SENDING and its RESET_STREAM in one packet (RFC 9114 section 4.1.1:
  both directions of the stream are abandoned). `Http3Response.cancel`, a cancelled `request` call and the aborts the
  runtime decides itself handed the two frames to the transport one after the other, and each left in a packet of its
  own: a server acted on the STOP_SENDING (ended the exchange, answered with its own reset) before the reset arrived,
  and the loss of one of the packets left the request half-cancelled until a retransmission.
- WebTransport: a session whose peer sent WT_CLOSE_SESSION and closed the connection right after (Firefox does) ends
  with the capsule's code and reason also when the host is slow to read it. `closed` could complete as a lost connection
  (code 0, no reason, the connection's `H3_NO_ERROR` as the cause) with the capsule received and unread: once a
  connection is lost, readers of the peer's streams get one second to finish what arrived, and the session's capsule
  readers were cut by it when they had not run by then (a loaded host, a paused VM). They wait for nothing but the
  CONNECT stream's input, so they now read it to its end with no deadline.
- Ktor server: a HEAD or 304 response whose application set its own `Content-Length` carries that value alone, over
  HTTP/1.1, HTTP/2 and HTTP/3. Ktor's `Content-Length: 0` for the empty content went out next to it, a second, wrong
  value (RFC 9110 section 8.6: such a response MUST NOT carry a length other than the one the GET or the 200 would have);
  Kuicksilver's own HTTP/2 and HTTP/3 clients refused such a response as malformed.
- Ktor server, HTTP/3: a request body that sends no byte for `http3 { idleTimeout }` fails the handler's read, and the
  client gets `408 Request Timeout` when no response has started, as over HTTP/1.1 and HTTP/2. Before, the handler
  waited for as long as the client kept the connection. A slow upload that keeps moving is read in full.
- Ktor server, HTTP/3: a call the client abandoned (STOP_SENDING or a reset), or that the connection's end or the
  server's stop cancelled, ends with that cancellation as its failure (`requestEnded` reports it) and is logged at
  debug, as over HTTP/1.1 and HTTP/2; no error response is tried on its stream. HTTP/3 calls ran Ktor's own engine
  phase until now, where such a call ended as if it had succeeded, and where a handler's unread request body was read
  to its end after the response, however long the client took to send it.
- Ktor server, HTTP/1.1: a response is held to the Content-Length it declares, as an HTTP/2 or HTTP/3 one is (RFC 9110
  section 8.6: a sender MUST NOT forward a message with a Content-Length known to be incorrect). A writer
  (`respondBytesWriter(contentLength = …)`, `respondOutputStream`, a handler that copies an upstream body) that wrote
  fewer bytes than declared left the keep-alive connection open, and the client read the start of the next response as
  the rest of the body; with more bytes, the extra ones went out as the start of the next response. Now nothing past
  the declared length is sent, an end before it fails the response, and the connection is cut there (a reset, or a
  close when nothing of the response went out); the application gets Ktor's `BodyLengthIsTooSmall` or
  `BodyLengthIsTooLong`, as for a channel of the wrong length. A response whose Content-Length lines disagree (the
  application's own header next to the one Ktor adds for `respondBytes`) is not sent; lines that agree go out as one.
  After a response that failed, no later request of the connection is processed.
- Ktor server, HTTP/1.1: a request head has a limit on the number of its field lines, 100 by default, next to the limit
  on its bytes; a head with more gets `431 Request Header Fields Too Large` and the connection closes (RFC 9110 section
  5.4, RFC 6585 section 5). The limits are options now: `http1 { maxFieldLines }`, `http1 { maxRequestHeadSize }` (64 KiB
  as before; the HTTP/2 and HTTP/3 limits could be raised, this one could not) and `http1 { maxRequestLineSize }`
  (8 KiB, which is also the most), with the EngineMain keys `kuicksilver.http1.maxFieldLines`,
  `.maxRequestHeadSize` and `.maxRequestLineSize`. An application whose clients send more than 100
  field lines in a request raises `maxFieldLines`.
- Ktor server, HTTP/3: every final response carries `Date` unless the application set one, as over HTTP/1.1 and
  HTTP/2 (RFC 9110 section 6.6.1: an origin server with a clock MUST generate it in a 2xx, 3xx or 4xx response). Over
  HTTP/3 only applications with Ktor's DefaultHeaders plugin sent one; a plain `respondText`, routing's 404, a 304, the
  200 that opens a WebSocket or a WebTransport session went out without.
- Ktor client, WebSockets over TLS on HTTP/1.1 (`wss://`): a session's `close()` could wait for the whole close wait
  (5 s) although its Close frame had reached the server at once, and the session was then cut and its connection reset
  instead of closed in order. The engine waits for the Close to reach the kernel by comparing what the socket took
  since the upgrade with the TLS records written since, and the TLS session counted a record only after it had flushed
  it to the socket: when the server's `101` was read and the two counts were taken in between (the thread that sent
  the upgrade request held up for that moment, as on a loaded host with few cores), the socket's count started one
  record ahead and could never catch up with the other. The TLS session now counts a record before the socket gets it.
- Ktor client, the resumption backoff after `ServerConnectionIdChanged`: a call that found the resumed connection ended
  before the pool had marked its host could set up a resumable connection, whose full handshake then stored a session
  ticket during the backoff. A connection setup now takes a resumed connection that ended so for the mark itself.
- WebTransport: a writer whose stream the peer stopped (STOP_SENDING) fails with
  `WebTransportException.StreamStopped` and the peer's code. On a session with flow control the failure could be a plain
  `IOException` "WebTransport stream N: sending ended" instead, the code lost: the transport reported the final size of
  the stopped half (which takes the stream out of the session's credit and wakes its writer) before the stop itself, and
  a writer woken in between, on another thread, found the stream's output still open. The transport now reports the
  stop first (`ConnectionEvent.StopSendingReceived` precedes the `StreamFinalSize` it fixes), so when
  `QuicStream.sentFinalSize` completes for a reset or stopped half, `output.closedCause` already tells why. Nothing
  changes on the wire: the RESET_STREAM that answers the STOP_SENDING carried the peer's code before as well.
- QUIC: a write on a stream the peer has just stopped fails with `QuicException.StreamError.Stopped` and the peer's code
  also when it reaches the transport before the stop's event did (a flush waiting for a socket that takes no more, on
  sockets whose send can wait: the portable `DatagramIo`, a CONNECT-UDP tunnel). It failed with
  `StreamError.Reset(Initiator.Local)` and the connection's default code, a reset nobody had asked for, and the output
  kept that cause: over HTTP/3 and WebTransport the writer saw a reset in place of the peer's code.
- HTTP/3: a copy of an `Http3Exception` (`createCopy()`) now has the exception it was made from as its `cause`. A closed
  channel throws a copy of its reason for each failed read, write or flush, and coroutines re-create a failure for the
  stack of the coroutine that receives it (the JVM's debug mode), so the exception an application catches is seldom the
  one created where the failure was found: its stack trace had the receiving side only ("H3_NO_ERROR from Peer" and two
  frames), and now ends with "Caused by" and the place the connection's or the stream's end was found. Type, fields,
  message and suppressed exceptions of a copy are as before. Ktor client: a call that fails with such a copy throws its
  own copy of it, so `kuicksilverDiagnostics` still reaches the application through the coroutines' re-creation, and
  nothing is attached to the connection's shared failure.
- Ktor client: `localhost` and the names under it (`app.localhost`; a name with an empty label, `a..localhost`, is no
  domain name at all and fails the request on every platform, "… it has an empty label", RFC 1035 section 3.1) are answered by the engine with the loopback addresses, `::1` and `127.0.0.1`, and no longer asked from the system's resolver (RFC 6761 section 6.3). Android's hosts
  file has `localhost` for 127.0.0.1 only, so the IPv6 query the engine makes on its own (RFC 8305 section 3) went to the
  network's DNS server: a connection to `localhost` waited up to 50 ms for that answer and would have tried an address it
  named, and a refused one failed only once the answer was in, with `ConnectTimeoutException` when it took longer than
  the connect timeout. On the JVM, a resolver the application installed in the JDK (`InetAddressResolverProvider`,
  `jdk.net.hosts.file`) is no longer asked for these names either; a resolver of your own (`network { dns }`) still is.
- Ktor client (`network { httpsRecords }`, RFC 9460): the HTTPS records of `localhost` and the names under it
  (`_8443._https.localhost`) are answered "no records" without a query, by `HttpsRecordSource.System`,
  `ProtectedSystem` and `Exchange` alike (RFC 6761 section 6.3: negative responses for query types other than addresses,
  and no queries for localhost names to the configured DNS servers). They went to the system's resolver or the
  application's exchange.
- Kotlin/Native TCP (Apple, Linux): the last close of a socket whose connect never completed, which 0.3.0-rc1 moved
  off the selector's thread, no longer runs on `Dispatchers.IO`. On macOS and iOS with a network content filter each
  such close waits 1 s in the kernel, and the read and write loops of every socket ran on the 64 threads of
  `Dispatchers.IO` then: 64 connects given up at once (the parallel requests of a client whose connect timeout fires) held
  all of them, and no socket of the process read or wrote for that second. These closes now wait on up to 64 threads
  of their own. The descriptor they close is on the leak sentinel's record (`tcp.last-close`) until the system's close
  returned; it was on none between the socket's end and that close.
- Ktor engines (TLS 1.2, HTTP/2): the `GOAWAY` that answers a renegotiation attempt (RFC 9113 section 9.2.1, a connection
  error of type `PROTOCOL_ERROR`) is no longer lost to a connection reset. The TLS session stops reading at the attempt,
  so what the peer sent after it (a client's own alert, the rest of its handshake) stayed unread, and the socket closed
  over it right after `close_notify`: the kernel answers such a close with a reset, which can erase the `GOAWAY` before
  the peer read it (Windows discards received data on a reset). The close is now staged as RFC 9112 section 9.6
  describes: `close_notify` and the FIN, then the peer's rest is read and dropped until it closes (2 s and 256 KiB at
  most), then the socket closes.
- HTTP/2: the timer and the frame writer of a connection always wait when nothing is due. In some states of a
  connection one of them went on without a pause until the connection ended, and a connection that had ended
  gracefully in such a state was closed hard instead of in order behind its last frames. The stateful fuzz targets and
  the runtime's tests now check that both can sleep.
- HTTP/2: `http2Settings { settingsAckTimeout }` and `maxHeaderBlockTime` of `Duration.INFINITE` (or of centuries) mean
  no deadline. The deadline's sum overflowed: the connection ended with `SETTINGS_TIMEOUT` as soon as its SETTINGS were
  written, or kept a deadline that never moved while a field block was open (RFC 9113 section 6.5.3 leaves the time to
  the endpoint).
- HTTP/2 client: an invalid `PRIORITY` frame from the server on a request whose `HEADERS` were still queued (a frame of
  the wrong length, a stream that depends on itself) no longer makes the client send `RST_STREAM` for a stream the
  server has not seen, which RFC 9113 section 6.4 forbids and a conforming server answers by closing the connection
  with `PROTOCOL_ERROR`. It is a connection error with the frame's own code now, as on any idle stream, and the request
  is reported as not processed (`Http2Exception.notProcessed`), so it can be sent again.
- HTTP/2 flow control: received content is credited to the peer as the application reads it, 16 KiB ahead at most, not
  when the body's reader first takes it. One read used to credit everything a stream held, so a reader that took one
  byte and paused let the peer send a whole further window: a connection could hold a stream window (512 KiB by
  default) per paused body beyond its connection window (768 KiB). Content of a stream that fails before its message is
  complete (a reset by either side, a malformed message) is dropped at once instead of being held until the call ends.
- HTTP/2: an exception out of the library's own code or out of an engine callback in one of a connection's loops ends
  the connection as this side's error: `GOAWAY` `INTERNAL_ERROR`, and the calls fail with
  `Http2Exception.ConnectionClosed(code = INTERNAL_ERROR, byPeer = false)` and the exception as the cause. It was
  reported as a connection the peer or the network lost (`byPeer = true`), which a caller that repeats requests after a
  loss acts on; on the timer's coroutine it was an uncaught exception (a crash on Android, the end of the process on
  Kotlin/Native).
- HTTP/2: a stream this side reset is not reset a second time when the peer's own `RST_STREAM` crosses ours and more of
  its frames follow: they are discarded like every late frame on a stream we reset (RFC 9113 section 5.4.2: a
  `RST_STREAM` is the last frame an endpoint sends on a stream). The peer's reset used to make the core forget that it
  had reset the stream, and the next frame on it was answered with `RST_STREAM` `STREAM_CLOSED`.
- Ktor server, HTTP/2: a call cancelled before it answered (the server's stop past its grace period, a call the
  application cancelled) resets its stream with `CANCEL` (RFC 9113 section 7), as HTTP/3 resets it with
  `H3_REQUEST_CANCELLED`; it was reset with `INTERNAL_ERROR`, which now only a call that failed gets.
- Ktor server: a call whose response failed after it was committed (a streamed response the client cut, the
  application's failure mid-response) ends with that failure as the `cause` of `requestEnded`; it was reported as a
  success whenever the write failed before the connection's own end cancelled the call.
- Ktor server, HTTP/1.1: a client that goes away while its request's handler runs (it resets the connection, or ends a
  TLS session without close_notify) cancels the handlers of the connection, also when nothing reads the connection
  meanwhile (a handler that has not answered yet, a streamed response gone quiet, the connection's last request); such a
  handler used to run until the server stopped. A client's half-close after a complete request (a FIN, or close_notify
  over TLS) does not: RFC 9112 section 9.6 says it does not mean the client lost interest in the response.
- QUIC: a stream's half ends with the code of the call that ended it. A coroutine that met the end of the stream because
  of a `reset` or a `stopSending` and ended the stream itself could reach the connection first, and the peer got that
  code. When both halves end at once, each reports that end; when the peer or the connection ends the stream, what is
  written then fails with that end, not with a later one of the application's own. HTTP/3: a request reset by the
  server's application carries the application's code also when a response was being written then; now and then it was
  `H3_REQUEST_CANCELLED`, which for a client means that nothing failed on the server.
- HTTP/3: what was written to a stream before its peer stopped it counts as written. `CapsuleStream.close()` could fail
  though every capsule was with the transport, `sendInformational` though the interim response had gone out, and
  `openUni()` and `openBidi()` of a WebTransport session though the peer had the new stream, when the peer's STOP_SENDING
  came right after the last byte.
- Ktor server, HTTP/1.1: the answer to a malformed chunked request body is the engine's 400, whole, also when the handler
  answers the failure of its own read at that moment. Now and then such an answer was cut before its first byte went out,
  and the client got a closed connection without a response. A response that began before the body broke is cut as before,
  and one that was whole stays.
- Ktor server: a start that fails, and a stop, return once the TCP ports of the connectors are free, as they did for the
  HTTP/3 ports. The listening socket is closed on its selector's thread, so a server started again on the same port at
  once could fail with "Address already in use", mostly on Kotlin/Native. The wait is at most 5 s, then it is logged.
- TLS over TCP: closing a connection right after `TlsConnection.keyUpdate()`, or after the write that reached the
  automatic key update, sends the `KeyUpdate` and then `close_notify` (RFC 9846 section 6.1). OpenSSL refuses to close
  while such a message is queued, so the session failed, the peer got no `close_notify` and the transport was reset after
  a complete exchange. While a handshake message of the peer has arrived only in part, a close waits for its rest within
  the bound of `shutdown()` and then sends `close_notify` too.
- UDP on Linux and Apple: opening `::` on an explicit port that an IPv4 socket holds fails with the bind error
  (`KSL_E_BIND`), as on Windows and as documented. It opened an IPv6-only socket instead, with nothing to tell: a Ktor
  server on its default host started normally and answered no HTTP/3 over IPv4.
- TLS: an `ECHConfigList` of 1500 bytes or more is offered, from an HTTPS record, from `ech { configList }` or as the
  retry after a rejection (RFC 9849 section 6.1.6). OpenSSL reads no longer list, so every connection with one failed with
  `TlsException.Config` before it sent a ClientHello; it now gets as many whole configurations, in the list's order, as it
  reads.
- Kotlin/Native: a client that got a Retry with a zero-length Source Connection ID derives its new Initial keys (RFC 9001
  section 5.2) and goes on; the handshake ended there before.
- Kotlin/Native: `exportKeyingMaterial` with an empty context in TLS 1.2 gives the value RFC 5705 section 4 defines for an
  empty context, as on the JVM and as the peer computes it; it gave the value for no context.
- Linux: a DNS lookup whose resolver state cannot be set up (no file descriptor left) no longer closes descriptor 0 of the
  process, which can be a socket or a file of the application.
- JVM on Linux: the library loads on a glibc system that has its distribution's `musl` package installed. The loader took
  the presence of musl's dynamic loader for a musl system; it now looks at the C library the process runs on.
- JVM: Kuicksilver works in several class loaders of one JVM (two web applications, two IDE plugins, a redeployment whose
  old class loader still lives). The JVM binds a library file to one class loader, so every one after the first failed with
  "already loaded in another classloader"; each now loads a copy of its own, verified like the first.
- JVM: the native library stays mapped when the class loader that loaded it is collected (an undeployed application, an
  unloaded plugin), as documented. The JVM closed it, although OpenSSL's thread destructors in it were still registered
  with every thread that had used it and outlives the loader.
- Ktor client, system proxy settings, macOS and iOS: a PAC script that waits for DNS no longer holds up the lookups of
  other hosts, which could run out of their 5 seconds and connect directly: it runs again once the name is there, as in
  Chrome, and other scripts run meanwhile.
- Ktor client, macOS and iOS: a network change the engine sees (`network { networkId }`, `http3 { migration }`) forgets
  the PAC scripts of the last network and the downloads that failed there; a script WPAD found is kept for 5 minutes
  instead of 30 in any case. Each download of a script uses a connection of its own, and its request says so
  (`Connection: close`), so a connection left open to the last network's server is never used again. The name lookups
  of the last network are forgotten before its scripts, so a new download of a script asks for its host's address anew.
- Ktor client, macOS and iOS: a PAC or WPAD download that hangs for the lookup's whole 5 seconds is remembered as failed
  for a minute, as documented, so the following requests do not wait for it again; and an answer that is no script (a
  captive portal's page) counts as a failed download instead of being kept for 30 minutes, WPAD going on with its next
  candidate.
- Ktor client, macOS and iOS: `timeRange` in a PAC script reads its ranges as Firefox and Chrome do: `timeRange(8, 17)`
  includes the hour from 17:00, and a range with minutes that ends before it starts (`timeRange(22, 0, 6, 0)`) goes past
  midnight.
- Ktor client, macOS and iOS: every PAC script runs in a JavaScriptCore virtual machine of its own, also in an application
  whose Kotlin code is a dynamic framework, where they shared one, so one script could wait for another.
- Ktor client, macOS and iOS: `isPlainHostName` in a PAC script is false for an IPv6 address, as in Firefox; it was true,
  so a script that connects directly to plain host names did so for such an address too.
- Ktor client, macOS and iOS: a PAC script may declare a function named `dnsResolve`, `dnsResolveEx`, `myIpAddress` or
  `myIpAddressEx` itself, as in the browsers; such a script did not load, so the next proxy setting or a direct
  connection was used.
- Ktor client, macOS and iOS: a lookup that waits behind a PAC script which runs over its time limit is answered on the
  next thread, as one made after it, instead of failing with it.
- Ktor client, macOS and iOS: a PAC script that runs over its time limit is not run again until that run has ended, and
  scripts that never end on one network no longer keep the next network's from running (at most four threads are held by
  such scripts in all). Requests meanwhile use the next setting or a direct connection, which is not remembered for them.
  This needs no `networkId` or `migration`: the engine reads the host's own addresses.
- Ktor client, macOS and iOS: a PAC script, WPAD's or the settings' URL's, or that there was none, is kept only for the
  network it was fetched on, as the host's own addresses tell networks apart, also without `networkId` or `migration`;
  it was used on every next network for up to 30 minutes (WPAD's for 5). Networks that give the host the same addresses
  still share it.
- Ktor client, Windows (Kotlin/Native): when more than four hosts are looked up in a PAC or WPAD script at once, the
  others wait for their turn, within the same 5 seconds, instead of using the fixed proxy or a direct connection for 30
  seconds with a warning that the script failed.
- Ktor client: a `ProxyResolver` that throws a `CancellationException` of its own (a `withTimeout` inside it) fails the
  request with `ProxyException`, as a `Dns` that does so fails it; the caller's coroutine ended as if it had been
  cancelled. `HttpsRecordSource.ProtectedSystem` takes such an exception from its check as "not protected", as any other.
- Ktor client, JVM: a request to a host such as `my_service` (an underscore, a label that ends with `-`) works with the
  default `ProxyResolvers.System`; it failed with `URISyntaxException`.
- Ktor client: on an IPv6-only network with NAT64, IPv4 addresses are synthesized also when the host gave itself a
  link-local IPv4 address with a default route (RFC 8305 section 7).
- Kotlin/Native on Linux and Apple: a stopped server can listen on its port again at once. The listening socket sets
  `SO_REUSEADDR`, as on the JVM; before, the start failed with "Address already in use" for as long as
  the system remembered connections the server had closed first (30 s on macOS, 60 s on Linux). The address and port
  another socket listens on are still refused. On Apple systems that is the same address only: a listener on a wildcard
  address (`0.0.0.0`, `::`) and one on a specific address may hold one port side by side, where Linux refuses the second.
- Ktor server on Kotlin/Native and the JVM: accepting fails only for the listener's own failures. A connection that cannot
  be set up is closed at once, its descriptor with it, and the next one is accepted without a pause.
- Ktor engines on the JVM: an application packed into one jar with a version of its own in the manifest starts. The check
  of the Ktor version reads `Implementation-Version` only where `Implementation-Title` names the Ktor artifact; before, it
  took the application's version for Ktor's and refused to start unless `kuicksilver.ktor.versionCheck` was off.
- TCP sockets of the Ktor engines: a connection ends in order (a FIN) only when the application ended its output and all of
  it was sent; output that stopped any other way (a cancelled handler, a server stop whose grace period ended, a close
  whose bound dropped the rest) ends with a reset, on Kotlin/Native and the JVM alike. A body delimited by the
  connection's close counts as complete unless the connection reports an error (RFC 9112 section 8).
- Ktor engines on Kotlin/Native: a server or client may hold as many TCP connections as the system gives it descriptors.
  The engines wait on their sockets with a selector of their own over `poll` (`WSAPoll` on Windows), which takes a
  descriptor of any number. On macOS one connector or client engine waits on 10,239 sockets at most, and one past that
  fails alone. A selector that fails is logged on Kotlin/Native too, and a listener on it closes, as on the JVM.
- `TlsSocket`: when a write meets the connection's failure while the application is still behind with its reading, all the
  plaintext the session holds reaches the application before the failure, and the peer's `close_notify` among it still
  ends the stream cleanly. Only what the read channel itself had room for did. A write that fails with the connection
  reports that failure, never this side's end (`ConnectionEndedException.LocalClose`), whichever is seen first.
- Client, HTTP/2 and HTTP/3: the `content-length` of a 2xx to a CONNECT is ignored whatever it says, as RFC 9110 section
  9.3.6 requires; one that is no length, or several that differ, failed the tunnel (a WebSocket's handshake). The headers
  of a WebSocket session opened over HTTP/2 or HTTP/3 have none.
- Client, HTTP/2 and HTTP/3: a response whose status is three digits outside 100..599 is processed as a 500 described by
  those digits (`500 600`), as RFC 9110 section 15 says and as over HTTP/1.1; it failed the call as malformed. The answer to
  an Extended CONNECT over HTTP/3 is a `ConnectRejected` with status 500 whose message names them.
- HTTP/2 and HTTP/3: `:authority` and `host` follow RFC 3986 as the HTTP/1.1 `Host` does: a port may have any number of
  leading zeros (`example.com:000443`), an IPv6 literal that is no address (`[::::]`) makes the request malformed, and so
  does an IPv6 zone (RFC 9844 obsoletes RFC 6874).
- HTTP/2 and HTTP/3, client and server: a header or trailer value with characters outside ASCII is sent as UTF-8 and read as
  UTF-8, or as ISO-8859-1 when its octets are not that, as HTTP/1.1 already did (RFC 9110 section 5.5). Before, a
  character above U+00FF failed the request or the response, one from U+0080 to U+00FF went out as one ISO-8859-1 octet,
  and a peer's UTF-8 arrived as one character per octet.
- Ktor engines, client and server: a header field that does not match the grammar of RFC 9110 (a name that is no token, a
  value with DEL or another control character, a `Content-Length` that is not only digits), and a request method that is
  no token, is refused with `IllegalArgumentException` before anything goes out, over every version of HTTP (section 2.2,
  MUST NOT): the client's request fails, the server answers 500. Before, HTTP/1.1 sent it and the peer refused it.
- **HTTP over TLS 1.2 moves to a new connection before its keys run out** (RFC 9325 section 4.4, RFC 9113 section 6.8, RFC 9112
  section 9.6): TLS 1.2 cannot replace the keys of a connection, which may protect 2^24.5 records with AES-GCM. With an eighth
  of them left the HTTP/2 server and client send GOAWAY, the HTTP/1.1 server answers with `Connection: close` and the
  HTTP/1.1 client takes the connection out of its pool; the requests in flight finish. The client does the same when its
  TLS 1.2 session with an `https://` proxy comes to that point, whatever the connection carries. TLS 1.3 connections
  replace their keys (KeyUpdate) and go on.
- Ktor server, `EngineMain`: the library's system properties (`-Dkuicksilver.native.workdir`, `kuicksilver.native.path`,
  `kuicksilver.native.system`, `kuicksilver.ktor.versionCheck`) go with an `application.conf` among the application's
  resources, as they do with a file given by `-config` or an `application.yaml`. Ktor lays the JVM's system properties
  over a bundled file, and the start failed with "is not a Kuicksilver key". Written in the configuration itself, where
  nothing reads them, they are refused with a message that says where they belong.
- Ktor server: `tlsConnector { tls { reloadInterval } }` watches the files that connector inherits from an engine
  `tls { }` without an interval: `pemFiles`, `clientCaFile` and `ocspStaplingFile`. The option was accepted and nothing
  watched them, so the port kept the first certificate, client CA and OCSP response until a restart. The engine's other
  ports keep what the engine read. Whether an OCSP response the engine's block names is stapled is also logged when only
  a connector has the certificate for it, and an interval next to a cleared `identity`, which leaves nothing to watch, is
  refused.
- Ktor server: a connector on `host = "0.0.0.0"` serves IPv4 clients alone, over TCP and UDP and on every platform, as the
  guide says; so does Ktor's own `connector { }`, whose default host it is, and the fallback of a connector without a `host`
  where the host has no IPv6. Its HTTP/3 socket was dual-stack everywhere and its TCP socket on the JVM and Android, so IPv6
  clients reached a server bound to IPv4 (on Android their TCP connections are now closed as they are accepted). For both
  families leave `host` out of a `tlsConnector { }` or `plainConnector { }`, or set `"::"`. `QuicEndpoint.bind`,
  `Http3Endpoint.bind` and `DatagramIo.open` on `0.0.0.0` stay dual-stack.
- `loops` above 1 without a usable accelerated socket: the `UnsupportedOperationException` of `bind` (and the Ktor server's
  "HTTP/3 is not served" line) ends with the reason, and no line about a fallback to the portable socket is logged, which
  several loops do not have. An address that does not resolve is an `IOException`, as a port in use is.
- Ktor client: a server that answers HTTP_1_1_REQUIRED keeps its route on HTTP/1.1 for the documented time, 5 minutes
  after the first refusal, however many requests met that refusal. Each of them counted as a new one, so a refusal of a
  whole connection could keep the route on HTTP/1.1 for up to 2 days.
- Ktor client, HTTP/1.1, HTTP/2 and HTTP/3: an expectation other than `100-continue` in a request's `Expect` field is the
  application's own condition (RFC 9110 section 10.1.1). It goes out as given, with or without content, the content does
  not wait for it, and a 417 to it is the call's answer. The engine took every `Expect` value for `100-continue`: it held
  the content back and sent the request again without the condition. A request whose body is known to be empty when its
  head goes out no longer expects a 100.
- Ktor client, HTTP/2: once the response head arrived, an upload the server does not take on no longer ends the call after
  the socket timeout while the response goes on; the reads of the response decide, as over HTTP/1.1 and HTTP/3. In
  `kuicksilver-http2` the bound of `H2ClientStream.sendBody` ends with the final response head (a tunnel's stays).
- Ktor client, HTTP/2: a streamed request body (`setBody(ByteReadChannel)`, `File.readChannel()`) whose upload ends before
  the body does, on an early answer, a reset, a lost connection, a timeout or the call's end, has its channel cancelled, as
  over HTTP/1.1 and HTTP/3. A producer that waited for room in the channel stayed suspended, with its file open, and a
  `coroutineScope` around it and the call never completed.
- Ktor client, HTTP/1.1 and HTTP/2: a request body that ends with a `CancellationException` of its own (a `withTimeout` in
  its writer, a channel its producer cancelled) fails the call with an `IOException` that names the body and has the
  exception as its cause, as over HTTP/3. Over HTTP/2 the call ended with that `CancellationException`, as if the caller
  had been cancelled; over HTTP/1.1 it said only that the connection was closed. A call's own cancellation is unchanged, and
  so is a body of unknown length that is read before its request is sent, for a server not known to handle HTTP/1.1: it
  fails the call with an `IllegalStateException` that has the same cause.
- Ktor client, HTTPS records: a request the first HTTP/2 connection to an endpoint did not process goes on to the next
  endpoint also when the connection of its repeat cannot be set up (refused, lost, timed out, no HTTP/2 preface), whatever
  its method, as docs/spec/endpoint-selection.md says. The call failed, although nothing of the request had been sent.
  The same holds for a request whose HEADERS had not left when the wait for the server's HTTP/2 preface ended, and in
  `kuicksilver-http2` `H2ClientStream.cancel` before the HEADERS left fails the stream with `notProcessed` true.
- HTTP/2 client: responses the application has not read yet leave the connection's other responses their credit, until they
  hold `maxConnectionWindow` (15 MiB) together. Each response still stops at its own stream window, and a server's
  connection window follows its application's reading as before.
- QUIC and HTTP/3 client: streams the application has not read yet leave the connection's other streams their credit, until
  they hold `quic { flowControl { maxConnectionWindow } }` (15 MiB) together. With the default windows two unread
  responses of 512 KiB or more held up every other request on the connection. Each stream still stops at its own window,
  and a server's connection window follows its application's reading as before.
- QUIC over the accelerated socket: single datagrams the system refuses to send (a firewall, a missing route, a local address
  that left the host, a size above the MTU the system knows) count in `datagramsDroppedSocket` of the connection and the
  endpoint and no longer in `EndpointStats.datagramsSent`, and a refusal for another reason than the size is logged
  at `Warn` with its errno, each errno once per socket and at most eight per socket. They were counted as sent, so nothing told them from loss in the network. Loss
  recovery and congestion control treat them as before.
- QUIC server on a wildcard address: a connection whose first datagram came without a known destination address takes the
  address from the first packet that decrypts and has one, and answers from it from then on, a PATH_CHALLENGE in that packet
  included (RFC 9000 section 8.2.2). It stayed on the route's choice of source, which on a host with several addresses can be
  one the client does not take answers from. A known address never changes.
- QUIC server with a preferred address: after a client's move there, `PathInfo.localAddress` and `QuicPath.localAddress` of that path
  name the preferred address, not the original one.
- CONNECT-UDP proxy on a server with a preferred address: `refuseOwnAddresses` (RFC 9298 section 7) refuses the preferred
  addresses of both families as targets, whether the client moved there or not, together with the address the connection was
  opened on. The proxy let them through.
- QUIC server on macOS and iOS: a wildcard socket knows every IPv4 address of the host as one to answer from. It kept the
  first 16, and a datagram to a later one was answered from the route's choice of source.
- QUIC client: `connect` to an IPv6 link-local address (`fe80::/10`) on the accelerated socket, whose addresses carry no zone,
  fails at once with `QuicException.ConnectionLost.NoViablePath` that says why, not at the handshake timeout. A server counts
  the datagrams it drops from such addresses in `EndpointStats.datagramsDroppedStateless`.
- Ktor server on the JVM and Android: a server stopped without grace could, rarely, take another 5 s to end (`start(wait = true)`
  returned that much later), though its listeners and connections were closed. ktor-network's selector can close without an
  answer to a wait that is just being queued, and the release of a TCP listener waits on it. It now asks again, and a closed
  selector refuses at once.
- Ktor server on the JVM and Android: a stop that met its closing TCP selector could return a moment before the listener's port
  was free, as the selector's end was taken for the end of the release.

### Security

- Ktor server over HTTP/1.1: a request is for its request-target, whatever its Host field says (RFC 9112 sections 3.2.2
  and 3.3). A CONNECT is judged by the authority it names, with or without a Host field, and so is an absolute-form target
  of any scheme (before, only `http` and `https`): the 421 check, the replay check and the application's
  `call.request.local` host, port and uri use the same authority. An absolute URI that names no host (`urn:x`) gets 421,
  `http:/x`, and `ws` and `wss` targets with userinfo or without a host, get 400, and `wss` over a plain connection gets
  421 as `https` does.
- TLS and Ktor client: `HostName.normalize` writes an IPv6 address in the text RFC 5952 recommends (`[2001:DB8:0::1]` is
  `2001:db8::1`; an IPv4-mapped address stays an IPv6 one), so `TrustConfig.Tofu`, cached TLS sessions and a verifier's
  `serverName` know an address by one name however a URL spells it. A key a `TofuStore` has under another usual
  spelling of the address, `2001:0db8::1` among them, is found and then stored under that name; see `TofuStore` for the
  forms that are not.
- Ktor client: an IPv6 zone in a URL (`[fe80::1%25en0]`) may hold only ASCII letters, digits, `-`, `.`, `_` and
  `~`, also where it is percent-encoded; any other character is refused with an `IOException` before a route is chosen.
  This is the engine's own restriction (RFC 6874 let a zone have any, encoded). An interface whose name has another one, a
  space for example, is reached by its number: `[fe80::1%254]` for number 4.
  `FileAltSvcStore` writes only records it would read back, so an origin with a zone is kept in memory only, and reads
  nothing after an origin with a zone in a file an earlier version wrote.
- TLS servers with an `sniSelector`: `ClientHelloInfo.serverName` is the client's server name in lower case and without a
  final dot (RFC 6066 section 3: "DNS hostnames are case-insensitive"), over TCP and QUIC, so the settings a selector gives
  a name, a client certificate included, apply however the client spells it. The check that answers 421 to a request for
  another name compares the same text, session tickets are bound to it, and the check covers an HTTP/1.1 `CONNECT`. A
  selector whose `else` branch answers `null` was not affected.
- Explicit session ticket keys and QUIC-LB keys: a key that has 16 zero bytes in a row at a multiple of 16 (a ticket
  key's name, or either half of its AES or HMAC key; the whole of a QUIC-LB key) is refused when the configuration
  is built (`TlsException.Config` from `SessionTicketConfig`, `IllegalArgumentException` from `newLoadBalancerKey`), as is a
  `QuicLbNonceReservation.secret()` of 16 zero bytes. Both constructors zero the array they are given, so an array given twice was
  such a key. Share one `SessionTicketConfig` between servers and connectors, or read the key again for each.
- Ktor client (breaking): a host's `tls { ech { configLists } }` entry now goes before the `ech` parameter of its HTTPS records,
  over TCP and QUIC, to every endpoint and `Alt-Svc` alternative, for WebSockets and WebTransport sessions, through proxies and in
  0-RTT. Before, a record's went first, so whoever forged an unprotected DNS answer could put in a key of its own and read
  the server name the entry was there to hide. If your entry is outdated, a server that still has a certificate for its
  `public_name` answers with its current configurations, which costs one more connection; without that certificate the
  connection fails, where a record's `ech` used to make up for it. Update such an entry, or remove it to use the records.
- Ktor client: a `tls { ech { configLists } }` key that no request's host can equal (a port, a URL, a wildcard, a space, an
  empty key, a Unicode name instead of its A-label) fails the engine's creation with an `IllegalArgumentException` that
  names the key and the reason. The keys and lists of `proxies { tls { ech { configLists } } }` are checked the same way.
- Ktor client: an IP address as a `tls { ech { configLists } }` key fails the engine's creation too, also in `proxies { }`:
  ECH hides a host name, and a connection to an address names none. Before, requests to that address failed, or
  went without ECH when they spelled it another way. A host given as an address needs no entry and works as before.
- Ktor client: connection coalescing over HTTP/3 tells the certificate verifier that a host's name is hidden also when its
  ECH configuration comes from its HTTPS record, as over TCP, so the platform's verifier makes no network request about it
  (RFC 9849 section 10.7). The check of the connection's own origin counts its `configLists` entry in the same way,
  and no longer the ECH of the other host, over TCP too: a verifier kept from the network for that reason could refuse the
  origin's own certificate, and the connection was closed to new requests with a warning in the log.
- Ktor client: when one of an origin's HTTPS records has an `ech` parameter this client can use, an endpoint whose `ech` it
  cannot use is not connected to, unless `tls { ech { configLists } }` has an entry for the host; nor is such an `Alt-Svc`
  alternative of an origin whose every endpoint has `ech`. The usable one counts also when its record is for a protocol the
  request does not use, `h2` for `H3Only` or a WebTransport session. Records without any usable `ech` are used as before,
  and records of which none fits the request's protocols are as none, whatever `ech` they have (RFC 9460 section 8).
- Ktor client: the HTTPS records of an origin and those of its cached `Alt-Svc` alternative are used each as they are
  answered: when the connect timeout ends the wait for one of them, the other's stay in use, with their `ech` parameters,
  and a request over a secure source (`Exchange(secure = true)`) goes on when the origin's records resolved.
- Ktor client: a connection whose ECH was rejected with retry configurations is retried with them also when the other side
  of the race was told that ECH is off (RFC 9849 section 6.1.6).
- Ktor client: a server that turns ECH off does so for its own endpoint only. The request's connections to another one (the
  next HTTPS record's, or the origin after an `Alt-Svc` alternative) offer the host's ECH configuration again.
- HTTP/2, both engines: the memory behind content the application has not read yet follows its size, at most about twice
  the bytes, whatever the size of the DATA frames it came in: small frames are gathered in arrays of up to 4 KiB.
- HTTP/2, both engines: one SETTINGS frame holds at most 32 parameters, nghttp2's limit, checked on the frame's header
  before anything of it is buffered; more end the connection with ENHANCE_YOUR_CALM (RFC 9113 section 10.5), so the
  work of a SETTINGS frame is bounded whatever `maxFrameSize` allows.
- QUIC and HTTP/3 servers with explicit session ticket keys (`SessionTicketConfig(keys = ...)`) accept no 0-RTT in the
  first 20 seconds after the process's first endpoint with 0-RTT started, as RFC 9846 section 8.2 asks of a freshly
  started server; the handshakes go on in 1-RTT. Servers with the default, generated keys accept it from the start.
- TLS over TCP: a write that has to wait for the rest of a handshake message the peer sent in several records (RFC 9846
  section 5.1) waits for it without doing any work meanwhile, goes out once it came, and fails with the connection when
  the peer's side ends before it.
- Ktor client: a URL host with a character no host name has (RFC 3986 section 3.2.2: a control character, a space, a URI
  delimiter such as `/` or `@`), which only a `Url` built from parts can hold, fails the request with an `IOException`
  before any connection, so a proxy is given exactly the host the proxy rules judged (RFC 9112 section 3.2).
- CONNECT-UDP proxy: open tunnels hold no thread each. Their sockets wait for datagrams together, one thread for 512 of
  them, outside the 64 threads of `Dispatchers.IO` (which the Ktor engine runs its calls on). The accelerated socket's `receive` gives its thread back between waits to a caller on
  `Dispatchers.IO` too.
- CONNECT-UDP proxy, Linux and Android: the source address a tunnel compares with its target (RFC 9298 section 3.1) is
  read by the receiving thread alone, from a table of addresses that ICMP reports taken on another thread do not touch.
- CONNECT-UDP, proxy and client tunnel: a tunnel's request stream ends within the close timeout (`closeTimeout` of
  `connectUdp`, five seconds at the proxy): when its queued capsules and the FIN were not all sent in that time, they are
  dropped and the stream is reset and stopped with `H3_CONNECT_ERROR`, as `UdpTunnel.close` documents (RFC 9298 section
  3.1). A proxy's tunnel counts toward `maxTunnels` until then.
- WebTransport: closing a session resets its CONNECT stream with `WT_SESSION_GONE` when the close capsule and the FIN were
  not both sent within the close timeout (five seconds).
- CONNECT-UDP proxy: `UdpTargetFilter.excluding` refuses an excluded IPv4 address also in the IPv6 forms that are
  delivered to it (NAT64 `64:ff9b::/96` and 6to4 `2002::/16`), as `PublicOnly` and `refuseOwnAddresses` judge them; an
  IPv4-mapped prefix (`::ffff:192.0.2.0/120`) given to `excluding` or `addresses` is its IPv4 prefix.
- Release privacy scan (`tools/check/build-paths.py`): it now also reads UTF-16 LE and BE strings, the members of gzip,
  bzip2, xz, tar and static archives and what those containers hold outside their members (a zip's comment and extra
  fields, gzip and pax headers), and the base64 payload of the provenance bundle, and fails on an e-mail address off an
  explicit allowlist, on a checkout fragment without its home (a worktree, an IDE's projects directory, an agent's working directory)
  and on a compressed debug section (`.zdebug_*`, `SHF_COMPRESSED`), whose strings it cannot search. Nothing in the
  publication of 0.3.0-SNAPSHOT matched.
- QUIC: the congestion controllers of a connection's removed paths are bounded: a controller outlives its path only
  while its packets may still be acknowledged, at most four of them (with the four paths, at most eight referenced at
  all), and past that the oldest one's packets leave the in-flight accounting without a congestion signal and their
  frames are sent again on the active path (RFC 9002 sections 6.4 and 7). Before, a peer that used many addresses kept
  a controller, and the work of each loss detection, per address for as long as the packets sent there stayed
  unacknowledged. qlog writes such packets as `packet_lost` with the reason `path_abandoned`.
- QUIC: a server makes paths for new client addresses from a budget: four at once, then one per second, the last one
  only once nothing arrived on the active path for a PTO (so copies of the client's packets raced from other sources
  cannot hold up a real move); the first path on its preferred address has its own. A packet from a new address beyond
  that is dropped before its frames and not acknowledged, so a genuine copy that follows is still processed; it costs
  no glitch token and never closes the connection (RFC 9000 sections 9.3, 21.1.3.2 and 21.9). qlog writes it as
  `packet_dropped` "rejected" with the reason `migration_rate`.
- Ktor client: with `network { httpsRecords }`, an https request that goes over TCP alone, in every discovery mode
  (`http3 { enabled = false }` or the `http3 { allowed }` kill switch) now resolves the origin's HTTPS records first and
  connects to their TCP endpoints, as RFC 9460 section 3 has it; with ECH from the records no ClientHello goes out
  before that resolution (RFC 9848 section 5.3, MUST), and an origin whose every endpoint has `ech` is never reached
  without it (section 5.1). Before, these requests went to the origin's addresses without asking for the records, so its
  name went out in clear SNI. A `networkId` that throws now fails such a request, as it fails the HTTP/3 ones: the
  cached records may belong to another network (RFC 9460 section 12).
- Ktor client: with `network { httpsRecords }`, `Preferred`, `H3Only`, the hosts in `http3 { hints }` and WebTransport
  sessions now resolve the origin's HTTPS records before their first ClientHello, as `Auto` does (RFC 9848 section
  5.3, MUST, with ECH from the records). `Preferred` and the hints try the records' endpoints and then race HTTP/3 to
  the origin; `H3Only` and WebTransport try the endpoints with `h3` over QUIC and then the origin; an origin whose
  every endpoint has `ech` is never reached without it (section 5.1). Before, these modes asked for no records and
  sent the origin's name in clear SNI. So `Preferred` with records that list TCP endpoints only goes over TCP to them,
  and races HTTP/3 to the origin only once every endpoint failed. The records' resolution and the endpoints share
  twice `connectTimeout`, each endpoint at most one, and the origin after them gets one of its own (RFC 9460 section
  3), for a request and a WebTransport session alike: at most twice `connectTimeout` plus the origin's setups, which
  depend on the mode (up to five times for `Auto` and `H3Only`, ten for `Preferred`, none for an SVCB-reliant origin,
  and once for all of a WebTransport session's connections plus ten seconds each for SETTINGS and the CONNECT per try;
  endpoint selection, Budgets).
- Ktor client: through the origin's HTTPS records, a request that went out over HTTP/3 and lost its connection before
  the response is sent to the next endpoint at most once per call, and only when it is idempotent with a body that can
  be sent again (RFC 9110 section 9.2.2: "A client SHOULD NOT automatically retry a failed automatic retry"). A second
  such failure, at a later endpoint or in HTTP/3's fallback to TCP at the origin, is the call's. Before, a GET reached
  every endpoint and then the origin, up to 33 sends of a request each server may have processed. The repeat counts in
  `ProtocolDiagnostics.attempts` and emits the `retry` event (`fallback` when it goes from HTTP/3 to TCP).
- Ktor client: at a dual endpoint of the HTTPS records, a request whose HTTP/3 was refused and whose fallback to TCP
  could not connect goes on to the next endpoint and then the origin (RFC 9460 section 3), as when the race's own TCP
  side fails. Before, the fallback's connect failure was the call's, although the request had not been sent.
- Ktor client: with `network { httpsRecords }`, an endpoint's attempt has one deadline for all its setups, ct or what
  is left of the records phase: its HTTP/3 race, the fallback to TCP and the repeats on a new connection, where each
  got a connect timeout of its own before. The resolution waits within the phase and at most the call's connect
  timeout (`HttpTimeout`'s `connectTimeoutMillis`), not the engine's: a call with 1 s and an engine with 6 s waited
  6 s for a lookup that never answered. An endpoint whose setup timed out with less than ct left is no longer marked
  broken: the timeout is the budget's.
- Ktor client: with `network { httpsRecords }` and a cached Alt-Svc alternative whose TCP side is TCP to the origin
  (the records have no TCP endpoint), a failed alternative no longer leaves the call without the origin: TCP to the
  origin is tried after the records phase with a connect timeout of its own (RFC 9460 section 3). Before, an HTTP/3
  side that spent the alternative's connect timeout left its TCP side 1 ms, and the call failed with that timeout.
- Ktor client: a WebTransport session's new main connection, after one that ended as the session joined it, gets what
  the session's connect deadline has left instead of a full connect timeout of its own.
- Ktor client: with `network { httpsRecords }`, an HTTP/2 endpoint that still refuses the request after the pool's
  repeats (REFUSED_STREAM, GOAWAY above its stream) is followed by the next endpoint, as over HTTP/3; the call failed.
- Ktor client: an endpoint's attempt counts as cut short by the records phase (and its timeout marks nothing) only when
  it got at least 50 ms less than the connect timeout; the few ms of overhead after an endpoint that spent its full
  connect timeout no longer keep the next endpoint's own timeout from marking it.
- Ktor client: an HTTP/2 connection's wait for the server's preface and its health PING are bounded by the connection's
  connect timeout, not by what a capped endpoint attempt had left: a pooled connection no longer pays for one call's cap.
  The capped call itself still gives up when its own budget ends.
- Ktor client: an HTTPS record lookup now runs up to 30 s whatever the engine's `connectTimeout`; each request waits for
  it at most its own connect timeout. A request with a longer `HttpTimeout` connect timeout than the engine's lost
  records (or, over a protected source, failed) that came within its own wait.
- Ktor client: with `network { httpsRecords }` and no HTTPS endpoint, a 421 from a cached Alt-Svc alternative now sends
  the request to the origin over TCP (RFC 7838 section 6); it failed with "no endpoint of the HTTPS records could be
  reached".
- Docs: the worst case of a call's connection setup (docs/spec/endpoint-selection.md, Budgets) counts the new connection
  after a first-contact probe the server closed (Auto up to 6 × ct, Preferred up to 12 × ct) and the ECH-off retry after
  a securely disabled retry (H3Only up to 6 × ct).
- Ktor client: HTTPS records through a proxy (RFC 9460 section 3.2). Through a proxy that takes names (HTTP CONNECT,
  plain or over TLS, `socks5h`, CONNECT-UDP) and with a `network { httpsRecords }` exchange marked private (the new `Exchange(private = true)`:
  DNS over HTTPS or TLS to a resolver the application trusts), the origin's records are now used: the lowest SvcPriority compatible
  with the client and the proxy, the endpoint's TargetName and port given to the proxy (the CONNECT, the SOCKS5
  destination, the CONNECT-UDP target), no A or AAAA lookups of the engine's own, the origin after the endpoints, and an
  `http` request upgraded to `https` (section 9.5). With any other source (the system resolver, `ProtectedSystem`, an exchange
  that is only `secure`: DNSSEC is integrity, not privacy), or through `socks5`, no records are looked up through a
  proxy, as before.
- Ktor client: every connect timeout of a call names the value the call was given, its connect timeout or the budget an
  HTTPS record endpoint's attempt was cut to, through one formatter: a name lookup, an HTTP/2 preface wait, a health
  check, a WebTransport extra connection and a WebSocket's connect no longer name what was left as the timeout fired
  (`connect_timeout=1 ms`), and an HTTP/2 preface miss under a cut budget names that budget.
- Ktor client, HTTP/3: the looks of a request for a connection, when the one it found ended before the request was
  counted on it, are one setup of the call: those after the first get what the first one's connect timeout has left.
  Before, each look got a connect timeout of its own, and a server that ended each connection just under it made the
  call take up to four times its connect timeout.
- Ktor client: a connection that retried with a server's ECH retry configurations and was rejected again without any
  (ECH securely disabled) now gets its retry with ECH off, as RFC 9849 section 6.1.6 asks; before, the request failed.
  Retry configurations given to such a retry are still never taken.
- Ktor client: the same holds for a 0-RTT request whose ECH rejection reached it on a connection that offered the retry
  configurations: it goes once more with ECH off when ECH was securely disabled, and never on a third connection that
  offers the same configurations. Before, it failed, or (when the connection's end was seen first) went again with them.
  That holds for every request on such a connection: the connection's entry keeps what it offered, from before the
  setup releases the requests that waited for it (RFC 9849 section 6.1.6, "SHOULD NOT accept retry_config in response
  to a connection initiated in response to a retry_config"). Before,
  the first request to ask took the mark away, and a second 0-RTT request on the connection took the new retry
  configurations onto a third connection; the pool kept the marks of up to 64 ended connections, now only those of
  connections being set up.
- Ktor client: a WebTransport session no longer sends its CONNECT again on another connection once it may have gone
  out (a connection that ended after its HEADERS, such as a server that crashed on it): CONNECT is not idempotent (RFC
  9110 section 9.2.2). It still moves to another connection when the one it joined ended before the CONNECT went out;
  HTTP/3's `webTransport` then throws `RequestNotProcessed` with `neverSent`.
- Ktor client: a call that finds another call's HTTP/3 setup under way (the pool's connection, or a WebTransport
  session's extra connection) never starts a second setup while that one is alive. It waits for the setup's result no
  longer than its own connect budget and then fails as its own connect timeout, naming the ct it was given; the setup's
  failure is its failure, not tried again. Only when the opener abandoned the setup (it was cancelled) does the call set
  up one of its own, within what its own budget has left. Before, a joiner of a timed-out setup started a second setup
  with a full connect timeout (a call to a dead origin took up to about 2 x ct, and the dead address got two setups),
  a joiner of an abandoned one started it with a full ct, and a capped joiner waited until the opener's setup ended.
- Ktor client: a call that takes the timeout of a setup it joined now gets it as its own connect timeout, naming its own
  ct (the setup's in the cause), and a setup whose budget was capped (an HTTPS record endpoint's attempt late in its
  phase) passes the cap on with its failure: the joiner marks the alternative broken no more than the opener would.
  Before, the joiner's message named the other call's budget, and an uncapped joiner marked the endpoint broken.
- Ktor client: the same rule over TCP: a request waiting for another request's HTTP/2 dial to the route (one at a time,
  RFC 9113 section 9.1) takes that dial's failure, one that ends right as the request is refused included, a timeout as
  its own connect timeout naming its own ct, and dials itself only when the dialer was cancelled (`cancel()`, its
  request timeout, or the application's own `withTimeout` around the call), within what its own budget has left.
  Before, each waiting request dialled in turn after a failed dial, so a dead address got a chain of connections.
- Ktor client: at most one automatic repeat of a request that went out, per call, now holds in the pools too (RFC 9110
  section 9.2.2): the HTTP/1.1 retry on a pooled connection the server closed, and an HTTP/2 HTTP_1_1_REQUIRED after the
  request may have been processed, no longer send it a third time after HTTP/3's fallback or an endpoint's repeat.
- Ktor client: with `network { httpsRecords }`, an endpoint whose TCP connection comes up but whose server never sends
  its HTTP/2 preface within the endpoint's budget (RFC 9113 section 3.4) is left for the next endpoint, then the origin,
  for an idempotent request whose body can be sent again, once per call (RFC 9110 section 9.2.2). Before, the call
  failed with a connect timeout; a TCP connection set up as an endpoint's budget ran out met this on a loaded host.
- Ktor client: an HTTP/2 connection whose TCP and TLS setup used up the connect timeout, so that the wait for the server's
  preface ended before the request got its stream, is a setup that timed out: the call fails with its connect timeout
  after one connection, and with `network { httpsRecords }` the next endpoint is tried, for any method and without
  counting a repeat, since nothing was sent (RFC 9113 section 8.7). Before, the pool repeated the request up to twice on
  new connections with a connect timeout each, then failed with SETTINGS_TIMEOUT (or an `IOException` about a server that
  took no request); at an endpoint of the records that repeat had nothing left of the endpoint's budget, so it emitted a
  `retry` and failed the call without trying the endpoints after it.
- Ktor client: an HTTP/2 connection that does not send its SETTINGS preface in time fails the call with the call's
  own connect timeout in its message, not the value the connection was opened with by an earlier call.
- Ktor client: a WebSocket through an HTTPS record's endpoint that it can reach over QUIC alone (`H3Only`, or a
  `no-default-alpn` `alpn=h3` record in any mode) opens that endpoint's QUIC connection and goes over HTTP/3 when its
  SETTINGS allow Extended CONNECT (RFC 9220); an endpoint whose SETTINGS do not is followed by the next one (RFC 9460
  section 3). Before, such an endpoint was skipped unless a pooled connection already allowed Extended CONNECT, so an
  ECH-reliant origin failed every first WebSocket without a connection attempt. When no endpoint can carry the request at
  all, the error says so instead of "could be reached".
- Ktor client: one failure of an HTTPS record's endpoint reached over QUIC alone no longer marks it broken on its own:
  it is marked only once another way served the same call (the next endpoint or the origin: HTTP/3 failed where
  another path worked), and never for a TargetName that did not resolve, a refused or unprocessed request, one
  stream's error, a close after GOAWAY or a key that is the origin's own (RFC 7838 section 2.4; RFC 9114 sections
  4.1.1 and 5.2). Before, that one failure blocked every `H3Only` request to an ECH-reliant origin for 5 minutes,
  doubling up to 2 days, without a ClientHello. A marked endpoint is now tried last when the request has no other way
  (every endpoint has `ech`; the origin over HTTP/3 is one in `H3Only`), and a pooled connection to it is used first.
- Ktor client: a TCP connection to an HTTPS record's endpoint that fails names the endpoint's TargetName ("alt.example
  resolved to no address"), not the origin's name, which was never looked up for it.
- Ktor client: with `network { httpsRecords }` and HTTP/3 off (`http3 { enabled = false }` or the kill switch), an HTTPS
  record whose every ALPN needs QUIC is ignored, as RFC 9460 section 8 has it for a record no connection can be made to:
  it no longer makes the request SVCB-optional (an origin whose only usable endpoints have `ech` is no longer reached
  without ECH, RFC 9848 section 5.1) nor fails a request that has no usable record (it goes to the origin, section 3),
  and it no longer turns an `http://` request into a redirect to `https://` (section 9.5).
- Kotlin/Native: a host name with a NUL character is not looked up, as on the JVM; cipher and group lists, a name to verify
  and an HKDF label with one are refused.
- Linux: an HTTPS-record lookup keeps its time limit over TCP as well (a truncated answer asked again, or `options use-vc`
  in resolv.conf), so it always gives its place among the lookups running at once back.

## [0.3.0-rc1] - 2026-12-09

### Highlights

- **HTTP/2 over TLS** in both Ktor engines, on by default: [client](docs/guide/client.md#http2-on-the-client),
  [server](docs/guide/server.md#http2-on-the-server).
- **HTTP/3 can be turned off without a new build or a restart**: in the
  [client](docs/guide/client-http3.md#turning-http3-off-remotely) by your own remote configuration, on the
  [server](docs/guide/server.md#turning-http3-off-on-the-server) at run time.
- **Downloads can carry on across a switch of networks**, such as Wi-Fi to mobile: HTTP/3 connections of the Ktor client
  follow the device's network ([connection migration](docs/guide/client-http3.md#connection-migration); off by default,
  experimental).
- **Proxies**: the client follows the system's proxy settings by default, and speaks SOCKS5 and TLS to a proxy
  ([proxies](docs/guide/client-proxies.md#proxies)).
- **Certificates**: a server takes renewed ones [without a restart](docs/guide/engine-tls.md#certificate-rotation), a
  client can [pin them per host](docs/guide/engine-tls.md#certificate-pinning).
- **WebTransport and Encrypted Client Hello** in the Ktor client and server, both experimental:
  [WebTransport](docs/guide/realtime.md#webtransport-over-http3-experimental),
  [ECH](docs/guide/engine-tls.md#encrypted-client-hello-experimental).
- **One QUIC connection moves about 7 times the bytes** over loopback, 29 to 213 MiB/s on the JVM
  ([benchmarks](docs/benchmarks.md#one-connection-over-loopback-2026-11-08)). The bundled OpenSSL went from 3.5.9 to 4.1.1.
- **Breaking**: the options are grouped in blocks ([what to change](docs/guide/configuration.md#migrating-from-02x)). New
  defaults in the client: a socket timeout of 10 seconds, and TLS 1.2 offered next to TLS 1.3 over TCP.

### Added

- Ktor client: certificate pins per host, `engine { tls { pins { add("api.example.com", pin, backupPin) } } }`
  (`HostPinsConfig`, stable, 🔒), the form of OkHttp's `CertificatePinner`: the same patterns (a host, `*.` for one label,
  `**.` for any number, none included; IP literals), matched against the request URL's host keyed as the TLS layer's
  reference identifier (without case, spaces around it or one trailing dot), the same `sha256/<base64>` text. Patterns
  are ASCII (an IDN as its `xn--` A-labels, checked to round-trip) under the TLS layer's name rules; with pins configured,
  a host the TLS layer cannot take as a name fails with `TlsException.Config` instead of going unpinned. A host's pins are those of every pattern that matches it,
  checked as `TrustConfig.Pinned(pins, scope, base = trust)` on each of its connections (HTTP/3, HTTP/2, HTTP/1.1, an
  `Alt-Svc` alternative, the origin's TLS inside a proxy tunnel); `scope` is `PinScope.Leaf` by default,
  `AnyInValidatedChain` for OkHttp's rule. Connection coalescing joins two hosts only when their pins are equal. Refused
  when the engine is created: together with `trust = TrustConfig.Pinned(…)` (two sources of pins), and on `Tofu` or
  `Custom`; `add` refuses a bad pattern, `sha1/` pins and no pin. `proxies { tls { pins { } } }` pins the proxy's own host;
  the engine's pins never reach the proxy hop. `VerifyReason.PinMismatch` gains `host`, the normalized host whose pins failed (its
  one-argument constructor stays), and its
  message names it next to the chain's pins: `PinMismatch(host=api.example.com, chain=[sha256/…])`.
- TLS: `TrustConfig.fromPem(text)` and `TrustConfig.fromPemFile(path)` (stable), an `AnchoredCa` of a PEM's certificates
  for "trust my own CA". The file is read as the server's PEM files are (at most 1 MiB, a private key refused before any
  `String` of it is made); a text or file without a certificate, with a private key or with an encrypted block is refused
  with a message that says which. The CA replaces the platform's roots. The quickstart and the guides use it instead of
  `AnchoredCa(Certificate.parsePem(File(…).readText()))`. The secret-file reader moved from the server into
  `kuicksilver-tls` to be shared.

- Ktor client: one log line per origin, at `observability { protocolChoiceLogLevel }` (`Info` by default), when the
  origin's response advertised no HTTP/3 alternative (none usable in the store once its `Alt-Svc` was read): `kuicksilver: https://example.com: no usable HTTP/3 alternative, using
  HTTP/2.0`. The per-call line of such calls stays at `Debug`, so the most common reason for "why not HTTP/3", a server
  that sends no `Alt-Svc`, was silent at `Info` until now. Once per origin per client (host names compared without case), from a bounded memory of
  1024 origins that forgets the least recently seen.
- Documentation for newcomers: a one-screen [quickstart](docs/guide/quickstart.md) (the dependencies, a client that
  names its engine, a server from PEM files with a local test certificate and the PKCS#8 key it needs, the defaults);
  [migrating from OkHttp and Retrofit](docs/guide/migrating-from-okhttp.md) and [from another Ktor
  engine](docs/guide/migrating-ktor-engines.md); one page on [0-RTT](docs/guide/zero-rtt.md). The Ktor engine guide is
  split into task pages (the client, HTTP/3 in the client, proxies, the server, behind a load balancer, the
  configuration file, TLS, WebSockets and WebTransport, observability); `docs/guide/ktor.md` keeps the first screens,
  the imports and a map, and its old anchors lead to the new places. Troubleshooting covers `HttpClient()` picking
  another engine, a private key that is not PKCS#8 and configuration refusals at start. Every Kotlin block of the new
  pages is compiled; the quickstart and migration ones with no opt-in.
- Conformance suites in the release gate and in hosted CI (`build.yml`, jobs `linux-native` and `linux`), beside
  h2spec: h3spec v0.1.15 against the HTTP/3 server (`tools/interop/h3spec.sh`; 85 of 86 cases pass, the 86th is
  h3spec's error, recorded with RFC 9114 section 7.1) and the Autobahn|Testsuite 25.10.1 against the WebSocket server
  and client of both Ktor engines (`tools/interop/autobahn.sh`; 517 cases each way, the JVM server in hosted CI only;
  it found that bad UTF-8 in a text frame was failed only at the end of the frame and that a Pong could follow the
  echo of a message, both fixed below). Each script pins its tool (h3spec's release binaries by sha256, the Autobahn
  image by digest, both checked by `tools/check/pins.sh`), records the number of cases, and fails on any case that
  does not pass except the ones it lists with the RFC text that allows them; the verification pages show their counts.
  Their server and client are one executable of `kuicksilver-soak` (`conformanceMain`). Results in
  `docs/spec/interop.md`. The local gate has two more steps for them.
- Ktor client (experimental): `TcpConnectionSnapshot.tlsVersion`, the TLS version a call's TCP connection negotiated
  (`TlsVersion.Tls12` or `Tls13`; null without TLS or after a failed handshake), also in its `toString()`.
- WebTransport (experimental): `WebTransportSession.maxStreamErrorCode`, the highest application code of the session's
  stream resets and STOP_SENDING: 255 on a draft-02 session (draft-02 section 4.3), which browsers negotiate, 2^32-1 on
  later drafts.
- `kq` (`samples/kq-cli`, not published): a curl-like command line on the Ktor client engine, built as a native
  executable for macOS arm64, Linux x64 and arm64 and Windows x64. `kq get|head <url>` with `--http3`, `--http3-only`,
  `--http2`, `--http1.1`, `-i`, `-H`, `-o`, `--repeat`, `--0rtt`, `--qlog <dir>`, `--cacert`, `--alt-svc <file>` and
  `--connect-timeout`; `-v` prints for each response the protocol and why (`ProtocolDiagnostics`), the QUIC connection
  (handshake time, RTT, ALPN, the 0-RTT outcome, the QUIC version offered), the race and the `Alt-Svc` fields received,
  and a failed call's connect failures. Public API only. Its tests run kq against an in-process server over loopback on
  the JVM and macOS; the local gate runs them and builds every executable in a new step, `sample: kq-cli (tests, the kq
  executables)`, and hosted CI in the `apple`, `apple-native` and `linux-native` jobs.
- README: a "Features" section right after the status note (HTTP/3, HTTP/2 and HTTP/1.1; Alt-Svc, the protocol race and
  fallback; WebTransport and its drafts; QUIC and HTTP datagrams; ECH; CONNECT-UDP; 0-RTT; connection migration; RFC
  compliance; interop; qlog), each linked to the page behind it, and the samples; the same list as keywords in
  `llms.txt` and in the summary of `llms-full.txt` (`tools/check/llms-full.sh`).
- Ktor client: connection coalescing across origins, opt-in and off by default (experimental;
  `pool { coalescing = true }`, ADR-0018, `docs/guide/ktor.md`, "Connection coalescing"). An `https` request may go on
  another origin's HTTP/2 or HTTP/3 connection when both conditions of RFC 9110 section 4.3.3 hold. Before, every
  origin had connections of its own.
  - The address: the request's host resolves, at each request, to the address and port the connection is connected to
    (over HTTP/3 the name of the request's own HTTP/3 endpoint).
  - The certificate: the chain the server presented passes every check a new connection to the host would make (RFC
    9113 section 9.1.1, RFC 9114 section 3.3): trust, pins, name, validity and a fresh staple where one is required, once
    per connection and host. A failure that holds for the connection's own origin too (expired, revoked) retires the
    connection and is logged at Warn.
  - A 421 to a coalesced request sends it once more on a connection of its own origin (RFC 9110 section 15.5.20); a
    streamed body already consumed fails the call with `H3BodyConsumed`.
  - Never through a proxy, for a WebSocket or WebTransport session, over h2c, under `TrustConfig.Tofu` or
    `TrustConfig.ExpectedName`, or on a 0-RTT connection. An ALTSVC frame on a request stream of a connection that carried
    another origin is ignored, and on an HTTP/2 connection other origins may share `cookie` is never indexed by HPACK.
- Ktor client, HTTP/2 and the TLS socket (experimental): `ConnectionEndedException` (package `io.kuicksilver.io`, in
  `kuicksilver-native`) says who ended a TCP connection under a call, so callers no longer match message strings.
  `PeerClosed` is the peer's FIN where more was expected, an HTTP/1.1 response cut short included (the cause of the
  `EOFException` it always was); `PeerUnresponsive` is an HTTP/2 PING unanswered (keepalive or health check), or the
  socket or WebSocket connect timeout while only the server's answer was awaited; `LocalClose` is this client closing
  the connection or reading after its close. The sites that threw a plain `IOException` for these throw them now, the
  TCP socket's own `Socket closed` and `The connection was aborted` included; the messages are unchanged and the types
  are still `IOException`s. A reset stays the platform's exception (`SocketException` on the JVM and Android, the
  receive error on Kotlin/Native). An HTTP/2 call sees one as the cause of `Http2Exception.ConnectionClosed`
  (`docs/guide/ktor.md`, "Who ended the connection"). `kuicksilver-native` now depends on `kotlinx-io-core`, which every
  other module already used.
- Ktor client (experimental): `AltSvcStore.originOf(url)` gives the origin key the engine stores a URL's alternatives
  under, in the one canonical form the `AltSvcStore` KDoc now states: `scheme://host:port` with the host's ASCII letters
  in lowercase (a trailing dot kept, an internationalised name as given), an IPv6 address in brackets in RFC 5952 text
  and the port always written. A store that seeds or looks up an origin no longer has to rebuild the engine's format.
- QUIC (experimental): `QuicConnection.version` and `ConnectionInfo.version` say which QUIC version the handshake settled,
  `VersionProfile.V1` or `V2` (RFC 9369); null until then. With both versions configured it can differ from the one the
  client's first flight offered (compatible version negotiation, RFC 9368). The Ktor client's `QuicConnectionSnapshot`
  carries it as `version`.
- HTTP/3 qlog: `http:capsule_created` and `http:capsule_parsed` (draft-ietf-quic-qlog-h3-events-14 section 6) for every
  capsule on an Extended CONNECT stream. Each event carries the capsule's type and lengths, never its value, so a trace
  shows a WebTransport WT_CLOSE_SESSION (0x2843) without its reason.
- QUIC qlog: `transport:parameters_set` (quic-events-04 section 5.3) for our transport parameters and the peer's, on both
  roles, once the peer's arrive. It carries `max_datagram_frame_size`, `reset_stream_at` and `grease_quic_bit` as the
  unspecified fields the section allows. Before, a trace could not show what the peer sent, `reset_stream_at`
  included.
- WebTransport (experimental): `WebTransportSendStream.reset(code, reliableOffset)` resets a stream but still delivers
  its first `reliableOffset` bytes to the peer's application, however many packets are lost. This is "abort send side"
  with an offset (draft-ietf-webtrans-overview section 4.3), carried by RESET_STREAM_AT with the stream's header plus
  the offset as its Reliable Size (draft-ietf-webtrans-http3-17 section 4.4).
  - An offset beyond the bytes written before the call is cut to them. The reset goes also after `output` was closed.
  - Sending the reliable bytes may wait for the peer's flow-control credit without a deadline. A later `reset(code)`
    takes over at once and keeps only the bytes already sent.
  - On a draft-02 session, which has no RESET_STREAM_AT, an offset above 0 throws IllegalStateException.
  - A stream reset by the peer now reads the bytes the transport delivered before the reset, then fails with
    `StreamReset`. Before, a reset that arrived before the application read them dropped them.
- QUIC: a configurable datagram size for tunnels such as WireGuard and NAT paths (experimental; `docs/guide/quic.md`,
  "Tunnels and NAT paths"): `quicConfig { pathMtu { initial } }` (1200 by default; less is refused, RFC 9000 section 14) is the
  size a connection's first path starts with on a socket that sets DF, Initial padding included, and
  `pathMtu { maxSend }` (no cap by default) the largest datagram sent, DPLPMTUD probes included (RFC 8899
  section 4.4). The start is lowered to both limits, `pathMtu { maxReceive }` and the peer's `max_udp_payload_size`; black-hole
  detection watches it from the first datagram, judging datagram sizes (coalesced packets included), so a size the path does
  not carry falls back to 1200 at the first PTO while nothing was acknowledged (two PTOs afterwards), during the handshake
  too, and comes back if the large datagram is acknowledged after all. A 0-RTT flight keeps to the remembered
  `max_udp_payload_size` (RFC 9000 section 7.4.1). DPLPMTUD searches on from the
  start; with `pathMtu { discovery = false }` the start is the ceiling (before, turning discovery off meant 1200; it still does by default). A
  path to a new IP address starts at 1200.
- Ktor server engine: `EngineMain` reads the QUIC transport of the HTTP/3 listeners from `kuicksilver.http3.quic.*`:
  `pathMtu.initial`, `pathMtu.maxSend`, `pathMtu.maxReceive`, `pathMtu.discovery`, `maxIdleTimeout`, `handshakeTimeout`,
  `keepAlive`, `maxBidiStreams` and `migration.allow` (`docs/guide/configuration.md`, "HOCON keys"). An unknown key
  under `kuicksilver.`, a value that does not parse and one out of range fail the start with an
  error naming the key.
- Ktor client: stall detection on HTTP/3 connections (experimental `http3 { stall { enabled } }`, on by default, with
  `probeTimeouts`, 3, `minSilence`, 2 s, and `abandonAfter`, 10 s; `docs/guide/ktor.md`, "Stalled HTTP/3
  connections"), after a field report from a network that cuts UDP flows: a request on an HTTP/3 connection the engine
  chose over TCP (`Auto`, `Preferred`, `http3 { hints }`) waited for the QUIC idle timeout (30 s) when the flow was cut after
  the handshake, and a 0-RTT request into a path that drops UDP waited for the connect timeout (10 s). Now a connection
  whose probe timeouts go unanswered (3 in a row, RFC 9002 section 6.2) with no packet from the server for 2 s, or,
  before the handshake, with no answer at all for 2 s and two probe timeouts, is drained: it takes no new request, its
  alternative is marked broken (RFC 7838 section 2.4), and a request that may be repeated (idempotent, RFC 9110
  section 9.2.2, a replayable body, no response yet, or never sent) goes over TCP at once
  (`FallbackReason.QuicStalled`). Other work (a POST, a response body being read) waits up to `stall { abandonAfter }` for
  the path to come back (a handover, Wi-Fi roaming) and then fails with `QuicStalledException`; a response that arrived
  whole is never touched. A quiet watched connection sends a PING now and then (RFC 9000 section 10.1.2; at most every
  half of the idle timeout in force) so that a slow server or an idle long-lived response (which acknowledge it) is never
  taken for a stall while a path cut with nothing in flight still shows. `H3Only`, WebSockets and WebTransport are not
  watched.
- QUIC: `QuicConnection.ping()` (experimental) sends one PING to test the path for liveness (RFC 9000 section 10.1.2);
  on a dead path it leads to probe timeouts (`stats.ptoCount`) where a quiet connection shows none.
  `ConnectionStats.idleTimeout` (experimental) is the idle timeout in force, the smaller of both sides'.
- HTTP/3: `Http3Response.bodyReceived` (experimental) completes once the whole response arrived: its FIN and every byte
  before it are local (the request stream's "Data Recvd" state, RFC 9000 section 3.2), however little the application
  read of it yet.
- QUIC: the connection IDs on each path (experimental, `docs/guide/quic.md`, "Observability"). `ConnectionInfo.paths`
  lists the connection's paths, the active one first, as `PathInfo`: the path's id, local and remote address, state,
  and our and the peer's connection IDs on it with their sequence numbers; `ConnectionInfo.pathChanges` counts the moves
  to another path. `ConnectionListener.onPathsUpdated` hears each new list (an ID rotated, a path added, validated,
  closed or made active, an address changed), and `QuicConnection.info` returns the connection's `ConnectionInfo`. The
  list is there from the connection's creation (the handshake's IDs first), is rebuilt on the loop only when it changed
  and read from any thread without a lock; a client notes which of its
  IDs the server's packets carry with one comparison per 1-RTT packet. Connection IDs are linkable identifiers: the
  library never logs them and `PathInfo.toString()` leaves them out.
- Ktor client: which connection served a call (experimental, `docs/guide/ktor.md`, "Which connection served this
  call?"). `ProtocolDiagnostics.connection` is a `QuicConnectionSnapshot` (the connection's `connectionId`, the
  `ConnectionInfo.id` the `connectionListener` hears, the active path with its connection IDs, every path, the smoothed
  and minimum RTT and their variation, and the path changes during the call: plain data, no handle that would keep the
  connection in memory) or a `TcpConnectionSnapshot` (protocol, addresses, ALPN, proxy, reuse); an HTTP/3 call's is read
  live during the call and kept as one snapshot from its end. `ProtocolDiagnostics.transport` says
  `Quic` or `Tcp`.
- Ktor client: which transport a failed call came from (experimental, `docs/guide/ktor.md`, "Why did this call fail?").
  `Throwable.kuicksilverDiagnostics` returns the failed call's `ProtocolDiagnostics` (on the exception or a cause): its
  `transport`, HTTP/3's failure when TCP came after it (`h3Failure`, now also when both setups failed), the connection the
  failure came from, and `connectFailures`, every connection setup that failed (`ConnectFailure`: transport, stage
  `TcpConnect`, `ProxyHandshake`, `TlsHandshake` or `QuicHandshake`, address, cause). The new
  `KuicksilverEventListener.connectFailed` reports each one as it happens, so a TCP or TLS handshake that fails — a
  `protocol_version` alert from a TLS 1.2-only server, say — is reported with its address although `protocolSelected`
  never comes for it. The connect timeout is reported too, per attempt it cut short and at the step it was in, or as
  what the time went to before an address was tried (`NameLookup`, `PoolWait`, `H2DialWait`); a QUIC failure says how
  far the handshake got (`QuicHandshakeProgress`: no packet from the server, or started) and names its connection
  (`connectionId`, tied to the attempt by the connection its own `connect` created, not by address); a handshake
  that fails after a 0-RTT start and a SOCKS5 refusal that moves on to the next address are reported as well. Through a
  CONNECT-UDP proxy each step is reported at the proxy's address with `viaProxy`: the QUIC handshake with each of its
  addresses, the CONNECT-UDP request (`ProxyHandshake`) and the origin's handshake through the tunnel. Ktor's
  `HttpRequestTimeoutException` carries the diagnostics like any other failure.
- TLS: Encrypted Client Hello (RFC 9849; experimental; in the Ktor engines too, see below).
  Clients: `tlsConfig(role) { ech { configList } }` (`EchConfigList.parse`, `parseBase64`: the `ech` parameter of an HTTPS record,
  RFC 9848; unusable ECHConfigs are ignored one by one, and `build()` refuses a list with none usable, or any list in a
  build without ECH, each with its own message), GREASE ECH by default (`ech { grease }`), `TlsException.EchRejected`
  with the server's retry configurations after an authenticated rejection, the certificate checked against the
  `public_name` then (a platform or custom verifier is asked for that name), `echStatus` on `TlsConnection` and
  `QuicTlsSession`. Servers: `echKeys` (`EchServerKeys` of `EchKey`s, the PEM `openssl ech` writes, kept in native memory; given as a `ByteArray` or
  `CharArray` it is zeroed once read)
  with `rotate`, shared mode only. Over QUIC and TCP, TLS 1.3 only. During a rejection the certificate is checked for the
  `public_name` by the base trust alone: the origin's pins (`TrustConfig.Pinned`) do not apply to it, and
  `TrustConfig.Tofu` needs a key stored for the `public_name` (a rejection is no first contact, and stores nothing).
  Session tickets of connections with ECH and without it are cached apart, never offered on the other kind.
  With ECH accepted, `TrustConfig.Platform` verifies offline (RFC 9849 section 10.7): Windows retrieves URLs and
  revocation from its cache only, Apple turns off SecTrust's network fetches, and the JVM builds the path from the
  presented certificates under the default anchors and checks it with a PKIX `CertPathValidator`, revocation off, so
  neither an OCSP/CRL request nor an AIA fetch goes out whatever the process set. A `TrustConfig.Custom` verifier gets a
  `VerificationContext` (`CertificateVerifier.verify` overload, experimental) with `hiddenName` and `echPublicName`.
- Ktor client: Encrypted Client Hello (experimental, `ech { }`, `EchClientConfig`; docs/guide/ktor.md, "Encrypted Client
  Hello"). Each connection offers the `ech` parameter of the HTTPS record of its endpoint (RFC 9848, `fromHttpsRecords`,
  on by default with `http3.httpsRecords` in `Auto`), else `configLists` for the host, else GREASE (`grease`, on by
  default), over TCP and HTTP/3 and inside a proxy's tunnel; a `configLists` entry with nothing usable (or any, in a build
  without ECH) fails the engine's creation. A rejection is retried once on a new connection with the
  server's retry configurations, or without ECH when it sent none; a rejected retry fails the request
  (`TlsException.EchRejected` in its causes). A 0-RTT request on a rejected connection is sent again on the retry (a `retry` event and one more
  `ProtocolDiagnostics.attempts`). With the
  records' ECH no ClientHello goes out before the records resolved (the request waits up to the connect timeout instead of
  `network { httpsRecordWait }`), and a request whose endpoints all have `ech` never falls back to a connection without it. The
  SVCB codec reads the `ech` SvcParam (a malformed value drops the RRset, `mandatory=ech` is compatible when the value has a usable ECHConfig) and an ECH
  rejection no longer marks an HTTP/3 alternative broken.
- Ktor server: `KuicksilverTlsConnector.Builder.echKeys` (experimental) for TCP and HTTP/3, rotated with
  `EchServerKeys.rotate`, and the `EngineMain` key `kuicksilver.tls.echKeys` (PEM files; docs/guide/ktor.md, "Encrypted
  Client Hello on the server"). During a rejection the `sniSelector` is asked for the `public_name`.
- Native layer: `ksl_udp_get` answers `KSL_UDP_GET_WAITS` (`KslConst.UDP_GET_WAITS`), the waits a receive began for a
  datagram, counted before each `poll` (POSIX) or `WSAPoll` (Windows) alike; additive in ABI 7. A test uses it to close a
  socket while its receive is in the native wait on every platform.
- Ktor client: `https://` proxies, TLS to the proxy itself (experimental; `docs/guide/ktor.md`, "Proxies"; ADR-0023):
  `ResolvedProxy.https(host, port, credentials)`, an `https://` proxy URL off the JVM, `https://` values of `https_proxy`
  and the other variables (port 443 by default), an `https://` entry of Windows' Internet settings and a PAC answer's
  `HTTPS host:port` (Chromium's extension), where 0.2 failed the request. The CONNECT or absolute-form request, its
  `Proxy-Authorization` and the origin's name travel only inside TLS with the proxy; the proxy's certificate is verified
  against the proxy's host (RFC 9525, SNI per RFC 6066 section 3), with the new `proxies { tls { } }` block, or by default the
  origin's trust without its `ExpectedName` and pins and without the client certificate; ALPN offers `http/1.1` only (no
  CONNECT over HTTP/2). The origin's TLS runs inside the tunnel unchanged (TLS in TLS, `h2` included). A failed handshake
  with the proxy is the new `ProxyTlsException` (a `ProxyException`, which is now open and takes a cause); an origin
  failure stays its `TlsException`. The pool keys routes by the proxy's scheme too. HTTP/3 never goes through a proxy
  (threat model 3.28). A request's own `Proxy-Authorization` is no longer sent in HTTP/2 or HTTP/3 fields (they go to
  origins only; through a tunnel it had reached the origin over HTTP/2), nor over HTTP/1.1 to an origin reached
  directly (before, only a tunnel dropped it). On the JVM and Android an HTTP `java.net.Proxy` on port 443 as the
  explicit `proxy` fails each request with `UnsupportedOperationException` instead of being spoken to in clear (it has no
  scheme: `ProxyBuilder.http(Url("https://..."))` produces it). Connections to an `https://` proxy resume TLS sessions
  from a ticket cache of their own.
- Documentation site: "How we verify" pages for each release (`/<version>/verify/`, also in Russian and Simplified
  Chinese), generated by `tools/docs/verify.py` from the CI run of the release commit: test counts per Kotlin target and
  CI host, the engine interop pairs (client × server × wire), h2spec and the QUIC Interop Runner where they ran, fuzz
  targets and corpora, artifact sizes, benchmarks with where and when they were measured, and the RFC compliance summary;
  each page names the commit, the run and its date, and data of another commit is refused. Every `build.yml` job uploads
  its counts as a `verify-<job>-a<attempt>` artifact; a rebuild after they expired keeps the published pages. The site
  also has `/dev/`, the development snapshot of `main`'s tip (guide, API reference and verification pages of one green
  `build.yml` push run, each page marked "development snapshot of <sha>, not a release"), published after every such
  run or by hand for a commit on `main`; `/latest/` stays the newest release. Hosted CI now also runs h2spec
  against the linuxX64 server (the image pinned by digest in `tools/interop/h2spec.sh`, checked by `pins.sh`) and builds
  the release `Kuicksilver.xcframework`, whose slice and zip sizes the pages show.
- Ktor client: a pluggable name resolver (experimental `dns`, after OkHttp's `Dns`; `docs/guide/ktor.md`, "Name
  resolution"): `Dns.System` (the default, the system's resolver exactly as before), `Dns.blocking { }` for a blocking
  resolver (run on a pool of 8 threads shared by every such resolver of the process, or a dispatcher you give; a caller
  that gives up takes its queued lookup off the pool), `FamilyDns` for one that answers IPv6 and
  IPv4 separately (RFC 8305 section 3), or any `Dns` returning `IpAddress`es (`IpAddress.of(InetAddress)` on the JVM and
  Android). It resolves the origin over TCP and QUIC, an `Alt-Svc` alternative, an HTTPS record's target and a proxy's
  name, never an IP literal nor the origin behind an HTTP or `socks5h` proxy; it is asked once per name per request and
  bounded by the connect timeout. Its answers are sorted by RFC 6724 and raced with Happy Eyeballs like the system's;
  duplicates, unspecified, multicast and broadcast addresses are dropped and at most 32 addresses per family kept; a
  failure or an empty answer fails the connection as an unresolvable name does. SNI and certificate verification use the
  host name, never the answer (threat model 3.25, ADR-0020).
- Ktor client: DNS events on `KuicksilverEventListener` (experimental), as OkHttp's `dnsStart` and `dnsEnd`: one pair per
  name lookup the engine makes, through the system's resolver (per address family) or `dns` (per family for a
  `FamilyDns`, once for both with a plain `Dns`); `dnsEnd` carries the addresses the engine may connect to, or the
  failure (a cancellation included). An address literal is no lookup and has no events.
- Ktor server engine: the PROXY protocol (HAProxy, versions 1 and 2) on TCP connectors, experimental and off by default:
  `proxyProtocol { trust("10.0.0.0/8") }` on `plainConnector { }` and `tlsConnector { }`, and
  `kuicksilver.connector.proxyProtocol.trustedSources`, `.headerTimeout`, `.maxHeaderSize` for `EngineMain`'s deployment port.
  Every connection of such a connector must start with a header from one of the trusted sources, before the TLS
  handshake on a TLS connector; any other peer is closed at accept, and a missing, malformed, oversized (version 1: 107
  bytes; version 2: `maxHeaderSize`, 4096 by default) or late (`headerTimeout`, 5 s, at least 3 s) header resets the
  connection (`connectionRefused` reasons `PROXY protocol untrusted source` and `PROXY protocol header`). A LOCAL header
  (a health check) is accepted with any length and family. Version 2 TLVs are checked to fit their block, a CRC32c TLV is
  verified, and the header is `call.request.proxyHeader`. The client it names becomes `call.request.origin` on HTTP/1.1
  and HTTP/2 while `call.request.local` keeps the TCP peer, and `http2 { repeatOffenderPenalty }` counts that client, never
  the proxy. HTTP/3 takes no header. A fuzz target (`server.proxyHeader`) covers the parser. ADR-0022; threat model 3.27.
- `kuicksilver-ktor-network`: `Socket.tlsServer(config, input)` (internal API) runs a TLS server on a socket whose read
  channel the caller already opened and read a prefix from.
- `tools/check/rfc-table.sh` takes `spec-<name>` in the RFC column for a specification outside the IETF;
  `tools/check/rfc-table-test.sh` holds its negative controls (in the gate and the hosted lint job).
- Configurable key-exchange groups (RFC 9846 sections 4.3.7 and 4.3.8): `TlsConfig.Builder.keyExchangeGroups`
  (`KeyExchangeGroups`, experimental) takes the groups most preferred first, from `X25519MLKEM768`,
  `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `x25519`, `x448`, `secp256r1`, `secp384r1` and `secp521r1`, and a client's
  `keyShares` (1 to 4; left out, the first group and the first later one of the other kind, hybrid or classical, as
  BoringSSL does). An unknown name, a duplicate, an empty list or shares outside it throw `TlsException.Config` when made;
  a group the OpenSSL in use lacks, shares on a server and `Tls12And13` without an elliptic curve when the configuration
  is built. A server picks by its own order: the first of its list the client sent a key share for, else a
  HelloRetryRequest for the first of its list the client supports, `handshake_failure` (40; over QUIC CRYPTO_ERROR
  0x0128) with none in common; an `sniSelector` answer may bring its own list (`ServerTlsOverride.keyExchangeGroups`), and
  the Ktor TLS connector has `keyExchangeGroups` for TCP and HTTP/3 (and `EngineMain` the key
  `kuicksilver.tls.keyExchangeGroups`, a list of names, for the deployment port). In TLS 1.2 a client's list also names
  the curves of ECDSA certificates it accepts (RFC 8422 section 5.1). `TlsConnection.keyExchangeGroup`,
  `QuicTlsSession.keyExchangeGroup` and `QuicConnection.keyExchangeGroup` report the group a handshake used (none for
  a TLS 1.2 abbreviated handshake). The default
  list and key shares are unchanged; a client that sends several key shares now gets the server's first of them, where
  OpenSSL took the client's order among them before. `ksl`: `ksl_ctx_set_groups` and `KSL_GET_GROUP`, additive under ABI
  7. Docs: [TLS: Key exchange groups](docs/guide/tls.md#key-exchange-groups).
- qlog: HTTP/3 and QPACK events in the connection's trace, in the schema of its transport events (qlog 0.3,
  draft-ietf-quic-qlog-h3-events-04; ADR-0021): `http:frame_created`/`frame_parsed` for every frame sent and read (field
  sections with their fields, SETTINGS, GOAWAY, push identifiers, reserved and unknown frames, PRIORITY_UPDATE as a
  `priority_update` frame, WebTransport's stream signal as an unknown frame with its Session ID), `http:stream_type_set`,
  `http:parameters_set`, `http:parameters_restored`, `qpack:state_updated` and `qpack:stream_state_updated`. Header and
  trailer values are written as `[redacted]` (except `:method`, `:scheme`, `:status`, `:protocol`) unless the sink sets
  the new `QlogSink.logHeaderValues` (*experimental*; `DirectoryQlogSink(..., logHeaderValues = true)`, forwarded by
  `AsyncQlogSink`); threat model 3.26 (CWE-532). The HTTP/3 layer queues its events (at most 4096 per connection) and the
  endpoint loop writes them, so sinks are still called on the loop only; a connection without a sink formats nothing.
  The traces are checked offline against the draft's definitions; loading them in qvis was not part of the tests.
- qlog: the trace header's `common_fields` give `protocol_type` (`["QUIC"]`, or `["QUIC","HTTP3"]` when the ALPN list
  offers `h3`) and `reference_time` (0, the trace's start), and times never go back from one record to the next
  (draft-ietf-quic-qlog-main-schema-05 sections 3.4.1 and 3.4.7, quic-events-04 section 2).
- h2c: HTTP/2 over cleartext TCP with prior knowledge (RFC 9113 section 3.3), opt-in on both Ktor engines (experimental;
  ADR-0018, which supersedes ADR-0017's "no h2c"). Client: `http2 { priorKnowledge = setOf(HostPort(host, port)) }`
  sends the connection preface at once to the `http://` origins listed, without TLS, ALPN or `Upgrade: h2c`; every other
  `http://` request stays HTTP/1.1, `https://` always negotiates by ALPN, a listed server that does not answer with
  SETTINGS fails the call (no fallback), an HTTP proxy is passed in a CONNECT tunnel, and no ALTSVC frame or `Alt-Svc`
  of an `http` origin is learned. Server: `plainConnector { h2c = H2cMode.WithHttp11 }` serves HTTP/1.1 and h2c on one
  port, told apart by the 24-octet client preface (looked at as it arrives, nothing consumed, a request shorter than the
  preface never held back, the wait within the request-head deadline), `H2cMode.Only` h2c alone (anything else is a
  PROTOCOL_ERROR); `EngineMain` key `kuicksilver.connector.h2c` (`off`, `withHttp11`, `only`), refused with the TLS identity
  files, as h2c is on a connector the configuration's identity turns into TLS. Every HTTP/2 setting, limit, deadline,
  flood defence, RFC 9218 priority and RFC 8441 WebSocket applies as over TLS; the call's scheme is `http`, and
  `:scheme https` over h2c gets 421 unless the connector's clients are trusted gateways. A `ws://` WebSocket to a listed
  origin with no h2c connection opens one (pooled) and goes as an RFC 8441 Extended CONNECT when the server's SETTINGS
  allow it, else as an HTTP/1.1 Upgrade. `Upgrade: h2c` (deprecated by
  section 3.1) is never sent, and a request that offers it is served as HTTP/1.1. Cleartext: only behind a trusted
  network or proxy (threat model 3.23.1, CWE-319). Interop: OkHttp's `H2_PRIOR_KNOWLEDGE`, Ktor's OkHttp engine and
  curl `--http2-prior-knowledge` against the server, the client against Netty and Ktor's Netty engine (`enableH2c`);
  `tools/interop/h2spec.sh` runs h2spec over h2c too (`--tls`, `--h2c`; both by default).
- TLS certificate compression (RFC 8879), on by default for clients and servers over QUIC and TCP: a client offers
  brotli, then zlib, a server sends its chain compressed with the first of the client's algorithms (compressed once per
  identity, when its context is built) and offers the same for client certificates. Over QUIC the smaller chain keeps
  more of a server's first flight inside the amplification limit (RFC 9000 section 8.1): the test chain of 13.7 KB goes
  from a first flight of 15,523 bytes, held at three times the ClientHello until the client is heard again, to 2,689
  bytes sent at once. `TlsConfig.Builder.certificateCompression` (experimental, default true) turns it off;
  `TlsConnection.peerCertificateCompression` and `QuicConnection.peerCertificateCompression` (experimental) tell what the
  peer's chain came in. What a peer sends is held to the certificate list bound of 100 KiB, compressed or not: an
  announced length above it is `bad_certificate` before anything is decompressed, as is a length that does not match or data
  that does not decompress; brotli's decoder, which sized its ring buffer by the stream's own claims (16.8 MiB from 68
  bytes), allocates at most 3 times the announced length plus 256 KiB; an algorithm not offered is `illegal_parameter`
  (threat model 3.30, CWE-409). A server session that staples an OCSP response
  sends its Certificate uncompressed, since the chain compressed beforehand has no response in it. ksl ABI 7, additive:
  `KSL_OPT_CERT_COMPRESSION`, `KSL_GET_CERT_COMPRESSION`, `KSL_GET_CERT_COMPRESSORS`. A context whose OpenSSL has no
  algorithm (a system OpenSSL without zlib and brotli) starts with it off, and asking for it is `KSL_E_NOT_SUPPORTED`.
- CONNECT-UDP (RFC 9298, Proxying UDP in HTTP), experimental, in `kuicksilver-http3` over HTTP/3: a client opens a UDP
  tunnel through a proxy with `Http3Connection.connectUdp(UdpProxyTemplate, host, port)` and sends and receives UDP
  payloads as HTTP datagrams with Context ID 0 (QUIC DATAGRAM frames, or DATAGRAM capsules when HTTP/3 datagrams are not
  negotiated); `UdpTunnel.asDatagramIo()` makes the tunnel the UDP socket of a `QuicEndpoint` or `Http3Endpoint`, so QUIC
  and HTTP/3 run end to end through the proxy (proxied QUIC, the MASQUE use). `UdpProxy.serve` is the proxy: the URI
  Template of section 2 (the well-known `/.well-known/masque/udp/{target_host}/{target_port}/` by default), DNS before the
  answer with `proxy-status` on errors, only globally reachable unicast targets by default (`UdpTargetFilter.PublicOnly`;
  loopback, private, link-local, multicast and broadcast refused, CWE-918), source validation, Not-ECT, a link-MTU limit,
  per-tunnel rate and unanswered-packet limits, tunnel limits in all and per client, and a two-minute idle timeout.
  HTTP/1.1 (sections 3.2, 3.3) and HTTP/2 (sections 3.4, 3.5) are not offered (ADR-0024). The ICMP Packet Too Big of
  section 6.1 is sent where the process may open a raw ICMP socket (Linux and Android with CAP_NET_RAW; `ksl_icmp_*`,
  additive under ABI 7; `UdpProxyConfig.packetTooBig`, on by default, `UdpProxyStats.packetTooBig` says whether it
  applies), through one raw socket per family for the proxy, rate-limited per target address across tunnels and over
  the proxy; without the privilege the payload is dropped and counted only. The proxy refuses its own
  addresses by default, keys clients by IPv4 address or IPv6 /64 with a rate shared by a client's tunnels and an
  unanswered budget per client and target, runs at most 16 blocking name lookups (4 per client), drops a target datagram above the
  link MTU whole and closes a tunnel on an ICMP port unreachable for its target that quotes a payload it sent (Linux and
  Android; RFC 8085 section 5.2). The Ktor client keeps
  tunnelled connections' session tickets apart from direct ones and has its own WebTransport switch for the CONNECT-UDP
  proxy (`http3 { webTransport { proxyPolicy } }`); the Ktor
  engines use it: the client's `proxies { connectUdp = ConnectUdpProxy(template) }` sends the `https` requests it applies to
  over HTTP/3 through a tunnel (never over TCP or directly, no Alt-Svc), and the server's `http3 { connectUdp = true }` with a
  `connectUdp(proxy)` route serves CONNECT-UDP through Ktor's pipeline, behind the application's authentication. Template
  and datagram parsing are fuzzed (`http3.udpTemplate`, `http3.udpDatagrams`).
- Building from source: the native build scripts (`tools/build-jni.sh`, `tools/build-android-so.sh`,
  `tools/build-ksl-a.sh`, `tools/openssl/build.sh`) add the builder's `CPPFLAGS`, `CFLAGS` and `LDFLAGS` after their own
  flags, and use `CC` where the compiler is the host's (the JNI library on macOS and Linux, `libksl.a` for macOS); the
  Gradle tasks rebuild when they change. OpenSSL gets them as `Configure` options: before, its `Configure` read them from
  the environment in place of the target's own flags, while the build cache and `configure-target.txt` ignored them, so
  a build with them could be served from the cache of one without. Words `Configure` would read as its own options
  (`--prefix=`, `-no-<feature>`, `-shared`, ...) are refused, no flag is glob-expanded, and one word in
  `configure-target.txt` stands for all the flags (paths included) and, for macOS, `CC`, so a prebuilt OpenSSL is reused
  only with the same ones; Android, iOS and mingw builds of OpenSSL ignore `CC`. Releases, the double build and
  `tools/verify/verify-release.sh` build with them unset, and with every other variable that changes a native build
  (`CCC_OVERRIDE_OPTIONS`, `CPATH`, `SDKROOT`, `OPT`, `AR`, `MAKEFLAGS`, OpenSSL's `__CNF_*`, ...; the list is
  `tools/clean-build-env.sh`), which before reached the release's compilers unchecked. `KSL_KEEP_DEBUG=1` leaves the
  JNI and Android libraries of a local build unstripped (with `CFLAGS=-g`, with their debug information); a release
  never sets it. `docs/guide/building.md` describes it;
  `tools/check/native-flags-test.sh` checks it in the gate's reproducibility step.
- Building from source: the Apple builds (macOS, including the macos-arm64 and macos-x64 JNI libraries, and iOS) archive
  OpenSSL, `libksl.a` and the test hooks with the NDK's `llvm-ar`, so they now need the NDK (or `LLVM_AR` naming an
  `llvm-ar`) as well: Xcode's `ranlib` leaves uninitialised bytes in an archive's index, which made two builds of the
  same `libcrypto.a` differ and the double build fail. The archiver is part of the OpenSSL target line (`ksl-ar=llvm-ar`),
  so `-Pkuicksilver.openssl.prebuilt` refuses an older, Xcode-indexed build. The shipped klib archives are rewritten by
  `llvm-objcopy` either way, so no published byte changes. A release, the double build and `verify-release.sh` take the
  LLVM tools from the pinned NDK only (`KSL_PINNED_NDK`, `tools/check/llvm-tool.sh`) and fail without it, instead of
  falling back to another NDK, `PATH` or Homebrew. The Docker Linux OpenSSL archives use GNU ar's deterministic mode
  (`ar D`, `ranlib -D`): they held each build's timestamps. `tools/check/double-build.sh` names the archive members that
  differ (`tools/check/ar-diff.py`).
- QUIC and HTTP/3 servers pick their certificate per SNI name: `TlsConfig.sniSelector` works over QUIC as over TCP (RFC
  6066 section 3), and a Ktor `tlsConnector` with an `sniSelector` now serves HTTP/3 and sends `Alt-Svc` (it served
  HTTP/1.1 only, with a warning). The QUIC handshake pauses at the ClientHello (`DriveResult.WantSni`); the endpoint runs
  the selector off the connection's loop (`QuicTlsSession.selectSni`, `resumeSni`; `ConnectionEvent.SniRequested` and
  `ConnectionCore.resumeSni` for sans-IO cores and `Simulator`) and cancels it when the connection ends first. The chosen
  identity's chain, key, client-certificate policy, trust and OCSP staple answer the handshake
  (`QuicConnection.localCertificates`); `null` for a name ends it with CRYPTO_ERROR `unrecognized_name` (0x170), a
  failing selector with `internal_error` (0x150, its text kept off the wire). Session tickets and their 0-RTT are only
  accepted under the name and the certificate they were issued under; an override with client certificates gets neither
  tickets nor 0-RTT. Over HTTP/3 a request must be for the name its connection's identity was chosen for (421 otherwise,
  as on HTTP/1.1 and HTTP/2). An answer's `alpn` restricts its name: listing `h3` (with the TCP protocols) keeps HTTP/3,
  leaving it out refuses the name's QUIC handshake (`no_application_protocol`, 0x178) and drops `Alt-Svc` from its TCP
  responses (RFC 7838 section 2.1); without `alpn` the name gets every protocol. TLS over TCP never negotiates `h3` from
  an answer's list (RFC 9114 section 3.1): one of `h3` alone ends the name's TCP handshake with `no_application_protocol`
  (120, RFC 7301 section 3.2). A TCP client without ALPN speaks HTTP/1.1 (RFC 9113 section 3.3: "HTTP/2 connections
  over TLS MUST use protocol negotiation in TLS"), so a name whose list leaves `http/1.1` out refuses it with
  `no_application_protocol` too (new `TlsConfig.Builder.alpnFallback`, experimental, set to `http/1.1` by the Ktor
  connector; it also covers a connector's own `tlsConfig(listOf("h2"))`). `ksl` applies these rules
  (`KSL_OPT_ALPN_POLICY`, additive under ABI 7) at every ClientHello, the second one after a HelloRetryRequest included,
  and again when the handshake completes; a server's own `alpn` over TCP goes without `h3` as well, and `alpnFallback`
  cannot be `h3`. A ClientHello whose ALPN extension is malformed gets `decode_error` (50) (RFC 7301 section 3.1), never
  `no_application_protocol`. Retry and address
  validation come before the selector and are unchanged. Docs: [Ktor: Certificate per name](docs/guide/ktor.md#certificate-per-name-sni),
  [TLS: Certificate per name](docs/guide/tls.md#certificate-per-name-sni). The context of a chosen identity is built
  once per answer (same identity, trust and staple objects, equal ALPN and client-certificate settings) and shared by
  later handshakes, over TCP too: a QUIC handshake through a selector costs about 2% more than one without (it rebuilt
  the context, about 60 µs, each time); a reloaded identity still reaches the next handshake. Up to 64 answers are
  kept, least recently used first out, and their contexts are counted apart from the base configuration's, which they
  never evict.
- QUIC qlog: a sent `reset_stream`, `reset_stream_at` or `stop_sending` frame now names its `stream_id` and `error_code`
  (and `final_size`, `reliable_size`), as qlog's QUIC event schema has them; before, only its type was recorded.
- Ktor client: `KuicksilverEventListener.webSocketFailed(request, cause)`, called when a coroutine of a WebSocket session
  (the engine's or Ktor's reader or writer) fails; the session may outlive its call while it writes its own Close, so
  this can come after `callEnd`.
- Fuzzing: the stateful QUIC connection fuzzer (`connectionNull`, `connectionTls`) runs a client and a server endpoint
  (`EndpointCore`) instead of two bare cores, and the input chooses what the sockets do (DF, ECN marking and reading) and
  what the run includes: a link MTU that turns into a black hole, routers answering with ICMP Packet Too Big and forged
  ones, ECN bleaching, remarking, CE marking and ECT-dropping paths, Retry and Version Negotiation (incompatible and
  compatible, RFC 9368) inside the run and forged ones, Stateless Resets (valid, retired, unused, random, from the wrong
  address, a server that lost its state), the server's preferred address, client migration (a migration socket losing
  ECN marking or DF included) and a stranger's copies.
  New invariants: no datagram but a probe above its path's MTU and no MTU above what the network delivered (RFC 8899
  section 3, RFC 9000 section 14), no MTU update raising the window, every path of a DF or marking socket running
  DPLPMTUD and ECN, no ECT mark after validation failed and no validation over a bleaching path (section 13.4.2), receiver
  counts within what arrived, resets recognised only for used tokens from their address and never answered with one,
  amplification, connection-ID reuse across addresses (section 9.5), the preferred-address and Retry/Version Negotiation
  rules. `ConnectionSeededTest` runs fixed programs in `jvmTest` and fails when one of the path, ECN, address, version or
  reset features is no longer reached; `ConnectionInvariantControlsTest` keeps negative controls. `BbrInvariantFuzzTest`
  joins the campaign table (`quic.bbrInvariants`), and `CommittedCorpusReplayTest` fails on a table row without exactly
  five fields or a `tools/fuzz/no-corpus.txt` entry that names no target.
- Fuzzing: 0-RTT is a dimension of the QUIC connection fuzzing. The new target `quic.zeroRttConnection`
  (`ZeroRttFuzzTest.zeroRttConnection`) resumes a ticket over real TLS and runs every outcome of the server's answer —
  accepted; rejected for another application context, lower limits, `Required` mode, another ALPN or a server without
  0-RTT; no answer — alone or after a Retry or a Version Negotiation, while both applications open, write, finish, reset,
  reset at a size, stop, read, close and queue datagrams and the network drops, duplicates and reorders. After every round
  it checks the 0-RTT invariant (`docs/architecture.md`, "0-RTT invariant"): nothing held, in flight, charged to flow or
  congestion control or left in the stream manager after the answer or the end, the rejection reported once, no event for
  a stream that is gone. `ZeroRttConnectionSeededTest` and `ZeroRttRuntimeSeededTest` (the runtime's Deferreds, channels
  and watchers) run a fixed seed set in `jvmTest`; `ZeroRttInvariantControlsTest` keeps a negative control per check. The
  connection fuzzer also checks the recovery bookkeeping and the connection's send credit after every step. Two modes
  make a ticket remember more than the server sends: an accepting server then looks lowered and the client must close
  with PROTOCOL_VIOLATION, and a client whose 0-RTT breaks the server's real limits must be refused with
  FLOW_CONTROL_ERROR or STREAM_LIMIT_ERROR (RFC 9000 sections 7.4.1, 17.2.3); a third makes the server's new limits
  higher, and the client must keep to the remembered ones until the handshake completes. The campaigns' committed corpora
  (`tools/fuzz/corpus/`) now replay in `jvmTest` (`CommittedCorpusReplayTest`) and in `tools/c-test.sh`.
- QUIC: `QuicStream.sentFinalSize` and `QuicStream.receivedFinalSize` (experimental) complete with the final size of
  each half of a stream (RFC 9000 section 4.5) once it can no longer change: after a reset (RESET_STREAM,
  RESET_STREAM_AT, the answer to STOP_SENDING) with the size the frame carries, or once a FIN fixed it, also when the
  bytes were never read or reading was stopped. The core reports it with the new `ConnectionEvent.StreamFinalSize`.
- QUIC: `QuicStream.receivedOffset` (experimental), the highest offset of the peer's half received so far, read or not
  and in order or not, then its final size: what flow control counts (RFC 9000 section 4.1). `StreamReadable` is now
  also raised when data beyond a gap raises it.
- WebTransport flow control and session pooling (draft-ietf-webtrans-http3-16 sections 5 and 8), experimental. Both
  sides send `SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI`/`_UNI` and `SETTINGS_WT_INITIAL_MAX_DATA` from the new
  `http3Settings { webTransport { initialMaxStreamsBidi / Uni / Data } }` (24, 24, 3 932 160 bytes per session) and keep
  to the peer's limits (WT_MAX_STREAMS, WT_MAX_DATA, the blocked capsules), and a peer that breaks them gets its
  session closed with WT_FLOW_CONTROL_ERROR (`WebTransportException.FlowControl`). With flow control on both sides a
  connection carries up to `http3Settings { webTransport { maxSessions } }` (4) sessions: a server refuses one more, or one
  above its rate (a burst of 32 a connection, then 8 a second; section 5.2), with H3_REQUEST_REJECTED before the
  application, and draft-14 clients are told the limit by `SETTINGS_WT_MAX_SESSIONS`. Sessions sharing a connection
  take weighted turns for its stream credit and send buffer (section 8; urgency weighs, never starves) and each holds at
  most its part of the send buffer. The Ktor client's `HttpClient.webTransport` now opens sessions on the engine's
  pooled HTTP/3 connection of the URL's origin, shared with its requests (RFC 9114 section 3.3), and on further
  connections only when the server cannot take another session; a client keeps to one session per connection without
  flow control (`WebTransportException.ConnectionFull`, which `Http3Connection.webTransport` now throws for a session
  the connection cannot take, before anything is sent, where it threw IllegalStateException for a second session; the
  internal `webTransportOwningConnection` the engine used for its dedicated connections is gone). Requests and sessions
  on a shared connection are not taken in turns against each other. `Http3Endpoint` refuses settings whose sessions do not fit the
  QUIC connection's limits. All three initial limits at 0 turn flow control (and pooling) off. A draft-14 peer that
  leaves a session without credit is reported by the internal `WebTransportDiagnostics.creditStall`, which the Ktor
  server logs. Docs: `docs/guide/http3.md`, `docs/guide/ktor.md`.
- QUIC: `QuicStream.sendReleased` (experimental), the bytes of a sending half the connection's shared send buffer
  (`maxSendBuffer`) released so far, acknowledged or dropped by a reset, so a protocol multiplexing independent users
  over one connection can give each a share of it; `ConnectionCore.maxSendBuffer` tells the buffer's size. A stream
  whose count is followed also raises `StreamWritable` when acknowledgements release its bytes.
- Ktor server, `EngineMain`: `kuicksilver.tls.ocspStapling` (a DER OCSP response file, stapled on TCP and QUIC, read
  again every `kuicksilver.tls.reloadInterval`; a response that is not stapled, at startup or later, is logged as a
  warning) and `kuicksilver.connector.allowMisdirectedHosts` (`true`: no `421 Misdirected Request` on the deployment port, TLS or the
  cleartext port behind a TLS-terminating proxy) set what `tls { ocspStaplingFile(…) }` and the connectors' `allowMisdirectedHosts`
  set in code; the stapling needs the identity files. Ktor's `-sslPort` connector cannot express
  either: next to it the stapling is refused, and so is the gateway with the identity files; without them the gateway
  is accepted and exempts only the cleartext port.
- Certificate revocation (RFC 9325 section 7.5), experimental. Clients ask for a stapled OCSP response and check it
  (RFC 6960 section 3.2; RFC 6066 section 8) where `ksl` verifies the chain (`AnchoredCa`, `Platform` on Linux Native):
  `TlsConfig.revocation` (`RevocationPolicy.Off`, `StapledIfPresent` (the default: a server without a staple passes),
  `RequireStapled`); a revoked or unsatisfactory response fails with `bad_certificate_status_response`
  (`VerifyReason.Revoked`, the new `VerifyReason.InvalidStatusResponse`), and an RFC 7633 must-staple certificate needs a
  staple. Servers staple a configured response over TCP and QUIC (`TlsConfig.ocspStapling`, `OcspStapling` with
  `update`; the Ktor TLS connector's `ocspStapling`; per `sniSelector` identity, `ServerTlsOverride.ocspStapling`) only when it is for the leaf sent and fresh,
  and over TLS 1.3 and QUIC only when it fits the certificate's extensions (65527 bytes, RFC 8446 section 4.4.2). Application CRLs:
  `TrustConfig.AnchoredCa(roots, crls)` with `CertificateRevocationList` (also as a `ReloadableCa` bundle on servers).
  Under `TrustConfig.Platform` off Linux Native the OS verifier decides: Apple and Windows apply their own revocation
  policy, while on Android (its blocklist only) and the JVM (off unless the application enables it) nothing checks
  revocation; `Custom` and `Tofu` decide alone. Delta, indirect and reason-partitioned CRLs are refused. `ksl` gains
  `ksl_ctx_set_crls` and `ksl_ocsp_check` (ABI 7, additive). Docs: `docs/guide/tls.md`, "Certificate revocation".
- Compose Multiplatform demo (`samples/compose-demo`, not published): an Android and iOS app that downloads over
  Kuicksilver HTTP/3 with `http3 { migration = followDefaultNetwork(...) }` next to OkHttp (Android) or CIO and Darwin
  (iOS) while the network switches, with the `connectionMigrated` events and an optional `Range` resume of the TCP
  download; a lossy-network screen against its server behind `tc netem` (`server/netem.sh`); and a diagnostics screen
  for any URL with the `http3 { allowed }` switch. Its JVM server (`server/`) serves `/bytes/{n}` with `Range` and `/stream`.
  The Kuicksilver lane asks for HTTP/3 only (`H3Only`), so a fallback can never be shown as HTTP/3. `DemoLogicTest`
  covers the screen models and the server's tests its `Range` parsing; `MigrationDemoAndroidTest` is the emulator check
  of the release gate, run by `:androidApp:migrationDemoDeviceTest` against the server on the host. Its
  build verifies every plugin and dependency against `gradle/verification-metadata.xml`, which now also covers Compose
  Multiplatform, the AndroidX libraries it brings, OkHttp 5.5.1 and Ktor's CIO, Darwin and mock engines.
- Two samples for adopting the Ktor engines (not published; each a Gradle build of its own that takes
  `io.kuicksilver:*` by coordinates, verified against `gradle/verification-metadata.xml`). `samples/http3-server` is
  an HTTP/3 Ktor server in about twenty lines: `EngineMain` and an `application.conf` with TLS from PEM files
  (reloaded hourly), HTTP/2 and HTTP/1.1 on the same port, `Alt-Svc`, and the PROXY protocol switched on by
  `PROXY_TRUSTED_SOURCES`; its README has the `curl --http3` commands and a deployment note for HAProxy and nginx, and
  `Http3ServerTest` starts it with that file and checks HTTP/2 with `Alt-Svc` then HTTP/3, HTTP/3 only, HTTP/1.1, a
  PROXY v1 header naming the client and a client without one refused. `samples/webtransport-chat` is a WebTransport
  chat room: a Ktor server (`webTransport("/chat")`) and a client in common code (`HttpClient.webTransport`, compiled
  for the JVM, macOS and the iOS simulator) with a bidirectional stream per member for messages and membership,
  datagrams for typing indicators (relayed at most every 250 ms), refusals as session close codes (a taken name, a
  full room of 25, a bad line), control characters in messages replaced, a slow reader dropped once its 256-line queue
  is full and `ServerDraining` on a graceful stop. No server key is in common code: the JVM server loads its identity
  from PEM files, with the sample's public one only on loopback. `ChatTest` runs the server and its clients in one JVM
  over UDP. Both run in the CI `apple` job (the chat's iOS simulator compile in `apple-native`) and in the local gate.
- Engine interop bench (`kuicksilver-engine-interop`, not published; docs/spec/interop.md, "Engine interop"): the Ktor
  client engine against Ktor's Netty server (HTTP/1.1, HTTP/2 and HTTP/3) and CIO server and a plain Netty server (1xx,
  trailers, GOAWAY), and the Ktor server engine against Ktor's CIO, OkHttp and Java client engines, OkHttp and the JDK's
  HttpClient on their own APIs and Netty's HTTP/3 client, in one JVM over loopback: bodies, fields, statuses, HEAD and
  304, cancellation, timeouts, graceful stop, TLS trust and ALPN, and WebSockets (fragments, Ping, close codes,
  permessage-deflate). It runs as the step `jvm: engine interop (Ktor engines, OkHttp, JDK, Netty)` of the gate and
  of CI.
- SwiftPM: Kuicksilver is a Swift package,
  [kuicksilver/kuicksilver-swift](https://github.com/kuicksilver/kuicksilver-swift), a repository without source code
  whose binary target is `Kuicksilver.xcframework.zip`, attached to every GitHub release from 0.3.0 and signed with the
  release key. A Swift-only app adds `.package(url: "https://github.com/kuicksilver/kuicksilver-swift",
  .upToNextMinor(from: "0.3.0"))` instead of building the xcframework from a checkout (docs/guide/ios.md, "Swift only");
  a prerelease is named exactly (`exact: "0.3.0-rc1"`), since SwiftPM never picks one for a version range.
  `tools/release/xcframework.sh` builds the zip reproducibly (the same checksum from any checkout directory);
  `local-release.sh` builds it, signs it, lists it in the provenance and prepares the package repository's next commit
  with its checksum (`tools/release/swift-package.sh`, from `tools/release/swift-package/`), which the maintainer signs,
  tags `<version>` with the release key and pushes after the GitHub release; `verify-release.sh` checks that the
  package's `Package.swift` names the signed release asset. Each framework of the xcframework carries Kuicksilver's
  `LICENSE` and `NOTICE` and OpenSSL's licence. `KuicksilverInfo.VERSION` in the xcframework is now the version it was
  built as, not the `-SNAPSHOT` fallback.
- CI: `.github/workflows/public-h3.yml` (weekly and by hand) runs the Ktor client against public HTTP/3 servers, each a
  different QUIC implementation: Cloudflare, Google, Meta, Fastly, LiteSpeed and nginx. Per target: HTTP/3 with `H3Only`
  (ALPN `h3`, the negotiated QUIC version), `Alt-Svc` discovery from an HTTP/2 first contact, 0-RTT resumption, a
  migration to a new local port, and on Cloudflare ECH over HTTP/3 with the configuration of its HTTPS record, each judged
  from the client's diagnostics. A server that changed or could not be reached is a warning annotation; the job fails only
  when a verdict blames the client twice in a row, or when a check passes on none of three or more reachable targets
  while a hand-built Version Negotiation probe shows that UDP to port 443 gets through (docs/how-we-verify.md, "Public
  HTTP/3 servers"). The job summary has a table per run, and the qlog traces of the
  checks that did not pass are an artifact. By hand where UDP/443 is open:
  `./gradlew --max-workers=2 :kuicksilver-ktor-client:publicH3Check`; not part of `check` or `jvmTest`, and not in the
  release gate. Targets checked 2026-11-25.
- CI: `.github/workflows/gradle-wrapper.yml` validates `gradle/wrapper/gradle-wrapper.jar` against the official Gradle
  releases (Gradle's wrapper-validation action) on every push and pull request to `main` and `release/**`.
- WebSockets over HTTP/2 (RFC 8441, Extended CONNECT; `docs/guide/ktor.md`, "WebSockets over HTTP/2"), in both Ktor
  engines. Server: with HTTP/2 on (the default since), `webSockets { overHttp2 }` (`EngineMain` key
  `kuicksilver.webSockets.overHttp2`; on by default, as `overHttp3`) advertises SETTINGS_ENABLE_CONNECT_PROTOCOL
  and serves `webSocket {}` routes over an Extended CONNECT with `:protocol = websocket`, answered `:status 200`; another
  protocol or a classic CONNECT gets 501, a Sec-WebSocket-Version other than one 13 gets 400 with `sec-websocket-version: 13` (RFC 6455 section
  4.2.1; no 426, which needs Upgrade), and a route that is not a WebSocket one cannot answer the CONNECT with a 2xx (501). Client: a `wss://`
  WebSocket goes over an HTTP/2 connection to its origin that is there already and whose server allows Extended CONNECT,
  once that server's SETTINGS arrived (RFC 8441 section 3, waited for at most 1 s); otherwise it opens a connection of its own with `http/1.1`
  only, as before. Its handshake answer's extensions and subprotocol are checked against the offer (RFC 6455 section
  4.1); the session's frames go within the stream's flow-control windows and through the same frame guard as over
  HTTP/1.1 and HTTP/3; an orderly close is the stream's END_STREAM, anything else a RST_STREAM CANCEL. In
  `kuicksilver-http2` (internal API): `H2ServerConnection.start(enableConnectProtocol)`, `H2ServerStream.protocol`,
  `H2ClientConnection.open(protocol)`, `serverAllowsExtendedConnect`, `awaitServerSettings()` and
  `H2ClientStream.awaitServerEnd()`; a CONNECT answered with a 2xx is a tunnel (RFC 9113 section 8.5: a HEADERS frame on
  it is a stream error PROTOCOL_ERROR, no trailers are sent on it, a content-length does not apply), a server that takes
  SETTINGS_ENABLE_CONNECT_PROTOCOL back ends the connection with PROTOCOL_ERROR, and `:protocol` must be a token.
- Ktor client: `HttpClient.clearAlternativeServices(origin)` (experimental) for RFC 7838 section 9.4: "any alternative
  service information MUST be removed when origin-specific data is cleared (typically, when cookies [RFC6265] are
  cleared)". It forgets, under the engine's lock, the cached alternatives of one origin or of all (persistent ones too,
  from a `FileAltSvcStore`'s file before it returns), their broken marks and RTTs; call it where the application clears
  cookies or site data. `AltSvcStore.clear()` (experimental) backs it: a default method that throws
  `UnsupportedOperationException`, so stores written for 0.2.x keep working (for them a full clear removes the origins
  seen since the client started, with a warning that others kept from earlier may remain, and the call returns false);
  override it for section 9.4. `clearAlternativeServices` returns whether everything asked for was removed.
- HTTP/2: the ALTSVC frame (RFC 7838 section 4, type 0xa). The Ktor server sends the engine's `Alt-Svc` value as one on
  HTTP/2 besides the field (see the HTTP/2 server entry); the Ktor client learns from it as from the header: a frame on a
  request stream for the connection's origin, one on stream 0 only when its Origin is that origin, in `Auto`, never
  through a proxy, the latest frame per origin learned by one coroutine in order of arrival. Frames section 4 says to
  ignore are ignored, a server ignores the frame, and each one costs a glitch.
- Ktor client: `Http3ConnectionMigration.networks` (experimental): the networks a migration hook follows. The
  `followDefaultNetwork` factories return their system source, and while `networkId` is not set it is the engine's
  network: a change resets broken marks and QUIC confirmation, drops the `Alt-Svc` alternatives without `persist=1`
  (RFC 7838 section 2.2) and flushes the HTTPS record cache, which such an engine now keeps. `networkId` wins when set.
  On iOS and macOS the followed network is the default path's interface, gateways and the interface's addresses
  (`nwPathIdentities()`, compared in memory only; its `toString` is a hash, never the addresses), so a move between
  Wi-Fi networks on one interface is a change too; on Android the `Network`. Every update the source reports, changed
  or not, flushes the HTTPS record cache (RFC 9460 section 12). Neither survives a restart, so a followed value is never stored, and its first value after
  a start counts as a change, as for what was learned before it came (requests wait for it until 200 ms after the client
  was created, one deadline for all). A store that throws while a change is applied loses that change, not the following.
- Ktor client: `AltSvcStore.networkId` (experimental): the network the stored alternatives were learned on.
  `InMemoryAltSvcStore` keeps it, `FileAltSvcStore` writes it as the file's first line (which earlier versions skip), and
  the engine compares it with the first network `networkId` reports, so alternatives without `persist=1` learned on
  another network before a restart are dropped (RFC 7838 section 2.2). An application's store that keeps none loses
  those at each start.
- Documentation site: the API reference of the published modules (Dokka HTML, with module and package descriptions,
  source links to the release tag and links into the kotlinx-coroutines, kotlinx-io and Ktor references) and the guide
  as HTML, per version, at <https://kuicksilver.github.io/kuicksilver/> (`/<version>/api/`, `/<version>/guide/`,
  `/latest/`), from 0.3.0 on. Declarations annotated `@InternalKuicksilverApi` are left out of the reference.
  `tools/docs/site.sh <version> <outdir>` builds it locally, offline once the dependencies are cached;
  `.github/workflows/pages.yml` publishes it when a GitHub release is published (docs/release.md, "Every release").
  `./gradlew :dokkaGenerate` writes the API reference alone to `build/dokka/html`.
- Docs: [Why QUIC](docs/why-quic.md), HTTP/3 against HTTP/1.1 and HTTP/2 over TCP (Kuicksilver's own TCP client and
  OkHttp) with measured numbers: 10 MiB downloads over a grid of RTT and loss, 20 parallel requests (head-of-line
  blocking), time to first byte on a new connection (with 0-RTT), and an address change in the middle of a 50 MiB
  download, plus when QUIC does not help. `tools/bench/why-quic.sh` runs it in one container with `tc netem` on the
  loopback and generates the page's tables from `docs/benchmarks/why-quic.csv`; OkHttp is a dependency of the
  unpublished `kuicksilver-soak` module only.
- CI: the non-blocking job `openssl-next` (weekly, or `only=openssl-next` by hand) builds the OpenSSL release pinned by
  version, SHA-256 and signing key in `gradle/openssl-next.toml` (the next 4.x release, tried there before the bundled
  pin moves to it; 4.1.1, the bundled release, until a newer one is pinned) on linux-x64 and macos-arm64 and runs the
  `ksl` C tests and a JVM smoke test against it. It is never required and produces no release artifact.
  `KSL_OPENSSL_PIN` (`tools/openssl/fetch.sh`, `build.sh`) and `-Pkuicksilver.openssl.pin` select the pin profile;
  `KSL_OPENSSL_OUT` (`tools/c-test.sh`) only names the directory of the OpenSSL builds.
- System OpenSSL builds (Linux): the accepted version range has one switch, `KSL_SYSTEM_OPENSSL_MAX_MAJOR` (default 3),
  and `tools/ci/system-openssl.sh` follows it. A system OpenSSL 4.x is prepared but still refused by default
  (`KSL_INIT_VERSION`); a C test keeps it so. Not supported in 0.3.0 for system builds; the bundled OpenSSL is 4.1.1
  ([stability](docs/stability.md#openssl)).
- QUIC: `loops > 1` on macOS, iOS and Windows, and with a caller-supplied `DatagramIo`. Where the kernel does not balance
  a port over `SO_REUSEPORT` sockets (Darwin hands every datagram to one socket, Windows binds exclusively), the loops
  share one socket: one receiver thread hands each datagram to the loop its connection ID names (a new client's Initial
  by a keyed hash of its connection ID, the same loop for its retransmissions), and each loop sends through its own
  `ksl_udp_sender` clone (a caller's socket under a lock). A migrated client reaches its loop with no forwarding; a peer's
  Stateless Reset reaches the loop whose connection holds its token, and an ICMP Packet Too Big (Linux, Android) is
  offered to every loop. A failed preferred-address socket takes the preferred address down, not the endpoint. A loop
  that falls more than 512 datagrams behind loses its own datagrams, counted in the new
  `EndpointStats.datagramsDispatchDropped`; the receiver never waits for it. Linux and Android keep a socket per loop.
  Handshakes and many connections spread over the loops; one connection is not faster with more loops. See
  docs/guide/quic.md, "Several loops on one port". Measured on an Apple Silicon Mac (docs/benchmarks.md, "Several loops on one
  socket"): 4 loops complete 3.3–3.5 times the handshakes of one; 8 bulk connections move 1.2–1.3 times the bytes,
  capped by the receiver's one `recvmsg` per datagram on Darwin.
- Native: `KSL_GET_RENEGOTIATION`, a getter that reports a peer's TLS 1.2 renegotiation attempt on an established TCP
  session (a server's HelloRequest, a client's ClientHello), which OpenSSL refuses with a `no_renegotiation` warning as
  before; the `ksl_tcp_read` that refused one answers `KSL_OK` with nothing read, so the caller looks before it reads what
  came after it. Additive under ABI 7. `TlsConnection` fails the input of an `h2` connection at such an attempt (RFC 9113
  section 9.2.1) and reports it on any connection (`renegotiationAttempted`, internal API); other protocols go on as
  before.
- Native: `ksl_udp_sender`, a send-only clone of a `ksl_udp` socket with its own send scratch, so several threads send on
  one UDP socket (one per clone); it shares the descriptor, which closes with the last close of the group in any order,
  copies the granted flags (GSO/USO, ECN, DF, PKTINFO), and refuses to receive (`KSL_E_NOT_SUPPORTED`). Linux, Apple and
  Windows; additive under ABI 7. Kotlin: `KslUdpSocket.sender()` (internal API). New error code `KSL_E_NO_MEMORY` for a
  failed allocation in `ksl_udp_sender` and `ksl_udp_open` (which answered `KSL_E_BAD_ARG` for it).
- QUIC: routable server connection IDs for QUIC-LB load balancers (draft-ietf-quic-load-balancers-21), experimental:
  `QuicEndpointConfig.loadBalancer = QuicLbConfig(configId, serverId, nonceLength, key)` writes the server ID into
  every server connection ID (config rotation bits and self-encoded length in the first octet; with a key, made by
  `QuicCrypto.newLoadBalancerKey(bytes)` so the bytes live in `ksl` only, the server ID and nonce are AES-encrypted,
  single-pass or four-pass). `QuicEndpoint.updateLoadBalancer` (also `Http3Endpoint`, the sans-IO `EndpointCore`, and the
  Ktor engine's `http3 { endpoint { loadBalancer } }` / `engine.updateLoadBalancer`) rotates to a new configuration: each live connection
  gets one NEW_CONNECTION_ID under it that retires its earlier IDs, a second change waits for those retirements, and
  `null` issues unroutable `0b111` IDs. Nonces never repeat within a process for a key (shared by every endpoint and
  server ID using it); `QuicLbConfig.nonceReservation` carries the counter (and in clear a permutation secret) across
  restarts (a plaintext configuration must have one), otherwise each process start needs a fresh key. After a Retry the
  connection keeps the Retry's SCID as its one server ID. Spent nonces turn the endpoint
  unroutable, counted in `EndpointStats.loadBalancerNoncesExhausted`; failed reservations and nonces spent unused have
  their own counters. Every endpoint keeps its own copy of the configuration key.
  Plaintext and unroutable connections hand out only their handshake ID, unroutable ones with
  `disable_active_migration`. Several loops on one port share the configuration; the owner of an ID is the loop it
  hashes to, and only it answers a Stateless Reset, within the rate limit, for an ID of the current or previous
  configuration that decrypts to this server's ID (decryptions have their own rate limit). `ksl_key_lb`,
  `ksl_key_lb_dup`, `ksl_key_lb_derive` and `ksl_key_ecb16` are additive under ABI 7. See docs/guide/quic.md, "Behind a load balancer".
- Docs: [compatibility shims](docs/spec/compat-shims.md), every place where Kuicksilver departs from or goes beyond a
  standard only for a peer that lags behind or breaks it (WebTransport draft-02 and draft-14 for browsers, the pre-IANA
  `reset_stream_at` codepoint, quiche's FIN handling), each with its peers, the standard text, where it lives, its default, tests,
  risk and removal condition; linked from the RFC compliance summary and the interop results.
- Docs: every guide page opens with what it is for, what you need before you start (artifacts, versions, certificate) and a minimal example or a link to the section that has one; section pointers like "below" are links.
- Docs: a generated reliability page, `docs/reliability.md`, with the interop cells of the latest matrix, fuzzing hours
  and executions per target, soak results (duration, resource trends, flatness verdicts), the count of `negative_*`
  tests per module and the gate record. `tools/report/reliability.sh` reads the existing artifacts only (no network,
  deterministic output, "not measured in this gate" where an artifact is missing; `--check` fails instead) and
  `tools/report/reliability-test.sh` covers it (a lint step of the gate and of `build.yml`); the release procedure
  regenerates the page in the release-preparation commit.
- Soak: the report (`SoakResult.write()`) names the UTC start and the commit of the run (`Run: …` under the title).
- Ktor client: HTTPS resource records (RFC 9460) as a source of HTTP/3, opt-in and experimental:
  `http3 { httpsRecords = HttpsRecordSource.Exchange { query -> ... } }` (your DNS-over-HTTPS client, RFC 8484 wire
  format) or `HttpsRecordSource.System`. In `Auto` mode an `https://` request to a host name looks up the origin's
  records (following AliasMode) and connects to their endpoints in priority order over the transports each allows
  (RFC 9460 section 3): a record with `alpn=h3` lets the first request race HTTP/3 at once, TCP goes to the record's
  target and port, and an endpoint that fails is followed by the next, then by the origin; the certificate is still
  checked against the origin's name. `Exchange(secure = true)` declares answers protected (DoH, DoT, DNSSEC): a failed
  lookup then abandons the request (RFC 9460 section 3.1); `ProtectedSystem { ... }` and, on Android,
  `HttpsRecordSource.followingPrivateDns(connectivity)` (strict Private DNS) do the same for the system resolver. A cached `Alt-Svc` alternative's own HTTPS records decide
  where its HTTP/3 goes (section 9.3). An `http://` request to an origin with HTTPS records is answered by the engine
  with a 307 to its `https` URL, which Ktor follows (section 9.5). The request waits for
  the records at most `network { httpsRecordWait }` (50 ms) after the origin's addresses resolved; answers are cached by TTL
  and dropped on a network change. New `KuicksilverEventListener.httpsRecordUsed` and `AlternativeSource.HttpsRecord`
  (reserved before). `HttpsRecordSource.System` asks the system resolver: `res_nquery` on Linux, `DNSServiceQueryRecord`
  on macOS and iOS, `DnsQuery_W` on Windows (new `ksl_dns_query`, additive under ksl ABI 7; the Linux libraries now
  need `libresolv.so.2`, the Windows ones `dnsapi.dll`), `DnsResolver.rawQuery` on Android from API 29 (none below it).
  `docs/guide/ktor.md`, "HTTPS records".
- Docs: `llms-full.txt`, the guides in one file for language-model readers (generated by `tools/check/llms-full.sh`;
  `llms.txt` links it and lists the HTTP/2 sections). The configuration reference has a *Since* column, a table for
  `Http2Settings` and `SessionTicketConfig` and a map of where each option is set; the troubleshooting guide starts
  with a symptom index and has entries for ALPN mismatches and for refusals and limits, and names every
  `FallbackReason` and `ProtocolReason`. The lint step checks all of it against the code: `config-table.sh` (every
  public option has a row with the right default and release), `troubleshooting-msgs.sh` (every quoted message,
  exception and code exists in the source), `llms-full.sh --check`, and the HTTP/2 server sample is compiled by
  `GuideSamplesTest`.
- Ktor client: HTTP/3 connections can follow the device's network (connection migration, RFC 9000 section 9;
  `docs/guide/ktor.md`, "Connection migration"), opt-in and experimental: `http3 { migration = ... }` takes an
  `Http3ConnectionMigration`, with `Http3ConnectionMigration.followDefaultNetwork(connectivity)` on Android
  (`ConnectivityManager`) and `followDefaultNetwork()` on iOS and macOS (`NWPathMonitor`); elsewhere it wraps a
  `NetworkMigrator` over a source of your own. Every pooled HTTP/3 connection then moves to the new default network once
  its handshake has completed, over a validated path with a fresh connection ID, so a download carries on across a
  switch from Wi-Fi to the mobile network (without it a connection survives only if the system happens to route its
  unbound socket over the new network and the server follows that as a NAT rebinding); the transport still
  refuses to move before confirmation, towards a server that sent `disable_active_migration` or uses zero-length
  connection IDs, and onto a path that does not validate. New `KuicksilverEventListener.connectionMigrated(origin,
  event)` reports each step (a failed move is also logged at `Info`, a server that does not allow migration at
  `Debug`). Off by default, so 0.2's behaviour is unchanged; `networkId` stays separate. HTTP/1.1, HTTP/2 and the
  extra connections a server's WebTransport session limit makes do not migrate.
  A WebSocket over HTTP/3 (RFC 9220) moves with its connection: with the option and a server that allows active
  migration, the session carries on across the switch with no reconnect, every message both ways arriving once and in
  order (`ClientMigrationTest.webSocketSurvivesNetworkSwitch`; the network switch is simulated over loopback, the old
  socket going deaf once the connection moved); without the option it ends with the old network at the idle timeout,
  `closeReason` 1006. WebSockets over HTTP/1.1 and HTTP/2 do not migrate.
- QUIC: experimental `MigrationRefusedException` (an `IllegalStateException`, as before) with a `MigrationRefusal`
  reason (`NotConfirmed`, `DisabledByPeer`, `ZeroLengthConnectionId`) is what `QuicConnection.addPath`, `migrate` and a
  `NetworkMigrator` throw or report when the transport refuses a new path (RFC 9000 sections 9 and 9.5).
- Docs: a deployment guide for the HTTP/3 server (`docs/guide/deployment.md`): TCP and UDP on one port number and what
  the engine's `Alt-Svc` names (with a sample for a public port that differs from the bound one), firewalls and
  security groups, Docker and Kubernetes (mixed-protocol `LoadBalancer` Services, the client address and the per-IP
  connection limit), L4 load balancers versus proxies that terminate HTTP/3 (AWS NLB, Cloudflare, nginx; checked against
  their documentation), connection IDs without QUIC-LB, UDP socket buffers per OS (what Kuicksilver asks for and how to
  raise the Linux limits), GSO/GRO and `http3 { endpoint { loops } }`, certificates and their rotation, the run-time HTTP/3 switches,
  security limits, observability, and a checklist from symptom to cause. Linked from the README, `llms.txt` and the
  Ktor, QUIC and troubleshooting guides.
- Ktor server: TCP connection limits (`docs/guide/ktor.md`, "Connection limits"; threat model 3.2), experimental:
  `tcp { maxConnections }` (10,000 per connector, HTTP/1.1 and HTTP/2 alike, TLS handshakes included) is taken before
  `accept()`, so at the limit a connector stops accepting and the OS backlog holds new clients, as Go's
  `netutil.LimitListener`, Jetty and nginx do; `tcp { maxConnectionsPerIp }` (off by default; enable it, e.g. 256, only on
  a server that faces its clients directly: behind a proxy, load balancer, SNAT or NAT every client shares one address)
  resets one more connection from that address right after `accept()`, before its TLS handshake, which a proxy in
  front reports as 502/503. An address is its bytes (no reverse lookup), IPv4-mapped peers count as IPv4 and IPv6 peers
  by their whole address (a /64 holder gets around it), as QUIC `maxConnectionsPerIp`. `KuicksilverServerEventListener.connectionRefused(protocol, remote, reason)` reports a client
  closed at accept (`per-IP limit`, or `HTTP/2 repeat offender` for `http2 { repeatOffenderPenalty }`), the application log
  gets at most one warning per 10 s, and the soak probe counts `server.tcpConnections` and `server.tcpRefusedPerIp`.
  `EngineMain` keys `kuicksilver.tcp.maxConnections` and `kuicksilver.tcp.maxConnectionsPerIp` (`off` by default).
- TLS: experimental `VerifyReason.WeakKey` and `VerifyReason.WeakSignature` (alert `bad_certificate`) name a peer chain
  refused for a key or a certificate signature below 112 security bits (see "Changed").
- Ktor server: HTTP/2 over TLS (RFC 9113; `docs/guide/ktor.md`, "HTTP/2 on the server"): `http2 { enabled }`
  (`EngineMain` key `kuicksilver.http2.enabled`; on by default, see "Changed") makes every TLS connector offer `h2`
  before `http/1.1` in ALPN, and `http2 { settings { } }` (experimental) takes the windows and limits. Each stream is a
  Ktor call (`httpVersion` "HTTP/2"); requests are checked against RFC 9113 section 8 (a malformed one is reset with
  PROTOCOL_ERROR before any handler runs, a field section above the limit gets 431), responses go out without
  connection-specific fields, the engine's `Alt-Svc` goes on every response as the field ("Alt-Svc header fields remain
  valid in responses delivered over HTTP/2", RFC 7838 section 3) and as an ALTSVC frame ("servers SHOULD instead send an
  ALTSVC frame") ahead of the response, once per origin and value on a connection and again 12 hours after the last one,
  content within the client's flow-control windows and never past or short of its `Content-Length` (the stream is reset
  instead). One stream's failure (a client's reset, a handler's exception) ends that stream only, and the server never
  answers a client's RST_STREAM with one. The client's preface and field blocks are bounded by `requestHeaderTimeout`,
  request content and idle connections by `tcp { idleTimeout }`; a client's RST_STREAM cancels its handler, and a stop
  sends the two-step GOAWAY (RFC 9113 section 6.8). TLS 1.3 by default (TLS 1.2 on request and h2c on request, both
  below), no server push; WebSockets over HTTP/2 (RFC 8441), below. The event listener reports `HTTP_2_0`, and the soak
  probe counts `server.h2Connections` and `server.h2Streams`. Flood defences in the engine on top of the per-connection
  limits of `Http2Settings`: a reset stream's handler is cancelled and counts toward SETTINGS_MAX_CONCURRENT_STREAMS
  until it returns (Rapid Reset, MadeYouReset); a connection that is over gets the send-stall deadline for what it still
  has to write, for as long as the client takes it; experimental `http2 { repeatOffenderPenalty }` (`EngineMain` key
  `kuicksilver.http2.repeatOffenderPenalty`; off by default) closes at accept, for that long, the TCP connections of an
  address whose HTTP/2 connections ended in a flood limit three times within a minute (IPv6 by its /56): only for a
  server that sees real client addresses, never behind a NAT or a source-rewriting load balancer. The server passes
  h2spec 2.6.0, all 146 cases (`tools/interop/h2spec.sh`).
- Ktor client: HTTP/2 over TLS (RFC 9113; `docs/guide/ktor.md`, "HTTP/2 on the client"). Every `https://` connection
  over TCP offers `h2` and `http/1.1` in ALPN (also through HTTP CONNECT and SOCKS5 proxies; never for `http://`, no h2c,
  and never on a WebSocket's own connection; WebSockets over HTTP/2, RFC 8441, below); a server that picks `h2` gets one multiplexed connection per
  route while it has a free stream under its SETTINGS_MAX_CONCURRENT_STREAMS, a second one when it is full, within
  `maxConnectionsPerRoute`. Requests that start together toward a new origin open one connection: one connects while the others wait for it
  (RFC 9113 section 9.1). A request the
  server did not process (GOAWAY above its stream, REFUSED_STREAM; RFC 9113 section 8.7) goes again, at most twice, for
  any method; HTTP_1_1_REQUIRED makes the route offer only `http/1.1` for 5 minutes, doubling up to 2 days (new
  `FallbackReason.H2Refused`), and repeats the request over HTTP/1.1 when that is safe (not processed, or idempotent with a
  body that can be sent again; otherwise the call fails with the new `Http11RequiredException`, and the application may
  repeat it); any other HTTP/2 failure fails the call with the new
  `Http2Exception` (experimental, in `kuicksilver-http2`). Responses are checked against RFC 9113 section 8 (a malformed
  one fails the call); flow control follows the application's reading; the server's preface must arrive within the
  connect timeout, a connection quiet for 10 s is checked with a PING before it takes a request, and an optional PING
  interval closes a silent connection. A client that allows TLS 1.2 (`tls { versions = TlsVersions.Tls12And13 }`) offers
  `h2` too and speaks it with a TLS 1.2 server (RFC 9113 section 9.2: SNI, no compression, ECDHE with AEAD suites only,
  none of them prohibited by section 9.2.2); a server's renegotiation request (a HelloRequest) is refused and ends the
  connection with a connection error of type PROTOCOL_ERROR (section 9.2.1), the calls on it failing with
  `Http2Exception.ConnectionClosed`. Configuration:
  `engine { http2 { enabled; pingInterval; settings { } } }` (`Http2ClientConfig`; `settings` experimental); `enabled = false` offers only
  `http/1.1`, as in 0.2. The HTTP/3 kill switch (`http3 { allowed }`) does not turn HTTP/2 off. Responses report
  `HttpProtocolVersion.HTTP_2_0`, as do `ProtocolDiagnostics.protocol`, `connectionAcquired` and the race's
  `raceEnded(winner)`; the resource probe adds `client.h2Connections`, `client.h2Streams`, `client.h2Routes` and
  `client.h2Refused`.
- HTTP/2 module: the RFC 9113 section 8 field and message rules (`io.kuicksilver.http2.message`, a port of
  `kuicksilver-http3`'s), with the shared cases in `tools/vectors/http-fields.json` that both modules' tests run
  (`tools/http/gen-field-vectors.py`, checked in the local gate); a coroutine runtime over ktor-io channels that drives the
  connection core for the engines (ktor-io and kotlinx-coroutines are now API dependencies of `kuicksilver-http2`); and
  the fuzz target `http2.connectionClient`.

- Ktor server: HTTP/3 can be stopped from advertising, or drained, at run time without a restart (experimental
  `KuicksilverApplicationEngine.http3Advertising` and `Http3Advertising`; `docs/guide/ktor.md`, "Turning HTTP/3 off on
  the server"). `On` (the default) advertises `Alt-Svc: h3=":<port>"; ma=86400` as before; `Clear` sends `Alt-Svc: clear`
  (RFC 7838 sections 2.2 and 3) on HTTP/1.1 and HTTP/3 responses while HTTP/3 keeps serving; `Drain` also sends GOAWAY to
  every live HTTP/3 connection (RFC 9114 section 5.2: requests in flight complete; no drain deadline yet for WebSocket
  and WebTransport sessions) and refuses new QUIC connections at their first Initial with CONNECTION_REFUSED (RFC 9000
  section 5.2.2), keeping the UDP socket bound. Each response and each new client Initial reads the
  current value, so a keep-alive connection follows a change at its next response. With `altSvc = false` no `Alt-Svc` is
  sent in any mode; an application's own `Alt-Svc` is never replaced. HTTP/1.1 responses read the engine's `Alt-Svc`
  per response now instead of once per connection.
- Documentation: `docs/process.md`, how every change is checked before it reaches a release (a test that fails
  first, code review and a check against the RFC text, reference stacks, the compliance matrix and threat model, the
  local gate and its coverage, hosted CI, soak and fuzzing, signed releases with SBOM and provenance, and what is
  manual or partial today).
- TLS: certificate rotation without a restart (experimental `TlsIdentity.Reloadable`, `TlsIdentity.reloadable`;
  `docs/guide/tls.md`, "Rotating the server certificate"). `reload(next)` makes `next` the identity of every handshake
  that starts afterwards, over TCP and QUIC; each handshake takes chain and key from one snapshot, and running
  connections keep theirs. A closed identity, an expired leaf and a leaf not valid yet (beyond 5 minutes of clock skew)
  are refused and the old identity stays; the replaced one is closed and its native key freed once no connection uses it.
  Tickets are bound to the leaf they were issued under, so a ticket from before a reload is not resumed (a full
  handshake with the new certificate; its 0-RTT refused).
- Ktor server: certificate rotation without a restart (`docs/guide/ktor.md`, "Certificate rotation"). A connector's
  identity (`tls { identity }`, on the engine or a connector) may be a `TlsIdentity.Reloadable`: HTTP/1.1 and HTTP/3 handshakes after a
  `reload` present the new certificate, open connections keep theirs. `EngineMain` watches its PEM files with the new
  key `kuicksilver.tls.reloadInterval` (`tls { reloadInterval }`; off by default, at least 1 s): a changed
  chain is applied once two reads a second apart agree and the key matches; a failure keeps the identity in use, is
  logged once (never with key material) and retried after 1 s, then twice as long each time up to the interval.
  `EngineMain` now reads the key file without making a `String` of it or leaving it in kotlinx-io's pooled buffers
  (a buffer of its own, wiped), refuses PEM files above 1 MiB, and closes the identity it made when the server stops. The
  watcher reads the files again a second after a reload and refuses a chain file that also holds a private key (as
  `EngineMain` does at startup when reloading is on). A watcher read that never returns no longer holds up the stop.
- TLS: client CA rotation without a restart (experimental `TrustConfig.ReloadableCa`, `TrustConfig.reloadable`;
  `docs/guide/tls.md`, "Rotating the client CA"). A server's client-certificate trust (`tls { clientTrust }` in the Ktor server) may be a `ReloadableCa`
  (alone or as the base of `Pinned`). Once `reload(next)` returns, no handshake, over TCP or QUIC, accepts a client
  certificate that only a CA missing from `next` vouches for: a handshake takes the bundle when its ClientHello arrives,
  and one that completes after a reload replaced its certificates verifies the client's chain again against the current
  bundle (security level and the pins of a `Pinned` on the new path included). A reload to the same certificates changes
  nothing. Established connections are not affected. A bundle with no certificate valid now is refused and the old one
  stays. A session authenticated under the old bundle is not resumed, TLS 1.3 and TLS 1.2 tickets and QUIC's alike (the
  server's session ID context covers the bundle's certificates as a set, so a CA re-issued on its key counts as another
  bundle while reordered or repeated certificates do not), so a client of a dropped CA cannot come back with a ticket. Shared server contexts are kept per identity snapshot and
  bundle; the first handshake under the new bundle replaces the old bundle's context, which is freed with its last
  connection. With `clientAuth` None the bundle plays no part and a reload changes nothing. A client configuration with a
  `ReloadableCa` throws `TlsException.Config`.
- Ktor server: `EngineMain` keys `kuicksilver.tls.clientAuth` (`none`, `optional`, `required`) and
  `kuicksilver.tls.clientCa` (a PEM file of CA certificates) ask for client certificates on the deployment port. With
  `kuicksilver.tls.reloadInterval` the CA file is watched like the identity's files (two equal reads a second apart,
  retries with backoff, one warning per distinct failure, a file holding a private key refused) and new handshakes verify
  against the renewed bundle (`docs/guide/ktor.md`, "Certificate rotation"). A CA file with certificates that are not
  CA certificates (each would be an anchor) is applied with a warning. On the JVM the keys cannot be combined with a
  `-sslPort` connector, whose `ktor.security.ssl.trustStore` decides client certificates: the start is refused. A
  server's `tls { clientTrust }` may be a `TrustConfig.ReloadableCa`, shared by its TCP and QUIC handshakes (HTTP/1.1, HTTP/2 and
  HTTP/3).
- Ktor client: experimental `FileAltSvcStore(file: java.io.File)` on the JVM and Android, for an Android app's
  `File(context.filesDir, "altsvc.tsv")` (`docs/guide/ktor.md`, "Discovery and Alt-Svc"). It works on API 24 and 25 too:
  nothing on its path uses `java.nio.file` or `File.toPath()`, which arrived in API 26. The `kotlinx.io.files.Path`
  constructor is unchanged.
- QUIC: experimental `qlogDirectory(context, name)` on Android (`io.kuicksilver.quic.qlog`), the qlog counterpart of
  `keylogFile(context, name)`: a `DirectoryQlogSink` for the directory `name` (default `kuicksilver-qlog`) in the app's
  cache directory, which is private and not backed up. The directory is created owner-only (0700) and checked at once.
  Below API 26 it throws `IllegalArgumentException`, as `DirectoryQlogSink` refuses there (`docs/guide/quic.md`, "qlog").
- QUIC: experimental `QuicConnection.peerSupportsDatagrams`, true once the peer advertised `max_datagram_frame_size`
  above 0 (RFC 9221 section 3), exactly when `sendDatagram` does not answer `PeerDoesNotSupport`. `maxDatagramSize` is 0
  without support and also with a limit of 2 (room for an empty datagram only) or 1 (room for none: even an empty datagram is `TooLarge(0)`); this
  tells them apart.
- HTTP/2: a new published module, `kuicksilver-http2` (ADR-0017, superseding ADR-0009), with HTTP/2 (RFC 9113) and
  HPACK (RFC 7541) as a sans-IO core for the Ktor engines; it depends only on `kuicksilver-native` and is in the BOM. Its
  HPACK static and Huffman tables and the RFC 7541 appendix C vectors (`tools/vectors/`) are generated from the RFC text
  by `tools/http/gen-tables.py`, whose `--check` also verifies that `kuicksilver-http3` carries the same Huffman table.
  The module's frame codec (RFC 9113 sections 4 and 6) checks every declared frame length against the frame's type and
  the local SETTINGS_MAX_FRAME_SIZE before buffering anything and streams frames of unknown types past unbuffered;
  `Http2ErrorCode` (experimental) lists the section 7 error codes.
  HPACK (RFC 7541) matches appendix C byte for byte; the decoder bounds the decoded field list (an "HPACK bomb" of
  references stops at the limit and allocates nothing per reference) while keeping its table in step, rejects integers
  above 31 bits, oversized strings before allocating them and invalid Huffman padding; the encoder never indexes
  credentials and follows the peer's table size.
  The connection core (RFC 9113 sections 3.4, 5, 6) runs the preface, stream states, SETTINGS with an acknowledgement
  deadline, flow control that returns credit only as the application reads (with window auto-tuning), PING and a two-phase
  GOAWAY, and bounds every flood per connection: CONTINUATION frames and field-block bytes before decoding, queued control
  frames, empty DATA frames, a glitch budget for PRIORITY, SETTINGS after the peer's preface, unknown frames, PINGs with nothing of ours in between
  and the stream errors the peer causes (MadeYouReset), a server's budget for the client's RST_STREAM frames (Rapid Reset), with reset streams counted
  until their handler returns. Field lists are HPACK-encoded in wire order. New experimental `Http2Settings`.
  New fuzz targets `http2.frames`, `http2.hpackDecode`, `http2.connectionServer` and `http2.hpackRoundTrip` (differential),
  with seeds from `tools/http/gen-fuzz-seeds.py`.
- HTTP/3: `Http3Endpoint.closeAndJoin()` (experimental) closes the endpoint and waits until its connections are closed
  and its UDP socket released, so the port can be bound again as soon as it returns. The Ktor server uses it for the
  endpoint of a TCP + UDP pair that failed with `port = 0`: that UDP port is free before the next attempt and before the
  start returns.
- QUIC: a server can advertise a preferred address (experimental `QuicServerConfig.preferredAddress`,
  `PreferredAddress`; RFC 9000 section 9.6). The endpoint listens there too (every loop of a group), advertises it with its
  sequence-1 connection ID, and moves a connection there once the client's address is validated on that socket,
  reporting the new `PathChangeReason.PreferredAddress`; a new connection is never started on a preferred socket.
  `bind` refuses a preferred address that is the endpoint's own, and a failed preferred socket takes the preferred address
  down on every loop (no more offers, moved connections closed, validations under way failed,
  `EndpointStats.preferredAddressFailures`) instead of ending the endpoint.
- QUIC: clients follow a server's preferred address (experimental `quicConfig { migration { followPreferredAddress } }`,
  on by default; RFC 9000 section 9.6): after the handshake is confirmed they validate the path to the address of their family and move
  there, closing the original path; a failed validation keeps the connection where it was, and a public server cannot
  send the client to a local, unspecified, multicast or broadcast address. `disable_active_migration` does not stop the
  move, and after it the client may migrate.
- Ktor client: proxy resolution (experimental `proxies { resolver }`, `docs/guide/ktor.md`, "Proxies"):
  `ProxyResolvers.System` (the platform's settings: `ProxySelector` on the JVM and Android, CFNetwork on Apple
  platforms, WinHTTP's Internet settings on Windows, the environment on Linux), `ProxyResolvers.Environment` (curl's
  `https_proxy`, `http_proxy`, `all_proxy` and `no_proxy`, with `socks5://` and `socks5h://`), `ProxyResolvers.None`, or
  any `ProxyResolver` returning a `ResolvedProxy`. Answers are kept 30 seconds per route; `localhost` and loopback
  addresses always connect directly; a PAC or WPAD configuration on Apple platforms and Windows is run (see the proxy
  auto-configuration entry); a proxy the engine cannot use fails the request. `HttpClient.webTransport` refuses exactly
  the URLs a resolver sends through a proxy.
- Ktor client: SOCKS5 proxies (RFC 1928, CONNECT only) with username/password authentication (RFC 1929): a
  `ProxyBuilder.socks(host, port)` proxy now tunnels every request instead of being refused, the proxy resolving the
  origin's name. New experimental `proxies { credentials }` for the explicit `proxy` (SOCKS5 username/password, sent
  only when the proxy picks that method; `Proxy-Authorization: Basic` with the first CONNECT or absolute-form request to
  an HTTP proxy) and `ProxyException` (a SOCKS5 reply or CONNECT status other than success, as `replyCode`). Off the JVM
  a proxy URL's user info is used as its credentials, and an `https://` proxy URL means TLS to the proxy (see the
  `https://` proxies entry), never the proxy spoken to in clear. A SOCKS5 password has 1 to 255 bytes (RFC 1929 section
  2: PASSWD is 1 to 255 octets): a SOCKS5 proxy configured with an empty one, also a URL with a user name only
  (`socks5h://user@host`), fails with `IllegalArgumentException` at once, the engine's creation for its `proxy`,
  `ResolvedProxy.socks5` or the request for a resolver's (curl and Go send PLEN 0 anyway; there is no user-only form, so
  give a one-byte password). An HTTP proxy takes an empty password (RFC 7617). The proxy's replies are read strictly, as
  Go's x/net/internal/socks does: the authentication reply's VER must be X'01' (RFC 1929 section 2) and the CONNECT
  reply's RSV X'00' (RFC 1928 section 6), else `ProxyException` before the CONNECT or before any TLS.
- QUIC: ICMP Packet Too Big (Linux, Android) and EMSGSIZE (every accelerated socket) speed up path MTU discovery as
  hints (`quicConfig { pathMtu { icmpHints } }`, on by default; RFC 8899 section 4.6, RFC 9000 section 14.2.1). A
  Packet Too Big must quote one of the connection's packets on its active path and leave at least 1200 bytes of payload,
  and at most 64 a second per endpoint are looked at (`EndpointStats.ptbAccepted`, `ptbIgnored`). It ends larger probes
  at once. One below the size in use drops the MTU to 1200 at once (RFC 8899 section 4.6.2: "The PLPMTU SHOULD be set to
  BASE_PLPMTU"), provisionally (RFC 9000 section 14.2.1): a probe of the old size follows, and its acknowledgment
  restores that size and suspends Packet Too Big processing for 600 s (RFC 8899 section 8); only a probe sent after the
  drop counts. Forged messages therefore cost about one probe round trip at 1200 bytes per 600 s (the probe goes once
  the congestion window has room for it); when that probe is lost, the search starts from 1200 with the reported size
  first, without the black-hole pause. A congestion window still at its initial value when the size drops is lowered
  with it and not raised again on a restore (RFC 8899 section 3 item 7: an MTU update "MUST NOT increase the
  congestion window measured in bytes"). With zero-length connection IDs the quote proves only the address and port,
  so such a message is ignored: it neither lowers the size in use nor caps the search. A search started over (new
  socket capabilities, a new IP) ignores acknowledgments of the probes the search it replaced had sent. EMSGSIZE on a probe settles that size at once.
- Native (`ksl` ABI 7): on Linux and Android the accelerated UDP socket reads the ICMP error queue (`IP_RECVERR` /
  `IPV6_RECVERR`, set with DF) and keeps ICMP Packet Too Big messages, with the quoted start of the datagram and its
  destination, as hints for path MTU discovery (`ksl_udp_take_ptb`); every platform counts sends lost to `EMSGSIZE`
  (`ksl_udp_emsgsize`). A queued ICMP error (a port unreachable, real or forged) is a dropped datagram for the receive,
  never a socket error, and the drain is bounded so a flood cannot spin it. The library file name carries the new ABI
  (`libksl_7_…`).
- QUIC: the server issues NEW_TOKEN address-validation tokens (RFC 9000 section 8.1.3; experimental
  `QuicServerConfig.newTokenLifetime`, 24 hours by default, null issues none). One token after the handshake is confirmed
  and one after the client is validated on a new IP address, at most four per connection; a client that presents one on a
  later connection from the same IP arrives validated (`ConnectionAttempt.addressValidated`): no Retry under
  `AlwaysRetry` and no anti-amplification limit. Tokens are bound to the IP (not the port), sealed under hourly keys shared
  by the endpoint's loops and kept for the lifetime, sealed with a counter nonce (never a repeat under one key), and
  accepted once: a replay register sized by `QuicServerConfig.newTokenReplayCapacity` (1,048,576 tokens per lifetime in
  32 MiB by default) that treats a token as absent once it is full; a token that does not validate is treated as absent,
  never refused. New counters `EndpointStats.newTokensIssued`, `newTokensAccepted` and
  `newTokensRejected`.
- QUIC: clients keep NEW_TOKEN tokens and present them on their next connection (experimental
  `QuicClientConfig.tokenStore`, off by default because a token links the connections that use it; `QuicTokenStore`,
  `MemoryTokenStore`). Tokens are keyed by server name and port (without a server name, by the server's IP literal and
  port, a link-local one with its zone ID), used once, replaced by a Retry token when a Retry comes,
  and bounded per connection (eight of at most 1024 bytes; more NEW_TOKEN frames spend glitch tokens).
- HTTP/3 (*experimental*): the Capsule Protocol of RFC 9297 section 3 on Extended CONNECT streams whose protocol has
  datagram semantics (every one but `websocket`; on a WebSocket stream or a classic CONNECT it throws
  `IllegalStateException`, since section 3.2 has the protocol "only" for new upgrade tokens that use it).
  `Http3Stream.useCapsuleProtocol(CapsuleConfig)` returns a `CapsuleStream`: `capsules` delivers the declared
  `knownTypes` (64 KiB each at most by default) and skips other types without buffering them, `send` writes whole
  capsules, `close()` writes what is queued and then FIN. A FIN inside a capsule, a known capsule above the limit, or a
  message that uses capsules with `content-length`, `content-type`, `transfer-encoding` or a 204/205/206 status resets
  the stream with `H3_MESSAGE_ERROR` and fails with `Http3Exception.MessageError`, as does any byte after a capsule of
  `terminalTypes` (for WebTransport's WT_CLOSE_SESSION); the connection lives on. DATAGRAM
  capsules are received together with QUIC datagrams, dropped unread above `maxDatagramLength`, and sent instead of QUIC
  datagrams when HTTP/3 datagrams are unsupported (`datagramFallback`). `CapsuleProtocol` reads and writes the
  `Capsule-Protocol` header field. A message that announces the protocol with `Capsule-Protocol: ?1` is checked against
  section 3.2 before any tunnel exists: `acceptConnect` answers such a request that breaks it with 400 and STOP_SENDING
  `H3_MESSAGE_ERROR`, `connect` fails on such a 2xx with `MessageError`, and our own such CONNECT or 2xx is refused with
  `IllegalArgumentException` before it is sent. See `docs/guide/http3.md`, "Capsules".
- WebTransport over HTTP/3, first part (experimental, `docs/guide/http3.md`, "WebTransport"): `Http3Settings.webTransport`
  advertises the SETTINGS of draft-ietf-webtrans-http3-16 and of the draft-02 and draft-14 codepoints browsers still
  use; WebTransport streams (`0x54` uni, `0x41` bidi) are routed to their session, those that arrive before it wait in
  a bounded buffer (16 per connection, 5 s each); `Http3Connection.webTransport` opens a session (the `:protocol`
  token follows the server's draft, `WT-Available-Protocols`/`WT-Protocol` negotiation, ten-second deadlines for the
  server's SETTINGS and for the answer) and
  `Http3ServerRequest.isWebTransport`, `availableProtocols` and `acceptWebTransport` accept one. Flow control and
  several sessions per connection: see the entry below. A `WebTransportSession` opens and accepts bidirectional and
  unidirectional streams, sends and receives datagrams, closes with an application code and reason
  (WT_CLOSE_SESSION, then FIN) and drains; application error codes are mapped into the HTTP/3 space;
  `Http3ErrorCode` has the WebTransport codes.
- Ktor server (experimental): `http3 { webTransport { enabled = true } }` and `Route.webTransport(path, protocols, checkOrigin) { session -> }`
  serve WebTransport sessions over HTTP/3 (`docs/guide/ktor.md`, "WebTransport over HTTP/3"): the route matches only a
  WebTransport Extended CONNECT, refuses a foreign `origin` with 403 (`sameHostOrigin` by default), picks the
  protocol, and closes the session when the handler returns (code 0) or throws (`WEB_TRANSPORT_HANDLER_FAILED`).
- QUIC (experimental): RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset-11). `QuicConfig.resetStreamAt` advertises
  `reset_stream_at` (0x1d, and the unregistered codepoint of earlier drafts, as quic-go does); `QuicStream.resetAt(code, reliableSize)` and `ConnectionCore.resetStreamAt` reset a stream while
  still delivering its first bytes when the peer advertised it too, and fall back to RESET_STREAM otherwise. WebTransport
  resets the streams it opened this way, keeping their header (draft-ietf-webtrans-http3-16 section 4.4), and the Ktor
  server advertises it with `http3 { webTransport { enabled } }`.
  `QuicConnection.resetStreamAtEnabled` tells whether both sides advertised it.
- Ktor client (experimental): `HttpClient.webTransport(url, protocols, headers)` opens a WebTransport session on the
  Kuicksilver engine's pooled HTTP/3 connection of the URL's origin (see the session pooling entry below;
  `docs/guide/ktor.md`, "WebTransport on the client"); no fallback; refused with `http3 { enabled = false }` and through a proxy unless
  `http3 { webTransport { proxyPolicy = WebTransportProxyPolicy.BypassHttpProxy } }`; at most
  `http3 { webTransport { maxSessions } }` (64) at once.
- WebTransport interop with a real browser: `ChromeWebTransportTest` (opt-in, `-Pkuicksilver.browserTests=true`)
  drives an installed Chrome headless through streams, datagrams and both closes against the Ktor server; results and
  a manual check for Firefox and Safari in `docs/spec/interop.md`, "Interop WebTransport".
- Ktor client: Happy Eyeballs version 2 (RFC 8305) for every connect to a host name, HTTP/1.1 and HTTP/2 over TCP to the
  origin and to an HTTP proxy, and HTTP/3 over QUIC (`docs/guide/ktor.md`, "Happy Eyeballs"; `docs/spec/rfc/8305.md`).
  A name's IPv6 and IPv4 addresses are asked for separately (one `getaddrinfo` per family; on the JVM and Android
  through the native library, as `InetAddress` asks for both at once), the first IPv6 answer starts a connection at
  once and an IPv4 answer that comes first waits at most 50 ms for it; answers that come later join the attempts in
  progress. The addresses are sorted by RFC 6724 destination address selection of the engine's own on every platform
  (also those of HTTPS records), with the families alternating, and tried one `network { happyEyeballsDelay }` apart
  (250 ms; 100 ms to 2 s, or `null` for one address after another) or at once when an
  attempt failed, never within 10 ms of the last one; the first connection wins and the others are cancelled or
  closed. HTTP/3 races its QUIC handshakes over the same addresses, so a family that drops UDP costs one attempt
  delay, `H3Only` included (with `http3 { earlyData { enabled } }` and a session ticket the first address sends 0-RTT at once and the others
  are not tried for that setup; a failed handshake there falls back as before); a server's CONNECTION_REFUSED at one address now moves on to the next, and counts as a
  refusal (no broken mark) only when every address refused. On an IPv6-only network without 464XLAT, IPv4 addresses
  the host has no route to (IPv4 literals, IPv4-only names) are reached through the network's NAT64 (RFC 6052): Apple's
  own synthesis, Android's `LinkProperties.getNat64Prefix` (API 30) when the application gave the engine a
  `ConnectivityManager` (`followDefaultNetwork`, `followingPrivateDns`), elsewhere the prefix of RFC 7050 discovery, asked only when needed; IPv4 is asked for only when needed. The name is
  resolved once per request for both sides of the h3/h1 race, off the caller's thread and within the connect timeout.
  On the JVM an application's own resolver (`InetAddressResolverProvider`, `jdk.net.hosts.file`) is still used, answers
  are kept for the JDK's `networkaddress.cache.ttl` and `.negative.ttl`, and `java.net.preferIPv6Addresses` no longer
  orders the addresses. Native: `ksl_resolve`, `ksl_addr_info` and `ksl_nat64_synthesize`, additive under ABI 7.
- Ktor engines: WebSocket extension negotiation and frame checks (RFC 6455 sections 4.1, 5.2 and 9.1; RFC 7692
  section 6.1; `docs/guide/ktor.md`, "Client"). The client engine declares `WebSocketExtensionsCapability`, so Ktor's
  `WebSockets` plugin offers and negotiates the installed extensions over HTTP/1.1 and HTTP/3 (Ktor's JVM
  `WebSocketDeflateExtension` included); an answer that accepts an extension the client did not offer fails the call
  with `WebSocketException`. Both engines end a session whose peer sets an RSV bit no negotiated extension defines, or
  uses a reserved opcode, or masks its frames in the wrong direction (RFC 6455 section 5.1), or gives a 64-bit payload
  length with its most significant bit set (section 5.2), with a Close frame with code 1002 (threat model 3.20.1).
- WebSockets: permessage-deflate on every target (RFC 7692; experimental `PerMessageDeflate` in
  `kuicksilver-ktor-network`; `docs/guide/ktor.md`, "WebSocket compression"). A Ktor `WebSocketExtension` for the client
  and server `WebSockets` plugins on any engine: java.util.zip on the JVM and Android, the platform's zlib on
  Kotlin/Native (Linux binaries now need `libz.so.1`; Windows links it statically). The negotiation follows RFC 7692
  sections 5, 7 and 7.1 (invalid offers declined, invalid answers fail the handshake, `server_max_window_bits` honoured
  where the deflater can keep to it; the engines refuse, as server, and fail, as client, permessage-deflate negotiated
  next to another extension that uses RSV1); RSV1 goes on the first frame of a message only; an incoming message may inflate
  to `maxInflatedMessageSize` (16 MiB by default). Kuicksilver's engines decompress the frames as they arrive and close
  a connection whose message passes the limit with 1009, over HTTP/1.1 and HTTP/3 (threat model 3.20.2).
  `compressIf { }` keeps chosen messages uncompressed (CRIME/BREACH, RFC 7692 section 8; the guide says when). Two
  Jazzer targets, `ktor-network.inflate` and `ktor-network.wsGuard`.
- Ktor server: RFC 9218 priorities (experimental). `call.request.priority` is the client's signal (the `priority`
  field, over HTTP/3 also its PRIORITY_UPDATE frames, which `call.request.priorityUpdates` follows as a `StateFlow`),
  and `call.response.priority(urgency, incremental)` sets the response's `Priority` field with only the given
  parameters; over HTTP/3 they are merged into the client's signal and schedule the response. Over HTTP/1.1 the field
  is read and sent only.
- Ktor client: RFC 9218 priorities (experimental). `priority(urgency, incremental)` in a request builder sends the
  `priority` field and, over HTTP/3, schedules the request's stream with it (a WebSocket over HTTP/3 included); it
  replaces a `Priority` header on the same request. `response.updatePriority(urgency, incremental)` sends a
  PRIORITY_UPDATE while the response is coming and returns false over HTTP/1.1 or once the call is over.
- Ktor client: per-call protocol diagnostics (experimental; `docs/guide/ktor.md`, "Why did this request not use
  HTTP/3?"). Every response carries a `ProtocolDiagnostics` (`response.kuicksilverDiagnostics`, the call attribute
  `KuicksilverDiagnosticsKey`): the protocol that served it, the `ProtocolReason`, why it did not go over HTTP/3 as a
  `FallbackReason` (`HandshakeTimeout`, `TlsFailure`, `BrokenAlternative`, `H3NotReady`, `MisdirectedRequest`, ...), the HTTP/3 alternative
  and its `AlternativeSource`, the race and its head start, the HTTP/3 failure and the number of attempts. The engine's
  logger gets one line per call HTTP/3 could have served but did not, at `observability { protocolChoiceLogLevel }` (`Info` by
  default; HTTP/3 calls at `Debug`; `null` for none), without the URL's query or user info. A broken alternative now
  remembers why it broke, and when both the HTTP/3 and the HTTP/1.1 setups fail the HTTP/1.1 failure carries the HTTP/3
  one in `suppressed`.
- Ktor client: an HTTP/3 kill switch (`http3 { allowed = { ... } }`; `docs/guide/ktor.md`, "Turning
  HTTP/3 off remotely"), read once per `https://` request from the application's remote configuration. While it returns
  false requests go over HTTP/1.1 (`ProtocolReason.Http3Disabled`, `FallbackReason.Http3Disabled`), open HTTP/3
  connections take no new requests, `Alt-Svc` is still learned, and `H3Only` requests and `HttpClient.webTransport` fail
  with `UnsupportedOperationException` without any connection; a switch that throws an exception allows HTTP/3 and is
  logged at most once per 5 minutes. `HttpClient.closeHttp3Connections()` sends GOAWAY on every pooled HTTP/3 connection
  and closes each once its calls are done (a request handed one just before goes again on a new connection), and sends
  every open WebTransport session `WT_DRAIN_SESSION`.
- Ktor server: the QUIC endpoint limits of the HTTP/3 listeners are set from the engine configuration:
  `http3 { endpoint { maxConnections } }` (10,000), `maxConnectionsPerIp` (256; `null` turns it off) and `acceptQueue`
  (128), with the same defaults and ranges as `QuicEndpointConfig`, and `EngineMain` keys
  `kuicksilver.http3.endpoint.maxConnections`, `kuicksilver.http3.endpoint.maxConnectionsPerIp` (`off` turns it off) and
  `kuicksilver.http3.endpoint.acceptQueue`. Behind a NAT, Kubernetes
  `kube-proxy` with `externalTrafficPolicy: Cluster` or a UDP proxy that sends from its own address every client shares
  one address and hit the default 256 per address; raise or turn off the limit there (docs/guide/deployment.md, "QUIC
  connection limits").
- Ktor server: `engine.http3Stats` (experimental) returns the QUIC endpoint counters (`EndpointStats`) of every HTTP/3
  listener: datagrams, drops, refusals by admission, the connection limits and the accept queue, handshakes. The engine
  gave no access to them before.
- Build: `tools/check/deployment-guide.sh` runs the commands of docs/guide/deployment.md, "Checking a deployment"
  (`curl --http3-only`, the `Alt-Svc` check, `tcpdump`), as they stand against the engine in one Docker container; a step
  of the local matrix and of the CI `linux-native` job.
- Docs: every guide shows the imports of its samples (compiled by the guide tests), the README has an Install section with
  per-target Gradle blocks and the BOM, and the guides gained mutual TLS, per-request protocol logging, a complete raw
  QUIC example with a custom ALPN, a 0-RTT section for application authors, Kubernetes health checks, NAT idle timeouts,
  container notes (glibc, a read-only root file system, port 443 without root), an `EngineMain` `application.conf` and a
  handshake-timeout diagnosis procedure. `tools/check/guide-sync.sh` requires an import block to equal its test's imports
  (negative controls in `guide-sync-test.sh`), and `tools/release/local-release.sh` refuses a README that still calls the
  version it releases the release in preparation.
- Build: repository checks for bug classes that came back after review (docs/process.md, "Repository checks"), in
  steps 3 and 4 of the local gate (now `lint: doc refs, test gates, commit types` and its negative controls; the step
  count is unchanged) and in the CI `lint` job, each with negative controls: `tools/check/test-discovery.py` (a `@Test`
  no runner runs, such as one declared inside a helper's body), `test-bytecode.py` (the same in the compiled JVM and
  Android host test classes: a test returning a value, which JUnit 5 skips, a static or private one, one in an object;
  it runs after the JVM tests), `test-count.py` (every test listed in `test-count.lock`, so a drop names the test),
  `test-sleeps.py` (the sleeps per test file, polling helpers included, may only go down, `test-sleeps.lock`),
  `env-apis.py` (host-name lookups in library code, counted per file in `env-apis.allow`), `rfc-tests.py` (the tests a ✅ RFC section
  names exist, and it names one; `rfc-tests.lock` lists the three sections without one) and `commit-msg.sh` (a
  conventional type in every commit subject of the branch; also a `commit-msg` hook). The RFC details files named
  tests that had been renamed, or named them after the wrong class; those names are corrected, four ✅ sections
  that named no test now name theirs, and the RFC 9460 section 9.3 text says that a cached Alt-Svc alternative does not
  skip the HTTPS records (it shares the origin's lookup), as the client has done since 0.3.0.
- Fuzzing: the 120 committed `quic.connectionNull` and `quic.connectionTls` inputs that lost their early server
  application operations when the connection fuzzer moved to endpoints are refreshed: each decodes again to the operations
  it was kept for (463 server application operations instead of 216); 110 old versions that a Jazzer merge found redundant
  are removed, and every corpus input is named by the SHA-1 of its bytes again, which `CommittedCorpusReplayTest` checks.
- Fuzzing: the ksl harness's driver names its inputs by the standard FNV-1a 64 (its offset basis was missing a digit), the
  `ksl.parsers` corpus is renamed accordingly, and `tools/c-test.sh` fails on an input whose name is not the FNV-1a 64 of
  its bytes (`tools/fuzz/ksl/corpus-names.c`, with reference values and negative controls).
  `tools/fuzz/campaign.sh minimize` and `prune` rename a `ksl.parsers` merge's output the same way, so a minimize with
  libFuzzer (Linux), which names inputs by SHA-1, keeps those names.
- Build: `tools/fuzz/formats/flags.txt` names every flag bit, setup bit and outcome of the traced connection fuzz
  programs (`ConnProgram`, `ZeroRttProgram`) by its constant, value and trace name. `tools/check/fuzz-formats.py` checks
  it against the programs' sources and KDoc (no gap, no duplicate, no stale or unlisted name, the trace name the
  constant's in lowerCamelCase; a renamed or moved flag needs a reason in `changes.txt`), and `FuzzTraceTest` against the
  compiled programs, each with negative controls.
- Build: `tools/check/commit-msg.sh` also checks the commit hashes a message cites: each must name a commit in the
  history of the branch (`--range`, step 3 of the local gate) or of `HEAD` (the hook). After a rebase or a rewrite of the
  dates, messages kept citing the old hashes, which name nothing. A 7 to 40 digit hex word counts when it names a commit
  here or follows a keyword (`Review of`, `commit`, `since`, ...); numbers, quoted values (a CID), `0x` constants, paths
  and URLs do not, and another repository's or branch's commit is written `<name>@<hash>`; a commit on `origin/main`
  passes too. Commits already on
  `origin/main` are not read; a shallow clone lists what it could not judge instead of failing (docs/process.md,
  "Repository checks").
- Build: `tools/ci/local-matrix.sh --only <steps>` (e.g. `--only 25,48-49,52`) and `--from <n>` run some steps of the
  local gate again after a fix, with the step numbers of a full run. Such a run is never a gate: it writes
  `build/ci/gate/<commit>.partial` (the selection, `result=partial-pass` or `partial-fail`), never the stamp, and
  `local-release.sh` now also requires `selection=all` in the stamp. A selection that leaves out a step whose output a
  selected step reads is refused before anything runs; `tools/ci/local-matrix-test.sh` checks these refusals through
  `--dry-run`, a new gate step (after the local-release refusals: the later steps move up by one) and a step of the CI
  `lint` job. The JNI exports and OpenSSL prefix checks now build what they check instead of reading what earlier steps
  or builds left (the iOS archives were checked before the steps that build them), the Windows step rebuilds the mingw
  dll unless this run's mingw step built it, and the JVM interop image rebuilds its Linux libraries unless this run's
  Docker JVM steps built them. Behaviour changes of a full run: a step whose input step failed in the same run (the AAR,
  the link step, an interop image) now fails without running instead of checking what an earlier build left; with
  `--skip-docker`, `--with-windows` now builds the mingw-x64 OpenSSL in the preflight and the mingw dll in Docker on
  every run (before, only when it was older than the C sources), so Docker must be running, and `--with-interop` builds
  the Linux OpenSSL of the host's architecture; a dry run's last line now says how many steps it listed, not that they
  passed.
- HTTP/2, never-indexed fields (RFC 7541 sections 6.2.3 and 7.1.3; experimental): the Ktor engines report the fields a
  peer sent as literals never indexed (`ApplicationRequest.neverIndexedHeaders` on the server,
  `HttpResponse.neverIndexedHeaders` on the client) and send the fields an application names as such
  (`ApplicationResponse.neverIndex(...)`, `HttpRequestBuilder.neverIndex(...)`), so an application that proxies with
  both engines keeps the representation an intermediary must keep. Before, the bit was dropped on decoding and only the
  engine's own list of credentials went out never indexed. The same API carries QPACK's 'N' bit over HTTP/3 (RFC 9204
  sections 4.5.4 and 7.1.3): the decoder reports it (`Http3Headers.neverIndexed`), and fields named with
  `Http3Headers.withNeverIndexed(...)` (or the engines' `neverIndex`) go as literals with the bit, never inserted nor
  referenced; a received section forwarded as it is keeps it. Before, the decoder dropped the bit. A WebSocket's Extended CONNECT
  and its answer (RFC 8441, RFC 9220) carry the marks the same way.
- Ktor server: TLS 1.2 on request (RFC 9325 section 3.1.1, "Implementations MUST support TLS 1.2"). The
  `tls { versions }` option (`TlsVersions.Tls13` by default, `TlsVersions.Tls12And13` to serve
  TLS 1.2 clients over TCP), the `EngineMain` key `kuicksilver.tls.versions` (`tls13` or `tls12And13`, for the deployment
  port; refused next to `-sslPort`) and, on the JVM, Ktor's own `enabledProtocols` on `sslConnector` (`TLSv1.2` with
  `TLSv1.3`). TLS 1.2 runs under the RFC 9325 profile of the TLS layer (ECDHE with AES-GCM or ChaCha20-Poly1305,
  Extended Master Secret required, no renegotiation, no compression); a client with TLS 1.3 still gets it, and HTTP/3 on
  the same port stays TLS 1.3. With HTTP/2 on, it is offered over TLS 1.2 too (RFC 9113 section 9.2), and a client's
  renegotiation attempt on an HTTP/2 connection ends it with GOAWAY PROTOCOL_ERROR (section 9.2.1). The default connector
  still refuses a TLS 1.2 client with `protocol_version` (docs/guide/ktor.md, "TLS 1.2 on the server").
- Release: prereleases on GitHub only. `tools/release/local-release.sh <version> --github-prerelease` builds, checks and
  signs a prerelease as a Central release does, uploads nothing and reads no Central credentials, and writes a signed
  Maven repository zip of the publication (`kuicksilver-<version>-maven-repository.zip`, with checksums and
  `maven-metadata.xml`), a file on how to consume it, and a signed `SHA256SUMS` of the assets for the GitHub prerelease.
  It refuses a final version; without it a prerelease is refused unless `--central-prerelease` sends it to Central.
  The Swift package commit is prepared as for a release (in UTC), and `tools/release/swift-package-check.sh` checks it
  before its immutable tag is pushed (`local`: an empty package built for the iOS Simulator and iOS against the local
  zip; `remote --draft`: the draft release's zip and GitHub's digest against `Package.swift`, then `remote` at the public
  URL; `prepush`: UTC commit and tag dates, no home-directory path) and after (`resolve`: `exact: "<version>"`). The
  documentation site is no longer built for a published prerelease, and `/latest/` is only ever a final release.
  The Swift package clone gets a pre-push hook that runs those checks on every push of it, and its own git config
  carries the release identity, which the checks require of every commit and tag (both also signed by the release key).
- Release privacy: `tools/hooks/pre-push` (UTC commit and tag dates, one identity, no maintainer name, home directory or
  host name in a pushed commit or its author, release tags signed by the release key), installed by symlink with the names and the identity in git config
  (`kuicksilver.privacy.names`, `kuicksilver.privacy.identity`, and `kuicksilver.privacy.tagger`, the release key's
  identity `Kuicksilver <hello@kuicksilver.io>` that release tags and the Swift package's commits and tags carry, so that
  GitHub can show them as Verified), and required by
  `local-release.sh` (docs/process.md, "Privacy pre-push hook"). `tools/check/build-paths.py` also refuses temporary
  directories (`/tmp`, `/var/folders`, ...), home-relative paths, and the user, host and configured names, looked up
  at scan time. 0.3.0-rc1 goes to Maven Central with `--central-prerelease` instead (docs/release.md,
  "Prereleases on Maven Central").
- Build: `tools/ci/lint-gates.sh` holds the cheap checks of the CI `lint` job (no Gradle, no network) in one list, by
  group: every step of the job and steps 3 and 4 of the local gate call it, so the two cannot drift apart. `--fast` runs
  the documentation references and the repository checks in about half a minute; without options it runs every group.
  It prints one line per check and the failed ones at the end (docs/process.md, "Repository checks"); its negative
  controls (`tools/ci/lint-gates-test.sh`) also check that the lint job calls every group and no check of it directly.
- Build: `tools/ci/race-repeat.sh --quiet` and `tools/ci/flake-hunt.sh --quiet` repeat tests on a slow runner instead
  of a loaded one, without heating the machine: no burners, one test JVM seeing one CPU (`-XX:ActiveProcessorCount=1`,
  added to the caller's `-Pkuicksilver.test.jvmArgs`), one Gradle worker and no daemon, `nice -n 15`, and on macOS
  `taskpolicy -b` (the efficiency cores), 3 runs by default; the build's processes and their priority are sampled into
  `quiet-ps.txt` (docs/process.md, "Repository checks").

### Changed

- The bundled OpenSSL is **4.1.1** (released 2026-12-01; pin, SHA-256 and signing subkey in `gradle/openssl.toml` and
  `gradle/openssl-next.toml`; ADR-0019), after 4.1.0 during development (the move from 3.5.9 is below). 4.1.1 contains
  the fixes of four patches carried on 4.1.0, which are dropped: ECH after a HelloRetryRequest with a client's own
  custom extension (`openssl-4.1.0-ech-hrr-custom-ext.patch`, openssl/openssl@981f976bb0) and an ECH rejection after a
  HelloRetryRequest (`openssl-4.1.0-ech-hrr-rejection.patch`, pull request #33233), the SIGILL while libcrypto loaded on
  AArch64 Linux that reports SVE2 without SVE (`openssl-4.1.0-armcap-sve2-without-sve.patch`) and CVE-2026-121482
  (`openssl-4.1.0-crl-dp-dos.patch`, see Security). The other eight are rebased onto 4.1.1 unchanged but for their line
  numbers, renamed `openssl-4.1.1-*.patch` and renumbered `patch` to `patch_8`, so every bundled OpenSSL build changes.
  `Ksl.version()` names OpenSSL 4.1.1.
- **Breaking:** Ktor TLS sockets: ktor's own `openReadChannel()` and `connection()` extensions are refused on a
  `TlsSocket` with an `IllegalStateException` that names `TlsSocket.openReadChannel()`. They create a plain ktor channel
  that lets a failed session pass for a clean end (see Fixed). This covers a reference typed `Socket`, Java callers of
  `SocketsKt.openReadChannel` and code compiled against an earlier release. A `TlsSocket` also accepts one read channel
  only: a second one would split the plaintext.

- Ktor client: a socket timeout of 10 s by default (a default change; ADR-0026). `engine { socketTimeout }` (stable, on
  the first screen, `Duration?`) is the time without progress on a call in either direction, as OkHttp's `readTimeout` and
  `writeTimeout`: a server that accepts a request and then stays silent, or stops reading an upload, fails the call with
  `SocketTimeoutException` after 10 s instead of holding it forever. It used to apply only when `HttpTimeout` set
  `socketTimeoutMillis`, which still wins, per client or per request (`INFINITE_TIMEOUT_MS` turns it off for one). A
  download or upload that keeps moving never trips it. Not applied by default to WebSockets, SSE (the `SSE` plugin's
  requests, and a `text/event-stream` body the request's `Accept` asked for) and WebTransport sessions; a per-request
  `timeout { }` still applies. A slow endpoint that stays silent for longer needs `engine { socketTimeout = … }`, `null`
  for none, or a per-request `timeout { socketTimeoutMillis = … }`. While an HTTP/3 stall is in force the timer stands
  still and `http3 { stall { abandonAfter } }` decides, as before; it starts over when the path is back. The client's first screen lists it
  next to `connectTimeout`; `http2 { enabled }` left the first screen for the line below it.
- Ktor client: TLS 1.2 is offered next to TLS 1.3 over TCP by default (a default change; ADR-0026). `tls { versions }`
  defaults to `TlsVersions.Tls12And13` (it was `Tls13`), as in OkHttp and the browsers, so a backend that speaks only
  TLS 1.2 keeps working after a move from OkHttp; `tls { versions = TlsVersions.Tls13 }` keeps TLS 1.3 only, and with it a
  TLS 1.2-only server fails with `protocol_version` as before. The default applies to HTTP/1.1, HTTP/2 and the hop to an
  `https://` proxy. TLS 1.3 is negotiated whenever the server has it; an attacker who hides the client's TLS 1.3 offer
  makes the handshake fail on the downgrade sentinel (RFC 9846 section 4.2.3). TLS 1.2 runs only under the fixed profile:
  ECDHE with AES-GCM or ChaCha20-Poly1305, Extended Master Secret required, no compression, no renegotiation (RFC 9325,
  RFC 10015, RFC 9113 section 9.2); a server that offers only CBC, static RSA or DHE suites gets no handshake. HTTP/3 stays
  TLS 1.3 only (RFC 9001), and so does every connection that offers an ECH configuration, from `tls { ech { configLists } }`
  or an HTTPS record: a server with TLS 1.2 alone fails it rather than see the name in the clear (RFC 9849 section 6.1).
  The retry after an ECH rejection is TLS 1.3 only as well, the secure-disable retry without ECH included, and a
  connection that negotiated TLS 1.2 never carries an ECH host by coalescing (RFC 9113 section 9.1.1). A `configLists`
  entry under `versions = Tls12And13` is no longer refused when the engine is created, and `ech { fromHttpsRecords }` is
  no longer ignored when TLS 1.2 is allowed. Every refusal of a `tls { }` or `proxies { tls { } }` block now happens when
  the engine is created, not at the first request (IllegalArgumentException naming the block; IllegalStateException when
  the native library cannot be loaded for the check). Under the new default that refuses `keyExchangeGroups` without an
  elliptic curve (TLS 1.2 has no hybrid) unless `versions = Tls13` (the message says so; with
  `http3 { discovery = H3Only }` they are taken), also in a `proxies { tls { } }` block that was accepted before and would
  now fail every proxy connection (the block is checked as an `https://` proxy's TCP connection takes it, also when it
  serves only a CONNECT-UDP proxy, whose QUIC connections are TLS 1.3: `versions = Tls13` there), and, with `http2 { enabled }`, `keyExchangeGroups` without `secp256r1` (RFC 9113
  section 9.2.2: HTTP/2 over TLS 1.2 needs TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 with P-256). Under TLS 1.2 the server's
  certificate chain and a client certificate travel in the clear: set `Tls13` when `tls { identity }` identifies a user or
  device. The Ktor server's connectors and a `TlsConfig` keep `Tls13` as their default.
- TLS (ksl): a client context sets only its minimum TLS version and leaves the top open (RFC 9852 section 4: "clients
  SHOULD specify just the minimum version they want"; OpenSSL's highest, TLS 1.3 in 4.1); server contexts stay TLS 1.3 at
  most, QUIC sessions TLS 1.3 only.
- TLS 1.2 AES-GCM records carry their 64-bit sequence number as nonce_explicit (RFC 9325 section 7.2.1, RECOMMENDED;
  OpenSSL 4.1 starts it at a random value). OpenSSL carries a patch for it (`patch_8`,
  `openssl-4.1.1-tls12-gcm-nonce-sequence.patch`; ADR-0019), so every bundled OpenSSL build changes; ChaCha20-Poly1305
  was sequence-based already (RFC 7905).
- Configuration in blocks (breaking; ADR-0026, `docs/guide/configuration.md`). Every builder and both Ktor engines group
  their options in blocks with one name per concept: the client keeps `connectTimeout` at the top and puts the rest in
  `tls { }`, `http3 { }`, `http2 { }`, `http1 { }`, `pool { }`, `network { }`, `proxies { }`, `webSockets { }` and
  `observability { }`; the server keeps `requestHeaderTimeout` (now a `Duration`) and puts the rest in `tls { }`,
  `tlsConnector { }`, `plainConnector { }`, `http1 { }`, `http2 { }`, `http3 { endpoint { } }`, `webSockets { }`, `tcp { }`
  and `observability { }`; the low-level builders get `flowControl { }`, `pathMtu { }`, `datagrams { }`, `migration { }`,
  `qpack { }`, `ech { }`, `observability { }`, `runtime { }`, `floodLimits { }` and an experimental `expert { }` each.
  "Off" is `null` everywhere (`Duration.ZERO`, `Duration.INFINITE` and `0` for "none" are refused), time is a `Duration`,
  byte and stream counts are `Long`, a rate with its burst is one `RateLimit`. An engine derives what follows from other
  options (ALPN, the server name, the connection ID length, Extended CONNECT, the client's
  handshake deadline) and refuses an explicit assignment with `... is derived by the engine (<why>); remove it`; the QUIC
  stream limits stay settable (`expert { maxUniStreams }` at least 3, RFC 9114 section 6.2) and default to 100, raised to
  fit the WebTransport sessions of a connection (`kuicksilver.http3.quic.expert.maxUniStreams` in `EngineMain`). The
  readers of `QuicConfig`, `QuicEndpointConfig`, `QuicClientConfig`, `QuicServerConfig`, `Http3Settings` and
  `Http2Settings` are internal: build with the DSL, copy with `toBuilder()`. The first-screen options of both engines are stable; `@SecuritySensitive` marks the options whose
  wrong value weakens security (🔒 in the reference). No deprecated aliases exist: an old Kotlin name does not compile, and
  `tools/migrate/config-0.3.py` rewrites most of them into their blocks. The options 0.2.x released move as follows
  (options added in 0.3.0 snapshots: under their new name in the reference):

  | 0.2.x | 0.3.0 |
  |---|---|
  | client `trust`, `identity` | `tls { trust; identity }` |
  | client `tls { }` (a `TlsConfig.Builder` lambda) | `tls { }` (`ClientTlsConfig`; ALPN, server name and handshake deadline derived) |
  | client `tls { handshakeTimeout }` | `connectTimeout` (the TLS handshake's deadline is derived from it) |
  | client `tls { sessionTickets }`, `tls { genericAlerts }` | no replacement: ticket keys are a server's, and the client sends the specific alert (`tlsConfig(role) { expert { genericAlerts } }` stays for the low-level API) |
  | client `tls { echConfigList }` | `tls { ech { configLists = mapOf(host to list) } }` |
  | client `quic = …` | `http3 { quic { … } }` |
  | client `quic = quicConfig { handshakeTimeout }` | `connectTimeout`: `http3 { quic { handshakeTimeout } }` is derived and refused |
  | client `http3 { settings = http3Settings { webTransportMaxSessions } }` | `http3 { webTransport { maxSessionsPerConnection } }` |
  | client `maxConnectionsCount`, `maxConnectionsPerRoute`, `maxIdleConnectionsPerRoute`, `idleTimeout` | `pool { maxConnections; maxConnectionsPerRoute; maxIdleConnectionsPerRoute; idleTimeout }` |
  | client `maxConnectionLifetime = Duration.INFINITE` | `pool { maxConnectionLifetime = null }` (the default) |
  | client `logger: KuicksilverLogger?`, `eventListener` | `observability { logger; eventListener }` (`logger` not nullable, `KuicksilverLogger.Default`) |
  | client `http3 { discovery = Http3DiscoveryMode.H1Only }` | `http3 { enabled = false }` |
  | client `Http3DiscoveryMode.Auto / Preferred / H3Only` | `Http3Discovery.Auto / Preferred / H3Only` |
  | client `http3 { quicHints }` | `http3 { hints }` |
  | client `http3 { clearOnNetworkChange }` | `http3 { expert { clearAltSvcOnNetworkChange } }` |
  | client `http3 { hardDelay = null / d / Duration.INFINITE }` | `http3 { expert { raceHeadStart = RaceHeadStart.Adaptive / Fixed(d) / NoRace } }` |
  | client `http3 { networkId }` | `network { networkId }` (`null`: not set) |
  | client `http3 { settings = … }` | `http3 { settings { … } }` |
  | client `http3 { endpoint = … }` | `http3 { expert { connectionIdLength; dispatcher } }`, `observability { }` |
  | client `http3 { earlyData = true }` | `http3 { earlyData { enabled = true } }` |
  | client `http3 { qlog; connectionListener }` | `observability { qlog; connectionListener }` |
  | server `identity`, `tlsConnector(identity) { }` | `tls { identity }` (or `tls { pemFiles(chain, key) }`) and `tlsConnector { }` |
  | server `tlsConnector { clientAuth; trust; cipherSuites; sniSelector }` | `tls { clientAuth; clientTrust; cipherSuites; sniSelector }` (per connector: `tlsConnector { tls { } }`) |
  | server `tlsConnector { host = "0.0.0.0" }` (the default) | `tlsConnector { host = null }` (the default: every interface, see below) |
  | server `connectionIdleTimeoutSeconds: Int` | `tcp { idleTimeout: Duration }` (HTTP/1.1 and HTTP/2) |
  | server `requestHeaderTimeoutSeconds: Int` | `requestHeaderTimeout: Duration` |
  | server `http3: Boolean`, `altSvc` | `http3 { enabled; altSvc }` |
  | server `quic = …`, `quicMaxIdleTimeout` | `http3 { quic { … } }`, `http3 { quic { maxIdleTimeout } }` |
  | server `quic = quicConfig { connectionIdLength }` | `http3 { endpoint { expert { connectionIdLength } } }` (`kuicksilver.http3.endpoint.expert.connectionIdLength`; refused next to `loadBalancer`) |
  | server `udpSocketCount` | `http3 { endpoint { loops } }` |
  | server `quicAdmission` (null: the default) | `http3 { endpoint { admission } }` (not nullable) |
  | server `http3Settings = …` | `http3 { settings { … } }` |
  | server `http3Settings { webTransport; webTransportMaxSessions; webTransportInitialMaxStreamsBidi; webTransportInitialMaxStreamsUni; webTransportInitialMaxData }` | `http3 { webTransport { enabled; maxSessionsPerConnection; initialMaxStreamsBidi; initialMaxStreamsUni; initialMaxData } }` |
  | server `quicEarlyData`, `http3Settings.earlyData` | `http3 { earlyData { enabled; policy } }` |
  | server `webSocketsOverHttp3` | `webSockets { overHttp3 }` |
  | server `logger`, `qlog`, `connectionListener`, `eventListener` | `observability { logger; qlog; connectionListener; eventListener }` (`logger` not nullable, `ServerObservability.ApplicationLog`) |
  | `quicConfig { maxIdleTimeout = Duration.ZERO }` | `quicConfig { maxIdleTimeout = null }` |
  | `quicConfig { initialStreamWindow; initialConnectionWindow; maxStreamWindow; maxConnectionWindow; maxSendBuffer }` | `quicConfig { flowControl { … } }` |
  | `quicConfig { maxUdpPayloadSize; pmtud }` | `quicConfig { pathMtu { maxReceive; discovery } }` |
  | `quicConfig { maxDatagramFrameSize = 0 }`, `datagramReceiveQueue`, `datagramSendQueue`, `datagramSendQueueBytes` | `quicConfig { datagrams { maxFrameSize = null; receiveQueue; sendQueue; sendQueueBytes } }` |
  | `quicConfig { allowMigration; allowMigrationToLoopback }` | `quicConfig { migration { allow; allowToLoopback } }` |
  | `quicConfig { maxUniStreams; maxAckDelay; ackDelayExponent; activeConnectionIdLimit; initialVersion; initialRtt; greaseQuicBit; glitchProtection }` | `quicConfig { expert { … } }` |
  | `quicConfig { defaultStreamErrorCode }` | `quicConfig { expert { cancelErrorCode } }` |
  | `quicConfig { connectionIdLength }`, `quicConfig { qlog }` | `quicEndpointConfig { connectionIdLength }`, `quicEndpointConfig { observability { qlog } }` |
  | `quicServerConfig(tls) { earlyData }` | `quicServerConfig(tls) { acceptEarlyData }` |
  | `quicEndpointConfig { crypto; dispatcher; io }` | `quicEndpointConfig { runtime { … } }` |
  | `quicEndpointConfig { initialQueueCap; rejectInitialFromReflectivePorts; statelessPerAddressPerSecond; statelessTotalPerSecond }` | `quicEndpointConfig { expert { initialAdmissionQueue; … } }` |
  | `quicEndpointConfig { logger; listener }` | `quicEndpointConfig { observability { logger; connectionListener } }` |
  | `tlsConfig(role) { genericAlerts }` | `tlsConfig(role) { expert { genericAlerts } }` |
  | `http3Settings { qpackMaxTableCapacity; qpackBlockedStreams; encoderMaxTableCapacity }`, `enableQpackDynamicTable()` | `http3Settings { qpack { maxTableCapacity; blockedStreams; encoderMaxTableCapacity; enableDynamicTable() } }` |
  | `http3Settings { grease; maxEarlyPriorityUpdates; glitchProtection }` | `http3Settings { expert { … } }` |

  The `EngineMain` keys follow the server's DSL under `kuicksilver.` (`kuicksilver.http3.endpoint.maxConnections` is
  `http3 { endpoint { maxConnections } }`), `off` is the one "none" (`0` there is refused), and every key under
  `kuicksilver.` must be known. Kuicksilver refuses to start with a 0.2.x key and names the new one
  (`kuicksilver.altSvc was replaced in 0.3.0 by kuicksilver.http3.altSvc`); no old key is read. The 0.2.x keys:

  | 0.2.x | 0.3.0 |
  |---|---|
  | `kuicksilver.http3` | `kuicksilver.http3.enabled` |
  | `kuicksilver.altSvc` | `kuicksilver.http3.altSvc` |
  | `kuicksilver.udpSocketCount` | `kuicksilver.http3.endpoint.loops` |
  | `kuicksilver.webSocketsOverHttp3` | `kuicksilver.webSockets.overHttp3` |
  | `kuicksilver.tls.certificateChain`, `kuicksilver.tls.privateKey` | unchanged |

  The keys of the 0.3.0 snapshots are refused the same way; their replacements are in `docs/guide/configuration.md`,
  "Migrating from 0.2.x". New keys: `kuicksilver.requestHeaderTimeout`, `kuicksilver.http3.earlyData.enabled`,
  `kuicksilver.webSockets.maxMessageSize`. New in code: `tls { pemFiles(chain, key); clientCaFile(path);
  ocspStaplingFile(path) }` with `reloadInterval` watching the files, as `EngineMain` did, and
  `http3 { endpoint { maxConnectionLifetime; expert { } } }`.
- Ktor server: HTTP/2 is on by default (breaking behaviour; ADR-0026). Every TLS connector, and the deployment port of
  `EngineMain` with TLS files, offers ALPN `h2`, then `http/1.1`: a client that offers both (browsers, OkHttp, the JDK's
  client, curl, Kuicksilver's) gets HTTP/2 where 0.2 gave it HTTP/1.1, and WebSockets come over HTTP/2 with it (RFC 8441)
  unless `webSockets { overHttp2 = false }`. `http2 { enabled = false }` (`kuicksilver.http2.enabled = false`) keeps
  HTTP/1.1 alone. Plain connectors and h2c are unchanged. A Ktor client call that lacks a client certificate the server
  requires now fails with `Http2Exception.ConnectionClosed` carrying the TLS alert, where HTTP/1.1 threw the
  `TlsException` itself. The `http2 { }` blocks of both engines are stable; `http2 { settings { } }` stays experimental.
  Over TLS 1.2 (`tls { versions = TlsVersions.Tls12And13 }`) `h2` goes only to a handshake that can support
  `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` with P-256 (RFC 9113 section 9.2.2 MUST): one whose certificate has no
  rsaEncryption key or whose groups leave P-256 out gets `http/1.1` (in every TLS server, `ksl`'s ALPN selection), and the
  engine refuses to start a connector serving HTTP/2 over TLS 1.2 whose `keyExchangeGroups` leave `secp256r1` out. What a
  TLS 1.2 client of an ECDSA (or RSA-PSS) certificate sees: offering `h2` and `http/1.1`, it gets HTTP/1.1 where it
  could expect HTTP/2; offering `h2` alone, its handshake fails with `no_application_protocol`. A resumed TLS 1.2
  session is held to the same rule. A TLS context holds one certificate (`ksl` refuses a second identity), so the
  certificate that decides is the one the handshake uses.
- Logging: `KuicksilverLogger.Default` is the platform's logger at warnings and up, and every QUIC endpoint and the Ktor
  client start with it: SLF4J on the JVM (logger `io.kuicksilver`; standard error when no SLF4J provider is on the
  classpath, or no `slf4j-api` at all: the module compiles against it, Ktor brings it), Logcat on Android (tag `Kuicksilver`), `NSLog` on Apple platforms, standard error on Linux and Windows.
  Before, the default was `KuicksilverLogger.Stderr`. The Ktor server logs to the application's log (`environment.log`)
  unless `observability { logger }` is set: its default is `ServerObservability.ApplicationLog` (not nullable, as on the
  client), and a logger of the application's own takes every engine line, TCP, HTTP/1.1, HTTP/2 and the TLS file
  watchers included, not the HTTP/3 endpoints' alone; nothing such a logger throws reaches the engine, each level is asked
  before a line is built, and on the JVM and Android every SLF4J form of the engine's `Logger` (formatted, with a marker,
  the `isXxxEnabled` checks) goes to it, none to an SLF4J binding. `KuicksilverLogger.platform(level)` gives the platform's
  logger at another level; `KuicksilverLogger` and `LogLevel` are stable.
- Ktor server: `tlsConnector { }` and `plainConnector { }` without a `host` bind every interface of both families (breaking
  behaviour): one dual-stack socket per protocol on `::`, IPv4 clients arriving as IPv4-mapped addresses, or `0.0.0.0` where
  the host has no IPv6 (logged at Info). `call.request.local` reports such a client, and the local address it reached, as
  the IPv4 addresses they are (`127.0.0.1`, on Kotlin/Native too, where TCP sockets reported `::ffff:127.0.0.1`), and an
  HTTP/3 call's `localAddress` is the address the client sent to (the active path's destination, as the UDP socket reports
  it, on the JVM and Kotlin/Native alike), else the connector's. 0.2 bound `0.0.0.0`, so such a server was unreachable over IPv6; `host = "0.0.0.0"`
  keeps IPv4 alone. `host` is `String?` now, and Ktor logs `Responding at https://:::443` for such a connector (`[::]:443`;
  `resolvedConnectors()` keeps the bare `::`, which socket APIs take back). The deployment port of `EngineMain` without
  `ktor.deployment.host` (or `-host`) binds the same way; an explicit `ktor.deployment.host = "0.0.0.0"` keeps IPv4
  alone. Ktor's own `connector { }` keeps Ktor's `0.0.0.0`.
- QUIC: the NEW_TOKEN replay register grows on demand, from 128 KiB, doubling at 3/4 load, up to
  `newTokenReplayCapacity`, instead of allocating all of it (32 MiB at the default) with the first token. The protection
  is unchanged: a full register still treats a token as absent and never accepts one twice; the 0-RTT register does the
  same.
- QUIC: the per-address connection limit (`maxConnectionsPerIp`, 256 by default) logs one warning when it first refuses a
  client, then at most one every 5 minutes per endpoint: `QUIC per-IP limit (256) reached for <address>; behind NAT or
  kube-proxy set http3 { endpoint { maxConnectionsPerIp = null } }`. Before, the excess was dropped silently.
- Ktor client: the first alternative marked broken on a network logs one warning, `HTTP/3 to <origin> failed (<reason>);
  using TCP for <backoff>. See response.kuicksilverDiagnostics`; a network change arms it again. The line per call that
  HTTP/3 did not serve stays at `observability { protocolChoiceLogLevel }` (Info), which the default logger leaves out.
- HTTP/3: `Http3Settings.maxInformationalResponses` (5 in 0.2.1) is removed (breaking). Interim responses are
  bounded by `maxFieldSectionSize` (RFC 9110 section 15.2; see Fixed).
- HTTP/3: RFC 9114 section 6's SHOULDs are refused (breaking strictness): an HTTP/3 server (`Http3Endpoint.bind`, the
  Ktor server's `http3 { quic { maxBidiStreams } }`) needs at least 100 request streams (section 6.1), and both roles
  (`Http3Endpoint.bind`, `connect`, `connectEarly`, both engines' `http3 { quic { flowControl { initialStreamWindow } } }`)
  need an initial stream window of at least 1024 bytes (section 6.2). The defaults (100, 512 KiB) are unchanged; a
  smaller value now fails with IllegalArgumentException naming the option and the RFC.
- WebTransport: both engines raise `http3 { quic { flowControl { maxConnectionWindow } } }`, when left alone, to
  `maxSessionsPerConnection x initialMaxData` (as they raise the stream limits), so a server with 8 sessions a connection
  starts with the default `initialMaxData`; an explicit window the sessions do not fit fails the server's start, or the
  client's `webTransport()` call, naming the engine's options. A refused `http3 { settings { webTransport { … } } }`
  names the option that was set and the `http3 { webTransport { } }` option it comes from.
- HTTP/2: the flood budgets have a ceiling (breaking strictness): `http2Settings { floodLimits { resets } }` takes at most
  `RateLimit(3300, 100000)` and `glitches` at most `RateLimit(33000, 1000000)`, 100 times their defaults
  (`FloodLimits.MAX_RESETS`, `MAX_GLITCHES`), so the Rapid Reset defence (CVE-2023-44487) cannot be configured away;
  `maxContinuationFrames` takes at most 800 (`MAX_CONTINUATION_FRAMES`), `maxControlFramesQueued` at most 100 000
  (`MAX_CONTROL_FRAMES_QUEUED`) and `maxEmptyFrames` at most 10 000 (`MAX_EMPTY_FRAMES`).
- QUIC: `quicConfig { maxIdleTimeout }` and `expert { maxAckDelay }` must be whole milliseconds, and `maxAckDelay` at
  least 0 (breaking strictness, RFC 9000 section 18.2). Both go on the wire in milliseconds while the connection timed
  itself on the full `Duration`: a fraction was advertised rounded down (`500.microseconds` as 0, "no idle timeout"). The
  `EngineMain` duration keys take whole milliseconds too (`kuicksilver.http3.quic.maxIdleTimeout = 0.5ms` is refused).
- QUIC: `flowControl { maxStreamWindow }` and `{ maxConnectionWindow }` take at most 2^60 (`QuicConfig.MAX_WINDOW`), and
  every MAX_DATA and MAX_STREAM_DATA is clamped to 2^62-1, the largest variable-length integer (RFC 9000 sections 16,
  19.9, 19.10). A client whose WebTransport sessions needed a larger connection window got one saturated at 2^62-1, which
  could advertise limits beyond the range; both engines now refuse that configuration, naming the options. The
  connection's `stats.memoryCeiling` saturates at `Long.MAX_VALUE` instead of wrapping.
- WebTransport (experimental), draft-02 sessions, which Chrome and Firefox negotiate (breaking strictness,
  draft-ietf-webtrans-http3-02 section 4.3: stream codes are "limited to an unsigned 8-bit integer"): `reset(code)`,
  `reset(code, reliableOffset)` and `stopSending(code)` with a code above 255 now throw IllegalArgumentException there,
  and a peer's reset or STOP_SENDING code above 255 reads as no application code (`StreamReset.code` and
  `StreamStopped.code` null). Before, any 32-bit code went out and came in. An application that serves browsers keeps its
  stream codes within 0..255 (`WebTransportSession.maxStreamErrorCode`). Later drafts keep 0..2^32-1, and the code of a
  session's close stays 32-bit in every draft (draft-02 section 5).
- Ktor client: the origin key of the Alt-Svc store, the broken marks and the remembered RTTs is canonical. The host's
  ASCII letters are lowercased (RFC 6454 section 4) and an IPv6 host is written in RFC 5952 text with its brackets, so
  `https://Example.com/` and `https://example.com/`, or two spellings of one IPv6 address, share their alternatives.
  Before, they were two origins. A trailing dot is kept: `example.com.` stays another origin. `FileAltSvcStore` reads the
  origins of an older file into the canonical key, merging two spellings of one origin.
- Ktor client: `client.engine.coroutineContext.job.join()` after `HttpClient.close()` now returns once the engine closed
  its pools, its UDP endpoints and its selector. That includes every QUIC connection's qlog trace, so an app that exits
  after the join keeps complete traces (`docs/guide/client.md`, "Closing the client"). The join first waits for every
  call in flight (bodies until read or cancelled, WebSocket and SSE sessions until closed) and has no bound of its own.
  Before, the cleanup ran outside the engine's job, and the join returned as soon as the calls had finished. The
  endpoints of CONNECT-UDP tunnels are now also closed by `close()` instead of waiting for their connections to end, and
  each cleanup step runs even when one before it failed.
- Ktor client, `Alt-Svc`, and Ktor server, the application's own `Connection` field over HTTP/1.1 (breaking strictness,
  RFC 9110 section 5.6.3, RFC 7838 section 3): only SP and HTAB are OWS around a protocol, an authority, a parameter or a
  connection option, no longer any Unicode space: `<U+00A0>h3=":443"` is no `h3` alternative, `<U+00A0>ma=1` is an
  unknown parameter, and `close<U+00A0>` set by the application is not the `close` option (the server adds its own).
- TLS, `HostName.normalize` (breaking strictness, RFC 9525, RFC 1123 section 2.1, RFC 1035 section 2.3.4, RFC 3696
  section 2, RFC 3986 section 3.2.2): a reference identifier (the URL's host, `TlsConfig.serverName`, an expected name,
  an ECH `public_name`) that was accepted before now fails with `TlsException.Config` when it is an IPv4 literal with a
  leading zero (`010.0.0.1`, which `inet_aton` reads as 8.0.0.1; before an IP literal), has a last label of digits only
  (`1.2.3`, `a.123`) or of `0x` and hex digits (`a.0x1f`, the WHATWG URL standard reads both as an IPv4 address), has a
  label over 63 octets or is over 253 octets, has a hyphen at the start or end of a label (`-a.example`), puts brackets
  around anything but an IPv6 literal (`[1.2.3.4]`), or carries a Unicode space around it (only SP and HTAB are trimmed).
  Go refuses these too. The underscore was refused before as well. The certificate matcher shares the IP-literal parser
  (its IPv6 groups take ASCII hex digits only). An ECHConfig whose `public_name` breaks these rules is ignored as unusable
  (RFC 9849 sections 4 and 6.1.7), where OpenSSL alone took an underscore, an empty `0x` last label and names up to 255
  octets.
- Ktor server, HTTP/1.1 request line (breaking strictness, RFC 9112 section 3): the method, request-target and version
  must be separated by exactly one SP, with nothing before or after them. A request line with HTAB, VT, FF or a bare CR
  as a separator, two spaces, or whitespace before the method or after the version now gets `400 Bad Request` and the
  connection closes, as Go's net/http and llhttp answer; section 3 only lets a recipient accept those (MAY) and warns of
  request smuggling between parsers that split the line differently. There is no switch to bring them back.
- Ktor server, HTTP/1.1 line ends (breaking strictness, RFC 9112 sections 2.2 and 11.2): a request whose request line,
  field lines, closing empty line or trailer lines end with a bare LF (no CR before it) now gets `400 Bad Request` and the
  connection closes, as llhttp answers. RFC 9112 section 2.2 only lets a recipient accept it (MAY), and a server behind a
  proxy that reads the LF as part of a line frames the request otherwise. New delicate
  `http1 { allowBareLf }` (`EngineMain` key `kuicksilver.http1.allowBareLf`, false by
  default) turns the old behaviour back on for hand-written clients. Empty lines before the request line are still
  skipped, a bare LF among them. The client is unchanged: it still ends a response line at a bare LF (it is the final
  recipient; Go's net/http and curl do the same).
- Ktor client and server, HTTP/1.1 chunked trailers (breaking strictness, RFC 9112 sections 7.1.2 and 2.2, RFC 9110
  sections 5.1 and 5.5): each line of a trailer section must now be a field line (a token name right before its colon, no
  control character but HTAB in the value). The server answers another line with 400 and closes the connection (and
  refuses an obs-fold there, as in the head); the client fails the response body (an obs-fold still continues the line
  before it, RFC 9112 section 5.2). Before, the lines were discarded unread, so a NUL, a line without a colon or a
  non-token name passed; Go's net/http and curl refuse them.
- Ktor client, HTTP/1.1 response head (breaking strictness, RFC 9110 section 5.1, RFC 9112 section 5.1): a field line
  whose name is not a token followed directly by its colon (bytes above 0x7F, a delimiter such as `/` or `"`, an empty
  name, whitespace before the colon, no colon) now fails the response with `ParserException`, as Go's net/http and
  llhttp hold; Ktor's parser let bytes above 0x7F through.
- Ktor client and server, WebSocket handshake (breaking strictness, RFC 6455 sections 4.1 and 4.2.1, RFC 9110 section
  5.6.3, RFC 7692 section 7): the values of `Upgrade`, `Sec-WebSocket-Accept`, `Sec-WebSocket-Protocol` and
  `Sec-WebSocket-Extensions` (client), of `Sec-WebSocket-Key` and `Sec-WebSocket-Version` (server), and the extension names
  and `permessage-deflate` parameters both sides negotiate lose only SP and HTAB around them, no longer any Unicode space:
  `Upgrade: <U+00A0>websocket` fails the client's handshake with `WebSocketException`, `Sec-WebSocket-Version: <U+00A0>13`
  gets 426 from the server, and `<U+00A0>permessage-deflate` or `<U+00A0>server_no_context_takeover` is not that
  extension or parameter (an offer with it is declined, an answer with it fails), as x/net/websocket holds.
- Ktor client, proxy credentials (breaking strictness, RFC 7617 section 2): `ProxyCredentials` sent as
  `Proxy-Authorization: Basic` (an HTTP or `https://` proxy, `ConnectUdpProxy`) with a colon in the user name, or with a
  control character (0x00-0x1F, 0x7F) in the user name or password, now fail with `IllegalArgumentException` where the
  proxy is configured (`ResolvedProxy.http`/`https`, `ConnectUdpProxy`, the engine's creation for its `proxy`) instead
  of being sent: the proxy would split such a user-id at its colon and read another user and password. SOCKS5
  credentials are unchanged (RFC 1929 has no such rule).
- Ktor client, SOCKS5 (breaking strictness, RFC 1929 section 2 and RFC 1928 section 6): a proxy that answers the
  username/password subnegotiation with VER 5 (the SOCKS version) instead of X'01' now fails with `ProxyException`
  ("answered the authentication with version 5") before the CONNECT is sent; the compatibility shim that accepted it
  is removed (no proxy that needs it was ever named; Go refuses it too). A CONNECT reply whose reserved byte (RSV) is
  not X'00' fails with `ProxyException` ("non-zero reserved field") before any TLS.
- QUIC (hardening): frames that RFC 9000 lets a receiver refuse and that ngtcp2, quic-go and picoquic refuse now close
  the connection with PROTOCOL_VIOLATION; each could come only from a peer that broke a sender MUST. A RETIRE_CONNECTION_ID
  in a 0-RTT packet (section 12.5: "A server MAY treat receipt of these frames in 0-RTT packets as a connection error");
  a known frame type encoded in more bytes than it needs (section 12.4; an unknown type stays FRAME_ENCODING_ERROR,
  the section's MUST); a RETIRE_CONNECTION_ID naming the connection ID the
  packet carrying it was sent to (section 19.16: "MUST NOT refer to the Destination Connection ID field of the packet in
  which the frame is contained"); a NEW_CONNECTION_ID that repeats a sequence number with another stateless reset token,
  or an issued connection ID under another sequence number (section 19.15; before, the first was ignored and the second
  taken as a new ID).
- QUIC client (hardening): a server that upgraded the client's version through compatible version negotiation without
  sending `version_information` fails the handshake with VERSION_NEGOTIATION_ERROR, as in ngtcp2 (RFC 9368 section 4
  lets a client complete it, "MAY"; a server that upgrades implements RFC 9368). A server that keeps the client's version
  may still omit the parameter.
- QUIC: a PTO probe puts the stream data it resends ahead of DATAGRAM frames (RFC 9002 section 6.2.4). Datagrams without
  an urgency went ahead of all stream data in every packet, so with datagrams queued a probe could carry datagrams, which
  are never retransmitted, and leave the data it took over from its unacknowledged packets for later packets. Outside
  probes datagrams still go first (`DatagramSender.nextUrgency`).
- HTTP/2 (hardening): an unexpected SETTINGS ACK (no SETTINGS of ours outstanding) is a connection error of type
  PROTOCOL_ERROR, as in nghttp2 and Go (RFC 9113 has no receiver rule; section 5.4.1); it was ignored. A GOAWAY whose last
  stream identifier is above that of an earlier GOAWAY (section 6.8: "MUST NOT increase") is a PROTOCOL_ERROR, as in
  nghttp2 and in our HTTP/3; it was clamped. On the client, a server's GOAWAY naming an even stream is one too; the server
  does not check a client's GOAWAY for parity, since Go's `ClientConn.Shutdown` sends its own next (odd) stream ID.
- HTTP/2 (hardening): a half-closed (local) stream's send window follows SETTINGS_INITIAL_WINDOW_SIZE changes and is
  checked on WINDOW_UPDATE like any other (RFC 9113 section 6.9.2: "all stream flow-control windows that it maintains";
  section 6.9.1: above 2^31 - 1 the stream or connection MUST be terminated): a WINDOW_UPDATE that takes it above the
  maximum is a FLOW_CONTROL_ERROR stream error, a SETTINGS change that does a connection error, as in nghttp2 and Go.
  Before, such a stream kept no window and its updates were ignored.
- WebTransport (experimental) speaks draft-ietf-webtrans-http3-17 (November 2026), the highest version both sides speak
  (draft-17 section 7.1), next to draft-16 (webtransport-go and picoquic), draft-14 (Safari) and draft-02 (Chrome,
  Firefox). A server announces `SETTINGS_WT_ENABLED` of draft-17 (0x20b8933b) and draft-16 (0x2c7cf000),
  `SETTINGS_WT_MAX_SESSIONS` (draft-14) and `SETTINGS_ENABLE_WEBTRANSPORT` (draft-02). A client announces draft-17,
  draft-16 and draft-02, so two Kuicksilver endpoints speak draft-17. What draft-17 changed, each from this release:
  - A server whose client announces no draft selects draft-17 and accepts its `webtransport-h3` CONNECT ("Otherwise,
    the server selects the version described in this document"). Before, such a request was refused with 400. The
    older `webtransport` token from such a client is still malformed.
  - A WebTransport client takes a server's `SETTINGS_WT_ENABLED` above 1, draft-17's or draft-16's, as
    `H3_SETTINGS_ERROR`. A server ignores the value a client sends and reads only a 1 as a version (section 3.1). An
    endpoint without WebTransport ignores both, as RFC 9114 section 7.2.4 asks of a setting it does not understand.
    Before, every endpoint closed on draft-16's value above 1.
  - A server takes only the selected draft's `:protocol` token: `webtransport-h3` for draft-17 and draft-16,
    `webtransport` for draft-14 and draft-02 (draft-17 section 3.2). Another token is answered with 400. Before,
    either token went with any draft.
  - A `WT_STREAM` signal out of place closes a draft-17 connection with `H3_FRAME_UNEXPECTED` (section 4.3). Draft-16
    and draft-14 keep `H3_FRAME_ERROR`.
  - After 0-RTT, a client takes a draft-17 server's WebTransport settings as the resumed connection sends them (section
    3.2: "a client MUST discard any values ... retained from a previous connection"). Before, it closed the connection
    with `H3_SETTINGS_ERROR` when they were lowered or omitted, whether the client used WebTransport or not. A draft-16
    or draft-14 server is still held to its earlier values.
  - The client sends the draft-02 request field only on a draft-02 CONNECT.
  - qlog names `SETTINGS_WT_ENABLED` for draft-17's codepoint; draft-16's goes by its number.

  Capsule types, error codes, stream types and the other settings are the same in draft-17. The reset's reliable size
  (the header, section 4.4) and the first WT_MAX_* floor (the initial SETTINGS value, sections 5.6.2 and 5.6.4) already
  met draft-17's wording. RESET_STREAM_AT follows draft-ietf-quic-reliable-stream-reset-11, which keeps 0x1d and frame
  0x24. `docs/spec/compat-shims.md` §1, §2, §4 and "Removed" have the hardening audit's verdicts:
  - draft-02 and draft-14 kept;
  - the draft-02 response field kept and narrowed;
  - the draft-02 fallback without `reset_stream_at` removed (below);
  - the pre-IANA `reset_stream_at` codepoint kept for Google QUICHE.

- QUIC, DPLPMTUD: a connection's first path MTU search begins with its first application data (a STREAM or DATAGRAM
  frame) sent after the handshake is confirmed, no longer right at confirmation (RFC 8899 sections 4.3 and 5.1.1: probes
  "MAY" wait for application data). A connection that only acknowledges, or idles or closes after its handshake, sends no
  full-size probe; a sender searches as before, and a begun search runs to its end.
- QUIC Interop Runner endpoint: the client waits for its endpoint's close before it exits, so its qlog traces, which are
  buffered until a connection is released, are complete (they were often empty files). The server, which the runner stops
  with SIGTERM, closes and joins its endpoints first (at most 3 s; a JVM shutdown hook, a signal handler on Native), so its
  traces are complete too.
- The bundled OpenSSL moves from 3.5.9 (the 3.5 LTS branch) to **4.1.1** (4.1.0 during development, see the 4.1.1 entry
  above), and to the 4.2 LTS branch once it is released (ADR-0019): Encrypted Client Hello needs OpenSSL 4. The pin
  keeps its form (version, tarball SHA-256 and signing key, verified before every build); `configure-flags.txt` drops
  the four options 4.0 removed (`no-engine`, `no-atexit`, `no-ssl3`, `no-ssl3-method`), and `tools/openssl/build.sh`
  rewrites the read-only `crypto/buildinf.h` that 4.x makes. The native libraries grow by about 10 % (measured with
  4.1.0; the macOS arm64 JNI library: 2,544,072 to 2,809,416 bytes). `Ksl.version()` names OpenSSL 4.1.1. Building `ksl`
  against a system OpenSSL (Linux, `KSL_SYSTEM_OPENSSL`) still takes 3.5 to 3.x.
- The Android size gate (`tools/check/size.sh`) fails above 3,550,000 bytes and warns above 3,500,000 (was 3,200,000 and
  2,900,000): OpenSSL 4.1 with Encrypted Client Hello (measured with 4.1.0) grows the arm64-v8a `libksl.so` from
  3,136,784 to 3,473,712 bytes (armeabi-v7a 2,452,436 to 2,637,372, x86_64 3,991,440 to 4,205,360).
  `configure-flags.txt` turns off the three KDFs 4.x adds that nothing uses (`no-ikev2kdf`, `no-snmpkdf`, `no-srtpkdf`;
  about 14,000 bytes per ABI).
- The bundled OpenSSL carried two patches on the 4.1.0 tarball during development, as an exception to "the upstream
  tarball only" (ADR-0019; superseded: both are dropped with 4.1.1, which contains their fixes, see the 4.1.1 entry
  above): OpenSSL 4.1.0 fails Encrypted Client Hello with internal_error after a HelloRetryRequest whenever the client
  has a custom extension of its own, which every QUIC client has (its transport parameters), and ends an ECH rejection
  after a HelloRetryRequest with illegal_parameter instead of `ech_required` and the retry configurations. Carried
  patches (`tools/openssl/patches/`) are pinned by their SHA-256 in `gradle/openssl.toml` (`patch`, `patch_2`, ...),
  applied in that order and exactly by `tools/openssl/build.sh` (`apply-patch.pl`: no fuzz, no offset, both or neither),
  part of the build cache key, the target line and `provenance.txt`, listed in the release provenance and in the SBOM
  (`kuicksilver:openssl:patch`), and each dropped with the first OpenSSL release that fixes its bug. Both patches are
  upstream code: the first is the `ssl/statem/extensions.c` hunk of OpenSSL commit openssl/openssl@981f976bb0 (on the
  openssl-4.1 branch, so it goes with 4.1.1), the second the `ssl/statem/statem_clnt.c` hunk of OpenSSL pull request
  #33233 (whose fix 4.1.1 contains). The second also aborts with illegal_parameter when a HelloRetryRequest rejected ECH
  and the ServerHello then confirms it (RFC 9849 section 6.1.4: acceptance is decided by the server's first message).
- The bundled OpenSSL carries two more ECH patches of Kuicksilver's own (`patch`, `patch_2` on 4.1.1; the pin profile
  now takes up to `patch_12`, each after all the ones before it). `openssl-4.1.1-ech-retry-configs-raw.patch` makes
  `SSL_ech_get1_retry_config` hand over the server's `retry_configs` once their framing holds. Before, one ECHConfig
  OpenSSL could not use dropped the whole list, as did a first entry of another version and a list past 1500 bytes.
  `openssl-4.1.1-ech-sni-padding.patch` pads the inner server name by max(0, M − D) (RFC 9849 section 6.1.3; OpenSSL
  4.1 pads 9 bytes less; upstream issue #32170, pull request #32930).
- The bundled OpenSSL carries three more ECH patches of Kuicksilver's own (`patch_3` to `patch_5` on 4.1.1):
  - `openssl-4.1.1-ech-ee-checks.patch`: the client checks the `encrypted_client_hello` of EncryptedExtensions:
    `unsupported_extension` after an acceptance; `decode_error` for `retry_configs` that do not parse or have bytes
    after the list, also after GREASE; nothing handed out after GREASE (RFC 9849 sections 5, 6.1.6, 6.2.1).
  - `openssl-4.1.1-ech-psk-after-rejection.patch`: `illegal_parameter` for a pre_shared_key in the ServerHello after a
    rejection (section 6.1.2).
  - `openssl-4.1.1-ech-grease-length.patch`: a GREASE payload has the length a real offer of the same ClientHello would
    have (section 6.2.1), not a random one.
  - These alerts now go out over TCP too, before any `ech_required`.
  - `tools/openssl/build.sh` refuses a pin key it does not read, such as `patch_13`.
- The bundled OpenSSL carries another ECH patch (`patch_6` on 4.1.1, `openssl-4.1.1-ech-reject-client-flight.patch`, the
  fix posted with upstream issue openssl/openssl#33831). On a rejection the client sent `ech_required` while it
  processed the server's Finished, before its own flight. Now it answers a CertificateRequest with an empty Certificate
  and no CertificateVerify (RFC 9849 section 6.1.7), sends its Finished, and then `ech_required` under the application
  keys (section 6.1.6), as BoringSSL does. Over QUIC the transport sends that flight in the packets of the
  CONNECTION_CLOSE (before, a failed TLS session's last CRYPTO was dropped). With middlebox compatibility mode the alert
  no longer leaves in a plaintext record over TCP.
- TLS, Encrypted Client Hello: a server key set whose keys share a config_id is refused (`TlsException.Config` from
  `EchServerKeys`). OpenSSL tries only the first key of a config_id, so a client of the other would have been rejected.
  Make one of the keys again.
- TLS, Encrypted Client Hello, review of 2026-11-20:
  - Retry configurations whose ECHConfigs are all of the supported version but none usable (an unknown KEM, say) were
    reported as a rejection without retry configurations, which the Ktor client took for "securely disabled" and
    retried with the name in the clear. RFC 9849 section 6.1.6 allows that only when no entry has a supported version:
    the handshake now fails instead (`ksl`: `KSL_ECH_OFFERED`).
  - `ksl` refuses ECH on a client session that verifies nothing (`KSL_VERIFY_NONE`), which reported unauthenticated
    rejections and retry configurations; an empty ECHConfigList no longer parses (section 4); the verify name of an ECH
    session cannot change once the handshake started; the ECH private key's bytes `ksl` decodes to read the config_id
    are wiped.
  - QUIC: the verifier off the connection's loop read the verify name from the native session, which the loop may
    have freed by then (a handshake timeout, a close); the name is now taken on the loop when the handshake pauses.
  - Ktor client: the TLS hop to an `https://` proxy offered the `tls` block's ECH configuration and sent GREASE
    regardless of `ech.grease`, and a rejection on that hop was taken for the origin's (its retry configurations
    offered to the origin). The proxy hop now offers none, GREASE as configured, and its rejection is a proxy failure.
    The HTTP/3 connection inside a CONNECT-UDP tunnel offers the origin's ECH, with its one retry through the tunnel.
  - `EchServerKeys` is `AutoCloseable`: `close()` frees its native set, which otherwise stayed for the life of the
    process.
- The bundled OpenSSL carries another ECH patch (`patch_7` on 4.1.1, `openssl-4.1.1-ech-alpn-padding.patch`), with
  `KSL_OPT_ECH_ALPN_PAD` (16, ABI 7, additive) in `ksl`. RFC 9849 section 6.1.3 has a client pad its inner ALPN
  extension "to the total size of the longest ALPN extension across all application profiles"; OpenSSL 4.1 pads the
  server name only. Now every client context pads it to the longest of Kuicksilver's profiles (`h2` with `http/1.1`,
  18 octets) or to its own list when that is longer, and a GREASE payload is sized alike. A connection offering `h3`
  and one offering `h2` and `http/1.1` give one ECH payload length for every server name.
- TLS, Encrypted Client Hello, second review of 2026-11-20:
  - JVM, RFC 9849 section 10.7: under an accepted ECH the path is built from the presented certificates and checked with
    a PKIX `CertPathValidator`; no AIA fetch of a missing intermediate goes out any more where the process set
    `com.sun.security.enableAIAcaIssuers` (before, a process-wide switch the connection could not turn off).
  - A rejection is told from an acceptance by the session's ECH outcome, not by comparing names: an origin named like
    the configuration's `public_name` was verified as if ECH had been accepted (pins, offline, TOFU first contact).
  - An `EchServerKeys` that fails to build gives its keys back unwiped; before, a bad key wiped the good ones taken
    with it. The server engine closes the `EchServerKeys` it made from `kuicksilver.tls.echKeys` when it stops.
  - Ktor client: `configLists` keys are compared as host names (case, a trailing dot, IPv6 brackets); before, a key in
    another spelling sent GREASE with the name in the clear. Two keys for one host are refused. A 0-RTT request on a
    rejected connection that was already the retry is no longer sent a third time.
  - `ksl`: a key whose ECHCONFIG block holds several ECHConfigs has each config_id checked for uniqueness; running out
    of memory while an ECHConfig is read is reported as such, never as "nothing usable"; `KSL_LIVE_ECH_KEYS` (ABI 7,
    additive; `KSL_LIVE_COUNT` is 8) counts the key-set handles; the dead `ECH_GREASE` macro is gone.
- TLS, Encrypted Client Hello (`ksl`). Each item is checked where OpenSSL 4.1 does not:
  - An ECHConfigList whose 0xfe0d ECHConfig is malformed, for example by a trailing byte or an extension type given
    twice, does not parse (RFC 9849 sections 4, 4.2).
  - A rejection where the server resumed a session (section 6.1.2), or whose `retry_configs` do not parse (section
    6.1.6), fails the handshake instead of reporting a rejection: no retry configurations, never "securely disabled".
  - `retry_configs` on an accepted ECH (section 5), and malformed ones after GREASE (section 6.2.1), fail the session.
  - These failures close with the alert the RFC names, over TCP and QUIC (the ee-checks and psk-after-rejection patches
    above, `patch_3` and `patch_4`).
  - A server refuses an accepted inner ClientHello that offers TLS 1.2 or below, with `illegal_parameter` (section 7.1).
  - GREASE takes a cipher suite at random per handshake.
  - A server context's ECH key lock is made with the context. A first key set from several threads raced, and
    ThreadSanitizer saw it.
  - A lock failure answers `KSL_E_NO_MEMORY`.
  - The JVM binding no longer reports a failed allocation as an ECHConfigList that does not parse.
- Docs: the README is now one screen: what Kuicksilver is, the dependency lines, swapping the Ktor engine and one
  platform table, with everything else linked. The Install section and the module list moved to `docs/install.md`, the
  per-platform limits to `docs/stability.md` ("Limits per platform"), the interop numbers to `docs/how-we-verify.md`.
  New pages: `docs/why-kuicksilver.md` (Kuicksilver against Cronet, URLSession, OkHttp, Netty QUIC, quiche and quic-go,
  each claim with its source, and the measurements still missing) and `docs/how-we-verify.md` (RFC tables, interop,
  fuzzing, the release gate, hosted CI, soak, threat model and reproducible builds, with the numbers and their dates).
- Ktor client: a request that waits for its response on an HTTP/3 connection the engine chose over TCP keeps that
  connection open past the QUIC `maxIdleTimeout`: stall detection sends a PING when the connection is quiet, at most
  every half of the idle timeout in force, as RFC 9114 section 5.1 expects of a client with responses outstanding.
  Before 0.3.0 a long poll that the server held longer than the idle timeout ended there. `http3 { stall { enabled =
  false } }` sends no PING.
- Ktor client: a completed QUIC handshake no longer lifts a broken mark the alternative got for a stall
  (`FallbackReason.QuicStalled`), so the backoff of a network that lets handshakes through and cuts the flows after
  them keeps doubling; each later connection that carried a whole exchange and that the client closed in order without
  it ever stalling takes it one level down.
- Ktor client: a POST or another request that may not be repeated, on an HTTP/3 connection that stalls, now waits up to
  `stall { abandonAfter }` (10 s) for the path and then fails with `QuicStalledException`, where it failed at the QUIC idle
  timeout (30 s) with `QuicException.ConnectionLost.Timeout` before 0.3.0.
- Ktor client: a failed call's `ProtocolDiagnostics` stay in the request's attributes until `callFailed` returned (they
  were removed before it), and the thrown exception carries them as a suppressed exception (`FailureDiagnostics`: a
  one-line message without URL, host, address or connection ID, and on the JVM and Android no stack of its own); code
  that reads `suppressedExceptions` of a failed call sees it after the HTTP/3 failure. A copy coroutines make of a
  `QuicException` or an `Http3Exception` (the stack of the receiving side) keeps the original's suppressed exceptions.
- Ktor client: a call that fails in the engine on a connection-wide failure — the one instance every call on the
  connection gets: a QUIC connection's end (what `onClosed` and `QuicConnection.closed` hold), the HTTP/3 session's close
  (an `Http3Exception`, `RequestNotProcessed` for H3_REQUEST_REJECTED included), an HTTP/2 connection's
  `Http2Exception.ConnectionClosed` (a GOAWAY with an error, a dropped connection), a shared setup's failure — now throws
  its own copy of it (same type, fields and cause) carrying its diagnostics, and `callFailed` gets that copy, no longer
  the shared instance; the instance itself carries no call's diagnostics.
- QUIC: `ConnectionStats.memoryCeiling` counts the allocation of the stream reassembly buffers as its receive part,
  `3 x maxConnectionWindow` plus 1 KiB for each stream the peer may open (`maxBidiStreams + maxUniStreams`), where it
  counted `maxConnectionWindow`, the unread bytes alone; the allocation is now bounded by that (see Security). With the
  defaults the value grows by about 30 MiB. Streams the application opens add up to 1 KiB each, which the value leaves out.
- Testing (`kuicksilver-testing`, the unpublished test module): `SimResult.traceHash` is an FNV-1a-style mix of whole
  values, now starting from the standard offset basis (14695981039346656037; it was one digit short), so its values differ
  from earlier versions; the same seed still gives the same hash in every run.
- Ktor client: an answer of the system resolver that no connection may go to is dropped before connecting, over TCP and
  QUIC: "this network" (0.0.0.0/8), `::`, multicast (224.0.0.0/4, `ff00::/8`) and 255.255.255.255, IPv4-mapped forms
  included (RFC 1122 section 3.2.1.3, RFC 4291 section 2.5.2, RFC 9293 section 3.9.1 MUST-46), as for an application's
  `dns`; also the addresses an HTTPS answer carries. Before, an answer of 0.0.0.0 (a DNS sinkhole's, say) reached the
  device's own listeners on Linux and macOS, and QUIC sent its Initials there. A name left without addresses fails as one
  that resolves to none (threat model 3.25).
- Ktor client: an IP address written in the URL that no connection may go to (`https://0.0.0.0/`, `https://[::]/`, a
  multicast group such as `https://[ff02::1]/` or `224.0.0.251`, 255.255.255.255) fails with an `IOException` before any
  packet, over TCP and QUIC; before, `0.0.0.0` reached the device's own listeners on Linux and macOS and QUIC sent its
  Initials to the group. A host with the form of an IPv4 address that is not a dotted quad is read by the engine, with
  the system's resolver too: `127.1` is still 127.0.0.1, while one platforms read differently (`010.0.0.1`, octal
  8.0.0.1 to getaddrinfo; `0x7f.1`) or that is no address fails without a lookup (RFC 1123 section 2.1; threat model 3.25).
- qlog transport events use the enumerations of draft-ietf-quic-qlog-quic-events-04: `connection_state_updated` is
  written for every state change with `old` and `new`, `handshake_complete`, `handshake_confirmed`, `closing`,
  `draining` and `closed` (before: only `established`, the handshake's completion); `connection_closed` names its
  owner `local` or `remote` (before: `peer` for the peer's close); a lost or dropped 0-RTT packet is `0RTT` (before:
  `1RTT`); a `packet_dropped` for a packet on an address the connection left has
  the trigger `rejected` (before: `unexpected_packet`); `packet_lost` has no trigger (before: `time_or_packet_threshold`,
  not one of the draft's); a `connection_closed` that is not a peer's close or a timeout has the trigger
  `stateless_reset`, `version_mismatch` or `error`, its message in `reason` (before: the message as the trigger).
- qlog `packet_sent` and `packet_received` carry every frame with the members of draft-ietf-quic-qlog-quic-events-04
  section 8.11 (before: the frame type alone, and no frames for received packets or close packets): ACK ranges,
  `ack_delay` and ECN counts, STREAM and CRYPTO offsets and lengths, limits, connection IDs, path data, CONNECTION_CLOSE
  codes and reason; RESET_STREAM_AT and DATAGRAM through the draft's extension point. Tokens, stateless reset tokens and
  payloads are never written. 0-RTT packets are `0RTT` (before: `1RTT`). `connection_closed` is written once and the
  trace stays open through the closing period, until the connection releases it (before: it ended at the first
  `connection_closed`). HTTP/3 events queued for the loop take its time when they were stamped later, so transport
  events keep theirs. `http:frame_created` is logged once the frame's write call returned, and not for a write that throws (before,
  HEADERS and DATA were logged ahead of it). `tools/interop/prohibited-port-rebind.py` counts a CONNECTION_CLOSE as not
  ack-eliciting and reads a trace up to its `connection_closed`.
- The bundled OpenSSL now contains zlib 1.4 and brotli 1.2.1, for TLS certificate compression (RFC 8879; ADR-0025):
  both are pinned in `gradle/compression-libs.toml` and verified by `tools/openssl/fetch.sh` before they are compiled
  (zlib by SHA-256 and its release key's signature, `tools/openssl/zlib-release-key.asc`; brotli, which signs no release,
  by SHA-256; the tag's commit, which the tarball's pax header names, is only a consistency check, and a pin update checks
  the tag and the tree against the repository with `tools/openssl/brotli-pin-check.sh`), with OpenSSL's own compiler and
  flags, into `libcrypto.a`
  (`tools/openssl/compression.mk`), so their symbols carry the `ksl_ossl_` prefix on Kotlin/Native and nothing of them is
  exported from the JNI libraries. OpenSSL is configured `enable-zlib enable-brotli no-zstd` instead of `no-comp`; TLS
  record compression stays off (`SSL_OP_NO_COMPRESSION`), and `ksl` configures certificate compression itself (on by
  default, `KSL_OPT_CERT_COMPRESSION`). brotli's one-shot encoder and decoder, the two OpenSSL uses for certificates, go
  through `ksl` wrappers built into libcrypto: the encoder at quality 9 at most (`tools/openssl/brotli/ksl_compress.c`), the
  decoder with its allocations capped at 3 times the output plus 256 KiB (`ksl_decompress.c`). Android and iOS get brotli's
  decoder only (the encoder's entry points are stubs that fail), the other targets the encoder with its static tables
  computed on first use (`BROTLI_STATIC_INIT_LAZY`, run once by `tools/openssl/brotli/ksl_static_init.c`): the Android
  arm64 `libksl.so` grows from 2,898,576 to 3,128,112 bytes, the macOS arm64 JNI library from 2,544,056 to 3,056,808
  (ADR-0025 has every option measured), and the Android size gate (`tools/check/size.sh`) moves up by 200,000 bytes to a
  limit of 3,200,000. brotli's encoder needs `libm`: the Linux libraries link it (`libm.so.6` joins the Linux import
  whitelist of the release; the glibc floor stays 2.17); the Android library, without the encoder, does not. `provenance.txt` of every
  OpenSSL build names the two tarballs' SHA-256, which `-Pkuicksilver.openssl.prebuilt` checks; the SBOM lists zlib (Zlib
  license) and brotli (MIT) as components inside OpenSSL, the provenance statement as resolved dependencies; NOTICE and
  every published artifact carry their licenses (`licenses/LICENSE.zlib.txt`, `licenses/LICENSE.brotli.txt`); Renovate
  watches both pins.
- TLS server with an `sniSelector` and no `identity`: a ClientHello without SNI that the selector answers `null` now ends
  with `missing_extension` (109), the alert RFC 9846 section 9.2 names for a server that requires `server_name`, sent once
  TLS 1.3 is chosen (OpenSSL turned an earlier one into `handshake_failure`); a TLS 1.2 handshake still gets
  `handshake_failure` (TLS 1.2 has no such alert).
- `ksl` C ABI: applying an SNI override to a QUIC session (`ksl_ssl_sni_resume`) keeps what the QUIC TLS layer set on it:
  TLS 1.3 as the lowest version, middlebox compatibility mode off (RFC 9001 sections 4.2, 8.4: a server context had it on
  for TCP, and its change_cipher_spec failed the QUIC handshake) and `max_early_data_size` 0xffffffff, or 0 for an override
  without early data (RFC 9001 section 4.6.1; the context's 0 had taken 0-RTT from every override).

- HTTP/3: a field section waiting for QPACK dynamic-table inserts no longer looks every 50 ms whether its stream or
  connection ended; it wakes on the end itself.
- HTTP/3: `SETTINGS_H3_DATAGRAM=1` from a peer whose transport has no `max_datagram_frame_size` no longer closes the
  connection with `H3_SETTINGS_ERROR`: RFC 9297 section 2.1.1 makes only a value other than 0 or 1 an error. No HTTP/3
  datagram is sent to such a peer (RFC 9221 section 3); `trySendDatagram` answers `Unsupported(PeerDoesNotSupport)`.
- HTTP/3 client: after an accepted 0-RTT, a server whose SETTINGS change or omit the remembered non-zero
  `SETTINGS_QPACK_MAX_TABLE_CAPACITY` ends the connection with `QPACK_DECODER_STREAM_ERROR` (RFC 9204 section 3.2.3,
  the text for this setting) instead of `H3_SETTINGS_ERROR` (RFC 9114 section 7.2.4.2, for settings in general).
- TLS over TCP, client: TLS 1.3 handshakes no longer use middlebox compatibility mode (RFC 9846 appendix E.4, optional).
  The ClientHello carries an empty `legacy_session_id` (section 4.2.2: "Otherwise, it MUST be set as a zero-length
  list") instead of a random 32-byte one, and the client sends no dummy `change_cipher_spec` before its second flight
  (also none after a HelloRetryRequest). This is what lets the client protect its alerts after the ServerHello (see
  Fixed). A client that resumes a TLS 1.2 session ID still sends that ID. Servers keep the mode and answer a client's
  non-empty session ID with `change_cipher_spec`; QUIC never used it. A network whose middlebox drops TLS 1.3 handshakes
  that do not look like TLS 1.2 resumption can now fail TLS-over-TCP connections it let through before; there is no
  setting to turn the mode back on ([TLS guide](docs/guide/tls.md#middleboxes)).
- QUIC: `CongestionController.onEcnCe` is now called for every valid ECN-CE report of the path, not once per recovery
  period the core kept for CE reports alone (RFC 9002 section 7.3.2 and appendix B.6: losses and CE reports share one
  recovery period, which only the controller knows). Migration: a custom controller must apply its own recovery-period
  check in `onEcnCe`, judged by `sentTime` against the start of its current recovery period, as it already does in
  `onLoss`; NewReno, CUBIC and BBR do.
- Ktor client: the CONNECT that opens a tunnel through an HTTP proxy no longer carries `Proxy-Connection: Keep-Alive`
  (RFC 9112 appendix C.2.2: "clients are encouraged not to send the Proxy-Connection header field in any requests"). It
  was there for HTTP/1.0 proxies; a CONNECT tunnel does not depend on keep-alive.
- QUIC client: strict on RFC 9000 sections 7.2 and 7.3, like quic-go, ngtcp2, quinn and picoquic; the msquic exception of
  0.2.1 is removed. The first server Initial that decrypts fixes the server's Source Connection ID, an ACK-only one from
  the client's own DCID too, and later packets with another SCID are discarded (section 7.2: "Once a client has received a
  valid Initial packet from the server, it MUST discard any subsequent packet it receives on that connection with a
  different Source Connection ID"); `initial_source_connection_id` must name that first SCID, else the connection closes
  with TRANSPORT_PARAMETER_ERROR (section 7.3). A handshake that can no longer complete ends at once: while nothing
  with CRYPTO came from the fixed SCID, a discarded packet from another SCID that decrypts and carries CRYPTO closes the
  connection silently with the new `QuicException.ConnectionLost.ServerConnectionIdChanged` (experimental) instead of the
  handshake timeout, and the Ktor client reports `FallbackReason.ServerConnectionIdChanged` (experimental). When that
  handshake offered resumption (`ServerConnectionIdChanged.resumptionOffered`) it does not mark the alternative broken:
  it drops the host's session tickets (the new `SessionCache.dropQuic`, which checks no chain; again when the backoff
  ends, for tickets stored during it) and stops resuming to it (no 0-RTT) for 5 minutes, doubling at each new failure up
  to 2 days and forgotten on a network change, so the next calls use HTTP/3 with full handshakes; on a full handshake the
  alternative is marked broken as for any failure. Before, such an ACK-only Initial was processed without fixing the
  SCID, so
  that an msquic server, which sends from the client's DCID until its listener accepts the connection and then switches
  to a new SCID that it also names in `initial_source_connection_id` (msquic#3762, #4905), could finish the handshake.
  msquic servers (IIS, .NET Kestrel on Windows) with a ClientHello of 3 or more datagrams (resumption with ML-KEM and ECH
  GREASE): QUIC fails per RFC 9000 section 7.3 (msquic#4905); requests go over TCP (`docs/guide/troubleshooting.md`,
  "msquic servers and a large ClientHello"): the Ktor client resumes only with `http3 { earlyData { enabled } }`, and then the failed call goes
  over TCP about two round trips in instead of after the 10 s handshake or connect timeout, and later calls use HTTP/3
  with full handshakes. The RFC 9000 §7.2 row is ✅; the interop cells `msquic->kuicksilver` and
  `msquic->kuicksilver-native` `resumption` and `zerortt` (and `transferloss`/`transfercorruption` when a ClientHello
  datagram is lost) are expected red because of msquic and leave `required.json` (`docs/spec/interop.md`).
- Clients that verify with `ksl` (`TrustConfig.AnchoredCa`, and `Platform` on Linux Native, also inside `Pinned` and
  `ExpectedName`) now send `status_request` and check a stapled OCSP response by default
  (`RevocationPolicy.StapledIfPresent`): a server that staples a revoked, unverifiable, foreign or stale response, which
  0.2.x accepted, now fails the handshake with `bad_certificate_status_response`, and a must-staple certificate (RFC 7633)
  without a staple fails too. `TlsConfig.revocation = RevocationPolicy.Off` restores the 0.2.x behaviour.
- The bundled OpenSSL now includes its `http` and `ocsp` modules (`no-http` dropped from
  `tools/openssl/configure-flags.txt`; Configure turns `ocsp` off with `http`), for OCSP stapling. `ksl` calls no HTTP
  client code. Every OpenSSL build cache is rebuilt once, since the cache key hashes the configure flags.
- Ktor client, proxy auto-configuration (RFC 6455 section 4.1 step 3): `ProxyResolvers.System` runs a PAC script or
  WPAD. On Windows with WinHTTP's PAC engine (`WinHttpGetProxyForUrl`: automatic detection, WPAD, by DHCP and DNS,
  then the PAC URL; each call goes without the user's credentials first, and with them only when the script's server
  asks). On Apple platforms the engine runs PAC itself, as CFNetwork's engine drops the path and query before the
  script runs: the script of the settings' PAC URL (downloaded directly, `http`, `https` or local `file`, at most 1 MiB read,
  one download per URL at a time, kept 30 minutes, a failure 1 minute) or given inline, or WPAD's when the settings say "auto discover" (DHCP option 252, `http` or `https`
  only, on macOS; then `wpad.<domain>` for each configured DNS search domain exactly, never a parent domain; then
  `http://wpad/wpad.dat` for the system resolver to complete), run on JavaScriptCore with the PAC utility functions
  (`…Ex` included) in a context without network, file or timer APIs, each run limited to 2 seconds from its start and
  its DNS lookups within that (threat model 3.20.3); a new script's text is prepared before that start (its size
  checked, its characters handed to JavaScriptCore whole, a NUL included), so a script of the largest size is not
  failed by a device slow at that; strings are read back whole too, so an answer with a NUL fails the run and a name
  with a NUL given to `dnsResolve` resolves to nothing. An answer naming only proxies the engine cannot use (`HTTPS`,
  `SOCKS4`) fails closed: the next setting, else the request fails, never a direct connection. A WPAD discovery that
  finds no script is logged once at Info. The script gets the URL as Chrome builds it (lower-case host, also as the
  `host` argument): a `ws://` URI whole, with its resource name (RFC 6455 section 4.1); `wss` and `https` as their
  origin only (`wss://host[:port]/`; see Security); `http` as its origin too, because the engine keeps answers per
  scheme, host and port (Chrome and Android pass an `http` path); on the JVM and Android `ProxySelector.select` gets a WebSocket's resource name (`ws` as `http`, `wss` as
  `https`, the schemes selectors know), though Android's PAC selector keeps it for `http` URIs only and the JDK's
  passes only the scheme and host to the OS. On Apple platforms a run makes at most 20 distinct lookups (a name looked
  up by both `dnsResolve` and `dnsResolveEx` counts twice), an answer is
  at most 64 KiB of ASCII, an answer entry that breaks the grammar is skipped (none left: the script failed), and a
  script given inline has the 1 MiB cap too. A lookup waits for the script at most 5 seconds (on Windows a WinHTTP call still running then, which
  cannot be cancelled, ends on its own thread and its answer is dropped); a script that cannot be fetched or run in
  that time gives the next setting (on Windows the fixed proxy), else a direct connection, with one warning. On
  Windows a WPAD detection that finds no script is logged once at Info (automatic detection is on by default there)
  and is not run again for 5 minutes; at most 4 WinHTTP calls run at once, and none while one that overran still
  runs. Before, those requests connected directly.
- Ktor client, HTTP/1.1 request framing (RFC 9112 section 6.1 MUST NOT): Transfer-Encoding (a body of unknown length,
  or a transfer coding the application applied) goes only to a server known to handle HTTP/1.1: an HTTP/1.1 response
  on the route, or ALPN `http/1.1`. On first contact without that knowledge (cleartext, or TLS without ALPN) the engine
  first sends an `OPTIONS` for the request's target on the same connection and reads the version of its answer. A
  server that answers with HTTP/1.0 gets a body of unknown length framed by Content-Length from a buffer of at most
  1 MiB, sent once the body ended; a longer body, one that does not end within the connect timeout (or the request
  timeout when that is shorter: a slow or duplex body), or a transfer coding of the application, fails that request
  with IllegalStateException before anything of it is sent. `http1 { knownServers }` (`KnownServers.Listed(…)`: servers known to handle HTTP/1.1; `All`: every server) is the
  RFC's "specific user configuration": requests to them go chunked at once, without the probe (experimental).
- Ktor client, HTTP/3 (RFC 9114 section 3.3, "Clients SHOULD NOT open more than one HTTP/3 connection to a given IP
  address and UDP port"): one origin reached under several names that resolve to one address and port (its host, an
  `Alt-Svc` alternative, an HTTPS-record target, an address literal) got a connection per name, all with the same
  configuration. Before a new connection, the pool now resolves the name and shares a connection of the same origin
  whose address (the literal its Happy Eyeballs race connected to, or the server's preferred address it moved to; the
  zone of a link-local address and the NAT64 synthesis counted) and port match,
  waiting for one still in its handshake for one `network { happyEyeballsDelay }` at most; setups that ran past each other keep
  the older connection and close the newer before any request used it. WebTransport sessions still take a connection each (session pooling is
  separate work). Different origins still get a connection each, and `Alt-Svc` bookkeeping stays
  per alternative (a 421 removes, a failure marks broken, the alternative the request used).
- TLS 1.2 cipher suite order (RFC 9325 section 4.2.1): a client now offers TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 as its
  first TLS 1.2 suite (it offered the ECDSA variant first), and a TLS 1.2 server picks by its own order, AES-256-GCM, then ChaCha20-Poly1305,
  then AES-128-GCM, keeping ChaCha20-Poly1305 for a client that puts it first (it took the client's order, so a client
  that listed AES-128 before AES-256 got AES-128). TLS 1.3 is unchanged.
- Ktor server on the JVM (breaking): the `enabledProtocols` of Ktor's `sslConnector` (`ktor.security.ssl.enabledProtocols`)
  were ignored, and every such connector served TLS 1.3 only; now they choose the TLS versions. A configuration with
  `["TLSv1.2", "TLSv1.3"]` now turns TLS 1.2 on for a connector that was TLS 1.3-only, and one with any other list, such as
  `["TLSv1.1", "TLSv1.2", "TLSv1.3"]` or `["TLSv1.2"]`, now fails the start with `TlsException.Config`. Unset, or
  `["TLSv1.3"]`, stays TLS 1.3 only.
- RFC 9325 section 4.2 recommends deterministic ECDSA (RFC 6979); handshake ECDSA signatures keep OpenSSL's default
  nonce, derived from the private key, the message digest and fresh random bytes, since OpenSSL's TLS code (3.5 and 4.1)
  asks for no other. That is the hedged construction the same section names against the side-channel and fault attacks
  deterministic ECDSA invites ("combining both randomness and determinism"), as Go and BoringSSL sign, so
  docs/spec/rfc/9325.md records it as met, not as a deviation.
- Ktor server: a connector that serves HTTP/2 over TLS 1.2 with a certificate without an rsaEncryption key (an EC or an
  RSA-PSS key) gives its TLS 1.2 clients HTTP/1.1 and says so at startup at Info (RFC 9113 section 9.2.2: such
  deployments "MUST support TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"; see "HTTP/2 is on by default" above).
- `KuicksilverTlsConnector.tlsConfig(alpn)` returns the TCP configuration with the connector's `versions`, or a TLS
  1.3-only one when `alpn` holds `h3`.
- TLS server with client certificates (`trust` an `AnchoredCa`): the session ID context now covers the CA certificates
  as a set (each certificate's DER, not only its key), so tickets issued by a 0.2.x server do not resume on 0.3.0. In a
  rolling upgrade whose nodes share `SessionTicketConfig` keys, a client resuming across versions does one full handshake.
- Kotlin/Native klibs record source paths relative to the repository (`-Xklib-relative-path-base`) instead of the
  absolute paths of the machine that built them, in their debug information and in the symbol names Kotlin/Native
  derives from file paths, so a build no longer depends on (or reveals) the checkout directory.

- Release provenance: from 0.3.0 the GitHub release carries `kuicksilver-<version>.intoto.jsonl`, an in-toto
  attestation bundle (JSON Lines) whose one DSSE envelope holds the SLSA provenance statement and is signed by the release
  key, instead of the bare statement `kuicksilver-<version>.intoto.json` of 0.2.1. `tools/verify/verify-release.sh`
  checks the envelope's signature as well and still reads the 0.2.1 form (docs/release.md, "Build provenance").

- QUIC: a QUIC TLS config with a cipher suite other than TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384 or
  TLS_CHACHA20_POLY1305_SHA256 is refused with `TlsException.Config`. TLS_AES_128_CCM_SHA256 passed the check before and
  the handshake failed once it was chosen (QUIC packet protection has no AES-CCM).
- QUIC, DPLPMTUD: a probe declared lost by loss detection fails no earlier than 1 s after it was sent (RFC 8899 section
  5.1.1: the PROBE_TIMER "MUST NOT be smaller than 1 second"); it used to fail, and the next probe to go, within a few
  round trips. A probe declared lost whose acknowledgment still comes now confirms its size. The section's 15 s SHOULD is
  not followed (docs/spec/rfc/8899.md).
- Native UDP sockets: every IPv6 socket asks the kernel for flow labels (`IPV6_AUTOFLOWLABEL`, RFC 9000 section 9.7), so a
  Linux host that labels only on request (`net.ipv6.auto_flowlabels` = 2) or a Darwin host with
  `net.inet6.ip6.auto_flowlabel` = 0 labels QUIC datagrams too. Linux labels per path, Darwin per socket.
- Docs: RFC 9000 rows for section 9.7 and sections 21.6, 21.8, 21.10 and 21.11, the section 21.6 row relabelled 21.9; an
  RFC 9406 (HyStart++) row.
- Ktor client: `Alt-Svc` freshness counts from the response's generation (RFC 7838 section 3.1: fresh "for 24 hours from
  generation of the message", `ma` "the number of seconds since the response was generated"): the first valid member of
  `Age` plus the time from the request to the response is subtracted (RFC 9111 section 4.2.3, `corrected_age_value`).
  Before, freshness counted from receipt, so a copy a CDN had kept for a day stayed fresh for another day.
- Ktor client: a broken-alternative mark ends on whichever of a monotonic clock and the wall clock passes its end first:
  a backward step of the system clock cannot extend its backoff, nor deep sleep (which stops the monotonic clock on
  Android and iOS) stretch it; before, it ran on the wall clock alone. `Alt-Svc` freshness stays on the wall clock: its
  expiry is epoch time that `FileAltSvcStore` keeps across restarts.
- Ktor client: of the cached alternatives of an origin, the first fresh one that is not marked broken is used, in the
  server's order (RFC 7838 section 2.4). Before, a broken mark on the first one sent the call to TCP although a second
  fresh one was cached.
- HTTP/2 client: the first request on a new connection no longer waits for the server's SETTINGS (RFC 9113 §3.4), which
  saves one round trip per new connection. Only that request goes out before them: the other requests for the route wait
  for the SETTINGS (and their SETTINGS_MAX_CONCURRENT_STREAMS) rather than open streams under the initial "unlimited" of
  §6.5.2 or connections of their own. The server's SETTINGS must still arrive within what the connect timeout left after
  TCP and TLS, else the connection ends with SETTINGS_TIMEOUT: the call fails with `ConnectTimeoutException` when its
  request had no content or the content had not started, else with `Http2Exception.ConnectionClosed` (SETTINGS_TIMEOUT),
  so that `HttpRequestRetry` does not take a request whose body went out for one that never left. A server that refuses
  that first stream all the same (REFUSED_STREAM) does not count against the connection. `H2ClientConnection.start`
  (internal API) gained `prefaceTimeout` and returns at once; `tryReserve` grants one stream until the server's SETTINGS.
- TLS over TCP: the reader pump decrypts all the ciphertext a transport read brings before it hands the plaintext on (up
  to 64 KiB in one write instead of one write per 16 KiB record) and wakes the drainer only after records that carried no
  application data: the thread wake-ups between the pumps were the largest client CPU cost. A 10 MiB HTTP/1.1 download
  over a paced 200 Mbit/s, 100 ms path took 0.44 s of client CPU instead of 0.57 s (median of 20); HTTP/2 about the same.
- Ktor server: `http3 { endpoint { loops } }` above 1 serves HTTP/3 on every platform with a QUIC server (macOS, iOS and Windows
  included, the loops sharing one socket there); before, those platforms logged "HTTP/3 is not served" and answered over
  HTTP/1.1 without `Alt-Svc`. See docs/guide/server.md.
- QUIC: `QuicEndpoint.bind` with `loops > 1` no longer throws `UnsupportedOperationException` on macOS, iOS and Windows
  or with `quicEndpointConfig { runtime { io } }`: the loops share one socket there (see Added). It still throws without the
  accelerated socket and no `io`.
- Ktor server: a TCP connector holds at most 10,000 connections by default (`tcp { maxConnections }`, see "Added"); before,
  it accepted without a bound. At the limit it stops accepting and new clients wait in the OS backlog.
- QUIC (performance): one connection moves about 7 times the bytes over a fast path. The endpoint loop's receiver,
  reading the socket on the loop's thread, let the application's writes and commands queued on the loop run only every
  16 datagrams or 1 ms, so a stream's writer waited up to 1 ms per write while the sender sat idle. They now run before
  its next batch, and the receiver does not wait in the socket while one is queued; a stream's reader still runs every
  16 datagrams or 1 ms, so a paced sender's client costs no more CPU (quinn → JVM client 8.8 s/GB before and after).
  Over loopback (an Apple Silicon Mac): 29 -> 213 MiB/s on the JVM, 27 -> 209 MiB/s on Kotlin/Native. On Linux 8 connections over 4
  loops move 3.2 times what one loop moves instead of 0.6 times (docs/benchmarks.md, "One connection over loopback").
- QUIC (performance): the packet path on the accelerated socket allocates nothing per datagram: the connection ID table
  routes a datagram without boxing its hash, the endpoint loop takes a flowing socket's batches and flushes (a send on
  that socket never suspends) without a coroutine frame, boxed times or a copy of its list of connections, and a stream's
  output hands the core its buffered bytes without a peek and a second copy. Moving a GiB over loopback UDP allocates
  132-139 MiB on the JVM heap instead of 234-259 MiB (docs/benchmarks.md, "Allocation-free packet path (P.2)").

- HTTP/3: an idle server connection no longer keeps its last request stream (with that stream's input buffer and an
  8 KiB kotlinx-io segment, about 10 KB) when the request arrived while the session waited for it: the accept loop's
  coroutine frame held the stream until the next one came.

- Native: `ksl_open` decrypts a packet in its own buffer instead of through a heap copy that it then wiped: no `malloc`,
  copy or wipe per received packet. A packet whose authentication tag fails still leaves no plaintext behind: its
  payload is wiped in place (before, the buffer kept the ciphertext; nothing reads a rejected packet's payload, and its
  tag, the bytes a Stateless Reset check reads, is untouched).

- QUIC: a stream no longer holds two 16 KiB staging arrays (one per direction) and a connection's datagram flow no longer
  holds a 64 KiB one; the copies between the core and the application's channels go through one scratch array per endpoint
  loop. An idle HTTP/3 server connection holds about 80–90 KB of heap instead of about 290 KB (JVM), and an idle HTTP/3 connection pair
  takes about half the resident memory on Kotlin/Native (docs/benchmarks.md, "Memory"). A connection's ring for received
  DATAGRAM frames (1 KB) is made by its first datagram, and a stream's reassembly window starts at 512 bytes instead of
  4 KiB (HTTP/3's control and QPACK streams carry a few bytes for the life of the connection).

- TLS (breaking): a peer's certificate chain below OpenSSL security level 2 (RFC 9325 section 4.5) is refused under
  every trust configuration, not only where OpenSSL verifies the chain (`docs/guide/tls.md`, "Platform trust"): every key
  needs 112 security bits (RSA and DSA 2048 bits, elliptic curves 224 bits) and every certificate signature too, except
  the trust anchor's (no SHA-1 or MD5; RFC 9846 section 4.5.1.3: MD5 MUST, SHA-1 SHOULD be refused). A weaker chain ends
  the handshake with `bad_certificate` (42; `handshake_failure` with `genericAlerts`). Before, `TrustConfig.Platform` on
  the JVM, Android and Windows accepted 1024-bit RSA keys and SHA-1-signed intermediates when the platform did. Under
  `Platform` on the JVM, Android, Apple and Windows (also under `Pinned` and `ExpectedName`) the check runs after the
  platform's yes on the path the platform built, leaf to its trust anchor, as OpenSSL checks its own path (the anchor's
  key counts, its signature does not): a certificate the server sends that the platform does not use, such as an extra
  SHA-1 cross-certificate above the root it trusts, does not refuse the chain; when the platform does not say which path
  it took (the JDK's path cannot be rebuilt with its PKIX builder, SecTrust's chain cannot be read), the presented chain
  is checked as below. Under `Custom` and `Tofu`, `ksl` checks the certificates the peer sent before the verifier or the
  store is asked: every presented certificate reachable from the leaf through issuers whose key verifies the signature (a
  decoy with the intermediate's name cannot hide it; cross-certificates are all checked), only the own signature of a
  certificate that verifies under its own key exempt, which is stricter than OpenSSL's own verifier for an extra
  cross-certificate a server sends above the anchor the application trusts (one signed with SHA-1 refuses the chain).
  This endpoint's own chain is checked the same way when the identity is made
  (RFC 9325 section 4.5: servers MUST NOT authenticate with SHA-1 or MD5 or with RSA under 2048 bits): `TlsIdentity`
  factories throw `TlsException.Config` for a SHA-1- or MD5-signed certificate (OpenSSL checked only the keys). What breaks:
  `Custom` and `Tofu` now refuse weak keys too, so devices with legacy 1024-bit RSA certificates no longer connect, and
  an existing `Tofu` pin of such a key fails with `VerifyReason.WeakKey` instead of matching; a server or client
  certificate signed with SHA-1 or MD5 now fails when the configuration is made; and `VerifyReason` has two
  new subtypes, `WeakKey` and `WeakSignature` (experimental), so an exhaustive `when` over it no longer compiles without
  them. They are reported on OpenSSL's path too (`AnchoredCa`, `Platform` on Linux, client certificates), which reported
  `VerifyReason.Custom("X509 verification error 66")` and the like.
- Ktor client: `KuicksilverEventListener.protocolSelected` for the TCP path now comes once the connection is in hand,
  with its real protocol (`HTTP_2_0` when the server picked `h2`, else `HTTP_1_1`), still before `connectionAcquired`;
  it came before connecting and always said `HTTP_1_1`. A call whose TCP connection cannot be set up therefore gets no
  `protocolSelected`. TCP responses may report `HttpProtocolVersion.HTTP_2_0`: `https://` servers that offer `h2` are now
  spoken to over HTTP/2 by default (`engine { http2 { enabled = false } }` restores HTTP/1.1), and `http3 { enabled = false }`
  means "no HTTP/3" (HTTP/1.1 or HTTP/2 over TCP). `pool { maxConnections }` and `maxConnectionsPerRoute` count HTTP/2
  connections too (once each).

- TLS (performance): a server no longer builds an OpenSSL context (`SSL_CTX`, with its identity, suites and ticket keys)
  per connection. The handshakes of one server configuration share one context per identity snapshot, for QUIC and TCP
  alike; a `TlsIdentity.Reloadable` reload makes the next handshake build one from the new identity, and the old one is
  freed after its last connection. An identity keeps the contexts built from it (at most 8, one per server configuration)
  until it is closed. The process's generated session ticket keys are now looked up at each ticket, so they keep
  rotating (`SessionTicketConfig.rotateEvery`) under a context that lives as long as the server. The context was about
  10 % of a server's CPU per handshake (`EndpointHandshakeBenchmark`, Kotlin/Native profile).
- Performance (handshakes): a connection that ends normally builds no exception objects but its two close reasons (an
  unused `ConnectionLost.Internal` and a `JobCancellationException` per side are gone); ksl fetches HKDF and the packet
  ciphers from OpenSSL once per process instead of per key; the CRYPTO streams' buffers grow on first use (a connection
  allocates about a third less on the JVM heap). In-process benchmarks on a loaded host: 11–18 % more connections per
  second (`docs/benchmarks.md`, "0.3.0 work in progress").
- WebTransport: `drain()` also sets the session's own `drainRequested` (draft-ietf-webtrans-http3 section 4.7: the
  side that asks winds down too); before, it reflected only the peer's drain or GOAWAY.
- WebTransport needs the transport parameters and settings of draft-ietf-webtrans-http3-16 section 3.1 from the peer:
  for draft-14 and later `reset_stream_at` on both sides and the peer's `max_datagram_frame_size` above 0. A client
  throws `Http3Exception.Settings` before its CONNECT when the server lacks one ("A client MUST NOT establish
  WebTransport sessions if ..."); a server also requires the client's own WebTransport setting (`SETTINGS_WT_ENABLED`,
  draft-14 `SETTINGS_WT_MAX_SESSIONS`, draft-02 `SETTINGS_ENABLE_WEBTRANSPORT`) and treats a CONNECT without them as
  malformed: 400, STOP_SENDING `H3_MESSAGE_ERROR`, and `acceptWebTransport` throws `Http3Exception.Settings` (before,
  only `H3_DATAGRAM` was checked, and the 400 came without the stream error). Draft-02 sessions, which Chrome and
  Firefox open, need no `reset_stream_at`, as that draft predates it. The draft is the highest both sides announce
  (section 7.1; before, a client took the server's highest, draft-14 included, which it never announced). A peer that
  announces a newer draft without `reset_stream_at` gets no session, also with a draft-02 CONNECT when it announces
  draft-02 too (a draft-02 fallback for such a peer was added during development and removed again, see the draft-17
  entry above and `docs/spec/compat-shims.md`, "Removed"). Safari speaks draft-14 (see `docs/spec/interop.md`).
  `Http3Endpoint` turns `quicConfig { expert { resetStreamAt } }` on with `http3Settings { webTransport { enabled } }`,
  as the Ktor engines already did, and every reset of a WebTransport stream is a RESET_STREAM_AT keeping the header we
  wrote (0 bytes on a stream the peer opened; section 4.4; before, a plain RESET_STREAM without the parameter and for
  rejected or abandoned peer streams). With `webTransport`, `SETTINGS_ENABLE_WEBTRANSPORT` other than 0 or 1 closes the
  connection with `H3_SETTINGS_ERROR` (draft-02 section 3.1).
- WebTransport: a session's streams are sent at the RFC 9218 priority of its CONNECT stream and follow the client's
  PRIORITY_UPDATE for it (draft-ietf-webtrans-http3-16 section 3.4); before, they had the default priority. Its
  datagrams, like every HTTP/3 datagram, go with their request stream's urgency (strict, both ways): never ahead of
  more urgent streams' data, so more urgent bulk streams can hold them back, and ahead of streams of the same or a lower
  urgency, so a datagram flood can starve those (before, every datagram went ahead of all stream data).
- QUIC (experimental): `QuicConnection.sendDatagram(data, policy, priority)` and `trySendDatagram(data, policy,
  priority)` schedule a datagram by RFC 9218 urgency (not ahead of strictly more urgent streams' data); the send queue
  keeps one FIFO per urgency, so a datagram never waits behind a less urgent one, and order is kept within an urgency.
  The sans-IO hook is `DatagramSender.nextUrgency`. Without a priority datagrams still go ahead of every stream.
- Ktor client: a `wss` WebSocket belongs to the `https` origin (RFC 8441 section 5 via RFC 9220; RFC 7838 section 2.4):
  it uses the alternatives, broken marks and RTTs learned from `https` responses, and Alt-Svc on its HTTP/1.1 answer is
  filed under `https`; `ws` likewise under `http`. Before, `wss` was an origin of its own and never found an alternative.
- Ktor client: an `Alt-Svc` alternative whose host is a valid RFC 3986 host but no connection target (sub-delims,
  pct-encoding, `_`, `~`) is skipped.
- HTTP/3: a request on a connection after this client's own `goAway()` fails with `Http3Exception.RequestNotProcessed`
  (retry-safe, message "request not sent: this client sent GOAWAY") instead of `IllegalStateException`: it was never
  sent, as one above a received GOAWAY, so a pool that handed the connection out just before may repeat it on a new
  connection. The new experimental `RequestNotProcessed.neverSent` says when nothing of the request left the client (its
  body unread), so even a streamed body can be sent again.
- Ktor client: an `Alt-Svc` alternative whose host is not an RFC 3986 host (RFC 7838 section 3: a space, a control
  character, a bare IPv6 address) is malformed and skipped; before, the text was taken as it came.
- Security policy (`SECURITY.md`): an OpenSSL advisory whose issue is reachable through Kuicksilver now gets a patch
  release with the fixed OpenSSL within 7 days (Moderate and Low; was 14 days for Moderate and the next planned release
  for Low), Critical and High still within 72 hours, each with a GitHub Security Advisory of this repository naming the
  OpenSSL CVE and the fixed version. New: where to see advisories and security releases, the emergency path when the
  month's Maven Central quota is used up, and `main` in the supported-versions table.
- Release policy (`docs/roadmap.md`, "Version policy", decided on 2026-11-26; `SECURITY.md`, `docs/stability.md`): every
  minor release 0.X.0 carries new features and the fixes found since the previous one; a patch release 0.X.Y is made
  only when users need a fix before the next minor release or for a security fix that cannot wait: an OpenSSL security
  release reachable through Kuicksilver (72 hours and 7 days as before), a Critical or High vulnerability (always,
  within 30 days of the assessment), and a Medium one that is publicly known or whose disclosure date is within 60 days
  of the assessment (within 60 days). A non-security OpenSSL 4.1.x patch release now ships in the next minor release
  (was: a patch release within 30 days), and the move to OpenSSL 4.2 LTS in a minor release (was: a planned patch
  release).
- TLS: the sealed `TlsIdentity` gains a member, `TlsIdentity.Reloadable` (docs/stability.md: sealed hierarchies grow);
  a `when` over it without an `else` branch no longer compiles, and one compiled against 0.2.x throws
  `NoWhenBranchMatchedException` when it meets a `Reloadable`.
- TLS: the sealed `TrustConfig` gains a member, `TrustConfig.ReloadableCa`, likewise: a `when` over it without an `else`
  branch no longer compiles.
- TLS: resumption is bounded on every server (RFC 9846 section 4.7.1). A ticket resumes only under the leaf certificate it
  was issued under, at most 7 days after the full handshake that authenticated the session (renewed tickets keep that
  time, as BoringSSL's `auth_timeout`) and not past the leaf's notAfter; otherwise the client runs a full handshake.
  Before, every resumption renewed the ticket with a fresh lifetime, so a client reconnecting within the ticket lifetime
  resumed without bound, also under a replaced or expired certificate. The lifetime a ticket announces is cut to what is
  left of both bounds, and an authentication time up to 60 s ahead of the server's clock (another node sharing ticket keys)
  is accepted. Tickets issued by earlier versions are not resumed. During a rolling upgrade of nodes that share
  `SessionTicketConfig.keys`, a 0.2.x node renews 0.3.0 tickets in the old format, which 0.3.0 nodes refuse: those clients
  run a full handshake (harmless, one per client).
- Windows (mingwX64) TCP: an idle connection's read tries the receive again after 1, 2, 4 and then every 8 seconds
  instead of every second, and after 1 second again once data was read: the bound on a lost `FD_CLOSE` costs an idle
  keep-alive connection a receive every 8 s, not every second.
- HTTP/3: only an Extended CONNECT whose protocol is not `websocket` has HTTP datagrams (RFC 9297 section 2). A datagram for
  a classic CONNECT or a WebSocket (RFC 9220) stream whose direction is still open now aborts that stream with
  `H3_DATAGRAM_ERROR`, as one for a GET does, and `Http3Stream.trySendDatagram` answers `Closed` on such a stream
  (`sendDatagram` throws `IllegalStateException`); before, every CONNECT took and sent them.
- TLS: a client session cache keeps 384 sessions by default instead of 256, so that the six tickets a TCP origin keeps
  (one per parallel connection) cover 64 origins, as the bound did before tickets came six at a time; 256 covered 42.
- Ktor server: with `port = 0`, a TLS connector whose HTTP/3 endpoint refuses its configuration (an argument or state it
  rejects, a TLS identity it cannot use) fails the start at once, as with a fixed port. Before, every such failure was
  taken for a taken UDP port: the pair was tried 16 times and the server then served HTTP/1.1 alone with only a warning.
  Only a failure to bind is retried now. The accelerated UDP socket reports a refused bind (a port in use) as an
  IOException, so a taken twin with `http3 { endpoint { loops } }` above 1 is retried like any other.
- HTTP/3: stricter towards peers (each also under "Fixed"); a peer that got away with these before now fails a request or
  the connection. An HTTP/3 datagram for a stream beyond the client-initiated bidirectional stream limit closes the
  connection with `H3_ID_ERROR` (RFC 9297 section 2.1, SHOULD); one for a request other than CONNECT whose stream is
  still receiving aborts that request with `H3_DATAGRAM_ERROR` (RFC 9297 section 2, MUST); and on a server every
  MAX_PUSH_ID after the first spends a glitch token, so a client that keeps re-sending it (some stacks send one with every
  push-credit update) meets `H3_EXCESSIVE_LOAD` once the bucket is empty (RFC 9114 section 10.5).
- Ktor client and server, HTTP/1.1: a chunk-size line with SP or HTAB right before its CRLF (`5 \r\n`, `0 \r\n`,
  `5;a=b \r\n`) is now refused: the server answers the request with 400 and closes the connection, and the client fails
  the response with `MalformedChunkedBodyException` ("Whitespace before the end of a chunk size line"). RFC 9112
  section 7.1 has BWS only before the `;` of a chunk extension and around its `=`, and a recipient that frames such a
  line otherwise than a peer in front of it is the chunk-line request smuggling class. Before, both engines tolerated
  it, as Go's net/http and nginx do on reading; a peer that writes such lines (some servlet containers and
  hand-written servers) has to be fixed.
- Ktor client: the h3/h1 race starts HTTP/1.1 10 ms after HTTP/3 on a network where QUIC was never confirmed, instead
  of at the same time, and an explicit `http3 { expert { raceHeadStart = RaceHeadStart.Fixed(d) } }` must be 10 ms..2 s (else the
  engine's creation fails with `IllegalArgumentException`; before, any value was used as is). `RaceHeadStart.NoRace`
  starts HTTP/1.1 only after HTTP/3 failed on every network, a never-confirmed one included. RFC 8305 section 5: a
  subsequent connection attempt MUST NOT start within 10 ms of the previous one, and attempts SHOULD NOT be
  simultaneous.
- Ktor client: `http3 { expert { clearAltSvcOnNetworkChange } }` is now true by default: when `network { networkId }` reports a new network, the
  engine forgets the Alt-Svc alternatives without `persist=1`, as RFC 7838 section 2.2 says a client SHOULD. Before, it
  kept them unless asked. `clearAltSvcOnNetworkChange = false` restores the old behaviour.
- QUIC: when the server rejects 0-RTT, the client resets every stream it opened before the handshake completed, as
  RFC 9001 section 4.6.2 requires ("MUST reset the state of all streams"); before, it sent their data again in 1-RTT. The
  streams fail with the new `QuicException.StreamError.EarlyDataRejected` (experimental), nothing of them reached the
  server, their IDs and the connection's credit start over from the server's new transport parameters, and the
  connection goes on; send again on new streams what is still wanted. A stream opened while the rejection was still on
  its way to the runtime (a flush waiting for socket room) is a stream of its own: it never gets the wrapper of the early
  stream whose ID it took, and a reset or STOP_SENDING issued on an early stream never reaches it. A rejection closes the connection with
  `ZeroRttRejected` only for another ALPN or under `EarlyDataState.Required` (no longer for lower limits). The HTTP/3
  client still sends its SETTINGS in 0-RTT (RFC 9114 section 7.2.4.2: "settings MUST be sent as soon as the transport is
  ready to send data"); after a rejection it opens its control and QPACK streams again, sends SETTINGS once more and
  after it the control frames of the dropped control stream that are still wanted (a GOAWAY; not a PRIORITY_UPDATE
  for a dropped request), sends
  no QPACK Stream Cancellation for the early requests (the request sent again reuses the stream ID, and a cancellation
  arriving after its response was encoded made the server fail the connection with `QPACK_DECODER_STREAM_ERROR`) and
  repeats each early request once.
- Ktor client: requests now follow the platform's proxy settings by default (`proxies { resolver = ProxyResolvers.System }`):
  where the system, the JVM's properties or (on Linux) the environment name a proxy, requests go through it over TCP
  (`https` in a tunnel, over HTTP/2 or HTTP/1.1 as the origin's ALPN decides; `http` over HTTP/1.1, h2c with prior
  knowledge in a tunnel), without HTTP/3 or Alt-Svc. Before, only an explicit `proxy` was used. `proxies { resolver = ProxyResolvers.None }`
  restores direct connections.
- Ktor client: a `ws://` WebSocket through an HTTP proxy now goes in a CONNECT tunnel (RFC 6455 section 4.1), as
  browsers do, instead of an absolute-form Upgrade the proxy may not forward. A CONNECT the proxy refuses fails with
  `ProxyException` (`replyCode` 407 when it wants credentials) instead of a plain `IOException`. The
  `protocolSelected` reason for a request through a proxy is the new `ProtocolReason.Proxy` (was `NotSecure`).
- HTTP/3 scheduling (RFC 9218): a CONNECT tunnel without a priority signal, a WebSocket over HTTP/3 or a WebTransport
  session among them, keeps RFC 9218's defaults on both sides (u=3, non-incremental, section 4.2) like any request, on
  HTTP/2 too; a client that wants a tunnel to share bandwidth with the incremental streams of its urgency signals
  `priority: i` (section 11). (An earlier change in this release made unsignalled tunnels incremental; that is undone.
  For a WebTransport session the default means its credit goes to its streams in open order, where a stream that keeps
  writing holds the later ones; `priority: i` shares it.) Within one urgency the incremental and the non-incremental streams now
  take turns frame by frame (section 10), where non-incremental streams used to go strictly first and could starve an
  incremental stream or tunnel; and a CONNECT tunnel gets at least one frame in 16 while more urgent streams have data
  (section 10.1: "servers SHOULD allocate some amount of bandwidths to streams acting as tunnels"). A `priority` header on a request now schedules the client's own stream too, and a
  `priority` field in a server's response is merged into the client's signal and applied to the response's scheduling.
- QUIC client: a server's `preferred_address` is now followed (validated, then moved to) instead of ignored; set
  `quicConfig { migration { followPreferredAddress = false } }` to keep the old behaviour.
- QUIC: `ConnectionAdmission.default()` lets in every attempt whose address a token already validated
  (`ConnectionAttempt.addressValidated`: a Retry token, or from 0.3.0 a NEW_TOKEN token), whatever the handshakes in
  flight and their buffers. Before, under load it asked such a client for a Retry: a NEW_TOKEN holder lost the round
  trip the token was for, and a client that had just answered a Retry was dropped as a contract violation
  (`admissionContractViolations`) until the load fell. The hard limits (`maxConnections`, `maxConnectionsPerIp`,
  `acceptQueue`) still apply.
- `Http3ErrorCode.isKnown` and `normalize` recognise the WebTransport codes (`WT_SESSION_GONE` and the others now in
  `Http3ErrorCode`): an `Http3Exception` carrying one keeps it instead of reading as `H3_NO_ERROR`.
- Ktor engines: a WebSocket peer that masks in the wrong direction (a client sending unmasked frames, a server masked
  ones, RFC 6455 section 5.1), sets RSV bits no negotiated extension defines, or sends RSV1 on a later fragment of a
  compressed message (as Ktor's own `WebSocketDeflateExtension` does, RFC 7692 section 6.1) is now closed with 1002;
  before, both engines took such frames.
- Ktor client on the JVM and Android: an HTTP/1.1 connection to a host name now tries every address the name resolves
  to (Happy Eyeballs), not only the first; on Kotlin/Native the addresses are tried 250 ms apart instead of one after the
  other. `network { happyEyeballsDelay = null }` restores one address after another. HTTP/3 no longer connects to
  the first address only.
- Ktor client: name lookups run at most 8 of each address family at a time on their own share of `Dispatchers.IO`, one
  per name and address family however many requests wait for it; an IP address literal is never looked up, and a dotted-decimal string with an octet above 255
  is a name, not an address (one with a leading-zero octet, octal to `inet_aton`, fails without a lookup; see above).

### Fixed

- Ktor engines on Android (TCP): a closed socket's release round no longer kills the engines' selector on Linux kernels
  before 4.1 (e.g. Android 7 devices). The round's waker was the sink of a pipe, closed while still registered; NIO moves
  a dead descriptor (`/dev/null` on Android) onto such a descriptor with `dup2`, and an old kernel can report `POLLNVAL`
  for it to a `poll` running at that moment. The pipe sink then threw `Error("POLLNVAL detected")` from the selection, and every TCP connection of the engine
  failed from then on. The waker is now a datagram channel, which reports the key not ready instead (a pipe only where no
  datagram channel opens).
- Ktor client WebSockets (HTTP/1.1, HTTP/2, HTTP/3): a session whose own Close still waited in front of a transport that
  took nothing more is now cut at its close wait when the engine is closed. When the frame guard's held end ended while
  the writer was still waiting for its Close to leave (the close wait for Pongs passing first, or the server's Close), the
  end skipped that wait and the engine counted the Close as written: it ended the transport as after an orderly session
  (a second's grace, close_notify or END_STREAM/FIN) instead of resetting it at the close wait.
- Accelerated UDP socket (`KslUdpSocket`, all platforms): a `close()` racing a `shutdown()` or another `close()` from
  another thread no longer frees the native socket before the first one's native shutdown has run. The shutdown was
  counted as inside the socket only after it had set its flag, so the other call could free the object under it, and
  the shutdown then wrote to and shut down descriptor 0, or shut down another socket that had taken the freed memory.
  The shutting thread is now counted in with the same step.
- Kotlin/Native TCP (Apple, Linux): closing a socket whose connect never completed (a connect timeout, a cancelled or
  undecided connect, a Happy Eyeballs loser) no longer holds every socket of its selector. ktor-network's selector
  closes descriptors one at a time on its own thread, and on macOS and iOS with a network content filter the close of
  a pending connect waits 1 s in the kernel, so each such close stalled all I/O on that selector for a second. The
  selector now closes a duplicate of the descriptor, and the last reference is closed on `Dispatchers.IO` once the
  selector closed its own. Windows is unchanged (no duplicate there, and no such wait was seen).

- Ktor server and Ktor client (JVM and Android): a TCP socket whose ktor-network selector closed or died under it now
  fails with an `IOException`, as a closed socket does. ktor-network ended such a wait in four ways: `ClosedSelectorException`
  or `ClosedSendChannelException` (both `IllegalStateException`s), a `CancellationException` that was not the caller's,
  or, when its selection loop failed, that failure itself. The first three, and the fourth when it is no `IOException`,
  now become an `IOException`; a loop failure that is an `IOException` reaches the waits registered then as it is (an
  accept then backs off once and closes the listener at its next attempt). The server's accept loop rethrew the
  `ClosedSelectorException`, no handler took it, and the thread's uncaught exception handler killed the Android process
  (seen once in CI, Android 7.0). Now a listener whose selector is gone closes its socket and logs an ERROR (`accepting
  ended, the listener is closed`), and a selection loop that fails is logged as an ERROR with its cause (`the TCP
  selector died`; the client engine logs it through its `observability { logger }`), where ktor-network dropped it,
  unless that failure is itself a cancellation or the loop dies before its first selection. Reads, writes and connects
  waiting on such a selector fail with an `IOException`. The caller's own cancellation stays a cancellation.
- Ktor server (all platforms): any other failure of a TCP connector's accept loop, a cancellation that is not the
  server's included, is logged as an ERROR and ends only that connector's accepting; before, it left the loop with no
  handler, which crashes an Android process and aborts a Kotlin/Native one. A virtual machine error still propagates.
  The connector is not reopened while the server and its other connectors keep running: monitor every TCP port
  ([troubleshooting](docs/guide/troubleshooting.md#a-tcp-connector-stops-accepting)).
- Ktor server and Ktor client: the WebSocket frame guard no longer cancels the transport's input when it is stopped
  inside a frame's payload (it copied payloads with ktor-io's `copyTo`, which cancels its source when cancelled). Over
  HTTP/3 that sent STOP_SENDING with `H3_NO_ERROR`, which could go out ahead of a cancelled call's
  `H3_REQUEST_CANCELLED` (RFC 9220 section 3; seen once in the Android release gate) or right after the server's FIN of an
  orderly close instead of after the close wait. The HTTP/3 server also aborts a call cancelled while its end is held for
  the client's Close (the server's Close went first) with `H3_REQUEST_CANCELLED` both ways, STOP_SENDING first, before
  the guard stops; before, the cancellation skipped that cleanup and the stream got neither a reset nor a FIN.
- Ktor server: an HTTP/1.1 upgrade that failed (an exception, not a cancellation) now cancels its connection's output:
  a reset on plain TCP, an `internal_error` alert and then the FIN over TLS; before, the engine ended the output in
  order, and the client read the 101 and the session's bytes followed by a clean end, as if the session had ended whole.
  The cleanup after an HTTP/1.1 upgrade (the frame guard stopped, the permessage-deflate state freed, the input
  cancelled) now also runs when ending the output throws; before, that exception skipped it.
- Ktor server: a WebSocket over HTTP/2 whose upgrade failed (an exception, not a cancellation) is reset with `CANCEL`
  (RFC 8441 section 5); before, the engine ended the stream in order and waited the close wait (5 s) for the client's
  END_STREAM.
- Ktor server: a WebSocket over HTTP/3 whose upgrade failed (an exception, not a cancellation) is aborted with
  `H3_REQUEST_CANCELLED` both ways (RFC 9220 section 3); before, the engine ended the stream in order and waited the
  close wait (5 s) for the client's FIN.
- Ktor server: a WebSocket over HTTP/3 whose client resets its direction mid-session (RESET_STREAM, whatever its code,
  `H3_NO_ERROR` included, which cancels no call) is answered with `H3_REQUEST_CANCELLED` (RFC 9220 section 3), before
  Ktor's writer can end the stream in order; before, the server ended its direction with a FIN, as for an orderly
  closure.
- Ktor server: a WebSocket over HTTP/3 whose session output failed with a cause at a frame boundary (Ktor's writer
  failed) now aborts both directions with `H3_REQUEST_CANCELLED` at once (RFC 9220 section 3, RFC 9114 section 4.1.1),
  as HTTP/2 resets with `CANCEL`; before, the engine took it for an orderly end.
- Ktor server: a WebSocket over HTTP/1.1 whose call is cancelled while its end is held for the client's Close (the
  server's Close went first) now stops its frame guard and frees the session's permessage-deflate state; before, the
  cancellation ended the engine's wait for the held end and skipped that cleanup (the connection itself still ended at
  once).
- Ktor server: a WebSocket over HTTP/2 whose call is cancelled while its end is held for the client's Close (the server's
  Close went first) now stops its frame guard and frees the session's permessage-deflate state; before, the cancellation
  ended the engine's wait for the held end and skipped that cleanup (the stream's release still reset it with `CANCEL`).
- HTTP/2, Ktor server and Ktor client: a WebSocket over HTTP/2 whose stream failed (the peer's `RST_STREAM`, the
  send-stall deadline, the connection) no longer lets its session's writer run on unbounded. The failed stream ends the
  session's input first, which releases the writer's lead (as the peer's Close does), and the released flushes returned
  until the stream's sender had taken the failure: on a slow device the writer's buffer grew by everything it wrote
  meanwhile (557 192 bytes against a bound of 163 848 on an Android emulator, all 4 MiB with the sender held). The
  session's output now fails with the stream's failure at its next write or flush (bounded buffering under the flow control of
  RFC 9113 section 5.2; RFC 8441 section 5).
- `kuicksilver-ktor-network`: a failed TLS session no longer reads as a clean end on a `TlsSocket`.
  - **Before:** when a record failed to authenticate, a fatal alert arrived or the connection was reset, the socket
    cancelled the channel that ktor's `openReadChannel()` had returned. That dropped the plaintext still in the
    channel. A read started after the failure saw a clean end of stream: `readAvailable` and `read {}` returned -1,
    `peek` and `readLine` returned null, and `discard` and `copyTo` returned normally. So a truncated stream could pass
    for a complete one, against RFC 9846 section 6.
  - **Now:** `TlsSocket.openReadChannel()` and `TlsSocket.connection()` are members of `TlsSocket`. They hide ktor's
    extensions of the same name whenever the receiver's static type is `TlsSocket`. Their channel keeps the plaintext
    received before a failure readable, and every read after it throws the failure: a `ClosedByteChannelException`
    whose cause is the `TlsException`. `isClosedForRead` stays false and `closedCause` holds the failure. Once a read
    has thrown it, every later read throws it too.
  - **Also covered:** this side's `close()` or `abort()`, and a reset that the write pump hits first, when they come
    before the peer's `close_notify`. Reads past the delivered bytes throw the `ConnectionEndedException` (or the
    transport's failure) instead of returning -1. After the peer's `close_notify` the stream is complete, and stays a
    clean end (-1) whatever this side does to the socket afterwards; a `close()` or `abort()` that races the arrival
    of `close_notify` may report the end as a failure, never the reverse.
  - The refusal of ktor's own read channel on a `TlsSocket` is listed under Changed.

- HTTP/2 and Ktor server: a WebSocket over HTTP/2 that a server stop ended in order no longer loses its END_STREAM. The
  stop asks the client to stop with `RST_STREAM` `NO_ERROR` right after the session's end (RFC 9113 section 8.1); when the
  connection's writer had not written that END_STREAM yet, the reset dropped it and went out in its place, and the client
  saw the stream reset instead of ended (RFC 8441 section 5). A server's `NO_ERROR` reset of a stream whose complete
  response is still queued now goes out after it.
- HTTP/2 and Ktor client: a WebSocket over HTTP/2 whose END_STREAM was still in the connection's queue when the server
  reset the stream after its complete response (`RST_STREAM` `NO_ERROR`, RFC 9113 section 8.1) or when the connection was
  lost no longer holds its end, and `client.close()`, for the whole close wait (5 s by default). The runtime dropped the
  queued frame without waking the wait for it to be written; that wait now ends whenever the connection drops queued
  frames or its writer stops.

- Ktor client: a request whose body takes over the connection (`OutgoingContent.ProtocolUpgrade`, also inside a
  `ContentWrapper`), which the engine never sends, now fails with `UnsupportedContentTypeException` before any name
  resolution, connection or byte of the request, over every protocol (RFC 9113 section 8.6 and RFC 9114 section 4.5:
  HTTP/2 and HTTP/3 have no Upgrade). Over HTTP/3 it went out as a request without its body (`Upgrade` and `Connection`
  dropped as hop-by-hop fields) and the call succeeded. Over HTTP/1.1 it failed only after the request head, so the
  connection was reset: the server had received a whole request without its body as far as it could tell (RFC 9112 section
  6.3), and the reset could drop the client's TLS Finished still queued in front of the socket, so the server's
  handshake failed.

- Ktor client: a request that picked an HTTP/3 connection just before it stalled now goes over TCP even when it is
  only counted after the stalled connection has closed. Closing the connection ended its stall monitor, and that
  removed the pool's record of the stall. The request then found no stall, looked up a connection again, and set up a
  new HTTP/3 connection on the cut path, which waited for the whole connect timeout (10 s by default) before falling
  back. The pool entry now keeps its stall.
- Ktor client: closing the engine no longer waits for a 0-RTT HTTP/3 connection whose handshake has not completed. Such
  a connection is in the pool as soon as its setup returns, and the orderly close waited up to 1 s for acknowledgments,
  plus up to 250 ms for its repeated CONNECTION_CLOSE. On a network that drops UDP (a QUIC setup that lost the race to
  TCP) none could come, so every engine close there took about 1.25 s. Like any connection still being set up, it now
  closes at once.
- HTTP/2 client: a request sent with `Expect: 100-continue` whose wait is ended by a final response no longer starts its
  body. The stream marked itself answered a moment before it recorded the response head, so a body that woke in between
  found no response and went out. The head is now recorded first.
- TLS over TCP never ends with a FIN before its `close_notify` (RFC 9846 section 6.1: "Each party MUST send a
  "close_notify" alert before closing its write side of the connection, unless it has already sent some error alert"). A
  `TlsSocket` close whose scope was cancelled while it waited behind a peer that does not read, or whose bound passed
  first, closed the raw socket gracefully all the same: once the peer read on it got everything queued and a FIN, a cut
  stream that a lenient peer takes for whole. The Ktor client's HTTP/1.1 and HTTP/2 connections over TLS (their orderly
  close past its bound, a WebSocket's close, a lost HTTP/2 transport) did the same. Such a close now resets the
  connection; a FIN goes only after `close_notify` or a fatal alert of either side ended the session
  (`TlsConnection.mayEndTransport`: `closeNotifySent`, `alertSent`, `peerAlerted`). A server's FIN right after its
  `close_notify` waits for it to have left as well. An alert ksl raises reading the peer's records (bad_record_mac,
  decode_error, unexpected_message) counts as sent once a drain took it to the transport, and a close sends one still
  queued first: the connection then ends with the alert and a FIN (a `TlsSocket` reads and drops what the peer still
  sends for a while first), not with a reset that could erase the alert before the peer read it (RFC 9846 section
  6.2). The Ktor client's HTTP/2 setup that fails after the TLS handshake resets the connection instead of a FIN.

- `Socket.tls`/`Socket.tlsServer`: after this side's fatal alert, a close reads and drops what the peer still sends only once
  the TLS session's pumps have stopped, and only once per socket. The close's own linger could start while the session's
  reader pump still read the transport, or beside the one of the failed stream's own end (`internal_error`), two readers of
  one ktor channel moving its buffer under each other; pumps that do not stop within the bound now leave a reset.

- TLS: a close whose `close_notify` found no room in ksl's buffer pair counted it as sent. `ksl_tcp_shutdown` answered
  `KSL_WANT_READ` for it as for a queued one; it now answers `KSL_WANT_WRITE` (new code 5, ABI 7, additive), and the
  session drains and asks again (bounded) before `closeNotifySent` holds and the transport may end with a FIN (RFC 9846
  section 6.1).

- `Socket.tls`/`Socket.tlsServer`: `close()` after the socket's coroutine context was cancelled releases the raw socket.
  The graceful close ran in that cancelled scope and never started (nor its cleanup), so without a close bound (a
  server's default) the descriptor stayed open until `abort`. The TLS session has ended with the context and no
  `close_notify` can be sent, so the close now resets the connection at once, as `abort` does, instead of a FIN a peer
  could take for a complete stream (RFC 9846 section 6.1).

- TLS: a `TlsConnection` whose job is cancelled fails `input` and `output` with a `CancellationException` (kept as a
  cause on every runtime), as `input` promises, also when the job was cancelled before the reader pump first ran (the
  pumps start as the handshake returns; a slow device runs them late). The end of the job then failed them with a
  `TlsException` ("connection closed"), which reads as the peer's or the transport's end.

- `Socket.tls`: a socket whose coroutine context is cancelled as its read or write channel is opened fails that channel
  with `ConnectionEndedException.LocalClose`, as documented, also when the relay or the write pump met the ended TLS
  session before the cancellation reached them. The read channel failed with the session's `connection closed` (a
  `TlsException`, which reads as the peer's or the transport's failure), and the write pump took the closed output for a
  transport failure: it ended the connection as a failed one, and every later channel of the socket reported that
  failure instead of this side's end. The write side's race was on every platform (the session's end always failed its
  output with that failure); the read side's was seen on a slow Android 7.0 emulator, where the session's reader pump
  was cancelled before it first ran.

- Ktor server: a call cancelled under its handler over HTTP/1.1 or HTTP/2 (the client's RST_STREAM, such as a browser's
  CANCEL as it leaves a page, RFC 9113 section 8.7; the client's connection gone; the server's stop) is no longer logged
  as `Unhandled server error` at ERROR. The cancellation left the engine's call phase and reached Ktor's last-resort
  handler, which logs whatever leaves an unanswered call at ERROR with its stack trace and tries a 500 on the dead
  stream: on Kotlin/Native a full native stack per cancelled request (97 % of the server test executable's output on
  Linux, thousands of lines a second under the rapid-reset tests), on the JVM through SLF4J. The call phase now logs it
  as Ktor's own phase does (`logError`: a cancellation at debug, an exception of the application's own at ERROR) and
  the call still ends with what the application threw as its failure (`requestEnded`'s cause); a call answered
  completely before the client's reset is not failed by it. The flood defences are unchanged.

- Android 7.0/7.1 (API 24/25): fewer loops that ART 7's JIT can deoptimize into a GC abort ("Tried to mark
  0xebadde09", the crash class of the ALTSVC frame learner). The engine's event listener and logger, which differ from
  engine to engine, are called in `EngineEvents.deliver` instead of in the H1 and H3 pools' retry loops (with a
  listener, each event now allocates the small object that carries the call); `H3Pool.execute`'s retry loop reads a
  failure's causes (ECH rejection, server SCID change, a named stall, a peer's shutdown) from one call of
  `h3FailureFacts` instead of walking them itself, and reads the request's attributes before the loop or through
  `h3RequestMark`; `AsyncQlogSink`'s writer calls the application's sink in a function of its own, not in its loop;
  the HTTP/3 body pump reads the tunnel state as a field instead of through the client's and the server's lambdas; an
  HTTP/3 pool entry tells its pool of a release directly instead of through a lambda; the set of connections that
  offered the ECH retry configurations is a `LinkedHashSet` from the start. The consumer rules of
  `kuicksilver-ktor-client` and (new) `kuicksilver-quic` keep an app's R8 from inlining those helpers back. Behaviour
  is otherwise unchanged. `tools/check/art7-loops.sh` finds every such loop in the dex an app gets (R8 and D8, release
  and debug, built with an app that installs a listener, a logger and a qlog sink) and fails on one that is not judged
  (`tools/check/art7-loops.allow`: no release site is left open) or, for the debug dex, not listed
  (`tools/check/art7-loops.debug.lock`); `docs/spec/art7-deopt-loops.md`. The local gate has one more step; with the
  other steps this release adds it has 83 by default and 88 for a release.

- Ktor client: server-sent events over HTTP/3. A `client.sse {}` or `serverSentEventsSession()` session over HTTP/3 got
  no events (at most those that had arrived with the response) and ended without an error (0.2.x; HTTP/1.1 worked). Ktor's
  `SSE` plugin completes the call before its session reads the body, and the engine released the response's stream as
  soon as the call's job completed: Ktor's own engines and the HTTP/1.1 path keep that job going with the coroutine that
  produces the body, while the HTTP/3 body is filled by its connection. The response body of an HTTP/3 call, and of an
  HTTP/2 call (new in this release, where SSE works too), now holds its call until it was read to its end, failed or
  was cancelled, for any reader that outlives the call's own work (an SSE session, a `ResponseAdapter` body). Leaving the
  session (the end of the `sse {}` block, its cancellation or its collector's) stops the stream with STOP_SENDING
  H3_REQUEST_CANCELLED over HTTP/3 (RFC 9114 section 4.1.1) and resets it with RST_STREAM CANCEL over HTTP/2 (RFC 9113
  section 8.1); an open session holds a closed client's cleanup as over HTTP/1.1. Streamed bodies read in `execute { }`
  and WebSockets (whose sessions already held their calls) were not affected. The HTTP/3 response of an alternative that
  answered 421, which the engine drops to send the request again, is now abandoned at once (STOP_SENDING, and
  RESET_STREAM while its upload still runs, H3_REQUEST_CANCELLED) instead of at the call's end. A session whose caller
  is cancelled before the response head is left to nobody and holds its call on every Ktor engine, a Ktor issue the
  guide describes (`ClientSseTest`; [Server-sent events](docs/guide/realtime.md#server-sent-events)).
- QUIC: a stream whose peer stopped crediting it without STOP_SENDING no longer stalls the connection's other streams.
  Its writer could fill the whole shared send buffer (`flowControl { maxSendBuffer }`, 4 MiB) with bytes beyond the
  peer's credit, and no other stream could send until that stream ended: Firefox 161, which sends no STOP_SENDING after a
  WebTransport `reader.cancel`, stalled the rest of a session for minutes (browser page, 2026-11-26). A write now takes
  no byte beyond the peer's credit for the stream (MAX_STREAM_DATA) or for the connection (MAX_DATA, counting what the
  other streams hold unsent), as quinn, quic-go, ngtcp2 and picoquic do (RFC 9000 section 4.1); the writer waits, says
  it is blocked (STREAM_DATA_BLOCKED or DATA_BLOCKED once its credit went out) and wakes when credit or buffer room
  comes; writers woken together are woken most urgent first, a best effort (each then runs when its coroutine does).
  A `flush()` of more than the peer's credit therefore waits for the peer: write from a coroutine of its own when the
  peer may read later. WebTransport: a stream whose peer stopped reading it no longer holds
  the connection's send turn (every session of the connection waited with it) nor its session's share of the buffer,
  and sessions of the same urgency take turns on the wire (each session's streams are one scheduling group, RFC 9218's
  order within it), so a session that keeps sending no longer holds a newer one back (draft-ietf-webtrans-http3-16
  section 8, unchanged in -17 per the project's notes; a chosen deviation from RFC 9218 section 10's stream-id order
  between sessions), and in the datagram send path each session's datagrams are a flow of their own from admission on:
  the flows take turns by bytes, and one session's burst, however fast, evicts only its own datagrams.
- QUIC: a wildcard UDP bind (`0.0.0.0` or `::`, which a Ktor server connector without a host binds) whose dual-stack socket
  gets no Don't Fragment on its IPv4 half for a lasting reason is now two sockets on one port, IPv6-only on `::` and IPv4 on
  `0.0.0.0`, each with DF, so HTTP/3 and QUIC keep both families (RFC 9000 section 14: "In IPv4, the Don't Fragment (DF) bit
  MUST be set if possible"; owner decision: every interface of both families, two sockets where one dual-stack socket
  cannot be had). The endpoint still sees one socket: a peer stays on the one of its family, and paths, migration and the
  preferred address work as before. One Info line per process says so ("UDP on [::]:P uses two sockets (IPv6-only and
  IPv4) on one port ..."; later sockets at Debug). Before, Linux, Android and Apple reported the whole socket without DF and QUIC was not used on it at all (a
  Ktor server served no HTTP/3), and the JVM's portable socket refused IPv4 on `::`. Where only one family can have DF, the
  socket serves that one and reports the other as the family without DF (`QuicEndpoint.noDontFragmentFamily`,
  `DatagramIo.noDontFragmentFamily`), so a connection to it fails at once with `QuicException.DontFragmentUnavailable` (the
  Ktor client falls back to TCP) and a Ktor server says which family it serves HTTP/3 to. Windows splits the same way
  (before, its `0.0.0.0` took an IPv4 socket that looked dual-stack, and `::` lost QUIC). A transient refusal (no memory
  for the option) or a resource running out (no descriptor left) fails the open instead of passing for a lasting lack of
  DF or of a family; any other refusal of a family's socket (missing, or denied by a policy) still serves the other one.
  On Linux DF is lacking only where a policy refuses it (a seccomp filter, an LSM) or under gVisor. On macOS 12 to 14 and iOS 15 to 17 `IPV6_DONTFRAG` on a
  dual-stack socket does not set DF on its IPv4 datagrams, which went out fragmentable: `ksl` now learns that once per
  process with a loopback check, and the JVM without `ksl` with the same check through the JDK's option (macOS 15 or later
  by version where it cannot tell). The portable socket sets `IPV6_V6ONLY` through `ksl` (the JDK has no option for it) or
  `android.system.Os`. The native layer reports `KSL_UDP_SPLIT`, `KSL_UDP_V6_ONLY` and `KSL_UDP_V4_ONLY`, gives the second
  descriptor through `KSL_UDP_GET_FD2` and adds `ksl_udp_fd_v6only` (all additive in ABI 7).

- WebSocket (both Ktor engines): the engine answers a Ping itself, as soon as it reads it, with a Pong carrying the
  Ping's data (RFC 6455 sections 5.5.2 and 5.5.3). The Pong goes out at once when nothing else is being sent, otherwise
  right after the frame on the wire, so also between the fragments of a message. Ktor's session's own Pong for that Ping
  is dropped, so the peer still gets one Pong per Ping; under a raw session (`webSocketRaw`), which never answered a
  Ping and now gets it answered, the application's Pong with that Ping's data is dropped as its answer (an unsolicited
  Pong with other data goes out). Pings are answered after this side's Close too, until the peer's: the engine keeps its
  side of the transport open after its own Close (Ktor's writer ends its channel right after it) until the peer's Close
  is read, the input ends or the close wait passes (5 s, fixed), and closes it then (RFC 6455 section 5.5.1: the
  transport is closed "after both sending and receiving a Close message"); a peer that answers the Close at once sees no
  delay. A closed client lets that end go within the bound of its waits after its own end, and a stopping server at once
  (see the next entries). After this side's Close a Ping is the engine's alone: answered, and not handed to the session,
  whose outgoing channel is closed by then (Ktor's default session failed answering on it and ended the session about
  200 ms into a server's Pings). The transport's delivery of the writer's last frame is waited for once, without holding
  the Pongs back. Before, a server that closed first ended the transport (FIN, END_STREAM) right after its Close, and a
  Ping sent before the client's Close went unanswered on both engines. At most 16 Pings wait; past that only the newest
  is answered and the session answers the others (section 5.5.3). A Pong whose write fails (a reset transport) is not an
  uncaught exception. Before, the Pong was left to Ktor's session, whose pong coroutine could run after the application
  had echoed the whole message the Ping came in the middle of (Autobahn|Testsuite 5.6 to 5.8, 5.19 and 5.20 failed in
  some runs).
- WebSocket (both Ktor engines): a text frame whose bytes are not UTF-8 fails the connection with 1007 as soon as those
  bytes arrive (RFC 6455 section 8.1), compressed or not. Before, the check waited for the rest of the frame, up to 16 KiB,
  so a peer that sent the bad bytes and then nothing kept the connection open (Autobahn|Testsuite 6.4.3 and 6.4.4).
- Ktor client: with `tls { versions = TlsVersions.Tls12And13 }` (the new default, see Changed) every HTTP/3 connection
  failed before it started (the TLS layer refuses TLS 1.2 for QUIC, RFC 9001 section 4.2), so such a client fell back to
  TCP with `FallbackReason.TlsFailure` and the QUIC hop to a CONNECT-UDP proxy whose TLS allowed TLS 1.2 failed
  likewise. The engine now gives its QUIC connections TLS 1.3 only, whatever `tls { versions }` says, as the server
  engine did.

- QUIC: when a handshake's active address came back to where the client is, the resend of what had gone to the other
  address owed a PTO probe in each space, so its first datagram went out above the congestion window although no
  probe timer had expired (RFC 9002 section 7: only "on a PTO timer expiration ... or when entering recovery"). The
  frames are now queued again within the window; with the window full, the regular probe timeout is the fallback.
- HTTP/3 client, `client.close()` right after a call failed during its upload (a socket timeout, a cancellation): the
  server could keep the request and its connection open until its idle timeout (30 s). The failed call resets its
  stream with H3_REQUEST_CANCELLED (RFC 9114 section 4.1.1), and the engine's close then sent CONNECTION_CLOSE once and
  closed the socket (RFC 9000 section 10.2 allows that), so loss recovery never repeated a reset still in flight. A
  server whose receive buffer the upload had filled (about 208 KiB by default on Linux and Android) lost both and
  learned of neither. The engine's close now gives each HTTP/3 connection up to 1 s, as an HTTP/1.1 connection's
  close_notify and at the same time as those, for the server to acknowledge what it sent: a frame still unacknowledged
  after one probe timeout without the connection's backoff (at most half the bound; RFC 9002 section 6.2.1, the time
  its acknowledgment may take) goes again, and again after twice that wait, each wait twice the one before (section
  6.2.1's backoff, at most half the bound), so one acknowledged meanwhile is never sent twice and a silent peer gets a
  handful of resends, within the congestion window (RFC 9002 section 7: no datagram above it without a probe timer
  expiry, so a full window waits for the regular probe; the connection's own probe timeout backoff is left as it is), the client's WebTransport sessions on it are closed first, and the connection then closes with
  H3_NO_ERROR and repeats its CONNECTION_CLOSE once a probe timeout later (at most 250 ms; RFC 9000 section 10.2.1).
  Found on the API 24 emulator by the vendored contract test
  `HttpTimeoutTest.testSocketTimeoutWriteFailOnWritePerRequestAttributes` (`H3OrderlyCloseTest`).
- HTTP/2 client, a new connection lost before the request got its stream. When the server refused this client's credentials
  in the handshake (over TLS 1.3 its alert, certificate_required, comes after the client's side of the handshake, and a slow
  host may see it before the pool hands the connection out) the call depended on that order: in `Preferred` mode it
  carried HTTP/3's failure in `suppressed`, sent no `raceEnded` and left the lost QUIC setup unsettled, and over TCP alone
  it sent no `protocolSelected`, `connectionAcquired` or `connectionReleased` and its diagnostics named no connection.
  It now says the same as when the alert comes after the stream was taken: the TCP setup won the race, the events go out
  and the diagnostics name the HTTP/2 connection. Any other loss there (a reset, a truncation, an alert
  about the server's own configuration such as unrecognized_name or no_application_protocol) is a failed TCP setup: in
  a race HTTP/3 may still win, and over TCP the request, never sent, is repeated on a new connection, at most twice, as
  after its stream (RFC 9113 section 8.7), as is a loss after its stream before the server's SETTINGS. An endpoint of
  the HTTPS records whose server refuses this client's credentials (certificate_required, or an alert about the
  certificate the client sent) fails the call with that refusal instead of passing on to the next endpoint and the
  origin, which it did only when the refusal came before the request's stream; an endpoint with any other alert, or
  whose certificate fails the client's verification, is still passed over for the next one and the origin (RFC 9460
  section 3). In `Preferred` mode, a request HTTP/3 sent on a connection whose handshake the server then refused (a
  CRYPTO_ERROR before the handshake was confirmed) goes over TCP whatever its method when its body can be sent again:
  the server processed none of it (RFC 9001 section 5.7). Before, only an idempotent one did, so a POST failed with the
  QUIC close when HTTP/3 won the race and with the TCP failure when TCP did.
- WebSocket client over HTTP/2 (RFC 8441), `client.close()` with a session whose bound was used up (a server that never
  answered the Close): the stream could end with RST_STREAM CANCEL alone, without the END_STREAM the documented order
  puts before it. The session's END_STREAM was handed to the connection, and the wait for the server, already over,
  let the stream go at once: the reset drops what the connection still has queued for the stream (RFC 9113 section
  5.4.2), so an END_STREAM the writer had not taken yet never went out. The end now waits, within the grace, until the
  END_STREAM was handed to the transport; a transport that takes nothing is still reset at the bound. Found under load
  by `ClientWebSocketCloseOrderTest.negative_h2EngineCloseEndsT1AgainstASilentServer`;
  `negative_h2EngineCloseWritesTheEndStreamBeforeTheReset` holds the connection's writer to show it.
- TLS over TCP, a connection whose job was cancelled: on Android its input (`TlsConnection.input`) read as ended cleanly,
  as after the peer's close_notify, and so did a `TlsSocket`'s read channel whose relay saw that end before the socket's
  cancellation reached it (the channel closed without a cause instead of failing with
  `ConnectionEndedException.LocalClose`). The reader pump failed the input with the job's own cancellation, a
  `JobCancellationException`, which Ktor's channels re-create through `createCopy()` wherever they hand the cause on, and
  outside the coroutines debug mode (Android and a JVM without -ea; Kotlin/Native is not affected) that copy is null:
  the cause was dropped. The input now fails with a plain `CancellationException` that carries the job's, which every runtime keeps.
  Found on the API 35 emulator by `SocketTlsTest.negative_aCancelledSocketContextEndsTheRelayAndThePump`; the JVM tests run in debug
  mode, where the copy survives (`TlsConnectionTest.negative_aCancelledJobFailsTheInputWithACauseEveryRuntimeKeeps`
  checks the cause's type).
- HTTP/3 client, connection coalescing: a request with a streamed body that got 421 Misdirected Request on another
  origin's connection could fail with the server's STOP_SENDING (`QuicException.StreamError.Stopped`, H3_NO_ERROR) instead
  of being sent again on a connection of its own origin. When the stop came before the request took a byte of the body
  (it ended the flush of the request's head; seen on Windows), it cancelled the application's channel that the repeat was
  to send. Such a cancel now waits for the call's end and is dropped when the channel was kept for the repeat (RFC 9114
  section 4.1, RFC 9110 section 15.5.20).
- A body cut by a job's own cancellation passed for a complete one on Android (and on a JVM without assertions;
  Kotlin/Native was not affected, its `JobCancellationException` is not copyable), the same drop as in the TLS entry
  above, in every layer that hands such a cause to a Ktor channel. A response body read in another coroutine than its cancelled call ended cleanly instead of
  failing, over HTTP/1.1 and HTTP/3; a streamed upload whose writer was cancelled went out whole: over HTTP/1.1 with the
  last chunk (RFC 9112 sections 7.1 and 8), over HTTP/3 with the FIN instead of a reset (RFC 9114 section 4.1.1); on the
  server, content cut by a cancellation (Ktor's `use` of the response channel under a cancelled writer) got the last chunk,
  a FIN after a close-delimited response, END_STREAM on HTTP/2 (RFC 9113 section 8.1) or a FIN on HTTP/3. Every such
  cause is now kept (`keptCause`/`keptCancellation` in `io.kuicksilver.io`, internal, shared from `kuicksilver-native`):
  readers fail with a `CancellationException` that carries the job's, an upload or a response cut this way is reset
  (the connection, RST_STREAM, RESET_STREAM H3_REQUEST_CANCELLED), and the engines' response channels and the HTTP/3 and
  WebTransport output channels keep a cancellation the application or Ktor ends them with (`KeptCauseWriteChannel`).
  Below the engines, a TCP socket's read loop or a TLS socket's relay cancelled on its own (Ktor's `writer {}` hands its
  channel the job's cancellation, then closes it) ended the application's read channel as if the peer had closed; it now
  fails with the kept cancellation. A `withTimeout`'s `TimeoutCancellationException` keeps its type. `JobCancellationCauseTest` and the job-cancellation
  cases of `ServerFailedChannelResponseTest` fail on the previous engine with `-Dkotlinx.coroutines.debug=off`.
- HTTP/1.1 bodies cut by a cancellation, the rest of the entry above (CI 20, API 24): the client's response body, read
  in another coroutine than its cancelled call, could still read as complete. ktor-io's `readAvailable` answers -1 for a
  channel that failed before the read (it throws only to a reader waiting at that moment), so a reader between two reads
  took the failed body for a whole one; the body now fails every read once it has a cause, as the HTTP/2 and HTTP/3 bodies
  do. And ktor-io's `copyTo`, which the engines used for a Content-Length body, a close-delimited one and a chunk's data
  (client response bodies, client uploads, server request bodies, the server's content without the chunked coding and an
  HTTP/1.1 upgrade's input), ended its output with the job's own `JobCancellationException` when the cancellation landed
  inside it: dropped outside the coroutines debug mode, the cut read as the body's end (RFC 9112 section 8). The copies
  now keep the cause (`copyToKeepingCause`, internal), the client's body parser keeps it also when its call is cancelled
  before it runs, and a response body read to its framed end stays complete when its call ends right after (ktor's
  `writer {}` had dropped what its reader had not taken yet). The server's response content copy keeps it too, as defence
  in depth: its HTTP/1.1 and HTTP/3 response channels already kept such a cause. What the failures look like changed with
  it: a failed copy throws its own failure, no longer wrapped in ktor-io's `ClosedByteChannelException` (ktor's copy flushed
  the failed output in a finally, whose throw replaced it); a read of a failed HTTP/1.1 response body throws the body's
  cause rather than ktor-io's `ClosedReadChannelException`; and a Content-Length request body that stops mid-data is a
  timed-out body for the HTTP/1.1 pipeline (its `RequestBodyTimeout`), as a chunked one already was, where it was taken
  for the client's loss. A first-contact OPTIONS probe whose answer's body is cut short still sends the request on a new
  connection (RFC 9112 section 9.3.1), now that such a body's read fails. `H1CancelledBodyTest`, `H1CancelledBodyCopyTest`,
  `KeptCopyTest` and `JobCancellationCauseTest.negative_aCancelledCallsBodyFailsInAReaderThatReadsOnAfterTheCallH1` fail
  on the previous engine with `-Dkotlinx.coroutines.debug=off`.
- HTTP/1.1 client, a streamed upload the server stopped taking: the call could fail with
  `ClosedByteChannelException` ("connection closed") instead of its `SocketTimeoutException`. The timeout's expiry
  closes the connection under the stalled body, whose write then fails too, and that failure, preferred as the call's
  own when the body fails, won whenever it was recorded before the exchange looked at it (a loaded host). Once the
  socket timeout expired, the timeout is the call's failure.
- HTTP/2 body, cancelled while it was read: the cancel emptied the body's buffer from its own thread while the reader
  (Ktor's copier into the application's channel, in `HttpStatement.execute {}`) read it on another, so `Buffer.clear`
  threw an EOFException out of `cancel` (or the read lost its bytes), the stream was never reset with CANCEL (RFC 9113
  section 8.1) and the call's resources stayed open. A reader waiting for content also saw the stream's own
  cancellation instead of the cancel's cause. The cancel now only fails the body, once (the first cause stays, a second
  cancel does nothing), wakes a waiting reader and resets the stream; the reader drops the buffer itself. The HTTP/1.1
  connection input (a socket timeout's cancel during a body read) and the request body's activity counter had the same
  buffer race and are fixed the same way; the HTTP/3 body (a ktor-io channel, whose cancel never touches the buffer)
  did not.
- WebSocket: `client.close()` no longer waits out the close wait of a session whose server does not answer. Once the
  engine is closed, a session whose Close is written ends without waiting for the server's Close or its close of the
  transport (T1, T2, and the wait for its END_STREAM or FIN), on HTTP/1.1, HTTP/2 and HTTP/3. Its transport ends
  cleanly: close_notify and a FIN, END_STREAM, a FIN, with no reset before the clean end (RFC 6455 section 5.5.1: the
  client "MAY close the connection at any time after sending and receiving a Close message"). Until the server ends its
  side the Close may be unread there, so the server still gets 1 s to do so. Over HTTP/2 and HTTP/3, where the stream's
  reset or the connection's close would discard it, a Close the server never answered keeps the rest of its close wait
  instead, at least the grace (over HTTP/2 the Close counts as written only once the stream took it, not once it is
  queued behind the window; over HTTP/1.1 only once the kernel took it, its TLS records included, not once it waits
  in the socket's channel; over HTTP/3 only once the server acknowledged it, not once QUIC's send buffer took it beyond
  the server's credit). The end held for Pongs after the client's Close (see the entry above) is one of these waits:
  the session goes on answering the server's Pings while it is held, and it shares one bound with the wait for the
  server's end after it, so a silent server costs one grace, not two; an in-order end that the transport holds past that
  bound (a server that opens no window) is given up and the stream reset. Over HTTP/1.1 the connection closes after the
  grace: bytes the server still sends then get
  a reset from the closed socket, which RFC 6455 sections 5.5.1 and 7.1.1 allow. A session ended before the server's
  Close is not a clean close (section 7.1.5: 1006), though Ktor's `closeReason` reports the client's own code. A session
  whose Close cannot be written (a server that reads slowly or not at all) keeps its close wait, as before. Before, the
  engine's cleanup waited up to the 5 s close wait for each such session. The leak sentinel caught this as 4990 ms
  against Ktor's Netty server (`ClientToNettyWebSocketTest`, whose teardown stopped the server under closing sessions;
  it now waits for each closing handshake and for the client's end first). The server engine's stop likewise no longer
  waits for a client's END_STREAM or FIN after a WebSocket over HTTP/2 or HTTP/3 that ended in order; the client gets
  RST_STREAM NO_ERROR or STOP_SENDING H3_NO_ERROR. The end the server holds for Pongs after its own Close goes at once
  too, in order, within 1 s, over HTTP/1.1, HTTP/2 and HTTP/3, and a session that still waits for the client's Close
  then ends. Before, a stop with a grace period waited up to 5 s for
  either.
- WebSocket over HTTP/2, client: after an orderly close the client could reset the stream with CANCEL right after its
  END_STREAM (Node's http2 server saw `STREAM_CLOSED rst=8`). The end held for Pongs waits, as it ends, until the stream
  took what was written; when the session ended meanwhile (the server's Close arrived), that end was marked done
  without ending the transport, and the engine took the session for one that had not ended in order. It is now ended
  again, in order (`NodeH2WebSocketInteropTest`).
- QUIC client, rejected 0-RTT: the server's 0.5-RTT flight was read before the rejection. A 1-RTT packet held for its
  key was replayed when the key arrived, a step before the handshake's end settled the 0-RTT (RFC 9001 section 4.6.2).
  The rejection then restarted the connection's credit and stream limits at the server's transport parameters, so a
  MAX_DATA or MAX_STREAMS in that flight was lost, and an ACK of a rejected 0-RTT packet there was taken as an
  acknowledgment instead of a PROTOCOL_VIOLATION. A client in 0-RTT now holds the server's 1-RTT packets until the
  handshake's end, as ngtcp2's client does, and reads them after the 0-RTT is settled; a peer stream is handed out only
  with `earlyDataAccepted` settled.
- HTTP/3 client, rejected 0-RTT: the connection could close with QPACK_ENCODER_STREAM_ERROR when both sides used the
  QPACK dynamic table. The first attempt to open the control and QPACK streams in 0-RTT could be superseded as it
  ended: the rejection was noted (the critical streams moved to a new generation) while it waited to resume, and it
  then reported the streams open anyway. Our encoder's Set Dynamic Table Capacity, made for the new generation once
  the server's SETTINGS arrived, found no streams yet and was dropped, and the server's decoder, its table still of
  capacity 0 (RFC 9204 section 3.2.3), refused the inserts after it. Decoder-stream bytes of the new generation were
  dropped the same way. A superseded attempt now leaves the streams to the next one, and a write for a generation whose
  streams are not open yet waits for them. Encoder instructions made for a dropped encoder stream close the connection
  with H3_INTERNAL_ERROR instead of going silently, and, as defence in depth, the client reads no server stream until
  the 0-RTT's answer is known.
- QUIC: a closing connection that receives the peer's CONNECTION_CLOSE now drains until the end its closing state had.
  RFC 9000 section 10.2.2: "In this case, the draining state ends when the closing state would have ended." A Stateless
  Reset that reaches a closing connection keeps that end too; section 10.3.1 says only that the endpoint "MUST enter the
  draining period", and keeping the end is our reading by analogy with section 10.2.2. Before, draining started a new
  period of 3 x PTO, so a connection whose peer closed at about the same time stayed up to twice as long.
- QUIC: a draining connection frees its packet protection keys and its TLS session at once (RFC 9000 section 10.2.2:
  "Retaining packet protection keys is unnecessary once a connection is in the draining state."). It sends and reads
  nothing then; its connection IDs stay for the rest of the period, so the peer's late packets are still dropped quietly.
  Before, the keys and the session were kept for the whole period, about 3 s for a connection closed before its first
  RTT sample. A closing connection keeps them: it builds its CONNECTION_CLOSE anew each time it repeats it.
  - `ConnectionCore`'s `peerCertificates`, `localCertificates`, `negotiatedAlpn`, `keyExchangeGroup`,
    `peerCertificateCompression` and `earlyDataAccepted` keep answering what the session said when it was freed, also
    once the connection is closed. Before, a closed connection's `peerCertificates` turned empty unless read earlier,
    and its `earlyDataAccepted` null.
  - `ConnectionCore.exportKeyingMaterial` on a draining connection now throws IllegalStateException, as on a closed
    one. `QuicConnection.exportKeyingMaterial` already failed with the close reason.
- HTTP/1.1 client: an idle pooled connection is now watched for the server's close (RFC 9112 section 9.5: "Implementations
  SHOULD constantly monitor open connections for a received closure signal and respond to it as appropriate"). When the
  server ends it (close_notify, or a FIN alone) or sends bytes no request asked for, the client closes it in order at once
  (its close_notify, then its FIN) and drops it from the pool. A request that takes the connection first ends the watch
  before it uses the connection, so a connection is either handed out or closed, never both. Before, the close was seen
  only when the connection was next taken, at its eviction (`idleTimeout`, 5 minutes by default) or at the engine's
  close, and the socket stayed half-closed until then.

- WebTransport (experimental) server: a session whose connection was lost between the accept's 200 and the session's
  registration is over like every other session of the connection; before, the handler's cancellation skipped the
  registration, and the session, made already, was never ended (`closed` never completed, and the leak sentinel counted
  it; found on an API 24 emulator). A session's own end on a connection whose scope is gone completes `closed` all the
  same, with the connection's reason. On a live connection an accept abandoned after its 200 no longer leaves the CONNECT
  stream to no one (one cancelled as its 200 went out included): before its session is made, the exchange is aborted
  with H3_REQUEST_CANCELLED (RFC 9114 section 4.1.1), and a session it made and started is closed as the application
  would close it (code 0).

- WebTransport (experimental): on a draft-02 session, which Chrome and Firefox speak, a stream the peer resets before its
  header named a session now reaches the session's application with the reset's code (draft-02 section 4.3: an
  implementation that "intentionally allows only one session over a given HTTP/3 connection [...] SHALL forward the error
  codes within WebTransport application error code range to the application that owns the only session"). A draft-02
  connection carries one session, so its application accepts the stream and reads the reset. Before, the stream was
  dropped and its code lost.
- Ktor client: a `ConnectTimeoutException` names the connect timeout that fired, also when only the engine's own
  `connectTimeout` is set and `HttpTimeout` is not installed. Before, the name lookup and pool wait of HTTP/1.1 and
  HTTP/2, a WebSocket's name lookup, the wait for an HTTP/2 server's preface and an HTTP/3 setup said
  `connect_timeout=unknown ms`: they used Ktor's `ConnectTimeoutException(request, cause)`, which reads the plugin's
  value alone. A WebTransport session's connect timeout names the session's URL now, not only its host and port.
- The portable JVM and Android socket (`IoPreference.Portable`) no longer leaks its channel and selectors when opening it
  fails after the channel is bound (registering it with its selector, or setting up the socket), a failure not seen in
  practice.
- QUIC client: after a Version Negotiation packet moved it to QUIC version 1, a server without `version_information` failed
  the handshake with VERSION_NEGOTIATION_ERROR, so a client that started with v2 (`QuicConfig.versions`) could not reach a
  server that knows only v1. RFC 9368 section 8: the client "SHALL proceed as if" the server had sent Chosen Version 1 and
  Available Versions [1], and now does (as ngtcp2); after a Version Negotiation to another version the parameter is still
  required.
- HTTP/3: resetting an Extended CONNECT stream (`Http3Stream.reset`) now ends its writer too. Before, the tunnel's
  writer kept waiting for content, so the exchange never ended until the connection closed. A WebTransport client
  session that ended because the server broke it (a malformed WT_CLOSE_SESSION, a capsule section 5.4 prohibits) kept
  its slot in the connection's session count, so `http3Settings { webTransport { maxSessions } }` sessions failed that way blocked new ones on
  that connection. The server side was not affected.

- WebTransport no longer runs a draft-02 session when the selected draft lacks `reset_stream_at` (compatibility shim 3,
  removed; hardening audit S3). Its one expected user, Safari, sends the parameter: Safari 27.2 ran its draft-14
  session without the shim (`docs/spec/interop.md`). The draft-17 section 7.1 selection decides, and nothing else:
  - A client that announced a newer draft without the transport parameter but also draft-02 got a draft-02 session for
    a draft-02 request. It now gets 400 with `H3_MESSAGE_ERROR` (section 3.1).
  - Our client no longer sends a draft-02 CONNECT to such a server; it throws `Http3Exception.Settings`.
  - A draft-02-form CONNECT from a client whose selected draft is newer is now malformed, since its token is not the
    selected draft's. Before, it ran draft-02.

- WebTransport: a peer's WT_CLOSE_SESSION that arrived with its CONNECTION_CLOSE (Firefox 160 sends both in one packet)
  is reported in `closed` with its code and reason, also when the application, or a Ktor route whose handler the
  connection's end cancelled, calls `close()` first. Once the connection is gone `close()` sends nothing and waits for
  the session's end. Before, it completed `closed` with code 0 ahead of the peer's capsule.
- WebTransport server: a client's STOP_SENDING on a session's CONNECT stream no longer counts as an abandoned request
  (`awaitAbandoned`). Safari 27.2 sends it with its WT_CLOSE_SESSION and FIN in one packet. The Ktor engine cancelled
  the route's handler on it, and the route then closed the session with code 0 ahead of Safari's capsule (code 7 and
  "bye" in the manual check). Only the connection's end abandons such a request now; the session's `closed` reports
  the client's close.
- WebTransport: a session whose peer stops our side of its CONNECT stream (STOP_SENDING) ends, as draft-17 section 6
  asks of a CONNECT stream closed abruptly. What the peer sent before decides first, as Safari's WT_CLOSE_SESSION and
  FIN in the same packet do; it gets one second. Otherwise the session ends as ended by the peer, with code 0, and its
  streams are reset with WT_SESSION_GONE. A cancelled `close()` again stops only its wait.

- WebTransport server: `sec-webtransport-http3-draft: draft02`, the response field Chrome's draft-02 client needs, goes
  only to a session that runs draft-02 and whose client sent `sec-webtransport-http3-draft02: 1`. Before, any request
  that carried the request field got it, with any value and in any draft. So a draft-16 session whose
  `webtransport-h3` CONNECT carried the field was answered with a draft-02 marker.

- QUIC `connect` / `connectEarly` to a target whose name does not resolve fails at once with
  `QuicException.ConnectionLost.NoViablePath`, its cause a `kotlinx.io.IOException` naming the target, the same on every
  platform. On the JVM its datagrams were lost until the handshake timeout; on Kotlin/Native the lookup's `PosixException`
  escaped, with a stale errno (Ktor's `resolveAddress()` throws there after `getaddrinfo` fails, where the JVM answers
  null), and `withLiteralHost` threw it too instead of keeping the name as documented.
- CONNECT-UDP proxy: a target socket that failed to open for another reason than Don't Fragment (out of descriptors, a
  sandbox) answered 502 `proxy_internal_error` at once; the other address family's candidates are now tried first, and
  502 comes only when none opened (also when the other family lacked DF).
- CONNECT-UDP proxy: a `socketFactory` call that did not return (one blocked in a lookup, a suspension that never
  ends) left the request unanswered until the client gave up. The call is now bounded by `UdpProxyConfig.socketOpenTimeout`
  (5 s by default, `Duration.INFINITE` turns it off): it runs on a `Dispatchers.IO.limitedParallelism(16)` view of each
  proxy's own (up to 16 threads per proxy, beside `Dispatchers.IO`'s 64), a suspending one is cancelled at the deadline or
  when the `serve` call is cancelled, a blocking one given up on, and a socket it returns late is closed; that family counts
  as failed, so the other family is tried and the answer is 502 `proxy_internal_error` with `details="socket open timed
  out"` when none opened. A `CancellationException` the factory throws itself now fails its family too (502), where it
  cancelled the request without an answer. A throwable that would still escape a factory call (none should: a late
  socket's throwing `close` is caught too) is counted in the new `UdpProxyStats.socketFactoryUncaught` rather than reaching
  the platform's uncaught-exception handler, which ends the process on Android and Kotlin/Native. Found through a
  test socket factory that read the wildcard bind's `hostname` (on the JVM `getHostName()`, a reverse lookup of `0.0.0.0`)
  and hung for minutes in the local matrix's JDK 25 step; `tools/check/env-apis.py` now covers test sources too.
- Android and Linux on AArch64: `libksl` died with SIGILL while it loaded (and the app's process with it) on a kernel
  that reports SVE2 without SVE, as an Android emulator on Apple M4 does (SME, no SVE; kernels without Linux's fix
  "arm64: Filter out SVE hwcaps when FEAT_SVE isn't implemented"): OpenSSL's CPU detection, run as the library loads,
  executed an SVE instruction to probe the vector length. The bundled OpenSSL 4.1.1 contains upstream's fix
  (openssl/openssl@cb5f5d00e4, pull request #33481; openssl-4.1 658a1c947b; carried verbatim on 4.1.0 as a patch under
  ADR-0019 until the move to 4.1.1, see Changed): the probe runs only when SVE is reported too. Seen as every device
  test crashing on the local gate's API 34 emulator.
- CONNECT-UDP proxy: a payload the tunnel's socket refused as too large for the path or link (EMSGSIZE or WSAEMSGSIZE:
  an interface or route toward the target with a smaller MTU, or, on a socket in DO mode only, an ICMP Packet Too Big,
  genuine or forged, that lowered the kernel's cached path MTU) ended the whole tunnel as a failed socket (reset and
  STOP_SENDING `H3_CONNECT_ERROR`) on the sockets that throw for it, and on the accelerated socket, which skips such a
  slot, was counted as sent (`toTargets`, the unanswered limit). RFC 9298 section 5 carries "the unmodified payload" and
  such a payload cannot be forwarded whole, but the socket is still usable: the payload is now dropped and counted in the
  new `UdpProxyStats.droppedRefusedAsTooLarge`, neither keeps the tunnel from its idle timeout nor counts toward
  `unansweredLimit`, and the tunnel goes on forwarding the next ones. The accelerated socket reports its refusals through
  the new internal `EmsgsizeReports`; the others' are recognized by `isRefusedAsTooLarge` (`kuicksilver-quic`, shared
  with the portable JVM socket's own check: `PathMtuRefusedException`, the system's localized text, "Message too long",
  the Windows JDK's text, ktor's `PosixException` with EMSGSIZE on Kotlin/Native). Any other send failure still ends the
  tunnel (section 3.1) (`ConnectUdpTest.negative_payloadTheSocketRefusesAsTooLargeIsDroppedAndTheTunnelStays`,
  `.negative_aRefusalTheAcceleratedSocketReportsIsNotCountedAsSent`, `.negative_refusedPayloadsDoNotKeepATunnelAlive`,
  `.negative_refusedPayloadsDoNotCountTowardTheUnansweredLimit`, `.negative_anotherSendFailureStillClosesTheTunnel`,
  `SendRefusalTest`).
- CONNECT-UDP proxy: `UdpProxyStats.packetTooBig` stayed `NotProbed` after the first tunnel opened, contrary to its
  documentation ("as probed at its first tunnel"): the raw ICMP privilege was probed only at the first payload dropped as
  too large for the client, after that drop was counted, so a reader that saw the drop could still find `NotProbed` (a
  flaky `ConnectUdpTest` on the Android 7.0 emulator in CI). The proxy probes again at its first tunnel, before the
  tunnel's 2xx.
- HTTP/3 client: a request that failed before its body was sent left the body alone, so a coroutine writing it waited
  forever: the connection ended while the request's HEADERS were flushed (a flaky `ConnectionEndTest` on macOS CI), it
  had already ended, the request was refused as malformed, or its caller gave up while it waited for stream credit. Only
  the body's sender, never started then, ended the body. A failed request now ends its body with the failure; one refused
  before anything of it left (`RequestNotProcessed.neverSent`) still leaves it unread, and the Ktor engine still sends it
  again with that body. The body's writer fails with the exception the request threw, also from `request()` on a
  server's connection.
- Ktor client: a request whose body comes from a writer (`WriteChannelContent`), refused by a GOAWAY before anything of it
  went out and sent again (on a new HTTP/3 connection or over HTTP/1.1), never ended: the refused attempt's writer waited
  forever on a channel no one read, in the call's context, so the call's Job never completed and the connection the
  answering attempt used was never released. A failed attempt now ends its own body channel.
- HTTP/3 client: the datagram channel of an extended CONNECT tunnel (CONNECT-UDP, WebTransport) stayed registered, and
  open, when the connection ended: its removal was launched into the connection's scope, which the connection's end
  cancels before it ran. Every channel still registered now closes once the connection's coroutines are gone, so a reader
  of the tunnel's datagrams sees the end (`ConnectionEndTest.clientTunnelDatagramChannelEndsWithTheConnection`; found by
  the leak sentinel).
- Ktor client: a closed client still waited for a QUIC setup that had lost its race to TCP (it goes on in the background
  to fill the pool or to mark the alternative broken) until that setup's own bound, up to the connect timeout, before it
  released its endpoint and connections. `close()` now cancels such setups at once: no call waits for them, and a closed
  engine cannot use what they make. Requests still running are left to finish, as Ktor's `close()` promises
  (`ClientEarlyDataTest.closeCancelsAQuicSetupThatLostTheRace`; found by the leak sentinel).
- TLS over TCP (`Socket.tls`, `Socket.tlsServer`): a socket that ended kept its job, and the pumps under it, for good when
  the application had stopped reading (the relay waited for room in the application's channel) or, for an abort, kept its
  write channel open without writing (the pump waited for its next bytes). The descriptor was closed; the coroutines
  stayed, one set per such connection. A close and an abort now end both pumps
  (`TlsSocketReleaseTest`; found by the leak sentinel). A behaviour change: the application's read channel stops at
  `close()` (see the next entry), not once the close is over; a read still waiting on it ends with a cancellation, and
  plaintext the session had not handed to that channel yet is dropped (read what you need before you close).
- TLS over TCP: a closing socket waited for the peer's close_notify behind input the application would never read: the
  session waited for room in the read channel, the peer's writes waited behind it, and a client's close ran to its 3 s
  bound (a client that closed without reading the rest of a response). From `close()` on, what the peer still sends is
  read and dropped, so its close_notify ends the wait as soon as it comes. Closing only the write channel (a half-close)
  still delivers the rest. A read channel opened once `close()` has begun fails at once and starts no second reader,
  which took the input from the close's drop and brought the wait back (`TlsSocketCloseTest`; found by the leak
  sentinel's slow-close report).
- Ktor client, HTTP/1.1 over TLS: the orderly close of a connection whose response nobody would read any more waited
  behind it in the same way. A response refused after its head (an invalid `Content-Length`) while the server went on
  sending held its close_notify wait to the 1 s bound; a response the application abandoned went the other way, its
  session stopped reading at once and the connection closed under the rest of the body, so the kernel reset it, which
  can erase the client's close_notify before the server reads it. Both now read and drop what still comes until the
  server's close_notify (`TlsConnection.cancelInput`, internal), and a session ticket that comes meanwhile is still taken
  (`ClientOrderlyCloseTest.negative_aRefusedResponseDoesNotHoldTheOrderlyClose`,
  `negative_anAbandonedResponseDoesNotHoldTheOrderlyClose`). The same for HTTP/2: a connection that ended (a connection
  error, a missed health PING, a local failure) while the server still sent DATA waited for its close_notify behind it,
  its read loop already stopped, until the bound (`negative_anH2CloseDoesNotWaitBehindDataNobodyReads`). A closing TLS
  socket now drops its input the same way, instead of reading it out. On a client the drop is bounded: past 256 KiB
  the session stops reading and the connection closes under the rest (the kernel resets it, and the server's writes
  fail), so a response abandoned or timed out mid-body is not downloaded for as long as the close waits; as first
  merged it was read at line rate for up to the 1 s bound, and a server could write a whole 1 GiB response nobody read
  (engine interop's `ClientToNettyH1Test.requestTimeoutMidBody`;
  `ClientOrderlyCloseTest.negative_anAbandonedLargeResponseIsCutPastTheDropBound`,
  `negative_aRefusedLargeResponseIsCutPastTheDropBound`, `TlsCancelInputTest`,
  `TlsSocketCloseTest.negative_aClientCloseCutsAResponseFarBeyondItsDropBound`). A server's drop has no such bound: a
  reset there could erase its last response before a slow client read it, so it drops until the client's close_notify
  or FIN, and whoever accepted the socket bounds the close
  (`TlsSocketCloseTest.aServerCloseStillDeliversTheLastResponseToASlowUploadingClient`).
- HTTP/3 server: requests could stay registered on a connection (for as long as its object lived) or leave their stream
  open, which on a live connection also held off the GOAWAY idle close:
  - a response open when the connection was lost, its writer waiting for content: the writer, cancelled with the
    connection, ended without ending the request, and the handler's next write or `finish` failed before the response
    was marked complete. The request now ends with its writer
    (`ConnectionEndTest.responseOpenWhenTheConnectionEndsLeavesNoRequest`; seen as
    `EarlyDataTest.earlyRequestEndsWhenTheConnectionIsLostBeforeTheAnswer` failing on Windows);
  - a request the handler reset after the connection ended: its end was launched into the connection's finished scope
    and never ran (`requestResetAfterTheConnectionEndedLeavesNoRequest`);
  - a request the handler never answered (a failed body read, a throw before `respond`, a handler its engine
    cancelled): every request still registered now ends once the connection's coroutines are gone, and a later
    `respond`, `acceptConnect` or `acceptWebTransport` fails with the connection's error instead of "request is
    finished" (`requestNeverAnsweredEndsWithTheConnection`);
  - a handler cancelled inside `finish` while the content was still being handed over: neither FIN nor reset was sent,
    and the client's body read waited for good. The response is now abandoned with `H3_REQUEST_CANCELLED` (RFC 9114
    section 4.1.1) and the request ends (`finishCancelledWhileThePumpHandsOverAbandonsTheResponse`).
- Ktor server, HTTP/1.1: a request whose first bytes arrived just as the server began to stop could be dropped: the wait
  for the next request head raced the stop, and when the stop won, the connection closed over the head without reading
  or answering it (and a close over unread input may reset the connection). The stop's side now ends the wait and looks
  at the input again: a head that has started to arrive is read and answered with `Connection: close`, as the stop
  promised ([graceful stop](docs/guide/server.md#graceful-stop)); only a connection with nothing to read closes at once.
- Ktor server, HTTP/1.1: a request the engine had already read from the socket when the stop had completed before the
  pipeline's first wait for a head (a connection accepted as the server stopped, or one an h2c `WithHttp11` preface check
  handed to HTTP/1.1 as the stop won it) was closed unanswered: that wait looked only at the pipeline's own, still empty,
  buffer. It now looks at the channel it reads from too, so such a request is read and answered with `Connection:
  close` (`H1PipelineSelectRaceTest.negative_aRequestInTheSocketsBufferBeforeAStopThatAlreadyCompletedIsAnswered`).
  Bytes still in the kernel's socket buffer, or a TLS record not yet decrypted, when the stop begins are not seen: such a
  connection is still closed as idle. A connection whose head has started (any of its bytes read) now holds the stop
  until that head is complete, or for at most the remaining request-head deadline (`requestHeaderTimeout`, then
  408) or the stop's grace period, whichever ends first.
- Ktor server, HTTP/1.1 (and h2c on a `WithHttp11` port): a connection accepted just before the server stopped, whose
  first request was still on its way, was closed at once without an answer, and its client could not tell whether a
  non-idempotent request had been processed (RFC 9112 section 9.3.1). A connection that has received nothing yet now gets
  until 2 s after its acceptance for its first byte (within the request-head deadline and the grace period), and that
  request is answered with `Connection: close`; a keep-alive connection idle between requests still closes at once
  (`StopFirstRequestJvmTest`). A silent new connection can so hold a stop for up to 2 s.
- Ktor server, HTTP/1.1: a pipelined request the engine had already read when a handler before it failed could still be
  processed: the wait for its head ends on the failure as on the server's stop, and a head already read was handed on.
  After a failed response (or a stopped response writer) no later request is processed (RFC 9112 section 9.3.2), and a
  head that has started is read no further: the connection ends after the responses before it, not at the request-head
  deadline (`H1PipelineSelectRaceTest.negative_aHeadBufferedWhenAHandlerFailedIsNotProcessed`,
  `negative_aPartialHeadWhenAHandlerFailedIsReadNoFurther`).
- QUIC client, 0-RTT: a stream sent and reset in 0-RTT before the server answered kept its runtime wrapper (its channels
  and its ticker, which every poll of the connection wakes) after an acceptance until the server acknowledged the reset,
  and until the connection ended when it never did. Its final size stands at the acceptance, and the wrapper now goes
  then, as it does for a stream reset in 1-RTT; only its `awaitFinished` still waits for the acknowledgment (RFC 9000
  section 3.1), its `awaitSendStopped` now returns null at the acceptance (both halves are done, as for a stream reset in
  1-RTT) instead of waiting for the acknowledgment or the connection's end, and a lost RESET_STREAM is sent again from
  the code and final size it carries (section 13.3). Rejected and lost 0-RTT keep their behaviour (the streams fail with
  `EarlyDataRejected` or the connection's loss). Pinned by
  `ZeroRttApiTest.acceptedEarlyStreamsResetAndNeverAcknowledgedLetTheirWrappersGo`,
  `ZeroRttTest.earlyStreamRetiredBeforeTheAnswerIsOfferedAgainAtTheAcceptance` and
  `StreamStateTest.cancelledEarlyRequestWhoseResponseEndedBeforeTheAnswerIsOfferedAgainAtTheAcceptance`.
- QUIC client: a 0-RTT attempt answered with a HelloRetryRequest (a server whose key-exchange groups did not include any
  the client sent a key share for) never completed. The second ClientHello was handed to the transport at the 0-RTT
  level, where a server reads no CRYPTO frame (RFC 9000 section 12.4; RFC 9001 section 4.1.4 puts every ClientHello in
  Initial packets), and it offered `early_data` again, which RFC 9846 section 4.2.2 removes and the server answered with
  `illegal_parameter`; the client also got a second 0-RTT key from it. `ksl` now gives a ClientHello the Initial level,
  hands out no 0-RTT key after a HelloRetryRequest, and has each 0-RTT connection offer a copy of its session, whose
  0-RTT allowance a HelloRetryRequest clears (OpenSSL 3.5's QUIC client, the bundled one when this was fixed, otherwise
  kept offering it). The handshake completes with 0-RTT rejected (RFC 9001 section 4.6.2: "A server will always reject
  0-RTT if it sends a TLS HelloRetryRequest") and the session resumed.
- HTTP/2 server: a stop waited for a client that had sent part of its connection preface, up to the stop's grace period:
  the preface wait did not watch the stop. A stopping server now ends such a connection at once with GOAWAY, over TLS
  and over h2c; its last stream is the last one the core took (0 when none), and requests taken before it (a preface and
  a request that arrived as the stop came) are served, never left unanswered under a GOAWAY that names them (RFC 9113
  section 6.8).
- HTTP/3 client (ktor-client) and `QuicConnection.rebind`: a local process could take the replies of an HTTP/3
  connection to a server on localhost on macOS (and the other BSD-socket systems, iOS included). The client's endpoint was
  bound to the wildcard address, which shares its port with a socket another process binds to 127.0.0.1 or ::1, and the
  kernel even handed the wildcard bind a port such a socket held; the server's replies to the loopback address then went to
  that socket, and the connection failed or timed out. A connection to a loopback server (127.0.0.0/8, ::1) now leaves
  from an endpoint bound to the loopback address of its family, created at its first use and closed with the client;
  every other destination keeps the shared wildcard endpoint; all of them share the client's session tickets, so a name
  that resolves to both families (`localhost`) still resumes in 0-RTT over either. The sockets that connection migration
  and `rebind` open for a loopback peer bind the loopback address too.
- QUIC client: a ticket renewed without the `early_data` extension (a resumption on a server that no longer accepts
  0-RTT) carried the 0-RTT allowance of the ticket it renewed, so the next connection offered 0-RTT the server had
  withdrawn. OpenSSL's client copies the old session for each NewSessionTicket and only overwrites `max_early_data` from
  an extension present; `ksl` now clears it for a ticket without one (RFC 9846 section 4.7.1: the client may send early
  data "when using this ticket" up to its `max_early_data_size`; RFC 9001 section 4.6.1). A value other than 0xffffffff
  is still a PROTOCOL_VIOLATION.
- TLS and QUIC clients no longer resume a session issued under another server name (RFC 9846 section 4.7.1: clients
  "SHOULD only resume if the SNI value matches the one used in the original session"; DNS names compare
  case-insensitively): `QuicTlsSession.resume` returns false and the handshake is a full one. The session cache never
  offered one, but a ticket handed to `resume` for another name with 0-RTT failed the handshake in OpenSSL ("inconsistent
  early data sni"); a name that differs only in case resumes without 0-RTT for the same reason. A session's name is the
  one the client sent, also when the server did not acknowledge it (RFC 6066 section 3 leaves that to a server that used
  the name; OpenSSL's client records the name only from the acknowledgment), so sessions from such servers (ngtcp2,
  quiche and msquic in the interop runner) resume, with 0-RTT, under their own name. A session made under a server name
  other than the verify name (`TlsConfig.serverName`) resumes only when its certificate also names that server name
  (RFC 9846 section 4.7.1: "Clients MUST only resume if the new SNI value is valid for the server certificate presented in
  the original session"); before, the server name itself was never checked against the certificate.

- WebTransport flow control: a stream stopped (`stopSending`, or its input cancelled) right as it was accepted, before
  its reader had run, never gave its bytes back as session credit (draft-ietf-webtrans-http3-16 section 5.6), so a
  session whose window it filled stalled for good. Its bytes now count as consumed as for a stream stopped later.
- WebTransport flow control: a stream slot given back by an open that was given up while it waited for the
  connection's stream credit did not wake the opens waiting for a slot, so they waited with one free until the peer
  raised its limit, if ever. They now take it at once.
- TLS over TCP, client: an alert sent after the ServerHello (a refused server certificate, name or pin, a malformed
  server flight) went out in the clear, because OpenSSL's middlebox compatibility mode moves a client to its handshake key
  only right before its second flight. RFC 9846 appendix A.1: clients "SHOULD first rekey to the handshake keys if
  possible". A server already reading under that key could not take it: a JDK (Netty) server failed with "Insufficient
  buffer remaining for AEAD cipher fragment (2)" instead of reporting the client's alert. Clients now run without the
  compatibility mode (appendix E.4, optional): the hello carries no compatibility session ID, no dummy
  `change_cipher_spec` is sent, and every alert after the ServerHello is protected under the client handshake key. Servers
  keep the mode (they must answer a client's session ID with `change_cipher_spec`); QUIC never used it.
- QUIC: a path whose socket capabilities change to no DF (`setPathCapabilities`) went on sending datagrams of the
  size its path MTU search had reached, which the network may then fragment; it goes back to 1200 bytes (RFC 9000
  section 14: "UDP datagrams MUST NOT be fragmented at the IP layer").
- A step done as its deadline fired was reported as not done: `withTimeoutOrNull` drops a block's result when the timeout,
  which fires on another thread, lands after the block returned and before the timeout's scope completed. Each site whose
  block has an effect now keeps the result once the block returned: a WebTransport close capsule and FIN were followed by
  a RESET_STREAM that could discard the capsule, and a WT_DRAIN_SESSION that went out failed `drain()`; a WebTransport
  CONNECT answered then was reported as timed out and its session left open; an address-validation token taken from the
  `QuicTokenStore` was lost (the next connection needed a Retry); a request body read to its end for an HTTP/1.0 server
  failed the request; an HTTP/3 WebSocket whose CONNECT was answered threw `ConnectTimeoutException` and left the stream
  open; the HTTP/1.1 server answered a request head parsed at its deadline with 408, dropped a response its writer
  took off the queue at the idle timeout, and ended a reading client's connection when a flush returned as the send-stall
  deadline fired; an HTTP/2 health PING answered at its bound retired a healthy connection; a TLS handshake completed at
  its deadline failed as timed out; the other address family's answer at the end of the Resolution Delay (RFC 8305
  section 3) was taken off its queue and dropped.
- HTTP/3: a HEADERS frame read whole as its `maxHeaderBlockTime` fired failed its stream with `H3_REQUEST_CANCELLED`
  (the same `withTimeoutOrNull` race); the section is now kept once it was read.
- The same race at the end of a WebSocket: the server's end of the transport read as T2 fired was taken for T2. Over
  HTTP/3 a server's reset was then answered with a FIN instead of `RESET_STREAM` with `H3_REQUEST_CANCELLED` (RFC 9220
  section 3), over HTTP/2 a reset stream got `END_STREAM` and one more close wait, and over HTTP/1.1 with TLS the server's
  FIN was not read before the close. A data tick seen as the socket inactivity timeout fired no longer cuts the exchange,
  and the Ktor server no longer ends an HTTP/2 connection with GOAWAY for a client preface read as its deadline fired.
- A client WebSocket whose call failed or was cancelled before it sent its own Close ended without the closing handshake
  (RFC 6455 sections 7.1.7 and 7.3): cancelled at once, or, depending on timing, with the Close 1000 Ktor's session sends
  in answer to the cancellation; over HTTP/1.1 a frame not yet taken by the socket's writer (a loaded host) also made the
  connection reset. Such a session now sends one Close, 1001 Going Away (or the application's own code when it sends one,
  as from a `finally`), waits the close wait for the server's, and ends its transport in order; whole frames still queued
  go out before the FIN, and only a session the close wait cut is reset with data queued.
- HTTP/2: a request or response body whose peer opened its window as the send-stall bound fired failed as stalled.
- TLS: `KslDns.query` reported no answer for a lookup that answered as its timeout fired.
- Ktor server: request body bytes that arrived as the body deadline (HTTP/1.1) or the idle deadline (HTTP/2) fired failed
  the read with `RequestBodyTimeout` (408).
- Ktor client: what a request had as one of its deadlines fired was dropped: response data that arrived as the socket
  timeout fired (`SocketTimeoutException`), a proxy answer as the connect timeout fired (`ProxyException`), a Windows PAC
  answer, HTTPS records and the RFC 9460 section 9.5 upgrade decided from them (a secure source's request failed, a plain
  one was not upgraded), an HTTP/1.1 connection or stream obtained as the connect timeout fired
  (`ConnectTimeoutException`), a WebSocket's resolved addresses, an HTTP/3 connection made then (closed and failed), and
  on Android and Apple the DNS answers of the system resolver, the PAC evaluation, its host lookups, script runs and
  downloads. Each is now kept once it was had.
- QUIC: a connection whose loop was held up past its idle deadline (a GC pause, a stopped VM, a loaded host) was closed
  as idle even when the loop had already received its peer's packet, from before the deadline, and only not processed it
  yet. A timer wake-up later than a due deadline now lets the loop process the datagrams it already received first (RFC
  9000 section 10.1: the idle timer restarts when a packet is "received and processed"), as quic-go does with its queued
  packets. Datagrams still in the operating system's socket buffer are drained before an idle close (the entry below).
- QUIC: a process frozen past a connection's idle deadline (an Android app freeze or Doze, a sleeping laptop, a stopped
  debugger) closed the connection as idle on waking although its peer's packets waited in the socket's buffer, read only
  after the timer. Before an idle timer closes a connection the endpoint now drains its sockets without waiting (the
  accelerated socket's recvmsg or WSARecvMsg, the JVM's non-blocking channel, the shared socket's per-loop ring,
  ktor-network's channel on Native) and processes what they held; the connection closes only if none of it restarted the
  idle timer (RFC 9000 section 10.1). The connection's other timers wait for that too, and nothing is sent past the idle
  deadline, an application write included (`ConnectionCore.poll` sends nothing then, for sans-IO drivers too), so no
  packet sent after the deadline restarts the timer. A drain takes at most 64 datagrams per socket and a connection waits
  for it at most 500 ms, so a flood or junk from the peer cannot keep a connection open; on the accelerated socket the
  receive in flight ends with its native wait slice, so an idle close may come up to about 100 ms after the deadline. Not
  reached: what the kernel still holds for the in-process dispatcher of a shared socket (`loops > 1` on Darwin and
  Windows) or for ktor-network's own receiver on Native, what another loop's socket of a group holds, and a caller's own
  `DatagramIo`.
- QUIC: native memory was not freed on some error paths: the 1-RTT write key that arrived with a peer's missing
  transport parameters (RFC 9001 section 8.2), the TLS session of a connection whose construction failed (client and
  server, including a reset token that failed for its first connection ID), the first derived key of a key phase whose
  second derivation failed, and the TLS session of a server whose OCSP staple could not be set.
- QUIC: a server whose active path failed its validation could fall back to a validated path on the same local address, or
  answer a new client address there, with the client's current connection ID although the client's packets from that address
  never showed which ID of ours they carried (RFC 9000 section 9.5 allows the current ID only when the client used it from the
  new address); it now waits for a spare ID as it does when the client showed another one.
- QUIC: a server reverting to the last validated peer address after a failed path validation, or keeping a peer address
  validated on another of its addresses, took an address validated or heard from just now for one never seen when the other
  of the two times was unknown, and validated it again (RFC 9000 section 9.3 lets it skip that). A revert that ends a
  validation still under way on the path it goes back to no longer leaves that validation's PATH_CHALLENGE pending.
- HTTP/3: a loaded host closed connections to healthy peers with `H3_GENERAL_PROTOCOL_ERROR` ("control and QPACK
  streams not open after 3s"). The 3 s deadline meant for a peer that does not allow the three unidirectional streams
  HTTP/3 needs (RFC 9114 section 6.2) also covered opening and writing them, so a host that took that long to schedule the
  work (a loaded CI VM) gave up on its own connection. With three streams allowed the streams are now opened without a
  deadline; only a peer whose limit is lower still gets 3 s to raise it.
- QUIC key update (RFC 9001 section 6.4): "Packets with higher packet numbers MUST be protected with either the same or
  newer packet protection keys than packets with lower packet numbers", and a packet opened against that order "MUST" be
  a KEY_UPDATE_ERROR. The check compared a new phase only with the lowest packet number of the current one and let a
  packet of the current phase lower that number unchecked, so old keys on pn 20 and new ones on pn 15 (or, after our own
  update, old keys on 30 and new ones on 25) were accepted. Every packet number opened with a generation of keys is now
  checked against the highest one opened with older keys and the lowest and highest with newer ones, in both orders of
  arrival and across consecutive updates. An ACK frame in a packet protected with old keys that acknowledges one of our
  packets protected with newer keys is a KEY_UPDATE_ERROR as well (section 6.2's MAY).
- QUIC (RFC 9001 section 6): a TLS KeyUpdate message received in the 1-RTT CRYPTO stream is a connection error 0x010a
  whatever `QuicCrypto` provides the TLS stack; the transport checks the stream's handshake messages itself (ksl's
  OpenSSL already refused one). A `ksl` session in QUIC mode refuses `ksl_ssl_key_update` ("Endpoints MUST NOT send a
  TLS KeyUpdate message"); before, the C API would have written one.
- QUIC: a stream reset (by us, or in answer to STOP_SENDING) while it waited for flow credit was still reported blocked:
  the repeat timer and a lost STREAM_DATA_BLOCKED queued STREAM_DATA_BLOCKED for it again, against RFC 9000 section 3.1
  ("A sender MUST NOT send a STREAM or STREAM_DATA_BLOCKED frame for a stream in the "Reset Sent" state"), it stayed on
  the connection's blocked list so DATA_BLOCKED kept being repeated, and a later MAX_STREAM_DATA raised StreamWritable for
  it. A reset now drops the unsent bytes from what the stream waits to send; a stream reset with RESET_STREAM_AT whose
  reliable bytes were all sent no longer keeps DATA_BLOCKED repeating either, and `sendCredit` is 0 for a stream that
  takes no more writes (reset, or its FIN queued).
- QUIC: persistent congestion (RFC 9002 section 7.6.2: "none of the packets sent between the send times of these two
  packets are acknowledged") ignored acknowledged ACK-only packets between the two lost ones, as loss detection does not
  keep them; an acknowledged range now counts whatever it covers, so a path that delivered in between is not collapsed to
  the minimum window. Beyond the 32 acknowledged ranges (and 16 send times of other spaces) kept for the check, what is
  forgotten no longer counts as acknowledged: the check errs towards declaring persistent congestion, the one error the
  section accepts, instead of missing it.
- QUIC: a lost FIN took a sending stream from "Data Sent" back to "Send", a transition RFC 9000 section 3.1 does not
  have; the FIN is now sent again from "Data Sent".
- QUIC: a client checked no Stateless Reset during the handshake: the server's connection ID it sends its Handshake
  packets to was not counted as used until a short header packet went out, so the reset token of the server's transport
  parameters was ignored (RFC 9000 section 10.3.1: the tokens "associated with the connection IDs and remote addresses
  for datagrams it has recently sent"). A reset that arrives before a 0-RTT answer now ends the connection and drops
  what was held for the answer.
- HTTP/3: a GOAWAY or MAX_PUSH_ID frame whose Length is above 8 bytes (more than its one variable-length integer) closes
  the connection with H3_FRAME_ERROR from its header, as RFC 9114 section 7.1 requires; above 4096 bytes it was
  H3_EXCESSIVE_LOAD, and below that the reader waited for a payload that could only be malformed.
- HTTP/3: a `Capsule-Protocol` field whose parameters hold a Byte Sequence that is not valid base64 (`:Y:`, `:=YQ:`) is
  no longer read as `?1`: the byte sequence is checked as RFC 8941 section 4.2.7 says, with the same code as the
  `priority` field.
- WebTransport: a `WT-Available-Protocols` or `WT-Protocol` field whose parameters do not parse as RFC 8941 (a value
  such as `@@` or `:Y:`, a key with an uppercase or non-ASCII letter or starting with a digit) is ignored as a whole, as
  draft-ietf-webtrans-http3-16 section 3.3 asks; such parameters were skipped and the protocols read.
- JVM and Android: a TCP socket closed or aborted while its selector waited for nothing was not closed: the JDK keeps
  the descriptor of a channel still registered with a selector until that selector selects again, and an idle ktor
  selector never did. An aborted connection sent no reset (its peer waited for ever), a closed one kept its descriptor.
  The engines' sockets now have their selector run a selection after every close.
- WebTransport: a session's data credit is shared between its streams by the session's RFC 9218 priority
  (draft-ietf-webtrans-http3-16 section 3.4; section 5 sets no order), read again at every grant. A non-incremental
  session (`i=?0`) serves its streams in the order they were opened: while a stream waits for credit, or writes what it
  was just given, no stream opened after it gets any; a stream that asks more than there is gets what there is and keeps
  its place. Streams the application writes one after another then reach a peer that reads them one after another
  without a stall; the cost is that a stream that keeps writing holds the later ones. An incremental session (`i`,
  signalled with `priority: i`; without a signal a session is non-incremental, RFC 9218 section 4.2; each side chooses
  for its own sending) lets each grant start one stream further along the streams that ask, so none starves behind a
  busy one. In both, a stream with nothing to send, or cancelled
  or reset while it waits, keeps no credit and loses none, and opens waiting for the peer's stream limit are served in
  the order they asked. Before, waiting streams were served in no particular order, so a peer that read a session's
  streams strictly one after another under a tight limit could stall. Both roles, every session on its own; the weighted
  turns between sessions are unchanged. Credit for an open stream still comes back as the application takes its bytes
  (for a stream that ended cleanly, once all of it was handed to its input; for a reset or stopped one, by its final
  size); the guide, the configuration table and `Http3Settings` say when to read a peer's streams concurrently.
  `Http3Settings`'s KDoc no longer says the credit follows bytes taken from the transport.
- HTTP/3: a CONNECT (a tunnel, or an Extended CONNECT such as a WebTransport session) whose `Http3Request.priority`
  the caller set now always carries the `priority` field, RFC 9218's defaults included (`StreamPriority(3, incremental
  = false)` is sent as `i=?0`), so a server with a tunnel default of its own cannot override the caller's choice. An
  ordinary request at the defaults still sends no field.
- Ktor client: a WebSocket session over HTTP/1.1 that ends with something it wrote still queued in front of the socket
  after the close wait (a server that does not read), cut inside a frame, or with a failed writer, now has its connection
  reset (`SO_LINGER` 0, over TLS without close_notify), as documented. Before, the connection was closed gracefully: it
  went on sending what was queued for up to 3 s after the close wait and ended with a FIN, so a frame cut part-way read
  as a truncated frame followed by a clean end. A session whose stream is whole and was taken by the socket (its Close
  taken by the kernel and the server's never came, or cancelled while idle between frames) is closed cleanly instead: a
  FIN, and over TLS close_notify first (RFC 9846 section 6.1), where before the TLS session was dropped without one.
  HTTP/2 and HTTP/3 streams were already reset.
- Ktor client and server: a WebSocket session cut inside a frame (a large frame behind a peer that does not read, its
  writer cancelled) could still get a clean end after the part of the frame that went out, as if the stream were whole:
  Ktor's `WebSocketWriter` ends its channel with `flushAndClose()` also when it is cancelled, and that end counted as a
  finished writer. The frame guard now resets the transport in place of such a close (a TCP reset; over TLS the fatal
  alert internal_error where one can be sent, then a FIN, never close_notify; RST_STREAM CANCEL; RESET_STREAM
  H3_REQUEST_CANCELLED), counts a frame as started before its header (or a compressed frame's tail) is handed on, and
  every engine checks for a cut frame before a FIN, close_notify or END_STREAM (the clients that the guard is between
  frames); the HTTP/1.1 client's end decision takes only the guard's position for a whole stream. Seen in Docker as a server reading a 16 MiB frame cut after about 5 MB
  and then a clean end (HTTP/1.1 client). Over HTTP/3 the client now follows the HTTP/1.1 rule: a session its close wait
  cut with frames still queued in front of QUIC's send buffer is reset, as documented, where before a finished writer
  ended it with a FIN and the queued frames went on after the close wait; one whose writing was all handed to the
  transport keeps its FIN, and one its call cancelled between frames gets a FIN.
- WebSockets close their transport in RFC 6455's order (sections 5.5.1 and 7.1.1; RFC 8441 section 5, RFC 9220 section
  3), client and server, over HTTP/1.1, HTTP/2 and HTTP/3. The client engine no longer closes its side right after its
  own Close (Ktor's writer ends its channel then): it waits for the server's TCP FIN (close_notify first over TLS, which
  it answers then), END_STREAM or FIN, reading and dropping what still comes, and closes its side cleanly after it, or
  after the close wait (5 s) counted from both Closes; an HTTP/2 or HTTP/3 stream is reset (CANCEL,
  H3_REQUEST_CANCELLED) only another close wait later, and a peer's STOP_SENDING while the FIN is held is answered with
  RESET_STREAM.
- Ktor client, WebSockets over HTTP/1.1 and HTTP/3: a session that sent its Close to a server that never answers with
  its own no longer hangs. Ktor's session waited for that Close for good, and with it the call and `client.close()`;
  now, as over HTTP/2 already, the session is cancelled 5 s after its own Close (the close wait, RFC 6455 section 5.5.1:
  the client may close "if it has not received a TCP Close from the server in a reasonable time period") and the
  connection closed (HTTP/1.1) or the stream reset with H3_REQUEST_CANCELLED (HTTP/3). For a silent server
  `client.close()` waits at most three close waits (15 s) after the session's Close (docs/guide/realtime.md).
- Ktor server, WebSockets: the server closes first: an upgraded HTTP/1.1 connection closes as soon as the
  WebSocket ends (before, it stayed open until the client closed it), its FIN follows close_notify at once (before, it
  waited up to 3 s for the client's close_notify; this applies to every TLS connection the server engine closes,
  HTTP/1.1 and HTTP/2 alike: its FIN right after its close_notify, then at most 3 s for the client's close_notify or FIN
  before the socket closes, the write side first as RFC 9112 section 9.6 has it, and RFC 8446 section 6.1 allows not
  waiting for the peer's close_notify), and over HTTP/3 the client's direction is read to its FIN for up to 5
  s after the server's FIN, STOP_SENDING H3_NO_ERROR only after that (before, right after the server's FIN).
- QUIC, Kotlin/Native portable UDP socket: a refused bind (the port taken) returned while its selector's wakeup pipe was
  still open; ktor-network closes it from the selector's own loop, so a busy process held those descriptors for a while.
  The bind now waits for that loop to end before it fails.
- Ktor client, WebSockets: a session closed with `close(reason)` after `HttpClient.webSocketSession()` could end its
  connection without the Close frame (the server saw 1006, "closed without close frame"): Ktor's builder cancels the
  call as soon as the session queues its Close, and the session's writer, running under the call, was cancelled with it,
  often before it wrote that Close. The session now runs under a job of its own: a call that ends with a failure or a
  cancellation after the session's Close was queued leaves it, within 5 s counted from that Close (one deadline that
  also covers the server's Close and, over HTTP/2, its END_STREAM), to write that Close and the frames before it, over
  HTTP/1.1, HTTP/2 and HTTP/3 alike (RFC 6455 section 7.1.2). The connection, the HTTP/3 pool's count and the engine's
  `close()` wait for the session's end, not the call's, so `client.close()` right after `close(reason)` no longer cuts
  the Close off. The extensions' state (permessage-deflate) is freed with the session.
- HTTP/1.1 server: a GET that offers an upgrade (`Connection: Upgrade` with an `Upgrade` field, `h2c`, `websocket` or any
  other token) and whose handler read the request body before answering hung its connection for good: the body stayed
  open until the response head settled the upgrade. Such a request has no body (RFC 9112 section 6.3 item 7), so the
  body now ends at once whether or not the upgrade is taken, and the new protocol reads the connection from a separate
  input. Upgrades (WebSocket) are unchanged.
- HTTP/1.1 client and server: an empty `Connection` field, or one of only commas and whitespace, is a valid empty list
  (RFC 9110 section 5.6.1.2). The client failed the call with an IllegalArgumentException from Ktor's
  `ConnectionOptions.parse`, and the server answered 400. Connection options are now read over all field lines, with
  HTAB as whitespace (`keep-alive,<HTAB>close` closes) and empty elements ignored.
- HTTP/1.1 server: a 101 must name the new protocol in Upgrade and only one the request offered (RFC 9110 section 7.8).
  An application upgrade that breaks either is now answered 500 (logged as an error) instead of switching. Whether a
  101 is a WebSocket handshake (RFC 6455 checks and the frame guard) is decided by the protocol it switches to; before,
  a substring of the request's first Upgrade line decided, so a `websocket` offer on a second line skipped the checks.
- Client proxy from the environment (`http_proxy`, `https_proxy`, `all_proxy`): user info with a broken percent-escape
  failed with Ktor's URLDecodeException, whose message quoted the password; a URL whose user info held `://` was
  refused with a message that quoted it as a scheme; and user info that lost its `@` became the proxy's host, shown in
  its text. All three now fail without repeating any of the URL (an unsupported scheme is no longer named either: a
  user name before `://` reads as one): a scheme is one only when it is RFC 3986's, the authority ends at `/`, `?` or
  `#`, and the host must be an IP literal or a plain name.
- QUIC, Stateless Reset (RFC 9000 section 10.3.1): a client ignored a valid reset for the server's handshake-time
  connection ID when the server had issued no other ID (that ID counted as used only once a NEW_CONNECTION_ID arrived), and
  waited for its idle timeout; a datagram routed to a connection by one of our own IDs was compared with every used token
  whatever its source, while a token now counts only for a datagram from a remote address its ID was used towards; and the
  server's preferred-address socket dropped datagrams of unknown IDs before comparing them with the tokens of the
  connections there, so a connection that had moved never recognised its client's reset
  (`StatelessResetTest.negative_resetForTheHandshakeIdEndsAClientThatGotNoOtherId`,
  `.negative_resetFromAnAddressTheIdWasNeverUsedTowardsIsIgnored`, `.negative_aResetToThePreferredAddressIsRecognised`).
- QUIC: a switch to a validated path on another local address — `ConnectionCore.switchPath`, `QuicConnection.migrate`, or
  the fallback after the active path failed validation — kept the connection ID used from the old address when no unused
  one was left, against RFC 9000 section 9.5 ("MUST NOT reuse a connection ID when sending from more than one local
  address"). A client's validated path now keeps the ID it probed with until it is closed or fails, and
  `ConnectionCore.switchPath` and `QuicPath.switchTo` throw `IllegalStateException` while no unused ID is left for the path;
  `QuicConnection.migrate` then closes the validated path and the new socket, as after a failed validation. The fallback
  after a failed validation (RFC 9000 section 9.3.2) chooses, without reserving IDs for the paths it passes over, the most
  recently validated path it may send on; when there is none, a server goes back to the last validated peer address from
  the failed path's own local address — to the path already there, one path per local and peer address, a path under
  validation giving way when all four are taken, the address validated again when it was not heard from recently — with
  the current ID only where the client used ours from that address, else a spare one, else sending nothing until the
  client provides one (a NEW_CONNECTION_ID, a Retire Prior To that leaves an unused ID current, or the client's packets
  from that address with the ID of ours it used on the path left end the wait, and a re-validation starts only then); it closes only without
  a validated peer address — a previous path being validated again after a migration (section 9.3.3) counts as one
  (`PathTest.negative_aNewPathFailingWhileThePreviousIsValidatedAgainRevertsToIt`), a path on the preferred-address socket is
  no fallback before the server moved there (section 9.6.2;
  `.negative_theFallbackNeverMovesToThePreferredAddressBeforeTheClientDid`), and an active path whose own peer address the
  client validated on another path stays active (sections 9.3, 9.3.2;
  `.negative_anAddressValidatedThroughThePreferredSocketKeepsTheConnectionOnTheOriginalAddress`) when it was seen within a
  validation period, else after validating it again, once per staleness (section 9.3 "seen recently";
  `.negative_anAddressValidatedLongAgoOnThePreferredSocketIsValidatedAgain`,
  `.negative_aSuccessfulRevalidationOfAStaleAddressAllowsTheNextOne`)
  (`PathTest.negative_aSwitchToAnotherSocketNeverTakesTheIdOfTheOldOne`,
  `.negative_theFallbackChoiceReservesNoIdForThePathsItPasses`,
  `.negative_aFailedValidationRevertsToTheLastValidatedPeerAddressFromItsOwnLocalAddress`,
  `.negative_aRevertOnTheSameLocalAddressKeepsOnePathPerPeerAddress`, `.negative_aRevertWithEveryPathSlotTakenDoesNotClose`,
  `.negative_aRevertedPathWaitingForAnIdSendsNothingUntilOneArrives`,
  `SocketLostTest.negative_aSwitchRefusedAfterTheProbeClosesThePathAndTheSocket`).
- QUIC: a client's path to the server's preferred address, also when probed again from an application's new socket, and a
  server's handshake-time candidate path kept the portable socket capabilities: after moving to the preferred address the
  client ran no DPLPMTUD (it stayed at 1200-byte datagrams) and no ECN (RFC 9000 sections 13.4.2, 14.2); a server's path on
  its preferred-address socket copied the main socket's capabilities, DF and ECN included, whatever that socket can do.
  Every path now gets the capabilities of its own socket, kept per socket (and per address family for the preferred-address
  sockets) by the core; a closed migration socket's are forgotten
  (`PreferredAddressTest.negative_thePreferredPathGetsTheSocketsDplpmtudAndEcn`,
  `.negative_thePreferredPathFromAMigrationGetsItsSocketsDplpmtudAndEcn`,
  `.negative_aServerPathOnThePreferredSocketGetsThatSocketsCapabilities`,
  `.negative_eachPreferredSocketFamilyKeepsItsOwnCapabilities`, `PathTest.negative_aClosedClientSocketIsForgotten`).
- QUIC client: the move to the server's preferred address could keep the ID the connection used toward the original
  address, so one ID went to both (RFC 9000 section 9.5 "MUST NOT reuse a connection ID when sending to more than one
  destination address"): when the server's Retire Prior To retired the ID the preferred path probed with before the
  validation finished, the switch took the ID in use toward the original address. The client now moves only with an ID
  never used toward the original address and, with none, moves once the server's next ID arrives; the same holds when
  the application's active path takes the preferred address its new socket probed (section 9.6.3) (found by the connection fuzzer over TLS with a compatible version;
  `PreferredAddressTest.negative_theMoveToThePreferredAddressNeverTakesTheIdUsedTowardTheOriginalOne`,
  `.negative_theCarriedPreferredProbeNeverMovesTheActivePathWithTheIdUsedTowardTheOriginalAddress`).
- QUIC: a connection that started closing or draining kept the PATH_RESPONSEs it still owed, up to 1024 of them, until it
  was gone, although a closing endpoint sends only CONNECTION_CLOSE and a draining one nothing (RFC 9000 sections 10.2.1,
  10.2.2). They are dropped when the connection starts closing or draining
  (`PathTest.negative_owedPathResponsesGoWhenTheConnectionCloses`).
- QUIC runtime: a STOP_SENDING watcher (`awaitSendStopped`, internal API) waited forever once its stream could no longer
  be stopped. It now ends with the connection's `ConnectionLost` when the connection ended, with
  `StreamError.EarlyDataRejected` when a rejected 0-RTT dropped the stream (RFC 9001 section 4.6.2: the client resets
  "application state bound to those streams"), and returns null once both halves are done without one; HTTP/3's
  watchers of its critical streams, which stayed suspended for the rest of a connection whose 0-RTT was rejected, end
  quietly. Found by the 0-RTT runtime invariant test; pinned by `SendStoppedTest` and
  `ZeroRttApiTest.negative_sendStoppedWatcherOfARejectedStreamEnds`.
- QUIC client, 0-RTT and Version Negotiation: after a Version Negotiation answered a first flight that carried 0-RTT,
  the new attempt numbers its packets from 0 again (RFC 9368 section 2.1, "a new first flight") while the client still
  took the abandoned 0-RTT packets' numbers for its 0-RTT; the server's acknowledgment of the new attempt's first 1-RTT
  packets then counted as an acknowledgment of rejected 0-RTT and the client closed with PROTOCOL_VIOLATION (RFC 9001
  section 4.6.2 means "an acknowledgment for a 0-RTT packet"). Found by the 0-RTT connection fuzzer; pinned by
  `ZeroRttTest.negative_versionNegotiationAfterZeroRttKeepsTheConnection`.
- QUIC: `QuicStream.reset` after all of a stream's data and its FIN were acknowledged no longer sends a RESET_STREAM.
  RFC 9000 section 3.1 lets a sender abandon a stream only from the "Ready", "Send" or "Data Sent" states; in "Data
  Recvd" there is nothing left to abandon, as `resetAt` already treated it.
- HTTP/3 Capsule Protocol: a collector of `CapsuleStream.capsules` cancelled while it waited could lose the capsule
  being handed to it (a coroutine channel's receive drops an element taken by a receiver cancelled before it resumes),
  and one cancelled while it handled a capsule lost the next one. Capsules now wait in a queue they leave only when a
  running collector is about to get them: the next collector gets them, in order. What a wrapper around the collection
  (`withTimeout`, `async`) does with a capsule already delivered stays the wrapper's: collect in one long-lived coroutine
  rather than polling `first()` under a timeout, and directly: operators that collect ahead in another coroutine
  (`buffer`, `flowOn`, `conflate`, `produceIn`, `shareIn`, `stateIn`, and `collectLatest` by design) lose the capsules
  they took and had not delivered when the collection is cancelled.
- HTTP/3 server: `Http3Connection.acceptRequest` cancelled while it waited could lose the request being handed to it,
  which was then never answered and kept counting as open (a graceful shutdown waited for it). The next call now
  returns it. A request returned to a `withTimeout` or `async` that was cancelled meanwhile is still dropped by that
  wrapper (kotlinx.coroutines behaviour): accept in a long-lived loop rather than polling under a timeout.
- WebTransport: `acceptBidi` and `acceptUni` cancelled while they waited, or while they set the stream up, lost it; the
  peer's stream stayed open and unread, holding its data and stream credit until the session ended. The stream now goes
  back to the head of the queue for the next accept (the same caveat about wrappers as for `acceptRequest`).
- HTTP/2 (RFC 9113 section 5.4.2, "A RST_STREAM is the last frame that an endpoint can send on a stream"): when the
  peer sent DATA on a stream that had ended both ways while our last HEADERS or DATA were still queued, our RST_STREAM
  went out first and the queued frames followed it. They are now dropped with the reset (their DATA gives the connection
  window back). Found by the `http2.connectionServer` and `http2.connectionClient` fuzz targets.
- HTTP/2 client (RFC 9113 section 5.1): frames on a request whose HEADERS were still queued (a stream idle to the
  server) were accepted, so a server could answer, credit or reset a request it had never seen, and the request went out
  afterwards. Every such frame but PRIORITY is now a connection error PROTOCOL_ERROR, also on a request dropped before
  it went out while no later one did (section 5.1.1); unknown frame types and ALTSVC stay ignored there.
- QUIC: a stream that ended with our RESET_STREAM is reported finished (`ConnectionEvent.StreamFinished`, and the HTTP/3
  graceful close that waits for it) once the RESET_STREAM is acknowledged, RFC 9000 section 3.1 "Reset Recvd", not when
  it is sent (also for RESET_STREAM_AT). The stream is retired at once as before, and the runtime lets go of its channels
  then; a peer stream's credit returns at the acknowledgment, so a peer that leaves our resets unacknowledged cannot open
  more such streams than its limit. A server's graceful close no longer overtakes the reset of a request its application
  abandoned.

- HTTP/3 client: a request waiting for stream credit when the server's GOAWAY arrived was sent on the stream it got
  next, against RFC 9114 section 5.2 ("Endpoints MUST NOT initiate new requests ... after receipt of a GOAWAY frame"),
  or failed with the client's own close of the idle connection; it now fails with `Http3Exception.RequestNotProcessed`
  (never sent, safe to retry) without opening a stream, and so does one waiting when the client sent its own GOAWAY. HTTP/3 server: a request
  stream the client reset before its HEADERS stayed open in the server's direction; it is reset with
  H3_REQUEST_REJECTED.

- TLS over TCP: a server whose first flight is larger than about 17 KiB (a long certificate chain, a large stapled OCSP
  response) stalled until the handshake deadline: OpenSSL stops writing when ksl's BIO pair is full, and the handshake
  loop then waited for the peer instead of sending the rest. It now drives again after each drain that sent something.
- Ktor client: a request made right after a pooled HTTP/3 connection's QUIC transport ended (an idle timeout, a lost
  network, a close) no longer goes to that dead connection in the moment before its HTTP/3 session takes note of the
  end, nor when the transport ends between the connection's lookup and the moment the request is counted on it; it
  opens a new HTTP/3 connection instead of failing there and falling back to TCP. Found as the intermittent failure of
  `ClientMigrationTest.negative_noMigrationWithoutConfig`; pinned by
  `ClientPoolTest.negative_connectionWhoseTransportEndedIsNotReused` and
  `.negative_connectionWhoseTransportEndsBeforeItIsCountedIsNotUsed`.
- Ktor client: an HTTP/3 connection whose server sent GOAWAY no longer counts as one that can carry a WebSocket's
  Extended CONNECT (RFC 9114 section 5.2: no new requests on it; RFC 9220), so with `Preferred` a WebSocket is no longer
  sent to HTTP/3 on its strength (`ClientH3WebSocketTest.negative_goAwayConnectionDoesNotCountForExtendedConnect`).
- Ktor client engine: over HTTP/2 a response body that a request timeout or the caller's exception cut short failed
  with the stream's own `CancellationException` ("the call ended") instead of the call's cause
  (`HttpRequestTimeoutException`), as HTTP/1.1 and HTTP/3 already reported it. Found by the engine interop bench.
- Ktor server engine: over HTTP/1.1 the connection point's addresses came from a reverse DNS lookup made for every
  accepted connection on the JVM and Android (`remoteAddress` and `remoteHost` read `localhost` for 127.0.0.1); they
  are now the IP literals, as over HTTP/2 and HTTP/3, and no lookup is made. `remoteAddress` and `localAddress` are the
  literals in Ktor's Netty and CIO engines too; their `remoteHost` and `localHost` are names (a reverse lookup on
  first use), ours stay literals on every protocol, by decision. Found by the engine interop bench.
- Ktor server engine: over HTTP/1.1 on the JVM and Android the connection point wrote an IPv6 address as java.net
  does, `0:0:0:0:0:0:0:1`; it is now the RFC 5952 text (`::1`), as over HTTP/3. The deprecated `host` was a reverse DNS
  lookup of the local address there; it and the deprecated `port` are now `serverHost` and `serverPort`, as over HTTP/3,
  and `host` names its replacements as Ktor does ("Use localHost or serverHost instead"). The deprecated `port` thereby
  differs on purpose from Ktor's Netty and CIO engines, where it is the local port: one meaning on every protocol here.
  Without a Host field (HTTP/1.1) or `:authority` (HTTP/3), `serverHost` is the local address as a Host field writes it,
  an IPv6 literal in brackets and without its zone ID (`[::1]`, `[fe80::1]`: the `IP-literal` of RFC 3986 section 3.2.2,
  RFC 9110 section 7.2 `uri-host`, which has no zone since RFC 9844); it was the bare literal (a name over HTTP/1.1).
- HTTP/3, Ktor server engine: the connection point's addresses never call a resolver; on Kotlin/Native each one called
  `getaddrinfo`. An IPv6 zone ID is kept (`fe80::1%en0`, as java.net and Netty write it; it was dropped), and an
  address with an embedded IPv4 address under a well-known prefix is written in mixed notation on every platform (RFC
  5952 section 5: IPv4-mapped `::ffff:192.0.2.1`, IPv4-translated `::ffff:0:192.0.2.1`, IPv4-compatible `::192.0.2.1`);
  it was hexadecimal.
- Testing (`kuicksilver-testing`, not published): `MemoryNetwork` named an ephemeral-port socket after a reverse DNS
  lookup of its host on the JVM and Android (a lookup per bind; `localAddress` carried the name), and
  `Simulator.rebindClient` did the same to the client's address; both keep the literal now. Both compare addresses by
  their bytes, so two spellings of one IPv6 address (`::1`, `0:0:0:0:0:0:0:1`) are one address on Kotlin/Native too.
  Found when CI runners whose resolver names private addresses failed three tests.
- Ktor server engine: a graceful stop took 3 s longer while an HTTP/1.1 client over TLS kept its connection in a pool,
  reading nothing until its next request (OkHttp, the JDK's HttpClient), idle or just answered: after its own
  close_notify the server waited up to 3 s for the client's. A stopping server now closes without waiting for it (RFC
  8446 section 6.1 lets a closing side close its read side without the peer's close_notify). Found by the engine
  interop bench.
- TLS: `ksl_ctx_verify_chain`, which re-verifies a client's cached chain before it resumes (ADR-0011), now applies
  OpenSSL's security level as a handshake does; before, the re-verification was weaker than the handshake it stands for
  (a client's cached chains come from handshakes at the same level under the same trust, so no weaker chain could resume
  in practice). The client CA recheck of a server relies on it.
- TLS: a TCP server takes its identity (and client CA bundle) when the client's ClientHello arrives, not when the
  connection is accepted. Before, a connection accepted before a `TlsIdentity.Reloadable.reload` whose ClientHello came
  later (an HTTP server waits up to its request header timeout) was served the replaced certificate and key. The wait
  for the ClientHello counts toward `handshakeTimeout`.
- TLS: a TCP server that negotiated TLS 1.2 failed every resumed handshake (and every accepted handshake with pinned
  client certificates) with "ticket request failed": the explicit ticket request after the handshake is TLS 1.3 only. TLS 1.2
  keeps the ticket OpenSSL sends in the handshake.
- QUIC, CUBIC: HyStart++ ran in every slow start, the one after persistent congestion included, with the round state of the
  initial slow start; a rising RTT there entered Conservative Slow Start and could end slow start far below the ssthresh the
  loss had set (RFC 9406 section 4.3: "SHOULD use HyStart++ only for the initial slow start"). It now runs only while
  ssthresh is unset, and its exit sets cwnd_prior (RFC 9438 section 4.10).
- QUIC, BBR: the window grew on ACKs that came while the sender was application-limited (draft-ietf-ccwg-bbr-06 SetCwnd
  adds every ACK's delivered bytes). It now grows only on ACKs of a sender that used its window, as for NewReno and CUBIC
  (RFC 9002 section 7.8).
- QUIC: the NewReno and CUBIC pacing rate overflowed above a window of about 7.4 GB, and the pacer then held the next
  datagram for hours; the rate now saturates.
- QUIC: at the AEAD confidentiality limit with no key update possible, the CONNECTION_CLOSE and its repetitions were sealed
  with the exhausted key (RFC 9001 section 6.6: "MUST stop using those keys"). The connection now closes with
  AEAD_LIMIT_REACHED while 16 packets are left under the key, and nothing is sealed with it past the limit.
- QUIC: a Stateless Reset was looked for only among connections whose active path leads to the datagram's source; one from
  the server's preferred address under validation, or from an old address being revalidated, was dropped and the
  connection waited for its timeout (RFC 9000 section 10.3.1). Every path's peer address is a candidate now.
- QUIC: `QuicStream.priority` set from several threads at once could leave the scheduler on an older value than the
  property read, since each setter handed its own value to the loop and those hand-overs could run in another order.
  The loop now applies the property's current value.
- HTTP/2 PRIORITY_UPDATE (RFC 9218 section 7.1): a server now reads the frame with every check of section 7.1 (stream
  0 only, no prioritized stream 0, no push stream, idle prioritized streams plus active ones within our
  SETTINGS_MAX_CONCURRENT_STREAMS, each a PROTOCOL_ERROR connection error) and keeps the latest one for a stream not
  open yet (section 7); the Ktor server's `call.request.priorityUpdates` follows them over HTTP/2 and the response is
  rescheduled unless it set its own `Priority` field. The Ktor client's `HttpResponse.updatePriority` sends the frame
  over HTTP/2 (true) unless the server's SETTINGS left SETTINGS_NO_RFC7540_PRIORITIES at 0 (section 2.1.1). A client
  that receives the frame ends the connection with PROTOCOL_ERROR, as section 7.1 requires; before, both roles ignored
  it as an unknown frame type. A Priority Field Value above 4096 bytes is ENHANCE_YOUR_CALM (HTTP/3's ceiling for a
  control frame), and a change of the peer's SETTINGS_NO_RFC7540_PRIORITIES after its first SETTINGS is PROTOCOL_ERROR
  (section 2.1 allows it). Before the server's SETTINGS, and while it leaves the setting at 0, `updatePriority` also
  sends an RFC 7540 PRIORITY frame, and the request's own DATA always follows the new priority.
- HTTP/2 client (RFC 9218 section 2.1.1: "until the client receives the SETTINGS frame from the server, the client
  SHOULD send both the HTTP/2 priority signals and the signals of this prioritization scheme"): the client no longer
  sends SETTINGS_NO_RFC7540_PRIORITIES = 1, and its request HEADERS carry an RFC 7540 signal (dependency 0, not
  exclusive, weight 256, 220, 183, 147, 110, 74, 37 or 1 for urgency 0 to 7, Chromium's mapping) next to the `priority`
  field until the server's SETTINGS say SETTINGS_NO_RFC7540_PRIORITIES = 1. The request's own DATA is scheduled by its
  priority too.
- HTTP/2 (RFC 9218 section 10): the connection sent the DATA of its streams round-robin, whatever their priority, so a
  u=0 response got no precedence over a u=7 one and two default responses were interleaved instead of sent in stream
  order. DATA now goes by priority as on HTTP/3: urgency first, non-incremental streams of one urgency in ascending
  stream order, incremental ones sharing, the two kinds taking turns, and a CONNECT getting one frame in 16 whatever its
  urgency (section 10.1). When a more urgent stream's writer is about to hand over its next frame, the others wait for
  it for at most 2 ms. The Ktor server feeds it the request's `Priority` field merged with the response's (section 8,
  `call.response.priority`); a field that fails to parse is ignored.
- HTTP/2: a HEADERS frame (opening a stream, or on an open one, as trailers) or a PRIORITY frame whose stream depended
  on itself was reset with PROTOCOL_ERROR even after the peer sent SETTINGS_NO_RFC7540_PRIORITIES = 1, when RFC 9218
  section 2.1 says such a server "MUST ignore HTTP/2 priority signals". The RFC 7540 self-dependency check now applies
  only to peers that did not send the setting, in all three places.
- HTTP/2 (RFC 9113 section 6.5.3, "MUST immediately emit"): the acknowledgement of a SETTINGS that shrank
  SETTINGS_INITIAL_WINDOW_SIZE waited behind the DATA already taken from the larger window, which went in priority
  order: it waited as long as more urgent streams, or an earlier non-incremental stream of the same urgency, kept
  sending (with several busy streams it was never sent, and a peer with a SETTINGS timeout ended the connection), and
  later SETTINGS waited behind it. Every acknowledgement now goes at once; DATA queued but not written gives its stream
  window back (a SETTINGS does not touch the connection window) and is charged again against the new window when it goes
  (RFC 9113 section 6.9.2), in parts when less is available. While it waits for a window it holds no connection window,
  which the other streams use meanwhile. A WINDOW_UPDATE that takes a window above 2^31 - 1 counting DATA charged but
  not written is now a FLOW_CONTROL_ERROR too, as is such a SETTINGS_INITIAL_WINDOW_SIZE.
- HTTP/2 (RFC 9113 section 6.9.2): a stream we had finished sending on (half-closed (local)) was reset with
  FLOW_CONTROL_ERROR when the peer, after lowering SETTINGS_INITIAL_WINDOW_SIZE, credited it up to 2^31 - 1 by its own
  count, as nghttp2 may: such a stream has no active window, so the SETTINGS change skipped it while its WINDOW_UPDATEs
  still counted. They are now ignored, and the response still arriving on it is no longer cut.
- HTTP/2 (RFC 7541 section 6.3, RFC 9113 section 4.3.1): a larger SETTINGS_HEADER_TABLE_SIZE from the peer was used
  by our HPACK encoder before our acknowledgement of it was written when that acknowledgement waited behind DATA, so a
  field block sent in between could start with a table size update above the peer's acknowledged limit (a
  COMPRESSION_ERROR at the peer). The value now applies with the acknowledgement, which goes first. A SETTINGS frame
  carrying several values is signalled with its smallest and then its last value (RFC 7541 section 4.2), as nghttp2
  requires. Client and server alike.
- HTTP/3 client: `Http3Request.priority` now replaces a `priority` field among the request's headers. The header went
  out while the explicit priority scheduled the stream, so the server and the client used different priorities.
- HTTP/3 (RFC 8941 section 4.2): a `priority` field that fails to parse now counts as absent wherever its presence
  mattered. A CONNECT carrying one was not scheduled as a tunnel (on either side), and a server response carrying one
  stopped the client's later PRIORITY_UPDATEs from rescheduling it, as if the server had chosen a priority.
- HTTP/3 server: a PRIORITY_UPDATE whose payload was longer than 256 bytes was dropped before any check, so one naming
  a non-request stream or a stream beyond our limit did not close the connection with H3_ID_ERROR (RFC 9218 section
  7.2: "MUST be treated as a connection error of type H3_ID_ERROR"), and a valid long one (extension parameters) was
  lost. Every PRIORITY_UPDATE within the 4096-byte ceiling of control frames is now checked and applied.
- Ktor client: `Alt-Svc: clear, h3=":443"` (or `clear` in any list element, as when an intermediary folds two field lines)
  stored the alternative; RFC 7838 section 3: a value "containing the special value "clear"" invalidates all alternatives
  of the origin, "including those specified in the same response". Any element that is exactly `clear` clears now.
- Ktor client: an alt-authority port with a sign (`h3=":+443"`) was taken as 443; RFC 3986's `port = *DIGIT` (RFC 7838
  section 3) makes it malformed, and only digits are taken now, in headers and in stored records.
- Ktor client: `FileAltSvcStore` checked only the port range and the expiry of the records it loads, so a file written by
  an older version, edited by hand or by another program could bring in what the header path refuses (a local
  destination, a host that is no connection target, text for the diagnostics log line). Every field is checked again on
  load (origin form, protocol token, host and protocol of at most 255 characters, ports, expiry, persist flag), at most
  the first 8 MiB of a file are read (a full store takes less), and the engine
  checks every entry it is about to use as it checks a header's, whatever the store.
- Docs: the Alt-Svc rules said a 421 removes the origin's alternatives (a 421 from the origin changes nothing; one from
  the alternative removes that alternative only), the threat model cited a test that does not exist
  (`status421RemovesEntry`), the RFC 7838 cache-bounds row cited section 9.4 (now a row of its own), and the server's
  `Alt-Svc` was described as HTTP/1.1 only.
- HTTP/3 client: `Http3Response.cancel(code)` and a client `Http3Stream`'s `reset`/`stopSending` sent H3_REQUEST_REJECTED
  when the application passed it, a code clients MUST NOT use (RFC 9114 section 4.1.1: it tells that the server did not
  process the request). It now goes out as H3_REQUEST_CANCELLED.
- HTTP/3 client over 0-RTT (RFC 9114 section 7.2.4.2): the client now stores the server's SETTINGS with its session
  tickets ("Clients SHOULD store the settings") and complies with them in 0-RTT until the new connection's SETTINGS
  arrive (a stored SETTINGS_MAX_FIELD_SECTION_SIZE bounds the early requests). When the server accepted 0-RTT and then
  sends SETTINGS that lower a stored value, change a non-zero SETTINGS_QPACK_MAX_TABLE_CAPACITY or omit a value stored
  as non-default, the connection ends with H3_SETTINGS_ERROR. Before, the client stored nothing and used the defaults.
  A ticket whose `remembered` bytes the application replaced with its own is left as it is.
- HTTP/3 server: a response abandoned because a response field or its trailers were refused (or its head could not be
  written) was reset with H3_INTERNAL_ERROR; RFC 9114 section 4.1.1 says a server that abandons a response after partial
  processing SHOULD use H3_REQUEST_CANCELLED, which it now does, as for a failed body.
- HTTP/3 client: a response with a field value longer than the decoder takes was reset with H3_EXCESSIVE_LOAD, and one
  whose string length did not fit a 62-bit integer ended the whole connection; RFC 9204 section 7.4 makes "a value
  larger than it is able to decode" a stream error of type QPACK_DECOMPRESSION_FAILED. Both are now that stream error.
  A server still answers such a request with 431 (RFC 9114 section 4.2.2), and now stops it with
  QPACK_DECOMPRESSION_FAILED instead of H3_EXCESSIVE_LOAD.
- HTTP/3 with the QPACK dynamic table: a field section that waited for inserts had been read off its stream whole first,
  so its bytes left the flow-control window and the peer got the credit back (RFC 9204 section 2.2.1: SHOULD remain in
  the window). With blocked streams allowed, request streams are now read without read-ahead and a section's prefix
  first; a section that needs inserts waits there, its other bytes left in the transport.
- HTTP/3 with the QPACK dynamic table (`qpack { enableDynamicTable() }`): the encoder wrote insert instructions whatever the
  encoder stream's flow-control credit, under its lock (RFC 9204 section 2.1.3: SHOULD NOT), so a peer that granted
  the stream no credit could leave every field section waiting behind instructions it would not take. An insert is now
  made only when the encoder stream has the credit for the whole instruction; the field goes as a literal otherwise.
- HTTP/3 client: `Http3Connection.request()` with a `protocol` (Extended CONNECT) sent `:protocol` without waiting for
  the server's SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 9220 section 3, RFC 8441 section 4), although its documentation
  promised that a request the server must refuse fails locally. It now waits for the server's SETTINGS and throws
  IllegalArgumentException unless they enable Extended CONNECT; `connect()` behaves as before.
- HTTP/3: a response `content-length` was not checked before it went out (`respond(200, content-length: abc)` or two
  conflicting values passed, and our own client then took the response for malformed), and neither a response nor a
  request body was held to its `content-length`. A malformed value now fails `respond` with IllegalArgumentException,
  and content that does not match the declared length (more, or less at the end) is never sent as a complete message:
  the stream is reset with H3_REQUEST_CANCELLED (RFC 9114 sections 4.1.1, 4.1.2) and the writer or the request fails
  with an IOException. HTTP/2 already did this for responses. A request without a body (or with trailers only) and a
  non-zero `content-length` fails with IllegalArgumentException before a stream is opened.
- HTTP/3: a 204 from the Ktor server engine went out with the content's Content-Length, and Ktor's `Content-Length: 0`
  went out on a 304 (RFC 9110 section 8.6); the engine now drops both, as over HTTP/1.1 and HTTP/2, and drops it from the
  2xx of a WebSocket CONNECT. `Http3ServerRequest.sendInformational`, `respond` and `acceptConnect` refuse
  `content-length` on a 1xx, a 204 and a 2xx to CONNECT (section 9.3.6) with IllegalArgumentException.
- Ktor server over HTTP/3: a request with `Expect: 100-continue` never got its interim 100 (RFC 9110 section 10.1.1:
  MUST), so a client that held its content until then waited for its own timeout (curl: 1 s), or for good. As over
  HTTP/1.1 and HTTP/2, the 100 now goes out as the call is dispatched, and another expectation is answered 417.
- HTTP/3: a HEADERS frame after the trailers whose declared length was above the field section cap was a stream error
  (H3_EXCESSIVE_LOAD: a 431 on the server, `FieldSectionTooLarge` on the client) instead of the connection error
  H3_FRAME_UNEXPECTED that RFC 9114 section 4.1 requires for any frame after the trailers. A smaller one already was.
- HTTP/2 and HTTP/3 servers: a request whose `:scheme` was no URI scheme (`ht tp`, `1http`, `http:`) was accepted;
  only control characters were refused. `:scheme` is the scheme portion of the target URI (RFC 9113 section 8.3.1,
  RFC 9114 section 4.3.1), so a value outside RFC 3986 section 3.1's syntax now makes the request malformed. The shared
  field vectors carry the cases.
- HTTP/2 client (internal `H2ClientConnection.open`): a request with `:protocol` (Extended CONNECT) went out whether or
  not the server had sent SETTINGS_ENABLE_CONNECT_PROTOCOL = 1 (RFC 8441 section 4). It now fails locally with
  IllegalArgumentException until the server enabled it. The Ktor engine never sends `:protocol` over HTTP/2.
- HTTP/2 client: requests whose HEADERS were still queued when the server's GOAWAY arrived were written afterwards
  when their stream ID was not above the GOAWAY's last stream (a graceful GOAWAY names 2^31 - 1), opening streams after
  the GOAWAY (RFC 9113 section 6.8: MUST NOT). They are now dropped unwritten and fail as not processed, so the engine
  sends them on another connection.
- HTTP/2: an invalid connection preface whose first frame the decoder refused (an HTTP/1.1 answer, whose "HTT" reads
  as a frame length above the limit, or a PING of 7 bytes) ended the connection with FRAME_SIZE_ERROR; RFC 9113 section
  3.4 makes any invalid preface a PROTOCOL_ERROR. Only a malformed SETTINGS frame keeps FRAME_SIZE_ERROR (section 6.5).
- HTTP/2 server: response heads and trailers were never checked before they were sent, and HPACK wrote a character
  above U+00FF as its low byte: a value with U+010D, U+010A or U+0100 (`call.response.header("X-Name", "č")`) went out
  with a CR, LF or NUL inside, a name with DEL or a byte above 0x7F passed, and `HttpStatusCode(42, …)` went out as
  `:status 42` (RFC 9113 sections 8.2.1, 8.3.2). Such a section is now refused: the stream is reset with INTERNAL_ERROR
  and the call fails with IllegalArgumentException; connection-specific fields, `te` and 101 are refused the same way.
  HPACK and QPACK refuse a character above U+00FF instead of truncating it.
- HTTP/2 server: trailers that arrived on a stream whose handler had already answered and released it (its response
  still being written to a client that does not read) were taken for a new request: a field section with request
  pseudo-header fields started a handler, outside `maxConcurrentStreams` (RFC 9113 sections 8.1, 5.1.2). Only the field
  section that opens a stream is a request now; such trailers are dropped.
- Ktor server, WebSockets over HTTP/3 (RFC 9220): a call cancelled while its upgrade ran skipped the end of the CONNECT
  stream: the flush of our side threw the cancellation before the client's direction was stopped, so that direction
  stayed open and the exchange counted as running until the connection ended. A cancelled call now aborts both
  directions with `H3_REQUEST_CANCELLED`, STOP_SENDING first and then RESET_STREAM (RFC 9220 section 3: "RST exceptions
  are represented with a stream error ... of type H3_REQUEST_CANCELLED"; RFC 9114 section 4.1.1), instead of ending the
  stream with a FIN; an orderly end still stops an unread client direction with `H3_NO_ERROR`.
- HTTP/3: trailers could be sent on an established CONNECT tunnel, by a server through `finish(trailers)` after a 2xx to
  CONNECT and by a client through `request()` with a CONNECT and `trailers`; RFC 9114 section 4.4 allows only DATA once
  the CONNECT completed, and the peer closed the whole connection with `H3_FRAME_UNEXPECTED`. `finish(trailers)` on a
  tunnel now throws IllegalArgumentException before anything is sent (`finish()` still ends it), and a CONNECT with
  `trailers` is refused before a stream is opened.
- HTTP/3: `:protocol` was neither checked as a token nor matched in one way: an empty or non-token value went out from
  the client and was accepted by the server (RFC 8441 section 4: a name from the HTTP Upgrade Token Registry), and
  `WebSocket` or `WebTransport-H3` were refused by the Ktor engine (501) or not taken for WebTransport, while the
  library took `WebSocket` for a WebSocket. Such a value is now malformed on receipt (`H3_MESSAGE_ERROR`; HTTP/2's codec
  checks it the same way) and refused with IllegalArgumentException before it is sent, and protocol names match in any
  case (RFC 9110 section 7.8, SHOULD).
- HTTP/3 server: a `capsule-protocol` field went out in any response; RFC 9297 section 3.4 keeps it out of responses
  other than 2xx (and 101). `respond` and `sendInformational` now refuse it there with IllegalArgumentException, as any
  other invalid response field.
- Ktor server, WebSockets over HTTP/3: a route other than `webSocket` (a `get` on the same path) that answered the
  WebSocket CONNECT with a 2xx opened a tunnel nobody accepted (RFC 9110 section 9.3.6): a streamed response reached the
  client as an open WebSocket, one with `content-length` reset the stream. Such a 2xx is now answered 501, as an
  unsupported protocol is (RFC 9220 section 3), the way a WebTransport CONNECT already was. For both, and for the 400
  that answers a WebTransport or WebSocket CONNECT the client could not make, `call.response.status()` now reports the
  status that went out (before, the route's 200 or the upgrade's 101); an accepted upgrade still reports 101, Ktor's
  model of the switch, which HTTP/3 carries as a 2xx. The same holds on HTTP/1.1 for the 501 that replaces a 2xx to
  CONNECT and on HTTP/2 for the 501 that answers an upgrade (before, 200 and 101).
- Ktor server: `webSockets { overHttp3 = false }` did not turn WebSockets over HTTP/3 off when `http3 { webTransport { enabled = true } }`
  advertised Extended CONNECT: a WebSocket CONNECT still reached the `webSocket {}` routes. It is now answered 501.
- HTTP/3: a reserved (GREASE) frame type on the peer's control stream spent a glitch token, while on a request stream it
  costs nothing. RFC 9114 sections 7.2.8 and 9 have reserved types ignored, and peers are meant to send them; a peer
  that greased its control stream often could have its connection closed with H3_EXCESSIVE_LOAD. They are now free on
  the control stream too; other unknown frame types still spend a token each.
- HTTP/3 client (`Http3Connection.request`): when the request's trailers were refused (above the server's
  SETTINGS_MAX_FIELD_SECTION_SIZE) after the response had begun, the response was abandoned without a QPACK Stream
  Cancellation (RFC 9204 section 4.4.2). Response trailers blocked on the dynamic table at that moment kept their
  blocked-stream slot for the connection's life; with `qpack { enableDynamicTable() }`, 16 such requests made the next
  legitimately blocked section end the connection with QPACK_DECOMPRESSION_FAILED. The stream is now cancelled once the
  response's reader stopped, as it is for `cancel()`. The Ktor engine was not affected.
- HTTP/3 server: when request trailers above `maxFieldSectionSize` arrived while the application called `respond()`,
  both could answer: the runtime's 431 and the application's response went out as two final responses on one stream (a
  malformed response, to the client that sent the oversized trailers). The response is now taken on the connection's
  dispatcher by whichever comes first; a `respond()` after the 431 fails with `Http3Exception.FieldSectionTooLarge`, as
  the request's trailers do.
- HTTP/3 server: a request that came in 0-RTT and was answered 425 under `Http3EarlyDataPolicy.Reject425`, or was held
  for a handshake that then failed, stayed registered until the connection ended: its stream, its PRIORITY_UPDATE
  routing and, for an Extended CONNECT, its datagram channel. It is now forgotten when it is answered or dropped.
- HTTP/3 WebTransport: every session stayed reachable until its QUIC connection closed (a handler on the connection's
  end held it, with its CONNECT stream and request). A client that opens and closes sessions one after another on one
  connection to a server with WebTransport on grew the server's memory by about 10 KB per session for as long as it kept
  the connection open. The handler is now removed when the session ends.
- HTTP/2: with `Http2Settings.maxFrameSize` raised above its 16 KiB default, the frame decoder allocated a frame's whole
  declared payload as soon as its 9-byte header arrived, so a peer could hold up to 16 MiB per connection by declaring a
  large frame and sending nothing more. The payload buffer now starts at 16 KiB at most and grows with the bytes that
  arrive.
- HTTP/2 client: a connection whose protocol was over (after GOAWAY its last stream ended, or a connection error) kept
  its socket and its place under `maxConnectionsPerRoute` until the engine closed when the server had stopped reading
  while our writer waited on the socket: nothing bounded the writing of what was left (with the default `pingInterval`,
  no PING notices it). The transport is now closed hard 2 s after the connection's end when the writer has not finished
  by then, as it already was for a connection whose PING went unanswered.
- HTTP/2 server: a request whose field section was above `http2Settings { maxFieldSectionSize }` (answered 431, RFC 9113 section 8.2) took
  the whole connection down, or failed an unrelated call, when its stream could no longer send by the time the request
  was handled: the client reset the stream in the same read, a later error in that read closed it, or the client's own
  SETTINGS_MAX_HEADER_LIST_SIZE was too small for the 431 head. The 431 threw out of the event dispatch: on the reader
  the connection ended with GOAWAY INTERNAL_ERROR; on an application thread that happened to dispatch, its call failed,
  and inside a stream's `release` that stream and the 431 stream both kept their slot under `maxConcurrentStreams`
  until the connection ended. Nothing is answered on a stream that ended, a 431 head the client cannot take resets the
  stream with CANCEL, and the stream is always released.
- QUIC: a packet carrying a PATH_CHALLENGE on the active path is acknowledged at once, so a non-probing packet
  answers it (RFC 9000 section 9.3.3 SHOULD) also when our own PATH_CHALLENGE on that path sends the PATH_RESPONSE in a
  probing-only packet; the ACK used to wait for `max_ack_delay` then.
- QUIC, ECN: a move of a path's peer address to another IP during the handshake started congestion control, RTT and
  DPLPMTUD over but kept the old address's ECN validation; it now starts over too (RFC 9000 section 13.4.2: per network
  path), and losses and acknowledgments of packets sent to the old address no longer count toward it. The one-congestion-event-per-recovery-period rule for CE reports was kept for the whole connection, so a CE
  report on a second path in the first path's recovery period was ignored; it is now per path, as each path has its
  own controller. A CE increase in ECN counts that fail validation is no longer acted on. The core no longer keeps a
  recovery start of its own for CE reports: it set one on every report even when the controller ignored it, so after a
  loss had started recovery, or after persistent congestion, a CE report for a packet sent later was dropped and NewReno
  and CUBIC never reduced (RFC 9002 section 7.3.2 and appendix B.6: losses and CE share one recovery period). Every
  valid CE report now reaches the path's controller, which decides; a custom `CongestionController` gets every report
  and applies its own recovery period, as for `onLoss`. `ConnectionStats.ecnCeEvents` counts only the reports NewReno
  or CUBIC took as a new congestion event (every report with other controllers).
- QUIC client: a migration (`migrate`, `addPath`) from a new socket while the server's preferred address was still
  being validated closed that validation for good. The preferred address is now validated again from the new socket,
  concurrently with the original address (RFC 9000 section 9.6.3 SHOULD); when it succeeds the application's new path
  takes it and the validation of the original address ends ("MUST abandon validation of the original address and
  migrate to using the server's preferred address"). A migration on the same socket still replaces the probe.
- QUIC: every PATH_CHALLENGE is now answered (RFC 9000 section 8.2.2 MUST). A fourth challenge waiting at once was
  dropped; it is now queued, past three waiting each costs a glitch token as before, and past 1024 waiting (glitch
  protection off) the connection closes with PROTOCOL_VIOLATION. A server on a wildcard socket with several addresses
  answered a challenge that reached another of its addresses from the path's own address; the PATH_RESPONSE now leaves
  from the address the challenge reached ("on the network path where the PATH_CHALLENGE was received"), in a datagram
  of its own carrying a connection ID of the client's that no path used (section 9.5), or is dropped when the client
  gave none to spare or the retirement backlog has no room to retire it afterwards.
- QUIC: path validation gave up after max(3 PTO, 6 times the initial RTT), 2 s with the default 333 ms, where RFC 9000
  section 8.2.4 recommends three times the larger of the current PTO and the new path's PTO computed from the initial
  RTT (3 times the initial RTT plus the peer's `max_ack_delay` once confirmed), 3.07 s. A client moving to a path with a
  long first round trip (a cellular link) was abandoned early. The same timeout bounds the wait for a spare connection
  ID before a probe and the undoing of a move during the handshake.
- QUIC server: a client's first Initial carrying another server's address validation token (one behind the same name)
  whose first byte happens to be the Retry token type was refused with a stateless INVALID_TOKEN close. A Retry-type
  token that does not open under our keys is now treated as absent (RFC 9000 section 8.1.3) unless the Initial's
  Destination Connection ID is in our format, which marks an answer to our Retry (a token whose key is gone after a
  restart, or damaged): that one still gets INVALID_TOKEN (section 8.1.2), never a second Retry. Retry tokens now carry the client address and version they are bound to inside the encrypted
  part instead of the associated data, so a token of ours presented from another address or for another version still
  opens and gets INVALID_TOKEN (section 8.1.2), as does an expired one or one under another Destination Connection ID.
- QUIC: short-header packets are now padded to at least 22 bytes more than the connection's own connection ID length
  (RFC 9000 section 10.3 SHOULD), so the peer's Stateless Reset sent in reply, one byte shorter, still looks like a
  packet to us. PING-only packets were 29 bytes with 8-byte IDs, and ACK-only packets about 30 with 20-byte IDs or a
  peer using short ones. An ACK-only packet grows by longer variable-length integers in its ACK frame instead (section
  16), so it stays out of flight (RFC 9002 section 2 counts a packet with PADDING as in flight). A client whose 0-RTT was
  rejected now closes the connection with PROTOCOL_VIOLATION when the server acknowledges one of its 0-RTT packets
  (RFC 9001 section 4.6.2 SHOULD); such acknowledgments used to be processed.
- QUIC client, 0-RTT with `resetStreamAt`: the server's new `reset_stream_at` transport parameter took effect when its
  EncryptedExtensions arrived, while 0-RTT could still be sent (the server's Finished not yet received), so a
  `resetAt` on an early stream could put RESET_STREAM_AT in a 0-RTT packet although the ticket's parameters did not offer
  it. 0-RTT now uses only the remembered offer, and the new one applies from 1-RTT on (RFC 9000 section 7.4.1).
- QUIC: a connection in the closing state (after our CONNECTION_CLOSE) still processed every frame the peer sent:
  STREAM data was buffered and charged to flow control, NEW_CONNECTION_ID and RETIRE_CONNECTION_ID changed the
  connection IDs, PATH_CHALLENGEs were answered and events followed the `Closed` one. RFC 9000 section 10.2.1 keeps
  only what is needed to answer with CONNECTION_CLOSE: a packet is now authenticated and searched for the peer's
  CONNECTION_CLOSE (section 10.2.2, draining); nothing else in it is acted on but, on a client, a NEW_TOKEN for the
  token store. The peer's CONNECTION_CLOSE in the
  closing state no longer replaces our reason in `ConnectionCore.closedReason` nor raises a second `Closed` event.
- QUIC: after the handshake, every CRYPTO byte received counted toward a 64 KiB budget that never refilled,
  retransmissions included, so a long-lived client connection to a server that resends or reissues NewSessionTickets
  was closed with CRYPTO_BUFFER_EXCEEDED. The limit is now on bytes buffered that TLS has not read (RFC 9000 section
  7.5: the error is for an endpoint "unable to buffer all data in a CRYPTO frame"). Every RESET_STREAM raised a
  `ConnectionEvent.StreamReset`, copies and resets after all the data was read too; the event now comes once, when the
  receive half moves to Reset Recvd.
- QUIC: connection IDs. A peer that retired every connection ID it was given got a replacement for each at once, so
  each 2-byte RETIRE_CONNECTION_ID made the endpoint draw a new ID (with QUIC-LB, a nonce of a space every endpoint of
  the process that uses the key shares). A retirement is now replaced at once while at most twice the IDs the connection
  keeps issued were retired within the last 3 PTO; past that it costs a glitch token and its replacement is issued when
  an earlier retired ID stops routing (RFC 9000 section 5.1.1 sets no time for it). The periodic rotation of the peer's
  ID (every 10,000 packets) threw CONNECTION_ID_LIMIT_ERROR out of `poll` when 32 of our retirements were unacknowledged;
  it now waits. The backlog of unacknowledged retirements is at least twice `activeConnectionIdLimit` (it was fixed at
  32, so a limit above 16 let an honest peer's rotation close the connection; section 5.1.2). A new connection ID,
  client or server, is never one the endpoint loop already routes or one of the connection's own live or retired IDs:
  `ConnectionIdRegistry.add` kept the earlier owner of a colliding ID, so the new connection advertised an ID (and its
  stateless reset token) that routed to another connection (sections 10.3.2, 19.15). With the default 8-byte IDs the
  chance was small; with `connectionIdLength = 4` (16 random bits) a collision was likely after a few hundred IDs. When
  16 draws all collide, a server drops the Initial, a NEW_CONNECTION_ID waits, and `connect` fails with
  `QuicException.ConnectionLost.Internal`.
- QUIC server: removing a connection walked every slot of the endpoint's connection ID table, and the table never shrank.
  An Initial that does not decrypt creates a connection and removes it at once, so each forged 1200-byte Initial from any
  address cost a walk over the IDs of every connection on the loop (and over the slots a past peak left behind). A removal
  now visits only the connection's own IDs, and the table halves once at most an eighth of it is in use.
- QUIC: a client ignores a server's preferred_address IPv6 entry that holds an IPv4-mapped address (`::ffff:0:0/96`, RFC
  4291 section 2.5.5.2), as it does an all-zero one; before, the JVM read it as an IPv4 address (and probed it on an IPv6
  path) while Kotlin/Native kept it as IPv6, and encoding such parameters again failed (found by the
  `quic.transportParameters` fuzz target; only our own parameters are encoded, so a peer could not trigger the failure).
  `PreferredAddress` now refuses such an address as its `ipv6` on every platform: the JVM already did (it reads it as
  IPv4), while a Kotlin/Native server advertised it.
- HTTP/2: our own GOAWAY was queued past the control-frame bound (`floodLimits { maxControlFramesQueued }`, CVE-2019-9512
  and CVE-2019-9515), so a connection whose peer left that many frames unread held one more; on a full queue the
  connection now ends with ENHANCE_YOUR_CALM instead, as for any other control frame (found by the `http2.connectionServer`
  fuzz target; only our application or the graceful close queues a GOAWAY, so a peer could add at most one frame).
QUIC loss recovery and congestion control (RFC 9002 review):

- A PTO probe owed in a packet number space that was then discarded (a server's Initial probe held back by its
  anti-amplification budget, then the client's Handshake packet) stayed owed for ever, and every later datagram was sent
  as a probe, outside the congestion window, for the rest of the connection (RFC 9002 section 7). Discarding a space or
  accepting a Retry now drops its probe, and only a probe owed in a live space with keys exempts a datagram.
- A client whose only ack-eliciting packets in flight were 0-RTT, after the server acknowledged its Initial, armed no PTO
  (the Application space arms none before confirmation), so a lost server Handshake flight stalled the handshake until
  its timeout. The anti-deadlock PTO of RFC 9002 section 6.2.2.1 now counts Application packets only once the handshake
  is confirmed.
- With one byte of room in the congestion window a full datagram still went out, taking bytes in flight up to one MTU
  above the window (RFC 9002 section 7). A datagram now goes only while its largest possible size fits.
- DPLPMTUD probes bypassed the congestion window and the pacer and never counted in bytes in flight. They now count in
  flight and wait for room ("PMTU probes consume congestion window", RFC 9000 section 14.4); a lost probe leaves flight
  without a congestion event, as before.
- NewReno and CUBIC were neither paced nor burst-limited below 1 ms of smoothed RTT, so a whole window could leave back
  to back, and their 10-datagram send quantum exceeded the initial window above 1472-byte datagrams (RFC 9002 section
  7.7). They are now paced at every RTT, in bursts of at most the initial window.
- The pacer could hold back a PTO probe when its bucket was empty (RFC 9002 section 7.5: probes are not blocked by the
  congestion controller).
- An ACK in a packet held for its keys was sampled when the packet was finally processed, so the RTT included the wait
  (RFC 9002 section 5.3). It is now sampled from the packet's arrival.
- Persistent congestion was broken only by an acknowledged packet of the same packet number space, and the time of the
  first RTT sample was per connection, so after a migration the old path's sample counted for the new path's packets
  (RFC 9002 section 7.6.2). Acknowledgements in every space now count during the handshake, and each path waits for its
  own first sample.
- BBR kept the bytes in flight plus one datagram on persistent congestion; it now collapses to its minimum window of 4
  datagrams, as RFC 9002 section 7.6.2 requires of every controller.
- A PTO in the Initial or Handshake space did not probe Application data in flight (a client's first 1-RTT data behind
  its Finished, or 0-RTT data); it now does (RFC 9002 section 6.2.4).
- The window grew with up to three datagrams of it unused, or with just over half of it in flight in slow start
  (quic-go's margins). It now grows only when the window had no room for another datagram before the ACK frame, or when
  the sender still had data at the end of its last send, held back by the pacer, the window or a burst limit (RFC 9002
  section 7.8). A sender that runs out of data or flow-control credit with room in the window no longer grows it.
- NewReno and CUBIC recompute the initial window when the datagram size changes: a window still at its initial value
  shrinks with a smaller size; a larger size never raises it (RFC 9002 section 7.2, RFC 8899 section 3).
- BBR's bursts (its send quantum, up to 64 KiB) exceeded the initial window above about 15 MB/s (RFC 9002 section 7.7);
  the burst is now capped at the initial window. Over loopback (`UdpThroughputBenchmark`, JVM) BBR moves 208-214 MiB/s
  instead of 225-231, as CUBIC does.
- A window smaller than the MTU (a window that collapsed before DPLPMTUD raised the MTU to a jumbo size) sent nothing
  any more; a datagram is now cut to the room left when that is at least 1200 bytes.
- Persistent congestion of another path's lost packets was judged with the active path's RTT; it now uses that path's
  own estimate. A probe owed for rejected 0-RTT stayed owed and let one datagram pass the window; Application data
  waiting for its keys during the handshake let the window grow.
- Bytes of a discarded space or of rejected 0-RTT were taken from the active path's congestion controller, whichever
  controller had counted them. The PTO backoff wrapped after 31 unanswered PTOs (possible only with both idle timeouts
  disabled): the timer fired at once, then restarted; it now stops doubling at 2^30.
- TCP (JVM, Android, Kotlin/Native): a connection reset that a write took was read as an orderly end, so a response
  body delimited by the connection's close (RFC 9112 section 6.3 item 8) could pass cut for complete (section 8) on
  plain HTTP/1.1. On Linux, Android included, a socket's pending error goes to the first system call that looks at it
  and is then cleared: a send that ran between the arrival of the peer's reset and the next receive failed with
  ECONNRESET, and the receive then returned the end of the stream. The read side now fails with the send's failure when
  it reads an end after a send failed (waiting for a send under way), instead of ending; an orderly close and a failed
  application stream are not recorded as the send's failure. On Kotlin/Native a failed send failed the read side with a
  CancellationException rather than the send's error. TLS already treated such an end as a truncation (no
  `close_notify`).
- Ktor client and server, HTTP/1.1 and HTTP/2 over TCP and TLS: bytes received before the connection failed were lost
  when the application had not read them yet: ktor-io's channel drops what it holds once it fails. A response the server
  sent completely before resetting the connection (a 413 or 401 to an upload it stopped reading, whose close over unread
  data the kernel answers with a reset, RFC 9112 section 9.6) failed the call instead of reaching it. The engines now
  read their connections through a channel that hands out everything received, then fails (a reset, a receive error, a
  failed send, an abort, a failed TLS session); TLS's raw input reads the same way, so an alert received before a reset
  is not lost either. A socket's read channel opened with ktor's `openReadChannel` fails at once, as before.
- TCP (JVM, Android, Kotlin/Native): a socket's own `close()` or `abort()` ended its read side differently by platform:
  the JVM and Android cancelled the read channel (a reader got a CancellationException, which a coroutine takes for its
  own cancellation), Kotlin/Native ended it as if the peer had closed. Both now fail it with an IOException, "Socket
  closed" after a close and "The connection was aborted" after an abort ("The connection was reset" after a reset that
  a failed application stream caused on Kotlin/Native). When the socket's job is cancelled under the read loop, the
  read side fails with that cancellation instead: the JVM and Android cancel the channel with it, Kotlin/Native fails a
  channel opened by the engines with a failure that wraps it. A cause the reader set by cancelling its channel itself
  (a socket timeout) stays the one the channel reports after the socket closes.
- JVM and Android TCP: the read loop is now Kuicksilver's own, as the write loop already was (ktor's reader is no longer
  used); it reads into the application's channel directly, as ktor's did.
- HTTP/2: a request or response body started before the peer's SETTINGS arrived could be reset with
  FLOW_CONTROL_ERROR when those SETTINGS shrank SETTINGS_INITIAL_WINDOW_SIZE (a client uploading to a server with a
  16 KiB stream window). A DATA frame taken from the larger window but not yet written went out after the SETTINGS
  acknowledgement, and the peer counts what follows the acknowledgement against the smaller window (RFC 9113 sections
  6.5.3, 6.9.2). Such frames are now charged again against the smaller window (see the SETTINGS acknowledgement
  entry above).
- Ktor server: a response whose content is a channel that failed (`call.respond(channel)`, `ReadChannelContent`; a proxy
  relaying an upstream body that was cut) went out as complete over HTTP/1.1 and HTTP/3 when the failure was recorded
  before the engine read the channel, or while it waited for the client: ktor-io's `copyTo`, under Ktor's
  `respondFromChannel`, stops on a channel failed with a cause as at its end, without throwing. The response then ended
  with the last chunk (RFC 9112 section 7.1), with a FIN after a body delimited by the close (section 8), or with a FIN on
  HTTP/3 (RFC 9114 section 4.1), and the client took the cut body for the whole one. The failure now cuts the response
  short: the HTTP/1.1 connection is reset without the last chunk and carries no later response; the HTTP/3 stream is
  reset with `H3_REQUEST_CANCELLED` (section 4.1.1), as it now is for any response body the application abandons (it was
  `H3_INTERNAL_ERROR`). A channel cancelled with a `CancellationException` (a cancelled upstream call or `writer {}`) is a
  failure too: on HTTP/1.1 it ended a close-delimited response with a FIN, on HTTP/3 it left the stream with neither a FIN
  nor a reset. A channel that fails after all its Content-Length bytes leaves the response complete, and an HTTP/3 HEAD,
  204 or 304 no longer reads the channel. HTTP/2 already reset the stream. Likewise an HTTP/1.1 request body the
  connection cut short (the client closed or reset it mid-upload) now fails the handler's `readAvailable` with the cause
  instead of answering -1 as at a complete body, as the HTTP/2 and HTTP/3 request bodies already did. On HTTP/1.1 the
  engine cuts a failed chunked response itself before the call ends: the chunk encoder's cut, resumed on
  `Dispatchers.Unconfined`, came after the end of the call when the content failed inside another unconfined resumption,
  and the response then ended cleanly without its last chunk, a pipelined response following it on the connection.
- Ktor engines, TLS over TCP: a failed handshake closed the socket right after its alert and FIN, while the peer might
  still be sending (a TLS 1.3 client sends its request right after its Finished, before it learns that a server that
  requires a client certificate refuses it). Those bytes met a reset, which on Windows erases the alert from the peer's
  receive buffer: the client saw "An established connection was aborted" instead of `certificate_required`. The close is
  now staged as RFC 9112 section 9.6 describes: after the alert and the FIN, what the peer sends is read and dropped (at
  the TCP layer; TLS processes nothing after its alert) until it closes too, for 2 s and 256 KiB at most (250 ms after a
  client's failed handshake; no wait after the handshake's own deadline), then the socket closes. A stream that fails
  after the handshake, whose internal_error alert goes out the same way, closes the same way.
- Ktor engines, WebSockets: a connection that failed in the middle of a frame (a reset while the session's reader was
  behind, or while a compressed message was inflated) ended the session's input as if the peer had closed the stream,
  without the failure. The input now fails with the connection's cause.
- Ktor server: the TLS handshake of a TCP connection was cut after 10 s (`TlsConfig.handshakeTimeout`'s default), not at
  `requestHeaderTimeout` (30 s) as documented. A client on a slow, lossy path (200 ms, 5 % loss) whose last
  handshake flight needed retransmissions had its connection closed after it had sent its request, and saw "unexpected end
  of stream". The request-head deadline alone bounds the handshake now.
- QUIC: `maxConnections` and `maxConnectionsPerIp` bound the endpoint as a whole with `loops > 1`. Each loop counted its
  own connections, so N loops admitted up to N times either limit (SO_REUSEPORT spreads one address's source ports over
  the loops, and the in-process dispatch hashes new clients' connection IDs). The loops of a group now share the slots:
  one counter for the total, and a table of the addresses holding connections (keyed-hash buckets replaced by
  compare-and-set, never larger than the connections themselves). A slot is reserved when an Initial passes the limits,
  given back when no connection comes of it (policy refusal, Retry, an Initial that does not decrypt), and released when
  the connection is removed or its loop closes. `ConnectionAttempt.connections` and `connectionsFromAddress` count the
  whole endpoint too. One loop behaves as before. Upgrading with `loops > 1` (the Ktor server's `http3 { endpoint { loops } }`): the
  limits are now endpoint-wide, so multiply the old values by the loop count to keep the same capacity.
- Ktor client: connections end with TLS `close_notify` whenever the client's write side is whole (RFC 9846 section 6.1):
  an HTTP/1.1 connection after a `Connection: close` response, an abandoned response body, a finished upload or upgrade,
  or an exchange that failed after the whole request went out (a malformed response head, a timeout, the call
  cancelled), idle connections evicted or closed with the engine, and HTTP/2 connections after their last GOAWAY; before,
  the socket was closed without one, and the server saw a truncation. The close waits for the peer's `close_notify` and
  the socket's last bytes within 1 s, in the background; closing the engine waits for those closes, about 3 s at most.
  A connection whose request body was cut off, or whose TLS session failed, is still closed at once.
- HTTP/2 client: the GOAWAY of a connection error, of an unanswered PING and of closing the engine reached the server
  only by chance: the TLS session was closed as soon as the GOAWAY was handed to it (RFC 9113 section 5.4.1). The
  transport now closes in order behind it. A TLS 1.3 post-handshake CertificateRequest from a server (which OpenSSL
  refuses, as no post_handshake_auth is offered) fails the connection's calls with PROTOCOL_ERROR (RFC 9113 section
  9.2.3) instead of a TLS failure.

- HTTP/3: a server's `respond()` no longer fails when the client stops the request stream right after receiving the
  response HEADERS (a client abandoning a rejected CONNECT does so at once). The HEADERS frame was already handed to QUIC,
  but the flush after it met the client's STOP_SENDING and `respond()` threw a raw `ClosedWriteChannelException` and
  reset the stream with H3_INTERNAL_ERROR; it now returns the writer, whose writes and `finish()` report the stop as an
  `Http3Exception`. On the client, a request whose stream the server stops before the flush after the request HEADERS
  with a code other than H3_NO_ERROR now still reads and returns the response, and releases a request body that was not
  sent yet; it fails only when no response comes (RFC 9114 section 4.1: "Clients MUST NOT discard complete responses as
  a result of having their request terminated abruptly").

- Ktor network (JVM, Android): a socket whose writer fails or is cancelled now ends the pending read at once. The writer
  closed the descriptor directly, which only cancels its selection key, so a read waiting in the selector was never woken:
  a TLS client that the server reset before its ClientHello waited out its whole handshake timeout.

- QUIC: a closed endpoint no longer keeps its connections reachable. `close()` released every connection's native state, but
  the endpoint's timer heap and its table of connections by peer address still referenced each `ConnectionCore` (about
  40 KB of Kotlin state per connection), so an application that kept a reference to a closed endpoint kept all of them.

- Ktor client: a QUIC setup the server refuses with CONNECTION_REFUSED (a server in `Drain`, stopping, or with a full
  accept queue; RFC 9000 sections 5.2.2 and 20.1) no longer marks the HTTP/3 alternative broken. The call falls back to
  HTTP/1.1 once (`ProtocolDiagnostics.fallback = Refused`), the alternative stays cached (RFC 7838 sections 2.2 and 3),
  and the next call tries HTTP/3 again. It was marked broken for 5 minutes, doubling up to 2 days at each refusal, so a
  rolling restart of a multi-instance server put the whole origin on HTTP/1.1. Any other close of the setup by the
  server still marks the alternative broken. The refusal on an established connection (a handshake completed into a
  full accept queue) counts the same.
- Ktor client: a connection the server closes with H3_NO_ERROR after it sent GOAWAY (a graceful stop whose grace period
  ended with requests open: RFC 9114 section 5.2) no longer marks the HTTP/3 alternative broken when a request in flight on it
  falls back to HTTP/1.1. The close (H3_NO_ERROR) read as a failed connection and marked the alternative broken for 5
  minutes up to 2 days, so a long poll, a server-sent event stream or a slow response caught by a rolling restart put
  the origin on HTTP/1.1. A close with an error code after GOAWAY, and an H3_NO_ERROR close without a GOAWAY first,
  still mark it.
- QUIC: a server bound to a wildcard address (`0.0.0.0`, `::`, the Ktor connector's default `host`) answers from the address
  the client sent to. Its accelerated UDP socket (Linux, Android, Apple, Windows) did not use `IP_PKTINFO` / `IPV6_PKTINFO`,
  so every answer left from the address the route back to the client picks: on a host with several addresses, a floating
  or virtual IP (keepalived) or a VIP on `lo` for IPVS direct routing and other direct server return, the client dropped
  the answers as a stranger's (RFC 9000 section 9) and HTTP/3 never connected while TCP worked. The socket now reads each
  datagram's destination and sends from it: a server path takes the address its first datagram reached and keeps it (only a
  client migrates; datagrams of the same client to another server address, or an attacker's copies of them, change
  nothing), a path to a new client address takes the address its datagram reached and never the old address's connection
  ID (section 9.5), and stateless answers (Version Negotiation, Retry, Stateless Reset, refusals) leave from the address of
  the datagram they answer. Multicast, broadcast (subnet-directed too) and IPv6 link-local destinations are not answered
  from.
  New experimental API: `PacketBatch.localAddress` / `setLocalAddress`, `EndpointCore.handleDatagram(…, local)`,
  `ConnectionCore.handleDatagram(…, local)`; ksl (additive in ABI 7): `KSL_UDP_PKTINFO`, `ksl_udp_send_src`,
  `ksl_udp_recv_dst`. The portable sockets (NIO on the JVM, ktor-network on Kotlin/Native) cannot do this: bind them to
  the address clients use ([deployment guide](docs/guide/deployment.md#reply-addresses)).
- QUIC 0-RTT: a server accepts early data only under the cipher suite of the ticket's own connection (RFC 8446
  §4.2.10, RFC 9846 §4.3.10: MUST). OpenSSL 3.5 resumed a ticket under another suite with the same hash (a
  TLS_AES_128_GCM_SHA256 ticket where the server picks TLS_CHACHA20_POLY1305_SHA256) and accepted its early data; such a
  resumption now continues in 1-RTT, as OpenSSL 4.1 does.
- QUIC 0-RTT: a ticket a client receives on a resumed connection names that connection's ALPN protocol. OpenSSL 3.5
  kept the protocol of the resumed ticket, so after a resumption under another protocol the client offered 0-RTT for
  the old one and failed the handshake with illegal_parameter when the server accepted it under the new one.
- Ktor server: `KuicksilverServerEventListener.connectionClosed` for an HTTP/3 connection comes after the
  `requestEnded` of every request it carried. It came as soon as the connection took no more requests, so a client
  that closed the connection as soon as it had the answer could be reported gone while its handler still ran.
- TLS: bytes the peer sent right before closing the TCP connection without `close_notify` are delivered before the
  input fails with the truncation; they were dropped with it (`TlsConnection.input`, so HTTP/1.1 bodies and the last frames
  of an HTTP/2 connection, such as a GOAWAY, were cut). The truncation is still an error, never a clean end of the stream.
- Ktor engines: closing a TCP or TLS socket while the application's write waits for room (a peer reading slower than
  we write) ends that write as the close does: it returns, and later writes fail with `ClosedWriteChannelException`.
  The close flushed the channel with a suspending `flushAndClose`, which took the channel's single write slot, and
  ktor-io resumed the waiting write with `ConcurrentIOException` ("Concurrent write attempts") instead.
- Ktor server: an HTTP/3 request whose call fails after Ktor committed its response but before any answer went out (an
  upgrade that fails before its `:status 200`) is reset with H3_REQUEST_CANCELLED, a response abandoned after partial
  processing (RFC 9114 section 4.1.1); before, the request stream stayed open
  and the client waited for an answer that never came.
- Tooling: `tools/interop/run-local.sh` makes every image a run needs present for a platform the host can run before it
  starts (`tools/interop/peer-images.sh`): a missing image is pulled, `--platform linux/amd64` (emulated) when its manifest
  list has none for the host, as `cloudflare/quiche-qns:latest` on arm64; an image that cannot be obtained fails the run up
  front, naming it. A required peer the runner finds "not compliant" is an error naming its image (also under
  `--check-required`), no longer only red cells (0.2.1 gate, 2026-11-04). Cases: `tools/interop/peer-images-test.sh`.
- QUIC server: a client that really rebinds during the handshake while an off-path observer races copies of its datagrams
  from the old address now completes the handshake on its new address. Each copy from the old address used to take the
  path back there and forget the PATH_CHALLENGE sent to the new one, so the client never got HANDSHAKE_DONE and the
  handshake timed out. The server now keeps the address its first handshake-time move left as a second, internal
  candidate path with its own anti-amplification budget and its own validation (RFC 9000 sections 8.1, 8.2 and 9.3.3); the
  two addresses keep their validations whichever of them the connection uses, the first to answer its own challenge data
  is kept, wherever the answer came from, and the candidate is never reported as a path. A third address never becomes a
  candidate. A client that rebinds before any ServerHello reached it gets the flight's retransmissions at its new address
  too, within that address's own budget, so that handshake completes as well.
- QUIC server: a handshake-time change of the client's address to another IP (following it, returning to the old one, or
  keeping the candidate) kept the congestion controller, RTT estimate and MTU of the old address; they now start over, with
  path MTU discovery restarted, as RFC 9000 section 9.4 requires (a port-only change, a NAT rebinding, keeps them).
- QUIC server: an observer racing copies of a client's datagrams from a second live address after the handshake could
  keep the server switching paths without end: every switch validated the previous path at once and retired its
  connection ID, and the client's answer and replacement ID were the next apparent migration, until the AEAD
  confidentiality limit closed the connection. A path is now challenged no more often than once per PTO (RFC 9000 section
  8.2.1) and keeps its connection ID while that revalidation waits.
- QUIC on Kotlin/Native: an `EndpointCore` whose construction fails (a refused key, a loop group's keys already
  released) frees the stateless buffer, the reset key, the address-token keys and the admission queue it had made
  instead of leaking them, and `EndpointCore.close` runs every release even when one of them throws.
- QUIC: a `QuicEndpoint.bind` that fails after opening its sockets (the endpoint loop cannot be built or started) closes
  the main and the preferred-address sockets instead of leaving them bound, and the loop frees the endpoint core and the
  datagram batches it had made. A loop group that fails to build or start (its shared token keys included) likewise
  closes every loop's sockets and frees the loops already built.
- QUIC: closing an endpoint frees its endpoint core, datagram batches and remaining sockets even when one release in
  the sequence throws (a socket whose close fails); before, the rest was skipped and leaked. The first failure is still
  counted as the loop's uncaught failure. The close also stops and waits for the timer and the preferred-address
  receivers before it frees the batches, and a flush after that does nothing: a timer resumed during the close could
  otherwise poll into a freed batch.
- QUIC on Kotlin/Native: a `PacketBatch` whose slot allocation fails part-way frees the slots it had already allocated,
  and its `close` frees every slot even when one of them fails to close.
- QUIC server: the Retry token key is freed when making the NEW_TOKEN key fails while a server endpoint is set up,
  instead of leaking.
- HTTP/3: a peer that sends `H3_DATAGRAM=1` with a transport `max_datagram_frame_size` of 1 or 2 is no longer refused
  with `H3_SETTINGS_ERROR` (RFC 9221 section 3 makes any value above 0 support); an absent or 0 parameter is no error
  either (see Changed), and no HTTP/3 datagram is sent to such a peer. An
  HTTP/3 datagram that such a limit does not fit is reported too large.
- QUIC datagrams: a peer whose `max_datagram_frame_size` is small (2 to 34 bytes) is no longer reported as not
  supporting datagrams. The 32 bytes kept free for an ACK beside a packet-sized datagram were taken from the peer's limit
  too, so `maxDatagramSize` came out 0 or below, nothing was ever sent and `sendDatagram` failed with
  `PeerDoesNotSupport`, although RFC 9221 section 3 makes any value above 0 support. The payload limit is now what the
  peer's frame size allows (8 bytes for a 10-byte limit, an empty datagram for 2), the reserve only shrinking the
  packet's bound; a peer limit below the packet's is no longer cut by 32 bytes either (497 instead of 465 bytes for a
  500-byte limit). A limit of 1, which no DATAGRAM frame with a Length field fits, is support too: every datagram, an
  empty one included, is `TooLarge(max = 0)` (`max` is never negative).
- QUIC BBR (experimental): after persistent congestion the window from before comes back only once the losses are
  repaired (draft-ietf-ccwg-bbr-06 section 5.6.4.4, "by repairing all losses"): a packet sent since must be acknowledged
  and every packet declared lost up to the congestion settled, acknowledged late or kept past the persistent congestion
  period; losses declared later do not hold it. Before, the first acknowledgement of a newer packet restored it about
  one round trip after the congestion, while most of the lost data was still being resent.
- QUIC: a local close puts its CONNECTION_CLOSE on the wire sooner. The endpoint loop now sends the frame before it fails
  the connection's streams, wakes its waiters and calls the listener's `onClosed`, and on the JVM and Android an
  endpoint loads the close exceptions' classes once when it starts instead of on the first close: on a cold JVM,
  close() to the first datagram went from about 8 ms to 1.3-2.7 ms (in-memory sockets, local measurement), which
  narrows the window in which a peer's packet can still reach an open connection (the interop closing-challenge race).
- TLS over TCP: every record ksl writes under the sending keys counts toward their record limit (RFC 9846 section 5.5),
  from the record after its switch to the application keys, not only the application data: alerts, a TLS 1.2 side's
  Finished and a TLS 1.3 server's tickets count too, and a read handles one non-application record at a time with the
  limit checked before and after each, so no read writes past it. A TLS 1.2 peer could make the client answer
  HelloRequest after HelloRequest with a `no_renegotiation` alert, none of them counted.
- TLS over TCP: a read that had to finish writing a handshake message first (a KeyUpdate whose write found ksl's buffer
  full) answered as if it needed more input, so records already received waited for the peer to send something else.
  `ksl_tcp_read` now answers `KSL_OK` with nothing read in that case, and the connection's reader reads again once the
  drain made room.
- HTTP/3: a peer that stops one of our critical streams (control, QPACK encoder or decoder) or closes one of its own
  now ends the connection with `H3_CLOSED_CRITICAL_STREAM` (RFC 9114 section 6.2.1, RFC 9204 section 4.2), as soon as
  its STOP_SENDING arrives rather than at our next write on that stream; before, a stop ended it with
  `H3_INTERNAL_ERROR`, or for the control stream not at all.
- Ktor server: a start that failed while setting up a later connector (for example HTTP/3 settings it refuses) left the
  connectors before it accepting connections until the server was stopped; they are now stopped with the failed start.
- Ktor server on Kotlin/Native: a connector that could not bind (a port in use, an HTTP/3 endpoint that refused its
  configuration) aborted the process: the failure was thrown out of the accept coroutine, where no handler took it. It
  now fails the start only, as on the JVM.
- Windows (mingwX64) TCP: a pending connect could wait for ever when the selector lost its `FD_CONNECT`, which Winsock
  posts once, like `FD_CLOSE`. The engines bound it with their connect timeout; a direct `connectTcp` had no bound. The
  wait now looks at the socket itself every second: `SO_ERROR`, and a zero-wait `select` for whether the connect
  completed (`getpeername`, the check on other systems, already answers on Windows while the SYN is unanswered).
- TLS, `ksl` C ABI (not reachable from Kotlin): a session keeps the verify mode of the ssl that first handed it out.
  A TLS 1.2 resumption from a server that renews no ticket hands out the very session that was set, and
  `ksl_ssl_get1_session` stamped it again: a client without verification resuming a verified session turned it, for
  every other holder, into one made without verification, which verifying clients then refused, and the stamp was
  written while another thread could read it.
- Ktor server, HTTP/1.1: a pipelined response that failed before any of its bytes went out (its handler failed while it
  waited behind an earlier response) ended the connection with a reset, which could destroy the earlier responses
  still on their way. The connection now ends cleanly: the responses before it are sent whole, then the close, and no
  later request is read or answered (KTOR-10037, as upstream Ktor). A response that fails after part of it went out
  still ends the connection with its failure, so the client cannot take that part for the whole response.
- ksl: `ksl_ctx_set_ciphers` holds a TLS 1.2 list to the RFC 10015 profile itself: a list with any suite that is not
  ECDHE with RSA or ECDSA and an AEAD of 128 bits or more (static RSA, FFDHE, CBC, CCM_8, anonymous, PSK) is refused
  with `KSL_E_BAD_ARG`, as the version bounds are. Kotlin never passed one; the C ABI accepted any. A refused list also
  no longer leaves the context without TLS 1.2 suites (OpenSSL replaces the list before it refuses one that matches
  none).
- Ktor client: at most one WebSocket connection is in the CONNECTING state per remote host (RFC 6455 section 4.1,
  step 2, MUST: "If multiple connections to the same IP address are attempted simultaneously, the client MUST
  serialize them"): a WebSocket over HTTP/1.1 to an IP address another one is still connecting to, on any port, waits
  until that handshake is answered or failed, also when it uses another name for the address (an IPv4-mapped IPv6
  address counts as its IPv4 address); through a proxy that resolves names the name counts as the host, compared
  without case and without a final dot. A WebSocket takes the address first, then a connection from the pool,
  and holds the address until the server answers the handshake (a WebSocket waiting for the address holds nothing of the
  pool); the pool wait, the connection and the answer must fit in the connect timeout (`HttpTimeout`'s, else
  `connectTimeout`, 10 s), counted from the moment it holds the address, or
  the WebSocket fails with `ConnectTimeoutException`: a server that accepts the connection and never answers holds up
  the next WebSocket to the address for at most that long. The wait for another WebSocket's handshake is not part of
  the connect timeout: WebSockets started together queue for as long as the call allows (its request timeout or
  cancellation), and each one's connect timeout starts once it holds the address. Before, any number connected at once.
- HTTP/3 client: any number of interim (1xx) responses is accepted before the final one, as RFC 9110 section 15.2
  requires ("A client MUST be able to parse one or more 1xx responses"); a request failed at the sixth. Endless 1xx
  still end: the decoded fields of all of a request's interim responses together are bounded by `maxFieldSectionSize`
  (64 KiB by default), past which the request fails with `H3_EXCESSIVE_LOAD` and its stream is reset, as the HTTP/1.1
  client's 64 KiB budget. `Http3Settings.maxInformationalResponses` is removed (see "Changed").
- QUIC with BBR (`QuicConfig.congestionController`): persistent congestion is BBR's retransmission timeout
  (draft-ietf-ccwg-bbr-06 section 5.6.4.4): the window still drops to max(bytes in flight + 1 datagram, 4 datagrams)
  (`OnEnterRTO`), and now the window from before comes back once a packet sent after it is acknowledged (`RestoreCwnd`,
  "Upon exiting loss recovery (RTO recovery or Fast Recovery)"). Before, it was never restored, except by a spurious-loss
  undo.
- QUIC on the portable JVM socket (`IoPreference.Portable`, or when the accelerated UDP cannot open): the Don't Fragment
  bit is set on all of the socket's traffic, as RFC 9000 section 14 requires. Each half of the socket is in probe mode
  where the system takes it (`IP_PMTUDISC_PROBE`, and `IPV6_PMTUDISC_PROBE` on a dual-stack socket), set through `ksl`
  on the JVM and Windows and `android.system.Os` on Android, so a forged ICMP Fragmentation Needed can neither make the
  system refuse sends nor fragment them (quic-go CVE-2024-53259; section 14.2.1). Where probe mode is refused, DF is in
  DO mode (Apple: `IP_DONTFRAG` / `IPV6_DONTFRAG` through `ksl`; without `ksl` the JDK's `IP_DONTFRAGMENT`, JDK 19 and
  later; an IPv4 bind without `ksl` gets an AF_INET channel when DF takes on it, since the JDK's option sets only the
  IPv6 half of a dual-stack one, so bound to 0.0.0.0 it reaches IPv4 peers only; where the system refused DF to `ksl` on
  the dual-stack channel's IPv4 traffic, Apple's `IPV6_DONTFRAG` included, `ksl` is tried on an AF_INET channel too, on
  any JDK). Android does the same with `android.system.Os`: an IPv4 bind whose dual-stack socket was refused DF on its
  IPv4 half tries an AF_INET socket, kept when DF takes on it, instead of refusing its IPv4 sends (or not opening, when
  neither half had DF). In DO mode such a message can make the system refuse sends to the peer (EMSGSIZE; on Windows
  WSAEMSGSIZE, checked on a Windows 11 VM against a non-loopback peer): a datagram of at most 1200 bytes refused twice
  in a row now closes that path, or on the active path ends the connection with a CONNECTION_CLOSE of NO_VIABLE_PATH (an
  HTTP/3 client falls back to TCP), instead of losing datagrams until the idle timeout; the accelerated socket does the
  same with its EMSGSIZE count, never charging a refusal of a stateless send to a connection. `open` loads `ksl` on the
  JVM. Datagrams there stay within 1200 bytes, so PMTUD stays off.
- QUIC server with 0-RTT: `QuicConfig.resetStreamAt` is part of the tickets' early-data context, so a server that turned
  it off no longer accepts the 0-RTT of tickets issued with it on (draft-ietf-quic-reliable-stream-reset section 3: the
  server "MUST NOT disable this extension" when it accepts 0-RTT; the client then closed with PROTOCOL_VIOLATION).
  Tickets issued before the upgrade refuse 0-RTT once.
- QUIC with `resetStreamAt`: a RESET_STREAM sent after our RESET_STREAM_AT (our own `reset`, or the answer to the
  peer's STOP_SENDING) carries the RESET_STREAM_AT's error code, not the new one; draft-ietf-quic-reliable-stream-reset
  section 5.2 says the initiator "MUST NOT change the Application Error Code", and a peer closed the connection with
  STREAM_STATE_ERROR.
- HTTP/3: a `priority` field or PRIORITY_UPDATE Priority Field Value that is not a valid Structured Fields
  dictionary is ignored as a whole, so the defaults (u=3, i=?0) apply, or the current values when a response's field
  is merged (RFC 8941 section 4.2, RFC 9218 section 4). The parser read it member by member before and kept the valid
  members of a broken value such as `u=1, i,`. A `u` that is not an Integer 0 to 7 or an `i` that is not a Boolean is
  still ignored on its own (RFC 9218 sections 4.1, 4.2), and several `priority` field lines are combined before
  parsing; only the first one was read before.
- HTTP/3 server with WebTransport: a WebTransport stream naming a Session ID beyond the bidirectional stream limit the
  server granted closes the connection with `H3_ID_ERROR` at once; the client could never open that session. Such a
  stream held one of the 16 buffer slots for 5 s before.
- HTTP/3: an HTTP/3 datagram for a request other than CONNECT (a GET, a POST: no datagram semantics) aborts that
  request's stream with `H3_DATAGRAM_ERROR` while its direction towards us is still open, as RFC 9297 section 2
  requires ("the receiver MUST terminate the request"); the request fails, the connection lives on. Such datagrams were
  dropped, and a WebTransport server kept them for up to 5 s in the 16 slots meant for sessions whose CONNECT is still on
  the way. Once that direction ended they are still dropped silently (section 2.1).
- HTTP/3: an HTTP/3 datagram whose quarter stream ID names a stream beyond the client-initiated bidirectional stream
  limit (the one the server granted; on a client, the one granted to it) closes the connection with `H3_ID_ERROR`, as
  RFC 9297 section 2.1 recommends ("SHOULD be treated as an HTTP/3 connection error of type H3_ID_ERROR"), the same
  rule PRIORITY_UPDATE and WebTransport streams follow. Such a datagram was dropped silently.
- HTTP/3 server with WebTransport: datagrams that arrive before their session's CONNECT HEADERS (reordering, or a
  client that sends right after its CONNECT) are kept and delivered once the session is accepted, at most 16 per
  connection (draft-ietf-webtrans-http3-16 section 4.6, "SHOULD buffer streams and datagrams until they can be associated
  with an established session"), each on the order of a round trip as RFC 9297 section 2.1 allows: one PTO plus one
  smoothed RTT of the connection, at least 50 ms and at most 5 s. They were dropped.
- HTTP/3 with WebTransport: a WebTransport `WT_STREAM` signal as the first frame of the peer's control stream now closes
  the connection with `H3_MISSING_SETTINGS`, as RFC 9114 section 6.2.1 requires of any first frame other than SETTINGS,
  instead of `H3_FRAME_ERROR`.
- TLS over TCP: a server now issues six session tickets after a full handshake (also the explicit post-verdict ones of a
  pinned-client server), and a client keeps up to six per origin, each used once, so up to six parallel HTTP/1.1
  connections to one origin each resume (RFC 9846 appendix C.4, SHOULD, whose example is a browser's six HTTP/1.1
  connections). Before, one ticket per connection and one per origin meant only one of them resumed. A QUIC origin still
  keeps its newest ticket only.
- TLS over TCP: a connection whose application stream failed (a handler that threw mid-response) now ends with the fatal
  alert internal_error after what was sent, then a FIN, where OpenSSL can send one: a TLS 1.3 server and a TLS 1.2 client
  (RFC 9846 section 6.1). Before, it ended with a reset and no alert; it still never ends with `close_notify`, so a peer
  never takes the cut stream for a whole one. A TLS 1.3 client and a TLS 1.2 server still reset the connection: OpenSSL
  3.5 offers no way to send an alert there. New internal `TlsConnection.abortOutput` and `ksl_tcp_abort` (additive, ABI 7).
  The alert also follows a KeyUpdate that was queued and not yet written, and a record write the transport had no room
  for: both go out first (OpenSSL started no alert behind them, so the connection was reset). `ksl_tcp_write` takes at
  most one record per call and accepts the retry of a pending write from another buffer with the same bytes.
- Ktor client, HTTP/1.1: a status code must be exactly three digits (RFC 9112 section 4); `HTTP/1.1 20` and
  `HTTP/1.1 2000` without a reason phrase were taken as statuses 20 and 2000, and now fail with `ParserException`.
  Three digits outside 100..599 (`HTTP/1.1 600 Six`, `HTTP/1.1 042`) are an invalid status code that a client SHOULD
  process as a 5xx (RFC 9110 section 15): the response is a 500 whose description is the code and reason sent
  (`600 Six`), so response validation and retries on server errors take it as one, and a 0xx is never skipped as an
  interim response. Before, it was passed on as is, 042 looking like a success. A response in `HTTP/1.2` or a later
  minor version is processed as HTTP/1.1 (RFC 9110 section 6.2) instead of failing.
- WebTransport: a session the peer closes with WT_CLOSE_SESSION and then, at once, its connection (Firefox does both
  in back-to-back packets) ends with the capsule's code and reason. Before, the server saw code 0 and an empty reason:
  the connection's end completed the session before its capsule reader had read the capsule. The capsule reader now
  reads on to what the peer sent, and the connection's reason is the session's only when no capsule came. A
  WebTransport stream whose pump the lost connection cancelled before it ran now ends instead of leaving the
  application waiting.
- TLS over TCP: a `TlsConnection` freed its native session (the OpenSSL object, its context reference and a cached
  session it took) only from `close()`. A connection ended by cancelling the job of the `context` it was started in,
  which the API documents as ending it, kept that native state for the rest of the process, as did one whose owner never
  got it (see the Ktor server's TLS handshake deadline below). The native session is now freed whenever the
  connection's job ends, and `input` and `output` fail as after `close()`; when the job ends during the handshake (the
  caller's context cancelled as the handshake completes), only once the handshake is over, since the handshake reads the
  peer's chain and the negotiated parameters from the native session outside its lock (freed under it, that was a use
  after free, and a cached session or SNI context taken meanwhile was never released). Such a handshake fails with
  `TlsException.Protocol` "connection closed during the TLS handshake", or the caller's own `CancellationException`,
  instead of an `IllegalStateException`. Two concurrent `close()` calls no longer both run the tear-down (the closed flag
  was a plain field read and written from several threads).
- TLS over TCP: a transport that failed (a reset, a socket error) during the handshake or under an established
  connection ended it with `TlsException.Protocol` "transport closed during the TLS handshake" or "transport closed
  without close_notify (truncation)" without a cause: ktor-io reads a channel failed with a cause as one that ended, and
  the failure was dropped. It is now the exception's cause, so the application and the Ktor server's
  `tlsHandshakeFailed` event see it.
- Ktor server: a TLS handshake that completed just as the request-head deadline (`requestHeaderTimeout`) fired,
  or as the engine stopped, was dropped by the deadline (kotlinx's `withTimeoutOrNull` discards a result that arrives
  with its timeout) and its TLS session was never closed: one native TLS session per occurrence for the rest of the
  process. That session is now aborted. And a connection accepted just before a hard stop (the grace period ran out)
  whose coroutine was launched on the already cancelled connection scope never ran: neither its handshake nor its close,
  so the socket stayed open and kept its `tcp { maxConnections }` and `tcp { maxConnectionsPerIp }` slot. Such a connection is now
  aborted, which releases the slot.
- Ktor server: a graceful stop with a grace period under about three seconds (Ktor's default `stop(500, 500)`,
  `stop(1000, 2000)`) never ended gracefully while a browser or curl kept an idle HTTP/3 connection open: after the stop's
  final GOAWAY the server waited three seconds for the client to close such a connection, so the stop always ran out its
  grace period and then cut what was left, aborting TCP connections that were still writing a response instead of
  draining them. During a stop the server now waits a quarter of the grace period (at most the three seconds, at least
  four smoothed RTTs); `stop(500, 500)` then ends gracefully on a low-latency path. The guide's
  [Graceful stop](docs/guide/ktor.md#graceful-stop) gives the timing and why `stop(500, 500)` may return before the
  sockets cut at the grace deadline are closed.
- Ktor client: a call made as the engine closed, which passed the engine's closed check just before `close()` and
  attached to the engine after its cleanup had started, went on against the closed pools and failed with
  `IllegalStateException` ("the client is closed") on HTTP/3, or an `IOException` from the closed selector on a TCP
  connect, instead of `ClientEngineClosedException`. The engine now checks again once the call is attached and fails it
  with `ClientEngineClosedException`.
- Ktor client: a WebSocket over HTTP/1.1 resolved its host under a connect timeout of its own and then started a fresh
  one for the wait for a pool slot and the TCP and TLS connect, so with a slow resolver it could take up to twice the
  connect timeout before the answer to its handshake was even awaited. Resolving and connecting now share one connect
  timeout, as for any other request; the answer to the handshake keeps its own, counted from the connection
  (documented in `connectTimeout` and the guide's WebSocket section).
- `ksl` C API: `ksl_udp_close` waited at most one second for a receiver still inside `ksl_udp_recv` and then freed the
  socket under it, and a receiver that had passed `ksl_udp_recv`'s closed check but was not yet counted was not waited
  for at all: a use after free for a direct C user (Kuicksilver's own Kotlin and Native layers never close while a
  receiver is inside). A receiver is now counted before it checks the closed flag again, and the close waits until every
  receiver inside has left, which the shutdown wakes at once.
- QUIC over `ksl_udp`: closing a socket while another thread was still inside a native call on it (a sender in a
  large batch, a descheduled receiver) spun the closing thread, usually an endpoint's loop thread, at full speed until
  the call returned. After a short spin it now sleeps a millisecond between looks.
- QUIC, `loops > 1` on macOS, iOS and Windows: the receiver of the socket a loop group shares held one `Dispatchers.IO`
  thread for the socket's whole life, so a process with many such endpoints could leave `Dispatchers.IO` (blocking file
  I/O, DNS) without a free thread. It now gives the thread back after a receive slice that brought nothing and after
  every 64 busy rounds, like the receive of a socket of its own.
- Ktor server on Kotlin/Native: a hard stop (the grace period ran out) cancels the listening socket's job and with it
  every accepted socket's; the close that followed launched its work inside that cancelled job, where nothing starts, so
  the descriptor of every connection open at the stop stayed open for the rest of the process (in-process restarts,
  tests, embedded servers). The close now runs in a cancelled job too and releases the descriptor.
- Kotlin/Native on Linux: TCP sockets (listening, connected, accepted) were made close-on-exec with an `fcntl` after
  `socket` or `accept`, so a fork and exec in another thread of the process in between inherited the descriptor (a
  connection or listening port kept open in the child). They are now created with `SOCK_NONBLOCK | SOCK_CLOEXEC`
  (`socket`, `accept4`). Apple has neither and keeps the `fcntl` right after the call.
- Ktor server: a request with content and `Expect: 100-continue` got its `100 Continue` only when the application first
  read the content (HTTP/1.1, HTTP/2), or never (HTTP/3), so a handler that waited before reading (an authentication
  round trip, a slow upstream) held the client's content back until the client's own wait ended. RFC 9110 §10.1.1 asks
  for "an immediate 100 (Continue) response" unless the head alone determines a final status: the 100 now goes out as
  the call is dispatched, on all three versions, and the statuses the engine decides from the head (400, 413, 425, 431,
  501) still go out without it. Content the handler then leaves unread is drained like any other unread body.
- Ktor server and client, HTTP/1.1: a field value with obs-text that is not valid UTF-8 (`filename="caf<E9>"` in
  Latin-1) reached the application with U+FFFD in place of those bytes, since Ktor's parser decodes field values as
  UTF-8; RFC 9110 §5.5 has a recipient treat obs-text as opaque data. Such a value now arrives byte for byte, each byte
  as the char of the same code (ISO-8859-1); a value that is valid UTF-8 is decoded as UTF-8 as before.
- Ktor engines, WebSockets (RFC 6455 sections 5.6 and 8.1): text messages and Close reasons were never checked as UTF-8,
  and 1007 was never sent; a Close reason of 123 invalid bytes failed Ktor's `CloseReason` check inside its session,
  which then ended with 1006 and sent no Close. A text message that is not UTF-8 as a whole (across fragments, after
  decompression) and a Close reason that is not now close the connection with 1007. The engines now decompress
  permessage-deflate themselves whichever extension negotiated it: with Ktor's `WebSocketDeflateExtension` too (by the
  parameters of the answer; Ktor's extension passes the plain frames on), so its messages are checked and limited as
  well (RFC 7692 section 6). A text message the application builds from bytes that is not UTF-8 is no longer sent: the
  session fails with `ProtocolViolationException` (by the engines, also for text Ktor's extension compressed, which they
  inflate on the side, and by `PerMessageDeflate` on any engine for a message it compresses). With an extension the
  application brings itself, text is not checked: its specification defines its payload. Migration: text messages
  reach Ktor's session in frames of at most 64 KiB, so a raw session (`webSocketRaw`) gets an uncompressed text message
  over 64 KiB as several fragments (`Frame.Text` with `fin = false`, then continuations), as it already did for
  compressed messages; Ktor's default sessions reassemble them.
- Ktor engines, WebSockets (RFC 6455 sections 5.5.1 and 7.4): a Close with 1005, 1015, a code below 1000, 1004 or one
  no specification defines was echoed with the same code, which no endpoint may send, and a Close with 1006 was not
  answered at all; a Close with a 1-byte body was answered with 1000. Each now closes the connection with 1002. A Close
  the application sends with such a code goes out without a code, and one whose reason is not UTF-8 without the reason.
- Ktor client, WebSockets over HTTP/3 (RFC 6455 section 4.1 step 2: "There MUST be no more than one connection in a
  CONNECTING state"): the per-host lock HTTP/1.1 WebSockets take was not taken over HTTP/3, so two Extended CONNECT
  handshakes to one host ran at once. A WebSocket over HTTP/3 now holds the lock (shared with HTTP/1.1, keyed by the
  URL's host name and the address of the QUIC connection it uses) from before its CONNECT until the server answered it or
  the attempt failed; over HTTP/1.1 the keys are the name, the addresses of the families the lookup answered with (one
  that stalls is not waited for past the 50 ms Resolution Delay) and, once the connection is up, its own address, so two
  WebSockets to one name, or to one address under any names, are never CONNECTING together; the
  answer must come within the connect timeout (`ConnectTimeoutException`), as over HTTP/1.1.
- Ktor engines, WebSockets (RFC 6455 section 5.2): a payload length not in its minimal encoding (126 with a 16-bit length
  below 126, 127 with a 64-bit length up to 65 535) was accepted; it now closes the connection with 1002.
- Ktor engines, WebSockets (RFC 6455 sections 5.4 and 5.5): a fragmented or oversized control frame and a data frame out
  of sequence were left to Ktor's readers, whose Kotlin/Native reader closes the session's `incoming` before it queues its
  1002, so an application closing at that moment sent 1000 first. The engines' guard now closes with 1002 itself.
- Ktor engines, WebSockets with Ktor's `WebSocketDeflateExtension` (RFC 7692 section 6.1): it compresses each fragment
  of a message on its own and sets RSV1 on every fragment, so a fragmented compressed message it sent was refused by a
  conforming peer. The engines now send such a message as an RFC 7692 one: each non-final fragment gets its
  0x00 0x00 0xff 0xff back, which makes the fragments one DEFLATE stream, and the continuations lose RSV1. A message in
  which Ktor's `compressCondition` left a fragment uncompressed cannot be sent so and fails with
  `ProtocolViolationException`; such a refusal before a frame's header ends the connection with a Close 1011 (RFC 6455
  section 7.1.7), one inside a frame already started resets it. The last piece of a text message is held back until
  the whole message is known to be UTF-8, so a peer never receives an invalid one whole.
- Ktor server, WebSockets: when the engine cannot read the `Sec-WebSocket-Extensions` of its own answer (an extension
  that answers to `permessage-deflate` with a parameter RFC 7692 does not define), the session cannot be checked; the
  client now gets a Close frame with 1011 and the application log a warning, instead of a connection that ends without a
  word.
- Ktor engines, WebSockets on Kotlin/Native (RFC 6455 section 5.4): Ktor 3.6.1's common writer sends every fragment of a
  message with the message's opcode, so a peer refused a fragmented message as a new message inside an unfinished one;
  the engines now send the later fragments as continuations.
- Ktor server, WebSockets (RFC 6455 section 5.1): `install(WebSockets) { masking = true }` made the server mask its
  frames, which a server must never do; its frames now always go out unmasked.
- Ktor engines, WebSockets (RFC 7692 section 6.1): RSV1 on a continuation or control frame was refused only when
  permessage-deflate was the one extension negotiated; with another extension next to it every bit passed. RSV1 is now
  checked whenever permessage-deflate is negotiated, and another extension implemented by an installed Ktor extension may
  use only the bits its factory declares.
- Ktor client, HTTPS records (new in this release): the A or AAAA records of one family alone in an answer no longer
  stand in for the whole address lookup of that name, which a resolver that omitted the other family's RRset (RFC 9460
  section 5.2) left without it, IPv6 on an IPv6-only network say. That family is still used at once (section 5), and
  the other family is looked up as well: its addresses join the Happy Eyeballs race whenever they come (RFC 8305
  section 3), all of them sorted by RFC 6724 (section 4: "the client MUST sort the addresses received up to this point
  using Destination Address Selection"). "No records" reached through a CNAME is cached no longer than the CNAME's TTL (it was kept for the
  SOA's negative TTL, RFC 2308 section 5, although the negative answer is about "the data field of the last CNAME", RFC
  2308 section 1, and a CNAME "may be cached" only for its TTL, RFC 1035 section 3.2.1). The record cache counts a TTL
  on both the monotonic and the wall clock and expires an entry once either has seen it pass: a wall clock stepped back
  no longer keeps a record, a forged one included, past its TTL, and neither does a device that slept (the monotonic
  clock stops in sleep on most platforms). A TTL with the top bit set in the record lists of Apple and Windows counts as
  0 (RFC 2181 section 8), as in a whole message; it was taken as 2^31 - 1. An alias target that is a CNAME is now
  resolved from the answer's own records (the RRset and addresses at the end of its chain), without a follow-up query;
  they were filed under the CNAME's target before, which resolution never asks for, and a TargetName on another
  TargetName's CNAME path was not filed at all. The KDoc of `HttpsRecordSource.Exchange` and the guide now say that the
  engine matches a response by its question, not its ID (the queries carry ID 0), so an exchange over plain UDP or TCP
  must set and check a random ID of its own.
- Interop tooling: the simulator's captures lost their last 0.1-0.25 s. `dumpcap` reads through libpcap with a 250 ms
  timeout, and on Linux packets reach it a block at a time; `tools/interop/sim-entrypoint.sh` forwarded the runner's
  SIGTERM (0.1-0.2 s after the client exits) at once, so the open block was never written. Most cells' captures ended
  18-72 ms before the client's last qlog event (the quic-go client's), and `kuicksilver-native->quic-go:zerortt` (the
  0.3.0 integration matrix) and `kuicksilver->quic-go:zerortt` went red when the whole second connection (about 55 ms)
  fell in that gap ("Expected exactly 2 handshakes. Got: 1"; 1 of 3 runs before the fix). The wrapper now waits 0.5 s
  before forwarding the signal, and a second signal neither shortens the wait nor is forwarded again: 8 of 8 runs of
  that cell green, every capture ending 8-628 ms after the quic-go client's last qlog event.

### Security

- The bundled OpenSSL is **4.1.1** (2026-12-01; ADR-0019; 4.1.0 during development). CVE-2026-121482 (a peer's
  certificate made the CRL check cost CPU in proportion to the configured CRLs times its distribution points) is fixed
  by the release itself, so the patch `openssl-4.1.0-crl-dp-dos.patch` carried on 4.1.0 is gone; the behaviour is the
  same (a certificate with more than 16 relative CRL distribution points fails verification when a CRL of its issuer
  with an issuingDistributionPoint is configured). 4.1.1 also fixes, among the paths Kuicksilver uses, a server keeping
  every repeated ClientHello of a connection for ECH, ECH or not (CVE-2026-123780, a memory denial of service), and
  contains the ECH HelloRetryRequest fix Kuicksilver already carried (pull request #33233). Its QUIC fixes are in
  OpenSSL's own QUIC stack, which Kuicksilver does not use.
- Client and server engines, TLS sockets: a connection's write channel could be ended from one coroutine while another
  was still writing to it
  ([GHSA-82vg-96hv-3xrj](https://github.com/kuicksilver/kuicksilver/security/advisories/GHSA-82vg-96hv-3xrj)). **Impact:
  on the JVM and Android, possible cross-connection data exposure:** bytes meant for one connection could be sent on
  another, or overwrite what another connection was sending or had received. On Kotlin/Native the corruption stays
  within the connection: a cut, reordered or corrupted stream. Affected: 0.2.0–0.2.1 (and earlier development builds);
  fixed in 0.3.0 (first in 0.3.0-rc1). A symptom was a NullPointerException from kotlinx-io's `Buffer.write` as a
  connection closed, the stream then cut or left waiting. The affected paths:
  - Client engine, HTTP/1.1 over TCP or TLS: closing a connection while a request body or a WebSocket session was still
    being written, and a socket timeout that expired while a request was being sent.
  - Server engine, HTTP/2: a connection closed because its transport was lost or aborted (including the engine's
    send-stall and idle bounds).
  - Server engine, HTTP/1.1: a hard stop while a response was being streamed; an upgraded (WebSocket) session cancelled
    while it wrote; a malformed request body while the handler responded.
  - TLS sockets (`TlsSocket`) and the client's orderly TLS close: the end of the underlying socket's output after
    close_notify, after a failure alert and after a failed handshake.
  - Sockets on the JVM, Android and Native: an abort.

  A connection's write channel is now ended only by the coroutine that writes it, or once that coroutine has stopped;
  otherwise it is cancelled without touching its buffers. A response cut by a server's hard stop ends with a reset, never
  with a clean end. On Kotlin/Native an aborted socket's output is never shut down, and the abort sets the reset before
  it ends the application's channel: before, the write loop that the channel's end completed could shut the output down
  first, and a FIN left ahead of the reset, so that the peer read the cut stream as complete (a regression of this fix on main, never released; found by a
  test that failed on macOS in CI).
- TLS, CRLs (`AnchoredCa(roots, crls)`): a peer's certificate can no longer make the CRL check cost CPU in proportion to
  the configured CRLs times its distribution points (CVE-2026-121482). OpenSSL 4.1.0 built the full name of each
  relative CRL distribution point again for every CRL of the certificate's issuer that has an issuingDistributionPoint,
  before any signature on the path is checked, so an unsigned leaf under a configured issuer's name with about 4,400 of
  them (within the 100 KiB certificate list bound) took 27 ms of CPU per such CRL, 0.83 s against 32 (macos-arm64).
  OpenSSL 4.1.1, the bundled release, contains upstream's fix (openssl/openssl@54e14955ef, on openssl-4.1 as
  openssl/openssl@14a9f9ad6e; carried verbatim on 4.1.0 as a patch under ADR-0019 until the move to 4.1.1): the names
  are built once per certificate, and a certificate with more than 16 relative distribution points fails verification
  when such a CRL of its issuer is configured (fail closed; no change without CRLs), with
  `VerifyReason.UnknownRevocationStatus` and the alert unknown_ca (48), as any configured CRL that cannot be used for
  the certificate: `ksl` reports OpenSSL's `X509_V_ERR_UNSPECIFIED` for that refusal, which would have been
  internal_error (80) and `VerifyReason.Custom`, as `X509_V_ERR_UNABLE_TO_GET_CRL` (`docs/guide/tls.md`, "Certificate
  revocation").
- HTTP/3, `content-length` as a framing value (RFC 9110 section 8.6, `Content-Length = 1*DIGIT`): the length the request
  and response streams frame by was read with Kotlin's `toLongOrNull` after a Unicode `trim()`, which takes `+5` as 5, `-5`
  as -5 and a value wrapped in no-break spaces as its digits, the parser differential of the request-smuggling class.
  The peer's fields were already refused unless `1*DIGIT` (`FieldValidator`), so no peer value reached it; the helper
  and the stream sites that read our own requests and responses now take ASCII digits only, and an application
  response with another value fails with `IllegalArgumentException` instead of being framed. The HTTP/2 and HTTP/1.1
  Content-Length parsers (`H2Fields`, both engines' `FramingFields`) were already strict; Ktor keeps applications from
  setting Content-Length as a header on the other engine paths.
- TLS client, must-staple on every trust path (breaking strictness, RFC 7633 sections 4.2.3.1 and 4.3.3, RFC 6066 section
  8): under every `RevocationPolicy` but `Off` the client now sends `status_request` and checks the stapled OCSP response
  on every trust path, not only where `ksl` verifies the chain: under `TrustConfig.Platform` on the JVM, Android, Apple and
  Windows, `Custom` and `Tofu` too, once that verifier said yes, against the issuer of the path it accepted (the platform's
  path, with an issuer it may have fetched), else the presented certificate whose key signed the leaf; a certificate that
  only copies the issuer's name and key identifier, or carries the leaf's own key, is never taken for the issuer. A certificate whose TLS feature extension lists `status_request` (must-staple) now fails there without a good
  staple (`VerifyReason.UnknownRevocationStatus`, alert 113), and a staple that says revoked or does not verify fails as
  on the `ksl` path (`Revoked`, `InvalidStatusResponse`). `RevocationPolicy.Off` turns both off. The ClientHello on those
  paths now carries `status_request`. A stapled OCSPResponse that only states an error (DER, one of the defined error
  statuses `tryLater`, `internalError`, `malformedRequest`, `sigRequired`, `unauthorized`, and no responseBytes; Apache's mod_ssl staples a made-up `tryLater` while
  its CA's responder is down) counts as no staple on every path, `ksl`'s verifier included (before 0.3.0 it failed there
  with `InvalidStatusResponse`): it carries no certificate status (RFC 6960 sections 2.3 and 4.2.1), as Firefox reads it.
  A normal certificate goes on under `StapledIfPresent`; a must-staple one, or any under `RequireStapled`, fails as without
  a staple (`UnknownRevocationStatus`). A successful response that is revoked, stale, foreign or forged, and any other
  staple (not DER, an undefined status, an error status with responseBytes), still fail; `RevocationPolicy.Off` is the way out for such a server.
- QUIC client: the server's Source Connection ID is fixed by its first Initial without exception (RFC 9000 section 7.2),
  and the peer's first connection ID is never replaced. Until now an Initial with nothing but ACK, PING and PADDING from
  the client's own DCID left the SCID open, so a later Initial from any other SCID, a forged one included (Initial keys
  are public), could still become the server's ID; the client now accepts fewer packets. The early end of a handshake
  whose ServerHello comes from another SCID sends nothing and needs a forger who saw the client's first Initial, who could
  already make the handshake fail (RFC 9000 sections 21.1.1.3 and 21.2), though it widens the window for that to the
  first CRYPTO when the server's first Initial carries none; through the Ktor client it suspends resumption to the host
  for a backoff, not HTTP/3 (`docs/spec/threat-model.md`, section 3.5).
- QUIC, receive memory (RFC 9000 section 21.7; the class of picoquic #2333, a receive bound that stops holding once the
  peer moved the window): the flow-control windows and the reassembly range limits were fixed ceilings, but a stream's
  reassembly buffer kept its allocation after the application read it: up to 1 MiB once drained, and its whole size,
  up to the 6 MiB stream window, when a gap was left and nothing more was readable, a stream nobody reads again. Flow
  control bounds what is unread at any one time, not what stays allocated, so a peer that pushed one stream window
  through each of its `max_streams` streams (one byte at the end of the window, then the rest) left the connection
  holding the sum of its stream windows: 50 MiB with the defaults against a 15 MiB connection window, and up to
  `max_streams` x 6 MiB with windows the auto-tuning grew. The bytes the reassembly buffers hold allocated are now
  counted per connection; above `maxConnectionWindow` a read leaves its stream's buffer no larger than twice what it
  still holds (twice, so that a stream read a little behind its window does not shrink and regrow on every read) and
  lets a drained one go, and a finished stream gives its buffer back. The allocation stays within the connection window
  plus twice what the streams hold unread (`stream.ReassemblyRetainedCapacityTest`); below that bound
  nothing changes. The fuzz invariant of every stream manager checks the count and the bound.
- TLS, `TrustConfig.Tofu` (the class of curl #23475, host verification where peer verification is off): Tofu validates
  no chain and the shared matcher refused a certificate for another name, but the key was stored for the host before
  that check: a server presenting another name's certificate on first contact (a default virtual host, or someone on
  the path) left its key pinned for the host, and the host's own key failed with `PinMismatch` from then on. The name
  is now checked before the store is touched (`VerificationNegativeTest.negative_tofuStillChecksTheNameOnFirstUse`). The
  store was also written when the chain was verified, before the server's CertificateVerify and Finished: a first contact
  that failed after its certificate still pinned the presented key. It is now written only once the handshake completed,
  over TCP and QUIC (`TofuCommitTest`), and before the connection is handed to the application: a connection closed at
  once still leaves its pin, a store that fails fails the connection over QUIC as over TCP, and one that does not answer
  is cancelled at the handshake timeout, which fails the connection (`api.TofuRuntimeTest`); a store that returns as the
  timeout fires counts as stored. A `put` that ends in `withContext` (or another scope builder) can still write the pin
  and end with the cancellation when the timeout fires as it completes: the connection then fails, and the next one
  finds the pin (`TofuStore.put`).
  A QUIC session reports what it holds through the new experimental `QuicTlsSession.trustCommitPending` and
  `commitTrust`, which the connection runtime calls; a transport that drives the session itself must call it after
  `HandshakeDone`, or a `Tofu` first contact is accepted and never remembered.
- QUIC client, compatible version negotiation (RFC 9369 section 4.1, RFC 9368): until it had Handshake keys the client
  switched its Initial keys to the version of every server Initial of another configured version, before the packet was
  authenticated, so one that did not decrypt left the switch in place (RFC 9000 section 12.2: such a packet is discarded),
  and a later Initial of the original version (from anyone who saw the client's first Initial) switched it back. A packet
  of another version now switches the keys only if it decrypts under them, and the version is fixed by the first such
  packet ("the first long header Version field that differs from the original version") or by a CRYPTO frame from the
  server; server Initials of any other version are dropped from then on (`core.ClientVersionLatchTest`). A Handshake
  packet of another version that comes before the server's first Initial switches nothing and waits for the Handshake
  keys, as before. One forged ACK-only Initial of another configured version from someone who saw the client's first
  Initial now fixes that version, as RFC 9369 section 4.1 reads (threat model 3.9).
- No Don't Fragment, no QUIC (RFC 9000 section 14). A UDP socket that cannot set DF on any of its traffic is not used:
  `DatagramIo.open` and `QuicEndpoint.bind` throw the new `QuicException.DontFragmentUnavailable` (its `family`, the new
  `IpFamily`, null for the whole socket: the JVM without `ksl` below JDK 19, Android or a system refusing both DF modes, the
  Kotlin/Native portable `ktor-network` socket, which used to send without DF, while a port in use there is still the
  accelerated socket's refused bind, an `IOException`, as is a bind address that does not resolve (naming it, not the
  stale errno `ktor-network` reports after `getaddrinfo` fails); an accelerated socket without DF is not
  used either, while one whose system refuses probe mode now gets DO mode, `KslUdpSocket.DF_DO`). On a socket with no DF
  for one address family (a dual-stack socket's IPv4 or IPv6 half, IPv6 on an AF_INET socket), datagrams to that family
  are not sent: that path closes, or on the active path the connection ends with a CONNECTION_CLOSE of NO_VIABLE_PATH
  caused by the refusal (such datagrams count in the new `EndpointStats.datagramsSkippedNoDf`, not in `datagramsSent`); a
  server drops datagrams from that family before any state or stateless answer, also with `loops > 1`, and
  `QuicEndpoint.noDontFragmentFamily` names it. `ConnectionLost.NoViablePath` can now carry a cause. The Ktor client
  sends such calls over TCP at once, with the new `FallbackReason.QuicUnavailable`; a server endpoint does not start; the
  Ktor server serves HTTP/1.1 and HTTP/2 only ("HTTP/3 is not served on port ..."), or HTTP/3 for one family without
  Alt-Svc for the other, and reports it in the new `KuicksilverApplicationEngine.http3Status`. There is no opt-out.
- Certificate revocation on OpenSSL 4: an `AnchoredCa` whose root is an intermediate CA is checked against its issuer's
  configured CRL again (OpenSSL 4 stops a partial chain's CRL checks below its trust anchor, where 3.5 checked the anchor
  as well): an intermediate that the root's CRL revokes fails with `VerifyReason.Revoked` (alert 44), and a configured
  CRL of an issuer that is not among the roots still fails closed (alert 51), as documented. A responder certificate
  whose validity time does not parse is refused (OpenSSL's `X509_cmp_time` reported it as neither before nor after).
- HTTP/3 server, Rapid Reset by STOP_SENDING (CVE-2023-44487; RFC 9114 section 10.5): the request-reset budget counted
  only the client's RESET_STREAM. A complete request whose response the client stopped at once with STOP_SENDING
  cancelled its handler in the Ktor engine and gave its stream back without spending anything, and a reset the client
  sent after our own STOP_SENDING was not counted either, so floods of either kind went on at full speed without end. A
  request the client abandons before our complete response, by RESET_STREAM or by STOP_SENDING, now spends one token of
  the budget, once per request whichever came first; a flood ends with `H3_EXCESSIVE_LOAD`. A request the server resets
  because the client made it malformed (MadeYouReset, CVE-2025-8671: a head without its pseudo-header fields, content
  that does not match its content-length, trailers too large) now spends a glitch token, as on HTTP/2; trailers cancelled
  at their deadline do not. The Ktor engine also ends a request whose handler it cancelled before the handler began its
  work (STOP_SENDING and a reset with `H3_REQUEST_CANCELLED`); before, such a request stayed open with its receive half
  for the connection's life and held off the GOAWAY idle close. Released 0.2.1 has no limit on HTTP/3 request resets at
  all (see the Rapid Reset entry below).
- Ktor client, CONNECT-UDP proxy (`proxies { connectUdp }`): the QUIC connection to the proxy itself was set up with the
  origin's TLS configuration. The origin's client certificate (`identity`) was presented to the proxy, a third party
  (CWE-200); the origin's pins (`TrustConfig.Pinned`) were applied to the proxy, which failed every request through a
  proxy with another key, and the origin's `TrustConfig.ExpectedName` replaced the proxy's name, so a proxy presenting
  the origin's certificate passed; `proxies { tls { } }` was ignored. The proxy hop now takes the proxy's own configuration exactly
  as the TCP hop to an `https://` proxy does (ADR-0023): the proxy's host as SNI and reference identifier, `proxies { tls { } }` or
  by default the origin's trust without its `ExpectedName` and pins, no client certificate unless `proxies { tls { } }` sets one,
  ALPN `h3`; a failed handshake with the proxy is `ProxyTlsException`, also when a later address of the proxy only timed
  out before any address completed its handshake. Its connections leave from endpoints of their own whose session cache is the proxies' (they resume no session, a
  full handshake each time). The origin's connection inside the tunnel keeps the
  origin's client certificate, trust and pins (threat model 3.29). 0.2.x is not affected: CONNECT-UDP is new in this
  release.
- Ktor client on Android: the Network Security Configuration was asked about the host of an `http://` or `ws://` URL
  as written, and it matches strings, so a rule for an address was passed by another spelling of it (`127.1` or
  `2130706433` for `127.0.0.1`, `[0:0:0:0:0:0:0:1]` for `::1`, `[::ffff:192.168.1.1]` for `192.168.1.1`). It is now
  asked about one spelling per address, which the refusal names too: an inet_aton-form IPv4 host as the dotted quad it
  names; an IPv4-mapped literal as its dotted quad, the address the connection goes to; another IPv6 literal in the text
  RFC 5952 recommends (lower case, no leading zeros, the longest run of zero groups as `::`), without its zone: the
  policy knows no interfaces, so a rule for `fe80::1` holds for `fe80::1%wlan0`. A host that has no such spelling now
  fails with an `IOException` before the policy is asked: a numeric host that platforms read differently (`010.0.0.1`,
  before a cleartext refusal), an IP literal that is no IPv6 address (before, the policy was asked about it as written),
  a host beginning with a dot (Android's policy threw `IllegalArgumentException` for it), and a name with non-ASCII
  characters, since the engine does not map an internationalised name to the A-label the rules name: the URL must carry
  the A-label. The [Ktor guide](docs/guide/ktor.md) lists the spellings. Pinned by `CleartextPolicyHostTest` and the
  `ClientH1Test` cleartext tests.
- HTTP/2 (RFC 9113 section 10.5; CVE-2019-9514, CVE-2019-9516, MadeYouReset CVE-2025-8671): two kinds of streams the
  peer makes us reset cost it nothing. A malformed request or response (section 8.1.1: missing or invalid pseudo-header
  fields, a zero-length field block, connection-specific fields, a content-length that does not match) is reset by the
  engine with PROTOCOL_ERROR, and that reset now takes from the glitch budget as the core's own stream errors do; and a
  request refused while the client's open and half-closed streams fill SETTINGS_MAX_CONCURRENT_STREAMS, once the
  SETTINGS carrying it were acknowledged (section 5.1.2: the peer knows the limit then), is a glitch too; one refused only
  because our handlers still hold streams the protocol has closed is not. Before, a client that read our RST_STREAM frames could send malformed requests
  without end, and one that let its 100 running requests finish between batches never had more than 4 x the limit
  refused in a row, so neither flood ended; both now end with ENHANCE_YOUR_CALM after the budget (10 000 by default).
  Refusals before our SETTINGS are acknowledged stay free. A driver's `reset` never throws when the budget runs out:
  the connection ends with the GOAWAY instead.
- HTTP/2 (RFC 9113 section 10.5, "Providing tiny increments to flow control in WINDOW_UPDATE frames"; "Implementations
  SHOULD track the use of these features and set limits on their use"): WINDOW_UPDATE frames were neither answered nor
  counted, so 100 000 increments of one byte went on without end. Each DATA frame we write on a window now allows one
  increment below 1024 bytes to it (at most 16 held); beyond those such an increment is a glitch. Readers that credit each
  frame they read, or what they read once their window is used up (Go's x/net/http2), stay free; larger increments stay
  uncounted, bounded by the 2^31 - 1 window.
- HTTP/3 server, Rapid Reset (CVE-2023-44487; RFC 9114 section 10.5): a request the client opened and reset at once (STOP_SENDING
  and RESET_STREAM) gave its stream's `MAX_STREAMS` credit back as soon as the transport was done with it, while the
  request's handler still ran, so a client kept any number of handlers running within a limit of 100 streams (measured
  against the Ktor engine before the fix: 101 handlers with 100 streams allowed, and growing). A request stream now
  counts toward the client's limit until the application is done with the request: in the Ktor engine until its handler
  returned; with `Http3Connection.acceptRequest` until the response ended (complete or abandoned), `reset` was called, an
  answer failed, or the application read the request body's failure. Every reset of a request stream by the client also
  spends a token of a reset budget of its own (1000, 33 a second; not for an H3_NO_ERROR reset after a complete response), so a reset flood ends
  the connection with `H3_EXCESSIVE_LOAD`. The Ktor engine cancels a handler once its client abandons the request
  (STOP_SENDING, a reset, or the connection lost) and its response was not yet sent in full. QUIC: a peer
  that reports `STREAMS_BLOCKED` at the limit we granted is told at once about streams that closed since our last
  `MAX_STREAMS`, or about the next one to close when none has, not only at the next half window.

- HTTP/3 (RFC 9114 section 10.5, RFC 9000 section 21.6): request heads that never completed were held without limit.
  Each request stream could park a HEADERS frame of up to 2 × `maxFieldSectionSize` read off the transport (its
  flow-control credit returned), with no cap per connection and no deadline before our own GOAWAY, so one client kept
  about 12.5 MiB and 100 readers for as long as it kept the connection alive. Now `Http3Settings.maxHeaderBlockTime`
  (new, 10 s, as `Http2Settings.maxHeaderBlockTime`) bounds every field section: a request head must be decoded within
  it of its stream's first byte or the stream is reset with `H3_REQUEST_REJECTED`, trailers and (on a client) response
  heads within it of their frame header or the request is cancelled with `H3_REQUEST_CANCELLED`; the connection lives
  on. A connection reads at most 8 × `maxFieldSectionSize` (512 KiB) of HEADERS frames at once: a frame's length is
  reserved before any of it is taken from the transport, and frames that do not fit wait with their bytes left in the
  stream's flow-control window. The client applies both to response heads. With WebTransport on, a server's
  WebTransport streams must send their signal and Session ID within the deadline too (else
  `WT_BUFFERED_STREAM_REJECTED`), and every peer's unidirectional stream its type (else `STOP_SENDING
  H3_STREAM_CREATION_ERROR`; spared only while its bytes so far can still be the type of a control or QPACK stream
  not seen yet, one such stream per missing type) and, for
  WebTransport, its Session ID. The Ktor server bounds `maxHeaderBlockTime` by `requestHeaderTimeout`.
- HTTP/3 (RFC 9114 section 10.5): reserved (GREASE) frames and empty DATA frames were free in any number, so 2 000 000
  two-byte frames in one request never ended the connection. The first 8 of a stream (and of the control stream) stay
  free; each further one spends a glitch token, as unknown frame types do, and a flood ends the connection with
  `H3_EXCESSIVE_LOAD`.
- Ktor server (RFC 9110 section 7.4): a request on a TLS connection (any scheme: the application sees it as https) whose
  host the certificate of its connection does not name was served like any other, so a browser that reuses a connection for another host of the same address (RFC 9113
  section 9.1.1, RFC 9114 section 3.3), or anyone who sends another `Host`, reached the application under the wrong
  identity. Such a request now gets `421 Misdirected Request` from the engine (with `Date`; neither routing nor the
  send pipeline runs), as does now the 425 for a non-replayable request a gateway forwarded from early data, which
  over HTTP/1.1 used to go through the application's send pipeline and over HTTP/3 lacked `Date` (RFC 9110 section
  6.6.1), over HTTP/1.1, HTTP/2 and
  HTTP/3; on HTTP/2 and HTTP/3 only its stream ends. The host is checked against the subjectAltName of the certificate
  that connection presented (the `sniSelector` choice, or the identity current at its handshake), as a client checks it:
  wildcards for one whole left-most label only, IP literals against iPAddress entries, never the subject CN, the port not
  at all. On a connector with an `sniSelector`, which may give each name its own client-certificate policy, a request
  must also be for the connection's SNI name (or an address when there was no SNI), else 421, so a request for a name
  that requires a client certificate cannot ride a connection that asked for none, nor the other way round (as nginx and
  Caddy do with client authentication). A plain connector answers 421 to an absolute-form `https://` target (no certificate secures it); origin-form
  requests are served as before. A connector whose every client is a trusted gateway turns the check off with the new
  `tlsConnector { allowMisdirectedHosts = true }`, or with the new `plainConnector { allowMisdirectedHosts = true }` in place of Ktor's
  `connector { }` (docs/guide/ktor.md, "Misdirected requests"). **Upgrading:** the check is on by default. A server whose
  certificate does not name every host and address its clients use (`localhost`, `127.0.0.1`, the server's IP) now
  answers those clients 421; the engine logs the reason at debug level (docs/guide/troubleshooting.md, "The server answers
  `421 Misdirected Request`"). Reissue the certificate; set `allowMisdirectedHosts` only on connectors that only a trusted
  gateway reaches. New for the check and for servers
  built on the libraries: `TlsConnection.localCertificates`, `QuicTlsSession.localCertificates`,
  `QuicConnection.localCertificates`, `TlsSocket.localCertificates` and `Certificate.matchesHost`.

- Ktor client, WebSockets (RFC 6455 section 4.1): the server's answer to the opening handshake was not checked beyond
  its status and its extensions, so a 101 from something that is no WebSocket server (a wrong or missing
  `Sec-WebSocket-Accept`, `Upgrade: h2c`, no `Connection: Upgrade`) or one choosing a subprotocol the client never
  offered opened a session; Ktor's plugin checks only the status and the engines never called its `verify()`. Over
  HTTP/1.1 the answer now needs `Upgrade: websocket`, a `Connection` with `Upgrade` and exactly one
  `Sec-WebSocket-Accept` that answers the key; over both protocols at most one `Sec-WebSocket-Extensions` and at most one
  `Sec-WebSocket-Protocol`, naming only what the request offered. Anything else fails the call with
  `WebSocketException` ("Handshake exception: …") before a session exists. The key is now the engine's own, 16 bytes from
  OpenSSL's CSPRNG and new for every connection: before, it was the key of Ktor's request body, sent again on every
  connection of the request (a followed redirect, a retry).
- Ktor engines, WebSockets (RFC 6455 section 10.4): uncompressed frames and messages had no size limit (Ktor's defaults:
  `Long.MAX_VALUE` on the server, `Int.MAX_VALUE` on the client), and Ktor's JVM reader allocates the whole length a
  frame header claims: a few 14-byte headers claiming 2 GiB each could exhaust a JVM or Android server's heap. Both
  engines now refuse a frame whose header claims more than `webSockets { maxMessageSize }` (new, 16 MiB by
  default), or that takes its message past it, with 1009 from the header, before any of its payload is read; a
  compressed message is held to the smaller of that and `PerMessageDeflate`'s `maxInflatedMessageSize` as it inflates,
  and a compressed frame whose header claims more than 8 times that plus 64 KiB is refused from its header too.
  Migration: an application that exchanges messages over 16 MiB must raise `webSockets { maxMessageSize }` (client engine and
  server engine configuration).
- Ktor client, WebSockets (RFC 6455 section 5.3): the masking keys came from `kotlin.random.Random` (Ktor's writers), which
  is not a CSPRNG on any platform, so an observer could predict the keys of later frames. Every frame the client sends is
  now masked with a new key from OpenSSL's CSPRNG.
- Ktor server, WebSockets (RFC 6455 sections 4.2.1, 4.2.2 and 11.3.1): a handshake without `Sec-WebSocket-Key` was
  answered 101 without `Sec-WebSocket-Accept`, and one with a key that is not 16 bytes, two keys, or a version other than
  13 was upgraded too. It now gets 400, or 426 with `Upgrade: websocket` for another version (400 over HTTP/3), with
  `Sec-WebSocket-Version: 13`, and the handler does not run; over HTTP/3 a missing `sec-websocket-version` is no longer
  made up as 13 (RFC 8441 section 5).
- Ktor client, proxy auto-configuration: a PAC script gets a `wss://` (and `https://`) URL as its origin only,
  `wss://host[:port]/`, on Apple platforms and Windows. A script found by WPAD, or fetched from a plain-`http` PAC URL,
  is code from the local network, and it can send what it is given out through `dnsResolve("<data>.attacker.example")`:
  a token in a WebSocket's path or query would leak (the class of CVE-2016-3763 in Android and CVE-2016-5134 in Chrome,
  which strip the same way since 2016; Firefox strips the path of every URL). This departs from RFC 6455 section 4.1,
  whose PAC rule asks for the resource name (an owner-approved security deviation; `ws://` URIs still reach the script
  whole). `engine { pacFullWebSocketUrl = true }` (*experimental*) gives the whole `wss` URI to the script the system
  settings name, given inline or by an `https://` or local `file:///` URL, never to one WPAD found or one fetched over plain
  `http://`
  ([Proxies](docs/guide/ktor.md#proxies), [RFC 6455 §4.1](docs/spec/rfc/6455.md#s4-1-connecting-through-a-proxy)).
  The development builds before this passed every script the whole `wss` URI.
- JVM: the native library extraction (`KslLoader`) no longer creates anything under the umask or an inherited ACL
  (CodeQL `java/local-temp-file-or-directory-information-disclosure`). The library was written through
  `File.createTempFile` (mode `0644` under the usual umask) and missing parents of `-Dkuicksilver.native.workdir` were
  created the same way; every file and directory is now owner-only in the creating call (`rw-------` for the library,
  `rwx------` for directories), and the library goes through a new `O_CREAT | O_EXCL` temp file and an atomic rename.
  A library is reused only when the process user owns it and nobody else may write it. No setup that loaded before is
  refused now; risks are mitigated or logged as warnings (`System.Logger` `io.kuicksilver.native`, by default
  `java.util.logging` on standard error)
  ([troubleshooting](docs/guide/troubleshooting.md#kslexceptionnativeload-or-kslloaderavailability-is-unavailable)):
  - Windows checked nothing beyond "is a directory": in a temp directory where other users may create files (a
    service's `C:\Windows\Temp`) another user could plant the library and change it between the hash check and
    `System.load`. The work directory now gets an ACL with one entry for the process user. A default directory with
    another owner, a junction or an ACL still granting others is replaced by a new private directory for the process;
    for `-Dkuicksilver.native.workdir` that is a warning. An elevated process uses `kuicksilver-native-<user>-admin`, so
    elevated and normal runs no longer share a directory whose files belong to the Administrators group. A library that
    cannot be replaced because another process has it loaded is written under a name with its hash.
  - When a directory above `<java.io.tmpdir>/kuicksilver-native-<user>` lets another user rename it (writable by others
    without the sticky bit, as an `emptyDir` at `/tmp` is, or owned by another user), the library goes to
    `$XDG_RUNTIME_DIR` or the user's cache directory instead, else stays in the temporary directory with a warning.
  - A default directory created first by another user, or a link there, gives a new private directory for the process
    instead of the `IntegrityMismatch` of 0.2; an explicit `-Dkuicksilver.native.workdir` is still refused. Such a
    directory is removed at exit, or on Windows (a loaded library cannot be deleted) by a later start.
  - The process user is now the owner of a file it creates, so a uid without a passwd entry (a container's
    `runAsUser`) no longer fails with "the user of this process cannot be determined" when `java.io.tmpdir` is
    read-only.
- C tests and the `ksl` fuzz harness write their files with mode `0600` and `O_NOFOLLOW`, and the fuzz driver checks
  a corpus file on its open descriptor instead of by name (CodeQL `cpp/world-writable-file-creation`,
  `cpp/toctou-race-condition`).
- Ktor client, HTTPS records (new in this release): reading a DNS answer took time cubic in the number of its records
  with distinct TargetNames, and nothing interrupted it: one answer of 64 KiB from a hostile or spoofed resolver (the
  system resolver over plain DNS, or an `HttpsRecordSource.Exchange` server, with no size limit there) held a thread
  for over a minute per lookup, and the lookup's timeout could not stop it. The read is now linear in the message: each
  TargetName is walked once and each owner's RRset parsed once, a message over 65535 bytes is refused (RFC 8484 section
  6: "This media type restricts the maximum size of the DNS message to 65535 bytes"), at most 16 CNAMEs per name and 16
  other HTTPS RRsets per answer are followed, a record's `mandatory` keys are checked in one merge pass, and the read
  checks the lookup's coroutine every 64 units of work, so the timeout and cancellation stop it. At most 32 ServiceMode
  endpoints of an RRset are tried, so a forged RRset cannot turn one request into thousands of connection attempts, and
  the record cache holds about 1 MiB at most each of records and addresses (an estimate of the objects' size), and no RRset or address list of over 64 entries.
  The `client.svcb` fuzz target checks the parse bounds.

## [0.2.1] - 2026-11-04

**Removed from Maven Central**, because its Kotlin/Native artifacts contained a local build path. Use 0.3.0-rc1 or newer.

### Added

- Supply chain (`docs/release.md`, "Supply chain: SBOM and provenance"): a CycloneDX 1.6 SBOM of every publication
  (64 documents: each platform publication, each module, the BOM), with the statically linked OpenSSL (version, tarball
  SHA-256, CPE, configure flags) and the `ksl` shim as components, checked against the CycloneDX schema; and an in-toto
  / SLSA provenance v1 statement (source commit, toolchain pins, OpenSSL tarball and configure flags, SHA-256 of every
  published file), signed with the release key. `local-release.sh` makes both, dry run included; they are attached to the GitHub release
  and not uploaded to Maven Central, so the deployment's file count is unchanged. The provenance reaches SLSA Build
  Level 1, not more: it is produced and signed on the machine that builds.
- Verifying a release (`docs/verifying.md`): `tools/verify/verify-release.sh <version>` downloads a version from Maven
  Central, checks every file's signature against the pinned release key and Central's `.sha1`, checks the GitHub
  release's SBOM and provenance when present (signatures, every subject digest, the source commit against the tag), and
  rebuilds from the signed tag the native libraries this host can build (on macOS: the two macOS JNI dylibs, the static
  archives of the Apple and Kotlin/Native Linux cinterop klibs, the three Android `libksl.so`), comparing them byte for
  byte with the published ones; `--offline <dir>` reads a local repository. The Linux and Windows JNI libraries and the
  Kotlin/Gradle outputs are reported as not rebuilt, with the reason. `tools/verify/verify-release-test.sh` (in the local
  gate) runs it on fixtures without network. The page also covers Gradle dependency verification for `io.kuicksilver`.
  The tag must be signed by the release key before anything is compared with it or built from it; from 0.2.1 a missing
  SBOM or provenance fails, and a file that does not download, a missing `.sha1` or a server-supplied name that is not
  a plain name (BOM, module file, directory listing, provenance subject) fails rather than being skipped.
- `context7.json`: the configuration of the Context7 documentation index (what it reads, a description, rules for coding
  agents, the 0.2.0 tag), and a release step that keeps it on the newest published version (`docs/release.md`).
- `docs/stability.md` and `SECURITY.md` state that Kuicksilver is not FIPS-certified and that the bundled OpenSSL is
  built without the FIPS provider; every release build checks the latter (`tools/check/openssl-no-fips.sh`).
- `docs/benchmarks.md`: a published benchmark table — the QUIC Interop Runner's goodput and crosstraffic, CPU time per
  transferred GB (cgroup accounting per container, over a plain router) and handshakes per second, for the JVM and
  Kotlin/Native interop images against quiche, quinn and msquic, with the method, the raw data (`docs/benchmarks/`) and
  the caveats (one Apple Silicon host; the amd64 peer images run under emulation, calibrated with an amd64 build of
  our own endpoint). `tools/bench/run-table.sh` regenerates it.
- Interop tooling: `KSL_INTEROP_TAG` makes `build-image.sh` and `run-local.sh` build and run
  `kuicksilver-interop[-native]:<tag>` instead of `:local`.
- Benchmark tooling: `KSL_BENCH_JAVA_OPTS` hands JAVA_OPTS to the JVM server of `tools/bench/cpu-transfer.sh` and
  `handshakes.sh` (a JFR recording into `/profile`, which is `$KSL_BENCH_WORK/profile`); `ksl-ctx-bench.sh` reports the
  server's share of a handshake with the hybrid X25519MLKEM768 key share and with X25519 alone; `kuicksilver-bench` has
  a `macosArm64` target and a `core` configuration (`CoreThroughputBenchmark` with the Null and the `ksl` crypto), and
  the interop endpoint a `macosArm64` executable, to profile Kotlin/Native with `sample` or Instruments
  (`docs/benchmarks.md`, "Profiling").

### Changed

- Ktor 3.6.1 (was 3.6.0). It fixes KTOR-9959, ktor-network's JVM socket writer spinning at 100 % CPU when a write
  answered 0, which the engines never used (their JVM sockets have their own writer, which stays). Applications on Ktor
  3.6.0 keep working: Kuicksilver supports Ktor 3.6.x.
- QUIC client (behaviour): when the server rejects a 0-RTT that carried anything (a stream opened before the handshake
  completed), the connection now closes with `QuicException.ConnectionLost.ZeroRttRejected`, which every such stream
  fails with, and nothing of them is sent again in 1-RTT. RFC 9001 section 4.6.2: "When 0-RTT is rejected, all
  connection characteristics that the client assumed might be incorrect ... The client therefore MUST reset the state of
  all streams". Before, the transport sent their data again in 1-RTT whenever the ALPN and the new limits allowed it. A
  connection that offered 0-RTT and opened nothing before the handshake goes on as before (except under
  `EarlyDataState.Required`), and `ConnectionEvent.EarlyDataRejected` is emitted only for it. The HTTP/3 layer reports
  the rejection as that `ZeroRttRejected`, never as a graceful end after a GOAWAY, and the Ktor client with
  `http3 { earlyData = true }` sends the requests of such a connection again once, on a new connection without 0-RTT,
  over HTTP/3 (`KuicksilverEventListener.retry`), a request with a streamed body that was waiting for the handshake
  too (its body was never touched); before, they fell back to HTTP/1.1 and the alternative was marked broken, which a
  rejected 0-RTT no longer does.
- Ktor client, HTTP/1.1: a response `Content-Length` with leading zeros (`0000000000000000000005`) is read as its value
  instead of failing as invalid when it has more than 18 characters (RFC 9110 section 8.6: "Any Content-Length field
  value greater than or equal to zero is valid"). A valid length of 10^18 bytes or more still fails the response, now
  with a `ParserException` that names it as this client's limit, not as an invalid length.
- Ktor server, HTTP/1.1 (behaviour): the engine answers `501 Not Implemented` (with `Connection: close` and the text
  "This server does not support CONNECT tunnels.") when the application answers a CONNECT with a 2xx, and logs a
  warning in the application log. A 2xx to CONNECT says the server "will switch to tunnel mode immediately after the
  response header section" (RFC 9110 section 9.3.6), and the engine cannot tunnel: the handler gets no connection.
  Before, the 2xx went out framed as an ordinary body and the connection served the next request, so the client's
  tunnel bytes were read as requests. The connection still closes after every CONNECT (RFC 9931 section 8).
  Tunnelling is planned for 0.3.0.
- QUIC: a lost connection no longer takes the bytes a peer sent before it (`QuicStream.input`): what was received is
  still read, up to the FIN when it came too (then the stream ends cleanly), and only then do reads fail with the
  `QuicException.ConnectionLost`. Before, every read failed at once, even with the whole stream received. A reset still
  fails the reads at once.
- HTTP/3 server: `QuicConfig.defaultStreamErrorCode` left at its default 0 (no HTTP/3 error code; a client reads it as
  H3_NO_ERROR, RFC 9114 section 9) becomes H3_REQUEST_REJECTED for `Http3Endpoint` and the Ktor engine's HTTP/3 side. It
  is the code of a request stream the QUIC layer gives up before the server saw it, which a client may then retry
  (sections 4.1.1 and 8.1); every stream the HTTP/3 layer handled is reset with a code of its own. A code set
  explicitly is kept.
- Ktor client: `Http3DiscoveryMode.H3Only` now fails an `http://` or `ws://` request with
  `UnsupportedOperationException` ("HTTP/3 needs an https URL") instead of sending it over cleartext HTTP/1.1. HTTP/3
  exists only for the `https` scheme (RFC 9114 section 3.1), and the mode promises HTTP/3 or a reported failure, never
  TCP.
- Ktor client: `Http3DiscoveryMode.H3Only` with a proxy configured now fails each `https` request with
  `UnsupportedOperationException` ("HTTP/3 cannot go through the configured proxy"), without contacting the proxy.
  It used to send the request over HTTP/1.1 through the proxy, silently breaking the mode's promise (HTTP/3 or a
  reported failure, never TCP); HTTP/3 cannot go through a proxy, as UDP through an HTTP CONNECT (CONNECT-UDP, RFC
  9298) or SOCKS5 proxy is not supported. `Auto` and `Preferred` with a proxy keep using HTTP/1.1 through it.
- QUIC performance, client and server (`docs/benchmarks.md`, "0.2.1: before and after"; `tools/bench`, 2026-10-21
  against the 2026-10-20 run of `c08bc57b`). Client CPU per GB: from quinn's interop server 18.2 → 8.4 s (JVM) and
  9.1 → 7.4 (Native), from quiche's 13.9 → 5.9 and 12.2 → 5.3, Kuicksilver against itself 6.7 → 4.9 and 5.4 → 3.6.
  Server CPU per GB 3.9 → 2.7 s (JVM) and 5.4 → 3.5 (Native); per handshake 1.06 → 0.95 ms and 0.92 → 0.79 ms (1390 →
  1524 handshakes per second on Native). No bulk transfer got slower, and the runner's goodput and crosstraffic
  cells are unchanged within their spread (one crosstraffic cell measured again, 16 interleaved rounds per image).
  - The receive path. A receive went to `Dispatchers.IO` to wait for the socket and came back to the endpoint loop:
    two thread hand-offs per receive batch, which cost more than the QUIC work when a batch holds a few datagrams (a
    sender whose datagrams arrive spread out, paced or one `sendmsg` each, as quinn's and quiche's interop servers
    send: 18 s of CPU per GB for the JVM client from quinn's server, half of it system time), and most on
    Kotlin/Native, whose IO dispatcher is a pool of its own. While datagrams keep coming, the loop now reads the
    accelerated socket on its own thread: what is queued, or what arrives within 1 ms and before the loop's next timer
    (not on Windows, whose 1 ms poll waits a 15.6 ms tick); the loop's queued work still runs after every 16 datagrams
    or 1 ms, and a multi-loop server's forward loop yields after every 16 forwarded datagrams too. The loop's own
    dispatcher can therefore block for up to 1 ms; on a caller-supplied `QuicEndpointConfig.dispatcher` the loop takes
    what is queued and never waits, as other work shares that thread (two endpoints on one dispatcher would otherwise
    each hold up the other's sends for 1 ms per quiet gap).
    `ksl_udp_recv` calls `recvmsg` before `poll` (Linux, Android, Apple; Windows still polls first), so a datagram
    costs one system call instead of two. The acknowledgement policy was not the cause and is unchanged: an ACK per
    receive batch of at least two ack-eliciting packets, at once after a gap; the packet numbers quiche and quinn skip
    on purpose cost at most one ACK each (`AckTrackerTest.skippedPacketNumbersCostAtMostOneAckEach`).
  - Kotlin/Native: `PacketBuffer`'s per-byte `get` and `set` check the index inline instead of calling the shared range
    check with a `String` argument, which Kotlin/Native compiled into a call per byte: the core benchmark
    (`CoreThroughputBenchmark`, in-memory loopback) moves 27 % more data per second with the Null crypto and 15 % more
    with AES-GCM. `WireReader` and `WireWriter` build their exceptions out of line for the same reason.
  - The endpoint's timer waits with `select { onTimeout }` instead of `withTimeoutOrNull`, whose expiry created and threw
    a `TimeoutCancellationException` (on Kotlin/Native a stack trace and a C++ unwind) at every timer.
  - A connection starts its DATAGRAM sender coroutine with its first datagram instead of at creation, so a connection
    that sends none does not throw a `CancellationException` through it when it ends.
- Interop endpoint (benchmark numbers): the hq server streams a file in 1 MiB writes instead of reading it whole (a
  1 GiB array and two copies per request, 0.9 s/GB of the JVM server's CPU), and forgets a connection when it ends
  instead of keeping every connection in a list it copied on each accept (a growing copy per handshake and 340 MB of
  heap after 13 000 connections on the JVM).
- POM: `<scm><connection>` is `scm:git:https://github.com/kuicksilver/kuicksilver.git` in every module's POM and the
  BOM's, was `scm:git:git://...`. GitHub turned the unauthenticated `git://` protocol off in 2022, so tools that read
  the POM's SCM connection (Maven's SCM plugins, dependency dashboards, source links) could not reach it.
- HTTP/3: a QUIC configuration that lets the peer open fewer than three unidirectional streams is refused with
  IllegalArgumentException instead of being used: by `Http3Endpoint.bind` (server), `connect` and `connectEarly`, by
  the Ktor server when it starts with `http3` on, and by the Ktor client engine when it is created (unless its discovery
  mode is `H1Only`). RFC 9114 section 6.2: the transport parameters "MUST allow the peer to create at least three
  unidirectional streams" (its control and QPACK streams); a peer of such a configuration could not start HTTP/3, and a
  Kuicksilver peer now closes the connection after three seconds. A configuration that used to start now fails fast;
  the value is not raised quietly.

### Fixed

- Ktor engines on Kotlin/Native: the TCP sockets they open and accept have `TCP_NODELAY` on, as on the JVM. With
  Nagle on, a request or response whose head and body went out in separate writes waited for the peer's delayed ACK
  (about 40 ms on Linux). ktor-network 3.6.1 fixed the same gap in its own accepted sockets (KTOR-10005).
- QUIC: an empty DATAGRAM (RFC 9221 section 4 allows a zero-length payload) queued behind one that filled the
  packet no longer overflows it. `DatagramPacketWriter.remaining` is 0 both when an empty payload fits and when no frame
  fits, and `write` wrote the 2-byte frame into the 0 or 1 byte left, which threw on the endpoint loop. `write` now returns
  false when the frame does not fit, and the datagram goes in the next packet. Found by the `connectionNull` fuzz target.
- Ktor server, HTTP/1.1: a request whose `Content-Length` has 19 or more significant digits (10^18 bytes or more)
  gets `413 Content Too Large` and the connection closes, instead of 400: RFC 9110 section 8.6 says "Any
  Content-Length field value greater than or equal to zero is valid", so such a length is too large to process
  (section 15.5.14), not invalid. Leading zeros no longer count towards the digits (`000000000000000000005` is 5).
- HTTP/3 client: a server that sends GOAWAY and closes with `H3_NO_ERROR` at once no longer fails `Http3Endpoint.connect`
  or `Http3Connection.client` now and then. When both arrived in one receive batch, the close could end the session before
  the control stream's GOAWAY was applied, and the start failed with "H3_NO_ERROR from Peer" instead of returning the
  connection with `goAwayReceived` set. The start now lets the control stream's reader finish what the server sent before
  its close (at most one second) before it decides (RFC 9114 section 5.2), also when the control stream came in the same
  batch and had not been accepted yet; a close before any control stream decides at once.
- QUIC on Kotlin/Native: a connection and an endpoint no longer each leak a small native buffer (the receive path's
  placeholder and the connection ID registry's key scratch were allocated outside the heap and never freed), which grew
  RSS by about 3 MB per hour under the soak's churn. `EndpointCore.close` also frees the endpoint's own buffers and keys
  when a connection's release throws.
- HTTP/3: a connection the peer closed (H3_NO_ERROR after GOAWAY, an idle timeout, a stateless reset, the client's own close on a rejected 0-RTT) is no longer
  reported now and then as a local `H3_INTERNAL_ERROR`. A session coroutine that failed with ktor-io's wrapper of the
  loss (a `ClosedWriteChannelException` whose cause is the `ConnectionLost`) could run before the session saw the
  transport's end and closed with `H3_INTERNAL_ERROR`, which the Ktor client also took as a reason to mark the
  alternative broken. A failure caused by the session's own lost transport now leaves the end to the transport's close;
  a `ConnectionLost` of another connection (a handler relaying elsewhere) is still an internal error.
- QUIC client: the server's first Initial fixes its Source Connection ID, an ACK-only one too (RFC 9000 section 7.2,
  "MUST discard any subsequent packet ... with a different Source Connection ID"); before, an Initial without CRYPTO
  left the SCID open and a later one with another SCID was still adopted. The one exception is msquic's: an Initial with
  nothing but ACK, PING and PADDING whose SCID is the client's own DCID (msquic's connection sends from it until it has
  the whole ClientHello) is processed, its ACK included, without fixing the SCID or recording its packet number.
- HTTP/3 client: a server that sends GOAWAY before the client's SETTINGS went out (it is stopping right after the
  handshake) no longer makes `Http3Endpoint.connect` and `Http3Connection.client` fail with "closed locally with
  H3_NO_ERROR" (the client's own idle close after GOAWAY, RFC 9114 section 5.2). The connection is returned with
  `goAwayReceived` set, and a request on it fails with the retry-safe `Http3Exception.RequestNotProcessed`; likewise when
  the server's own `H3_NO_ERROR` close after its GOAWAY comes first (RFC 9114 section 5.2 lets it close at once). Only
  these graceful ends are passed over: a protocol error after the GOAWAY (a second SETTINGS, `H3_FRAME_UNEXPECTED`) or
  the server's own error close still fails the start.
- HTTP/3: a response or request body whose stream came whole (its FIN and every byte before it) before the peer's
  CONNECTION_CLOSE is read whole however late its reader runs or the application reads it (RFC 9000 section 3.2, "Data
  Recvd"). The one-second drain grace after a lost connection cut such a reader too, and a response body reader started
  between the session's end and the cancellation of its scope was cancelled with it: the body ended with `H3_NO_ERROR`
  from the peer instead of the bytes (`ConnectionEndTest` on Linux, Windows, a loaded Android 7 emulator, macOS under
  memory pressure). The grace now applies only to readers of streams cut short, and a field section waiting for a
  dynamic-table insert fails once no insert can arrive any more instead of waiting. Whether a stream came whole is
  decided when the transport is gone, not at the HTTP/3 close: after a local close the last DATA and FIN may still
  arrive, and an unread body that came whole that way no longer kept the session waiting for the application.
- HTTP/3 client: a response stream that ends without HEADERS fails the request with `Http3Exception.MessageError` and
  aborts the stream with `H3_MESSAGE_ERROR` (a response without `:status` is malformed, RFC 9114 section 4.1.2). It
  was `Http3Exception.Protocol` with `H3_REQUEST_INCOMPLETE`, which section 8.1 defines for an incomplete request.
- HTTP/3: a request's `te: Trailers` (any case) is accepted; transfer coding names are case-insensitive (RFC 9110
  section 10.1.4), and only the exact lowercase `trailers` passed, so such a request was reset with `H3_MESSAGE_ERROR`.
- HTTP/3: the QPACK encoder-stream string ceiling follows the configuration: min(`qpackMaxTableCapacity`,
  `maxFieldSectionSize`), at least 64 KiB (at most 256 MiB), as RFC 9204 section 7.4 asks. It was a fixed 64 KiB, so with
  a raised table capacity and field-section limit a peer inserting a larger field into the dynamic table closed the
  connection with `QPACK_ENCODER_STREAM_ERROR`, though the same field sent as a literal was accepted.
- HTTP/3 server: a PRIORITY_UPDATE for a request stream the transport has opened but whose HEADERS have not arrived
  yet (a reordered stream 4 behind stream 8, or a request whose HEADERS are delayed) is now kept and applied when the
  request opens, as RFC 9218 section 7 asks; it was taken for a finished request and dropped. A PRIORITY_UPDATE naming a
  stream beyond the bidirectional stream limit the server granted closes the connection with `H3_ID_ERROR` (section
  7.2).
- HTTP/3 server: a client's MAX_PUSH_ID is now read instead of skipped. A value smaller than the previous one closes the
  connection with `H3_ID_ERROR` (RFC 9114 section 7.2.7), a payload that is not exactly one push ID with
  `H3_FRAME_ERROR` (section 7.1). The first valid one is free; since the server never pushes, every later one does no
  useful work and spends a glitch token, as an unknown frame does (section 10.5), so a flood of them, increasing values
  included, closes the connection with `H3_EXCESSIVE_LOAD`.
- HTTP/3: a field value with a control character other than HTAB (0x01–0x08, 0x0B, 0x0C, 0x0E–0x1F, 0x7F), in a
  regular field or a pseudo-header, makes the request or response malformed (RFC 9114 section 10.3): a received one is
  a stream error `H3_MESSAGE_ERROR`, and our own requests, responses and trailers with one fail locally with
  `IllegalArgumentException`. Only NUL, CR and LF were refused, so a value such as `a<ESC>b` reached the application
  and the Ktor engines.
- ksl: `KSL_OPT_MIN_VERSION` and `KSL_OPT_MAX_VERSION` accept only TLS 1.2 and TLS 1.3; TLS 1.0, TLS 1.1 or no bound are
  refused at the C level (RFC 9846 section 4.2.3 and appendix E.5: "MUST NOT be negotiated"). The Kotlin API never set
  them.
- TLS: a received `general_error` alert (117, RFC 9846 section 6.2) is reported by that name instead of `alert_117`, and
  in TLS 1.3 an error alert the peer sent at level warning is reported as `TlsException.AlertReceived` with its code
  instead of a generic protocol error (RFC 9846 section 6: error alerts count regardless of their level).
- TLS over TCP: `TlsConnection.keyUpdate(requestPeer = true)` called again before the peer answered the previous request
  now updates only our key (`update_not_requested`) instead of asking the peer again (RFC 9846 section 4.7.3, MUST).
- TLS over TCP: a connection never lets its key update epoch pass 2^48-1 (RFC 9846 section 4.7.3, MUST); the session
  that sent its last allowed KeyUpdate ends instead of sending another, also in answer to the peer. OpenSSL counts none.
- TLS: a ClientHello, or a TLS 1.3 ServerHello, whose `legacy_version` is not 0x0303 is refused with `protocol_version`
  (RFC 9846 sections 4.2.2 and 4.2.3, MUST); OpenSSL 3.5 accepted 0x0301 and 0x0302 next to `supported_versions`.
- TLS 1.2: a peer without Extended Master Secret is now refused during the handshake with a `handshake_failure` alert (the
  server on the ClientHello, the client on the ServerHello), instead of being dropped without an alert after both
  Finished messages (RFC 9846 appendix D, RFC 9325 section 3.6).
- TLS over TCP: a connection updates its sending key (TLS 1.3 KeyUpdate) every 2^23 records it wrote, before the AES-GCM
  record limit of RFC 9846 section 5.5 (MUST since RFC 9846; 2^24.5 records, about 384 GiB at full size). OpenSSL never does so by itself, so a
  very long-lived bulk connection kept one key for good.
- TLS over TCP on the JVM and Android: a write the transport had no room for is retried with the same bytes from
  another buffer (the JNI layer copies each call's bytes), and OpenSSL refused that retry with `bad write retry`
  (`SSL_R_BAD_WRITE_RETRY`), failing the connection with "ksl: TLS error". It took a full 16 KiB write behind a record
  that left the transport short of room, such as a server's session ticket after a pinned client certificate. TCP
  sessions now set `SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER`; `ksl_tcp_write` accepts the retry from any buffer holding the
  same bytes.
- TLS server: a server that used the client's server name now acknowledges it with an empty `server_name` extension
  (in EncryptedExtensions for TLS 1.3, in the ServerHello of a full TLS 1.2 handshake), as RFC 6066 section 3 requires;
  before, the extension was never sent. Also on an SNI override and on QUIC.
- Windows (mingwX64) TCP: a connect, send or receive no longer fails at random with "POSIX error 0: No error". The
  socket code read the Winsock error after Kotlin/Native had unpinned the buffer, which can reset it, so a pending
  connect or a would-block send/receive was taken for a failure. The error is now read right after each call (the POSIX
  code reads errno the same way).
- Windows (mingwX64) TCP: a connect to a listening local port could still fail with "POSIX error 0: No error" now and then.
  Kotlin/Native's return from a C call can itself reset the Winsock last error, so the error is now captured in C, in
  the same function as the Winsock call (a small cinterop shim); a failed connect without an error is taken as pending
  only when the socket's `SO_ERROR` shows none.
- Windows (mingwX64) TCP: a write waiting for room on a connection the peer reset could wait for ever. ktor-network's
  selector there wakes such a wait on `FD_WRITE`, and Winsock reports a reset as `FD_CLOSE` instead (POSIX `poll`
  reports the socket writable, so the send fails). The wait now ends when the read side sees the reset, and otherwise
  tries the send again every second, which fails on a reset connection; so the write fails with an IOException. On every
  Kotlin/Native platform, such a write also failed now and then with ktor's `ConcurrentIOException` instead of the
  connection's error.
- Windows (mingwX64) TCP: a connection closed while the peer was still sending could lose the response still being
  sent. The read loop's end (a graceful close, a stopped reader) shut the receiving direction down, and Winsock resets
  the connection when data arrives after `SD_RECEIVE`. On Windows the read loop now does so only at the end of the
  peer's stream; unread input stays buffered until the close, as on Linux.
- Windows (mingwX64) TCP: a read could wait for ever for data or an end of stream that had already arrived. `FD_CLOSE`
  (and, in some interleavings, `FD_READ`) can be lost by ktor-network's selector there, which re-issues `WSAEventSelect`
  every round and completes only the waits that match; Winsock records `FD_CLOSE` once. The wait for data now tries the
  receive again every second.
- Ktor server: with `port = 0` a TLS connector could start without HTTP/3 where the OS hands out TCP ports one after the
  other (Windows): each retry of the TCP + UDP pair took the next TCP number, and a run of UDP ports held by other
  sockets refused all 16 twins. The retries now alternate with pairs whose UDP port the OS picks first and TCP follows.
- HTTP/3 server: a client's PRIORITY_UPDATE now reaches the stream's scheduling before `ServerRequest.priority` shows it,
  so code that reacts to the new value finds the stream already scheduled by it (RFC 9218 section 7).
- HTTP/3 server: `goAway()` no longer throws when the client answers the GOAWAY by closing the connection at once (RFC 9114
  section 5.2). The transport's loss could reach the GOAWAY write before the session saw the close.
- Building from source on a clean machine (a fresh `GRADLE_USER_HOME`, as `docs/verifying.md` and a CI runner start):
  Gradle dependency verification failed, because an empty cache resolves other variants than a warm one (junit-bom
  `.module` files the Plugin Portal serves without a usable signature, JUnit, OpenTelemetry, protobuf and poko artifacts
  no trusted key covered). `gradle/verification-metadata.xml` now covers them (signature trust where the key verifies,
  a sha256 checked against Maven Central's `.sha1` and the Plugin Portal otherwise; the new keys are in the keyring).
  The keep-rule checks (`tools/check/android-keep-rules.sh`, `service-keep-rules.sh`) run the R8 pinned in
  `gradle/libs.versions.toml` (`./gradlew -q ksR8Jar`) instead of whichever one another build left in the cache.
- Ktor client, HTTP/1.1: a response whose `Content-Length` or `Transfer-Encoding` has whitespace other than SP and
  HTAB around a value (VT, FF, U+00A0) fails, and its connection is closed instead of reused (RFC 9110 sections 5.6.3
  and 8.6, RFC 9112 section 6.3 item 5). `Content-Length: 5<VT>` framed a 5-byte body and `Transfer-Encoding:
  chunked<U+00A0>` a chunked one, so with a proxy in front that framed the response otherwise the bytes behind it
  became the response to the next request (response splitting). A `Transfer-Encoding` that is not a list of transfer
  codings or that applies `chunked` twice (RFC 9112 section 6.1) fails the same way.
- Ktor server, HTTP/1.1: a response no longer carries both `Content-Length` and `Transfer-Encoding` (RFC 9112 section
  6.2: a sender MUST NOT). A `Content-Length` the application set on a streamed response, which Ktor frames with
  `Transfer-Encoding: chunked`, is dropped; before, both went out, and a client or proxy that framed the response by
  the length read the chunk framing as the body.
- Ktor server, HTTP/1.1: an application's status description with a character a reason phrase cannot hold (CR, LF,
  NUL; RFC 9112 section 4) is replaced by the registered reason of the code, or none. Before, it was written as it
  was: `HttpStatusCode(200, "OK\r\nX-Injected: 1")` split the response and added a field of its own.
- Ktor server, HTTP/1.0: the `Upgrade` field of an HTTP/1.0 request is ignored (RFC 9110 section 7.8: a server MUST
  ignore it), so a WebSocket route no longer answers an HTTP/1.0 client with `101 Switching Protocols`, a 1xx it
  MUST NOT get (section 15.2); the application does not see the field.
- Ktor server, HTTP/1.1: a pipelined request with an unsafe method (POST, PUT, DELETE, ...) now runs alone: its
  handler starts after the handlers of the requests before it have ended, and the next request is read only after it
  has ended (RFC 9112 section 9.3.2: pipelined requests may be processed in parallel only if they all have safe
  methods). Before, a pipelined DELETE could run while the PUT before it was still streaming its response. Pipelined
  GET, HEAD, OPTIONS and TRACE requests still overlap.
- Ktor server, HTTP/1.1: a request whose `Connection` field lists `close` (`close, TE`, `keep-alive, close`, or on a
  second `Connection` line) ends the connection after its response, which now says `Connection: close` (RFC 9112
  section 9.6); so does an HTTP/1.0 request without `keep-alive`. The `close` the engine announces (here, when the
  server stops, for a CONNECT, or for an HTTP/1.0 body the close delimits) is added to the options the application put
  in its `Connection` field (`Connection: X-Hop` becomes `X-Hop, close`; a contradicting `keep-alive` goes), so the
  hop-by-hop fields they name are still removed by an intermediary (RFC 9110 section 7.6.1). Before, only a field of
  exactly `close` was announced, `keep-alive, close` or HTTP/1.0 with `Connection: TE` kept the connection open and
  served the next pipelined request, and the engine's `close` replaced the application's options.
- Ktor server, HTTP/1.1: every final response carries a `Date` field unless the application set one (RFC 9110
  section 6.6.1: an origin server with a clock MUST send it), the engine's own 400, 408, 414, 431, 501 and 505
  included. Before, only the DefaultHeaders plugin added it.
- Ktor server, HTTP/1.1: what the application writes for a response to HEAD, or for a 1xx, 204 or 304 response, is
  dropped; the fields stay (RFC 9110 section 9.3.2: the server MUST NOT send content in the response to HEAD). Before,
  `head("/") { call.respondText("x") }` without the AutoHeadResponse plugin sent `x`, which a keep-alive client read
  as the start of the next response. The engine's own `400 Bad Request` refusing a HEAD request keeps its fields and
  carries no content either.
- Ktor server, HTTP/1.1: a 1xx or 204 response no longer carries `Content-Length` or `Transfer-Encoding`, and a 304
  no longer `Transfer-Encoding` or the `Content-Length: 0` Ktor adds for empty content (RFC 9110 section 8.6: a server
  MUST NOT send Content-Length in a 1xx or 204 response, nor in a 304 one other than the 200's length). Before,
  `call.respond(HttpStatusCode.NoContent)` said `Content-Length: 0`, and a streamed 204 or 304 said
  `Transfer-Encoding: chunked`.
- Ktor server, HTTP/1.1: after a 400, 501 or 505 refusal (and a 400 for a malformed chunked body) the server reads and
  drops what the client is still sending for up to 2 s before it closes, as it did after a 431 (RFC 9112 section
  9.6: close in stages). Before, it closed over the unread rest of the request, the kernel answered with a reset, and
  the client could lose the 400.
- Ktor server, HTTP/1.1: a Host field that is not `uri-host [":" port]` (`Host: a b`, `[::1`, `h:x`, `a%zz`) gets 400
  and the connection closes (RFC 9112 section 3.2: a server MUST respond with 400 to a Host with an invalid value); so
  does an absolute-form target with such an authority. Before, only `/?#@` and a trailing colon were refused, and the
  rest reached `serverHost` and `serverPort`. A trailing colon (`Host: a.example:`, an empty port, valid by RFC 3986's
  `port = *DIGIT`) is now accepted as the default port instead of refused; a port above 65535 (`Host: h:99999`), which
  names no TCP port (RFC 9110 sections 4.2.1 and 4.2.2), gets 400, in an absolute-form target too.
- Ktor server, HTTP/1.1: a request field name that is not a token (with DEL or a byte above 0x7F, RFC 9110 section
  5.1) gets 400. A field value that starts with a Unicode space (U+00A0, U+2000, ... sent as obs-text) now reaches
  the application as sent: OWS is only SP and HTAB (section 5.6.3) and obs-text is opaque field content (section
  5.5), but Ktor's parser skipped it, so `X-A: <U+00A0>a` arrived as `a`, and `Content-Length: <U+00A0>5` framed a
  5-byte body while a front proxy that finds the value invalid frames none (request smuggling); such a
  `Content-Length`, `Transfer-Encoding` or `Host` is now invalid and gets 400.
- Ktor server, HTTP/1.1: a request field value with a control character other than HTAB (NUL, VT, FF, DEL) gets 400
  and the connection closes (RFC 9110 section 5.5: a recipient of NUL in a field value MUST reject the message or
  replace it). Before, Ktor's parser refused only CR and LF, and a NUL reached the application.
- Ktor server, HTTP/1.1: the request-target must match its form (RFC 9112 section 3.2): an origin-form path and query
  of RFC 3986 characters, an absolute-URI, the authority-form for CONNECT only (with a host, not `CONNECT :443`, and
  a port from 1 to 65535, RFC 9110 section 9.3.6), `*` for OPTIONS only. Any other target is an invalid request line
  and gets 400 (section 3.2); a GET or HEAD whose path or query only has characters to encode (`|`, `{`, `^`, `[`,
  which browsers send unencoded, and non-ASCII bytes) gets `301 Moved Permanently` to the target properly encoded
  instead, the other answer section 3.2 names, once the rest of its head is valid (a missing, repeated or invalid Host
  or faulty framing gets its own 400 or 501). Before, any run of non-whitespace reached routing.
- Ktor server, HTTP/1.1: the request line is checked before Ktor's parser reads it. A method that is not a token
  (`G"ET`, RFC 9112 section 3.1), a control character other than the whitespace section 3 allows as a separator, or a
  Unicode space (U+00A0), which Ktor's parser took as a separator, gets 400. A request in a higher minor version
  (`HTTP/1.2`) is processed as HTTP/1.1 instead of refused (RFC 9110 section 6.2), and one in another major version
  (`HTTP/2.0`, `HTTP/0.9`) gets `505 HTTP Version Not Supported` instead of 400 (section 15.6.6).
- Ktor server, HTTP/1.1: a request line longer than 8 KiB (a request-target longer than the server parses) gets
  `414 URI Too Long` instead of 400 (RFC 9112 section 3: the server MUST respond with 414), and what follows is read and
  dropped for a while before the close, as after a 431. A field line over 8 KiB still gets 400, and a method longer
  than the line limit gets `501 Not Implemented` (section 3: a server SHOULD answer a method longer than any it
  implements with 501).
- Ktor server, HTTP/1.1: `Content-Length` and `Transfer-Encoding` values with whitespace other than SP and HTAB
  around them (VT, FF, U+00A0) are refused with 400 and the connection closed (RFC 9110 sections 5.6.3 and 8.6, RFC
  9112 section 6.3 items 4 and 5). They were trimmed as Unicode whitespace, so `Content-Length: 5<VT>` framed a 5-byte
  body and `Transfer-Encoding: chunked<U+00A0>` a chunked one, while a front proxy that ignores the invalid field
  forwards those bytes as the next request (request smuggling). `Transfer-Encoding` is now parsed as a list of transfer
  codings (RFC 9112 section 6.1): a value that is not one, or that applies `chunked` twice, gets 400, and a coding the
  server does not implement before the final `chunked` (`gzip, chunked`, also `identity, chunked`) gets 501 instead of
  400 (section 6.1); `identity` is no longer ignored, as it is no transfer coding since RFC 7230.
- Ktor client: a request through an HTTP proxy no longer sends the URL's userinfo and fragment in its absolute-form
  request line (RFC 9110 section 4.2.4: a sender MUST NOT generate userinfo in a target URI; section 7.1, RFC 9112
  section 3.2.2): `http://user:pass@host/p?q#frag` went out as `GET http://user:pass@host/p?q#frag`, the origin's
  credentials in clear text to the proxy and its logs; it is now `GET http://host/p?q`.
- Ktor server, HTTP/1.1: a request in absolute-form (`GET http://a.example/x HTTP/1.1`) is accepted and routed by its
  path and query, with the target's authority as the host and the Host field ignored (RFC 9112 section 3.2.2, two
  MUSTs); before, routing saw the whole URI (404) and the host came from Host. An "http" or "https" target with an empty
  host (RFC 9110 section 4.2.1) or with userinfo (section 4.2.4) gets 400.
- Ktor server, HTTP/1.1: a response the application marks `Connection: close` now ends the connection after it, and
  no further pipelined request is processed (RFC 9112 section 9.6); before, the next request ran and was answered and
  the connection stayed open. The next pipelined request is now read once the previous response's head is out.
- Ktor client, HTTP/1.1: a request body (a `ReadChannelContent`, `WriteChannelContent` or byte array) whose length
  differs from its Content-Length fails the request and closes the connection (RFC 9112 section 6.3: the server takes
  that many octets as the body). A shorter one went out as complete and its connection was kept, so the server waited
  for the rest or read the next request as it; a longer one sent its excess where the next request goes (section 11.2).
  The excess is no longer sent, and the producer of a longer streamed body is cancelled rather than left waiting.
- Ktor client, HTTP/1.1: the keep-alive connection of a response whose body was read to its end is back in the pool
  when the application sees that end, so the request it sends next reuses it. Before, the body ended first and the
  connection was released a moment later, when the body's reader completed: a request sent in between (a thread
  preempted there, as on a slow Android emulator) found no idle connection and opened another one. A streamed request
  body still being sent when the response has been read never delays the response's end: after a response that would
  keep the connection, it is not reused and closes once the upload ends or the call does (before, it went back to the
  pool only when its sender completed); after one that does not (`Connection: close`, HTTP/1.0, a close-delimited or
  failed body), it closes at once and the upload stops (RFC 9112 section 9.5).
- Ktor client, HTTP/1.1: a response head cut before its empty line (the server closed the connection in the middle of
  the header section) now fails the request with `ClosedReadChannelException` instead of passing for a complete
  response without fields (RFC 9112 section 8: the client MUST record it as incomplete); a redirect without its
  `Location` or a 200 with an empty body were the result. The proxy's response to `CONNECT` fails the same way. An
  idempotent request on a pooled connection is still retried once on a fresh one.
- Ktor client, HTTP/1.1: a response whose head holds a control character other than HTAB (NUL, a bare CR, 0x01-0x1F,
  0x7F) in a field value or the reason phrase now fails with `ParserException` and its connection is closed (RFC 9110
  section 5.5: NUL, CR and LF in a field value MUST be rejected or replaced, other control characters are invalid);
  before, `X-A: a<NUL>b` reached the application. The proxy's response to `CONNECT` is checked the same way.
- Ktor client, HTTP/1.1: a response field folded over several lines (obs-fold, a line that starts with SP or HTAB) is
  now unfolded into one value with a space, as RFC 9112 section 5.2 requires of a user agent; Ktor's parser failed
  such a response.
- Ktor client, HTTP/1.1: a status code must be exactly three digits in 100..599 (RFC 9112 section 4, RFC 9110 section
  15); `HTTP/1.1 20` and `HTTP/1.1 2000` without a reason phrase and `HTTP/1.1 600` were taken as statuses 20, 2000
  and 600, and now fail with `ParserException`. A response in `HTTP/1.2` or a later minor version is processed as
  HTTP/1.1 (RFC 9110 section 6.2) instead of failing.
- Ktor client: an HTTP proxy's interim 1xx responses (100 Continue, 103 Early Hints) before its answer to `CONNECT` are
  skipped, at most 5 as for a request, instead of failing the tunnel with an `IOException` (RFC 9110 section 15.2: a
  client MUST be able to parse 1xx responses it did not expect).
- Ktor client, HTTP/1.1: a request body with a transfer coding of its own (`Transfer-Encoding: gzip` in the request's or
  the content's headers) now goes out with `chunked` added as the final coding and without `Content-Length` (RFC 9112
  sections 6.1 and 6.2). The head said `Transfer-Encoding: gzip` over a chunk-encoded body, which a server reads until
  the connection closes, and a body with a length sent both fields.
- Ktor client, HTTP/1.1: an idle pooled connection on which the server sent something no request asked for (typically
  `408 Request Timeout` before closing it) is no longer reused; the next request goes on a fresh connection. Before,
  that 408 was returned as the answer to the next request.
- Ktor client: an `Alt-Svc` alternative whose `ma` is too large to represent (`ma=99999999999999999999`) is kept with a
  lifetime of 2147483648 seconds instead of being dropped (RFC 7838 section 3.1, RFC 9111 section 1.2.2); an `ma` with a
  sign (`ma=+5`) is no delta-seconds and makes its alternative invalid.
- Ktor client, HTTP/1.1: an HTTP/1.0 response with `Transfer-Encoding` is no longer chunk-decoded: its framing is
  faulty even with a `Content-Length` (RFC 9112 section 6.1), so the body is read as sent until the server closes the
  connection, which is then not reused.
- QUIC: a datagram carrying an Initial packet now always reaches 1200 bytes (RFC 9000 section 14.1: a client pads every
  such datagram, a server every one with an ack-eliciting Initial). When the packet expected to pad the datagram did not
  fit behind the Initial or Handshake packet (a ClientHello ending in the last 64 bytes before 1200 with 0-RTT data
  queued, or a server flight ending there with 1-RTT frames queued), the datagram left short, the peer dropped it, and
  every retransmission repeated the same layout. The packet with no room behind it now carries the PADDING frames.
- QUIC: a server whose anti-amplification budget is below 1200 bytes no longer sends an ack-eliciting Initial packet (a
  PTO probe or CRYPTO data) in a datagram of the budget's size, which RFC 9000 section 14.1 forbids and the client drops.
  The Initial data waits until the client's next datagram raises the budget (section 8.1); an Initial ACK and Handshake
  data still go out within the budget, and no PTO is armed while no probe can be sent (RFC 9002 section 6.2.2.1).
- QUIC: a server discards an Initial packet carried in a datagram below 1200 bytes wherever it sits in the datagram
  (RFC 9000 section 14.1). Only an Initial first in the datagram was checked; one coalesced behind another packet was
  processed.
- QUIC: a packet that is not built takes no packet number. A packet without room for its header and the 4 bytes after
  it, or for the bare CONNECTION_CLOSE of a closing connection, or with nothing to carry used up a number on every poll
  (gaps are legal, RFC 9000 section 12.3, but a closing server below its anti-amplification budget spent one per
  attempt). With 20-byte connection IDs (`connectionIdLength = 20`) and an anti-amplification budget of 64 to 70 bytes the
  long header did not even fit: writing it threw and the connection failed with an internal error.
- QUIC: the Stateless Reset check follows the first packet of a datagram (RFC 9000 section 10.3.1: "the comparison MUST
  be performed when the first packet in an incoming datagram either cannot be associated with a connection or cannot be
  decrypted"). A datagram whose first packet does not open is checked even when a later packet of it is processed; one
  whose first packet is an Initial the server discards for the datagram's size is not (it no longer counts in
  `ConnectionStats.invalidResets`). A datagram led by a duplicate is not checked either, and one led by a packet of a
  space whose keys were discarded is checked but not counted: `invalidResets` counts only datagrams whose first packet
  was not ours or did not authenticate.
- QUIC: a CONNECTION_CLOSE that does not fit the room left in its packet (a server closing below its anti-amplification
  budget with a long reason) now goes out with its reason cut to fit (RFC 9000 sections 10.2.1 and 10.2.3). The frame
  was skipped, and the packet, holding only padding, still counted as the close, so the peer never learned of it.
- QUIC: the reason phrase of a CONNECTION_CLOSE that is cut (to 1024 bytes, or to fit its packet) ends on a whole
  character, so the peer receives valid UTF-8 (RFC 9000 section 19.19). The encoded bytes were cut anywhere, which could
  leave half of a multi-byte character at the end.
- QUIC: the spin bit of every 1-RTT packet is now a random value instead of always 0 (RFC 9000 section 17.4 recommends
  this for an endpoint that does not spin, as kuicksilver never does), so the bit tells an on-path observer nothing.
- QUIC server: a client's 1-RTT packets that arrive before its TLS Finished is verified are held and processed only
  once the handshake completes (RFC 9001 section 5.7). Their frames, stream data included, were applied at once, even
  when they came in the same datagram as a Finished (or client certificate) that then failed verification. Up to 32
  such packets are held (`QuicLimits.undecryptablePackets`, shared with packets waiting for keys); the client resends
  what was dropped.
- QUIC: a peer's first key update no longer closes the connection with KEY_UPDATE_ERROR when it arrives before any
  1-RTT packet of the first key phase was processed (RFC 9001 section 6.2), for instance when the peer updates right
  after the handshake and its earlier 1-RTT packets were lost. The packet is now taken as the update.
- QUIC: sending a DATAGRAM (or an HTTP/3 datagram) no longer closes the connection with an internal error when the
  packet being built has exactly 66 bytes left. The room offered to the datagram was one byte too large there (a 64-byte
  payload, whose Length field takes 2 bytes), so the frame overflowed the packet (RFC 9221 section 5). The room is now
  the largest payload whose whole frame fits, for every size.
- QUIC: Initial packets that fail authentication now count toward the AEAD integrity limit with the rest (RFC 9001
  section 6.6: "across all keys"), and in `ConnectionStats.authenticationFailures`. The limit (2^52 for AES-128-GCM)
  stays out of reach, so this changes the count, not when a connection closes in practice.
- QUIC client: 0-RTT packets count toward the AEAD confidentiality limit of the 0-RTT key, and 0-RTT sending stops at
  the limit, the rest of the early data waiting for 1-RTT (RFC 9846 section 5.5, RFC 9001 section 6.6). The limit
  (2^23 packets for AES-GCM) is far above what a client sends before the server's answer, so in practice nothing
  changes.
- QUIC, Linux and Apple platforms: a UDP send interrupted by a signal (`EINTR`) is retried instead of failing the
  socket; on Linux an interrupted GSO send no longer withdraws GSO.
- TLS: a server context without session ticket keys (a QUIC server with tickets off, a keyless SNI override base) no
  longer falls back to OpenSSL's own random ticket keys: it sends no ticket (RFC 9846 section 4.7.1 allows none) and
  resumes none, also when a ticket is requested explicitly after the pin verdict. A keyed SNI override under a keyless
  base context now seals its tickets with its own keys instead of the base context's random ones.
- TLS: a session ticket now resumes only under the server name it was issued for (RFC 6066 section 3: a server "MUST
  NOT accept the request to resume the session if the server_name extension contains a different name"). Virtual hosts
  of one server (an `sniSelector` returning overrides with the same trust, hence the same session context, and the
  process-wide ticket keys) accepted each other's tickets: a client offering `a.test`'s ticket with the name `b.test`
  resumed `a.test`'s session and never saw `b.test`'s certificate. Such a ticket, or one without a server name when
  the connection has one (and the reverse), now runs a full handshake and gets a new ticket. Tickets issued before this
  release are not resumed (one full handshake each).
- Ktor client: an HTTP/3 connection whose handshake completed just as the connect timeout fired is closed. It was
  dropped by the timeout and stayed open with nobody holding it until its idle timeout.
- QUIC: a peer's RESET_STREAM never reads as the end of the stream. The core answers -1 both at a FIN and at a reset;
  when the reset's event had not reached the stream yet (the loop's flush waiting in a blocking send), a read that
  pulled the core took the -1 for a clean end, `readAvailable` answered -1 and `closedCause` stayed null. The input now
  asks the core which it was and fails with the reset.
- Ktor server, HTTP/1.1: an upgrade request (WebSocket) whose handler failed before any response started, its error
  response failing too, no longer takes the connection's coroutine down with it. The failure was rethrown out of the
  connection's pipeline: the connection was reset, the responses pipelined before it were lost, and the exception
  reached the thread's uncaught exception handler (a crash on Android). The connection now ends with a close after
  those responses, and any failure that still reaches an HTTP/1.1 connection's coroutine is logged, as for HTTP/3.
- Ktor server, HTTP/1.1: a pipelined request with `Expect: 100-continue` behind a slow response no longer gets a 408
  while its client correctly waits for the `100 Continue` (RFC 9110 section 10.1.1). The `100 Continue` waits behind
  the earlier responses, but the body deadline started when it was queued; it now starts once those responses are
  written.
- Ktor server, HTTP/1.1: a refused request (400 for a malformed head or framing, 431 for a head over the size limit)
  behind pipelined requests whose responses filled the response queue got no answer: the refusal was dropped and the
  connection closed after the earlier responses. It now waits its turn behind them
  (RFC 9112 sections 3.2 and 6.3 require the 400; RFC 6585 section 5 the 431).
- Ktor server, HTTP/1.1: the 400 for a malformed request said `HTTP/1.0`. It now says `HTTP/1.1`, the highest
  version the server conforms to, as every other response does (RFC 9110 section 6.2: a server SHOULD send it).
- Ktor server, HTTP/1.0: a response of unknown length (a streamed body) to an HTTP/1.0 request no longer carries
  `Transfer-Encoding: chunked`, which a server MUST NOT send unless the request indicates HTTP/1.1 (RFC 9112 section
  6.1). Its body now goes out as is, delimited by the close of the connection (section 6.3 item 8), and the response
  says `Connection: close` (section 9.6), also to a client that asked for keep-alive. Before, an HTTP/1.0 client read
  the chunk framing as part of the body. Responses of known length keep their Content-Length and keep-alive.
- HTTP/3: a peer that resets a stream while its trailers wait for the QPACK encoder stream now fails the body with
  the reset as an `Http3Exception`. Before, the reader got the runtime's internal "stream abandoned while blocked"
  exception, and the stream's Stream Cancellation went out twice (RFC 9204 section 4.4.2).
- HTTP/3 server: a CONNECT request (classic or Extended, WebTransport among them) carrying `content-length` no
  longer has its tunnel bytes checked against it. A CONNECT has no content and what follows its header section is the
  tunnel (RFC 9110 section 9.3.6, RFC 9114 section 4.1.2), so `content-length: 0` followed by tunnel DATA failed the
  stream with H3_MESSAGE_ERROR.
- Ktor client, HTTP/1.1: a request with `Expect: 100-continue` now waits for the server before sending its body (RFC
  9110 section 10.1.1). Before, the body followed the head at once, so a server that refuses it (417, 401) received it
  anyway. The body now goes out on a 100 Continue, or after 1 s without an answer (as Ktor's CIO engine and curl); a
  final response first is the answer, the body is never sent and that connection is not reused. A 417 is the exception:
  the request is repeated once without the expectation, as the RFC recommends and CIO does.
- Ktor client: a request that completes just as its socket timeout expires keeps its response. The inactivity
  watchdog could still act after the request had returned (a timer that already fired is not stopped by cancelling the
  watchdog, nor is one firing on another thread), so the response was replaced by a `SocketTimeoutException` and, over
  HTTP/1.1, the connection was closed under it. The request's end and the expiry now settle once: whichever comes
  first wins.
- Ktor client: a 421 (Misdirected Request) from the origin itself leaves the origin's cached alternatives. Only a 421
  from an alternative removes it (RFC 7838 section 6); before, a 421 received over HTTP/1.1 also dropped every
  alternative of the origin. A 421 is not authoritative for the origin (RFC 9110 section 15.5.20), so its `Alt-Svc` is
  not learned either.
- Ktor client: a 421 from an alternative removes only that alternative from the origin's cache (RFC 7838 section 6);
  the origin's other alternatives stay. Before, it removed all of them.
- Ktor client: `close()` lets the calls already made finish, as Ktor's CIO engine does: a request in flight or still
  queued for the connection limit gets its response, and the pools, sockets and selector close after the last call
  ends. Before, the cleanup ran at once and closed them under those calls, which failed with a bare
  `CancellationException` (one a caller could take for its own cancellation). A call made after `close()` fails with
  Ktor's `ClientEngineClosedException`, as does one the HTTP/1.1 pool turns away once shut down.
- HTTP/3: a body never waits forever when the connection ends under it. A response that arrived with the connection's
  close was returned with a body whose pump never ran (it was launched into the connection's already cancelled scope),
  so reading it hung; and when the connection ended while a response or a request body was being written, the
  application's writes hung once the channel's buffer was full. The body and trailers now fail with the connection's
  error, and so do those writes.
- HTTP/3: a response or request body whose last bytes came with the peer's CONNECTION_CLOSE is read whole. When the
  connection is lost, the readers of the peer's streams (message bodies, control and QPACK streams) now go on until
  their input ends, at most one second, before the connection's coroutines are cancelled; before, they were cancelled at
  once and the body failed with the connection's error. A reader the application does not keep up with is cut after
  that second. This holds for a response whose headers came with the close too: its body's reader started
  after the connection's coroutines were gone and never ran, and the body failed with H3_NO_ERROR, unread.
- QUIC: data and FIN received just before a CONNECTION_CLOSE are delivered. A peer that sends its last bytes and closes
  at once (Firefox closes its WebTransport connection right after the session's WT_CLOSE_SESSION and FIN) lost them when
  the close was processed before the application read: the reads failed with the connection's end.
- HTTP/3: an application that cancels a request body (server) or a response body (client) now stops the stream at
  once with STOP_SENDING (`H3_NO_ERROR` on the server, `H3_REQUEST_CANCELLED` on the client). Before, the stream was
  stopped only when the peer sent its next DATA, so a peer that paused kept the stream and its flow-control credit.
- QUIC server: Retry tokens are sealed with a counter nonce per key instead of 64 random bits, so AES-GCM never sees a
  nonce twice under one key. Random nonces crossed NIST's 2^-32 collision bound after about 92,000 tokens per hourly
  key (93 s at the default stateless rate limit of 1000 per second); a repeat an attacker observed among its own tokens
  would give away the key's GHASH key and let it forge Retry tokens for other addresses while that key lives.
- HTTP/3 scheduling: the control and QPACK streams are now sent before every request stream, whatever urgency the peer
  asks for. Before, they were urgency 0 like any other stream, so a request at u=0 (non-incremental) with a stream id
  below theirs had its whole response sent ahead of them: a QPACK insert that the response's own header or trailer
  section needed, or a GOAWAY, waited behind the body (only on that client's own connection).
- QUIC: `QuicPath.remoteAddress` reports each path's own peer address. Before, every path reported the connection's
  current one: on a server whose client migrated, the path the client left (in `PathEvent.Changed.old`,
  `QuicConnection.paths` and the path-change log line) showed the client's new address.
- TCP and TLS sockets of the engines (JVM, Android, Kotlin/Native): when the application's stream failed mid-response
  (a handler that threw) or a write loop failed, the connection ended as if the stream were complete: a FIN on a plain
  connection, `close_notify` and a FIN on a TLS one. The peer saw a clean end of a cut stream, and a response delimited
  by the connection's close passed for the whole one. Such a connection now ends with a reset (`SO_LINGER` 0; on TLS
  without `close_notify`), and the peer gets an error. An aborted connection (a client that stopped reading, a stop
  past its grace period) is reset without a FIN ahead of the reset: the JVM writer shut its output down first, and the
  Kotlin/Native socket shut both directions down instead of resetting, so the kernel kept the unsent bytes until TCP
  gave up on the peer.
- TLS sockets of the engines (`kuicksilver-ktor-network`): a TLS session that failed (a reset, a TLS error) could end
  the application's read channel cleanly instead of failing it. When the failure was there before the application
  opened its channel, or landed between two reads of the copy after the last bytes, ktor's `copyTo` returned normally
  and the channel closed without a cause, so a response delimited by the connection's close could pass cut for whole.
  The channel now fails with the session's error.
- Ktor server, HTTP/1.1 (slow POST, R.U.D.Y.): a request body had no deadline, so a client that announced a body and
  then sent it a byte at a time, or stopped, held its handler for ever. A body that sends no byte for
  `connectionIdleTimeoutSeconds` now fails the handler's read; when neither the application nor StatusPages answers the
  failure, the client gets `408 Request Timeout` (body "Request Timeout") with `Connection: close`, and the connection
  closes after the request. Each wait for body bytes has its own deadline (as nginx's `client_body_timeout`), so a
  slow but moving upload is read in full; after `Expect: 100-continue` the wait starts once `100 Continue` is sent;
  upgraded connections are not affected.
- Ktor server, HTTP/1.1: a request body the handler did not read was read to its end after the response, however
  large (Ktor's default engine phase discards it), and a large one could stall the connection. Now at most 256 KiB of
  it are read and dropped (as Go's net/http `maxPostHandlerReadBytes`); a larger rest, or a chunked one still
  incomplete when the response starts (its size is unknown), ends the connection after the response, which says
  `Connection: close`, and what the client still sends is read and dropped
  for up to 2 s before the close so that a client writing its whole body first is not reset before it reads the
  answer. A handler that starts its response before reading a body of more than 256 KiB therefore gets
  `Connection: close` on it (as with Go). A request with `Expect: 100-continue` answered without
  `100 Continue` is not waited for: its response says `Connection: close` and the connection ends (RFC 9110 section
  10.1.1, as Go).
- Ktor server, HTTP/1.1: a graceful stop cut responses that were still draining to a slow client. A connection ended
  as soon as its socket's `close()` was called, so once all of them had, the listener's job completed and closed its
  selector under sockets still sending their last bytes: a 4 MiB response written during `stopSuspend(8000, 10000)`
  ended after 3.5 MiB while the stop returned in 3.4 s. A connection now ends when its socket has closed (the close is
  bounded on progress, below), so responses in flight get the grace period, as with Ktor's other engines and Go's
  `Shutdown`; idle keep-alive connections still close at once.
- Ktor server, HTTP/1.1 (send-side slowloris): a client that requested a large response and never read it held the
  connection and its handler for ever: the response writer waited for the socket without a deadline, and so did the
  socket's close. A response write that makes no progress for the longer of `connectionIdleTimeoutSeconds` and
  5 minutes now ends the connection and its handler (upgraded WebSocket connections too) and aborts its socket, which
  releases its descriptor (on TLS connectors too). Every other close is graceful while its drain makes progress, so a
  slow reader's last `Connection: close` response is not cut, and aborted after the same deadline without progress.
  Progress counts, not the length of the response, as with nginx's `send_timeout`: the engine sees it about 1 MiB at a
  time, so the 5 minutes keep clients down to about 3.4 KiB/s (EDGE, throttled plans) served as before.
- Ktor server, HTTP/1.1: a pipelined response whose handler failed before the writer reached it (it waited behind an
  earlier response) was skipped: the writer took the failed channel for an ended one, wrote nothing for it and went on,
  so the client took the next request's response for the failed one's. Such a response now ends the connection with
  its failure, as one that fails while it is written does.
- Ktor server, HTTP/1.1: empty lines before a request line (RFC 9112 section 2.2) made a connection that then went
  quiet count as a started request, which got 408 at the header deadline; they are skipped, and such a connection is
  closed without a response like an idle one.
- Ktor server, HTTP/1.1: the request head had no size limit. Ktor's parser bounds each line at 8 KiB but not their
  number, so a request with megabytes of header fields was buffered and served, and one fast connection could push any
  amount of data into the heap. A request head (request line and header section) larger than 64 KiB, the default
  `maxFieldSectionSize` of the HTTP/3 server, now gets `431 Request Header Fields Too Large` and the connection closes
  (RFC 6585 section 5); a single line above 8 KiB still gets 400 as before.
- Ktor server, HTTP/1.1 (slowloris): a client that connected and sent nothing, or sent the request head a byte at a
  time inside the idle timeout, held its connection for ever. There was no deadline for the request head or the TLS
  handshake, and the 45 s idle timer closed only the output side while the reader kept waiting. Now a request head must
  be complete within `requestHeaderTimeoutSeconds` (new, *experimental*, default 30 s), counted from the accepted
  connection (TLS handshake included) or the end of the previous response; arriving bytes do not extend it. A partial
  head gets `408 Request Timeout` and the connection closes (RFC 9110 section 15.5.9); an idle connection is closed
  without a response (RFC 9112 section 9.5). `connectionIdleTimeoutSeconds` closes the whole connection. A keep-alive
  connection without requests now closes after the smaller of the two timeouts (30 s by default, was 45 s). Threat
  model section 3.22.
- Ktor server: a failing `accept()` (EMFILE/ENFILE with the descriptor table full) was retried at once, so the accept
  loop spun at 100 % CPU while the condition lasted. Failed accepts are now retried after 5 ms, doubling up to 1 s,
  back to 5 ms after a successful accept (as Go's `net/http` server), and logged at most once per 10 s with the number
  of failures left out; a closed listening socket and cancellation still end the loop at once.
- `docs/guide/ktor.md` said the HTTP/1.1 client tries each address a host name resolves to in turn. On the JVM and
  Android it connects to the one address `InetAddress.getByName` returns; on Kotlin/Native it moves to the next
  `getaddrinfo` address only when a connect fails with an error, and neither races addresses.
- QUIC: a stream at its reassembly limit (256 gaps; the CRYPTO streams, 1024) could stall until the idle timeout. A
  STREAM or CRYPTO frame at the read offset that did not reach the first buffered range opened a new range and was
  refused; nothing was readable, so nothing ever freed a range, and every retransmission of that frame was refused too.
  A frame at the read offset opens no gap and makes data readable: it is now always taken (a stream holds at most one
  range beyond the limit, the readable one), and the limit on gaps still holds.

- QUIC: a peer could make one connection buffer far more than its connection window. A STREAM frame refused for lack
  of reassembly room (the packet is dropped unacknowledged since 0.2.0) had already raised the stream's highest offset, and the
  refusal skipped the connection-level charge; data sent later below that offset merged into a buffered range and was
  stored uncharged. Three streams held 1.5 MiB against the default 768 KiB connection window, and with the default
  limits one connection could hold the sum of its stream windows (RFC 9000 section 4.1). A STREAM or RESET_STREAM frame
  is now checked against the final size, the stream window, the connection window and the reassembly room before
  anything is committed; abandoning a stream credits only bytes that were charged. CRYPTO frames likewise count toward
  their caps only once buffered.
- QUIC: a copy of a packet dropped for lack of reassembly room was processed again. The frames ahead of the refused
  STREAM frame had run (a DATAGRAM delivered, a PATH_CHALLENGE answered) and the packet number was not recorded, so a
  network duplicate or a replay delivered the DATAGRAM twice (RFC 9000 section 12.3). The packet number now counts as
  seen and is still never acknowledged, as not all of its frames were processed (section 13.1); the peer resends the
  data in a new packet.
- QUIC: RESET_STREAM (with STOP_SENDING on a bidirectional stream) returned MAX_STREAMS credit for streams the
  application never accepted: the runtime consumed the reset itself while the stream waited in the accept queue (about
  33 KiB each), so a peer could open streams without bound (500 against `maxBidiStreams = 10`) while the application
  did not call `acceptStream()`. The reset of a queued stream is now consumed when `acceptStream()` hands it out (as
  quic-go counts a reset stream completed only once the application read the error), for bidirectional and
  unidirectional streams. An `acceptStream()` caller cancelled while being resumed with a stream no longer loses it:
  the stream goes back to the queue for the next `acceptStream()` (once the connection is closed it is given up with
  STOP_SENDING and RESET_STREAM instead), where before it stayed open, unseen, until the connection closed.
- QUIC: a packet of MAX_STREAM_DATA frames could cost the endpoint loop about 250 ms. On a stream whose receiver
  acknowledged every other packet, each frame (even one that raises nothing, which spends no glitch token) compared
  every queued retransmission with every acknowledged range, and so did every packet built for the stream. Acknowledged
  bytes now leave the retransmission queue when the ACK arrives (as quic-go drops acknowledged frames from its queue),
  acknowledgements and losses are binary searches, and a MAX_STREAM_DATA that raises nothing does no work, like MAX_DATA.
  A range declared lost after part of it was acknowledged is resent without the acknowledged part.

- Ktor client, HTTP/1.1: a failure was taken for an end in both directions, because ktor's `copyTo` returns normally on
  a source closed with a cause. A response delimited by the connection's close, cut by a reset while the client waited
  for the application to read, ended cleanly, so a cut body passed for the whole; it now fails with the connection's
  error. A request body whose channel failed was sent as complete: chunked, with its last chunk (the server took the cut
  body for the whole); with a Content-Length, short, and the call waited for a response that could not come. Such a
  request now fails with the body's error and its connection is closed without the last chunk. A request body's
  failure also reached the uncaught-exception handler (printed on the JVM, fatal to an Android app); it now fails only
  its call.
- Ktor client, HTTP/1.1: a server could make the client buffer a response head of any size and hold a request with
  endless interim responses. Ktor's `parseResponse` bounds each line at 8 KiB but not their number, and the whole header
  section is buffered (2 bytes per character) before the call sees it; interim 1xx heads were skipped without a bound,
  so a server streaming 103 Early Hints held the request until a timeout, if any. A response head is now limited to
  64 KiB (the field section size our HTTP/3 client advertises, and the server's limit for request heads) and at most 5
  interim responses are skipped (Go's `net/http` stops at the same count); beyond either the request fails with Ktor's
  `ParserException` and the connection is closed.
- Ktor client: the proxy's response to `CONNECT` had no size limit either (the same Ktor parser). It is read with the
  same 64 KiB limit, one byte at a time so that no byte of the tunnel after the head is consumed; a larger head fails
  the request with `ParserException` and the connection to the proxy is closed.
- Ktor client: the socket timeout failed uploads that were still making progress. Over HTTP/1.1 (streamed bodies) and
  HTTP/3 (every body) the request body goes out while the response head is awaited, and the timeout covered that whole
  wait: with `socketTimeoutMillis = 1_000`, any upload longer than a second failed with `SocketTimeoutException`, however
  steadily it moved. Ktor defines the socket timeout as the "maximum time of inactivity between two data packets", and
  CIO applies it to each socket read and write. It now measures inactivity in both directions: every piece of the body
  the connection takes (an HTTP/1.1 flush, a chunk the HTTP/3 stream reads) and every byte of the response head that
  arrives restarts it, so a stalled upload (the server stops reading, the application stops writing) still fails one
  timeout after its last progress. HTTP/1.1 also no longer leaves the wait for the response head running past the
  timeout: the vendored response reader runs in the call's context, which the timeout's cancellation did not reach, so
  the timeout only took effect when the head arrived or the connection closed; the connection is now closed at the
  deadline. A byte-array body written before the response is awaited is under the same timer (it had none). A socket
  timeout on a pooled connection is not taken for a stale connection: the request is not repeated on a new one (as an
  `IOException`, it was, so a GET to a slow handler ran twice).
- Ktor client: shorthand IPv4 literals passed the Alt-Svc local-network filter (threat model 3.14). Only the dotted
  quad counted as an address, so `h3="127.1:443"`, `"2130706433:443"`, `"10.1:443"` or `"192.168.1:443"` were taken as
  DNS names, while the JVM's `InetAddress` and getaddrinfo/inet_aton map them to 127.0.0.1, 10.0.0.1 and 192.168.0.1
  without any lookup: a public origin could still aim clients' QUIC Initials at their own network. Every inet_aton form
  with decimal parts is now classified as the address it names, on every platform; a numeric host with an octal or hex
  part (`0177.0.0.1`, `0x7f.1`: octal or hex to inet_aton, decimal or refused by the JVM) or that is no address
  (`256.1.1.1`, `4294967296`) is never a destination.
- Ktor client, HTTP/3: a WebSocket call that ended with a cause (a caller cancelled during the closing handshake, an
  application that threw once its Close was out) reset the stream's send side even when the session had already
  queued its Close frame and FIN: the reset could overtake them, and the peer then saw a reset, not the Close. A send
  side the session finished is now left to deliver its Close and FIN; an unfinished one is still reset.
- Ktor server: a graceful `stop(gracePeriod, timeout)` took the whole grace period while any HTTP/1.1 keep-alive
  client was connected. The stop waits for every HTTP/1.1 connection, and an idle keep-alive connection sat in the
  request parser (until the idle timeout), so it was only cut at the grace deadline. Once accepting stops, an HTTP/1.1
  connection now reads no further request: an idle one closes at once (RFC 9112 section 9.5 lets a server close an
  idle connection at any time; Go's `Server.Shutdown` closes idle connections the same way), one with a request in
  flight, or whose request head has started to arrive, closes after that response, which says `Connection: close` (as
  Go's `Shutdown` makes in-flight responses do).
- HTTP/1.1 server: the 400 answer to a malformed request head echoed the header section. Its body was the parser's
  message (as in Ktor CIO), and Ktor's `ParserException` messages embed the whole header section read so far, so
  cookies, credentials and any field a front proxy added (internal authentication, client-certificate headers) were
  sent back to the client, the class of Apache's CVE-2012-0053. Every 400 the engine writes itself now has the fixed
  body `Bad Request`.
- HTTP/1.1 server: a request without Host, or with two Host fields, was served (the first value won). RFC 9112 section
  3.2: a server MUST respond with 400 to an HTTP/1.1 request that lacks Host and to any request with more than one Host
  field line; a front proxy that keys on the last line routed and cached by another host than the application saw. Both
  now get 400 and the connection closes; an HTTP/1.0 request without Host is still served. The HTTP/3 path already
  refused a second `host`.
- HTTP/1.1 server: `call.request.origin.serverHost` was `"[:"` for an IPv6 literal in the Host field
  (`Host: [::1]:8443`), and `serverPort` the local port for `Host: [::1]`, as the value was split at its last colon.
  The literal now keeps its brackets (`"[::1]"`, as over HTTP/3) and a Host without a port gives the scheme's default
  port.
- HTTP/1.1, server and client: a bare CR in a chunk-size line was skipped, a request smuggling vector. The parser (Ktor
  3.6.0's, KTOR-9263) ignored a CR anywhere in the line, so `1\r0\r\n` was read as size 0x10 where a recipient that
  ends the line at the CR reads 1, and `\r\r\n` was taken as the last chunk; a quote outside an extension switched on a
  quoted mode that swallowed the line end, and 16 hex digits from `8000000000000000` up became a negative size. RFC 9112
  section 2.2 makes a bare CR invalid, and section 7.1 defines the line as `1*HEXDIG [ chunk-ext ] CRLF`; a front proxy
  that reads such a line differently frames the body differently (the "funky chunks" class). Both engines now parse the
  line by that grammar: hex digits, extensions as `;` name `=` token or quoted-string with optional whitespace around
  the separators, whitespace tolerated before the CRLF (as nginx and Go accept it), CRLF only, a size that fits a
  signed 64-bit length, 128 bytes at most. A bare LF stays invalid on a chunk line (section 2.2 lets a recipient accept
  it in the start line and field lines only; the trailer section keeps accepting it). For a malformed chunked request body the engine writes no response itself: the handler's receive of
  the body fails with `BadRequestException`, which Ktor answers with 400 and a fixed text unless the application
  handles it (it was a plain IOException, answered with 500 and the parser's message), and the connection closes.
- JVM and Android HTTP/1.1 and TLS over TCP: a peer that read slower than we wrote kept a `Dispatchers.IO` thread at
  100 % CPU until its window opened, and that thread could not be cancelled. ktor-network 3.6.0's socket writer retries
  a write that answers 0 without reaching its select; about 64 such peers exhaust `Dispatchers.IO`. The engines'
  sockets now write through Kuicksilver's own writer, which waits in the selector. Closing a client connection lets
  the writer drain for at most 3 s and then drops the rest; a server's accepted socket has no bound of its own, so a
  slow reader still gets the last response whole (whoever accepted it sets the bound, `setCloseTimeout`); a writer that is cancelled or
  fails (a reset) closes the descriptor ([threat model 3.21](docs/spec/threat-model.md)).
- Kotlin/Native TCP sockets of the engines: a connection the peer reset, or whose wait for data failed, ended the read
  channel cleanly. The read loop closed the channel before the failure could fail it, and a failed select even left the
  loop as if at the end. A reader took the cut stream for a complete one, so over plain HTTP/1.1 a response delimited by
  the connection's close passed cut for whole. The channel now fails with the reset or the select's error.
- ktor-network: `TlsSocket.close()` could keep the raw socket, its coroutines and the native TLS session alive for as
  long as the peer kept the connection open without reading, since the flush, `close_notify` and the raw socket's last
  write all waited on it. A client's close (`Socket.tls`) is now bounded by 3 s in all; then what is queued is dropped
  and the socket closed. A server's (`Socket.tlsServer`) waits for the client to take the last response however slowly
  it reads: a fixed bound there cut such a response short with a clean EOF; whoever accepted the socket bounds it.
- TLS: a `TlsConnection` whose output the application failed (cancelled with a cause, a stream that failed midway) could
  still send `close_notify`, so the peer saw a clean end of a cut stream. ktor's `readAvailable` answers -1 for a failed
  channel as for a closed one when the failure is there before the call, and the writer pump, busy on a full transport
  when the failure came, took that for the end. A failed output now ends the session without `close_notify`.
- TLS: `TlsConnection.shutdown()` could wait forever when the peer stopped reading. Its 3 s bound covered only the
  wait for the peer's `close_notify`; before it, the wait for the writer to send the queued data and `close_notify`
  had none, and a full transport stops that writer. The 3 s now bound the whole shutdown, after which the connection
  closes, as the KDoc said; `TlsSocket` on a server leaves sending the last data unbounded (internally) and bounds only
  the wait for the peer's `close_notify`.
- Ktor client: an application shrunk with R8 in class-file mode (a JVM application) lost `KuicksilverEngineContainer`
  and its `META-INF/services` entry, so `HttpClient()` without an engine argument no longer found the Kuicksilver
  engine. The `kuicksilver-ktor-client` jar now carries a keep rule as `META-INF/proguard/kuicksilver-ktor-client.pro`,
  and the AAR the same rule as `proguard.txt` ([troubleshooting: Android](docs/guide/troubleshooting.md#android)). A
  new gate step, `tools/check/service-keep-rules.sh`, checks every class a published artifact names in
  `META-INF/services` with an R8 run and a negative control.
- Native UDP: the errno and text of a socket's last error (`KslUdpSocket`'s exception message) could mix two errors,
  or come out torn, when the sending and the receiving thread failed at the same time; the pair is now written and read
  under a short lock. Diagnostics only.
- Native UDP (Linux GSO, Windows USO): a run of equal datagrams was joined up to 65535 bytes, but one IPv4 datagram
  carries at most 65507 bytes of UDP payload (65527 over IPv6). The kernel refused such a send with `EMSGSIZE`, which
  for segments of at most 1200 bytes switched GSO off for the socket. A join now stops at the limit of the peer's
  family. The endpoint loop sends at most 32 datagrams per batch, so no 0.2.x caller reached it.
- Android: an app built with R8 (`isMinifyEnabled = true`, the usual release setup) could not load `libksl`, so TLS,
  QUIC and HTTP/3 were unavailable in release builds while debug builds worked. The 0.2.0 AAR shipped no consumer keep
  rules: R8 renamed `PacketBuffer.buffer` and removed the `KslNative` natives the app never reached, and `JNI_OnLoad`,
  which registers every native and reads that field by name, failed the load (`UnsatisfiedLinkError`, `KslLoader`
  `Unavailable`). The AAR now carries the rules as `proguard.txt`, and the JVM jar as
  `META-INF/proguard/kuicksilver-native.pro` for applications that shrink on the JVM ([troubleshooting:
  Android](docs/guide/troubleshooting.md#android)). A new gate step, `tools/check/android-keep-rules.sh`, checks the AAR's
  rules against the names `ksl_jni.c` looks up and runs R8 over the AAR's classes when R8 is in the Gradle cache.
- `Certificate`: a DER length of four bytes past `Int.MAX_VALUE` wrapped the minimal walker's bounds check, so reading
  `dnsNames`, `ipAddresses` or the validity of such bytes threw an index error instead of `TlsException.Config`, and a
  crafted negative length could make the walker revisit the same bytes without end. Certificates that came through a
  handshake were parsed by OpenSSL first and cannot carry such lengths.
- `PacketProtector` and `ResetKey` (`seal`, `open`, `headerMask`, `mac16`, through `Ksl`): an offset plus a length past
  `Int.MAX_VALUE` wrapped around the bounds check, and the native call then read or wrote about 2 GiB outside the buffer
  instead of throwing the documented `IndexOutOfBoundsException`. Not reachable from the QUIC codec, whose lengths come
  from datagrams of at most 64 KiB.
- `KslCrypto.verify` returns false for an ECDSA signature that is not DER-encoded, as its KDoc says of a bad signature;
  it threw `KslException.Internal` ("key does not match the algorithm") for such attacker-supplied bytes.
- Native UDP (Linux, Apple): a trickle of empty UDP datagrams could freeze an endpoint loop. `ksl_udp_recv` re-armed its
  full `poll` timeout after every datagram it dropped (empty, from a link-local IPv6 source, truncated, larger than the
  slot), so the timeout counted from the last dropped datagram rather than from the call. Since 0.2.1 the loop reads the
  socket on its own thread with a 1 ms wait while datagrams keep coming; an off-path sender of about 1,000 empty
  datagrams a second (spoofed sources are fine) kept that wait from ending, and every timer and application command of
  the loop's connections with it. The timeout is now one deadline for the call (as `ksl_udp_win.c` already did), and a
  run of 64 dropped datagrams in a row ends a call that may not wait or already holds datagrams, on Windows too.
- QUIC: a handshake could be held on a client address the client does not own until the handshake timeout. The
  datagram that completes the ClientHello moves the server's path at once (0.2.0), and an Initial may move it after the
  old address has been quiet for a PTO; neither move had a deadline. An off-path attacker that sees the client's
  datagrams and races a copy of each from a spoofed address (RFC 9000 sections 9.3.3 and 21.1.3.2) keeps that address
  fresh and the client's own looking quiet (every genuine datagram after a copy is a duplicate), so the flight went to
  the spoofed address within its 3x budget for as long as the attacker kept going. A move an Initial made is now undone
  when nothing validated the new address (see the next entry) within the validation period of RFC 9000 section
  8.2.4, max(3 x PTO, 6 x initial RTT) (section 9.3.2: revert to the address before it, with its state and budget); the
  handshake flight is resent there at once and the server follows no other address until the handshake completes, as
  quic-go, quiche, msquic and ngtcp2 never do during a handshake. A client that really rebound answers the flight with a
  Handshake packet well inside the period and keeps its new address.
- QUIC: one copied client Handshake packet could redirect a connection's whole downlink to an address of the attacker's
  choosing. A Handshake packet from a new address moved the server's path at once and was taken as validating that
  address (RFC 9000 section 8.1), and the path then settled as validated without a PATH_RESPONSE; an off-path attacker
  that races a copy of the client's Handshake packet from a spoofed address (section 9.3.3) gets its copy in first. A
  Handshake packet shows that the client read our flight where we sent it, not where it came from: it now validates the
  active address only when the whole handshake flight went there, an acknowledgement (Handshake or 1-RTT) of a packet
  sent to the current address validates it, and so does a PATH_RESPONSE. The move a Handshake packet makes is led by a
  PATH_CHALLENGE within the 3x budget and, like every handshake-time move, undone at the validation deadline when
  nothing validated the new address, also after the handshake completed (a raced copy can carry the Finished; the
  completion no longer validates an address the path was moved to). A client that rebinds after the server's flight left
  keeps its new address once it answers the challenge; one whose new address gets nothing through for a whole
  validation period ends the handshake on its old address, as with quic-go, quiche, msquic and ngtcp2, which never
  follow a new address during a handshake. Only the first restore of a connection by a newer packet from the old address
  resends the outstanding flight at once (later ones leave it to the PTO), so alternating raced copies with the client's
  own packets costs ACKs, not flights. Known limit: a client that really rebinds mid-handshake while an observer races
  copies of its packets from its old address keeps being taken back to the dead old address and the handshake fails at
  the handshake timeout, as it does with those implementations; challenging both candidates as separate paths is planned
  for 0.3.0.
- Soak harness: the flatness verdict of a long run ran out of memory after the run. The Theil–Sen slope held every
  pairwise slope as a boxed `Double`, n(n−1)/2 of them: a 72-hour soak at the default `sampleSeconds=15` has ~13,800
  samples after warm-up, ~95 M pairs, more than the 1 GiB test heap, so the whole run ended without a verdict. Up to
  2,048 samples (2²¹ pairs) the slope is still the exact median of every pair, now in a primitive array; beyond that it
  is the median of 2²¹ pairs drawn from a fixed seed, whose rank among all the slopes is within about 0.035 percentile
  (one standard deviation). A 7-day window (32,000 samples) is judged in about 25 ms.
- Interop tooling: the `rebind-port` cells' transfers ended on the simulator's rebind at 11 s. The clients started after
  the first rebind (0.2.0), and over the 10 Mbit/s link the transfer takes 9-10.5 s whatever the peer, so 92 of 110
  measured rebind cells closed within 0.5 s of that rebind, and a client's CONNECTION_CLOSE could open the new path
  (`msquic->kuicksilver-native:rebind-port`, 0.2.0 gate 6) or end the connection before it answered the server's
  PATH_CHALLENGE there. In `rebind-port` `tools/interop/sim-entrypoint.sh` now opens the clients' port 1.25 s after the
  first rebind: clients poll it once a second, so every client starts one second later and the transfers end between the
  rebinds at 11 s and 16 s, at least 0.56 s from either in 33 measured runs. Half a second would not do: the emulated
  peers' clients still start on the same poll as before. The poll phases (x.5 s for the arm64 clients, x.8-x.0 s for the
  emulated amd64 ones) were measured on an arm64 Docker Desktop host and may differ on an amd64 host, where no peer is
  emulated. `rebind-addr` keeps the 0.2.0 start: its binding from 11 s on is one ngtcp2's server never receives from,
  and with the later start all five `ngtcp2->kuicksilver[-native]:rebind-addr` runs stalled until the next rebind (one
  failed). `closing-rebind.py` stays as a backstop; `KSL_INTEROP_START_GATE` overrides the delay.
- Interop tooling: a cell the runner timed out was reported as `ENVIRONMENT` (an unflushed capture) and rerun up to five
  times (`kuicksilver->picoquic:v2`, the known picoquic defect, in every 0.2.0 gate run of the JVM image). The runner
  cuts the simulator's output off at its timeout, so the `dumpcap` summaries are missing whatever the capture did, and
  it fails the cell without reading a capture; `tools/interop/environment.sh` now leaves such a cell to the endpoints'
  verdict, also when it is required, so a hang is not rerun until it happens to pass. The trade-off: a host stall that
  times out a required cell is now a hard red, to be rerun by hand, instead of an automatic rerun.
- Release tooling: `tools/release/local-release.sh` released a patch version from `main` after its maintenance branch
  existed (`0.2.1` from `main` would ship 0.3.0-line code as 0.2.1), and never checked that the tree names the version
  it releases (a `0.2.2` from `release/0.2.x` without the version bump would ship README and iOS guide coordinates of
  0.2.1). It now refuses `main` once `release/<X.Y>.x` exists, locally or on origin, and refuses unless every version
  fallback of the tree is `<X.Y.Z>-SNAPSHOT` of the version and, for a final version, the README and `docs/guide/ios.md`
  name it (`docs/release.md`, "Every release", step 2). A release (not a dry run) now also fetches origin first, so a
  maintenance branch made elsewhere counts, refuses a local branch behind origin (it would release an older commit), and
  refuses a version that is already on Maven Central. `tools/release/local-release-test.sh` covers the refusals.
- HTTP/3: one client stopped an HTTP/3 server from accepting anyone else. `Http3Connection.server` opened the control
  and QPACK streams before returning, and opening a stream waits for the peer's stream credit; a client whose transport
  parameters allow fewer than the three unidirectional streams HTTP/3 needs (RFC 9114 section 6.2: they "MUST allow the
  peer to create at least three") and that keeps its connection alive held it forever. `Http3Endpoint.accept` and the
  Ktor server's HTTP/3 accept loop start connections one after another, so HTTP/3 was down for every later client.
  `Http3Connection.server` now returns at once and opens those streams in the background, as quic-go serves each
  connection in its own goroutine; when they cannot be opened within three seconds the connection closes with
  H3_GENERAL_PROTOCOL_ERROR (RFC 9114 names no more specific code for it). `Http3Connection.client` still returns once
  its SETTINGS went out, and against such a server it now fails with that error instead of hanging.
- HTTP/3: any peer could close a connection on demand by resetting a unidirectional stream before its type
  (RFC 9114 section 6.2: "A receiver MUST tolerate unidirectional streams being closed or reset prior to the reception of
  the unidirectional stream header"). Only a stream that ended cleanly was dropped; a RESET_STREAM inside the type
  reached the connection as an internal failure and closed it with H3_INTERNAL_ERROR, which also broke peers that
  abandon their GREASE streams. Such a stream is now dropped and spends a glitch token, like an empty one, as quic-go
  drops it; a critical stream reset after its type is still H3_CLOSED_CRITICAL_STREAM.
- HTTP/3: `:authority` and `host` were barely checked (NUL, CR, LF, whitespace at the ends, userinfo), so values such as
  `a.example/x?y`, `a b` or `x#y` reached the application, and the Ktor server made them the `Host` header that HTTP/1.1
  refuses. Both must now be an RFC 3986 authority, `host [":" port]` with a port up to 65535 and a host for http, https
  and CONNECT (RFC 9114 section 4.3.1, RFC 9110 sections 4.2.1 and 7.2); anything else is a malformed request
  (H3_MESSAGE_ERROR on its stream), and a client request carrying one fails locally with IllegalArgumentException.
  The Ktor server's `serverHost` and `serverPort` no longer take userinfo (allowed for other schemes) for the host.
- HTTP/3: with `maxFieldSectionSize` at its maximum of 2^30, a HEADERS frame declaring 2^31 bytes passed the size check
  (2 x `maxFieldSectionSize`) and its length became negative as an Int, closing the connection with H3_INTERNAL_ERROR.
  Such a frame is now refused unread as too large (431 on a server), as any other HEADERS frame above the bound.
- HTTP/3: a classic CONNECT whose `:authority` had no port, an empty one or port 0 (`proxy`, `proxy:`) was accepted.
  RFC 9114 section 4.4 makes it the host and port to connect to, and RFC 9110 section 9.3.6 its authority-form
  `uri-host ":" port`; such a request is now malformed (H3_MESSAGE_ERROR on its stream). Extended CONNECT (RFC 9220)
  keeps an optional port.
- Ktor server: an HTTP/3 call reported `call.request.local.scheme` as `https` and, without a port in `:authority`,
  `serverPort` as 443 whatever the request's `:scheme` said; an `http` request over HTTP/3 (RFC 9114 section 3.1.2) was
  seen as `https` on port 443. Both now follow `:scheme`: `http` with default port 80, `https` with 443.

### Security

- Ktor server, HTTP/1.1: the `301 Moved Permanently` for a GET or HEAD target with characters to encode was an open
  redirect. `GET //evil.example/^` got `Location: //evil.example/%5E`, a network-path reference (RFC 3986 section
  4.2) that a browser resolves to `http://evil.example/`, so a link to `http://victim.example//evil.example/^` left
  the site. A target whose Location could name another authority (it starts with `//`, also once `%2F`, `%5C` and
  `%2E` are decoded, `\` is read as `/` and dot segments are removed) now gets 400, as does a target with a raw `#`
  (redirected to `%23` it named another resource, RFC 3986 section 2.2). The redirect now never leaves the server;
  valid targets that start with `//` are still served as paths. The check removes dot segments in time linear in the
  target's length (a straight reading of RFC 3986 section 5.2.4 is quadratic, a CPU cost an unauthenticated client
  could raise with an 8 KiB target), and whether a head is for HEAD is decided once per head, not by rescanning the
  buffered request line on every read.
- TLS, `ksl` C ABI (not reachable from Kotlin, whose contexts and sessions are already used this way):
  `ksl_ssl_sni_resume` refuses an SNI override that is not a server context (`KSL_E_BAD_ARG`, the pause stays open for
  a valid answer), and the certificate callback takes its side from the SSL, not from the owning context; a session
  keeps the verify mode of the context it was made with, so switching an unfrozen context to `KSL_VERIFY_NONE`
  afterwards no longer drops the reference identifier rule (ADR-0011) for it; and every session `ksl_ssl_get1_session`
  hands out carries the verify mode it was made under, so `ksl_ssl_set_session` refuses (`KSL_E_BAD_ARG`) a session
  made under `KSL_VERIFY_NONE`, or one ksl did not hand out, on a session that verifies: a resumed handshake carries no
  certificate, so nothing would have verified the server.
- Ktor server, HTTP/1.1: a CONNECT request is now always the last on its connection. A CONNECT the application
  refused (a 407, a 502 or 504, Ktor's 404 or 405 for no route, a 500 from a failing handler) left the connection
  open, so the bytes behind it, which a proxy client may send optimistically as tunnel data, were read and executed as
  the client's next request, with the authority of the connection (request smuggling; RFC 9931 section 8, which
  updates RFC 9112: a server MUST close the connection when rejecting a CONNECT, without processing any further
  request on it). Every response to CONNECT now says `Connection: close`, and what follows is read and dropped, never
  parsed.

## [0.2.0] - 2026-10-18

**Removed from Maven Central**, because its Kotlin/Native artifacts contained a local build path. Use 0.3.0-rc1 or newer.

The first version published on Maven Central, made on top of the 0.1.0 candidate. That candidate, frozen on 2026-10-09,
was never published (no tag, no Central deployment); it is summarised in the last section, and its changes reach users
with 0.2.0.

### Added

QUIC (`kuicksilver-quic`, `kuicksilver-native`):

- 0-RTT, opt-in and experimental (ADR-0015, RFC 9001 section 4.6, RFC 8470): `QuicClientConfig.earlyData`,
  `QuicServerConfig.earlyData`/`earlyDataContext`, `QuicEndpoint.connectEarly`, `QuicConnection.awaitHandshake`/
  `earlyDataAccepted`/`isHandshakeComplete`, `QuicStream.receivedEarly`, `QuicException.ConnectionLost.ZeroRttRejected`;
  HTTP/3 `Http3Endpoint.connectEarly`, `Http3Request.allowEarlyData`, `Http3Settings.earlyData`
  (`Http3EarlyDataPolicy.WaitForHandshake`/`Reject425`), `Http3ServerRequest.receivedEarly`; Ktor client
  `http3 { earlyData }`, server `quicEarlyData` and `ApplicationRequest.receivedEarly`. Off by default. Anti-replay:
  OpenSSL ticket-age freshness, a per-server replay register keyed by ticket, tickets bound to the server
  configuration, safe methods only before the handshake.
- QUIC server on Kotlin/Native macOS: the accelerated `ksl` UDP socket (ADR-0006) works on Apple platforms — ECN marks
  sent and read per datagram, DF set for PMTUD (`IP_DONTFRAG`), no GSO/GRO (Darwin has none). `QuicEndpoint.bind` with
  a server and the Ktor server engine over HTTP/3 run on `macosArm64` and on the iOS simulator, where every module's
  suite runs and `iosHostInteropTest` connects a host JVM client to a server on iOS; `iosArm64` is compiled and linked,
  not yet run on a device.
- QUIC server on Kotlin/Native Windows (`mingwX64`): `ksl_udp` over Winsock (`WSASendMsg`/`WSARecvMsg` with `WSAPoll` and
  a wake socket, ECN through `IP_ECN`/`IPV6_ECN` where Windows accepts them (probed when the socket opens; verified on Windows 11), USO/URO where the system grants them,
  DF, dual-stack IPv6 sockets, `SO_EXCLUSIVEADDRUSE`); the JVM on Windows uses the same socket through JNI. Winsock is
  started when the Kotlin/Native runtime starts (not from a C constructor, which in a `sharedLib` would run under the
  loader lock), so address lookups before the first socket do not fail with `WSANOTINITIALISED`. Verified in a local
  Windows 11 VM (Kotlin/Native and the JVM); the GitHub Actions workflows are disabled.
- `NetworkMigrator` (experimental): a client connection follows a `Flow` of networks, migrating to each new one (RFC 9000
  section 9) and closing the path it left; a failed migration keeps the old path, `disable_active_migration` is
  respected, `MigrationEvent` reports `Migrated`, `Failed`, `NetworkLost` and `SourceFailed` (the network flow threw; the
  migrator stops without failing the caller's scope). `start()` and `close()` are thread-safe.
- Android: `QuicConnection.followDefaultNetwork(connectivityManager, scope)` keeps a client connection on the device's
  default network (Wi-Fi ↔ cellular), `ConnectivityManager.defaultNetworks()` (one shared callback per manager, whatever
  the number of connections) and `DatagramIo.open(local, network, prefer)`, which binds a socket to an
  `android.net.Network`. The `kuicksilver-quic` AAR now declares `ACCESS_NETWORK_STATE`.

- BBR congestion control, opt-in and experimental: `quicConfig { congestionController = { Bbr() } }`
  (draft-ietf-ccwg-bbr-06, BBRv3: delivery-rate sampling, windowed max bandwidth and min RTT,
  Startup/Drain/ProbeBW/ProbeRTT, `inflight_longterm` and the short-term bounds from loss, ECN-CE treated as loss, undo
  of a loss episode found spurious, pacing at the estimate after an idle period, floors that follow PMTUD). CUBIC stays
  the default. BBR is paced even when the smoothed RTT is below 1 ms (its pacing rate is its main control); window-based
  controllers keep the sub-millisecond exemption. On a simulated 50 Mbit/s, 40 ms link with 1 % random loss BBR moved
  37-40 Mbit/s where CUBIC moved 2.7-2.9; with 1 % of packets reordered by 8 ms 43 against 3.0; in an 8 BDP buffer it
  kept a 2.3 ms mean queue where CUBIC queued 274 ms (`docs/guide/quic.md`). Loss detection now reports a packet declared
  lost and acknowledged later (RFC 9002 section 6.1).

- Observability, experimental (docs/guide/quic.md "Observability"): `QuicEndpoint.stats` sums `EndpointStats` over every
  loop and gains connection (active, accepted, refused by accept queue, admission, limits or shutdown), handshake
  (completed, failed by timeout, TLS alert or other), 0-RTT (offered, accepted, rejected), datagram (in, out, dropped at
  the socket, a queue, undecryptable, unanswered), path validation and internal failure counters (`uncaughtFailures`,
  `sendFailures`, `listenerFailures`), all plain loop fields with no cost per packet; `KuicksilverLogger`
  (`QuicEndpointConfig.logger`, default `KuicksilverLogger.Stderr`, which keeps the old warning on standard error) with
  `Debug` connection lifecycle lines that never carry keys, secrets, tickets or tokens; `ConnectionListener`
  (`QuicEndpointConfig.listener`: opened, handshake complete, 0-RTT outcome, path changed, closed with its
  `ConnectionLost` reason); `AsyncQlogSink`, which runs any `QlogSink` on its own writer with a bounded queue (drops
  counted) and 1-in-N sampling so a slow disk never stalls the endpoint loop; `QuicConfig.toBuilder()`.
- Graceful shutdown, experimental: `QuicEndpoint.shutdown(grace, code, reason)` refuses new clients at their first
  Initial with a stateless CONNECTION_REFUSED (the accept-queue refusal), lets live connections finish within `grace`,
  then closes the rest with an application CONNECTION_CLOSE and the endpoint.

- iOS and macOS network following (experimental, `appleMain`): `nwPathUpdates()` reports the default path of one shared
  `NWPathMonitor` as `NwPathKey` (preferred interface index and kind, null while unsatisfied), `DatagramIo.open(local,
  interfaceIndex)` binds the accelerated socket to an interface with `IP_BOUND_IF`/`IPV6_BOUND_IF`, and
  `QuicConnection.followDefaultNetwork(scope)` returns a started `NetworkMigrator` over both, as
  `followDefaultNetwork(connectivity, scope)` does on Android.
- Lost sockets (experimental): a socket error that means the socket is gone (`ENOTCONN`, `EBADF`, `EPIPE`, `ENOTSOCK` as
  iOS reports for a suspended app's sockets, and `ENETDOWN`, `ENETUNREACH`, `EHOSTUNREACH` on receive) is
  `SocketDefunctException` on the accelerated and the portable transports; the loop stops using that socket and reports
  `PathEvent.SocketLost` instead of failing the connection (a migrated path's socket) or the client endpoint (its own
  socket), and `QuicConnection.rebind()` moves the connection to a fresh socket. A `NetworkMigrator` rebinds on its own
  when the active path's socket is lost. A client endpoint whose socket is lost refuses `connect` at once; a server
  endpoint's socket loss still ends the endpoint.

HTTP/3 (`kuicksilver-http3`):

- `Http3Endpoint.stats` (the endpoint's `EndpointStats`) and `Http3Endpoint.shutdown`, which shuts the QUIC endpoint
  down gracefully and closes what is left with H3_NO_ERROR (experimental).

Ktor client (`kuicksilver-ktor-client`):

- Observability, experimental (docs/guide/ktor.md "Observability"): `KuicksilverEventListener` (call start/end/failure,
  protocol chosen and why, race outcome, Alt-Svc used and marked broken, fallback, retry, pool acquire/release),
  `logger`, `http3.qlog`, `http3.connectionListener`.
- Connection limits and idle cleanup (`@ExperimentalKuicksilverApi`): `maxConnectionsCount` (1000) and
  `maxConnectionsPerRoute` (100) bound the HTTP/1.1 connections of an engine and of one route, as in Ktor CIO; requests
  beyond them wait in FIFO order within the connect timeout (`ConnectTimeoutException`), cancellation-safe.
  `idleTimeout` (5 minutes, as OkHttp) closes idle keep-alive connections and HTTP/3 connections without requests, and
  `maxConnectionLifetime` (infinite) retires connections by age; a background reaper does both and drops the bookkeeping
  of origins without connections. HTTP/3 keeps one connection per origin and queues requests for the peer's MAX_STREAMS
  credit (bounded by the request timeout) instead of failing or opening more connections.

Both Ktor engines (`kuicksilver-ktor-network`, `kuicksilver-ktor-client`, `kuicksilver-ktor-server`):

- Ktor version policy: the engines support Ktor 3.6.x. Creating a client engine and starting a server engine on the JVM
  or Android read the Ktor jars' manifest versions and fail with an `IllegalStateException` that says what to do when
  the major.minor differs; `-Dkuicksilver.ktor.versionCheck=false` turns the check off. Kotlin/Native fails at link time
  instead.

Ktor server (`kuicksilver-ktor-server`):

- Observability, experimental: `KuicksilverServerEventListener` (connections and requests over HTTP/1.1 and HTTP/3,
  failed TLS handshakes), `logger`, `qlog`, `connectionListener`. The server's `stop(gracePeriod, timeout)` now shuts
  each HTTP/3 endpoint down with `QuicEndpoint.shutdown` next to its GOAWAY, so a client arriving during the grace
  period is refused within a round trip instead of timing out.

Testing (`kuicksilver-testing`, not published) and tooling:

- The ABI dumps leave out the companion objects and nested classes of `@InternalKuicksilverApi` classes (the JVM and
  Android dumps listed `KslUdpSocket.Companion` and `KslUdpSocket.Stats`); `checkInternalAbi`, part of `check` and run
  after `checkKotlinAbi`, fails when a JVM or Android dump lists a class that is, or is nested in, an internal class.
- `MemoryNetwork(receiveBuffer, assignEphemeralPorts)` (`@ExperimentalKuicksilverApi`): sockets of the in-memory network
  hold at most `receiveBuffer` unread datagrams (256 by default) and count what a full buffer drops, `open` on port 0
  binds an ephemeral port, oversized datagrams are dropped instead of truncated, and `trySend` counts only addressed
  datagrams.
- Windows Native platform trust tests against the Internet (`www.google.com`, badssl.com's broken certificates), run
  only with `KUICKSILVER_NETWORK_TESTS=1`; the TLS guide gains a per-platform table of what `TrustConfig.Platform`
  verifies with and checks for revocation.
- The Ktor server's HTTP/3 tests and the vendored Ktor 3.6.0 engine contract suites run from `commonTest` on every
  target (HTTP/3 where a QUIC server can bind); the two multipart-upload contract tests run over HTTP/3 as well (they
  were marked HTTP/1.1-only and pass unchanged).
- Coverage of the JVM tests with Kover: `-Pkuicksilver.coverage :koverHtmlReportJvmTests` (or `:koverXmlReportJvmTests`)
  merges the published modules; no threshold, by decision, and ordinary test runs are not instrumented.
- Throughput floors for the QUIC Interop Runner measurements: `tools/interop/perf-thresholds.json` (goodput and
  crosstraffic per peer and role, from the recorded runs minus 25 % / 40 %), `tools/interop/check-perf.sh` (measured vs
  floor, exit 1 on a regression or a missing cell, `--update` proposes new floors), `tools/interop/run-local.sh --perf`
  and the weekly `.github/workflows/perf.yml` (JVM image vs ngtcp2 and quinn, results kept 7 days, runner logs only of
  failed runs; disabled like the other workflows, the measurements run locally). The floors warn instead of failing
  (`"blocking": false`) until they are measured on more hosts.
- Reproducible builds: base images pinned by digest, the Gradle wrapper by checksum, `-ffile-prefix-map` in the native
  builds, and `tools/check/double-build.sh` (builds the native libraries from two checkout paths and compares them) and
  `tools/check/pins.sh`; the CI scripts and OpenSSL tasks are written to run on fresh GitHub runners (not yet exercised:
  the gate runs locally through `tools/ci/local-matrix.sh`).
- Releases from a maintainer's Mac, no GitHub runner (`docs/release.md`): `tools/release/local-release.sh <version>`
  builds the mingw-w64 OpenSSL and the five JVM JNI libraries (manylinux2014 `.so` for x86_64 and aarch64 in Docker,
  `.dylib` for arm64 and x86_64, the mingw-w64 `.dll`), checks each as CI does (exports, imports, glibc floor, the
  pinned OpenSSL inside, `manifest.sha256`), checks that the jar carries all five, counts the deployment against the
  Central limits and runs `publishToMavenCentral` once; `--dry-run` stops before the upload and publishes into
  `build/release/m2`. It refuses a version, branch, tree or toolchain that does not fit, and a commit without a
  passing gate record: `tools/ci/local-matrix.sh` now writes `build/ci/gate/<commit>.stamp` and gains `--with-windows`
  (the JVM suites in a Windows 11 VM). `tools/check/consumer-smoke.sh` reads another local repository from
  `KSL_MAVEN_REPO`. The `release` workflow stays as an alternative and is not used for 0.2.0.
- Soak and churn harness `kuicksilver-soak` (not published): a Ktor server (HTTP/1.1 + HTTP/3) and raw QUIC servers on
  real UDP under a weighted mix of client scenarios, with RSS, heap, descriptor, `ksl` live-object and library-table
  sampling, a Theil–Sen flatness verdict and a return-to-baseline check (CONTRIBUTING.md, "Soak and churn").
  `ksl_live_objects` (additive in `ksl` ABI 6) counts live native contexts, sessions, keys, key and session handles, UDP
  sockets and wake descriptors.
- Interop endpoint: the runner's `resumption` and `zerortt` cases (session tickets and opt-in 0-RTT, ADR-0015), green
  against quic-go, ngtcp2, quiche, picoquic, quinn and msquic in both roles with the JVM and native images; the 0.2.0
  matrix and its analysis are in `docs/spec/rfc-compliance.md` ("Interop matrix (0.2.0, QUIC Interop Runner 740c05a,
  2026-10-13)"), including BBR vs CUBIC
  measurements against quic-go and ngtcp2.
- `LinkParams.queueLimitBytes` (tail drop) and a shared bottleneck for several simulated connections; BBR property
  tests, a Jazzer target (`bbrInvariants`) and harsh BBR-versus-CUBIC simulator scenarios. The interop endpoint takes
  `KSL_CC=bbr` (or `newreno`, `cubic`) to select its congestion controller.
- `:kuicksilver-ktor-client:iosHostInteropTest`: the iOS simulator against a host peer (JVM) that the task starts and
  stops, its control port passed as `SIMCTL_CHILD_KSL_PEER_PORT`; Ktor HTTP/3 and HTTP/1.1 to the host, raw QUIC echo to
  the host and from a host JVM client to a server on iOS, over 127.0.0.1 and ::1. Without the variable the tests pass
  without running.
- iOS sample (`samples/ios`, not published): a SwiftUI app over a Kotlin Multiplatform `shared` module (HTTP/3 GET,
  a QUIC echo session with path events, a QUIC/HTTP/3 server advertised over Bonjour, trust choices), the
  `kuicksilver-swift` umbrella that builds `Kuicksilver.xcframework` with its privacy manifest
  (`kuicksilver-native/apple/PrivacyInfo.xcprivacy`), and the checks `tools/check/ios-sample-smoke.sh` (simulator build,
  `-smoke` launch, XCTest), `ios-symbols.sh` (no clash with an unprefixed OpenSSL in the same app), `ios-size.sh` and
  `ios-private-api.py`. Guides: `docs/guide/ios.md` (consumption, privacy manifest, export compliance, size, device
  checklist) and `docs/guide/app-store.md` (App Store and Mac App Store publishing, with templates).

Documentation:

- `docs/stability.md`: what 0.2.0 promises per stability level (stable, `@ExperimentalKuicksilverApi`,
  `@DelicateKuicksilverApi`, `@InternalKuicksilverApi`, unpublished modules) across patch and minor releases, the
  deprecation cycle, how `checkKotlinAbi` and the ABI dumps guard it, the `ksl` ABI (6) and its loader check, the Ktor
  3.6.x version check, the OpenSSL 3.5 policy, the platforms and how each was verified, and the experimental API of
  every published module.
- `docs/guide/configuration.md`: every option of `QuicConfig`, `QuicClientConfig`, `QuicServerConfig`,
  `QuicEndpointConfig`, `TlsConfig`, `TrustConfig`, `Http3Settings` and both Ktor engines with its type, default and
  range, the system properties and environment variables, and the limits that are not configurable.
- `docs/guide/troubleshooting.md`: symptom, cause and fix for handshake timeouts, refusals, certificate errors,
  idle timeouts, migration failures, MTU black holes, the portable-socket fallback, Windows and Apple specifics,
  native loader errors, the Ktor version check and HTTP/3 discovery, with the logger, counters and qlog for diagnosis.
- Stale statements corrected: Windows (Kotlin/Native and the JVM) was verified in a Windows 11 VM, binds `0.0.0.0`
  dual-stack and has `TrustConfig.Platform` (README, roadmap, QUIC and Ktor guides); the iOS guide's size and import
  figures are re-measured (stripped app 5955 KiB, 647 imports) and it names `followDefaultNetwork`; ADR-0006 says how
  Windows 11 treats a CE mark.

### Changed

API shape before the first release (pre-release review, 2026-10-14; nothing was published, so no deprecation cycle):

- **Breaking:** `Http3Request` is built with `http3Request(method, authority, path) { ... }` or `Http3Request.Builder`
  (plus `toBuilder()`) instead of an 11-parameter constructor, so request options can be added later without breaking
  binaries; `allowEarlyData` is set in the builder under the experimental opt-in.
- **Breaking:** implementing `QuicCrypto`, `QuicTlsSession`, `PacketProtector`, `TokenKey` or `ResetKey` needs
  `@OptIn(ExperimentalKuicksilverApi::class)` (`@SubclassOptInRequired`), as do the constructors of the `TlsEvent` and
  `DriveResult` classes and of `IoCapabilities` that an implementation returns; using them is unchanged.
- The Ktor server engine's experimental `logger` is a `KuicksilverLogger?` defaulting to null (the QUIC endpoint's
  default, `Stderr`), like the client engine's.
- `QuicEndpoint.stats` and `Http3Endpoint.stats` are stable: the stable counters (`initialsDropped` to
  `connectionsCreated`) could only be read through these experimental accessors.
- `Certificate.der`, `SpkiSha256.bytes` and `QuicException.ConnectionLost.TransportClosed.reasonBytes` return a fresh
  copy on every read instead of the instance's own array, which a caller could change under `equals`, `hashCode` and
  the pin checks; a `ByteString` view can be added later without breaking these. `Datagram.data` stays the receiver's
  own array (one per datagram, never shared).
- `docs/stability.md` now states the minimum Kotlin of consumers (2.3 on the JVM and Android, 2.4 for klibs), that the
  QUIC, TLS and HTTP/3 modules expose Ktor 3.6 types and so require Ktor 3.6.x too, that sealed hierarchies and enums
  may gain members in a minor release, and the crypto SPI's opt-in.
- **Breaking:** library-produced values have internal constructors: `ConnectionAttempt`, the `PathEvent`,
  `ConnectionEvent` and `MigrationEvent` classes, `ClientHelloInfo`, `Http3PeerSettings`.

QUIC (`kuicksilver-quic`):

- Configuration validation: `QuicConfig.handshakeTimeout` must be positive, `maxSendBuffer` 1..2^62, `maxIdleTimeout`
  zero or positive and finite, `keepAlive` positive and finite; `TlsConfig.handshakeTimeout` must be positive,
  `SessionTicketConfig.rotateEvery` positive and `ticketLifetime` at least 1 s. Zero, negative or infinite values were
  accepted and misbehaved later (a zero `keepAlive` sent a PING in every packet). `QuicEndpointConfig` names
  `maxConnections` and `acceptQueue` in its refusals instead of "Failed requirement.", as does
  `ConnectionAdmission.default`.
- `keepAlive` is allowed with `maxIdleTimeout = ZERO` (only the peer's idle timeout applies then, and keep-alive is what
  holds the connection), and PINGs go out at least every half of the effective idle timeout, so a peer whose timeout is
  shorter than the interval no longer closes the connection (quic-go's `KeepAlivePeriod` semantics).
- `NetworkMigrator` also migrates when the active path's socket is lost (`PathEvent.SocketLost`), to a fresh socket on
  the current network.
- `QuicConnection.pathEvents` may report the new `PathEvent.SocketLost`; an exhaustive `when` over `PathEvent` needs a
  branch for it.
- `QuicEndpointConfig.acceptQueue` defaults to 128 (was 32), and a client Initial that arrives while the accept queue is
  full is refused at once with a stateless Initial CONNECTION_CLOSE carrying CONNECTION_REFUSED (0x02), under the
  stateless rate limits, instead of being dropped: the client's `connect` fails with
  `ConnectionLost.TransportClosed(code = 0x02)` within a round trip rather than at its handshake timeout, and the server
  spends no TLS handshake on it (RFC 9000 section 5.2.2, as quic-go does). Handshakes in flight still do not count
  against the queue; one admitted earlier that completes into a full queue is still closed with CONNECTION_REFUSED.
- The JVM on macOS uses the accelerated `ksl` socket (`KslDatagramIo`) by default instead of NIO, as Linux already did:
  DF is set (PMTUD can grow past 1200 bytes, up to 1452 on loopback), ECN marks are read per datagram so paths can
  validate ECN, receives run as 100 ms blocking slices on `Dispatchers.IO`, and a wildcard bind is dual-stack as with
  NIO. A refused socket falls back to NIO; `DatagramIo.open(local, IoPreference.Portable)` (or an endpoint built on it)
  keeps NIO.
- A STREAM frame that would open more than the internal reassembly limit (256 gaps per stream, 4096 per connection) gaps in a stream is dropped unacknowledged (the peer
  retransmits it) instead of closing the connection with FLOW_CONTROL_ERROR: a burst that lost every other packet within
  one RTT (e.g. a full receive buffer) closed connections whose peer stayed within flow control. The memory bound is
  unchanged (RFC 9000 §21.7).
- `QuicConfig.initialRtt` is validated (positive, at most 10 s) and documented: it sets the first PTO (3 x `initialRtt`,
  doubling) and the floor of a path validation; a lower value shortens a handshake under loss at the price of spurious
  retransmissions (`docs/guide/quic.md`, "Configuration").
- QUIC API (breaking, before 1.0): `QuicException.ConnectionLost.TransportClosed.frameType` is a non-null `Long` (0 when
  no frame triggered the error; it was never null); `TimeoutKind.Disconnect`, never produced, is removed;
  `QuicStream.priority` reports the priority the stream was opened with instead of `StreamPriority.Default`;
  `ConnectionCore.pathState` answers `PathState.Closed` for a path the connection closed or evicted (`Unknown` stays for
  ids it never issued), so `QuicPath.state` of a path evicted by migration reads `Closed`.
- `loops > 1` needs `SO_REUSEPORT` granted on the first socket, so it stays Linux/Android-only; elsewhere (Darwin has no
  `SO_REUSEPORT` flow hashing, Windows binds exclusively) `bind` throws the documented `UnsupportedOperationException`
  instead of failing the second bind with `KslException.Internal`.

Native layer and TLS (`kuicksilver-native`, `kuicksilver-tls`):

- KDoc corrections: `SessionTicketConfig` and `TlsConfig.sessionTickets` also apply to a QUIC server with `earlyData`
  (they said QUIC ignores them); `KeylogSink`, `keylogFile` and `TlsConfig.keylog` say that `keylogFromEnvironment()`
  reads `SSLKEYLOGFILE` when called and that a system-OpenSSL Linux build refuses to load while it is set (they said it
  is never read).
- `EarlyDataState` is `@ExperimentalKuicksilverApi`, like every other part of the 0-RTT API it belongs to.
- Apple platform trust (`TrustConfig.Platform`, also under `Pinned` and `ExpectedName`) evaluates with
  `SecTrustEvaluateAsyncWithError` on a global dispatch queue and suspends the caller: an evaluation waiting on OCSP or
  AIA fetches no longer holds a `Dispatchers.Default` thread, so slow servers cannot stall other connections' handshakes.
- `Ksl.version()` (`ksl_version()`) reads `ksl abi 6 / OpenSSL 3.5.9 …` instead of `ksl 0.1.0 / …`: the shim is
  named by its ABI, as its library files are, so one native build serves every release of that ABI unchanged.
- `ksl` ABI 4 → 5 → 6; a library of an older ABI is refused (`AbiMismatch`).
  ABI 5: identity private keys stay in OpenSSL. `TlsIdentity.fromDer`/`fromPem` parse the key once into a native
  `ksl_pkey` (`ksl_pkey_new`, `ksl_pkey_free`, `ksl_ctx_set_identity_pkey`) and keep only its handle, so a heap dump no
  longer holds the key; `TlsIdentity.InMemory.close()` frees it once the contexts built from it are gone.
  ABI 6: early-data controls for 0-RTT (`KSL_OPT_EARLY_DATA`, `KSL_SET_EARLY_CONTEXT`, `KSL_SET_EARLY_DATA`,
  `KSL_GET_EARLY_DATA`); `EarlyDataState` gains `Allowed` and `Required`, and `QuicTlsSession.earlyData` becomes
  `earlyDataAccepted`.

Ktor client (`kuicksilver-ktor-client`):

- `maxConnectionsPerHost` is renamed `maxIdleConnectionsPerRoute` (**breaking**, before the first release), the name of
  what it always was: the number of idle HTTP/1.1 connections kept per route, not a connection limit (that is the
  experimental `maxConnectionsPerRoute`); a Ktor or OkHttp user setting `maxConnectionsPerHost = 10` expected a cap. The idle map of the HTTP/1.1 pool, which grew by one entry per origin
  and was never pruned, is gone: a route is dropped with its last connection.

### Removed

API that was never published (0.1.0 was not released), removed before 0.2.0 binds the API
([stability](docs/stability.md)):

- The deprecated type aliases `io.kuicksilver.quic.PathChanged` (use `PathEvent.Changed`) and
  `io.kuicksilver.quic.wire.VersionProfile` (use `io.kuicksilver.quic.VersionProfile`).
- `TimeoutKind.PathValidation`, which was never produced (a failed path validation ends in
  `ConnectionLost.NoViablePath`).
- Ktor client `http3 { softDelay }`, which was accepted but never acted on (the race uses `hardDelay` or the RTT-based
  head start).
- `TlsIdentity.Signer`, whose constructor always threw, and `PrivateKeySigner`: external signers are not implemented.
- `kuicksilver-native`: `JvmLoader` and `JvmNativeNames`, the loader's pieces made public for its tests, and the
  constant `KSL_ABI_VERSION` are internal; a mismatch still reports both versions in `KslException.AbiMismatch`.

### Fixed

Found by the 0.2.0 release gate (QUIC Interop Runner):

- QUIC: a PTO probe could repeat the same two oldest packets for the life of a connection. It took the oldest
  unacknowledged packets whatever they held, so when those were a PING and NEW_CONNECTION_ID frames and every
  acknowledgement from the peer was lost, each probe was ACK + PING and the data behind them (HANDSHAKE_DONE, a response)
  was never resent until the idle timeout (`kuicksilver->ngtcp2:handshakeloss`, one connection of 50). A probe now takes
  the oldest packets that hold something to resend and that no earlier probe took (RFC 9002 section 6.2.4).
- Interop tooling: the runner's simulator container exited right after forwarding SIGTERM to its two `dumpcap`
  processes, so Docker could tear it down while one was still writing: a pcap missing its last packets, and a runner
  check judged on it (`kuicksilver->ngtcp2:amplificationlimit` went red on a server-side trace holding 49 of 71 packets,
  about 1 in 70 cells of a gate lacked a flushed capture). `tools/interop/run-local.sh` now runs the simulator through
  `tools/interop/sim-entrypoint.sh` (a compose override), which waits for the captures to finish, and reports a cell
  whose simulator output still lacks a `dumpcap` summary as `ENVIRONMENT`, rerunning it once.
- QUIC: a server whose client's NAT mapping changed during the handshake answered the new address late and short. When the
  ClientHello completed from the new address inside a PTO of the client's last packet from the old one, the Initial
  anti-spoofing rule kept the whole ServerHello flight going to the dead old mapping until the client's next PTO (2 s in
  the gate's `kuicksilver->quiche:rebind-addr`); a repeat of the first half of a two-datagram ClientHello could move the
  path before the server had keys and send its Initial ACK there first; and the new address's 3x budget counted only the
  datagram that moved the path, so a 1200-byte probe the client could not read yet and the flight waited for ACKs. The
  datagram that completes the ClientHello now moves the path at once (an Initial that completes nothing still waits for
  a quiet PTO), the budget counts every datagram decrypted from the new address, and no PATH_CHALLENGE leads when the
  move comes with the ClientHello's completion (the client's Handshake packet validates the address, RFC 9000 section
  8.1).
- Interop tooling: in the rebind cases the client starts, polling the simulator once a second, within milliseconds of the
  simulator's first rebind at 1 s; when it starts first the handshake runs across the rebind and no server can pass the
  runner's check, because the PATH_CHALLENGE it wants first on the new path goes out before anyone can decrypt it
  (`kuicksilver->quiche:rebind-addr` red in the gate on a841e079 and in 16 of 23 runs on the same host that day, every
  green run one where the client started after the rebind). `sim-entrypoint.sh` now holds the simulator's ready port
  closed until the first rebind is over (the scenario is unchanged), and a cell failed that way anyway is reported as
  `ENVIRONMENT` (`tools/interop/handshake-challenge.py` proves it from both captures) and rerun, as is an unflushed
  capture, up to five times while the rerun hits the environment again.
  The rebind cells therefore no longer exercise a rebind in the middle of the handshake; `core.PathTest`'s
  rebind-during-handshake tests cover that case.
- QUIC: resent stream data no longer carries a FIN that is still in flight; a lost FIN goes again as an empty STREAM
  frame. quiche's receiver loses a FIN that arrives on a frame whose bytes it already read, and a request timed out
  (`kuicksilver->quiche:handshakeloss`, once probes carried data).
- QUIC: a peer that repeats `DATA_BLOCKED` in almost every packet, as quiche's server does during a download, no longer
  gets the connection closed with `PROTOCOL_VIOLATION` "excessive peer activity" after about a thousand repeats; a repeat
  within an RTT is still not answered (`quiche->kuicksilver:transfer`, `chacha20`, `keyupdate`, `blackhole`, and the
  native image's `transfer`).
- QUIC and HTTP/3: a stream that ended without the peer's FIN (a `RESET_STREAM`, a connection closed by either side, an
  idle timeout, a stateless reset) looked like a complete one: `QuicStream.input` and the HTTP/3 body channels kept the
  cause in `closedCause` but answered -1 from ktor-io's `readAvailable`, as after a FIN, and the interop client wrote a
  truncated download and exited 0. Only a FIN with all its data read is the end of a stream now; every other end fails
  the read (`readAvailable`, `readByte`, `readRemaining`, `copyTo`, …) with the `QuicException` or `Http3Exception`, and
  such a channel is not `isClosedForRead`. The Ktor engines inherit this for `rawContent` and the request body;
  `bodyAsChannel()` goes through Ktor's own copy, whose `readAvailable` keeps ktor-io's contract (-1 with the cause in
  `closedCause`) while `bodyAsText`, `readRemaining` and the other whole-body reads throw. The interop client checks
  `closedCause` as well.

Found by the fuzzing campaigns (threat model section 3.10):

- `QuicTlsSession.earlyDataAccepted` (and `ConnectionCore.earlyDataAccepted`) of a session whose handshake failed
  threw the native `KslException.Internal`; it now reports the last verdict (found by the `zeroRttHello` fuzz target).
- QUIC client: a `QuicSessionTicket.remembered` blob whose ALPN length runs past its end (the property is public) threw
  out of the ticket's use; it now gives no 0-RTT (found by the `rememberedTicket` fuzz target).
- QUIC: a flow-control error no longer leaves the connection's received-bytes total above the advertised limit (the
  total is checked before it is updated).
- QUIC: transport parameters listing more than about 250 versions in version_information could not be encoded (the
  encoder's buffer was a fixed 1024 bytes); the buffer now grows with the list (found by the `rememberedTicket` fuzz
  target; only our own parameters are encoded, so a peer could not trigger it).

QUIC migration right after the handshake (0.2.0 bug 1, iOS library report):

- A network change in the first moments of a connection no longer fails with "path validation failed" and leaves the
  connection on a dead path. A client that received the server's 0.5-RTT flight (its NEW_CONNECTION_ID frames) before
  it held both directions of the 1-RTT keys kept those packets buffered until the server's loss recovery resent them;
  it now replays them once the keys are complete, so the spare IDs arrive with the handshake (RFC 9000 §5.1.1). A
  probe that still finds no unused server connection ID waits up to max(3 x PTO, 6 x initial RTT) for one and probes
  when it arrives, never reusing the active path's ID (§9.5), and otherwise fails with the new, experimental
  `PathFailureReason.NoSpareConnectionId` (`ConnectionEvent.PathFailed.reason`, `PathEvent.Failed.reason`;
  `QuicConnection.migrate` throws `PathValidationException`, an `IllegalStateException`). `NetworkMigrator` reports
  that failure and migrates to the same network again as soon as a spare ID arrives.

QUIC core (review of 2026-10-08, deferred items):

- An unanswered `PATH_CHALLENGE` is repeated with an exponentially growing gap (1, 1, 2, 4 ... x PTO, so three
  challenges fit in the 3 x PTO validation timeout) instead of once per PTO (RFC 9000 §8.2.1, §8.2.4, RFC 9002 §6.2.1).
- Server: a client that migrates several times before its new addresses can answer no longer loses its newest address:
  with all four path slots taken, a migration abandons the oldest validation of a path the client has left (RFC 9000
  §8.2.4); a probe takes the slot of a validating path only after max(3 x PTO, 5 s) of silence.
- A handshaking server that follows a new address on an Initial no longer re-runs its timers continuously once that
  path's validation deadline passed without a Handshake packet (one forged Initial was enough).
- A packet buffered until its keys arrive is processed with the ECN mark, socket, source and length of its own datagram,
  not of the datagram that delivered the keys (RFC 9000 §13.4.1).
- A lost `NEW_CONNECTION_ID` whose sequence is below our own `retire_prior_to` is no longer retransmitted, and that
  connection ID stops routing 3 x PTO after the loss instead of staying registered (RFC 9000 §5.1.2, §19.15).
- Server: a Retry token is bound to the Retry's Source Connection ID; an Initial presenting it under another DCID is
  refused with a stateless `INVALID_TOKEN` close instead of becoming a connection (RFC 9000 §8.1.2–§8.1.4). Tokens minted
  before this change are not accepted (they live 10 s).
- ECN validation looks only at ACKs that raise the largest acknowledged packet, keeps the peer's counts per packet number
  space instead of per path, and counts newly acknowledged marked packets per path; a reordered ACK no longer fails ECN
  on the path, and a new path no longer takes the first counts it sees for a CE signal (RFC 9000 §13.4.2.1).
- Work a peer can trigger no longer grows with what it controls (RFC 9000 §21.6): an ACK costs a binary search per range
  instead of a walk over every packet in flight, a `MAX_DATA` that raises nothing touches no stream, and choosing or
  scheduling a stream is logarithmic in the number of streams instead of linear.
- `ConnectionEvent.StreamWritable` and `StreamsAvailable` are raised (their KDoc said "not raised in this version"): after
  a refused write once acknowledgements free buffer room or new flow-control credit reaches waiting data, and after
  `MAX_STREAMS` raises a limit that refused an open; the coroutine API wakes the waiting writer or `openBidi`/`openUni`
  directly. The KDoc of `StreamFinished`, which was always raised, now says so (RFC 9000 §4.1, §4.6).
- DPLPMTUD no longer drops to 1200 bytes because the peer merely stalled. Two PTOs in a row above the base size count
  as a black hole only while a packet above 1200 bytes is among the unanswered ones (a receiver's small ACK and
  flow-control packets cannot be lost to the MTU), and a black-hole verdict is undone — MTU and search state back, no
  60 s pause — when a full-size packet sent after the packets it rested on is acknowledged afterwards. On a loaded host a
  50 MiB loopback upload ended at 1200 bytes on the client or the server in 12 of 33 runs, each time with no packet lost
  (RFC 8899 §4.1, §4.3).

Flow control (`kuicksilver-quic`; found with the BBR simulations, 2026-10-13):

- An upload no longer stalls for 10+ s when the window update that would let it continue is lost: the sender had nothing
  in flight and the receiver's only copy of its `MAX_DATA` / `MAX_STREAM_DATA` waited behind its PTO backoff (64 x PTO,
  about 11 s, with 75 % loss on the return path). A PTO probe now carries the stream control frames of the packet it
  stands in for (it was a bare PING when that packet held only `MAX_DATA` / `MAX_STREAM_DATA`); a blocked sender repeats
  `DATA_BLOCKED` / `STREAM_DATA_BLOCKED` / `STREAMS_BLOCKED` when the report is lost and, while it stays blocked,
  repeats `DATA_BLOCKED` / `STREAM_DATA_BLOCKED` one PTO later, then at gaps of 2, 4 and 8 PTOs through the 32nd repeat,
  then at doubling gaps up to a third of the idle timeout (the smaller of both sides' `max_idle_timeout`; 10 s when
  neither has one), so a receiver that stops reading costs about 95 reports in 10 minutes (30 s idle timeout, 36 ms PTO)
  instead of about 2 000 (a report every 1–3 s on a WAN path), and the reports still keep a blocked connection from
  idling out (with a short idle timeout the old 8 PTO gap let it idle out); a report at a new limit goes out at once and
  starts the fast gaps again. A receiver that already granted more answers a stale `DATA_BLOCKED` /
  `STREAM_DATA_BLOCKED` with its current limit at once (RFC 9000 §4.1, §13.3, §19.12–§19.14). One answer per smoothed
  RTT per connection or stream; a faster repeat is not answered and spends no glitch token (a repeat of the same limit
  used to spend one: quiche reports `DATA_BLOCKED` in almost every packet of a download, about 750 times per 10 MB
  interop transfer). Simulated 50 Mbit/s, 40 ms upload with 75 % ACK-path loss, 20 seeds: mean goodput 7.2 → 18.5 Mbit/s
  (CUBIC) and 7.3 → 21.0 Mbit/s (BBR), longest stall after the handshake at most 7.5 s instead of 13.6 s. quic-go,
  quiche, ngtcp2 and msquic send each report once per limit and at most retransmit it on loss (msquic also re-sends
  `STREAM_DATA_BLOCKED` on every acknowledgement); `docs/spec/rfc-compliance.md` compares them.
- Receive-window auto-tuning works: the stream manager's clock was never set, so every window update looked
  instantaneous and doubled the window, and every connection that moved more than a few MB grew to the ceilings
  (6 MiB per stream, 15 MiB per connection) whatever its application read. The core now hands its clock and smoothed RTT
  to the stream manager with each datagram and timer, and the rule is quic-go's (`maybeAdjustWindowSize`): a window
  doubles only while the application reads a whole window in under four RTTs (it doubled when a quarter took under two,
  which settled at 8–16 x the bandwidth-delay product). A slow reader keeps its initial window. Defaults unchanged
  (quic-go's: 512 KiB → 6 MiB per stream, 768 KiB → 15 MiB per connection). Simulated 50 Mbit/s, 40 ms upload,
  greedy reader, seeds 31–35: goodput unchanged (clean: CUBIC 48.2, BBR 46.7 Mbit/s; 1 % loss: CUBIC 2.8, BBR 38.3
  Mbit/s), final receive windows 6 / 15 MiB before, now 2–4 / 3–6 MiB on the clean link and 0.5–2 / 0.75–3 MiB at 1 %
  loss. Lost `MAX_DATA` / `MAX_STREAM_DATA` / `RESET_STREAM` / `STOP_SENDING` are queued once per stream instead of
  once per loss report.

QUIC transport conformance (`kuicksilver-quic`; RFC 9000 review of 2026-10-14):

- Connection IDs: a retransmitted NEW_CONNECTION_ID for an ID we had retired ourselves came back as a fresh ID (one the
  peer's stateless reset could then match) or closed the connection with CONNECTION_ID_LIMIT_ERROR; retired sequence
  numbers are now remembered (bounded) and copies of a frame below retire_prior_to queue one RETIRE_CONNECTION_ID, not
  one each (§19.15). NEW_CONNECTION_ID from a peer using zero-length IDs and RETIRE_CONNECTION_ID for an ID whose
  NEW_CONNECTION_ID was never sent are PROTOCOL_VIOLATION (§19.15, §19.16). `preferred_address` is validated (no
  zero-length ID, a length that matches, not from a zero-length-ID server; §18.2), and its ID is kept as the server's
  sequence 1 and retired rather than forgotten (§5.1).
- Version Negotiation after a processed Retry is discarded (§6.2); a Stateless Reset is recognised in a long-header
  datagram too (§10.3), and the reset for a trigger of at most 43 bytes is one byte shorter than it (longer triggers
  get at least 43 bytes). A coalesced packet whose DCID differs from the first packet's is skipped (§12.2).
- Streams: STREAM, RESET_STREAM and STREAM_DATA_BLOCKED on a send-only stream and MAX_STREAM_DATA and STOP_SENDING on
  a receive-only one are STREAM_STATE_ERROR also once the stream was retired (§19.4-§19.13); no MAX_STREAM_DATA once
  the final size is known and no STOP_SENDING after RESET_STREAM or all data (§13.3, §3.2); CONNECTION_CLOSE carries
  the type of the frame that caused a stream or flow-control error instead of 0 or STREAM (§19.19).
- Paths: every PATH_CHALLENGE carries new data (§8.2.1, §13.3); a challenge the amplification limit kept below 1200
  bytes is followed by a second, full-size validation (§8.2.1); the validation timeout and new paths' RTT estimators
  use the configured initial RTT, not the RTT a client endpoint remembered for the first path, so a migration from a
  fast network to a slow one no longer times out (§8.2.4); a server never sends its current connection ID to a
  client address whose packets carry another of its IDs (it waits for a spare ID, as ngtcp2) and keeps the ID it
  answered a probe with for the switch that follows (§9.5); paths the client moves the server to run DPLPMTUD with
  black-hole detection, from the MTU a NAT rebinding inherited or from 1200 (RFC 8899 §4.3); the handshake-time
  rebinding follows only the highest packet number of its space (§9.3); `QuicConnection.addPath`/`migrate` refuse a
  server that uses zero-length connection IDs with IllegalStateException (§9.5).

QUIC TLS, key update and versions (`kuicksilver-quic`, `kuicksilver-native`; conformance review of 2026-10-14):

- Key update (RFC 9001 §6.1): after our own update the previous read key now stays until a packet of the new phase
  authenticated, then 3 x PTO; it used to go 3 x PTO after the update, so on an idle connection the peer's later
  old-phase packets failed authentication. A further update waits 3 x PTO after the ACK that confirmed the previous
  one (§6.5), and `QuicConnection.keyUpdate()` is woken when that wait ends.
- A peer without the quic_transport_parameters extension is closed with 0x016d (RFC 9001 §8.2); the handshake used to
  complete without the RFC 9000 §7.3 connection ID checks. A ClientHello with a legacy_session_id is a
  PROTOCOL_VIOLATION (§8.4), and so is a NewSessionTicket with a max_early_data_size other than 0xffffffff (§4.6.1;
  OpenSSL's illegal_parameter is mapped). No packet is processed after closing at the AEAD integrity limit (§6.6).
- 0-RTT and QUIC v2 (RFC 9369 §4.1, §5): across a compatible v1 -> v2 upgrade the client keeps 0-RTT in its original
  version and the server takes it with original-version keys (it never decrypted before); tickets carry the
  negotiated version of their connection and are not resumed for a connection started in another version, by the
  client nor by `ksl`. A Retry in another version than the client's Initial is ignored.
- 0-RTT packets use only the remembered transport parameters until 1-RTT (RFC 9000 §7.4.1); a smaller
  max_datagram_frame_size on acceptance is a PROTOCOL_VIOLATION (RFC 9221 §3).
- version_information (RFC 9368 §4): an Available Version of zero and a client Chosen Version missing from its
  Available Versions are parsing failures; an empty server list after Version Negotiation is VERSION_NEGOTIATION_ERROR.

QUIC congestion control and loss recovery (conformance review of 2026-10-14):

- Persistent congestion (RFC 9002 §7.6.2) needs two lost ack-eliciting packets sent after the first RTT sample, with no
  packet between them acknowledged, and is judged per path. A lost first Initial and two lost PTO probes used to drop
  every such handshake to the 2-datagram window; ACK-only and skipped packet numbers no longer break the period, and
  padding-only packets no longer end it. After persistent congestion min_rtt restarts from the newest sample (§5.2).
- The window grows only when the sender used it before the ACK frame (RFC 9002 §7.8): an ACK of a whole window in slow
  start counted half of it as application-limited, and in congestion avoidance a sender using 55 % of its window
  still grew it. The margins are quic-go's: at most 3 datagrams unused, or more than half in flight in slow start.
- CUBIC: the time since the epoch no longer includes application-limited ACKs or time with nothing in flight (RFC 9438
  §4.2; after 30 s idle the window grew 1.5x per RTT past W_max); the Reno-friendly alpha becomes 1 once W_est reaches
  the window before the last reduction (§4.3). HyStart++ takes every RTT sample of a round, checks on each ACK from the
  8th sample, and uses the minimum of the round that entered Conservative Slow Start as baseline (RFC 9406 §4.2).
- NewReno (not the default) kept the remainder of max_datagram_size x acked / cwnd: congestion avoidance stalled above
  a 1.44 MB window.
- BBR: CE reports count toward the Startup exit like lost ranges (draft-ietf-ccwg-bbr-06 §3.7); a larger datagram size
  from PMTUD no longer raises the window (RFC 8899 §3), the 4-datagram floor applies when the window is next set.
- ECN: after the ten test packets nothing is marked until an ACK validates the path (RFC 9000 appendix A.4), so a path
  that drops marked datagrams costs those ten packets instead of everything sent until a PTO; only packets loss
  detection tracks count as test packets. CE-marked ack-eliciting packets are acknowledged at once (§13.2.1).

QUIC runtime and sockets:

- A client whose only socket was lost between handshake completion and confirmation ends at once with
  `ConnectionLost.NoViablePath`: it may not migrate yet (RFC 9000 §9) and can neither send its Finished nor receive
  HANDSHAKE_DONE, so `migrate()` used to wait for the 30 s idle timeout.
- The `UnsupportedOperationException` of a Kotlin/Native QUIC server without the accelerated socket named Linux and
  Apple only; Windows has the socket too. `ConnectionLost.Timeout`'s KDoc no longer lists the removed path-validation
  and disconnect timers, and the Ktor server's `udpSocketCount` KDoc says Linux and Android (it said Linux).
- The fallback to the portable socket when the accelerated socket's one-time loopback probe fails (a sandbox that
  refuses every bind) was silent; it is now logged once per process at `Warn`, like a refused bind: "accelerated UDP
  socket unavailable (<reason>); using the portable socket".
- Windows: a datagram sent with the CE codepoint no longer turns ECN off for its socket. Windows 11 refuses CE in the
  `IP_ECN` / `IPV6_ECN` control message (`WSAEINVAL`); `ksl` took that for a refusal of ECN itself, so every later
  ECT(0) datagram of the socket left unmarked. CE is now sent unmarked and ECT stays on. The QUIC core never sends CE
  (RFC 9000 section 13.4.1), so connections were not affected; a `DatagramIo` user sending CE was, and so was the JVM
  test that does (`KslDatagramIoTest.ecnSurvivesLoopback`, which failed on Windows).
- A lost path socket (`PathEvent.SocketLost`) is forgotten when its connection ends: the loop's list of lost sockets,
  which keeps them from being written again, dropped an entry only when the path itself was closed, so every connection
  that ended on a lost migrated socket left one behind for the life of the endpoint.
- Windows: `0.0.0.0:P` binds port P again. The dual-stack socket that `0.0.0.0` opens since the Windows fixes was bound to
  `::` on port 0, so an explicit port was silently replaced by a random one (a server on `0.0.0.0:4433` listened elsewhere,
  and a port an IPv4 socket held was not refused). Found by the port guard tests in the Windows 11 VM
  (`udp_win_wildcard_explicit_port_kept`, ADR-0006).
- macOS and iOS: a socket bound to a wildcard address (the Ktor client's endpoint, `0.0.0.0:0`) no longer gets a port an IPv4
  socket of another process or endpoint already holds. Darwin picks a dual-stack socket's port among the IPv6 ports only and
  bound an explicit `::` port beside `0.0.0.0` on it; that IPv4 socket then kept every IPv4 datagram for the port, so a client's
  handshake replies went elsewhere and the connection timed out (about one connect in five with 4000 IPv4 ports in use on the
  host; the rare 10 s `ConnectTimeoutException` of the contract suite on busy hosts). `ksl_udp` now takes a port free on the
  IPv4 side for a dual-stack socket and refuses an explicit one an IPv4 socket holds (ADR-0006).
- The endpoint's receive loop yields after 16 rounds or 2 ms of continuous traffic, so a socket that never runs dry (a
  flood) no longer starves the connection timers and queued application commands.
- No resolver call on the endpoint loop: on Kotlin/Native the address bytes of a datagram's source are parsed from its IP
  literal instead of `getaddrinfo`, and Stateless Reset candidates are keyed by address bytes and port, so a reset from
  `0:0:0:0:0:0:0:1` matches a connection to `::1`.
- A server whose peer keeps moving no longer keeps a path object per address it ever saw: paths the connection evicts (at
  most four) leave `QuicConnection.paths` and their sockets are closed.
- Datagrams the socket did not take (a failed send, or a full buffer that took part of a batch) are counted in the new
  `ConnectionStats.datagramsDroppedSocket` (`@ExperimentalKuicksilverApi`); the portable JVM socket waits once, briefly,
  for room instead of treating a refused datagram as sent.
- A socket whose `capabilities` lose ECN marking or DF (for example the portable socket clearing IP_TOS after a failed
  ECN validation) downgrades the connections already on it, the endpoint's socket and a migrating client's extra sockets
  alike, instead of only the connections that start afterwards.
- The accept queue never holds more than `acceptQueue` connections: a handshake that completes while the queue is full is
  closed with CONNECTION_REFUSED. Admission counts only the connections waiting for `accept()`, so half-open handshakes
  from spoofed sources cannot lock real clients out.
- An `accept()` cancelled just as the queue handed it a connection no longer keeps that queue slot and leaves the
  connection open: the connection is closed and the slot released.
- `KslUdpSocket.supported` answers false when its loopback probe fails for any reason (for example `bind` refused by the
  App Sandbox) instead of throwing, and `DatagramIo.open` falls back to the portable socket when the accelerated one is
  refused at bind time, with one line on standard error.
- The accelerated UDP socket (Linux, Apple) opens a dual-stack IPv6 socket for a wildcard address (`0.0.0.0` or `::`), as
  NIO did: the Ktor client (whose endpoint binds `0.0.0.0:0`) reaches IPv6 HTTP/3 servers, and a Ktor server on the
  default host serves HTTP/3 to IPv6 clients. Before, `0.0.0.0` gave an IPv4-only socket, so datagrams to IPv6 peers were
  dropped and the handshake timed out. ECN and DF cover both address families; IPv4 peers are reported as IPv4.
- Windows: the accelerated UDP socket opens a dual-stack IPv6 socket for `0.0.0.0` too, as on Linux and Apple, so the
  Ktor client (which binds `0.0.0.0:0`) reaches IPv6 HTTP/3 servers on Windows; without IPv6 it falls back to IPv4. DF
  stays on where Windows refuses `IP_MTU_DISCOVER = PROBE` (some Windows 11 builds), as msquic runs.
- Windows (JVM and Native): HTTP/3 and QUIC no longer stall up to 100 ms per flight. `ksl_udp_win.c` created its
  sockets without `WSA_FLAG_OVERLAPPED`, so Windows serialised a send behind the receiving thread's `WSAPoll` on the
  same socket; a small request took ~500 ms, an 8 MiB upload timed out after 60 s, and Ktor's redirect test with a 1 s
  budget failed. Sockets are now overlapped, as `socket()` and msquic create them.
- QUIC: a stateless Initial CONNECTION_CLOSE (INVALID_TOKEN, or CONNECTION_REFUSED at a full accept queue) leaked one
  native packet key per answer — a peer could grow the server's native memory without bound within the stateless rate
  limits; both Initial keys are freed now (found by the soak harness).
- QUIC: a client that closed after a migration closed its new socket before the CONNECTION_CLOSE was sent on it, so the
  server kept the connection (its streams, CIDs and memory) until its idle timeout; a closing connection now keeps its
  path sockets until it reaches the closed state (found by the soak harness).
- QUIC: a sender could stop for good once pacing switched on. The pacer refilled its bucket with rate x elapsed time,
  which overflowed after a long gap (about 80 s at 115 MB/s): a connection whose smoothed RTT stayed below 1 ms
  (unpaced) for minutes and then reached it got a negative refill, which was dropped without moving the refill time, so
  the pacer answered "a moment later" forever and the connection sent nothing until its idle timeout. On Linux loopback,
  where the RTT hovers around 1 ms, the Ktor client's pooled HTTP/3 connection hit it about twice per 30 min soak (every
  request in flight failed with "Idle timeout after 30s"). The same overflow stalled any controller after a short idle
  gap on a fast path (10 Gbit/s for 7.4 s, 1 Gbit/s for 74 s). A bucket whose fill time has passed is now simply full
  (found by the soak harness and by the review of BBR).
- A client endpoint starts a new connection to a server address it already measured from that address's last smoothed
  RTT (RFC 9002 section 6.2.2) instead of `QuicConfig.initialRtt`, so a lost first flight is probed after about three
  RTTs rather than after 1 s, 2 s, 4 s. Under heavy loss the old schedule left quic-go servers more than their 5 s
  handshake idle timeout without a packet, and they restarted the half-open connection (interop `handshakecorruption`).
  At most 256 addresses are kept (the least recently stored is dropped), only from connections that ended on the
  endpoint's own socket, and only on client endpoints.
- `QuicStream.output.flushAndClose()` hands the data still buffered in the channel to the core together with the FIN, so
  they leave in one STREAM frame when they fit a packet; before, it flushed the data first and sent the FIN in a packet
  of its own. Found by the interop case `zerortt` against quiche, whose hq server left 0-RTT requests whose FIN came
  alone unanswered; the interop client now writes its request into the channel's buffer and closes it in one step.
  `flushAndClose` also yields to the closes already queued on the endpoint loop before the packet is built, so requests
  closed concurrently share packets instead of taking one each (the interop `zerortt` client spent its initial window on
  one 303-byte packet per request and sent the last 0-RTT requests in 1-RTT).

TLS and native layer (`kuicksilver-tls`, `kuicksilver-native`):

- A client resuming under the OpenSSL verifier (`AnchoredCa`, `Platform` on Linux, and `Pinned`/`ExpectedName` over them)
  re-checked only the pins, so a chain that expired after the full handshake kept resuming, and sending 0-RTT, for the
  ticket's lifetime (ADR-0011). The cached chain is now verified again (`ksl_ctx_verify_chain`: trust store, time, name,
  purpose) before the ticket is offered; a chain that no longer passes runs a full handshake
  (`negative_resumptionRechecksCachedChainOnOpenSslPath`, `negative_resumeRechecksCachedChain`, C `verify_cached_chain_again`).
- `TrustConfig.AnchoredCa` with an intermediate CA among its roots rejected the chains through it with `UnknownIssuer`,
  although each listed certificate is documented as trusted as a root: OpenSSL accepted only chains up to a self-signed
  certificate. Every anchor now ends a chain (`X509_V_FLAG_PARTIAL_CHAIN`) (`anchoredAtIntermediateAccepts`, C
  `verify_openssl_verifier`).
- QUIC handshakes without ALPN completed: a server accepted a ClientHello without the extension and a client a server
  that negotiated none. Both now close with `no_application_protocol` (CRYPTO_ERROR 0x0178, RFC 9001 section 8.1), and
  `Http3Endpoint.connect`/`connectEarly` fail with H3_GENERAL_PROTOCOL_ERROR when a client that offered more than `h3`
  ends on another protocol (C `quic_no_alpn_is_no_application_protocol`,
  `Http3EndpointAlpnTest.negative_clientRefusesServerThatChoseAnotherProtocol`).
- A server with `ClientAuth.Optional` and `TrustConfig.Pinned` rejected every client that sent no certificate (TCP and
  QUIC); such a client is now accepted, as documented, and a presented certificate must still match a pin
  (`clientAuthOptionalPinnedAcceptsClientWithoutCertificate`, `quicServerOptionalPinnedAcceptsClientWithoutCertificate`).
- `TlsException.Verify` printed `VerifyReason.Expired` and the other object reasons as `ClassName@hash`; they are
  `data object`s now, so the message reads "certificate verification failed: Expired".
- `TrustConfig.Platform` works on Windows Native (mingwX64): it rejected every peer, so the default
  `HttpClient(Kuicksilver)` could not open any public HTTPS site. It now verifies with CryptoAPI
  (`CertGetCertificateChain` with the presented intermediates and AIA, `CertVerifyCertificateChainPolicy` with the SSL
  policy and the host name) and maps Windows errors to `VerifyReason` (`UnknownIssuer`, `Expired`, `NotYetValid`,
  `HostnameMismatch`, `Revoked`, `InvalidPurpose`, `BadSignature`); pins and `ExpectedName` apply as on the other
  platforms. Revocation of the leaf is checked, soft fail; verification runs on `Dispatchers.IO`.
- Linux Native: a host without a CA store (distroless, `scratch`) fails when a `TrustConfig.Platform` client
  configuration is built, with a `TlsException.Config` that names every path searched and `SSL_CERT_FILE`/
  `SSL_CERT_DIR`; before, a missing `/etc/ssl/certs` was accepted and every handshake failed with `UnknownIssuer`. When
  `SSL_CERT_FILE` or `SSL_CERT_DIR` is set, only they are used (as in Go), instead of falling back to the distribution
  paths. The search order is documented in the TLS guide.
- Platform trust reports `VerifyReason.UnknownRevocationStatus` when the JVM PKIX validator
  (`UNDETERMINED_REVOCATION_STATUS`) or Apple (`errSecIncompleteCertRevocationCheck`) could not determine revocation, and
  `VerifyReason.CertificateTransparency` when Android's CT policy rejects a chain, instead of `UnknownIssuer`.
- `QuicTlsSession` (`setTransportParameters`, `provide`, `resumeVerify`, `exportKeyingMaterial`) and
  `TlsConnection.exportKeyingMaterial` no longer leak the native `KslException.Internal`: a call in the wrong state throws
  `IllegalStateException`, other TLS errors `TlsException.Protocol`.
- `TlsConfig` counts ALPN names in UTF-8 bytes (a 200-character `é` name passed as 200) and refuses a list longer than 255
  bytes on the wire; a server's `ServerTlsOverride` passes the same ALPN and client-certificate trust checks as `build()`
  instead of none. Both copy the ALPN list before validating it, so the stored list is the one that was checked.
- The TCP client session cache holds at most 256 sessions (the least recently stored one is evicted and its native
  session freed) and each Ktor client engine owns its own cache, which it clears when it closes; before, one process-wide
  cache grew without bound and outlived every engine.
- A session cache (TCP and QUIC tickets) owns what is put into it: a store cancelled while it waited for the cache lock,
  or made after the engine or endpoint had cleared the cache on close, lost the native session and never freed it (one
  per such race in a 40-minute Linux arm64 soak). Such an entry is now freed, and a closed cache refuses new entries
  (`SessionCacheTest.putCancelledWhileWaitingReleasesEntry`, `.putAfterCloseReleasesEntry`).
- A TCP session ticket is cached before the application data that followed it is delivered, so a client that reads one
  response and closes keeps the ticket for its next connection.
- `ksl`: setting the verify name a second time with the other identifier type (host after IP literal or the reverse)
  clears the previous one instead of checking both.
- `keylogFile` (and `keylogFile(context)`) on Android below API 26 throws `IllegalArgumentException` (the file cannot be
  checked without `java.nio.file`) instead of `NoClassDefFoundError`.
- TLS over TCP: the reader and the writer pump could drain ciphertext to the transport at the same time, reordering
  records (the peer failed with bad_record_mac) or failing the transport with "Concurrent write attempts" under
  full-duplex traffic; drains are serialized now (found by the soak harness).
- TLS over TCP: with both peers writing at once over full transports, a connection could stop for good. The reader pump
  drained ciphertext too, including the application data the writer pump had just encrypted, and while it waited for
  room on the transport it read nothing; when both peers' reader pumps did, neither transport emptied again. Only the
  writer pump and a separate drainer write to the transport now, and the reader pump never waits on it (found while
  chasing a hang of `AbandonedBodyTest`; `TlsConnectionTest.fullDuplexOverFullTransportsNeverStalls`).
- A TLS connection whose transport failed while the application was writing (a peer gone mid-response) left the
  application's writer waiting forever on a full output buffer; the output channel is now cancelled with the failure, so
  a Ktor server handler writing a long body to a client that left ends and releases its connection.

HTTP/3 (`kuicksilver-http3`):

- `Http3Settings` KDoc gave the defaults of `encoderMaxTableCapacity`, `maxFieldSectionSize`,
  `maxInformationalResponses` and `maxEarlyPriorityUpdates` in a form that read as ceilings ("32 at most"); it now
  states default and range, and a negative `maxInformationalResponses` or `maxEarlyPriorityUpdates` is refused with a
  message naming it.
- A QPACK encoder-stream instruction cut into many fragments by the transport was re-copied and re-parsed per fragment
  (quadratic in its length); it is now appended to once and parsed when its known length has arrived (RFC 9204 section
  7.4).
- Request-stream frame hygiene: a flood of unknown frames on a request stream (reserved GREASE types excepted) spends
  glitch tokens and closes the connection with `H3_EXCESSIVE_LOAD` like one on the control stream (RFC 9114 section
  7.2.8); DATA on a response to HEAD or with status 204 or 304 is a malformed message (`Http3Exception.MessageError`)
  instead of a body; `te` is accepted in requests only — a response or trailers carrying it are malformed, the server
  engine drops it from application responses (RFC 9110 section 10.1.4).
- Server: a request whose HEADERS were still arriving when the final GOAWAY went out counted as idle, so the connection
  could close under it; a request stream now counts as in flight from its first byte (RFC 9114 section 5.2), and is
  rejected with `H3_REQUEST_REJECTED` if its HEADERS are still incomplete 10 seconds after the final GOAWAY.
- Server: a body the application wrote to a response to HEAD, or with status 204 or 304, went out as DATA (Ktor's
  `respondText` on a HEAD route did that), which a conforming client treats as a malformed message; it is now dropped and
  `content-length` is kept (RFC 9110 sections 9.3.2, 15.3.5, 15.4.5).
- Client: the `Http3Request.onInformational` and `trailers` callbacks ran on the connection's single-threaded dispatcher,
  so a slow callback stalled every stream of the connection; they now run on the caller's dispatcher.
- The peer's `SETTINGS_MAX_FIELD_SECTION_SIZE` is honoured when sending (RFC 9114 section 4.2.2): a request above it fails
  with `Http3Exception.FieldSectionTooLarge` before a stream is opened, response headers and trailers above it fail
  `respond`/`finish` (refused trailers reset the stream with `H3_INTERNAL_ERROR` rather than leaving it without FIN),
  request trailers reset the stream and fail the request or its response body with `FieldSectionTooLarge` — instead of
  being sent for the peer to refuse.
- QPACK: a prefixed integer whose 10th continuation byte carried bits above bit 62 lost them silently (an even byte
  read 2^64 + n as n); such an encoding is now a decoding error (RFC 7541 section 5.1, RFC 9204 section 4.1.1).
- QPACK: one field longer than 64 KiB closed the whole connection with `QPACK_DECOMPRESSION_FAILED` (the decoder's
  string ceiling was fixed), even below a raised `maxFieldSectionSize`; the ceiling in field sections is now
  `maxFieldSectionSize`, and a longer string makes the section too large — the server answers 431 with
  `STOP_SENDING H3_EXCESSIVE_LOAD`, the client fails that request with `FieldSectionTooLarge`, other requests on the
  connection go on (RFC 9204 section 7.4). Encoder-stream strings keep the 64 KiB ceiling and the connection error.
- QPACK with the dynamic table on: a request or response stream that the peer reset, or whose body the reader
  abandoned, after its first HEADERS sent no Stream Cancellation, so the peer's encoder kept references to entries
  that trailers still in flight might use (they could never be evicted); one is now sent (RFC 9204 section 2.2.2.2).
- QPACK with the dynamic table on: a request stream that the client reset before the server read its HEADERS, and a
  response stream that the server reset before the client read its HEADERS, sent no Stream Cancellation either, so the
  peer's encoder kept references to the entries those HEADERS used; both sides now send one
  (`QpackDynamicTest.resetBeforeHeadersSendsCancellation`, `QpackStreamCancellationTest.responseResetBeforeHeadersSendsCancellation`).
- QUIC: a connection kept the id of every stream its peer opened until it closed (a list only a test drained), one boxed
  `Long` per peer stream — about 36,000 on the soak's long-lived HTTP/3 connection. The list is removed
  (`StreamManagerRetentionJvmTest`).
- Request pseudo-headers are validated like quic-go does (RFC 9114 section 4.3.1): a `:method` that is not a token
  (`GET /admin X`), a `:path` that does not start with `/` (or is `*` for OPTIONS) or holds whitespace, userinfo in
  `:authority` (or in the `host` standing in for it) and a second `host` field make the request malformed
  (`H3_MESSAGE_ERROR`); before, such values reached the application, and a proxy could copy them into an HTTP/1.1
  request line.
- What we send is checked the same way: `Http3Connection.request` throws `IllegalArgumentException` for a request the
  peer would reject (`te` other than `trailers`, a bad method, path or authority, a `host` differing from the
  authority) before it opens a stream, and request trailers or response trailers (`finish`) with a pseudo-header, a
  connection-specific field or `te` throw it too and reset the stream — instead of being sent for the peer to reset.
- A HEADERS frame on an established CONNECT tunnel (a 2xx was sent or received, Extended CONNECT and WebSockets
  included) was taken as trailers and silently ended the tunnel's input; it is now a connection error
  `H3_FRAME_UNEXPECTED`, on the server and on the client (RFC 9114 section 4.4).
- HTTP datagrams follow the stream's state (RFC 9297 section 2.1): datagrams that arrived after the stream's receive
  side closed were still delivered (the registration lasted until both directions ended) and are now dropped, the
  `Http3Stream.datagrams` flow ending with the receive side; after our send side closed (`output` closed or `reset`)
  `trySendDatagram` still sent, and now answers `DatagramSendResult.Closed` (`sendDatagram` throws
  `IllegalStateException`).

Ktor client (`kuicksilver-ktor-client`):

- An `engine { tls { } }` block that set `alpn` or `serverName` replaced the request's: every HTTP/3 handshake failed on
  ALPN, or the certificate was verified against another name. Both are now set from the request after the block.
- Setting `quic = quicConfig { connectionIdLength = … }` alone made every HTTP/3 connect fail: the engine's endpoint
  kept its default length of 8. The endpoint and the connections now share one length (the one left at the default
  follows the other); two different explicit values fail the engine's creation with `IllegalArgumentException`.
- A non-idempotent request that failed on a pooled HTTP/1.1 connection the server had closed is no longer sent again
  (RFC 9112 section 9.3.1); only idempotent requests get the transparent retry, and connections already closed for
  reading are dropped when taken from the pool.
- The h3/h1 connection race makes one HTTP/1.1 attempt (a second TCP connection was opened when both setups failed),
  closes an HTTP/1.1 connection that lost the race instead of leaking it (also when the caller is cancelled), and marks
  the alternative broken when a request fell back to HTTP/1.1 after its HTTP/3 connection failed — not for a single
  stream error (RFC 7838 section 2.4, RFC 8305 section 5).
- The Alt-Svc stores, broken-alternative marks and per-origin RTTs are bounded — 8 alternatives per origin (the first
  ones of the header), 1000 origins with the least recently used dropped — so a server, or many origins, can no longer
  grow them without limit. `FileAltSvcStore` reads at most that many records, skips the rewrite when a repeated header
  only moves the expiry later by less than half its lifetime (a shorter `ma` always replaces the cached expiry), writes
  through a uniquely named temporary file, and, when used by the engine, writes after the engine's lock is released
  instead of blocking every request on disk I/O (a write is not lost when its request is cancelled, and a pending one is
  flushed when the engine closes). `AltSvcEntry` equality compares the alternative, not its expiry (RFC 7838 sections
  2.2, 3, 9.4).
- `FileAltSvcStore` persists on Android API 24-25: kotlinx-io's `atomicMove` needs `java.nio.file` (API 26), so every
  write failed and the store silently kept alternatives in memory only; it now falls back to `java.io.File.renameTo`,
  and a store that cannot be written logs one warning.
- IPv6 literal URLs (`https://[::1]:8443/`) connect on Kotlin/Native (the brackets reached `getaddrinfo`) and over
  HTTP/1.1 (the JVM connected to the reverse-resolved host name); `Alt-Used` brackets an IPv6 alternative (RFC 7838
  section 5).
- `HttpClient()` without an explicit engine finds the Kuicksilver engine on Android: the engine container and its
  `META-INF/services` entry were missing from the AAR.
- An HTTP/3 WebSocket on Kotlin/Native ends once Close frames were exchanged, as on the JVM, instead of waiting for the
  peer's FIN: Ktor's common WebSocket reader reads to the end of the stream, so a peer whose FIN trailed its Close frame
  delayed `webSocket {}` and one that never sent it kept the session open until the caller gave up. The engine now ends
  the input it hands to that reader after the peer's Close frame and abandons the rest of the stream with STOP_SENDING
  (RFC 6455 §7.1.1, RFC 9220).
- HTTP/1.1: a response body left halfway returned its connection to the idle pool with the rest of the body still on the
  wire (the server's handler blocked for the life of the client, and a later request on that connection would have read
  the old body); the connection is reused only after the whole body was read (found by the soak harness).
- `HttpStatement.execute {}` could hang forever when the block left a `bodyAsChannel()` body unread: Ktor's default
  transformer copies the raw body into the application's channel, and once a megabyte waited there unread its copier
  suspended on that channel; `execute` cancels the raw body (which does not wake a copier waiting on its destination)
  and joins the call, which waits for the copier. A body cancelled while still open now cancels its call, over HTTP/1.1
  and HTTP/3, so `execute` returns. The suspended copier itself belongs to Ktor's client scope and is released only when
  the `HttpClient` closes (found as a 60 s hang of `AbandonedBodyTest` under load).
- Over HTTP/3 a URL with a query but no path (`https://host?a=1`) went out as `:path ?a=1`, which RFC 9114 section 4.3.1
  makes malformed (strict servers such as quic-go reset it, and the HTTP/3 layer now refuses it); it is sent as `/?a=1`.
- HTTP/1.1 connection pool: a request waiting for a connection is resumed after the pool's lock is released. With
  `engine { dispatcher = Dispatchers.Unconfined }` the waiter resumed inside the lock, and one whose connection failed at
  once (or whose connect failed before suspending) spun forever on the lock its own thread held. A waiter cancelled
  while the engine closes now ends with `CancellationException`, not `IllegalStateException`.
- HTTPS through an HTTP proxy failed on every platform with `ClassCastException`: the proxy's address was cast to
  `ktor-network`'s `InetSocketAddress`, which `ProxyConfig.resolveAddress()` never returns. A `2xx` answer to the CONNECT
  that carried `Content-Length` made the client wait for that many bytes before its ClientHello, until the connect
  timeout; Content-Length and Transfer-Encoding of a successful CONNECT response are now ignored (RFC 9110 §9.3.6).
- HTTP/1.1 responses are framed as RFC 9112 §6.3 says, where the vendored Ktor CIO code did not: a response without
  Content-Length or Transfer-Encoding is read until the server closes the connection (it failed with "Failed to parse
  request body"); a chunked body with a trailer section is accepted (the trailer fields, at most 16 KiB, are discarded;
  it failed with "Expected CR"), and one cut before its last chunk fails instead of arriving short; a transfer coding
  other than a final `chunked` is read until close. A request that sends `Connection: close` is the last one on its
  connection even when the server does not echo the option (§9.6).
- An idle pooled HTTP/1.1 connection that won the h3/h1 race was treated as a new one, so an idempotent request on it
  failed when the server had closed it, without the one transparent retry the plain HTTP/1.1 path gives (RFC 9112 §9.3.1).
- Client 0-RTT (`http3 { earlyData = true }`) no longer defeats the h3/h1 race and the fallback: a connection that
  merely had 0-RTT keys won every race, confirmed QUIC on the network, marked the alternative working and stored its
  initial RTT estimate as the origin's; on a path that dropped UDP a GET waited for the 10 s handshake timeout instead
  of the connect timeout, and a POST (which waits for the handshake) failed without falling back although it was never
  sent. Now a 0-RTT connection wins before its handshake only where QUIC was confirmed, the bookkeeping waits for the
  handshake, the connect timeout bounds the handshake, and a request that waited for a failed handshake falls back to
  HTTP/1.1.
- `Alt-Svc` on HTTP/3 responses is processed (RFC 7838 §3): a `clear`, or a new list, sent over the alternative in use
  replaced nothing, so clients already on HTTP/3 kept a retired alternative until its `ma` ran out (24 h by default).
  The `Alt-Svc` parser resolves quoted-pairs (`\"` no longer ends a quoted string or lets a comma inside it split the
  list).

Ktor server (`kuicksilver-ktor-server`):

- `quicMaxIdleTimeout` applied whenever `quic` was the `QuicConfig.Default` instance, so `quic = QuicConfig.Default`
  counted as unset; it now applies only while `quic` was never assigned, whatever the value assigned.
- With `port = 0` the HTTP/3 endpoint bound the UDP twin of the port the OS gave TCP, and the start failed with
  `BindException` when that UDP port was taken; the TCP + UDP pair is now retried on a new port up to 16 times, then
  HTTP/3 is skipped with a warning and HTTP/1.1 is served alone.
- A `tlsConnector` with a `sniSelector` and HTTP/3 on failed to start with `TlsException.Config`; it now serves HTTP/1.1
  and skips HTTP/3 with a warning (no `Alt-Svc`), as on a platform without a QUIC server.
- A failed HTTP/3 request (for example a client resetting a WebSocket CONNECT stream) no longer cancels the
  connection's handler and aborts the Kotlin/Native process; each request contains its own failure.
- HTTP/1.1 request framing follows RFC 9112 §6: a request without Content-Length or Transfer-Encoding has no body, also
  a POST with `Connection: close` (Ktor CIO's pipeline read the connection to its end, so `receiveText()` waited for a
  half-close the client never sends); a chunked body with a trailer section is accepted (it failed with "Expected CR"),
  the trailer fields discarded. The connection pipeline is now a copy of Ktor CIO's in `h1/ServerPipeline.kt`, and
  `ktor-server-cio` is no longer a dependency.
- A request a gateway forwarded from early data, marked `Early-Data: 1` (RFC 8470 §5.1), was processed as an ordinary
  request: `receivedEarly` was false and an unsafe method ran although it may be a replay. Over HTTP/1.1 and HTTP/3,
  such a request now has `receivedEarly` true, and one the early-data policy does not declare replayable gets
  `425 Too Early` without reaching the application.
- The startup Ktor version check also covers `ktor-network`, `ktor-io` and (client) `ktor-websockets`, whose internals
  the engines use: a build that pinned one of them to another minor passed the check and failed later with
  `NoSuchMethodError`.

Both Ktor engines on Kotlin/Native (`kuicksilver-ktor-network`, `kuicksilver-ktor-client`, `kuicksilver-ktor-server`):

- HTTP/1.1 over IPv6 binds and connects the address it is given on Linux, Apple and Windows Native. On Kotlin/Native
  the engines now use `kuicksilver-ktor-network`'s own TCP bind and connect (`bindTcp`, `connectTcp`) instead of
  `ktor-network`'s (`ktor-network` as before on the JVM and Android), because of a Ktor issue reported as KTOR-10017
  (security, under coordinated disclosure). The portable Native UDP socket, which still uses `ktor-network`, refuses a
  specific IPv6 bind address and IPv6 destinations.

Samples and testing:

- `samples/realtime-telemetry` reads control lines with a 1024-byte limit; a longer line closes the connection (code 2)
  instead of growing the server's buffer.
- The `NullCryptoProvider` test protection binds the packet number into its tag, so a misdecoded packet number fails to
  open as with real keys instead of being acknowledged.

Pre-release API and operations review (2026-10-14):

- QUIC: an application callback that throws a `CancellationException` (a `ConnectionListener`, a `KuicksilverLogger`,
  a `ConnectionAdmission` policy, a custom certificate verifier) no longer ends the endpoint loop's coroutine silently or
  leaves `closed`, the handshake and `accept()` waiting: it counts as that callback's failure like any other exception
  (`listenerFailures`, `admissionContractViolations`, a rejected peer). The listener's `onClosed` runs after `closed` has
  completed. Exceptions out of the logger are now counted in `listenerFailures`, and a failing qlog sink is logged at
  `Warn`, as their KDoc said.
- Ktor engines: a `KuicksilverEventListener` or `KuicksilverServerEventListener` callback that throws a
  `CancellationException` no longer fails the call (client) or ends HTTP/3 accepting and the connection's handler
  (server); it is logged like any other listener failure.
- HTTP/3: `Http3Connection.goAway()` runs on the connection's session dispatcher whatever thread calls it (the Ktor
  server calls it from `Dispatchers.IO`); it read and wrote the GOAWAY state unsynchronised, so a request racing the
  final GOAWAY could be processed above the announced id while the client retried it elsewhere.
- Ktor client: when the call setting up a shared HTTP/3 connection was cancelled, every other call waiting for that
  connection failed with a `CancellationException` (no retry, no HTTP/1.1 fallback); they now set up a connection of
  their own.
- HTTP/3 close paths send H3_NO_ERROR (RFC 9114 section 5.2) instead of QUIC application code 0, which HTTP/3 does not
  define: `Http3Endpoint.close()`, the Ktor client's `close()` and the Ktor server's stop at its grace deadline (which
  could close with code 0 when the endpoint's close overtook the connections' own).
- Ktor server stop: HTTP/3 accepting goes on until the endpoint closes, so a connection whose handshake completes after
  the stop began is served and gets GOAWAY at once instead of waiting in the accept queue, and the stop returns as soon
  as the connections are idle rather than always lasting the whole grace period. `docs/guide/ktor.md` describes the
  stop as it runs.
- QUIC counters: `datagramsDroppedQueue` now counts datagrams a loop could not forward to the loop that owns their
  connection (its queue full or closed), as its KDoc said; `connectionsCreated` no longer counts server connections
  for Initials that did not decrypt (forged or corrupted; they count in `datagramsDroppedUndecryptable`).
- Linux and macOS UDP: `ENOBUFS` from a full interface queue (Darwin) or qdisc (Linux) is backpressure like `EAGAIN`;
  the rest of the batch was counted as lost and thrown into the same full queue (f6d40586).
- Ktor client, HTTP/3 WebSockets on the JVM and Android: a session closed before the server's FIN arrived reset its
  stream and could discard its own Close reply on the way to the server; each direction now ends on its own (07b105a9).
- Kotlin/Native IP literals take ASCII digits only and no octets with leading zeros: `fe80::١` and `010.0.0.1` (which
  `inet_aton` reads as 8.0.0.1) could name different addresses for the loop and the socket (b3332a90).
- HTTP/3 client: a caller cancelled just as `request` (or `connect`) returned dropped the finished response without
  STOP_SENDING or RESET_STREAM, so the stream held flow-control credit until the connection ended; it is abandoned with
  H3_REQUEST_CANCELLED now.
- HTTP/3 graceful shutdown no longer cuts responses short: the server's idle close after GOAWAY waited a fixed
  max(4 RTT, 200 ms) after the last response was handed to QUIC, so a response still in flight or held back by flow
  control (a large body, a slow or loaded client) was lost to the CONNECTION_CLOSE (seen once as
  `ServerH3Test.stopSendsGoAwayToAllConnectionsAtOnce` failing under load). The server now waits until every answered
  request stream is finished at the QUIC level, and then for the client to close, which a client idle after GOAWAY does
  with H3_NO_ERROR once its responses are read (RFC 9114 section 5.2, as quic-go's server expects); a client that does
  not is closed three seconds later.
- Ktor client: `connectionReleased` follows every `connectionAcquired`, also for an exchange that failed before its
  response and for an HTTP/3 WebSocket; such calls reported no release.
- TLS: a `TlsConnection` that failed while being built (a client configuration without a reference identifier, a
  native error setting SNI) leaked its `SSL*` and its `SSL_CTX`; both are freed now.
- Linux Native trust store: a certificate directory without `c_rehash` links (`SSL_CERT_DIR`, `/etc/ssl/certs`) was
  accepted and then found no issuer at every handshake (`UnknownIssuer`); such a directory is now read file by file as Go
  does, and one without certificates fails with `TlsException.Config` naming the paths. The RHEL 7+ bundle
  `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem` joins the searched files (Go's list).
- Windows Native TCP sockets (`kuicksilver-ktor-network`, used by both engines): every socket is created without
  handle inheritance (`WSA_FLAG_NO_HANDLE_INHERIT`; accepted ones are cleared too), so a child process no longer keeps
  a listener's port or a connection open, and listeners bind with `SO_EXCLUSIVEADDRUSE`, so no `SO_REUSEADDR` socket
  of another process can bind over them, as the UDP sockets, msquic and Go already did.
- Ktor client on Android: `http://` and `ws://` requests honour the app's Network Security Configuration
  (`NetworkSecurityPolicy.isCleartextTrafficPermitted(host)`, false by default from targetSdk 28) and are refused with an
  `IOException` before any connection, as OkHttp, `HttpURLConnection` and Cronet do; they were sent in cleartext.
- Ktor engines on Android: the Ktor version check read the version Android gives every package ("0.0") and refused to
  create a client or start a server ("ktor-server-core 0.0 is on the classpath"); on Android only a jar manifest counts
  now, so the check passes as documented.

### Security

- CRYPTO data at an encryption level TLS has left was buffered without bound (RFC 9001 §4.1.3): after one valid
  ClientHello, in-order Initial CRYPTO went to a `ksl` buffer OpenSSL never reads again, so a client could grow a
  server's memory at its own bandwidth until the handshake timeout, uncounted by admission. Such data is now a
  PROTOCOL_VIOLATION (the Initial stream is sealed when TLS reads Handshake, the Handshake stream at completion), the
  Initial stream ends at 64 KiB and the Handshake stream at 256 KiB (CRYPTO_BUFFER_EXCEEDED, as ngtcp2), `ksl` refuses
  data below its read level and holds at most 256 KiB unread per level, and that data counts toward admission's
  handshake buffer bytes.
- Findings of the local fuzzing campaigns (`tools/fuzz/campaign.sh`, threat model §3.10), each with a regression input
  and a test: a server endpoint answering a short-header datagram over 1500 bytes to an unknown connection ID with a
  stateless reset overflowed its answer buffer and threw out of `EndpointCore.handleDatagram`; a client that received a
  Retry with a token too large for its next Initial (Retry integrity keys are public, so an on-path attacker can forge
  one) threw out of `poll` — such a Retry is now dropped (tokens up to 1024 bytes are taken); a peer's RESET_STREAM final
  size was checked against the connection window only, so it could exceed the stream window without FLOW_CONTROL_ERROR
  (RFC 9000 §4.1, §4.5, §19.10); every PATH_CHALLENGE a connection sent was appended to a test-only record that was never
  trimmed (as was every MTU update), so an attacker who forged copies of a peer's packets from ever new addresses grew the
  connection's memory without bound — the records now keep their latest 64 entries; a connection ID the peer retired
  keeps routing for 3 × PTO and is replaced at once, so a peer that retired every new ID grew the retired set and the
  endpoint's routing table without a fixed bound — at most 32 retired IDs route at once, the oldest stops early.
- Kotlin/Native: a Ktor server connector bound to a specific IPv6 address (for example a loopback-only `::1` endpoint)
  listens on that address only, and a client request to an IPv6 address connects to exactly that address: the engines
  use their own TCP bind and connect instead of `ktor-network`'s, because of a Ktor issue reported as KTOR-10017
  (security, under coordinated disclosure; threat model section 3.19, `negative_ipv6ConnectorListensOnItsAddressOnly`,
  `negative_h1ToIpv6LiteralReachesThatAddressOnly`).
- `ksl`: `KSL_OPT_CLIENT_CERT` is refused on a client context (it rewrote `SSL_CTX_set_verify` and switched server
  verification off); `KSL_OPT_VERIFY_MODE` and `KSL_OPT_CLIENT_CERT` reject values outside 0..2.
- `TrustConfig.Pinned` refuses a `Custom` base wrapped in `ExpectedName` as it already refused a bare `Custom` (the spec:
  pins are checked against a chain the library validated, a custom verifier decides alone).
- `keylogFile(path)` refuses a symlink, a non-regular file, a file with more than one hard link, a file of another user or
  a file system without POSIX permissions, tightens an existing file to 0600 and reopens it without following links for
  every line (threat model section 3.7). On the JVM the sink keeps the one descriptor it checked for its lifetime (it is
  `java.io.Closeable`) instead of reopening the path for every line without re-checking the owner, so a file recreated
  at the path by another local user receives no secrets.
- `KslLoader` (JVM) refuses a work directory that is a symbolic link, not a directory, owned by another user or not
  private to it (`IntegrityMismatch`), and no longer deletes the extracted, verified library on exit, so a second JVM that
  shares the directory is not pulled from under its own `System.load`. It creates the work directory owner-only in one
  call (not under the umask), reuses an extracted library only when this user owns it (otherwise it reinstalls it
  atomically) and refuses to load when the user of the process cannot be determined on a POSIX file system.
- `TlsIdentity.fromPem` decodes the key straight from its `CharArray` instead of turning it into `String`s (which stayed
  on the heap) and wipes every decoded key block, also when the import fails.
- 0-RTT replay protection, hardened before its first release (threat model section 3.8): one replay register per process,
  shared by every endpoint, loop and configuration that can decrypt the process's tickets; forged ClientHellos no longer
  fill it; a wall clock stepped back cannot reopen a replay; an idle register stripe keeps a full half of history.
- TLS server with an `sniSelector`: the override's settings are now fully in effect. OpenSSL copies per-connection
  settings out of the base context when the session is created and an SNI context switch moved only the certificate, so
  an override that pins client certificates over a base that does not still sent a TLS 1.3 ticket before its pin verdict,
  and the client resumed with it past the pin (ADR-0011 rule 2). `ksl` now applies the override's ticket count, version
  range, options, verify mode and parameters, suites, groups, session context and early-data settings; a ticket is issued
  under such a configuration only after the pin verdict, and only such tickets resume there (`ksl` stamps each ticket)
  (`negative_sniOverridePinnedClientsNoTicketBeforeVerdict`, C `tcp_sni_override_settings_effective`).
- Ktor client: `Proxy-Authorization` (and `Proxy-Connection`) set on a request went to the proxy on the CONNECT and then,
  inside the TLS tunnel, to the origin server as well, which received the proxy credentials; they now stay on the
  CONNECT (RFC 9110 §11.7.2, threat model section 3.20, `negative_proxyCredentialsStayOnTheConnect`).
- Ktor client: a response with conflicting or invalid Content-Length values (`5` and `42`, `+5`) was framed by the first
  one and its connection returned to the pool, so the rest of its bytes became the response to the next request on it
  (response splitting); it now fails and the connection is closed (RFC 9112 §6.3 item 5). A response with both
  Content-Length and Transfer-Encoding is framed by the coding and its connection is not reused (item 3)
  (`negative_conflictingContentLengthFailsAndClosesConnection`, `negative_contentLengthWithTransferEncodingIsNotReused`).
- Ktor server: a request with both Content-Length and Transfer-Encoding was framed by the chunked coding and the
  connection kept open, so behind a front proxy that frames by Content-Length the rest of the bytes became a second,
  smuggled request; such a request is now refused with 400 and the connection closed (RFC 9112 §6.1, threat model
  section 3.20, `negative_contentLengthWithTransferEncodingIsRejectedAndClosed`).
- Session ticket keys no longer live on the Kotlin heap (security review 2026-10-14, threat model sections 1 and 3.7): the
  process-wide keys are generated and rotated inside `ksl`, and explicit `SessionTicketConfig(keys = …)` are copied into
  native memory when the configuration is built. **Breaking:** the arrays passed as `keys` are zeroed by the constructor
  (also when it throws), and the `SessionTicketConfig.keys` property is removed (the keys cannot be read back).
- `DirectoryQlogSink` no longer trusts the client-chosen connection ID it names files after (security review 2026-10-14,
  threat model section 3.2): files are created exclusively and never through a symbolic link (a planted link, FIFO or
  file is never followed, truncated or blocked on), named `<odcid>_<role>_<random>.sqlog`; the directory is created
  owner-only and refused when it is a link, another user's, or writable by others without the sticky bit; at most 256
  traces are open at once and 1 GiB is written over the sink's lifetime (experimental constructor
  `DirectoryQlogSink(directory, maxOpenTraces, maxTotalBytes)`).
- `keylogFile(path)` refuses a FIFO at the path instead of blocking until a reader appears (on Native that stalled the
  endpoint loop at the first secret line): Native opens with `O_NONBLOCK` and checks the descriptor, the JVM checks the
  path before opening it, Windows refuses anything but a regular file (security review 2026-10-14, threat model 3.7).
- Ktor client: an `Alt-Svc` alternative on a loopback, link-local or private address (or a `localhost` name) is ignored
  unless the origin itself is on such an address, and one on an unspecified, multicast or broadcast address always, so a
  verified origin cannot aim clients' QUIC Initials at their own network (RFC 9000 section 21.5, threat model 3.14).
- Kotlin/Native Linux clients with `TrustConfig.Platform` parse the system CA bundle once per process instead of once per
  connection (3.6 ms each, seven handshakes' worth); the shared store is reloaded when the bundle or `SSL_CERT_FILE` /
  `SSL_CERT_DIR` change (threat model 3.2, `tools/bench/ksl-ctx-bench.sh`).
- Supply chain (threat model 3.11): every Gradle dependency and plugin is verified by signature or SHA-256
  (`gradle/verification-metadata.xml`); a release rebuilds all twelve OpenSSL targets from the verified tarball instead of
  reusing `build/openssl`, and checks the Android `.so` files and the Kotlin/Native archives, as it did the JVM libraries,
  for the pinned OpenSSL, sanitizer or debug builds and the export whitelist or symbol prefix.

## 0.1.0 candidate (never published)

The first 0.x candidate: the code frozen on 2026-10-09 for the first public release. It was never published: on
2026-10-14 0.2.0 was made the first Maven Central publication, and 0.2.0 contains everything below.

### Changed (API freeze before 0.1.0)
- `NullCryptoProvider` is `@InternalKuicksilverApi` (a test fixture, not a transport); `ConnectionStats` and `EndpointStats` are built by the library only.
- `PathChanged` is nested as `PathEvent.Changed` beside `Validated` and `Failed`; the top-level name is a deprecated alias until 0.2.0.
- `QuicEndpoint.closeAndJoin()` waits until the connections are closed and the socket is released (`close()` stays asynchronous).
- `QuicConnection.trySendDatagram` answers `DatagramSendResult.Closed` on a closed connection instead of throwing (an exhaustive `when` needs the new branch).
- `VersionProfile` lives in `io.kuicksilver.quic`; `io.kuicksilver.quic.wire.VersionProfile` is a deprecated alias until 0.2.0.
- `ConnectionStats.ecnState` is an `EcnState` enum (`Disabled`, `Testing`, `Unknown`, `Capable`, `Failed`) instead of a string.

### Removed
- The `macosX64` Kotlin/Native target (deprecated by Kotlin, never part of the test matrix). The JVM on Intel Macs keeps its `osx-x86_64` JNI library.

### Added

- Android armeabi-v7a: the `kuicksilver-native` AAR ships `libksl.so` for arm64-v8a, armeabi-v7a and x86_64 (OpenSSL
  target `android-arm`, `minSdk` 24, 16 KiB pages); `-Pkuicksilver.android.armv7=false` leaves it out of a local build.
- `KslLoader.availability()` and `KslLoader.isAvailable()` (`@ExperimentalKuicksilverApi`): a non-throwing check whether the native library can be used, so an application on an OS or ABI without a build falls back to another transport; `NativeAvailability.Unavailable` carries a `NativeUnavailableReason` (`NoLibraryForPlatform`, `LoadFailed`, `IntegrityMismatch`, `AbiMismatch`) and the original exception. The outcome of the one load attempt is cached: `ensureLoaded()` no longer retries after a failure and rethrows the same exception.
- `kuicksilver-bom`: a bill of materials that pins every module to one version (`implementation(platform("io.kuicksilver:kuicksilver-bom:<version>"))`).

- **Native layer** (`kuicksilver-native`): the `ksl` C shim over OpenSSL 3.5 with one header for JNI and cinterop
  (ABI version 4); OpenSSL 3.5.9 built from a pinned, PGP-verified tarball with a minimal configuration; OpenSSL
  symbols prefixed with `ksl_ossl_` on Kotlin/Native; a JVM loader that checks the library's SHA-256 and ABI version;
  an Android AAR (arm64-v8a, armeabi-v7a, x86_64) aligned for 16 KiB pages; JVM jar manifest entries for the OpenSSL release.
- **TLS** (`kuicksilver-tls`, `kuicksilver-ktor-network`): TLS 1.3 (and opt-in TLS 1.2) over any byte channel and over
  ktor-network sockets on every target; `TrustConfig` with platform trust, private CAs, SPKI pins, TOFU and custom
  verifiers, one RFC 9525 host name matcher on every platform; client certificates; session tickets; post-quantum
  hybrid key exchange `X25519MLKEM768` by default; explicit key logging only (`KeylogSink`); `Certificate.parsePem`.
- **QUIC** (`kuicksilver-quic`): QUIC v1 and v2 with compatible version negotiation (RFC 9000/9001/9002/9368/9369);
  a sans-IO core (`ConnectionCore`, `EndpointCore`) and a coroutine API (`QuicEndpoint`, `QuicConnection`,
  `QuicStream`, `incomingConnections()`, `incomingStreams()`); streams with priorities; datagrams (RFC 9221) with
  drop policies; Retry and `ConnectionAdmission`; stateless reset; key update and AEAD limits; passive migration, NAT
  rebinding and active client migration; CUBIC with HyStart++ (default) and NewReno; DPLPMTUD (RFC 8899); ECN; an
  accelerated UDP socket on Linux and Android (GSO, GRO, ECN, batches) and portable sockets elsewhere; several
  endpoint loops on one port (`SO_REUSEPORT`); a glitch budget against abusive peers; qlog output.
- **HTTP/3** (`kuicksilver-http3`): RFC 9114 with QPACK (RFC 9204, dynamic table), extensible priorities (RFC 9218),
  Extended CONNECT (RFC 9220), HTTP datagrams (RFC 9297; the Capsule Protocol of its section 3 is not implemented, a correction of the 0.2.0 review), trailers, 1xx responses, GOAWAY.
- **Ktor engines**: `HttpClient(Kuicksilver)` with HTTP/1.1 over TLS and HTTP/3, `Alt-Svc` discovery, connection
  racing and fallback that keeps pins, WebSockets and SSE; `embeddedServer(Kuicksilver)` serving HTTP/1.1 over TLS and
  HTTP/3 on one port, `Alt-Svc`, WebSockets over HTTP/3, graceful stop with GOAWAY, `EngineMain`. Both run Ktor 3.6.0's
  engine contract tests (vendored) over HTTP/1.1 and HTTP/3.
- **Testing and tooling**: a deterministic network simulator and `MemoryNetwork` (`kuicksilver-testing`, not
  published); RFC test vectors; Jazzer fuzz targets for packets, frames, transport parameters, QPACK and HTTP/3 frames
  with a seed corpus; allocation gates and benchmarks; a QUIC Interop Runner endpoint (JVM and Kotlin/Native images);
  architecture, layering, SPDX, ABI, symbol-export, glibc-floor, page-alignment and size checks.
- Documentation: user guides, architecture overview, ADRs, RFC compliance matrix, threat model; the
  `samples/realtime-telemetry` application.

### Changed

- JVM jars and the Android AAR carry `LICENSE`, `NOTICE` and the OpenSSL license.
- Public ABI dumps no longer include declarations marked `@InternalKuicksilverApi`.
- TCP session resumption keeps sessions in native memory (handles instead of serialized session bytes); `ksl` ABI 3 → 4.
- `QuicEndpoint` refuses `maxUdpPayloadSize` above its 1500-byte datagram slots; `QuicPath.close()` on the active path
  throws `IllegalStateException`; `accept()` after `close()` throws; the outgoing datagram queue is bounded.

### Fixed

Fixes from a full five-reviewer pass over the code before the first release, among them:

- Streams reset or stopped by the peer, or stopped locally, are retired and return their stream credit; lost
  `MAX_STREAMS` frames are retransmitted.
- An endpoint loop group could start half-initialised; a cancelled `connect` leaked its connection; a cancelled
  `flush` could drop data from the middle of a stream; waiters got `ClosedReceiveChannelException` instead of
  `ConnectionLost`; uncaught exceptions in endpoint coroutines could crash the process.
- Path probes now use a fresh peer connection ID (RFC 9000 section 9.5); ACK ranges no longer grow for the life of a
  connection; congestion loss is no longer mistaken for an MTU black hole; the client discards packets from unknown
  server addresses and a second Version Negotiation packet; the server checks reserved bits and token length.
- The HTTP/1.1 client no longer treats a 1xx response as final; unread HTTP/3 response bodies are stopped with
  `STOP_SENDING`; CONNECT tunnels and WebSockets over HTTP/3 support half-close; GOAWAY reaches every connection on
  graceful stop; cookie crumbs are joined; truncated frames and oversized `content-length` are rejected.
- `ksl_udp` treats per-destination send errors as the loss of one datagram instead of a socket failure; Initials
  from source port 0 are dropped; the certificate parser accepts the time formats OpenSSL accepts.

### Security

- Connection IDs, tokens, path challenges and packet-number skips come from OpenSSL's `RAND_bytes` through a
  thread-safe per-loop source; a non-cryptographic generator is no longer used on production paths.
- HTTP/3 header frames are read incrementally instead of allocating their declared length up front.
- TLS-over-TCP session tickets are bound to the server's client-authentication and trust configuration, so a ticket
  only resumes under the configuration that issued it.
- Bounds checks on every buffer copy in the JNI and cinterop bindings.

[Unreleased]: https://github.com/kuicksilver/kuicksilver/compare/v0.3.0-rc1...HEAD
[0.3.0-rc1]: https://github.com/kuicksilver/kuicksilver/releases/tag/v0.3.0-rc1
[0.2.1]: https://github.com/kuicksilver/kuicksilver/releases/tag/v0.2.1
[0.2.0]: https://github.com/kuicksilver/kuicksilver/releases/tag/v0.2.0
