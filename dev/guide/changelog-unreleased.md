# Changes: Unreleased

Part of [Changelog](changelog.md).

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
- Guide: an [Android](android.md) page with the whole setup on one screen (dependencies, Ktor held at 3.6.x,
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
  version a sample script writes itself ([samples/README.md](samples.md)). The samples depend on the Kuicksilver
  modules through `platform("io.kuicksilver:kuicksilver-bom")`, as the install guide recommends. `kq -v` names the QUIC versions the
  engine's configuration offers when a connection reports none (it named a list of its own).

### Fixed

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

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
