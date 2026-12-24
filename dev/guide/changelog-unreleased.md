# Changes: Unreleased

Part of [Changelog](changelog.md).

### Added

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

- Documentation site: the landing page says what the library is, that it is experimental, the dependency to install and where to go for Android, iOS, the Ktor client and the Ktor server; the full feature table stays in the README. The header links the quickstart.
- Quickstart: one path from the dependency block to the client's output, each program in one block with its imports; the parts about certbot, the engines' defaults, the server's log and key formats are in the deployment, configuration, server and troubleshooting guides.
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

- QUIC: the memory a path's validation packets hold is bounded. PATH_CHALLENGE and PATH_RESPONSE still leave with the
  congestion window full, up to 32 unacknowledged packets per congestion controller; past that they wait for the window,
  an acknowledgement or a PTO probe, as RFC 9000 section 8.2.2 allows ("unless constrained by congestion control"), and
  the limits on the responses that wait (glitch tokens, 1024 at most) apply to them. With more than 256 such packets
  unacknowledged over the connection, whatever room the windows have, it closes with PROTOCOL_VIOLATION (section 21.9).
- QUIC: a frame that finds no room in the packet (a DATAGRAM larger than the anti-amplification budget of an address not
  validated yet) no longer lets several packets with nothing but an ACK leave in its place: one at most for each
  ack-eliciting packet received (RFC 9000 section 13.2.1), and the budget stays for what fits.
- TLS over TCP: a peer whose certificate is refused once the handshake completed (a pin over a CA OpenSSL verifies, a
  client CA reloaded meanwhile) gets the certificate's alert, `bad_certificate` (42) for a pin, as over QUIC and during the
  handshake (RFC 9846 section 6.2), or `handshake_failure` with `genericAlerts`. It got `close_notify`, so a client whose
  handshake had succeeded read an empty, complete stream. OpenSSL can send no alert there for a TLS 1.3 client and a TLS
  1.2 server: `transportOut` is cancelled with a `TlsException` instead of closed, and its owner resets the transport. The
  same holds when the alert is cut short, or the call is cancelled or fails once the handshake completed (RFC 9846
  section 6.1).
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
- Ktor server engine, HTTP/1.1: a response with `OutgoingContent.NoContent` that declares a `Content-Length` above 0 is refused
  like any content that does not match its length (RFC 9110 section 8.6): the connection ends after the responses before it.
  It went out with that length and no content, so the client waited, or read the next response as this one's content. HEAD
  and 304 responses keep the length they declare.
- Ktor server engine, HTTP/1.1: a 1xx status the application gives as its final response (`call.respond` with 102, or with
  101 outside an upgrade) goes out as `500 Internal Server Error` without content, with a warning in the application log, as
  over HTTP/2. Sent as it was, it left the client waiting for a final response (RFC 9110 section 15.2).
- Ktor server engine, HTTP/1.1: an upgraded connection (a WebSocket) closes in stages on every connector: after its handler
  the server ends its side, then reads and drops what the client still sends until the client ends its side, for 2 s at
  most, so a reset cannot take the server's last Close frame (1009, 1002) with it (RFC 6455 section 7.1.1, RFC 9112
  section 9.6).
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
  `CLOCK_BOOTTIME`, Apple `mach_continuous_time`, Windows `GetTickCount64`); on the JVM on `System.nanoTime`, never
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
- QUIC server: a client's Initial that repeats CRYPTO data the server already has (the client did not get the
  server's flight) is answered with the unacknowledged handshake data at once, once per connection and within the
  anti-amplification limit (RFC 9002 section 6.2.3), not with an ACK alone until the server's PTO. Under repeated
  loss that PTO had backed off, and a client with a short handshake timeout gave up first.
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
  reading it, as HTTP/3 does; a streamed body's channel is the application's and is left alone.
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
  such close waits 1 s in the kernel, and the read and write loops of every socket run on the 64 threads of
  `Dispatchers.IO`: 64 connects given up at once (the parallel requests of a client whose connect timeout fires) held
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

### Security

- TLS over TCP: a write that has to wait for the rest of a handshake message the peer sent in several records (RFC 9846
  section 5.1) waits for it without doing any work meanwhile, goes out once it came, and fails with the connection when
  the peer's side ends before it.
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

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
