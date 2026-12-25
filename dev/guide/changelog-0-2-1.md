# Changes: 0.2.1 (2026-11-04)

Part of [Changelog](changelog.md).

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
  fails (a reset) closes the descriptor ([threat model 3.21](https://github.com/kuicksilver/kuicksilver/blob/6f0667bf6051b897ec0b3e98bbdd43e128c0bd4a/docs/spec/threat-model.md)).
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
  and the AAR the same rule as `proguard.txt` ([troubleshooting: Android](troubleshooting-platforms.md#android)). A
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
  Android](troubleshooting-platforms.md#android)). A new gate step, `tools/check/android-keep-rules.sh`, checks the AAR's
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

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
