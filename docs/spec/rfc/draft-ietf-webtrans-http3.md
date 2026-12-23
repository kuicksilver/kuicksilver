<!--
Copyright 2026 The Kuicksilver Authors
SPDX-License-Identifier: Apache-2.0
-->

# draft-ietf-webtrans-http3 — WebTransport over HTTP/3 (draft-ietf-webtrans-http3-17)

Details of the rows of the [RFC compliance summary](../rfc-compliance.md) for this document. Each section gives the requirement, how Kuicksilver meets it (with the files), the tests that pin it, its history, notes on peers and the open items. Status: ✅ met · 🔶 feature subset or accepted deviation · ⬜ planned · ❌ not planned; "since" is the release from which the current behaviour holds (history below and in [CHANGELOG.md](../../../CHANGELOG.md)).

## <a id="webtransport"></a>WebTransport

Status: ✅ since 0.3.0 · [summary](../rfc-compliance.md#http)

Original row: draft-ietf-webtrans-http3.

**Requirement.** WebTransport.

**Recorded status.** ✅ 0.3.0 (experimental)

**How it is met.**

- per-section rows below

**Scope.** Experimental (the draft can still change). WebTransport flow control (§5) and several sessions per
connection (pooling) with fair turns between them (§8), on both sides ([flow-control row](#s5-flow-control)); without
flow control, which a peer may leave off, one session per connection (§5.1, §5.2; sessions row). No keying-material
exporter API: §4.8 applies only "If the application requests an exporter for a given WebTransport session".

**Peer interop notes.**

- draft-17 on the wire (November 2026, the latest; checked 2026-11-24), draft-16 next to it for the libraries that have not moved (webtransport-go 2026-11-09 and picoquic 2026-11-19 speak draft-15/-16, `SETTINGS_WT_ENABLED` 0x2c7cf000), the codepoints of draft-02 and draft-14 accepted for browsers ([compatibility shims](../compat-shims.md#1-webtransport-draft-02-and-draft-14), shims 1 and 2); draft-16 is no shim: draft-17 §7.1 has an endpoint announce every draft it supports, and both are drafts of the same document
- what draft-17 changed against draft-16, each as the rows below say: `SETTINGS_WT_ENABLED` moved to 0x20b8933b (§9.2), a server ignores the value a client sends but for draft selection (§3.1), the server's selection is spelled out and a client that names no draft gets draft-17 (§7.1), a misplaced `WT_STREAM` is `H3_FRAME_UNEXPECTED` (§4.3, was `H3_FRAME_ERROR`), a reset's reliable size is the header plus any offset the application gives (§4.4, was "at least" the header), a client takes a resumed connection's WebTransport settings as sent (§3.2, was: fail when lowered), the first WT_MAX_* must exceed the initial SETTINGS value (§5.6.2, §5.6.4, a clarification); the rest is editorial (servers named by an HTTPS URI, intermediary forwarding of RESET_STREAM_AT, buffering text in §4.6, a §8 note on sessions without flow control). Capsule types, error codes, stream types and the other settings are unchanged; it cites reliable-stream-reset-11, whose codepoints (0x1d, frame 0x24) are those of -09
- Safari 27.2 speaks draft-14 (`:protocol webtransport`, `SETTINGS_WT_MAX_SESSIONS` and its initial flow-control limits) and sends `reset_stream_at` and `max_datagram_frame_size` 65535 (the server's qlog, `transport:parameters_set` owner remote); every step of the browser page, datagrams included, ran on a build without the draft-02 fallback (2026-11-25, [interop.md](../interop.md)), which is therefore [removed](../compat-shims.md#removed)

**Open items.** None.

## <a id="s3-1-settings"></a>§3.1, §7.1 — SETTINGS

Status: ✅ since 0.3.0 · [summary](../rfc-compliance.md#http)

Original row: draft-ietf-webtrans-http3-16 §3.1, §7.1 (SETTINGS); draft-17 in 0.3.0.

**Requirement.** With `http3Settings { webTransport { enabled } }` (needs `enableConnectProtocol` and `h3Datagram`; `Http3Endpoint.bind` refuses it without QUIC datagrams and turns `quicConfig { expert { resetStreamAt } }` on) a server sends `SETTINGS_WT_ENABLED=1` of draft-17 (0x20b8933b) and of draft-16 (0x2c7cf000), `SETTINGS_WT_MAX_SESSIONS` (0x14e9cd29, draft-14: `webTransport { maxSessions }` with flow control, else 1) and `SETTINGS_ENABLE_WEBTRANSPORT=1` (0x2b603742, draft-02), a client all but draft-14's.

**Recorded status.** ✅ 0.3.0

Quoted (§3.1): "SETTINGS_WT_ENABLED has no meaning when sent by a client; a server MUST ignore it"; "For draft versions of WebTransport only, clients MUST also send SETTINGS_WT_ENABLED for each draft version they support, and for the version described in this document if they support it"; "WebTransport over HTTP/3 relies on the RESET_STREAM_AT frame defined in [RESET-STREAM-AT]. To indicate support, both the client and the server enable the extension by sending an empty reset_stream_at transport parameter"; "A client MUST NOT establish WebTransport sessions if the server's SETTINGS do not have correct values for every required setting or if the server's transport parameters do not have correct values for every required transport parameter"; "the server MUST treat all established and newly incoming WebTransport sessions as malformed".

**How it is met.**

- the transport parameters of §3.1: `max_datagram_frame_size` above 0 (`webTransport { enabled }` is refused without it) and an empty `reset_stream_at`, which `Http3Endpoint` (`connect`, `connectEarly`, `bind`) and the Ktor engines turn on with `webTransport { enabled }`
- the version is the highest both sides announce (§7.1 "The highest version supported by both endpoints is selected"; our client announces draft-17, draft-16 and draft-02, so it never picks a draft it did not offer, and against a draft-14-only server it has none in common and throws `Http3Exception.Settings`, as §7.1 has it: "A client that supports only draft versions that the server does not support finds none of its codepoints in the server's SETTINGS, so it treats the server as not supporting WebTransport"); a server whose client announces no draft selects draft-17 (§7.1 "Otherwise, the server selects the version described in this document"), and such a client's CONNECT must then carry draft-17's `webtransport-h3` (the older token is malformed: its drafts need their own setting)
- a session is opened (client) or accepted (server) only when the peer sent every required setting and transport parameter of that version: draft-16 and draft-14 need the peer's `max_datagram_frame_size` above 0 and `reset_stream_at` on both sides (`QuicConnection.resetStreamAtEnabled`); draft-02 (Chrome, Firefox) predates RESET_STREAM_AT and needs no `reset_stream_at` (draft-02 §3.1 asks for `SETTINGS_ENABLE_WEBTRANSPORT` only)
- the selected version runs or nothing does: a peer whose selected draft lacks its §3.1 transport parameters gets no session, even when it announces draft-02 too and whatever the form of its CONNECT (the client throws `Http3Exception.Settings` before any CONNECT, the server treats the request as malformed, sessions row); the version is the connection's, so a CONNECT in draft-02 form from a client whose selected draft is newer is malformed by its token, as the sessions row says (the draft-02 fallback, a compatibility shim until 0.3.0, [removed](../compat-shims.md#removed))
- `SETTINGS_WT_INITIAL_MAX_STREAMS_UNI` (0x2b64), `_BIDI` (0x2b65) and `SETTINGS_WT_INITIAL_MAX_DATA` (0x2b61) from `http3Settings { webTransport { initialMaxStreamsUni, initialMaxStreamsBidi, initialMaxData } }`, sent when not 0, which turns flow control on with a peer that declares it too ([flow-control row](#s5-flow-control))
- the peer's codepoints become `Http3PeerSettings.webTransport` and the highest draft it speaks, and leave `unknown`
- a WebTransport client takes a server's `SETTINGS_WT_ENABLED`, draft-17's or draft-16's, other than 0 or 1 as `H3_SETTINGS_ERROR` (§3.1 of both, "Clients MUST treat values greater than "1" as a connection error of type H3_SETTINGS_ERROR"); a server ignores the client's values and reads only a 1 as a version, and an endpoint without WebTransport ignores them all (RFC 9114 §7.2.4: "Endpoints MUST ignore any settings with identifiers they do not understand"); a server without WebTransport selects no version; with `webTransport { enabled }`, `SETTINGS_ENABLE_WEBTRANSPORT` (draft-02) other than 0 or 1 too (draft-02 §3.1 "an endpoint that receives a value other than "0" or "1" MUST close the connection with the H3_SETTINGS_ERROR error code")
- the 0-RTT ticket context covers the setting
- qlog names `SETTINGS_WT_ENABLED` for draft-17's codepoint; draft-16's goes by its number (a JSON key names one)

**Tests that pin it.**

- `webtransport.WtDraftVersionsTest.*` (one raw peer per draft in each direction: `eachDraftClientIsServedInItsDraft`, `eachDraftServerGetsACONNECTOfItsDraft`, `serverSelectsTheHighestDraftTheClientSends`, `clientWithoutWtSettingGetsDraft17`, `negative_clientWithoutWtSettingAndTheOlderTokenIsMalformed`, `negative_serverIgnoresAClientsDraft17ValueAboveOne`, `negative_serverIgnoresAClientsDraft16ValueAboveOne`, `negative_draft17SettingAboveOneFromTheServerIsSettingsError`, `negative_aClientWithoutWebTransportIgnoresWtEnabledAboveOne`, `negative_aServerWithoutWebTransportSelectsNoVersion`, `clientWithDraft17SettingZeroGetsDraft17`, `ourClientAndServerSelectDraft17`), `webtransport.WebTransportSettingsTest.*` (including `negative_wtEnabledAboveOneIsSettingsError`, `negative_draft02SettingAboveOneIsSettingsError`, `negative_webTransportWithoutQuicDatagramsRefused`, `endpointTurnsResetStreamAtOnForWebTransport`), `webtransport.WebTransportSessionTest.negative_wtWithoutServerResetStreamAtFails`, `.negative_acceptWithoutClientResetStreamAtIsMalformed`, `.draft02ClientWithoutResetStreamAtIsAccepted`, `.negative_withoutResetStreamAtBothSidesNoSessionIsOpened`, `.negative_draft16And02ClientWithoutResetStreamAtIsMalformedInDraft02FormToo`, `.negative_draft02FormConnectOnANewerDraftIsMalformed`, `.negative_draft16ConnectWithoutResetStreamAtIsMalformedEvenWithDraft02Offered`, `webtransport.WebTransportSettingsTest.peerVersionIsTheHighestBothAnnounce`, `.negative_clientNeverPicksADraftItDidNotOffer`, `.draft14And02ServerWithoutResetStreamAtGetsADraft02Connect`, `api.StreamBridgeTest.resetStreamAtEnabledWhenBothSidesAdvertiseIt` (QUIC)

**Open items.** None.

## <a id="s3-2-sessions"></a>§3.2, §3.3, §3.4, §5.1, §5.2, §7.1 — sessions

Status: ✅ since 0.3.0 · [summary](../rfc-compliance.md#http)

Original row: draft-ietf-webtrans-http3-16 §3.2, §3.3, §5.1, §5.2, §7.1 (sessions); §3.4 added in 0.3.0; draft-17 in 0.3.0.

**Requirement.** Client `Http3Connection.webTransport`: waits for the server's SETTINGS (10 s), then for the answer to the CONNECT (10 s; an unanswered CONNECT is reset with `H3_REQUEST_CANCELLED` and `WebTransportException.Timeout` thrown), needs its WebTransport codepoint, Extended CONNECT, `H3_DATAGRAM` and the transport parameters of the SETTINGS row (`Http3Exception.Settings` otherwise).

Quoted (§3.4): "it is RECOMMENDED that clients and servers apply the scheduling guidance in both Section 9 of [RFC9218] and Section 10 of [RFC9218] for all data that they send in the enclosing WebTransport session, including Capsules, WebTransport streams and datagrams".

**Recorded status.** ✅ 0.3.0

**How it is met.**

- `:protocol webtransport-h3` to a draft-17 or draft-16 server, else `webtransport` with `sec-webtransport-http3-draft02: 1` (the field only on a draft-02 CONNECT)
- `WT-Available-Protocols` as a Structured Field List, a `WT-Protocol` naming another protocol resets the CONNECT with `WT_ALPN_ERROR` and throws `WebTransportException.Alpn`, one that is no valid Structured Field String is ignored (no protocol selected), and so are several `WT-Protocol` lines, on their own each valid or not: RFC 8941 §4.2 "parsers MUST combine all field lines in the same section (header or trailer) that case-insensitively match the field name into one comma-separated field-value", which is then no Item (until 0.3.0 the client took the first line; `webtransport.WebTransportSessionTest.negative_severalWtProtocolLinesAreIgnoredAsAWhole`); parameters are ignored but parsed as RFC 8941 parameters (keys `( lcalpha / "*" ) *( lcalpha / DIGIT / "_" / "-" / "." / "*" )`, values bare items), and a malformed one makes the whole field ignored (mutation review 2026-11-15: any run up to `;`, `,` or whitespace passed as a value, and keys took Unicode letters and digits; the parsers of `Capsule-Protocol`, `priority` and these fields now share one set of Structured Field helpers — `webtransport.WtProtocolsGapTest.negative_malformedParametersInvalidateTheField`, `.negative_malformedAvailableProtocolsAreIgnoredAsAWhole`)
- a non-2xx → `ConnectRejected`, redirects not followed
- a caller cancelled before it has the session ends the CONNECT in one of two §6-conformant ways: before the session is set up, RESET_STREAM and STOP_SENDING with `H3_REQUEST_CANCELLED`; once it has started and its end is watched (cancelled as `webTransport` returns), a graceful close as `close(0, "")`: WT_CLOSE_SESSION with code 0 and no reason, then FIN; a setup that fails there for a reason of its own resets the CONNECT with `H3_INTERNAL_ERROR` — `webtransport.WebTransportSessionTest.negative_aCallerCancelledAsTheConnectIsAnsweredResetsTheStream`, `.negative_aCallerCancelledAsItsSessionIsHandedOverCountsItOffOnce`, `.negative_aSessionThatFailsToStartResetsItsConnectStream`, `.negative_aCallerCancelledAsItsSessionIsCountedLeavesTheCountAtZero`
- the server's accept abandoned after its 200 (its caller cancelled, the session not made) ends the CONNECT the same two ways (RFC 9114 §4.1.1: "When a server abandons a response after partial processing, it SHOULD abort its response stream with the error code H3_REQUEST_CANCELLED"): before its session is made, RESET_STREAM and STOP_SENDING with `H3_REQUEST_CANCELLED`; once it has started, `close(0, "")`; on a connection that is gone, a session made or ending there completes `closed` with the connection's reason — `webtransport.WtAcceptLostConnectionTest.*`
- several sessions on one connection when flow control is on for it, up to our own `webTransport { maxSessions }` (`WebTransportException.ConnectionFull` beyond, before anything is sent); without flow control one (§5.1 "If flow control is not enabled, clients MUST NOT attempt to establish more than one simultaneous WebTransport session"), ConnectionFull too
- Server: both tokens are `isWebTransport`; `acceptWebTransport` takes only the selected draft's (draft-17 and draft-16 §3.2 "the :protocol pseudo-header field MUST be set to webtransport-h3", draft-14 and draft-02 `webtransport`; compared without regard to case, RFC 9110 §7.8), another is malformed: 400 and `H3_MESSAGE_ERROR` (`webtransport.WtDraftVersionsTest.negative_tokenOfAnotherDraftIsMalformed`)
- `acceptWebTransport` waits for the client's SETTINGS (10 s; draft-17 §7.1 "the server MUST NOT process any incoming WebTransport requests until the client's SETTINGS have been received") and selects the version from the client's codepoints (§7.1: draft-17 when the client sends draft-17's, else the highest draft both speak among draft-16, draft-14 `SETTINGS_WT_MAX_SESSIONS` above 0 and draft-02 `SETTINGS_ENABLE_WEBTRANSPORT=1`, which Chrome and Firefox send, else draft-17 with `webtransport-h3` only); it requires the client's `H3_DATAGRAM` and the transport parameters of the SETTINGS row, else the request is malformed (§3.1, RFC 9114 §4.1.2): answered with 400 and stopped with `H3_MESSAGE_ERROR`; no session is established before the client's SETTINGS, so none is established with wrong ones; it answers 200 with `WT-Protocol` (one of the offered) and, for a session that runs draft-02 whose client sent `sec-webtransport-http3-draft02: 1`, `sec-webtransport-http3-draft: draft02` (compatibility shim 2; `webtransport.WebTransportSessionTest.negative_draft02ResponseFieldOnlyForADraft02Session`)
- another WebTransport CONNECT while sessions are open is admitted only when flow control is on for it and for every open session (the client's SETTINGS are awaited first, §7.1) and fewer than `webTransport { maxSessions }` are open; otherwise it is reset with `H3_REQUEST_REJECTED` before the application (§5.1 "A server that receives more than one session on an underlying transport connection when flow control is not enabled MUST reset the excessive CONNECT streams with a H3_REQUEST_REJECTED status"; draft-14 §5.2 likewise); a draft-02 session neither shares a connection nor joins one; the connection stays
- a session ends with its CONNECT stream, and its late streams are rejected
- §3.4: the session's streams are sent at the RFC 9218 priority (urgency, incremental) of its CONNECT stream: opened with it, and an accepted stream gets it before the application writes; a server moves them with the client's PRIORITY_UPDATE for the CONNECT stream (a priority the server's response set stays, as for every request); capsules travel on the CONNECT stream itself; datagrams go with the CONNECT stream's urgency too (every HTTP datagram goes with its request stream's): a datagram never preempts stream data of strictly more urgent streams (the HTTP/3 control and QPACK streams included), while stream data of the same or a lower urgency waits behind it (unreliable, latency-sensitive), O(1) per packet; the urgency is strict both ways, so more urgent bulk streams hold the datagrams back and a datagram flood starves streams of the same or a lower urgency; the send queue keeps one FIFO per urgency, so a datagram never waits behind a less urgent one (of this session or another request on the connection) and order is kept within an urgency (`QuicConnection.sendDatagram(data, policy, priority)`; RFC 9297 §2 leaves the prioritization of HTTP datagrams open) — `runtime.DatagramSendQueueTest.negative_urgentDatagramDoesNotWaitBehindALessUrgentOne`
- §5.2 "Servers SHOULD limit the rate of incoming WebTransport sessions on HTTP/3 connections to prevent excessive consumption of resources": at most `webTransport { maxSessions }` (4) at once, and a rate per connection, a burst of 32 CONNECTs then 8 a second; beyond either a CONNECT is reset with `H3_REQUEST_REJECTED` (one above the rate also spends a glitch token, so a peer that keeps trying meets `H3_EXCESSIVE_LOAD`), and the endpoint's connection admission bounds the connections
- §3.2 "Clients cannot initiate WebTransport sessions in 0-RTT packets": our client never sends a CONNECT in 0-RTT; one that arrives in 0-RTT anyway is held until the handshake completes, answered 425 under `Reject425`, or dropped when the connection is lost or the 0-RTT rejected, each leaving no session slot behind

**Tests that pin it.**

- `webtransport.WebTransportServerSessionsTest.*` (several sessions on one connection: `twoSessionsShareTheConnectionAndKeepTheirStreams`, `oneSessionEndingLeavesTheOthers`, `negative_sessionBeyondTheLimitIsRefused`, `negative_connectsRacingForTheLastSlotAdmitOne`, `negative_secondSessionWithoutTheClientsFlowControlIsRefused`, `negative_secondSessionWithoutTheServersFlowControlIsRefused`, `negative_draft02SessionDoesNotShare`, `draft14ClientSessionsShareTheConnection`, `goAwayDrainsEverySessionAndDrainOnlyItsOwn`, `connectionLossEndsEverySession`, `negative_sessionsOpenedAndEndedInALoopMeetTheRate`), `runtime.EarlyDataTest.negative_webTransportConnectIn0RttWaitsForTheHandshake`, `.negative_webTransportConnectAnswered425LeavesNoSlot`, `.negative_webTransportConnectHeldWhenTheConnectionIsLostIsDropped`, `.negative_webTransportConnectInRejected0RttLeavesNothing`, `webtransport.WebTransportFlowControlTest.negative_clientBeyondItsOwnLimitIsRefused`, `.negative_serverAtItsLimitRefusesUnprocessed`, `webtransport.WebTransportSessionTest.*` (including `negative_secondSessionRejected`, `negative_wtProtocolOutsideOfferIsAlpnError`, `negative_wtWithoutServerSupportFails`, `negative_acceptWithoutClientSettingsFails`, `negative_acceptWithoutClientDatagramsIs400`, `negative_acceptWithoutClientResetStreamAtIsMalformed`, `negative_unansweredConnectTimesOut`, `malformedWtProtocolIsIgnored`), `webtransport.WebTransportStreamsTest.wtStreamsAreSentAtTheConnectPriority`, `.wtStreamsFollowAPriorityUpdateOfTheConnect`, `core.DatagramCoreTest.negative_datagramDoesNotPreemptMoreUrgentStreamData`, `.datagramGoesAheadOfStreamDataOfTheSameOrLowerUrgency`, `.datagramWithoutUrgencyGoesFirst` (QUIC), `GuideSamplesTest.webTransportSamples`

**Open items.** None.

## <a id="s4-2-streams"></a>§4.2, §4.3, §4.6 — streams

Status: ✅ since 0.3.0 · [summary](../rfc-compliance.md#http)

Original row: draft-ietf-webtrans-http3-16 §4.2, §4.3, §4.6 (streams); draft-17 in 0.3.0.

**Requirement.** With `http3Settings { webTransport { enabled } }`: a uni stream of type `0x54` and a bidirectional stream that starts with the `WT_STREAM` signal `0x41` (read before the stream is taken for a request, so the Session ID is never parsed as a frame length) are routed to their session by the Session ID.

Quoted: "SHOULD buffer streams and datagrams until they can be associated with an established session".

**Recorded status.** ✅ 0.3.0

**How it is met.**

- a Session ID that is not a client-initiated bidirectional stream, or (server) one beyond the bidirectional stream limit we granted, → `H3_ID_ERROR` (review: the latter was buffered for 5 s)
- the signal anywhere but the first bytes the initiator sends on a bidirectional stream (after HEADERS, on the control stream after SETTINGS) → the connection error of the connection's draft: draft-17 §4.3 "H3_FRAME_UNEXPECTED", draft-16 and -14 `H3_FRAME_ERROR` (draft-17's before the peer's SETTINGS: the server's choice for a client that names none, §7.1); as the control stream's first frame → `H3_MISSING_SETTINGS`, RFC 9114 §6.2.1 (see the SETTINGS row)
- a client accepts a server-initiated bidirectional stream only with the signal (`H3_STREAM_CREATION_ERROR` otherwise, as without WebTransport)
- a stream the peer resets before its header named a session (before its type or signal, or inside its Session ID), with a code in the session's WebTransport application error range (8 bits on draft-02, above), goes to the connection's only session when that session runs draft-02, whose connection carries no second session (draft-02 has no WebTransport flow control, sessions row): its application accepts it and reads the reset and its code (draft-02 §4.3 "If a WebTransport implementation intentionally allows only one session over a given HTTP/3 connection, it SHALL forward the error codes within WebTransport application error code range to the application that owns the only session on that connection"; review: such streams were dropped); not a unidirectional stream whose type bytes so far can no longer be 0x54, nor (server) a client bidirectional stream at or below the session's CONNECT stream, which predates the session; another code, a connection of a later draft (several sessions, and the peer keeps the header with RESET_STREAM_AT, §4.4), or a session not established yet drops it as before (RFC 9114 §6.2; draft-02 §4.3 "WebTransport application error codes are best effort")
- streams that arrive before their session wait (16 per connection, 5 s each), the excess and late ones are rejected with `WT_BUFFERED_STREAM_REJECTED`; the rejection leaves the session alone (draft-17 §4.6 "Rejecting a buffered stream does not affect the session it was intended for": the streams that waited are delivered, `negative_bufferedStreamsCapped`)
- datagrams that arrive before their session's CONNECT HEADERS wait on the server and reach the session once it is accepted (review: they were dropped): §4.6 "SHOULD buffer streams and datagrams until they can be associated with an established session", at most 16 per connection, the excess dropped, each "temporarily (on the order of a round trip)" as RFC 9297 §2.1 requires of a stream not yet created: one PTO (RFC 9002 §6.2.1 with the default max_ack_delay of 25 ms) plus one smoothed RTT, at least 50 ms and at most 5 s (review: 5 s each); a datagram for a stream that exists but whose HEADERS are still arriving waits up to 5 s, as an early WebTransport stream does (§4.6 "SHOULD buffer"; `webtransport.WtStreamRoutingTest.aDatagramForAStreamWhoseHeadersAreOnTheWayWaitsLonger`); every kept datagram goes when its own hold ends (`aShortHoldBehindALongOneEndsOnTime`), and only while the stream may still become a session (not once its HEADERS were read; a request other than CONNECT is aborted with `H3_DATAGRAM_ERROR`, RFC 9297 §2)

**Tests that pin it.**

- `webtransport.WtHeaderlessResetTest.*`
- `webtransport.WtStreamRoutingTest.*` (including `datagramBeforeConnectHeadersIsDelivered`, `datagramKeptPastItsHoldIsDropped`, `datagramWithinItsHoldIsKept`, `pendingHoldFollowsTheRtt`, `datagramsForAnOpenGetLeaveTheSlotsToASession`, `sessionIdBeyondStreamLimitIsIdError`, `negative_pendingDatagramsBounded`, `negative_bufferedStreamsCapped`, `negative_wtSignalMidRequestIsFrameError`, `negative_wtSessionIdNotClientBidiIsIdError`), `webtransport.WtDraftVersionsTest.negative_misplacedWtStreamSignalIsTheCodeOfTheConnectionsDraft`, `frame.FrameRulesTest.negative_misplacedWtStreamTakesTheCodeOfTheDraft`

**Open items.** None.

## <a id="s4-4-session"></a>§4.4, §4.5, §4.7, §6 — session

Status: ✅ since 0.3.0 · [summary](../rfc-compliance.md#http)

Original row: draft-ietf-webtrans-http3-16 §4.4, §4.5, §4.7, §6 (session); draft-17 in 0.3.0.

**Requirement.** `WebTransportSession`: streams opened with their header and flushed at once, the peer's handed out by `acceptBidi`/`acceptUni`.

**Recorded status.** ✅ 0.3.0

**How it is met.**

- application codes 0..2^32-1 mapped into `0x52e4a40fa8db..0x52e5ac983162` skipping GREASE, a peer code outside it reads as `StreamReset(null)`/`StreamStopped(null)`; on a draft-02 session a stream's codes are 0..255 (draft-02 §4.3: "WebTransport application errors for streams are limited to an unsigned 8-bit integer, assuming values between 0x00 and 0xff", mapped into `0x52e4a40fa8db..0x52e4a40fa9e2`): `reset` and `stopSending` above 255 throw IllegalArgumentException, a peer's code above 255 reads as null (`webtransport.WtHeaderlessResetTest.negative_aDraft02StreamCodeAbove255IsNoApplicationCode`, `negative_aDraft02ResetAbove255IsRefused`); a session's close code stays 32-bit (draft-02 §5: "Application Error Code: A 32-bit error code") Open: check on the next Chrome and Firefox rerun how a stream code above 255 behaves on draft-02; no receive shim (owner decision 2026-11-26).
- datagrams by the session's quarter stream ID, `TooLarge` reports the payload limit
- the Capsule Protocol on the CONNECT stream (`WT_CLOSE_SESSION` terminal, ≤ 4 + 1024 bytes; `WT_DRAIN_SESSION` empty; the flow-control capsules read with flow control on, [flow-control row](#s5-flow-control), and skipped without it; other types skipped)
- the session's streams are reset and stopped with `WT_SESSION_GONE`, one whose header still waits for the peer's QUIC
  credit too (reset with what was sent of it: its opening ends with the session;
  `webtransport.WebTransportCloseTest.negative_aStreamWhoseHeaderWaitsForCreditEndsWithTheSession`,
  `.negative_aStreamWhoseHeaderWentInPartEndsWithTheSession`); a header the transport takes without waiting still goes
  whole before the reset (`.aHeaderTheTransportTakesGoesWholeAsTheSessionEnds`)
- a cancelled `close()` still ends the session completely (the CONNECT is ended in the connection's scope)
- §6 "the CONNECT stream is closed, either cleanly or abruptly, on either side": the peer's STOP_SENDING for our side of
  it (which our transport answers with RESET_STREAM) ends the session; the capsule reader gets one second for what the
  peer sent before (Safari's WT_CLOSE_SESSION and FIN come in the same packet, a clean end that wins), else the session
  ends as an abrupt end by the peer (code 0 and an empty reason, with a `WebTransportException.SessionClosed` cause that
  names the peer's code, as a peer's RESET_STREAM of the CONNECT stream has a cause; only a clean end has none), its
  streams reset with WT_SESSION_GONE, and the peer's FIN still awaited before our STOP_SENDING
  (`webtransport.WtDraftVersionsTest.negative_aStopSendingAloneOnTheConnectStreamEndsTheSession`,
  `.negative_theClientsCloseCapsuleWinsOverItsStopSending`; for the Ktor route,
  `ServerWebTransportTest.negative_aClientThatStopsTheConnectStreamDoesNotEndTheSessionCleanly`)
- a `close()` after the connection ended sends nothing and leaves the session's end to the connection's: the peer's
  WT_CLOSE_SESSION that came with its CONNECTION_CLOSE (Firefox 160 sends both in one packet) is still read and reported,
  where the local close used to report code 0, also for a Ktor route whose handler the connection's end cancelled
  (`webtransport.WtDraftVersionsTest.negative_aLocalCloseAfterTheConnectionEndedLeavesThePeersCloseCapsule`,
  `.negative_theClientsCloseCapsuleReachesTheServerAlsoWithTheConnectionsCloseBehindIt`)
- the capsule readers of a session have no deadline once the connection is lost: they wait only for the CONNECT
  stream's input and for each other, never for the application, so the WT_CLOSE_SESSION that arrived before the peer's
  CONNECTION_CLOSE is reported however late the host runs them (the one-second grace other readers of the peer's
  streams get ended a session on a loaded host as a lost connection, code 0, with the capsule unread)
  (`webtransport.WebTransportCloseTest.negative_closeCapsuleReadAfterTheDrainGraceKeepsItsCode`,
  `.negative_closeCapsuleWithoutFinReadAfterTheDrainGraceKeepsItsCode`,
  `.negative_capsuleReadersEndWithTheLostConnectionByThemselves`)
- an ended session is no longer referenced by its connection: a peer that opens and closes sessions on one connection
  grows nothing (`WebTransportRetentionTest.aClosedSessionIsNotHeldByItsConnection`,
  `.aClosedSessionThatOpenedAndWroteStreamsIsNotHeldByItsConnection`, `.aSessionThatHadItsTurnsIsNotHeldByTheQueue`, JVM)
- an application that cancels a stream's `output` resets it, one that cancels its `input` stops it, both with code 0
- `drainRequested` on the peer's drain or a GOAWAY, and on this side's own `drain()` (0.3.0: the sending side's application winds down too; the Ktor client's `closeHttp3Connections()` drains every session, also one whose CONNECT completes after it) — `WebTransportCloseTest.ownDrainSetsBothFlags`, `ClientKillSwitchTest.closeHttp3ConnectionsDrainsWebTransportSessions`, `.webTransportSessionTrackedAfterCloseIsDrained`
- §4.4 "WebTransport implementations MUST use the RESET_STREAM_AT frame [RESET-STREAM-AT] when resetting a WebTransport data stream, with a Reliable Size set to the size of the WebTransport header on that stream plus any offset provided by the application" (draft-16: "at least the size of the WebTransport header"; the application's offset is `reset(code, reliableOffset)`, [its row](#s4-4-reliable-offset); without one the size is the header's, which meets both): every reset of our sending side of a WebTransport stream (by the application, its cancelled `output`, the session's end, a stream rejected while buffered or one opened as the session closed) is a RESET_STREAM_AT, with the header we wrote as the reliable size (cut by the transport to what was written) or 0 on a stream the peer opened, whose header travels the other way (reliable-stream-reset-11 §4: "a RESET_STREAM_AT frame with this value is logically equivalent to a RESET_STREAM frame"); a session of draft-14 or later exists only with `reset_stream_at` on both sides (SETTINGS row), so the frame always goes; only a draft-02 session (browsers, whose draft predates the frame) may lack it, and the transport then sends the RESET_STREAM of draft-02 (`wtResetUsesResetStreamAtWhenNegotiated`, `draft02SessionWithoutResetStreamAtResetsWithResetStream`)

**Tests that pin it.**

- `webtransport.WtErrorCodesTest.*`, `webtransport.WebTransportStreamsTest.*`, `webtransport.WebTransportCloseTest.*` (including `cancelledCloseStillEndsTheSession`, `negative_closeReasonOver1024IsMessageError`, `negative_closeReasonInvalidUtf8IsMessageError`, `negative_dataAfterCloseCapsuleIsMessageError`, `closeFreesTheSlot`), `GuideSamplesTest.webTransportEchoSample`

**Peer interop notes.**

- `close` sends the capsule and FIN (5 s for the peer's credit, then a reset) and waits for the peer's FIN, sending STOP_SENDING `WT_SESSION_GONE` only when it does not come within 5 s (stopping at once made Chrome report a lost connection instead of the close code), the peer's capsule or FIN (code 0) closes the session the same way, a malformed close (reason above 1024 bytes, not UTF-8, data after it) or drain → `H3_MESSAGE_ERROR` on the CONNECT stream

**Open items.** None.

## <a id="s4-4-reliable-offset"></a>§4.4 — reset with a reliable offset

Status: ✅ since 0.3.0 · [summary](../rfc-compliance.md#http)

**Requirement.** §4.4: "WebTransport implementations MUST use the RESET_STREAM_AT frame [RESET-STREAM-AT] when resetting
a WebTransport data stream, with a Reliable Size set to the size of the WebTransport header on that stream plus any offset
provided by the application (see "abort send side" in Section 4.3 of [OVERVIEW])", "along with any data the application
asked to deliver". draft-ietf-webtrans-overview §4.3 has the application provide "an offset in the stream that is
reliably delivered". draft-ietf-quic-reliable-stream-reset-11 §3: "An endpoint MUST NOT send a RESET_STREAM_AT frame
unless the peer advertised support using the reset_stream_at transport parameter".

**Recorded status.** ✅ 0.3.0 (experimental)

**How it is met.**

- `WebTransportSendStream.reset(code, reliableOffset)`: `output` takes no more writes; the bytes written and flushed
  before the call are sent up to `reliableOffset` (under the session's flow control and turns), then RESET_STREAM_AT with
  Reliable Size = header + `reliableOffset`; what a writer has not flushed stays in its own buffer, which the reset does
  not touch, as the writer may be another coroutine in the middle of a write; an offset beyond the bytes written and
  flushed before the call is cut to them, a negative one is
  IllegalArgumentException, 0 is `reset(code)`; it goes also when `output` was already closed (its FIN not yet
  acknowledged); sending the reliable bytes may wait indefinitely for the peer's flow-control credit, and the offset is
  never cut on a deadline (that would break the reliability asked for); a later `reset(code)`, or the session's end,
  takes over at once and resets with the bytes already sent kept (Reliable Size = header + bytes sent)
- an offset at or below the bytes already handed to the transport needs nothing more from the peer: the
  RESET_STREAM_AT goes at once, also while the stream's pump waits for flow-control credit for bytes beyond the offset
  (it used to wait for that pump, so for credit the peer might never give); bytes still buffered in `output` when such a
  reset comes are dropped and the application's code goes unchanged (§4.4 "The error code from a WebTransport stream
  reset MUST be delivered unchanged"; on a session without WebTransport flow control the pump computed a negative
  length there, failed, and reset the stream with code 0); when credit comes after a reset that had to wait, the pump
  sends up to the offset and no further, as it asks for the offset again after every wait; the same holds with and without
  WebTransport flow control and inside a chunk of which a part is sent (the bytes the transport took are counted, not the
  writes that returned)
- a write that lost its credit to another stream of the connection between the pump's look at it and the write waits in
  the transport: a reset that comes then goes once the peer acknowledged the bytes up to the offset, and of that one
  write bytes beyond the offset may be sent; the Reliable Size is the header plus the offset all the same
- a later `reset(code, reliableOffset)` takes over from one still waiting with its own code and offset, lower or higher;
  the bytes between the two offsets are delivered in their place. The waiting reset is either replaced or goes, decided in
  one step: once the stream stopped at its offset it goes with its own code and offset, and a later reset of either kind,
  or the session's end, changes nothing (the transport sends one RESET_STREAM_AT per stream); a reset that took over leaves
  no FIN to be sent before it
- a session without RESET_STREAM_AT (draft-02; the connection's `reset_stream_at` is not on both sides): an offset above
  0 is IllegalStateException and resets nothing, as RESET_STREAM would not keep the bytes and RESET_STREAM_AT must not go
- receiving: a stream the peer reset reads the bytes the transport delivered before the reset (the reliable prefix of a
  RESET_STREAM_AT; reliable-stream-reset §3 makes the Reliable Size the minimum delivered to the application), then
  fails, also when the last chunk and the reset reach the input together with `WebTransportException.StreamReset`; our own stop or the session's end still drops
  what was not read
- the default implementation, for streams outside this library, takes 0 only

**Tests that pin it.**

- `webtransport.WtReliableResetTest.*` (`theReliablePrefixReachesThePeerThroughLoss`, `negative_anOffsetBeyondTheWrittenBytesIsCutToThem`, `negative_aNegativeOffsetIsRefused`, `negative_aReliableOffsetWithoutResetStreamAtIsRefused`, `aReliableResetAfterTheFinStillGoes`, `negative_aLaterResetTakesOverAReliableResetWaitingForCredit`, `negative_aReliableResetBelowTheBytesSentKeepsItsCodeWithOutputStillBuffered`, `negative_aReliableResetWhoseBytesWereSentDoesNotWaitForCredit`, `negative_aReliableResetWaitingForCreditSendsNothingBeyondItsOffset`, `negative_aReliableResetInsideAPartlySentChunkDoesNotWaitForCredit`, `negative_aReliableResetWaitingForQuicCreditSendsNothingBeyondItsOffset`, `negative_aReliableResetWhileThePumpWaitsForCreditStopsInsideTheNextGrant`, `negative_aLaterReliableResetTakesOverWithItsOwnOffset`, `negative_aLaterReliableResetLowersTheOffsetWhileThePumpWaitsForCredit`, `negative_aLaterReliableResetRaisesTheOffsetOfAChunkTakenUnderTheFirst`, `negative_aLaterReliableResetAsThePumpReachesTheFirstOffsetDeliversUpToItsOwn`, `negative_aLaterReliableResetAsThePeerHasTheFirstOffsetDeliversUpToItsOwn`, `negative_aResetAfterThePumpStoppedAtTheOffsetChangesNothing`, `negative_aResetTakingOverLeavesThePumpNoFin`, `negative_aLaterResetKeepsTheBytesSentOfAnUnfinishedChunk`, `negative_aReliableResetDoesNotWaitForTheRestOfAWriteThatLostItsCredit`, `negative_aReliableResetLeavesTheWritersBufferAlone`, `negative_aReliableResetBesideAWriterDeliversAnUnbrokenPrefix`), `webtransport.WtTurnsTest.negative_aStreamThatWantsLessAfterItsWaitWritesNoMore`, `webtransport.WtInputTest.aPeerResetFailsTheReadsAfterTheDeliveredBytes`, `.negative_aChunkDeliveredAsTheResetLandsIsReadFirst`

**Open items.** None.

## <a id="s5-flow-control"></a>§5, §8 — flow control and fairness

Status: ✅ since 0.3.0 · [summary](../rfc-compliance.md#http)

**Requirement.** §5.1: "A WebTransport endpoint that allows a WebTransport session to share an underlying transport
connection with other WebTransport sessions MUST enable flow control"; "If both endpoints take at least one of these
actions, flow control is enabled, and the limits described in the entirety of Section 5 apply"; "If flow control is not
enabled, an endpoint MUST ignore receipt of any flow control capsules". §5.6.2: "An endpoint MUST NOT open more streams
than permitted by the current stream limit set by its peer"; "If an endpoint receives an incoming stream for a session
that would exceed the advertised Maximum Streams value, it MUST close the WebTransport session with a
WT_FLOW_CONTROL_ERROR error code"; a WT_MAX_STREAMS "that does not increase the Maximum Streams value previously
received", or above 2^60, closes it too. §5.6.4: "The sum of the lengths of Stream Body data sent on all streams
associated with this session MUST NOT exceed the Maximum Data value advertised by a receiver"; data in excess, or a
WT_MAX_DATA "that does not increase", closes the session. §5.4: reset streams count their final size; "Endpoints MUST
treat receipt of a WT_MAX_STREAM_DATA or a WT_STREAM_DATA_BLOCKED capsule as a session error". §5.6: "An endpoint MUST
NOT wait for a WT_DATA_BLOCKED or WT_STREAMS_BLOCKED capsule before sending a WT_MAX_DATA or WT_MAX_STREAMS capsule";
"Endpoints SHOULD send WT_MAX_DATA and WT_MAX_STREAMS capsules as they consume data or close streams"; §5.6.3, §5.6.5:
a blocked sender "SHOULD send" WT_STREAMS_BLOCKED / WT_DATA_BLOCKED. draft-17 §5.6.2, §5.6.4: the first WT_MAX_STREAMS
must increase "the corresponding initial value (SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI or
SETTINGS_WT_INITIAL_MAX_STREAMS_UNI) if no WT_MAX_STREAMS capsule of that type has been received", the first WT_MAX_DATA
"the value of SETTINGS_WT_INITIAL_MAX_DATA". §3.2 (0-RTT), draft-16 and -14: "If the server accepts 0-RTT, the server
MUST NOT reduce these initial flow control values"; "A client MUST close the connection with H3_SETTINGS_ERROR if the
SETTINGS frame received in the resumed connection reduces any flow control values"; draft-17 reverses it: "a client MUST
discard any values for the settings defined in this document (Section 9.2) that it retained from a previous connection
and use the values received on the current connection. A server can therefore accept 0-RTT regardless of the values it
previously sent for these settings, and the requirements in Section 7.2.4.2 of [HTTP3] to treat incompatible or omitted
settings as a connection error do not apply to these settings". §8: "WebTransport endpoints
SHOULD implement a fairness scheme that ensures that each session that shares a transport connection gets a reasonable
share of controlled resources; this applies both to sending data and to opening new streams".

**Recorded status.** ✅ 0.3.0

**How it is met.**

- settings: `SETTINGS_WT_INITIAL_MAX_STREAMS_UNI` (0x2b64), `_BIDI` (0x2b65), `SETTINGS_WT_INITIAL_MAX_DATA` (0x2b61) from
  `http3Settings { webTransport { initialMaxStreamsUni, initialMaxStreamsBidi, initialMaxData } }` (24, 24, 3 932 160), sent when non-zero;
  flow control is on for a draft-14, draft-16 or draft-17 session when both sides declared it (draft-14 also by
  `SETTINGS_WT_MAX_SESSIONS` above 1); draft-02 has none; `Http3Endpoint` refuses settings whose sessions do not fit the
  QUIC limits, and the connection's receive window is kept at the open sessions' combined data limit
- sending: a stream takes one of the peer's stream credits before it is opened; body bytes take session credit before
  they are written; a blocked sender sends WT_STREAMS_BLOCKED / WT_DATA_BLOCKED once per limit; while the CONNECT stream
  takes no capsule, one of each type waits, the latest (a later limit stands for the earlier ones, and §5.6.3 and §5.6.5
  leave the blocked reports optional), so what waits is bounded however often the limits move
  (`webtransport.WebTransportFlowControlTest.negative_capsulesWaitingForTheConnectStreamStayOnePerType`,
  `webtransport.WtCapsulesOutTest.*`); credit taken for bytes
  that never went out comes back by the stream's final size (`QuicStream.sentFinalSize`), and an open that never
  produced a stream the peer sees gives its slot back
- receiving: every peer stream counts from the moment it reaches its session (accepted or not, and streams rejected
  before the session existed are tallied for it); its bytes count by the highest offset the transport received, the
  bytes taken and its final size, without the header (its length on the wire); credit is given back as the application
  takes bytes into its buffer, or as a stream is abandoned, never waiting for a blocked capsule; WT_MAX_STREAMS goes
  out as the peer's streams end
- capsules: a value that is not one varint is H3_MESSAGE_ERROR; violations reset and stop the CONNECT stream with
  WT_FLOW_CONTROL_ERROR (`WebTransportException.FlowControl`); a WT_MAX_* that does not increase the limit, the peer's
  initial SETTINGS value before any capsule (draft-17's wording), closes a draft-16 or draft-17 session; draft-14 closes
  only on a lower WT_MAX_* ("less than a previously received value"); WT_MAX_STREAM_DATA and WT_STREAM_DATA_BLOCKED are a
  session error for draft-14, draft-16 and draft-17 sessions with or without flow control; without flow control the four flow-control capsules are skipped
- 0-RTT: the server binds its flow-control values and session limit into its tickets (draft-17 lets it accept 0-RTT
  regardless, but a draft-16 client resuming would still hold it to them); the client keeps them with its stored
  settings and fails a resumed connection whose draft-16 or draft-14 server lowers them with H3_SETTINGS_ERROR, while it
  takes a draft-17 server's as sent (draft-17's own `SETTINGS_WT_ENABLED` is never compared); the rule follows the
  resumed server's SETTINGS, not the ticket's: a ticket from a draft-17 server resumed onto one that now announces only
  draft-16 holds it to the initial limits it sent before (draft-16 §3.2), and lowered ones close the connection
- §8 fairness: opening a stream and handing a chunk to the send buffer go through weighted deficit round robin queues
  per connection, by streams for opens and by bytes for data; a session's weight is 8 − the urgency of its CONNECT
  stream (§3.4), read again at every turn, so a more urgent session gets the larger share but none waits more than a
  round (urgency is a preference, not strict: the sessions are separate trust domains, RFC 9218 §10 "it is RECOMMENDED
  that servers avoid such starvation where possible"); each session holds at most its part of the connection's send
  buffer (`quicConfig { flowControl { maxSendBuffer } }`, followed per stream with `QuicStream.sendReleased`): a reserve of one part in
  `webTransport { maxSessions }` + 1 stays free for a session that joins and the rest is split between the open sessions, so
  one that writes faster than the path carries cannot stall the others, and a session alone gets nearly all of it; the
  turn hands the transport only what it takes at once (within the peer's QUIC credit), and a stream whose peer stopped
  reading it waits outside the turn, so it holds neither the turn nor its session's share
  (`webtransport.WebTransportServerSessionsTest.negative_twoStalledSessionsDoNotWedgeAThird`); on the wire the
  sessions of one urgency take turns too: QUIC's scheduler takes each session's streams as one scheduling group, a
  participant of the urgency's round robin, and keeps RFC 9218 §10's order within the session (non-incremental streams
  by ascending id), so a session that keeps sending does not hold a newer session's data back however much lower its
  stream IDs are (`stream.StreamManagerGapsTest.negative_groupsOfOneUrgencyTakeTurnsAndKeepTheirOrderWithin`,
  `.negative_aMixedGroupTakesOneTurnPerRound`,
  `webtransport.WebTransportServerSessionsTest.negative_aSessionJoiningAFullBufferWritesAtOnce`). **Deviation from RFC 9218, chosen** (recorded as 🔶 in its [row](9218.md#priorities-transport-part-the-scheduler)):
  between sessions this sets aside RFC 9218 §10's "Non-incremental responses of the same urgency SHOULD be served by
  prioritizing bandwidth allocation in ascending order of the stream ID" in favour of this draft's §8 SHOULD ("a fairness
  scheme that ensures that each session that shares a transport connection gets a reasonable share of controlled
  resources; this applies both to sending data and to opening new streams"), with §3.4's "Endpoints that prioritize
  WebTransport sessions need to consider how they interact with other sessions or requests on the same HTTP/3
  connection" and RFC 9218 §10's own "It is RECOMMENDED that servers avoid such starvation where possible" (quoted from
  draft-16, the text under refs; unchanged in -17 per the project's notes; see [RFC 9218](9218.md#priorities-transport-part-the-scheduler)).
  A session's CONNECT stream stays outside its group: it is a tunnel with its own turn (RFC 9218 §10.1's share for
  "streams acting as tunnels"), it carries small control capsules, and keeping it out keeps the flow-control capsules
  (WT_MAX_DATA and the like) timely whatever the session's data does. Datagrams: each request stream's (so each
  session's) datagrams are a flow of their own at every step: admission (a bounded DROP_OLDEST channel per flow, made
  when its request stream opens and removed when it ends, so no two flows ever share one; a sender that outruns the
  endpoint's loop drops its own flow's oldest command, never another flow's; the loop drains the channels in turn, all
  of them for what was admitted before the pass, and a pass takes no more than was admitted when it started, then
  yields the endpoint loop to its other work while senders keep flooding), the queue (the flows of one urgency take turns by deficit round
  robin over bytes, a more urgent flow first) and eviction (a full queue makes room from the flow that holds the most
  bytes, the sender's own on a tie; in its own flow only from datagrams of the same or a lower urgency, else the new one
  is dropped), so one session's burst evicts only its own datagrams; LatestWins replaces within the sender's own flow
  (`runtime.DatagramSendQueueTest.negative_aBurstEvictsOnlyItsOwnGroupsDatagrams`, `.negative_aFloodInAdmissionDropsOnlyItsOwnCommands`,
  `.negative_aGroupOfLargeDatagramsGetsNoLargerShare`, `.negative_evictionKeepsTheGroupsMoreUrgentDatagrams`,
  `.negative_latestWinsReplacesOnlyWithinItsGroup`, `.negative_manyGroupsNeverShareAdmission`,
  `.negative_aProducerRacingTheGroupsEndStallsNothing`, `.negative_aDrainPassIsBoundedByWhatWasAdmitted`,
  `.negative_anEndedGroupsLateAdmissionLeavesNoGroupBehind`, `.groupsOfOneUrgencyTakeTurns`; `api.DatagramDrainerLatencyJvmTest`:
  flooding sessions on other threads keep the endpoint loop answering within 500 ms, where one drain held it for minutes before;
  `api.DatagramFairnessJvmTest.negative_aFloodDoesNotTakeAPacedSendersDatagrams`: a paced session puts at least 48 of
  its 50 datagrams on the wire against another session's flood from another thread, where 3 of 50 arrived before)
- a draft-14 peer that declares flow control only by `SETTINGS_WT_MAX_SESSIONS` gives no initial credit (its section
  5.5): `WebTransportDiagnostics.creditStall` reports a session left at zero for ten seconds, and the Ktor server logs it
  ([compatibility shims](../compat-shims.md#1-webtransport-draft-02-and-draft-14))

**Tests that pin it.**

- `webtransport.WebTransportFlowControlTest.*` (including every `negative_*` violation: streams and data past the limits,
  unread bytes without FIN, reset and rejected streams, non-increasing and lowering limits, 2^60 + 1, the prohibited
  capsules, a malformed value; the credit cases: writes after the peer's stop, a stop while waiting, cancelled opens,
  exact and idle readers, cancelled reads; the draft-14 rules and stall report; the window floor; the 0-RTT ticket
  binding), `webtransport.WtSessionFlowPropertyTest.*` (randomized agreement, liveness, dishonest sender),
  `webtransport.WtTurnsTest.*` (including `negative_theLeastUrgentSessionProgressesAgainstAFlood`,
  `aChangedUrgencyTakesEffectWhileTheSessionWaits`, `randomizedDynamicSessionsAllProgress`),
  `webtransport.WebTransportServerSessionsTest.negative_aSessionWhosePeerNeverReadsDoesNotStallTheOthers`,
  `.aLoneSessionUsesTheBufferLessTheReserve`, `.negative_aSessionJoiningAFullBufferWritesAtOnce`,
  `api.SendReleasedTest.*` (QUIC), `runtime.EarlyDataTest.negative_webTransportFlowControlLoweredAfter0RttIsSettingsError`,
  `.webTransportSettingsChangedAfter0RttAreTakenAsSentInDraft17`, `.webTransportFlowControlChangeInvalidatesEarlyData`,
  `runtime.StoredSettingsGapTest.*`,
  `webtransport.WebTransportFlowControlTest.negative_draft17FirstLimitCapsuleMustExceedTheInitialSetting`, `api.FinalSizeTest.*`, `core.StreamFinalSizeTest.*` (QUIC),
  `WebTransportCreditStallTest.*` (Ktor server)

**Open items.** None.

## <a id="ktor-server"></a>Ktor server

Status: ✅ since 0.3.0 · [summary](../rfc-compliance.md#http)

Original row: draft-ietf-webtrans-http3-16 (Ktor server); draft-17 in 0.3.0.

**Requirement.** `http3 { webTransport { enabled = true } }` turns the settings on.

**Recorded status.** ✅ 0.3.0

**How it is met.**

- `Route.webTransport(path)` matches only a WebTransport Extended CONNECT over HTTP/3 (an HTTP/1.1 request never reaches it, another method gets Ktor's 405; no matching route → Ktor's 404; another route's 2xx → 501), checks `origin` (403; same host or none by default, the opaque `null` and non-http(s) origins refused)
- a request that rules out capsules (`content-type`, …) → 400, picks the first of its protocols the client offers, accepts, and closes the session when the handler returns (0) or throws (`WEB_TRANSPORT_HANDLER_FAILED`)
- without the flag the SETTINGS are not sent and such a CONNECT gets 501 as before
- `webTransport { enabled }` turns `reset_stream_at` on (SETTINGS row)
- §5.2 "Servers SHOULD limit the rate of incoming WebTransport sessions": `webTransport { maxSessions }` at once and a rate per connection (sessions row), and the endpoint's connection limits bound the connections
- a draft-14 client that leaves a session without flow-control credit for ten seconds (`WebTransportDiagnostics.creditStall`) is logged once as a warning

**Tests that pin it.**

- `ServerWebTransportTest.*` (including `negative_foreignOriginIs403`, `negative_opaqueOriginIs403`, `negative_plainRouteCannotFakeASession`), `WebTransportCreditStallTest.*`, `GuideSamplesTest.webTransportSample`

**Open items.** None.

## <a id="ktor-client"></a>Ktor client

Status: ✅ since 0.3.0 · [summary](../rfc-compliance.md#http)

Original row: draft-ietf-webtrans-http3-16 (Ktor client); draft-17 in 0.3.0. Until session pooling (0.3.0 development) each session had a QUIC connection of its own outside the pool, an accepted deviation from RFC 9114 §3.3.

**Requirement.** `HttpClient.webTransport(url)`: `https` only (IllegalArgumentException), the Kuicksilver engine and an open client only (IllegalStateException).

**Recorded status.** ✅ 0.3.0

**How it is met.**

- `http3 { enabled = false }` and a proxy for the URL are refused (UnsupportedOperationException; a
  `http3 { webTransport { proxyPolicy } }` other than `Refuse` connects directly)
- at most `http3 { webTransport { maxSessions } }` (64) at once, one more fails at once
- the resolved addresses are tried in order within `connectTimeout`
- RFC 9114 §3.3 ("Clients SHOULD NOT open more than one HTTP/3 connection to a given IP address and UDP port"): sessions share the engine's pooled HTTP/3 connection of the URL's host and port with each other and with requests; the pooled connection is made WebTransport-capable (WebTransport, Extended CONNECT and `reset_stream_at`), a request-only one is replaced and finishes its requests; a session the connection cannot take (`ConnectionFull`: no flow control, or our limit) or the server refuses unprocessed (`H3_REQUEST_REJECTED`, its limit, §5.2; the connection is then taken as full at its count; a refusal while none of our sessions is on it is the server's rate, not its limit, and is thrown) goes to an extra connection to the same server, which later sessions share too (sessions racing past a full connection share one being set up) and which closes with its last session
- one deadline (`connectTimeout`) for every connection a call sets up or waits for: sessions waiting for an extra connection another one sets up share its failure
- a connection that ends just as a session joins it is passed over (twice at most)
- requests and sessions on one connection are not taken in turns against each other (§3.4 asks RFC 9218's scheduling for the data of a session; the sessions' own turns are among sessions): both are the client application's traffic to one origin, and requests keep their RFC 9218 priorities
- a connection stays in use while a session is open and until its CONNECT stream ended both ways (at most five seconds after the session closed), so a connection closing with its last user never cuts the close short (the server sees the close code)
- `connectTimeout` bounds the setup, a session that cannot be opened releases its connection
- no fallback to HTTP/1.1
- §8 "a WebTransport client SHOULD limit the number of outgoing sessions": `http3 { webTransport { maxSessions } }` (64)

**Tests that pin it.**

- `ClientWebTransportTest.*` (including `twoSessionsOfOneOriginShareOneConnection`, `requestsShareTheSessionsConnection`, `closingTheSessionReturnsTheConnectionToThePool`, `serverLimitReachedOpensASecondConnection`, `negative_racingSessionsShareTheExtraConnections`, `negative_sessionsWaitingForAFailedSetupFailWithinOneTimeout`, `negative_aConnectionClosingAsASessionJoinsIsPassedOver`, `negative_aRefusalWithoutOurSessionsOpensNoFurtherConnection`, `negative_withoutFlowControlEachSessionGetsAConnection`, `connectionLossEndsEverySession`, `negative_proxyRefused`, `negative_sessionCapExceeded`, `negative_afterCloseFails`, `cancellationDuringConnectReleasesTheConnection`, `nextAddressAfterAFailedHandshake`), `GuideSamplesTest.webTransportClientSample`

**Open items.** None.
