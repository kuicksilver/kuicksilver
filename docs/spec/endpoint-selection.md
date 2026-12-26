<!--
Copyright 2026 The Kuicksilver Authors
SPDX-License-Identifier: Apache-2.0
-->

# Endpoint selection in the Ktor client

This page says where a request, a WebSocket and a WebTransport session of the Ktor client connect. It also covers what
each kind of failure leads to, when an alternative is marked broken, and how long each phase may take. It covers every
discovery mode, with and without HTTPS records (`network { httpsRecords }`). The code is `KuicksilverEngine.route`,
`autoWithRecords`, `h3Alone`, `raced`, `fallbackToH1` and `webTransportSession`. `ConnectionPlanTest` has at least one
row for each row of the table below, its id first (`tools/check/plan-rows.py` checks that every id has one), and asserts
the order, the outcome, the marks and the budgets.

## Terms

- **Origin**: the URL's scheme, host and port. Its *own key* is `host:port`, the key HTTP/3 to the origin is marked
  under.
- **Endpoint**: one ServiceMode record of the origin's HTTPS records (RFC 9460 section 3), at its TargetName and port.
  Its ALPN set decides the transports (section 7.1.2):
  - *dual*: QUIC and TCP, which race as for an alternative;
  - *QUIC-only*: `no-default-alpn` with `alpn=h3`, or any `h3` endpoint in `H3Only` and WebTransport;
  - *TCP-only*: no `h3`.
- **SVCB-reliant**: every endpoint has `ech` (RFC 9848 section 5.1). The origin is then never reached without the
  records' ECH.
- **ct**: the connect timeout. `HttpTimeout`'s `connectTimeoutMillis` when set, else the engine's `connectTimeout`.
- **Mark**: a BrokenAltSvc entry for (origin, alternative). It lasts 5 minutes the first time and doubles up to 2 days.
  The backoff counts failed trials of the alternative, not calls: a failure that comes while the mark lives (a call that
  went out before it) changes neither its end nor its level, and is not reported again.
  The rule is that a mark says *HTTP/3 failed where another path worked*. Marks are a design rule of this project, after
  Chromium's broken alternative services: RFC 7838 section 2.4 lets a client choose its alternatives but defines no
  marks. The table's "design (marks)" cites it.
  A stall by itself does not show that the other path works: its mark is set only once a TCP connection to the origin
  came up and a packet sent on the silent connection after that stayed unanswered for a round trip. While that is found
  out the alternative is avoided as a marked one is, with no mark yet.
  The rule says so of the network the failure happened on: a setup begun on another network, or a connection whose last
  response came on one, marks nothing once the network changed.

## Failure kinds

Each kind is what an attempt at one endpoint or alternative can end with. A request that already went out goes on to
the next endpoint only when it is idempotent and its body can be sent again, before any response (RFC 9110 section
9.2.2, as the race's fallback to TCP does); otherwise its failure is the call's.

| Kind | Examples | Next step | Marks |
|---|---|---|---|
| TR, transient refusal | CONNECTION_CLOSE with CONNECTION_REFUSED (RFC 9000 section 5.2.2) or INVALID_TOKEN (section 8.1.2: a Retry token of another instance or from before a restart); an ECH rejection (RFC 9849 section 6.1.6) | next endpoint, then the origin unless SVCB-reliant; an ECH rejection with retry configurations first tries the same endpoint once more with them (section 6.1.6, row E1), and that second failure is the endpoint's | never |
| RR, request not processed | H3_REQUEST_REJECTED, or a stream refused before processing (RFC 9114 section 4.1.1); over HTTP/2, REFUSED_STREAM or a GOAWAY above the request's stream (RFC 9113 section 8.7); after the pool's repeats | next, whatever the method (nothing was processed); not the call's one repeat | never |
| GA, graceful close | GOAWAY, then H3_NO_ERROR, while the request waits (RFC 9114 section 5.2) | next | never |
| SL, socket lost | this device's UDP socket under the connection is gone (`PathEvent.SocketLost`: a suspended iOS app, an interface that went away) and no migrator moves the connection | next, by the rules of LC | never: it says nothing about the endpoint |
| SR, stream-level error | one stream's reset, a malformed message (`Http3Exception.Protocol` with a stream id) | next | never |
| HS, connection failure | a handshake that fails or times out, a transport or connection-level HTTP/3 error, a stall; over HTTP/2 also the connection the pool sets up to repeat a request that no server processed (row RR, or a connection lost before the request's stream), whatever its failure is, except the server's refusal of this client's credentials (row CC) | next | yes, see the table; never for a timeout under a capped budget (the endpoint got what was left of the records phase, less than ct: the timeout is the budget's: the mark rule) |
| XC, no Extended CONNECT | a WebSocket's endpoint whose SETTINGS do not allow it, or none came within the budget, or the connection closed first (RFC 9220 section 3) | next | never |
| TN, TargetName unresolved | the endpoint's name gave no address | next | never |
| LC, lost after sending | the request went out and the connection was lost before the response (closed with an error such as H3_INTERNAL_ERROR, or reset): the server may have processed it | next, only for an idempotent request whose body can be sent again, and only once per call (RFC 9110 section 9.2.2: an automatic retry is not retried); otherwise, and for a second such loss, the call's failure. The repeat counts in `ProtocolDiagnostics.attempts` and emits `retry`, or `fallback` when it goes from HTTP/3 to TCP (an alternative's or a dual endpoint's race, `h3WithFallback`) | as HS |
| PM, HTTP/2 preface missed | the TCP and TLS connection came up with h2, the request's HEADERS went out, and the server's preface (its SETTINGS) never came within the attempt's budget (RFC 9113 section 3.4): the connection was not set up | next, only for an idempotent request whose body can be sent again, and only once per call, as LC; otherwise the call's failure: a connect timeout for a request whose content had not started, for one whose content had the connection's end, or its stream's reset when the call's own wait ended first. When that wait ended before the request got its stream (TCP and TLS spent the budget), or before its HEADERS left, nothing was sent: a failed setup, next whatever the method, no `retry` and not the call's one repeat; a streamed body that was started cannot be sent again, and the call fails with that | never |
| CC, client certificate refused | the server's `certificate_required` (116), or an alert about the credentials the client presented (its certificate; for `access_denied` also a PSK): `bad_certificate` (42), `unsupported_certificate` (43), `certificate_revoked` (44), `certificate_expired` (45), `certificate_unknown` (46), `unknown_ca` (48), `access_denied` (49) (`isCredentialRefusal`); in the handshake, or after this side's handshake completed (`H3FailureFacts.refusedUnconfirmed`), also when it ends the connection before the call used it (`H3FailureFacts.credentialRefusal`). The same from a proxy (X1): a CONNECT-UDP proxy's refusal that ends its connection before or during the CONNECT-UDP request, or an `https://` proxy's that comes with the CONNECT or the absolute-form request (TLS 1.3 sends it after the client's Finished), is the proxy's `ProxyTlsException` around the alert | the call fails with it; no next endpoint, no origin. A race's own TCP side still runs after a QUIC refusal (the origin's TCP under Alt-Svc, RFC 7838 section 2.4; the same endpoint's TCP for a dual record, RFC 9460 section 7.1.2), and its answer is the call's; when that TCP side cannot be set up, the QUIC refusal is | never |

## Budgets

- **Records phase**: the HTTPS resolution and every endpoint attempt share one deadline, 2 × ct from the start of the
  resolution, ct being the call's connect timeout (`HttpTimeout`'s `connectTimeoutMillis`, else the engine's; a WebTransport
  session's is the engine's). Each
  endpoint's attempt gets ct, or what is left of the phase when that is less, all its setups included (an HTTP/3 race
  and its TCP fallback, a repeat on a new connection, a call that joins a setup already under way). An endpoint is
  tried whenever anything is left; when nothing is, the remaining endpoints are not tried. The phase has run out when
  nothing is left before an endpoint, or when an attempt that got what was left (no more than ct, judged on the same
  reading of the clock the attempt is made of) ends in a timeout. A setup timer is its budget in whole milliseconds
  rounded up, so it never fires before the budget's deadline: an endpoint after one that spent its full ct starts with
  less than ct left, and one timer's precision cannot move a call from one outcome to the other. An endpoint that starts
  with more than ct left (the ones before it failed sooner) and times out has spent its own ct, not the phase: its call
  ends with the endpoints not reached.
- **Resolution**:
  - It waits while the origin's addresses resolve, then at most `httpsRecordWait` (50 ms) longer (RFC 9460 section 5.1).
  - With ECH from the records, or a protected source, it waits for the HTTPS answer itself (RFC 9848 section 5.3).
  - **A request beside an open connection.** Those waits precede a new connection, and a request that needs none does not
    make them. An open HTTP/3 connection set up for the origin to its cached Alt-Svc alternative or to an endpoint of
    its records takes the request before the records are asked for. Beside an open HTTP/3 connection to the origin itself,
    or an open TCP connection of the request's route, the records are waited for `httpsRecordWait` at most and the
    addresses not at all: records that are in decide as ever (RFC 9460 section 5.1 reuses a connection the record is
    consistent with); when the answer is
    not in by then (or a protected lookup failed) and a new connection would have to wait for it, the request goes on an
    open connection or, when none takes it any more, starts the records phase anew with the waits above. So no ClientHello
    precedes the resolution (RFC 9848 section 5.3), and a protected source still abandons a request that would have to
    reach the service anew (RFC 9460 section 3.1). WebTransport sessions join an open connection the same way; WebSockets
    keep the waits, as they choose their connection by the addresses.
  - Every wait of the resolution is at most ct and inside the records phase: R ≤ ct.
  - An answer that does not come within that wait counts as no records over a non-protected source (section 3), and as
    a failure over a protected one (section 3.1).
- **Origin**: the non-SVCB connection to the origin, after the records phase, always gets its own full ct for each
  setup (section 3: "the client now attempts to use non-SVCB connection modes").
- **Worst case**: a call's connection setup takes at most max(R, 2 × ct) + O. R is inside the records phase, so the
  first term is 2 × ct; without records it is 0. O is the origin's, by mode:

  | Mode | O |
  |---|---|
  | Auto, TCP to the origin | ct per HTTP/1.1 or HTTP/2 setup: the first; two more after a request the server did not process or a connection lost before the request's stream (RFC 9113 section 8.7, each on a new connection); one for HTTP_1_1_REQUIRED (over HTTP/1.1); one for a 421 on a coalesced connection (a connection of its own); one after the first-contact probe when the server closed the connection after answering it (the request goes on a new connection): up to 6 × ct. The retry after a stale pooled connection (the route's other idle connections are closed first, so it goes on a new one) replaces a setup the pooled connection saved |
  | Preferred, the hints | HTTP/3 to the origin as H3Only (up to 6 × ct, the request not sent), then the fallback to TCP with Auto's setups (up to 6 × ct): up to 12 × ct |
  | H3Only | ct for each HTTP/3 connection: up to three (a new one after each request the server did not process), one more for the ECH retry, one more when that retry is securely disabled (ECH off, RFC 9849 section 6.1.6), and one for a 421 (a connection of its own): up to 6 × ct. A connection that ended before the request was counted on it is looked up again (four looks at most, `MAX_ACQUIRE_LOOKS`); the looks are one setup, within the ct of the first (`byDeadline`), so they add nothing to the count |
  | SVCB-reliant (all `ech`), any mode | none: there is no origin, so the call takes at most 2 × ct |
  | WebTransport | one ct for all its connections (the session's deadline: the main one, an extra one, a new one after one that ended), then 10 s for the server's SETTINGS and 10 s for its answer to the CONNECT per try; up to five tries (the first; two after a refusal the server did not process, its session limit or GOAWAY, or a connection that had ended before the CONNECT went out (before the server's SETTINGS, which the CONNECT waits for, or when it was due), which sent nothing (`RequestNotProcessed.neverSent`, the HTTP/3 layer's judgment, never `peerSettings` read after the failure); two after a connection lost as the session joined it, before the server's SETTINGS came: a CONNECT that may have gone out is never sent again, RFC 9110 section 9.2.2): up to ct + 100 s; an SVCB-reliant session, which has no origin, adds the same waits to the 2 × ct of the phase instead |

  TLS is inside each ct. A call through a proxy takes the records path only with a private resolver (X1); otherwise O alone. Every repeat counts in
  `ProtocolDiagnostics.attempts` (each layer's through one helper, `countRepeat`), and at most one request that went out
  is repeated per call, in every layer (RFC 9110 section 9.2.2, `claimSentRepeat`); the repeats of a request the server
  did not process (RFC 9113 section 8.7, RFC 9114 section 4.1.1) and of a 421 are bounded by the counts above instead.
  Ktor's `HttpRequestRetry` runs the call again: each run is a call of its own, with its own budget and its own one
  repeat, so with `maxRetries = n` a request that may have been processed goes out up to 2 × (n + 1) times (the
  application's choice; plan row "LC H3Only ... run again by HttpRequestRetry").
  HTTP/3 and TCP racing inside one attempt share that attempt's budget. `HttpTimeout`'s `requestTimeoutMillis`, when
  set, bounds the whole call. Its default is no limit.
- **WebSocket SETTINGS**: the wait for SETTINGS on a QUIC-only endpoint is bounded by what the attempt's ct has left,
  and by the connection's end.
- **WebTransport**: the same records phase and origin budget. After the connection, the server's SETTINGS and its answer
  to the CONNECT get 10 s each (the WebTransport row of the worst case).

## The table

"Endpoints" lists what is tried, in order. Every row with records first runs the resolution of the origin's records,
and no ClientHello goes out before it when ECH comes from the records (RFC 9848 section 5.3, MUST). A pooled connection
to an endpoint or the origin is used first, even when the alternative is marked (a mark keeps new connections away).

| Row | Call | Conditions | Endpoints tried, in order | Failures | Marks: set / read | Budget | RFC |
|---|---|---|---|---|---|---|---|
| A1 | Auto request | HTTP/3 on, no records (or records off) | a cached Alt-Svc alternative raced with TCP to the origin, else TCP to the origin, learning Alt-Svc | HS of the alternative: TCP serves; LC (the alternative's connection lost after the request went out): TCP at the origin once, for an idempotent request whose body can be sent again (the call's one repeat), else the call's failure | set when TCP served after HS (`fallbackToH1`, `raced`), after a stall when TCP reaches the origin (`judgeStall`); a marked alternative is skipped | ct per connection | design (marks) |
| A2 | Auto request | HTTP/3 on, records, not reliant | the cached Alt-Svc alternative (its TCP side to the first TCP endpoint), then the endpoints by priority (dual: race; QUIC-only: QUIC alone; TCP-only: TCP), then TCP to the origin | TR RR GA SR XC TN: next; HS: next; LC PM: next once, when the request may go again; CC: the call fails | dual: set by the race when its TCP side served; QUIC-only, and dual when both its setups failed: set once a later attempt or the origin served the call, so never when nothing did, never on the origin's own key (an Alt-Svc alternative there as in A1) and never for a name that did not resolve (TN); a marked QUIC-only endpoint is skipped | records phase 2 × ct, each ≤ ct; origin ct | 9460 §3, §7.1.2; design (marks) |
| A3 | any request | records, SVCB-reliant (all `ech`) | the endpoints with `ech` only (not the AliasMode tail), without those row C1 leaves out for an unusable `ech`, never the origin; a connection offers the host's `configLists` entry, else the `ech` of its record, else GREASE; a marked QUIC-only endpoint is tried after the others, not skipped | as A2; when all fail: `IOException` naming section 5.1 | QUIC-only: set only when a later endpoint served | 2 × ct | 9848 §5.1, §5.3 |
| A4 | any request but `H3Only` | HTTP/3 off (`http3 { enabled = false }`) or the kill switch | with records: the TCP endpoints; a record that needs QUIC is ignored; then TCP to the origin. Without: TCP to the origin. The switch is read once per request: turned on during a call, it applies from the next | as A2 | none read; Auto keeps learning Alt-Svc under the kill switch | as A2 | 9460 §8; §3 |
| A5 | `H3Only` request; WebTransport | the kill switch, an `http` URL or a TCP-only proxy; for WebTransport the kill switch, HTTP/3 off, or a proxy that applies to the URL unless `proxyPolicy` lets it bypass | none: `UnsupportedOperationException` | | | | 9114 §3.1 |
| A7 | Auto request | records and a cached Alt-Svc alternative | the two resolutions run side by side and each counts by itself: one still unanswered when the wait for the records ends is as without records (failed over a secure source), the other's records are used; the alternative first, at its own records' endpoints with `h3` (RFC 9460 section 9.3; the origin's records for an alternative on the origin's name), with the records' first TCP endpoint as its TCP side, or, when they have none, raced with TCP to the origin; with an SVCB-reliant origin only those of its endpoints that have an `ech` themselves, one that cannot be used left out when the origin's records have a usable one (RFC 9848 section 6), and never raced with the origin; then the endpoints not tried yet; then TCP to the origin, also when the alternative's TCP side was the origin's and failed (it ran under the alternative's budget, which its HTTP/3 side may have spent), not when it served. After the alternative's 421 (RFC 7838 section 6) nothing was asked of its TCP side: the endpoint that side was is still tried in its place | as A2 | as A2; a marked alternative is skipped when the records have an endpoint, whose HTTP/3 may work, and with none goes to TCP at the origin as in A1; SVCB-reliant it is tried after the endpoints. When the origin then serves the call, its reason is the mark (`BrokenAlternative`) | as A2; the origin a full ct | design (marks); 9460 §3, §9.3 |
| X1 | any | a proxy that applies to the URL | an HTTP CONNECT or SOCKS proxy: TCP through it and no Alt-Svc; a CONNECT-UDP proxy: HTTP/3 through it. Records (RFC 9460 section 3.2): through a proxy that takes names (HTTP CONNECT, plain or over TLS, `socks5h`, CONNECT-UDP) with an exchange the application marked private (`Exchange(private = true)`; one that is only `secure` gives section 3.1's integrity, not privacy, and `ProtectedSystem` sends the names to the system's resolver outside the proxy), "a separate SVCB resolution procedure with appropriate privacy properties": the standard SVCB process (the lowest SvcPriority compatible with the client and the proxy: through a TCP proxy only the TCP endpoints), the endpoint's final TargetName and port given to the proxy (MUST), no A or AAAA lookups here, the origin after the endpoints as without a proxy, an `http` request upgraded (R3); with any other source, or `socks5` (the engine resolves the names), the rule for when that "is not possible": SVCB-optional, it disables SVCB resolution (MUST), no records looked up; an IPv6 zone with a proxy: `IOException`; `H3Only` and WebTransport through a TCP proxy: A5 | the call's failure | none | ct per connection | 9460 §3.2 |
| X2 | any | an IP-literal host (an IPv6 literal with a zone too, without a proxy: the zone is the literal's), or a localhost name (`localhost` and names under it, RFC 6761 section 6.3) | no records looked up: as without records | | | | 9460 §3; 6761 §6.3 |
| A6 | Auto request | the Alt-Svc store is behind (it did not take the network change) | with records: as A2 without Alt-Svc and without learning; without: TCP to the origin | as A2 | marks read, none learned | as A2 | 7838 §2.2; 9848 §5.3 |
| B1 | any request or WebTransport | records; an endpoint's attempt got less than ct (what the phase had left, at least 50 ms short of ct: less is the overhead after an endpoint that spent its full ct) and timed out | next, as HS | never marked: the timeout is the budget's, not the endpoint's (the mark rule: a mark says the alternative failed where another path worked) | the phase's remainder | design (marks) |
| C1 | any | records | an endpoint is compatible when it has no `mandatory` key this client does not support (RFC 9460 section 8; a `mandatory=ech` one needs ECH offered with a usable configuration), its ALPN set has a protocol this call can use (section 7.1.2), and its name is a host name; others are left out, and a request with no compatible endpoint is not SVCB-reliant (`H3Only` with only `h2` `ech` records: row H2). Among the compatible ones, an endpoint whose `ech` this client cannot use is left out when any record of the set that this client can read, also one for a protocol the call does not use, has an `ech` it can use, unless `tls { ech { configLists } }` has an entry for the host, which every endpoint is offered then, whatever `ech` its record has (RFC 9849 section 6.1; `EchOfferTest`). Endpoints of one priority are shuffled (section 2.4.1, SHOULD; `SvcbResolutionTest`) | | | | 9460 §2.4.1, §7.1.2, §8 |
| C2 | any | an endpoint whose effective TargetName and port are the origin's (an explicit name, or "." under an owner without port prefix: section 2.5.2) | it is tried as an endpoint, under the origin's own key: no mark on a failure (as A2), and the origin's pooled connection is its connection | as A2 | never on the origin's own key | as A2 | 9460 §2.5.2 |
| E1 | any | records with `ech`, an endpoint that rejects the configuration | with retry configurations: the same endpoint once more with them (RFC 9849 section 6.1.6, SHOULD), then the next; without usable ones ("securely disabled": the server authenticated as the configuration's public name): the same endpoint once more with ECH off (SHOULD), that endpoint alone (the next one, the next record's or an alternative's, is offered the configuration again), and not for the other side of a race, which takes the retry configurations its own rejection brought. ECH off is used also in an SVCB-reliant call, where the name then goes in the clear to the server that proved it is the client-facing one; so it is after a retry with the retry configurations that is rejected without usable ones (its retry configurations are never taken) | a second rejection with retry configurations, or one with ECH off: TR | never | within the attempt's budget | 9849 §6.1.6 |
| G1 | any request | a pooled HTTP/3 connection that got GOAWAY | not used for a new request: a new connection to the same endpoint or origin (RFC 9114 section 5.2) | | | ct for the new connection | 9114 §5.2 |
| G2 | any request | a pooled HTTP/3 connection whose UDP socket is gone | as G1; the connection ends at once unless `http3 { migration }` can still move it, and is used again only once moved | | never | ct for the new connection | 9000 §9 |
| P1 | Preferred, or a host in `http3 { hints }` | no records | HTTP/3 raced with TCP to the origin | HS: TCP serves; LC: TCP once, as A1 | set on the origin's own key when TCP served after HS; read first by the race | ct per connection | 9114 §3.1 |
| P2 | Preferred, hints | records, not reliant | the endpoints as A2 (no Alt-Svc), then the race to the origin (P1) | as A2 | as A2 | records phase 2 × ct; origin ct | 9460 §3 |
| H1 | `H3Only` request | no records | HTTP/3 to the origin | the call's failure | none | ct | 9114 §3.1 |
| H2 | `H3Only` request | records, not reliant | the endpoints with `h3`, over QUIC alone, then HTTP/3 to the origin | as A2; no TCP at all | QUIC-only: set once a later endpoint or the origin served; a marked endpoint is skipped (the origin is another path) | records phase 2 × ct; origin ct | 9460 §3; design (marks) |
| H3 | `H3Only` request | records, SVCB-reliant | as A3, QUIC alone | as A3 | as A3: marked endpoints tried last | 2 × ct | 9848 §5.1 |
| W1 | WebSocket, Auto or Preferred | no records | HTTP/3 only on a pooled connection that allows Extended CONNECT, else HTTP/1.1 Upgrade to the origin | | as A1/P1 | ct; the HTTP/1.1 handshake's answer within ct | 9220 §3; 6455 §4.1 |
| W2 | WebSocket, any mode | records | dual and TCP-only endpoints: their TCP side (HTTP/1.1); QUIC-only: the connection is opened and SETTINGS awaited, HTTP/3 when they allow Extended CONNECT; then the origin as W1, or over HTTP/3 in `H3Only` | XC: next, the connection stays pooled for requests; others as A2 | as A2/H2; XC never marks | as A2; the SETTINGS wait within the attempt's ct, ended by the connection's close | 9220 §3; 9460 §3 |
| W3 | WebSocket, `H3Only` | no records | HTTP/3 to the origin; its SETTINGS decide: without Extended CONNECT the call fails with `Http3Exception.Settings` | the call's failure | none | ct; the SETTINGS wait within it | 9220 §3 |
| T1 | WebTransport | no records | HTTP/3 to the origin | the session's failure | none set or read | ct; SETTINGS and the CONNECT's answer 10 s each | WebTransport over HTTP/3 |
| T2 | WebTransport | records | the endpoints with `h3` over QUIC, then the origin unless SVCB-reliant | TR RR HS TN: next; a refused session (the server's answer) and CC: the session's failure | none set or read | records phase 2 × ct, each ≤ ct; origin ct; when the records phase runs out with no origin to try: `ConnectTimeoutException` with the last failure as cause | 9460 §3; 9848 §5.1, §5.3 |
| T3 | a request and a WebTransport session | one origin | each is served; they may share a connection whose SETTINGS allow WebTransport (RFC 9114 section 3.3), and a call that finds another's setup under way (the HTTP/3 pool's connection, a WebTransport session's extra connection, or a route's HTTP/2 dial over TCP to the same host and port, the origin's or a record endpoint's, RFC 9113 section 9.1) starts no second setup while that one is alive: it waits for its result at most its own budget, then fails as its own connect timeout, naming the ct it was given; the setup's failure is its failure, not tried again (a timeout as its own, naming the ct it was given, and when the setup's budget was capped, capped for it too: no broken mark); only a setup its opener abandoned (cancelled, by the opener's own call: `cancel()`, its request timeout, an enclosing `withTimeout` of the application's) makes it set up one of its own, with what its own budget has left. A dead address gets one setup per window | as T1/P1 | as T1/P1 | each call its own | 9114 §3.3 |
| R1 | any | the resolution fails or does not answer, non-protected source | as without records: the origin, its full ct | | | | 9460 §3 |
| R2 | any | the resolution fails or times out, protected source (`Exchange(secure = true)`, `ProtectedSystem`) | none: `IOException`, the call or session is abandoned | | | resolution ≤ ct | 9460 §3.1 |
| R3 | `http` request | records usable for its `https` URL, no proxy (or one that takes names, with a private resolver: X1, no A or AAAA lookups) | none: a `307` to the `https` URL | | | the resolution's | 9460 §9.5 |
| N1 | any | the network changed | the records and the marks of the old network are cleared before anything connects; idle TCP connections of the old network are closed, those in use finish their calls and take no new one, and no request waits for a dial begun on it (only the request that began it uses its connection) | | marks cleared, and a failure of a setup or connection of the old network sets none | | 9460 §12; 7838 §2.2 |
