// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.plugins.websocket.webSocket
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.put
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.websocket.readText
import io.kuicksilver.ktor.client.dns.SvcbRecord
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.AdmissionDecision
import io.kuicksilver.quic.ConnectionAdmission
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.handshakeEchStatus
import io.kuicksilver.tls.EchConfigList
import io.kuicksilver.tls.EchKey
import io.kuicksilver.tls.EchServerKeys
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.concurrent.atomics.update
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/**
 * docs/spec/endpoint-selection.md as a test: each row of [plan] names its row of the spec's table and, where one found
 * it, the review probe. A row sets up the origin (a Kuicksilver server with TLS and HTTP/3 on one port), the endpoints
 * of its HTTPS records, and the client. It makes its calls in order and checks, for each call, what served it or how
 * it failed and how long it took. After the last call it checks the broken marks.
 */
@OptIn(ExperimentalAtomicApi::class)
class ConnectionPlanTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    enum class Call {
        Get,
        WebSocket,
        WebTransport,

        /** A POST with a body: not idempotent (RFC 9110 section 9.2.2). */
        Post,

        /** A PUT whose body is read from a channel once (ReadChannelContent): idempotent, but its body cannot be sent again. */
        StreamedPut,
    }

    /** What stands behind an endpoint of the records. */
    enum class Ep {
        /** The origin's own server under the endpoint's name: it works. */
        Live,

        /** An address nothing answers QUIC or TCP on (127.0.0.2): the connection times out. */
        Dead,

        /** The name gives no address on its first lookup, the origin's server after that. */
        UnresolvedOnce,

        /** A bare QUIC server that resets every request with H3_REQUEST_REJECTED (RFC 9114 section 4.1.1). */
        Rejects,

        /** A QUIC server whose admission refuses every client with CONNECTION_REFUSED (RFC 9000 section 5.2.2). */
        Refuses,

        /** A Kuicksilver server whose SETTINGS do not allow Extended CONNECT (RFC 9220 section 3). */
        NoExtendedConnect,

        /** An address nothing answers on for the name's first lookup, the origin's server after that. */
        DeadOnce,

        /** A bare QUIC server with h3 that completes the handshake, then sends nothing and keeps the connection open. */
        Silent,

        /** An HTTP/3 server that answers each request with GOAWAY and then closes with H3_NO_ERROR (RFC 9114 section 5.2). */
        GoAwayClose,

        /** An HTTP/3 server that takes each request and then closes the connection with H3_INTERNAL_ERROR: it may have processed it. */
        Crashes,

        /**
         * [Rejects] over QUIC, and on the same port over TCP a listener that closes its first connection at once (the race's
         * TCP side fails) and holds every later one without answering the TLS handshake (the fallback's connection).
         */
        RejectsTcpHolds,
    }

    /** An endpoint: a ServiceMode record for [name] with [alpn] (`no-default-alpn` when [quicOnly]). */
    class Endpoint(
        val name: String,
        val ep: Ep,
        val alpn: List<String> = listOf("h3"),
        val quicOnly: Boolean = true,
    )

    enum class Records {
        /** The records of [Row.endpoints]. */
        Answer,

        /** A lookup that never answers, over a source that is not protected. */
        Stall,

        /** The records of [Row.endpoints], one second late: the resolution takes part of the records phase. */
        Slow,

        /** A protected source whose lookup fails (RFC 9460 section 3.1). */
        SecureFails,
    }

    /** What a call ended with. */
    sealed class Outcome {
        /** Served over [protocol]; through an endpoint of the records when [viaRecord] (null: either). */
        data class Served(
            val protocol: HttpProtocolVersion?,
            val viaRecord: Boolean? = null,
        ) : Outcome()

        /**
         * Failed with a [type] somewhere in its causes (the failure itself with [outer]), whose text has [text] and, with
         * [withCause], a cause of its own.
         */
        data class Fails(
            val type: kotlin.reflect.KClass<out Throwable>,
            val text: String? = null,
            val withCause: Boolean = false,
            val outer: Boolean = false,
        ) : Outcome()
    }

    class Row(
        val id: String,
        val mode: Http3Discovery,
        val endpoints: List<Endpoint>,
        /** One per call; the last applies to every later call. */
        val outcomes: List<Outcome>,
        val call: Call = Call.Get,
        val calls: Int = outcomes.size,
        /** The calls run at once instead of one after the other. */
        val parallel: Boolean = false,
        /** The records' endpoints have `ech`, and the origin's server the matching key. */
        val ech: Boolean = false,
        /** The calls that are served go with the records' ECH accepted (false: a row whose records' ECH cannot apply). */
        val echUsed: Boolean = ech,
        val records: Records = Records.Answer,
        /** The origin's name resolves to no address. */
        val originDead: Boolean = false,
        val connectTimeout: Duration = 3.seconds,
        /** The call's own connect timeout (HttpTimeout's connectTimeoutMillis), which [connectTimeout] gives way to. */
        val callConnectTimeout: Duration? = null,
        /** Every datagram the client receives over QUIC is held this long (a longer round trip). */
        val receiveDelay: Duration = Duration.ZERO,
        /** The longest each call may take; one per call, the last for every later one (null: no bound). */
        val within: List<Duration?> = listOf(null),
        /** How long a call takes at least, the first one (null: no bound). */
        val atLeast: Duration? = null,
        /** The endpoints that must have no broken mark after the calls. */
        val unmarked: List<String> = emptyList(),
        /** The endpoints that must have a broken mark after the calls, with its level. */
        val marked: Map<String, Int> = emptyMap(),
        /** How many times the request reached a server, the origin's and the endpoints' together, over all the calls (null: not checked). */
        val sends: Int? = null,
        val engine: KuicksilverEngineConfig.(port: Int) -> Unit = {},
    )

    /** What a running row knows: the origin's port and the endpoints' ports. */
    private class Setup(
        val port: Int,
        val ports: Map<String, Int>,
    )

    private val listA by lazy {
        EchConfigList.parseBase64(
            EchTestKeys.A
                .substringAfter("-----BEGIN ECHCONFIG-----")
                .substringBefore("-----END ECHCONFIG-----")
                .lines()
                .joinToString(""),
        )
    }

    private val plan: List<Row> =
        listOf(
            // rv-plat7 P1, rv-plat8: every mode resolves the records before its first ClientHello and goes there with ECH
            Row(
                "P2 Preferred, h3 ech (rv-plat8)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = true)),
                ech = true,
            ),
            Row(
                "H3 H3Only, h3 ech (rv-plat8)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = true)),
                ech = true,
            ),
            Row(
                "P2 hints, h3 ech (rv-plat7 P1)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = true)),
                ech = true,
                engine = { port -> http3 { hints = setOf(HostPort("server.test", port)) } },
            ),
            Row(
                "H2 H3Only, h2-only records: none usable, the origin over HTTP/3 (rv-plat8)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep.test", Ep.Live, listOf("h2"), quicOnly = false)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false)),
                ech = true,
                // no endpoint is usable, so the request is not SVCB-reliant: the origin with GREASE ECH, not the records'
                echUsed = false,
            ),
            Row(
                "P2 Preferred, http/1.1-only record: TCP to the endpoint (rv-plat8 N1)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep.test", Ep.Live, listOf("http/1.1"), quicOnly = false)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0, viaRecord = true)),
            ),
            Row(
                "T2 WebTransport, h3 ech (rv-plat8)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0)),
                call = Call.WebTransport,
                ech = true,
            ),
            Row(
                "W2 H3Only WebSocket, h3,h2 ech: HTTP/3 to the endpoint (rv-plat8 MAJOR-1)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep.test", Ep.Live, listOf("h3", "h2"), quicOnly = false)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0)),
                call = Call.WebSocket,
                ech = true,
            ),
            Row(
                "W2 Preferred WebSocket, h3,h2 ech: the endpoint's TCP side (rv-plat8)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep.test", Ep.Live, listOf("h3", "h2"), quicOnly = false)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_1_1)),
                call = Call.WebSocket,
                ech = true,
            ),
            Row(
                "W2 Auto WebSocket, h3,h2 ech: the endpoint's TCP side (rv-plat8)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Live, listOf("h3", "h2"), quicOnly = false)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_1_1)),
                call = Call.WebSocket,
                ech = true,
            ),
            Row(
                "H3 H3Only, reliant, a TargetName that did not resolve once blocks no later call (rv-plat8 MAJOR-2)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep.test", Ep.UnresolvedOnce)),
                listOf(
                    Outcome.Fails(kotlinx.io.IOException::class, "RFC 9848 section 5.1"),
                    Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = true),
                ),
                calls = 3,
                ech = true,
                unmarked = listOf("ep.test"),
            ),
            Row(
                "A6 Auto, store behind, reliant: through the records with ECH (rv-plat6 M1)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = true)),
                ech = true,
                engine = { _ ->
                    val inner = InMemoryAltSvcStore()
                    network { networkId = { "wifi" } }
                    http3 {
                        altSvcStore =
                            object : AltSvcStore by inner {
                                override var networkId: String?
                                    get() = inner.networkId
                                    set(_) = error("store unavailable")
                            }
                    }
                },
            ),
            Row(
                "A4 kill switch, a QUIC-only record is ignored: TCP to the origin",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0, viaRecord = false)),
                engine = { _ -> http3 { allowed = { false } } },
            ),
            // rv-plat9: a dead QUIC-only endpoint is marked once the origin served, and the later calls skip it
            Row(
                "P2 Preferred, dead QUIC-only endpoint, 3 calls (rv-plat9 probe)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep.test", Ep.Dead)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false)),
                calls = 3,
                within = listOf(null, 1500.milliseconds),
                marked = mapOf("ep.test" to 0),
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "P2 hints, dead QUIC-only endpoint, 3 calls (rv-plat9 probe)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Dead)),
                listOf(Outcome.Served(null, viaRecord = false)),
                calls = 3,
                within = listOf(null, 1500.milliseconds),
                marked = mapOf("ep.test" to 0),
                engine = { port -> http3 { hints = setOf(HostPort("server.test", port)) } },
            ),
            Row(
                "P2 Preferred, dead QUIC-only endpoint, 4 calls at once: one mark (rv-plat10 probe)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep.test", Ep.Dead)),
                listOf(Outcome.Served(null, viaRecord = false)),
                calls = 4,
                parallel = true,
                marked = mapOf("ep.test" to 0),
            ),
            Row(
                "H2 H3Only, not reliant, dead QUIC-only endpoint, 3 calls: the origin is another path (rv-plat10 MAJOR-B)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep.test", Ep.Dead)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false)),
                calls = 3,
                within = listOf(null, 1500.milliseconds),
                marked = mapOf("ep.test" to 0),
            ),
            // m-A: the mark waits for another way to serve the call, and the failures that say nothing against the endpoint
            Row(
                "P2 Preferred, dead endpoint and dead origin: no mark (rv-plat10 m-A)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep.test", Ep.Dead)),
                listOf(Outcome.Fails(Throwable::class)),
                originDead = true,
                unmarked = listOf("ep.test"),
            ),
            Row(
                "P2 Preferred, CONNECTION_REFUSED: no mark (rv-plat10 m-A)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep.test", Ep.Refuses)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false)),
                unmarked = listOf("ep.test"),
                // QUIC is never confirmed here: without a head start the race to the origin is TCP's or HTTP/3's
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "W2 H3Only WebSocket, SETTINGS without Extended CONNECT, then the next endpoint: no mark (rv-plat10 m-A)",
                Http3Discovery.H3Only,
                listOf(Endpoint("noconnect.test", Ep.NoExtendedConnect), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0)),
                call = Call.WebSocket,
                unmarked = listOf("noconnect.test"),
            ),
            // MAJOR-C: only a failure that says the endpoint does not work marks it, and never on the origin's own key
            Row(
                "P2 Preferred, an endpoint that rejects every request: no mark (rv-plat10 MAJOR-C)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep.test", Ep.Rejects)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false)),
                unmarked = listOf("ep.test"),
            ),
            Row(
                "P2 Preferred, GOAWAY and a close with H3_NO_ERROR: no mark (rv-plat10 MAJOR-C)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep.test", Ep.GoAwayClose)),
                listOf(Outcome.Served(null, viaRecord = false)),
                unmarked = listOf("ep.test"),
            ),
            Row(
                "H2 H3Only, the origin's own name as endpoint fails once: no mark on the origin's key (rv-plat10 MAJOR-C)",
                Http3Discovery.H3Only,
                listOf(Endpoint("server.test", Ep.DeadOnce)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false)),
                unmarked = listOf("server.test"),
            ),
            // MAJOR-D: the records phase (resolution and endpoints) has 2 x connectTimeout, each endpoint at most one; the
            // origin always gets one of its own
            Row(
                "P2 Preferred, three dead QUIC-only endpoints: the origin after 2 x connectTimeout (rv-plat10 d)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Dead), Endpoint("ep3.test", Ep.Dead)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false)),
                connectTimeout = 1500.milliseconds,
                atLeast = 2800.milliseconds,
                within = listOf(4200.milliseconds),
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "H3 H3Only, reliant, three dead endpoints: the call fails after 2 x connectTimeout (rv-plat10 d)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Dead), Endpoint("ep3.test", Ep.Dead)),
                listOf(Outcome.Fails(kotlinx.io.IOException::class, "RFC 9848 section 5.1", withCause = true)),
                ech = true,
                connectTimeout = 1500.milliseconds,
                atLeast = 2800.milliseconds,
                within = listOf(4200.milliseconds),
            ),
            Row(
                "P2 Preferred, records 1 s late, two dead endpoints: the second gets what is left, then the origin (rv-plat10 d)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Dead)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false)),
                records = Records.Slow,
                connectTimeout = 1500.milliseconds,
                // 1 s resolution, 1.5 s for the first endpoint, the 0.5 s left for the second: 3.0 s, not 4.0 s
                atLeast = 2800.milliseconds,
                within = listOf(3800.milliseconds),
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "P2 Preferred, a dead endpoint then a live one: the first gets one connect timeout, not the phase's two (rv-plat10 MAJOR-D)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = true)),
                connectTimeout = 1500.milliseconds,
                // 1.5 s for the first endpoint, then the second serves; given the phase's 3 s, the first leaves none for it
                within = listOf(2500.milliseconds),
            ),
            Row(
                "T2 WebTransport, records 1 s late, two dead endpoints, a 200 ms round trip: the origin's handshake gets a full connect timeout (rv-plat10 MAJOR-D)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Dead)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0)),
                call = Call.WebTransport,
                records = Records.Slow,
                connectTimeout = 1500.milliseconds,
                receiveDelay = 200.milliseconds,
                // the phase's 3 s, then the origin's handshake and CONNECT over 200 ms round trips (4.7 s seen); given
                // what the phase left, 1 ms, the handshake fails, which the outcome catches: the bound only caps a hang
                atLeast = 2800.milliseconds,
                within = listOf(9.seconds),
            ),
            Row(
                "T2 WebTransport, records 1 s late, two dead endpoints: the second gets what is left, the origin a full one (rv-plat10 MAJOR-D)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Dead)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0)),
                call = Call.WebTransport,
                records = Records.Slow,
                connectTimeout = 1500.milliseconds,
                // as the Preferred row: 3.0 s, not 4.0 s
                atLeast = 2800.milliseconds,
                within = listOf(3800.milliseconds),
            ),
            Row(
                "T2 WebTransport, a lookup that never answers, not protected: the origin (rv-plat10 MAJOR-D)",
                Http3Discovery.Auto,
                emptyList(),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0)),
                call = Call.WebTransport,
                calls = 2,
                records = Records.Stall,
                connectTimeout = 2.seconds,
                within = listOf(4500.milliseconds),
            ),
            Row(
                "T2 WebTransport, three dead endpoints, not reliant: the origin after 2 x connectTimeout (rv-plat10 MAJOR-D)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Dead), Endpoint("ep3.test", Ep.Dead)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0)),
                call = Call.WebTransport,
                connectTimeout = 1500.milliseconds,
                atLeast = 2800.milliseconds,
                within = listOf(4200.milliseconds),
            ),
            Row(
                "T2 WebTransport, reliant, three dead endpoints: ConnectTimeoutException after 2 x connectTimeout (rv-plat9 m3)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Dead), Endpoint("ep3.test", Ep.Dead)),
                // the failure itself, not an IOException with the timeout somewhere in its causes (rv-plat11 n3)
                listOf(Outcome.Fails(io.ktor.client.network.sockets.ConnectTimeoutException::class, withCause = true, outer = true)),
                call = Call.WebTransport,
                ech = true,
                connectTimeout = 1500.milliseconds,
                atLeast = 2800.milliseconds,
                within = listOf(4200.milliseconds),
            ),
            Row(
                "W2 H3Only WebSocket, reliant, the only endpoint without Extended CONNECT: the failure says why (rv-plat10 n2)",
                Http3Discovery.H3Only,
                listOf(Endpoint("noconnect.test", Ep.NoExtendedConnect)),
                listOf(Outcome.Fails(kotlinx.io.IOException::class, "no SETTINGS allowing Extended CONNECT")),
                call = Call.WebSocket,
                ech = true,
                unmarked = listOf("noconnect.test"),
            ),
            Row(
                "W2 Auto WebSocket, a slow handshake and no SETTINGS: the wait ends with the attempt's connect timeout (rv-plat10 n3)",
                Http3Discovery.Auto,
                listOf(Endpoint("silent.test", Ep.Silent)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_1_1)),
                call = Call.WebSocket,
                connectTimeout = 4.seconds,
                receiveDelay = 1.seconds,
                // the handshake takes about 1 s of the 4 s: SETTINGS get the 3 s left (4.0 s observed), not 4 s more (5.0 s)
                within = listOf(4800.milliseconds),
            ),
            Row(
                "A2 Auto, a dual endpoint whose HTTP/3 rejects every request and whose TCP fallback never answers TLS: the endpoint's setups share one connect timeout, then the origin (rv-plat11 m-A)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.RejectsTcpHolds, listOf("h3", "h2"), quicOnly = false)),
                listOf(Outcome.Served(null, viaRecord = false)),
                connectTimeout = 1500.milliseconds,
                // a longer round trip over QUIC: the handshake and the rejected requests take about 1 s of the endpoint's
                // 1.5 s, and the fallback's TCP connection gets the rest, then the origin (about 1.5 s); with a connect
                // timeout of its own the fallback alone would take 1.5 s (about 2.5 s)
                receiveDelay = 300.milliseconds,
                within = listOf(2200.milliseconds),
            ),
            Row(
                "P2 Preferred, records 1 s late, a dead endpoint, then a live one over a 600 ms round trip: its handshake cut short by the phase's remainder marks nothing (rv-plat11 MAJOR-3)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Live)),
                listOf(Outcome.Served(null, viaRecord = false)),
                records = Records.Slow,
                connectTimeout = 1500.milliseconds,
                receiveDelay = 600.milliseconds,
                // ep2 gets the 0.5 s left, less than its handshake: a timeout under the cap (RFC 7838 section 2.4)
                unmarked = listOf("ep2.test"),
                marked = mapOf("ep1.test" to 0),
            ),
            Row(
                "H3 H3Only, records 1 s late, a dead endpoint, then a live one over a 600 ms round trip: its handshake cut short by the phase's remainder marks nothing (rv-plat11 MAJOR-3)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false)),
                records = Records.Slow,
                connectTimeout = 1500.milliseconds,
                receiveDelay = 600.milliseconds,
                // ep2 gets the 0.5 s left, less than its handshake: a timeout under the cap (RFC 7838 section 2.4)
                unmarked = listOf("ep2.test"),
                marked = mapOf("ep1.test" to 0),
            ),
            Row(
                "A2 Auto, ep2 dual, records 1 s late, a dead endpoint, then a live one over a 600 ms round trip: its handshake cut short by the phase's remainder marks nothing (rv-plat11 MAJOR-3)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Live, listOf("h3", "h2"), quicOnly = false)),
                listOf(Outcome.Served(null)),
                records = Records.Slow,
                connectTimeout = 1500.milliseconds,
                receiveDelay = 600.milliseconds,
                // ep2 gets the 0.5 s left, less than its handshake: a timeout under the cap (RFC 7838 section 2.4)
                unmarked = listOf("ep2.test"),
                marked = mapOf("ep1.test" to 0),
            ),
            // MAJOR-1: at most one automatic repeat of a request that went out (RFC 9110 section 9.2.2)
            Row(
                "LC H3Only, three endpoints that take the GET and drop the connection: one repeat, then the call fails (rv-plat11 MAJOR-1)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep1.test", Ep.Crashes), Endpoint("ep2.test", Ep.Crashes), Endpoint("ep3.test", Ep.Crashes)),
                listOf(Outcome.Fails(Throwable::class)),
                sends = 2,
            ),
            Row(
                "LC Preferred, three endpoints that take the GET and drop the connection: one repeat, then the call fails (rv-plat11 MAJOR-1)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep1.test", Ep.Crashes), Endpoint("ep2.test", Ep.Crashes), Endpoint("ep3.test", Ep.Crashes)),
                listOf(Outcome.Fails(Throwable::class)),
                sends = 2,
            ),
            Row(
                "LC H3Only, an endpoint that takes the POST and drops the connection: no repeat (rv-plat11 MAJOR-1)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep1.test", Ep.Crashes), Endpoint("ep2.test", Ep.Live)),
                listOf(Outcome.Fails(Throwable::class)),
                call = Call.Post,
                sends = 1,
            ),
            Row(
                "LC H3Only, an endpoint that takes a streamed PUT and drops the connection: no repeat, its body is gone (rv-plat11 MAJOR-1)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep1.test", Ep.Crashes), Endpoint("ep2.test", Ep.Live)),
                listOf(Outcome.Fails(Throwable::class)),
                call = Call.StreamedPut,
                sends = 1,
            ),
            Row(
                "LC H3Only, an endpoint that takes the GET and drops the connection, then a live one: the one repeat serves it (rv-plat11 MAJOR-1)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep1.test", Ep.Crashes), Endpoint("ep2.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = true)),
                sends = 2,
            ),
            Row(
                "R1 a lookup that never answers, not protected: the origin within its connect timeout",
                Http3Discovery.Preferred,
                emptyList(),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false)),
                records = Records.Stall,
                connectTimeout = 2.seconds,
                // the resolution waits up to the connect timeout (ECH from the records), then the origin
                within = listOf(4500.milliseconds),
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "R1 H3Only, the engine's connect timeout 6 s and the call's 1 s, a lookup that never answers: the resolution waits the call's (rv-plat11 MAJOR-2)",
                Http3Discovery.H3Only,
                emptyList(),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false)),
                records = Records.Stall,
                connectTimeout = 6.seconds,
                callConnectTimeout = 1.seconds,
                // the resolution within the call's 1 s, then the origin: about 1 s; with the engine's 6 s, 6 s
                within = listOf(3.seconds),
            ),
            Row(
                "R2 a protected lookup that fails abandons the call",
                Http3Discovery.Preferred,
                emptyList(),
                listOf(Outcome.Fails(kotlinx.io.IOException::class, "RFC 9460 section 3.1")),
                records = Records.SecureFails,
            ),
        )

    /** Every row of [plan]; a row that fails names itself. */
    @Test fun everyRowOfThePlan() {
        // a declared switch per platform, not a probe: where it is true a server that does not come up fails the test
        if (!quicServerExpected) return skipTest("no QUIC server is declared for this platform (quicServerExpected)")
        // the rows add up to about two minutes: several wait out connect timeouts on purpose
        clientTest(6.minutes) {
            val failed = ArrayList<String>()
            for (row in plan) {
                try {
                    runRow(row)
                } catch (e: AssertionError) {
                    failed += "${row.id}: ${e.message}"
                }
            }
            if (failed.isNotEmpty()) fail("${failed.size} row(s) of the plan failed:\n" + failed.joinToString("\n"))
        }
    }

    private suspend fun runRow(row: Row) {
        val names = Names()
        val keys = if (row.ech) EchServerKeys(listOf(EchKey(EchTestKeys.A))) else null
        // every request a server took: the origin's, and the endpoints' that take one and drop it
        val sends = AtomicInt(0)
        val (origin, port) =
            echServer(keys, names, sends, webSocket = row.call == Call.WebSocket, webTransport = row.call == Call.WebTransport)
        val serving = CoroutineScope(Dispatchers.Default + SupervisorJob())
        val extras = ArrayList<suspend () -> Unit>()
        try {
            val ports = HashMap<String, Int>()
            for (e in row.endpoints) {
                ports[e.name] =
                    when (e.ep) {
                        Ep.Live, Ep.Dead, Ep.UnresolvedOnce, Ep.DeadOnce -> {
                            port
                        }

                        Ep.Rejects -> {
                            val q = quicServer("h3")
                            serving.launch { rejectEveryRequest(q) }
                            extras += { q.close() }
                            q.localAddress.port
                        }

                        Ep.RejectsTcpHolds -> {
                            val q = quicServer("h3")
                            serving.launch { rejectEveryRequest(q) }
                            val selector =
                                io.ktor.network.selector
                                    .SelectorManager(Dispatchers.Default)
                            val tcp =
                                io.ktor.network.sockets
                                    .aSocket(selector)
                                    .tcp()
                                    .bind("127.0.0.1", q.localAddress.port)
                            serving.launch {
                                tcp.accept().close()
                                val held = ArrayList<io.ktor.network.sockets.Socket>()
                                while (true) held += tcp.accept()
                            }
                            extras += {
                                tcp.close()
                                selector.close()
                                q.close()
                            }
                            q.localAddress.port
                        }

                        Ep.Silent -> {
                            val q = quicServer("h3")
                            serving.launch { holdEveryConnection(q) }
                            extras += { q.close() }
                            q.localAddress.port
                        }

                        Ep.Refuses -> {
                            val q =
                                quicServer(
                                    "h3",
                                    ConnectionAdmission { AdmissionDecision.Close(TransportError.CONNECTION_REFUSED) },
                                )
                            extras += { q.close() }
                            q.localAddress.port
                        }

                        Ep.GoAwayClose -> {
                            val h = goAwayServer()
                            serving.launch { goAwayAndClose(h, sends) }
                            extras += { h.close() }
                            h.localAddress.port
                        }

                        Ep.Crashes -> {
                            val h = goAwayServer()
                            serving.launch { takeAndCrash(h, sends) }
                            extras += { h.close() }
                            h.localAddress.port
                        }

                        Ep.NoExtendedConnect -> {
                            val (s, p) = echServer(keys, Names(), webSocket = true, overHttp3 = false)
                            extras += { s.stopSuspend(0, 0) }
                            p
                        }
                    }
            }
            val setup = Setup(port, ports)
            val owner = "_$port._https.server.test"
            val recs =
                row.endpoints.mapIndexed { i, e ->
                    SvcbRecord(
                        i + 1,
                        e.name,
                        e.alpn,
                        e.quicOnly,
                        ports.getValue(e.name).takeIf { it != port },
                        emptyList(),
                        emptyList(),
                        300,
                        owner,
                        if (row.ech) listA.bytes else null,
                    )
                }
            val lookups = HashMap<String, AtomicInt>()
            for (e in row.endpoints) lookups[e.name] = AtomicInt(0)
            val kinds = row.endpoints.associate { it.name to it.ep }
            testClient(row.mode, engine = {
                resolverForTest = { h, p ->
                    val n = lookups[h]?.incrementAndFetch() ?: 0
                    when {
                        h == "server.test" && row.originDead -> emptyList()
                        kinds[h] == Ep.Dead -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 2), p))
                        kinds[h] == Ep.UnresolvedOnce && n == 1 -> emptyList()
                        kinds[h] == Ep.DeadOnce && n == 1 -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 2), p))
                        else -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p))
                    }
                }
                connectTimeout = row.connectTimeout
                if (row.receiveDelay.isPositive()) {
                    val ios = FaultyIos().apply { delayReceived(row.receiveDelay) }
                    http3 { endpointIoForTest = { local -> ios.open(local) } }
                }
                network {
                    httpsRecords =
                        when (row.records) {
                            Records.Answer -> {
                                HttpsRecordsForTest { n -> if (n == owner) recs else emptyList() }
                            }

                            Records.Slow -> {
                                HttpsRecordsForTest { n ->
                                    kotlinx.coroutines.delay(1.seconds)
                                    if (n == owner) recs else emptyList()
                                }
                            }

                            Records.Stall -> {
                                HttpsRecordsForTest { kotlinx.coroutines.awaitCancellation() }
                            }

                            Records.SecureFails -> {
                                HttpsRecordSource.Exchange(secure = true) { throw kotlinx.io.IOException("no answer") }
                            }
                        }
                }
                row.engine(this, port)
            }, block = {
                if (row.call == Call.WebSocket) install(io.ktor.client.plugins.websocket.WebSockets)
                row.callConnectTimeout?.let { ct ->
                    install(io.ktor.client.plugins.HttpTimeout) {
                        connectTimeoutMillis =
                            ct.inWholeMilliseconds
                    }
                }
            }).use { c ->
                // the ECH status of every handshake to the origin's server that served a call of an `ech` row: over TCP the
                // WebSocket connections (the requests' go back to the pool), over QUIC the pooled connections after the calls
                val echSeen =
                    kotlin.concurrent.atomics
                        .AtomicReference(emptyList<io.kuicksilver.tls.EchStatus>())
                if (row.ech) {
                    (c.engine as KuicksilverEngine).h1.webSocketConnectionForTest = { conn ->
                        conn.tls?.let { tls -> echSeen.update { it + tls.echStatus } }
                    }
                }
                val results =
                    if (row.parallel) {
                        coroutineScope { (0 until row.calls).map { async { timed(c, row, port) } }.awaitAll() }
                    } else {
                        (0 until row.calls).map { timed(c, row, port) }
                    }
                for ((i, r) in results.withIndex()) check(row, i, r)
                val engine = c.engine as KuicksilverEngine
                for (name in row.unmarked) {
                    val level = engine.altSvcLevelForTest("https://server.test:$port", "$name:${setup.ports.getValue(name)}")
                    assertEquals(-1, level, "$name is marked broken")
                }
                if (row.echUsed && row.outcomes.any { it is Outcome.Served }) {
                    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                    val quic = engine.h3.connectionsForTest().map { it.quic.handshakeEchStatus }
                    val all = echSeen.load() + quic
                    // the name hidden for real: the server accepted the records' ECH configuration (RFC 9849), not only an
                    // SNI of server.test, which a ClientHello without ECH would carry too (rv-plat11 m-G)
                    assertTrue(all.isNotEmpty() && all.all { it == io.kuicksilver.tls.EchStatus.Accepted }, "ECH statuses: $all")
                }
                for ((name, want) in row.marked) {
                    val level = engine.altSvcLevelForTest("https://server.test:$port", "$name:${setup.ports.getValue(name)}")
                    assertEquals(want, level, "the level of $name's mark")
                }
                row.sends?.let { assertEquals(it, sends.load(), "the times a server took the request") }
            }
            if (row.ech) {
                val seen = names.all()
                assertTrue(seen.all { it == "server.test" }, "a ClientHello reached the origin's server without ECH: $seen")
            }
        } finally {
            serving.coroutineContext[Job]?.cancel()
            for (x in extras) runCatching { x() }
            origin.stopSuspend(0, 0)
        }
    }

    /** One call's outcome and how long it took. */
    private class Result(
        val protocol: HttpProtocolVersion?,
        val reason: ProtocolReason?,
        val failure: Throwable?,
        val took: Duration,
    )

    private suspend fun timed(
        c: HttpClient,
        row: Row,
        port: Int,
    ): Result {
        val m = TimeSource.Monotonic.markNow()
        return try {
            when (row.call) {
                Call.Get -> {
                    val r = c.get("https://server.test:$port/")
                    assertEquals("ok", r.bodyAsText())
                    Result(r.version, r.kuicksilverDiagnostics?.reason, null, m.elapsedNow())
                }

                Call.WebSocket -> {
                    var protocol: HttpProtocolVersion? = null
                    var reason: ProtocolReason? = null
                    c.webSocket("wss://server.test:$port/ws") {
                        protocol = call.response.kuicksilverDiagnostics?.protocol
                        reason = call.response.kuicksilverDiagnostics?.reason
                        send(
                            io.ktor.websocket.Frame
                                .Text("x"),
                        )
                        val back = withTimeout(10.seconds) { incoming.receive() } as io.ktor.websocket.Frame.Text
                        assertEquals("x", back.readText())
                    }
                    Result(protocol, reason, null, m.elapsedNow())
                }

                Call.WebTransport -> {
                    c.webTransport("https://server.test:$port/wt").close(0, "")
                    Result(HttpProtocolVersion.HTTP_3_0, null, null, m.elapsedNow())
                }

                Call.Post -> {
                    val r = c.post("https://server.test:$port/") { setBody("x") }
                    assertEquals("ok", r.bodyAsText())
                    Result(r.version, r.kuicksilverDiagnostics?.reason, null, m.elapsedNow())
                }

                Call.StreamedPut -> {
                    val r =
                        c.put("https://server.test:$port/") {
                            setBody(
                                object : io.ktor.http.content.OutgoingContent.ReadChannelContent() {
                                    override fun readFrom(): io.ktor.utils.io.ByteReadChannel =
                                        io.ktor.utils.io
                                            .ByteReadChannel("x")
                                },
                            )
                        }
                    assertEquals("ok", r.bodyAsText())
                    Result(r.version, r.kuicksilverDiagnostics?.reason, null, m.elapsedNow())
                }
            }
        } catch (e: AssertionError) {
            throw e
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Throwable) {
            Result(null, null, e, m.elapsedNow())
        }
    }

    private fun check(
        row: Row,
        i: Int,
        r: Result,
    ) {
        val at = "call ${i + 1}"
        when (val want = row.outcomes[minOf(i, row.outcomes.lastIndex)]) {
            is Outcome.Served -> {
                if (r.failure != null) throw AssertionError("$at failed: ${r.failure}", r.failure)
                want.protocol?.let { assertEquals(it, r.protocol, "$at (${r.reason}, after ${r.took})") }
                when (want.viaRecord) {
                    true -> {
                        assertTrue(
                            r.reason == ProtocolReason.HttpsRecord || r.reason == ProtocolReason.ExistingConnection,
                            "$at: ${r.reason}",
                        )
                    }

                    false -> {
                        assertTrue(r.reason != ProtocolReason.HttpsRecord, "$at went through a record")
                    }

                    null -> {}
                }
            }

            is Outcome.Fails -> {
                val e = r.failure ?: throw AssertionError("$at was served over ${r.protocol}, expected a failure")
                val match =
                    (if (want.outer) sequenceOf(e) else generateSequence(e) { it.cause }).firstOrNull {
                        want.type.isInstance(it) &&
                            (want.text == null || want.text in "${it.message}") &&
                            (!want.withCause || it.cause != null)
                    }
                assertTrue(match != null, "$at: $e, expected ${want.type.simpleName} ${want.text ?: ""}")
            }
        }
        row.within[minOf(i, row.within.lastIndex)]?.let { assertTrue(r.took < it, "$at took ${r.took}, more than $it") }
        if (i == 0) row.atLeast?.let { assertTrue(r.took >= it, "$at took ${r.took}, less than $it") }
    }

    /** An HTTP/3 server on loopback, with the test certificate. */
    private suspend fun goAwayServer(): io.kuicksilver.http3.Http3Endpoint =
        io.kuicksilver.http3.Http3Endpoint.bind(
            io.ktor.network.sockets
                .InetSocketAddress("127.0.0.1", 0),
            io.kuicksilver.quic.QuicEndpointConfig
                .Builder()
                .apply {
                    server =
                        io.kuicksilver.quic.QuicServerConfig
                            .Builder(
                                io.kuicksilver.tls.tlsConfig(io.kuicksilver.tls.TlsRole.Server) {
                                    alpn = listOf(io.kuicksilver.http3.Http3Endpoint.H3)
                                    identity = ClientFixtures.identity()
                                },
                            ).build()
                }.build(),
        )

    /** Answers each request on [h]'s connections with GOAWAY, then closes the connection with H3_NO_ERROR; counts them in [took]. */
    private suspend fun goAwayAndClose(
        h: io.kuicksilver.http3.Http3Endpoint,
        took: AtomicInt,
    ) = coroutineScope {
        while (true) {
            val conn = h.accept()
            launch {
                runCatching {
                    conn.acceptRequest()
                    took.incrementAndFetch()
                    conn.goAway()
                    conn.close(io.kuicksilver.http3.Http3ErrorCode.NO_ERROR, "")
                }
            }
        }
    }

    /** Takes each request on [h]'s connections, counts it in [took], and closes the connection with H3_INTERNAL_ERROR. */
    private suspend fun takeAndCrash(
        h: io.kuicksilver.http3.Http3Endpoint,
        took: AtomicInt,
    ) = coroutineScope {
        while (true) {
            val conn = h.accept()
            launch {
                runCatching {
                    conn.acceptRequest()
                    took.incrementAndFetch()
                    conn.close(io.kuicksilver.http3.Http3ErrorCode.INTERNAL_ERROR, "crash")
                }
            }
        }
    }

    /** Accepts [q]'s connections and holds them open, sending nothing: no SETTINGS ever come. */
    private suspend fun holdEveryConnection(q: QuicEndpoint) =
        coroutineScope {
            val held = ArrayList<io.kuicksilver.quic.QuicConnection>()
            while (true) held += q.accept()
        }

    /** Resets every request stream on [q]'s connections with H3_REQUEST_REJECTED: nothing was processed. */
    private suspend fun rejectEveryRequest(q: QuicEndpoint) =
        coroutineScope {
            while (true) {
                val conn = q.accept()
                launch {
                    runCatching {
                        while (true) {
                            val s = conn.acceptStream()
                            // client-initiated bidirectional streams (RFC 9000 section 2.1) carry the requests
                            if (s.id % 4 == 0L) {
                                s.stopSending(REQUEST_REJECTED)
                                s.reset(REQUEST_REJECTED)
                            }
                        }
                    }
                }
            }
        }

    private companion object {
        /** H3_REQUEST_REJECTED (RFC 9114 section 8.1). */
        const val REQUEST_REJECTED = 0x10BL
    }
}
