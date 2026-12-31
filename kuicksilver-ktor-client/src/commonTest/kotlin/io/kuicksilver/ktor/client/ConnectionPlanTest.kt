// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.engine.ProxyBuilder
import io.ktor.client.plugins.websocket.webSocket
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.put
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.Url
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.copyAndClose
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.ktor.websocket.readText
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.ktor.client.dns.SvcbRecord
import io.kuicksilver.ktor.client.dns.SvcbTestEncoder
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.ktor.network.engineSelector
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.AdmissionDecision
import io.kuicksilver.quic.ConnectionAdmission
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.handshakeEchStatus
import io.kuicksilver.testkit.SteppedTestScope
import io.kuicksilver.testkit.steppedTest
import io.kuicksilver.tls.EchConfigList
import io.kuicksilver.tls.EchKey
import io.kuicksilver.tls.EchServerKeys
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.fetchAndUpdate
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.concurrent.atomics.update
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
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

        /**
         * [StreamedPut] with `Expect: 100-continue`, whose channel gives its first byte only once the next endpoint (`ep.test`)
         * is looked up: its row waits for the answer without the 1 s bound, so its body has not started when the connection's
         * preface wait ends.
         */
        LateStreamedPut,

        /** A [Post] whose content a writer makes, afresh for each attempt; it says when it starts ([contentStarts]). */
        WrittenPost,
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

        /** An HTTP/3 server that takes each request and never answers it: the call's socket timeout ends the wait. */
        TakesAndHangs,

        /**
         * [Rejects] over QUIC, and on the same port over TCP a listener that closes its first connection at once (the race's
         * TCP side fails) and holds every later one without answering the TLS handshake (the fallback's connection).
         */
        RejectsTcpHolds,

        /**
         * An HTTP/3 server that answers each connection's first request, then sends GOAWAY once [goAwayNow] is released (by
         * the row's before hook: the row orders it), and keeps the connection open, answering nothing more.
         */
        ServesThenGoAway,

        /** An HTTP/3 server alone (nothing listens over TCP) that answers a request with 200 "ok" and an Extended CONNECT with 421. */
        MisdirectsConnects,

        /** [Crashes] for the first request it takes, then a server that answers "ok". */
        CrashesOnce,

        /** [Crashes] over QUIC, and on the same port over TCP a forwarder to the origin's server (a working TCP side). */
        CrashesTcpForward,

        /**
         * The origin's server behind a relay that answers a ClientHello of 3 or more datagrams (a resumption's) as msquic
         * does, from a provisional SCID ([UdpRelay.onlyLargeClientHellos]): a full handshake works, a resumed one ends with
         * `ServerConnectionIdChanged` (`resumptionOffered`).
         */
        ScidChangeOnResumption,

        /**
         * [Rejects] with session tickets (0-RTT on) behind the relay of [ScidChangeOnResumption]: the first connection makes
         * a full handshake and brings a ticket, the repeat of the rejected request goes on a new connection that resumes it
         * and ends with `ServerConnectionIdChanged`.
         */
        RejectsScidChangeOnResumption,

        /**
         * [Rejects] whose admission lets only the first connection in and drops every later client Initial: the repeat of a
         * rejected request goes on a new connection (RFC 9114 section 5.2) whose handshake runs into the connect timeout.
         */
        RejectsThenDrops,

        /** The origin's server behind a relay that [blockedRelay] names: a row's `before` may block it between two calls. */
        LiveRelayed,

        /**
         * A TLS server over TCP that negotiates h2 and then never sends its HTTP/2 preface (RFC 9113 section 3.4). The client's
         * wait for it ends once this server has the whole request (its head alone for [Call.LateStreamedPut]), not at a
         * deadline that a slow host's TCP and TLS setup may spend before the request goes out ([Row.missedBeforeStream] is
         * that order).
         */
        NoH2Preface,

        /** An HTTP/2 endpoint (TCP only) that refuses every stream with REFUSED_STREAM: not processed (RFC 9113 section 8.7). */
        RefusesH2Streams,

        /**
         * A TLS endpoint (TCP only) whose HTTP/2 takes each request and resets it with HTTP_1_1_REQUIRED (RFC 9113 section
         * 8.7: it may have processed it), and whose HTTP/1.1 answers "ok".
         */
        RequiresH11,

        /**
         * [CrashesTcpForward] whose forwarder, once [poisonForTcp] ran, drops the next request on a connection it accepted
         * before (counted as a send) and closes it: a pooled HTTP/1.1 connection the server closed under a request.
         */
        CrashesTcpPoisonable,
    }

    /** An endpoint: a ServiceMode record for [name] with [alpn] (`no-default-alpn` when [quicOnly]). */
    class Endpoint(
        val name: String,
        val ep: Ep,
        val alpn: List<String> = listOf("h3"),
        val quicOnly: Boolean = true,
        /** The record's `mandatory` names a key this client does not support (RFC 9460 section 8): over the wire. */
        val unknownMandatory: Boolean = false,
        /**
         * The record's `port`, another than the origin's server's: only through [Row.proxy], whose tunnel goes to the
         * origin's server whatever its CONNECT names (null: the port of the endpoint's server).
         */
        val recordPort: Int? = null,
    )

    enum class Records {
        /** No HTTPS records looked up (`network { httpsRecords }` unset). */
        Off,

        /** The records of [Row.endpoints]. */
        Answer,

        /** A lookup that never answers, over a source that is not protected. */
        Stall,

        /** The records of [Row.endpoints], [Row.recordsTake] late: the resolution takes part of the records phase. */
        Slow,

        /** A protected source whose lookup fails (RFC 9460 section 3.1). */
        SecureFails,

        /** A protected source whose lookup never answers: every wait for it is waited out. */
        SecureStall,
    }

    /** What a call ended with. */
    sealed class Outcome {
        /**
         * Served over [protocol]; through an endpoint of the records when [viaRecord], for [reason], with [fallback] as the
         * diagnostics' (null: any).
         */
        data class Served(
            val protocol: HttpProtocolVersion?,
            val viaRecord: Boolean? = null,
            val reason: ProtocolReason? = null,
            val fallback: FallbackReason? = null,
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

    /**
     * A wait of the client on the test's clock: once [reached], [timers] timers with exactly [left] are armed; then [pass] goes by,
     * and [then] runs. What the client does before and after it, it does with the clock standing still. All the timers are named: a
     * clock that moves for the first of them, before the client armed the one the row means, passes that wait by.
     */
    internal class Wait(
        val left: Duration,
        val pass: Duration = left,
        val timers: IntRange = 1..1,
        val then: suspend Steps.() -> Unit = {},
        val reached: suspend Steps.() -> Unit,
    )

    internal class Row(
        val id: String,
        val mode: Http3Discovery,
        val endpoints: List<Endpoint>,
        /** One per call; the last applies to every later call. */
        val outcomes: List<Outcome>,
        val call: Call = Call.Get,
        /** One kind per call instead of [call]. */
        val sequence: List<Call>? = null,
        val calls: Int = sequence?.size ?: outcomes.size,
        /** The calls run at once instead of one after the other. */
        val parallel: Boolean = false,
        /** With [parallel]: call i starts this much after call i - 1 (a call that joins one under way). */
        val stagger: Duration = Duration.ZERO,
        /** The records' endpoints have `ech`, and the origin's server the matching key. */
        val ech: Boolean = false,
        /** The calls that are served go with the records' ECH accepted (false: a row whose records' ECH cannot apply). */
        val echUsed: Boolean = ech,
        /**
         * With [ech]: the servers have no ECH keys, so they reject every configuration without retry configurations (RFC 9849
         * section 6.1.6, "securely disabled"), and any ClientHello they see for the origin's name went in the clear.
         */
        val serverWithoutEch: Boolean = false,
        val records: Records = Records.Answer,
        /** How late [Records.Slow] is. */
        val recordsTake: Duration = 1.seconds,
        /** The origin's name resolves to no address. */
        val originDead: Boolean = false,
        /** The lookups of the origin's name answer once this is complete (null: at once). */
        val originLookup: Job? = null,
        /** The origin's name resolves to an address nothing answers on (127.0.0.2): its connections time out. */
        val originSilent: Boolean = false,
        val connectTimeout: Duration = 3.seconds,
        /** The call's own connect timeout (HttpTimeout's connectTimeoutMillis), which [connectTimeout] gives way to. */
        val callConnectTimeout: Duration? = null,
        /**
         * The waits of each call, in order, for a row that waits out deadlines: the client's time is the test's then, and the
         * last call starts and ends with nothing left to wait for. Null: the row waits for nothing and runs on real time.
         */
        val waits: List<List<Wait>>? = null,
        /**
         * With [waits]: what the connection that serves the last call with any is given to come up, as its first packets leave (null: not
         * checked). On a clock that stands still a connection with 1 ms left comes up as well as one with all of its time.
         */
        val servedWith: Duration? = callConnectTimeout ?: connectTimeout,
        /** Every datagram the client receives over QUIC is held this long (a longer round trip). */
        val receiveDelay: Duration = Duration.ZERO,
        /** With [waits]: what each TCP connection takes; one that has no more left does not come up. */
        val tcpTakes: Duration = Duration.ZERO,
        /** No datagram passes, until a wait of the row heals the network ([Steps.network]). */
        val cut: Boolean = false,
        /**
         * The longest each call may take; one per call, the last for every later one (null: no bound). Not with [waits]: a call
         * that waits once more than the row names never ends there, as nothing moves its clock, and the row says so.
         */
        val within: List<Duration?> = listOf(null),
        /** How long a call takes at least, the first one (null: no bound). */
        val atLeast: Duration? = null,
        /** The endpoints that must have no broken mark after the calls. */
        val unmarked: List<String> = emptyList(),
        /** The endpoints that must have a broken mark after the calls, with its level. */
        val marked: Map<String, Int> = emptyMap(),
        /** How many times the request reached a server, the origin's and the endpoints' together, over all the calls (null: not checked). */
        val sends: Int? = null,
        /** The URL of a [Call.Get] (null: https://server.test:port/). */
        val target: ((port: Int) -> String)? = null,
        /** Runs before each call (its index), for calls one after the other: a change between them. */
        val before: (suspend (engine: KuicksilverEngine, call: Int) -> Unit)? = null,
        /** Runs after the calls, before the marks are checked: a check of the row's own. */
        val after: (suspend (engine: KuicksilverEngine) -> Unit)? = null,
        /** How many times the origin's HTTPS records were asked for, over all the calls (null: not checked). */
        val queries: Int? = null,
        /** The HTTPS record lookups of any name (null: not checked). */
        val anyQueries: Int? = null,
        /** The client goes through an HTTP CONNECT proxy, which tunnels one connection to the origin's server. */
        val proxy: Boolean = false,
        /** The records come from a protected source (as `Exchange(secure = true)`'s, RFC 9460 section 3.1). */
        val secureRecords: Boolean = false,
        /** The records come from a private source (as `Exchange(private = true)`'s): SVCB through a proxy (RFC 9460 section 3.2). */
        val privateRecords: Boolean = false,
        /** Through [proxy]: the host its CONNECT names (with [connectPort], else the origin's server's port), checked when set. */
        val connectTo: String? = null,
        /** Through [proxy]: the port its CONNECT names, with [connectTo] (null: the origin's server's). */
        val connectPort: Int? = null,
        /** The address lookups the client made itself, of any name, checked when set. */
        val ownLookups: Int? = null,
        /** The origin's SETTINGS allow Extended CONNECT for a WebSocket over HTTP/3 (RFC 9220). */
        val originExtendedConnect: Boolean = true,
        /** The records carry an ECH configuration the servers no longer have (key B): they reject it, with retry configs. */
        val staleEch: Boolean = false,
        /** The first call's `ProtocolDiagnostics.attempts` (null: not checked). */
        val attempts: Int? = null,
        /** How many `retry` events the calls emitted (null: not checked). */
        val retryEvents: Int? = null,
        /** The attempt numbers of the `retry` events, in order, over all calls (null: not checked). */
        val retryAttempts: List<Int>? = null,
        /**
         * The marks are checked once the race's lost QUIC side settled (it settles after the call, in the background), if the
         * endpoint's TCP side won the race and served the call. If neither side was ready within the attempt's budget, no
         * race was lost: the call judged the endpoint itself and went on to the origin, and nothing settles later.
         */
        val settleRaceLoser: Boolean = false,
        /** The WebTransport sessions stay open until the last call ended (each call then needs a session slot of its own). */
        val holdSessions: Boolean = false,
        /**
         * A cached Alt-Svc alternative `h3=alt.test:Q` whose HTTP/3 server answers every request with 421 Misdirected
         * Request (RFC 7838 section 6), once this returned (null: no such alternative).
         */
        val misdirectingAltSvc: (suspend () -> Unit)? = null,
        /** [misdirectingAltSvc] answers a request with 200 "ok" and an Extended CONNECT with 421. */
        val misdirectsConnectsOnly: Boolean = false,
        /** The cached alternative is `h3=alt.test:port`, the origin's own server under that name: it works. */
        val workingAltSvc: Boolean = false,
        /** The cached alternative is marked broken before the call [altSvcMarkedAt]. */
        val altSvcMarked: Boolean = false,
        val altSvcMarkedAt: Int = 0,
        /**
         * Whether the alternative is still cached after the calls (null: not checked). When set, the origin announces no
         * alternative of its own: its list would replace the cached one (RFC 7838 section 3), whatever the 421 did.
         */
        val altSvcKept: Boolean? = null,
        /** A cached Alt-Svc alternative `h3=alt.test:Q` whose HTTP/3 server takes each request and crashes ([Ep.Crashes]). */
        val crashingAltSvc: Boolean = false,
        /** The origin's server and the client have 0-RTT on: the client offers its session tickets (a resumed handshake). */
        val earlyData: Boolean = false,
        /** Ktor's HttpRequestRetry runs a failed call again this many times (a new execute with the request's attributes). */
        val retries: Int = 0,
        /** How many HTTP/3 connections the pool holds after the calls (null: not checked). */
        val quicConnections: Int? = null,
        /** How many requests the [Ep.NoH2Preface] servers got, over all the calls (null: not checked). */
        val unanswered: Int? = null,
        /**
         * The connections over TCP, counted from 1 as the requests obtain them, whose wait for the server's HTTP/2 preface
         * ends before the request gets its stream there: the order of a setup that spent the connect timeout.
         */
        val missedBeforeStream: Set<Int> = emptySet(),
        val engine: KuicksilverEngineConfig.(port: Int) -> Unit = {},
    ) {
        init {
            require(waits == null || within.all { it == null }) { "$id: a bound that cannot fail (within)" }
        }
    }

    /** What the client of a row with [Row.waits] did, and the clock it waits on. */
    internal class Steps(
        val test: SteppedTestScope,
    ) {
        private val done = MutableStateFlow(emptyList<String>())
        private var seen = 0

        /** The timers armed as packets left for a server since the clock last moved. */
        private val leaving = MutableStateFlow(emptySet<Duration>())

        /** The connections over QUIC that sent a packet, by the IDs they gave themselves. */
        private val connections = AtomicReference(emptySet<String>())

        fun did(what: String) = done.update { it + what }

        fun packetLeaves() {
            val armed = test.clock.armed()
            leaving.update { it + armed }
        }

        fun datagramsLeave(batch: PacketBatch) {
            packetLeaves()
            for (i in 0 until batch.count) {
                val connection = batch.sourceConnectionId(i) ?: continue
                if (connection !in connections.fetchAndUpdate { it + connection }) did("packet")
            }
        }

        val left: Set<Duration> get() = leaving.value

        /** Whether a packet leaves for a server with [time] to go, while the clock stands still; up to 5 s of real time. */
        suspend fun leavesWith(time: Duration): Boolean = withTimeoutOrNull(5.seconds) { leaving.first { time in it } } != null

        /** Returns once the client did [what], after what an earlier call of this waited for. */
        suspend fun next(what: String) {
            val all = done.first { what in it.drop(seen) }
            seen += all.drop(seen).indexOf(what) + 1
        }

        /** The next call is not to be taken for what an earlier one did. */
        fun anew() {
            seen = done.value.size
        }

        /** What the client's datagrams pass. */
        var network: FaultyIos? = null

        /** Where the calls of a row at once say that they wait for a setup another one started. */
        var waiters: StateFlow<Int>? = null

        suspend fun joined(calls: Int) {
            waiters!!.first { it >= calls }
        }

        /** A QUIC setup starts, and its first packet leaves. */
        suspend fun setUp() {
            next("quic")
            next("packet")
        }

        /** The call meanwhile runs into each of [waits], and they pass. */
        suspend fun pass(waits: List<Wait>) {
            for ((i, w) in waits.withIndex()) {
                val come =
                    withTimeoutOrNull(20.seconds) {
                        w.reached(this@Steps)
                        test.clock.awaitTimer(w.left, w.timers)
                    }
                assertNotNull(come, "wait ${i + 1}, of ${w.left}, never came; the client did ${done.value}, waits ${test.clock.armed()}")
                leaving.value = emptySet()
                test.clock.advanceOverSeveral(w.pass)
                w.then(this)
            }
        }
    }

    /** As [quic], for the setup after that of a TargetName that gives no address, which ends at once. */
    private fun quicAfterUnresolved(left: Duration) =
        Wait(left, timers = ONE_AND_LOOKUP) {
            next("quic")
            setUp()
        }

    /** The lookup of the origin's HTTPS records, with [left] to go: asked for inside the wait for it, whose timer is armed by then. */
    private fun records(
        left: Duration,
        then: suspend Steps.() -> Unit = {},
    ) = Wait(left, timers = ONE_AND_LOOKUP, then = then) { next("records") }

    /** A QUIC setup that gets no answer within [left]; before its first packet it would be a name lookup that failed. Its timer is armed before that packet. */
    private fun quic(
        left: Duration,
        then: suspend Steps.() -> Unit = {},
    ) = Wait(left, timers = ONE_AND_LOOKUP, then = then) { setUp() }

    /** The head start of a QUIC setup over TCP to the same endpoint. */
    private fun headStart(left: Duration = 10.milliseconds) = Wait(left, timers = 2..2) { setUp() }

    /**
     * A TCP connection and what goes on it, with [left] to go: the timer of the QUIC setup beside it, and its own, armed before
     * the connect. A server that refuses it or closes it at once may have ended it by now, and its timer with it. And that of
     * the origin's lookup ([ONE_AND_LOOKUP]).
     */
    private fun tcp(left: Duration) = Wait(left, timers = 1..3) { next("tcp") }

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

    private val listB by lazy {
        EchConfigList.parseBase64(
            EchTestKeys.B
                .substringAfter("-----BEGIN ECHCONFIG-----")
                .substringBefore("-----END ECHCONFIG-----")
                .lines()
                .joinToString(""),
        )
    }

    /** [store] for reading; every change throws, as an application's store on a full disk may. */
    private fun unchangeable(store: AltSvcStore): AltSvcStore =
        object : AltSvcStore by store {
            override fun put(
                origin: String,
                entries: List<AltSvcEntry>,
            ) = throw IllegalStateException("disk full")

            override fun remove(origin: String) = throw IllegalStateException("disk full")
        }

    /** The row whose alternative answers late: the alternative has a request, and may answer it. */
    private val late421 = Channel<Unit>(Channel.UNLIMITED)
    private val lateAnswer = Channel<Unit>(Channel.UNLIMITED)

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
                marked = mapOf("ep.test" to 0),
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
                waits = listOf(listOf(quic(3.seconds))),
            ),
            Row(
                "P2 hints, dead QUIC-only endpoint, 3 calls (rv-plat9 probe)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Dead)),
                listOf(Outcome.Served(null, viaRecord = false)),
                calls = 3,
                marked = mapOf("ep.test" to 0),
                engine = { port -> http3 { hints = setOf(HostPort("server.test", port)) } },
                waits = listOf(listOf(quic(3.seconds))),
            ),
            Row(
                "P2 Preferred, dead QUIC-only endpoint, 4 calls at once: one mark (rv-plat10 probe)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep.test", Ep.Dead)),
                listOf(Outcome.Served(null, viaRecord = false)),
                calls = 4,
                parallel = true,
                marked = mapOf("ep.test" to 0),
                // the three calls that join the setup of the first are there before it ends
                waits =
                    listOf(
                        listOf(
                            // a lookup of the origin's addresses beside each (ONE_AND_LOOKUP). A joiner is counted just before its
                            // timer is armed, which is no loss: it gets the end of the setup it joined, whose timer is there
                            Wait(3.seconds, timers = 4..8) {
                                setUp()
                                joined(3)
                            },
                        ),
                    ),
            ),
            Row(
                "H2 H3Only, not reliant, dead QUIC-only endpoint, 3 calls: the origin is another path (rv-plat10 MAJOR-B)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep.test", Ep.Dead)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false)),
                calls = 3,
                marked = mapOf("ep.test" to 0),
                waits = listOf(listOf(quic(3.seconds))),
            ),
            // m-A: the mark waits for another way to serve the call, and the failures that say nothing against the endpoint
            Row(
                "P2 Preferred, dead endpoint and dead origin: no mark (rv-plat10 m-A)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep.test", Ep.Dead)),
                listOf(Outcome.Fails(Throwable::class)),
                originDead = true,
                unmarked = listOf("ep.test"),
                waits = listOf(listOf(quic(3.seconds))),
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
                // the property is "no mark": without the race a slow HTTP/3 side (a loaded runner) cannot lose to TCP
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "P2 Preferred, GOAWAY and a close with H3_NO_ERROR: no mark (rv-plat10 MAJOR-C)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep.test", Ep.GoAwayClose)),
                listOf(Outcome.Served(null, viaRecord = false)),
                unmarked = listOf("ep.test"),
            ),
            Row(
                "P2 Preferred, a resumed handshake the endpoint answers from a new SCID, then the next endpoint: no mark " +
                    "(rv-plat11 me_resump2)",
                Http3Discovery.Preferred,
                listOf(Endpoint("scid.test", Ep.ScidChangeOnResumption), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = true)),
                calls = 2,
                earlyData = true,
                // the second call resumes with the first one's ticket (it resumes whichever endpoint of the origin)
                before = { engine, i ->
                    if (i == 1) {
                        val ticket = withTimeoutOrNull(10.seconds) { while (engine.h3.ticketsForTest() == 0) kotlinx.coroutines.yield() }
                        kotlin.test.assertNotNull(ticket, "no session ticket from the first call")
                        engine.h3.dropConnectionsForTest().forEach { it.close() }
                    }
                },
                unmarked = listOf("scid.test"),
                // the second call's handshake did meet the new SCID on resumption: the origin's host is in the backoff
                after = { engine -> assertTrue(engine.h3.noResumption.avoids("server.test"), "no resumed SCID change") },
                engine = { _ -> http3 { earlyData { enabled = true } } },
            ),
            Row(
                "P2 Preferred, a rejected request whose repeat resumes on a new connection the endpoint answers from a new " +
                    "SCID, then the next endpoint: no mark (rv-plat11 me_resump)",
                Http3Discovery.Preferred,
                listOf(Endpoint("reject.test", Ep.RejectsScidChangeOnResumption), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = true)),
                earlyData = true,
                unmarked = listOf("reject.test"),
                after = { engine -> assertTrue(engine.h3.noResumption.avoids("server.test"), "no resumed SCID change") },
                engine = { _ -> http3 { earlyData { enabled = true } } },
            ),
            // a setup that timed out under a capped budget says nothing against the endpoint, also when it is the new connection
            // of a repeat (the pool's, RFC 9114 section 5.2) after the request's own connection worked
            Row(
                "P2 Preferred, the second endpoint, under the cap, rejects the request and its repeat's new connection times " +
                    "out: no mark (rv-plat11 r3_endpoint)",
                Http3Discovery.Preferred,
                listOf(Endpoint("dead.test", Ep.Dead), Endpoint("reject.test", Ep.RejectsThenDrops)),
                listOf(Outcome.Served(null, viaRecord = false)),
                // records 1 s late: reject.test gets the phase's last 0.5 s, a real cap (a few ms short of ct is none, m-D)
                records = Records.Slow,
                connectTimeout = 1500.milliseconds,
                unmarked = listOf("reject.test"),
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
                waits =
                    listOf(
                        listOf(
                            records(1.seconds),
                            quic(1500.milliseconds),
                            // the request's own connection comes up, the repeat's does not
                            Wait(500.milliseconds, timers = ONE_AND_LOOKUP) {
                                next("quic")
                                setUp()
                            },
                        ),
                    ),
            ),
            run {
                val on = AtomicInt(0)
                Row(
                    "P2 Preferred, as r3_endpoint on an endpoint with TCP too, whose fallback takes the origin's pooled TCP " +
                        "connection: no mark (rv-plat11 r3_fallback)",
                    Http3Discovery.Preferred,
                    listOf(
                        Endpoint("dead.test", Ep.Dead),
                        Endpoint("reject.test", Ep.RejectsThenDrops, alpn = listOf("h3", "h2"), quicOnly = false),
                    ),
                    // the first call without HTTP/3 (the kill switch): its TCP connection to the origin stays in the pool
                    listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0), Outcome.Served(HttpProtocolVersion.HTTP_2_0)),
                    // records 500 ms late: reject.test gets the phase's last second, a real cap as in r3_endpoint. The second
                    // call waits for them although the pool has a connection to the origin: they come within httpsRecordWait
                    records = Records.Slow,
                    recordsTake = 500.milliseconds,
                    connectTimeout = 1500.milliseconds,
                    before = { e, i ->
                        if (i == 1) on.store(1)
                        e.h3.orderlyCloseTimeoutForTest = 700.milliseconds // told from the wait of 1 s: it ends in real time
                    },
                    unmarked = listOf("reject.test"),
                    engine = { _ ->
                        network { httpsRecordWait = 1.seconds }
                        http3 {
                            allowed = { on.load() == 1 }
                            expert { raceHeadStart = RaceHeadStart.NoRace }
                        }
                    },
                    waits =
                        listOf(
                            listOf(records(500.milliseconds)),
                            listOf(
                                records(500.milliseconds),
                                quic(1500.milliseconds),
                                // the request's own connection comes up, the repeat's does not
                                Wait(1.seconds, timers = ONE_AND_LOOKUP) {
                                    next("quic")
                                    setUp()
                                },
                            ),
                        ),
                    servedWith = null,
                )
            },
            // an endpoint whose TCP connection came up but whose HTTP/2 preface never came within the attempt's budget was not
            // set up (RFC 9113 section 3.4): the next endpoint, for a request that may go again (RFC 9110 section 9.2.2). The miss
            // follows the request's arrival at the server (Ep.NoH2Preface), so the connect timeout only bounds the setups
            Row(
                "PM Auto, a TCP endpoint that never sends its HTTP/2 preface, then the next endpoint (race-repeat flake of B1 Auto and A7)",
                Http3Discovery.Auto,
                listOf(Endpoint("nopreface.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(null, viaRecord = true)),
                connectTimeout = 20.seconds,
                attempts = 2,
                // the repeat says so (rv-plat12 m-F pm_event)
                retryEvents = 1,
                unanswered = 1,
            ),
            // rv-plat12 m-F: the PM repeat is the call's one repeat of a request that went out (claimSentRepeat)
            Row(
                "PM Auto, a QUIC-only endpoint that takes the GET and crashes, then one that never sends its HTTP/2 preface: the call's repeat is spent, the call fails (rv-plat12 m-F pm_once)",
                Http3Discovery.Auto,
                listOf(
                    Endpoint("crash.test", Ep.Crashes),
                    Endpoint("nopreface.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false),
                    Endpoint("ep.test", Ep.Live),
                ),
                listOf(Outcome.Fails(io.ktor.client.network.sockets.ConnectTimeoutException::class)),
                connectTimeout = 20.seconds,
                // the crash took the GET; the preface miss went no further
                sends = 1,
                unanswered = 1,
            ),
            Row(
                "PM Auto, two endpoints that never send their HTTP/2 preface: one repeat, then the call fails (rv-plat12 m-F pm_put)",
                Http3Discovery.Auto,
                listOf(
                    Endpoint("nopreface1.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false),
                    Endpoint("nopreface2.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false),
                    Endpoint("ep.test", Ep.Live),
                ),
                listOf(Outcome.Fails(io.ktor.client.network.sockets.ConnectTimeoutException::class)),
                connectTimeout = 20.seconds,
                sends = 0,
                retryEvents = 1,
                unanswered = 2,
            ),
            Row(
                "PM Auto, a streamed PUT and a TCP endpoint that never sends its HTTP/2 preface: its body cannot go again, the call fails (rv-plat12 m-F pm_replay)",
                Http3Discovery.Auto,
                listOf(Endpoint("nopreface.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Fails(Throwable::class)),
                call = Call.StreamedPut,
                connectTimeout = 20.seconds,
                sends = 0,
                retryEvents = 0,
                unanswered = 1,
            ),
            Row(
                "PM Auto, a streamed PUT whose body has not started and a TCP endpoint that never sends its HTTP/2 preface: the body cannot go again, the call fails as the preface miss (rv-plat12 m-F pm_replay)",
                Http3Discovery.Auto,
                listOf(Endpoint("nopreface.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Fails(io.ktor.client.network.sockets.ConnectTimeoutException::class)),
                call = Call.LateStreamedPut,
                connectTimeout = 20.seconds,
                before = { engine, _ -> engine.h1.h2.continueWaitForTest = { it.awaitAnswer(20_000) } },
                sends = 0,
                retryEvents = 0,
                unanswered = 1,
            ),
            // the preface wait ended before the request got its stream (TCP and TLS spent the connect timeout): nothing was sent, so
            // it is a failed setup (HS): the next endpoint for any request, with no repeat counted and the call's one repeat kept
            Row(
                "HS Auto, a GET whose HTTP/2 preface wait ended before its stream: the next endpoint, no repeat",
                Http3Discovery.Auto,
                listOf(Endpoint("nopreface.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(null, viaRecord = true)),
                connectTimeout = 20.seconds,
                attempts = 1,
                sends = 1,
                retryEvents = 0,
                unanswered = 0,
                missedBeforeStream = setOf(1),
            ),
            Row(
                "HS Auto, a POST whose HTTP/2 preface wait ended before its stream: never sent, the next endpoint too",
                Http3Discovery.Auto,
                listOf(Endpoint("nopreface.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(null, viaRecord = true)),
                call = Call.Post,
                connectTimeout = 20.seconds,
                sends = 1,
                retryEvents = 0,
                unanswered = 0,
                missedBeforeStream = setOf(1),
            ),
            Row(
                "HS Auto, a streamed PUT whose HTTP/2 preface wait ended before its stream: its body was not touched, the next endpoint",
                Http3Discovery.Auto,
                listOf(Endpoint("nopreface.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(null, viaRecord = true)),
                call = Call.StreamedPut,
                connectTimeout = 20.seconds,
                sends = 1,
                retryEvents = 0,
                unanswered = 0,
                missedBeforeStream = setOf(1),
            ),
            // the pool's own repeat of a request that never went out is one setup more of the same endpoint: when it fails, the
            // request still never went out, so the next endpoint has it, whatever the method
            Row(
                "HS Auto, a POST not processed on its first connection, whose repeat misses the HTTP/2 preface before its stream: never sent, the next endpoint",
                Http3Discovery.Auto,
                listOf(Endpoint("nopreface.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(null, viaRecord = true)),
                call = Call.Post,
                connectTimeout = 20.seconds,
                before = { engine, _ -> engine.h1.lostBeforeItsStream(atRepeat = { it.endPrefaceWaitForTest() }) },
                sends = 1,
                retryEvents = 1,
                unanswered = 0,
            ),
            Row(
                "HS Auto, a POST not processed on its first connection, whose repeat's connection is lost each time: never sent, the next endpoint",
                Http3Discovery.Auto,
                listOf(Endpoint("nopreface.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(null, viaRecord = true)),
                call = Call.Post,
                connectTimeout = 20.seconds,
                before = { engine, _ ->
                    engine.h1.lostBeforeItsStream(atRepeat = { it.abort(kotlinx.io.IOException("connection reset (the test)")) })
                },
                sends = 1,
                retryEvents = 2,
                unanswered = 0,
            ),
            Row(
                "HS Auto, a POST not processed on its first connection, whose repeat finds nobody listening: never sent, the next endpoint",
                Http3Discovery.Auto,
                listOf(Endpoint("nopreface.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(null, viaRecord = true)),
                call = Call.Post,
                connectTimeout = 20.seconds,
                before = { engine, _ ->
                    engine.h1.lostBeforeItsStream(dialAgain = { throw kotlinx.io.IOException("connection refused (the test)") })
                },
                sends = 1,
                retryEvents = 1,
                unanswered = 0,
            ),
            Row(
                "HS Auto, a streamed PUT not processed on its first connection, whose repeat misses the HTTP/2 preface before its stream: never sent, the next endpoint",
                Http3Discovery.Auto,
                listOf(Endpoint("nopreface.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(null, viaRecord = true)),
                call = Call.StreamedPut,
                connectTimeout = 20.seconds,
                before = { engine, _ -> engine.h1.lostBeforeItsStream(atRepeat = { it.endPrefaceWaitForTest() }) },
                sends = 1,
                retryEvents = 1,
                unanswered = 0,
            ),
            Row(
                "LC Auto, a GET the server may have processed (HTTP_1_1_REQUIRED on its stream), whose one repeat finds nobody listening: the call's failure",
                Http3Discovery.Auto,
                listOf(Endpoint("h11.test", Ep.RequiresH11, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Fails(kotlinx.io.IOException::class)),
                before = { engine, _ ->
                    engine.h1.lostBeforeItsStream(loseFirst = false, dialAgain = {
                        throw kotlinx.io.IOException("connection refused (the test)")
                    })
                },
                sends = 1,
                retryEvents = 1,
            ),
            Row(
                "CC Auto, a POST not processed on its first connection, whose repeat's handshake refuses the client's certificate: the call's failure",
                Http3Discovery.Auto,
                listOf(Endpoint("nopreface.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Fails(Throwable::class)),
                call = Call.Post,
                connectTimeout = 20.seconds,
                before = { engine, _ ->
                    engine.h1.lostBeforeItsStream(dialAgain = {
                        throw io.kuicksilver.tls.TlsException
                            .AlertReceived(116, "certificate_required")
                    })
                },
                sends = 0,
                retryEvents = 1,
                unanswered = 0,
            ),
            // the wait ended after the request's stream opened and before the writer took its HEADERS: nothing was sent either
            Row(
                "HS Auto, a streamed PUT whose HTTP/2 preface wait ended while its HEADERS were still queued: never sent, the next endpoint",
                Http3Discovery.Auto,
                listOf(Endpoint("nopreface.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(null, viaRecord = true)),
                call = Call.LateStreamedPut,
                connectTimeout = 20.seconds,
                before = { engine, _ -> engine.h1.endsThePrefaceWaitWithTheHeadQueued() },
                sends = 1,
                retryEvents = 0,
                unanswered = 0,
            ),
            // the call's own wait, which ends with its budget, while the connection waits on: the same rules
            Row(
                "HS Auto, a GET whose own HTTP/2 preface wait ended while its HEADERS were still queued: never sent, the next endpoint",
                Http3Discovery.Auto,
                listOf(Endpoint("nopreface.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(null, viaRecord = true)),
                connectTimeout = 20.seconds,
                before = { engine, _ -> engine.h1.endsTheCallsPrefaceWait(headSent = false) },
                sends = 1,
                retryEvents = 0,
                unanswered = 0,
            ),
            Row(
                "HS Auto, a streamed PUT whose own HTTP/2 preface wait ended while its HEADERS were still queued, its body not started",
                Http3Discovery.Auto,
                listOf(Endpoint("nopreface.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(null, viaRecord = true)),
                call = Call.LateStreamedPut,
                connectTimeout = 20.seconds,
                before = { engine, _ -> engine.h1.endsTheCallsPrefaceWait(headSent = false) },
                sends = 1,
                retryEvents = 0,
                unanswered = 0,
            ),
            Row(
                "HS Auto, a POST whose own HTTP/2 preface wait ended while its HEADERS and its content were queued: never sent either",
                Http3Discovery.Auto,
                listOf(Endpoint("nopreface.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(null, viaRecord = true)),
                call = Call.WrittenPost,
                connectTimeout = 20.seconds,
                before = { engine, _ -> engine.h1.endsTheCallsPrefaceWait(headSent = false, contentStarted = true) },
                sends = 1,
                retryEvents = 0,
                unanswered = 0,
            ),
            Row(
                "HS Auto, a streamed PUT whose own HTTP/2 preface wait ended while its HEADERS and its content were queued: its body cannot go again",
                Http3Discovery.Auto,
                listOf(Endpoint("nopreface.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Fails(RequestBodyConsumedException::class, outer = true)),
                call = Call.StreamedPut,
                connectTimeout = 20.seconds,
                before = { engine, _ -> engine.h1.endsTheCallsPrefaceWait(headSent = false, contentStarted = true) },
                sends = 0,
                retryEvents = 0,
                unanswered = 0,
            ),
            Row(
                "PM Auto, a GET whose own HTTP/2 preface wait ended after its HEADERS went out: the call's one repeat goes to the next endpoint",
                Http3Discovery.Auto,
                listOf(Endpoint("nopreface.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(null, viaRecord = true)),
                connectTimeout = 20.seconds,
                before = { engine, _ -> engine.h1.endsTheCallsPrefaceWait(headSent = true) },
                sends = 1,
                retryEvents = 1,
                unanswered = 1,
            ),
            Row(
                "PM Auto, a preface missed after the request, then one missed before its stream: one repeat, then the next endpoint",
                Http3Discovery.Auto,
                listOf(
                    Endpoint("nopreface1.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false),
                    Endpoint("nopreface2.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false),
                    Endpoint("ep.test", Ep.Live),
                ),
                listOf(Outcome.Served(null, viaRecord = true)),
                connectTimeout = 20.seconds,
                attempts = 2,
                sends = 1,
                retryEvents = 1,
                unanswered = 1,
                missedBeforeStream = setOf(2),
            ),
            Row(
                "PM Auto, a preface missed before the stream between two missed after the request: still one repeat, the call fails",
                Http3Discovery.Auto,
                listOf(
                    Endpoint("nopreface1.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false),
                    Endpoint("nopreface2.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false),
                    Endpoint("nopreface3.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false),
                    Endpoint("ep.test", Ep.Live),
                ),
                listOf(Outcome.Fails(io.ktor.client.network.sockets.ConnectTimeoutException::class)),
                connectTimeout = 20.seconds,
                sends = 0,
                retryEvents = 1,
                unanswered = 2,
                missedBeforeStream = setOf(2),
            ),
            Row(
                "LC Auto, a QUIC-only endpoint that takes the GET and crashes, then a preface missed before the stream: the repeat still goes to the next endpoint",
                Http3Discovery.Auto,
                listOf(
                    Endpoint("crash.test", Ep.Crashes),
                    Endpoint("nopreface.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false),
                    Endpoint("ep.test", Ep.Live),
                ),
                listOf(Outcome.Served(null, viaRecord = true)),
                connectTimeout = 20.seconds,
                sends = 2,
                retryEvents = 1,
                unanswered = 0,
                missedBeforeStream = setOf(1),
            ),
            Row(
                "LC Auto, an HTTP/2 endpoint that resets the GET with HTTP_1_1_REQUIRED: the call's one repeat, over HTTP/1.1 (rv-plat12 MAJOR-1, m1_h2)",
                Http3Discovery.Auto,
                listOf(Endpoint("h11.test", Ep.RequiresH11, listOf("h2"), quicOnly = false)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_1_1)),
                sends = 2,
            ),
            Row(
                "LC Auto, a QUIC-only endpoint that takes the GET and crashes, then an HTTP/2 one that resets it with HTTP_1_1_REQUIRED: the repeat is spent, not sent a third time (rv-plat12 MAJOR-1, m1_h2)",
                Http3Discovery.Auto,
                listOf(Endpoint("crash.test", Ep.Crashes), Endpoint("h11.test", Ep.RequiresH11, listOf("h2"), quicOnly = false)),
                listOf(Outcome.Fails(Http11RequiredException::class)),
                sends = 2,
            ),
            Row(
                "LC Preferred, a QUIC-only endpoint that takes the GET and never answers: the socket timeout is the call's, no repeat (rv-plat12 m-F lc_any)",
                Http3Discovery.Preferred,
                listOf(Endpoint("hang.test", Ep.TakesAndHangs), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Fails(kotlinx.io.IOException::class, text = "ocket timeout")),
                sends = 1,
                engine = { _ ->
                    socketTimeout = 1.seconds
                    http3 { expert { raceHeadStart = RaceHeadStart.NoRace } }
                },
            ),
            Row(
                "R3 an http URL, the engine's connect timeout 6 s and the call's 1 s, a protected lookup that never answers: the upgrade waits the call's (rv-plat12 m-F up_engine)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep.test", Ep.Live)),
                // a protected source with no answer within the call's wait: the call is abandoned (RFC 9460 section 3.1)
                listOf(Outcome.Fails(Throwable::class)),
                records = Records.SecureStall,
                connectTimeout = 6.seconds,
                callConnectTimeout = 1.seconds,
                target = { port -> "http://server.test:$port/" },
                // the call's 1 s (1.01 s observed), not the engine's 6 s
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
                waits = listOf(listOf(records(1.seconds))),
            ),
            Row(
                "W2 Auto WebSocket, records 1 s late, a dead endpoint, then one with no SETTINGS: its wait ends with the phase's remainder (rv-plat12 m-F ws_base)",
                Http3Discovery.Auto,
                listOf(Endpoint("dead.test", Ep.Dead), Endpoint("silent.test", Ep.Silent)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_1_1)),
                call = Call.WebSocket,
                records = Records.Slow,
                connectTimeout = 1500.milliseconds,
                // 1 s of records, 1.5 s at dead.test, the 0.5 s the phase has left at silent.test, then the origin: 3.1 s
                // observed; with SETTINGS a full ct at silent.test, about 4.1 s
                waits = listOf(listOf(records(1.seconds), quic(1500.milliseconds), quic(500.milliseconds))),
            ),
            Row(
                "PM Auto, a POST and a TCP endpoint that never sends its HTTP/2 preface: the call fails with the connection's end, not sent again (race-repeat flake of B1 Auto and A7)",
                Http3Discovery.Auto,
                listOf(Endpoint("nopreface.test", Ep.NoH2Preface, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Fails(io.kuicksilver.http2.runtime.Http2Exception::class)),
                call = Call.Post,
                connectTimeout = 20.seconds,
                sends = 0,
                retryEvents = 0,
                unanswered = 1,
            ),
            Row(
                "H2 H3Only, the origin's own name as endpoint fails once: no mark on the origin's key (rv-plat10 MAJOR-C)",
                Http3Discovery.H3Only,
                listOf(Endpoint("server.test", Ep.DeadOnce)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false)),
                unmarked = listOf("server.test"),
                waits = listOf(listOf(quic(3.seconds))),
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
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
                waits = listOf(listOf(quic(1500.milliseconds), quic(1500.milliseconds))),
            ),
            Row(
                "H3 H3Only, reliant, three dead endpoints: the call fails after 2 x connectTimeout (rv-plat10 d)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Dead), Endpoint("ep3.test", Ep.Dead)),
                // the third is left out, not tried with nothing left (rv-plat11 o_left)
                listOf(Outcome.Fails(kotlinx.io.IOException::class, "could be reached within twice the connect timeout", withCause = true)),
                ech = true,
                connectTimeout = 1500.milliseconds,
                atLeast = 2800.milliseconds,
                waits = listOf(listOf(quic(1500.milliseconds), quic(1500.milliseconds))),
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
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
                waits = listOf(listOf(records(1.seconds), quic(1500.milliseconds), quic(500.milliseconds))),
            ),
            Row(
                "P2 Preferred, a dead endpoint then a live one: the first gets one connect timeout, not the phase's two (rv-plat10 MAJOR-D)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = true)),
                connectTimeout = 1500.milliseconds,
                // 1.5 s for the first endpoint, then the second serves; given the phase's 3 s, the first leaves none for it
                waits = listOf(listOf(quic(1500.milliseconds))),
            ),
            Row(
                "T2 WebTransport, records 1 s late, two dead endpoints: the origin's handshake gets a full connect timeout (rv-plat10 MAJOR-D)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Dead)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0)),
                call = Call.WebTransport,
                records = Records.Slow,
                connectTimeout = 1500.milliseconds,
                // the phase's 3 s, then the origin's handshake and CONNECT; what the origin is given is seen as its first
                // packets leave (servedWith): on a clock that stands still a handshake with 1 ms left comes up too
                atLeast = 2800.milliseconds,
                waits = listOf(listOf(records(1.seconds), quic(1500.milliseconds), quic(500.milliseconds))),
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
                waits = listOf(listOf(records(1.seconds), quic(1500.milliseconds), quic(500.milliseconds))),
            ),
            Row(
                "T2 WebTransport, two dead endpoints, two sessions held at once with one per connection: the origin's extra connection gets a full connect timeout (rv-plat11 majD_wtorigin)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Dead)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0)),
                call = Call.WebTransport,
                calls = 2,
                holdSessions = true,
                connectTimeout = 1500.milliseconds,
                engine = { _ -> http3 { webTransport { maxSessionsPerConnection = 1 } } },
                waits =
                    listOf(
                        listOf(quic(1500.milliseconds), quic(1500.milliseconds)),
                        listOf(quic(1500.milliseconds), quic(1500.milliseconds)),
                    ),
            ),
            // the endpoint's capped attempt bounds its extra connection too: a second session past a full connection waits what
            // the phase has left, not a whole connect timeout, before the origin
            Row(
                "T2 WebTransport, a late answer, a dead endpoint, a capped one whose extra connection does not come up: the origin after what the phase had left (rv-plat11 m3)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("wt.test", Ep.LiveRelayed)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0)),
                call = Call.WebTransport,
                calls = 2,
                holdSessions = true,
                records = Records.Slow,
                connectTimeout = 1500.milliseconds,
                // 1 s lookup + 1.5 s dead endpoint + the 0.5 s left for wt.test's extra connection, then the origin: a
                // whole connect timeout for that connection would be a wait of 1.5 s
                before = { _, i -> if (i == 1) blockedRelay!!.blocked = true },
                engine = { _ -> http3 { webTransport { maxSessionsPerConnection = 1 } } },
                waits =
                    listOf(
                        listOf(records(1.seconds), quic(1500.milliseconds)),
                        // wt.test's connection is up, so its extra one is no setup of its own in the pool
                        listOf(
                            records(1.seconds),
                            quic(1500.milliseconds),
                            Wait(500.milliseconds, then = { blockedRelay!!.blocked = false }) { next("packet") },
                        ),
                    ),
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
                // the second call finds the first one's lookup still running, and waits only a moment for it: the pool has a connection
                waits = listOf(listOf(records(2.seconds)), listOf(Wait(50.milliseconds) {})),
                servedWith = null,
            ),
            Row(
                "T2 WebTransport, three dead endpoints, not reliant: the origin after 2 x connectTimeout (rv-plat10 MAJOR-D)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Dead), Endpoint("ep3.test", Ep.Dead)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0)),
                call = Call.WebTransport,
                connectTimeout = 1500.milliseconds,
                atLeast = 2800.milliseconds,
                waits = listOf(listOf(quic(1500.milliseconds), quic(1500.milliseconds))),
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
                waits = listOf(listOf(quic(1500.milliseconds), quic(1500.milliseconds))),
            ),
            // the records phase runs out on the last endpoint itself: the first one fails at once, the second takes its ct, and
            // the third gets what the phase has left (its attempt ends with the phase). Before, only a phase found spent
            // before an endpoint counted as run out, so a last endpoint cut by the phase ended the loop with the IOException
            // of endpoints that could not be reached. The T2 row above failed so on hosted CI (2026-12-18): the second
            // endpoint's setup timeout is whole milliseconds of what the phase had left, so it may fire up to 1 ms before
            // the phase's end; the phase was not spent, and the third endpoint was tried with that last millisecond
            Row(
                "T2 WebTransport, reliant, a TargetName that does not resolve and two dead endpoints: the phase runs out on the last, ConnectTimeoutException",
                Http3Discovery.Auto,
                listOf(Endpoint("ep1.test", Ep.UnresolvedOnce), Endpoint("ep2.test", Ep.Dead), Endpoint("ep3.test", Ep.Dead)),
                listOf(Outcome.Fails(io.ktor.client.network.sockets.ConnectTimeoutException::class, withCause = true, outer = true)),
                call = Call.WebTransport,
                ech = true,
                connectTimeout = 1500.milliseconds,
                atLeast = 2800.milliseconds,
                waits = listOf(listOf(quicAfterUnresolved(1500.milliseconds), quic(1500.milliseconds))),
            ),
            Row(
                "H3 H3Only, reliant, a TargetName that does not resolve and two dead endpoints: the phase runs out on the last",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep1.test", Ep.UnresolvedOnce), Endpoint("ep2.test", Ep.Dead), Endpoint("ep3.test", Ep.Dead)),
                listOf(Outcome.Fails(kotlinx.io.IOException::class, "could be reached within twice the connect timeout", withCause = true)),
                ech = true,
                connectTimeout = 1500.milliseconds,
                atLeast = 2800.milliseconds,
                waits = listOf(listOf(quicAfterUnresolved(1500.milliseconds), quic(1500.milliseconds))),
            ),
            // an endpoint that starts after one that spent its full ct has less than ct of the phase left, whatever the timers'
            // precision: every timer set from a budget is its whole milliseconds rounded up, so none fires before the
            // budget's deadline (rv-t2 MINOR-1). Either side of ct: the only endpoint, started by a hook with ct - 200 ms of
            // the phase left, ends with the phase (a late hook only leaves it less); started with the whole phase (2 x ct)
            // left, its own ct ends first, with ct of the phase still left, and the endpoint could not be reached. A start
            // just above ct is a wall-clock margin no runner keeps (a hook aiming at ct + 200 ms overslept it under a
            // quiet flake-hunt, 2026-12-18), so the rows take the widest one
            Row(
                "T2 WebTransport, reliant, two dead endpoints: the phase runs out on the second (rv-t2 MINOR-1)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Dead)),
                listOf(Outcome.Fails(io.ktor.client.network.sockets.ConnectTimeoutException::class, withCause = true, outer = true)),
                call = Call.WebTransport,
                ech = true,
                connectTimeout = 1500.milliseconds,
                atLeast = 2800.milliseconds,
                waits = listOf(listOf(quic(1500.milliseconds), quic(1500.milliseconds))),
            ),
            Row(
                "T2 WebTransport, reliant, one dead endpoint started with ct - 200 ms of the phase left: it ends with the phase (rv-t2 MINOR-1)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Dead)),
                listOf(Outcome.Fails(io.ktor.client.network.sockets.ConnectTimeoutException::class, withCause = true, outer = true)),
                call = Call.WebTransport,
                ech = true,
                connectTimeout = 1500.milliseconds,
                atLeast = 2800.milliseconds,
                engine = { _ -> recordsEndpointForTest = { _, left -> kotlinx.coroutines.delay(left - 1300.milliseconds) } },
                waits = listOf(listOf(Wait(1700.milliseconds) {}, quic(1300.milliseconds))),
            ),
            Row(
                "T2 WebTransport, reliant, one dead endpoint started with the whole phase left: its own ct ends, not the phase (rv-t2 MINOR-1)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Dead)),
                listOf(
                    Outcome.Fails(
                        kotlinx.io.IOException::class,
                        "could be reached, and all of them have an ech parameter: the WebTransport",
                    ),
                ),
                call = Call.WebTransport,
                ech = true,
                connectTimeout = 1500.milliseconds,
                atLeast = 1400.milliseconds,
                waits = listOf(listOf(quic(1500.milliseconds))),
            ),
            Row(
                "H3 H3Only, reliant, two dead endpoints: the phase runs out on the second (rv-t2 MINOR-1)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Dead)),
                listOf(Outcome.Fails(kotlinx.io.IOException::class, "could be reached within twice the connect timeout", withCause = true)),
                ech = true,
                connectTimeout = 1500.milliseconds,
                atLeast = 2800.milliseconds,
                waits = listOf(listOf(quic(1500.milliseconds), quic(1500.milliseconds))),
            ),
            Row(
                "H3 H3Only, reliant, one dead endpoint started with ct - 200 ms of the phase left: it ends with the phase (rv-t2 MINOR-1)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep.test", Ep.Dead)),
                listOf(Outcome.Fails(kotlinx.io.IOException::class, "could be reached within twice the connect timeout", withCause = true)),
                ech = true,
                connectTimeout = 1500.milliseconds,
                atLeast = 2800.milliseconds,
                engine = { _ -> recordsEndpointForTest = { _, left -> kotlinx.coroutines.delay(left - 1300.milliseconds) } },
                waits = listOf(listOf(Wait(1700.milliseconds) {}, quic(1300.milliseconds))),
            ),
            Row(
                "H3 H3Only, reliant, one dead endpoint started with the whole phase left: its own ct ends, not the phase (rv-t2 MINOR-1)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep.test", Ep.Dead)),
                listOf(
                    Outcome.Fails(
                        kotlinx.io.IOException::class,
                        "could be reached, and all of them have an ech parameter: the request",
                        withCause = true,
                    ),
                ),
                ech = true,
                connectTimeout = 1500.milliseconds,
                atLeast = 1400.milliseconds,
                waits = listOf(listOf(quic(1500.milliseconds))),
            ),
            // the other side: the last endpoint's attempt ends with the phase but fails at once (its TargetName does not
            // resolve), with half the phase left; the phase did not run out, and the endpoints could not be reached
            Row(
                "T2 WebTransport, reliant, a dead endpoint and a TargetName that does not resolve: not reached, the phase not run out",
                Http3Discovery.Auto,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.UnresolvedOnce)),
                listOf(Outcome.Fails(kotlinx.io.IOException::class, "could be reached, and all of them have an ech parameter")),
                call = Call.WebTransport,
                ech = true,
                connectTimeout = 1500.milliseconds,
                atLeast = 1400.milliseconds,
                waits = listOf(listOf(quic(1500.milliseconds))),
            ),
            Row(
                "H3 H3Only, reliant, a dead endpoint and a TargetName that does not resolve: not reached, the phase not run out",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.UnresolvedOnce)),
                listOf(
                    Outcome.Fails(
                        kotlinx.io.IOException::class,
                        "could be reached, and all of them have an ech parameter",
                        withCause = true,
                    ),
                ),
                ech = true,
                connectTimeout = 1500.milliseconds,
                atLeast = 1400.milliseconds,
                waits = listOf(listOf(quic(1500.milliseconds))),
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
                connectTimeout = 3.seconds,
                // a longer round trip over QUIC: the handshake and the rejected requests take part of the endpoint's 3 s, and
                // the fallback's TCP connection gets the rest, then the origin (3.7 s observed); with a connect timeout of its
                // own the fallback alone takes 3 s more (8 s observed). Wide apart, so a loaded host stays inside the bound
                receiveDelay = 500.milliseconds,
                within = listOf(5500.milliseconds),
            ),
            Row(
                "B1 Preferred, records 1 s late, a dead endpoint, then a live one whose answers are late: its handshake cut short by the phase's remainder marks nothing (rv-plat11 MAJOR-3)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Live)),
                listOf(Outcome.Served(null, viaRecord = false)),
                records = Records.Slow,
                connectTimeout = 1500.milliseconds,
                cut = true,
                // ep2 gets the 0.5 s left, less than its handshake: a timeout under the cap (the engine's mark rule, docs/spec/endpoint-selection.md)
                unmarked = listOf("ep2.test"),
                marked = mapOf("ep1.test" to 0),
                waits = listOf(listOf(records(1.seconds), quic(1500.milliseconds), quic(500.milliseconds, then = { network!!.heal() }))),
            ),
            Row(
                "B1 H3Only, records 1 s late, a dead endpoint, then a live one whose answers are late: its handshake cut short by the phase's remainder marks nothing (rv-plat11 MAJOR-3)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false)),
                records = Records.Slow,
                connectTimeout = 1500.milliseconds,
                cut = true,
                // ep2 gets the 0.5 s left, less than its handshake: a timeout under the cap (the engine's mark rule, docs/spec/endpoint-selection.md)
                unmarked = listOf("ep2.test"),
                marked = mapOf("ep1.test" to 0),
                waits = listOf(listOf(records(1.seconds), quic(1500.milliseconds), quic(500.milliseconds, then = { network!!.heal() }))),
            ),
            Row(
                "B1 Auto, ep2 dual, records 1 s late, a dead endpoint, then a live one whose answers are late: its handshake cut short by the phase's remainder marks nothing (rv-plat11 MAJOR-3)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Live, listOf("h3", "h2"), quicOnly = false)),
                listOf(Outcome.Served(null)),
                records = Records.Slow,
                connectTimeout = 1500.milliseconds,
                cut = true,
                // ep2 gets the 0.5 s left, less than its handshake: a timeout under the cap (the engine's mark rule, docs/spec/endpoint-selection.md); TCP wins
                // the race, and the lost QUIC side settles after the call; a host that takes the 0.5 s for the TCP side too is the next row
                settleRaceLoser = true,
                unmarked = listOf("ep2.test"),
                marked = mapOf("ep1.test" to 0),
                // after the call, what the lost QUIC side has left
                waits = listOf(listOf(records(1.seconds), quic(1500.milliseconds), headStart()), listOf(Wait(490.milliseconds) {})),
                servedWith = 490.milliseconds,
            ),
            Row(
                "B1 Auto, ep2 dual, records 1 s late, a dead endpoint, then one whose answers are late and whose TCP never completes TLS: both sides cut short by the phase's remainder, the origin, no mark",
                Http3Discovery.Auto,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.RejectsTcpHolds, listOf("h3", "h2"), quicOnly = false)),
                listOf(Outcome.Served(null, viaRecord = false)),
                records = Records.Slow,
                connectTimeout = 1500.milliseconds,
                cut = true,
                // no race was lost, so nothing settles after the call: the marks stand when it ends
                settleRaceLoser = true,
                unmarked = listOf("ep2.test"),
                marked = mapOf("ep1.test" to 0),
                waits = listOf(listOf(records(1.seconds), quic(1500.milliseconds), headStart(), tcp(490.milliseconds))),
            ),
            // a call that joins another's setup sets up one of its own only after a shorter budget ran out, and only with what
            // its own has left: no setup outlasts ct, and a dead address gets one setup per window (rv-plat12 MAJOR-2)
            Row(
                "H3 H3Only, two calls 300 ms apart to an origin nothing answers: the later joins the earlier's setup, and each fails within its connect timeout (rv-plat12 MAJOR-2)",
                Http3Discovery.H3Only,
                emptyList(),
                listOf(Outcome.Fails(io.ktor.client.network.sockets.ConnectTimeoutException::class)),
                calls = 2,
                parallel = true,
                stagger = 300.milliseconds,
                records = Records.Off,
                originSilent = true,
                connectTimeout = 1500.milliseconds,
                // call 2 ends with call 1's setup, 1.2 s after it joined; one that set up its own would wait 1.5 s more
                waits =
                    listOf(
                        listOf(
                            Wait(300.milliseconds, pass = Duration.ZERO) {}, // call 2's start
                            Wait(1500.milliseconds, pass = 300.milliseconds) { setUp() },
                            Wait(1200.milliseconds) { joined(1) },
                        ),
                    ),
            ),
            Row(
                "R1 Preferred, the engine's connect timeout 800 ms, the call's 3 s, records 1 s late: the lookup lives past the engine's timeout and the record serves (rv-plat12 m-A)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = true)),
                records = Records.Slow,
                connectTimeout = 800.milliseconds,
                callConnectTimeout = 3.seconds,
                waits = listOf(listOf(records(1.seconds))),
            ),
            Row(
                "RR Auto, an HTTP/2 endpoint that refuses every stream: after the pool's repeats, the next endpoint, as over HTTP/3 (rv-plat12 m-E)",
                Http3Discovery.Auto,
                listOf(Endpoint("refuse.test", Ep.RefusesH2Streams, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(null, viaRecord = true)),
                // three refused streams at refuse.test (the request and the pool's two repeats), then ep.test
                sends = 4,
            ),
            Row(
                "RR Auto, a POST and an HTTP/2 endpoint that refuses every stream: not processed, so the next endpoint too (rv-plat12 m-E)",
                Http3Discovery.Auto,
                listOf(Endpoint("refuse.test", Ep.RefusesH2Streams, listOf("h2"), quicOnly = false), Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(null, viaRecord = true)),
                call = Call.Post,
                sends = 4,
            ),
            Row(
                "LC Auto, a QUIC-only endpoint that takes the GET and crashes, then an HTTP/2 one that refuses it: the retry events number the call's attempts, not each layer's (rv-plat12 n3)",
                Http3Discovery.Auto,
                listOf(
                    Endpoint("crash.test", Ep.Crashes),
                    Endpoint("refuse.test", Ep.RefusesH2Streams, listOf("h2"), quicOnly = false),
                    Endpoint("ep.test", Ep.Live),
                ),
                listOf(Outcome.Served(null, viaRecord = true)),
                // the engine's repeat after the crash (2), then the HTTP/2 pool's two repeats (3, 4)
                retryAttempts = listOf(2, 3, 4),
                sends = 5,
            ),
            // a 421 from an Alt-Svc alternative whose TCP side is the origin's: the request goes to the origin (RFC 7838
            // section 6), with records looked up as without (rv-plat12 MAJOR-3)
            Row(
                "A7 Auto, records with no endpoint and a cached Alt-Svc alternative that answers 421: the origin over TCP serves (rv-plat12 MAJOR-3)",
                Http3Discovery.Auto,
                emptyList(),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0, viaRecord = false)),
                misdirectingAltSvc = {},
                // the alternative's 421 and the origin's answer
                sends = 2,
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "A7 Auto, no records, a cached Alt-Svc alternative that answers 421: the origin over TCP serves (rv-plat12 probe misdirectedAltWithoutRecords)",
                Http3Discovery.Auto,
                emptyList(),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0, viaRecord = false)),
                records = Records.Off,
                misdirectingAltSvc = {},
                sends = 2,
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "A7 Auto, no records, a cached Alt-Svc alternative that answers 421 and a store that cannot be changed: the origin over TCP serves",
                Http3Discovery.Auto,
                emptyList(),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0, viaRecord = false)),
                records = Records.Off,
                misdirectingAltSvc = {},
                sends = 2,
                engine = { _ ->
                    http3 {
                        expert { raceHeadStart = RaceHeadStart.NoRace }
                        altSvcStore = unchangeable(altSvcStore)
                    }
                },
            ),
            Row(
                "A7 Auto, records with no endpoint, a cached Alt-Svc alternative that answers 421 and a store that cannot be changed: the origin over TCP serves",
                Http3Discovery.Auto,
                emptyList(),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0, viaRecord = false)),
                misdirectingAltSvc = {},
                sends = 2,
                engine = { _ ->
                    http3 {
                        expert { raceHeadStart = RaceHeadStart.NoRace }
                        altSvcStore = unchangeable(altSvcStore)
                    }
                },
            ),
            Row(
                "A3 Auto, reliant, a cached Alt-Svc alternative that answers 421 with a record's TCP endpoint as its TCP side: that endpoint serves",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Live, listOf("h2"), quicOnly = false)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0, viaRecord = true)),
                misdirectingAltSvc = {},
                altSvcKept = false,
                sends = 2,
                ech = true,
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "A7 Auto, a cached Alt-Svc alternative that answers 421 with a record's TCP endpoint as its TCP side: that endpoint serves",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Live, listOf("h2"), quicOnly = false)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0, viaRecord = true)),
                misdirectingAltSvc = {},
                altSvcKept = false,
                sends = 2,
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "A7 Auto, a cached Alt-Svc alternative marked broken and a dual endpoint that works: the endpoint serves over HTTP/3",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Live, listOf("h3", "h2"), quicOnly = false)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0)),
                misdirectingAltSvc = {},
                altSvcMarked = true,
                altSvcKept = true,
                sends = 1,
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "A7 Auto, a cached Alt-Svc alternative marked broken and a QUIC-only endpoint that works: the endpoint serves over HTTP/3",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Live, quicOnly = true)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = true)),
                misdirectingAltSvc = {},
                altSvcMarked = true,
                altSvcKept = true,
                sends = 1,
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "A3 Auto, reliant, a cached Alt-Svc alternative marked broken and a dual endpoint that works: the endpoint serves over HTTP/3",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Live, listOf("h3", "h2"), quicOnly = false)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0)),
                misdirectingAltSvc = {},
                altSvcMarked = true,
                ech = true,
                sends = 1,
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "A7 Auto, a cached Alt-Svc alternative marked broken and an endpoint that cannot be reached: the origin serves, and the reason is the mark",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.UnresolvedOnce, listOf("h3", "h2"), quicOnly = false)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0, viaRecord = false, reason = ProtocolReason.BrokenAlternative)),
                misdirectingAltSvc = {},
                altSvcMarked = true,
                sends = 1,
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            // RFC 7838 section 6 holds for the answer to an Extended CONNECT too: a WebSocket's 421 from the alternative removes it
            Row(
                "A5 WebSocket, no records, a cached Alt-Svc alternative that answers the CONNECT with 421: the origin over TCP serves, the alternative goes",
                Http3Discovery.Auto,
                emptyList(),
                listOf(
                    Outcome.Served(HttpProtocolVersion.HTTP_3_0),
                    Outcome.Served(null, viaRecord = false, fallback = FallbackReason.MisdirectedRequest),
                ),
                sequence = listOf(Call.Get, Call.WebSocket),
                records = Records.Off,
                misdirectingAltSvc = {},
                misdirectsConnectsOnly = true,
                altSvcKept = false,
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "A5 WebSocket, records with a TCP endpoint, a cached Alt-Svc alternative that answers the CONNECT with 421: the alternative goes",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Live, listOf("h2"), quicOnly = false)),
                listOf(
                    Outcome.Served(HttpProtocolVersion.HTTP_3_0),
                    Outcome.Served(null, viaRecord = false, fallback = FallbackReason.MisdirectedRequest),
                ),
                sequence = listOf(Call.Get, Call.WebSocket),
                misdirectingAltSvc = {},
                misdirectsConnectsOnly = true,
                altSvcKept = false,
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "A5 WebSocket, reliant, a cached Alt-Svc alternative over QUIC alone that answers the CONNECT with 421: the endpoint serves, the alternative goes",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = true)),
                call = Call.WebSocket,
                ech = true,
                misdirectingAltSvc = {},
                misdirectsConnectsOnly = true,
                altSvcKept = false,
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            // the 421 of another server of the call is not the alternative's
            Row(
                "A5 WebSocket, reliant, pooled connections to an endpoint that answers the CONNECT with 421 and to a marked Alt-Svc alternative that works: that serves and stays",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.MisdirectsConnects, listOf("h3", "h2"), quicOnly = false)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0)),
                sequence = listOf(Call.Get, Call.Get, Call.WebSocket),
                ech = true,
                workingAltSvc = true,
                altSvcMarked = true,
                altSvcMarkedAt = 1,
                altSvcKept = true,
                // a GET at the alternative, then one and the CONNECT at the endpoint (the alternative's CONNECT is not counted)
                sends = 3,
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "A5 WebSocket, reliant, pooled connections to an endpoint and to a marked Alt-Svc alternative that both answer the CONNECT with 421: the alternative goes",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.MisdirectsConnects, listOf("h3", "h2"), quicOnly = false)),
                listOf(
                    Outcome.Served(HttpProtocolVersion.HTTP_3_0),
                    Outcome.Served(HttpProtocolVersion.HTTP_3_0),
                    Outcome.Fails(Http3Exception.ConnectRejected::class),
                ),
                sequence = listOf(Call.Get, Call.Get, Call.WebSocket),
                ech = true,
                misdirectingAltSvc = {},
                misdirectsConnectsOnly = true,
                altSvcMarked = true,
                altSvcMarkedAt = 1,
                altSvcKept = false,
                sends = 4,
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            // a mark says HTTP/3 failed where another path worked: an endpoint whose two setups failed is marked once a later
            // attempt or the origin served the call, not when nothing did (this device's network may be down), and not for a
            // name that gave no address
            Row(
                "A2 Auto, a dead dual endpoint and a dead origin: no mark",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Dead, listOf("h3", "h2"), quicOnly = false)),
                listOf(Outcome.Fails(Throwable::class)),
                originDead = true,
                connectTimeout = 500.milliseconds,
                unmarked = listOf("ep.test"),
            ),
            Row(
                "A2 Auto, a dual endpoint whose TargetName does not resolve: the origin serves, no mark",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.UnresolvedOnce, listOf("h3", "h2"), quicOnly = false)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0, viaRecord = false)),
                unmarked = listOf("ep.test"),
            ),
            Row(
                "A2 Auto, a dead dual endpoint: the origin serves, one mark for both calls",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Dead, listOf("h3", "h2"), quicOnly = false)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0, viaRecord = false)),
                connectTimeout = 1500.milliseconds,
                calls = 2,
                marked = mapOf("ep.test" to 0),
                waits = listOf(listOf(headStart(), tcp(1490.milliseconds))),
            ),
            Row(
                "A2 Auto, a dead dual endpoint and one that works: the second serves, the first is marked",
                Http3Discovery.Auto,
                listOf(
                    Endpoint("ep1.test", Ep.Dead, listOf("h3", "h2"), quicOnly = false),
                    Endpoint("ep2.test", Ep.Live, listOf("h3", "h2"), quicOnly = false),
                ),
                listOf(Outcome.Served(null)),
                connectTimeout = 1500.milliseconds,
                marked = mapOf("ep1.test" to 0),
                unmarked = listOf("ep2.test"),
                waits = listOf(listOf(headStart(), tcp(1490.milliseconds))),
            ),
            Row(
                "A3 Auto, reliant, a cached Alt-Svc alternative whose 421 comes after the records phase: no endpoint is tried, and the phase's timeout is the cause (rv-plat12 o_lastfail)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Live)),
                // the call's IOException carries the phase's connect timeout as its cause, not null
                listOf(Outcome.Fails(io.ktor.client.network.sockets.ConnectTimeoutException::class)),
                // the alternative's 421 alone: the phase is spent when it comes
                sends = 1,
                ech = true,
                misdirectingAltSvc = {
                    late421.send(Unit)
                    lateAnswer.receive()
                },
                connectTimeout = 1500.milliseconds,
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
                // the alternative has the request, whose socket timeout is the only timer, while the phase's 3 s pass
                waits = listOf(listOf(Wait(10.seconds, pass = 3.seconds, then = { lateAnswer.send(Unit) }) { late421.receive() })),
            ),
            // MAJOR-1: at most one automatic repeat of a request that went out (RFC 9110 section 9.2.2)
            Row(
                "LC Preferred, a dual endpoint whose QUIC takes the GET and crashes, then its TCP side's pooled HTTP/1.1 connection that the server closed under the repeat: no stale-connection retry after the call's repeat (rv-plat12 MAJOR-1)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep1.test", Ep.CrashesTcpPoisonable, quicOnly = false)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_1_1), Outcome.Fails(kotlinx.io.IOException::class)),
                // call 1: the crash and the fallback (2); call 2: the crash and the repeat on the pooled connection (2)
                sends = 4,
                before = { engine, i -> if (i == 1) poisonForTcp!!(engine) },
                engine = { _ ->
                    http2 { enabled = false }
                    http3 { expert { raceHeadStart = RaceHeadStart.NoRace } }
                },
            ),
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
                // the repeat counts and is reported; the endpoint whose connection failed with an error is marked (as HS)
                attempts = 2,
                retryEvents = 1,
                marked = mapOf("ep1.test" to 0),
            ),
            Row(
                "LC Preferred, the repeat used at a QUIC-only endpoint, then a dual one that drops the GET over HTTP/3: no fallback to its TCP side (rv-plat11 MAJOR-1)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep1.test", Ep.Crashes), Endpoint("ep2.test", Ep.CrashesTcpForward, listOf("h3", "h2"), quicOnly = false)),
                listOf(Outcome.Fails(io.kuicksilver.http3.Http3Exception::class)),
                // HTTP/3 first at the dual endpoint, so its GET goes out there before any TCP
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
                sends = 2,
            ),
            Row(
                "LC Preferred, the repeat used by a dual endpoint's fallback that cannot connect, then a QUIC-only one that drops the GET: no second repeat (rv-plat11 MAJOR-1)",
                Http3Discovery.Preferred,
                listOf(
                    // its TCP port has no listener: the fallback's connection is refused, so the next endpoint is tried
                    Endpoint("ep1.test", Ep.Crashes, listOf("h3", "h2"), quicOnly = false),
                    Endpoint("ep2.test", Ep.Crashes),
                    Endpoint("ep3.test", Ep.Live),
                ),
                listOf(Outcome.Fails(io.kuicksilver.http3.Http3Exception::class)),
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
                sends = 2,
            ),
            Row(
                "LC H3Only, a GET that used its repeat and failed, run again by HttpRequestRetry: that execute has a repeat of its own (rv-plat11 MAJOR-1)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep1.test", Ep.Crashes), Endpoint("ep2.test", Ep.CrashesOnce)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = true)),
                retries = 1,
                // the first execute: ep1, its repeat at ep2, which drops it too; the second: ep1 again, its repeat served
                sends = 4,
            ),
            Row(
                "R1 a lookup that never answers, not protected: the origin within its connect timeout",
                Http3Discovery.Preferred,
                emptyList(),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false)),
                records = Records.Stall,
                connectTimeout = 2.seconds,
                // the resolution waits up to the connect timeout (ECH from the records), then the origin
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
                waits = listOf(listOf(records(2.seconds))),
            ),
            Row(
                "R1 H3Only, the engine's connect timeout 6 s and the call's 1 s, a lookup that never answers: the resolution waits the call's (rv-plat11 MAJOR-2)",
                Http3Discovery.H3Only,
                emptyList(),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false)),
                records = Records.Stall,
                connectTimeout = 6.seconds,
                callConnectTimeout = 1.seconds,
                // the resolution within the call's 1 s, then the origin: about 1 s (1.03 s observed); with the phase's 2 s
                // left instead of one wait's ct, about 2 s; with the engine's 6 s, 6 s
                waits = listOf(listOf(records(1.seconds))),
            ),
            // the address lookup beside the records' has the same timeout: two timers for one wait (ONE_AND_LOOKUP)
            run {
                val answers = Job()
                Row(
                    "R1 H3Only, the engine's connect timeout 6 s and the call's 1 s, records that never answer and addresses that come after 1 s: the resolution waits the call's",
                    Http3Discovery.H3Only,
                    emptyList(),
                    listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false)),
                    records = Records.Stall,
                    originLookup = answers,
                    connectTimeout = 6.seconds,
                    callConnectTimeout = 1.seconds,
                    waits = listOf(listOf(records(1.seconds, then = { answers.complete() }))),
                )
            },
            Row(
                "H3 H3Only, reliant, three dead endpoints, the engine's connect timeout 6 s and the call's 1 s: the call fails after 2 x the call's (rv-plat11 probe deadEndpointsUnderHttpTimeout)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep1.test", Ep.Dead), Endpoint("ep2.test", Ep.Dead), Endpoint("ep3.test", Ep.Dead)),
                listOf(Outcome.Fails(kotlinx.io.IOException::class, "could be reached within twice the connect timeout", withCause = true)),
                ech = true,
                connectTimeout = 6.seconds,
                callConnectTimeout = 1.seconds,
                // 2 x 1 s (2.03 s observed by the probe); the engine's 6 s would be 12 s
                atLeast = 1800.milliseconds,
                waits = listOf(listOf(quic(1.seconds), quic(1.seconds))),
            ),
            Row(
                "R2 a protected lookup that fails abandons the call",
                Http3Discovery.Preferred,
                emptyList(),
                listOf(Outcome.Fails(kotlinx.io.IOException::class, "RFC 9460 section 3.1")),
                records = Records.SecureFails,
            ),
            Row(
                "R2 WebTransport, a protected lookup that fails abandons the session (rv-plat11 m-E)",
                Http3Discovery.Auto,
                emptyList(),
                listOf(Outcome.Fails(kotlinx.io.IOException::class, "RFC 9460 section 3.1")),
                call = Call.WebTransport,
                records = Records.SecureFails,
            ),
            // rv-plat11 m-E: the rows of the table that had no row here
            Row(
                "A1 Auto, no records: TCP to the origin, which advertises HTTP/3; the next call goes there (rv-plat11 m-E)",
                Http3Discovery.Auto,
                emptyList(),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0), Outcome.Served(HttpProtocolVersion.HTTP_3_0)),
                records = Records.Off,
                calls = 2,
                // the alternative first, TCP only once it failed: on loopback TCP would win the race of an unconfirmed QUIC
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "A2 Auto, a dead QUIC-only endpoint, 3 calls: TCP to the origin, the endpoint marked and skipped (rv-plat11 m-E)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Dead)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0, viaRecord = false)),
                calls = 3,
                marked = mapOf("ep.test" to 0),
                // one lookup per call: the test's source has no cache
                queries = 3,
                waits = listOf(listOf(quic(3.seconds))),
            ),
            Row(
                "A3 Auto, reliant, a dead endpoint: no origin, the failure names section 5.1 (rv-plat11 m-E)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Dead)),
                listOf(Outcome.Fails(kotlinx.io.IOException::class, "RFC 9848 section 5.1", withCause = true)),
                ech = true,
                connectTimeout = 1500.milliseconds,
                waits = listOf(listOf(quic(1500.milliseconds))),
            ),
            Row(
                "A3 Preferred, reliant, a dead endpoint: no origin, the failure names section 5.1 (rv-plat11 m-E)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep.test", Ep.Dead)),
                listOf(Outcome.Fails(kotlinx.io.IOException::class, "RFC 9848 section 5.1", withCause = true)),
                ech = true,
                connectTimeout = 1500.milliseconds,
                waits = listOf(listOf(quic(1500.milliseconds))),
            ),
            Row(
                "A5 H3Only, the kill switch: UnsupportedOperationException, no records asked for (rv-plat11 m-E)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Fails(UnsupportedOperationException::class)),
                queries = 0,
                engine = { _ -> http3 { allowed = { false } } },
            ),
            Row(
                "A5 H3Only, an http URL: UnsupportedOperationException (rv-plat11 m-E)",
                Http3Discovery.H3Only,
                emptyList(),
                listOf(Outcome.Fails(UnsupportedOperationException::class)),
                records = Records.Off,
                target = { port -> "http://server.test:$port/" },
            ),
            Row(
                "A5 H3Only through a TCP proxy: UnsupportedOperationException (rv-plat11 gap 1)",
                Http3Discovery.H3Only,
                emptyList(),
                listOf(Outcome.Fails(UnsupportedOperationException::class)),
                records = Records.Off,
                proxy = true,
            ),
            Row(
                "A5 WebTransport, the kill switch: UnsupportedOperationException (rv-plat11 gap 3)",
                Http3Discovery.Auto,
                emptyList(),
                listOf(Outcome.Fails(UnsupportedOperationException::class)),
                call = Call.WebTransport,
                records = Records.Off,
                engine = { _ -> http3 { allowed = { false } } },
            ),
            run {
                val on = AtomicInt(1)
                Row(
                    "A4 Preferred, the kill switch turned on between two calls: the second goes over TCP (rv-plat11 gap 3)",
                    Http3Discovery.Preferred,
                    emptyList(),
                    listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0), Outcome.Served(HttpProtocolVersion.HTTP_2_0)),
                    records = Records.Off,
                    before = { _, i -> if (i == 1) on.store(0) },
                    engine = { _ ->
                        http3 {
                            allowed = { on.load() == 1 }
                            expert { raceHeadStart = RaceHeadStart.NoRace }
                        }
                    },
                )
            },
            Row(
                "P1 Preferred, no records: HTTP/3 to the origin (rv-plat11 m-E)",
                Http3Discovery.Preferred,
                emptyList(),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false)),
                records = Records.Off,
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "H1 H3Only, no records: HTTP/3 to the origin (rv-plat11 m-E)",
                Http3Discovery.H3Only,
                emptyList(),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false)),
                records = Records.Off,
            ),
            Row(
                "W1 Auto WebSocket, no records: HTTP/1.1 Upgrade to the origin (rv-plat11 m-E)",
                Http3Discovery.Auto,
                emptyList(),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_1_1)),
                call = Call.WebSocket,
                records = Records.Off,
            ),
            Row(
                "W3 H3Only WebSocket, no records, an origin whose SETTINGS do not allow Extended CONNECT: the call fails (rv-plat11 gap 9)",
                Http3Discovery.H3Only,
                emptyList(),
                listOf(Outcome.Fails(io.kuicksilver.http3.Http3Exception.Settings::class, "SETTINGS_ENABLE_CONNECT_PROTOCOL")),
                call = Call.WebSocket,
                records = Records.Off,
                originExtendedConnect = false,
            ),
            Row(
                "T1 WebTransport, no records: the origin (rv-plat11 m-E)",
                Http3Discovery.Auto,
                emptyList(),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0)),
                call = Call.WebTransport,
                records = Records.Off,
            ),
            Row(
                "T3 a request, a WebTransport session and a request to the same origin: each served (rv-plat11 gap 10)",
                Http3Discovery.Preferred,
                emptyList(),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0)),
                sequence = listOf(Call.Get, Call.WebTransport, Call.Get),
                records = Records.Off,
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "R3 an http URL with records for its https one: a 307 there, then served (rv-plat11 m-E)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0)),
                target = { port -> "http://server.test:$port/" },
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            run {
                val net = AtomicInt(0)
                Row(
                    "N1 Preferred, the network changes between calls: the mark of the old one is gone, the endpoint tried again (rv-plat11 m-E)",
                    Http3Discovery.Preferred,
                    listOf(Endpoint("ep.test", Ep.DeadOnce)),
                    listOf(
                        Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false),
                        Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = true),
                    ),
                    connectTimeout = 1500.milliseconds,
                    before = { _, i -> if (i == 1) net.store(1) },
                    unmarked = listOf("ep.test"),
                    engine = { _ ->
                        network { networkId = { "net${net.load()}" } }
                        http3 { expert { raceHeadStart = RaceHeadStart.NoRace } }
                    },
                    waits = listOf(listOf(quic(1500.milliseconds))),
                )
            },
            // rv-plat11: the table's gaps
            Row(
                "X1 Auto through a TCP proxy: TCP through it, no records asked for (rv-plat11 gap 1)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0, viaRecord = false)),
                proxy = true,
                queries = 0,
            ),
            Row(
                "X1 Auto through a TCP proxy that takes names, records from a private resolver: SVCB resolution, the endpoint's TargetName and port to the proxy, no A or AAAA lookups of our own (RFC 9460 section 3.2) (rv-plat13 X1)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Live, alpn = listOf("h2"), quicOnly = false)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0, viaRecord = true)),
                proxy = true,
                secureRecords = true,
                privateRecords = true,
                queries = 1,
                connectTo = "ep.test",
                ownLookups = 0,
            ),
            Row(
                "X1 the same with an endpoint whose TargetName and port differ from the origin's: the final TargetName and port to the proxy (RFC 9460 section 3.2, MUST) (rv-plat14 MINOR-4)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Live, alpn = listOf("h2"), quicOnly = false, recordPort = 8443)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0, viaRecord = true)),
                proxy = true,
                privateRecords = true,
                queries = 1,
                connectTo = "ep.test",
                connectPort = 8443,
                ownLookups = 0,
            ),
            Row(
                "X1 the same with a private resolver that is not secure (privacy alone decides), the lowest SvcPriority compatible with the client and the proxy: an h3-only endpoint is passed over, the next one goes to the proxy (RFC 9460 section 3.2) (rv-plat13 X1)",
                Http3Discovery.Auto,
                listOf(Endpoint("q.test", Ep.Live), Endpoint("ep2.test", Ep.Live, alpn = listOf("h2"), quicOnly = false)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0, viaRecord = true)),
                proxy = true,
                privateRecords = true,
                queries = 1,
                connectTo = "ep2.test",
                ownLookups = 0,
            ),
            Row(
                "X1 Auto through a TCP proxy, records from a secure resolver that is not private (DNSSEC over plain UDP, say): no records asked for, the origin's name to the proxy (RFC 9460 section 3.2, MUST disable; integrity is no privacy) (rv-plat14 MAJOR-1)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Live, alpn = listOf("h2"), quicOnly = false)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0, viaRecord = false)),
                proxy = true,
                secureRecords = true,
                queries = 0,
                connectTo = "server.test",
                ownLookups = 0,
            ),
            Row(
                "X1 Auto through a TCP proxy, records from the system resolver (not private): no records asked for, the origin's name to the proxy (RFC 9460 section 3.2, MUST disable) (rv-plat13 X1)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Live, alpn = listOf("h2"), quicOnly = false)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0, viaRecord = false)),
                proxy = true,
                queries = 0,
                connectTo = "server.test",
                ownLookups = 0,
            ),
            Row(
                "X1 WebTransport through a TCP proxy: UnsupportedOperationException (rv-plat11 gap 1)",
                Http3Discovery.Auto,
                emptyList(),
                listOf(Outcome.Fails(UnsupportedOperationException::class)),
                call = Call.WebTransport,
                records = Records.Off,
                proxy = true,
            ),
            Row(
                "X2 Preferred, an IP-literal host: no records asked for (rv-plat11 gap 2)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep.test", Ep.Live)),
                listOf(Outcome.Served(null, viaRecord = false)),
                target = { port -> "https://127.0.0.1:$port/" },
                queries = 0,
                anyQueries = 0,
            ),
            Row(
                "E1 an ECH rejection at an endpoint: the same endpoint again with the retry configurations, before the next (rv-plat11 gap 5)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep1.test", Ep.Live), Endpoint("ep2.test", Ep.Dead)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = true)),
                ech = true,
                staleEch = true,
                // the dead second endpoint would take the whole connect timeout
                within = listOf(2.seconds),
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "E1 Preferred, reliant, an endpoint whose server has no ECH keys: securely disabled, the same endpoint once more with ECH off (RFC 9849 section 6.1.6) (rv-plat12 gap E1)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep1.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = true)),
                ech = true,
                echUsed = false,
                serverWithoutEch = true,
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "A1 Auto, no records, a cached Alt-Svc alternative that takes the GET and crashes: one fallback to TCP at the origin (rv-plat12 gap P1/A1)",
                Http3Discovery.Auto,
                emptyList(),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0)),
                records = Records.Off,
                crashingAltSvc = true,
                // the alternative's crash and the origin's answer
                sends = 2,
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "A1 Auto, no records, a POST to a cached Alt-Svc alternative that takes it and crashes: not sent again (rv-plat12 gap P1/A1)",
                Http3Discovery.Auto,
                emptyList(),
                listOf(Outcome.Fails(Throwable::class)),
                call = Call.Post,
                records = Records.Off,
                crashingAltSvc = true,
                sends = 1,
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "X2 Preferred, a localhost name: no records asked for (RFC 6761 section 6.3) (rv-plat12 gap X2)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep.test", Ep.Live)),
                // the test certificate does not name localhost: the call fails its verification, after no lookup
                listOf(Outcome.Fails(io.kuicksilver.tls.TlsException::class)),
                target = { port -> "https://localhost:$port/" },
                anyQueries = 0,
            ),
            Row(
                "C1 an endpoint whose mandatory names a key this client does not know: left out, the origin (rv-plat11 gap 7)",
                Http3Discovery.Preferred,
                listOf(Endpoint("ep.test", Ep.Live, unknownMandatory = true)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = false)),
                queries = 1,
                engine = { _ -> http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
            ),
            Row(
                "C2 H3Only, an endpoint named as the origin, at its port: the origin's own key, one connection for both (rv-plat11 gap 8)",
                Http3Discovery.H3Only,
                listOf(Endpoint("server.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = true)),
                calls = 2,
                quicConnections = 1,
            ),
            Row(
                "G1 H3Only, a pooled connection that got GOAWAY: the next call opens a new one to the endpoint (rv-plat11 gap 11)",
                Http3Discovery.H3Only,
                listOf(Endpoint("ep.test", Ep.ServesThenGoAway)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = true)),
                calls = 2,
                sends = 2,
                // the GOAWAY goes out once the first call is done, and the second call starts once the client has it,
                // whatever the machine's speed: one sent before it is a request the server may process (RFC 9114 section
                // 5.2, below its final GOAWAY's id), which this server holds unanswered, so the call would wait out its
                // socket timeout (linux-native-arm64, 2026-12-18)
                before = { engine, i ->
                    if (i == 1) {
                        val pooled = engine.h3.connectionsForTest()
                        assertEquals(1, pooled.size, "the first call's connection, pooled")
                        goAwayNow!!.complete(Unit)
                        withTimeout(10.seconds) { pooled.single().goAwayReceived.first { it != null } }
                    }
                },
            ),
            Row(
                "G2 H3Only, a pooled connection whose UDP socket is gone: the next call opens a new one to the endpoint",
                Http3Discovery.H3Only,
                listOf(Endpoint("server.test", Ep.Live)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_3_0, viaRecord = true)),
                calls = 2,
                quicConnections = 1, // the new one: the first ended with its socket (before)
                engine = { http3 { endpointIoForTest = { local -> TakenIo(DatagramIo.open(local)).also { rowSocket = it } } } },
                before = { engine, i ->
                    if (i == 1) {
                        val pooled = engine.h3.connectionsForTest().single()
                        rowSocket!!.take()
                        withTimeout(10.seconds) { pooled.closed.await() }
                    }
                },
            ),
            Row(
                "A7 Auto, a dead QUIC-only endpoint and a cached Alt-Svc on the origin's name: the alternative is the endpoint (section 9.3), its TCP side the origin's, which is tried again with a connect timeout of its own (rv-plat11 gap 12)",
                Http3Discovery.Auto,
                listOf(Endpoint("ep.test", Ep.Dead)),
                listOf(Outcome.Served(HttpProtocolVersion.HTTP_2_0, viaRecord = false)),
                // the alternative's HTTP/3 (without a head start) spends the attempt's 3 s, its TCP side gets nothing; then the
                // origin over TCP, and the endpoint not again: about 3 s, not 6 s. Before, the call failed with a 1 ms timeout
                engine = { port ->
                    http3 {
                        altSvcStore =
                            InMemoryAltSvcStore().apply {
                                val expires =
                                    kotlin.time.Clock.System
                                        .now()
                                        .toEpochMilliseconds() + 3_600_000
                                put("https://server.test:$port", listOf(AltSvcEntry("h3", null, port, expires, false)))
                            }
                        expert { raceHeadStart = RaceHeadStart.NoRace }
                    }
                },
                tcpTakes = 1.milliseconds,
                waits = listOf(listOf(quic(3.seconds))),
            ),
        )

    /** Expires the mark of the running row's [Ep.CrashesTcpPoisonable] endpoint and poisons its forwarder's connections. */
    @kotlin.concurrent.Volatile private var poisonForTcp: (suspend (KuicksilverEngine) -> Unit)? = null

    /** The latest QUIC socket of the running row's client, where the row takes it away. */
    @kotlin.concurrent.Volatile private var rowSocket: TakenIo? = null

    /** Releases the running row's [Ep.ServesThenGoAway] server to send its GOAWAY. */
    @kotlin.concurrent.Volatile private var goAwayNow: kotlinx.coroutines.CompletableDeferred<Unit>? = null

    /** The relay of the running row's [Ep.LiveRelayed] endpoint. */
    @kotlin.concurrent.Volatile private var blockedRelay: UdpRelay? = null

    /** The writer of an HTTP/2 connection takes nothing, and its preface wait ends once a request with an expectation is open. */
    private fun io.kuicksilver.ktor.client.h1.H1Pool.endsThePrefaceWaitWithTheHeadQueued() {
        val connection = kotlinx.coroutines.CompletableDeferred<io.kuicksilver.http2.runtime.H2ClientConnection>()
        afterH2StartForTest = { client, _ ->
            client.writerPassForTest = { kotlinx.coroutines.awaitCancellation() }
            connection.complete(client)
        }
        h2.continueWaitForTest = { stream ->
            connection.await().endPrefaceWaitForTest()
            stream.awaitAnswer(20_000) // ends with the stream
        }
    }

    /** The running row's [Call.LateStreamedPut] went on to `ep.test`. */
    @kotlin.concurrent.Volatile private var nextLookedUp: CompletableDeferred<Unit>? = null

    /** The content of the running row's [Call.WrittenPost] or [Call.StreamedPut] was asked for. */
    @kotlin.concurrent.Volatile private var contentStarts: kotlinx.coroutines.CompletableDeferred<Unit>? = null

    /** The running row's [Ep.NoH2Preface] server has the request. */
    @kotlin.concurrent.Volatile private var requestArrives: kotlinx.coroutines.CompletableDeferred<Unit>? = null

    /**
     * A request's own wait for the HTTP/2 preface ends, as with its connect budget, while the connection's goes on: once the
     * server has the request ([headSent]), or with a writer that takes nothing, once the request's content was asked for
     * ([contentStarted]) or at once.
     */
    private fun io.kuicksilver.ktor.client.h1.H1Pool.endsTheCallsPrefaceWait(
        headSent: Boolean,
        contentStarted: Boolean = false,
    ) {
        val content = kotlinx.coroutines.CompletableDeferred<Unit>().also { contentStarts = it }
        val arrival = kotlinx.coroutines.CompletableDeferred<Unit>().also { requestArrives = it }
        afterH2StartForTest = { client, _ ->
            if (!headSent) client.writerPassForTest = { kotlinx.coroutines.awaitCancellation() }
            // the setup took some of the budget: only then has the call a wait of its own, shorter than the connection's
            val now = TimeSource.Monotonic.markNow()
            while (now.elapsedNow() < 2.milliseconds) kotlinx.coroutines.yield()
        }
        h2.continueWaitForTest = { it.awaitAnswer(20_000) } // ends with the stream
        h2.prefaceWaitForTest = {
            if (headSent) arrival.await()
            if (contentStarted) content.await()
        }
    }

    /**
     * The first HTTP/2 connection is lost once a request has its stream reserved there and before the stream opens, so the
     * pool repeats the request (RFC 9113 section 8.7). Then [atRepeat] meets each later connection as it started, before
     * anything is reserved on it, or [dialAgain] each later dial. Without [loseFirst] the first connection serves on.
     */
    private fun io.kuicksilver.ktor.client.h1.H1Pool.lostBeforeItsStream(
        atRepeat: (io.kuicksilver.http2.runtime.H2ClientConnection) -> Unit = {},
        dialAgain: () -> Unit = {},
        loseFirst: Boolean = true,
    ) {
        val started =
            kotlin.concurrent.atomics
                .AtomicReference(emptyList<io.kuicksilver.http2.runtime.H2ClientConnection>())
        val dials = AtomicInt(0)
        beforeDialForTest = { if (dials.incrementAndFetch() > 1) dialAgain() }
        afterH2StartForTest = { client, _ ->
            started.update { it + client }
            if (started.load().size > 1) {
                atRepeat(client)
                client.awaitClosed()
            }
        }
        obtainedForTest = {
            started.load().singleOrNull()?.takeIf { loseFirst && it.isUsable }?.let {
                it.abort(kotlinx.io.IOException("connection reset (the test)"))
                it.awaitClosed()
            }
        }
    }

    /**
     * A TCP twin another socket holds (as on the Windows CI, 2026-12-18): [withTcpTwin] pairs again, and the server of the
     * pair that did not bind is closed (the leak sentinel checks it). The first pair's TCP port is taken by a listener of
     * ours, or was already taken elsewhere; either way that pair fails and a later one binds both on one number.
     */
    @Test fun negative_aTakenTcpTwinGetsAnotherPair() {
        if (!quicServerExpected) return skipTest("no QUIC server is declared for this platform (quicServerExpected)")
        clientTest {
            val selector = engineSelector(Dispatchers.IO)
            var held: io.ktor.network.sockets.ServerSocket? = null
            val tried = ArrayList<Int>()
            try {
                val (q, tcp) =
                    withTcpTwin(selector) { p ->
                        val q = quicServer("h3", port = p)
                        if (tried.isEmpty()) held = runCatching { tcpOn(selector, q.localAddress.port).first }.getOrNull()
                        tried += q.localAddress.port
                        q to q.localAddress.port
                    }
                try {
                    val port = q.localAddress.port
                    assertEquals(port, (tcp.localAddress as io.ktor.network.sockets.InetSocketAddress).port, "one number")
                    assertTrue(tried.size >= 2 && tried.first() != port, "a pair past the taken twin: tried $tried, bound $port")
                } finally {
                    tcp.close()
                    q.close()
                }
            } finally {
                held?.close()
                selector.close()
            }
        }
    }

    /** Every row of [plan]; a row that fails names itself. */
    @Test fun everyRowOfThePlan() {
        // a declared switch per platform, not a probe: where it is true a server that does not come up fails the test
        if (!quicServerExpected) return skipTest("no QUIC server is declared for this platform (quicServerExpected)")
        val failed = ArrayList<String>()
        for (row in plan) {
            try {
                if (row.waits == null) clientTest { runRow(row, null) } else steppedTest { runRow(row, Steps(this)) }
            } catch (e: AssertionError) {
                failed += "${row.id}: ${e.message}"
            }
        }
        if (failed.isNotEmpty()) fail("${failed.size} row(s) of the plan failed:\n" + failed.joinToString("\n"))
    }

    /** One row; with [steps] on the test's clock, through [Row.waits]. */
    private suspend fun runRow(
        row: Row,
        steps: Steps?,
    ) {
        val names = Names()
        val keys = if (row.ech && !row.serverWithoutEch) EchServerKeys(listOf(EchKey(EchTestKeys.A))) else null
        // every request a server took: the origin's, and the endpoints' that take one and drop it
        val sends = AtomicInt(0)
        // the requests the servers without a preface got, and the client's HTTP/2 connections, in order
        val unanswered = AtomicInt(0)
        val h2Started =
            kotlin.concurrent.atomics
                .AtomicReference(emptyList<io.kuicksilver.http2.runtime.H2ClientConnection>())
        val kindsOfCalls = row.sequence ?: listOf(row.call)
        val (origin, port) =
            echServer(
                keys,
                names,
                sends,
                webSocket = Call.WebSocket in kindsOfCalls,
                overHttp3 = row.originExtendedConnect,
                webTransport = Call.WebTransport in kindsOfCalls,
                earlyData = row.earlyData,
                altSvc = row.altSvcKept == null,
            )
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
                            val selector = engineSelector(Dispatchers.IO)
                            val (q, tcp) = withTcpTwin(selector) { p -> quicServer("h3", port = p).let { it to it.localAddress.port } }
                            serving.launch { rejectEveryRequest(q) }
                            // the connections it holds, closed with the row (the leak sentinel counts each accepted one)
                            val held = kotlin.concurrent.atomics.AtomicReference(emptyList<io.ktor.network.sockets.Socket>())
                            // set before the close: a connection accepted as the row closes is closed by the acceptor
                            val closed = kotlin.concurrent.atomics.AtomicBoolean(false)
                            serving.launch {
                                tcp.accept().close()
                                while (true) {
                                    val s = tcp.accept()
                                    held.update { it + s }
                                    if (closed.load()) s.close()
                                }
                            }
                            extras += {
                                closed.store(true)
                                tcp.close()
                                held.load().forEach { it.close() }
                                selector.close()
                                q.close()
                            }
                            q.localAddress.port
                        }

                        Ep.RejectsThenDrops -> {
                            val admitted = AtomicInt(0)
                            val q =
                                quicServer(
                                    "h3",
                                    ConnectionAdmission {
                                        if (admitted.fetchAndAdd(1) == 0) AdmissionDecision.Allow else AdmissionDecision.Drop
                                    },
                                )
                            serving.launch { rejectEveryRequest(q) }
                            extras += { q.close() }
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

                        Ep.TakesAndHangs -> {
                            val h = goAwayServer()
                            serving.launch {
                                coroutineScope {
                                    while (true) {
                                        val conn = acceptUnlessCancelled { h.accept() }
                                        launch {
                                            runCatching {
                                                while (true) {
                                                    conn.acceptRequest()
                                                    sends.incrementAndFetch()
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            extras += { h.close() }
                            h.localAddress.port
                        }

                        Ep.MisdirectsConnects -> {
                            val h = goAwayServer(keys, extendedConnect = true)
                            serving.launch { misdirectEvery(h, sends, connectsOnly = true) }
                            extras += { h.close() }
                            h.localAddress.port
                        }

                        Ep.Crashes -> {
                            val h = goAwayServer()
                            serving.launch { takeAndCrash(h, sends) }
                            extras += { h.close() }
                            h.localAddress.port
                        }

                        Ep.CrashesTcpForward -> {
                            val selector = engineSelector(Dispatchers.IO)
                            val (h, tcp) = withTcpTwin(selector) { p -> goAwayServer(port = p).let { it to it.localAddress.port } }
                            serving.launch { takeAndCrash(h, sends) }
                            serving.launch { forwardEvery(tcp, selector, port) }
                            extras += {
                                tcp.close()
                                selector.close()
                                h.close()
                            }
                            h.localAddress.port
                        }

                        Ep.CrashesTcpPoisonable -> {
                            val selector = engineSelector(Dispatchers.IO)
                            val (h, tcp) = withTcpTwin(selector) { p -> goAwayServer(port = p).let { it to it.localAddress.port } }
                            serving.launch { takeAndCrash(h, sends) }
                            val generation = AtomicInt(0)
                            serving.launch { forwardPoisonable(tcp, selector, port, generation, sends) }
                            val alt = "${e.name}:${h.localAddress.port}"
                            poisonForTcp = { engine ->
                                engine.expireAltSvcMarkForTest("https://server.test:$port", alt)
                                generation.incrementAndFetch()
                            }
                            extras += {
                                tcp.close()
                                selector.close()
                                h.close()
                            }
                            h.localAddress.port
                        }

                        Ep.CrashesOnce -> {
                            val h = goAwayServer()
                            serving.launch { crashOnceThenServe(h, sends) }
                            extras += { h.close() }
                            h.localAddress.port
                        }

                        Ep.ServesThenGoAway -> {
                            val h = goAwayServer()
                            val now = kotlinx.coroutines.CompletableDeferred<Unit>()
                            goAwayNow = now
                            serving.launch { serveThenGoAway(h, sends, now) }
                            extras += { h.close() }
                            h.localAddress.port
                        }

                        Ep.RefusesH2Streams -> {
                            val listening = kotlinx.coroutines.CompletableDeferred<Int>()
                            serving.launch {
                                tlsH2WithSilentUdp(alpn = listOf("h2"), onRequest = { _, r ->
                                    sends.incrementAndFetch()
                                    r.reset(io.kuicksilver.http2.Http2ErrorCode.REFUSED_STREAM)
                                }) { p, _ ->
                                    listening.complete(p)
                                    kotlinx.coroutines.awaitCancellation()
                                }
                            }
                            listening.await()
                        }

                        Ep.RequiresH11 -> {
                            val listening = kotlinx.coroutines.CompletableDeferred<Int>()
                            serving.launch {
                                tlsH2WithSilentUdp(onRequest = { _, r ->
                                    sends.incrementAndFetch()
                                    r.reset(io.kuicksilver.http2.Http2ErrorCode.HTTP_1_1_REQUIRED)
                                }, h1 = { _, input, output ->
                                    while (true) {
                                        if (readRequest(input).isEmpty()) break
                                        sends.incrementAndFetch()
                                        output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                    }
                                }) { p, _ ->
                                    listening.complete(p)
                                    kotlinx.coroutines.awaitCancellation()
                                }
                            }
                            listening.await()
                        }

                        Ep.NoH2Preface -> {
                            val listening = kotlinx.coroutines.CompletableDeferred<Int>()
                            serving.launch {
                                tlsWithSilentUdp(listOf("h2"), silentUdp = false, handler = { _, _, input, _ ->
                                    runCatching {
                                        awaitH2Request(input, whole = row.call != Call.LateStreamedPut)
                                        unanswered.incrementAndFetch()
                                        requestArrives?.complete(Unit)
                                        // the request was sent after its connection started: that one is in the list by now
                                        h2Started.load().forEach { it.endPrefaceWaitForTest() }
                                        input.readBuffer()
                                    }
                                }) { p ->
                                    listening.complete(p)
                                    kotlinx.coroutines.awaitCancellation()
                                }
                            }
                            listening.await()
                        }

                        Ep.LiveRelayed -> {
                            val relayed = kotlinx.coroutines.CompletableDeferred<Int>()
                            serving.launch {
                                udpRelay(port) { p, relay ->
                                    blockedRelay = relay
                                    relayed.complete(p)
                                    kotlinx.coroutines.awaitCancellation()
                                }
                            }
                            relayed.await()
                        }

                        Ep.ScidChangeOnResumption, Ep.RejectsScidChangeOnResumption -> {
                            val behind =
                                if (e.ep == Ep.ScidChangeOnResumption) {
                                    port
                                } else {
                                    val q = quicServer("h3", acceptEarlyData = true)
                                    serving.launch { rejectEveryRequest(q) }
                                    extras += { q.close() }
                                    q.localAddress.port
                                }
                            val relayed = kotlinx.coroutines.CompletableDeferred<Int>()
                            serving.launch {
                                udpRelay(behind) { p, relay ->
                                    relay.msquicProvisionalScid = true
                                    relay.onlyLargeClientHellos = true
                                    relayed.complete(p)
                                    kotlinx.coroutines.awaitCancellation()
                                }
                            }
                            relayed.await()
                        }

                        Ep.NoExtendedConnect -> {
                            val (s, p) = echServer(keys, Names(), webSocket = true, overHttp3 = false)
                            extras += { s.stopSuspend(0, 0) }
                            p
                        }
                    }
            }
            val altPort =
                row.misdirectingAltSvc?.let { wait ->
                    val h = goAwayServer(keys, extendedConnect = row.misdirectsConnectsOnly)
                    serving.launch {
                        misdirectEvery(h, sends, connectsOnly = row.misdirectsConnectsOnly, wait)
                    }
                    extras += { h.close() }
                    h.localAddress.port
                } ?: if (row.crashingAltSvc) {
                    val h = goAwayServer(keys)
                    serving.launch { takeAndCrash(h, sends) }
                    extras += { h.close() }
                    h.localAddress.port
                } else {
                    port.takeIf { row.workingAltSvc }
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
                        e.recordPort ?: ports.getValue(e.name).takeIf { it != port },
                        emptyList(),
                        emptyList(),
                        300,
                        owner,
                        if (!row.ech) {
                            null
                        } else if (row.staleEch) {
                            listB.bytes
                        } else {
                            listA.bytes
                        },
                    )
                }
            val lookups = HashMap<String, AtomicInt>()
            for (e in row.endpoints) lookups[e.name] = AtomicInt(0)
            val kinds = row.endpoints.associate { it.name to it.ep }
            val queries = AtomicInt(0)
            val anyQueries = AtomicInt(0)
            val allLookups = AtomicInt(0)
            val retries = AtomicInt(0)
            val retryNumbers = kotlin.concurrent.atomics.AtomicReference(emptyList<Int>())
            val held = ArrayList<io.kuicksilver.http3.WebTransportSession>()

            suspend fun withProxy(block: suspend (proxyPort: Int?) -> Unit) =
                if (row.proxy) {
                    ClientProxyTest().tunnelProxy(port) { p, head ->
                        block(p)
                        row.connectTo?.let {
                            assertEquals(
                                "CONNECT $it:${row.connectPort ?: port} HTTP/1.1",
                                head().firstOrNull(),
                                "the proxy's CONNECT",
                            )
                        }
                    }
                } else {
                    block(null)
                }
            withProxy { proxyPort ->
                testClient(row.mode, engine = {
                    seamsForTest = steps?.test?.seams
                    resolverForTest = { h, p ->
                        if (h == "ep.test") nextLookedUp?.complete(Unit)
                        allLookups.incrementAndFetch()
                        val n = lookups[h]?.incrementAndFetch() ?: 0
                        if (h == "server.test") row.originLookup?.join()
                        when {
                            h == "server.test" && row.originDead -> emptyList()
                            h == "server.test" && row.originSilent -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 2), p))
                            kinds[h] == Ep.Dead -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 2), p))
                            kinds[h] == Ep.UnresolvedOnce && n == 1 -> emptyList()
                            kinds[h] == Ep.DeadOnce && n == 1 -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 2), p))
                            else -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p))
                        }
                    }
                    connectTimeout = row.connectTimeout
                    val ios = FaultyIos().apply { delayReceived(row.receiveDelay) }
                    if (row.cut) ios.cut()
                    if (row.receiveDelay.isPositive()) {
                        http3 { endpointIoForTest = { local -> ios.open(local) } }
                    }
                    if (steps != null) {
                        steps.network = ios
                        http3 { endpointIoForTest = { local -> WatchedIo(ios.open(local), steps::datagramsLeave) } }
                        quicHandshakeTimeoutForTest = 30.seconds // real time, on which no row waits for it
                    }
                    network {
                        httpsRecords =
                            when (row.records) {
                                Records.Off -> {
                                    HttpsRecordSource.Off
                                }

                                Records.Answer -> {
                                    if (row.endpoints.any { it.unknownMandatory }) {
                                        // over the wire, so the parser sees the `mandatory` key (section 8)
                                        HttpsRecordSource.Exchange { q ->
                                            queries.incrementAndFetch()
                                            val answers =
                                                recs.mapIndexed { i, r ->
                                                    var rd = SvcbTestEncoder.encode(r)
                                                    if (row.endpoints[i].unknownMandatory) {
                                                        val head = 2 + SvcbTestEncoder.name(r.target).size
                                                        // mandatory=key65000 first, key65000 (empty) last: keys in increasing order
                                                        rd =
                                                            rd.copyOfRange(
                                                                0,
                                                                head,
                                                            ) + byteArrayOf(0, 0, 0, 2, 0xFD.toByte(), 0xE8.toByte()) +
                                                            rd.copyOfRange(head, rd.size) + byteArrayOf(0xFD.toByte(), 0xE8.toByte(), 0, 0)
                                                    }
                                                    SvcbTestEncoder.rr(owner, 65, 300, rd)
                                                }
                                            SvcbTestEncoder.response(
                                                owner,
                                                answers,
                                                id =
                                                    ((q[0].toInt() and 0xFF) shl 8) or (q[1].toInt() and 0xFF),
                                            )
                                        }
                                    } else {
                                        HttpsRecordsForTest(secure = row.secureRecords, private = row.privateRecords) { n ->
                                            if (n == owner) queries.incrementAndFetch()
                                            anyQueries.incrementAndFetch()
                                            when {
                                                n == owner -> {
                                                    recs
                                                }

                                                // the cached alternative's own records: its ECH (RFC 9460 section 9.3)
                                                n.endsWith("alt.test") && altPort != null && row.ech -> {
                                                    listOf(
                                                        SvcbRecord(
                                                            1,
                                                            ".",
                                                            listOf("h3"),
                                                            true,
                                                            null,
                                                            emptyList(),
                                                            emptyList(),
                                                            300,
                                                            n,
                                                            listA.bytes,
                                                        ),
                                                    )
                                                }

                                                else -> {
                                                    emptyList()
                                                }
                                            }
                                        }
                                    }
                                }

                                Records.Slow -> {
                                    HttpsRecordsForTest { n ->
                                        steps?.did("records")
                                        kotlinx.coroutines.delay(row.recordsTake)
                                        if (n == owner) queries.incrementAndFetch()
                                        if (n == owner) recs else emptyList()
                                    }
                                }

                                Records.Stall -> {
                                    HttpsRecordsForTest {
                                        steps?.did("records")
                                        kotlinx.coroutines.awaitCancellation()
                                    }
                                }

                                Records.SecureFails -> {
                                    HttpsRecordSource.Exchange(secure = true) { throw kotlinx.io.IOException("no answer") }
                                }

                                Records.SecureStall -> {
                                    HttpsRecordSource.Exchange(secure = true) {
                                        steps?.did("records")
                                        kotlinx.coroutines.awaitCancellation()
                                    }
                                }
                            }
                    }
                    if (altPort != null) {
                        http3 {
                            altSvcStore =
                                InMemoryAltSvcStore().apply {
                                    val expires =
                                        kotlin.time.Clock.System
                                            .now()
                                            .toEpochMilliseconds() + 3_600_000
                                    put("https://server.test:$port", listOf(AltSvcEntry("h3", "alt.test", altPort, expires, false)))
                                }
                        }
                    }
                    row.engine(this, port)
                    observability {
                        eventListener =
                            object : KuicksilverEventListener() {
                                override fun retry(
                                    request: io.ktor.client.request.HttpRequestData,
                                    attempt: Int,
                                    cause: Throwable,
                                ) {
                                    retries.incrementAndFetch()
                                    retryNumbers.update { it + attempt }
                                }
                            }
                    }
                    proxyPort?.let { proxy = ProxyBuilder.http(Url("http://127.0.0.1:$it")) }
                }, block = {
                    if (Call.WebSocket in kindsOfCalls) install(io.ktor.client.plugins.websocket.WebSockets)
                    if (row.retries > 0) {
                        install(io.ktor.client.plugins.HttpRequestRetry) {
                            maxRetries = row.retries
                            retryOnExceptionIf { _, _ -> true }
                            delayMillis { 0L }
                        }
                    }
                    row.callConnectTimeout?.let { ct ->
                        install(io.ktor.client.plugins.HttpTimeout) {
                            connectTimeoutMillis =
                                ct.inWholeMilliseconds
                        }
                    }
                }).use { c ->
                    // the ECH status of every handshake to the origin's server that served a call of an `ech` row: over TCP the
                    // WebSocket connections (the requests' go back to the pool), over QUIC the pooled connections after the calls
                    val raceLoser = kotlinx.coroutines.CompletableDeferred<Unit>()
                    if (steps != null) {
                        val pools = c.engine as KuicksilverEngine
                        steps.waiters = pools.h3.setupWaitersForTest
                        pools.h3.beforeSetupForTest = { steps.did("quic") }
                        pools.h1.tcpConnectForTest = {
                            steps.packetLeaves()
                            steps.did("tcp")
                            if (row.tcpTakes.isPositive()) steps.test.clock.advanceOverSeveral(row.tcpTakes)
                        }
                    }
                    if (row.settleRaceLoser) (c.engine as KuicksilverEngine).raceLoserSettledForTest = { raceLoser.complete(Unit) }
                    val echSeen =
                        kotlin.concurrent.atomics
                            .AtomicReference(emptyList<io.kuicksilver.tls.EchStatus>())
                    if (row.ech) {
                        (c.engine as KuicksilverEngine).h1.webSocketConnectionForTest = { conn ->
                            conn.tls?.let { tls -> echSeen.update { it + tls.echStatus } }
                        }
                    }
                    if (row.endpoints.any { it.ep == Ep.NoH2Preface }) {
                        val h1 = (c.engine as KuicksilverEngine).h1
                        val obtained = AtomicInt(0)
                        // the event ends the wait (Ep.NoH2Preface), never the clock
                        h1.prefaceTimeoutForTest = { 1.minutes }
                        h1.afterH2StartForTest = { client, _ -> h2Started.update { it + client } }
                        h1.obtainedForTest = {
                            if (obtained.incrementAndFetch() in row.missedBeforeStream) {
                                val client = h2Started.load().last()
                                client.endPrefaceWaitForTest()
                                client.awaitClosed()
                                assertTrue(client.serverPrefaceMissed, "the preface wait ended: ${client.closeCause}")
                            }
                        }
                    }

                    suspend fun markAlternative(engine: KuicksilverEngine) {
                        // its own name, and with `ech` the TargetName its records give (".", the name they were asked for)
                        for (name in listOf("alt.test", "_$altPort._https.alt.test")) {
                            engine.altSvcLock.withLock {
                                engine.brokenAltSvc.markBroken("https://server.test:$port", "$name:$altPort")
                            }
                        }
                    }

                    // on the client's clock where the row has it; null: the calls at once
                    suspend fun waited(
                        call: Int?,
                        block: suspend () -> List<Result>,
                    ): List<Result> {
                        if (steps == null) return block()
                        steps.anew()
                        val running = steps.test.async(steps.test.seams.dispatcher) { block() }
                        val waits = row.waits.orEmpty()
                        steps.pass(waits.getOrElse(call ?: 0) { emptyList() })
                        val given = row.servedWith?.takeIf { (call ?: 0) == minOf(waits.size, row.calls) - 1 }
                        val served =
                            if (Call.WebSocket in kindsOfCalls) {
                                if (given != null) steps.leavesWith(given) // before the clock moves again
                                // the end of a WebSocket over HTTP/1.1 asks the kernel every few milliseconds whether it took the last bytes
                                steps.test.pollsPass { running.await() }
                            } else {
                                running.await()
                            }
                        if (given != null && served.last().failure == null) {
                            assertTrue(given in steps.left, "what served call $call did not get $given: ${steps.left}")
                        }
                        return served
                    }
                    val time = steps?.test?.clock?.time ?: TimeSource.Monotonic
                    val results =
                        if (row.parallel) {
                            waited(null) {
                                coroutineScope {
                                    (0 until row.calls)
                                        .map { i ->
                                            async {
                                                // a start apart: the later call joins the setup the earlier one opened
                                                if (i > 0 && row.stagger.isPositive()) kotlinx.coroutines.delay(row.stagger * i)
                                                timed(c, row, port, i, time)
                                            }
                                        }.awaitAll()
                                }
                            }
                        } else {
                            (0 until row.calls).flatMap { i ->
                                if (row.altSvcMarked && i == row.altSvcMarkedAt) markAlternative(c.engine as KuicksilverEngine)
                                row.before?.invoke(c.engine as KuicksilverEngine, i)
                                waited(i) { listOf(timed(c, row, port, i, time, held)) }
                            }
                        }
                    for ((i, r) in results.withIndex()) check(row, i, r)
                    held.forEach { runCatching { it.close(0, "") } }
                    val engine = c.engine as KuicksilverEngine
                    if (row.settleRaceLoser && results.any { it.reason == ProtocolReason.Race }) {
                        steps?.pass(
                            row.waits
                                .orEmpty()
                                .drop(row.calls)
                                .flatten(),
                        ) // the lost side's own deadline
                        assertTrue(withTimeoutOrNull(10.seconds) { raceLoser.await() } != null, "the race's lost QUIC side never settled")
                    }
                    row.attempts?.let { assertEquals(it, results.first().attempts, "the first call's attempts") }
                    row.retryEvents?.let { assertEquals(it, retries.load(), "the retry events") }
                    row.retryAttempts?.let {
                        assertEquals(
                            it,
                            retryNumbers.load(),
                            "the retry events' attempts",
                        )
                    }
                    row.after?.invoke(engine)
                    row.altSvcKept?.let {
                        val cached = engine.altSvcSnapshot(Url("https://server.test:$port/")).any { e -> e.host == "alt.test" }
                        assertEquals(it, cached, "the alternative is cached")
                    }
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
                    row.unanswered?.let { assertEquals(it, unanswered.load(), "the requests the servers without a preface got") }
                    row.queries?.let { assertEquals(it, queries.load(), "the lookups of the origin's HTTPS records") }
                    row.anyQueries?.let { assertEquals(it, anyQueries.load(), "the HTTPS record lookups of any name") }
                    row.ownLookups?.let { assertEquals(it, allLookups.load(), "the client's own address lookups") }
                    row.quicConnections?.let {
                        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                        assertEquals(it, engine.h3.connectionsForTest().size, "the pooled HTTP/3 connections")
                    }
                }
            }
            // a rejected ClientHello carries the stale configuration's public_name, with ECH: not one without it
            if (row.staleEch) {
                val seen = names.all()
                assertTrue(seen.any { it != "server.test" }, "no ClientHello with the stale configuration, so no rejection: $seen")
            }
            if (row.serverWithoutEch) {
                val seen = names.all()
                // the rejected ClientHello under the public name, then the retry with ECH off under the origin's name
                assertTrue(seen.any { it != "server.test" } && seen.last() == "server.test", "securely disabled, then ECH off: $seen")
            }
            if (row.ech && !row.staleEch && !row.serverWithoutEch) {
                val seen = names.all()
                assertTrue(seen.all { it == "server.test" }, "a ClientHello reached the origin's server without ECH: $seen")
            }
        } finally {
            serving.coroutineContext[Job]?.cancel()
            for (x in extras) runCatching { x() }
            origin.stopSuspend(0, 0)
        }
    }

    /** Reads the client's preface and its frames up to the end of the first request ([whole]) or of its HEADERS frame. */
    private suspend fun awaitH2Request(
        input: io.ktor.utils.io.ByteReadChannel,
        whole: Boolean,
    ) {
        input.readByteArray(24) // the client preface (RFC 9113 section 3.4)
        while (true) {
            val head = input.readByteArray(9) // length (24 bits), type, flags, stream (section 4.1)
            val length = head.take(3).fold(0) { n, b -> (n shl 8) or (b.toInt() and 0xff) }
            input.readByteArray(length)
            val type = head[3].toInt()
            val endStream = head[4].toInt() and 1 != 0
            if (type == 1 && !whole) return
            if ((type == 0 || type == 1) && endStream) return // DATA or HEADERS with END_STREAM
        }
    }

    /** One call's outcome and how long it took. */
    private class Result(
        val protocol: HttpProtocolVersion?,
        val reason: ProtocolReason?,
        val failure: Throwable?,
        val took: Duration,
        val attempts: Int? = null,
        val fallback: FallbackReason? = null,
    )

    private suspend fun timed(
        c: HttpClient,
        row: Row,
        port: Int,
        i: Int,
        time: TimeSource,
        held: MutableList<io.kuicksilver.http3.WebTransportSession> = ArrayList(),
    ): Result {
        val m = time.markNow()
        return try {
            when (row.sequence?.get(i) ?: row.call) {
                Call.Get -> {
                    val r = c.get(row.target?.invoke(port) ?: "https://server.test:$port/")
                    assertEquals("ok", r.bodyAsText())
                    val d = r.kuicksilverDiagnostics
                    Result(r.version, d?.reason, null, m.elapsedNow(), d?.attempts, d?.fallback)
                }

                Call.WebSocket -> {
                    var protocol: HttpProtocolVersion? = null
                    var reason: ProtocolReason? = null
                    var fallback: FallbackReason? = null
                    c.webSocket("wss://server.test:$port/ws") {
                        protocol = call.response.kuicksilverDiagnostics?.protocol
                        reason = call.response.kuicksilverDiagnostics?.reason
                        fallback = call.response.kuicksilverDiagnostics?.fallback
                        send(
                            io.ktor.websocket.Frame
                                .Text("x"),
                        )
                        val back = withTimeout(10.seconds) { incoming.receive() } as io.ktor.websocket.Frame.Text
                        assertEquals("x", back.readText())
                    }
                    Result(protocol, reason, null, m.elapsedNow(), fallback = fallback)
                }

                Call.WebTransport -> {
                    val session = c.webTransport("https://server.test:$port/wt")
                    if (row.holdSessions) held += session else session.close(0, "")
                    Result(HttpProtocolVersion.HTTP_3_0, null, null, m.elapsedNow())
                }

                Call.Post -> {
                    val r = c.post("https://server.test:$port/") { setBody("x") }
                    assertEquals("ok", r.bodyAsText())
                    Result(r.version, r.kuicksilverDiagnostics?.reason, null, m.elapsedNow())
                }

                Call.WrittenPost -> {
                    val r =
                        c.post("https://server.test:$port/") {
                            setBody(
                                object : io.ktor.http.content.OutgoingContent.WriteChannelContent() {
                                    override suspend fun writeTo(channel: io.ktor.utils.io.ByteWriteChannel) {
                                        contentStarts?.complete(Unit)
                                        channel.writeStringUtf8("x")
                                    }
                                },
                            )
                        }
                    assertEquals("ok", r.bodyAsText())
                    Result(r.version, r.kuicksilverDiagnostics?.reason, null, m.elapsedNow())
                }

                Call.LateStreamedPut -> {
                    kotlinx.coroutines.coroutineScope {
                        val next = CompletableDeferred<Unit>().also { nextLookedUp = it }
                        val late =
                            io.ktor.utils.io
                                .ByteChannel()
                        val w =
                            launch {
                                next.await()
                                late.writeStringUtf8("x")
                                late.flushAndClose()
                            }
                        try {
                            val r =
                                c.put("https://server.test:$port/") {
                                    headers.append(io.ktor.http.HttpHeaders.Expect, "100-continue")
                                    setBody(
                                        object : io.ktor.http.content.OutgoingContent.ReadChannelContent() {
                                            override fun readFrom(): io.ktor.utils.io.ByteReadChannel = late
                                        },
                                    )
                                }
                            assertEquals("ok", r.bodyAsText())
                            Result(r.version, r.kuicksilverDiagnostics?.reason, null, m.elapsedNow())
                        } finally {
                            w.cancel()
                        }
                    }
                }

                Call.StreamedPut -> {
                    val r =
                        c.put("https://server.test:$port/") {
                            setBody(
                                object : io.ktor.http.content.OutgoingContent.ReadChannelContent() {
                                    override fun readFrom(): io.ktor.utils.io.ByteReadChannel {
                                        contentStarts?.complete(Unit)
                                        return io.ktor.utils.io
                                            .ByteReadChannel("x")
                                    }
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
                want.reason?.let { assertEquals(it, r.reason, at) }
                want.fallback?.let { assertEquals(it, r.fallback, "$at: the fallback's reason") }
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

    /**
     * A QUIC server [udp] binds and a TCP listener on the same port number (an endpoint whose TCP fallback is ours): paired
     * by [bindOnSamePort], which tries another pair when either number is taken. The UDP port the OS picks says nothing of
     * TCP, and on Windows a TCP port can be refused that the UDP one was not (a reserved or excluded range, or a port held
     * exclusively): a plain bind of the twin failed the whole plan there with WSAEACCES and left the server open (2026-12-18). A pair that does
     * not bind closes what it bound, [selector] included, before it throws.
     */
    private suspend fun <E : AutoCloseable> withTcpTwin(
        selector: io.ktor.network.selector.SelectorManager,
        udp: suspend (port: Int) -> Pair<E, Int>,
    ): Pair<E, io.ktor.network.sockets.ServerSocket> =
        try {
            bindOnSamePort(udp, { it.close() }, { p -> tcpOn(selector, p) }, { it.close() }).let { (e, tcp, _) -> e to tcp }
        } catch (x: Throwable) {
            selector.close()
            throw x
        }

    /** An HTTP/3 server on loopback, with the test certificate. */
    private suspend fun goAwayServer(
        echKeys: EchServerKeys? = null,
        port: Int = 0,
        extendedConnect: Boolean = false,
    ): io.kuicksilver.http3.Http3Endpoint =
        io.kuicksilver.http3.Http3Endpoint.bind(
            io.ktor.network.sockets
                .InetSocketAddress("127.0.0.1", port),
            io.kuicksilver.quic.QuicEndpointConfig
                .Builder()
                .apply {
                    server =
                        io.kuicksilver.quic.QuicServerConfig
                            .Builder(
                                io.kuicksilver.tls.tlsConfig(io.kuicksilver.tls.TlsRole.Server) {
                                    alpn = listOf(io.kuicksilver.http3.Http3Endpoint.H3)
                                    identity = ClientFixtures.identity()
                                    if (echKeys != null) ech { keys = echKeys }
                                },
                            ).build()
                }.build(),
            io.kuicksilver.http3.http3Settings { enableConnectProtocol = extendedConnect },
        )

    /**
     * Answers each request on [h]'s connections (with [connectsOnly] each CONNECT, the others with 200 "ok") with 421
     * Misdirected Request once [wait] returns; counts them in [took].
     */
    private suspend fun misdirectEvery(
        h: io.kuicksilver.http3.Http3Endpoint,
        took: AtomicInt,
        connectsOnly: Boolean = false,
        wait: suspend () -> Unit = {},
    ) = coroutineScope {
        while (true) {
            val conn = acceptUnlessCancelled { h.accept() }
            launch {
                runCatching {
                    while (true) {
                        val r = conn.acceptRequest()
                        took.incrementAndFetch()
                        wait()
                        val served = connectsOnly && r.method != "CONNECT"
                        r.respond(if (served) 200 else 421).apply {
                            output.writeFully((if (served) "ok" else "misdirected").encodeToByteArray())
                            finish()
                        }
                    }
                }
            }
        }
    }

    /** Answers each request on [h]'s connections with GOAWAY, then closes the connection with H3_NO_ERROR; counts them in [took]. */
    private suspend fun goAwayAndClose(
        h: io.kuicksilver.http3.Http3Endpoint,
        took: AtomicInt,
    ) = coroutineScope {
        while (true) {
            val conn = acceptUnlessCancelled { h.accept() }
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

    /**
     * [forwardEvery], except that a connection accepted before [generation] moved on drops the client's next bytes (a
     * request, counted in [dropped]) and closes: RFC 9112 section 9.3.1's pooled connection the server closed.
     */
    private suspend fun forwardPoisonable(
        tcp: io.ktor.network.sockets.ServerSocket,
        selector: io.ktor.network.selector.SelectorManager,
        port: Int,
        generation: AtomicInt,
        dropped: AtomicInt,
    ) = coroutineScope {
        while (true) {
            val s = tcp.accept()
            val born = generation.load()
            launch {
                runCatching {
                    // a write to a closed connection fails, where ktor-network's native socket raises SIGPIPE
                    io.kuicksilver.ktor.network
                        .connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                        .use { o ->
                            coroutineScope {
                                val back = launch { runCatching { o.openReadChannel().copyAndClose(s.openWriteChannel(autoFlush = true)) } }
                                val sIn = s.openReadChannel()
                                val oOut = o.openWriteChannel(autoFlush = true)
                                val b = ByteArray(16384)
                                while (true) {
                                    val n = sIn.readAvailable(b, 0, b.size)
                                    if (n < 0) break
                                    if (generation.load() != born) {
                                        dropped.incrementAndFetch()
                                        break
                                    }
                                    oOut.writeFully(b, 0, n)
                                }
                                back.cancel()
                            }
                        }
                }
                s.close()
            }.invokeOnCompletion { s.close() } // also one cancelled before it began
        }
    }

    private suspend fun takeAndCrash(
        h: io.kuicksilver.http3.Http3Endpoint,
        took: AtomicInt,
    ) = coroutineScope {
        while (true) {
            val conn = acceptUnlessCancelled { h.accept() }
            launch {
                runCatching {
                    conn.acceptRequest()
                    took.incrementAndFetch()
                    conn.close(io.kuicksilver.http3.Http3ErrorCode.INTERNAL_ERROR, "crash")
                }
            }
        }
    }

    /** Forwards every TCP connection [tcp] accepts to the origin's server on [port], both ways. */
    private suspend fun forwardEvery(
        tcp: io.ktor.network.sockets.ServerSocket,
        selector: io.ktor.network.selector.SelectorManager,
        port: Int,
    ) = coroutineScope {
        while (true) {
            val s = tcp.accept()
            launch {
                runCatching {
                    // a write to a closed connection fails, where ktor-network's native socket raises SIGPIPE
                    io.kuicksilver.ktor.network
                        .connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                        .use { o ->
                            coroutineScope {
                                launch { runCatching { s.openReadChannel().copyAndClose(o.openWriteChannel(autoFlush = true)) } }
                                runCatching { o.openReadChannel().copyAndClose(s.openWriteChannel(autoFlush = true)) }
                            }
                        }
                }
                s.close()
            }.invokeOnCompletion { s.close() } // also one cancelled before it began
        }
    }

    /** Takes the first request on [h] and closes its connection with H3_INTERNAL_ERROR, then answers "ok"; counts them in [took]. */
    private suspend fun crashOnceThenServe(
        h: io.kuicksilver.http3.Http3Endpoint,
        took: AtomicInt,
    ) = coroutineScope {
        val first = AtomicInt(1)
        while (true) {
            val conn = acceptUnlessCancelled { h.accept() }
            launch {
                runCatching {
                    while (true) {
                        val r = conn.acceptRequest()
                        took.incrementAndFetch()
                        if (first.compareAndSet(1, 0)) {
                            conn.close(io.kuicksilver.http3.Http3ErrorCode.INTERNAL_ERROR, "crash")
                            return@runCatching
                        }
                        r.respond(200).apply {
                            output.writeFully("ok".encodeToByteArray())
                            finish()
                        }
                    }
                }
            }
        }
    }

    /**
     * Answers each connection's first request on [h] with "ok" (counted in [took]), then, once [now] completes, sends GOAWAY
     * and holds the connection.
     */
    private suspend fun serveThenGoAway(
        h: io.kuicksilver.http3.Http3Endpoint,
        took: AtomicInt,
        now: kotlinx.coroutines.Deferred<Unit>,
    ) = coroutineScope {
        while (true) {
            val conn = acceptUnlessCancelled { h.accept() }
            launch {
                runCatching {
                    val r = conn.acceptRequest()
                    took.incrementAndFetch()
                    r.respond(200).apply {
                        output.writeFully("ok".encodeToByteArray())
                        finish()
                    }
                    now.await()
                    conn.goAway()
                    kotlinx.coroutines.awaitCancellation()
                }
            }
        }
    }

    /** Accepts [q]'s connections and holds them open, sending nothing: no SETTINGS ever come. */
    private suspend fun holdEveryConnection(q: QuicEndpoint) =
        coroutineScope {
            val held = ArrayList<io.kuicksilver.quic.QuicConnection>()
            while (true) held += acceptUnlessCancelled { q.accept() }
        }

    /** Resets every request stream on [q]'s connections with H3_REQUEST_REJECTED: nothing was processed. */
    private suspend fun rejectEveryRequest(q: QuicEndpoint) =
        coroutineScope {
            while (true) {
                val conn = acceptUnlessCancelled { q.accept() }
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
        /**
         * The timer of the wait a row means and, on a host that is slow to look up a name, that of the origin's address lookup in
         * the background (`KuicksilverEngine.resolving`), as long as the connect timeout and started with the records' lookup: it may
         * end with that wait or with a setup after it. Only for a wait whose own timer is armed before the event the test waits
         * for first ([Wait.reached]): the lookup's timer never stands in for it.
         */
        val ONE_AND_LOOKUP = 1..2

        /** H3_REQUEST_REJECTED (RFC 9114 section 8.1). */
        const val REQUEST_REJECTED = 0x10BL
    }
}
