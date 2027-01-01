// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client.h3

import io.ktor.client.call.UnsupportedContentTypeException
import io.ktor.client.plugins.ConnectTimeoutException
import io.ktor.client.plugins.websocket.WEBSOCKETS_KEY
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.client.request.ResponseAdapterAttributeKey
import io.ktor.http.HeadersBuilder
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.http.takeFrom
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.util.AttributeKey
import io.ktor.util.date.GMTDate
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.writer
import io.ktor.websocket.RawWebSocket
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3Response
import io.kuicksilver.http3.Http3Stream
import io.kuicksilver.http3.awaitContentAcknowledged
import io.kuicksilver.http3.awaitReleased
import io.kuicksilver.http3.awaitWebTransportExchangeEnd
import io.kuicksilver.http3.connectUdp
import io.kuicksilver.http3.contentHandedToTransport
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.receivedStatus
import io.kuicksilver.http3.runtime.CLOSE_DRAIN_LIMIT
import io.kuicksilver.http3.runtime.cancelAndJoinSender
import io.kuicksilver.http3.runtime.contentRead
import io.kuicksilver.http3.runtime.release
import io.kuicksilver.http3.webTransport
import io.kuicksilver.io.keptCancellation
import io.kuicksilver.io.keptCause
import io.kuicksilver.ktor.client.AbandonResponseKey
import io.kuicksilver.ktor.client.Activity
import io.kuicksilver.ktor.client.CallHeldBody
import io.kuicksilver.ktor.client.CloseAll
import io.kuicksilver.ktor.client.ConsumedBody
import io.kuicksilver.ktor.client.EchRoute
import io.kuicksilver.ktor.client.EngineEvents
import io.kuicksilver.ktor.client.ExpectationFailedRepeat
import io.kuicksilver.ktor.client.HeldTransportEnd
import io.kuicksilver.ktor.client.Http3Discovery
import io.kuicksilver.ktor.client.KuicksilverEngineConfig
import io.kuicksilver.ktor.client.MisdirectedRepeat
import io.kuicksilver.ktor.client.PriorityUpdaterKey
import io.kuicksilver.ktor.client.QuicStalledException
import io.kuicksilver.ktor.client.RequestBodyConsumedException
import io.kuicksilver.ktor.client.RequestDns
import io.kuicksilver.ktor.client.RouteTickets
import io.kuicksilver.ktor.client.StatusRepeat
import io.kuicksilver.ktor.client.TicketRoute
import io.kuicksilver.ktor.client.WEBSOCKET_NOT_CONNECTED
import io.kuicksilver.ktor.client.WebSocketLifetime
import io.kuicksilver.ktor.client.WebSocketLifetimeKey
import io.kuicksilver.ktor.client.awaitMore
import io.kuicksilver.ktor.client.baseConnectTimeoutMillis
import io.kuicksilver.ktor.client.bodyGoesAgain
import io.kuicksilver.ktor.client.bodySocketTimeoutMillis
import io.kuicksilver.ktor.client.bootTimeMillis
import io.kuicksilver.ktor.client.budgetCapped
import io.kuicksilver.ktor.client.canonicalHost
import io.kuicksilver.ktor.client.checkCoalescing
import io.kuicksilver.ktor.client.coalescingRetired
import io.kuicksilver.ktor.client.connectTimeoutException
import io.kuicksilver.ktor.client.connectTimeoutMillis
import io.kuicksilver.ktor.client.countRepeat
import io.kuicksilver.ktor.client.drainStall
import io.kuicksilver.ktor.client.echRejectionIn
import io.kuicksilver.ktor.client.h1.ExpectationFailedKey
import io.kuicksilver.ktor.client.h1.ORDERLY_CLOSE_TIMEOUT
import io.kuicksilver.ktor.client.h1.WebSocketConnecting
import io.kuicksilver.ktor.client.h1.expectsContinue
import io.kuicksilver.ktor.client.h1.isCredentialRefusal
import io.kuicksilver.ktor.client.h1.sentExpectation
import io.kuicksilver.ktor.client.h1.toMillisOrMax
import io.kuicksilver.ktor.client.isIdempotent
import io.kuicksilver.ktor.client.isSetupTimeout
import io.kuicksilver.ktor.client.isTransientRefusal
import io.kuicksilver.ktor.client.markAt
import io.kuicksilver.ktor.client.mayCoalesce
import io.kuicksilver.ktor.client.mergeRequestFields
import io.kuicksilver.ktor.client.namedConnectTimeoutMillis
import io.kuicksilver.ktor.client.nanos
import io.kuicksilver.ktor.client.newRequestDns
import io.kuicksilver.ktor.client.originKeyOf
import io.kuicksilver.ktor.client.priority
import io.kuicksilver.ktor.client.priorityUpdater
import io.kuicksilver.ktor.client.proxyTlsConfigFor
import io.kuicksilver.ktor.client.requestTarget
import io.kuicksilver.ktor.client.responseStatusOf
import io.kuicksilver.ktor.client.resumedServerCidChange
import io.kuicksilver.ktor.client.sentContent
import io.kuicksilver.ktor.client.socketTimeoutMillis
import io.kuicksilver.ktor.client.statusRepeatOf
import io.kuicksilver.ktor.client.time
import io.kuicksilver.ktor.client.tlsConfigFor
import io.kuicksilver.ktor.client.unmapped
import io.kuicksilver.ktor.client.webSocketAfterHandshake
import io.kuicksilver.ktor.client.webSocketResponseHeaders
import io.kuicksilver.ktor.client.wireAuthority
import io.kuicksilver.ktor.client.wireHost
import io.kuicksilver.ktor.client.withEchRetry
import io.kuicksilver.ktor.client.withSocketInactivityTimeout
import io.kuicksilver.ktor.client.withSocketTimeout
import io.kuicksilver.ktor.network.MAX_CAUSE_DEPTH
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.ktor.network.WebSocketPongs
import io.kuicksilver.ktor.network.discardToEnd
import io.kuicksilver.ktor.network.guardWebSocketInput
import io.kuicksilver.ktor.network.guardWebSocketOutput
import io.kuicksilver.ktor.network.isAtWebSocketFrameBoundary
import io.kuicksilver.ktor.network.raceAddresses
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.LogLevel
import io.kuicksilver.quic.MigrationEvent
import io.kuicksilver.quic.MigrationRefusedException
import io.kuicksilver.quic.PathFailureReason
import io.kuicksilver.quic.PathValidationException
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.activePath
import io.kuicksilver.quic.activeSocketLost
import io.kuicksilver.quic.awaitSendsSettled
import io.kuicksilver.quic.currentPto
import io.kuicksilver.quic.endIfSocketLost
import io.kuicksilver.quic.handshakeEchStatus
import io.kuicksilver.quic.handshakeStapleUntil
import io.kuicksilver.quic.ipLiteral
import io.kuicksilver.quic.loopbackLocalFor
import io.kuicksilver.quic.probeUnsettled
import io.kuicksilver.quic.repeatClose
import io.kuicksilver.quic.sendMovedAt
import io.kuicksilver.quic.sendsUnsettled
import io.kuicksilver.quic.sinceSendMoved
import io.kuicksilver.quic.unmappedLiteral
import io.kuicksilver.quic.wasEarlyDataAccepted
import io.kuicksilver.quic.wasHandshakeConfirmed
import io.kuicksilver.tls.TlsException
import io.kuicksilver.tls.completedWithin
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.concurrent.atomics.update
import kotlin.coroutines.CoroutineContext
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * Where an HTTP/3 request goes: the origin (for SNI and verification) and the UDP endpoint (origin or alternative). Both
 * host names are kept in one spelling ([canonicalHost]: a name in lower case, RFC 9110 section 4.2.3, an IPv6 address in
 * RFC 5952 text), so every key and comparison made of them names one origin however a URL spelled it: one connection per origin (RFC 9114 section
 * 3.3), one broken mark per alternative. The request's `:authority` is its URL's, as given.
 */
internal class H3Target(
    originHost: String,
    host: String,
    val port: Int,
    /** The ECH of an HTTPS record's endpoint (RFC 9848), shared with its TCP side; null: the origin's. Not in [key]. */
    val ech: EchRoute? = null,
    /** The CONNECT-UDP proxy the connection runs through ([H3Pool.connectThroughUdpProxy]), or null for a direct one. */
    @property:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    val udpProxy: io.kuicksilver.ktor.client.ConnectUdpProxy? = null,
    /** How the client came to it, for the diagnostics; null: not told. */
    @property:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    val source: io.kuicksilver.ktor.client.AlternativeSource? = null,
    /** The `Alt-Used` value of the alternative service it belongs to (RFC 7838 section 5); null: to none. */
    val altUsed: String? = null,
    /** The TCP endpoint (TargetName and port) of the HTTPS records a request leaves it for; null: the origin itself. Not in [key]. */
    val tcp: Pair<String, Int>? = null,
) {
    /** Whether the origin's HTTPS records or an alternative service led here, not the origin's own name alone. */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    val isAlternative: Boolean
        get() =
            source == io.kuicksilver.ktor.client.AlternativeSource.AltSvc ||
                source == io.kuicksilver.ktor.client.AlternativeSource.HttpsRecord

    /** The origin's host as its URL spells it, for the TLS layer: a [io.kuicksilver.tls.TofuStore] may know it by that. */
    val givenHost: String = originHost
    val originHost: String = canonicalHost(originHost)
    val host: String = canonicalHost(host)

    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    val key: String get() = "$originHost|$host:$port" + (udpProxy?.let { "|" + it.routeKey } ?: "")
}

/**
 * A request body the stream reads through, over the application's channel [delegate], which cannot give its bytes again:
 * [Mark] says, as one atomic state, whether any byte was taken ([Mark.touched]) or the channel was kept, untouched, for
 * a repeat ([Mark.keep]); the two exclude each other. Bytes are moved in [awaitContent] only, as
 * [io.kuicksilver.ktor.client.ConsumedBody] moves them, and only after the state says touched, so a channel kept for a
 * repeat has lost nothing, and a reader that finds it kept stops without reading.
 */
internal class TouchedBody(
    private val delegate: ByteReadChannel,
    private val mark: Mark,
) : ByteReadChannel {
    /** The state of one attempt's body: untouched, then touched (a byte was taken) or kept (for a repeat), never both. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    class Mark(
        /** Test hook: the sender waits for it before it takes a byte (null: never), so a test orders take and keep. */
        private val beforeTakeForTest: (suspend () -> Unit)? = null,
        /** Test hook: whether [touchedForTest] is made (a test watches this mark). */
        trackForTest: Boolean = false,
    ) {
        private val state = kotlin.concurrent.atomics.AtomicInt(UNTOUCHED)

        val touched: Boolean get() = state.load() == TOUCHED

        /** Completed once a byte was taken (tests: the sender's side of the race has happened); null unless tracked. */
        internal val touchedForTest: kotlinx.coroutines.CompletableDeferred<Unit>? =
            if (trackForTest) kotlinx.coroutines.CompletableDeferred() else null

        /** Runs [beforeTakeForTest], the gate a test may hold the sender at. */
        suspend fun beforeTake() {
            beforeTakeForTest?.invoke()
        }

        /** Before a byte is moved: false when the channel was kept for a repeat (nothing may be read here any more). */
        fun take(): Boolean =
            (state.compareAndSet(UNTOUCHED, TOUCHED) || state.load() == TOUCHED).also { if (it) touchedForTest?.complete(Unit) }

        /** Keeps the channel for a repeat; false when a byte was taken already (the body is consumed). */
        fun keep(): Boolean = state.compareAndSet(UNTOUCHED, KEPT) || state.load() == KEPT

        val kept: Boolean get() = state.load() == KEPT

        /** A cancel of the untouched channel put off until the call's end ([TouchedBody.settle]). */
        private val deferred = kotlin.concurrent.atomics.AtomicReference<Throwable?>(null)

        fun deferCancel(cause: Throwable?) {
            deferred.compareAndSet(null, cause ?: CancellationException("the request stream was stopped"))
        }

        /** The cancel put off, once, unless the channel was kept for a repeat (the repeat then owns it). */
        fun takeDeferredCancel(): Throwable? = if (kept) null else deferred.exchange(null)

        /** Readers inside [awaitContent] now (tests: none is left once the sender was stopped and waited for). */
        internal val readersForTest = kotlin.concurrent.atomics.AtomicInt(0)

        private companion object {
            const val UNTOUCHED = 0
            const val TOUCHED = 1
            const val KEPT = 2
        }
    }

    private val buffer = kotlinx.io.Buffer()

    override val closedCause: Throwable? get() = delegate.closedCause
    override val isClosedForRead: Boolean get() = buffer.exhausted() && delegate.isClosedForRead

    @InternalAPI
    override val readBuffer: kotlinx.io.Source get() = buffer

    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    override suspend fun awaitContent(min: Int): Boolean {
        mark.readersForTest.addAndFetch(1)
        try {
            return fill(min)
        } finally {
            mark.readersForTest.addAndFetch(-1)
        }
    }

    @OptIn(InternalAPI::class)
    private suspend fun fill(min: Int): Boolean {
        while (buffer.size < min) {
            if (mark.kept) throw CancellationException("the request body is kept for a repeat")
            val from = delegate.readBuffer
            if (from.exhausted()) {
                if (delegate.awaitMore()) continue // when nothing came: nothing was taken, a repeat still has it all
                closedCause?.let { throw it }
                return false
            }
            mark.beforeTake()
            if (!mark.take()) throw CancellationException("the request body is kept for a repeat")
            from.readAtMostTo(buffer, maxOf(STEP, (min - buffer.size)))
        }
        return true
    }

    override fun cancel(cause: Throwable?) {
        buffer.clear()
        // a channel kept for a repeat is the repeat's; the repeat, or the call's end, ends it (KeptRequestBody)
        if (mark.kept) return
        // the server stopped the stream (STOP_SENDING, whatever its code: H3_NO_ERROR after a complete response, or another)
        // before a byte was taken: it may still answer, and a 421 keeps the untouched channel for the repeat (RFC 9114
        // section 4.1: clients "MUST NOT discard complete responses as a result of having their request terminated
        // abruptly"; RFC 9110 section 15.5.20). Its cancel waits for the response's final head or the call's end
        // ([settle]), unless the channel is kept by then: cancelled now, the repeat would find the application's channel
        // cancelled with the stop (seen on Windows, where the 421's STOP_SENDING ended the request's head flush)
        // once settled nothing applies a put-off cancel any more (the watch of the call's end is gone): it goes now
        if (!settled && !mark.touched && stoppedByPeer(cause)) {
            mark.deferCancel(cause)
            // a settle that ran between the check and the deferral took nothing: what it missed goes now
            if (settled) mark.takeDeferredCancel()?.let { delegate.cancel(keptCause(it)) }
            return
        }
        delegate.cancel(keptCause(cause))
    }

    /** [settle] ran: a later cancel is never put off ([cancel]). */
    @kotlin.concurrent.Volatile private var settled = false

    /** The call's end, for [settle] when nothing came before it ([watch]). */
    @kotlin.concurrent.Volatile private var callEnd: kotlinx.coroutines.DisposableHandle? = null

    /** Settles at [call]'s end at the latest. */
    fun watch(call: Job?) {
        callEnd = call?.invokeOnCompletion { settle() }
    }

    /**
     * The response's final head came (other than a 421, which keeps the channel or finds it consumed), or the call ended: a
     * cancel [cancel] put off ends the application's channel now, unless it was kept for a repeat; the watch of the call's
     * end is dropped.
     */
    fun settle() {
        settled = true
        mark.takeDeferredCancel()?.let { delegate.cancel(keptCause(it)) }
        callEnd?.dispose()
        callEnd = null
    }

    private fun stoppedByPeer(cause: Throwable?): Boolean =
        generateSequence(cause) { it.cause }.any { it is QuicException.StreamError.Stopped && it.initiator == Initiator.Peer }

    private companion object {
        const val STEP = 16L * 1024
    }
}

/**
 * The application's channel of a streamed request body that a 421 on another origin's connection, or a 417 to its
 * `Expect: 100-continue`, left untouched: the repeat takes it ([take]) instead of asking the content for another (a
 * `ReadChannelContent` may open a new one per `readFrom()`); a call that ends before the repeat took it cancels it
 * ([release]), so no writer or file stays open.
 */
@OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
internal class KeptRequestBody(
    private val channel: ByteReadChannel,
) {
    private val taken = kotlin.concurrent.atomics.AtomicBoolean(false)

    fun take(): ByteReadChannel? = if (taken.compareAndSet(false, true)) channel else null

    fun release(cause: Throwable?) {
        if (taken.compareAndSet(false, true)) channel.cancel(keptCause(cause)) // the call's own cancellation too
    }
}

/** The [KeptRequestBody] of a request between its 421 or 417 and its repeat. */
internal val KeptRequestBodyKey: io.ktor.util.AttributeKey<KeptRequestBody> =
    io.ktor.util.AttributeKey("io.kuicksilver.ktor.client.KeptRequestBody")

/** The origin host of an [H3Target.key]. */
private fun originOfKey(key: String): String = key.substringBefore('|')

/**
 * Where a pooled connection goes, as an address literal: [bytes] (an IPv4-mapped IPv6 address as its IPv4 one), [port]
 * and the IPv6 zone [scopeId] (0: none). Two destinations are the same only with the same zone, so link-local addresses
 * of different interfaces never match; a preferred address (RFC 9000 section 9.6) carries no zone and gets 0.
 */
internal class Destination(
    val bytes: ByteArray,
    val port: Int,
    val scopeId: Int,
) {
    fun sameAs(o: Destination): Boolean = port == o.port && scopeId == o.scopeId && bytes.contentEquals(o.bytes)

    companion object {
        fun of(a: TcpAddress): Destination = Destination(unmapped(a.bytes), a.port, a.scopeId)
    }
}

/**
 * What a failure of [H3Pool.execute]'s exchange says through its causes, read in one call of [h3FailureFacts]: the retry
 * loop reads these fields instead of walking the causes itself.
 *
 * ART 7.x (API 24/25) compiles a call in a hot loop for the receiver classes it has seen and deoptimizes the loop when
 * another comes; with a phi nothing reads copied in that loop, the GC then aborts on 0xEBADDE09
 * ([io.kuicksilver.ktor.client.KuicksilverEngine]'s learnAltSvcFrames says how). A cause walk calls `cause` on exceptions
 * of any class, so the walks run in [h3FailureFacts], which ART 7 does not inline (over 32 code units) and an app's R8 is
 * kept from inlining (consumer-rules.pro).
 */
internal class H3FailureFacts(
    /** A resumed handshake met a server SCID change, in the failure's causes or the connection's end ([resumedServerCidChange]). */
    val resumedServerCidChange: Boolean,
    /** The failure or its cause is a [QuicStalledException]: the stall is already named. */
    val stallNamed: Boolean,
    /** The server closed the connection with H3_NO_ERROR ([isPeerShutdownClose]). */
    val peerShutdown: Boolean,
    /** The ECH rejection in the failure's causes ([echRejectionIn]). */
    val echRejected: TlsException.EchRejected?,
    /**
     * The server ended the connection with a CRYPTO_ERROR (0x0100 to 0x01ff, a TLS alert, RFC 9001 section 4.8) before
     * this side's handshake was confirmed: it refused the handshake, and a server "MUST NOT process incoming 1-RTT
     * protected packets before the TLS handshake is complete" (RFC 9001 section 5.7), so no 1-RTT request on it was
     * processed. Only the server's close: a CRYPTO_ERROR of this side (a NewSessionTicket it rejects, say) can come after
     * the server's handshake completed and before HANDSHAKE_DONE arrived, when the server may have processed the request.
     * Not when the server accepted 0-RTT, whose data it may process before the handshake completes (RFC 9001 section 4.6);
     * the engine sends only a safe method without a body in 0-RTT anyway (`goesEarly`: Http3EarlyDataPolicy.SAFE_METHODS),
     * so a request this concerns never went early.
     */
    val refusedUnconfirmed: Boolean = false,
    /**
     * The connection's end when it is the server's refusal of this client's credentials ([credentialRefusalOf]): the
     * call's answer, whatever the failure the exchange itself saw (an Extended CONNECT not sent names the end only in its
     * message), never repeated on a new connection.
     */
    val credentialRefusal: Throwable? = null,
    /** The socket under the connection was gone (`QuicConnection.activeSocketLost`): the failure is this device's, not the alternative's. */
    val socketLost: Boolean = false,
)

/**
 * The [H3FailureFacts] of [e], a failure of [H3Pool.execute]'s exchange, with [connectionEnd] the end of its QUIC connection
 * when known (none for a cancellation, whose causes are not looked for a SCID change). It changes nothing.
 */
internal fun h3FailureFacts(
    e: Throwable,
    connectionEnd: Throwable?,
    /** Whether the connection's handshake was ever confirmed (`QuicConnection.wasHandshakeConfirmed`); null when not known. */
    handshakeConfirmed: Boolean? = null,
    /** Whether the server accepted the connection's 0-RTT (`QuicConnection.earlyDataAccepted`); null when none was offered or not known. */
    earlyDataAccepted: Boolean? = null,
    /** The connection itself, asked whether its socket is gone; null when not known. */
    quic: io.kuicksilver.quic.QuicConnection? = null,
): H3FailureFacts {
    val cidChange = e !is CancellationException && (resumedServerCidChange(e) || resumedServerCidChange(connectionEnd))
    val named = e is QuicStalledException || e.cause is QuicStalledException
    val refused =
        e !is CancellationException && connectionEnd is QuicException.ConnectionLost.TransportClosed &&
            connectionEnd.initiator == Initiator.Peer && connectionEnd.code in 0x0100L..0x01ffL &&
            handshakeConfirmed == false && earlyDataAccepted != true
    val credentials = if (e is CancellationException) null else credentialRefusalOf(connectionEnd)

    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    val socketLost = e !is CancellationException && quic?.activeSocketLost() == true
    return H3FailureFacts(cidChange, named, isPeerShutdownClose(e), echRejectionIn(e), refused, credentials, socketLost)
}

/**
 * [end], a QUIC connection's end, when it is the server's refusal of this client's credentials ([isCredentialRefusal]:
 * certificate_required or an alert about the certificate the client sent, RFC 9846 section 4.5.1.3 and section 6.2, as a
 * CRYPTO_ERROR, RFC 9001 section 4.8), else null. Every connection to the server would meet the same refusal after a
 * full handshake, so it is the call's answer; any other alert is about that server alone.
 */
internal fun credentialRefusalOf(end: Throwable?): Throwable? = end?.takeIf { it.isCredentialRefusal() }

/**
 * The end of [this] when it is the server's refusal of this client's credentials ([credentialRefusalOf]), else null:
 * the QUIC transport's end, the peer's CONNECTION_CLOSE with the alert as its cause. The transport ends first; the
 * HTTP/3 session learns of it a moment later.
 */
@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
internal fun Http3Connection.credentialRefusal(): Throwable? =
    credentialRefusalOf(quic.closed.takeIf { it.isCompleted && !it.isCancelled }?.let { runCatching { it.getCompleted() }.getOrNull() })

/** The request attributes [H3Pool.execute]'s retry loop reads or sets, through [h3RequestMark]. */
internal enum class H3Mark {
    /** Reads the [WebSocketLifetimeKey] a WebSocket's exchange set. */
    WebSocketLifetime,

    /** Sets [H3NoBrokenMarkKey]. */
    NoBrokenMark,

    /** Sets [io.kuicksilver.ktor.client.NoCoalescingKey]. */
    NoCoalescing,

    /** Sets [ExpectationFailedKey]: the repeat after a 417 goes without the expectation. */
    ExpectationFailed,
}

/**
 * Reads or sets the request attribute [mark] names on [data]: the value read, or null for a write. [H3Pool.execute]'s retry
 * loop touches the request's attributes only here. A call on them inlines Ktor's AttributesJvmBase, whose calls of its map
 * are cached for every Attributes of the process (a request's concurrent ones, the HashMap ones of Ktor's other uses): in
 * the loop they could deoptimize it on ART 7.x (H3FailureFacts says how). Over 32 code units, ART 7 does not inline this
 * function, and consumer-rules.pro keeps an app's R8 from inlining it.
 */
internal fun h3RequestMark(
    data: HttpRequestData,
    mark: H3Mark,
): Any? =
    when (mark) {
        H3Mark.WebSocketLifetime -> {
            data.attributes.getOrNull(WebSocketLifetimeKey)
        }

        H3Mark.NoBrokenMark -> {
            data.attributes.put(H3NoBrokenMarkKey, Unit)
            null
        }

        H3Mark.NoCoalescing -> {
            data.attributes.put(io.kuicksilver.ktor.client.NoCoalescingKey, Unit)
            null
        }

        H3Mark.ExpectationFailed -> {
            data.attributes.put(ExpectationFailedKey, Unit)
            null
        }
    }

/** A failure that happened before the request could have reached the server: safe to repeat on HTTP/1.1. */
internal class H3NotSent(
    cause: Throwable,
    /** The request reached a stream all the same, and the server cannot have processed it ([H3FailureFacts.refusedUnconfirmed]). */
    val tried: Boolean = false,
) : Exception(cause.message, cause)

/**
 * Set on a request whose HTTP/3 connection ended for a reason that says nothing about the alternative ([H3Pool.execute]): the
 * server closed it with H3_NO_ERROR after it had sent GOAWAY (RFC 9114 section 5.2), or this client's socket under it was
 * gone. The engine's fallback for the request does not mark the alternative broken (its mark rule,
 * docs/spec/endpoint-selection.md).
 */
internal val H3NoBrokenMarkKey: AttributeKey<Unit> = AttributeKey("io.kuicksilver.ktor.client.H3NoBrokenMark")

/**
 * The network a connection last worked on, as the pool's count of network changes ([H3Pool.networkEpoch]): the one its
 * setup began on, then the one its latest response came on. Shared by the entries of one connection. A failure marks an
 * alternative broken only on the network it happened on (the engine's mark rule, docs/spec/endpoint-selection.md).
 */
internal class NetworkTag(
    @kotlin.concurrent.Volatile var epoch: Long,
)

/** The [NetworkTag] of the connection or setup one attempt over HTTP/3 took, set as it takes it; before, where it began. */
internal class AttemptNetwork(
    @kotlin.concurrent.Volatile var tag: NetworkTag,
) {
    val epoch: Long get() = tag.epoch
}

/** The [AttemptNetwork] of the request's latest attempt over HTTP/3 ([H3Pool.execute]). */
internal val H3NetworkKey: AttributeKey<AttemptNetwork> = AttributeKey("io.kuicksilver.ktor.client.H3Network")

/**
 * Whether [e] is the peer ending the whole connection the way a graceful shutdown does (RFC 9114 section 5.2: "An
 * endpoint that completes a graceful shutdown SHOULD use the H3_NO_ERROR error code when closing the connection"): an
 * application close with H3_NO_ERROR, or with a code this client does not know (read as H3_NO_ERROR, section 9), or a
 * transport close with NO_ERROR. A close with an error code, a stream error and a local failure are not.
 */
internal fun isPeerShutdownClose(e: Throwable): Boolean =
    when (e) {
        is Http3Exception.Protocol -> {
            e.initiator == Initiator.Peer && e.streamId == null && e.h3Code == Http3ErrorCode.NO_ERROR
        }

        is QuicException.ConnectionLost.ApplicationClosed -> {
            e.initiator == Initiator.Peer && Http3ErrorCode.normalize(e.code) == Http3ErrorCode.NO_ERROR
        }

        is QuicException.ConnectionLost.TransportClosed -> {
            e.initiator == Initiator.Peer && e.code == TransportError.NO_ERROR
        }

        else -> {
            false
        }
    }

/**
 * One pooled HTTP/3 connection (or the attempt to set it up) and its use: requests in flight, and since when it has none.
 * [active] changes under [H3Pool]'s lock when it rises and from a call's completion handler when it falls.
 */
@OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
internal class H3Entry(
    val deferred: CompletableDeferred<Http3Connection>,
    val createdAt: Long,
    /** Set up WebTransport-capable (its SETTINGS, Extended CONNECT, `reset_stream_at`): sessions may join it, requests use it. */
    val webTransport: Boolean = false,
    /**
     * Told after every [release] ([H3Pool.noteReleased], its releasesForTest); none in tests that make an entry alone. The
     * pool, not a lambda: [release] runs in H3Pool.execute's retry loop, where a call through lambdas of more than one class
     * lets ART 7.x deoptimize the loop (as [H3FailureFacts] says).
     */
    private val pool: H3Pool? = null,
    /**
     * The origin host the connection was set up for (its TLS configuration's): an entry filed under a key of another origin
     * carries that origin's requests by coalescing (ADR-0018, [H3Pool]'s `shareSameAddress`).
     */
    val origin: String,
    /** Where its setup began; a connection the setup kept instead of its own brings that one's (RFC 9114 section 3.3). */
    @kotlin.concurrent.Volatile var network: NetworkTag = NetworkTag(0),
    /** Where the connection goes, and the key of the origin ([io.kuicksilver.ktor.client.originKeyOf]) it was set up for. */
    val target: H3Target? = null,
    val originKey: String? = null,
) {
    /** The other origins this connection was checked for, and those that got 421 on it (ADR-0018). */
    val hosts =
        io.kuicksilver.ktor.client
            .CoalescedHosts()

    /** Requests and WebTransport sessions using the connection ([use], [release]), or [CLOSING]. */
    val active = kotlin.concurrent.atomics.AtomicInt(0)

    /**
     * Counts one more request or session on the connection, unless the pool has begun to close it: false then, and the
     * caller looks for another one. One step with [beginClose], so a connection never closes under a user it was given, and
     * none is given one that is open only until its GOAWAY is acknowledged ([H3Pool.goAwayAndClose]).
     */
    fun use(): Boolean {
        while (true) {
            val n = active.load()
            if (n < 0) return false
            if (active.compareAndSet(n, n + 1)) return true
        }
    }

    /** True for exactly one caller, which closes the connection now: nothing uses it, and nothing will ([use]). */
    fun beginClose(): Boolean = active.compareAndSet(0, CLOSING)

    /**
     * The connection this entry's setup made offered a retry's ECH configuration (RFC 9849 section 6.1.6): a rejection of
     * it, reaching a 0-RTT request on it, takes no retry configuration it gets, for every request on it (rv-plat14
     * MINOR-2). Set once, as the setup ends, before the setup releases the requests waiting for it; for a connection the
     * setup kept instead of its own (RFC 9114 section 3.3), that connection's entry's (rv-plat15 n-1).
     */
    @kotlin.concurrent.Volatile
    var echOfferedRetry: Boolean = false

    /** 1 while the connection this entry's setup made has not served a call yet; 0 for one it took over (RFC 9114 section 3.3). */
    val newConnection = kotlin.concurrent.atomics.AtomicInt(0)

    /** True for exactly one call: the first to use the connection this entry's setup made (`connectionAcquired`'s `reused`). */
    fun claimNew(): Boolean = newConnection.compareAndSet(1, 0)

    /** WebTransport sessions open on it. */
    val wtSessions = kotlin.concurrent.atomics.AtomicInt(0)

    /**
     * The sessions it carried when the server refused one more (H3_REQUEST_REJECTED, draft-17 section 5.2), or -1: no new
     * session is tried on it while it carries that many or more.
     */
    @kotlin.concurrent.Volatile
    var wtFullAt: Int = -1

    /**
     * Where this connection goes: the literal the pool's Happy Eyeballs race connected it to, then the server's preferred
     * address once the connection moved there (RFC 9000 section 9.6, [H3Pool]'s path-change collector). A literal, so
     * comparing it needs no lookup (the pool compares under its lock, and reading a socket address's host name can be a
     * reverse lookup on the JVM). Null until the setup finished.
     */
    @kotlin.concurrent.Volatile
    var connectedTo: Destination? = null

    val idleSince = kotlin.concurrent.atomics.AtomicLong(createdAt)
    private val retiredFlag = kotlin.concurrent.atomics.AtomicInt(0)

    fun release(now: Long) {
        if (active.addAndFetch(-1) == 0) {
            idleSince.store(now)
            if (retiredFlag.load() != 0) closeConnection()
        }
        pool?.noteReleased()
    }

    /** Past its lifetime: no new requests; closed as soon as it has none (now, or at the last [release]). */
    fun retire() {
        retiredFlag.store(1)
        if (active.load() == 0) closeConnection()
    }

    /**
     * The stall that drained this entry's connection, set with the drain under the pool's lock and kept after the stall
     * monitor ended (its entry in the pool's stalled connections goes then): a request that looked the connection up
     * before the stall is refused for it in `acquire` and goes over TCP, never into a new setup on the stalled path.
     */
    @kotlin.concurrent.Volatile
    var stall: Stall? = null

    private val drainedFlag = kotlin.concurrent.atomics.AtomicInt(0)

    /** Drained by `closeHttp3Connections()`: no request is handed this connection any more, not even one that found it retired. */
    val drained: Boolean get() = drainedFlag.load() != 0

    /**
     * A request on it was refused and goes again on another connection ([H3Pool]'s `leave`), set under the pool's lock with
     * its retirement: no request that looked it up before joins it now, each looks again.
     */
    @kotlin.concurrent.Volatile
    var refused: Boolean = false

    /** Whether [retire] or [drain] was called on it. */
    val retiring: Boolean get() = retiredFlag.load() != 0

    /** How the entry's connection through a CONNECT-UDP proxy that is going away ([H3Pool]'s `tunnelLeaving`) is replaced. */
    internal enum class Replacement {
        /** Not tried: the next request sets up a new tunnel. */
        None,

        /** A request is setting one up; the others go on in this one meanwhile. */
        Running,

        /** It failed: this one is used while it lasts. */
        Failed,
    }

    /** Raised under the pool's lock; the request that sets the replacement up lowers it when it gives up. */
    @kotlin.concurrent.Volatile
    var replacement: Replacement = Replacement.None

    /** Takes no new requests and closes at its last [release]; [closeIfIdle] closes it when it has none. */
    fun drain() {
        drainedFlag.store(1)
        retiredFlag.store(1)
    }

    fun closeIfIdle() {
        if (active.load() == 0) closeConnection()
    }

    /** Closes the connection, once, when it was set up and has no user ([H3Pool.goAwayAndClose]; an entry without a pool closes it at once). */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    private fun closeConnection() {
        if (!deferred.isCompleted || deferred.getCompletionExceptionOrNull() != null || !beginClose()) return
        val c = deferred.getCompleted()
        if (pool != null) pool.goAwayAndClose(c) else c.close()
    }

    private companion object {
        /** [active] of an entry whose connection is being closed. */
        const val CLOSING = Int.MIN_VALUE
    }
}

/**
 * Milliseconds since it was made, for the idle and lifetime expiry of the pools' connections: a connection ages while the
 * device sleeps, as it does at the peer, so where the boot clock ([io.kuicksilver.ktor.client.bootTimeMillis]) stops in
 * sleep the time slept is added ([io.kuicksilver.ktor.client.AgeClock]). A class of its own, not a
 * `() -> Long`: [H3Pool.execute]'s retry loop reads it (`entry.release(clock())`), and a call through `Function0`, a type
 * every lambda implements, with its boxed result, is a guarded call ART 7.x may deoptimize the loop at
 * (docs/spec/art7-deopt-loops.md); this one is bound (a class nothing extends) and returns a `long`.
 */
internal class MonotonicMillis(
    /** Where the boot clock stops in sleep (the JVM); null elsewhere, where one direct call does. */
    private val age: io.kuicksilver.ktor.client.AgeClock? =
        if (io.kuicksilver.ktor.client.bootClockCountsSleep) {
            null
        } else {
            io.kuicksilver.ktor.client
                .AgeClock()
        },
) {
    /** The boot clock's reading this one counts from. */
    internal val origin: Long =
        io.kuicksilver.ktor.client
            .bootTimeMillis()

    /** Milliseconds added to the clock: a test moves it past a timeout instead of waiting for one. */
    @kotlin.concurrent.Volatile
    internal var aheadForTest: Long = 0

    /** Whether the time the boot clock misses in sleep is counted (tests: the pools' clocks on the JVM). */
    internal val countsMissedSleepForTest: Boolean get() = age?.readsWallForTest == true

    operator fun invoke(): Long =
        (
            age?.millis()
                ?: (
                    io.kuicksilver.ktor.client
                        .bootTimeMillis() - origin
                )
        ) + aheadForTest
}

/**
 * HTTP/3 connections of one engine: one client endpoint, one connection per (origin, alternative) reused while it is open,
 * and alternatives of one origin at the same address and port share one ([shareSameAddress], RFC 9114 section 3.3).
 * That is the per-origin cap: requests multiplex on it, and when the peer's MAX_STREAMS credit is used up a request waits
 * for the next StreamsAvailable inside `openBidi` (bounded by the request timeout) instead of opening another
 * connection or failing. A connection without requests for `idleTimeout`, or past `maxConnectionLifetime` once its
 * requests finished, is closed by [evictExpired], which also drops entries of connections that ended.
 */
@OptIn(InternalAPI::class, kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
internal class H3Pool(
    private val config: KuicksilverEngineConfig,
    private val events: EngineEvents = EngineEvents(null, io.kuicksilver.quic.KuicksilverLogger.None),
    /** Where the migrators of `http3 { migration }` run ([followNetwork]); null: connections never migrate. */
    private val migrationScope: CoroutineScope? = null,
    /** The engine's one-WebSocket-CONNECTING-per-host lock (RFC 6455 section 4.1 step 2), shared with HTTP/1.1. */
    private val webSocketConnecting: WebSocketConnecting = WebSocketConnecting(),
) {
    // the pool's clock (MonotonicMillis says why it is no lambda)
    internal val clock = config.poolClock()

    // the stall monitors': a path is judged by how long it stays silent to a device that is awake, so this one stands still
    // while the device sleeps (Android, Linux, the JVM). On the boot clock the first look after a sleep would find a request's
    // probe unanswered for as long as the sleep took, and give up a connection whose path is fine
    private val awakeSince = config.time.markNow()
    private val clockFn: () -> Long = { awakeSince.elapsedNow().inWholeMilliseconds + clock.aheadForTest }

    private val lock = Mutex()

    /** A WebSocket's wait for its own Close to be written once its call ended after that Close was queued (tests change it). */
    internal var webSocketCloseWaitMillis: Long = io.kuicksilver.ktor.client.WEBSOCKET_CLOSE_WAIT_MILLIS

    /**
     * Tests: a WebSocket waits for the server's FIN ("waiting"); its own goes after it ("server ended") or at T2 ("T2"); a
     * server's reset meanwhile is answered with a reset ("server reset"). Once the bound of T2 is armed ("in T2"), and that of
     * the wait after its own FIN ("in the last wait").
     */
    internal var webSocketClosingForTest: ((String) -> Unit)? = null

    /** Test hook: runs once a WebSocket read the server's end of the stream (its FIN or reset), still inside T2. */
    internal var webSocketServerEndForTest: (suspend () -> Unit)? = null

    /**
     * Test hook: how a WebSocket's stream ends once its session did ([h3WebSocketStreamEnd]), with what it was decided
     * from: whether the session's writer ended its channel and whether the frame guard was between frames.
     */
    internal var webSocketEndForTest: (
        (end: io.kuicksilver.ktor.client.h1.WebSocketTransportEnd, writerDone: Boolean, atFrameBoundary: Boolean) -> Unit
    )? =
        null

    /** Test hook: runs once a WebSocket's CONNECT was answered, still inside the connect timeout. */
    internal var webSocketConnectedForTest: (suspend () -> Unit)? = null

    /**
     * The session tickets of every endpoint of this pool (the wildcard one and the loopback ones): a name that resolves to
     * both ::1 and 127.0.0.1 (`localhost`) resumes, with 0-RTT, whichever family its next connection takes. Closed by
     * [closeSessions] after the endpoints.
     */
    private val tickets = io.kuicksilver.tls.SessionCache()

    /**
     * Origin hosts not to resume to for a while (no ticket, no 0-RTT): a resumed handshake there ended with
     * `ServerConnectionIdChanged`, an msquic server given a ClientHello of 3 or more datagrams. Their connections use a full
     * handshake, whose ClientHello fits 2 datagrams, instead of the alternative being marked broken ([ResumptionBackoff]).
     */
    internal val noResumption = ResumptionBackoff() // on the boot clock: no wall clock step ends it, sleep counts

    /** Which addresses answered QUIC on the current network ([QuicReachability]); a new network starts a new one. */
    private val reachability = kotlin.concurrent.atomics.AtomicReference(QuicReachability(config.historyClock()))

    /** Tests: what is known of the addresses now. */
    internal val reachabilityForTest: QuicReachability get() = reachability.load()

    /** The number of session tickets the pool holds (tests: a 0-RTT test waits for its ticket before it drops the connection). */
    internal suspend fun ticketsForTest(): Int = tickets.size()

    /** The engine's endpoint with its logger, connection listener, qlog sink and the pool's [tickets]. */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private val endpointConfig: io.kuicksilver.quic.QuicEndpointConfig =
        io.kuicksilver.quic.quicEndpointConfig {
            connectionIdLength = config.http3.expert.connectionIdLength
            observability {
                logger = config.observability.logger
                connectionListener = config.observability.connectionListener
                qlog = config.observability.qlog
            }
            runtime {
                dispatcher = config.http3.expert.dispatcher
                io = config.endpointIoForTest
                config.cryptoForTest?.let { crypto = it }
            }
            sessionCache = tickets
        }

    /** The engine's QUIC settings (`http3 { quic { } }` with what the engine derives); the endpoint applies its connection ID length and qlog sink to them. */
    private val quic: io.kuicksilver.quic.QuicConfig = config.resolveQuic()

    /** The engine's HTTP/3 settings (`http3 { settings { } }`, its derived options refused). */
    private val h3Settings: io.kuicksilver.http3.Http3Settings = config.resolveHttp3Settings()

    /**
     * One set of endpoints, each bound at its first use ([endpointFor]) with [config]: [wildcard] for every destination
     * that is not a loopback address (dual-stack), and [loopback4] and [loopback6] for loopback destinations, on 127.0.0.1
     * and ::1: a socket on the wildcard address shares its port with a socket another local process holds on the loopback
     * address (BSD sockets: macOS, iOS), and the kernel even hands a wildcard bind such a port, so the replies of a server
     * on localhost would reach that process ([loopbackLocalFor]).
     */
    private class Endpoints(
        val config: io.kuicksilver.quic.QuicEndpointConfig,
    ) {
        @kotlin.concurrent.Volatile
        var wildcard: Http3Endpoint? = null

        @kotlin.concurrent.Volatile
        var loopback4: Http3Endpoint? = null

        @kotlin.concurrent.Volatile
        var loopback6: Http3Endpoint? = null

        val bound: Boolean get() = wildcard != null || loopback4 != null || loopback6 != null

        fun close() {
            wildcard?.close()
            wildcard = null
            loopback4?.close()
            loopback4 = null
            loopback6?.close()
            loopback6 = null
        }
    }

    /** The endpoints of the connections to origins (direct ones), with the pool's [tickets]. */
    private val direct = Endpoints(endpointConfig)

    /**
     * The session tickets of the connections to CONNECT-UDP proxies, apart from [tickets] (as the TCP hop's `proxySessions`,
     * ADR-0023): a proxy's ticket never goes to an origin nor an origin's to a proxy, whatever their names (one host can be
     * both). Closed by [closeSessions] after the endpoints.
     */
    private val proxyTickets = io.kuicksilver.tls.SessionCache()

    /**
     * The endpoints of the connections to CONNECT-UDP proxies ([connectThroughUdpProxy]), with [proxyTickets]: an endpoint's
     * session cache is the one its connections resume from.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private val proxyHop = Endpoints(endpointConfig.toBuilder().apply { sessionCache = proxyTickets }.build())

    /** Test hook (this pool's): runs with each destination of a connection attempt and the endpoint chosen for it. */
    internal var endpointChosenForTest: ((InetSocketAddress, Http3Endpoint) -> Unit)? = null

    /**
     * Test hook (this pool's): runs twice with a newly bound endpoint, before the pool stores it (`stored` false) and after
     * it stores it and before it reads `closed` (`stored` true).
     */
    internal var endpointBindStepForTest: ((Http3Endpoint, stored: Boolean) -> Unit)? = null
    private val connections = HashMap<String, H3Entry>()

    /**
     * [quic] with its handshake timeout cut to [connectTimeoutMillis] when that is shorter (a 0-RTT connect returns early). Not
     * in a test that moves the clock: the endpoints run on real time, on which the setup's own timeout does not pass.
     */
    private fun quicWithin(connectTimeoutMillis: Long): io.kuicksilver.quic.QuicConfig {
        if (config.seamsForTest != null) return quic
        val limit = connectTimeoutMillis.milliseconds
        return if (quic.handshakeTimeout <= limit) quic else quic.toBuilder().apply { handshakeTimeout = limit }.build()
    }

    /**
     * Whether [data] goes out in 0-RTT on a connection still handshaking (as `Http3Request.allowEarlyData` admits it: the
     * engine's `earlyData`, a safe method, no body; never a WebSocket). Every other request waits for the handshake first.
     */
    private fun goesEarly(data: HttpRequestData): Boolean =
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        config.http3.earlyData.enabled && !data.attributes.contains(WEBSOCKETS_KEY) &&
            data.method.value in io.kuicksilver.http3.Http3EarlyDataPolicy.SAFE_METHODS &&
            data.body.unwrap() is OutgoingContent.NoContent

    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private val stallSettings =
        StallSettings(config.http3.stall.probeTimeouts, config.http3.stall.minSilence, config.http3.stall.abandonAfter)

    /** The stall monitors of connections requests watch ([monitorFor]), under [monitorsLock]; each leaves as its connection ends. */
    private val monitors = HashMap<Http3Connection, H3StallMonitor>()

    /** Guards [monitors] alone, so watching a connection never waits for the pool's [lock]. */
    private val monitorsLock = Mutex()

    /** Connections that stalled and are not over yet: [usable] is false for them and [acquire] refuses them. */
    private val stalledConnections = io.kuicksilver.native.SharedMap<Http3Connection, Stall>()

    /**
     * Judges a stalled connection's alternative (the engine's; a stall during a response body happens after the request
     * left the engine's fallback): with its `origin|alternative` key, the network the connection worked on, what to call
     * once the calls to come avoid the alternative, and whether it is broken alone ([H3StallMonitor.brokenAlone]). True
     * when it was marked broken.
     */
    internal var stallJudge: (suspend (String, Long, () -> Unit, suspend () -> Boolean) -> Boolean)? = null

    /** A stall was judged, with whether it marked the alternative broken (tests). */
    internal var stallJudgedForTest: ((Boolean) -> Unit)? = null

    /** Counts the network changes the engine saw (it writes this under its Alt-Svc lock): what [NetworkTag] compares with. */
    @kotlin.concurrent.Volatile
    internal var networkEpoch: Long = 0

    /** An attempt that begins now: one that takes no connection failed on the network in use. */
    internal fun newAttempt(): AttemptNetwork = AttemptNetwork(NetworkTag(networkEpoch))

    /** A connection ended without ever stalling after it carried a whole exchange for `origin|alternative` (the engine's). */
    internal var exchangeCompleted: ((String) -> Unit)? = null

    /** Called once per stalled connection, after the pool dropped it and before the requests that may go again are released (tests). */
    internal var stalledForTest: ((Http3Connection) -> Unit)? = null

    /** A watched exchange's whole response arrived (tests). */
    internal var receivedForTest: ((path: String) -> Unit)? = null

    /** Test hook: an exchange's socket timeout expired, before its request is cancelled (and its stream reset). */
    internal var socketTimeoutForTest: (() -> Unit)? = null

    /** Stall monitors whose watching loop runs now: a request watches their connection (tests). */
    internal val stallWatchLoopsForTest = kotlinx.coroutines.flow.MutableStateFlow(0)

    /** Stall monitors not over yet: their connection has not ended (tests). */
    internal val stallMonitorsForTest = kotlinx.coroutines.flow.MutableStateFlow(0)

    /** Liveness PINGs the stall monitors sent (tests). */
    internal val stallPingsForTest = kotlin.concurrent.atomics.AtomicLong(0)

    /** A stall monitor ended with its connection and its stall mark is gone, with whether that lowered a stall's backoff (tests). */
    internal var stallMonitorEndedForTest: ((Boolean) -> Unit)? = null

    /** Wake-ups of the stall monitors' loops (tests). */
    internal val stallPollsForTest = kotlin.concurrent.atomics.AtomicLong(0)

    private val monitorScope: CoroutineScope get() = migrationScope ?: CoroutineScope(kotlinx.coroutines.Dispatchers.Default)

    private fun warn(
        message: String,
        cause: Throwable?,
    ) {
        if (events.logger.isEnabled(io.kuicksilver.quic.LogLevel.Warn)) events.logger.log(io.kuicksilver.quic.LogLevel.Warn, message, cause)
    }

    /**
     * The stall monitor of [conn], [entry]'s, started at its first use. On a stall the connection is dropped from the pool at once, under
     * the pool's lock (a request that looked it up before is refused in [acquire]), before the waits of the repeatable
     * requests on it end; the engine judges the alternative ([judge]).
     */
    private suspend fun monitorFor(
        entry: H3Entry,
        conn: Http3Connection,
    ): H3StallMonitor =
        monitorsLock.withLock {
            monitors[conn] ?: H3StallMonitor(
                conn,
                stallSettings,
                clockFn,
                config.time,
                onStall = { stall, watched ->
                    stalledConnections.update { it + (conn to stall) }
                    // drained: no new request or session goes on it, and it closes at its last release (requests, WebSockets
                    // and WebTransport sessions alike), so a path that comes back lets what runs on it finish
                    lock.withLock {
                        connections.values.filter { it.deferred.getCompletedOrNull() === conn }.forEach {
                            it.stall = stall
                            retireUnderEveryKey(it)
                            it.drain()
                        }
                        retired.filter { it.deferred.getCompletedOrNull() === conn }.forEach {
                            it.stall = stall
                            it.drain()
                        }
                    }
                    // silence on a connection without its socket says nothing about the alternative
                    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                    if (!conn.quic.activeSocketLost()) for ((key, tcpReaches) in watched) judge(entry, stall, key, tcpReaches)
                    warn(stall.exception(null).message ?: "HTTP/3 connection stalled", null)
                    stalledForTest?.invoke(conn)
                },
                onCompleted = { keys -> keys.forEach { k -> exchangeCompleted?.invoke(k) } },
                warn = ::warn,
                polled = { stallPollsForTest.addAndFetch(1) },
                looping = { d -> stallWatchLoopsForTest.update { it + d } },
                pinged = { stallPingsForTest.addAndFetch(1) },
            ).also { m ->
                monitors[conn] = m
                stallMonitorsForTest.update { it + 1 }
                H3StallMonitor.launch(monitorScope, m) { lowered ->
                    stallMonitorsForTest.update { it - 1 }
                    stalledConnections.update { it - conn }
                    stallMonitorEndedForTest?.invoke(lowered)
                    monitorScope.launch { monitorsLock.withLock { monitors.remove(conn) } }
                }
            }
        }

    /**
     * Has the engine judge [stall] of [entry]'s connection for [key], once per connection and key ([Stall.claim]); returns
     * once the calls to come avoid the alternative. The connection stays open while it is judged, for the answer that says
     * the path is back.
     */
    @OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class)
    private suspend fun judge(
        entry: H3Entry,
        stall: Stall,
        key: String,
        tcpReaches: suspend () -> Boolean,
    ) {
        val judge = stallJudge ?: return
        val monitor = monitorsLock.withLock { monitors[entry.deferred.getCompletedOrNull()] } ?: return
        if (!stall.claim(key)) return
        val avoided = CompletableDeferred<Unit>()
        val counted = entry.use()
        // atomic: what is held is given back also when the engine closes before it runs
        monitorScope.launch(start = CoroutineStart.ATOMIC) {
            var broken = false
            try {
                broken =
                    monitor.held {
                        judge(key, entry.network.epoch, { avoided.complete(Unit) }) {
                            monitor.brokenAlone(stall, config.connectTimeout, tcpReaches)
                        }
                    }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                warn("HTTP/3 stall bookkeeping failed", e)
            } finally {
                if (!broken) stall.unclaim(key)
                avoided.complete(Unit)
                if (counted) entry.release(clock())
                stallJudgedForTest?.invoke(broken)
            }
        }
        avoided.await()
    }

    /** Connections past their lifetime that still carry requests: closed once they have none. */
    private val retired = ArrayList<H3Entry>()

    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private val idleTimeoutMillis = config.pool.idleTimeout.toMillisOrMax()

    /**
     * How long a request whose call is over may stay in the send buffer without moving ([Http3Response.release], which
     * has a floor for it): see [drainStall].
     */
    private val requestDrainStall = config.pool.drainStall()

    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private val maxLifetimeMillis = config.pool.maxConnectionLifetime?.toMillisOrMax() ?: Long.MAX_VALUE

    /** Set by [close]: nothing binds a new endpoint after it (a request or session after the client closed). */
    @kotlin.concurrent.Volatile
    private var closed = false

    /** Fails once the client is closed: no new endpoint, no new connection. */
    private fun ensureOpen() = check(!closed) { "the client is closed" }

    /**
     * The endpoint a connection to [remote] (an address literal) leaves from, and the address it connects to: the one bound
     * to the loopback address of its family for a loopback destination (127.0.0.0/8 and its IPv4-mapped form, sent to as
     * IPv4; ::1), else the shared one on the wildcard address and [remote] as it is, from [set]: the origins' ([direct]) or
     * the CONNECT-UDP proxies' ([proxyHop]). Each is bound once, at its first use, and closed with the pool. The endpoints
     * of a set share its session cache (the pool's [tickets] for [direct]), so a session ticket resumes whichever endpoint
     * the next connection to that server leaves from; Alt-Svc entries, the address race and the pooled
     * connections do not depend on the endpoint.
     */
    private suspend fun endpointFor(
        remote: InetSocketAddress,
        set: Endpoints = direct,
    ): Pair<Http3Endpoint, InetSocketAddress> {
        val local = loopbackLocalFor(remote)
        val v6 = local?.ipLiteral() == "::1"
        val chosen =
            lock.withLock {
                ensureOpen()
                val bound =
                    when {
                        local == null -> set.wildcard
                        v6 -> set.loopback6
                        else -> set.loopback4
                    }
                bound ?: Http3Endpoint.bind(local ?: InetSocketAddress("0.0.0.0", 0), set.config, h3Settings).also {
                    bound(it)
                    endpointBindStepForTest?.invoke(it, false)
                    // stored first, then [closed] read: [close] (which takes no lock) sets [closed] and then reads the fields,
                    // so either it sees this endpoint and closes it, or this sees [closed] and closes it here
                    when {
                        local == null -> set.wildcard = it
                        v6 -> set.loopback6 = it
                        else -> set.loopback4 = it
                    }
                    endpointBindStepForTest?.invoke(it, true)
                    if (closed) {
                        it.close()
                        when {
                            local == null -> set.wildcard = null
                            v6 -> set.loopback6 = null
                            else -> set.loopback4 = null
                        }
                        throw IllegalStateException("the client is closed")
                    }
                }
            }
        endpointChosenForTest?.invoke(remote, chosen)
        // an IPv4-mapped loopback address (`::ffff:127.0.0.1`) is sent to as IPv4 from the IPv4 loopback endpoint
        return chosen to if (local != null && !v6) remote.unmappedLiteral() else remote
    }

    /**
     * Endpoints the pool no longer connects from because their own socket is gone ([forgetLostEndpoint]), until their last
     * connection ended: a connection on one may still move to a new socket (`http3 { migration }`). Each is closed at the
     * first sweep that finds it without connections ([evictExpired]), or with the pool.
     */
    private val lostEndpoints = kotlin.concurrent.atomics.AtomicReference(emptyList<Http3Endpoint>())

    /** Test hook: how many endpoints with a lost socket the pool still keeps for their connections. */
    internal fun lostEndpointsForTest(): Int = lostEndpoints.load().size

    /**
     * Whether [e], from a connect, says that the endpoint it left from can make no connection any more: its own socket is
     * gone (`SocketDefunctException`: the system took it away, as iOS does to the sockets of a suspended app), or the
     * endpoint ended (`EndpointClosing`: its socket failed for good) while the pool is open.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private fun endpointIsLost(e: Throwable): Boolean =
        generateSequence(e) { it.cause }
            .take(MAX_CAUSE_DEPTH)
            .any { it is io.kuicksilver.quic.SocketDefunctException || it is QuicException.EndpointClosing }

    /**
     * [connect] from the endpoint for [remote] ([endpointFor]). When that endpoint is lost ([endpointIsLost]), the pool
     * forgets it and [connect] runs once more, from the endpoint bound in its place: the pool lives as long as the client,
     * and an endpoint kept past its socket failed every later connection (on iOS, every HTTP/3 connection after the app
     * came back from a suspension, until the process restarted). A second failure is the attempt's.
     */
    private suspend fun <T> connectFrom(
        remote: InetSocketAddress,
        set: Endpoints = direct,
        connect: suspend (Http3Endpoint, InetSocketAddress) -> T,
    ): T {
        val (ep, to) = endpointFor(remote, set)
        try {
            return connect(ep, to)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            if (closed || !endpointIsLost(e)) throw e
            forgetLostEndpoint(set, ep, e)
        }
        val (fresh, again) = endpointFor(remote, set)
        return connect(fresh, again)
    }

    /**
     * Takes [ep] out of [set], unless another attempt that met the same loss already did: the next [endpointFor] binds a
     * new one. An endpoint that ended is closed for good now; one that only lost its socket is kept for the connections
     * still on it ([lostEndpoints]).
     */
    private suspend fun forgetLostEndpoint(
        set: Endpoints,
        ep: Http3Endpoint,
        cause: Throwable,
    ) {
        val forgotten =
            lock.withLock {
                when {
                    set.wildcard === ep -> set.wildcard = null
                    set.loopback4 === ep -> set.loopback4 = null
                    set.loopback6 === ep -> set.loopback6 = null
                    else -> return@withLock false
                }
                true
            }
        if (!forgotten) return
        if (generateSequence(cause) { it.cause }.take(MAX_CAUSE_DEPTH).any { it is QuicException.EndpointClosing }) {
            closeTunnelEndpoint(ep)
        } else {
            lostEndpoints.update { it + ep }
            if (closed) ep.close() // close() may have read the list before this endpoint was in it; it is joined as bound
        }
        runCatching {
            if (events.logger.isEnabled(io.kuicksilver.quic.LogLevel.Info)) {
                events.logger.log(
                    io.kuicksilver.quic.LogLevel.Info,
                    "the socket of the HTTP/3 endpoint on ${ep.localAddress} is gone; new connections leave from a new endpoint",
                    cause,
                )
            }
        }
    }

    /** Test hook: the open connections, then forgets them so the next request connects again (a 0-RTT resumption). */
    internal suspend fun dropConnectionsForTest(): List<Http3Connection> =
        lock.withLock {
            val l = connections.values.distinct().mapNotNull { it.deferred.getCompletedOrNull() }
            connections.clear()
            l
        }

    /** Test hook: the open connections. */
    internal suspend fun connectionsForTest(): List<Http3Connection> =
        lock.withLock {
            connections.values.distinct().mapNotNull { it.deferred.getCompletedOrNull() }
        }

    /**
     * Test hook: the use of each pooled connection (retired ones and extra WebTransport connections aside), as (set up
     * WebTransport-capable, requests and sessions using it). Uses rise before the request or session is handed out, so they
     * read at once; they fall at a release, which [releasesForTest] counts, so a test waits for a fall without polling.
     */
    internal suspend fun activeForTest(): List<Pair<Boolean, Int>> =
        lock.withLock { connections.values.distinct().map { it.webTransport to it.active.load() } }

    /** Test hook: the releases of every connection's use so far (see [activeForTest]). */
    internal val releasesForTest = kotlinx.coroutines.flow.MutableStateFlow(0L)

    internal fun noteReleased() {
        releasesForTest.update { it + 1 }
    }

    /** Entries of the connection map, retired ones included, open or not (the resource probe). */
    internal suspend fun connectionsForProbe(): Int =
        lock.withLock { (connections.values + retired + wtExtras.values.flatten()).distinct().size }

    /** Test hook: the (origin, alternative) entries tracked, retired ones included. */
    internal suspend fun entryCountForTest(): Int =
        lock.withLock { (connections.values + retired + wtExtras.values.flatten()).distinct().size }

    /** Test hook: whether an endpoint (a shared one or a loopback one, of origins or of proxies) is bound. */
    internal val endpointBoundForTest: Boolean get() = direct.bound || proxyHop.bound

    /** WebTransport sessions of this client, open or being set up (the `http3 { webTransport { maxSessions } }` cap, a test hook and the resource probe). */
    internal val webTransportSessions = kotlinx.coroutines.flow.MutableStateFlow(0)

    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private val maxSessions = config.http3.webTransport.maxSessions

    init {
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        require(config.http3.webTransport.maxSessions >= 1) {
            "http3 { webTransport { maxSessions } } must be at least 1, not ${config.http3.webTransport.maxSessions}"
        }
        // checked here under the name the application set: the SETTINGS builder below would name webTransport { maxSessions }
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        require(config.http3.webTransport.maxSessionsPerConnection in 1..65_535) {
            "http3 { webTransport { maxSessionsPerConnection } } must be 1..65535, not ${config.http3.webTransport.maxSessionsPerConnection}"
        }
    }

    /** The engine's HTTP/3 settings with WebTransport and Extended CONNECT on: a WebTransport-capable connection's. */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private val wtSettings: io.kuicksilver.http3.Http3Settings =
        h3Settings
            .toBuilder()
            .apply {
                enableConnectProtocol = true
                webTransport {
                    enabled = true
                    maxSessions = config.http3.webTransport.maxSessionsPerConnection
                }
            }.build()

    /**
     * WebTransport-capable connections beyond the pooled one of their (origin, address) key, by key: made when the server
     * refused another session on the pooled one (its limit, draft-17 section 5.2) or a session could not join it (no flow
     * control, section 5.1). Sessions share them too; each closes with its last session (it is retired from the start).
     * Under [lock].
     */
    private val wtExtras = HashMap<String, MutableList<H3Entry>>()

    /**
     * Test hook: runs in [webTransport] once a connection was picked, before the CONNECT ("connection"), and once the
     * session is open, before it is tracked ("connected").
     */
    internal var webTransportStepForTest: (suspend (step: String) -> Unit)? = null

    /**
     * A WebTransport session to [url] (`HttpClient.webTransport`): on the pooled WebTransport-capable connection of the URL's
     * host and port (RFC 9114 section 3.3), made or swapped in for a request-only one as needed ([connectionEntryOnce]),
     * else on an extra one with room, else on a new extra one. A connection the session cannot join is passed over: the
     * HTTP/3 layer refuses a second session without flow control or beyond `webTransportMaxSessions`
     * ([io.kuicksilver.http3.WebTransportException.ConnectionFull]), and a server's H3_REQUEST_REJECTED (its limit, section 5.2; nothing of the
     * request was processed, RFC 9114 section 4.1.1) marks the connection full at its current count. At most two refusals,
     * then the server's answer is the caller's. At most `http3 { webTransport { maxSessions } }` sessions are open at once; one more fails
     * at once (IllegalStateException), nothing queues. An explicit QUIC limit the sessions of a connection do not fit fails it
     * with IllegalArgumentException ([KuicksilverEngineConfig.requireWebTransportFits]).
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    suspend fun webTransport(
        url: io.ktor.http.Url,
        request: io.kuicksilver.http3.Http3Request,
        protocols: List<String>,
        connectTimeoutMillis: Long,
        // an endpoint of the origin's HTTPS records (RFC 9460 section 3) with its ECH, and the request's resolution that
        // connects to it (RequestDns.connectTo); null: the origin itself, resolved here
        endpoint: H3Target? = null,
        endpointDns: io.kuicksilver.ktor.client.RequestDns? = null,
        // a connection that could not be set up, as the caller tells it from a refused session (the next endpoint)
        unreachable: ((Throwable) -> Throwable)? = null,
        // the session's call as the caller's events know it (one call to a listener); null: made here
        callData: HttpRequestData? = null,
    ): io.kuicksilver.http3.WebTransportSession {
        check(!refusingWebTransport && !closed) { "the client is closed" }
        // an explicit QUIC limit the sessions do not fit, named as the application set it (the HTTP/3 layer would name QuicConfig's)
        config.requireWebTransportFits(quic)
        while (true) {
            val n = webTransportSessions.value
            check(n < maxSessions) { "http3 { webTransport { maxSessions } } ($maxSessions) WebTransport sessions are open on this client" }
            if (webTransportSessions.compareAndSet(n, n + 1)) break
        }
        var handedOut = false
        try {
            val t = endpoint ?: H3Target(url.host, url.host, url.port)
            val data =
                callData ?: io.ktor.client.request
                    .HttpRequestBuilder()
                    .apply {
                        this.url.takeFrom(url)
                        method = HttpMethod("CONNECT")
                        // the session's ct is the request's own, so that its timeouts name it (namedConnectTimeoutMillis):
                        // one source for the deadline and the name (rv-plat14 n-3)
                        setCapability(
                            io.ktor.client.plugins.HttpTimeoutCapability,
                            io.ktor.client.plugins
                                .HttpTimeoutConfig(connectTimeoutMillis = connectTimeoutMillis),
                        )
                    }.build()
            val dns = endpointDns ?: config.newRequestDns(events.dnsObserver(data))
            val passed = HashSet<H3Entry>()
            var refusals = 0
            var lost = 0
            // one deadline for every connection this call sets up or waits for to its target, however many it tries (a
            // session through HTTPS records calls this once per endpoint, each with what the session's deadline has left)
            val deadline =
                config.time.markNow() + connectTimeoutMillis.milliseconds
            while (true) {
                val (e, c) =
                    try {
                        sessionConnection(t, data, dns, passed, connectTimeoutMillis, deadline)
                    } catch (x: CancellationException) {
                        throw x
                    } catch (x: Throwable) {
                        // the server's refusal of this client's credentials is the session's answer, as on the request path
                        // (KuicksilverEngine.openOrUnreachable): every server of the origin would refuse it again
                        if (x.isCredentialRefusal()) throw x
                        throw unreachable?.invoke(x) ?: x
                    }
                val session =
                    try {
                        webTransportStepForTest?.invoke("connection")
                        c.webTransport(request, protocols)
                    } catch (x: Throwable) {
                        e.release(clock())
                        // the connection ended with the server's refusal of this client's credentials after this side's
                        // handshake (RFC 9846 section 4.5.1.3): the session's answer, as in the handshake, not a CONNECT
                        // to send again on another connection (the CONNECT's failure names the end only in its message)
                        if (x !is CancellationException) c.credentialRefusal()?.let { throw it }
                        when {
                            x is io.kuicksilver.http3.WebTransportException.ConnectionFull -> {
                                passed += e
                                continue
                            }

                            x is Http3Exception.RequestNotProcessed && x.neverSent && e.drained -> {
                                throw IllegalStateException(
                                    "WebTransport CONNECT not sent: HttpClient.closeHttp3Connections() took HTTP/3 out of use while " +
                                        "the session was being set up; call webTransport again (or fall back) once HTTP/3 should be used",
                                    x,
                                )
                            }

                            x is Http3Exception.RequestNotProcessed -> {
                                // the server refused it unprocessed (its session limit) or sent GOAWAY, or the connection had
                                // ended before the CONNECT went out (neverSent: before the server's SETTINGS, which the CONNECT
                                // waits for, or when it was due; the HTTP/3 layer's own judgment): another connection.
                                // A refusal while none of our sessions is on the connection is no session limit (its rate,
                                // section 5.2, or its own reasons): another connection would only start a fresh budget there
                                if (!x.neverSent && e.wtSessions.load() == 0) throw x
                                if (!x.neverSent) e.wtFullAt = e.wtSessions.load()
                                passed += e
                                if (++refusals > 2) throw x
                                continue
                            }

                            // the connection was lost as the session joined it (its last user had just left it) with no
                            // SETTINGS from the server yet, so before the CONNECT, which waits for them, could go out. Another
                            // one. Once its HEADERS may have gone out it is never sent again: CONNECT is not idempotent and
                            // the server may have acted on the session (RFC 9110 section 9.2.2; rv-plat13 MAJOR-3). No
                            // SETTINGS proves nothing went out; SETTINGS seen after the failure prove nothing either way (they
                            // may be applied just after the end), so a connection that ended is judged by neverSent above
                            (c.ended() || x is io.kuicksilver.quic.QuicException.ConnectionLost) &&
                                c.peerSettings.value == null && ++lost <= 2 -> {
                                passed += e
                                continue
                            }

                            else -> {
                                throw x
                            }
                        }
                    }
                e.wtSessions.addAndFetch(1)
                handedOut = true
                webTransportStepForTest?.invoke("connected")
                track(session, c, e)
                return session
            }
        } finally {
            if (!handedOut) webTransportSessions.update { it - 1 }
        }
    }

    /** Whether a new session may be tried on this entry's connection [c]: usable, not drained, below the count a server refused. */
    private fun H3Entry.takesSessions(c: Http3Connection): Boolean =
        c.usable() && !drained && (wtFullAt < 0 || wtSessions.load() < wtFullAt)

    /**
     * The connection to try a session to [t] on, counted as in use ([H3Entry.active]): the pooled one, else an extra one,
     * else a new extra one, none of [passed].
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun sessionConnection(
        t: H3Target,
        data: HttpRequestData,
        dns: RequestDns,
        passed: Set<H3Entry>,
        connectTimeoutMillis: Long,
        deadline: kotlin.time.TimeMark,
    ): Pair<H3Entry, Http3Connection> {
        // the main connection too is under the session's deadline: a new one after one that ended gets what is left (n4)
        val (main, mc) = byDeadline(data, deadline) { acquire(t, data, dns, wt = true) }
        sessionMainForTest?.invoke(mc)
        if (main !in passed && main.takesSessions(mc)) return main to mc
        main.release(clock())
        // ended since it was counted, by the server's refusal of this client's credentials: the session's answer, not an
        // extra connection's new handshake that would meet it again
        mc.credentialRefusal()?.let { throw it }
        // an extra connection with room, one still being set up included (sessions racing past a full connection share
        // one new connection instead of opening one each, RFC 9114 section 3.3), else a new one; counted under the lock
        val perConnection = wtSettings.webTransportMaxSessions
        val (e, made) =
            lock.withLock {
                val found =
                    wtExtras[t.key]?.firstOrNull { e ->
                        e !in passed &&
                            if (e.deferred.isCompleted) {
                                e.deferred.getCompletedOrNull()?.let { e.takesSessions(it) } == true
                            } else {
                                e.active.load() < perConnection
                            } && e.use()
                    }
                if (found != null) {
                    found to false
                } else if (data.attributes.contains(io.kuicksilver.ktor.client.OpenConnectionOnlyKey)) {
                    throw io.kuicksilver.ktor.client
                        .NoOpenConnection()
                } else {
                    val e =
                        H3Entry(
                            CompletableDeferred(),
                            clock(),
                            webTransport = true,
                            pool = this@H3Pool,
                            origin = t.originHost,
                            network = NetworkTag(networkEpoch),
                        )
                    e.use()
                    e.retire() // kept for the sessions of [t] and closed with its last one
                    wtExtras.getOrPut(t.key) { ArrayList() } += e
                    e to true
                }
            }
        if (made) {
            try {
                val c = connectWebTransport(t, data, dns, connectTimeoutMillis, deadline)
                endWithoutSocket(c, "WebTransport connection to ${originKeyOf(data.url)}") // no migrator follows these
                c.closed.invokeOnCompletion { launchUnderLock { wtExtras[t.key]?.remove(e) } }
                e.deferred.complete(c)
            } catch (x: Throwable) {
                // our own cancellation is not the others': the sessions waiting for it set up another (joinSetup)
                e.deferred.completeExceptionally(if (x is CancellationException) SetupAbandoned(x) else x)
                withContext(NonCancellable) { lock.withLock { wtExtras[t.key]?.remove(e) } }
                e.release(clock())
                throw x
            }
        }
        if (!made) {
            extraWaitersForTest.update { it + 1 }
            try {
                // the joiner rule, as for the pool's connection: the setup's failure is this session's too
                return e to joinSetup(e.deferred, data, deadline)
            } catch (x: LookAgain) {
                e.release(clock())
                currentCoroutineContext().ensureActive()
                // its opener was cancelled: one of its own, within the session's deadline (connectWebTransport)
                return sessionConnection(t, data, dns, passed + e, connectTimeoutMillis, deadline)
            } catch (x: Throwable) {
                e.release(clock())
                throw x
            }
        }
        return e to e.deferred.getCompletedOrNull()!!
    }

    /** Test hook: runs in a WebTransport session's choice of a connection once the pool's main one was counted for it. */
    internal var sessionMainForTest: (suspend (Http3Connection) -> Unit)? = null

    /** Test hook: runs inside the setup of an extra WebTransport connection, within its timeout. */
    internal var extraConnectForTest: (suspend () -> Unit)? = null

    /** Test hook: WebTransport sessions that took an extra connection another session opened, one being set up included. */
    internal val extraWaitersForTest = kotlinx.coroutines.flow.MutableStateFlow(0)

    /** Runs [block] under [lock] from a completion handler (which cannot suspend). */
    private fun launchUnderLock(block: () -> Unit) {
        (migrationScope ?: CoroutineScope(kotlinx.coroutines.Dispatchers.Default)).launch { lock.withLock { block() } }
    }

    /**
     * Tracks [session] on [entry]'s connection [connection] until it ends: the connection stays in use ([H3Entry.active])
     * while it is open and until its CONNECT stream ended both ways (its close capsule and FIN answered, within
     * [EXCHANGE_END_TIMEOUT]), so a connection that closes with its last user never cuts the session's close short; then
     * it idles as any pooled connection (an extra one closes). A session that opened on a connection [goAwayAll] drained
     * meanwhile is drained at once.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun track(
        session: io.kuicksilver.http3.WebTransportSession,
        connection: Http3Connection,
        entry: H3Entry,
    ) {
        val pair = session to connection
        sessions.update { it + pair }
        session.closed.invokeOnCompletion {
            sessions.update { s -> s - pair }
            entry.wtSessions.addAndFetch(-1)
            webTransportSessions.update { n -> n - 1 }
            (migrationScope ?: CoroutineScope(kotlinx.coroutines.Dispatchers.Default)).launch {
                try {
                    withTimeoutOrNull(EXCHANGE_END_TIMEOUT) {
                        // the exchange's end, or the connection's (which ends the exchange without telling it)
                        @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                        val exchange = launch { awaitWebTransportExchangeEnd(session) }
                        kotlinx.coroutines.selects.select {
                            exchange.onJoin {}
                            connection.closed.onAwait {}
                        }
                        exchange.cancel()
                    }
                } finally {
                    entry.release(clock())
                }
            }
        }
        if (entry.drained) {
            withTimeoutOrNull(GOAWAY_TIMEOUT) { runCatching { if (!connection.closed.isCompleted) connection.goAway() } }
            runCatching { session.drain() } // bounded by drain's own limit
        }
    }

    /**
     * A WebTransport-capable QUIC connection to the origin of [t] outside the pool map (an extra one): the engine's
     * endpoint, trust and QUIC settings with WebTransport, Extended CONNECT and `reset_stream_at` on (draft-17 sections 3.1,
     * 4.4). [connectTimeoutMillis] bounds the lookup and the handshakes, raced over the resolved addresses.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun connectWebTransport(
        t: H3Target,
        data: HttpRequestData,
        dns: RequestDns,
        connectTimeoutMillis: Long,
        deadline: kotlin.time.TimeMark,
    ): Http3Connection {
        // the deadline itself, not whole milliseconds of it: the timeout never fires before it
        val left = -deadline.elapsedNow()
        if (!left.isPositive()) throw data.connectTimeoutException(config, null)
        ensureOpen()
        val route = dns.echRoute(t.originHost, t.originHost, t.port) { config.tls.ech.listFor(it) }
        val q = quicWithin(connectTimeoutMillis)
        // set inside the timeout: a handshake that completes as the timeout fires still lands here, never orphaned
        var made: Http3Connection? = null
        val failures = ArrayList<Throwable>()
        val paths = pathsOf(dns, t.originHost)
        try {
            // withTimeoutOrNull: only this setup's own timeout is a connect timeout. The caller's (an application's
            // withTimeout around the session) cancels the call, and the sessions waiting for it set up another
            withTimeoutOrNull(left) {
                extraConnectForTest?.invoke()
                made =
                    raceQuic(t.originHost, t.port, dns, failures, { _, a -> paths?.answered(a) }, paths = paths) { a, _ ->
                        connectFrom(checkNotNull(a.destination)) { ep, to ->
                            connectNoting(a) {
                                // ECH (RFC 9849), retried once on a new connection after a rejection (section 6.1.6)
                                withEchRetry(
                                    route,
                                ) { offer ->
                                    ep.connect(
                                        to,
                                        config.tlsConfigFor(t.givenHost, listOf(Http3Endpoint.H3), quic = true, ech = offer),
                                        q,
                                        wtSettings,
                                    )
                                }
                            }
                        }
                    }
            }
        } catch (e: Throwable) {
            made?.let(::goAwayAndClose)
            throw e
        }
        return made ?: throw data
            .connectTimeoutException(
                config,
                io.kuicksilver.ktor.client
                    .SetupTimedOut(data.budgetCapped()),
            ).withAttempts(failures)
    }

    /** What a setup knows of the addresses, kept where a connection may be handed out before its handshake (0-RTT). */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private fun pathsOf(
        dns: RequestDns,
        originHost: String,
    ): QuicPaths? = if (config.http3.earlyData.enabled) QuicPaths(reachability.load(), dns.sort(), originHost) else null

    /**
     * Happy Eyeballs over QUIC (RFC 8305, [raceAddresses]): the handshakes to [host]'s addresses, as [dns] resolves them
     * one family at a time, sorted by RFC 6724 with the families alternating, one `network { happyEyeballsDelay }` apart or as soon
     * as one failed or has no route; the first handshake to complete wins, the others are cancelled (a cancelled QUIC connect closes the
     * connection it started) or, when they completed too, closed. With `earlyData` ([paths] is given then) the addresses
     * that completed a handshake on this network go before the others of their rank (RFC 8305 section 4), those that were
     * silent last ([QuicReachability]). An attempt at one that completed a handshake returns as soon as it can send 0-RTT (a
     * resumed session) and wins at once; its handshake failing later fails the requests sent on it, which then fall back as
     * before, and the next setup races that address again. An attempt at any other address wins with its handshake only, and
     * resumes only when the race has no address that answered and awaits none ([QuicPaths.mayResume]).
     * When the race failed, the failure reported is a refusal (CONNECTION_REFUSED, no broken mark) only when every address
     * with a route, and every other one that answered, refused, else the last other failure of those ([quicRaceFailure]). An
     * attempt without a route that the race's failure ends goes to [cut].
     */
    private suspend fun raceQuic(
        host: String,
        port: Int,
        dns: RequestDns,
        failures: MutableList<Throwable>,
        connected: (Http3Connection, TcpAddress) -> Unit = { _, _ -> },
        chooseFailure: (List<Throwable>) -> Throwable = ::quicRaceFailure,
        paths: QuicPaths? = null,
        viaProxy: Boolean = false,
        cut: (QuicAttemptProgress, Throwable) -> Unit = { _, _ -> },
        connect: suspend (QuicAttemptProgress, TcpAddress) -> Http3Connection,
    ): Http3Connection {
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        val delay = config.network.happyEyeballsDelay ?: kotlin.time.Duration.INFINITE
        val sort = paths?.sort ?: dns.sort()
        val attempts = kotlin.concurrent.atomics.AtomicReference(emptyMap<TcpAddress, QuicAttemptProgress>())
        return raceAddresses(
            host,
            dns.resolution(host, port).let { paths?.watching(it) ?: it },
            delay,
            paths?.let { it::order } ?: io.kuicksilver.ktor.network
                .defaultOrder(sort),
            connect = { a ->
                val attempt =
                    QuicAttemptProgress(
                        InetSocketAddress(a.hostText, a.port),
                        viaProxy,
                        address = if (viaProxy) null else a,
                        time = config.time,
                    )
                attempts.update { it + (a to attempt) }
                connect(attempt, a).also { connected(it, a) }
            },
            close = ::goAwayAndClose,
            failures = failures,
            chooseFailure = chooseFailure,
            unreachable = { a -> paths?.unreachable(a) == true },
            noRoute = { a -> sort.sourceOf(a) == null },
            // asked afresh, not of the sort's memo: the first probe was wrong, or an address or route came up since; an answer of
            // the server's shows that there is one
            routeFound = { a -> attempts.load()[a]?.heard() == true || dns.sort().sourceOf(a) != null },
            cut = { a, e -> attempts.load()[a]?.let { cut(it, e) } },
            // the source probe can be wrong: a failure after an answer of the server's (its refused certificate) counts
            saysNothing = { a, e, withoutRoute -> withoutRoute && attempts.load()[a]?.answered(e) != true },
        )
    }

    /**
     * Set by the engine's `close()` itself, before its asynchronous cleanup: no new WebTransport session starts then.
     * Requests already running keep the endpoint until the cleanup ([close]) ends it.
     */
    @kotlin.concurrent.Volatile
    private var refusingWebTransport = false

    /** The client is closing: [webTransport] refuses from now on. */
    fun refuseWebTransport() {
        refusingWebTransport = true
    }

    /** Drops the pool's session tickets: the engine's cleanup calls it after [close]. */
    suspend fun closeSessions() {
        tickets.close()
        proxyTickets.close()
        tunnelTickets.close()
    }

    /**
     * The session tickets of tunnelled connections, one cache per CONNECT-UDP proxy route (`ConnectUdpProxy.ticketRoute`),
     * never shared with direct connections ([RouteTickets]; RFC 9298 section 7 hides the client's address from the origin).
     */
    private val tunnelTickets = RouteTickets()

    /** Tests: the cache of a proxy route, null before its first tunnel; and the direct connections'. */
    internal suspend fun tunnelTicketsForTest(route: TicketRoute): io.kuicksilver.tls.SessionCache? = tunnelTickets.peekForTest(route)

    internal val directTicketsForTest: io.kuicksilver.tls.SessionCache get() = tickets

    /** Tests: the session cache of the connections to CONNECT-UDP proxies. */
    internal val proxyTicketsForTest: io.kuicksilver.tls.SessionCache get() = proxyTickets

    /** Tests: the session cache the latest tunnelled endpoint was built with. */
    @kotlin.concurrent.Volatile
    internal var tunnelTicketsUsedForTest: io.kuicksilver.tls.SessionCache? = null

    /** Test hook: runs once the race to a CONNECT-UDP proxy has a connection, in place of the start of its CONNECT-UDP request. */
    internal var proxyConnectedForTest: (suspend (Http3Connection) -> Unit)? = null

    /**
     * The pool's own coroutines when it has no [migrationScope] (the resumption backoff's ticket drops and watchers): cancelled
     * by [close], so none outlives the pool.
     */
    private val ownScope = CoroutineScope(kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default)

    /**
     * Before [close], once the engine's calls are over: each open connection gets up to [ORDERLY_CLOSE_TIMEOUT] (as an
     * HTTP/1.1 connection's close_notify) for the peer to acknowledge what it sent, so its close does not go out over
     * undelivered frames, and then closes with H3_NO_ERROR, repeating the CONNECTION_CLOSE once a probe timeout later
     * (at most [CLOSE_REPEAT_CAP]). Closing the endpoints sends the close once and closes the socket right after it (RFC
     * 9000 section 10.2 allows it), so a frame still in flight then was never repeated: a call that failed just before (a
     * socket timeout during the upload, a cancellation) reset its stream with H3_REQUEST_CANCELLED (RFC 9114 section 4.1.1),
     * and when that packet and the close were both lost (a server whose receive buffer the upload had filled: about 208
     * KiB on Linux and Android by default), the server learned of neither, and kept the request and the connection until
     * its idle timeout (30 s; found on the API 24 emulator by the vendored contract test
     * `testSocketTimeoutWriteFailOnWritePerRequestAttributes`). Now the frames still unacknowledged after one probe timeout without
     * the connection's backoff (at most half the bound) go again, within the congestion window (`probeUnsettled`, no wait for
     * a probe timeout that a backoff may have put past the bound), and again after twice that wait, and so on, each wait
     * twice the one before (RFC 9002 section 6.2.1's backoff, at most half the bound) until the bound; a frame
     * acknowledged within that time is not sent twice (RFC 9002 section 6.2.1: the probe timeout is the time its
     * acknowledgment may take); loss recovery (RFC 9002 section 6) repeats them meanwhile. An acknowledgment also tells that the
     * server read what came before, so the close then finds room; the close's one repeat covers a close lost on its own
     * (quic-go and picoquic answer packets in their closing state; a peer that lost the close may send none). The
     * client's WebTransport sessions on a connection are closed first (WT_CLOSE_SESSION, section 6 of
     * draft-ietf-webtrans-http3), within the same bound. Connections still being set up are not waited for, a 0-RTT
     * connection whose handshake has not completed among them (its setup returns before the handshake does): only a
     * safe method without a body goes on it before then (`goesEarly`; an upload waits for the handshake), and on a path
     * that answers nothing (a QUIC setup that lost the race to TCP on a network that drops UDP) its wait took the whole
     * bound and the close's repeat, about 1.25 s of every engine close there, for acknowledgments that could not come.
     *
     * The bound is a flat one, unlike [goAwayAndClose]'s, however steadily a server takes the rest of an upload whose call is
     * over: the application waits for this close. Within it the server's end of such a request's stream is awaited, too
     * ([awaitReleased]). It covers the connections the pool was closing already, too, in the same
     * second.
     */
    suspend fun closeOrderly() {
        val open =
            lock.withLock {
                (connections.values + retired + wtExtras.values.flatten())
                    .mapNotNull { it.deferred.getCompletedOrNull() }
                    .plus(closing.load())
                    .filter { !it.ended() }
                    .distinct()
            }
        if (open.isEmpty()) return
        val wt = sessions.load()
        val bound = orderlyCloseTimeoutForTest
        coroutineScope {
            for (c in open) launch { closeOrderly(c, wt.filter { it.second === c }.map { it.first }, bound) }
        }
    }

    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    private suspend fun closeOrderly(
        c: Http3Connection,
        wt: List<io.kuicksilver.http3.WebTransportSession>,
        bound: kotlin.time.Duration,
    ) {
        val q = c.quic
        // a 0-RTT connection still in its handshake is still being set up: not waited for (checked here, not in the loop
        // of closeOrderly() over the connections, which keeps its ART 7 sites)
        if (!q.isHandshakeComplete) return
        val started = config.time.markNow()
        settleStartedForTest?.invoke(c)
        val settled =
            withTimeoutOrNull(bound) {
                coroutineScope { for (session in wt) launch { runCatching { session.close() } } }
                runCatching { c.goAway() } // before the close, as goAwayAndClose: the settle below waits for it too
                // a frame goes again only once it went unacknowledged for a probe timeout (RFC 9002 section 6.2.1: srtt +
                // 4 rttvar + max_ack_delay, the time its acknowledgment may take), at most half the bound: one acknowledged
                // within it is not sent again (no spurious copy), one lost goes again without waiting for the connection's
                // own backed-off probe timeout, which may lie past the bound. Each wait doubles the one before (section
                // 6.2.1: "the PTO period is set to twice its current value"), still at most half the bound: a peer that
                // acknowledges nothing gets a handful of resends within the bound, not one per probe timeout
                var wait = minOf(q.currentPto() ?: (bound / 2), bound / 2)
                var outcome: Boolean? = null
                while (outcome == null) {
                    outcome = withTimeoutOrNull(wait) { q.awaitSendsSettled() }
                    if (outcome == null) {
                        probedForTest?.invoke(c, wait)
                        q.probeUnsettled()
                        wait = minOf(wait * 2, bound / 2)
                    }
                }
                outcome
            }
        val outcome =
            when (settled) {
                true -> SettleOutcome.Settled
                false -> SettleOutcome.Ended
                null -> SettleOutcome.TimedOut
            }
        // what the server's transport acknowledged its handler may still be reading: the close would end it
        if (settled == true) withTimeoutOrNull(bound - started.elapsedNow()) { c.awaitReleased() }
        settledForTest?.invoke(c, outcome, if (outcome == SettleOutcome.TimedOut) q.sendsUnsettled() else null, started.elapsedNow())
        if (outcome == SettleOutcome.Ended || c.ended()) return
        runCatching { c.close(io.kuicksilver.http3.Http3ErrorCode.NO_ERROR, "") }
        val pto = q.currentPto() ?: return
        delay(minOf(pto, CLOSE_REPEAT_CAP))
        q.repeatClose()
    }

    /**
     * Closes [c], which this client chooses to close (idle, past its lifetime, replaced, one connection too many), after a
     * GOAWAY: RFC 9114 section 3.3, "When either endpoint chooses to close the HTTP/3 connection, the terminating endpoint
     * SHOULD first send a GOAWAY frame (Section 5.2) so that both endpoints can reliably determine whether previously sent
     * frames have been processed". The one way this pool closes a connection while the client is open; [closeOrderly] does
     * the same for the client's own close. The close waits until the server acknowledged the GOAWAY and what a request whose
     * call is over still had to send ([Http3Response.release]), and then until it ended that request's stream or the bound of
     * `release` for that passed ([awaitReleased]: acknowledged is not read, and a close ends the handler that reads). It
     * waits in a coroutine of its own that closes [c] also when it is cancelled. Nobody waits for it, so unlike
     * [closeOrderly] it is bounded by standing still: as long as the server
     * acknowledges stream data or datagrams every [ORDERLY_CLOSE_TIMEOUT] (or eight probe timeouts, when longer; a path that
     * is gone answers nothing), and [CLOSE_DRAIN_LIMIT] at most, or until the client is closed. A connection that ended, whose
     * handshake has not completed (nothing on it was processed yet) or whose socket is gone is closed at once.
     */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class, kotlinx.coroutines.DelicateCoroutinesApi::class)
    internal fun goAwayAndClose(c: Http3Connection) {
        try {
            beforeCloseForTest?.invoke(c)
            if (c.ended() || !c.quic.isHandshakeComplete || c.quic.activeSocketLost()) {
                c.close()
                closing.update { it - c }
                return
            }
        } catch (e: Throwable) {
            closing.update { it - c }
            throw e
        }
        closing.update { it + c }
        closers.launch(start = CoroutineStart.ATOMIC) {
            try {
                closingForTest?.invoke(c)
                withTimeoutOrNull(orderlyCloseTimeoutForTest) { runCatching { c.goAway() } }
                if (c.quic.awaitSendsSettled(orderlyCloseTimeoutForTest, CLOSE_DRAIN_LIMIT)) c.awaitReleased()
            } finally {
                try {
                    c.close()
                } finally {
                    closing.update { it - c }
                }
            }
        }
    }

    /**
     * Where [goAwayAndClose] waits, and the connections it waits for: not among the engine's background work, which ends before
     * [closeOrderly]. That close takes them over within its own bound; [close] ends what is left.
     */
    private val closers = CoroutineScope(monitorScope.coroutineContext.minusKey(Job) + kotlinx.coroutines.SupervisorJob())
    private val closing = kotlin.concurrent.atomics.AtomicReference(emptySet<Http3Connection>())

    /** Tests: a [closeOrderly] now waits for [c] as one the pool is closing. */
    internal fun isClosingForTest(c: Http3Connection): Boolean = c in closing.load()

    /** Test hook: [goAwayAndClose] has a connection to close, and sends its GOAWAY once this returns. */
    @kotlin.concurrent.Volatile
    internal var closingForTest: (suspend (Http3Connection) -> Unit)? = null

    /** Test hook: called with each connection [goAwayAndClose] is given; what it throws is that close's failure. */
    @kotlin.concurrent.Volatile
    internal var beforeCloseForTest: ((Http3Connection) -> Unit)? = null

    /** How one connection's wait in [closeOrderly] ended (tests). */
    internal enum class SettleOutcome { Settled, Ended, TimedOut }

    /** Test hook: [closeOrderly] starts waiting for a connection (suspends that wait until it returns). */
    internal var settleStartedForTest: (suspend (Http3Connection) -> Unit)? = null

    /** Test hook: [closeOrderly] sends a connection's unacknowledged frames again, after waiting the given time for them. */
    internal var probedForTest: ((Http3Connection, kotlin.time.Duration) -> Unit)? = null

    /** Test hook: how a connection's wait in [closeOrderly] ended, what it still waited for when it timed out, and how long it took. */
    internal var settledForTest: ((Http3Connection, SettleOutcome, String?, kotlin.time.Duration) -> Unit)? = null

    /** The bound of [closeOrderly], [ORDERLY_CLOSE_TIMEOUT] (a test hook). */
    internal var orderlyCloseTimeoutForTest: kotlin.time.Duration = ORDERLY_CLOSE_TIMEOUT

    fun close() {
        ownScope.cancel()
        closers.cancel()
        refusingWebTransport = true
        closed = true
        direct.close()
        proxyHop.close()
        // the tunnels' (one per connection through a CONNECT-UDP proxy), and the ones kept past their socket ([lostEndpoints])
        for (ep in endpoints.load()) ep.close()
    }

    /**
     * Every endpoint this pool bound and has not seen finish closing: the direct ones, the proxy hop's and the CONNECT-UDP
     * tunnels' ([bound]). [closeAndJoin] waits for them; a tunnel's leaves once its own close finished ([closeTunnelEndpoint]).
     */
    private val endpoints = kotlin.concurrent.atomics.AtomicReference(emptySet<Http3Endpoint>())

    /** Where the endpoint of an ended tunnel closes and is then forgotten (not [ownScope]: [close] cancels that one). */
    private val tunnelCloses = CoroutineScope(kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default)

    /** Notes a newly bound endpoint for [closeAndJoin]; the binder reads [closed] after this and closes it when it is set. */
    private fun bound(ep: Http3Endpoint) {
        endpoints.update { it + ep }
    }

    /** Closes a tunnel's endpoint (its connection ended, or its setup failed) and forgets it once it finished closing. */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, kotlinx.coroutines.DelicateCoroutinesApi::class)
    private fun closeTunnelEndpoint(ep: Http3Endpoint) {
        ep.close()
        tunnelCloses.launch(start = kotlinx.coroutines.CoroutineStart.ATOMIC) {
            try {
                ep.closeAndJoin()
            } finally {
                endpoints.update { it - ep }
            }
        }
    }

    /**
     * [close], then waits until every endpoint of the pool finished closing: each connection on it closed and its qlog trace
     * closed (`QuicEndpoint.closeAndJoin`), the sockets released. Each endpoint leaves [endpoints] once joined, and the set
     * is read again until it is empty: an endpoint bound while this runs (its binder sees [closed] and closes it) is joined
     * too. Taking the [lock] once waits for a direct or proxy-hop bind in progress to have noted its endpoint. The closes of
     * ended tunnels still running ([closeTunnelEndpoint]) are joined, not cancelled, before [tunnelCloses] goes.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    suspend fun closeAndJoin() {
        close()
        lock.withLock {}
        while (true) {
            val left = endpoints.load()
            if (left.isEmpty()) break
            for (ep in left) {
                ep.closeAndJoin()
                endpoints.update { it - ep }
            }
        }
        tunnelCloses.coroutineContext[Job]!!
            .children
            .toList()
            .forEach { it.join() }
        tunnelCloses.cancel()
    }

    /** Tests: the endpoints [closeAndJoin] would still wait for. */
    internal val endpointCountForTest: Int get() = endpoints.load().size

    /**
     * Whether [this] ended: its HTTP/3 session took note, or its QUIC transport ended before that (the session learns of
     * the end in a coroutine of its own, so for a moment its `closed` is not complete while every stream already failed).
     * A request is never handed such a connection: it would fail there and fall back to TCP instead of opening a new one.
     */
    private fun Http3Connection.ended(): Boolean = closed.isCompleted || quic.closed.isCompleted

    private fun Http3Connection.usable(): Boolean =
        !ended() && goAwayReceived.value == null && stalledConnections.load()[this] == null && !withoutSocket()

    /** How a connection's migrator (`http3 { migration }`) stands, for a loss of the connection's socket. */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private class Following(
        private val migrator: io.kuicksilver.quic.NetworkMigrator<*>,
    ) {
        /**
         * The migrator knows the network the connection is on, so it replaces the connection's socket: one lost from now on,
         * and one that went before (it asks as a network comes). Read from the migrator, not from a copy of what it told: a
         * loss right after it learned the network would find the copy behind, and end a connection it is moving.
         */
        val network: Boolean get() = migrator.network.value != null

        /** An attempt failed, or the network went: the connection stays where it is until another network comes. */
        @kotlin.concurrent.Volatile var waiting = false
    }

    /** The connections a migrator follows the network with ([followNetwork]). */
    private val following = io.kuicksilver.native.SharedMap<Http3Connection, Following>()

    /** Tests: whether [c]'s migrator replaces a socket it loses from now on. */
    internal fun replacesSocketForTest(c: Http3Connection): Boolean = following.load()[c]?.network == true

    /** Whether the socket under [this] is gone and no move to another one is under way: no request goes on it. */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    private fun Http3Connection.withoutSocket(): Boolean =
        quic.activeSocketLost() && following.load()[this].let { it == null || !it.network || it.waiting }

    /**
     * Ends [c] at once when its socket is gone (`PathEvent.SocketLost`: iOS takes the sockets of a suspended app, an interface
     * goes away) and nothing moves it to another one: the calls on it fail then, instead of waiting for its idle timeout on
     * a connection nothing leaves or reaches, and the next request opens a new one from a new socket ([connectFrom]). A
     * connection a migrator follows is left to it ([Following]). Watched until [c] ends; a loss before this call is found
     * too. [what] names the connection in the log.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private fun endWithoutSocket(
        c: Http3Connection,
        what: String,
    ) {
        suspend fun check() {
            if (following.load()[c]?.network != true) endLost(c, what)
        }
        val job =
            monitorScope.launch(start = CoroutineStart.UNDISPATCHED) {
                launch(start = CoroutineStart.UNDISPATCHED) {
                    c.quic.pathEvents.collect { if (it is io.kuicksilver.quic.PathEvent.SocketLost) check() }
                }
                check()
            }
        c.closed.invokeOnCompletion { job.cancel() }
    }

    /** [c] ends if its socket is gone, and only then. */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class, io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun endLost(
        c: Http3Connection,
        what: String,
    ) {
        if (!c.quic.endIfSocketLost()) return
        runCatching {
            if (events.logger.isEnabled(LogLevel.Info)) events.logger.log(LogLevel.Info, "$what ended: its socket is gone", null)
        }
    }

    /** WebTransport sessions of this client and their connections ([track]), for [goAwayAll]. */
    private val sessions =
        kotlin.concurrent.atomics.AtomicReference(emptySet<Pair<io.kuicksilver.http3.WebTransportSession, Http3Connection>>())

    /** WebTransport sessions tracked (tests). */
    internal val sessionCountForTest: Int get() = sessions.load().size

    /**
     * `HttpClient.closeHttp3Connections()`. First, under the lock, every pooled connection, every extra WebTransport one
     * and every one that was replaced and still carries requests ([retired]) leaves the pool: an established one is drained ([H3Entry.drain]: no request or session is handed it any more,
     * and a session that opens on it after this is drained at once, [track]), one still being set up is retired (the
     * requests waiting for it use it, and it closes after the last one, or when [evictExpired] finds it unused). Then,
     * concurrently in [scope], every drained connection gets our GOAWAY (RFC 9114 section 5.2; a client announces 0, it
     * accepts no pushes; a CONNECT not sent yet then fails) within [GOAWAY_TIMEOUT] and closes at once when idle, else at its
     * last user; every tracked session gets WT_DRAIN_SESSION (draft-ietf-webtrans-http3 section 4.7) after its connection's
     * GOAWAY, within drain()'s own limit. Returns once those are written or timed out.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    suspend fun goAwayAll(scope: CoroutineScope) {
        val drained = ArrayList<Pair<H3Entry, Http3Connection>>()
        lock.withLock {
            for (e in (connections.values + retired + wtExtras.values.flatten()).distinct()) {
                val c = e.deferred.getCompletedOrNull()
                if (c != null) {
                    e.drain()
                    drained += e to c
                } else if (!e.deferred.isCompleted) {
                    e.retire()
                }
                addRetired(e)
            }
            connections.clear()
            wtExtras.clear()
        }
        val withSession = sessions.load()
        val jobs = ArrayList<Job>()
        for ((e, c) in drained) {
            jobs +=
                scope.launch {
                    withTimeoutOrNull(GOAWAY_TIMEOUT) { runCatching { if (!c.closed.isCompleted) c.goAway() } }
                    if (withSession.none { it.second === c }) e.closeIfIdle()
                }
        }
        for ((session, c) in withSession) {
            jobs +=
                scope.launch {
                    // GOAWAY first, under its own limit; drain() has a 5 s limit of its own, after which it ends the session
                    // as failed, so it runs without an outer one that could cut it short
                    withTimeoutOrNull(GOAWAY_TIMEOUT) { runCatching { if (!c.closed.isCompleted) c.goAway() } }
                    runCatching { session.drain() }
                }
        }
        jobs.joinAll()
    }

    /**
     * Under the lock: [e] joins [retired], and leaves it as soon as its connection ended (or its setup failed), not only
     * at the next [evictExpired]: the probe and [goAwayAll] see live connections only.
     */
    private fun addRetired(e: H3Entry) {
        if (e in retired) return
        retired += e
        e.deferred.invokeOnCompletion { failed ->
            val c = e.deferred.getCompletedOrNull()
            if (failed != null || c == null) {
                launchUnderLock { retired.remove(e) }
            } else {
                c.closed.invokeOnCompletion { launchUnderLock { retired.remove(e) } }
            }
        }
    }

    private fun H3Entry.pastLifetime(now: Long): Boolean = now - createdAt >= maxLifetimeMillis

    /**
     * This entry's connection when a new request may go on it, else null: set up, [usable], neither drained nor past `pool
     * { maxConnectionLifetime }`. The one rule for every look at the pool that hands out a connection or says that there is
     * one; a request that waits for a setup under way takes its connection whatever this says.
     */
    private fun H3Entry.takesRequests(): Http3Connection? =
        deferred.getCompletedOrNull()?.takeIf { it.usable() && !drained && !pastLifetime(clock()) }

    /**
     * Under the lock: [e] takes no new requests and finishes the ones it has ([H3Entry.retire]); it leaves the map under
     * every key it was filed under (a connection [shareSameAddress] shares is filed under several), so a retired entry is
     * never in the map and [goAwayAll] and [evictExpired] see it only in [retired].
     */
    private fun retireUnderEveryKey(e: H3Entry) {
        connections.entries.removeAll { it.value === e }
        addRetired(e)
        e.retire()
    }

    /** The connection to the CONNECT-UDP proxy under each tunnelled connection ([connectThroughUdpProxy]), until that one ends. */
    private val proxyUnder = io.kuicksilver.native.SharedMap<Http3Connection, Http3Connection>()

    /**
     * Whether [c] runs in a tunnel whose proxy is going away: the connection to the proxy got GOAWAY (RFC 9114 section 5.2).
     * The tunnel, a request of that connection, works until the proxy's grace period ends, and is cut then with whatever is
     * on [c], so the next request sets up another one first ([connectionEntryOnce]).
     */
    private fun tunnelLeaving(c: Http3Connection): Boolean = proxyUnder.load()[c]?.goAwayReceived?.value != null

    /**
     * Under the lock: whether the next request sets up a replacement for this entry's connection [c] first ([tunnelLeaving]).
     * Asked wherever a request is given a connection: in [connectionEntryOnce], which starts the setup, and in [acquire] for
     * one the caller found itself ([existing]), which goes there then.
     */
    private fun H3Entry.awaitsNewTunnel(c: Http3Connection): Boolean = replacement == H3Entry.Replacement.None && tunnelLeaving(c)

    /** Tests: [tunnelLeaving]. */
    internal fun tunnelLeavingForTest(c: Http3Connection): Boolean = tunnelLeaving(c)

    /**
     * Under the lock: [e], set up to replace [old] ([tunnelLeaving]), takes its place, and [old] finishes what it carries. When
     * the pool moved on meanwhile (another connection is filed, or `closeHttp3Connections()` retired [e]) [e] serves only the
     * request that set it up.
     */
    private fun replaceTunnel(
        t: H3Target,
        old: H3Entry,
        e: H3Entry,
    ) {
        val filed = connections[t.key]
        if (e.retiring || (filed != null && filed !== old)) return e.retire()
        retired.remove(e)
        if (filed != null) retireUnderEveryKey(old)
        connections[t.key] = e
    }

    /**
     * Under the lock, once [c] was set up for [t] as [e]: the connection of another live entry of the same origin (the same
     * configuration) connected to [c]'s address and port ([H3Entry.connectedTo], literals: no lookup under the lock), if any; [t] is then filed under that entry instead
     * of [e], whose waiters are handed it too ([e] leaves the pool unused). The older connection is kept: it may carry
     * requests already, [c] carries none yet.
     */
    private fun sameAddressAs(
        t: H3Target,
        e: H3Entry,
        c: Http3Connection,
    ): Http3Connection? {
        if (connections[t.key] !== e) return null
        val here = e.connectedTo ?: return null
        for ((k, other) in connections) {
            // a connection of another origin filed here by coalescing is not taken on without its checks (shareSameAddress)
            if (other === e || originOfKey(k) != t.originHost || other.origin != t.originHost) continue
            // a WebTransport-capable connection serves requests too, not the other way round
            if (e.webTransport && !other.webTransport) continue
            val o = other.takesRequests() ?: continue
            val there = other.connectedTo ?: continue
            if (there.sameAs(here)) {
                connections[t.key] = other
                return o
            }
        }
        return null
    }

    /** Test hook: the connections [shareSameAddress] let a destination share (one per sharing). */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    internal val sharedForTest = kotlin.concurrent.atomics.AtomicInt(0)

    /**
     * RFC 9114 section 3.3: "Clients SHOULD NOT open more than one HTTP/3 connection to a given IP address and UDP port,
     * where the IP address and port might be derived from a URI, a selected alternative service (\[ALTSVC\]), a configured
     * proxy, or name resolution of any of these" and "SHOULD avoid creating multiple connections with the same
     * configuration". Before [t] gets a connection of its own, a live connection of the same origin to another destination
     * name (the origin's host, an `Alt-Svc` or HTTPS-record target, an address literal) is looked for whose current remote
     * address and port are among the addresses [t]'s name resolves to now; when one is found, [t] is filed under it and
     * shares it. The same origin means the same configuration: the TLS configuration (server_name, the name the
     * certificate is checked against, trust, client identity) is the origin's, ALPN, QUIC and HTTP/3 settings are the
     * pool's. The address compared is the literal the connection's race connected to ([H3Entry.connectedTo]: no lookup
     * ever runs for it, the comparison is under the lock; a client migration changes only the local side); the destination's
     * addresses are those of its current answers, the NAT64 synthesis of an IPv6-only network included. A setup of the
     * same origin still in its handshake is waited for first, for one Connection Attempt Delay at most. Nothing is resolved
     * when the origin has no other connection.
     *
     * With [coalesce] (`pool { coalescing }`, ADR-0018) a connection of another origin qualifies too, once its handshake is
     * complete (never a 0-RTT one: its server is not authenticated yet), when its certificate passes every check for [t]'s
     * origin and [t]'s name resolves to its address ([checkCoalescing]: RFC 9114 section 3.3, "To use an existing
     * connection for a new origin, clients MUST validate the certificate presented by the server for the new origin server
     * using the process described in Section 4.3.4 of \[HTTP\]"). Such a filing is checked again by every request of [t]
     * (the address now, the certificate once per connection): one that no longer passes, or a request that may not coalesce
     * (a WebSocket, a WebTransport session, the repeat after a 421), leaves it and gets a connection of [t]'s own origin; the
     * other origin's connection is never retired for that, unless its certificate failed for a reason that may apply to its
     * own origins too ([io.kuicksilver.ktor.client.Coalesce.Retire], RFC 9114 section 3.3).
     */
    private suspend fun shareSameAddress(
        t: H3Target,
        dns: RequestDns,
        wt: Boolean = false,
        coalesce: Boolean = false,
    ): H3Entry? {
        // a filing of another origin made by a concurrent request meanwhile is checked for this request too, in another round;
        // a filing that keeps coming back between the rounds is, after the last one, not there for this request at all
        repeat(MAX_SHARE_ROUNDS) {
            val r = shareSameAddressOnce(t, dns, wt, coalesce)
            if (r.done) return r.checked
        }
        return null
    }

    /**
     * What a round of [shareSameAddress] found: [done] false when another origin's connection was filed under the target
     * meanwhile (the next round checks it); [checked] the other origin's entry this request checked and filed (or found
     * filed and checked), which [connectionEntryOnce] may take, and no other.
     */
    private class ShareRound(
        val done: Boolean,
        val checked: H3Entry? = null,
    )

    /** Test hook: runs in [shareSameAddressOnce] between the check of a filed connection and the look for candidates. */
    @kotlin.concurrent.Volatile
    internal var beforeCandidatesForTest: (suspend (H3Target) -> Unit)? = null

    /**
     * Test hook: runs in [shareSameAddressOnce] once a candidate was chosen (and checked), before it is filed, with the
     * target and the origin the chosen connection was set up for.
     */
    @kotlin.concurrent.Volatile
    internal var beforeFilingForTest: (suspend (H3Target, String) -> Unit)? = null

    /** Tests: files the entry of [from] under [under] too, as a concurrent request's coalescing would. */
    internal suspend fun fileUnderForTest(
        from: H3Target,
        under: H3Target,
    ) {
        lock.withLock { connections[from.key]?.let { connections[under.key] = it } }
    }

    /** One round of [shareSameAddress]. */
    private suspend fun shareSameAddressOnce(
        t: H3Target,
        dns: RequestDns,
        wt: Boolean,
        coalesce: Boolean,
    ): ShareRound {
        // a connection of another origin, filed under [t] by an earlier request: used only after this request's own checks
        val filed =
            lock.withLock {
                connections[t.key]?.takeIf { it.origin != t.originHost }?.let { e ->
                    if (coalesce && e.takesRequests() != null) return@let e
                    connections.remove(t.key) // left, never retired: it is its own origin's
                    null
                }
            }
        if (filed != null) {
            when (crossOriginCheck(t, filed, dns)) {
                io.kuicksilver.ktor.client.Coalesce.Yes -> {
                    return ShareRound(true, filed)
                }

                io.kuicksilver.ktor.client.Coalesce.No -> {
                    lock.withLock { if (connections[t.key] === filed) connections.remove(t.key) }
                }

                io.kuicksilver.ktor.client.Coalesce.Retire -> {
                    lock.withLock { if (connections.values.any { it === filed }) retireUnderEveryKey(filed) }
                }
            }
        }
        beforeCandidatesForTest?.invoke(t)
        var refiled = false
        val (candidates, others) =
            lock.withLock {
                val existing = connections[t.key]
                // another origin's, filed by a concurrent request since the check above: not taken unchecked
                if (existing != null && existing.origin != t.originHost) {
                    refiled = true
                    return@withLock emptyList<H3Entry>() to emptyList()
                }
                if (existing != null && (!wt || existing.webTransport) &&
                    (!existing.deferred.isCompleted || existing.takesRequests() != null)
                ) {
                    return ShareRound(true)
                }
                val same =
                    connections.entries
                        .filter { (k, e) ->
                            k != t.key && originOfKey(k) == t.originHost && e.origin == t.originHost && (!wt || e.webTransport) &&
                                (!e.deferred.isCompleted || e.takesRequests() != null)
                        }.map { it.value }
                        .distinct()
                // another origin's: set up, its handshake complete, direct (a key of a CONNECT-UDP tunnel has a third part)
                val other =
                    if (!coalesce) {
                        emptyList()
                    } else {
                        connections.entries
                            .filter { (k, e) ->
                                e.origin != t.originHost && k.count { it == '|' } == 1 && e.connectedTo != null &&
                                    e.takesRequests()?.quic?.isHandshakeComplete == true
                            }.map { it.value }
                            .distinct()
                    }
                same to other
            }
        if (refiled) return ShareRound(false)
        if (candidates.isEmpty() && others.isEmpty()) return ShareRound(true)
        val addresses =
            try {
                dns.answeredDestinations(t.host, t.port).map(Destination::of)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
                return ShareRound(true) // the setup resolves again and reports the failure
            }

        // a sibling still in its handshake has no address yet: its outcome is waited for, for one Connection Attempt Delay
        // at most (RFC 8305 section 5, 250 ms by default), so two names of one address set up at once end as one
        // connection, while a sibling whose handshake stalls (a black-holed alternative) does not hold this one up longer
        // than Happy Eyeballs holds up its next address
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        val waitAtMost = config.network.happyEyeballsDelay ?: kotlin.time.Duration.INFINITE
        if (candidates.isNotEmpty()) {
            withTimeoutOrNull(waitAtMost) {
                for (e in candidates) {
                    e.deferred.join() // completes failed or not: a failed setup is only no candidate
                }
            }
        }
        val match =
            candidates.firstOrNull { e ->
                val remote = e.takesRequests()?.let { e.connectedTo }
                remote != null && addresses.any { it.sameAs(remote) }
            } ?: others.firstOrNull { e ->
                val remote = e.connectedTo
                remote != null && addresses.any { it.sameAs(remote) } &&
                    when (crossOriginCheck(t, e, dns)) {
                        io.kuicksilver.ktor.client.Coalesce.Yes -> {
                            true
                        }

                        io.kuicksilver.ktor.client.Coalesce.No -> {
                            false
                        }

                        io.kuicksilver.ktor.client.Coalesce.Retire -> {
                            lock.withLock { if (connections.values.any { it === e }) retireUnderEveryKey(e) }
                            false
                        }
                    }
            } ?: return ShareRound(true)
        beforeFilingForTest?.invoke(t, match.origin)
        return lock.withLock {
            val existing = connections[t.key]
            if (existing != null && existing !== match && existing.origin != t.originHost) return@withLock ShareRound(false)
            if (existing != null && (!wt || existing.webTransport) &&
                (!existing.deferred.isCompleted || existing.takesRequests() != null)
            ) {
                return@withLock ShareRound(true, existing.takeIf { it === match && it.origin != t.originHost })
            }
            if (match.takesRequests() == null || connections.values.none { it === match }) return@withLock ShareRound(true)
            // a replaced connection of [t] past its lifetime finishes its requests first, as when a new one replaces it; one of
            // another origin is that origin's and is left alone
            val old = existing?.deferred?.getCompletedOrNull()
            if (existing != null && existing.origin == t.originHost && old != null && !old.ended()) {
                retireUnderEveryKey(existing)
            }
            connections[t.key] = match
            sharedForTest.addAndFetch(1)
            ShareRound(true, match.takeIf { it.origin != t.originHost })
        }
    }

    /**
     * [checkCoalescing] of [e] (another origin's connection, set up) for [t]: its server's certificate for [t]'s origin host,
     * and [t]'s name (the origin, or the alternative it goes to) resolving to where [e] is connected.
     */
    private suspend fun crossOriginCheck(
        t: H3Target,
        e: H3Entry,
        dns: RequestDns,
    ): io.kuicksilver.ktor.client.Coalesce {
        val c = e.deferred.getCompletedOrNull() ?: return io.kuicksilver.ktor.client.Coalesce.No
        val remote = e.connectedTo ?: return io.kuicksilver.ktor.client.Coalesce.No
        if (!c.quic.isHandshakeComplete) return io.kuicksilver.ktor.client.Coalesce.No
        val peer =
            io.kuicksilver.ktor.client.CoalescingPeer(
                e.origin,
                remote,
                c.quic.peerCertificates,
                c.quic.handshakeStapleUntil,
                c.quic.handshakeEchStatus == io.kuicksilver.tls.EchStatus.Accepted,
                e.hosts,
            )
        return config.checkCoalescing(
            peer,
            t.originHost,
            t.port,
            // an HTTPS record's endpoint with `ech`: its view, as the TCP side has it, so that the check sees what a
            // connection to it would offer (RFC 9849 section 10.7)
            if (t.ech != null) dns.connectTo(t.host, t.port, t.ech) else dns,
            listOf(Http3Endpoint.H3),
            lookupHost = t.host,
            quic = true,
        ) { own, forHost ->
            events.coalescingRetired(e.origin, t.originHost, own, forHost)
        }
    }

    /** An open connection to [t], connecting (once, shared by concurrent callers) when needed. */
    suspend fun connection(
        t: H3Target,
        data: HttpRequestData,
        dns: RequestDns = config.newRequestDns(events.dnsObserver(data)),
        /** Learns the network of the connection or setup it takes, also when that fails. */
        attempt: AttemptNetwork = newAttempt(),
    ): Http3Connection = connectionEntry(t, data, dns, attempt = attempt).second

    /**
     * [connection] with its handshake complete, for a caller that chooses HTTP/3 only then: a 0-RTT connection is there
     * before the server answered. When the answer is an ECH rejection, no request having been sent, the handshake is tried
     * once more on a new connection with the retry configurations, or without ECH when the server sent none (RFC 9849
     * section 6.1.6), as a rejection within the setup is ([withEchRetry]) and one that reaches a request ([execute]); it
     * gets what the connect timeout has left. Any other end of the handshake is the failure.
     */
    suspend fun handshakenConnection(
        t: H3Target,
        data: HttpRequestData,
        dns: RequestDns,
        /** Learns the network of the connection or setup it took last, also when that fails. */
        network: AttemptNetwork,
    ): Http3Connection {
        val by = config.time.markNow() + data.connectTimeoutMillis(config).milliseconds
        val retries = EarlyEchRetries()
        var rejection: Throwable? = null
        while (true) {
            var entry: H3Entry? = null
            var conn: Http3Connection? = null

            suspend fun attempt(): Http3Connection {
                val (e, c) = connectionEntry(t, data, dns, attempt = network)
                entry = e
                conn = c
                c.quic.awaitHandshake()
                return c
            }
            try {
                val first = rejection ?: return attempt()
                // not through the request's budget (byDeadline): the race's TCP side reads that at the same time
                val left = (-by.elapsedNow()).coerceAtLeast(kotlin.time.Duration.ZERO)
                return withTimeoutOrNull(left) { attempt() } ?: throw data.connectTimeoutException(config, first)
            } catch (x: CancellationException) {
                throw x
            } catch (x: Throwable) {
                val e = entry ?: throw x
                val c = conn ?: throw x
                if (!retries.take(t, dns, e, c, echRejectionIn(x))) throw x
                leave(t, e)
                rejection = x
            }
        }
    }

    /** What one call has used of its repeats after 0-RTT connections whose ECH the server rejected. */
    private class EarlyEchRetries {
        /** Once more with the retry's offer. */
        var withRetryOffer = false

        /** Once more with ECH off after a rejected retry ([EchRoute.earlyRejected]). */
        var withEchOff = false
    }

    /**
     * Whether a call goes on to a new connection after [rejected] ended the 0-RTT connection [c] of [e] (null: it ended
     * otherwise), which uses that repeat up ([resendsAfterEarlyEchRejection], [EchRoute.earlyRejected]).
     */
    private fun EarlyEchRetries.take(
        t: H3Target,
        dns: RequestDns,
        e: H3Entry,
        c: Http3Connection,
        rejected: io.kuicksilver.tls.TlsException.EchRejected?,
    ): Boolean {
        if (rejected == null) return false
        val offeredRetry = e.echOfferedRetry
        if (!resendsAfterEarlyEchRejection(withRetryOffer, c.quic.isHandshakeComplete, offeredRetry, withEchOff)) return false
        val route = t.ech ?: dns.echRoute(t.originHost, t.host, t.port) { config.tls.ech.listFor(it) }
        if (route.earlyRejected(offeredRetry, rejected) == null) return false
        if (offeredRetry) withEchOff = true else withRetryOffer = true
        return true
    }

    private suspend fun connectionEntry(
        t: H3Target,
        data: HttpRequestData,
        dns: RequestDns,
        wt: Boolean = false,
        attempt: AttemptNetwork = newAttempt(),
    ): Pair<H3Entry, Http3Connection> {
        var within: kotlin.time.TimeMark? = null
        while (true) {
            try {
                val by = within ?: return connectionEntryOnce(t, data, dns, wt, attempt)
                // the setup of its own gets only what the call's budget has left
                return byDeadline(data, by) { connectionEntryOnce(t, data, dns, wt, attempt) }
            } catch (j: LookAgain) {
                // the caller that was setting the connection up was cancelled: not a failure of the origin, so this caller
                // starts (or joins) a new setup, by its own budget's end (joinSetup); or a leaving tunnel got no replacement
                within = j.deadline
            }
        }
    }

    /**
     * Runs [block], a setup for [data], with no more than what [deadline] has left ([io.kuicksilver.ktor.client.ConnectBudget],
     * the one owner of "every setup of a call within its ct"): a joiner's own setup after the setup it joined was abandoned,
     * a WebTransport session's new main connection. The request's budget before it is put back after.
     */
    private suspend fun <T> byDeadline(
        data: HttpRequestData,
        deadline: kotlin.time.TimeMark,
        block: suspend () -> T,
    ): T {
        val before = data.attributes.getOrNull(io.kuicksilver.ktor.client.ConnectBudgetKey)
        val named = data.namedConnectTimeoutMillis(config).milliseconds
        data.attributes.put(
            io.kuicksilver.ktor.client.ConnectBudgetKey,
            io.kuicksilver.ktor.client.ConnectBudget
                .remainder(config.time, data.baseConnectTimeoutMillis(config).milliseconds, -deadline.elapsedNow(), named),
        )
        try {
            return block()
        } finally {
            if (before != null) {
                data.attributes.put(io.kuicksilver.ktor.client.ConnectBudgetKey, before)
            } else {
                data.attributes.remove(io.kuicksilver.ktor.client.ConnectBudgetKey)
            }
        }
    }

    /** Test hook: runs in a request that holds a connection, before it waits for the handshake or opens its stream. */
    internal var afterAcquireForTest: (suspend () -> Unit)? = null

    /** Test hook: in [acquire], after a connection was looked up and before it is counted as in use. */
    internal var beforeCountForTest: (suspend (Http3Connection) -> Unit)? = null

    /** Test hook: runs in the caller that sets up a connection, before it connects. */
    internal var beforeSetupForTest: (suspend () -> Unit)? = null

    /** Test hook: runs once a setup's race made its connection, still inside the connect timeout. */
    internal var setupMadeForTest: (suspend () -> Unit)? = null

    /** Test hook: runs in the caller that set up a connection, once the requests waiting for it were released. */
    internal var setupDoneForTest: (suspend () -> Unit)? = null

    /** Test hook: requests sent in 0-RTT on a connection whose ECH was rejected, and sent again ([execute]). */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    internal val echEarlyRetriesForTest = kotlin.concurrent.atomics.AtomicInt(0)

    /** Test hook: callers that waited for a setup another caller started. */
    internal val setupWaitersForTest = kotlinx.coroutines.flow.MutableStateFlow(0)

    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class, io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun connectionEntryOnce(
        t: H3Target,
        data: HttpRequestData,
        dns: RequestDns,
        wt: Boolean,
        attempt: AttemptNetwork,
    ): Pair<H3Entry, Http3Connection> {
        ensureOpen()
        val from = config.nanos() // no mark: this runs for every request
        val limit = data.connectTimeoutMillis(config).milliseconds
        // the entry this setup replaces while it stays in use ([tunnelLeaving])
        var replaces: H3Entry? = null
        val route = t.ech ?: dns.echRoute(t.originHost, t.host, t.port) { config.tls.ech.listFor(it) }
        val openOnly = data.attributes.contains(io.kuicksilver.ktor.client.OpenConnectionOnlyKey)
        // another origin's connection only for a request that may coalesce (ADR-0018); never a WebTransport session
        val coalesce = !wt && !openOnly && config.mayCoalesce(data, viaProxy = t.udpProxy != null)
        // a tunnelled connection is never shared by address: its origin's name is the proxy's to resolve, not resolved here
        val checked = if (t.udpProxy == null && !openOnly) shareSameAddress(t, dns, wt, coalesce) else null
        val originKey = originKeyOf(data.url)

        fun newEntry(): H3Entry {
            if (openOnly) {
                throw io.kuicksilver.ktor.client
                    .NoOpenConnection()
            }
            return H3Entry(
                CompletableDeferred(),
                clock(),
                wt,
                pool = this@H3Pool,
                origin = t.originHost,
                target = t,
                originKey = originKey,
                network = NetworkTag(networkEpoch),
            )
        }
        val (e, connect) =
            lock.withLock {
                // another origin's connection filed here serves only the request that checked it (shareSameAddress); for any
                // other request it is not there (a concurrent request's filing is not this one's check), and is left as it is
                // unless this request files a connection of its own over it
                val existing = connections[t.key]?.takeIf { it.origin == t.originHost || (coalesce && it === checked) }
                val done = existing?.deferred?.takeIf { it.isCompleted }?.getCompletedOrNull()
                // a WebTransport session needs a WebTransport-capable connection; a request takes either kind
                val fits = existing == null || !wt || existing.webTransport
                if (existing != null && fits &&
                    (!existing.deferred.isCompleted || existing.takesRequests() != null)
                ) {
                    if (done != null && existing.awaitsNewTunnel(done)) {
                        // its proxy is going away: a new tunnel first, this one stays filed until that is up. The new entry is
                        // among the retired ones meanwhile, where goAwayAll finds it (replaceTunnel files it)
                        val replacement = newEntry()
                        existing.replacement = H3Entry.Replacement.Running
                        replaces = existing
                        replacement.also(::addRetired) to true
                    } else {
                        existing to false
                    }
                } else {
                    val made = newEntry()
                    // past its lifetime, or not WebTransport-capable when a session needs it (RFC 9114 section 3.3: one
                    // connection per origin, the capable one serving the requests from now on): it finishes what it carries
                    // first ([evictExpired] closes it); one still being set up is closed once set up and unused
                    if (existing != null && existing.origin == t.originHost &&
                        ((done != null && !done.ended()) || !existing.deferred.isCompleted)
                    ) {
                        retireUnderEveryKey(existing)
                    }
                    made.also { connections[t.key] = it } to true
                }
            }
        // the setup's own network, which a caller that joins it may not be on any more
        attempt.tag = e.network
        val d = e.deferred
        if (connect) {
            // set inside the timeout: a handshake that completes as the timeout fires is closed, never orphaned
            var made: Http3Connection? = null
            val failures = SetupFailures()
            // the connections the race's attempts made, with the literal each went to: the winner's is kept on the entry
            val attempts = kotlin.concurrent.atomics.AtomicReference(emptyList<Pair<Http3Connection, Destination>>())
            // every attempt the race started, for the report of a connect timeout (those it cancelled)
            val started = kotlin.concurrent.atomics.AtomicReference(emptyList<QuicAttemptProgress>())

            val paths = pathsOf(dns, t.originHost)
            try {
                beforeSetupForTest?.invoke()
                // a connection the race made as the connect timeout fires is the connection: made is set as the race
                // returns, though withTimeoutOrNull drops the block's end when its timeout lands after it
                val budget = data.connectTimeoutMillis(config)
                withTimeoutOrNull(budget) {
                    // every address of the request's resolution, raced (RFC 8305), each as a literal the endpoint does not
                    // look up again
                    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                    made =
                        if (t.udpProxy != null) {
                            connectThroughUdpProxy(t, dns, failures, route, data, started)
                        } else {
                            raceQuic(t.host, t.port, dns, failures, { won, a ->
                                attempts.update { it + (won to Destination.of(a)) }
                            }, paths = paths, cut = { a, x -> reportCut(a, x, data) }) { a, address ->
                                started.update { it + a }
                                try {
                                    quicAttempt(t, a, data, wt, route, paths, address).also { c ->
                                        if (c.quic.isHandshakeComplete) paths?.answered(address)
                                        if (!wt) reportEarlyHandshake(c, a, data, paths)
                                    }
                                } catch (x: CancellationException) {
                                    a.ran = a.startedAt.elapsedNow()
                                    a.cancelled = true // a lost race or the connect timeout; only the timeout is reported (below)
                                    throw x
                                } catch (x: Throwable) {
                                    a.failed = true
                                    // each address whose handshake failed, as it failed
                                    events.connectFailed(data, a.failure(x))
                                    throw x
                                }
                            }
                        }
                    setupMadeForTest?.invoke()
                }
                val c =
                    made ?: throw io.kuicksilver.ktor.client
                        .SetupTimedOut(data.budgetCapped())
                e.connectedTo = addressOfWinner(c, attempts.load())
                paths?.let { noteSilent(it, c, started.load()) }
                e.idleSince.store(clock())
                // the connection's ECH offer: connectEarly returned before any packet of the server's, so no rejection can
                // have ended the connection yet
                val offeredRetry = takeRetryOffered(c)
                // RFC 9114 section 3.3: a setup of the same origin to the same address that finished meanwhile (both ran
                // past each other's wait) keeps that one; this connection is closed before any request used it. The check
                // and the completion are one step under the lock: a setup finishing right after this one sees it complete
                val kept =
                    lock.withLock {
                        sameAddressAs(t, e, c).also { k ->
                            // the ECH offer onto the entry before d releases the requests that wait for it (rv-plat15 n-1);
                            // a kept connection's is its own entry's, which sameAddressAs filed under the key
                            if (k != null) {
                                e.echOfferedRetry = connections[t.key]?.echOfferedRetry == true
                                connections[t.key]?.let { e.network = it.network }
                                d.complete(k)
                            } else {
                                e.echOfferedRetry = offeredRetry
                                // a new connection: the first call on it is not on a reused one (diagnostics and events)
                                e.newConnection.store(1)
                                replaces?.let { old -> replaceTunnel(t, old, e) }
                                d.complete(c)
                            }
                        }
                    }
                setupDoneForTest?.invoke()
                if (kept != null) {
                    sharedForTest.addAndFetch(1)
                    goAwayAndClose(c)
                    attempt.tag = e.network // the kept connection's, not the setup's
                    return e to kept
                }
                // a tunnel has one target and no network of its own: no preferred address to follow, no migration
                if (t.udpProxy == null) {
                    endWithoutSocket(c, "connection to ${originKeyOf(data.url)}")
                    followNetwork(c, data)
                    followPreferredAddress(e, c)
                }
            } catch (
                x: io.kuicksilver.ktor.client.SetupTimedOut,
            ) {
                val timeout = setupTimeout(t, data, x, failures)
                // the attempts the timeout cancelled, with how far each got (none started: one report without an address)
                val cut = started.load().filter { it.cancelled && !it.failed }
                if (cut.isEmpty()) {
                    events.connectFailed(
                        data,
                        io.kuicksilver.ktor.client.ConnectFailure(
                            io.kuicksilver.ktor.client.Transport.Quic,
                            io.kuicksilver.ktor.client.ConnectStage.NameLookup,
                            null,
                            false,
                            timeout,
                        ),
                    )
                }
                for (a in cut) events.connectFailed(data, a.failure(timeout))
                d.completeExceptionally(timeout)
                forget(t, e)
                replaces?.replacement = H3Entry.Replacement.Failed
            } catch (
                x: CancellationException,
            ) {
                made?.let(::goAwayAndClose)
                // only this caller is cancelled: the others waiting on d start a new setup (cancelling d would cancel them too)
                d.completeExceptionally(SetupAbandoned(x))
                replaces?.replacement = H3Entry.Replacement.None // says nothing about the proxy: the next request tries
                withContext(NonCancellable) { forget(t, e) }
                throw x
            } catch (x: Throwable) {
                if (!d.isCompleted) made?.let(::goAwayAndClose)
                d.completeExceptionally(x)
                forget(t, e)
                replaces?.replacement = H3Entry.Replacement.Failed
            }
            // no replacement for a tunnel that is going away: the call looks again, and finds that tunnel while it lasts, else
            // sets up a connection of its own with what its connect timeout has left
            @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
            val failure = if (replaces != null) d.getCompletionExceptionOrNull() else null
            if (failure != null) throw LookAgain(failure, config.markAt(from) + limit)
        } else {
            setupWaitersForTest.update { it + 1 }
            // set up already: nothing to wait for, whatever the connect timeout has left
            d.getCompletedOrNull()?.let {
                attempt.tag = e.network
                return e to it
            }
            val c =
                joinSetup(
                    d,
                    data,
                    config.time.markNow() + data.connectTimeoutMillis(config).milliseconds,
                )
            attempt.tag = e.network // a kept connection's, as for the call that set it up
            return e to c
        }
        return e to d.await()
    }

    /**
     * The joiner rule, the one owner for every setup a call joins (owner decision 2026-12-17; the pool's connection and a
     * WebTransport session's extra connection): a call that finds a setup under way never starts a second one while that
     * setup is alive. It waits for the setup's result no longer than its own budget, [deadline]; when that comes first, it
     * fails as its own connect timeout ([namedConnectTimeoutMillis]: the ct it was given, or its cut budget). The setup's
     * failure is the call's failure, not tried again. Only a setup its opener abandoned (cancelled, [SetupAbandoned]) is
     * no answer: [LookAgain], and the caller sets up one of its own within what [deadline] has left.
     */
    private suspend fun <C> joinSetup(
        d: kotlinx.coroutines.Deferred<C>,
        data: HttpRequestData,
        deadline: kotlin.time.TimeMark,
    ): C =
        try {
            withTimeoutOrNull((-deadline.elapsedNow()).coerceAtLeast(kotlin.time.Duration.ZERO)) { d.await() }
        } catch (x: SetupAbandoned) {
            throw LookAgain(x, deadline)
        } catch (x: CancellationException) {
            throw x
        } catch (x: Throwable) {
            // the setup's failure is the joiner's; its timeout as the joiner's own, naming the joiner's value (never another
            // call's, namedConnectTimeoutMillis), the opener's in its cause with its cap (ranUnderCap: no broken mark)
            throw if (x.isSetupTimeout()) data.connectTimeoutException(config, x) else x
        } ?: throw data.connectTimeoutException(config, null)

    /**
     * The setup a call waited for is no answer to it, and the call looks for a connection again by [deadline]: the setup it
     * joined was abandoned by its opener ([joinSetup]), or the one it started was to replace a tunnel that still works
     * ([connectionEntryOnce]).
     */
    private class LookAgain(
        cause: Throwable,
        val deadline: kotlin.time.TimeMark,
    ) : Exception("the connection setup gave no answer", cause)

    /**
     * An HTTP/3 connection to [t]'s origin through its CONNECT-UDP proxy (RFC 9298): a connection to the proxy (raced over
     * the proxy's addresses as any direct connection, from the proxies' endpoints [proxyHop] and with the proxy's TLS
     * configuration, `proxyTlsConfigFor` as for an `https://` proxy over TCP, ADR-0023; a TLS failure there is a
     * `ProxyTlsException`), a UDP tunnel on it to the origin's name
     * and port (the proxy resolves the name; `proxy-authorization` from the proxy's credentials), and an endpoint of its own
     * whose socket is the tunnel (`UdpTunnel.asDatagramIo`), connected with the origin's TLS configuration. The connection
     * to the proxy carries this one tunnel and lives as long as the tunnelled connection: when that one closes, its endpoint
     * (and so the tunnel) and the proxy connection are closed too. The inner connection never follows a preferred address.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun connectThroughUdpProxy(
        t: H3Target,
        dns: RequestDns,
        failures: MutableList<Throwable>,
        route: EchRoute,
        data: HttpRequestData,
        started: kotlin.concurrent.atomics.AtomicReference<List<QuicAttemptProgress>>,
    ): Http3Connection {
        val p = t.udpProxy!!
        // each step reported as the direct race reports its attempts (connectFailed as it fails, the connect timeout with
        // the step it cut short), at the proxy's address and with viaProxy: the QUIC handshake with each of the proxy's
        // addresses, the CONNECT-UDP request on the connection that won, the origin's handshake through the tunnel
        // every connection the race made, with the proxy address it went to: two attempts can both connect before the race
        // picks one (the loser is closed), so the address is the winner's by identity, never whichever finished last
        val reached = kotlin.concurrent.atomics.AtomicReference(emptyList<Pair<Http3Connection, InetSocketAddress>>())
        val raced = kotlin.concurrent.atomics.AtomicReference(emptyList<QuicAttemptProgress>())
        // the proxy's TLS, never the origin's (ADR-0023, as the TCP hop to an https:// proxy): its name, its trust
        // (proxies { tls }, else the origin's without ExpectedName and pins), no client certificate of the origin's; h3
        val proxyTls = config.proxyTlsConfigFor(p.host, listOf(Http3Endpoint.H3), quic = true)
        val outer =
            raceQuic(p.host, p.port, dns, failures, { c, a ->
                val at = InetSocketAddress(a.hostText, a.port)
                reached.update { it + (c to at) }
            }, chooseFailure = ::proxyRaceFailure, viaProxy = true, cut = { a, x -> reportCut(a, x, data) }) { step, _ ->
                val destination = checkNotNull(step.destination)
                raced.update { it + step }
                proxyStep(step, data, started) { a ->
                    try {
                        connectFrom(
                            destination,
                            proxyHop,
                        ) { ep, remote -> connectNoting(a) { ep.connect(remote, proxyTls, quic, h3Settings) } }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Throwable) {
                        throw proxyTlsFailure(p, e) ?: e
                    }
                }
            }
        // the race is over: its losers were cancelled by the race, not by a later connect timeout (none is reported for them)
        val done = raced.load()
        started.update { it - done.toSet() }
        // from here on the CONNECT (and its proxy-authorization) may go out: a timeout is no longer the proxy's TLS failure
        (failures as? SetupFailures)?.proxyReached = true
        var inner: Http3Endpoint? = null
        endWithoutSocket(outer, "connection to the CONNECT-UDP proxy ${p.host}:${p.port}") // the tunnel ends with it
        try {
            val headers = p.authorization?.let { Http3Headers(listOf("proxy-authorization" to it)) } ?: Http3Headers.Empty
            val at = addressOfWinner(outer, reached.load())
            val tunnel =
                proxyStep(
                    QuicAttemptProgress(
                        at,
                        viaProxy = true,
                        stage = io.kuicksilver.ktor.client.ConnectStage.ProxyHandshake,
                        time = config.time,
                    ),
                    data,
                    started,
                ) {
                    try {
                        proxyConnectedForTest?.invoke(outer)
                        outer.connectUdp(p.template, t.host, t.port, headers)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Throwable) {
                        // the proxy's TLS can still end the connection once ours completed: a TLS 1.3 server checks the
                        // client's certificate after the client's Finished (certificate_required, RFC 9846 section 4.5.1.3),
                        // so the alert can come during the CONNECT-UDP request; it is the proxy's TLS failure all the same.
                        // An Extended CONNECT that the end kept from going out names it only in its message (a
                        // RequestNotProcessed, which reads as retry-safe): the proxy connection's own end, when it is the
                        // proxy's refusal of this client's credentials (credentialRefusal, as on the direct paths), is the
                        // failure, the call's answer (endpoint-selection.md, row CC), not a CONNECT to send again; the
                        // request's own failure stays in it, suppressed, for the diagnostics
                        throw proxyTlsFailure(p, e)
                            ?: outer.credentialRefusal()?.let { end -> proxyTlsFailure(p, end)?.also { it.addSuppressed(e) } }
                            ?: e
                    }
                }
            val cache = tunnelTickets.of(p.ticketRoute)
            val tunnelConfig =
                endpointConfig
                    .toBuilder()
                    .apply {
                        runtime { io = { tunnel.asDatagramIo() } }
                        sessionCache = cache // never the direct connections' tickets
                    }.build()
            tunnelTicketsUsedForTest = tunnelConfig.sessionCache
            val ep =
                Http3Endpoint.bind(
                    InetSocketAddress("0.0.0.0", 0), // handed to the factory, which gives the tunnel: nothing is bound
                    tunnelConfig,
                    h3Settings,
                )
            inner = ep
            bound(ep)
            if (closed) throw IllegalStateException("the client is closed") // after bound(): closeAndJoin sees it or this does
            val tunnelled = quic.toBuilder().apply { migration { followPreferredAddress = false } }.build()
            // ECH (RFC 9849) as on a direct connection: the proxy relays the inner connection's ClientHello, so it is the
            // origin's configuration that hides the name from it; a rejection is retried through the same tunnel (withEchRetry)
            val c =
                proxyStep(QuicAttemptProgress(at, viaProxy = true, time = config.time), data, started) { a ->
                    connectNoting(a) {
                        withEchRetry(route) { offer ->
                            ep.connect(
                                tunnel.remoteAddress,
                                config.tlsConfigFor(t.givenHost, listOf(Http3Endpoint.H3), quic = true, ech = offer),
                                tunnelled,
                                h3Settings,
                            )
                        }
                    }
                }
            proxyUnder.update { it + (c to outer) }
            c.closed.invokeOnCompletion {
                proxyUnder.update { it - c }
                closeTunnelEndpoint(ep)
                goAwayAndClose(outer)
            }
            return c
        } catch (e: Throwable) {
            inner?.let { closeTunnelEndpoint(it) }
            goAwayAndClose(outer)
            throw e
        }
    }

    /** An attempt without a route that ended because every address that could be reached failed: a failure of its own, [x]. */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private fun reportCut(
        a: QuicAttemptProgress,
        x: Throwable,
        data: HttpRequestData,
    ) {
        a.failed = true // reported here, not by a connect timeout that strikes now
        events.connectFailed(data, a.failure(x))
    }

    /**
     * One step of a setup through a CONNECT-UDP proxy, [a]: listed in [started] for the connect timeout's report, marked
     * cancelled when it is cancelled (a lost race or the timeout), and reported to [data]'s listener as it fails.
     */
    private suspend fun <T> proxyStep(
        a: QuicAttemptProgress,
        data: HttpRequestData,
        started: kotlin.concurrent.atomics.AtomicReference<List<QuicAttemptProgress>>,
        block: suspend (QuicAttemptProgress) -> T,
    ): T {
        started.update { it + a }
        return try {
            block(a)
        } catch (x: CancellationException) {
            a.cancelled = true
            throw x
        } catch (x: Throwable) {
            @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
            events.connectFailed(data, a.failure(x))
            throw x
        }
    }

    /**
     * The addresses of a won race's other attempts that got no packet while they had a connection attempt delay for it
     * ([QuicAttemptProgress.wasSilent]): known to be unreachable once [winner]'s handshake completed. One handed out before
     * that proves nothing yet: on a host that lost its network every address is silent.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private fun noteSilent(
        paths: QuicPaths,
        winner: Http3Connection,
        started: List<QuicAttemptProgress>,
    ) {
        val delay = config.network.happyEyeballsDelay ?: kotlin.time.Duration.INFINITE
        val silent = started.filter { it.wasSilent(delay) }.mapNotNull { it.address }
        if (silent.isEmpty()) return
        if (winner.quic.isHandshakeComplete) return silent.forEach(paths::wasSilent)
        (migrationScope ?: CoroutineScope(kotlinx.coroutines.Dispatchers.Default)).launch {
            if (runCatching { winner.quic.awaitHandshake() }.isSuccess) silent.forEach(paths::wasSilent)
        }
    }

    /**
     * With `earlyData` a connection is handed out before its handshake completed: a handshake that fails after that (0-RTT
     * already started) is reported as a failed setup of [data] too, when it fails, and the next setup races its address
     * again ([QuicReachability.failed]), except after an ECH rejection: that is the server's answer, and the retry goes to
     * the same server (RFC 9849 section 6.1.6). Watched in the pool's scope, which the engine's close cancels; nothing for
     * a connection whose handshake is done.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    private fun reportEarlyHandshake(
        c: Http3Connection,
        a: QuicAttemptProgress,
        data: HttpRequestData,
        paths: QuicPaths?,
    ) {
        if (c.quic.isHandshakeComplete) return
        // `closed` completes before a request on the connection fails, so the setup after that failure knows of it
        val end = c.quic.closed
        val early =
            a.address?.let {
                paths?.handedOutEarly(it) {
                    end.isCompleted && !c.quic.isHandshakeComplete && (end.isCancelled || echRejectionIn(end.getCompleted()) == null)
                }
            }
        (migrationScope ?: CoroutineScope(kotlinx.coroutines.Dispatchers.Default)).launch {
            val failure = runCatching { c.quic.awaitHandshake() }.exceptionOrNull()
            earlyHandshakeOverForTest?.invoke()
            // the address keeps no reference to the connection once its handshake is over
            if (early != null) {
                val answer = failure == null || echRejectionIn(failure) != null
                if (answer) paths?.answered(a.address, early) else paths?.failed(a.address, early)
            }
            if (failure == null) return@launch
            if (failure !is CancellationException) events.connectFailed(data, a.failure(failure))
        }
    }

    /**
     * A resumable connection to [host] whose handshake ends with `ServerConnectionIdChanged` (an msquic server answering a
     * resumption ClientHello of 3 datagrams from a provisional SCID, msquic#4905): its next connections use a full handshake
     * for the [noResumption] backoff and its tickets are dropped. The mark is set in a completion handler of the connection's
     * `closed`, which runs inside the connection's end before its handshake fails and its streams end: no request, retry or
     * setup can learn of the failure from those, and resume again through `connectEarly` (whose full handshake would store a
     * ticket), before the host is marked. `closed` itself reads as completed before its handlers run, and the pool takes a
     * connection whose `closed` is completed for ended (a call handed the connection sets up a new one): until its handshake
     * is done or its handler ran, the connection is in [resuming], which every setup reads before it decides whether to
     * resume ([markEndedResumptions]). The tickets go right after the handler's mark, in the pool's scope
     * ([onServerCidChange]: the mark again changes nothing). Nothing for a connection whose handshake is done.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    private fun noteServerCidChange(
        c: Http3Connection,
        host: String,
    ) {
        if (c.quic.isHandshakeComplete) return
        val scope = migrationScope ?: ownScope
        val closed = c.quic.closed
        resuming.update { it + (closed to host) }
        val handle =
            closed.invokeOnCompletion { cause ->
                try {
                    if (cause == null &&
                        io.kuicksilver.ktor.client
                            .resumedServerCidChange(closed.getCompleted())
                    ) {
                        beforeServerCidMarkForTest?.invoke()
                        noResumption.mark(host) // synchronous, on the connection's end: a plain CAS
                        scope.launch {
                            dropGateForTest?.await()
                            onServerCidChange(host)
                        }
                    }
                } finally {
                    resuming.update { it - closed } // after the mark: a setup finds the connection here or the host marked
                }
            }
        // a handshake that completed can no longer fail so: the handler goes with it, not with the connection
        scope.launch {
            if (runCatching { c.quic.awaitHandshake() }.isSuccess) {
                handle.dispose()
                resuming.update { it - closed }
            }
        }
    }

    /**
     * The `closed` of every resumed connection whose handshake is not done and whose completion handler ([noteServerCidChange])
     * has not run, with its origin host: usually empty but for the moments a resumed handshake takes (an entry whose
     * handshake watch was cancelled with its scope stays until the connection ends, bounded by the live connections).
     */
    private val resuming = io.kuicksilver.native.SharedMap<kotlinx.coroutines.Deferred<Throwable>, String>()

    /**
     * Marks [host] for the [noResumption] backoff when one of its resumed connections has ended with
     * `ServerConnectionIdChanged` and the handler that marks it ([noteServerCidChange]) has not run yet. A completed `closed`
     * is seen from any thread before its completion handlers ran on the connection's own: a call that finds its connection
     * ended so and sets up the next one would read the host as unmarked, connect through `connectEarly`, and that full
     * handshake's ticket would be stored during the backoff. Called by a setup before it reads the backoff ([connectAttempt]).
     */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    private fun markEndedResumptions(host: String) {
        val open = resuming.load()
        if (open.isEmpty()) return
        for ((closed, of) in open) {
            if (of == host && closed.isCompleted && !closed.isCancelled &&
                io.kuicksilver.ktor.client
                    .resumedServerCidChange(closed.getCompleted())
            ) {
                noResumption.mark(host)
            }
        }
    }

    /**
     * [host]'s resumed handshake met a server SCID change: no resumption there for the backoff, and every QUIC ticket of its
     * server name goes, without checking their chains (`SessionCache.dropQuic`: a verifier that throws or rejects would stop
     * a loop of `takeQuic`, and must not replace the failure the caller rethrows). Called on the failure path of the call that
     * saw it ([onResumedServerCidChange]) before its retry or fallback starts, and after the mark [noteServerCidChange] set as
     * the connection ended, so a retry makes a plain full handshake (no ticket stored). Several may run for one failure: a
     * mark while the host's backoff lives changes nothing ([ResumptionBackoff.mark]).
     */
    private suspend fun onServerCidChange(host: String) {
        noResumption.mark(host)
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        runCatching { tickets.dropQuic(wireHost(host)) } // the server name has no zone
        noResumptionMarkedForTest?.invoke(host)
    }

    /**
     * The failure path of a call: when [failure] (or [connectionEnd], the connection's own end) is `ServerConnectionIdChanged`
     * on a resumed handshake, [host] is marked at once ([onServerCidChange]), before the call goes again or falls back.
     */
    internal suspend fun onResumedServerCidChange(
        host: String,
        failure: Throwable?,
        connectionEnd: Throwable? = null,
    ) {
        if (io.kuicksilver.ktor.client
                .resumedServerCidChange(failure) ||
            io.kuicksilver.ktor.client
                .resumedServerCidChange(connectionEnd)
        ) {
            // as an [H3Target] names the host: the mark is read back for a target's originHost
            onServerCidChange(canonicalHost(host))
        }
    }

    /**
     * Forgets [host]'s resumption backoff (every host's when null: a new network, whose addresses' reachability is not known
     * yet either, [QuicReachability]) and drops the QUIC tickets of the hosts that
     * had one: a ticket stored during a backoff (a connection set up before its mark) must not outlive it unsettled.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    internal suspend fun clearResumptionBackoff(host: String?) {
        val named = host?.let(::canonicalHost) // as an [H3Target] names it
        if (named == null) reachability.exchange(QuicReachability(config.historyClock())).end()
        val hosts = if (named == null) noResumption.onNetworkChanged() else listOfNotNull(named.takeIf { noResumption.clear(it) })
        if (hosts.isNotEmpty()) settleLock.withLock { for (h in hosts) runCatching { tickets.dropQuic(wireHost(h)) } }
    }

    /** Held while the end of a backoff is settled and its tickets dropped: a resumable connect waits for the drop. */
    private val settleLock = Mutex()

    /** Test hook: the asynchronous part of [noteServerCidChange] (the ticket drop) waits for it; the mark does not. */
    @kotlin.concurrent.Volatile
    internal var dropGateForTest: kotlinx.coroutines.Deferred<Unit>? = null

    /**
     * Test hook: runs in [noteServerCidChange]'s completion handler before it marks the host, on the thread that ends the
     * connection (it must not suspend; while it runs, the connection's `closed` is completed and the host not marked by it).
     */
    @kotlin.concurrent.Volatile
    internal var beforeServerCidMarkForTest: (() -> Unit)? = null

    /** Test hook: runs once [noteServerCidChange] marked a host and dropped its tickets. */
    @kotlin.concurrent.Volatile
    internal var noResumptionMarkedForTest: ((String) -> Unit)? = null

    /** Tests: [block] under the pool's lock (a request that needs the lock waits for it). */
    internal suspend fun <T> withLockForTest(block: suspend () -> T): T = lock.withLock { block() }

    /** One QUIC attempt of [t]'s setup race, to [a]'s destination: a WebTransport-capable connection when [wt]. */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun quicAttempt(
        t: H3Target,
        a: QuicAttemptProgress,
        data: HttpRequestData,
        wt: Boolean,
        route: EchRoute,
        paths: QuicPaths?,
        address: TcpAddress,
    ): Http3Connection =
        connectFrom(checkNotNull(a.destination) { "a direct attempt has its address" }) { ep, remote ->
            val mayGoEarly = paths?.mayGoEarly(address) == true
            val mayResume = mayGoEarly || paths?.mayResume(address) == true
            resumptionForTest?.invoke(remote, mayResume, mayGoEarly)
            connectNoting(a) {
                // ECH (RFC 9849): the endpoint's configuration (RFC 9848) or the origin's; a rejection is retried on a new
                // connection to the same address with the retry configurations, or without ECH when the server sent none
                // (section 6.1.6), and a retry securely disabled once more without ECH
                withEchRetry(route) { offer -> connectAttempt(t, ep, remote, data, wt, route, offer, mayResume, mayGoEarly) }
            }
        }

    /**
     * [connect] with the connection it creates telling [a] its handle (by identity, not by address: two setups to one
     * address from different origins never mix up; the latest wins: should one connect call ever create a second
     * connection, a retry inside it, the failure is the last one's). The connection [connect] returned is kept outside
     * the context's scope: a cancellation that reaches the scope before it ends makes withContext throw instead of
     * returning it, and it is closed then, as nobody else has it (the race closes only the connections it was handed).
     */
    private suspend fun connectNoting(
        a: QuicAttemptProgress,
        connect: suspend () -> Http3Connection,
    ): Http3Connection {
        var made: Http3Connection? = null
        try {
            @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
            return withContext(io.kuicksilver.quic.ConnectionCreated(a::made)) {
                connect().also {
                    made = it
                    attemptConnectedForTest?.invoke(it)
                }
            }
        } catch (e: Throwable) {
            made?.let(::goAwayAndClose)
            throw e
        }
    }

    /** Test hook: what each attempt at an address may do: resume, and go early ([QuicPaths]). */
    @kotlin.concurrent.Volatile
    internal var resumptionForTest: ((InetSocketAddress, mayResume: Boolean, mayGoEarly: Boolean) -> Unit)? = null

    /** Test hook: runs as a resumed attempt that may not go early starts to wait for its handshake. */
    @kotlin.concurrent.Volatile
    internal var raceAwaitsHandshakeForTest: (() -> Unit)? = null

    /** Test hook: runs as an early connection's handshake is over, before its address is told ([reportEarlyHandshake]). */
    @kotlin.concurrent.Volatile
    internal var earlyHandshakeOverForTest: (suspend () -> Unit)? = null

    /** Test hook: runs once a QUIC attempt's connect returned its connection, still inside [connectNoting]'s context. */
    internal var attemptConnectedForTest: (suspend (Http3Connection) -> Unit)? = null

    /**
     * One connection of an attempt. With `earlyData` it resumes when [mayResume] ([QuicPaths.mayResume]) and, when
     * [mayGoEarly] (the address answered before on this network), returns as soon as 0-RTT keys exist; else at the
     * handshake's completion.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun connectAttempt(
        t: H3Target,
        ep: Http3Endpoint,
        remote: InetSocketAddress,
        data: HttpRequestData,
        wt: Boolean,
        route: EchRoute,
        offer: EchRoute.Offer,
        mayResume: Boolean,
        mayGoEarly: Boolean,
    ): Http3Connection {
        val tls = config.tlsConfigFor(t.givenHost, listOf(Http3Endpoint.H3), quic = true, ech = offer)
        // a resumed connection of the host that ended with a server SCID change marks it before the backoff is read below,
        // also when its completion handler has not run yet
        if (!wt && config.http3.earlyData.enabled) markEndedResumptions(t.originHost)
        return if (wt) {
            // never 0-RTT: a WebTransport CONNECT does not go early (draft-17 section 3.2)
            ep.connect(remote, tls, quic, wtSettings)
        } else if (config.http3.earlyData.enabled && mayResume && !noResumption.avoids(t.originHost)) {
            // returns as soon as 0-RTT keys exist, at an address that answered before: the connect timeout still bounds the
            // setup, through the handshake timer (a request sent early then fails, and falls back, at that time).
            // With ECH the early data goes under the inner ClientHello's PSK; a server that rejects
            // ECH ignores it (RFC 9849 section 6.1, rule 7; RFC 8446 section 4.2.10) and the
            // handshake fails with the rejection after this returned: the request's next connection
            // (its fallback, or a retry) then offers the retry configurations
            // the first resumable connection after a resumption backoff: the tickets stored during it go first
            // (ResumptionBackoff.settleExpired), under settleLock: a concurrent connect waits for the drop instead of taking a
            // stale ticket meanwhile
            // The lock only for a host whose ended backoff is not settled yet (the common case takes none); the mark is
            // settled after the drop, so a connect that checks meanwhile still finds it unsettled and waits for the lock
            if (noResumption.needsSettle(t.originHost)) {
                settleLock.withLock {
                    if (noResumption.needsSettle(t.originHost)) {
                        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                        runCatching { tickets.dropQuic(wireHost(t.originHost)) }
                        noResumption.settleExpired(t.originHost)
                    }
                }
            }
            try {
                ep.connectEarly(remote, tls, quicWithin(data.connectTimeoutMillis(config)), h3Settings)
            } catch (e: Throwable) {
                // the switched ServerHello can end the attempt before its 0-RTT keys were handed out
                if (io.kuicksilver.ktor.client
                        .resumedServerCidChange(e)
                ) {
                    onServerCidChange(t.originHost)
                }
                throw e
            }.also { c ->
                noteLateEchRejection(c, route, offer)
                noteServerCidChange(c, t.originHost)
                if (!mayGoEarly) {
                    try {
                        raceAwaitsHandshakeForTest?.invoke()
                        c.quic.awaitHandshake()
                    } catch (e: Throwable) {
                        goAwayAndClose(c) // a lost race, or a failed handshake: nobody else has it
                        throw e
                    }
                }
            }
        } else {
            ep.connect(remote, tls, quic, h3Settings)
        }
    }

    /**
     * [e], a failed handshake with the CONNECT-UDP proxy [p], as [io.kuicksilver.ktor.client.ProxyTlsException] around the
     * TLS layer's error when the TLS layer failed it (a certificate that does not verify, an alert), as for an `https://`
     * proxy: the failure is the proxy's, not the origin's. Null for any other failure (a refusal, a timeout), which the
     * address race judges as it is, and for the `proxies { tls { } }` block's own [io.kuicksilver.tls.TlsException.Config].
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private fun proxyTlsFailure(
        p: io.kuicksilver.ktor.client.ConnectUdpProxy,
        e: Throwable,
    ): io.kuicksilver.ktor.client.ProxyTlsException? {
        val tls =
            generateSequence(e) { it.cause }
                .take(8)
                .firstOrNull { it is io.kuicksilver.tls.TlsException }
                ?.takeIf { it !is io.kuicksilver.tls.TlsException.Config } ?: return null
        return io.kuicksilver.ktor.client.ProxyTlsException(
            "TLS with the CONNECT-UDP proxy $p failed: ${tls.message ?: tls::class.simpleName}",
            tls,
        )
    }

    /**
     * The failure of a setup that ran into the connect timeout ([x]): a [ConnectTimeoutException] with every attempt's
     * failure suppressed in it, except through a CONNECT-UDP proxy none of whose addresses has been reached yet
     * ([SetupFailures.proxyReached] false) after one of them failed TLS: that [io.kuicksilver.ktor.client.ProxyTlsException]
     * is the failure (nothing of the request went out), with the other attempts' failures and the timeout (without them,
     * so that no exception is suppressed in itself) suppressed in it. Once a proxy connection exists the CONNECT may have
     * gone out, and a timeout of the tunnel or of the origin's handshake is the timeout.
     */
    private fun setupTimeout(
        t: H3Target,
        data: HttpRequestData,
        x: io.kuicksilver.ktor.client.SetupTimedOut,
        failures: SetupFailures,
    ): Throwable {
        val named = data.namedConnectTimeoutMillis(config)

        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        val proxyTls =
            failures
                .takeIf { t.udpProxy != null && !it.proxyReached }
                ?.lastOrNull { it is io.kuicksilver.ktor.client.ProxyTlsException }
                ?: return data.connectTimeoutException(named, x).withAttempts(failures)
        for (f in failures.distinct()) if (f !== proxyTls) proxyTls.addSuppressed(f)
        proxyTls.addSuppressed(data.connectTimeoutException(named, x))
        return proxyTls
    }

    /**
     * The failures of a setup's attempts, as they come; [proxyReached] is set once the race to a CONNECT-UDP proxy has
     * a connection ([connectThroughUdpProxy]): from then on the request may have gone out ([setupTimeout]). A list by
     * delegation: Kotlin/Native's ArrayList is final.
     */
    private class SetupFailures(
        failures: MutableList<Throwable> = ArrayList(),
    ) : MutableList<Throwable> by failures {
        @kotlin.concurrent.Volatile
        var proxyReached: Boolean = false
    }

    /**
     * The failure of a race to a CONNECT-UDP proxy's addresses: a [io.kuicksilver.ktor.client.ProxyTlsException] when an
     * address answered and failed TLS (the proxy's certificate or alert), even when a later address only timed out or
     * refused; else as for a direct race ([quicRaceFailure]).
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private fun proxyRaceFailure(attempts: List<Throwable>): Throwable =
        attempts.lastOrNull { it is io.kuicksilver.ktor.client.ProxyTlsException } ?: quicRaceFailure(attempts)

    /** Test hook: preferred-address moves [followPreferredAddress] recorded. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    internal val preferredMovesForTest = kotlin.concurrent.atomics.AtomicInt(0)

    /**
     * Keeps [e]'s [H3Entry.connectedTo] where [c] goes: when the server moves it to its preferred address (RFC 9000
     * section 9.6, `followPreferredAddress`; the only way a client connection's remote address changes, a client migration
     * changes the local side), the new path's address replaces the race's, so the comparisons of RFC 9114 section 3.3 see
     * the address the connection uses. Collected outside the pool's lock in [migrationScope] until [c] ends: the active
     * path as the collection starts (a move right after the handshake may come before it), then every path change. The
     * path's address is the literal of the transport parameter; its bytes are read without a name lookup.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private fun followPreferredAddress(
        e: H3Entry,
        c: Http3Connection,
    ) {
        val scope = migrationScope ?: return

        fun follow(path: io.kuicksilver.quic.QuicPath?) {
            val r = path?.remoteAddress ?: return
            val bytes = runCatching { r.resolveAddress() }.getOrNull()?.takeIf { it.size == 4 || it.size == 16 } ?: return
            val now = e.connectedTo
            val there =
                Destination(
                    unmapped(bytes),
                    r.port,
                    if (now != null &&
                        now.bytes.contentEquals(unmapped(bytes))
                    ) {
                        now.scopeId
                    } else {
                        0
                    },
                )
            if (now == null || !now.sameAs(there)) {
                e.connectedTo = there
                preferredMovesForTest.addAndFetch(1)
            }
        }
        val job =
            scope.launch(start = CoroutineStart.UNDISPATCHED) {
                launch(start = CoroutineStart.UNDISPATCHED) {
                    c.quic.pathEvents.collect { ev -> if (ev is io.kuicksilver.quic.PathEvent.Changed) follow(ev.new) }
                }
                follow(c.quic.activePath ?: c.quic.paths.firstOrNull())
            }
        c.closed.invokeOnCompletion { job.cancel() }
    }

    /**
     * A 0-RTT connection [c] that offered [offer] and whose handshake fails later with an ECH rejection: [route] takes the
     * rejection, so the request's next connection offers the retry's configuration (RFC 9849 section 6.1.6).
     */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    private fun noteLateEchRejection(
        c: Http3Connection,
        route: EchRoute,
        offer: EchRoute.Offer,
    ) {
        if (offer.list == null) return
        if (offer.retry) retryOffered.update { it + c }
        c.closed.invokeOnCompletion { failure ->
            if (failure == null) echRejectionIn(c.closed.getCompleted())?.let { route.rejected(offer, it) }
            retryOffered.update { it - c }
        }
    }

    /**
     * Whether [c] offered a retry's configuration ([noteLateEchRejection]), for its setup, which keeps the answer on the
     * entry ([H3Entry.echOfferedRetry]): the mark is taken, so the set holds only connections still being set up.
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private fun takeRetryOffered(c: Http3Connection): Boolean {
        while (true) {
            val now = retryOffered.load()
            if (c !in now) return false
            if (retryOffered.compareAndSet(now, LinkedHashSet(now).apply { remove(c) })) return true
        }
    }

    /** The 0-RTT connections being set up whose ECH offer was a retry's (RFC 9849 section 6.1.6), until their setup ends. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    // a LinkedHashSet from the start, as `+` and `-` make: one class of set wherever it is asked (H3FailureFacts says why ART
    // 7.x cares)
    private val retryOffered = kotlin.concurrent.atomics.AtomicReference<Set<Http3Connection>>(LinkedHashSet())

    /**
     * Lets [c] follow the network with `http3 { migration }`, if set (docs/guide/client-http3.md, "Connection migration"): once
     * its handshake has completed (RFC 9000 section 9: no migration before; a 0-RTT connection is handed out earlier), the
     * hook's migrator is started with its events going to the listener, and it is closed when [c] ends or the client
     * closes. The transport enforces the rest of section 9 (confirmation, `disable_active_migration`, zero-length IDs,
     * path validation): a refusal is a [MigrationEvent.Failed] that leaves [c] where it is.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private fun followNetwork(
        c: Http3Connection,
        data: HttpRequestData,
    ) {
        val migration = config.http3.migration ?: return
        val scope = migrationScope ?: return
        val origin = originKeyOf(data.url)
        val job =
            scope.launch {
                try {
                    c.quic.awaitHandshake()
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    return@launch // the handshake failed: the connection is gone, nothing to follow
                }
                val m =
                    try {
                        migration.start(c.quic, this)
                    } catch (e: Exception) {
                        // the connection's end; else the hook's own cancellation, a failure as any other
                        if (e is CancellationException) currentCoroutineContext().ensureActive()
                        logMigration("connection migration for $origin not started: the hook failed", e)
                        return@launch
                    }
                val f = Following(m)
                following.update { it + (c to f) }
                try {
                    launch(start = CoroutineStart.UNDISPATCHED) {
                        m.events.collect {
                            noteMove(c, f, it, "connection to $origin")
                            reportMigration(origin, it)
                        }
                    }
                    val run =
                        try {
                            m.start()
                        } catch (_: IllegalStateException) {
                            null // the hook started it already
                        }
                    run?.join()
                    // the source ended: nothing moves the connection from here on
                    if (run != null) following.update { it - c }
                    if (run != null) endLost(c, "connection to $origin")
                    awaitCancellation() // until the connection ends or the client closes
                } finally {
                    following.update { it - c }
                    m.close()
                }
            }
        // a connection that ended already cancels at once
        c.closed.invokeOnCompletion { job.cancel() }
    }

    /** What the event [e] of [c]'s migrator means for a socket [c] lost ([Following]): a move that can never happen ends [c]. */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun noteMove(
        c: Http3Connection,
        f: Following,
        e: MigrationEvent<*>,
        what: String,
    ) {
        when (e) {
            is MigrationEvent.Migrated -> {
                f.waiting = false
            }

            is MigrationEvent.NetworkLost -> {
                f.waiting = true
            }

            is MigrationEvent.Failed -> {
                val cause = e.cause
                // the server allows no move (disable_active_migration, zero-length connection IDs), to any network
                if (cause is MigrationRefusedException) endLost(c, what)
                // without a spare connection ID the migrator goes on as soon as the server issues one
                f.waiting = (cause as? PathValidationException)?.reason != PathFailureReason.NoSpareConnectionId
            }

            is MigrationEvent.SourceFailed -> {
                following.update { it - c }
                endLost(c, what)
            }
        }
    }

    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private fun reportMigration(
        origin: String,
        e: MigrationEvent<*>,
    ) {
        when (e) {
            is MigrationEvent.Failed -> {
                // the transport's refusal (disable_active_migration, zero-length connection IDs, not confirmed yet) comes
                // back on every network change and is no fault: Debug; anything else (a path that failed validation, a
                // socket that could not be opened, a hook's own IllegalStateException) is worth Info
                val refused = e.cause is MigrationRefusedException
                logMigration(
                    "connection to $origin did not migrate to ${e.network}",
                    e.cause,
                    if (refused) LogLevel.Debug else LogLevel.Info,
                )
            }

            is MigrationEvent.SourceFailed -> {
                logMigration("connection to $origin stopped following the network: its source failed", e.cause)
            }

            else -> {}
        }
        events.emit("connectionMigrated") { connectionMigrated(origin, e) }
    }

    private fun logMigration(
        message: String,
        cause: Throwable,
        level: LogLevel = LogLevel.Info,
    ) {
        runCatching { if (events.logger.isEnabled(level)) events.logger.log(level, message, cause) }
    }

    /** The caller setting up a shared connection was cancelled; the callers waiting for it set up again ([joinSetup]). */
    private class SetupAbandoned(
        cause: CancellationException,
    ) : Exception("the connection setup was abandoned by the cancelled caller that started it", cause)

    /**
     * [connection] counted as in use until [H3Entry.release]: [evictExpired] never closes a connection a request was
     * handed. A connection that ended or was replaced between the two steps is looked up again.
     */
    private suspend fun acquire(
        t: H3Target,
        data: HttpRequestData,
        dns: RequestDns,
        prefer: Http3Connection? = null,
        wt: Boolean = false,
    ): Pair<H3Entry, Http3Connection> {
        val attempt = newAttempt()
        data.attributes.put(H3NetworkKey, attempt)
        // the connection the h3/h1 race set up for this request: used even when closeHttp3Connections() retired it while
        // it was being set up (it serves the requests that waited for it), instead of a second handshake
        if (prefer != null) {
            // the race's or h3Alone's connection, which the server's refusal of this client's credentials ended since: the
            // call's answer, not a new handshake that would meet it again
            prefer.credentialRefusal()?.let { throw it }
            val e =
                lock.withLock {
                    (listOfNotNull(connections[t.key]) + retired)
                        .firstOrNull {
                            // another origin's connection goes through connectionEntry, which checks it for this request
                            it.deferred.getCompletedOrNull() === prefer && !it.drained && !it.refused && prefer.usable() &&
                                it.origin == t.originHost && !it.awaitsNewTunnel(prefer) && it.use()
                        }
                }
            if (e != null) {
                attempt.tag = e.network
                return e to prefer
            }
        }
        // a connection that ended (or was replaced) before the request was counted on it is looked up again, a bounded
        // number of times: each look may set up a new connection, and one that keeps ending is the request's failure
        // (rv-plat13 n-4); the request was not sent. The looks are one setup of the call: those after the first get what
        // the first one's connect timeout has left, not a ct each (rv-plat14 MINOR-3; endpoint-selection.md, Budgets)
        var looks = 0
        val from = config.nanos() // no mark: this runs for every request
        val limit = data.connectTimeoutMillis(config).milliseconds
        while (true) {
            val (e, c) =
                when (looks) {
                    0 -> connectionEntry(t, data, dns, wt, attempt)
                    else -> byDeadline(data, config.markAt(from) + limit) { connectionEntry(t, data, dns, wt, attempt) }
                }
            beforeCountForTest?.invoke(c)
            var stalledBy: Stall? = null
            val counted =
                lock.withLock {
                    when {
                        // stalled since it was looked up: dropped from the pool, and no request goes on it any more. The
                        // entry keeps its stall after the monitor ended, which drops the pool's mark (CI run 10, API 24:
                        // the stalled connection closed and its monitor ended before the request was counted, and the
                        // request looked again and set up a new connection on the cut path, for the 10 s connect timeout)
                        (stalledConnections.load()[c] ?: e.stall)?.also { stalledBy = it } != null -> {
                            null
                        }

                        (connections[t.key] === e || (e in retired && !e.drained && !e.refused)) && !c.ended() && !c.withoutSocket() -> {
                            e.use()
                        }

                        else -> {
                            false
                        }
                    }
                }
            // the alternative just stalled: this request was not sent, so it goes over TCP whatever its method
            if (counted == null) throw checkNotNull(stalledBy).exception(null)
            if (counted) {
                attempt.tag = e.network // a kept connection's, for a call that joined the setup which kept it
                return e to c
            }
            // the server's refusal of this client's credentials after this side's handshake completed (certificate_required
            // one round trip later, RFC 9846 section 4.5.1.3) ended it: the call's answer, as in the handshake; another look
            // would meet the same refusal after a full handshake, and "ended" alone would read as an unreachable endpoint
            c.credentialRefusal()?.let { throw it }
            val ended = "the HTTP/3 connection to ${t.host}:${t.port} ended before the request could use it"
            if (++looks >= MAX_ACQUIRE_LOOKS) throw kotlinx.io.IOException("$ended, $looks times in a row")
            // nothing left of the first look's connect timeout: no further look starts (ConnectBudget.spent's rule), the
            // call's connect timeout instead; a setup started with nothing left could still connect as its timer fires late
            if (config.nanos() - from >= limit.inWholeNanoseconds) {
                throw data.connectTimeoutException(config, kotlinx.io.IOException("$ended, $looks times"))
            }
        }
    }

    /**
     * Closes connections idle for `idleTimeout`, retired ones without requests, and drops entries of connections that
     * ended; returns the milliseconds until the next connection may expire, or null when none is idle. A close that throws
     * is thrown once every other one ran.
     */
    suspend fun evictExpired(): Long? {
        val toClose = ArrayList<Http3Connection>()
        var next: Long? = null
        lock.withLock {
            val now = clock()
            val it = connections.values.iterator()
            while (it.hasNext()) {
                val e = it.next()
                if (!e.deferred.isCompleted) continue
                val c = e.deferred.getCompletedOrNull()
                if (c == null || c.ended()) {
                    it.remove()
                    continue
                }
                if (e.active.load() > 0) continue
                val idleEnd = saturatedAdd(e.idleSince.load(), idleTimeoutMillis)
                if (now >= idleEnd) {
                    it.remove()
                    if (e.beginClose()) toClose += c // once, also when it is filed under several keys
                } else {
                    val d = idleEnd - now
                    next = next?.let { n -> minOf(n, d) } ?: d
                }
            }
            retired.removeAll { e ->
                val c = e.deferred.getCompletedOrNull()
                when {
                    // still being set up (retired by closeHttp3Connections): kept, so it is closed once set up and unused
                    !e.deferred.isCompleted -> {
                        false
                    }

                    c == null || c.ended() -> {
                        true
                    }

                    e.beginClose() -> {
                        toClose += c
                        true
                    }

                    else -> {
                        false
                    }
                }
            }
            closing.update { it + toClose } // in the same turn: a [closeOrderly] now finds them here or where they were
        }
        val closes = CloseAll()
        for (c in toClose.distinct()) closes.run { goAwayAndClose(c) }
        // an endpoint whose socket is gone goes once nothing is left on it
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        for (ep in lostEndpoints.load()) {
            if (ep.stats.connectionsActive != 0L) continue
            lostEndpoints.update { it - ep }
            closes.run { closeTunnelEndpoint(ep) }
        }
        closes.rethrow()
        return next
    }

    /** The open connection to [t] that takes a new request now ([takesRequests]), if one exists (no connection attempt). */
    suspend fun existing(t: H3Target): Http3Connection? =
        lock
            .withLock { connections[t.key] }
            // another origin's connection filed here is checked per request (connectionEntry): not "existing" for [t]
            ?.takeIf { it.origin == t.originHost }
            ?.takesRequests()

    /**
     * Where the connection goes that was set up for the origin [originKey] ([io.kuicksilver.ktor.client.originKeyOf]) and
     * takes a new request now, through [udpProxy] or directly: the origin itself, an alternative or an endpoint of its HTTPS
     * records (these before the origin itself); null when none does. Of the alternative services only [altUsed] counts, the
     * one the origin names now. With [webTransport], only one that carries WebTransport sessions.
     */
    suspend fun openTarget(
        originKey: String,
        altUsed: String? = null,
        udpProxy: io.kuicksilver.ktor.client.ConnectUdpProxy? = null,
        webTransport: Boolean = false,
    ): H3Target? =
        lock
            .withLock {
                connections.values
                    .filter { e -> e.originKey == originKey && (!webTransport || e.webTransport) && e.takesRequests() != null }
                    .mapNotNull { e -> e.target?.takeIf { connections[it.key] === e } }
                    .filter { it.udpProxy?.routeKey == udpProxy?.routeKey && (it.altUsed == null || it.altUsed == altUsed) }
                    .maxByOrNull { it.isAlternative }
            }?.also { openTargetForTest?.invoke(it) }

    /** Test hook: runs once [openTarget] found a connection, before the request goes on it (a test ends it there). */
    internal var openTargetForTest: (suspend (H3Target) -> Unit)? = null

    /**
     * Whether an open connection to [t] exists that may still carry a new request (no GOAWAY from its peer, after which
     * this client opens no new request on it, RFC 9114 section 5.2, as [existing] says) and whose peer accepts Extended
     * CONNECT (WebSockets over HTTP/3, RFC 9220).
     */
    suspend fun canConnectProtocol(t: H3Target): Boolean = existing(t)?.peerSettings?.value?.enableConnectProtocol == true

    private suspend fun forget(
        t: H3Target,
        e: H3Entry,
    ) = lock.withLock {
        if (connections[t.key] ===
            e
        ) {
            connections.remove(t.key)
        }
    }

    /**
     * A request to [t] was refused on [e]'s connection and goes on another one. [t]'s own connection leaves the pool as any
     * replaced one does ([retireUnderEveryKey]): it finishes what it carries and closes with it. Another origin's
     * connection (coalescing, ADR-0018) only serves [t] no more, under any of its keys, and stays its own origin's.
     */
    private suspend fun leave(
        t: H3Target,
        e: H3Entry,
    ) = lock.withLock {
        if (e.origin != t.originHost) {
            connections.entries.removeAll { (k, v) -> v === e && originOfKey(k) == t.originHost }
        } else {
            e.refused = true
            if (connections.values.any { it === e }) retireUnderEveryKey(e)
        }
        Unit
    }

    /**
     * One exchange over HTTP/3. Requests the server did not process (GOAWAY, H3_REQUEST_REJECTED) are repeated on a new
     * connection, at most twice. Failures before the request could reach the server are [H3NotSent].
     */
    suspend fun execute(
        t: H3Target,
        data: HttpRequestData,
        callContext: CoroutineContext,
        extraHeaders: List<Pair<String, String>> = emptyList(),
        dns: RequestDns = config.newRequestDns(events.dnsObserver(data)),
        prefer: Http3Connection? = null,
        // stall detection (`http3 { stall { enabled } }`): where TCP is the way out, never for a WebSocket; whether TCP
        // reaches the origin, asked when the connection stalls
        tcpReaches: (suspend () -> Boolean)? = null,
    ): HttpResponseData {
        var attempts = 0 // repeats of a request the server did not process (at most 2)
        var repeats = 0 // every repeat on a new connection, for the retry event's number and the diagnostics' attempts
        val echRetries = EarlyEchRetries()
        data.attributes.remove(H3NoBrokenMarkKey) // a mark of an earlier execution of the same request data
        // the request's attributes are read here, before the retry loop, and written in it through h3RequestMark only
        // (H3FailureFacts says why): the engine sets both before the request reaches the pool and changes neither during it
        val webSocketRequest = data.attributes.contains(WEBSOCKETS_KEY)

        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        val diagnostics = data.attributes.getOrNull(io.kuicksilver.ktor.client.KuicksilverDiagnosticsKey)

        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        val watched = tcpReaches != null && config.http3.stall.enabled && !webSocketRequest
        while (true) {
            val (entry, conn) =
                try {
                    acquire(t, data, dns, if (attempts == 0) prefer else null)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Throwable) {
                    // a setup's failure reaches every call that waited for that setup as one instance (engine calls only)
                    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                    diagnostics?.setupShared(e)
                    throw H3NotSent(e)
                }
            var reported = false // connectionAcquired went out: a failure below reports the release too
            var watch: H3StallMonitor.Watch? = null

            // the path changes before the call took the connection are not the call's (a volatile read, no allocation)
            @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
            val startChanges = conn.quic.info?.pathChanges ?: 0
            // lock-free, at once: the first call to take a connection this pool set up claims it as new, also when it then
            // fails before its exchange (the next call is on a reused connection either way)
            val reused = !entry.claimNew()
            try {
                // from before the wait for the handshake: a request on a 0-RTT connection into a path that drops UDP
                // a connection that stalled since it was handed out: the request was not sent (H3NotSent below)
                if (watched) {
                    watch =
                        try {
                            monitorFor(
                                entry,
                                conn,
                            ).watch("${io.kuicksilver.ktor.client.originKeyOf(data.url)}|${t.host}:${t.port}", tcpReaches)
                        } catch (e: io.kuicksilver.ktor.client.QuicStalledException) {
                            throw H3NotSent(e)
                        }
                }
                afterAcquireForTest?.invoke()
                // a request that cannot go in 0-RTT waits for the handshake here, before any stream is opened or its body
                // touched: a handshake that fails leaves it provably unsent (RFC 8470 section 4 — the client starts over)
                @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                if (!conn.quic.isHandshakeComplete && !goesEarly(data)) {
                    try {
                        // a stall during the wait ends it: the request was not sent, it goes over TCP whatever its method
                        val w = watch
                        if (w != null) w.abortable { conn.quic.awaitHandshake() } else conn.quic.awaitHandshake()
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Throwable) {
                        throw H3NotSent(e)
                    }
                }
                // inside the try: a cancellation while taking the lock must still release the entry's count
                if (events.enabled) {
                    events.emit("connectionAcquired") { connectionAcquired(data, HttpProtocolVersion.HTTP_3_0, reused) }
                    reported = true
                }
                val r =
                    if (webSocketRequest) {
                        webSocket(conn, data, callContext, extraHeaders)
                    } else {
                        // on another origin's connection (coalescing, ADR-0018) a 421 is not the call's answer
                        exchange(conn, data, callContext, extraHeaders, watch, misdirectedFails = entry.origin != t.originHost)
                    }
                // it works on the network in use: a failure from here on is judged there
                entry.network.epoch = networkEpoch
                // in use until the call ends (its body read or abandoned), not just until the response head; a WebSocket
                // until its session ended, which may be after the call (WebSocketLifetime): a connection whose count fell to
                // 0 is closed when retired or idle, and the session may still be writing its Close on it
                val session =
                    if (r.statusCode ==
                        HttpStatusCode.SwitchingProtocols
                    ) {
                        h3RequestMark(data, H3Mark.WebSocketLifetime) as WebSocketLifetime?
                    } else {
                        null
                    }
                // from the response head to the call's end the diagnostics read the live connection when asked (no snapshot
                // unless read); at the end one snapshot is made and kept, and the handle dropped
                @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                diagnostics?.liveQuic =
                    io.kuicksilver.ktor.client.ProtocolDiagnostics
                        .LiveQuic(conn.quic, reused, startChanges)

                @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                fun ended() {
                    entry.release(clock())
                    // a completion handler must not throw; a fallback or a 421's TCP repeat has replaced the live one already;
                    // a final snapshot that cannot be made leaves the last one a read made
                    val live = diagnostics?.liveQuic
                    if (diagnostics != null && live != null && live.conn === conn.quic) {
                        diagnostics.connection =
                            runCatching {
                                io.kuicksilver.ktor.client
                                    .quicSnapshot(conn.quic, reused, startChanges)
                            }.getOrNull() ?: diagnostics.lastLive
                    }
                }
                val job = callContext[Job]
                when {
                    session != null -> {
                        watch?.end()
                        session.invokeOnEnd { ended() }
                    }

                    job == null -> {
                        watch?.end()
                        ended()
                    }

                    else -> {
                        val w = watch
                        job.invokeOnCompletion {
                            w?.end()
                            ended()
                        }
                    }
                }
                return r
            } catch (e: Throwable) {
                watch?.end()
                entry.release(clock())
                // what the failure's causes say, read once outside this loop's frame (H3FailureFacts says why)
                @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
                val facts =
                    h3FailureFacts(
                        e,
                        if (e is CancellationException) {
                            null
                        } else {
                            conn.quic.closed
                                .takeIf { it.isCompleted }
                                ?.getCompleted()
                        },
                        @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                        conn.quic.wasHandshakeConfirmed(),
                        @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                        conn.quic.wasEarlyDataAccepted(),
                        conn.quic,
                    )
                // a resumed handshake that met a server SCID change: the host's backoff starts now, before the retry below or
                // the caller's fallback, so a retry makes a plain full handshake
                if (facts.resumedServerCidChange) onServerCidChange(t.originHost)
                // the connection the call failed on (a fallback over TCP replaces it)
                @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)
                if (diagnostics != null && e !is CancellationException) {
                    // the connection's own end, which every call on it gets as one instance (by identity, whatever its type)
                    diagnostics.connectionWide(
                        conn.closed.takeIf { it.isCompleted }?.getCompleted(),
                        conn.quic.closed
                            .takeIf { it.isCompleted }
                            ?.getCompleted(),
                    )
                    diagnostics.connection =
                        io.kuicksilver.ktor.client
                            .quicSnapshot(conn.quic, reused, startChanges)
                }
                // every connectionAcquired gets its connectionReleased, also when the exchange failed before a response
                if (reported) {
                    events.emit(
                        "connectionReleased",
                    ) { connectionReleased(data, HttpProtocolVersion.HTTP_3_0, kept = !conn.ended()) }
                }
                // the server sent GOAWAY, then closed the connection under this request with H3_NO_ERROR (a stopping server at
                // the end of its grace period): an orderly close (RFC 9114 section 5.2), not a failure of the alternative
                if (conn.goAwayReceived.value != null && facts.peerShutdown) h3RequestMark(data, H3Mark.NoBrokenMark)
                // the socket under the connection was gone (endWithoutSocket): this device's loss, not the alternative's
                if (facts.socketLost) h3RequestMark(data, H3Mark.NoBrokenMark)
                // the connection stalled under the request: the stall is the failure, with what the request saw as its cause
                val stall = watch?.stall
                if (stall != null && e !is CancellationException && !facts.stallNamed) {
                    throw if (e is H3NotSent) H3NotSent(stall.exception(e.cause)) else stall.exception(e)
                }
                // a 0-RTT connection whose ECH the server rejected: the server handshook on the outer ClientHello and ignored
                // the early data (RFC 9849 section 6.1, rule 7; RFC 8446 section 4.2.10), and the client aborted before any
                // 1-RTT data, so the request was not processed. It goes once more, on a new connection that offers the
                // retry configurations (or none when the server sent none, section 6.1.6); a second rejection is the failure
                if (echRetries.take(t, dns, entry, conn, facts.echRejected)) {
                    echEarlyRetriesForTest.addAndFetch(1)
                    leave(t, entry)
                    // a repeat on a new connection, counted as the RequestNotProcessed one below is
                    repeats++
                    val number = data.countRepeat(repeats + 1)
                    events.emit("retry") { retry(data, number, e) }
                    continue
                }
                // the server's refusal of this client's credentials ended the connection (RFC 9846 section 4.5.1.3): the end
                // is the failure, never a repeat on a new connection; the race's TCP side still takes the request as below
                facts.credentialRefusal?.let { r ->
                    throw if (facts.refusedUnconfirmed && data.body.isReplayable()) H3NotSent(r, tried = true) else r
                }
                // the server refused the handshake (a CRYPTO_ERROR before the handshake was confirmed: certificate_required
                // after this side's own handshake completed, as over TLS 1.3 on TCP): it processed nothing, so the request
                // was not processed (RFC 9001 section 5.7) and goes over TCP whatever its method, as a request that never
                // reached a stream does, when its body can be sent again. Not again over HTTP/3: a new handshake meets the
                // same refusal
                if (facts.refusedUnconfirmed && data.body.isReplayable()) throw H3NotSent(e, tried = true)
                if (e is MisdirectedRepeat) {
                    // RFC 9110 section 15.5.20: "A client that receives a 421 (Misdirected Request) response MAY retry the
                    // request, whether or not the request method is idempotent, over a different connection, such as a
                    // fresh connection specific to the target resource's origin". The connection carries no request of
                    // this origin any more, and this call coalesces no more: the repeat goes on a connection of its own
                    entry.hosts.record(t.originHost, accepted = false)
                    leave(t, entry)
                    h3RequestMark(data, H3Mark.NoCoalescing)
                    if (e.bodyConsumed) throw e.consumed()
                    repeats++
                    val number = data.countRepeat(repeats + 1)
                    events.emit("retry") { retry(data, number, e) }
                    continue
                }
                if (e is ExpectationFailedRepeat) {
                    // once: the request no longer expects from here on, so a second 417 is the call's answer
                    h3RequestMark(data, H3Mark.ExpectationFailed)
                    repeats++
                    val number = data.countRepeat(repeats + 1)
                    events.emit("retry") { retry(data, number, e) }
                    continue
                }
                if (e !is Http3Exception.RequestNotProcessed) throw e
                leave(t, entry) // a new connection for the retry (RFC 9114 section 5.2)
                // nor back to the same one by coalescing: a rejection leaves it open for its own origin's requests
                if (entry.origin != t.originHost) h3RequestMark(data, H3Mark.NoCoalescing)
                // a request refused before anything of it went out (this client's own GOAWAY, closeHttp3Connections) left
                // its body unread: it goes again whatever the body
                @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                if (!data.body.isReplayable() && !e.neverSent) {
                    throw RequestBodyConsumedException(
                        "the server did not process the request and its streamed body was already consumed",
                        e,
                    )
                }
                if (++attempts > 2) throw H3NotSent(e)
                repeats++
                val number = data.countRepeat(repeats + 1)
                events.emit("retry") { retry(data, number, e) }
            }
        }
    }

    @OptIn(InternalAPI::class)
    private suspend fun exchange(
        conn: Http3Connection,
        data: HttpRequestData,
        callContext: CoroutineContext,
        extraHeaders: List<Pair<String, String>>,
        watch: H3StallMonitor.Watch? = null,
        misdirectedFails: Boolean = false,
    ): HttpResponseData {
        val requestTime = GMTDate()
        val body = data.sentContent()
        // the socket timeout measures inactivity (Ktor: "maximum time of inactivity between two data packets"): the body
        // goes out while the response is awaited, and every piece of it the stream takes restarts the timer
        val socketMillis = data.socketTimeoutMillis(config)
        val activity = socketMillis?.let { Activity() }
        // a request that may be repeated (RFC 9110 section 9.2.2) waits for its response only until a stall: then it goes
        // over TCP; any other request waits on, for the path to come back or the stall to be abandoned
        val repeatable = data.method.isIdempotent() && data.body.isReplayable()
        // a body that cannot be produced again: whether any of it was taken, which decides whether a 421 or a 417 to the
        // expectation may send it again
        val touch =
            if ((misdirectedFails || expectsContinue(data)) &&
                !body.isReplayable()
            ) {
                TouchedBody.Mark(
                    beforeTakeForTest,
                    trackForTest = misdirectedForTest != null || expectationFailedForTest != null,
                )
            } else {
                null
            }
        // the application's channel this attempt reads (a streamed body), for the repeat a 421 may hand it to
        var sent: SentBody? = null
        val progress = activity?.let { SendProgress(progressAskedForTest) }
        val response: Http3Response =
            // while the connection is stalled (http3 { stall { } }) the timer stands still and abandonAfter decides; a timeout
            // that ran out while a stall was being detected says so in its cause
            withSocketInactivityTimeout(data, socketMillis, activity, onExpiry = { socketTimeoutForTest?.invoke() }, cause = { e ->
                watch?.stall?.exception(e) ?: e
            }, hold = watch?.stalled, transport = progress) {
                val w = watch
                if (w != null && repeatable) {
                    w.abortable(
                        discard = { it.cancel() },
                    ) { send(conn, data, callContext, extraHeaders, body, activity, touch, progress) { sent = it } }
                } else {
                    send(conn, data, callContext, extraHeaders, body, activity, touch, progress) { sent = it }
                }
            }
        val repeatKind = statusRepeatOf(response.status, expectsContinue(data), coalesced = misdirectedFails)
        if (repeatKind == StatusRepeat.Kind.Misdirected) {
            // the server is not authoritative for the request on this connection (RFC 9110 section 7.4): the answer is
            // dropped (its stream abandoned) and the request goes once more on a connection of its own origin (execute)
            misdirectedForTest?.invoke(touch)
            // as over HTTP/2, only a body the stream took something of is consumed. The decision is one step: kept now, the
            // sender takes nothing more (it stops at its next read); then it is stopped and waited for, so it reads nothing
            // while the repeat does. The kept channel belongs to the call from the keep on: a call cancelled while the sender
            // is waited for ends it
            var kept = false
            // touch is there for a body that is not replayable alone: asking keeps it (one decision against the sender)
            val goesAgain = bodyGoesAgain(body.isReplayable()) { touch == null || touch.keep().also { kept = it } }
            val k = if (kept) keepForRepeat(sent, data, callContext) else null
            sent?.touched?.settle() // kept: the repeat owns the channel; touched: nothing was put off. The call's watch goes
            response.body.cancel(MisdirectedRepeat(false))
            // bounded: a sender that does not end (a trailers callback that ignores its cancellation) leaves the body for lost
            val settled = joinSender(response, data)
            misdirectedSettledForTest?.invoke(touch?.readersForTest?.load() ?: 0)
            if (kept && !settled) {
                dropKept(k, data, MisdirectedRepeat(true))
                throw MisdirectedRepeat(true)
            }
            throw MisdirectedRepeat(!goesAgain)
        }
        // a 417 to the expectation of a request whose body can be sent whole again: it goes once more without the
        // expectation (RFC 9110 section 10.1.1, SHOULD; execute). Over HTTP/3 the body does not wait for the server's answer
        // (the section lets a client send it at once), so a streamed body, which exists once, goes again only when the
        // stream took none of it yet; taken from, some of it went out and the 417 is the call's answer
        if (repeatKind == StatusRepeat.Kind.ExpectationFailed) {
            expectationFailedForTest?.invoke(touch)
            val repeat = ExpectationFailedRepeat()
            var kept = false
            val goesAgain = bodyGoesAgain(body.isReplayable()) { touch == null || touch.keep().also { kept = it } }
            if (kept) {
                // kept now (one atomic decision against the sender's first take, as for a 421), and the call's from here on:
                // the repeat sends it from its first byte, a call that ends first ends it
                val k = keepForRepeat(sent, data, callContext)
                sent?.touched?.settle() // the repeat owns the channel
                response.body.cancel(repeat)
                if (!joinSender(response, data)) {
                    // a sender that did not end may still read the channel: the body cannot be sent whole again
                    dropKept(k, data, repeat)
                    keptSenderLeftForTest?.invoke()
                    throw RequestBodyConsumedException(
                        "417 Expectation Failed to Expect: 100-continue, and the request's streamed body could not be " +
                            "taken back from the first attempt",
                        repeat,
                    )
                }
                throw repeat
            }
            if (goesAgain) {
                // a body made again: the answer is dropped, the attempt's sender stopped and waited for (bounded) and its own
                // channel ended, so no writer of this attempt is left behind
                response.body.cancel(repeat)
                joinSender(response, data)
                sent?.channel?.cancel(repeat)
                throw repeat
            }
        }
        // a final head other than the 421's: a cancel the server's stop put off ends the application's writer now, not only
        // at the call's end, so a long response does not hold it
        sent?.touched?.settle()
        data.attributes.put(PriorityUpdaterKey, response.priorityUpdater()) // for HttpResponse.updatePriority
        // a stall abandoned while the body is read fails the read with QuicStalledException, before the connection's close does;
        // once the whole response arrived the exchange needs the network no more, and a stall must not touch it
        watch?.onAbandon { response.body.cancel(it) }
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        response.bodyReceived?.invokeOnCompletion { cause ->
            watch?.end(completed = cause == null)
            if (watch != null) receivedForTest?.invoke(data.url.encodedPath)
        }
        return finish(conn, data, callContext, response, requestTime, watch)
    }

    /**
     * The kept channel of [sent] handed to the repeat ([KeptRequestBodyKey]) and tied to the call at once: a call that ends
     * before the repeat took it (also while the first attempt's sender is still waited for) cancels it.
     */
    private fun keepForRepeat(
        sent: SentBody?,
        data: HttpRequestData,
        callContext: CoroutineContext,
    ): KeptRequestBody? {
        val channel = sent?.channel ?: return null
        val k = KeptRequestBody(channel)
        data.attributes.put(KeptRequestBodyKey, k)
        callContext[Job]?.invokeOnCompletion { k.release(it) }
        return k
    }

    /** A kept channel no repeat will send: taken back from the request and cancelled. */
    private fun dropKept(
        k: KeptRequestBody?,
        data: HttpRequestData,
        cause: Throwable,
    ) {
        data.attributes.remove(KeptRequestBodyKey)
        k?.release(cause)
    }

    /** Stops the attempt's sender and waits for it, at most the connect timeout; whether it ended. */
    private suspend fun joinSender(
        response: Http3Response,
        data: HttpRequestData,
    ): Boolean =
        io.kuicksilver.tls.completedWithin(data.connectTimeoutMillis(config).milliseconds) {
            response.cancelAndJoinSender()
            true
        } == true

    /**
     * The progress of a request body on its [stream] that its source does not show: content the stream took already waits in
     * the connection for its turn behind other requests', which is no stall of the server's while the connection moves.
     */
    private class SendProgress(
        private val askedForTest: (() -> Unit)?,
    ) : io.kuicksilver.ktor.client.TransportProgress {
        /** Set as the request gets its stream, on the connection's dispatcher; null while it waits for one. */
        @kotlin.concurrent.Volatile
        var stream: io.kuicksilver.quic.QuicStream? = null

        override suspend fun movedAt(): Long {
            askedForTest?.invoke()
            return stream?.sendMovedAt()?.nanos ?: Long.MIN_VALUE
        }

        override fun millisSince(at: Long): Long =
            stream?.sinceSendMoved(io.kuicksilver.quic.TimeMark(at))?.inWholeMilliseconds ?: Long.MAX_VALUE
    }

    /** Test hook: runs each time a request's socket timeout asks for its stream's progress: at its start, then as each period ends. */
    @kotlin.concurrent.Volatile
    internal var progressAskedForTest: (() -> Unit)? = null

    /** The channel one attempt sends a request body from. */
    private class SentBody(
        val channel: ByteReadChannel,
        /** The channel as the stream reads it when a 421 or a 417 may keep it ([TouchedBody]), else null. */
        val touched: TouchedBody? = null,
    )

    /**
     * Test hook: runs in [exchange] once a 421 on another origin's connection came, before its body is decided on; it gets the
     * attempt's body mark (null for a body that can be produced again).
     */
    @kotlin.concurrent.Volatile
    internal var misdirectedForTest: (suspend (TouchedBody.Mark?) -> Unit)? = null

    /**
     * Test hook: runs in [exchange] once a 417 to an `Expect: 100-continue` came, before its body is decided on; it gets the
     * attempt's body mark (null for a body that can be produced again).
     */
    @kotlin.concurrent.Volatile
    internal var expectationFailedForTest: (suspend (TouchedBody.Mark?) -> Unit)? = null

    /** Test hook: a 417's kept body was given up because the attempt's sender did not end within the connect timeout. */
    @kotlin.concurrent.Volatile
    internal var keptSenderLeftForTest: (() -> Unit)? = null

    /** Test hook: the gate of the next attempts' streamed bodies ([TouchedBody.Mark]), taken when each attempt starts. */
    @kotlin.concurrent.Volatile
    internal var beforeTakeForTest: (suspend () -> Unit)? = null

    /** Test hook: gets, once the 421'd attempt's sender was stopped and waited for, how many readers its body still has. */
    @kotlin.concurrent.Volatile
    internal var misdirectedSettledForTest: ((Int) -> Unit)? = null

    @OptIn(InternalAPI::class)
    private suspend fun send(
        conn: Http3Connection,
        data: HttpRequestData,
        callContext: CoroutineContext,
        extraHeaders: List<Pair<String, String>>,
        body: OutgoingContent,
        activity: Activity?,
        touch: TouchedBody.Mark? = null,
        progress: SendProgress? = null,
        onChannel: (SentBody) -> Unit = {},
    ): Http3Response {
        // this attempt's own channel when the body is replayable (bytes, or a writer started for this attempt alone): a retry
        // or the fallback makes a new one. A streamed body's channel is the application's: the one a 421's attempt kept
        // untouched, else what the content gives (a content may open a new channel per readFrom; the kept one is then not
        // asked for again)
        val channel = bodyChannel(body, callContext, data.attributes.getOrNull(KeptRequestBodyKey))
        val touched = channel?.let { b -> touch?.let { TouchedBody(b, it).also { t -> t.watch(callContext[Job]) } } }
        channel?.let { onChannel(SentBody(it, touched)) }
        return try {
            conn.request(
                http3Request(data.method.value, data.url.authority(), data.url.requestTarget(data.method)) {
                    headers =
                        (headersOf(data) + Http3Headers(extraHeaders)).let { h ->
                            val marked = data.attributes.getOrNull(io.kuicksilver.ktor.client.NeverIndexKey).orEmpty()
                            @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                            if (marked.isEmpty()) h else h.withNeverIndexed(*marked.toTypedArray())
                        }
                    this.body = channel?.let { b -> (touched ?: b).let { t -> activity?.let { ConsumedBody(t, it) } ?: t } }
                    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                    allowEarlyData = config.http3.earlyData.enabled
                    priority = data.priority
                },
            ) { progress?.stream = it }
        } catch (e: Throwable) {
            // a request refused before anything of it left (RequestNotProcessed.neverSent), or one a stall moved to TCP, keeps
            // its body unread for the retry, so nothing ended this attempt's channel: a writer filling it waited forever in the
            // call's context, and the call's Job, which releases the connection of the attempt that answered, never completed
            if (body.isReplayable()) channel?.cancel(keptCause(e))
            throw e
        }
    }

    @OptIn(InternalAPI::class)
    private fun finish(
        conn: Http3Connection,
        data: HttpRequestData,
        callContext: CoroutineContext,
        response: Http3Response,
        requestTime: GMTDate,
        // the request's stall watch: the body's socket timeout stands still during a stall and names it as its cause
        watch: H3StallMonitor.Watch? = null,
    ): HttpResponseData {
        val status = responseStatusOf(response.status, response.receivedStatus)
        val noBody = data.method == HttpMethod.Head || status == HttpStatusCode.NoContent || status == HttpStatusCode.NotModified
        callContext[Job]?.invokeOnCompletion { cause ->
            // the response decides, not the cause: Ktor cancels a call whose reader has every byte and not seen the end as one
            // that left its body ([CallHeldBody]). A response whose content was read, or that came whole, leaves nothing to
            // abandon: the server is done answering, and RFC 9114 section 4.1 has the client go on with the request. Read before
            // the body is cancelled below
            @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)
            val came = response.bodyReceived?.let { it.isCompleted && it.getCompletionExceptionOrNull() == null } == true
            val whole = response.contentRead || came
            // the call is over: an unread rest of the body is abandoned (STOP_SENDING); a reader still waiting sees why
            // (the request timeout, the caller's exception), not the stream's cancellation (found by the vendored contract)
            if (cause != null) response.body.cancel(keptCause(cause)) // as the HTTP/1.1 body: closed with the call's own cancellation
            // a whole exchange also when its FIN is still on its way: the call's end, next, ends the watch as one that is not
            if (whole) watch?.end(completed = true)
            if (whole) response.release(requestDrainStall) else response.cancel()
            // the request no longer keeps this response through the abandon it was given (set below)
            data.attributes.remove(AbandonResponseKey)
            events.emit("connectionReleased") { connectionReleased(data, HttpProtocolVersion.HTTP_3_0, kept = !conn.ended()) }
        }
        val headers = HeadersBuilder().apply { for ((n, v) in response.headers.fields) append(n, v) }.build()
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        response.headers.neverIndexed.takeIf { it.isNotEmpty() }?.let {
            data.attributes.put(io.kuicksilver.ktor.client.NeverIndexedReceivedKey, it)
        }
        // the call goes on while its body is read, also when Ktor completed the call's job before (an SSE session): the
        // stream is abandoned only then (CallHeldBody)
        val bodyChannel: ByteReadChannel =
            if (noBody) {
                ByteReadChannel.Empty
            } else {
                CallHeldBody.of(
                    response.body.withSocketTimeout(
                        data,
                        data.bodySocketTimeoutMillis(config, headers[HttpHeaders.ContentType]),
                        hold = watch?.stalled,
                        cause = { watch?.stall?.exception(null) },
                    ),
                    callContext,
                )
            }
        // the engine may drop this response (an alternative's 421) and send the request again: it is then abandoned at once,
        // whatever a ResponseAdapter made of its body
        data.attributes.put(AbandonResponseKey) { cause ->
            bodyChannel.cancel(keptCause(cause))
            response.cancel()
        }
        val responseBody: Any =
            try {
                data.attributes.getOrNull(ResponseAdapterAttributeKey)?.adapt(data, status, headers, bodyChannel, data.body, callContext)
                    ?: bodyChannel
            } catch (e: Throwable) {
                // a body handed to no one holds the call no longer
                bodyChannel.cancel(keptCause(e))
                throw e
            }
        return HttpResponseData(status, requestTime, headers, HttpProtocolVersion.HTTP_3_0, responseBody, callContext)
    }

    /**
     * RFC 9220: Extended CONNECT with `:protocol = websocket`; the 2xx is reported as 101 so Ktor's plugin accepts it.
     * The handshake is a WebSocket CONNECTING (RFC 6455 section 4.1 step 2: "There MUST be no more than one connection in
     * a CONNECTING state"): it holds the URL's name and the address of the connection it uses, shared with HTTP/1.1, from before
     * the CONNECT goes out until the server answered it, the attempt failed, or the connect timeout passed (then
     * `ConnectTimeoutException`), so a second WebSocket to the host, over either protocol, waits for it at most that long.
     */
    @OptIn(InternalAPI::class)
    private suspend fun webSocket(
        conn: Http3Connection,
        data: HttpRequestData,
        callContext: CoroutineContext,
        extraHeaders: List<Pair<String, String>>,
    ): HttpResponseData {
        val requestTime = GMTDate()
        val headers =
            Http3Headers(headersOf(data).fields.filter { it.first !in NOT_IN_WS_CONNECT } + extraHeaders).let { h ->
                val marked = data.attributes.getOrNull(io.kuicksilver.ktor.client.NeverIndexKey).orEmpty()
                @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                if (marked.isEmpty()) h else h.withNeverIndexed(*marked.toTypedArray())
            }
        val millis = data.connectTimeoutMillis(config)
        // the keys of the remote host: the URL's name and the address the QUIC connection actually goes to (no lookup)
        val quic = conn.quic
        val path = quic.paths.firstOrNull { it.id == quic.stats.currentPath } ?: quic.paths.firstOrNull()
        val keys =
            listOfNotNull(
                WebSocketConnecting.nameKey(data.url.host),
                WebSocketConnecting.peerIp(path?.remoteAddress)?.let { WebSocketConnecting.ipKey(it) },
            )
        val held = webSocketConnecting.acquire(keys)
        // the answer must come within the connect timeout, as over HTTP/1.1: a server that never answers holds the host's
        // other WebSockets back for at most that long (cancelling the CONNECT resets its stream)
        // kept as soon as it exists (on the connection's dispatcher, before connect returns): a CONNECT answered as the
        // deadline fires is a stream that exists on both sides, kept and used. Before, it was dropped, also when the
        // deadline landed as connect's withContext returned (it then reset the stream), and stayed open with nobody to end it
        var kept: Http3Stream? = null
        val stream =
            try {
                withTimeoutOrNull(millis) {
                    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                    conn.connect(
                        http3Request("CONNECT", data.url.authority(), data.url.requestTarget()) {
                            this.headers = headers
                            priority = data.priority
                        },
                        "websocket",
                    ) {
                        kept = it
                        webSocketConnectedForTest?.invoke()
                    }
                }
                kept ?: throw data.connectTimeoutException(config, null, WEBSOCKET_NOT_CONNECTED)
            } catch (e: CancellationException) {
                // the call itself was cancelled: a stream kept meanwhile is ended here, as connect would have
                kept?.let {
                    it.reset(io.kuicksilver.http3.Http3ErrorCode.REQUEST_CANCELLED)
                    it.stopSending(io.kuicksilver.http3.Http3ErrorCode.REQUEST_CANCELLED)
                }
                throw e
            } finally {
                held.release()
            }
        // the session runs under a job of its own, so that a Close it queued is written even when the call is cancelled
        // right after (Ktor's webSocketSession() always ends so; WebSocketLifetime); the extensions' state lives as long
        val lifetime = WebSocketLifetime(data, callContext, webSocketCloseWaitMillis)
        // the session's channel to the stream: its FIN is sent here, after the session; the frame guard stops reading at
        // the server's Close, and what follows it is read and dropped here
        // the session's Close is written once the server acknowledged it: not once the stream's channel took it, nor once
        // QUIC's send buffer did (it takes data beyond the server's credit, and the connection's close would discard it)
        val heldEnd = HeldTransportEnd(stream.output, lifetime) { handed -> stream.awaitContentAcknowledged(handed) }
        val inputDone = CompletableDeferred<Unit>()
        // the stream ends as RFC 9220 section 3 maps RFC 6455's TCP close onto it ("Orderly TCP-level closures are
        // represented as a FIN bit on the stream ... RST exceptions are represented with a stream error ... of type
        // H3_REQUEST_CANCELLED"), the server's first (RFC 6455 section 7.1.1: a client "SHOULD wait for a TCP Close from
        // the server"; RFC 9114 section 4.4: "clients SHOULD NOT close a stream for sending while they still expect to
        // receive data from the target of the CONNECT"). A session that ended in order keeps its FIN back until the
        // server's FIN, at most T2 (WebSocketLifetime), then sends it; a server still silent then is stopped with
        // H3_REQUEST_CANCELLED once one more close wait has passed. A peer's STOP_SENDING meanwhile is answered with
        // RESET_STREAM by the transport (RFC 9000 section 3.5). A session that did not end in order gets a FIN when its
        // stream is whole (the frame guard between frames: a writer that ended says nothing, Ktor's ends its channel in order
        // also when cancelled inside a frame) and the close wait did not cut it (a session cancelled by its call: its Close,
        // if any, may still be in flight, and a RESET_STREAM could discard it) or, cut, everything it wrote was handed to
        // QUIC's send buffer; it is reset otherwise, so nothing it queued leaves after T1, and stopped. As over HTTP/1.1
        // (h3WebSocketStreamEnd, webSocketTransportEnd)
        var guard: io.ktor.utils.io.ByteWriteChannel? = null
        lifetime.invokeOnEnd { cause ->
            // the end the frame guard held for Pongs after the client's Close goes first (RFC 6455 section 5.5.2); once the
            // engine was closed within what is left of T1 (at least the grace), the grace after both Closes
            lifetime.awaitHeldOutputEnd(guard, discardsUnread = true)
            val failed = stream.output.closedCause != null
            val writerDone = heldEnd.endRequested && !failed
            val atFrameBoundary = guard?.isAtWebSocketFrameBoundary() == true
            // nothing waits in front of QUIC's send buffer: what the session wrote was all handed to the stream
            val drained = stream.contentHandedToTransport == heldEnd.handed
            val end = h3WebSocketStreamEnd(cause == null, failed, writerDone, atFrameBoundary, drained, lifetime.cutByCloseWait)
            webSocketEndForTest?.invoke(end, writerDone, atFrameBoundary)
            try {
                if (end == io.kuicksilver.ktor.client.h1.WebSocketTransportEnd.AfterServer) {
                    webSocketClosingForTest?.invoke("waiting")
                    // true: the server's FIN; false: the server reset its direction, an abort (RFC 9220 section 3: "RST
                    // exceptions are represented with a stream error"), which gets no clean FIN after it but a reset, as
                    // over HTTP/2; null: T2 passed. An end read as T2 fires is the end: dropped, a reset was answered with a FIN
                    // (none at all once the engine was closed: WebSocketLifetime.hurry)
                    val serverEnded =
                        lifetime.serverWithin(lifetime.remainingTransportWaitMillis().milliseconds, afterOwnEnd = false) {
                            webSocketClosingForTest?.invoke("in T2")
                            inputDone.join()
                            discardToEnd(stream.input).also { webSocketServerEndForTest?.invoke() }
                        }
                    webSocketClosingForTest?.invoke(
                        when (serverEnded) {
                            true -> "server ended"
                            false -> "server reset"
                            null -> if (lifetime.isHurried) "engine closed" else "T2"
                        },
                    )
                    if (serverEnded == false) {
                        stream.reset(io.kuicksilver.http3.Http3ErrorCode.REQUEST_CANCELLED)
                    } else {
                        withTimeoutOrNull(lifetime.ownEndBoundMillis()) { runCatching { stream.output.flushAndClose() } }
                        // our FIN still goes out once the engine was closed; the server's is not waited for then
                        if (serverEnded == null &&
                            lifetime.serverWithin(lifetime.closeWait.milliseconds, afterOwnEnd = true, discardsUnread = true) {
                                webSocketClosingForTest?.invoke("in the last wait")
                                discardToEnd(stream.input)
                            } ==
                            null
                        ) {
                            stream.stopSending(io.kuicksilver.http3.Http3ErrorCode.REQUEST_CANCELLED)
                        }
                    }
                } else {
                    if (end == io.kuicksilver.ktor.client.h1.WebSocketTransportEnd.Orderly) {
                        withTimeoutOrNull(lifetime.closeWait) { runCatching { stream.output.flushAndClose() } }
                    } else {
                        stream.reset(io.kuicksilver.http3.Http3ErrorCode.REQUEST_CANCELLED)
                    }
                    if (!(stream.input.isClosedForRead && stream.input.closedCause == null)) {
                        stream.stopSending(io.kuicksilver.http3.Http3ErrorCode.REQUEST_CANCELLED)
                    }
                }
            } catch (e: CancellationException) {
                // cut by the end handlers' bound: both directions are let go now
                if (!stream.output.isClosedForWrite) stream.reset(io.kuicksilver.http3.Http3ErrorCode.REQUEST_CANCELLED)
                if (!stream.input.isClosedForRead) stream.stopSending(io.kuicksilver.http3.Http3ErrorCode.REQUEST_CANCELLED)
                throw e
            } finally {
                events.emit("connectionReleased") { connectionReleased(data, HttpProtocolVersion.HTTP_3_0, kept = !conn.ended()) }
            }
        }

        // a refused answer (or anything else before the session exists) gives the lifetime up: its end resets the stream
        val session =
            try {
                @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                stream.headers.neverIndexed.takeIf { it.isNotEmpty() }?.let {
                    data.attributes.put(io.kuicksilver.ktor.client.NeverIndexedReceivedKey, it)
                }

                // an extension or a subprotocol the client did not offer fails the handshake (RFC 6455 section 4.1, kept by RFC 8441
                // section 5 and RFC 9220 section 3); the call's failure resets the stream (above)
                fun values(name: String) =
                    stream.headers.fields
                        .filter { it.first == name }
                        .map { it.second }
                val handshake =
                    webSocketAfterHandshake(data, values("sec-websocket-extensions"), values("sec-websocket-protocol"), lifetime.context)
                // Ktor writes unmasked frames; the guard masks each with a key from the CSPRNG (RFC 6455 section 5.3)
                // the engine answers Pings itself (RFC 6455 section 5.5.2), after its own Close too, until the server's or T1
                val pongs = WebSocketPongs(lifetime.closeWait.milliseconds)
                val raw =
                    RawWebSocket(
                        guardWebSocketInput(
                            stream.input,
                            handshake.allowedRsv,
                            untilClose = true,
                            peerMasks = false,
                            context = lifetime.context,
                            inflate = handshake.inflate,
                            perMessageDeflate = handshake.perMessageDeflate,
                            maxMessageSize = config.webSockets.maxMessageSize,
                            checkText = handshake.checkText,
                            onEnd = { inputDone.complete(Unit) },
                            pongs = pongs,
                        ),
                        guardWebSocketOutput(
                            heldEnd,
                            masking = true,
                            handshake.checkText,
                            handshake.sentCompression,
                            pongs = pongs,
                            onFailure = lifetime::reportFailure,
                        ).also {
                            guard = it
                            lifetime.holdsOutput(it, discardsUnread = true)
                        },
                        masking = false,
                        coroutineContext = lifetime.context,
                        channelsConfig = data.attributes[WEBSOCKETS_KEY].channelsConfig,
                    )
                lifetime.watch(raw)
            } catch (e: Throwable) {
                lifetime.abandon(e)
                throw e
            }
        // e.g. sec-websocket-protocol
        val responseHeaders = webSocketResponseHeaders(stream.headers.fields)
        return HttpResponseData(
            HttpStatusCode.SwitchingProtocols,
            requestTime,
            responseHeaders,
            HttpProtocolVersion.HTTP_3_0,
            session,
            callContext,
        )
    }

    internal companion object {
        /** Rounds of [shareSameAddress] a filing of another origin made meanwhile may cost a request. */
        const val MAX_SHARE_ROUNDS = 3

        /** Looks [acquire] makes for a connection that ends before the request is counted on it (rv-plat13 n-4). */
        const val MAX_ACQUIRE_LOOKS = 4

        /**
         * The longest wait in [closeOrderly] before a closing connection repeats its CONNECTION_CLOSE (one probe timeout,
         * capped): with [ORDERLY_CLOSE_TIMEOUT] it stays below the leak sentinel's 1.5 s slow-teardown mark.
         */
        val CLOSE_REPEAT_CAP = 250.milliseconds

        /** How long `closeHttp3Connections()` waits for each GOAWAY to be written (WT_DRAIN_SESSION has drain()'s own 5 s). */
        val GOAWAY_TIMEOUT = 5.seconds

        /** How long a connection stays in use after a WebTransport session on it closed, for its CONNECT exchange to end. */
        val EXCHANGE_END_TIMEOUT = 5.seconds

        /**
         * Connection-specific fields (RFC 9114 section 4.2, RFC 9113 section 8.2.2), and `proxy-authorization`: HTTP/2 and
         * HTTP/3 requests go to the origin only (directly, or inside a proxy's tunnel, the CONNECT having carried the
         * field), and the field is for the proxy that asked for it (RFC 9110 section 11.7.2), as HTTP/1.1 drops it inside a
         * tunnel. `te` is among them for every value but `trailers`, which [headersOf] lets through.
         */
        val HOP_BY_HOP =
            setOf("connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "host", "te", "proxy-authorization")

        /**
         * What a WebSocket's extended CONNECT leaves out besides: the HTTP/1.1 handshake fields RFC 9220 and RFC 8441 drop,
         * and `content-length`, whatever method the application named (RFC 9110 section 9.3.6: "A CONNECT request message
         * does not have content"; section 8.6).
         */
        val NOT_IN_WS_CONNECT = setOf("sec-websocket-key", "sec-websocket-accept", "content-length")

        /** `:authority` (HTTP/2, HTTP/3): [wireAuthority], so without an IPv6 zone. */
        fun io.ktor.http.Url.authority(): String = wireAuthority()

        fun OutgoingContent.unwrap(): OutgoingContent = if (this is OutgoingContent.ContentWrapper) delegate().unwrap() else this

        /** Whether the body can be sent again after a failed attempt: in-memory, absent, or produced by a writer that runs afresh. A [OutgoingContent.ReadChannelContent] hands out one channel that a first attempt may have consumed. */
        fun OutgoingContent.isReplayable(): Boolean =
            when (unwrap()) {
                is OutgoingContent.NoContent, is OutgoingContent.ByteArrayContent, is OutgoingContent.WriteChannelContent -> true
                else -> false
            }

        fun headersOf(data: HttpRequestData): Http3Headers {
            val out = ArrayList<Pair<String, String>>()
            val ownPriority = data.priority != null // HttpRequestBuilder.priority replaces a raw field: one signal
            mergeRequestFields(data) { k, v ->
                val n = k.lowercase()
                if (n == "expect") {
                    // a 100-continue expectation only with content, and not on the request sent again after a 417
                    sentExpectation(data, v)?.let { out += n to it.trim { c -> c == ' ' || c == '\t' } }
                    return@mergeRequestFields
                }
                // RFC 9113 section 8.2.2, RFC 9114 section 4.2: TE "MAY be present" in a request and "MUST NOT contain any
                // value other than "trailers"": that one value goes out (gRPC sends it, and a server reads from it that no
                // intermediary dropped trailers), any other is HTTP/1.1's
                if (n == "te") {
                    if (v.trim { it == ' ' || it == '\t' }.equals("trailers", ignoreCase = true)) out += "te" to "trailers"
                    return@mergeRequestFields
                }
                // Ktor allows OWS around a value (its WebSocket plugin writes `Sec-WebSocket-Extensions: x-test `); an
                // HTTP/3 field value carries none (RFC 9110 section 5.5), as on the server side
                if (n !in HOP_BY_HOP && !(ownPriority && n == "priority")) out += n to v.trim { it == ' ' || it == '\t' }
            }
            return Http3Headers(out)
        }

        /**
         * The channel a request body is sent from; for a streamed body, the application's channel a 421 kept for the repeat
         * ([kept], [KeptRequestBody]) when there is one, so a content that opens a new channel per `readFrom()` (a file's)
         * is opened once, whichever protocol the repeat goes over.
         */
        fun bodyChannel(
            body: OutgoingContent,
            callContext: CoroutineContext,
            kept: KeptRequestBody? = null,
        ): ByteReadChannel? =
            when (body) {
                is OutgoingContent.NoContent -> {
                    null
                }

                // never sent (RFC 9114 section 4.5: no Upgrade in HTTP/3); the engine refuses it before routing, this is
                // the backstop, before a request stream is opened: never a request without its body
                is OutgoingContent.ProtocolUpgrade -> {
                    throw UnsupportedContentTypeException(body)
                }

                is OutgoingContent.ByteArrayContent -> {
                    ByteReadChannel(body.bytes())
                }

                is OutgoingContent.ReadChannelContent -> {
                    kept?.take() ?: body.readFrom()
                }

                is OutgoingContent.WriteChannelContent -> {
                    CoroutineScope(callContext + CoroutineName("kuicksilver-h3-body"))
                        .writer {
                            try {
                                body.writeTo(channel)
                            } catch (e: kotlinx.coroutines.CancellationException) {
                                // ktor's writer would end the channel with the job's own cancellation, which ktor-io drops
                                // outside the coroutines debug mode: the sender read a clean end and sent the FIN, a cut
                                // upload as complete. Kept, the sender resets the stream (RFC 9114 section 4.1.1)
                                channel.cancel(keptCancellation(e))
                                throw e
                            }
                        }.channel
                }

                is OutgoingContent.ContentWrapper -> {
                    bodyChannel(body.delegate(), callContext, kept)
                }
            }

        fun saturatedAdd(
            a: Long,
            b: Long,
        ): Long = if (b > Long.MAX_VALUE - a) Long.MAX_VALUE else a + b

        @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
        fun <T> CompletableDeferred<T>.getCompletedOrNull(): T? =
            if (isCompleted &&
                !isCancelled
            ) {
                runCatching { getCompleted() }.getOrNull()
            } else {
                null
            }
    }
}

/**
 * The failure a QUIC address race reports, of its [attempts]' failures that count: those at addresses with a route and those
 * that prove an answer (all of them when there is none such). Deterministic in their order: a refusal (the server's
 * CONNECTION_REFUSED, which marks no alternative broken) only when each of them is one, else the last failure of another kind, which does (the engine's mark rule, docs/spec/endpoint-selection.md).
 */
internal fun quicRaceFailure(attempts: List<Throwable>): Throwable =
    if (attempts.all(::isTransientRefusal)) attempts.last() else attempts.last { !isTransientRefusal(it) }

/** This timeout with every failed attempt of the race it ended attached, so the report says what each address did. */
internal fun <T : Throwable> T.withAttempts(attempts: List<Throwable>): T =
    also { t -> attempts.distinct().forEach { t.addSuppressed(it) } }

/**
 * How an HTTP/3 WebSocket's stream ends once its session did, as an HTTP/1.1 connection does
 * ([webSocketTransportEnd][io.kuicksilver.ktor.client.h1.webSocketTransportEnd]): a FIN needs the frame guard between
 * frames, and for a session the close wait cut also [drained], everything it wrote handed to QUIC's send buffer (the
 * transport's part, like a kernel's: its Close still in flight is delivered, never discarded by a reset). A session cut
 * with frames still queued in front of it (the stream's writer channel, its pump, the QUIC stream's own buffer) is reset
 * with RESET_STREAM H3_REQUEST_CANCELLED (RFC 9220 section 3), so nothing it queued leaves after T1.
 */
internal fun h3WebSocketStreamEnd(
    endedInOrder: Boolean,
    failed: Boolean,
    writerDone: Boolean,
    atFrameBoundary: Boolean,
    drained: Boolean,
    cutByCloseWait: Boolean,
): io.kuicksilver.ktor.client.h1.WebSocketTransportEnd =
    io.kuicksilver.ktor.client.h1.webSocketTransportEnd(
        endedInOrder = endedInOrder,
        failed = failed,
        writerDone = writerDone,
        atFrameBoundary = atFrameBoundary,
        drained = drained,
        cutByCloseWait = cutByCloseWait,
    )

/**
 * One QUIC attempt of a setup race ([H3Pool]): where it goes ([destination]), the connection its `connect` call created
 * ([info], from [io.kuicksilver.quic.ConnectionCreated]), and whether it was cancelled.
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
internal class QuicAttemptProgress(
    /** Where it goes: the origin's address, or the proxy's for a step through a CONNECT-UDP proxy (null: not known). */
    val destination: InetSocketAddress?,
    /** A step through a CONNECT-UDP proxy. */
    val viaProxy: Boolean = false,
    /** What it is: a QUIC handshake, or the CONNECT-UDP request to the proxy (`ProxyHandshake`). */
    val stage: io.kuicksilver.ktor.client.ConnectStage = io.kuicksilver.ktor.client.ConnectStage.QuicHandshake,
    /** [destination] as the race knows it, for [QuicReachability]; null for a step through a proxy. */
    val address: TcpAddress? = null,
    time: kotlin.time.TimeSource,
) {
    val startedAt = time.markNow()

    /** It failed on its own before the race was over, or ended with it for want of a route ([H3Pool] reported it then). */
    @kotlin.concurrent.Volatile var failed = false

    /** How long it had when it was cancelled; null when it was not. */
    @kotlin.concurrent.Volatile var ran: kotlin.time.Duration? = null

    /** Whether nothing came back from its address though it had [delay] for it, or it failed on its own. */
    fun wasSilent(delay: kotlin.time.Duration): Boolean = countsAsSilent(progress(), failed, ran, delay)

    val info = kotlin.concurrent.atomics.AtomicReference<io.kuicksilver.quic.ConnectionInfo?>(null)

    @kotlin.concurrent.Volatile var cancelled = false

    @kotlin.concurrent.Volatile private var earlierAnswered = false

    /** The attempt made a connection: its first, or the retry after an ECH rejection, which was an answer. */
    fun made(connection: io.kuicksilver.quic.ConnectionInfo) {
        if (progress() == io.kuicksilver.ktor.client.QuicHandshakeProgress.HandshakeStarted) earlierAnswered = true
        info.store(connection)
    }

    /** Whether a packet of the server's came. */
    fun heard(): Boolean = earlierAnswered || progress() == io.kuicksilver.ktor.client.QuicHandshakeProgress.HandshakeStarted

    /** Whether the server at the address answered this attempt, which failed with [e]: a packet of its came, or [e] is an answer. */
    fun answered(e: Throwable): Boolean = heard() || provesAnAnswer(e)

    /** How far the handshake got: a packet decrypted from the server or not; null when no connection was opened. */
    fun progress(): io.kuicksilver.ktor.client.QuicHandshakeProgress? =
        info.load()?.let {
            if (it.connection.stats.packetsReceived > 0) {
                io.kuicksilver.ktor.client.QuicHandshakeProgress.HandshakeStarted
            } else {
                io.kuicksilver.ktor.client.QuicHandshakeProgress.NoPacketReceived
            }
        }

    /** This attempt's handshake failed with [cause]. */
    fun failure(cause: Throwable): io.kuicksilver.ktor.client.ConnectFailure =
        io.kuicksilver.ktor.client.ConnectFailure(
            io.kuicksilver.ktor.client.Transport.Quic,
            stage,
            destination,
            viaProxy,
            cause,
            progress(),
            info.load()?.id,
        )
}

/**
 * Whether [e] can only come from a packet of the server's, also one that is not decrypted (a Version Negotiation packet, RFC
 * 9000 section 6.2, or a Stateless Reset, section 10.3): its close, its TLS alert.
 */
internal fun provesAnAnswer(e: Throwable): Boolean =
    generateSequence(e) { it.cause }.take(8).any {
        when (it) {
            is QuicException.ConnectionLost.TransportClosed -> it.initiator == Initiator.Peer
            is QuicException.ConnectionLost.ApplicationClosed -> it.initiator == Initiator.Peer
            is QuicException.ConnectionLost.VersionNegotiation, is QuicException.ConnectionLost.StatelessReset -> true
            is io.kuicksilver.tls.TlsException.AlertReceived -> true
            else -> false
        }
    }

/**
 * Whether an attempt that ended without a connection counts as unanswered: no packet of the server's came, and it either
 * failed on its own or was cancelled after it [ran] for a connection attempt [delay]. One cut sooner says nothing, and
 * neither does one that never opened a connection ([progress] null).
 */
internal fun countsAsSilent(
    progress: io.kuicksilver.ktor.client.QuicHandshakeProgress?,
    failed: Boolean,
    ran: kotlin.time.Duration?,
    delay: kotlin.time.Duration,
): Boolean = progress == io.kuicksilver.ktor.client.QuicHandshakeProgress.NoPacketReceived && (failed || (ran != null && ran >= delay))

/**
 * The address [winner] went to, from what every attempt of a race [reached] (a connection and its address, in the order they
 * connected): by identity, so an attempt that connected after the winner (and was closed) does not lend it its address.
 */
internal fun <C : Any, A> addressOfWinner(
    winner: C,
    reached: List<Pair<C, A>>,
): A? = reached.firstOrNull { it.first === winner }?.second

/**
 * Whether a request on a 0-RTT connection whose ECH the server rejected may go once more (the server ignored its early
 * data, RFC 9849 section 6.1, rule 7): only before the handshake completed; for a connection of the first offer once per
 * request, with the retry's offer; for one that offered a retry's configuration once, with ECH off, when
 * [EchRoute.earlyRejected] gives that (section 6.1.6: a securely disabled retry SHOULD be retried with ECH off, and a
 * retry's configuration is never offered a third time).
 */
internal fun resendsAfterEarlyEchRejection(
    alreadyResent: Boolean,
    handshakeComplete: Boolean,
    offeredRetry: Boolean,
    echOffResent: Boolean,
): Boolean = !handshakeComplete && if (offeredRetry) !echOffResent else !alreadyResent
