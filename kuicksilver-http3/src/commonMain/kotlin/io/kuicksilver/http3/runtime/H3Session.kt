// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
    kotlin.concurrent.atomics.ExperimentalAtomicApi::class,
    kotlinx.coroutines.ExperimentalCoroutinesApi::class,
)

package io.kuicksilver.http3.runtime

import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3PeerSettings
import io.kuicksilver.http3.Http3Role
import io.kuicksilver.http3.Http3ServerHost
import io.kuicksilver.http3.Http3Settings
import io.kuicksilver.http3.frame.ControlFrames
import io.kuicksilver.http3.frame.FrameHeaders
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.frame.H3ProtocolError
import io.kuicksilver.http3.frame.SettingsCodec
import io.kuicksilver.http3.frame.SettingsId
import io.kuicksilver.http3.message.GlitchLimiter
import io.kuicksilver.http3.qpack.QpackError
import io.kuicksilver.http3.webtransport.WtSettings
import io.kuicksilver.http3.webtransport.WtStreamRouter
import io.kuicksilver.http3.webtransport.WtVersion
import io.kuicksilver.native.LeakRegistry
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.PathEvent
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicPath
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.activePath
import io.kuicksilver.quic.awaitFinished
import io.kuicksilver.quic.holdPeerStreamCredit
import io.kuicksilver.quic.lastResort
import io.kuicksilver.quic.qlogRecorder
import io.kuicksilver.quic.receiveAborted
import io.kuicksilver.quic.receivedAll
import io.kuicksilver.quic.rememberedApplicationData
import io.kuicksilver.quic.runtime.ClosingFrame
import io.kuicksilver.quic.runtime.QuicStreamLimits
import io.kuicksilver.quic.seams
import io.kuicksilver.quic.sendCredit
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.job
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.update
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

// one object each for every session
private val SESSION_NAME = CoroutineName("http3")
private val DRAIN_NAME = CoroutineName("http3-drain")

/**
 * The runtime of one HTTP/3 connection (RFC 9114 section 6): our control and QPACK streams, the peer's unidirectional
 * streams (read greedily, RFC 9308 section 4.4), SETTINGS, and connection errors. Every coroutine runs on one
 * single-threaded dispatcher, so the session's state needs no locks; the mutexes only keep writes to one stream whole.
 */
@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
internal class H3Session(
    val quic: QuicConnection,
    val role: Http3Role,
    val settings: Http3Settings,
    /** Server: what the engine above settled for its connections; null without one. */
    val host: Http3ServerHost? = null,
) : ClosingFrame {
    val isServer: Boolean get() = role == Http3Role.Server
    val dispatcher: kotlinx.coroutines.CoroutineDispatcher =
        dispatcherForTest ?: quic.seams?.dispatcher ?: Dispatchers.Default.limitedParallelism(1)
    internal val job = SupervisorJob()

    /**
     * [lastResort] here and in [afterEnd]: what leaves one of their coroutines is counted and logged by the endpoint, never
     * handed to the thread's uncaught handler, which on Android and Kotlin/Native ends the process. Before the job in both:
     * what stands before it is shared by the contexts of all coroutines, what follows it is copied into each.
     */
    val scope = CoroutineScope(SESSION_NAME + quic.lastResort + job + dispatcher + (quic.seams ?: EmptyCoroutineContext))

    init {
        // the leak sentinel's record of this session (off in production: one read): it ends with the session's coroutines
        val leak = LeakRegistry.open("h3.session")
        if (leak != 0L) job.invokeOnCompletion { LeakRegistry.close(leak) }
    }

    /** Where [launchDrainer] readers run: outside [scope], so one started after the connection ended still runs. */
    internal val afterEnd =
        CoroutineScope(DRAIN_NAME + quic.lastResort + SupervisorJob() + dispatcher + (quic.seams ?: EmptyCoroutineContext))

    /** How [DRAIN_GRACE] is measured; a test replaces it to end the grace without real time passing. */
    internal var drainTimer: suspend (Duration) -> Unit = { delay(it) }

    /**
     * The session's test hooks below (the instance ones that default to null), one object made by the first hook set: production
     * sets none, so a session holds one reference for all of them.
     */
    private var testHooks: H3TestHooks? = null

    private fun testHooksFor(hook: Any?): H3TestHooks? = testHooks ?: hook?.let { H3TestHooks().also { testHooks = it } }

    /** Test hook: runs before each [launchDrainer] reader, so a test can hold one past the end of the connection. */
    internal var beforeDrainerForTest: (suspend () -> Unit)?
        get() = testHooks?.beforeDrainerForTest
        set(v) {
            testHooksFor(v)?.beforeDrainerForTest = v
        }

    /**
     * Test hook: runs once the transport ended, before the session takes note ([onTransportClosed], which completes
     * [closed]), so a test can hold the moment in which the transport is gone and [closed] is not complete yet.
     */
    @Volatile internal var beforeTransportClosedForTest: (suspend () -> Unit)? = null

    /** Coroutines reading what the peer sent, which may finish it when the connection is lost ([drains]); one leaves once it ended. */
    internal val drainers = kotlin.concurrent.atomics.AtomicReference<List<Drainer>>(emptyList())

    /**
     * A [drains] reader, and the stream whose message it reads, if any. [endsWithItsInput]: it waits for nothing but its
     * input, which another reader feeds and ends, so it needs no deadline of its own once the connection is lost.
     */
    internal class Drainer(
        val job: Job,
        val stream: QuicStream?,
        val endsWithItsInput: Boolean = false,
    )

    /**
     * The peer's QPACK encoder stream is being read. Once the connection is gone and this reader too, no insert can arrive
     * any more: a field section still waiting for one never decodes ([noMoreInserts]). Session dispatcher only.
     */
    internal var peerEncoderReading: Boolean
        get() = peerEncoderReadingFlow.value
        set(v) {
            peerEncoderReadingFlow.value = v
        }
    private val peerEncoderReadingFlow = MutableStateFlow(false)

    /** No dynamic-table insert can arrive any more: the connection is gone, and with it the reader of the peer's encoder stream. */
    fun noMoreInserts(): Boolean = closed.isCompleted && !peerEncoderReading

    /** Completes once [noMoreInserts] holds, so a section waiting for inserts wakes for it (made on first use). */
    private val noMoreInsertsEvent: Job by lazy {
        afterEnd.launch {
            closed.join()
            peerEncoderReadingFlow.first { !it }
        }
    }

    /**
     * What a reader waiting for the [headerBudget] wakes for: the peer aborting [st]'s half (it gives up with that reset),
     * or the connection ending (it gives up with the connection's reason). A FIN keeps it waiting: its bytes are all there.
     */
    fun budgetWatch(st: QuicStream): EndWatch = EndWatch(st.receiveAborted, closed) { cause -> cause ?: connectionError() }

    /**
     * What a field section waiting for QPACK inserts wakes for: the peer aborting [st]'s half, or no insert being able to
     * come any more ([noMoreInserts]); either gives it up ([StreamAbandoned]). A stream lost with its connection still
     * decodes when the encoder stream's bytes that arrived bring its inserts.
     */
    fun insertsWatch(st: QuicStream): EndWatch = EndWatch(st.receiveAborted, noMoreInsertsEvent) { StreamAbandoned() }

    val peerSettings = MutableStateFlow<Http3PeerSettings?>(null)

    /** The HTTP/3 events of the connection's qlog trace; null when the connection is not traced (see [qlog]). */
    internal val qlog: H3Qlog? = quic.qlogRecorder?.let { H3Qlog(it) }

    /**
     * Client: the server SETTINGS kept with the ticket this connection resumed for 0-RTT (RFC 9114 section 7.2.4.2), or
     * null: no 0-RTT, or nothing stored. Complied with until the server's own SETTINGS arrive, and checked against them;
     * not once the server rejected the 0-RTT.
     */
    internal val storedPeerSettings: Map<Long, Long>? =
        if (isServer) {
            null
        } else {
            quic.rememberedApplicationData?.let { runCatching { SettingsCodec.decode(it) }.getOrNull() }
        }.also { stored -> if (stored != null) qlog { it.parametersRestored(stored) } }

    /** Test hook: what a server sends as its SETTINGS instead of [ourSettings] (a server that breaks section 7.2.4.2). */
    internal var ourSettingsForTest: ((List<Pair<Long, Long>>) -> List<Pair<Long, Long>>)?
        get() = testHooks?.ourSettingsForTest
        set(v) {
            testHooksFor(v)?.ourSettingsForTest = v
        }

    /**
     * Test hook: runs on the dispatcher as the peer's SETTINGS are applied, before [peerSettings] is set: a connection that
     * closes here has the SETTINGS in [peerSettings] after its waiters saw the end.
     */
    internal var beforePeerSettingsSetForTest: (suspend () -> Unit)?
        get() = testHooks?.beforePeerSettingsSetForTest
        set(v) {
            testHooksFor(v)?.beforePeerSettingsSetForTest = v
        }
    internal val peerSettingsArrived = CompletableDeferred<Http3PeerSettings>()
    val datagrams = DatagramDemux(this)

    /** WebTransport streams to their sessions (only used with [Http3Settings.webTransport]). */
    val wt = WtStreamRouter(this)

    /**
     * Server: the request streams of the WebTransport CONNECTs handed to the application and not yet over. Another one is
     * admitted only as [wtAdmits] says. Session dispatcher only; change it through [wtSessionAdmitted] and
     * [wtSessionEnded]. The set is made with the first session: a connection without one holds none.
     */
    val wtSessions: Set<Long> get() = wtSessionSet ?: emptySet()

    private var wtSessionSet: LinkedHashSet<Long>? = null

    /** Server: the CONNECT on [streamId] holds a slot from now on. Session dispatcher only. */
    fun wtSessionAdmitted(streamId: Long) {
        (wtSessionSet ?: LinkedHashSet<Long>().also { wtSessionSet = it }).add(streamId)
        wtSessionsChanged()
    }

    /** Server: the CONNECT on [streamId] gave its slot back; false when it held none. Session dispatcher only. */
    fun wtSessionRemoved(streamId: Long): Boolean {
        if (wtSessionSet?.remove(streamId) != true) return false
        wtSessionsChanged()
        return true
    }

    /** [wtSessions] changed: [wtIdle] follows. */
    private fun wtSessionsChanged() {
        wtIdle.value = wtSessions.isEmpty()
    }

    /**
     * Test hook: runs on the dispatcher at the steps of a client's WebTransport setup that change [wtClientSessions] or its
     * owner: "counted" (the session counted), "registered" (before the session starts), "owned" (its end watcher launched),
     * and "ended" (that watcher took it off the count).
     */
    internal var wtClientStepForTest: (suspend (String) -> Unit)?
        get() = testHooks?.wtClientStepForTest
        set(v) {
            testHooksFor(v)?.wtClientStepForTest = v
        }

    /**
     * Client: WebTransport sessions being opened or open on this connection: one without flow control (section 5.1), up
     * to [Http3Settings.webTransportMaxSessions] with it. Dispatcher only.
     */
    var wtClientSessions = 0
        set(v) {
            field = v
            wtIdle.value = v == 0
        }

    /** No WebTransport session holds this connection's slot (a test hook). */
    val wtIdle = MutableStateFlow(true)

    /**
     * How long each step of opening or accepting a WebTransport session may wait for the peer: its SETTINGS, and (client)
     * the answer to the CONNECT. Ten seconds.
     */
    val wtDeadline: Duration = WT_DEADLINE

    /** How a WebTransport wait measures [wtDeadline]; a test replaces it to end the wait without real time passing. */
    var wtTimer: suspend (Duration) -> Unit = { delay(it) }

    /**
     * [block], or null when [wtDeadline] (measured by [wtTimer]) passed first; [block] is then cancelled, and this returns
     * once its cancellation finished (a CONNECT in flight is reset by it). A block that completed all the same (after the
     * deadline was chosen, before its cancellation) gives its result: a CONNECT answered by then is a session that exists.
     */
    suspend fun <T : Any> withinWtDeadline(block: suspend () -> T): T? =
        coroutineScope {
            val work = async { block() }
            val timer = launch { wtTimer(wtDeadline) }
            select {
                work.onAwait {
                    timer.cancel()
                    it
                }
                timer.onJoin {
                    work.cancel()
                    work.join()
                    // completed before the cancellation reached it: the cancel did nothing, and the result stands
                    if (work.isCancelled) null else work.getCompleted()
                }
            }
        }

    val goAwayReceived = MutableStateFlow<Long?>(null)

    /** Client: completed when a GOAWAY was received or sent; requests still waiting for a stream then stop waiting. */
    internal val goAwaySeen = kotlinx.coroutines.CompletableDeferred<Unit>()
    val closed = CompletableDeferred<Throwable>()

    /**
     * Requests for [io.kuicksilver.http3.Http3Connection.acceptRequest]: a caller cancelled while it waits (under a timeout,
     * in a `select`) leaves the next request queued instead of taking it with it ([HandOffQueue]).
     */
    val requests = HandOffQueue<ServerRequestImpl>()

    /** Test hook: the client sends unsafe requests in 0-RTT too (to exercise the server's RFC 8470 gate). */
    internal var testSendUnsafeEarly = false

    /**
     * Test hook: runs on each request stream before its first frame is read, so a test can let a reset arrive first (a
     * request stream reset before its HEADERS are read surfaces no request).
     */
    internal var beforeRequestHeadersForTest: (suspend (QuicStream) -> Unit)?
        get() = testHooks?.beforeRequestHeadersForTest
        set(v) {
            testHooksFor(v)?.beforeRequestHeadersForTest = v
        }

    /** Test hook: runs on a client's request stream once the transport opened it, before it is handed to the request. */
    internal var requestStreamOpenedForTest: (suspend (QuicStream) -> Unit)?
        get() = testHooks?.requestStreamOpenedForTest
        set(v) {
            testHooksFor(v)?.requestStreamOpenedForTest = v
        }

    /**
     * Test hook: runs on a client's request stream once its HEADERS frame was written, before the FIN (a request without a
     * body) or the body after it. The frame is not held for that: the stream's output flushes every write, and a frame is
     * two writes (its header, its payload), so the head was handed to the transport and normally left already, in two
     * packets; the flush after the hook finds nothing buffered, and a FIN there goes in a packet of its own.
     */
    internal var afterRequestHeadersForTest: (suspend (QuicStream) -> Unit)?
        get() = testHooks?.afterRequestHeadersForTest
        set(v) {
            testHooksFor(v)?.afterRequestHeadersForTest = v
        }

    /** Test hook: runs on a server's request stream once the response HEADERS frame was written, before the flush after it. */
    internal var afterResponseHeadersForTest: (suspend (QuicStream) -> Unit)?
        get() = testHooks?.afterResponseHeadersForTest
        set(v) {
            testHooksFor(v)?.afterResponseHeadersForTest = v
        }

    /** Test hook: runs in a response writer's pump once it read the end of the application's content, before it acts on it. */
    internal var atResponseContentEndForTest: (suspend (QuicStream) -> Unit)?
        get() = testHooks?.atResponseContentEndForTest
        set(v) {
            testHooksFor(v)?.atResponseContentEndForTest = v
        }

    /** Test hook: runs in a response writer's finish on the session's dispatcher, right before the stream's FIN is handed over. */
    internal var beforeResponseFinForTest: (suspend (QuicStream) -> Unit)?
        get() = testHooks?.beforeResponseFinForTest
        set(v) {
            testHooksFor(v)?.beforeResponseFinForTest = v
        }

    /**
     * Test hook: runs in a server's response writer once the stream's FIN was handed over (its final flush returned), before
     * the response is marked complete ([ServerRequestImpl.responseComplete]), on both ends of a response: the pump's, after
     * the application closed the content, and [io.kuicksilver.http3.Http3ResponseWriter.finish]'s.
     */
    internal var afterResponseFinForTest: (suspend (QuicStream) -> Unit)?
        get() = testHooks?.afterResponseFinForTest
        set(v) {
            testHooksFor(v)?.afterResponseFinForTest = v
        }

    /**
     * Test hook: an abandonment of a server's request (the connection's end, a STOP_SENDING) met the response's final flush
     * under way and is about to wait for it ([ServerRequestImpl.awaitFinalFlushSettled]).
     */
    internal var abandonmentMeetsFinalFlushForTest: (() -> Unit)?
        get() = testHooks?.abandonmentMeetsFinalFlushForTest
        set(v) {
            testHooksFor(v)?.abandonmentMeetsFinalFlushForTest = v
        }

    /** Test hook: a request's failure was put down to its client, the response not yet looked at ([ServerRequestImpl.cancelledForClient]). */
    internal var clientLeftSeenForTest: (() -> Unit)?
        get() = testHooks?.clientLeftSeenForTest
        set(v) {
            testHooksFor(v)?.clientLeftSeenForTest = v
        }

    /** Test hook: a request's STOP_SENDING watch was started, before it is stored in [ServerRequestImpl.stopWatch]. */
    internal var stopWatchStartedForTest: ((ServerRequestImpl, kotlinx.coroutines.Job) -> Unit)?
        get() = testHooks?.stopWatchStartedForTest
        set(v) {
            testHooksFor(v)?.stopWatchStartedForTest = v
        }

    /** Test hook: runs in [fail] once [closed] is complete, before the transport is closed (the CONNECTION_CLOSE). */
    internal var beforeFailTransportCloseForTest: (suspend () -> Unit)?
        get() = testHooks?.beforeFailTransportCloseForTest
        set(v) {
            testHooksFor(v)?.beforeFailTransportCloseForTest = v
        }

    /** Test hook: the same in [close]. */
    internal var beforeCloseTransportCloseForTest: (suspend () -> Unit)?
        get() = testHooks?.beforeCloseTransportCloseForTest
        set(v) {
            testHooksFor(v)?.beforeCloseTransportCloseForTest = v
        }

    /**
     * Test hook: runs in the caller of a session step ([step]) once the step was launched, before the caller waits for it: a
     * test holds the caller here to have the step end before that wait begins.
     */
    internal var stepLaunchedForTest: (suspend (kotlinx.coroutines.Job) -> Unit)?
        get() = testHooks?.stepLaunchedForTest
        set(v) {
            testHooksFor(v)?.stepLaunchedForTest = v
        }

    /** Test hook: runs on a server's request stream as the last thing before its response writer is made and `respond` returns it. */
    internal var responseWriterMadeForTest: (suspend (QuicStream) -> Unit)?
        get() = testHooks?.responseWriterMadeForTest
        set(v) {
            testHooksFor(v)?.responseWriterMadeForTest = v
        }

    /** Test hook: spends [n] tokens of the request-reset budget at [glitchClock]'s time. Session dispatcher only. */
    internal fun spendResetBudgetForTest(n: Int) {
        resetBudget?.spend(glitchClock(), n)
    }

    /** Test hook: runs on a server's request stream once the HEADERS frame of a 431 was written, before its flush and FIN. */
    internal var afterReject431HeadersForTest: (suspend (QuicStream) -> Unit)?
        get() = testHooks?.afterReject431HeadersForTest
        set(v) {
            testHooksFor(v)?.afterReject431HeadersForTest = v
        }

    /** Requests repeated after a 425 Too Early (RFC 8470 section 5.2). */
    internal var early425Retries = 0

    /** PRIORITY_UPDATE frames for request streams the peer sent (a test hook; dispatcher only). */
    internal var priorityUpdatesForTest = 0

    /** Early requests sent again after the server rejected 0-RTT (RFC 9001 section 4.6.2). */
    internal var earlyRejectedRetries = 0

    /** Test hook: requests that came in 0-RTT and waited for the handshake (RFC 8470 gate). */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    internal val earlyHeldForHandshake = kotlin.concurrent.atomics.AtomicInt(0)

    /** The path the connection sends on now (`remoteAddress` follows migration, RFC 9000 section 9). */
    var currentPath: QuicPath = quic.paths.first()
        private set

    /** Our control and QPACK streams, once open, typed and with SETTINGS sent; null until then and after a rejected 0-RTT dropped them. */
    internal class Critical(
        val control: QuicStream,
        val encoder: QuicStream,
        val decoder: QuicStream,
    )

    internal var critical: Critical? = null

    /**
     * Our control stream once its type and SETTINGS are with the transport, a moment before [critical]: a frame may follow
     * them. Written on the dispatcher; [onClosing] reads it on the endpoint's loop.
     */
    @Volatile
    internal var openControl: QuicStream? = null

    /**
     * Client: how often our critical streams were given up because the server rejected the 0-RTT that carried them (RFC 9001
     * section 4.6.2). What was made for the streams of an older generation is not written on newer ones. Dispatcher only.
     */
    internal var criticalGen = 0

    /** Client: the rejected 0-RTT was noted ([noteRejectedZeroRtt]). Dispatcher only. */
    internal var zeroRttRejectionNoted = false

    /** [zeroRttRejectionNoted] (a test hook; dispatcher only). */
    internal val zeroRttRejectionNotedForTest: Boolean get() = zeroRttRejectionNoted

    /** The streams the running [openCriticalStreams] attempt opened so far (the set of [critical] once it is done). Dispatcher only. */
    internal var attemptStreams: List<QuicStream> = emptyList()

    /** Streams of [attemptStreams] whose type went to the transport: never reset, a typed critical stream is for good. Dispatcher only. */
    internal val typedStreams = ArrayList<QuicStream>(3)

    /**
     * Client: control frames written on the first control stream before the handshake told whether the server took the 0-RTT
     * it rode, with whether each is still wanted. A rejection drops that stream with them; the new control stream carries
     * them again, after SETTINGS. Null once settled. Dispatcher only.
     */
    internal var earlyControl: ArrayList<Pair<ByteArray, () -> Boolean>>? = if (role == Http3Role.Client) ArrayList() else null

    /** Test hook: fail when the critical-stream bookkeeping runs anywhere but on [dispatcher]. */
    @kotlin.concurrent.Volatile
    internal var assertOnDispatcherForTest = false

    /** Throws under [assertOnDispatcherForTest] when the caller is not on [dispatcher]. */
    internal suspend fun checkOnDispatcher() {
        if (assertOnDispatcherForTest) {
            check(currentCoroutineContext()[kotlin.coroutines.ContinuationInterceptor] === dispatcher) { "off the session's dispatcher" }
        }
    }

    /** Writes on our critical streams that a rejected 0-RTT failed (a test hook). */
    internal val criticalWriteFailuresForTest = kotlin.concurrent.atomics.AtomicInt(0)

    /** Test hook: runs on the dispatcher at the steps of each [openCriticalStreams] attempt ([AttemptStep]), with the attempt's generation. */
    internal var criticalAttemptHookForTest: (suspend (AttemptStep, Int) -> Unit)?
        get() = testHooks?.criticalAttemptHookForTest
        set(v) {
            testHooksFor(v)?.criticalAttemptHookForTest = v
        }

    /** Test hook: runs between the two reads that choose an attempt's deadline (handshake state, then stream limit), with its generation. */
    internal var criticalReadsHookForTest: (suspend (Int) -> Unit)?
        get() = testHooks?.criticalReadsHookForTest
        set(v) {
            testHooksFor(v)?.criticalReadsHookForTest = v
        }

    /** Where an [openCriticalStreams] attempt is ([criticalAttemptHookForTest]). */
    internal enum class AttemptStep { Started, Opened, ControlWritten, Done }

    /** Test hook: runs in [encoderWriter] before it writes queued QPACK instructions on our encoder stream. */
    internal var beforeEncoderInstructionsForTest: (suspend () -> Unit)?
        get() = testHooks?.beforeEncoderInstructionsForTest
        set(v) {
            testHooksFor(v)?.beforeEncoderInstructionsForTest = v
        }

    internal val controlLock = Mutex()
    internal val encoderLock = Mutex()
    internal val decoderLock = Mutex()
    val qpack =
        QpackRuntime(
            settings,
            { b -> queueEncoderBytes(b) },
            { b -> queueDecoderBytes(b) },
            qlog,
            // no encoder stream yet: no credit known, so no insert; what is queued for the stream has its credit taken
            // already (RFC 9204 section 2.1.3: no instruction without the credit for all of it)
            { ((critical?.encoder?.sendCredit() ?: 0L) - encoderQueued.load()).coerceAtLeast(0L) },
        )

    /** QPACK encoder instructions waiting for [encoderWriter]: the bytes, the generation they were made for, their writing. */
    private class EncoderBytes(
        val gen: Int,
        val bytes: ByteArray,
        val written: CompletableDeferred<Unit>,
    )

    /**
     * Encoder-stream bytes waiting for [encoderWriter]. Our encoder's table has an insert from the moment a field section
     * was encoded, and the peer's must get every one of them, in order (RFC 9204 section 3.2.4 indexes by their count):
     * the instructions belong to the session from here on, not to the request or response that made them. Written by
     * the coroutine that encoded, a caller cancelled before or in that write (a request given up, a handler stopped) lost
     * or stranded them, and every later insert had another index at the peer. The queue needs no bound of its own: the
     * encoder makes an insert only within the stream's credit less what waits here.
     */
    private val encoderQueue = Channel<EncoderBytes>(Channel.UNLIMITED)
    private val encoderQueued = AtomicLong(0)

    /** Encoder-stream bytes queued and not written yet (a test hook). */
    internal val encoderQueuedForTest: Long get() = encoderQueued.load()

    /**
     * Queues [b] for our encoder stream without waiting; the result completes once [encoderWriter] wrote it, or fails with
     * what kept it from being written (the connection ended; the peer closed the stream). A caller waits for it before
     * it writes the field section that needs the instructions, so the peer's decoder is not blocked for no reason; a
     * caller that is cancelled meanwhile only stops waiting. Session dispatcher only, as the encoder is.
     */
    private fun queueEncoderBytes(b: ByteArray): Deferred<Unit> {
        val item = EncoderBytes(criticalGen, b, CompletableDeferred())
        encoderQueued.addAndFetch(b.size.toLong())
        if (encoderQueue.trySend(item).isFailure) {
            encoderQueued.addAndFetch(-b.size.toLong())
            item.written.completeExceptionally(encoderStreamOver(null))
        }
        return item.written
    }

    /**
     * Why queued encoder instructions are not written any more: the connection's end, else [e]. The transport's end
     * counts before the session took note of it ([onTransportClosed] runs in a coroutine of its own): a write it failed
     * ends [encoderWriter] (`guarded` leaves a lost connection to [onTransportClosed]), and an encode queued after that
     * fails with the reason [closed] gets from that end, never with an exception the API does not name.
     */
    private fun encoderStreamOver(e: Throwable?): Throwable =
        when {
            closed.isCompleted -> closed.getCompleted()
            quic.closed.isCompleted -> Http3Exception.fromQuic(quic.closed.getCompleted())
            e != null && e !is CancellationException -> e
            else -> IllegalStateException("the HTTP/3 connection ended before QPACK encoder instructions were written", e)
        }

    /**
     * Writes the queued encoder-stream bytes in order, each on the encoder stream of the generation it was made for. The
     * first write that fails ends it: nothing after a gap may reach the peer's decoder. Whatever is queued then, or later,
     * fails with the same reason ([start] arranges that for a writer that ends by cancellation too).
     */
    private suspend fun encoderWriter() {
        for (item in encoderQueue) {
            try {
                beforeEncoderInstructionsForTest?.invoke()
                writeCritical(encoderLock, { it.encoder }, item.bytes, madeFor = item.gen, mustArrive = true)
                item.written.complete(Unit)
            } catch (e: Throwable) {
                item.written.completeExceptionally(encoderStreamOver(e))
                throw e
            } finally {
                encoderQueued.addAndFetch(-item.bytes.size.toLong())
            }
        }
    }

    /** [encoderWriter] is over: the queue takes nothing more, and what it holds fails. Any thread. */
    private fun encoderWriterEnded(cause: Throwable?) {
        encoderQueue.close()
        while (true) {
            val item = encoderQueue.tryReceive().getOrNull() ?: break
            encoderQueued.addAndFetch(-item.bytes.size.toLong())
            item.written.completeExceptionally(encoderStreamOver(cause))
        }
    }

    /**
     * Decoder-stream bytes waiting for [decoderWriter], each with the critical-stream generation it was made for. The decoder
     * stream's output never makes its caller wait: a peer that grants that stream no credit would otherwise block every
     * QPACK cancellation and acknowledgment, NonCancellable ones included, so requests could no longer be cancelled.
     * What the peer does not take is bounded by [decoderQueueLimit].
     */
    private val decoderQueue = Channel<Pair<Int, ByteArray>>(Channel.UNLIMITED)
    private val decoderQueued = AtomicLong(0)

    /**
     * Decoder-stream bytes queued and not written yet above which the connection ends with H3_EXCESSIVE_LOAD: a decoder that
     * cannot hand its instructions over is a peer not reading its encoder's feedback (RFC 9204 section 7.3 asks for bounds on
     * what a peer can make us buffer). Tests lower it.
     */
    var decoderQueueLimit: Long = DECODER_QUEUE_LIMIT

    private fun queueDecoderBytes(b: ByteArray) {
        if (decoderQueued.addAndFetch(b.size.toLong()) > decoderQueueLimit) {
            scope.launch { fail(Http3ErrorCode.EXCESSIVE_LOAD, "the peer does not take our decoder stream's instructions") }
            return
        }
        decoderQueue.trySend(criticalGen to b)
    }

    /** Writes the queued decoder-stream bytes in order, each on the decoder stream of the generation it was made for. */
    private suspend fun decoderWriter() {
        for ((gen, b) in decoderQueue) {
            try {
                writeCritical(decoderLock, { it.decoder }, b, madeFor = gen)
            } finally {
                decoderQueued.addAndFetch(-b.size.toLong())
            }
        }
    }

    internal val peerUni = HashSet<Long>() // stream types seen: one control, one encoder, one decoder

    /** The peer's critical streams whose type was read (a test hook). */
    val criticalStreamsSeen = MutableStateFlow(0)

    /** The peer's unidirectional streams dropped unread: ended or reset before their type, or of an unknown type (a test hook). */
    val discardedUniStreams = MutableStateFlow(0)

    /** The peer's unidirectional streams of reserved types that still cost no glitch token. Session dispatcher only. */
    internal var freeReservedUni = RequestFrames.FREE_USELESS_FRAMES
    private val glitch = if (settings.glitchProtection) GlitchLimiter() else null

    /**
     * Server: PRIORITY_UPDATE frames that still cost no glitch token ([onPriorityUpdate]): [FREE_PRIORITY_UPDATES] for each request
     * stream the client opened, at most [FREE_PRIORITY_UPDATES_HELD] at once. Session dispatcher only.
     */
    internal var freePriorityUpdates = 0

    /**
     * Server: the budget for the client's request stream resets, apart from [glitch] as nghttp2 keeps its
     * `stream_reset_ratelim` apart from its glitch limit (1000, 33 a second, the same numbers), so a client cancelling
     * requests and one sending useless frames each get their own allowance.
     */
    private val resetBudget = if (settings.glitchProtection) GlitchLimiter() else null
    private val clock = (quic.seams?.time ?: TimeSource.Monotonic).markNow()

    /** The glitch bucket's clock in nanoseconds (it refills 33 tokens a second); a test freezes it so the bucket cannot refill. */
    @kotlin.concurrent.Volatile
    internal var glitchClock: () -> Long = { clock.elapsedNow().inWholeNanoseconds }

    // GOAWAY (RFC 9114 section 5.2)
    internal var goAwayPhase = 0 // 0 none, 1 first (2^62-4) sent, 2 final sent

    /** The one round of [goAway], in the session's scope; every caller waits for it. Session dispatcher only. */
    internal var goAwayRound: Deferred<Unit>? = null

    /**
     * Server: requests with ids from here on are rejected; client: 0 once we sent ours. Set before the final GOAWAY is
     * written, on the dispatcher; [onClosing] reads it on the endpoint's loop.
     */
    @Volatile
    var goAwaySentId: Long? = null
        internal set

    /** The final GOAWAY is on the control stream: a close need not send it ([onClosing]). */
    @Volatile
    internal var finalGoAwayWritten = false
    var maxRequestId = -1L // server: highest client stream id seen

    // server: accepted requests whose response has not ended (and request streams whose HEADERS are still being read)
    private val activeRequestCount = MutableStateFlow(0)
    internal var activeRequests: Int
        get() = activeRequestCount.value
        set(v) {
            activeRequestCount.value = v
        }

    /** Test hook: [activeRequests] as a flow, so a test can wait for every request stream to be accounted for. */
    internal val activeRequestsForTest: StateFlow<Int> get() = activeRequestCount

    /**
     * Server: how long a request stream may take to complete its HEADERS once the final GOAWAY went out; internal for tests.
     * With the defaults `maxHeaderBlockTime`, as long and counted from the stream's first byte, ends a slow request first, so
     * this matters when that is above it, for a 431 that waits for the client's credit (its head is over and no longer timed)
     * and for a response whose field sections the client cannot decode yet ([responseHandedOver]).
     */
    var headerDeadlineAfterGoAway: Duration = HEADER_DEADLINE_AFTER_GOAWAY

    /**
     * Server, after the final GOAWAY: how long an idle connection whose answered request streams are all finished at the
     * transport level waits for the client to close it (a Kuicksilver client does once its responses are read) before the
     * server closes it itself. Settable by tests.
     */
    var goAwayCloseFallback: Duration = GOAWAY_CLOSE_FALLBACK

    /**
     * Server: answered request streams not yet finished at the transport level (response unacknowledged), or whose
     * response sent in full is not decodable yet (its QPACK inserts unacknowledged, for at most [headerDeadlineAfterGoAway]).
     * Session dispatcher only.
     */
    internal var settling = 0

    /** Client: exchanges whose request or response is still moving; idle after a GOAWAY, the client closes. Dispatcher only. */
    internal var openExchanges = 0

    /** Client: the requests [release] left to their ends, each until it came to it or was given up ([awaitReleased]). */
    private val released = kotlin.concurrent.atomics.AtomicReference(emptySet<Job>())

    fun draining(request: Job) {
        released.update { it + request }
        request.invokeOnCompletion { released.update { it - request } }
    }

    /** See [io.kuicksilver.http3.awaitReleased]. */
    suspend fun awaitReleased() = released.load().joinAll()

    /** Client: the close of [closeIfIdleAfterGoAway] is under way. Session dispatcher only. */
    internal var idleClosing = false

    /** Server: request streams still reading their HEADERS, with the coroutine reading them. */
    val pendingHeaders = HashMap<Long, Pair<QuicStream, Job>>()

    /**
     * Server with WebTransport: client bidirectional streams the transport handed out whose first frame type is still
     * being read, with the coroutine reading it. Such a stream is not yet a request (it may be a WebTransport stream, which
     * GOAWAY's request ids leave out) and is not counted as one; below the final GOAWAY id it still keeps the idle close
     * away ([idleAfterGoAway]): the transport hands a stream out as soon as a later one's bytes arrive, before its own
     * first packet was retransmitted. Session dispatcher only.
     */
    internal val unstartedBidi = HashMap<Long, Pair<QuicStream, Job>>()

    /** Server: request streams rejected because their head missed `maxHeaderBlockTime` (a test hook; dispatcher only). */
    internal var headDeadlinesPassedForTest = 0

    /** The peer's unidirectional streams stopped because their header missed `maxHeaderBlockTime` (a test hook; dispatcher only). */
    internal var uniDeadlinesPassedForTest = 0

    /** The peer's unidirectional streams whose type is still being read, oldest first. Session dispatcher only. */
    internal val uniTypesPending = LinkedHashMap<Long, UniHeader>()

    /** Bumped on every change a spared stalled type is decided on: a type byte, a stream identified, added or gone. */
    internal val uniTypeProgress = MutableStateFlow(0L)

    internal fun uniProgress() {
        uniTypeProgress.value++
    }

    /** Unidirectional-stream header deadlines still armed (none may outlive its stream's header). */
    internal val uniDeadlinesArmed = AtomicInt(0)

    /** Server: request-head deadlines still armed (a test hook: none may outlive its stream's head). */
    internal val headDeadlinesArmedForTest = AtomicInt(0)

    /** Server: the header deadline after GOAWAY passed; a request stream that still has no HEADERS is rejected. */
    var headerDeadlinePassed = false
        internal set
    val rejectedByGoAway = HashSet<Long>() // client: in-flight requests the peer's GOAWAY did not cover
    val clientStreams = HashMap<Long, QuicStream>() // client: requests waiting for their response

    // RFC 9218 (server)
    val activeServerRequests = HashMap<Long, ServerRequestImpl>()
    internal val earlyPriority = LinkedHashMap<Long, StreamPriority>() // PRIORITY_UPDATE for streams not open yet

    /** Server: the highest client bidirectional stream taken from the transport; the transport hands them out in id order. */
    internal var acceptedBidiUpTo = -1L

    /** Server: client bidirectional streams taken from the transport whose handler has not ended (HEADERS may still be on the way). */
    internal val handledBidi = HashSet<Long>()

    /** Server: [handledBidi] streams whose HEADERS were read (or that are no request): they never become a session now. */
    private val settledBidi = HashSet<Long>()

    /**
     * Client: requests other than CONNECT, whose streams have no datagram semantics (RFC 9297 section 2), until their
     * exchange settled. Session dispatcher only.
     */
    val clientRequestsWithoutDatagrams = HashMap<Long, ClientRequest>()

    /** A request of [clientRequestsWithoutDatagrams], and its response once the head came. Session dispatcher only. */
    internal class ClientRequest(
        val stream: QuicStream,
    ) {
        var response: ResponseImpl? = null
    }

    /** Server: the client's last MAX_PUSH_ID, -1 before the first (we never push; kept to catch a decrease). Dispatcher only. */
    var peerMaxPushId = -1L
        internal set

    /** HEADERS frames above this are refused unread; QPACK output is never much larger than the decoded section it carries. */
    val maxHeadersFrame: Long get() = 2 * settings.maxFieldSectionSize

    /** Bytes of HEADERS payloads being read on request streams right now (a test hook; session dispatcher only). */
    var bufferedHeaderBytes = 0L

    /**
     * HEADERS payloads read on this connection's request streams at once, at most [HEADER_BUDGET_FRAMES] largest frames
     * ([maxHeadersFrame]): RFC 9114 section 10.5, "memory commitments ... strictly bounded". Session dispatcher only.
     */
    val headerBudget = HeaderBudget(HEADER_BUDGET_FRAMES * maxHeadersFrame)

    /** Completes once our control and QPACK streams are open and typed and our SETTINGS went out; a new one after a rejected 0-RTT. */
    internal var criticalStreams = CompletableDeferred<Unit>()

    /**
     * Starts the session. A coroutine of the session opens our control and QPACK streams: opening a stream waits for the
     * peer's stream credit (RFC 9000 section 4.6), and a peer whose transport parameters allow fewer than the three
     * unidirectional streams HTTP/3 needs (RFC 9114 section 6.2: they "MUST allow the peer to create at least three") would
     * hold the caller forever. Such a peer gets [criticalStreamsDeadline] to raise its limit, and then the connection closes
     * with H3_GENERAL_PROTOCOL_ERROR; with the three streams allowed nothing waits for the peer and no deadline applies
     * (one there counted only this host's own progress). A server returns at once, so an accept loop never waits on one peer; a client returns once
     * its SETTINGS went out and throws the connection's error when the streams could not be opened. A client in 0-RTT
     * opens them and sends SETTINGS at once too, as RFC 9114 section 7.2.4.2 requires ("settings MUST be sent as soon as the
     * transport is ready to send data"); when the server rejects the 0-RTT, which resets every stream the client opened
     * (RFC 9001 section 4.6.2), it opens them again and sends SETTINGS once more ([criticalStreamsLoop]). A
     * client that received GOAWAY first (a server stopping right after the handshake) returns too: it closed itself, idle, as
     * RFC 9114 section 5.2 lets it, and a request then fails with the retry-safe [Http3Exception.RequestNotProcessed]; its
     * own H3_NO_ERROR close, or the server's that came first, is no failure of the connection to report. Every other error
     * still fails the start.
     */
    suspend fun start(criticalStreamsDeadline: Duration = CRITICAL_STREAMS_DEADLINE) {
        ClosingFrame.set(quic, this)
        scope.launch {
            val e = quic.closed.await()
            beforeTransportClosedForTest?.invoke()
            onTransportClosed(e)
        }
        scope.launch { guarded { criticalStreamsLoop(criticalStreamsDeadlineForTest ?: criticalStreamsDeadline) } }
        scope.launch { guarded { decoderWriter() } }
        // ends with the connection, or with its first failed write (which `guarded` makes the connection's error): either
        // way nobody is left waiting for instructions that will not be written, also when it was cancelled before it ran
        scope.launch { guarded { encoderWriter() } }.invokeOnCompletion { encoderWriterEnded(it) }
        scope.launch(start = CoroutineStart.UNDISPATCHED) {
            quic.pathEvents.collect { if (it is PathEvent.Changed) currentPath = it.new }
        }
        // each path reports its own peer address: a change before the collector started (a NAT rebinding right after the handshake)
        // must not leave the session on the path the peer left
        quic.activePath?.let { currentPath = it }
        // RFC 9114 section 10.5 (Rapid Reset, CVE-2023-44487): a request stream keeps its MAX_STREAMS credit until the
        // application is done with the request, not only until the client reset it; before the first stream is taken
        if (isServer) quic.holdPeerStreamCredit()
        acceptLoopJob = scope.launch { acceptLoop() }
        datagrams.start()
        if (isServer) return
        try {
            withContext(dispatcher) { awaitCriticalStreams() }
        } catch (e: Http3Exception) {
            startEndedForTest?.invoke(this)
            // a peer's H3_NO_ERROR close that arrived with its GOAWAY can be handled before the control reader parsed that
            // GOAWAY: the readers that drain the peer's streams finish what arrived, at most
            // DRAIN_GRACE after the end, and the session's job ends then; only after that is the GOAWAY known to be absent
            if (!isGracefulEndAfterGoAway(e) && e is Http3Exception.Protocol && e.h3Code == Http3ErrorCode.NO_ERROR) job.join()
            if (!isGracefulEndAfterGoAway(e)) throw e
        }
    }

    /**
     * [e] is a graceful end after the peer's GOAWAY (RFC 9114 section 5.2): our own H3_NO_ERROR idle close
     * ([closeIfIdleAfterGoAway]), or the peer's H3_NO_ERROR close, which it "MAY initiate" at once and which can come
     * before ours. Any other end (a protocol error after the GOAWAY, an error close of either side) is a failure to report,
     * whether or not a GOAWAY came first.
     */
    private fun isGracefulEndAfterGoAway(e: Http3Exception): Boolean =
        goAwayReceived.value != null &&
            e is Http3Exception.Protocol &&
            e.h3Code == Http3ErrorCode.NO_ERROR

    /** The peer's SETTINGS; waits for them, or throws the connection's error if it closes first. */
    suspend fun awaitPeerSettings(): Http3PeerSettings =
        select {
            peerSettingsArrived.onAwait { it }
            closed.onAwait { throw it }
        }

    /**
     * [awaitPeerSettings] for a client's Extended CONNECT ([what]: a WebTransport session's, RFC 9220 section 3), which is
     * not written before them: a connection that ends first sent nothing of it, so the end is [connectNotSent], never the
     * connection's error. The caller can tell that from no state read after the failure: the SETTINGS may be applied just
     * after the end, as they were read with it ([peerSettings] set once the waiters saw the end).
     */
    suspend fun awaitPeerSettingsBeforeConnect(what: String): Http3PeerSettings =
        select {
            peerSettingsArrived.onAwait { it }
            closed.onAwait { throw connectNotSent(what, it) }
        }

    /**
     * A client's Extended CONNECT ([what]) that a connection ended with [end] before its HEADERS were written: nothing of it
     * left, so it may go on another connection whatever its method (RFC 9110 section 9.2.2 holds only for one that may have
     * gone out).
     */
    fun connectNotSent(
        what: String,
        end: Throwable,
    ): Http3Exception.RequestNotProcessed =
        Http3Exception.RequestNotProcessed(true, true, "$what not sent: the connection had ended (${end.message})")

    /**
     * The highest WebTransport draft both sides announce, or a server's draft-17 when its client announces none (draft-17
     * section 7.1, [WtVersion.common]); null before the peer's SETTINGS arrived or, on a client, when there is none. Not
     * necessarily one this connection can run: a session needs the transport parameters of its version too
     * ([io.kuicksilver.http3.webtransport.wtClientVersion], [io.kuicksilver.http3.webtransport.wtServerVersion]).
     */
    fun highestCommonWtVersion(): WtVersion? = wtCommonVersions.firstOrNull()

    /**
     * The connection error for a misplaced `WT_STREAM` signal: the code of the connection's WebTransport draft
     * ([WtVersion.misplacedWtStreamCode]; H3_FRAME_UNEXPECTED from draft-17 on, H3_FRAME_ERROR before). Before the peer's
     * SETTINGS name it (a server may read a request stream first) it is draft-17's, the version a server selects when
     * its client names none (draft-17 section 7.1) and the highest we speak.
     */
    fun wtMisplacedSignalCode(): Long = (highestCommonWtVersion() ?: WtVersion.Draft17).misplacedWtStreamCode

    /** The WebTransport drafts both sides announce, highest first ([WtVersion.common]); empty before the peer's SETTINGS. */
    internal var wtCommonVersions: List<WtVersion> = emptyList()

    /** WebTransport sessions with flow control open on this connection (session dispatcher only). */
    private var wtFlowSessions = 0

    /**
     * What the WebTransport sessions of this connection share, made with the first one that needs it (a CONNECT, a session's
     * stream): a connection without WebTransport holds none of it.
     */
    private class WtShared {
        /** [wtFlowSessions], for whoever follows it from elsewhere. */
        val flowSessionCount = MutableStateFlow(0)

        /** The floor [wtFlowSession] wants for the connection's receive window. */
        val floor = MutableStateFlow(0L)

        val sessionRate = GlitchLimiter(WT_SESSION_BURST, WT_SESSIONS_PER_SECOND)
        val fairness =
            io.kuicksilver.http3.webtransport
                .WtFairness()
    }

    private val wtShared by lazy { WtShared() }

    /** [wtFlowSessions] for whoever follows it from elsewhere: the sessions' shares of the send buffer (`WtSendShare`). */
    internal val wtFlowSessionCount: MutableStateFlow<Int> get() = wtShared.flowSessionCount

    /** [wtFlowSessions] and the receive-window floor it asks for (a test hook; session dispatcher only). */
    internal val wtFlowSessionsForTest: Pair<Int, Long> get() = wtFlowSessions to wtShared.floor.value

    /**
     * Runs in a WebTransport accept after its 200, before the session is made and registered, on the handler's context (not
     * the session dispatcher; tests: a lost connection).
     */
    @Volatile internal var beforeWtSessionForTest: (suspend () -> Unit)? = null

    /** Runs in a WebTransport accept once the session is registered and started, on the session dispatcher (tests). */
    @Volatile internal var afterWtSessionForTest: (() -> Unit)? = null

    /** Test hook: a server session accepted next ends before it starts, as one whose exchange ended during the accept. */
    internal var endBeforeStartForTest = false

    /**
     * A WebTransport session with flow control started ([up]) or ended: the connection's receive window is kept at what
     * the open sessions may have in flight together (draft-17 section 8: a session nobody reads must not hold the whole
     * connection credit while the others wait), and shrinks back as they end. Session dispatcher only.
     */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    fun wtFlowSession(up: Boolean) {
        wtFlowSessions += if (up) 1 else -1
        check(wtFlowSessions >= 0) { "WebTransport session count below 0" }
        val shared = wtShared
        shared.flowSessionCount.value = wtFlowSessions
        shared.floor.value = wtFlowSessions.toLong() * settings.webTransportInitialMaxData
        // one sender of the latest value, started by the first session: a stale floor never overtakes a newer one
        if (wtFloorSender == null) {
            wtFloorSender =
                scope.launch {
                    shared.floor.collect {
                        io.kuicksilver.quic.runtime.QuicStreamLimits
                            .setReceiveWindowFloor(quic, it)
                    }
                }
        }
    }

    private var wtFloorSender: Job? = null

    /**
     * Server: the rate of incoming WebTransport sessions (draft-17 section 5.2, "Servers SHOULD limit the rate of incoming
     * WebTransport sessions on HTTP/3 connections to prevent excessive consumption of resources"): a burst of
     * [WT_SESSION_BURST] CONNECTs, then [WT_SESSIONS_PER_SECOND] a second, on [glitchClock]. Session dispatcher only.
     */
    internal val wtSessionRate: GlitchLimiter get() = wtShared.sessionRate

    /** The fair queues the WebTransport sessions of this connection take turns in (draft-17 section 8). */
    internal val wtFairness: io.kuicksilver.http3.webtransport.WtFairness get() = wtShared.fairness

    /** The peer's WebTransport settings ([WtSettings.ALL]); empty before its SETTINGS arrived. */
    internal var wtPeerSettings: Map<Long, Long> = emptyMap()

    internal fun ourSettings(): List<Pair<Long, Long>> = ourSettingsBuilt().let { ourSettingsForTest?.invoke(it) ?: it }

    private fun ourSettingsBuilt(): List<Pair<Long, Long>> =
        buildList {
            if (settings.qpackMaxTableCapacity > 0) add(SettingsId.QPACK_MAX_TABLE_CAPACITY to settings.qpackMaxTableCapacity)
            if (settings.qpackBlockedStreams > 0) add(SettingsId.QPACK_BLOCKED_STREAMS to settings.qpackBlockedStreams)
            add(SettingsId.MAX_FIELD_SECTION_SIZE to settings.maxFieldSectionSize)
            if (settings.enableConnectProtocol) add(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L)
            add(SettingsId.H3_DATAGRAM to if (settings.h3Datagram) 1L else 0L)
            if (settings.webTransport) addAll(WtSettings.ours(isServer, settings))
            if (settings.grease) add(FrameType.grease(Random.nextLong(0, 1000)) to Random.nextLong(0, 1L shl 30))
        }

    /** Runs [block], turning protocol errors into connection errors; transport loss is reported by the closed handler. */
    suspend fun guarded(block: suspend () -> Unit) {
        try {
            block()
        } catch (
            e: CancellationException,
        ) {
            throw e
        } catch (
            e: H3ProtocolError,
        ) {
            fail(e.code, e.message ?: "")
        } catch (
            e: QpackError,
        ) {
            fail(e.code, e.message ?: "")
        } catch (e: QuicException.ConnectionLost) {
        } catch (e: Throwable) {
            // our transport is gone and ktor-io wrapped its cause (a ClosedWriteChannelException after a peer close, an idle
            // timeout, a stateless reset): its close reports the end, never an H3_INTERNAL_ERROR of ours that won the race
            // to complete [closed] (onTransportClosed runs in a coroutine of its own). A ConnectionLost of another
            // connection (a handler relaying elsewhere) is still a failure here.
            if (transportCause(e) is QuicException.ConnectionLost && quic.closed.isCompleted) return
            if (!closed.isCompleted) {
                fail(
                    Http3ErrorCode.INTERNAL_ERROR,
                    e.message ?: e::class.simpleName ?: "internal error",
                )
            }
        }
    }

    /** The coroutine of [acceptLoop] once the session started (a test checks that it ends with the connection). */
    @kotlin.concurrent.Volatile
    internal var acceptLoopJob: kotlinx.coroutines.Job? = null

    /** What [acceptNext] took; acceptLoop's coroutine only. */
    private var nextAccepted: QuicStream? = null

    /**
     * Takes the next peer stream into [nextAccepted] and returns Unit. Not `val st = quic.acceptStream()` in [acceptLoop]: a
     * suspending call that waited hands its result to the caller's coroutine frame, which keeps it in its result slot until
     * the frame is resumed again. The accept loop's frame then held the connection's last request stream (its input buffer
     * and an 8 KiB kotlinx-io segment, about 10 KB per idle connection) for as long as no new stream came, reachable from
     * the accept queue's waiter (docs/benchmarks.md, "Memory"). This frame ends with the call; the loop's is resumed with Unit.
     */
    private suspend fun acceptNext() {
        nextAccepted = quic.acceptStream()
    }

    private suspend fun acceptLoop() {
        while (true) {
            val st =
                try {
                    acceptNext()
                    nextAccepted!!.also { nextAccepted = null }
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Throwable) {
                    return
                }
            // nothing of the server is read before a rejected 0-RTT is noted: QPACK must have forgotten the early streams first
            if (!awaitZeroRttAnswer()) return
            noteRejectedZeroRttHere()
            // the peer's streams are read to their end even when the connection is lost (drains)
            if (st.id and 2L != 0L) {
                drains(scope.launch { guarded { readUni(st) } })
            } else if (isServer) {
                acceptedBidiUpTo = st.id
                freePriorityUpdates = minOf(freePriorityUpdates + FREE_PRIORITY_UPDATES, FREE_PRIORITY_UPDATES_HELD)
                handledBidi += st.id
                drains(
                    scope.launch {
                        try {
                            guarded { handleRequestStream(this@H3Session, st) }
                        } finally {
                            handledBidi -= st.id
                            settledBidi -= st.id
                            earlyPriority.remove(st.id) // a stream that never became a request (aborted, WebTransport) keeps no slot
                            datagrams.dropPending(st.id)
                        }
                    },
                    st,
                )
            } else if (settings.webTransport) {
                scope.launch { guarded { serverBidi(st) } }
            } else {
                fail(Http3ErrorCode.STREAM_CREATION_ERROR, "server-initiated bidirectional stream ${st.id}")
                return
            }
        }
    }

    /**
     * Client with WebTransport: a server-initiated bidirectional stream is a WebTransport stream, which starts with the
     * `WT_STREAM` signal (draft-ietf-webtrans-http3-17 section 4.3); anything else is H3_STREAM_CREATION_ERROR as without
     * WebTransport (RFC 9114 section 6.1). One that ends or is reset before its first bytes is dropped.
     */
    private suspend fun serverBidi(st: QuicStream) {
        val (first, firstLength) =
            try {
                st.input.readVarIntSizedOrNull()
            } catch (_: IncompleteFrame) {
                null
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                if (transportCause(e) !is QuicException.StreamError) throw e
                // reset before its signal: the only WebTransport session may own its code (draft-ietf-webtrans-http3-02
                // section 4.3); the bytes of the signal read are not known here, and only flow control, which draft-02
                // lacks, would count them
                if (wt.headerless(st, bidi = true, 0, e)) return
                null
            } ?: run {
                glitch("server-initiated bidirectional stream ended before its first bytes")
                return
            }
        if (first != FrameType.WT_STREAM) {
            throw H3ProtocolError(Http3ErrorCode.STREAM_CREATION_ERROR, "server-initiated bidirectional stream ${st.id}")
        }
        wt.onBidi(st, firstLength)
    }

    fun takeEarlyPriority(id: Long): StreamPriority? = earlyPriority.remove(id)

    /**
     * Server: client bidirectional stream [id] may still become a request: the transport has not handed it out yet (and
     * it is within the limit we granted), or its handler is still reading its HEADERS. Session dispatcher only.
     */
    fun requestMayStillOpen(id: Long): Boolean {
        if (id in handledBidi) return id !in settledBidi
        if (id <= acceptedBidiUpTo) return false
        return QuicStreamLimits.peerBidiStreamsGranted(quic)?.let { id / 4 < it } ?: true
    }

    /**
     * Server: client bidirectional stream [id] exists (the transport handed it out) and its HEADERS are still on the way: a
     * datagram for it may wait as long as an early WebTransport stream does (see [DatagramDemux]). Session dispatcher only.
     */
    fun requestOpenWithoutHeaders(id: Long): Boolean = id in handledBidi && id !in settledBidi

    /** Server: stream [id] read its HEADERS, or turned out to be no request (a WebTransport stream): see [requestMayStillOpen]. */
    fun bidiSettled(id: Long) {
        settledBidi += id
    }

    /**
     * RFC 9297 section 2: "If an HTTP Datagram is received and it is associated with a request that has no known semantics
     * for HTTP Datagrams, the receiver MUST terminate the request. If HTTP/3 is in use, the request stream MUST be aborted
     * with H3_DATAGRAM_ERROR". Only an Extended CONNECT whose protocol is not `websocket` has them ([hasDatagramSemantics]):
     * GET and POST are the RFC's examples of requests without, and a classic CONNECT and RFC 9220 define none. Section 2.1
     * comes first once the request's direction is over ("MUST be silently dropped"): only a stream still receiving is
     * aborted. A direction is over once every byte and the FIN arrived (RFC 9000 "Data Recvd", [receivedAll]), also while
     * the application has not read them yet, so a message that came whole is never aborted by a stray datagram.
     * Returns whether [id] was such a request.
     */
    suspend fun abortRequestWithoutDatagrams(id: Long): Boolean {
        if (isServer) {
            val req = activeServerRequests[id] ?: return false
            if (hasDatagramSemantics(req.method, req.protocol) || receiveOver(req.stream)) return false
            req.abandon(Http3ErrorCode.DATAGRAM_ERROR)
            cancelSections(req.stream)
        } else {
            val r = clientRequestsWithoutDatagrams[id] ?: return false
            if (receiveOver(r.stream)) return false
            abort(r.stream, Http3ErrorCode.DATAGRAM_ERROR)
            r.response?.endBody(Http3ErrorCode.DATAGRAM_ERROR)
        }
        return true
    }

    /**
     * Whether the peer's direction of [st] is over: all of it arrived, it was read to its end, the peer reset it, or it
     * failed otherwise (our own stop of it included). [QuicStream.input] reads as closed after a clean end only.
     */
    private fun receiveOver(st: QuicStream): Boolean =
        st.receivedAll || st.input.isClosedForRead || st.input.closedCause != null || st.receiveAborted?.isCompleted == true

    /**
     * Client bidirectional stream [id] lies beyond the stream limit: the one we granted on a server, the one the server
     * granted us on a client. No request can ever use it. False when the transport does not say.
     */
    fun beyondBidiStreamLimit(id: Long): Boolean {
        val limit =
            if (isServer) QuicStreamLimits.peerBidiStreamsGranted(quic) else QuicStreamLimits.localBidiStreamsAllowed(quic)
        return limit != null && id / 4 >= limit
    }

    /**
     * Server: a request stream [e] says the client reset spends a token of [resetBudget] (RFC 9114 section 10.5: "An
     * implementation SHOULD track the use of these features and set limits on their use"), as nghttp2 counts the RST_STREAM
     * frames of an HTTP/2 client: a client that keeps opening requests and resetting them (Rapid Reset, CVE-2023-44487)
     * meets H3_EXCESSIVE_LOAD, while one that cancels now and then (a browser leaving a page) stays within the refill. Not
     * counted: a reset with H3_NO_ERROR once our response was complete ([responseComplete]: section 4.1 lets a client end
     * its request so after a complete response), and one that follows our own STOP_SENDING (the stream then fails with that
     * stop, never with the client's reset). An H3_NO_ERROR reset before the response was complete counts like any other.
     * A request handed to the application ([req]) is abandoned once: a reset after its STOP_SENDING ([countClientStop]) is
     * free.
     */
    fun countClientReset(
        e: Throwable?,
        responseComplete: Boolean = false,
        req: ServerRequestImpl? = null,
    ) {
        if (!isServer) return
        val reset = transportCause(e ?: return) as? QuicException.StreamError.Reset ?: return
        if (reset.initiator != Initiator.Peer || (reset.code == Http3ErrorCode.NO_ERROR && responseComplete)) return
        spendAbandonment(req)
    }

    /**
     * [countClientReset] from a request's body pump, with [responseComplete] read once a final flush of [req]'s response
     * under way has settled, as the stop watch waits before it counts a stop: an H3_NO_ERROR reset that meets the flush
     * after its FIN was handed over follows a complete response and is free. Only that reset waits (no other is free either
     * way). The wait lasts until that flush settles, which can include the trailers' bytes and so their flow-control
     * credit; a flush that fails leaves the response incomplete and the reset counts. A pump cancelled meanwhile reads the
     * flag as it is, as before.
     */
    suspend fun countClientResetAfterFinalFlush(
        e: Throwable?,
        responseComplete: () -> Boolean,
        req: ServerRequestImpl?,
    ) {
        if (isServer && req != null && !responseComplete()) {
            val reset = transportCause(e ?: return) as? QuicException.StreamError.Reset
            if (reset != null && reset.initiator == Initiator.Peer && reset.code == Http3ErrorCode.NO_ERROR) {
                try {
                    req.awaitFinalFlushSettled()
                } catch (_: CancellationException) {
                    // the pump is cancelled (the connection is gone): no wait, the count below decides with the flag as it is
                }
            }
        }
        countClientReset(e, responseComplete(), req)
    }

    /**
     * Server: the client stopped our response to [req] (STOP_SENDING, any code) before it was complete. That abandons the
     * request as a reset does (the engine cancels its handler, the stream's credit comes back), so it spends a token of
     * [resetBudget] too, once per request whichever of its stop and reset came first: without it, complete requests stopped
     * at once were Rapid Reset (CVE-2023-44487) that cost nothing, and a reset sent after our own STOP_SENDING (free, see
     * [countClientReset]) made the pair cost nothing as well. A stop after the complete response costs nothing. Session
     * dispatcher only.
     */
    fun countClientStop(req: ServerRequestImpl) {
        if (!isServer || req.respondedInFull) return
        spendAbandonment(req)
    }

    private fun spendAbandonment(req: ServerRequestImpl?) {
        if (req != null) {
            if (req.abandonmentCounted) return
            req.abandonmentCounted = true
        }
        val budget = resetBudget ?: return
        if (!budget.spend(glitchClock())) {
            throw H3ProtocolError(Http3ErrorCode.EXCESSIVE_LOAD, "request streams abandoned above 33/s (burst 1000)")
        }
    }

    /** Spends a glitch token; an empty bucket is a connection error H3_EXCESSIVE_LOAD (RFC 9114 section 8.1). */
    fun glitch(what: String) {
        val g =
            glitch ?: return
        if (!g.spend(glitchClock())) {
            throw H3ProtocolError(Http3ErrorCode.EXCESSIVE_LOAD, "too much useless work: $what")
        }
    }

    /** Runs on the session dispatcher right after a request's exchange was set up, before `request` returns (test hook). */
    internal var afterRequestForTest: (() -> Unit)?
        get() = testHooks?.afterRequestForTest
        set(v) {
            testHooksFor(v)?.afterRequestForTest = v
        }

    /** The context [goAway] ran in (test hook). */
    internal var goAwayContextForTest: ((kotlin.coroutines.CoroutineContext) -> Unit)?
        get() = testHooks?.goAwayContextForTest
        set(v) {
            testHooksFor(v)?.goAwayContextForTest = v
        }

    fun requestStarted() {
        activeRequests++
    }

    fun requestDone() {
        activeRequests--
        if (goAwayPhase == 2) scope.launch { closeIfIdle() }
    }

    /**
     * Server: [st]'s response was handed to QUIC; until the stream is finished at the transport level (everything
     * acknowledged) the GOAWAY idle close waits for it. A response handed over is not yet received: closing 200 ms after
     * it cut responses still in flight or held back by flow control (the client then lost their bodies). One sent in
     * full ([inFull]) is not readable either while its field sections refer to inserts the client's decoder does not
     * have yet (RFC 9204 section 2.1.2: its stream arrived whole, the encoder stream's inserts not): the wait goes on
     * until they can be decoded (RFC 9114 section 5.2, the close comes once the accepted requests "have been processed"),
     * at most [headerDeadlineAfterGoAway], so a peer whose decoder never acknowledges cannot hold the close for good.
     */
    fun responseHandedOver(
        st: QuicStream,
        inFull: Boolean,
    ) {
        settling++
        scope.launch {
            try {
                @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                st.awaitFinished()
                if (inFull) withTimeoutOrNull(headerDeadlineAfterGoAway) { qpack.awaitDecodable(st.id) }
            } finally {
                settling--
                if (goAwayPhase == 2) scope.launch { closeIfIdle() }
            }
        }
    }

    /** Client: a request stream was opened; [exchangeEnded] follows once its request and response are done. */
    fun exchangeOpened() {
        openExchanges++
    }

    fun exchangeEnded() {
        openExchanges--
        closeIfIdleAfterGoAway()
    }

    /**
     * Sends a frame on our control stream. One that a rejected 0-RTT dropped with the stream goes again on the new control
     * stream while [again] says it is still wanted.
     */
    suspend fun sendControl(
        type: Long,
        payload: ByteArray,
        again: () -> Boolean = { true },
    ) {
        writeCritical(controlLock, { it.control }, FrameHeaders.frame(type, payload), again) { control ->
            qlog { it.frameCreated(control.id, type, payload.size.toLong(), it.controlFrame(type, payload)) }
        }
    }

    /**
     * RFC 9114 section 3.3: "When either endpoint chooses to close the HTTP/3 connection, the terminating endpoint SHOULD
     * first send a GOAWAY frame (Section 5.2) so that both endpoints can reliably determine whether previously sent frames have
     * been processed". For every H3_NO_ERROR close of this side, whoever asks for it (the session, the application, the
     * endpoint), unless the final GOAWAY of [goAway] went before; an error close is none that section 5.2 calls graceful.
     * A server names the first request it never saw, or the id [goAway] chose and had no time to send: from there on
     * requests are rejected, and the ids sent never grow (section 5.2). A client takes no push. On the
     * endpoint's loop: it reads what the dispatcher publishes and changes nothing (the session is closed with it).
     */
    override fun onClosing(
        code: Long,
        firstUnseenBidi: Long,
        send: (QuicStream, ByteArray) -> Boolean,
    ) {
        val control = openControl
        if (code != Http3ErrorCode.NO_ERROR || finalGoAwayWritten || control == null) return
        val id = if (isServer) minOf(firstUnseenBidi, goAwaySentId ?: firstUnseenBidi) else 0
        val payload = ControlFrames.goAwayPayload(id)
        if (send(control, FrameHeaders.frame(FrameType.GOAWAY, payload))) {
            qlog {
                it.frameCreated(control.id, FrameType.GOAWAY, payload.size.toLong(), it.controlFrame(FrameType.GOAWAY, payload))
            }
        }
    }

    /** What a stream operation throws once the connection is gone. */
    fun connectionError(): Throwable = if (closed.isCompleted) closed.getCompleted() else IllegalStateException("connection open")

    /** Maps a transport failure seen on a stream to the exception the application gets. */
    fun map(e: Throwable): Throwable {
        if (e is Http3Exception) return e
        val q = transportCause(e) ?: return e // ktor-io wraps the cause of a failed write in ClosedWriteChannelException
        return if (q is QuicException.ConnectionLost && closed.isCompleted) closed.getCompleted() else Http3Exception.fromQuic(q)
    }

    init {
        createdForTest?.invoke(this) // last: every property above is set
    }

    companion object {
        /** WebTransport CONNECTs a server takes at once on a connection before [WT_SESSIONS_PER_SECOND] applies. */
        const val WT_SESSION_BURST: Int = 32

        /** WebTransport CONNECTs a server takes a second on a connection after the burst (section 5.2). */
        const val WT_SESSIONS_PER_SECOND: Int = 8

        /**
         * PRIORITY_UPDATE frames a request stream pays for: with each one counted, a client that sends one per request would be
         * closed for its request rate alone (RFC 9114 section 10.5 asks to limit a feature's abuse, not its use).
         */
        const val FREE_PRIORITY_UPDATES: Int = 4

        /** At most this many are kept, so requests long over pay for no flood. */
        const val FREE_PRIORITY_UPDATES_HELD: Int = 1000

        /**
         * Test hook: sees every session as it is made, before it starts (to install the per-session hooks). It is global, so
         * it is not safe for tests that run in parallel in one process (none do: each module's tests run one after another);
         * a test sets it right before the connection it is for and takes the first matching session only.
         */
        @kotlin.concurrent.Volatile
        internal var createdForTest: ((H3Session) -> Unit)? = null

        /**
         * Test hook: the dispatcher of every session made from here on instead of its own single thread; the fuzzer runs
         * both sides of a connection on one virtual-time dispatcher so a run is the same every time. Global like [createdForTest].
         */
        @kotlin.concurrent.Volatile
        internal var dispatcherForTest: kotlinx.coroutines.CoroutineDispatcher? = null

        /** Test hook: runs when the start's wait ended with an error, before it decides whether that error fails the start. */
        @kotlin.concurrent.Volatile
        internal var startEndedForTest: ((H3Session) -> Unit)? = null

        /** Test hook: runs before a control frame of `type` the peer sent is handled (global: a test filters on the session). */
        @kotlin.concurrent.Volatile
        internal var beforeControlFrameForTest: (suspend (H3Session, type: Long) -> Unit)? = null

        /** Test hook: the critical-streams deadline of every session started while it is set, whatever [start] was given. */
        @kotlin.concurrent.Volatile
        internal var criticalStreamsDeadlineForTest: Duration? = null

        /** Test hook: runs before a client's idle close after GOAWAY, so a test can let the peer's close win the race. */
        @kotlin.concurrent.Volatile
        internal var beforeIdleCloseForTest: (suspend (H3Session) -> Unit)? = null

        /** A client that started a request before GOAWAY gets this long to finish its HEADERS (no RFC value; see docs/guide/http3.md). */
        val HEADER_DEADLINE_AFTER_GOAWAY: Duration = 10.seconds

        /** [headerBudget] in largest HEADERS frames: 512 KiB at the default `maxFieldSectionSize`. */
        const val HEADER_BUDGET_FRAMES: Long = 4
        val GOAWAY_CLOSE_FALLBACK: Duration = 3.seconds

        /**
         * How long a peer whose limit allows fewer than three unidirectional streams has to raise it before our control and
         * QPACK streams are given up. A peer that follows RFC 9114 section 6.2 allows them in its transport parameters, so
         * they open at once and no deadline applies.
         */
        val CRITICAL_STREAMS_DEADLINE: Duration = 3.seconds

        /** How long readers may go on finishing what a peer sent once its connection is lost ([drains]). */
        val DRAIN_GRACE: Duration = 1.seconds

        /** See [decoderQueueLimit]. */
        const val DECODER_QUEUE_LIMIT: Long = 64L * 1024

        /** Control and QPACK streams: sent before every request stream, whatever urgency a peer asks for. */
        val CRITICAL = StreamPriority.Critical

        /** A peer that speaks HTTP/3 sends SETTINGS first thing (RFC 9114 section 6.2.1): ten seconds is plenty. */
        val WT_DEADLINE: Duration = 10.seconds

        fun transportCause(e: Throwable): QuicException? =
            generateSequence(e) {
                it.cause
            }.take(8).firstOrNull { it is QuicException } as QuicException?
    }
}

/**
 * [H3Session]'s instance test hooks (each property of the same name there reads and sets its field here), made by the first one set.
 * That set makes the object without a lock, so the first sets of two hooks must not race from different threads (one of them could
 * be lost): a test sets its hooks from one thread before the session runs them, or after the first.
 */
internal class H3TestHooks {
    var beforeDrainerForTest: (suspend () -> Unit)? = null
    var ourSettingsForTest: ((List<Pair<Long, Long>>) -> List<Pair<Long, Long>>)? = null
    var beforePeerSettingsSetForTest: (suspend () -> Unit)? = null
    var wtClientStepForTest: (suspend (String) -> Unit)? = null
    var beforeRequestHeadersForTest: (suspend (QuicStream) -> Unit)? = null
    var requestStreamOpenedForTest: (suspend (QuicStream) -> Unit)? = null
    var afterRequestHeadersForTest: (suspend (QuicStream) -> Unit)? = null
    var afterResponseHeadersForTest: (suspend (QuicStream) -> Unit)? = null
    var atResponseContentEndForTest: (suspend (QuicStream) -> Unit)? = null
    var beforeResponseFinForTest: (suspend (QuicStream) -> Unit)? = null
    var afterResponseFinForTest: (suspend (QuicStream) -> Unit)? = null
    var abandonmentMeetsFinalFlushForTest: (() -> Unit)? = null
    var clientLeftSeenForTest: (() -> Unit)? = null
    var stopWatchStartedForTest: ((ServerRequestImpl, kotlinx.coroutines.Job) -> Unit)? = null
    var beforeFailTransportCloseForTest: (suspend () -> Unit)? = null
    var beforeCloseTransportCloseForTest: (suspend () -> Unit)? = null
    var stepLaunchedForTest: (suspend (kotlinx.coroutines.Job) -> Unit)? = null
    var responseWriterMadeForTest: (suspend (QuicStream) -> Unit)? = null
    var afterReject431HeadersForTest: (suspend (QuicStream) -> Unit)? = null
    var criticalAttemptHookForTest: (suspend (H3Session.AttemptStep, Int) -> Unit)? = null
    var criticalReadsHookForTest: (suspend (Int) -> Unit)? = null
    var beforeEncoderInstructionsForTest: (suspend () -> Unit)? = null
    var afterRequestForTest: (() -> Unit)? = null
    var goAwayContextForTest: ((kotlin.coroutines.CoroutineContext) -> Unit)? = null
}
