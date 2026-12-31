// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    io.kuicksilver.annotations.ExperimentalKuicksilverApi::class,
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
    kotlinx.coroutines.ExperimentalCoroutinesApi::class,
)

package io.kuicksilver.http3.webtransport

import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Capsule
import io.kuicksilver.http3.CapsuleConfig
import io.kuicksilver.http3.CapsuleStream
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3Request
import io.kuicksilver.http3.Http3Stream
import io.kuicksilver.http3.WebTransportBidiStream
import io.kuicksilver.http3.WebTransportCloseInfo
import io.kuicksilver.http3.WebTransportException
import io.kuicksilver.http3.WebTransportReceiveStream
import io.kuicksilver.http3.WebTransportSendStream
import io.kuicksilver.http3.WebTransportSession
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.frame.StreamType
import io.kuicksilver.http3.frame.VarInt
import io.kuicksilver.http3.message.CapsuleRules
import io.kuicksilver.http3.runtime.DatagramDemux
import io.kuicksilver.http3.runtime.H3Session
import io.kuicksilver.http3.runtime.HandOffQueue
import io.kuicksilver.http3.runtime.close
import io.kuicksilver.http3.runtime.connect
import io.kuicksilver.http3.runtime.drains
import io.kuicksilver.http3.runtime.handOver
import io.kuicksilver.http3.runtime.qlog
import io.kuicksilver.http3.runtime.settle
import io.kuicksilver.native.LeakRegistry
import io.kuicksilver.quic.DatagramSendResult
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.awaitSendStopped
import io.kuicksilver.quic.endDatagramGroup
import io.kuicksilver.quic.sendCredit
import io.kuicksilver.quic.sentToConnection
import io.kuicksilver.quic.setSchedulingGroup
import io.kuicksilver.tls.completedWithin
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.DisposableHandle
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.concurrent.Volatile
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * One WebTransport session (draft-ietf-webtrans-http3-17): the Extended CONNECT [stream], spoken as the Capsule Protocol,
 * and the WebTransport streams routed to it.
 *
 * Capsules: WT_CLOSE_SESSION (terminal, at most 4 + 1024 bytes) and WT_DRAIN_SESSION (empty) are read; with flow control
 * ([flow], section 5) its capsules too, and from draft-14 on the WT_MAX_STREAM_DATA and WT_STREAM_DATA_BLOCKED capsules
 * that section 5.4 prohibits; every other type (the flow-control capsules without flow control: "if flow control is not
 * enabled, an endpoint MUST ignore receipt of any flow control capsules", section 5.1) is skipped unbuffered by the
 * capsule stream. The peer's streams wait in [bidiIn] and [uniIn] until the application accepts them; how many can be
 * open at once is bounded by the QUIC stream limits we grant (`maxBidiStreams`, `maxUniStreams`), since a stream counts
 * against them until it is finished, and with flow control by the session's own stream limits. An accept cancelled while
 * it waits or sets the stream up puts the stream back first ([HandOffQueue], [accept]): a stream the application never
 * got would hold the peer and its stream credit until the session ends.
 *
 * State that the router and the stream pumps share ([streams], the channels' contents at close) is touched on the
 * session's dispatcher only.
 */
internal class WtSessionImpl(
    private val h3: H3Session,
    internal val stream: Http3Stream,
    override val headers: Http3Headers,
    override val protocol: String?,
    /** The draft this session runs ([wtClientVersion], [wtServerVersion]). */
    internal val version: WtVersion,
) : WebTransportSession,
    WtSessionSink,
    io.kuicksilver.http3.WebTransportDiagnostics {
    override val sessionId: Long get() = stream.streamId

    /** Draft-02 has no WebTransport flow control: its connection carries this session alone (section 4.3 of draft-02). */
    override val onlySessionOfItsConnection: Boolean get() = version == WtVersion.Draft02

    @io.kuicksilver.annotations.ExperimentalKuicksilverApi
    override val maxStreamErrorCode: Long get() = version.maxStreamErrorCode

    override val creditStall = CompletableDeferred<String>()

    /** The connection's dispatcher, where [flow] lives (a test hook). */
    internal val dispatcherForTest get() = h3.dispatcher

    /** How long ending the CONNECT stream and writing WT_DRAIN_SESSION may take ([CLOSE_TIMEOUT]; a test shortens it). */
    internal var closeTimeout: Duration = CLOSE_TIMEOUT

    /** Test hook: runs once a capsule write that [closeTimeout] bounds is done, still inside its deadline. */
    internal var closeWrittenForTest: (suspend () -> Unit)? = null

    /** RESET_STREAM sent by [endConnect] because the close did not get out within [closeTimeout] (a test reads it). */
    internal var connectResetsForTest = 0
        private set

    /** Flow control is on for this session (section 5.1): both sides declared it, and the draft has it. */
    private val flowEnabled = WtFlow.enabled(h3, version)

    /** The CONNECT stream as capsules; built first, so a peer message that cannot carry capsules fails the accept. */
    internal val capsules: CapsuleStream =
        capsuleConfig(flowEnabled, version).let { config ->
            // collected by [readCapsules], which never waits for the application: no deadline once the connection is lost
            (stream as? io.kuicksilver.http3.runtime.Http3StreamImpl)?.useCapsuleProtocol(config, null, collectedByRuntime = true)
                ?: stream.useCapsuleProtocol(config)
        }

    /**
     * Capsules flow control sends, handed to the CONNECT stream by one writer ([start]): a later limit never overtakes an
     * earlier one. Bounded by itself, one of each type, as flow control never waits for the CONNECT stream.
     */
    private val capsulesOut = WtCapsulesOut()

    /** The session's flow control (section 5), or null when it is not enabled. Session dispatcher only. */
    internal val flow: WtSessionFlow? =
        if (flowEnabled) {
            // the session's RFC 9218 incremental parameter, read at every grant: in order, or shared between its streams
            WtSessionFlow.of(h3, version, { capsulesOut.put(it) }, { stream.priority.incremental }) { blockedAtZero() }
        } else {
            null
        }

    /**
     * The session's turns at the connection's send buffer and its share of it (section 8), with flow control (sessions
     * share the connection only then), at its CONNECT stream's current urgency: QUIC's `maxSendBuffer` less a reserve of
     * one part in webTransportMaxSessions + 1, which a session that joins finds free, split between the open sessions. The
     * share counts only what the transport took, within the peer's QUIC credit, so a stream the peer stopped reading holds
     * nothing of it beyond that credit and does not starve the session's other streams. Session dispatcher only.
     */
    private val sendTurns: WtSendTurns? =
        if (flowEnabled) {
            val buffer = runCatching { h3.quic.core.maxSendBuffer }.getOrDefault(DEFAULT_SEND_BUFFER)
            val share = WtSendShare(buffer, buffer / (h3.settings.webTransportMaxSessions + 1), h3.wtFlowSessionCount)
            WtSendTurns(this, { stream.priority.urgency }, h3.wtFairness.send, share)
        } else {
            null
        }

    /** The session's RFC 9218 incremental parameter, which shares its credit between its streams (a test hook). */
    internal val incrementalForTest: Boolean get() = stream.priority.incremental

    /** The session's share of the send buffer, with flow control (a test hook; its counts on the session's dispatcher). */
    internal val sendShareForTest: WtSendShare? get() = sendTurns?.share

    /**
     * A draft-14 peer that declared flow control only by `SETTINGS_WT_MAX_SESSIONS` (no initial limits) left us blocked at
     * a zero limit (session dispatcher): once that lasted [STALL_AFTER], [creditStall] says so, once. It checks that the
     * limit is still 0, not that a writer still waits (one that gave up meanwhile is reported too).
     */
    private fun blockedAtZero() {
        if (version != WtVersion.Draft14 || WtFlow.declaresInitialLimits(h3.wtPeerSettings) || stallWatch) return
        stallWatch = true
        h3.scope.launch {
            h3.wtTimer(STALL_AFTER)
            if (flow?.blockedAtZero() == true && !closedInfo.isCompleted) {
                h3.settle(
                    creditStall,
                    "WebTransport session $sessionId: the draft-14 peer declared flow control by SETTINGS_WT_MAX_SESSIONS " +
                        "alone, so its initial limits are 0, and has sent no WT_MAX_STREAMS or WT_MAX_DATA in $STALL_AFTER: " +
                        "our streams and data wait for it (draft-14 sections 5.1, 5.5)",
                )
            }
        }
    }

    private var stallWatch = false

    /** This session counts among the connection's flow-controlled ones ([H3Session.wtFlowSession]); dispatcher only. */
    private var flowCounted = false

    /**
     * A peer's stream waiting for an accept, with the count of its bytes against the session's limit when flow control is
     * on; [tracked] once an accept wrapped it but its caller was cancelled before it returned.
     */
    private class Incoming(
        val stream: QuicStream,
        val count: WtInCount?,
    ) {
        var tracked: WtStreamImpl? = null
    }

    private val bidiIn = HandOffQueue<Incoming>()
    private val uniIn = HandOffQueue<Incoming>()
    private val streams = HashSet<WtStreamImpl>()
    private val datagramsIn = Channel<ByteArray>(DatagramDemux.QUEUE, BufferOverflow.DROP_OLDEST)
    private val drainFlow = MutableStateFlow(false)
    private val closedInfo = CompletableDeferred<WebTransportCloseInfo>()

    /** The CONNECT stream ended both ways ([ended]): what the session sent, its close capsule included, was answered. */
    internal val exchangeEnded = CompletableDeferred<Unit>()
    private val watchers = ArrayList<Job>()

    /**
     * The handler on the connection's end ([start]), disposed when the session ends first: kept, it would hold every session
     * the connection ever carried (with its CONNECT stream and request) until the connection closes.
     */
    @Volatile private var connectionEnd: DisposableHandle? = null

    /** The CONNECT stream's end that a local close started ([terminate]); close() waits for it, cancellably. */
    @Volatile private var localEnd: Job? = null

    /** The peer's FIN was read (session dispatcher only). */
    private var peerFinished = false
    override val drainRequested: StateFlow<Boolean> get() = drainFlow
    override val closed: Deferred<WebTransportCloseInfo> get() = closedInfo

    init {
        // the leak sentinel's record of this session (off in production: one read): it ends once the session is closed
        val leak = LeakRegistry.open("h3.webTransport")
        if (leak != 0L) closedInfo.invokeOnCompletion { LeakRegistry.close(leak) }
    }

    /** Starts reading capsules and datagrams; session dispatcher only, right after the router registration. */
    fun start() {
        if (flow != null) {
            h3.wtFlowSession(up = true)
            flowCounted = true
        }
        // the capsule reader finishes what the peer sent when the connection is lost: a WT_CLOSE_SESSION right before the peer's
        // CONNECTION_CLOSE (Firefox) still ends the session with its code. It ends with the capsule stream's reader, which
        // ends with the CONNECT stream's: no deadline of its own, however late this host runs it
        watchers += h3.drains(h3.scope.launch { readCapsules() }, endsWithItsInput = true)
        watchers += h3.scope.launch { watchConnectStopped() }
        if (flow != null) {
            watchers +=
                h3.scope.launch {
                    while (true) {
                        val c = capsulesOut.take() ?: break
                        beforeFlowCapsuleForTest?.invoke(c)
                        try {
                            capsules.send(c)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (_: Throwable) {
                            return@launch // the CONNECT stream is gone: the session ends through its reader
                        }
                    }
                }
        }
        watchers +=
            h3.scope.launch {
                try {
                    capsules.datagrams.collect { datagramsIn.trySend(it) }
                } finally {
                    datagramsIn.close()
                }
            }
        // the connection's end: the session is over with the connection's reason, unless the capsule reader, which reads on to
        // what the peer sent before (H3Session.drains), ends it with a WT_CLOSE_SESSION first
        val reader = watchers.first()
        connectionEnd =
            h3.closed.invokeOnCompletion {
                val cause = if (h3.closed.isCompleted && !h3.closed.isCancelled) h3.closed.getCompleted() else it
                reader.invokeOnCompletion {
                    if (h3.settle(closedInfo, WebTransportCloseInfo(0, "", cause ?: sessionClosed()))) {
                        bidiIn.close()
                        uniIn.close()
                        datagramsIn.close()
                        // the streams nobody accepted end as at any other end of the session ([terminate]), on the
                        // session's dispatcher; the connection's scope may be over, so not as its child
                        h3.scope.launch(h3.dispatcher + NonCancellable) { drainIncoming() }
                    }
                }
            }
        // an HTTP/3 GOAWAY asks every session to wind down (section 4.7)
        watchers += h3.scope.launch { h3.goAwayReceived.first { it != null }.let { drainFlow.value = true } }
    }

    override fun onStream(
        stream: QuicStream,
        bidi: Boolean,
        headerLength: Int,
    ) {
        val count = flow?.let { WtInCount.start(h3, stream, it, headerLength) { reason -> flowControlError(reason) } }
        if (!(if (bidi) bidiIn else uniIn).offer(Incoming(stream, count))) {
            count?.stop()
            goneRaw(stream, bidi)
            return
        }
        flow?.onPeerStream(bidi)?.let { flowControlError(it) }
    }

    override fun onRejected(
        bidi: Int,
        uni: Int,
        bytes: Long,
    ) {
        flow?.onRejected(bidi, uni, bytes)?.let { flowControlError(it) }
    }

    /**
     * The client's setup, or the server's accept, failed or was cancelled after it made this session, without handing it to
     * the caller. A session its end watcher took over ([closeConnect]) is closed as the application would close it (code 0:
     * WT_CLOSE_SESSION, FIN, the peer's FIN awaited in the connection's scope), so the CONNECT ends both ways and the
     * watcher counts it off; one not taken over only releases what it holds, and the setup resets its CONNECT stream.
     */
    internal suspend fun abandon(
        cause: Throwable,
        closeConnect: Boolean,
    ) {
        val info = WebTransportCloseInfo(0, "", cause)
        if (closeConnect) launchEnd(info) { terminate(info, End.Locally) } else terminate(info, End.Over)
    }

    /**
     * The peer broke flow control: section 5 says it "MUST close the WebTransport session with a WT_FLOW_CONTROL_ERROR
     * error code", which, as an HTTP/3 code and no application code, ends the CONNECT stream with RESET_STREAM and
     * STOP_SENDING. Session dispatcher only.
     */
    internal fun flowControlError(reason: String) {
        if (closedInfo.isCompleted) return
        val info = WebTransportCloseInfo(0, "", WtSessionFlow.error(reason))
        launchEnd(info) { terminate(info, End.FlowControl) }
    }

    /** Test hook: runs before the capsule reader handles a capsule of the type it is given. */
    internal var beforeCapsuleForTest: (suspend (Long) -> Unit)? = null

    private suspend fun readCapsules() {
        try {
            capsules.capsules.collect { c ->
                beforeCapsuleForTest?.invoke(c.type)
                when (c.type) {
                    WtCloseCapsule.TYPE -> {
                        val (code, reason) =
                            WtCloseCapsule.decode(c.value) ?: malformed("WT_CLOSE_SESSION with a malformed code or reason")
                        terminate(WebTransportCloseInfo(code, reason, null), End.ByPeer)
                    }

                    WT_DRAIN_SESSION -> {
                        if (c.value.isNotEmpty()) malformed("WT_DRAIN_SESSION with a value")
                        drainFlow.value = true
                    }

                    in WtFlow.PROHIBITED -> {
                        // section 5.4: "Endpoints MUST treat receipt of a WT_MAX_STREAM_DATA or a WT_STREAM_DATA_BLOCKED capsule as
                        // a session error"
                        flowControlError(
                            "capsule 0x${c.type.toString(16)} (WT_MAX_STREAM_DATA or WT_STREAM_DATA_BLOCKED) is not used over HTTP/3",
                        )
                    }

                    else -> {
                        // a flow-control capsule: known only when flow control is on
                        val v =
                            WtFlow.valueOf(c)
                                ?: malformed("capsule 0x${c.type.toString(16)} whose value is not one variable-length integer")
                        flow?.onCapsule(c.type, v)?.let { flowControlError(it) }
                    }
                }
            }
            peerFinished = true // the peer's FIN on a capsule boundary: its side of the CONNECT stream is over
            terminate(WebTransportCloseInfo(0, "", null), End.ByPeer) // without a capsule before it: code 0 (section 6)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            // the input ended with the lost connection (after the capsules it held): the session ends with the connection's reason
            val cause = if (e !is Http3Exception.MessageError && h3.closed.isCompleted) h3.closed.getCompleted() else e
            terminate(WebTransportCloseInfo(0, "", cause), End.Failed)
        }
    }

    /** A malformed message on the CONNECT stream (section 6): reset and stopped with H3_MESSAGE_ERROR. */
    private fun malformed(reason: String): Nothing {
        stream.reset(Http3ErrorCode.MESSAGE_ERROR)
        stream.stopSending(Http3ErrorCode.MESSAGE_ERROR)
        throw Http3Exception.MessageError(sessionId, reason)
    }

    /**
     * [Over]: the CONNECT stream already ended both ways, so nothing is sent on it. [FlowControl]: ended like [Failed], with
     * WT_FLOW_CONTROL_ERROR.
     */
    private enum class End { Locally, ByPeer, Failed, FlowControl, Over }

    /**
     * The session is over: [closed] completes with [info], the session's streams end with WT_SESSION_GONE, and the CONNECT
     * stream is ended in both directions so the connection's session slot frees. The first call wins.
     */
    private suspend fun terminate(
        info: WebTransportCloseInfo,
        end: End,
        /** A local close waits for the CONNECT stream's end here; [close] waits outside its non-cancellable part instead. */
        awaitLocalEnd: Boolean = true,
    ): Boolean {
        if (!h3.settle(closedInfo, info)) return false
        connectionEnd?.dispose()
        val caller = currentCoroutineContext()[Job] // the capsule reader when the peer ended the session: it reads on to the FIN
        // not cancellable: [closed] is already complete, so a caller cancelled from here on must not leave the rest
        // undone (withContext also throws a caller's cancellation when it returns, so everything is started inside)
        val connectEnd =
            withContext(NonCancellable + h3.dispatcher) {
                bidiIn.close()
                uniIn.close()
                drainIncoming()
                flow?.end(sessionClosed())
                // only a session that started counted: one ended before (its exchange over during the accept) did not
                if (flowCounted) {
                    flowCounted = false
                    h3.wtFlowSession(up = false)
                }
                capsulesOut.close()
                for (s in streams.toList()) s.gone()
                streams.clear()
                datagramsIn.close()
                // the FIN that ends the CONNECT stream follows at once (draft-ietf-webtrans-http3-17 section 6): it waits for no
                // datagram, and none may follow it (RFC 9297 section 2.1)
                h3.quic.endDatagramGroup(sessionId)
                // the capsule reader (the first watcher) goes on to the peer's FIN, which ends the CONNECT stream's other side
                watchers.drop(1).forEach { if (it !== caller) it.cancel() }
                when (end) {
                    // in the connection's scope: cancelling close() stops only its wait, the CONNECT is ended all the same
                    End.Locally -> {
                        h3.scope.launch { endConnect(WtCloseCapsule.encode(info.code, info.reason)) }
                    }

                    // our FIN answers the peer's; its own FIN follows its capsule, and a peer that never sends it is stopped
                    End.ByPeer -> {
                        h3.scope.launch { endConnect(null) }
                    }

                    End.Failed -> {
                        runCatching { stream.reset(Http3ErrorCode.WT_SESSION_GONE) }
                        runCatching { stream.stopSending(Http3ErrorCode.WT_SESSION_GONE) }
                        null
                    }

                    End.FlowControl -> {
                        runCatching { stream.reset(Http3ErrorCode.WT_FLOW_CONTROL_ERROR) }
                        runCatching { stream.stopSending(Http3ErrorCode.WT_FLOW_CONTROL_ERROR) }
                        // the capsule reader ends with the stop: nothing more of the peer is read
                        watchers.firstOrNull()?.let { if (it !== caller) it.cancel() }
                        null
                    }

                    // a RESET_STREAM after our FIN could overtake it and discard what the peer has not read yet (RFC 9000
                    // section 3.1)
                    End.Over -> {
                        null
                    }
                }
            }
        localEnd = connectEnd
        if (end == End.Locally && awaitLocalEnd) connectEnd?.join()
        return true
    }

    /**
     * The peer stopped our side of the CONNECT stream (STOP_SENDING): our transport resets it, so the stream is "closed ...
     * abruptly" and the session terminated (draft-17 and -16 section 6). What the peer sent before still decides first:
     * Safari's WT_CLOSE_SESSION and FIN come in the same packet as its STOP_SENDING, and the capsule reader gets
     * [STOP_GRACE] to read them. Without them the session ends as an abrupt end by the peer: code 0 and no reason (the
     * draft gives an abrupt end no code), with a [WebTransportException.SessionClosed] cause that names the peer's code, as
     * a peer's RESET_STREAM of the CONNECT stream has a cause; only a clean end (a FIN, a WT_CLOSE_SESSION) has none. Its
     * streams are reset with WT_SESSION_GONE ([terminate]); End.ByPeer, as our transport has reset the CONNECT stream
     * already.
     */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    private suspend fun watchConnectStopped() {
        val st = (stream as? io.kuicksilver.http3.runtime.Http3StreamImpl)?.quicStream ?: return
        val code =
            try {
                st.awaitSendStopped()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
                null // the connection's end: the session ends through connectionEnd
            } ?: return
        if (withTimeoutOrNull(STOP_GRACE) { closedInfo.await() } != null) return
        val cause = WebTransportException.SessionClosed("the peer stopped the CONNECT stream with 0x${code.toString(16)}")
        terminate(WebTransportCloseInfo(0, "", cause), End.ByPeer)
    }

    /**
     * Ends the CONNECT stream: [closeCapsule] if any, then FIN, both within [CLOSE_TIMEOUT] (the peer's flow-control
     * credit has no deadline of its own: the stream is reset when it runs out); then waits as long for the peer's FIN,
     * and only when it does not come sends STOP_SENDING WT_SESSION_GONE, so the receive side ends either way. Stopping at
     * once raced the peer's reading of our capsule: Chrome then reported a lost connection instead of the close code.
     */
    private suspend fun endConnect(closeCapsule: ByteArray?) {
        // completedWithin: a capsule and FIN written as the deadline fires are not followed by a RESET_STREAM, which could
        // discard the close capsule the peer has not read yet (RFC 9000 section 3.1)
        val written =
            completedWithin(closeTimeout) {
                try {
                    closeCapsule?.let { capsules.send(Capsule(WtCloseCapsule.TYPE, it)) }
                    capsules.close()
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Throwable) {
                    // the stream was reset or the connection closed: nothing more to end
                }
                closeWrittenForTest?.invoke()
                true
            }
        if (written == null) {
            connectResetsForTest++
            runCatching { stream.reset(Http3ErrorCode.WT_SESSION_GONE) }
        }
        // the peer's FIN answers a close (ours or its own capsule's): once it came there is nothing to stop
        withTimeoutOrNull(closeTimeout) { watchers.firstOrNull()?.join() }
        if (peerFinished) return
        runCatching { stream.stopSending(Http3ErrorCode.WT_SESSION_GONE) }
    }

    /**
     * The CONNECT stream ended both ways (its exchange is over): the session is over if nothing ended it before, and its
     * id is forgotten by the router, which rejects late streams. The exchange's end can come before the capsule reader
     * read to the peer's FIN; the reader's verdict (a FIN without WT_CLOSE_SESSION is code 0, section 6) goes first, and
     * the stream is left alone. Session dispatcher only.
     */
    fun ended() {
        exchangeEnded.complete(Unit)
        h3.wt.unregister(sessionId)
        if (!closedInfo.isCompleted) {
            val reader = watchers.firstOrNull()
            val info = WebTransportCloseInfo(0, "", WebTransportException.SessionClosed("the CONNECT stream ended"))
            launchEnd(info) {
                withTimeoutOrNull(closeTimeout) { reader?.join() }
                terminate(info, End.Over)
            }
        }
    }

    /**
     * Ends the session with [end] in the connection's scope. A scope cancelled already never runs [end], and a cancellation
     * can stop it before [terminate]; both happen only once the connection is gone. The session is then over as at the
     * connection's end (the connection's reason when it has one, else [info]): [closed] completes, the incoming queues
     * close and the streams nobody accepted end, so nothing waits on a session no one ends. What [terminate] would also
     * release (the session's streams and flow control) belongs to the connection that is gone.
     */
    private fun launchEnd(
        info: WebTransportCloseInfo,
        end: suspend () -> Unit,
    ) {
        h3.scope.launch { end() }.invokeOnCompletion { cause ->
            if (cause == null) return@invokeOnCompletion
            val lost = if (h3.closed.isCompleted && !h3.closed.isCancelled) h3.closed.getCompleted() else null
            if (h3.settle(closedInfo, if (lost != null) WebTransportCloseInfo(0, "", lost) else info)) {
                connectionEnd?.dispose()
                bidiIn.close()
                uniIn.close()
                datagramsIn.close()
                h3.scope.launch(h3.dispatcher + NonCancellable) { drainIncoming() }
            }
        }
    }

    /**
     * The CONNECT stream's priority changed (the client's PRIORITY_UPDATE): the session's streams follow it. Section 3.4: "it
     * is RECOMMENDED that clients and servers apply the scheduling guidance in both Section 9 of \[RFC9218\] and Section 10 of
     * \[RFC9218\] for all data that they send in the enclosing WebTransport session, including Capsules, WebTransport streams
     * and datagrams". Session dispatcher only.
     */
    fun priorityChanged() {
        val p = stream.priority
        for (s in streams) if (s.writable) s.st.priority = p
    }

    /**
     * Ends the peer's streams still waiting in [bidiIn] and [uniIn] once they are closed: an untracked one has its count
     * stopped and is ended raw; a tracked one is in [streams], ended with them (its gone() stops its count). Session
     * dispatcher only.
     */
    private fun drainIncoming() {
        for (ch in listOf(bidiIn to true, uniIn to false)) {
            while (true) {
                val i = ch.first.tryTake() ?: break
                if (i.tracked == null) {
                    i.count?.stop()
                    goneRaw(i.stream, ch.second)
                }
            }
        }
    }

    /**
     * Test hook: runs in the caller of an open ([openBidi], [openUni]) once the opening was launched, before the caller
     * waits for it: a test holds the caller here to have the opening end before that wait begins.
     */
    internal var openLaunchedForTest: (suspend (kotlinx.coroutines.Job) -> Unit)? = null

    /** Test hook: the QUIC stream of an open exists, its header not written yet. Runs on the session's dispatcher. */
    internal var streamOpenedForTest: ((QuicStream) -> Unit)? = null

    /** Test hook: runs before each flow-control capsule is handed to the CONNECT stream, on the session's dispatcher. */
    internal var beforeFlowCapsuleForTest: (suspend (Capsule) -> Unit)? = null

    /** The streams of this session still tracked (a test hook). Session dispatcher only. */
    internal val trackedForTest: Int get() = streams.size

    /** The peer's streams waiting for an accept (a test hook). */
    internal val waitingForTest: Int get() = bidiIn.size + uniIn.size

    private fun goneRaw(
        st: QuicStream,
        bidi: Boolean,
    ) {
        runCatching { st.stopSending(Http3ErrorCode.WT_SESSION_GONE) }
        // section 4.4: RESET_STREAM_AT; our side of the peer's stream carries no header, so the reliable size is 0, which "is
        // logically equivalent to a RESET_STREAM frame" (draft-ietf-quic-reliable-stream-reset-11 section 4)
        if (bidi) runCatching { st.resetAt(Http3ErrorCode.WT_SESSION_GONE, 0) }
    }

    private fun sessionClosed() = WebTransportException.SessionClosed("WebTransport session $sessionId is closed")

    /**
     * Wraps [st] and tracks it until both its directions ended; a session that closed meanwhile ends it at once. [peer]: a
     * stream the peer opened, whose bytes [peerCount] counts; its end gives its slot back (flow control).
     */
    private suspend fun track(
        st: QuicStream,
        readable: Boolean,
        writable: Boolean,
        headerLength: Int = 0,
        peer: Boolean = false,
        peerCount: WtInCount? = null,
        into: Incoming? = null,
    ): WtStreamImpl =
        withContext(NonCancellable + h3.dispatcher) {
            // section 3.4: sent at the CONNECT stream's priority, set here on the dispatcher so no update is missed
            if (writable) {
                st.priority = stream.priority
                // section 8's fairness on the wire: the sessions of one urgency take turns, each in RFC 9218's order within
                st.setSchedulingGroup(sessionId)
            }
            val bidi = readable && writable
            // the peer's half of a bidirectional stream we opened carries no header
            val inCount =
                peerCount ?: flow?.takeIf { readable && !peer }?.let { WtInCount.start(h3, st, it, 0) { r -> flowControlError(r) } }
            val s =
                WtStreamImpl(
                    h3.scope,
                    st,
                    readable,
                    writable,
                    headerLength,
                    { done ->
                        h3.scope.launch {
                            streams.remove(done)
                            if (peer && !closedInfo.isCompleted) flow?.onPeerStreamClosed(bidi)
                        }
                    },
                    flow,
                    inCount,
                    sendTurns,
                    // RESET_STREAM_AT goes only where both sides advertised it (draft-ietf-quic-reliable-stream-reset section 3)
                    reliableResets = h3.quic.resetStreamAtEnabled,
                    maxCode = version.maxStreamErrorCode,
                )
            if (closedInfo.isCompleted) {
                s.gone()
                throw sessionClosed()
            }
            streams += s
            into?.tracked = s
            s
        }

    /**
     * Opens a stream: its stream credit (section 5.6.2: "An endpoint MUST NOT open more streams than permitted by the
     * current stream limit set by its peer"), the QUIC stream, then its whole header, as one unit on the connection's
     * scope that the caller only waits for. Section 5.3 counts the streams both sides agree on, so the unit keeps the
     * count exact: a slot taken for a stream that never existed goes back, and a stream that exists gets its whole header
     * out, then is reset keeping it when nobody wants it any more (the caller gave up, or the session ended). A header
     * that still waits for the peer's QUIC credit when the session ends is not waited for: section 6 has the session's end
     * reset "all unidirectional and bidirectional streams associated with the session", and the count no longer matters.
     */
    private suspend fun open(bidi: Boolean): WtStreamImpl {
        if (closedInfo.isCompleted) throw sessionClosed()
        val header = VarInt.encode(if (bidi) FrameType.WT_STREAM else StreamType.WT_UNI) + VarInt.encode(sessionId)

        fun unwanted(st: QuicStream) {
            // section 4.4: RESET_STREAM_AT keeping the header, so the peer counts the stream as we do
            runCatching { st.resetAt(Http3ErrorCode.WT_SESSION_GONE, header.size.toLong()) }
            if (bidi) runCatching { st.stopSending(Http3ErrorCode.WT_SESSION_GONE) }
        }
        val unit =
            h3.scope.async {
                val f = flow
                f?.takeStream(bidi) // the wait ends with the session (flow.end); nothing is taken before it returns
                val st =
                    try {
                        val quicOpen = suspend { if (bidi) h3.quic.openBidi(stream.priority) else h3.quic.openUni(stream.priority) }
                        // in turn with the connection's other sessions when the peer's stream credit runs short (section 8)
                        val fair = h3.wtFairness.opening(bidi)
                        if (f == null) quicOpen() else fair.inTurn(this@WtSessionImpl, stream.priority.urgency, 1, quicOpen)
                    } catch (e: Throwable) {
                        // no stream the peer will see: the slot goes back
                        f?.returnStream(bidi)
                        throw if (e is QuicException) h3.map(e) else e
                    }
                streamOpenedForTest?.invoke(st)
                withContext(NonCancellable) {
                    // the header may wait for the peer's credit without a deadline, but no longer than the session lasts. Not a
                    // child of this block: the block would wait for it, and that wait ends with the caller's cancellation, past
                    // the steps below that end the stream
                    var over = false
                    val end =
                        h3.scope.launch {
                            closedInfo.await()
                            // on the transport's loop after the write's turn there: what the transport takes without waiting
                            // for the peer has gone, and a header that is out whole is left to the steps below
                            st.sendCredit()
                            if ((st.sentToConnection() ?: return@launch) < header.size) {
                                over = true
                                unwanted(st)
                            }
                        }
                    try {
                        st.output.writeFully(header)
                        h3.qlog { q ->
                            if (bidi) {
                                q.wtStreamSignal(
                                    "http:frame_created",
                                    st.id,
                                    sessionId,
                                )
                            } else {
                                q.streamTypeSet("local", st.id, StreamType.WT_UNI, sessionId)
                            }
                        }
                        // the peer has the stream from here on, and may stop it at once: that ends its output, not this open
                        st.output.handOver()
                    } catch (e: Throwable) {
                        // the session's end (above), the connection's, or a peer that stopped the stream before it took the whole
                        // header: the header goes reliably as far as it was written
                        unwanted(st)
                        throw if (over) sessionClosed() else h3.map(e)
                    } finally {
                        end.cancel()
                    }
                }
                // given up while the header went out: the result would be dropped, so the stream is ended here
                if (!isActive) {
                    unwanted(st)
                    throw CancellationException("the opening of a WebTransport stream was given up")
                }
                // tracked inside the unit too: a caller cancelled now finds the stream handed over below, never lost
                track(st, readable = bidi, writable = true, headerLength = header.size)
            }
        try {
            openLaunchedForTest?.invoke(unit)
            val opened =
                select {
                    unit.onAwait { it }
                    closedInfo.onAwait { throw sessionClosed() }
                }
            // an opening already over when the caller comes to wait (its thread was slow to get there) is selected without
            // a look at the caller's cancellation, unlike a wait that suspended: a caller cancelled meanwhile would get a
            // stream it never uses, tracked with no owner and holding a slot of the session (section 5.3). It is cancelled
            // here and the stream ended below, as for a caller that gave up earlier
            currentCoroutineContext().ensureActive()
            return opened
        } catch (e: Throwable) {
            // the caller gave up, or the session closed: an opening still waiting stops; a stream it opened is ended, keeping
            // its header (section 4.4), with application code 0
            unit.cancel()
            unit.invokeOnCompletion { ex ->
                @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
                if (ex == null) {
                    val s = unit.getCompleted()
                    runCatching { s.reset(0) }
                    if (bidi) runCatching { s.stopSending(0) }
                }
            }
            throw e
        }
    }

    override suspend fun openBidi(): WebTransportBidiStream = open(bidi = true)

    override suspend fun openUni(): WebTransportSendStream = open(bidi = false)

    override suspend fun acceptBidi(): WebTransportBidiStream = accept(bidiIn, bidi = true)

    override suspend fun acceptUni(): WebTransportReceiveStream = accept(uniIn, bidi = false)

    /**
     * The next stream of [q], wrapped and tracked. [track] returns through withContext, which throws the caller's
     * cancellation even after the stream was wrapped: the stream then goes back to the head of [q] for the next accept
     * (or, once the session closed, is ended as every other stream of the session).
     */
    private suspend fun accept(
        q: HandOffQueue<Incoming>,
        bidi: Boolean,
    ): WtStreamImpl {
        val i = q.receive() ?: throw sessionClosed()
        // wrapped by an accept whose caller was cancelled: never tracked twice
        i.tracked?.let { return it }
        try {
            return track(i.stream, readable = true, writable = bidi, peer = true, peerCount = i.count, into = i)
        } catch (e: CancellationException) {
            // track() runs under NonCancellable, so only its return throws this: the stream is wrapped and tracked by now. A
            // session closed meanwhile no longer takes it back; [close] ended it with the session's other streams, and ending
            // it again here (on the session's dispatcher, as [close] does) covers a close that drained the queue just before
            if (!q.putBack(i)) i.tracked?.let { s -> h3.scope.launch(h3.dispatcher) { s.gone() } }
            throw e
        }
    }

    override fun trySendDatagram(payload: ByteArray): DatagramSendResult =
        if (closedInfo.isCompleted) DatagramSendResult.Closed else capsules.trySendDatagram(payload)

    override suspend fun sendDatagram(payload: ByteArray) {
        if (closedInfo.isCompleted) throw sessionClosed()
        val own = capsules as? io.kuicksilver.http3.runtime.CapsuleStreamImpl ?: return capsules.sendDatagram(payload)
        // the wait for room ends with the session, before its CONNECT stream does ([terminate] ends the stream's datagrams)
        own.sendDatagram(payload) { if (closedInfo.isCompleted) throw sessionClosed() }
    }

    override suspend fun receiveDatagram(): ByteArray = datagramsIn.receiveCatching().getOrNull() ?: throw sessionClosed()

    override suspend fun drain() {
        if (closedInfo.isCompleted) throw sessionClosed()
        drainFlow.value = true // this side winds down too
        // completedWithin: a capsule written as the deadline fires is not reported as unwritten (and the session reset)
        val sent =
            completedWithin(closeTimeout) {
                capsules.send(Capsule(WT_DRAIN_SESSION, ByteArray(0)))
                closeWrittenForTest?.invoke()
                true
            }
        if (sent == null) {
            val e = WebTransportException.Timeout("WT_DRAIN_SESSION not written within $closeTimeout: the session was reset")
            terminate(WebTransportCloseInfo(0, "", e), End.Failed)
            throw e
        }
    }

    override suspend fun close(
        code: Long,
        reason: String,
    ) {
        require(code in 0..WtErrorCodes.MAX_APPLICATION_CODE) { "WebTransport error code $code is not in 0..2^32-1" }
        val (c, r) = WtCloseCapsule.decode(WtCloseCapsule.encode(code, reason))!!
        // the connection is gone: no capsule can be sent, and the session ends as its connection's end decides (the
        // capsule reader reads on to what the peer sent before, H3Session.drains): the peer's WT_CLOSE_SESSION that came
        // with its CONNECTION_CLOSE (Firefox sends them in one packet) is its end, not this close, which would report code
        // 0 for a session the peer closed with its own code (draft-17 section 6). A handler cancelled by the connection's
        // end closes this way
        // decided on the session's dispatcher, where the connection's end is taken note of (H3Session.onTransportClosed),
        // and the local end is recorded in the same turn (terminate completes `closed` before it suspends): a connection
        // that ends meanwhile cannot slip between the check and the close. Not cancellable: a cancelled close still ends
        // the session
        val local =
            withContext(NonCancellable + h3.dispatcher) {
                if (h3.closed.isCompleted || h3.quic.closed.isCompleted) {
                    false
                } else {
                    terminate(WebTransportCloseInfo(c, r, null), End.Locally, awaitLocalEnd = false)
                }
            }
        // cancellable: cancelling close() stops only this wait, the CONNECT is ended all the same
        if (local) localEnd?.join() else closedInfo.await()
    }

    override fun toString(): String = "WebTransportSession($sessionId, protocol=$protocol)"

    companion object {
        /**
         * WebTransport's capsules on the CONNECT stream; HTTP datagrams always go as QUIC datagrams (section 4.5). The
         * flow-control capsules are read only when flow control is on ([flowEnabled]), the two HTTP/2 ones section 5.4
         * prohibits from draft-14 on (draft-02 predates them).
         */
        fun capsuleConfig(
            flowEnabled: Boolean,
            version: WtVersion,
        ): CapsuleConfig =
            CapsuleConfig(
                knownTypes =
                    buildSet {
                        add(WtCloseCapsule.TYPE)
                        add(WT_DRAIN_SESSION)
                        if (flowEnabled) addAll(WtFlow.CAPSULES)
                        if (version != WtVersion.Draft02) addAll(WtFlow.PROHIBITED)
                    },
                terminalTypes = setOf(WtCloseCapsule.TYPE),
                maxCapsuleLength = 4 + WtCloseCapsule.MAX_REASON,
                datagramFallback = false,
            )

        /** How long a session may stay blocked at a draft-14 peer's zero limits before [creditStall] tells. */
        val STALL_AFTER: Duration = 10.seconds

        /** How long ending the CONNECT stream may wait for the peer: its flow-control credit, then its FIN. */
        val CLOSE_TIMEOUT: Duration = 5.seconds

        /**
         * How long a session whose peer stopped our side of the CONNECT stream waits for what the peer sent before (its
         * WT_CLOSE_SESSION and FIN, which Safari sends in the same packet) before it ends as an abrupt end by the peer.
         */
        val STOP_GRACE: Duration = 1.seconds

        /** QUIC's default `maxSendBuffer`, for a transport that does not tell its own. */
        const val DEFAULT_SEND_BUFFER: Long = 4_194_304
    }
}

/** The client side of `Http3Connection.webTransport` (draft-ietf-webtrans-http3-17 sections 3.2, 3.3, 5.1). */
internal suspend fun H3Session.webTransport(
    r: Http3Request,
    protocols: List<String>,
): WebTransportSession {
    check(settings.webTransport) {
        "Http3Settings.webTransport is off on this connection: the session's streams could not be received"
    }
    CapsuleRules.requireOwn(r.headers, null) // before a stream is opened for it
    for (p in protocols) require(WtProtocols.isValid(p)) { "WebTransport protocol '$p' is not a non-empty printable ASCII string" }
    val ps =
        withinWtDeadline { awaitPeerSettingsBeforeConnect("WebTransport CONNECT") }
            ?: throw Http3Exception.Settings("no SETTINGS from the server within $wtDeadline")
    if (highestCommonWtVersion() == null) {
        throw Http3Exception.Settings(
            "the server does not offer WebTransport in a draft we speak (draft-17, draft-16 or draft-02) in its SETTINGS",
        )
    }
    if (!ps.h3Datagram) throw Http3Exception.Settings("the server did not send SETTINGS_H3_DATAGRAM=1, which WebTransport needs")
    // section 3.1: "A client MUST NOT establish WebTransport sessions if the server's SETTINGS do not have correct values for
    // every required setting or if the server's transport parameters do not have correct values for every required
    // transport parameter" ([wtClientVersion])
    val (chosen, refusal) = wtClientVersion(this)
    val version = chosen ?: throw Http3Exception.Settings(refusal!!)
    // counted: set with the count, on the dispatcher, so a caller cancelled as that withContext returns gives it back;
    // owned: set once the session's end watcher was launched, which counts it off from then on (exactly one side does)
    var counted = false
    var owned = false
    try {
        withContext(dispatcher) {
            if (wtClientSessions > 0) {
                // section 5.1: "If flow control is not enabled, clients MUST NOT attempt to establish more than one simultaneous
                // WebTransport session"; with it, at most as many as our own limit allows on one connection
                if (!WtFlow.enabled(this@webTransport, version)) {
                    throw WebTransportException.ConnectionFull(
                        "this connection already has a WebTransport session: without WebTransport flow control a client keeps to one",
                    )
                }
                if (wtClientSessions >= settings.webTransportMaxSessions) {
                    throw WebTransportException.ConnectionFull(
                        "this connection carries webTransportMaxSessions (${settings.webTransportMaxSessions}) WebTransport sessions",
                    )
                }
            }
            wtClientSessions++
            counted = true
            wtClientStepForTest?.invoke("counted")
        }
    } catch (e: Throwable) {
        if (counted) withContext(NonCancellable + dispatcher) { wtClientSessions-- }
        throw e
    }
    var made: Http3Stream? = null
    var built: WtSessionImpl? = null // the session made of it, until the caller has it
    try {
        val fields =
            buildList {
                addAll(r.headers.fields)
                if (version == WtVersion.Draft02) add(WtTokens.DRAFT02_REQUEST_FIELD to "1")
                if (protocols.isNotEmpty()) add(WtProtocols.AVAILABLE_FIELD to WtProtocols.formatList(protocols))
            }
        val ended = CompletableDeferred<Unit>()
        val req = r.toBuilder().apply { headers = r.headers.withFields(fields) }.build()
        // a connection that ended before the CONNECT went out sent nothing of it: the caller may try another connection
        // (CONNECT is not idempotent, RFC 9110 section 9.2.2, so a failure once it may have gone out is never that)
        if (closed.isCompleted) throw connectNotSent("WebTransport CONNECT", closed.getCompleted())
        // the answer has a deadline too; a CONNECT still unanswered then is reset by the cancellation (REQUEST_CANCELLED).
        // The stream is kept as connect returns it, inside the deadline's scope: a cancellation that reaches that scope
        // before it ends makes it throw instead of returning the stream, and one the deadline cancelled just after connect
        // returned is dropped by it; the catch below resets it either way
        val stream =
            withinWtDeadline { connect(req, version.protocolToken, ended).also { made = it } }
                ?: throw WebTransportException.Timeout("no answer to the WebTransport CONNECT within $wtDeadline")
        made = stream
        // a WT-Protocol that is no valid Structured Field String is ignored, as if absent (section 3.3); so is one of several
        // field lines, whose combined value is no Item
        val selected =
            WtProtocols.fieldValue(stream.headers, WtProtocols.SELECTED_FIELD)?.let { WtProtocols.parseItem(it) }?.also { p ->
                if (p !in protocols) {
                    stream.reset(Http3ErrorCode.WT_ALPN_ERROR)
                    stream.stopSending(Http3ErrorCode.WT_ALPN_ERROR)
                    throw WebTransportException.Alpn(protocols, p)
                }
            }
        val s = WtSessionImpl(this, stream, stream.headers, selected, version)
        built = s
        withContext(dispatcher) {
            wt.register(stream.streamId, s)
            wtClientStepForTest?.invoke("registered")
            s.start()
            scope.launch {
                ended.await()
                s.ended()
                wtClientSessions--
                wtClientStepForTest?.invoke("ended")
            }
            owned = true
            wtClientStepForTest?.invoke("owned")
        }
        made = null
        return s
    } catch (e: Throwable) {
        // a session its end watcher owns is closed, and the watcher counts it off; one it does not own only lets go
        built?.let { withContext(NonCancellable) { it.abandon(e, closeConnect = owned) } }
        withContext(NonCancellable + dispatcher) {
            if (!owned) wtClientSessions--
            made?.let {
                // a CONNECT stream nobody got: REQUEST_CANCELLED for a cancellation or the deadline, H3_INTERNAL_ERROR for a
                // failure of ours (a session that did not start); one the ALPN check reset already, or an owned session's
                // (abandon closes it), is left as it is
                val code =
                    when {
                        owned || e is WebTransportException.Alpn -> null
                        e is CancellationException || e is WebTransportException.Timeout -> Http3ErrorCode.REQUEST_CANCELLED
                        else -> Http3ErrorCode.INTERNAL_ERROR
                    }
                if (code != null) {
                    it.reset(code)
                    it.stopSending(code)
                }
                if (!owned) wt.unregister(it.streamId) // an owned session's own end takes it off the router
            }
        }
        throw e
    }
}
