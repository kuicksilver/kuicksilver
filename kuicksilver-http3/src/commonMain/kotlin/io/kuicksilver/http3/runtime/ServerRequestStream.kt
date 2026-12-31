// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
    io.kuicksilver.annotations.ExperimentalKuicksilverApi::class,
    kotlin.concurrent.atomics.ExperimentalAtomicApi::class,
)

package io.kuicksilver.http3.runtime

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.readAvailable
import io.kuicksilver.http3.Http3EarlyDataPolicy
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3ResponseWriter
import io.kuicksilver.http3.Http3ServerRequest
import io.kuicksilver.http3.Http3Stream
import io.kuicksilver.http3.WebTransportSession
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.frame.H3ProtocolError
import io.kuicksilver.http3.message.CapsuleRules
import io.kuicksilver.http3.message.FieldValidator
import io.kuicksilver.http3.message.MalformedMessage
import io.kuicksilver.http3.message.PriorityField
import io.kuicksilver.http3.message.PseudoHeaders
import io.kuicksilver.http3.message.priorityFieldValue
import io.kuicksilver.http3.webtransport.WtFlow
import io.kuicksilver.http3.webtransport.WtProtocols
import io.kuicksilver.http3.webtransport.WtSessionImpl
import io.kuicksilver.http3.webtransport.WtTokens
import io.kuicksilver.http3.webtransport.WtVersion
import io.kuicksilver.http3.webtransport.wtServerVersion
import io.kuicksilver.io.keptCause
import io.kuicksilver.native.LeakRegistry
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.activePath
import io.kuicksilver.quic.awaitDatagramsLeft
import io.kuicksilver.quic.awaitSendStopped
import io.kuicksilver.quic.boundSendStall
import io.kuicksilver.quic.markTunnel
import io.kuicksilver.quic.ownAddresses
import io.kuicksilver.quic.readAhead
import io.kuicksilver.quic.releaseStreamCredit
import io.kuicksilver.quic.runtime.finWritten
import io.kuicksilver.quic.runtime.stopSendingAndReset
import io.kuicksilver.quic.sentToConnection
import io.kuicksilver.quic.wakeDatagramSenders
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.decrementAndFetch
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * A request stream accepted by a server: HEADERS first, then the body pump (RFC 9114 section 4.1). The stream keeps its
 * MAX_STREAMS credit while it is a request the application holds (see [ServerRequestImpl.applicationDone]); one that
 * never reached the application (refused, aborted, reset before its HEADERS, a WebTransport stream) gives it back here.
 */
internal suspend fun handleRequestStream(
    session: H3Session,
    st: QuicStream,
) {
    var delivered = false
    try {
        readRequestStream(session, st) { delivered = true }
    } finally {
        if (!delivered) st.releaseStreamCredit()
    }
}

private suspend fun readRequestStream(
    session: H3Session,
    st: QuicStream,
    onDelivered: () -> Unit,
) = with(session) {
    // WebTransport: a bidirectional stream that starts with WT_STREAM is no request (draft-ietf-webtrans-http3-17 section
    // 4.3). Read before anything a request does: such a stream does not count as one, and our GOAWAY does not refuse it
    // nothing of the request head is taken from the stream's flow-control window before the connection's header budget
    // granted it (RFC 9114 section 10.5); RFC 9204 section 2.2.1: with blocked sections possible, nor before it may decode
    st.readAhead = RequestFrames.FRAME_HEADER_AHEAD
    // every write on the stream, whoever makes it, a handler or this layer, waits for the client at most the engine's bound
    host?.sendStallTimeout?.let { st.boundSendStall(it, Http3ErrorCode.REQUEST_CANCELLED) }
    // the stream's head (a request's HEADERS, decoded; a WebTransport stream's signal and Session ID) must be read within
    // maxHeaderBlockTime of its first byte, or the stream is rejected: a stream that never completes it would otherwise hold
    // its reader, its budget and its stream slot as long as the client keeps the connection alive (RFC 9000 section 21.6,
    // Slowloris; RFC 9114 section 10.5). Armed before the first read, which with WebTransport is the frame type itself.
    val reader = currentCoroutineContext()[Job]!!
    val head = HeadState()
    val headDeadline =
        scope.launch {
            delay(settings.maxHeaderBlockTime)
            if (!head.settled) {
                head.settled = true
                headDeadlinesPassedForTest++
                rejectUnfinishedHead(st, reader, head.rejectCode)
            }
        }
    headDeadlinesArmedForTest.incrementAndFetch()
    headDeadline.invokeOnCompletion { headDeadlinesArmedForTest.decrementAndFetch() }

    /** The head was read in time: the deadline stands down (on the dispatcher, so it cannot fire in between). */
    fun headSettled() {
        head.settled = true
        headDeadline.cancel()
    }
    try {
        handleArmedRequestStream(st, reader, head, ::headSettled, onDelivered)
    } finally {
        headDeadline.cancel()
    }
}

/** Whether a server stream's head was read (or given up), and the code its deadline rejects it with. */
private class HeadState {
    var settled = false

    /**
     * H3_REQUEST_REJECTED while the stream may be a request (RFC 9114 section 4.1.1); once it is a WebTransport stream,
     * WT_BUFFERED_STREAM_REJECTED: it reached no session (draft-ietf-webtrans-http3-17 section 4.6).
     */
    var rejectCode = Http3ErrorCode.REQUEST_REJECTED
}

private suspend fun H3Session.handleArmedRequestStream(
    st: QuicStream,
    reader: Job,
    head: HeadState,
    headSettled: () -> Unit,
    onDelivered: () -> Unit,
) {
    val firstSized =
        if (settings.webTransport) {
            unstartedBidi[st.id] = st to reader
            try {
                st.input.readVarIntSizedOrNull()
            } catch (_: IncompleteFrame) {
                headSettled()
                truncated(st, null, null)
                return
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                // reset before its first frame type: the only WebTransport session may own a WebTransport code
                // (draft-ietf-webtrans-http3-02 section 4.3); settled as a WebTransport stream, never a request (GOAWAY's
                // request ids leave it out, as they leave out WT_STREAM)
                if (wt.headerless(st, bidi = true, 0, e)) {
                    bidiSettled(st.id)
                    headSettled()
                    return
                }
                null // a reset or a lost connection: the request path below meets it again and handles it as before
            } finally {
                // its type is known, or it never will be (ended, reset, rejected at a deadline). A request is counted from
                // here on by requestStarted below, with no suspension in between; anything else no longer holds the idle
                // close after GOAWAY, which is looked at again
                unstartedBidi.remove(st.id)
                if (goAwayPhase == 2) scope.launch { closeIfIdle() }
            }
        } else {
            null
        }
    val firstType = firstSized?.first
    if (firstType == FrameType.WT_STREAM) {
        bidiSettled(st.id) // a WebTransport stream, not a request: never a session
        head.rejectCode = Http3ErrorCode.WT_BUFFERED_STREAM_REJECTED
        st.readAhead = Long.MAX_VALUE // its data carries no field section: read ahead as any stream
        // the session's application writes on it and bounds its own waits; a reset takes a WebTransport code there
        st.boundSendStall(null, Http3ErrorCode.REQUEST_CANCELLED)
        wt.onBidi(st, firstSized.second, headSettled)
        return
    }
    if (st.id > maxRequestId) maxRequestId = st.id
    goAwaySentId?.let {
        if (st.id >= it || headerDeadlinePassed) {
            headSettled()
            abort(st, Http3ErrorCode.REQUEST_REJECTED)
            return
        }
    }
    // in flight from its first frame type (its first byte; with WebTransport, once that type was read above), not from
    // the parsed HEADERS: a request below the GOAWAY id whose HEADERS are still arriving must keep the idle close away
    // (RFC 9114 section 5.2), until the header deadline after GOAWAY
    requestStarted()
    pendingHeaders[st.id] = st to reader
    var handedOff = false
    try {
        val frames =
            RequestFrames(
                st.input,
                isServerSide = true,
                maxHeadersFrame = maxHeadersFrame,
                onUseless = { glitch(it) },
                onBuffered = { bufferedHeaderBytes += it },
                firstType = firstType,
                webTransport = settings.webTransport,
                wtMisplacedCode = { wtMisplacedSignalCode() },
                // RFC 9204 section 2.2.1: a blocked section stays unread, in the stream's flow-control window
                beforeFieldSection = { ric -> qpack.awaitInserts(st.id, ric) { insertsWatch(st) } },
                limitReadAhead = { st.readAhead = it },
                budget = headerBudget,
                budgetWatch = { budgetWatch(st) },
                streamId = st.id,
                qlog = qlog,
            )
        beforeRequestHeadersForTest?.invoke(st)
        val first =
            try {
                frames.next()
            } catch (
                e: IncompleteFrame,
            ) {
                truncated(st, null, null)
                return
            } catch (e: QuicException.StreamError) {
                // reset before its HEADERS were read: no request, but the peer's encoder may count a section that was lost
                // or dropped with the reset (RFC 9204 section 4.4.2)
                runCatching { cancelSections(st) }
                // no request will be answered on it: our direction ends too, or the stream (and its credit) stays open
                // until the connection ends when the client did not stop it (RFC 9114 section 4.1.1)
                runCatching { st.reset(Http3ErrorCode.REQUEST_REJECTED) }
                countClientReset(e)
                return
            } catch (e: StreamAbandoned) {
                runCatching { st.reset(Http3ErrorCode.REQUEST_REJECTED) }
                countClientReset(st.input.closedCause)
                return // reset while its HEADERS waited for inserts: the Stream Cancellation went out
            }
        val block =
            when (first) {
                RequestFrame.End -> {
                    headSettled() // answered: the deadline must not reset the stream with another code meanwhile
                    abort(st, Http3ErrorCode.REQUEST_INCOMPLETE)
                    return
                }

                is RequestFrame.Data -> {
                    throw H3ProtocolError(Http3ErrorCode.FRAME_UNEXPECTED, "DATA before HEADERS on stream ${st.id}")
                }

                is RequestFrame.HeadersTooLarge -> {
                    headSettled()
                    reject431(st)
                    return
                }

                is RequestFrame.Headers -> {
                    first.block
                }
            }
        val fields =
            try {
                decodeSection(st, block)
            } catch (
                e: StreamFailure,
            ) {
                headSettled()
                reject431(st, e.code)
                return
            } catch (e: StreamAbandoned) {
                return
            }
        val parsed =
            try {
                PseudoHeaders.parseRequest(fields, settings.enableConnectProtocol).let { r ->
                    PseudoHeaders.Request(r.method, r.scheme, r.authority, r.path, r.protocol, r.regular.receivedNeverIndexed(fields))
                }
            } catch (
                e: MalformedMessage,
            ) {
                headSettled()
                abort(st, Http3ErrorCode.MESSAGE_ERROR)
                // a reset the client made us send (RFC 9114 section 10.5; MadeYouReset, CVE-2025-8671), as on HTTP/2
                glitch("a malformed request")
                return
            }
        pendingHeaders.remove(st.id)
        headSettled()
        // the head is read: trailers each have the deadline of a field section
        frames.sectionDeadline = settings.maxHeaderBlockTime
        bidiSettled(st.id)
        // datagrams kept while the HEADERS were on the way belong to a request without datagram semantics: RFC 9297 section
        // 2 has it aborted with H3_DATAGRAM_ERROR (an Extended CONNECT with them takes them when its channel registers)
        if (!hasDatagramSemantics(parsed.method, parsed.protocol) && datagrams.dropPending(st.id)) {
            abort(st, Http3ErrorCode.DATAGRAM_ERROR)
            return
        }
        if (settings.webTransport && parsed.method == "CONNECT" && WtTokens.isWebTransport(parsed.protocol)) {
            // refused before the application: section 5.1 without flow control, section 5.2 (draft-14 section 5.2) over the
            // limit; the connection stays (draft-14: "The server MUST NOT close the connection if the client opens sessions
            // exceeding this limit")
            // section 5.2: faster than the rate, refused unprocessed; a peer that keeps trying spends glitch tokens too
            if (!wtSessionRate.spend(glitchClock())) {
                abort(st, Http3ErrorCode.REQUEST_REJECTED)
                wt.unregister(st.id)
                glitch("WebTransport sessions above the rate")
                return
            }
            if (!wtAdmits()) {
                abort(st, Http3ErrorCode.REQUEST_REJECTED)
                wt.unregister(st.id)
                return
            }
            wtSessionAdmitted(st.id)
        }
        val req = ServerRequestImpl(this, st, parsed)
        // RFC 8470: a request that came in 0-RTT and is not replayable runs only on a completed handshake (ADR-0015)
        if (st.receivedEarly && !quic.isHandshakeComplete) {
            val policy = settings.earlyData
            if (policy.replayable(req)) {
                req.receivedEarly = true
            } else if (policy is Http3EarlyDataPolicy.Reject425) {
                reject425(st)
                handedOff = true
                req.done() // the request registered itself (its datagrams too): never handed over, it ends here
                return
            } else {
                earlyHeldForHandshake.incrementAndFetch()
                try {
                    quic.awaitHandshake()
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Throwable) {
                    // the handshake failed: a replayed request never runs
                    handedOff = true
                    req.done()
                    return
                }
            }
        }
        handedOff = true // from here ServerRequestImpl.done() ends the request
        if (!requests.offer(req)) {
            abort(st, Http3ErrorCode.REQUEST_REJECTED)
            req.done()
            return
        }
        onDelivered() // the application holds it now: it gives the stream's credit back
        // a stop of the response before it is complete abandons the request as a reset does, and spends the same token. The
        // watch ends with the complete response ([ServerRequestImpl.responseComplete]), after which a stop costs nothing: left
        // waiting for the stream's end, its frame held the request (its body channel, headers, deferreds) for as long as the
        // stream lived, an idle connection's last request included
        if (!req.respondedInFull) {
            val watch =
                scope.launch {
                    val code =
                        try {
                            st.awaitSendStopped()
                        } catch (_: QuicException) {
                            null
                        }
                    if (code != null) {
                        // a stop that met the final flush counts only if that flush did not complete the response (the
                        // complete response cancels this watch meanwhile)
                        req.awaitFinalFlushSettled()
                        try {
                            countClientStop(req)
                        } catch (e: H3ProtocolError) {
                            // the complete response cancels this watch meanwhile: fail still sends its CONNECTION_CLOSE
                            // (its transport close is not cancellable)
                            fail(e.code, e.message ?: "")
                        }
                    }
                }
            stopWatchStartedForTest?.invoke(req, watch)
            req.stopWatch = watch
            // the response may complete on the writer's thread meanwhile: it sets respondedInFull before it reads stopWatch, this
            // sets stopWatch before it reads respondedInFull, so one of the two cancels the watch
            if (req.respondedInFull) {
                watch.cancel()
                req.stopWatch = null
            }
        }
        // a CONNECT has no content: what follows its header section is the tunnel, which its content-length does not
        // describe (RFC 9110 section 9.3.6, RFC 9114 section 4.1.2)
        val bodyLimit = if (parsed.method == "CONNECT") null else contentLength(parsed.regular)
        pumpBody(
            st,
            frames,
            req.bodyChannel,
            req.trailersDeferred,
            bodyLimit,
            responseComplete = { req.respondedInFull },
            abandoned = req,
        ) { f ->
            // the 431 claims the response on this dispatcher first: an application's respond() meanwhile finds it taken
            if (f.error is Http3Exception.FieldSectionTooLarge &&
                req.claimResponseFor431()
            ) {
                reject431(st, f.code, req.headersTurn)
            } else {
                abort(st, f.code)
            }
            req.done()
        }
        // the client reset its request (other than with H3_NO_ERROR after a complete early response): it abandoned it
        st.input.closedCause?.let { req.clientReset(it) }
        req.receiveEnded()
    } finally {
        pendingHeaders.remove(st.id)
        if (!handedOff) {
            requestDone()
            if (st.id in wtSessions) wtSessionEnded(st.id, null)
        }
    }
}

/** A WebTransport CONNECT is over (refused, ended, or never handed over): the slot is free and its streams are rejected. */
internal fun H3Session.wtSessionEnded(
    streamId: Long,
    session: WtSessionImpl?,
) {
    wtSessionRemoved(streamId)
    session?.ended() ?: wt.unregister(streamId)
}

/**
 * Server: whether another WebTransport CONNECT may join the sessions already on this connection. The first always may (its
 * acceptance checks the client's SETTINGS). Another one needs flow control on in the connection's draft (every session
 * on it runs the draft section 7.1 selected, [wtServerVersion]), which the client's SETTINGS tell, so they are awaited first (bounded by
 * [H3Session.wtDeadline]; draft-17 section 7.1: "the server MUST NOT process any incoming WebTransport requests until the
 * client's SETTINGS have been received"); then: section 5.1, "A server that receives more than one session on an
 * underlying transport connection when flow control is not enabled MUST reset the excessive CONNECT streams with a
 * H3_REQUEST_REJECTED status", and section 5.2, "Servers SHOULD limit the rate of incoming WebTransport sessions",
 * here at most [io.kuicksilver.http3.Http3Settings.webTransportMaxSessions] at once (draft-14 section 5.2: "it MUST reset
 * all of the CONNECT streams it is not willing to process with the H3_REQUEST_REJECTED status"). Session dispatcher only;
 * the caller records an admitted session before it suspends again.
 */
internal suspend fun H3Session.wtAdmits(): Boolean {
    if (wtSessions.isEmpty()) return true
    withinWtDeadline { awaitPeerSettings() } ?: return false
    if (wtSessions.isEmpty()) return true // the others ended meanwhile
    return wtSessions.size < settings.webTransportMaxSessions &&
        wtServerVersion(this).first?.let { WtFlow.enabled(this, it) } == true
}

/**
 * [headers] of a final response with the fields its server adds to each ([io.kuicksilver.http3.Http3ServerHost.ownResponseFields],
 * the engine's `date`: RFC 9110 section 6.6.1); a field [headers] already have is the application's and stays the only one.
 */
private fun H3Session.withOwnFields(headers: Http3Headers): Http3Headers {
    val missing = host?.ownResponseFields?.invoke()?.filter { headers[it.first] == null }
    return if (missing.isNullOrEmpty()) headers else headers + Http3Headers(missing)
}

/**
 * 425 Too Early for a request that came in 0-RTT and the policy does not run early (RFC 8470 section 5.2): the request is
 * not read (STOP_SENDING H3_NO_ERROR) and the client may send it again after the handshake.
 */
private suspend fun H3Session.reject425(st: QuicStream) {
    runCatching {
        st.stopSending(Http3ErrorCode.NO_ERROR)
        writeHeadersFrame(st, PseudoHeaders.buildResponse(425, withOwnFields(Http3Headers.Empty)))
        st.output.flushAndClose()
    }
    runCatching { cancelSections(st) }
}

/**
 * 431 and STOP_SENDING (RFC 9114 section 4.2.2; quic-go CVE-2025-64702): H3_EXCESSIVE_LOAD, or [stopCode]
 * QPACK_DECOMPRESSION_FAILED for a value longer than we decode, the stream error RFC 9204 section 7.4 requires. [turn]:
 * the request's [ServerRequestImpl.headersTurn] when the application has it.
 */
private suspend fun H3Session.reject431(
    st: QuicStream,
    stopCode: Long = Http3ErrorCode.EXCESSIVE_LOAD,
    turn: Mutex = Mutex(),
) {
    runCatching {
        st.stopSending(stopCode)
        turn.withLock {
            writeHeadersFrame(st, PseudoHeaders.buildResponse(431, withOwnFields(Http3Headers.Empty)))
            afterReject431HeadersForTest?.invoke(st)
            st.output.flushAndClose()
        }
    }
    runCatching { cancelSections(st) }
}

internal class ServerRequestImpl(
    private val session: H3Session,
    private val st: QuicStream,
    parsed: PseudoHeaders.Request,
) : Http3ServerRequest {
    override val streamId: Long get() = st.id
    override var receivedEarly: Boolean = false
    override val method: String = parsed.method
    override val scheme: String? = parsed.scheme
    override val authority: String? = parsed.authority
    override val path: String? = parsed.path
    override val protocol: String? = parsed.protocol
    override val headers: Http3Headers = parsed.regular
    override val isWebTransport: Boolean =
        session.settings.webTransport && method == "CONNECT" && WtTokens.isWebTransport(protocol)
    override val availableProtocols: List<String> =
        if (isWebTransport) {
            WtProtocols.fieldValue(headers, WtProtocols.AVAILABLE_FIELD)?.let { WtProtocols.parseList(it) } ?: emptyList()
        } else {
            emptyList()
        }

    /** The session [acceptWebTransport] made; it ends with the exchange. */
    private var wtSession: WtSessionImpl? = null
    val bodyChannel = BodyChannel()
    override val body: ByteReadChannel =
        BodyReadChannel(
            bodyChannel,
            onCancel = {
                // the application wants no more of the request: stop the client now (RFC 9114 section 4.1), not at its next DATA
                if (!receiveEnded) runCatching { st.stopSending(Http3ErrorCode.NO_ERROR) }
            },
            onFailureSeen = {
                applicationDone() // the application read that the request failed (a reset, an error)
                cancelledForClient()
            },
        )
    val trailersDeferred = CompletableDeferred<Http3Headers?>()
    override val trailers: Deferred<Http3Headers?> get() = trailersDeferred

    /** The client's signal: an early PRIORITY_UPDATE beats the header (RFC 9218 section 7.1). */
    private val earlyPriority = session.takeEarlyPriority(st.id)

    private val priorityField = parsed.regular.priorityFieldValue()

    private val priorityFlow = MutableStateFlow(earlyPriority ?: PriorityField.parse(priorityField))
    private var serverPriority: StreamPriority? = null
    internal val stream: QuicStream get() = st
    override val priority: StateFlow<StreamPriority> get() = priorityFlow

    /** The client's address now: the live active path, read at request time; the session's last seen one only when none is left. */
    override val remoteAddress: InetSocketAddress get() = session.quic.activePath?.remoteAddress ?: session.currentPath.remoteAddress

    /** Set on the session's dispatcher ([respond], [claimResponseFor431]); read elsewhere only as a hint. */
    @Volatile var responseStarted: Boolean = false
        private set
    private var finished = false

    /**
     * Held while a HEADERS frame of this exchange is written (interim responses, the final one, the runtime's 431): a
     * write may wait for the client's credit in the middle of a frame, and another frame may only follow it (RFC 9114
     * section 7.1). Taken in the session's own steps, never cut by a caller's cancellation; a reset of the stream fails
     * the write that waits, which gives it back.
     */
    val headersTurn = Mutex()

    /** The runtime answered 431 itself (request trailers above our limit, RFC 9114 section 4.2.2). */
    private var answered431 = false

    /**
     * The runtime's 431 takes the response unless the application's started first. Session dispatcher only, as is the
     * application's own claim in [respond]: two final responses never reach the stream.
     */
    fun claimResponseFor431(): Boolean {
        if (responseStarted || finished) return false
        answered431 = true
        responseStarted = true // after: whoever sees it started sees why
        return true
    }

    /** The request's own fault ([answered431]): an I/O failure of this exchange, as its trailers are to the application. */
    private fun checkNotAnswered431() {
        if (answered431) throw Http3Exception.FieldSectionTooLarge(st.id, session.settings.maxFieldSectionSize)
    }

    /** Set when the request ended with its connection ([connectionEnded]): an answer then fails with the connection's error. */
    @Volatile private var endedWithConnection = false

    /**
     * The connection is gone and the request was still registered (its handler never answered, or its end was lost with
     * the session's coroutines): it ends here. A handler that still runs is not stopped: its answer fails with the
     * connection's error, and the body and trailers it reads are untouched ([done] does not close them). Session
     * dispatcher only.
     */
    fun connectionEnded() {
        endedWithConnection = true
        applicationDone() // for symmetry with every other end: the stream credit of a connection that is gone means nothing
        done()
    }

    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class) // closed is complete once the request ended with the connection
    private fun checkConnectionNotEnded() {
        if (endedWithConnection) throw session.closed.getCompleted()
    }

    /** Session dispatcher only: the final response can still be sent. */
    private fun checkResponseOpen() {
        checkConnectionNotEnded()
        checkNotAnswered431()
        check(!responseStarted) { "response already started" }
        check(!finished) { "request is finished" }
    }

    /** Set by an engine that reports its handler's end ([handlerEnded]): only that gives the stream's credit back then. */
    @Volatile var engineManaged = false

    /** The client's abandonment of this request (its STOP_SENDING or reset) was counted ([H3Session.countClientStop]). Session dispatcher only. */
    var abandonmentCounted = false

    /**
     * The watch for the client's STOP_SENDING on the response ([H3Session.countClientStop]): cancelled once the response is
     * complete, when a stop no longer abandons anything.
     */
    @Volatile var stopWatch: Job? = null

    /**
     * The application is done with this request: its response ended (complete or abandoned), it reset the request, or a
     * call to answer it failed. The stream's MAX_STREAMS credit may go back to the client once the stream is finished at
     * the transport too; until then a request the client reset still counts, so a client cannot run more handlers than it
     * may open streams (RFC 9114 section 10.5; Rapid Reset, CVE-2023-44487). An engine that tracks its handlers
     * ([engineManaged]) gives it back at [handlerEnded] instead. Idempotent, any thread.
     */
    fun applicationDone() {
        if (!engineManaged) st.releaseStreamCredit()
    }

    /**
     * Completed when the client abandoned the request: it reset the request, or stopped our response (see [awaitAbandoned]),
     * with what it did.
     */
    val peerAbandoned = CompletableDeferred<Throwable>()

    /** What cancels the engine's handler of this request once its client abandoned it ([cancelledForClient]); null without one. */
    @Volatile var cancelHandler: ((Throwable) -> Unit)? = null

    /**
     * Cancels the engine's handler when the client has abandoned the request, and says whether it did: whoever finds the
     * request's failure asks here before the application can learn of it. The engine's own watch ([awaitAbandoned]) takes
     * several dispatches to cancel the handler, which in the meantime would get the failure into a call that still counts as
     * active. No wait: the finder cancels, and the watch finds it done. Any thread, under no lock.
     */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class) // completed right before
    fun cancelledForClient(): Boolean {
        val cancel = cancelHandler ?: return false
        peerAbandoned.complete(clientLeft() ?: return false)
        cancel(peerAbandoned.getCompleted())
        return true
    }

    /**
     * What [failure] of the exchange ends the application's own coroutine with: its cancellation when it was cancelled for the
     * client ([cancelledForClient]), else [failure].
     */
    private suspend fun found(failure: Throwable): Throwable {
        // an argument the application gave, or a field section above the client's limit, is the application's failure
        if (failure is kotlinx.io.IOException && !(failure is Http3Exception.FieldSectionTooLarge && failure.sending)) {
            if (cancelledForClient()) currentCoroutineContext().ensureActive()
        }
        return failure
    }

    /**
     * How the client abandoned the request, as [awaitAbandoned] understands it, read from the stream and the connection at
     * once; null when it did not, or when that cannot be said yet: a final flush under way decides for itself, and the watch
     * waits for it. A WebTransport CONNECT is left to the watch, its session's end being told by the session.
     */
    private fun clientLeft(): Throwable? {
        if (isWebTransport) return null
        val left =
            when {
                session.closed.isCompleted -> session.connectionError()
                else -> brokenConnection ?: st.output.closedCause?.let { clientsStop(it) } ?: st.input.closedCause?.let { clientsReset(it) }
            } ?: st.input.closedCause?.let { lost(it) } ?: st.output.closedCause?.let { lost(it) } ?: return null
        session.clientLeftSeenForTest?.invoke()
        // read after what the client did: one that left because it has the whole response did so after the final flush began
        return left.takeUnless { finalFlush?.isCompleted == false || respondedInFull }
    }

    /**
     * The client's error the body's pump found and closes the connection for next, set before the body fails with it. Not read
     * from the body: that one may have ended with a cause of the application's, another connection's error among them.
     */
    @Volatile var brokenConnection: Http3Exception? = null

    /** The transport is gone, which its streams tell before the session has ended for it. */
    private fun lost(cause: Throwable): Throwable? =
        cause.takeIf { H3Session.transportCause(it) is QuicException.ConnectionLost }?.let { session.map(it) }

    private fun clientsStop(cause: Throwable): Throwable? =
        (H3Session.transportCause(cause) as? QuicException.StreamError.Stopped)
            ?.takeIf { it.initiator == Initiator.Peer }
            ?.let { Http3Exception.fromQuic(it) }

    private fun clientsReset(cause: Throwable): Throwable? =
        (H3Session.transportCause(cause) as? QuicException.StreamError.Reset)
            ?.takeIf { it.initiator == Initiator.Peer && it.code != Http3ErrorCode.NO_ERROR }
            ?.let { Http3Exception.fromQuic(it) }

    /** The request's stream failed with [cause]: when that is the client's reset of it, the request is abandoned ([awaitAbandoned]). */
    fun clientReset(cause: Throwable) {
        clientsReset(cause)?.let { peerAbandoned.complete(it) }
    }

    /**
     * Suspends until the client abandoned the request: STOP_SENDING on the response (it will not read it), or a reset of
     * the request other than with H3_NO_ERROR (RFC 9114 section 4.1.1: "A client can cancel requests by resetting and
     * aborting the stream with H3_REQUEST_CANCELLED"), or the connection is gone. An engine cancels the request's
     * handler then, so a cancelled long poll gives its stream back at once instead of when it would have answered. Never
     * returns for a request kept on a live connection, nor once the response was sent in full (a handler that answered
     * and goes on with other work is not cancelled by a late STOP_SENDING or the connection's end). A request accepted as
     * a WebTransport session is abandoned only by the connection's end: a STOP_SENDING on its CONNECT stream belongs to
     * the session's close (draft-ietf-webtrans-http3-17 section 6), which `closed` reports. Returns what the client did.
     */
    suspend fun awaitAbandoned(): Throwable {
        val left = abandonedBeforeTheFullResponse()
        // abandoned while the response's final flush was under way: that flush decides. Its FIN may be the transport's
        // already, and the client, which then has the whole response, may close the connection before the flush returns
        // here; the response is complete then (RFC 9114 section 4.1), and its handler is not cancelled for the close
        awaitFinalFlushSettled()
        // a response already sent in full: the handler has nothing left the client could abandon
        if (respondedInFull) kotlinx.coroutines.awaitCancellation()
        return left
    }

    /**
     * Completed once the response's final flush, the one that hands its FIN to the transport, has settled: the response
     * was marked complete after it ([responseComplete]), or it failed or was cancelled (the response is not complete).
     * Null until that flush begins. [respondedInFull] is set only once the flush has returned, on the writer's side of a
     * dispatch, so it can lag the FIN by the time the client needs to read the response and close the connection: a
     * reader that learns of an abandonment while the flush is under way waits for this before it reads the flag.
     */
    @Volatile private var finalFlush: CompletableDeferred<Unit>? = null

    /** The response's final flush begins (the writer's side, once): see [finalFlush]. */
    fun finalFlushStarting() {
        if (finalFlush == null) finalFlush = CompletableDeferred()
    }

    /** The response's final flush settled, complete or not: see [finalFlush]. No effect when it never began. */
    fun finalFlushSettled() {
        finalFlush?.complete(Unit)
    }

    /** Returns at once unless the response's final flush is under way, else once it settled ([finalFlush]). */
    suspend fun awaitFinalFlushSettled() {
        val flush = finalFlush ?: return
        session.abandonmentMeetsFinalFlushForTest?.invoke()
        flush.await()
    }

    private suspend fun abandonedBeforeTheFullResponse(): Throwable {
        if (respondedInFull) kotlinx.coroutines.awaitCancellation()
        return kotlinx.coroutines.coroutineScope {
            // a STOP_SENDING abandons the request; a stream that ended both ways without one (null) does not, and the end of the
            // connection (which awaitSendStopped throws) is the watch below
            val stopped =
                launch {
                    val code =
                        try {
                            st.awaitSendStopped()
                        } catch (_: io.kuicksilver.quic.QuicException) {
                            null
                        }
                    // a WebTransport session's CONNECT stream: the client's STOP_SENDING is part of its close (Safari sends
                    // WT_CLOSE_SESSION, FIN and STOP_SENDING together), which the session's own end reports (section 6); an
                    // engine that cancelled the handler here made its route close the session with code 0 ahead of the
                    // client's capsule. Only the connection's end abandons it
                    if (code != null && wtSession == null) {
                        peerAbandoned.complete(Http3Exception.fromQuic(QuicException.StreamError.Stopped(st.id, code, Initiator.Peer)))
                    }
                }
            val lost =
                launch {
                    session.quic.closed
                        .await()
                        .also { peerAbandoned.complete(session.map(it)) }
                }
            val left = peerAbandoned.await()
            stopped.cancel()
            lost.cancel()
            left
        }
    }

    /** The engine's handler of this request returned: the stream's credit may go back to the client. Idempotent, any thread. */
    fun handlerEnded() {
        st.releaseStreamCredit()
    }

    /** The exchange is over (response sent, both tunnel directions ended, or stream aborted): counts once towards the GOAWAY idle close. */
    fun done() {
        // a tunnel's exchange ends with both its directions: the application's stream is over (RFC 9114 section 4.4)
        if (tunnel) applicationDone()
        if (!finished) {
            finished = true
            session.activeServerRequests.remove(st.id)
            LeakRegistry.close(leakId)
            session.datagrams.end(st.id)
            if (isWebTransport) session.wtSessionEnded(st.id, wtSession)
            session.responseHandedOver(st, respondedInFull)
            session.requestDone()
        }
    }

    /**
     * [done] after a complete response: a body the application never finished reading is dropped and the peer is stopped
     * with H3_NO_ERROR (RFC 9114 section 4.1). The STOP_SENDING goes out here, not from the pump: a CancellationException
     * on the channel reached the pump as its own cancellation and the peer was never stopped.
     */

    /** The whole response was handed to the transport (FIN sent): no abandonment cancels the handler now, and an H3_NO_ERROR reset is free. */
    @Volatile var respondedInFull = false
        private set

    fun responseComplete() {
        if (!tunnel) {
            respondedInFull = true
            stopWatch?.cancel() // nothing left to abandon: a stop from now on is free ([H3Session.countClientStop])
            stopWatch = null
        }
        if (tunnel) {
            sendEnded = true
            if (receiveEnded) done()
            return
        } // a half-close: the peer's direction stays open (RFC 9114 section 4.4)
        done()
        if (!bodyChannel.isClosedForRead) {
            // the pump has not seen the request's end
            if (!bodyChannel.isClosedForWrite) runCatching { st.stopSending(Http3ErrorCode.NO_ERROR) }
            bodyChannel.cancel(kotlinx.io.IOException("response complete: the rest of the request body is not read"))
        }
    }

    /**
     * The response's sending ended without its FIN (a write the transport refused): the response was not sent in full
     * ([respondedInFull] stays false) and the exchange is over ([abandon]). A tunnel's other direction goes on to its own
     * end, as after a FIN. Session dispatcher only.
     */
    fun responseFailed() {
        if (tunnel) {
            sendEnded = true
            if (receiveEnded) done()
            return
        }
        abandon()
    }

    /**
     * The exchange ends short of a complete response: whatever direction of the stream is still open is ended with [code],
     * both in one step (RFC 9114 section 4.1.1: "Implementations SHOULD cancel requests by abruptly terminating any
     * directions of a stream that are still open. To do so, an implementation resets the sending parts of streams and
     * aborts reading on the receiving parts of streams"; H3_REQUEST_CANCELLED: "When a server abandons a response after
     * partial processing, it SHOULD abort its response stream with" it), and the request's body with it ([endBody]). On a
     * connection that is gone nothing is sent, and what of the body had arrived stays readable, as in [connectionEnded].
     * Every abnormal end goes through here. An application's [reset] keeps its code: a write that failed because of it ends
     * here too, on another thread, perhaps before that call returned. Session dispatcher only: [done] changes the session's
     * maps and counters.
     */
    fun abandon(code: Long = Http3ErrorCode.REQUEST_CANCELLED) {
        if (!session.quic.closed.isCompleted) {
            val ends = applicationsReset ?: code
            runCatching { st.stopSendingAndReset(ends) }
            endBody(ends)
        }
        done()
    }

    /**
     * The request's direction was stopped with [code]: its body fails as a read of the stopped stream does. A pump that
     * waits for the body's reader learns of the stop here only: it is not reading the stream. No effect on a body that
     * came whole. Any thread.
     */
    fun endBody(code: Long) {
        bodyChannel.cancel(Http3Exception.fromQuic(QuicException.StreamError.Stopped(st.id, code, Initiator.Local)))
    }

    private val datagramChannel = if (hasDatagramSemantics(method, protocol)) session.datagrams.register(st.id) else null

    /** The connection the request came on. */
    internal val quic: io.kuicksilver.quic.QuicConnection get() = session.quic

    /** This host's addresses the request's connection shows ([io.kuicksilver.quic.ownAddresses]): a proxy refuses them as targets. */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    internal val connectionOwnAddresses: List<io.ktor.network.sockets.InetSocketAddress>
        get() = session.quic.ownAddresses

    /** Tests: datagrams for this request wait to be read (they arrived before its CONNECT was answered). */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    internal val datagramsWaitingForTest: Boolean get() = datagramChannel?.isEmpty == false

    /** A CONNECT answered with 2xx: each direction ends on its own, the exchange is over when both did; only DATA may arrive (RFC 9114 section 4.4). */
    var tunnel = false
        private set
    private var sendEnded = false
    private var receiveEnded = false

    /** The request's direction ended (FIN, reset or a stream error); ends a tunnel whose response side already ended. */
    fun receiveEnded() {
        receiveEnded = true
        session.datagrams.unregister(st.id) // datagrams after the receive side closed are dropped (RFC 9297 section 2.1)
        if (tunnel && sendEnded) done()
    }

    init {
        // the client's signal, else RFC 9218's defaults (section 4), a CONNECT too
        st.priority = priorityFlow.value
        // whatever its priority, a tunnel gets "some amount of bandwidths" behind more urgent streams (section 10.1)
        if (method == "CONNECT") st.markTunnel()
        session.activeServerRequests[st.id] = this
    }

    /** The leak sentinel's record of this request while [H3Session.activeServerRequests] holds it (0 in production). */
    private val leakId = LeakRegistry.open("h3.serverRequest")

    override suspend fun acceptConnect(headers: Http3Headers): Http3Stream {
        check(method == "CONNECT") { "acceptConnect() needs a CONNECT request" }
        // RFC 9297 section 3.2: a request that enables the Capsule Protocol and carries content-length, content-type or
        // transfer-encoding is malformed ("A receiver that observes a violation of these requirements MUST treat the HTTP
        // message as malformed"): found here, before any 2xx, not when the application first speaks capsules
        if (CapsuleRules.isEnabled(this.headers)) CapsuleRules.violation(this.headers, null)?.let { refuseMalformed(it) }
        val writer = respond(200, headers)
        return Http3StreamImpl(
            session,
            st,
            body,
            writer,
            datagramChannel ?: Channel<ByteArray>(0).also { it.close() },
            this.headers,
            status = 200,
            localHeaders = headers,
            isClient = false,
            onReset = { session.afterEnd.launch { done() } }, // as in reset(): also once the connection is gone
            endInput = { endBody(it) },
            datagramsAllowed = datagramChannel != null,
        )
    }

    /** `acceptWebTransport` (draft-ietf-webtrans-http3-17 sections 3.2, 3.3, 7.1). */
    suspend fun acceptWebTransport(
        headers: Http3Headers,
        protocol: String?,
    ): WebTransportSession {
        check(!responseStarted) { "response already started" }
        require(protocol == null || protocol in availableProtocols) {
            "WebTransport protocol '$protocol' is not one the client offered: $availableProtocols"
        }
        CapsuleRules.requireOwn(headers, 200) // before any 200: nothing is sent, and the request can still be answered
        val ps = session.withinWtDeadline { session.awaitPeerSettings() }
        // section 3.1: "If the server receives SETTINGS that do not have correct values for every required setting, or
        // transport parameters that do not have correct values for every required transport parameter, the server MUST treat
        // all established and newly incoming WebTransport sessions as malformed"; a session is established only here, once
        // the client's SETTINGS arrived, so none was before. The version is the one section 7.1 selects from the client's
        // codepoints (draft-17 and -16 SETTINGS_WT_ENABLED, draft-14 SETTINGS_WT_MAX_SESSIONS above 0, draft-02
        // SETTINGS_ENABLE_WEBTRANSPORT=1, as Chrome and Firefox send): the highest, or draft-17 when it sent none ("Otherwise,
        // the server selects the version described in this document"). The CONNECT must carry that version's token
        // (draft-17 and -16 section 3.2: ":protocol pseudo-header field MUST be set to webtransport-h3"; draft-02 and -14:
        // webtransport), compared without regard to case (RFC 9110 section 7.8); another is malformed. A
        // client whose selected draft its transport parameters cannot carry is malformed, whatever the form of this
        // CONNECT ([wtServerVersion])
        val (version, refusal) = wtServerVersion(session)
        val missing =
            when {
                ps == null -> {
                    "no SETTINGS from the client within ${session.wtDeadline}"
                }

                !ps.h3Datagram -> {
                    "the client did not send SETTINGS_H3_DATAGRAM=1, which WebTransport needs"
                }

                version != null && !this@ServerRequestImpl.protocol.equals(version.protocolToken, ignoreCase = true) -> {
                    "the session's version is $version (draft-ietf-webtrans-http3-17 section 7.1), whose :protocol is " +
                        "${version.protocolToken}, not '${this@ServerRequestImpl.protocol}'"
                }

                else -> {
                    refusal
                }
            }
        if (missing != null) {
            // a malformed request (RFC 9114 section 4.1.2: a stream error H3_MESSAGE_ERROR), answered with 400 first so the
            // client learns why
            runCatching { st.stopSending(Http3ErrorCode.MESSAGE_ERROR) }
            runCatching { respond(400).finish() }
            throw Http3Exception.Settings(missing)
        }
        // the session speaks capsules on this stream: a request that rules them out is malformed (RFC 9297 section 3.2),
        // answered with 400 before any 200
        CapsuleRules.violation(this.headers, null)?.let { refuseMalformed(it) }
        val fields =
            buildList {
                addAll(headers.fields)
                if (protocol != null) add(WtProtocols.SELECTED_FIELD to WtProtocols.quote(protocol))
                // Chrome's draft-02 client refuses a 2xx without it (compatibility shim 2). Only for a session that runs
                // draft-02 and a client that asked with the field's one value, `1`: a draft-17 or draft-16 session never
                // answers with a draft-02 marker
                if (version == WtVersion.Draft02 && this@ServerRequestImpl.headers[WtTokens.DRAFT02_REQUEST_FIELD] == "1") {
                    add(WtTokens.DRAFT02_RESPONSE_FIELD to WtTokens.DRAFT02_RESPONSE_VALUE)
                }
            }
        // made where it is registered: a handler cancelled before the dispatch (its connection lost right after the 200)
        // never runs the block, and a session made before it would be left with no one to end it ([closed] never
        // completing)
        var started: WtSessionImpl? = null
        try {
            val stream = acceptConnect(headers.withFields(fields))
            session.beforeWtSessionForTest?.invoke()
            return withContext(session.dispatcher) {
                WtSessionImpl(session, stream, this@ServerRequestImpl.headers, protocol, version!!).also { s ->
                    if (finished || session.endBeforeStartForTest) {
                        s.ended()
                    } else {
                        wtSession = s
                        session.wt.register(st.id, s)
                        s.start()
                        started = s
                        session.afterWtSessionForTest?.invoke()
                    }
                }
            }
        } catch (e: Throwable) {
            // the accept is abandoned after its 200 ([tunnel]: its caller cancelled as the 200 or the session was made, or
            // the session not made): no handler will end
            // the exchange, and the engine's reset of an unanswered request does not apply to an answered one. A session
            // that started is closed as the application would close it (code 0); without one, RFC 9114 section 4.1.1:
            // "When a server abandons a response after partial processing, it SHOULD abort its response stream with the
            // error code H3_REQUEST_CANCELLED". On a connection that is gone both send nothing, and the exchange is over
            // already
            val s = started
            // before a 2xx the engine's reset of an unanswered request applies, and a 400 the accept sent stays unreset
            when {
                s != null -> s.abandon(e, closeConnect = true)
                tunnel -> session.afterEnd.launch { abandon() }
            }
            throw e
        }
    }

    /**
     * A malformed request the application's accept found: a stream error H3_MESSAGE_ERROR (RFC 9114 section 4.1.2), the
     * client's direction stopped with it, after the 400 that section allows "prior to closing or resetting the stream";
     * throws [Http3Exception.MessageError].
     */
    private suspend fun refuseMalformed(reason: String): Nothing {
        stopMalformed()
        runCatching { respond(400).finish() }
        throw Http3Exception.MessageError(st.id, reason)
    }

    /** The first half of [refuseMalformed], for a caller with a 400 of its own: the client's direction ends with H3_MESSAGE_ERROR. */
    fun stopMalformed() {
        runCatching { st.stopSending(Http3ErrorCode.MESSAGE_ERROR) }
    }

    /** A PRIORITY_UPDATE from the client; a priority the server chose in [respond] stays. */
    fun onPriorityUpdate(p: StreamPriority) {
        // the stream first, then the flow: an application that sees the new value finds the stream already scheduled by it
        if (serverPriority == null) {
            st.priority = p
            wtSession?.priorityChanged() // a WebTransport session's streams go with its CONNECT stream (draft-17 section 3.4)
        }
        priorityFlow.value = p
    }

    override suspend fun sendInformational(
        status: Int,
        headers: Http3Headers,
    ) {
        require(status in 100..199 && status != 101) { "interim status must be 1xx other than 101" }
        try {
            sendInterim(status, headers)
        } catch (e: Throwable) {
            throw found(e)
        }
    }

    private suspend fun sendInterim(
        status: Int,
        headers: Http3Headers,
    ) {
        // a step of the session's: the caller can be cancelled while the write waits for the client's credit, and a frame cut
        // after its header would take the start of the next one as its payload
        session.step {
            // before the turn, not in it: a final response asked for while this one waits claims [responseStarted] and queues
            // behind it, so the frames go out in the order they were asked for (the lock is first in, first out)
            checkNotAnswered431()
            check(!responseStarted) { "the final response was already started" }
            headersTurn.withLock {
                writeHeaders(status, headers)
                try {
                    st.output.handOver()
                } catch (e: Throwable) {
                    throw session.map(e) // a client that stopped or reset the stream meanwhile: an Http3Exception, as from writeHeaders
                }
            }
        }
    }

    override suspend fun respond(
        status: Int,
        headers: Http3Headers,
        priority: StreamPriority?,
    ): Http3ResponseWriter =
        try {
            respondInternal(status, headers, priority)
        } catch (e: Throwable) {
            applicationDone() // the application was told: the request is over for it
            throw found(e)
        }

    /** [found] for a failure of [writer]'s: one of its content is the application's own. */
    suspend fun found(
        writer: ResponseWriterImpl,
        failure: Throwable,
    ): Throwable = if (writer.failedByItsContent(failure)) failure else found(failure)

    private suspend fun respondInternal(
        status: Int,
        headers: Http3Headers,
        priority: StreamPriority?,
    ): Http3ResponseWriter {
        require(status in 200..599) { "final status must be 200..599" }
        checkConnectionNotEnded() // a hint, as below
        if (responseStarted) { // a hint; the claim below is on the dispatcher
            checkNotAnswered431()
            throw IllegalStateException("response already started")
        }
        check(!finished) { "request is finished" }
        // a rejected field or a failed write never leaves the stream half-open: the response is abandoned, reset with
        // H3_REQUEST_CANCELLED (RFC 9114 section 4.1.1), and the exchange ends
        try {
            validateFields(status, headers)
        } catch (e: IllegalArgumentException) {
            withContext(session.dispatcher) { abandon() }
            throw e
        } // done() touches session state: on its dispatcher
        // a step of the session's: claiming the response, its HEADERS and its writer are one move for the request's state,
        // and the handler calling this can be cancelled at each suspension in between (the engine stops it when the client
        // abandons the request, its own timeout). Cut there, the response was claimed with no one left to finish or reset
        // it, and the engine's reset of an unanswered request skipped it. The handler's cancellation abandons the response
        // instead ([respondAbandoned])
        return session.step(abandoned = { respondAbandoned(it) }) {
            // claimed here, where the runtime's own 431 claims it ([claimResponseFor431]) and the body pump reads [tunnel]
            checkResponseOpen()
            responseStarted = true
            tunnel = method == "CONNECT" && status in 200..299
            // from the claim on, whatever fails abandons the response (RFC 9114 section 4.1.1), a CancellationException too:
            // this coroutine is the session's and is never cancelled, so one here is a failure like any other (a channel
            // closed with one), not a reason to leave the response claimed with neither FIN nor reset
            try {
                // an explicit priority wins; else the response's own `priority` field merged into the stream's current
                // schedule (RFC 9218 section 8: a parameter it leaves out keeps that value), as h2o does: the client's
                // signal, else the defaults (a field that fails to parse is no choice of the server's: RFC 8941 section
                // 4.2, "as if the field were not present")
                val field = headers.priorityFieldValue()
                (priority ?: field?.takeIf { PriorityField.isSignal(it) }?.let { PriorityField.merge(st.priority, it) })?.let {
                    serverPriority = it
                    st.priority = it
                }
                headersTurn.withLock {
                    writeHeaders(status, headers)
                    session.afterResponseHeadersForTest?.invoke(st)
                    try {
                        st.output.flush()
                    } catch (e: Throwable) {
                        // every write already handed the HEADERS frame to the transport: a client that stopped the stream once
                        // it had the response (one abandoning a rejected CONNECT) ends the body, which the writer reports, not
                        // the response
                        if (!stoppedByPeer(e)) throw session.map(e)
                    }
                }
                // HEAD, 204, 205 and 304 carry no content (RFC 9110 sections 9.3.2, 15.3.5, 15.3.6, 15.4.5): what the
                // application writes is dropped. A 205 to CONNECT opens a tunnel as any 2xx does (section 9.3.6)
                val discard = method == "HEAD" || status == 204 || status == 304 || (status == 205 && !tunnel)
                // the content must match its content-length (RFC 9114 section 4.1.2); a tunnel's says nothing about its bytes
                val declared =
                    if (discard || tunnel) {
                        null
                    } else {
                        headers["content-length"]?.let {
                            parseContentLength(it) ?: throw IllegalArgumentException("invalid content-length '$it'")
                        }
                    }
                session.responseWriterMadeForTest?.invoke(st)
                // last: nothing fails once the writer and its pump exist
                ResponseWriterImpl(session, st, this@ServerRequestImpl, discardBody = discard, declaredLength = declared, tunnel = tunnel)
            } catch (e: Throwable) {
                abandon()
                throw e
            }
        }
    }

    /**
     * The caller of [respond] was cancelled while its [step] had not started, was writing, or had just made the writer:
     * the response is abandoned after partial processing, RFC 9114 section 4.1.1 ("it SHOULD abort its response stream
     * with the error code H3_REQUEST_CANCELLED"), and the request ends. The reset fails a write the step still waits in,
     * which ends it through its own failure path; a step that starts only now finds the request finished; a writer it
     * made all the same has nobody to write or finish it, so its pump ends here. Session dispatcher only.
     */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class) // getCompleted of a step that completed
    private fun respondAbandoned(step: Deferred<ResponseWriterImpl>) {
        abandon()
        step.invokeOnCompletion { failure -> if (failure == null) step.getCompleted().sendSideReset() }
    }

    /** The client's STOP_SENDING behind a failed write. */
    private fun stoppedByPeer(e: Throwable): Boolean =
        (H3Session.transportCause(e) as? QuicException.StreamError.Stopped)?.initiator == Initiator.Peer

    /**
     * Response fields: no pseudo-headers, no connection-specific fields, and no `te` (a request-only field, RFC 9110 section
     * 10.1.4); no `content-length` in a 1xx or 204 (RFC 9110 section 8.6) nor in a 2xx to CONNECT (section 9.3.6), and none
     * but 0 in a 205 (section 15.3.6); no `capsule-protocol` outside 2xx (RFC 9297 section 3.4), and a 2xx to CONNECT that
     * enables the Capsule Protocol follows section 3.2.
     */
    private fun validateFields(
        status: Int,
        headers: Http3Headers,
    ) {
        for ((n, v) in headers.fields) {
            require(
                !n.startsWith(':') && FieldValidator.checkName(n) == null && FieldValidator.checkValue(v) == null &&
                    n !in FieldValidator.CONNECTION_SPECIFIC && n != "te",
            ) { "invalid response field '$n'" }
        }
        // RFC 9110 sections 2.2, 8.6: 1*DIGIT, several values only when identical (as we require of the peer)
        try {
            FieldValidator.checkContentLength(headers.fields)
        } catch (m: MalformedMessage) {
            throw IllegalArgumentException("invalid response: ${m.reason}")
        }
        if (status in 100..199 || status == 204 || (method == "CONNECT" && status in 200..299)) {
            require(
                headers["content-length"] == null,
            ) { "content-length in a $status response${if (method == "CONNECT") " to CONNECT" else ""}" }
        }
        if (status == 205) { // RFC 9110 section 15.3.6: "a server MUST NOT generate content in a 205 response"
            val length = headers["content-length"]
            require(length == null || parseContentLength(length) == 0L) { "content-length $length in a 205 response" }
        }
        // RFC 9297 section 3.4: "The Capsule-Protocol header field MUST NOT be used on HTTP responses with a status code that
        // is both different from 101 (Switching Protocols) and outside the 2xx (Successful) range" (HTTP/3 has no 101)
        require(
            headers[CapsuleRules.FIELD] == null || status in 200..299,
        ) { "capsule-protocol in a $status response (RFC 9297 section 3.4)" }
        // section 3.2: a message that uses the Capsule Protocol has no content-length, content-type or transfer-encoding, and
        // no 204, 205 or 206 status
        if (method == "CONNECT" && CapsuleRules.isEnabled(headers)) {
            CapsuleRules.violation(headers, status)?.let { throw IllegalArgumentException("invalid response: $it") }
        }
    }

    private suspend fun writeHeaders(
        status: Int,
        headers: Http3Headers,
    ) {
        validateFields(status, headers)
        val fields = PseudoHeaders.buildResponse(status, if (status >= 200) session.withOwnFields(headers) else headers)
        session.checkPeerFieldLimit(st.id, fields)
        try {
            session.writeHeadersFrame(st, fields, headers.neverIndexNames())
        } catch (
            e: CancellationException,
        ) {
            throw e
        } catch (e: Throwable) {
            throw session.map(e)
        }
    }

    /** The code the application reset the request with ([reset]); null: it did not. */
    @Volatile private var applicationsReset: Long? = null

    /**
     * An engine's handler is over, whether or not it ran: a request it never answered nor reset is reset with [code] here,
     * so it ends (STOP_SENDING and RESET_STREAM, [done]) also when its handler was cancelled before it started its work.
     * Any thread.
     */
    fun resetIfUnanswered(code: Long) {
        if (!responseStarted && applicationsReset == null) reset(code)
    }

    override fun reset(code: Long) {
        if (applicationsReset == null) applicationsReset = code
        st.stopSendingAndReset(code) // both directions, in one packet
        endBody(code)
        // on the session's dispatcher, in afterEnd: a launch into the session's scope after the connection ended never runs,
        // and the request stayed registered
        session.afterEnd.launch { done() }
        applicationDone()
    }
}

/**
 * How long a tunnel's FIN waits for the datagrams accepted before it. Datagrams have no share of their own behind more urgent
 * streams, so they may never get their turn, and the FIN, which has one (RFC 9218 section 10.1), would never go. Enough for a
 * slow path's round trips, and well under the 5 s in which the owners of a tunnel end its stream (`closeTimeout` of CONNECT-UDP),
 * after which they reset it.
 */
internal val DATAGRAMS_BEFORE_FIN: Duration = 2.seconds

/**
 * Copies what the application writes into DATA frames; [finish] adds trailers and FIN. With [discardBody] (a response
 * that has no content) the bytes are read and dropped, so the peer never sees DATA it must treat as malformed.
 */
internal class ResponseWriterImpl(
    private val session: H3Session,
    private val st: QuicStream,
    private val request: ServerRequestImpl?,
    private val discardBody: Boolean = false,
    /** The response's content-length: content that does not match it is never sent as a complete response. */
    private val declaredLength: Long? = null,
    /** The body of an established CONNECT tunnel (either side): only DATA follows the 2xx, never trailers. */
    private val tunnel: Boolean = false,
) : Http3ResponseWriter {
    private val channel = ByteChannel()

    // ended by the application with a cancellation (ktor's `use` under a cancelled call), the response is reset, never
    // finished with a FIN (KeptCauseWriteChannel)
    private val keptOutput = KeptCauseWriteChannel(channel, ::outputCancelled) { if (tunnel) session.quic.wakeDatagramSenders(st.id) }
    override val output: ByteWriteChannel get() = keptOutput
    private var finishing = false

    /** The pump is handing a piece to the stream, which waits for as long as the peer lets nothing go out. Session dispatcher only. */
    private var sending = false

    /** The application cancelled [output] while the pump was [sending]. Session dispatcher only. */
    private var cancelledWhileSending = false

    /**
     * The application cancelled [output]: the response is abandoned now (RFC 9114 section 4.1.1), also when the pump waits
     * for the peer. No effect once the pump's write failed: the pump then ended the exchange itself, or left a tunnel the
     * client stopped its other direction.
     */
    private fun outputCancelled() {
        if (channel.closedCause == null) return // it ended in order before
        session.scope.launch {
            if (!sending || channel.closedCause is SendSideReset) return@launch // the pump meets it, or the owner reset the stream
            cancelledWhileSending = true
            request?.abandon() ?: runCatching { st.reset(Http3ErrorCode.REQUEST_CANCELLED) }
        }
    }

    /**
     * The bytes of [output] the pump has handed to the QUIC stream so far, each piece counted once the stream's own
     * buffer handed it to the connection's send buffer ([handOver]), also when the stream ends right after that: what a
     * reset can still discard is no longer queued in front of the transport ([io.kuicksilver.http3.contentHandedToTransport]).
     */
    internal val handedToTransport: Long get() = handed.value

    /** [handedToTransport] as it moves: a wait for a count ([awaitAcknowledged]) needs no polling. */
    private val handed = MutableStateFlow(0L)

    /**
     * Returns once the first [bytes] written to [output] were acknowledged by the peer. The pump first has to hand them
     * to the QUIC stream ([handedToTransport]). Then the connection's send buffer has to release everything the stream
     * had taken by then ([QuicStream.sendReleased] reaching [io.kuicksilver.quic.sentToConnection]). A stream that does not track
     * the second step (another QUIC implementation) returns once they were handed. Waits for good when that never happens,
     * for example when the pump abandoned the response or the peer gives no credit: the caller bounds the wait.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    internal suspend fun awaitAcknowledged(bytes: Long) {
        handed.first { it >= bytes }
        val target = st.sentToConnection() ?: return
        val released = st.sendReleased ?: return
        released.first { it >= target }
    }

    /**
     * After [output] was closed, waits for the pump to write what it still holds, and throws why it could not hand the
     * first [bytes] to the transport (the peer's stop, the stream's reset, the connection's end). A failure after them (a
     * stop that met only the FIN) lost nothing of the content and is not thrown.
     */
    internal suspend fun awaitContentWritten(bytes: Long) {
        pump.join()
        if (handed.value < bytes) throw abandoned ?: session.connectionError()
    }

    /**
     * Returns once the FIN of [output], closed by its writer, was sent for the first time, so every byte before it too: from
     * then on nothing of the stream waits for the peer's flow-control credit. Throws why when it will not be sent (a reset, the
     * peer's STOP_SENDING, the end of the connection). Waits for good while the peer gives no credit: the caller bounds it.
     * To call once the content is with the transport ([awaitContentWritten]): a stop that came after the last byte of it was
     * sent, and met only the FIN, is no failure.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    internal suspend fun awaitFinSent() {
        pump.join()
        abandoned?.let {
            // the peer's stop: what was sent before it decides, below; a stream that does not tell took all the content
            if (H3Session.transportCause(st.output.closedCause ?: it) !is QuicException.StreamError.Stopped) throw it
            if (st.sentToConnection() == null) return
        }
        val size =
            try {
                st.sentFinalSize?.await() ?: return // a stream that does not tell: its output's close has returned
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                throw session.map(e)
            }
        // a reset fixes the size too, ours at any time or the one that answers a stop; a stop after all was sent is no failure
        val cause = st.output.closedCause ?: return
        val allSent = size == (st.sentToConnection() ?: size)
        if (!allSent || H3Session.transportCause(cause) is QuicException.StreamError.Reset) throw session.map(cause)
    }

    /** The pump ended the stream itself, with all of the content: [finish] has nothing left to do but trailers. */
    @Volatile private var ended = false

    /** [finish] ended the stream, with all of the content and the trailers. */
    @Volatile private var finSent = false

    /** Why the pump abandoned the response (set before it ends): [finish] reports it, also once the channel was closed. */
    @Volatile private var abandoned: Throwable? = null

    /**
     * What failed [output] when that was the client's leaving, for which the engine's handler was cancelled first
     * ([ServerRequestImpl.cancelledForClient]); null otherwise.
     */
    @Volatile
    internal var clientLeft: Throwable? = null
        private set

    /** [failure] is what the pump abandoned the response for, and it came of the content: its source, its length. */
    internal fun failedByItsContent(failure: Throwable): Boolean = failure === abandoned && clientLeft == null

    /** The content did not match [declaredLength]: set before the response is abandoned for it (`contentLengthFailure`). */
    @Volatile
    internal var mismatch: ContentLengthMismatch? = null
        private set

    private fun mismatch(
        declared: Long,
        actual: Long,
        more: Boolean,
    ): ContentLengthMismatch = ContentLengthMismatch(declared, actual, more).also { mismatch = it }

    /** The cause the channel is cancelled with once the stream's owner reset its send side ([sendSideReset]). */
    private class SendSideReset : kotlinx.io.IOException("the stream's send side was reset")

    /**
     * The stream's owner reset its send side (`Http3Stream.reset`): the pump stops waiting for content that can no longer
     * go out, so the exchange ends; it sends no reset of its own, which would carry another code (RFC 9000 section 19.4:
     * the error code cannot change). A tunnel whose session ended with a reset (WebTransport's failed or flow-control end)
     * left the pump waiting until the connection closed, and its exchange, with the connection's session slot, held.
     */
    internal fun sendSideReset() {
        channel.cancel(SendSideReset())
    }

    /**
     * A tunnel's FIN goes behind the datagrams accepted before it: "HTTP Datagrams MUST NOT be sent unless the corresponding
     * stream's send side is open" (RFC 9297 section 2.1), so ahead of them it would drop them. They are few (the send queue's
     * bound) and no more are accepted once [output] is closed; a reset, the peer's stop and the connection's end drop them,
     * and so does [DATAGRAMS_BEFORE_FIN]. [finish] has none to wait for: a tunnel that sends datagrams has no other owner than
     * its [Http3StreamImpl], which ends it by [output].
     */
    private suspend fun datagramsBeforeFin() {
        if (tunnel) session.quic.awaitDatagramsLeft(st.id, DATAGRAMS_BEFORE_FIN)
    }

    internal val pump: Job =
        session.scope.launch {
            val buf = ByteArray(CHUNK)
            var sent = 0L
            try {
                while (true) {
                    val n = applicationSide { channel.readAvailable(buf, 0, buf.size) }
                    if (n < 0) break
                    if (n > 0 && !discardBody) {
                        // RFC 9114 section 4.1.2: content beyond its content-length makes the response malformed; the piece
                        // that would cross it is not sent, and the response is abandoned (below)
                        if (declaredLength != null &&
                            sent + n > declaredLength
                        ) {
                            throw mismatch(declaredLength, sent + n, more = true)
                        }
                        sending = true
                        try {
                            st.output.writeFrame(FrameType.DATA, buf, 0, n)
                            session.qlog { it.frameCreated(st.id, FrameType.DATA, n.toLong(), H3Qlog.DATA) }
                            st.output.handOver()
                        } finally {
                            sending = false // a write that failed settles below what else ends: a later cancel changes nothing
                        }
                        sent += n
                        handed.value = sent
                    }
                }
                session.atResponseContentEndForTest?.invoke(st)
                channel.closedCause?.let { throw ApplicationSideFailure(it) }
                if (declaredLength != null && sent != declaredLength) throw mismatch(declaredLength, sent, more = false)
                if (!finishing) {
                    datagramsBeforeFin()
                    request?.finalFlushStarting()
                    try {
                        st.output.flushAndClose()
                        ended = true
                        session.afterResponseFinForTest?.invoke(st)
                        request?.responseComplete()
                    } catch (e: CancellationException) {
                        // the connection ended as the close returned, often by the client that has it all: the FIN is out, and
                        // the response as complete as without it ([finishStream] has the same)
                        if (st.finWritten) {
                            ended = true
                            request?.responseComplete()
                        }
                        throw e
                    } finally {
                        request?.finalFlushSettled()
                    }
                    request?.applicationDone()
                }
            } catch (thrown: Throwable) {
                // the stream's own failure is then what [outputCancelled] did to it
                val cancelled = if (cancelledWhileSending && isActive) channel.closedCause else null
                val ofApplication = thrown is ApplicationSideFailure || cancelled != null
                val e = cancelled ?: if (thrown is ApplicationSideFailure) thrown.failure else thrown
                // the pump itself was cancelled (the connection is gone): nothing more goes out
                if (e is CancellationException && !isActive) throw e
                // the application's content failed mid-body, a channel cancelled with a CancellationException included: the
                // response is abandoned after partial processing, "it SHOULD abort its response stream with the error code
                // H3_REQUEST_CANCELLED" (RFC 9114 section 4.1.1); never left without a FIN or a reset
                val contentFailed = ofApplication || H3Session.transportCause(e) == null
                // before the application can meet the failure, and before the abandon below ends the stream with a cause of ours
                val left = !contentFailed && request?.cancelledForClient() == true
                when {
                    // the stream's owner reset the sending half with a code of its own, and ends the other half itself
                    channel.closedCause is SendSideReset -> {}

                    // the request's other direction ends too: the client is not left uploading to an exchange that is over.
                    // Not a tunnel the client stopped: its other direction goes on to its own end
                    request != null && (contentFailed || !tunnel) -> {
                        request.abandon()
                    }

                    contentFailed -> {
                        runCatching { st.reset(Http3ErrorCode.REQUEST_CANCELLED) }
                    }
                }
                val failure = if (ofApplication) ownFailure(e, "the content's source") else session.map(e)
                if (left) clientLeft = failure
                abandoned = failure
                channel.cancel(keptCause(failure))
                request?.done()
                request?.applicationDone()
            }
        }

    init {
        // cancelled with the connection, before it ran or while it waited: the application's writes fail, never hang
        session.onCancelled(pump) { e ->
            if (request?.cancelledForClient() == true) clientLeft = e
            channel.cancel(keptCause(e))
        }
        // and the request ends with it: a handler whose write then failed may never call finish, and nothing else would
        // take it out of the session's maps. done() runs on the session's dispatcher; its scope is gone, afterEnd is not
        if (request != null) {
            pump.invokeOnCompletion { e ->
                if (e == null) return@invokeOnCompletion
                // no effect on a connection that is gone (its stream credit no longer matters): kept so that every end of
                // the request also ends it for the application, as the pump's own failure path does
                request.applicationDone()
                session.afterEnd.launch { request.done() }
            }
        }
    }

    override suspend fun finish(trailers: Http3Headers?) {
        // RFC 9114 section 4.4: "Once the CONNECT method has completed, only DATA frames are permitted to be sent on the
        // stream": trailers (a HEADERS frame) are refused before anything changes, and the tunnel can still end with a FIN
        require(trailers == null || !tunnel) { "trailers on a CONNECT tunnel: only DATA follows its 2xx (RFC 9114 section 4.4)" }
        try {
            finishInternal(trailers)
        } catch (e: Throwable) {
            throw request?.found(this, e) ?: e
        } finally {
            request?.applicationDone() // finished, or failed and told the application so
        }
    }

    private suspend fun finishInternal(trailers: Http3Headers?) {
        finishing = true
        // the pump leaves the stream's end to this call from here: a caller cancelled before the FIN went out abandons the
        // response, or the stream would be left without FIN or reset and the request registered for good
        try {
            finishStream(trailers)
        } catch (e: CancellationException) {
            if (!finSent && !ended) abandonCancelledFinish(e)
            throw e
        }
    }

    /**
     * The application's write was cancelled: the response is abandoned at once ([abandonCancelledFinish]), also while the pump
     * waits for the client to take what it holds; without effect on one that went out whole.
     */
    internal suspend fun giveUp(e: CancellationException) {
        finishing = true
        if (!finSent && !ended) abandonCancelledFinish(e)
    }

    /**
     * [finish]'s caller was cancelled before the FIN went out: the response is abandoned after partial processing, "it
     * SHOULD abort its response stream with the error code H3_REQUEST_CANCELLED" (RFC 9114 section 4.1.1), and the
     * exchange ends. Runs to its end whatever the caller's state. On a server tunnel this aborts both directions (reset and
     * STOP_SENDING), as an abrupt end of a tunnel does (RFC 9114 section 4.4), unlike the client's tunnel writer, which has
     * no request here and resets only its send half.
     */
    private suspend fun abandonCancelledFinish(e: CancellationException) {
        withContext(NonCancellable + session.dispatcher) {
            // the response went out whole as this came: whoever closed the stream has yet to run again, and marks it
            // complete, or meets the transport's refusal and ends the exchange itself
            if (finSent || ended || st.finWritten) return@withContext
            channel.cancel(keptCause(e)) // a pump still waiting for content ends too
            request?.abandon() ?: runCatching { st.reset(Http3ErrorCode.REQUEST_CANCELLED) }
        }
    }

    private suspend fun finishStream(trailers: Http3Headers?) {
        channel.flushAndClose()
        pump.join()
        // [output] was closed before this call, and the pump sent it all and the FIN: what ends the connection from then on
        // is no failure of the response
        if (ended && trailers == null) return
        abandoned?.let { throw it }
        channel.closedCause?.let { throw session.map(it) }
        withContext(session.dispatcher) {
            if (trailers != null) {
                // checked before anything is closed: refused trailers reset the stream instead of leaving it without FIN
                val refused =
                    try {
                        PseudoHeaders.requireValidTrailers(trailers.fields)
                        session.checkPeerFieldLimit(st.id, trailers.fields)
                        null
                    } catch (e: IllegalArgumentException) {
                        e
                    } catch (e: Http3Exception.FieldSectionTooLarge) {
                        e
                    }
                if (refused != null) {
                    // abandoned after partial processing
                    request?.abandon() ?: runCatching { st.reset(Http3ErrorCode.REQUEST_CANCELLED) }
                    throw refused
                }
            }
            // a caller cancelled before the FIN went out is abandoned ([abandonCancelledFinish]): its response is never marked
            // complete first, so neither respondedInFull nor a STOP_SENDING with H3_NO_ERROR comes ahead of the reset
            try {
                try {
                    if (trailers != null) {
                        session.writeHeadersFrame(st, trailers.fields, trailers.neverIndexNames())
                    }
                    session.beforeResponseFinForTest?.invoke(st)
                    request?.finalFlushStarting()
                    st.output.flushAndClose()
                    finSent = true
                } catch (
                    e: CancellationException,
                ) {
                    // cancelled as the close returned: the FIN is out, and the response as complete as without it, also
                    // when the client stopped the stream, or the connection ended, before this ran
                    if (st.finWritten) {
                        finSent = true
                        request?.responseComplete()
                    }
                    throw e
                } catch (e: Throwable) {
                    // the FIN did not go out (the client stopped or reset the stream, the connection is gone, the trailers
                    // could not be written): the response is over and not complete. Marked complete, a client's stop or reset
                    // of it would count as free and never be told to the handler
                    request?.responseFailed()
                    throw session.map(e)
                }
                session.afterResponseFinForTest?.invoke(st)
                request?.responseComplete()
            } finally {
                request?.finalFlushSettled()
            }
        }
    }
}

/**
 * Content that does not match its content-length (RFC 9114 section 4.1.2): the message would be malformed, so it is
 * abandoned (reset with H3_REQUEST_CANCELLED, section 4.1.1) instead of being sent as if complete.
 */
internal class ContentLengthMismatch(
    declared: Long,
    actual: Long,
    more: Boolean,
) : kotlinx.io.IOException(
        if (more) {
            "more content than its content-length $declared (RFC 9114 section 4.1.2); the stream was reset"
        } else {
            "$actual bytes of content, content-length $declared (RFC 9114 section 4.1.2); the stream was reset"
        },
    )
