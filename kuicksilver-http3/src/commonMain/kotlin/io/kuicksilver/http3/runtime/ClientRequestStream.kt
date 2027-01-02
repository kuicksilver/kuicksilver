// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class, io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ClosedWriteChannelException
import io.ktor.utils.io.cancel
import io.ktor.utils.io.readAvailable
import io.kuicksilver.http3.Http3EarlyDataPolicy
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3Request
import io.kuicksilver.http3.Http3Response
import io.kuicksilver.http3.Http3Stream
import io.kuicksilver.http3.frame.ControlFrames
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.frame.H3ProtocolError
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.message.CapsuleRules
import io.kuicksilver.http3.message.MalformedMessage
import io.kuicksilver.http3.message.PriorityField
import io.kuicksilver.http3.message.PseudoHeaders
import io.kuicksilver.http3.message.priorityFieldValue
import io.kuicksilver.http3.qpack.QpackError
import io.kuicksilver.io.keptCause
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.TimeoutKind
import io.kuicksilver.quic.awaitReceivedAll
import io.kuicksilver.quic.markTunnel
import io.kuicksilver.quic.readAhead
import io.kuicksilver.quic.receivedAll
import io.kuicksilver.quic.runtime.abandonUnlessSent
import io.kuicksilver.quic.runtime.stopSendingAndDrain
import io.kuicksilver.quic.runtime.stopSendingAndReset
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.coroutines.ContinuationInterceptor
import kotlin.time.Duration

/**
 * Extended CONNECT (RFC 9220 section 3): waits for the peer's SETTINGS, then a request whose stream stays open both ways.
 * With [keep], the stream is handed to it on the session's dispatcher as soon as it exists, and is then the caller's: a
 * cancellation that lands as this returns (a deadline of the caller's) no longer resets it, the caller uses or ends it.
 */
internal suspend fun H3Session.connect(
    r: Http3Request,
    protocol: String,
    ended: CompletableDeferred<Unit>? = null,
    keep: (suspend (Http3Stream) -> Unit)? = null,
): Http3Stream {
    val caller = callerDispatcher()
    var made: Http3Stream? = null // as in requestOnce: a stream set up for a caller cancelled at the return is closed
    try {
        return connectOnDispatcher(r, protocol, caller, ended) {
            made = it
            keep?.invoke(it)
        }
    } catch (e: CancellationException) {
        if (keep == null) {
            made?.let {
                it.reset(Http3ErrorCode.REQUEST_CANCELLED)
                it.stopSending(Http3ErrorCode.REQUEST_CANCELLED)
            }
        }
        throw e
    }
}

private suspend fun H3Session.connectOnDispatcher(
    r: Http3Request,
    protocol: String,
    caller: ContinuationInterceptor,
    ended: CompletableDeferred<Unit>?,
    made: suspend (Http3Stream) -> Unit,
): Http3Stream =
    withContext(dispatcher) {
        val ps = awaitPeerSettingsBeforeConnect("Extended CONNECT")
        if (!ps.enableConnectProtocol) throw Http3Exception.Settings("the peer did not send SETTINGS_ENABLE_CONNECT_PROTOCOL")
        val req =
            http3Request("CONNECT", r.authority, r.path) {
                scheme = r.scheme
                headers = r.headers
                priority = r.priority
                this.protocol = protocol
                onInformational = r.onInformational
            }
        val resp = request(req, keepOpen = true, caller = caller) as ResponseImpl

        fun abandon(
            code: Long,
            failure: Throwable,
        ): Nothing {
            resp.cancel(code)
            datagrams.end(resp.streamId)
            clientRequestsWithoutDatagrams.remove(resp.streamId)
            exchangeEnded()
            throw failure
        }
        if (resp.status !in 200..299) {
            abandon(Http3ErrorCode.REQUEST_CANCELLED, Http3Exception.ConnectRejected(resp.status, resp.headers, resp.receivedStatus))
        }
        // RFC 9297 section 3.2: a 2xx that enables the Capsule Protocol and breaks its rules is malformed, a stream error
        // H3_MESSAGE_ERROR (RFC 9114 section 4.1.2), found before the tunnel is handed out
        if (CapsuleRules.isEnabled(resp.headers)) {
            CapsuleRules.violation(resp.headers, resp.status)?.let {
                abandon(Http3ErrorCode.MESSAGE_ERROR, Http3Exception.MessageError(resp.streamId, it))
            }
        }
        val writer = ResponseWriterImpl(this@connectOnDispatcher, resp.stream, null, tunnel = true)
        scope.launch {
            try {
                resp.pump.join()
                writer.pump.join()
            } finally {
                datagrams.end(resp.streamId)
                clientRequestsWithoutDatagrams.remove(resp.streamId)
                exchangeEnded()
                ended?.complete(Unit) // both directions of the tunnel are over (a WebTransport session ends here)
            }
        }
        // the datagram registration goes when the receive side ended (later datagrams are dropped, RFC 9297 section 2.1), or at a reset
        scope.launch {
            resp.pump.join()
            datagrams.unregister(resp.streamId)
        }
        Http3StreamImpl(
            this@connectOnDispatcher,
            resp.stream,
            resp.body,
            writer,
            resp.datagramInbox ?: DatagramInbox.closed(),
            resp.headers,
            status = resp.status,
            localHeaders = r.headers,
            isClient = true,
            onReset = { scope.launch { datagrams.end(resp.streamId) } },
            endInput = { resp.endBody(it) },
            datagramsAllowed = resp.datagramInbox != null,
        ).also { made(it) }
    }

/**
 * The dispatcher of the coroutine calling into the session: user callbacks ([Http3Request.onInformational],
 * [Http3Request.trailers]) run there, so a slow callback never stalls the connection's single-threaded dispatcher.
 */
private suspend fun callerDispatcher(): ContinuationInterceptor = currentCoroutineContext()[ContinuationInterceptor] ?: Dispatchers.Default

/**
 * RFC 8470 and ADR-0015: before the handshake completed only a request that opted in, with a safe method and no body,
 * goes out (in 0-RTT); every other one waits. A 425 to a request that went early is repeated once after the handshake. So
 * is one whose stream the server's rejection of 0-RTT reset (RFC 9001 section 4.6.2: nothing of it reached the server, and
 * a safe method may be repeated, RFC 9110 section 9.2.2).
 */
internal suspend fun H3Session.request(
    r: Http3Request,
    keepOpen: Boolean = false,
    caller: ContinuationInterceptor? = null,
    onStream: ((QuicStream) -> Unit)? = null,
): Http3Response =
    try {
        requestRepeating(r, keepOpen, caller, onStream)
    } catch (e: Throwable) {
        // the request failed for good (a 0-RTT rejection was already repeated): an application writing its body is released,
        // whether a sender ever read the body or not (a connection that ended, a request refused as malformed, a caller
        // that gave up while the request waited for stream credit). Not one refused before anything of it left: its body
        // was never read, RequestNotProcessed.neverSent promises it can be sent again, and the Ktor engine does so (on a
        // new connection, or over HTTP/1.1)
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        if (!(e is Http3Exception.RequestNotProcessed && e.neverSent)) releaseBody(r.body) { it.releaseWith(e) }
        throw e
    }

/**
 * Ends a request body whose request failed with [e]: its writer's next write fails with [e] (as ktor-io reports a cancel
 * cause: [e] itself or a copy of it, possibly as the cause of a ClosedWriteChannelException), the failure its caller got.
 * One exception: ktor-io drops a cause that is a ClosedWriteChannelException (its copy is null), the failure of a write
 * to the request stream the transport ended, and a writer would learn nothing; the transport's exception under it goes instead.
 */
internal fun ByteReadChannel.releaseWith(e: Throwable) {
    cancel(if (e is ClosedWriteChannelException) H3Session.transportCause(e) ?: e else e)
}

private suspend fun H3Session.requestRepeating(
    r: Http3Request,
    keepOpen: Boolean,
    caller: ContinuationInterceptor?,
    onStream: ((QuicStream) -> Unit)?,
): Http3Response {
    val mayGoEarly =
        testSendUnsafeEarly || (r.allowEarlyData && !keepOpen && r.body == null && r.method in Http3EarlyDataPolicy.SAFE_METHODS)
    if (!mayGoEarly) quic.awaitHandshake()
    val early = !quic.isHandshakeComplete
    val first =
        try {
            requestOnce(r, keepOpen, caller, onStream)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            if (!early || H3Session.transportCause(e) !is QuicException.StreamError.EarlyDataRejected) throw e
            quic.awaitHandshake()
            // on the session's dispatcher, before anything of the request sent again is read
            noteRejectedZeroRtt()
            withContext(dispatcher) { earlyRejectedRetries++ }
            return requestOnce(r, keepOpen, caller, onStream)
        }
    if (!early || first.status != 425) return first
    runCatching { first.body.cancel() }
    quic.awaitHandshake()
    withContext(dispatcher) { early425Retries++ }
    return requestOnce(r, keepOpen, caller, onStream)
}

private suspend fun H3Session.requestOnce(
    r: Http3Request,
    keepOpen: Boolean,
    caller: ContinuationInterceptor?,
    onStream: ((QuicStream) -> Unit)?,
): Http3Response {
    val callbacks = caller ?: callerDispatcher()
    // set on the dispatcher once the exchange exists: a caller cancelled as withContext returns (its result is then
    // dropped) must not leave the stream open, holding flow-control credit until the connection ends
    var made: Http3Response? = null
    try {
        return requestOnDispatcher(r, keepOpen, callbacks, onStream) { made = it }
    } catch (e: CancellationException) {
        made?.cancel(Http3ErrorCode.REQUEST_CANCELLED)
        throw e
    }
}

private suspend fun H3Session.requestOnDispatcher(
    r: Http3Request,
    keepOpen: Boolean,
    callbacks: ContinuationInterceptor,
    onStream: ((QuicStream) -> Unit)?,
    made: (Http3Response) -> Unit,
): Http3Response =
    withContext(dispatcher) {
        // first: after a GOAWAY the client closes an idle connection itself, and a request then was still never sent
        if (goAwayReceived.value != null) throw Http3Exception.RequestNotProcessed.peerGoAway()
        // an Extended CONNECT (RFC 9220 section 3) on a connection that ended: none of it went out, another connection may
        // carry it. Any other request says so when nobody had noticed the end ([endedUnnoticed]: the first request after it is
        // told while it asks for its stream below, those behind it here); else the end is the connection's error, which the
        // callers judge
        if (closed.isCompleted) {
            val e = connectionError()
            throw when {
                r.protocol != null -> connectNotSent("Extended CONNECT", e)
                e.endedUnnoticed() -> Http3Exception.RequestNotProcessed.connectionGone(e)
                else -> e
            }
        }
        // this client sent GOAWAY and issues no new requests: one handed this connection just before is provably unsent
        if (goAwaySentId != null) throw Http3Exception.RequestNotProcessed.ownGoAway()
        // before a stream is opened: a refused section costs no stream credit (the id is not known yet: -1)
        val fields = PseudoHeaders.buildRequest(r)
        // RFC 9220 section 3 (RFC 8441 section 4): `:protocol` only once the server enabled Extended CONNECT in its SETTINGS
        val connectProtocolEnabled = r.protocol != null && awaitPeerSettingsBeforeConnect("Extended CONNECT").enableConnectProtocol
        PseudoHeaders.requireValidRequest(fields, connectProtocolEnabled)
        // RFC 9114 section 4.4: "Once the CONNECT method has completed, only DATA frames are permitted to be sent on the
        // stream", and a CONNECT has no content of its own: it carries no trailers
        require(r.trailers == null || r.method != "CONNECT") { "invalid request: trailers on a CONNECT (RFC 9114 section 4.4)" }
        // RFC 9297 section 3.2: a CONNECT that enables the Capsule Protocol has no content-length, content-type or
        // transfer-encoding
        if (r.method == "CONNECT" && CapsuleRules.isEnabled(r.headers)) {
            CapsuleRules.violation(r.headers, null)?.let { throw IllegalArgumentException("invalid request: $it") }
        }
        // RFC 9114 section 4.1.2: a request without content cannot match a non-zero content-length (sendBody holds a body to it)
        if (r.body == null && r.method != "CONNECT") {
            val declared = r.headers["content-length"]?.let(::parseContentLength)
            require(declared == null || declared == 0L) { "invalid request: content-length $declared without a body" }
        }
        val known = peerSettings.value
        checkPeerFieldLimit(-1, fields)
        val st =
            try {
                openUnlessGoAway(localPriority(r)) ?: throw unsentAfterGoAway()!!
            } catch (e: QuicException) {
                // a GOAWAY that arrived while the request waited for stream credit: it was never sent, and the client
                // that closed the idle connection after that GOAWAY must say so, not report the close (RFC 9114 section 5.2)
                unsentAfterGoAway()?.let { throw it }
                // the connection was over before this request asked for its stream, and nobody had noticed (the device slept
                // past the idle timeout; the server dropped it and answers with a reset): nothing of the request left
                if (e.endedUnnoticed()) throw Http3Exception.RequestNotProcessed.connectionGone(e)
                throw map(e)
            }
        // RFC 9114 section 5.2: "Endpoints MUST NOT initiate new requests or promise new pushes on the connection after
        // receipt of a GOAWAY frame from the peer": a request that waited for stream credit meanwhile is not sent on the
        // stream it got, whatever the GOAWAY's id (and not after our own GOAWAY either)
        unsentAfterGoAway()?.let {
            // both directions: a server that never saw a request has nothing to answer, and the stream must end both ways
            // (in one packet, as every abort of a request)
            st.stopSendingAndReset(Http3ErrorCode.REQUEST_CANCELLED)
            throw it
        }
        // the peer's SETTINGS arrived while the request waited for its stream: nothing of it left yet, and what goes out now
        // keeps to them (RFC 9114 section 4.2.2)
        if (peerSettings.value !== known) {
            try {
                checkPeerFieldLimit(st.id, fields)
            } catch (e: Http3Exception.FieldSectionTooLarge) {
                st.stopSendingAndReset(Http3ErrorCode.REQUEST_CANCELLED)
                throw e
            }
        }
        // a CONNECT carries a tunnel: some of its data goes out even behind more urgent streams (RFC 9218 section 10.1)
        if (r.method == "CONNECT") st.markTunnel()
        clientStreams[st.id] = st
        onStream?.invoke(st)
        val semantics = hasDatagramSemantics(r.method, r.protocol)
        if (!semantics) clientRequestsWithoutDatagrams[st.id] = H3Session.ClientRequest(st)
        exchangeOpened()
        val dgrams = if (keepOpen && semantics) datagrams.register(st.id) else null
        try {
            exchange(st, r, keepOpen, callbacks).also {
                it.datagramInbox = dgrams
                clientRequestsWithoutDatagrams[st.id]?.response = it
                // a tunnel ends when both directions did: connect() reports it; a request when its body is out and its response in
                if (!keepOpen) {
                    it.whenSettled {
                        clientRequestsWithoutDatagrams.remove(st.id)
                        exchangeEnded()
                    }
                }
                made(it)
                afterRequestForTest?.invoke()
            }
        } catch (e: Throwable) {
            exchangeEnded()
            clientRequestsWithoutDatagrams.remove(st.id)
            if (dgrams != null) datagrams.end(st.id)
            // a GOAWAY that did not cover this stream aborted it: the server never processed it (RFC 9114 section 5.2)
            if (st.id in rejectedByGoAway && e !is CancellationException) throw Http3Exception.RequestNotProcessed(true)
            throw e
        } finally {
            clientStreams.remove(st.id)
            rejectedByGoAway.remove(st.id)
        }
    }

/**
 * Opens the request's stream, or null when a GOAWAY is received or sent while it waits for stream credit: such a request
 * fails with RequestNotProcessed without opening a stream at all, so a client with many queued requests neither opens
 * and resets a stream for each (each reset would spend one of the server's reset tokens and could turn a graceful
 * shutdown into H3_EXCESSIVE_LOAD) nor sends any of them (RFC 9114 section 5.2). A stream the transport handed over
 * just as the GOAWAY won is ended in both directions.
 */
@OptIn(ExperimentalCoroutinesApi::class)
private suspend fun H3Session.openUnlessGoAway(priority: io.kuicksilver.quic.StreamPriority): QuicStream? {
    // the open, kept outside the scope: a cancellation that reaches the scope before it ends (as it returns the stream, or
    // during the select) makes coroutineScope throw instead of handing the stream over; coroutineScope throws only once
    // every child has ended, so the open is settled when the catch looks at it
    var opening: kotlinx.coroutines.Deferred<QuicStream>? = null
    var settled = false // the stream a GOAWAY beat was ended below already
    try {
        return kotlinx.coroutines.coroutineScope {
            val open = async { quic.openBidi(priority) }.also { opening = it }
            val won =
                kotlinx.coroutines.selects.select<QuicStream?> {
                    open.onAwait { it }
                    goAwaySeen.onAwait { null }
                }
            if (won != null) {
                requestStreamOpenedForTest?.invoke(won)
                return@coroutineScope won
            }
            open.cancel()
            val late = runCatching { open.await() }.getOrNull()
            settled = true
            late?.let {
                it.reset(Http3ErrorCode.REQUEST_CANCELLED)
                it.stopSending(Http3ErrorCode.REQUEST_CANCELLED)
            }
            null
        }
    } catch (e: Throwable) {
        val o = opening
        if (!settled && o != null && o.isCompleted) {
            runCatching { o.getCompleted() }.getOrNull()?.let {
                it.reset(Http3ErrorCode.REQUEST_CANCELLED)
                it.stopSending(Http3ErrorCode.REQUEST_CANCELLED)
            }
        }
        throw e
    }
}

/**
 * Whether the connection ended with nothing said about it: idle past its timeout, "silently closed and its state is
 * discarded" (RFC 9000 section 10.1), or gone at the server, whose Stateless Reset says no more than that (section 10.3).
 */
private fun Throwable.endedUnnoticed(): Boolean =
    (this is QuicException.ConnectionLost.Timeout && kind == TimeoutKind.Idle) || this is QuicException.ConnectionLost.StatelessReset

/** A request that has not opened its stream yet when a GOAWAY was received or sent: never sent (RFC 9114 section 5.2). */
private fun H3Session.unsentAfterGoAway(): Http3Exception.RequestNotProcessed? =
    when {
        goAwayReceived.value != null -> Http3Exception.RequestNotProcessed.peerGoAway()
        goAwaySentId != null -> Http3Exception.RequestNotProcessed.ownGoAway()
        else -> null
    }

private suspend fun H3Session.exchange(
    st: QuicStream,
    r: Http3Request,
    keepOpen: Boolean,
    callbacks: ContinuationInterceptor,
): ResponseImpl {
    var sender: Job? = null
    // a request the sender had to abandon (trailers above the peer's limit, a body source or trailers callback that
    // failed): that failure is the exchange's result
    val sendFailure = CompletableDeferred<Unit>()
    // the response head was handed to the caller: from then on the response is the caller's, whatever the sender meets
    var responseReturned = false
    try {
        try {
            writeHeadersFrame(st, PseudoHeaders.buildRequest(r), r.headers.neverIndexNames())
            afterRequestHeadersForTest?.invoke(st)
            if (keepOpen) {
                st.output.flush() // Extended CONNECT: the stream carries data both ways after the response
            } else if (r.body == null && r.trailers == null) {
                st.output.flushAndClose()
            } else {
                st.output.flush()
                sender =
                    scope.launch { sendBody(st, r, callbacks, sendFailure) { responseReturned } }.also { j ->
                        // the application writing the request body is released, whether the sender started or not
                        onCancelled(j) { e -> releaseBody(r.body) { it.cancel(keptCause(e)) } }
                    }
            }
        } catch (e: Throwable) {
            // a server that answered without the rest of the request may stop it before our FIN left (with H3_NO_ERROR, or
            // abruptly with another code): the upload ends, and the response, when one comes, still counts (RFC 9114 section
            // 4.1: clients MUST NOT discard complete responses because their request was terminated abruptly)
            val stop = stoppedByPeer(e) ?: throw e // released by request(), which ends the body of a failed request
            if (sender == null) releaseBody(r.body) { it.cancel(stop) } // the application writing the request body is released
        }
        val frames =
            RequestFrames(
                st.input,
                isServerSide = false,
                maxHeadersFrame = maxHeadersFrame,
                onUseless = { glitch(it) },
                onBuffered = { bufferedHeaderBytes += it },
                webTransport = settings.webTransport,
                wtMisplacedCode = { wtMisplacedSignalCode() },
                // RFC 9204 section 2.2.1: a blocked section stays unread, in the stream's flow-control window
                beforeFieldSection = { ric -> qpack.awaitInserts(st.id, ric) { insertsWatch(st) } },
                // a response head is taken from the window only once the connection's header budget granted it (RFC 9114
                // section 10.5), and each field section must arrive within maxHeaderBlockTime of its frame header: a
                // server that trickles its heads holds neither memory nor the request forever
                limitReadAhead = { st.readAhead = it },
                budget = headerBudget,
                budgetWatch = { budgetWatch(st) },
                sectionDeadline = settings.maxHeaderBlockTime,
                streamId = st.id,
                qlog = qlog,
            )
        var interimBytes = 0L
        while (true) {
            when (val f = frames.next()) {
                // no :status: a malformed response (RFC 9114 section 4.1.2); H3_REQUEST_INCOMPLETE names an incomplete request
                RequestFrame.End -> {
                    throw malformed(st.id, MalformedMessage("stream ended without a response"))
                }

                is RequestFrame.Data -> {
                    throw H3ProtocolError(Http3ErrorCode.FRAME_UNEXPECTED, "DATA before the response HEADERS on stream ${st.id}")
                }

                is RequestFrame.HeadersTooLarge -> {
                    throw StreamFailure(
                        Http3ErrorCode.EXCESSIVE_LOAD,
                        Http3Exception.FieldSectionTooLarge(st.id, settings.maxFieldSectionSize),
                    )
                }

                is RequestFrame.Headers -> {
                    val fields = decodeSection(st, f.block)
                    val parsed =
                        try {
                            PseudoHeaders.parseResponse(fields, connect = r.method == "CONNECT")
                        } catch (
                            e: MalformedMessage,
                        ) {
                            throw malformed(st.id, e)
                        }
                    val status = parsed.status
                    val headers = parsed.headers.receivedNeverIndexed(fields)
                    if (status in 100..199) {
                        if (status == 101) throw malformed(st.id, MalformedMessage("101 is not allowed in HTTP/3"))
                        // RFC 9110 section 15.2: "A client MUST be able to parse one or more 1xx responses ... even if the client
                        // does not expect one": no count limit, but all interim field sections of a request together hold at most
                        // maxFieldSectionSize decoded bytes (RFC 9114 section 4.2.2 sizes), so endless 1xx still end
                        interimBytes += fields.octets
                        if (interimBytes > settings.maxFieldSectionSize) {
                            throw StreamFailure(
                                Http3ErrorCode.EXCESSIVE_LOAD,
                                Http3Exception.Protocol(
                                    Http3ErrorCode.EXCESSIVE_LOAD,
                                    Initiator.Local,
                                    st.id,
                                    "interim responses above ${settings.maxFieldSectionSize} bytes of fields",
                                ),
                            )
                        }
                        r.onInformational?.let { cb ->
                            try {
                                withContext(callbacks) { cb(status, headers) }
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: Throwable) {
                                // the request is abandoned both ways: the response may still be on its way, and with nobody to
                                // read it would hold the connection's window
                                throw StreamFailure(
                                    Http3ErrorCode.REQUEST_CANCELLED,
                                    ownFailure(e, "the request's onInformational callback"),
                                    byPeer = false,
                                )
                            }
                        }
                        continue
                    }
                    sendFailure.getFailureOrNull()?.let { throw it } // the request was abandoned before the response came
                    responseReturned = true // no suspension from here to the return: the sender sees it, or failed before
                    return ResponseImpl(
                        this,
                        st,
                        status,
                        parsed.receivedStatus,
                        headers,
                        frames,
                        sender,
                        sendFailure,
                        tunnel = r.method == "CONNECT" && status in 200..299,
                        bodyLimit =
                            when {
                                r.method == "CONNECT" && status in 200..299 -> null

                                // a tunnel: no message framing
                                r.method == "HEAD" || status == 204 || status == 304 -> 0L

                                // no content (RFC 9110 sections 9.3.2, 15.3.5, 15.4.5)
                                else -> contentLength(headers)
                            },
                    )
                }
            }
        }
        @Suppress("UNREACHABLE_CODE")
        throw IllegalStateException()
    } catch (e: CancellationException) {
        sender?.cancel()
        withContext(NonCancellable) { abort(st, Http3ErrorCode.REQUEST_CANCELLED) }
        throw e
    } catch (e: StreamFailure) {
        sender?.cancel()
        abort(st, e.code)
        throw sendFailure.failureOr(e.error)
    } catch (e: IncompleteFrame) {
        sender?.cancel()
        truncated(st, null, null)
        throw connectionError()
    } catch (e: H3ProtocolError) {
        sender?.cancel()
        fail(e.code, e.message ?: "")
        throw connectionError()
    } catch (e: QpackError) {
        sender?.cancel()
        fail(e.code, e.message ?: "")
        throw connectionError()
    } catch (e: StreamAbandoned) {
        sender?.cancel()
        // the peer ended its direction (its Stream Cancellation is out already); ours, a tunnel's included, ends too
        runCatching { st.stopSendingAndReset(Http3ErrorCode.REQUEST_CANCELLED) }
        throw sendFailure.failureOr(map(st.input.closedCause ?: if (noMoreInserts()) connectionError() else e))
    } catch (e: Throwable) {
        sender?.cancel()
        // the stream was reset, or we stopped it (refused trailers), before the response HEADERS were read: a direction still
        // open, as a tunnel's own, ends too (RFC 9114 section 4.1.1: "Implementations SHOULD cancel requests by abruptly
        // terminating any directions of a stream that are still open"), and a section the peer's encoder sent may be lost
        // with it, and must not stay outstanding there (RFC 9204 section 4.4.2)
        withContext(NonCancellable) { abort(st, Http3ErrorCode.REQUEST_CANCELLED) }
        throw sendFailure.failureOr(map(e)) // transport failures (possibly wrapped by ktor-io) become HTTP/3 exceptions
    }
}

/**
 * How our own sending on the request stream is scheduled (RFC 9218): the request's [Http3Request.priority], else the
 * `priority` field it carries as a header (the signal the server gets) when it parses (RFC 8941 section 4.2: one that
 * does not is "treated as if the field were not present"), else the defaults (section 4: u=3, "The default value of the
 * incremental parameter is false (0)"), a CONNECT too, as the server takes it; a tunnel's share of the bandwidth behind
 * more urgent streams (section 10.1) comes from marking it ([io.kuicksilver.quic.markTunnel]), not from its priority.
 */
internal fun localPriority(r: Http3Request): StreamPriority =
    r.priority ?: r.headers
        .priorityFieldValue()
        ?.takeIf { PriorityField.isSignal(it) }
        ?.let { PriorityField.parse(it) }
        ?: StreamPriority.Default

/** The sender's own failure when it abandoned the request, else [e]. */
private fun CompletableDeferred<Unit>.failureOr(e: Throwable): Throwable = getFailureOrNull() ?: e

@OptIn(ExperimentalCoroutinesApi::class)
private fun CompletableDeferred<Unit>.getFailureOrNull(): Throwable? = if (isCompleted) getCompletionExceptionOrNull() else null

/** The peer's STOP_SENDING behind a failed write, whatever its code; null for any other failure. */
private fun stoppedByPeer(e: Throwable): QuicException.StreamError.Stopped? =
    (H3Session.transportCause(e) as? QuicException.StreamError.Stopped)?.takeIf { it.initiator == Initiator.Peer }

/**
 * Request body as DATA frames, then trailers, then FIN. A server that stops reading (with H3_NO_ERROR, or abruptly) ends
 * this quietly: the response is still read (RFC 9114 section 4.1).
 *
 * The application's own side failing (the body's source, the trailers callback) cancels the request, which can no
 * longer be completed. Before its response head was returned ([responseReturned], read on the session's dispatcher) the
 * exchange is abandoned both ways with that failure as its result, like trailers the peer's limit refuses (section
 * 4.1.1: "Implementations SHOULD cancel requests by abruptly terminating any directions of a stream that are still
 * open"). After it, only the sending half is reset: the response is the caller's already and may be complete (section
 * 4.1: a server may answer before the request ended), so it is not taken away.
 */
private suspend fun H3Session.sendBody(
    st: QuicStream,
    r: Http3Request,
    callbacks: ContinuationInterceptor,
    sendFailure: CompletableDeferred<Unit>,
    responseReturned: () -> Boolean,
) {
    var buf = NO_BYTES
    // the content must match its content-length (RFC 9114 section 4.1.2): else the request is abandoned, not sent malformed
    val declared = if (r.method == "CONNECT") null else r.headers["content-length"]?.let(::parseContentLength)

    fun abandon(e: Throwable) {
        // the failure first: stopSendingAndReset closes the stream's input at once (Stopped, Initiator.Local), and a reader
        // woken by that before sendFailure is set would end the call or the body with the local stop instead of e. The
        // order the HTTP/2 runtime keeps the other way round (H2Runtime.failAndReset) is about HEADERS still queued in
        // its core; here they were written and flushed before the sender started, and the frames go to the QUIC loop
        // on its own turn whatever the order
        sendFailure.completeExceptionally(e)
        runCatching { st.stopSendingAndReset(Http3ErrorCode.REQUEST_CANCELLED) } // both directions, in one packet
        releaseBody(r.body) { it.cancel(e) }
    }
    try {
        r.body?.let { body ->
            var sent = 0L
            while (true) {
                val n =
                    applicationSide {
                        buf = body.pieceBuffer(buf)
                        body.readAvailable(buf, 0, buf.size)
                    }
                if (n <
                    0
                ) {
                    break
                }
                if (n >
                    0
                ) {
                    if (declared != null && sent + n > declared) return abandon(ContentLengthMismatch(declared, sent + n, more = true))
                    st.output.writeFrame(FrameType.DATA, buf, 0, n)
                    qlog { it.frameCreated(st.id, FrameType.DATA, n.toLong(), H3Qlog.DATA) }
                    st.output.flush()
                    sent += n
                }
            }
            body.closedCause?.let { throw ApplicationSideFailure(it) }
            if (declared != null && sent != declared) return abandon(ContentLengthMismatch(declared, sent, more = false))
        }
        r.trailers?.let { cb -> applicationSide { withContext(callbacks) { cb() } } }?.let { t ->
            val refused =
                try {
                    PseudoHeaders.requireValidTrailers(t.fields)
                    checkPeerFieldLimit(st.id, t.fields)
                    null
                } catch (e: IllegalArgumentException) {
                    e
                } catch (e: Http3Exception.FieldSectionTooLarge) {
                    e
                }
            if (refused != null) {
                // the request cannot be completed: the exchange is abandoned both ways and its caller gets this failure
                return abandon(refused)
            }
            writeHeadersFrame(st, t.fields, t.neverIndexNames())
        }
        st.output.flushAndClose()
    } catch (thrown: Throwable) {
        val ofApplication = thrown is ApplicationSideFailure
        val e = if (thrown is ApplicationSideFailure) thrown.failure else thrown
        if (e is CancellationException && !currentCoroutineContext().isActive) {
            // the sender itself was cancelled (the response was, or the connection ended): whoever did that ends the stream,
            // with its own code, or leaves it when the request had gone out whole (this may be the close's return)
            throw e
        }
        val q = if (ofApplication) null else H3Session.transportCause(e)
        if (q == null) {
            // the application's source or callback failed, not the transport. A CancellationException that is not this
            // coroutine's own (a body channel cancelled with its writer's job) is such a failure too, told as an
            // IOException: handed on as it is, it would read as the caller's own cancellation; another connection's
            // failure (a relayed body) likewise, as this connection's own ([ownFailure])
            val failure =
                if (e is CancellationException) {
                    kotlinx.io.IOException("the request's body or trailers were cancelled", e)
                } else {
                    ownFailure(e, "the request's body or trailers")
                }
            if (!responseReturned()) return abandon(failure)
            runCatching { st.reset(Http3ErrorCode.REQUEST_CANCELLED) }
        }
        // the transport reason itself: ktor-io drops a cancel cause that is a ClosedWriteChannelException (its copy is null)
        releaseBody(r.body) { it.cancel(q ?: e) }
    }
}

/**
 * [bodyLimit] is how many DATA bytes the response may carry: 0 for HEAD, 204 and 304 (any DATA is a malformed message),
 * the `content-length` otherwise, null when unbounded (no `content-length`, or a 2xx to CONNECT whose content-length
 * describes no body, RFC 9114 section 4.1.2).
 */
internal class ResponseImpl(
    private val session: H3Session,
    internal val stream: QuicStream,
    override val status: Int,
    internal val receivedStatus: Int,
    override val headers: Http3Headers,
    frames: RequestFrames,
    private val sender: Job?,
    sendFailure: CompletableDeferred<Unit>? = null,
    tunnel: Boolean = false,
    bodyLimit: Long? = null,
) : Http3Response {
    private val st get() = stream
    override val streamId: Long get() = st.id
    internal var datagramInbox: DatagramInbox? = null
    private val bodyChannel = BodyChannel()

    override val body: BodyReadChannel =
        BodyReadChannel(bodyChannel, isRead = { bodyChannel.isReadWhole(bodyLimit) }, isHere = { arrivedWhole }) {
            // the application wants no more of the response: stop the server now, not at its next DATA
            if (!pump.isCompleted) runCatching { st.stopSending(Http3ErrorCode.REQUEST_CANCELLED) }
        }
    private val trailersDeferred = CompletableDeferred<Http3Headers?>()
    override val trailers: Deferred<Http3Headers?> get() = trailersDeferred

    // read to its end even when the connection is lost: the body's last bytes may come with the peer's close (drains)
    internal val pump: Job =
        session.launchDrainer(st) {
            session.pumpBody(
                st,
                frames,
                bodyChannel,
                trailersDeferred,
                bodyLimit,
                tunnel = tunnel,
            ) { f -> session.abort(st, f.code) }
        }

    /** Runs [block] on the session once the request body is out and the response body pumped (or both abandoned). */
    internal fun whenSettled(block: () -> Unit) {
        session.scope.launch {
            try {
                pump.join()
                sender?.join()
            } finally {
                block()
            }
        }
    }

    private val receivedDeferred = CompletableDeferred<Unit>()

    @OptIn(ExperimentalCoroutinesApi::class)
    internal val arrivedWhole: Boolean
        get() =
            when {
                body.cancelledHere -> true

                receivedDeferred.isCompleted -> receivedDeferred.getCompletionExceptionOrNull() == null || body.cancelledHere

                // again: the reader may have let go of it between the two looks
                else -> (st.receivedAll && bodyChannel.failure == null) || body.cancelledHere
            }

    @io.kuicksilver.annotations.ExperimentalKuicksilverApi
    override val bodyReceived: Deferred<Unit> get() = receivedDeferred

    init {
        // the stream's "Data Recvd" state (RFC 9000 section 3.2): the FIN and every byte before it are local, however
        // little of them the pump has handed to a slow reader yet
        val dataRecvd =
            session.scope.launch {
                st.awaitReceivedAll()
                session.settle(receivedDeferred, Unit)
            }
        // the pump's end settles it too: at the FIN, or with the body's failure (a pump that failed the body, a reset or a
        // lost connection, returns normally: the body tells)
        pump.invokeOnCompletion { cause ->
            val failure = cause ?: bodyChannel.failure
            if (failure == null) session.settle(receivedDeferred, Unit) else session.settleFailed(receivedDeferred, failure)
            dataRecvd.cancel()
        }
        // a pump cancelled before it ran (launched after the connection ended) still ends the body: its reader never hangs
        session.onCancelled(pump) { e ->
            if (!bodyChannel.isClosedForWrite) bodyChannel.cancel(keptCause(e)) // the pump ended it otherwise
            session.settleFailed(trailersDeferred, e)
        }
        // the request was abandoned after the response began: the body and trailers end with the sender's failure
        sendFailure?.invokeOnCompletion { cause ->
            if (cause != null) {
                pump.cancel()
                cancelSectionsAfterPump()
                bodyChannel.cancel(keptCause(cause))
                session.settleFailed(trailersDeferred, cause)
            }
        }
    }

    /**
     * Reading is abandoned with the cancelled [pump]: response trailers it left blocked on the dynamic table would hold a
     * blocked-stream slot for good, and the peer's encoder would wait for them (RFC 9204 section 4.4.2): QPACK forgets the
     * stream once the pump is over, so a pump still running to its next suspension cannot block the stream again after it.
     */
    private fun cancelSectionsAfterPump() {
        session.scope.launch {
            pump.join()
            runCatching { session.cancelSections(st) }
        }
    }

    override suspend fun updatePriority(priority: StreamPriority) {
        st.priority = priority
        // a stream a rejected 0-RTT dropped is no request of this connection any more: its ID may name the one sent again
        if (session.droppedByRejectedZeroRtt(st)) return
        session.sendControl(
            FrameType.PRIORITY_UPDATE_REQUEST,
            ControlFrames.priorityUpdatePayload(
                st.id,
                PriorityField.format(priority) ?: "u=3",
            ),
        ) { !session.droppedByRejectedZeroRtt(st) }
    }

    /** As [ServerRequestImpl.endBody]: our stop with [code] ends the body too, also while the pump waits for its reader. */
    fun endBody(code: Long) {
        bodyChannel.cancel(Http3Exception.fromQuic(QuicException.StreamError.Stopped(st.id, code, Initiator.Local)))
    }

    override fun cancel(code: Long) {
        val sent = clientStreamCode(code)
        // RFC 9114 section 4.1.1: both directions are abandoned, in one packet. An exchange that is over is not: once the
        // response came whole and the request went out whole, the server may still be reading the request's tail, and a
        // RESET_STREAM lets it discard that (RFC 9000 section 3.2). The end of the body its reader saw is the mark, not the
        // pump's completion, which may come after the caller's cancel
        runCatching { if (bodyChannel.isComplete) st.abandonUnlessSent(sent) else st.stopSendingAndReset(sent) }
        // after the stream: a sender cancelled first would leave it without its FIN until then
        pump.cancel()
        sender?.cancel()
        cancelSectionsAfterPump()
        val e = CancellationException("response cancelled with ${Http3ErrorCode.name(sent)}")
        bodyChannel.cancel(e)
        session.settleCancelled(trailersDeferred, e)
    }

    /**
     * See [io.kuicksilver.http3.runtime.release]. The pump reads on to the FIN, and ends with the stream: it has no content to
     * hold for a reader. What is left of the exchange counts as open until then ([whenSettled]).
     */
    internal fun release(stall: Duration) {
        runCatching { st.stopSendingAndDrain(Http3ErrorCode.REQUEST_CANCELLED, stall) }.getOrNull()?.let(session::draining)
        sender?.cancel()
        cancelSectionsAfterPump()
    }

    /** [cancel], then waits for the request body's sender to end: nothing reads the request body from here on. */
    internal suspend fun cancelAndJoinSender(code: Long) {
        cancel(code)
        sender?.join()
    }
}

/**
 * [Http3Response.cancel], and once it returns the request's body is no longer read: the coroutine that sent it has ended,
 * so a caller may hand that body to another request. A response this layer did not make is only cancelled. The wait has no
 * bound of its own: a sender held up by code that ignores cancellation (a trailers callback, `Http3Request.trailers`, that
 * blocks or suspends without checking) holds it as long, so a caller bounds it and treats a sender still running as having
 * consumed the body.
 */
@io.kuicksilver.annotations.InternalKuicksilverApi
public suspend fun Http3Response.cancelAndJoinSender(code: Long = Http3ErrorCode.REQUEST_CANCELLED) {
    if (this is ResponseImpl) cancelAndJoinSender(code) else cancel(code)
}

/**
 * The reader has all of the response's content: it read the body to its end or to its `content-length`, or there is none
 * (HEAD, 204, 304), whether or not the server's FIN has come. False for a response this layer did not make.
 */
@io.kuicksilver.annotations.InternalKuicksilverApi
public val Http3Response.contentRead: Boolean
    get() = (this as? ResponseImpl)?.body?.readWhole == true

/**
 * The whole response is here: its FIN and every byte before it ("Data Recvd", RFC 9000 section 3.2), whatever of it was read.
 * Asked of the stream: [Http3Response.bodyReceived] says so a turn of the connection later, when a call that fails at once
 * has already ended. False for a response whose body failed before that, and for one
 * this layer did not make.
 */
@io.kuicksilver.annotations.InternalKuicksilverApi
public val Http3Response.cameWhole: Boolean
    get() = this is ResponseImpl && arrivedWhole

/**
 * The end of a call whose response is all there ([contentRead], or [cameWhole]). Not a
 * cancellation (that is [Http3Response.cancel]): a server may answer before it has read the request, and
 * unless it aborts reading, RFC 9114 section 4.1 has it that "clients SHOULD continue sending the content of the request and
 * close the stream normally". So a request handed to the transport whole, its FIN included, is sent to its end, whether or
 * not all of it has left, and a response whose FIN is still on its way is read to it; the stream is abandoned only when the
 * request has stood still for [stall], or the server has acknowledged all of it and not sent its own FIN for a second (eight
 * probe timeouts, when longer). A request whose body is still being read or written is abandoned, as
 * [Http3Response.cancel] does. A response this layer did not make is cancelled. Returns at once.
 */
@io.kuicksilver.annotations.InternalKuicksilverApi
public fun Http3Response.release(stall: Duration) {
    if (this is ResponseImpl) release(stall) else cancel()
}

/**
 * The code a client resets or stops a request stream with: RFC 9114 section 4.1.1, "Clients MUST NOT use the
 * H3_REQUEST_REJECTED error code, except when a server has requested closure of the request stream with this error
 * code" (it says the server did not process the request), so an application's H3_REQUEST_REJECTED becomes
 * H3_REQUEST_CANCELLED.
 */
internal fun clientStreamCode(code: Long): Long = if (code == Http3ErrorCode.REQUEST_REJECTED) Http3ErrorCode.REQUEST_CANCELLED else code
