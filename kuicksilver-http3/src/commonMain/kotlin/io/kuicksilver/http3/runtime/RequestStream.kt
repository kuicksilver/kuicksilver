// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class, InternalKuicksilverApi::class)

package io.kuicksilver.http3.runtime

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.frame.H3ProtocolError
import io.kuicksilver.http3.message.MalformedMessage
import io.kuicksilver.http3.message.PseudoHeaders
import io.kuicksilver.http3.message.withOctetValues
import io.kuicksilver.http3.message.withTextValues
import io.kuicksilver.http3.qpack.DecodeResult
import io.kuicksilver.http3.qpack.QpackError
import io.kuicksilver.http3.qpack.entrySize
import io.kuicksilver.io.keptCancellation
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.receiveAborted
import io.kuicksilver.quic.receivedAll
import io.kuicksilver.quic.runtime.stopSendingAndReset
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.selects.select

/**
 * A failure confined to one stream (RFC 9114 section 8): abort it with [code] and give the application [error].
 * [byPeer]: what the peer sent caused it (a malformed message), not our own clock (a field section past its deadline).
 */
internal class StreamFailure(
    val code: Long,
    val error: Throwable,
    val byPeer: Boolean = true,
) : Exception(error)

internal const val CHUNK = 16_384

/** No piece buffer yet ([fitting]). */
internal val NO_BYTES = ByteArray(0)

/**
 * A decoded field section, its values as text ([withTextValues]), that also knows its never-indexed field lines (RFC 9204
 * section 4.5.4) and its size as RFC 9114 section 4.2.2 counts it, in octets.
 */
internal class DecodedFields private constructor(
    fields: List<Pair<String, String>>,
    val neverIndexed: List<Pair<String, String>>,
    val octets: Long,
) : List<Pair<String, String>> by fields {
    constructor(decoded: DecodeResult.Decoded) : this(
        decoded.fields.withTextValues(),
        decoded.neverIndexed.withTextValues(),
        decoded.fields.sumOf { (n, v) -> entrySize(n, v) },
    )
}

/** [this] with the regular never-indexed field lines of [decoded] (a [DecodedFields]) as received. */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal fun Http3Headers.receivedNeverIndexed(decoded: List<Pair<String, String>>): Http3Headers {
    val never = (decoded as? DecodedFields)?.neverIndexed?.filterNot { it.first.startsWith(':') }.orEmpty()
    return if (never.isEmpty()) this else withReceivedNeverIndexed(never)
}

/** The names [Http3Headers.neverIndexed] and [Http3Headers.neverIndexNames] give for sending. */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal fun Http3Headers.neverIndexNames(): Set<String> =
    if (neverIndexed.isEmpty()) neverIndexNames else neverIndexNames + neverIndexed.map { it.first }

/**
 * Encodes [fields] and writes them as a HEADERS frame on [st] (RFC 9114 section 7.2.2). Its `http:frame_created` follows
 * the write, as every frame's does: logged once the frame's write call returned; a write that throws logs nothing (a
 * later flush failure does not retract it).
 */
internal suspend fun H3Session.writeHeadersFrame(
    st: QuicStream,
    fields: List<Pair<String, String>>,
    neverIndexed: Set<String> = emptySet(),
) {
    val block = qpack.encode(st.id, fields.withOctetValues(), neverIndexed)
    st.output.writeFrame(FrameType.HEADERS, block)
    qlog { it.frameCreated(st.id, FrameType.HEADERS, block.size.toLong(), it.headers(fields)) }
}

/** Decodes a field section; TooLarge and malformed sections become [StreamFailure]. */
internal suspend fun H3Session.decodeSection(
    st: QuicStream,
    block: ByteArray,
): DecodedFields {
    val r =
        try {
            // the peer reset the stream, or the connection is gone with the inserts the section waits for
            qpack.decode(st.id, block) { insertsWatch(st) }
        } catch (e: QpackError) {
            // a section that does not decode (a connection error follows) is in the trace without its fields
            qlog { it.frameParsed(st.id, FrameType.HEADERS, block.size.toLong(), it.headers(emptyList())) }
            throw e
        }
    val decoded = (r as? DecodeResult.Decoded)?.let(::DecodedFields)
    qlog { it.frameParsed(st.id, FrameType.HEADERS, block.size.toLong(), it.headers(decoded.orEmpty())) }
    return when (r) {
        is DecodeResult.Decoded -> decoded!!

        // a value longer than we decode is the stream error QPACK_DECOMPRESSION_FAILED (RFC 9204 section 7.4), fields that
        // only add up past the limit EXCESSIVE_LOAD; a server answers 431 for either (RFC 9114 section 4.2.2)
        is DecodeResult.TooLarge -> throw StreamFailure(
            if (r.valueTooLong) Http3ErrorCode.QPACK_DECOMPRESSION_FAILED else Http3ErrorCode.EXCESSIVE_LOAD,
            Http3Exception.FieldSectionTooLarge(st.id, settings.maxFieldSectionSize),
        )

        is DecodeResult.Blocked -> error("unreachable")
    }
}

internal fun malformed(
    streamId: Long,
    e: MalformedMessage,
) = StreamFailure(Http3ErrorCode.MESSAGE_ERROR, Http3Exception.MessageError(streamId, e.reason))

/**
 * Aborts both directions of [st] with [code]; QPACK forgets the stream. The STOP_SENDING and the RESET_STREAM go to the
 * transport together, so one packet carries both ([stopSendingAndReset]).
 */
internal suspend fun H3Session.abort(
    st: QuicStream,
    code: Long,
) {
    runCatching { st.stopSendingAndReset(code) }
    runCatching { cancelSections(st) }
}

/**
 * Reads the rest of a message after its first HEADERS: DATA into [out], optional trailers into [trailers], nothing after
 * them (RFC 9114 section 4.1). `content-length` must match the DATA total (section 4.1.2). While the stream is a tunnel (a
 * CONNECT answered with 2xx: [tunnel] on the client, [ServerRequestImpl.tunnel] of [abandoned] on the server) only DATA may
 * come: a HEADERS frame is a connection error H3_FRAME_UNEXPECTED (section 4.4).
 *
 * The loop reads the tunnel state as a field of a final class, not through a lambda: the client and the server passed
 * lambdas of two classes here, and ART 7.x (API 24/25) compiles such a call for the one class it saw and deoptimizes the
 * loop when the other comes, which in a debug build's dex leaves 0xEBADDE09 in the frame for the GC to abort on
 * (KuicksilverEngine.learnAltSvcFrames in kuicksilver-ktor-client says how).
 */
internal suspend fun H3Session.pumpBody(
    st: QuicStream,
    frames: RequestFrames,
    out: BodyChannel,
    trailers: CompletableDeferred<Http3Headers?>,
    contentLength: Long?,
    /** Client: the request is a CONNECT answered with 2xx (fixed for the stream). */
    tunnel: Boolean = false,
    /** Whether our response on [st] was already complete: an H3_NO_ERROR reset then costs nothing ([H3Session.countClientReset]). */
    responseComplete: () -> Boolean = { false },
    /**
     * Server: the request handed to the application, abandoned (and counted) at most once ([H3Session.countClientStop]); its
     * [ServerRequestImpl.tunnel] says when the stream became a tunnel.
     */
    abandoned: ServerRequestImpl? = null,
    onStreamFailure: suspend (StreamFailure) -> Unit,
) {
    var buf = NO_BYTES // made with the first DATA: most requests have none
    var total = 0L
    var trailerFields: Http3Headers? = null
    try {
        while (true) {
            when (val f = frames.next()) {
                is RequestFrame.Data -> {
                    if (trailerFields != null) throw H3ProtocolError(Http3ErrorCode.FRAME_UNEXPECTED, "DATA after trailers")
                    total += f.length
                    if (contentLength != null &&
                        total > contentLength
                    ) {
                        throw StreamFailure(
                            Http3ErrorCode.MESSAGE_ERROR,
                            Http3Exception.MessageError(st.id, "more DATA than content-length"),
                        )
                    }
                    // waits while the consumer lags by more than the body holds: what it has not read stays in the stream's and
                    // the connection's windows (once the connection is gone with the stream whole, no wait: the window bounds it)
                    buf = buf.fitting(minOf(f.length, CHUNK.toLong()).toInt())
                    val piece = buf
                    st.input.readChunks(f.length, piece) { n ->
                        out.put(piece, n)
                        awaitRoom(out, st) { abandoned?.clientReset(it) }
                    }
                }

                is RequestFrame.Headers -> {
                    if (tunnel || abandoned?.tunnel == true) {
                        throw H3ProtocolError(
                            Http3ErrorCode.FRAME_UNEXPECTED,
                            "HEADERS on the established CONNECT stream ${st.id}",
                        )
                    }
                    if (trailerFields != null) throw H3ProtocolError(Http3ErrorCode.FRAME_UNEXPECTED, "HEADERS after trailers")
                    trailerFields =
                        try {
                            decodeSection(st, f.block).let { PseudoHeaders.parseTrailers(it).receivedNeverIndexed(it) }
                        } catch (
                            e: MalformedMessage,
                        ) {
                            throw malformed(st.id, e)
                        }
                }

                is RequestFrame.HeadersTooLarge -> {
                    if (tunnel || abandoned?.tunnel == true) {
                        throw H3ProtocolError(
                            Http3ErrorCode.FRAME_UNEXPECTED,
                            "HEADERS on the established CONNECT stream ${st.id}",
                        )
                    }
                    // section 4.1: any HEADERS after the trailers is an invalid sequence, whatever its size
                    if (trailerFields != null) throw H3ProtocolError(Http3ErrorCode.FRAME_UNEXPECTED, "HEADERS after trailers")
                    throw StreamFailure(
                        Http3ErrorCode.EXCESSIVE_LOAD,
                        Http3Exception.FieldSectionTooLarge(st.id, settings.maxFieldSectionSize),
                    )
                }

                RequestFrame.End -> {
                    if (contentLength != null &&
                        total != contentLength
                    ) {
                        throw StreamFailure(
                            Http3ErrorCode.MESSAGE_ERROR,
                            Http3Exception.MessageError(st.id, "DATA total $total differs from content-length $contentLength"),
                        )
                    }
                    out.finish() // no wait: what the consumer has not read yet is bounded already, and the stream's work is over
                    settle(trailers, trailerFields)
                    return
                }
            }
        }
    } catch (
        e: CancellationException,
    ) {
        // the session's scope goes with the connection, and may cancel the pump before it read the transport's failure: the
        // body then fails with the connection's reason, which is what the reader needs, not the pump's own cancellation
        if (closed.isCompleted) {
            val reason = closed.getCompleted()
            if (tunnel || abandoned?.tunnel == true) out.lose(reason) else out.cancel(reason)
            settleFailed(trailers, reason)
        } else {
            // kept: the pump's own cancellation is a JobCancellationException, which ktor-io drops outside the coroutines
            // debug mode, and the body read as complete (keptCancellation)
            out.cancel(keptCancellation(e))
            settleCancelled(trailers, e)
        }
        throw e
    } catch (
        e: StreamFailure,
    ) {
        onStreamFailure(e)
        out.cancel(e.error)
        settleFailed(trailers, e.error)
        // server: a request handed to the application that the client made us reset (content-length broken, trailers too
        // large) is a glitch, as a malformed head is (RFC 9114 section 10.5; MadeYouReset, CVE-2025-8671); trailers past
        // their deadline are not (our clock cancelled them; a lossy link delays them too). Last: an empty budget ends the
        // connection
        if (abandoned != null && e.byPeer) glitch("a malformed request (${e.code})")
    } catch (
        e: IncompleteFrame,
    ) {
        truncated(st, out, trailers, abandoned)
    } catch (
        e: H3ProtocolError,
    ) {
        val broken = Http3Exception.Protocol(e.code, Initiator.Local, null, e.message)
        abandoned?.brokenConnection = broken
        out.cancel(broken)
        settleFailed(trailers, e)
        fail(
            e.code,
            e.message ?: "",
        )
    } catch (
        e: QpackError,
    ) {
        abandoned?.brokenConnection = Http3Exception.Protocol(e.code, Initiator.Local, null, e.message) // as `fail` tells it
        out.cancel(Http3Exception.Qpack(e.code, e.message))
        settleFailed(trailers, e)
        fail(
            e.code,
            e.message ?: "",
        )
    } catch (
        e: StreamAbandoned,
    ) {
        // the peer reset the stream while its trailers waited for the encoder stream: the body fails with that reset, and
        // the Stream Cancellation was already sent (RFC 9204 section 4.4.2)
        val mapped = map(st.input.closedCause ?: if (noMoreInserts()) connectionError() else e)
        out.cancel(mapped)
        settleFailed(trailers, mapped)
        // last: an empty budget ends the connection; one that met our final flush is judged by its outcome
        countClientResetAfterFinalFlush(st.input.closedCause, responseComplete, abandoned)
    } catch (e: BodyAbandoned) {
        // the consumer cancelled the body, or the exchange ended without it: nothing more is read (what ended the exchange
        // stopped the stream with its own code first, and this stop then sends nothing)
        runCatching { st.stopSending(if (isServer) Http3ErrorCode.NO_ERROR else Http3ErrorCode.REQUEST_CANCELLED) }
        settleFailed(trailers, e.reason?.let { if (it is CancellationException) it else ownFailure(it, "the body") } ?: e)
        runCatching { cancelSections(st) } // as below
        // the peer may have reset the stream first
        countClientResetAfterFinalFlush(st.input.closedCause, responseComplete, abandoned)
    } catch (e: Throwable) {
        // the transport failed (a reset, a lost connection), the consumer having cancelled the body meanwhile perhaps
        val mapped = map(e)
        if (out.isClosedForWrite &&
            out.closedCause != null
        ) {
            runCatching { st.stopSending(if (isServer) Http3ErrorCode.NO_ERROR else Http3ErrorCode.REQUEST_CANCELLED) }
        } else if ((tunnel || abandoned?.tunnel == true) && H3Session.transportCause(e) is QuicException.ConnectionLost) {
            // what came before the loss is capsules or WebSocket frames, the last one perhaps cut, and often the peer's reason to leave
            // (a WT_CLOSE_SESSION, a Close frame) in the packet before its CONNECTION_CLOSE: the reader still gets it
            out.lose(mapped)
        } else {
            out.cancel(mapped)
        }
        settleFailed(trailers, mapped)
        // trailers may still have been on the way: the peer's encoder must not wait for their acknowledgment (RFC 9204 section 2.2.2.2)
        runCatching { cancelSections(st) }
        // last: an empty budget ends the connection; one that met our final flush is judged by its outcome
        countClientResetAfterFinalFlush(e, responseComplete, abandoned)
    }
}

/**
 * Waits until [out] has room for the next chunk: its reader lags by more than the body may hold ([BodyChannel.LIMIT]).
 *
 * The wait ends with the stream too: the peer's RESET_STREAM meets it as it would meet a read, with the input's cause (RFC
 * 9000 section 3.2: a receiver may discard what it has not delivered), so an abandoned request or response keeps neither
 * its pump nor what the pump holds. [onPeerReset] is told of the reset at once. A RESET_STREAM_AT leaves bytes that are
 * still to be delivered: the wait for room goes on, and the reset follows them.
 *
 * Once the connection is gone and [st] came whole (RFC 9000 section 3.2, "Data Recvd") it never waits: the rest of the
 * message is moved into [out] at once, bounded by the stream's flow-control window, so the reader finishes and the session
 * can end whether or not the application ever reads. The bytes then live as long as the application keeps the body, and no
 * longer through the session or the transport. "Gone" is the transport's end (`quic.closed`), not the session's: a local
 * close completes the session's `closed` first, and packets that were already in flight may still complete the stream
 * before the transport acts on the close. Only the transport's end settles `receivedAll`, the same verdict
 * [H3Session.drains] readers get, so the two always agree.
 */
internal suspend fun H3Session.awaitRoom(
    out: BodyChannel,
    st: QuicStream,
    onPeerReset: (Throwable) -> Unit = {},
) {
    if (out.hasRoom()) return
    val aborted = st.receiveAborted
    var told = false
    var gone = false
    while (!out.hasRoom()) {
        if (detached(st)) return
        select {
            out.roomSignal.onReceive {}
            if (!gone) quic.closed.onAwait { gone = true }
            if (!told) {
                aborted?.onAwait {
                    told = true
                    onPeerReset(it)
                    // the input fails with it at once, unless bytes that come before the reset are still to be read
                    st.input.closedCause?.let { cause -> throw cause }
                }
            }
        }
    }
}

/** The transport is gone and [st] came whole: its verdict is final ([H3Session.drains]). */
@OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
private fun H3Session.detached(st: QuicStream): Boolean = quic.closed.isCompleted && st.receivedAll

/**
 * What failed is the application's own side of an exchange (its body's source, a callback it gave), whatever the type: such
 * a source may be fed from another QUIC connection and fail with that connection's exception. Told apart by where it was
 * thrown, never by its type, which would read as this stream's own transport failure.
 */
internal class ApplicationSideFailure(
    val failure: Throwable,
) : Exception(failure)

/** Runs [block], the application's side of an exchange: a failure of it is thrown as [ApplicationSideFailure]. */
internal inline fun <T> applicationSide(block: () -> T): T =
    try {
        block()
    } catch (e: Throwable) {
        throw ApplicationSideFailure(e)
    }

/**
 * [failure] as an exchange reports it to its caller: another exchange's transport or HTTP/3 failure as an IOException with
 * it as the cause ([what] says whose), since thrown as it is it would tell this exchange's own fate (a lost connection, a
 * request the server did not process); any other as it is.
 */
internal fun ownFailure(
    failure: Throwable,
    what: String,
): Throwable =
    if (failure is Http3Exception || H3Session.transportCause(failure) != null) {
        kotlinx.io.IOException("$what failed: ${failure.message}", failure)
    } else {
        failure
    }

/** A clean end of stream inside a frame: a connection error H3_FRAME_ERROR (RFC 9114 section 7.1). */
internal suspend fun H3Session.truncated(
    st: QuicStream,
    out: BodyChannel?,
    trailers: CompletableDeferred<Http3Headers?>?,
    request: ServerRequestImpl? = null,
) {
    val reason = "stream ${st.id} ended inside a frame"
    val x = Http3Exception.Protocol(Http3ErrorCode.FRAME_ERROR, Initiator.Local, null, reason)
    request?.brokenConnection = x
    out?.cancel(x)
    trailers?.let { settleFailed(it, x) }
    fail(Http3ErrorCode.FRAME_ERROR, reason)
}

/** The length the `content-length` field of [h] states, or null when it has none or one that is not a [parseContentLength]. */
internal fun contentLength(h: Http3Headers): Long? = h["content-length"]?.let(::parseContentLength)

/**
 * [v] as a length: `Content-Length = 1*DIGIT` (RFC 9110 section 8.6), ASCII digits only and fitting a Long; null otherwise.
 * No sign, no whitespace (Kotlin's `toLongOrNull` takes `+5` and `-5`, and `trim()` any Unicode space).
 */
internal fun parseContentLength(v: String): Long? = if (v.isEmpty() || v.any { it !in '0'..'9' }) null else v.toLongOrNull()
