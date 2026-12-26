// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.http3

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import kotlinx.coroutines.CopyableThrowable
import kotlinx.io.IOException

/**
 * Errors of the HTTP/3 layer (RFC 9114 section 8). Transport failures stay [QuicException]; [fromQuic] reads an HTTP/3 meaning out
 * of an application close or a stream reset. Cancellation is never wrapped.
 *
 * A copy (`createCopy()`) has the exception it was made from as its `cause`: coroutines re-create a failure to keep the
 * stack of the coroutine that receives it, and a closed channel throws a copy of its reason per failed operation, so the
 * exception an application catches is seldom the one that was created where the failure was found.
 */
public sealed class Http3Exception(
    message: String,
    cause: Throwable? = null,
) : IOException(message, cause),
    CopyableThrowable<Http3Exception> {
    /**
     * An HTTP/3 error code on the connection ([streamId][Http3Exception.Protocol.streamId] null) or on one stream; an unknown code reads as H3_NO_ERROR.
     *
     * @property h3Code the [Http3ErrorCode], already normalized: an unknown code is [Http3ErrorCode.NO_ERROR] (RFC 9114 section 9).
     * @property initiator [Initiator.Peer] when the other side sent the code, [Initiator.Local] when this endpoint closed or reset.
     * @property streamId the stream that was reset or stopped; null when the whole connection was closed.
     */
    public class Protocol private constructor(
        public val h3Code: Long,
        public val initiator: Initiator,
        public val streamId: Long?,
        message: String?,
        copied: Protocol?,
    ) : Http3Exception(message ?: "${Http3ErrorCode.name(h3Code)} from $initiator${streamId?.let { " on stream $it" } ?: ""}", copied) {
        /** `h3Code` from `initiator`, on `streamId` or on the connection; `message` replaces the text made of them. */
        public constructor(
            h3Code: Long,
            initiator: Initiator,
            streamId: Long?,
            message: String? = null,
        ) : this(h3Code, initiator, streamId, message, null)

        /**
         * A copy of this exception, for the coroutines stack-trace recovery and for a closed channel, which throws a copy
         * per failed operation: this exception is the copy's cause, so the stack it was created with is still told.
         */
        override fun createCopy(): Protocol = Protocol(h3Code, initiator, streamId, message, this).withSuppressedOf(this)
    }

    /**
     * A QPACK error code (0x200..0x202, RFC 9204 section 6).
     *
     * @property code one of [Http3ErrorCode.QPACK_DECOMPRESSION_FAILED], [Http3ErrorCode.QPACK_ENCODER_STREAM_ERROR],
     * [Http3ErrorCode.QPACK_DECODER_STREAM_ERROR]; QPACK errors close the whole connection.
     */
    public class Qpack private constructor(
        public val code: Long,
        message: String?,
        copied: Qpack?,
    ) : Http3Exception(message ?: Http3ErrorCode.name(code), copied) {
        /** The QPACK error `code`; `message` replaces the code's name. */
        public constructor(code: Long, message: String? = null) : this(code, message, null)

        /**
         * A copy of this exception, for the coroutines stack-trace recovery and for a closed channel, which throws a copy
         * per failed operation: this exception is the copy's cause, so the stack it was created with is still told.
         */
        override fun createCopy(): Qpack = Qpack(code, message, this).withSuppressedOf(this)
    }

    /**
     * The server did not process the request (GOAWAY above its id or its stream reset with H3_REQUEST_REJECTED, RFC 9114
     * sections 4.1.1, 5.2): safe to retry on a new connection. A connection closed with that code says nothing about any one
     * request and is a [Protocol] error, H3_NO_ERROR.
     *
     * @property retrySafe true when the request certainly had no effect on the server, so even a non-idempotent request may be
     * sent again; every case this library raises today is retry-safe.
     */
    public class RequestNotProcessed private constructor(
        public val retrySafe: Boolean,
        copied: RequestNotProcessed?,
    ) : Http3Exception("request not processed by the server", copied) {
        /** A request the server did not process, `retrySafe` or not. */
        public constructor(retrySafe: Boolean = true) : this(retrySafe, null)

        /** A request the server did not process, safe to retry. */
        public constructor() : this(true, null)

        private var detail: String? = null

        /**
         * True when nothing of the request left this client: it was refused before its HEADERS were written (this client
         * had sent GOAWAY, the server's GOAWAY was already known, the connection turned out idle past its timeout or
         * dropped by the server before the request had a stream, or, for an Extended CONNECT and a WebTransport session,
         * the connection had ended or ended before the server's SETTINGS came, which the CONNECT waits for), so its body,
         * if any, was never read and it can be sent again whatever the body and the method. False when the server refused
         * a request it may have received in part.
         */
        @ExperimentalKuicksilverApi
        public val neverSent: Boolean get() = sentNothing

        private var sentNothing = false

        internal constructor(retrySafe: Boolean, neverSent: Boolean, message: String) : this(retrySafe, null) {
            sentNothing = neverSent
            detail = message
        }

        /** "request not processed by the server", or why the request was not sent at all. */
        override val message: String? get() = detail ?: super.message

        /**
         * A copy of this exception, for the coroutines stack-trace recovery and for a closed channel, which throws a copy
         * per failed operation: this exception is the copy's cause, so the stack it was created with is still told.
         */
        override fun createCopy(): RequestNotProcessed =
            RequestNotProcessed(retrySafe, this)
                .also {
                    it.sentNothing = sentNothing
                    it.detail = detail
                }.withSuppressedOf(this)

        internal companion object {
            /** This client sent GOAWAY: it issues no new requests (RFC 9114 section 5.2). */
            fun ownGoAway() = RequestNotProcessed(true, true, "request not sent: this client sent GOAWAY")

            /** The connection was idle past its timeout, or the server had dropped it, before the request opened a stream. */
            fun connectionGone(end: Throwable) =
                RequestNotProcessed(true, true, "request not sent: the connection had ended (${end.message})")

            /** The server's GOAWAY already excludes the request's stream. */
            fun peerGoAway() = RequestNotProcessed(true, true, "request not sent: the server sent GOAWAY")
        }
    }

    /** A setting the operation needs is missing or contradicts another (Extended CONNECT without the peer's consent, ...). */
    public class Settings private constructor(
        message: String,
        copied: Settings?,
    ) : Http3Exception(message, copied) {
        /** The setting that is missing or contradicts another, as `message`. */
        public constructor(message: String) : this(message, null)

        /**
         * A copy of this exception, for the coroutines stack-trace recovery and for a closed channel, which throws a copy
         * per failed operation: this exception is the copy's cause, so the stack it was created with is still told.
         */
        override fun createCopy(): Settings = Settings(message ?: "", this).withSuppressedOf(this)
    }

    /**
     * A malformed message (RFC 9114 section 4.1.2): the stream was reset with H3_MESSAGE_ERROR, the connection lives on.
     *
     * @property streamId the request stream that carried the malformed message.
     * @property reason which rule the message broke (a bad field name, a missing pseudo-header, ...), for logs only.
     */
    public class MessageError private constructor(
        public val streamId: Long,
        public val reason: String,
        copied: MessageError?,
    ) : Http3Exception("malformed message on stream $streamId: $reason", copied) {
        /** A malformed message on `streamId`, for `reason`. */
        public constructor(streamId: Long, reason: String) : this(streamId, reason, null)

        /**
         * A copy of this exception, for the coroutines stack-trace recovery and for a closed channel, which throws a copy
         * per failed operation: this exception is the copy's cause, so the stack it was created with is still told.
         */
        override fun createCopy(): MessageError = MessageError(streamId, reason, this).withSuppressedOf(this)
    }

    /**
     * A field section (headers or trailers) above `maxFieldSectionSize` once decoded; the stream was stopped with
     * H3_EXCESSIVE_LOAD. Also thrown locally, before anything is sent, for a section above the peer's
     * `SETTINGS_MAX_FIELD_SECTION_SIZE`: a request is refused before its stream is opened (or, when the peer's
     * SETTINGS arrive while it waits for the stream, by resetting that with H3_REQUEST_CANCELLED, nothing sent on it),
     * a response by `respond` (the stream is reset with H3_INTERNAL_ERROR), request trailers by resetting the stream with
     * H3_REQUEST_CANCELLED in both directions and failing `request`, or the response body and trailers when the response
     * already began, with this exception.
     *
     * @property streamId the request stream whose field section was refused; -1 for a request refused before its
     *   stream was opened.
     * @property limit our [Http3Settings.Builder.maxFieldSectionSize], or the peer's limit when sending, in bytes, counted as
     *   name + value + 32 per field (RFC 9114 section 4.2.2).
     */
    public class FieldSectionTooLarge private constructor(
        public val streamId: Long,
        public val limit: Long,
        /** This side refused to send the section, above the peer's limit; false for one the peer sent above ours. */
        @property:InternalKuicksilverApi
        public val sending: Boolean,
        copied: FieldSectionTooLarge?,
    ) : Http3Exception("field section on stream $streamId exceeds $limit bytes", copied) {
        /** A field section on `streamId` above `limit` bytes. */
        public constructor(streamId: Long, limit: Long) : this(streamId, limit, sending = false, null)

        internal constructor(streamId: Long, limit: Long, sending: Boolean) : this(streamId, limit, sending, null)

        /**
         * A copy of this exception, for the coroutines stack-trace recovery and for a closed channel, which throws a copy
         * per failed operation: this exception is the copy's cause, so the stack it was created with is still told.
         */
        @OptIn(InternalKuicksilverApi::class)
        override fun createCopy(): FieldSectionTooLarge = FieldSectionTooLarge(streamId, limit, sending, this).withSuppressedOf(this)
    }

    /**
     * Extended CONNECT answered with a non-2xx [status][Http3Exception.ConnectRejected.status] (RFC 9220 section 3).
     *
     * @property status the final `:status` the server sent, such as 501 for an unknown protocol; 500 for three digits outside
     *   100..599, an invalid status code (RFC 9110 section 15), which the message then names.
     * @property headers the response fields that came with [status][Http3Exception.ConnectRejected.status].
     */
    public class ConnectRejected private constructor(
        public val status: Int,
        public val headers: Http3Headers,
        private val received: Int,
        copied: ConnectRejected?,
    ) : Http3Exception(
            "CONNECT rejected with status $status" +
                if (received == status) "" else " (the server sent ${received.toString().padStart(3, '0')})",
            copied,
        ) {
        /** Extended CONNECT answered with `status` and `headers`. */
        public constructor(status: Int, headers: Http3Headers) : this(status, headers, status, null)

        /** The same with the status as [received], which is not `status` when it was invalid. */
        internal constructor(status: Int, headers: Http3Headers, received: Int) : this(status, headers, received, null)

        /**
         * A copy of this exception, for the coroutines stack-trace recovery and for a closed channel, which throws a copy
         * per failed operation: this exception is the copy's cause, so the stack it was created with is still told.
         */
        override fun createCopy(): ConnectRejected = ConnectRejected(status, headers, received, this).withSuppressedOf(this)
    }

    /** Conversion of transport errors into their HTTP/3 meaning. */
    public companion object {
        /** The HTTP/3 reading of a transport exception; anything without an HTTP/3 code is returned as is. */
        public fun fromQuic(e: QuicException): IOException =
            when (e) {
                is QuicException.ConnectionLost.ApplicationClosed -> byCode(e.code, e.initiator, null)
                is QuicException.StreamError.Reset -> byCode(e.code, e.initiator, e.streamId)
                is QuicException.StreamError.Stopped -> byCode(e.code, e.initiator, e.streamId)
                else -> e
            }

        private fun byCode(
            code: Long,
            initiator: Initiator,
            streamId: Long?,
        ): Http3Exception =
            when (code) {
                Http3ErrorCode.QPACK_DECOMPRESSION_FAILED,
                Http3ErrorCode.QPACK_ENCODER_STREAM_ERROR,
                Http3ErrorCode.QPACK_DECODER_STREAM_ERROR,
                -> {
                    Qpack(
                        code,
                    )
                }

                Http3ErrorCode.REQUEST_REJECTED -> {
                    // the request's own stream says that it was not processed (section 4.1.1). A connection's close names no
                    // request, some of which the server may have processed: there it is an error code "in an unexpected
                    // context", which "MUST be treated as equivalent to H3_NO_ERROR" (section 8), and no request is repeated
                    // on its word
                    if (streamId != null) {
                        RequestNotProcessed(true)
                    } else {
                        val message = "the connection was closed with ${Http3ErrorCode.name(code)}, read as H3_NO_ERROR"
                        Protocol(Http3ErrorCode.NO_ERROR, initiator, null, message)
                    }
                }

                else -> {
                    Protocol(Http3ErrorCode.normalize(code), initiator, streamId)
                }
            }
    }
}

/**
 * [this] copy of [original] with the original's suppressed exceptions: what a layer above attached (a client engine's call
 * diagnostics) survives the copy coroutines make to keep the receiving stack.
 */
internal fun <T : Throwable> T.withSuppressedOf(original: Throwable): T {
    for (s in original.suppressedExceptions) if (s !== this) addSuppressed(s)
    return this
}
