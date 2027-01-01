// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.server.h2

import io.ktor.http.HeadersBuilder
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.server.application.PipelineCall
import io.ktor.server.engine.BaseApplicationResponse
import io.ktor.server.http.content.HttpStatusCodeContent
import io.ktor.server.response.ResponseHeaders
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.discard
import io.ktor.utils.io.readAvailable
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.runtime.H2ServerStream
import io.kuicksilver.http3.message.PriorityField
import io.kuicksilver.http3.runtime.KeptCauseWriteChannel
import io.kuicksilver.http3.runtime.pieceBuffer
import io.kuicksilver.io.keptCause
import io.kuicksilver.ktor.network.checkSentField
import io.kuicksilver.ktor.server.NeverIndexKey
import io.kuicksilver.ktor.server.PluginEndResponse
import io.kuicksilver.ktor.server.checkSentFields
import io.kuicksilver.ktor.server.failureIsNoEnd
import io.kuicksilver.ktor.server.h1.httpDateNow
import io.kuicksilver.ktor.server.responseHasNoContent
import io.kuicksilver.ktor.server.settleContentLength
import io.kuicksilver.quic.StreamPriority
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.io.IOException
import kotlin.concurrent.Volatile

/**
 * Fields that are connection-specific in HTTP/2 (RFC 9113 section 8.2.2: an endpoint MUST NOT generate them) and `te`, a
 * request-only field: dropped from Ktor's response headers.
 */
private val CONNECTION_SPECIFIC = setOf("connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te")

/**
 * The response of an [H2Call]: the head goes out as HEADERS (lowercase names, connection-specific fields dropped, RFC 9113
 * section 8.2), the content as DATA within the client's windows, each wait for window bounded by [sendStallMillis]. A
 * response without content ([responseHasNoContent]: to HEAD, a 204, a 205 or a 304) ends with its HEADERS and the
 * application's content is not sent. The engine's `Alt-Svc` goes on a response that has no `Alt-Svc` field of its own,
 * a 421 excepted, as a field (as on HTTP/1.1) and, once per origin and value on the connection, as an ALTSVC frame ahead of
 * it ([H2AltSvc]).
 */
internal open class H2Response(
    call: PipelineCall,
    protected val h2: H2ServerStream,
    protected val sendStallMillis: Long,
    private val altSvc: H2AltSvc,
) : BaseApplicationResponse(call),
    PluginEndResponse {
    private var statusCode: HttpStatusCode = HttpStatusCode.OK
    protected val headersBuilder: HeadersBuilder = HeadersBuilder()

    /** The head went out: the engine resets a stream left unanswered at the end of the call. */
    internal var answered: Boolean = false
        private set

    override var pluginsWait: Boolean = false

    override val headSent: Boolean get() = answered

    override fun commitUnsent(status: HttpStatusCode) = if (isCommitted) status(status) else commitHeaders(HttpStatusCodeContent(status))

    /**
     * RFC 9218 section 8: the response's own Priority field merges into the client's signal for the DATA that follows (a
     * parameter it leaves out keeps the client's value); one that fails to parse is no choice (RFC 8941 section 4.2).
     * Under the connection's lock, so a PRIORITY_UPDATE arriving meanwhile is merged first or no longer applies. Called
     * right before the head goes out, also a WebSocket's.
     */
    protected fun applyOwnPriority() {
        headersBuilder.getAll("Priority")?.joinToString(", ")?.takeIf { PriorityField.isSignal(it) }?.let { field ->
            h2.choosePriority { urgency, incremental ->
                PriorityField.merge(StreamPriority(urgency, incremental), field).let { it.urgency * 2 + if (it.incremental) 1 else 0 }
            }
        }
    }

    /** A head went out by other means than [sendHead] (a WebSocket's `:status 200`). */
    protected fun markAnswered() {
        answered = true
    }

    /** Sends the content handed to [responseChannel]; joined before the stream is released. */
    private var pump: Job? = null

    /** The engine's `allowNonAsciiFieldValues`, set as the call is made. */
    internal var allowNonAsciiFieldValues: Boolean = true

    override val headers =
        object : ResponseHeaders() {
            override fun engineAppendHeader(
                name: String,
                value: String,
            ) {
                checkSentField(name, value, allowNonAsciiFieldValues)
                headersBuilder.append(name, value)
            }

            override fun getEngineHeaderNames(): List<String> = headersBuilder.names().toList()

            override fun getEngineHeaderValues(name: String): List<String> = headersBuilder.getAll(name).orEmpty()
        }

    /** The application's final 1xx was replaced by a 500 without content. */
    private var interimReplaced = false

    private fun hasNoContent(): Boolean =
        interimReplaced || responseHasNoContent(statusCode.value, call.request.local.method == HttpMethod.Head)

    /** The head as HTTP/2 fields (RFC 9113 section 8.2): lowercase names, no connection-specific field, values without OWS. */
    protected fun fields(): List<Pair<String, String>> =
        buildList {
            for (name in headersBuilder.names()) {
                val n = name.lowercase()
                if (n in CONNECTION_SPECIFIC) continue
                // Ktor allows OWS around a value; field values carry none (RFC 9110 section 5.5)
                for (v in headersBuilder.getAll(name)!!) add(n to v.trim { it == ' ' || it == '\t' })
            }
        }

    /** What Ktor committed the response with. */
    private var committed: OutgoingContent? = null

    override suspend fun respondOutgoingContent(content: OutgoingContent) {
        content.checkSentFields(allowNonAsciiFieldValues)
        committed = content
        super.respondOutgoingContent(content)
    }

    /** Sends the head; [endStream] when no content follows. */
    private suspend fun sendHead(endStream: Boolean) {
        check(!answered) { "the response head was sent already" }
        if (statusCode.value in 100..199) {
            // RFC 9113 section 8.6: no 101 over HTTP/2, and a 1xx is interim, never a final response: an application that
            // answers with one has failed, and the client gets a 500 without content instead of an interim response
            // followed by a stream that never ends
            call.application.environment.log.warn(
                "HTTP/2: the application answered ${call.request.local.uri} with $statusCode as its final response; sent 500 instead",
            )
            status(HttpStatusCode.InternalServerError) // the call's status too: listeners and logs see what was sent
            headersBuilder.clear()
            interimReplaced = true
        }
        // one content-length at most, the content's; lines that disagree fail the call before the head goes out, and so does a
        // head that would end the stream after declaring content (RFC 9113 section 8.1.1)
        val declared =
            headersBuilder.settleContentLength(statusCode.value, call.request.local.method == HttpMethod.Head, committed) ?: -1L
        if (endStream && declared > 0 && !hasNoContent()) mismatch("no content, content-length $declared")
        // RFC 7838 section 3: "servers SHOULD instead send an ALTSVC frame (Section 4)", and "despite this recommendation,
        // Alt-Svc header fields remain valid in responses delivered over HTTP/2": the frame (once per origin and value)
        // ahead of this head, and the field, one reading of the value for both; unless the application set its own field,
        // and a 421 carries none, as on HTTP/1.1 (an alternative is authoritative for its origin and may clear it, section 2.2)
        if (headersBuilder["Alt-Svc"] == null && statusCode.value != 421) {
            altSvc.advertise(h2.authority) { h2.altSvc(it) }?.let { headersBuilder.append("Alt-Svc", it) }
        }
        // RFC 9110 section 6.6.1: an origin server with a clock MUST send Date (2xx to 4xx; MAY in 5xx)
        if (!headersBuilder.contains(HttpHeaders.Date)) headersBuilder.append(HttpHeaders.Date, httpDateNow())
        declaredLength = if (endStream) -1 else declared
        applyOwnPriority()
        h2.respond(statusCode.value, fields(), endStream, call.attributes.getOrNull(NeverIndexKey).orEmpty())
        answered = true
    }

    /** The content-length of the head that went out ([settleContentLength]), -1 without one or without content. */
    private var declaredLength = -1L

    /**
     * Sends [content] within the client's windows and ends the stream. RFC 9113 section 8.1.1: content that does not
     * match the response's content-length makes it malformed, so a response that would send more stops before the extra
     * bytes and one that ends short is not ended: either way the stream is reset with INTERNAL_ERROR (the client sees a
     * failed response, never a short or long one that looks complete) and the call fails with an IOException. The check
     * is per piece read from [content] (up to 16 KiB): the piece that would cross the declared length is not sent at all,
     * not even its bytes within the length, since the stream is reset either way and those bytes would only make a
     * longer prefix of a response the client must discard.
     */
    private suspend fun send(content: ByteReadChannel) {
        val stall = { IOException("the client took no response content for $sendStallMillis ms") }
        if (declaredLength < 0) return h2.sendBody(content, end = true, stallMillis = sendStallMillis, stallError = stall)
        var buf = ByteArray(0)
        var sent = 0L
        while (true) {
            buf = content.pieceBuffer(buf)
            val n = content.readAvailable(buf, 0, buf.size)
            if (n < 0) {
                content.closedCause?.let { throw it }
                break
            }
            if (sent + n > declaredLength) mismatch("more content than its content-length $declaredLength")
            sent += n
            // a ByteReadChannel over a range copies that range (at most one 16 KiB slice) into its own buffer, so the
            // buffer is free again at once; sendBody reads that copy to its end before it returns
            h2.sendBody(ByteReadChannel(buf, 0, n), end = false, stallMillis = sendStallMillis, stallError = stall)
        }
        if (sent != declaredLength) mismatch("$sent bytes of content, content-length $declaredLength")
        h2.sendBody(ByteReadChannel.Empty, end = true, stallMillis = sendStallMillis, stallError = stall)
    }

    private fun mismatch(what: String): Nothing {
        val e = IOException("HTTP/2 response of stream ${h2.id}: $what (RFC 9113 section 8.1.1); the stream was reset")
        wrongLength = e // before the reset, which is no more than its consequence
        // Ktor logs an I/O failure at debug, as the client's doing; this one is the application's
        call.application.environment.log
            .warn("${call.request.local.uri}: ${e.message}")
        runCatching { h2.reset(Http2ErrorCode.INTERNAL_ERROR) }
        throw e
    }

    override suspend fun respondFromBytes(bytes: ByteArray) {
        if (hasNoContent() || bytes.isEmpty()) return sendHead(endStream = true)
        sendHead(endStream = false)
        sendBytes(bytes)
    }

    /**
     * [send] for content in hand: it goes out in pieces of [SEND_CHUNK] read from [bytes]. Each piece is copied once (a
     * `ByteReadChannel` over a range copies that range, here at most a 16 KiB slice), never the whole array: a
     * `ByteReadChannel` over the whole array copied it whole, so a response of 32 MiB took 64 MiB and ran a 48 MiB
     * Android 10 heap out of memory. The last piece carries END_STREAM. A content-length that does not match is caught
     * before anything is sent (RFC 9113 section 8.1.1).
     */
    private suspend fun sendBytes(bytes: ByteArray) {
        val stall = { IOException("the client took no response content for $sendStallMillis ms") }
        if (declaredLength >= 0 && bytes.size.toLong() != declaredLength) {
            mismatch(
                if (bytes.size > declaredLength) {
                    "more content than its content-length $declaredLength"
                } else {
                    "${bytes.size} bytes of content, content-length $declaredLength"
                },
            )
        }
        var off = 0
        do {
            val n = minOf(SEND_CHUNK, bytes.size - off)
            // the last piece's end is known with it: END_STREAM goes on its last DATA frame, not on an empty one after it
            h2.sendBody(ByteReadChannel(bytes, off, n), end = off + n == bytes.size, stallMillis = sendStallMillis, stallError = stall)
            off += n
        } while (off < bytes.size)
    }

    override suspend fun respondNoContent(content: OutgoingContent.NoContent) {
        sendHead(endStream = true)
    }

    /**
     * As on HTTP/1.1: the application's writer does not run for a response without content, and the call goes on once the
     * content has gone out, or fails with the reason it did not. The writer hands its last bytes to the pump and returns, so
     * a content that ends short of its length, a client that takes no more of it or cuts the response there was nobody's
     * failure otherwise.
     */
    override suspend fun respondWriteChannelContent(content: OutgoingContent.WriteChannelContent) {
        if (hasNoContent()) return sendHead(endStream = true)
        try {
            super.respondWriteChannelContent(Written(content))
            pump?.join()
        } catch (e: CancellationException) {
            // cut as a response of bytes in hand is (sendBody): the stream is reset with CANCEL, unless it had ended
            pump?.cancel(e)
            withContext(NonCancellable) { pump?.join() }
            if (call.coroutineContext.isActive || writerCancelled) throw e // the handler's own, a timeout
            if (!contentSent) throw contentError ?: e
        }
        contentError?.let { throw it }
    }

    /**
     * The application's [content]. An I/O failure its writer ends with that came of the cut response (its write met the channel
     * the engine closed with the stream's failure, which is then among its causes) becomes the reason of the cut; one of the
     * writer's own stays itself, as over HTTP/3, but for a wrong length, which is the application's fault either way. That is
     * decided here, before Ktor ends the channel with the failure: the stream then fails with it, and could not be told from one
     * that failed before.
     */
    private inner class Written(
        private val content: OutgoingContent.WriteChannelContent,
    ) : OutgoingContent.WriteChannelContent() {
        override suspend fun writeTo(channel: ByteWriteChannel) {
            try {
                content.writeTo(channel)
            } catch (e: IOException) {
                throw wrongLength ?: cutBy()?.takeIf { it.isAmongCausesOf(e) } ?: e
            } catch (e: CancellationException) {
                // the call goes on until the stream fails for this: its cancellation then came of the writer's, not before it
                writerCancelled = call.coroutineContext.isActive
                throw e
            }
        }
    }

    /**
     * The stream's failure once it has cancelled the call, null before: for a moment the stream has failed and the call goes on
     * ([H2ServerStream.failure]), and what the application does then is not told of it yet.
     */
    protected fun cutBy(): Throwable? = if (call.coroutineContext.isActive) null else h2.failure

    /** The application's writer ended with a cancellation while the call went on. */
    private var writerCancelled = false

    /** All of the content handed to [responseChannel] went to the stream, its end included. */
    @Volatile private var contentSent = false

    /** Why the content did not go out whole; set as the [pump] ends. */
    @Volatile private var contentError: Throwable? = null

    /** The content did not match its length, and the engine reset the stream for it ([mismatch]). */
    @Volatile private var wrongLength: IOException? = null

    /**
     * As on HTTP/1.1 and HTTP/3 ([failureIsNoEnd]): a channel that failed cuts the response, and one that was cancelled while
     * the call goes on fails the call with an IOException, which is no cancellation of the call.
     */
    override suspend fun respondFromChannel(readChannel: ByteReadChannel) {
        if (hasNoContent()) {
            readChannel.cancel(null)
            return sendHead(endStream = true)
        }
        sendHead(endStream = false)
        sendSource(readChannel)
    }

    /**
     * [send] of an application's channel. One that was cancelled while the call goes on fails it with an IOException
     * ([failureIsNoEnd]); one cancelled together with its call ends with the call's cancellation. A source or a length that fails
     * the stream cancels the call too: that cancellation is the failure's consequence, and the failure stays what it is.
     */
    private suspend fun sendSource(source: ByteReadChannel) {
        try {
            send(source.failureIsNoEnd())
        } catch (e: IOException) {
            val end = runCatching { currentCoroutineContext().ensureActive() }.exceptionOrNull() ?: throw e
            val streamFailure = h2.failure
            val own = e === streamFailure || e === wrongLength
            throw if (own && streamFailure?.isAmongCausesOf(end) == true) e else end
        }
    }

    /**
     * The channel the application writes the content into: a pump sends it as DATA within the client's windows while the
     * application writes, and the stream ends when the application closes it. For a response without content, a sink.
     */
    override suspend fun responseChannel(): ByteWriteChannel {
        val channel = ByteChannel()
        if (hasNoContent()) {
            sendHead(endStream = true)
            pump = CoroutineScope(call.coroutineContext + Dispatchers.Unconfined).launch { runCatching { channel.discard() } }
            return channel
        }
        sendHead(endStream = false)
        pump =
            CoroutineScope(call.coroutineContext).launch {
                try {
                    sendSource(channel)
                    contentSent = true
                } catch (e: Throwable) {
                    // a cancellation says nothing, the pump's or one the writer ended the channel with: the stream's failure
                    // cancelled the call, or the call was
                    contentError = if (e is CancellationException) h2.failure ?: e else e
                    // the stream failed (a reset, the stall deadline, the connection): the application's writes fail with it
                    channel.cancel(keptCause(e))
                }
            }
        // ended with a cancellation (Ktor's `use` under a cancelled call), the stream is reset, never ended with END_STREAM:
        // ktor-io drops a job's own cancellation outside the coroutines debug mode (KeptCauseWriteChannel)
        return KeptCauseWriteChannel(channel)
    }

    /** Waits for the content handed to [responseChannel] to go out (or fail). */
    suspend fun awaitContentSent() {
        pump?.join()
    }

    /**
     * An HTTP/1.1 upgrade has no meaning in HTTP/2 (RFC 9113 section 8.6): 501. WebSockets come through Extended CONNECT
     * instead (RFC 8441, [H2UpgradeResponse]).
     */
    override suspend fun respondUpgrade(upgrade: OutgoingContent.ProtocolUpgrade) {
        status(HttpStatusCode.NotImplemented) // the call's status too: listeners and logs see what was sent
        headersBuilder.remove(HttpHeaders.ContentLength) // the application's, of content that does not follow
        sendHead(endStream = true)
    }

    override fun setStatus(statusCode: HttpStatusCode) {
        this.statusCode = statusCode
    }
}

private fun Throwable.isAmongCausesOf(e: Throwable): Boolean = generateSequence(e) { it.cause }.take(CAUSES).any { it === this }

/** How far down an exception's causes the stream's failure is looked for. */
private const val CAUSES = 8

/** The largest piece of content handed to the stream at a time (one DATA frame of the default size). */
private const val SEND_CHUNK = 16_384
