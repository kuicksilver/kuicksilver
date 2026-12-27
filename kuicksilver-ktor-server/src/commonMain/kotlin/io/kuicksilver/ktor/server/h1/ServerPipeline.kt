// Copyright 2014-2026 JetBrains s.r.o and contributors. Use of this source code is governed by the Apache 2.0 license.
// Modifications Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
// Vendored from Ktor 3.6.0 ktor-server-cio ServerPipeline.kt (startServerConnectionPipeline, @InternalAPI there), adapted:
// request framing per RFC 9112 section 6 ([RequestFraming]: Content-Length with Transfer-Encoding, invalid lengths and
// unknown codings are refused with 400 and close; no framing means no body; chunked trailers are accepted); our own
// [H1Connection] and [H1RequestScope] instead of `ServerIncomingConnection` and `ServerRequestScope` (whose constructor
// is internal to ktor-server-cio), without its `onClose` hook; a deadline and a size limit for every request head (408,
// 431), an idle timeout that ends the whole connection, not only its output, and a deadline on response writes that
// make no progress.
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class, kotlin.concurrent.atomics.ExperimentalAtomicApi::class)

package io.kuicksilver.ktor.server.h1

import io.ktor.http.Headers
import io.ktor.http.HeadersBuilder
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.cio.CIOHeaders
import io.ktor.http.cio.Request
import io.ktor.http.cio.RequestResponseBuilder
import io.ktor.http.cio.parseRequest
import io.ktor.http.toHttpDate
import io.ktor.server.plugins.BadRequestException
import io.ktor.util.cio.ChannelReadException
import io.ktor.util.date.GMTDate
import io.ktor.util.date.getTimeMillis
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.charsets.TooLongLineException
import io.ktor.utils.io.close
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writePacket
import io.kuicksilver.io.keptCause
import io.kuicksilver.ktor.network.connectionOptions
import io.kuicksilver.ktor.network.copyToKeepingCause
import io.kuicksilver.ktor.network.discardToEnd
import io.kuicksilver.ktor.network.fieldListElements
import io.kuicksilver.ktor.network.http1.CONTENT_LENGTH_TOO_LARGE
import io.kuicksilver.ktor.network.http1.MalformedChunkedBodyException
import io.kuicksilver.ktor.network.http1.PeerTruncation
import io.kuicksilver.ktor.network.http1.contentLengthOf
import io.kuicksilver.ktor.network.http1.decodeChunkedBody
import io.kuicksilver.ktor.network.http1.transferCodingsOf
import io.kuicksilver.ktor.network.stopWriterBeforeClose
import io.kuicksilver.ktor.server.hasSplitWebSocketLists
import io.kuicksilver.ktor.server.joinWebSocketLists
import io.kuicksilver.tls.completedWithin
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.CopyableThrowable
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.ChannelResult
import kotlinx.coroutines.channels.ClosedSendChannelException
import kotlinx.coroutines.channels.ReceiveChannel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.onTimeout
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException
import kotlinx.io.InternalIoApi
import kotlinx.io.Source
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeMark

/**
 * An end of an HTTP/1.1 connection as its connection point reports it: the IP literal (`ipLiteral()`: RFC 5952 text, an
 * IPv6 zone ID kept, never a name lookup) and the port. Not Ktor's `NetworkAddress`: on the JVM and Android that is a
 * `java.net.InetSocketAddress`, whose `hostname` is a reverse DNS lookup and whose `address` writes `::1` as
 * `0:0:0:0:0:0:0:1`; on Kotlin/Native building one calls `getaddrinfo`.
 */
internal class H1Address(
    val host: String,
    val port: Int,
)

/** One accepted (TLS) TCP connection: its plaintext channels and addresses. */
internal class H1Connection(
    val input: ByteReadChannel,
    val output: ByteWriteChannel,
    val remoteAddress: H1Address?,
    val localAddress: H1Address?,
    /**
     * Whether the transport asks for the connection to end soon (a TLS session with few records left, RFC 9325 section 4.4):
     * the next response head says `Connection: close` (RFC 9112 section 9.6), and the client goes on with a new connection.
     */
    val windingDown: () -> Boolean = { false },
    /**
     * Whether the transport's own close comes in stages (RFC 9112 section 9.6): its write side ends at once, and what the
     * client still sends is read and dropped after that (a TLS socket's does, `TlsSocket.close`). The pipeline then leaves
     * the end to that close: its own linger would hold back the FIN, which only the close sends.
     */
    val closesInStages: Boolean = false,
) {
    /**
     * Set when the pipeline ended because the client took nothing of a response for the send-stall deadline: its close
     * need not wait for a drain that has already been given that long.
     */
    @kotlin.concurrent.Volatile
    var clientStoppedReading: Boolean = false

    /**
     * The pipeline's response writer, [output]'s only writer, once the pipeline has started: the engine stops it before the
     * socket's close ends [output] (`stopWriterBeforeClose`), whose ktor-io close moves the channel's write buffer
     * unsynchronized against a write running at that moment.
     */
    @kotlin.concurrent.Volatile
    var writer: Job? = null

    /**
     * Completed once the pipeline is through with [input] and [output]: every response is written, or the connection is
     * given up. The socket can close then; only handlers that had answered in full may still run ([startH1Pipeline]).
     */
    val served: CompletableJob = Job()
}

/**
 * The handler's side of a response channel: every write reaches [inner]'s write buffer through [writeBuffer] and leaves it
 * with a [flush] of this channel (ktor-io's writes flush through their receiver), counted in [handed] there; interim (1xx)
 * responses the engine writes with [writeInterim] are not counted. The pipeline decides from the count alone, once it has
 * stopped the handler, whether a 400 may take the place of the handler's response ([MalformedBodyStop]): a final response
 * may still follow an interim one (RFC 9110 section 15.2), never part of another final one. The count is the writer's side
 * of the channel (the handler's flushes, and the write buffer the pipeline owns once the handler stopped), never a look
 * at its reader's side, which the connection's writer changes on its own thread.
 */
@OptIn(InternalAPI::class)
internal class CountedOutput(
    private val inner: ByteChannel,
) : ByteWriteChannel {
    /** The bytes the handler handed to [inner] with its flushes. */
    @kotlin.concurrent.Volatile var handed: Long = 0
        private set

    /** What the handler wrote and did not flush; read only by [inner]'s writer (the handler, or the pipeline once it stopped). */
    val unflushed: Long get() = runCatching { (inner.writeBuffer as? kotlinx.io.Buffer)?.size }.getOrNull() ?: 0

    override val isClosedForWrite: Boolean get() = inner.isClosedForWrite

    override val closedCause: Throwable? get() = inner.closedCause

    override val writeBuffer: kotlinx.io.Sink
        get() =
            if (detached) {
                cutShort()
                dropped.also { it.clear() }
            } else {
                inner.writeBuffer
            }

    override suspend fun flush() {
        if (detached) return detachedFlush()
        handed += unflushed
        inner.flush()
        if (whole) lastBytesFlushedForTest?.invoke()
    }

    override suspend fun flushAndClose() {
        // as ktor-io's own: an end does not throw (a close in a cleanup stays quiet); it moves nothing once detached
        if (!endsWithNextFlush()) {
            ended = true
            return
        }
        handed += unflushed
        if (!inner.isClosedForWrite) {
            lastBytesFlushedForTest?.let {
                inner.flush()
                it()
            }
        }
        inner.flushAndClose()
    }

    /**
     * The next flush hands over the last bytes of the response, which is then whole, and the handler has answered
     * ([whole]): the client may read them and leave before the channel is ended. False when the response is not the
     * handler's any more ([detach]).
     */
    fun endsWithNextFlush(): Boolean = owner.compareAndSet(null, Whole) || !detached

    /** The handler has given its whole response, unless it failed it since (the channel then has a cause). */
    val whole: Boolean get() = owner.load() === Whole

    /**
     * The flush of a response's last bytes, where its framing tells that they are the last ([DeclaredLengthOutput], a
     * response without content): the response ends with them. Fails as [flush] does.
     */
    suspend fun flushLastBytes() {
        endsWithNextFlush()
        flush()
        inner.flushAndClose()
    }

    /**
     * A flush after [detach] moves nothing and fails with the stop's cause, whichever coroutine calls it: a loop of writes
     * and flushes ends there. Meeting only the caller's own cancellation was not enough: a chunked response's encoder
     * (ktor-http-cio's encodeChunked, a reader in GlobalScope on Dispatchers.Unconfined) flushes into this output from a
     * coroutine the pipeline never cancels, inline with the handler's own flush of the encoder's channel, which checks
     * for a cancellation only when it suspends; the handler then wrote into nothing at full speed until the send-stall
     * bound. Failing the encoder's flush fails its channel, and the handler's next write with it.
     */
    private fun detachedFlush(): Nothing = throw detach()

    /**
     * Writes and flushes an interim response ([head], a 1xx, the engine's `100 Continue`), not counted in [handed]. Also
     * after [detach]: the engine's `100 Continue` may still go out while the pipeline stops the handler, and then precedes
     * the pipeline's 400 or the cut (a final response after an interim one, RFC 9110 section 15.2; a client that gets the
     * 400 alone does not send the content, section 10.1.1). It is written in the handler's coroutine, which the pipeline
     * joins before it writes into the response.
     */
    suspend fun writeInterim(head: ByteArray) {
        handed += unflushed // what was written before it is the handler's
        inner.writeFully(head)
        inner.flush()
    }

    override fun cancel(cause: Throwable?) {
        if (detached) return cutShort() // the handler's word that its response is not whole; the pipeline cuts it
        if (failedWith == null && !handlerCancelled && !inner.isClosedForWrite) failedWith = cause
        // a cancellation's cause kept on every runtime (keptCause, as KeptCauseWriteChannel): a response cancelled with a
        // job's own cancellation is cut, never read as ended cleanly
        inner.cancel(keptCause(cause))
    }

    /**
     * What the handler's side (the application, Ktor, the chunk encoder) failed this response with, while it was still open;
     * null when it did not, or did so only after the connection's writer had ended the response or the pipeline had cancelled
     * the handler ([beforeHandlerCancelled]).
     */
    @kotlin.concurrent.Volatile var failedWith: Throwable? = null
        private set

    @kotlin.concurrent.Volatile private var handlerCancelled = false

    /** The pipeline is about to cancel the handler: a failure of the response from here on may come of that. */
    fun beforeHandlerCancelled() {
        handlerCancelled = true
    }

    /**
     * Set by [detach] when the request's body proves malformed: from then on what the handler and its call machinery write,
     * flush, end or cancel goes nowhere (a handler may answer the failure of its read, and Ktor's application engine answers
     * a cancelled call with a fallback response of its own, and fails its output), and the response is the pipeline's to
     * end. A write the handler began before is in [inner]'s write buffer, which the pipeline counts once the handler has
     * stopped.
     */
    val detached: Boolean get() = owner.load() is MalformedBodyStop

    /**
     * Who ends the response, decided once: null while open; [Whole] once the handler gave its last bytes ([endsWithNextFlush]);
     * a [MalformedBodyStop] once it was taken from the handler ([detach]), what a flush after it throws.
     */
    private val owner = kotlin.concurrent.atomics.AtomicReference<Any?>(null)

    private object Whole

    private val dropped = kotlinx.io.Buffer()

    /** The handler ended its response ([flushAndClose]) after [detach], and nothing it does then takes from it. */
    @kotlin.concurrent.Volatile private var ended = false

    /** The handler wrote more after [detach], or failed its response; read once it stopped. */
    @kotlin.concurrent.Volatile private var lost = false

    /** On a write or a failure after [detach]: the response is not whole, unless the handler had ended it before. */
    private fun cutShort() {
        if (!ended) lost = true
    }

    /**
     * Once a handler returned without a failure and [detached] is set: its response had begun before, and since then the
     * handler neither wrote more of it nor failed it (content short of its declared length, a source that broke), so it is as
     * whole as any response of a handler that returned.
     */
    val keptWhole: Boolean get() = !lost && (handed > 0 || unflushed > 0)

    /**
     * Takes the response from the handler because its request's body is malformed ([MalformedBodyStop]) and gives the cause
     * its stop is made with. Called by the one coroutine that reads the body, before the handler can see the failure, and by
     * the pipeline once that read ended; the first call decides. A response that is [whole] stays the handler's.
     */
    fun detach(): MalformedBodyStop {
        val stop = MalformedBodyStop()
        return if (owner.compareAndSet(null, stop)) stop else owner.load() as? MalformedBodyStop ?: stop
    }
}

/**
 * Stops a handler whose request body was malformed: the pipeline, not the handler, then ends its response. One instance per
 * stop, thrown from several coroutines (the handler's cancellation, and every flush of the detached output, the chunked
 * encoder's included, [CountedOutput]), so its stack trace is where the output was detached.
 */
internal class MalformedBodyStop : CancellationException("the request body was malformed")

/**
 * Cancels a handler because the client is gone: the connection failed ([cause]). The engine's own cut of a response that failed
 * ends the connection too, and is seen the same way ([CountedOutput.failedWith] tells them apart).
 */
internal class ClientGone(
    override val cause: Throwable,
) : CancellationException("the client is gone: ${cause.message}")

/**
 * One request of an [H1Connection]: its body ([input]), its response ([output]), for an upgrade whether it happened and
 * the input of the new protocol, and [closing]: true once the server stops, when the connection ends after this response.
 */
internal class H1RequestScope(
    override val coroutineContext: kotlin.coroutines.CoroutineContext,
    val input: ByteReadChannel,
    val output: ByteWriteChannel,
    val remoteAddress: H1Address?,
    val localAddress: H1Address?,
    val upgraded: CompletableDeferred<Boolean>?,
    /**
     * For a request that offers an upgrade: the connection's input after the request, for the protocol it switches to once
     * [upgraded] completes with true; it ends empty when the upgrade is not taken. Not the request's body ([input]): a
     * request is an upgrade offer only when it has no body (no framing, or `Content-Length: 0`). Null for other requests.
     */
    val upgradeInput: ByteReadChannel? = null,
    val closing: () -> Boolean = { false },
    /**
     * For a request with `Expect: 100-continue`: complete it once `100 Continue` went out, which starts the deadline of the
     * body (the client may hold the body back until then) as soon as the earlier pipelined responses are written. Null
     * for other requests.
     */
    val continueSent: CompletableJob? = null,
    /**
     * Completed as the response head goes out, true when the response says `Connection: close` (see [H1Response]): the
     * connection ends after it (RFC 9112 section 9.6). False when the handler ends without a response head.
     */
    val endsConnection: CompletableDeferred<Boolean>? = null,
    /** The request's header fields as the client sent them (see [requestFields]); Ktor's parsed map may differ. */
    val fields: Headers = Headers.Empty,
    /** Where the handler leaves how to tell its call that the client closed the connection. */
    val clientClosed: ClientClosed = ClientClosed(),
) : CoroutineScope

/**
 * How to tell a call that the client closed the connection, or its side of it: Ktor's request-close hook
 * (`HttpRequestCloseHandlerKey`, what the `HttpRequestLifecycle { cancelCallOnClose }` plugin sets). The pipeline looks at
 * it from its own coroutine.
 */
internal class ClientClosed {
    /** Set by the handler once it has a call: tells it, and says whether anybody listens (yet). Never throws. */
    @kotlin.concurrent.Volatile
    var tell: (() -> Boolean)? = null
}

/**
 * The largest request head (request line, header section, their line ends and any empty lines before it) the server
 * reads by default (`http1 { maxRequestHeadSize }`): 64 KiB, the default `maxFieldSectionSize` of our HTTP/3 server (`Http3Settings`), so both protocols take the
 * same headers. Above it: 431 (RFC 6585 section 5). Comparable limits: Node.js 16 KiB, nginx 4 x 8 KiB buffers, Netty
 * and Tomcat 8 KiB, Go 1 MiB.
 */
internal const val MAX_REQUEST_HEAD_BYTES: Int = 65_536

/**
 * The shortest time a response write may wait for a client that reads nothing before the connection is closed. The
 * engine sees a client's progress only when the `ByteChannel` in front of the socket takes its buffer, about 1 MiB at a
 * time (Ktor's `CHANNEL_MAX_SIZE`; the flush does not suspend below it), so the deadline sets the slowest rate it
 * serves: 1 MiB in 5 minutes, about 3.4 KiB/s, below EDGE and GPRS-class links and throttled plans (1 MiB at 4 KiB/s
 * takes 4.3 minutes). The 45 s idle timeout as the deadline would cut every client below about 23 KiB/s.
 */
internal val MIN_SEND_STALL_TIMEOUT: Duration = 5.minutes

/** The send-stall deadline for an idle timeout of [idle]: the longer of the two. */
internal fun sendStallTimeout(idle: Duration): Duration = maxOf(idle, MIN_SEND_STALL_TIMEOUT)

/** How long input after a refused head is read and dropped, so the client sees the refusal rather than a reset. */
private val LINGER = 2.seconds

/** Test hook: replaces [LINGER], so that a test tells an end that waits for it from one that does not. */
@kotlin.concurrent.Volatile
internal var lingerForTest: Duration? = null

/** Test hook: runs once a request head was parsed, still inside its deadline; it gets the connection's input. */
@kotlin.concurrent.Volatile
internal var headParsedForTest: (suspend (ByteReadChannel) -> Unit)? = null

/**
 * Test hook: runs in the handler's (or the chunk encoder's) coroutine once the last bytes of a response were handed to the
 * connection's writer, before the response's channel is ended.
 */
@kotlin.concurrent.Volatile
internal var lastBytesFlushedForTest: (suspend () -> Unit)? = null

/**
 * Test hook: runs once the writer moved a response's first bytes towards the connection's output, before it flushes them
 * (tests: the pipeline's decision about that response comes in this window).
 */
@kotlin.concurrent.Volatile
internal var responseMovedForTest: (suspend () -> Unit)? = null

/**
 * Test hook: runs once a flush that carried bytes of a response returned, still inside the send-stall deadline; it gets the
 * output. A flush with nothing moved (the writer reached the response before its handler wrote) does not run it: a test
 * that orders a step after "part of the response is out" would else run it with nothing out.
 */
@kotlin.concurrent.Volatile
internal var responseFlushedForTest: (suspend (ByteWriteChannel) -> Unit)? = null

/** Test hook: runs once the writer took the next response off its channel, before it writes any of it; it gets the
 * connection's output. */
@kotlin.concurrent.Volatile
internal var pipelineResponseTakenForTest: (suspend (ByteWriteChannel) -> Unit)? = null

/**
 * Test hook: runs inside the wait for the first byte of a request head that races the server's stop, once that wait
 * returned and before its result is handed to the race; it gets the connection's input (a test that never returns from
 * it leaves the stop as the only side that can win).
 */
@kotlin.concurrent.Volatile
internal var requestStartForTest: (suspend (ByteReadChannel) -> Unit)? = null

/** Test hook: a request head has started; its deadline answers 408 from here on. */
@kotlin.concurrent.Volatile
internal var headStartedForTest: (() -> Unit)? = null

/**
 * Test hook: runs inside the read of a request body that races the handler's end, once the body was read and before
 * its outcome is handed to the race; it gets the connection's input (a test that holds it until the handler ended
 * leaves the handler's end as the side that wins).
 */
@kotlin.concurrent.Volatile
internal var bodyReadForTest: (suspend (ByteReadChannel) -> Unit)? = null

/**
 * Runs as the pipeline starts to read a request body; what it throws is the read's failure (tests: a body read that fails
 * otherwise than with an IOException, the pipeline's "malformed" path, while the handler runs).
 */
@kotlin.concurrent.Volatile
internal var bodyReadStartForTest: (suspend () -> Unit)? = null

/** Test hook: gets the outcome of each request body's read ([BodyOutcome]'s name), as the pipeline acts on it. */
@kotlin.concurrent.Volatile
internal var bodyOutcomeForTest: ((String) -> Unit)? = null

/**
 * Runs in a request's handler right before the engine writes its `100 Continue` (tests: a pipeline that stops the handler
 * over a malformed body before the 100 went out).
 */
@kotlin.concurrent.Volatile
internal var continueInterimForTest: (suspend () -> Unit)? = null

/**
 * Test hook: runs once a watch of the connection's input while handlers run ([startH1Pipeline]) saw the input end, with
 * whether it failed (true: the client is gone) or ended cleanly (false: a half-close, the client still reads).
 */
@kotlin.concurrent.Volatile
internal var inputEndedForTest: ((failed: Boolean) -> Unit)? = null

/** Test hook: runs as the HTTP/1.1 input watch starts, before it waits on the input (it may throw in the watch's place). */
@kotlin.concurrent.Volatile
internal var inputWatchForTest: (suspend () -> Unit)? = null

private val PipelineName = CoroutineName("kuicksilver-h1-pipeline")
private val PipelineWriterName = CoroutineName("kuicksilver-h1-pipeline-writer")
private val RequestHandlerName = CoroutineName("kuicksilver-h1-request")

/**
 * How a request body ends (RFC 9112 section 6.3): by the chunked coding (item 4), by Content-Length (item 6), or not at
 * all — no Content-Length and no Transfer-Encoding is a request without a body (item 7), whatever its method or
 * `Connection` header. [fault] is set for a request whose framing is faulty: Content-Length together with
 * Transfer-Encoding (section 6.1: the server MUST close the connection after responding; it is refused here), a
 * Transfer-Encoding that is not a list of transfer codings or whose final coding is not `chunked` (item 4) or that applies
 * `chunked` twice (section 6.1), a coding the server does not implement before the final `chunked` (section 6.1: 501),
 * Transfer-Encoding in an HTTP/1.0 request (section 6.1), or Content-Length values that are not `1*DIGIT` or differ
 * (item 5; identical repeats are one length, RFC 9110 section 8.6). OWS is only SP and HTAB (RFC 9110 section 5.6.3):
 * `Content-Length: 5<VT>` or `Transfer-Encoding: chunked<U+00A0>` is invalid, as a front proxy that ignores it frames
 * the message otherwise (CL.0 or TE obfuscation smuggling).
 * It is also set for a request whose Host is missing (HTTP/1.1), repeated or not `uri-host [ ":" port ]` (section 3.2:
 * the server MUST respond with 400; Ktor's parser refuses only `/?#@` and a trailing colon in a Host value): a front
 * proxy that keys on another Host line than ours routes and caches by another host; and for an absolute-form target with
 * an empty host or with userinfo.
 */
internal class RequestFraming private constructor(
    val chunked: Boolean,
    val contentLength: Long,
    val fault: String?,
    /**
     * The status that refuses a request with a [fault]: 400, 501 for a transfer coding the server does not implement, or
     * 413 for a Content-Length larger than it can process.
     */
    val faultStatus: Int = 400,
) {
    /** The reason phrase of [faultStatus]. */
    val faultReason: String
        get() =
            when (faultStatus) {
                501 -> "Not Implemented"
                413 -> "Content Too Large"
                else -> "Bad Request"
            }

    /** Whether the request has body bytes to read. */
    val hasBody: Boolean get() = fault == null && (chunked || contentLength > 0)

    /**
     * Copies the body from [input] to [out]; [onComplete] runs once all of it has been read, before [out] is closed. A bare
     * LF ends a trailer line only with [allowBareLf].
     */
    suspend fun readBody(
        input: ByteReadChannel,
        out: ByteWriteChannel,
        allowBareLf: Boolean = false,
        onComplete: () -> Unit = {},
    ) {
        if (chunked) {
            return decodeChunkedBody(
                input,
                out,
                readerFailure = { if (it is MalformedChunkedBodyException) MalformedRequestBody(it) else it },
                allowBareLf = allowBareLf,
                onComplete = onComplete,
            )
        }
        // kept (copyToKeepingCause): a pipeline cancelled inside ktor's copyTo ended the handler's body as if it were complete,
        // and readRequestBody's failure of it was then a no-op
        val copied = input.copyToKeepingCause(out, contentLength)
        if (copied < contentLength) throw PeerTruncation("The connection closed after $copied of $contentLength body bytes")
        onComplete()
    }

    companion object {
        fun of(
            request: Request,
            fields: Headers = CIOHeaders(request.headers),
        ): RequestFraming =
            of(
                HttpProtocolVersion.parse(request.version),
                request.uri.toString(),
                hosts = fields.getAll("Host").orEmpty(),
                te = fields.getAll("Transfer-Encoding").orEmpty(),
                cl = fields.getAll("Content-Length").orEmpty(),
            )

        /**
         * The framing of a request in [version] to [target] with these [hosts], Transfer-Encoding ([te]) and
         * Content-Length ([cl]) values, as sent; for a parsed request ([of]) and for a head the server refuses before
         * Ktor's parser runs ([checkRequestHead]: a 301 goes out only for an otherwise valid head).
         */
        fun of(
            version: HttpProtocolVersion?,
            target: String,
            hosts: List<String>,
            te: List<String>,
            cl: List<String>,
        ): RequestFraming {
            if (hosts.size > 1) return faulty("More than one Host field")
            if (hosts.isEmpty() && version == HttpProtocolVersion.HTTP_1_1) {
                return faulty("No Host field in an HTTP/1.1 request")
            }
            hosts.firstOrNull()?.let { if (!isValidHostField(it)) return faulty("Invalid Host field") }
            splitAbsoluteForm(target)?.takeIf { isWebScheme(target.substringBefore(':').lowercase()) }?.let { (authority, _) ->
                // RFC 9110 section 4.2.1: an "http" URI with an empty host MUST be rejected as invalid; section 4.2.4:
                // userinfo SHOULD be treated as an error (it is likely used to obscure the authority). A ws or wss URI has a
                // host and no userinfo either (RFC 6455 section 3)
                if (splitHostField(authority).first.isEmpty()) return faulty("Empty host in an absolute-form target")
                if ('@' in authority) return faulty("Userinfo in an absolute-form target")
                if (!isValidHostField(authority)) return faulty("Invalid authority in an absolute-form target")
            }
            if (te.isNotEmpty()) {
                if (cl.isNotEmpty()) return faulty("Content-Length and Transfer-Encoding in one request")
                if (version == HttpProtocolVersion.HTTP_1_0) {
                    return faulty("Transfer-Encoding in an HTTP/1.0 request")
                }
                val codings = transferCodingsOf(te) ?: return faulty("Invalid Transfer-Encoding")
                val last = codings.lastOrNull()
                val finalChunked = last != null && last.name == "chunked" && !last.hasParameters
                if (!finalChunked) return faulty("Transfer coding other than a final chunked")
                if (codings.size > 1) {
                    if (codings.any { it.name == "chunked" && it !== last }) return faulty("chunked applied more than once")
                    return faulty("Unsupported transfer coding", status = 501)
                }
                return RequestFraming(chunked = true, contentLength = -1, fault = null)
            }
            if (cl.isEmpty()) return RequestFraming(chunked = false, contentLength = 0, fault = null)
            val length = contentLengthOf(cl) ?: return faulty("Invalid or conflicting Content-Length")
            // a valid length, larger than the server can process (RFC 9110 sections 8.6 and 15.5.14)
            if (length == CONTENT_LENGTH_TOO_LARGE) return faulty("Content-Length too large", status = 413)
            return RequestFraming(chunked = false, contentLength = length, fault = null)
        }

        private fun faulty(
            message: String,
            status: Int = 400,
        ) = RequestFraming(chunked = false, contentLength = 0, fault = message, faultStatus = status)
    }
}

/**
 * The header fields of [request] as the client sent them: Ktor's parsed map, except for the values in [kept] (from
 * [checkRequestHead]: values that start with obs-text Ktor's parser takes for whitespace and strips, and values that are
 * not UTF-8, byte for byte as ISO-8859-1 where Ktor's parser put U+FFFD), and without
 * Upgrade in an HTTP/1.0 request: a server MUST ignore it there (RFC 9110 section 7.8), and MUST NOT send the 101 an
 * upgrade would bring to an HTTP/1.0 client (section 15.2); a WebSocket upgrade's list fields the client split are one
 * ([joinWebSocketLists]). Every reader of a request field in the engine and the
 * application reads this.
 */
internal fun requestFields(
    request: Request,
    kept: List<KeptFieldValue>,
    version: HttpProtocolVersion?,
): Headers {
    val parsed = CIOHeaders(request.headers)
    val upgrade = parsed.contains("Upgrade")
    val dropUpgrade = version == HttpProtocolVersion.HTTP_1_0 && upgrade
    val joinLists = upgrade && hasSplitWebSocketLists(parsed)
    if (kept.isEmpty() && !dropUpgrade && !joinLists) return parsed
    // names() lists each spelling of a name (`X-A`, `x-a`), getAll() ignores case: one pass per name
    val seen = HashSet<String>()
    // one look-up per value, whatever the number of kept values (their names are lower case already)
    val keptAt = HashMap<Pair<String, Int>, String>(kept.size * 2)
    for (k in kept) keptAt[k.name to k.occurrence] = k.value
    return HeadersBuilder()
        .apply {
            for (name in parsed.names()) {
                if (!seen.add(name.lowercase())) continue
                if (dropUpgrade && name.equals("Upgrade", ignoreCase = true)) continue
                val values = parsed.getAll(name).orEmpty()
                val lower = name.lowercase()
                for ((index, value) in values.withIndex()) append(name, keptAt[lower to index] ?: value)
            }
            if (joinLists) joinWebSocketLists(this)
        }.build()
}

/**
 * What the handler's receive sees for a chunked body that breaks the grammar (RFC 9112 section 7.1): a client error, which
 * Ktor maps to 400 ([BadRequestException]) with this fixed message, not to 500 with the parser's. The client gets the
 * pipeline's own 400 in any case ([CountedOutput.detach]). Copyable, as the
 * request body channel hands its reader a copy of a [CopyableThrowable] close cause and wraps any other. The pipeline
 * closes the connection after the response, since where the next request would start is unknown.
 */
@OptIn(ExperimentalCoroutinesApi::class)
internal class MalformedRequestBody(
    cause: Throwable?,
) : BadRequestException("Malformed chunked request body", cause),
    CopyableThrowable<MalformedRequestBody> {
    override fun createCopy(): MalformedRequestBody = MalformedRequestBody(this)
}

/**
 * Starts the HTTP/1.1 pipeline of [connection], invoking [handler] for every request; responses are written in request
 * order. The next request is read once the response head of the one before it is out; the handlers of pipelined
 * requests with safe methods may then run in parallel, a request with an unsafe method runs alone, after the handlers
 * before it and before those after it (RFC 9112 section 9.3.2).
 *
 * [timeout] closes an idle connection, both directions: one that has had no response to write and no handler running for
 * that long. A handler that works on after its response (or still reads its request) keeps the connection from being idle.
 * [sendTimeout] (the longer of [timeout] and [MIN_SEND_STALL_TIMEOUT] by default) ends it when the client's
 * socket took nothing of a response for that long (a client that stopped reading). A request body that sends no byte
 * for [timeout] fails the handler's read with [RequestBodyTimeout] (after `100 Continue` when the request asked for it,
 * see [H1RequestScope.continueSent]); the response then goes out as 408 and the connection ends after it.
 *
 * [headerTimeout] bounds each request head, counted from the end of the previous response (the start of the
 * pipeline for the first request, which gets [firstHeadTimeout], what is left of the deadline after the TLS handshake);
 * bytes trickling in do not extend it. A client that sent part of a head by then gets `408 Request Timeout` with
 * `Connection: close` (RFC 9110 section 15.5.9: the server has decided to close rather than wait). One that sent nothing
 * is closed without a response, as Go's `net/http` (`ReadHeaderTimeout`, `IdleTimeout`) and nginx
 * (`client_header_timeout`, `keepalive_timeout`) do: RFC 9112 section 9.5 lets a server close an inactive connection at
 * any time, and a 408 there could cross a request the client is just sending and be taken as its answer.
 *
 * [draining] completes when the server stops: the pipeline then reads no further request. A connection waiting for the
 * first byte of its next request head ends at once (RFC 9112 section 9.5: a server MAY close an idle connection at any
 * time; Go's `Server.Shutdown` closes idle connections the same way); a request in flight, or one whose head has started
 * to arrive, is answered first, its response with `Connection: close` when it is written after [draining] completed.
 * A connection that has received nothing yet is not idle but new: its first request may be on its way, and a client
 * whose new connection closes without an answer cannot tell whether a non-idempotent request was processed (RFC 9112
 * section 9.3.1). With [newConnectionUntil] (the engine's: [NEW_CONNECTION_FIRST_BYTE] after the connection was
 * accepted), the first head's first byte is waited for until then, within the head's deadline and the stop's grace
 * period, before the connection is closed as idle (Go's `Server.Shutdown` takes a new connection for idle after 5 s).
 *
 * [allowBareLf] (the engine's `http1 { allowBareLf }`) lets a bare LF end a line of a request head and of a trailer section (RFC
 * 9112 section 2.2 MAY); without it such a request gets 400 and the connection closes.
 *
 * A client that goes away (its input fails) and one that stops reading (the send stall) end the connection and cancel the
 * handlers still at work on a response, which nobody will get. A handler that has given its whole response is not
 * cancelled, as over HTTP/2 and HTTP/3: it runs to its end, and so does the returned job, while [H1Connection.served]
 * says that the connection itself is over. Cancelling the job (the server's hard stop) cancels every handler.
 *
 * A request head is at most [maxHeadBytes] long, its request line at most [maxLineBytes], and it has at most
 * [maxFieldLines] field lines (the engine's `http1 { maxRequestHeadSize, maxRequestLineSize, maxFieldLines }`): 431 for the
 * first and the last, 414 (or 501, for a method that long) for the line, and the connection closes.
 */
internal fun CoroutineScope.startH1Pipeline(
    connection: H1Connection,
    timeout: Duration,
    headerTimeout: Duration,
    firstHeadTimeout: Duration = headerTimeout,
    draining: Job? = null,
    maxHeadBytes: Int = MAX_REQUEST_HEAD_BYTES,
    sendTimeout: Duration = sendStallTimeout(timeout),
    newConnectionUntil: TimeMark? = null,
    allowBareLf: Boolean = false,
    maxLineBytes: Int = MAX_REQUEST_LINE_BYTES,
    maxFieldLines: Int = DEFAULT_MAX_FIELD_LINES,
    handler: suspend H1RequestScope.(request: Request) -> Unit,
): Job =
    launch(PipelineName) {
        // the handlers are this coroutine's children, not the reading's: what ends the connection cancels only those of them
        // it concerns
        val handlers = ArrayList<RunningHandler>()
        val serving =
            serveH1Requests(
                this,
                handlers,
                connection,
                timeout,
                headerTimeout,
                firstHeadTimeout,
                draining,
                maxHeadBytes,
                sendTimeout,
                newConnectionUntil,
                allowBareLf,
                maxLineBytes,
                maxFieldLines,
                handler,
            )
        // why the writer gave the connection up (idle, or a client that stopped reading), if it did
        val givenUp =
            try {
                serving.await()
                null
            } catch (e: CancellationException) {
                currentCoroutineContext().ensureActive()
                e
            }
        if (givenUp != null) handlers.cancelUnanswered(givenUp)
        // a cancelled handler still ends its call (its cleanup, `requestEnded`) before the connection counts as over
        for (h in handlers) if (!h.answered) h.job.join()
        connection.served.complete()
        if (givenUp != null) {
            for (h in handlers) h.job.join()
            throw givenUp
        }
    }.also { it.invokeOnCompletion { connection.served.complete() } } // also when it was cancelled before it ran

/** A request's handler ([job]), the channel of its [response] and the handler's side of that ([output]). */
private class RunningHandler(
    val job: Job,
    private val response: ByteChannel,
    private val output: CountedOutput,
    private val clientClosed: ClientClosed,
) {
    fun cancel(cause: CancellationException) {
        output.beforeHandlerCancelled()
        job.cancel(cause)
    }

    /** Tells a call that has not answered in full that the client closed; whether it was told, or need not be. */
    fun tellClosed(): Boolean = job.isCompleted || answered || clientClosed.tell?.invoke() == true

    /**
     * The handler has given its response in full: its last bytes were handed over ([CountedOutput.whole], from before their
     * flush: a client that has them may leave before the channel is ended), or the channel was ended, and not with a failure.
     * What it still does is its own, and no end of the connection takes anything from its response any more.
     */
    val answered: Boolean get() = (output.whole || response.isClosedForWrite) && response.closedCause == null
}

/** Cancels the handlers still at work on a response with [cause]: nobody will get it. */
private fun List<RunningHandler>.cancelUnanswered(cause: CancellationException) {
    for (h in this) if (!h.answered) h.cancel(cause)
}

/**
 * The connection's part of [startH1Pipeline]: reads the requests, runs their handlers in [handlerScope] (kept in
 * [handlers], which only this coroutine touches until it ended) and writes the responses.
 */
@OptIn(InternalAPI::class)
private fun CoroutineScope.serveH1Requests(
    handlerScope: CoroutineScope,
    handlers: ArrayList<RunningHandler>,
    connection: H1Connection,
    timeout: Duration,
    headerTimeout: Duration,
    firstHeadTimeout: Duration,
    draining: Job?,
    maxHeadBytes: Int,
    sendTimeout: Duration,
    newConnectionUntil: TimeMark?,
    allowBareLf: Boolean,
    maxLineBytes: Int,
    maxFieldLines: Int,
    handler: suspend H1RequestScope.(request: Request) -> Unit,
): Deferred<Unit> =
    async(start = CoroutineStart.UNDISPATCHED) {
        val actorChannel =
            Channel<ByteReadChannel>(
                capacity = 3,
                onUndeliveredElement = { response -> response.cancel(IOException("Response was not delivered")) },
            )
        val input =
            HeadLimitedInput(
                connection.input,
                maxHeadBytes,
                allowBareLf = allowBareLf,
                maxLineBytes = maxLineBytes,
                maxFieldLines = maxFieldLines,
            )
        // completed when a request body timed out: the connection ends after that request
        val bodyTimedOut = Job()
        // responses handed to the writer and not yet written: the deadline of the next request head starts at zero
        val unwritten = MutableStateFlow(0)
        // handlers that have not ended yet: the connection is not idle while there is one
        val activeHandlers = ActiveHandlers()
        val servingJob = coroutineContext.job
        // completed when the writer stopped at a response that failed before any of its bytes went out: it closed the output
        // cleanly after the responses before it, so the connection ends without reading or processing any further request
        val writerStopped = Job()
        val writerJob =
            startPipelineWriter(actorChannel, timeout, sendTimeout, connection, unwritten, activeHandlers, writerStopped) { why ->
                servingJob.cancel(CancellationException(why))
            }
        connection.writer = writerJob
        // what ends the wait for the next request head: the server stopping, or the writer having stopped
        val stopReading = Job()
        // the listener's draining job outlives every connection: its handler goes when this pipeline ends (review M1)
        val drainingHandle = draining?.invokeOnCompletion { stopReading.complete() }
        writerStopped.invokeOnCompletion { stopReading.complete() }
        // completed when a handler failed: no later request is processed (RFC 9112 section 9.3.2: a server may process only
        // what it then answers in order, and the connection ends after the failed response), whatever the writer has reached
        // by then (it may still be writing an earlier response the client reads slowly)
        val responseFailed = Job()
        responseFailed.invokeOnCompletion { stopReading.complete() }
        // the reading ends for the connection's own sake (a failed response, the writer stopped): unlike the server's
        // stop, no head read after it is processed, so the wait for one ends at once, even for a head that has started
        val readingEnded = Job()
        writerStopped.invokeOnCompletion { readingEnded.complete() }
        responseFailed.invokeOnCompletion { readingEnded.complete() }
        // set once a request's bytes beyond what the pipeline read were handed to another reader (an upgrade's copy) or
        // are being read and dropped (the linger): no watch of the input from then on
        var inputTaken = false
        // the input is lingered on once at most, by whichever path ends the connection first
        var lingered = false

        val requestContext = RequestHandlerName + Dispatchers.Unconfined
        // handlers of earlier requests that may still run: only requests with safe methods run in parallel (RFC 9112
        // section 9.3.2), so these are all safe ones
        val running = ArrayList<Job>()
        // the input ended cleanly (the client's half-close) as a watch saw it: nothing more can come, so no further watch
        var inputEnded = false

        // The client closed its side in order, which alone cancels nothing (a half-close, RFC 9112 section 9.6); an
        // application that asked for it (Ktor's HttpRequestLifecycle plugin) is told. The plugin sets its hook as its call
        // starts, on another thread, and at its route only once routing is there: the call is looked at again until it is
        // told or over, or this serving is
        val tellers = ArrayList<Job>()

        fun tellClosed(handler: RunningHandler) {
            tellers +=
                launch(start = CoroutineStart.UNDISPATCHED) {
                    var pause = CLOSE_HOOK_FIRST_LOOK
                    while (!handler.tellClosed()) {
                        withTimeoutOrNull(pause) { handler.job.join() }
                        pause = minOf(pause * 2, CLOSE_HOOK_LAST_LOOK)
                    }
                }
        }

        fun cancelHandlers(cause: Throwable) {
            handlers.cancelUnanswered(ClientGone(cause))
            // after it, so that the call ends with what happened to the connection
            for (h in handlers) h.tellClosed()
        }

        // Runs [block], a wait for the connection's handlers while nobody reads the input, under a watch of the input
        // (HeadLimitedInput.awaitEndUnread). An input that fails meanwhile (the client reset the connection, a TLS
        // session ended without close_notify) is a client that is gone: no response can reach it, so every handler of
        // the connection that has not answered yet is cancelled and the serving ends, as when the writer fails. An input that ends cleanly is a
        // half-close and changes nothing (RFC 9112 section 9.6: it "does not delimit a request message, nor does it imply
        // that the client is no longer interested in a response"); bytes pipelined behind the request end the watch too
        suspend fun <T> watchingInput(block: suspend () -> T): T {
            if (inputEnded || inputTaken) return block()
            return coroutineScope {
                val work = async(start = CoroutineStart.UNDISPATCHED) { block() }
                if (work.isCompleted) return@coroutineScope work.await()
                val watch =
                    async(start = CoroutineStart.UNDISPATCHED) {
                        try {
                            inputWatchForTest?.invoke()
                            if (input.awaitEndUnread()) null else InputEnd.Clean
                        } catch (e: Throwable) {
                            if (e is Error) throw e
                            // the watch's own cancellation (the block won) is no failure of the input
                            currentCoroutineContext().ensureActive()
                            // the input's failure: an IOException (a reset, a TLS truncation or alert; ktor's channels
                            // record a socket's failure as one on every platform), or a CancellationException seen while
                            // the watch is still active, the channel's own close cause. Anything else is a bug, not a
                            // client that is gone: it goes on and fails the connection
                            if (e is IOException || e is CancellationException) InputEnd.Failed(e) else throw e
                        }
                    }
                select {
                    work.onAwait {
                        watch.cancel()
                        it
                    }
                    watch.onAwait { end ->
                        when (end) {
                            null -> {
                                work.await()
                            }

                            InputEnd.Clean -> {
                                inputEnded = true
                                inputEndedForTest?.invoke(false)
                                for (h in handlers) tellClosed(h)
                                work.await()
                            }

                            is InputEnd.Failed -> {
                                inputEndedForTest?.invoke(true)
                                cancelHandlers(end.cause)
                                work.cancel()
                                throw ClientConnectionLost(end.cause)
                            }
                        }
                    }
                }
            }
        }

        suspend fun linger() {
            if (lingered) return
            lingered = true
            actorChannel.close()
            // the responses still to write go out first, for at most [sendTimeout] in all (a fixed total, not a deadline on
            // progress) and not once the server stops ([draining]): the linger window then starts once they are on their way,
            // not while they still queue behind the writer. Their handlers are watched meanwhile, as in every other wait
            withTimeoutOrNull(sendTimeout) {
                watchingInput {
                    select {
                        writerJob.onJoin {}
                        if (draining != null) draining.onJoin {}
                    }
                }
            }
            inputTaken = true
            // a transport whose own close reads on after its FIN is closed now (RFC 6455 section 5.5.1, of a WebSocket: "The
            // server MUST close the underlying TCP connection immediately")
            if (!connection.closesInStages) lingerAfterRefusal(connection, draining)
        }

        try {
            var headBudget = firstHeadTimeout
            var firstByteBy = newConnectionUntil // the first head only
            while (true) { // parse requests loop
                val request =
                    try {
                        readRequestHead(input, headBudget, unwritten, stopReading, readingEnded, firstByteBy)
                    } catch (e: RequestHeadTimeout) {
                        if (e.partial) respondRequestTimeout(actorChannel) else actorChannel.close()
                        break
                    } catch (_: RequestHeadTooLarge) {
                        // empty, also for HEAD
                        respondStatus(actorChannel, 431, "Request Header Fields Too Large")
                        linger()
                        break
                    } catch (refused: RequestHeadRefused) {
                        if (refused.status == 400) {
                            respondBadRequest(actorChannel, input.headMethod)
                        } else {
                            respondClosing(
                                actorChannel,
                                closingResponsePacket(refused.status, refused.reason, refused.location, refused.body, input.headMethod),
                            )
                        }
                        linger()
                        break
                    } catch (_: TooLongLineException) {
                        respondBadRequest(actorChannel, input.headMethod)
                        linger()
                        break
                    } catch (io: IOException) {
                        throw io
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (_: Throwable) {
                        respondBadRequest(actorChannel, input.headMethod)
                        linger()
                        break
                    } ?: break
                headBudget = headerTimeout
                firstByteBy = null
                // the wait for a head ends on any stop of the reading (the server's stop, the writer stopped, a failed
                // response), and a head the input already held is read all the same: only the server's stop lets it be
                // processed. After a failed response or a stopped writer no later request is (RFC 9112 section 9.3.2)
                if (responseFailed.isCompleted || writerStopped.isCompleted) {
                    request.release()
                    break
                }

                val fields = requestFields(request, input.keptFieldValues, HttpProtocolVersion.parse(request.version))
                // faulty framing: 400 and close before anything of the request is handed on (RFC 9112 sections 6.1, 6.3)
                val framing = RequestFraming.of(request, fields)
                if (framing.fault != null) {
                    request.release()
                    if (framing.faultStatus != 400) {
                        respondStatus(actorChannel, framing.faultStatus, framing.faultReason)
                    } else {
                        respondBadRequest(actorChannel, input.headMethod)
                    }
                    linger()
                    break
                }

                val response = ByteChannel()
                val responseOutput = CountedOutput(response)
                val version = HttpProtocolVersion.parse(request.version)
                // read before the handler runs: it may release the request's fields
                val connectionOptions = connectionOptions(fields.getAll("Connection").orEmpty())
                val lastRequest = requestEndsConnection(version, connectionOptions)
                val safe = request.method.value in SAFE_METHODS
                val connect = request.method.value == "CONNECT"

                unwritten.update { it + 1 }
                try {
                    actorChannel.send(response)
                } catch (cause: Throwable) {
                    request.release()
                    response.cancel(keptCause(cause))
                    break
                }

                val expectedHttpBody = framing.hasBody
                val expectedHttpUpgrade =
                    !expectedHttpBody && offersUpgrade(request.method.value, fields.getAll("Upgrade").orEmpty(), connectionOptions)

                // the request's body and, for an upgrade offer, the input of the protocol it may switch to are separate: a
                // request without Content-Length and Transfer-Encoding has no body (RFC 9112 section 6.3 item 7), so a
                // handler that reads it sees its end at once, whether or not the upgrade is taken. One channel for both
                // stayed open until the response head settled the upgrade, and a handler that read the body before it
                // answered waited for itself: the connection hung
                val requestBody = if (expectedHttpBody) ByteChannel(true) else ByteReadChannel.Empty
                val upgradeInput = if (expectedHttpUpgrade) ByteChannel(true) else null

                val upgraded = if (expectedHttpUpgrade) CompletableDeferred<Boolean>() else null
                // completed when `100 Continue` has been written (the engine's `addHandlerForExpectedHeader`)
                val continueSent =
                    if (expectedHttpBody && expectsContinue(fields, version)) Job() else null
                val body = if (expectedHttpBody) RequestBody(framing, input, continueSent) else null
                val endsConnection = CompletableDeferred<Boolean>()

                if (!safe) {
                    // an unsafe request runs alone: after the handlers before it (its response waits for theirs anyway)
                    try {
                        watchingInput { for (earlier in running) earlier.join() }
                    } catch (cause: Throwable) {
                        // the connection is over before this request has a handler: nobody else ends its response, which the
                        // writer has already (or takes before it can end)
                        request.release()
                        response.cancel(keptCause(cause))
                        throw cause
                    }
                    if (responseFailed.isCompleted) {
                        request.release()
                        response.cancel(IOException("not processed: an earlier response failed"))
                        break
                    }
                    running.clear()
                }
                // the body proved malformed ([CountedOutput.detach]): the response is then the pipeline's to end, whatever the
                // handler ends with, so it is left open. Not a response that was whole by then, whose handler returned
                var responseLeftToPipeline = false
                activeHandlers.started()
                val clientClosed = ClientClosed()
                val handlerJob =
                    handlerScope.launch(requestContext, start = CoroutineStart.UNDISPATCHED) {
                        val requestScope =
                            H1RequestScope(
                                coroutineContext,
                                requestBody,
                                // the counted output keeps a cancellation's cause as KeptCauseWriteChannel does: ended by the
                                // application or Ktor with a cancellation (a call cancelled under its content), the response is
                                // cut, never taken for whole (ktor-io drops a job's own cancellation outside the coroutines debug
                                // mode, and the copy read a clean end). Not wrapped: the engine's 100 Continue goes through the
                                // CountedOutput itself (writeInterim)
                                responseOutput,
                                connection.remoteAddress,
                                connection.localAddress,
                                upgraded,
                                upgradeInput = upgradeInput,
                                closing = {
                                    draining?.isCompleted == true || connection.windingDown() || bodyTimedOut.isCompleted ||
                                        body?.endsConnectionAtResponse() == true
                                },
                                continueSent = continueSent,
                                endsConnection = endsConnection,
                                fields = fields,
                                clientClosed = clientClosed,
                            )
                        try {
                            handler(requestScope, request)
                        } catch (cause: Throwable) {
                            // the failure of its read, the pipeline's stop, one caused by either (a detached flush throws the
                            // stop, [CountedOutput]; a blocking stream adapter wraps it in an IOException), or its own
                            if (responseOutput.detached) {
                                responseLeftToPipeline = true
                            } else if (upgraded?.completeExceptionally(cause) == true) {
                                // the outcome of the upgrade was still open, so no response started (the response
                                // settles it first): nothing to cut short, the connection then ends with a close, not a
                                // reset that could destroy the responses before this one
                                response.close()
                            } else {
                                responseFailed.complete()
                                response.close(keptCause(cause))
                            }
                        } finally {
                            // a response the engine failed under a handler that then returned normally (content that did
                            // not match its Content-Length, a content channel that failed: Ktor's call phase handled the
                            // exception) is a failed response all the same: no later request is processed
                            if (responseOutput.detached && !responseOutput.keptWhole) responseLeftToPipeline = true
                            if (!responseLeftToPipeline && response.closedCause != null) responseFailed.complete()
                            if (!responseLeftToPipeline) response.close()
                            upgraded?.complete(false)
                            endsConnection.complete(false)
                        }
                    }

                handlerJob.invokeOnCompletion { activeHandlers.ended() }
                handlers.removeAll { it.job.isCompleted }
                val runningHandler = RunningHandler(handlerJob, response, responseOutput, clientClosed)
                handlers += runningHandler
                if (inputEnded) tellClosed(runningHandler)

                if (upgraded != null) {
                    // a handler that failed before any response started (its error response failed too) completes it
                    // exceptionally: no upgrade, and no answer to this request, so the connection ends after the
                    // responses before it. Rethrown, the failure reset the connection and lost them
                    // Nobody reads the input until the handler has decided, so it is watched
                    val up =
                        watchingInput {
                            try {
                                upgraded.await()
                            } catch (c: CancellationException) {
                                throw c
                            } catch (_: Throwable) {
                                null
                            }
                        }
                    if (up == true) {
                        inputTaken = true
                        actorChannel.close()
                        // the upgrade reads the connection until it ends, not until the client closes: once the upgrade's
                        // handler is over the connection closes at once (RFC 6455 section 5.5.1: after both Closes "The
                        // server MUST close the underlying TCP connection immediately"; section 7.1.1: the server "SHOULD
                        // initiate a TCP Close immediately", and the client "SHOULD wait for a TCP Close from the
                        // server"). Copying to the client's end of the stream instead kept the connection open until the
                        // client closed first
                        // a failed connection (a reset) fails the upgrade's input, never this pipeline under the handler
                        val upgradeChannel = upgradeInput!!
                        val copy =
                            launch(start = CoroutineStart.UNDISPATCHED) {
                                try {
                                    // not ktor's copyAndClose: cancelled inside it, it ended the upgrade's input with the
                                    // job's own cancellation, which ktor-io drops outside the coroutines debug mode: the
                                    // handler read the connection's end instead of the cut (copyToKeepingCause)
                                    input.copyToKeepingCause(upgradeChannel)
                                    // a connection that failed before a read: the copy stops as at its end
                                    input.closedCause?.let {
                                        upgradeChannel.cancel(keptCause(it))
                                        throw it
                                    }
                                    upgradeChannel.flushAndClose()
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (e: Throwable) {
                                    upgradeChannel.cancel(e)
                                }
                            }
                        handlerJob.join()
                        copy.cancelAndJoin() // joined: the linger is the input's next reader
                        // the output has ended with the handler: the peer may still be sending, and a close over that is a
                        // reset, which can take the protocol's last bytes (a WebSocket's Close) with it. RFC 6455 section
                        // 7.1.1 closes in the same two steps, and the client's own end finishes it at once. A session that was
                        // cut is to end with a reset
                        if (response.closedCause == null) linger()
                        break
                    }
                    upgradeInput?.close() // not upgraded, for example, 404
                    if (up == null) break
                }

                if (body != null && requestBody is ByteChannel) {
                    // the deadline of the body starts once `100 Continue` is on its way to the client, or when the handler
                    // ends without it. The client may wait for it before sending the body (RFC 9110 section 10.1.1), and
                    // it waits in this request's response behind the earlier ones: the deadline starts only once those
                    // are written too (only this request's response unwritten, as for the head deadline)
                    val gate =
                        continueSent?.let { sent ->
                            Job().also { g ->
                                val opener =
                                    launch(start = CoroutineStart.UNDISPATCHED) {
                                        sent.join()
                                        unwritten.first { it <= 1 }
                                        g.complete()
                                    }
                                g.invokeOnCompletion { opener.cancel() }
                                handlerJob.invokeOnCompletion { g.complete() }
                            }
                        }
                    input.startBody(timeout, gate, bodyTimedOut)
                    val reader =
                        async(start = CoroutineStart.UNDISPATCHED) {
                            readRequestBody(body, requestBody, responseOutput).also { bodyReadForTest?.invoke(input.sourceForTest) }
                        }
                    val settled =
                        select {
                            reader.onAwait { it }
                            handlerJob.onJoin { null }
                        } ?: settleUnreadBody(body, reader, requestBody)
                    // a handler that ended on the failure may have ended before the read's own outcome came
                    val outcome = if (responseOutput.detached) BodyOutcome.Malformed else settled
                    input.endBody()
                    bodyOutcomeForTest?.invoke(outcome.toString())
                    when (outcome) {
                        is BodyOutcome.ClientGone -> {
                            throw outcome.cause
                        }

                        BodyOutcome.Complete -> {
                            if (body.endsConnection) break
                        }

                        BodyOutcome.Abandoned -> {
                            // the handler that gave the body up may still be at work on its response, which is the last one
                            actorChannel.close()
                            watchingInput {
                                select {
                                    handlerJob.onJoin {}
                                    writerJob.onJoin {}
                                }
                            }
                            // the client may still be sending the body
                            if (!body.continueWithheld) linger()
                            break
                        }

                        // the response is whole already: there is no 400 to write and nothing to cut, and the handler works on.
                        // The rest of the body may still be coming
                        BodyOutcome.Malformed if runningHandler.answered -> {
                            linger()
                            break
                        }

                        BodyOutcome.Malformed -> {
                            // the 400 for a broken body goes into the response once the handler, its writer, has stopped: two
                            // writers (or a close beside a write) on one ktor channel race on its write buffer (ktor-io's
                            // flushWriteBuffer). It writes nothing into the response since its read failed: the output was
                            // detached before that. A handler still running past the send-stall bound fails the response
                            // instead. Then the rest of the body may still be coming
                            val malformed = IOException("the request body was malformed")
                            val stopped = stopWriterBeforeClose(handlerJob, response, sendTimeout, malformed, responseOutput.detach())
                            if (stopped && !response.isClosedForWrite) {
                                runCatching {
                                    // the pipeline is the response's only writer now: whether the handler wrote anything is
                                    // its count of what it handed plus what it left unflushed in the write buffer this
                                    // coroutine owns now, never a look at the reader's side (CountedOutput). Whatever the
                                    // connection's writer has reached, the channel then holds the handler's bytes or none
                                    if (responseOutput.handed == 0L && responseOutput.unflushed == 0L) {
                                        // nothing of a final response was written (an interim 100 may have been): the 400
                                        // is the answer, which a final response may be after an interim one
                                        response.writePacket(badRequestPacket(input.headMethod))
                                        response.close()
                                    } else {
                                        // part of a response is out or queued: a 400 after it would be read as its bytes, so
                                        // the cut response fails (a reset once its first byte went out, RFC 9112 section 8)
                                        response.cancel(malformed)
                                    }
                                }
                            }
                            linger()
                            break
                        }

                        else -> {
                            break
                        }
                    }
                }

                if (connect) {
                    // a CONNECT is the last request on its connection: the engine refuses every one (a 2xx from the
                    // application goes out as 501, see H1Response.refuseTunnel), and a server MUST close when it rejects
                    // one, without processing any further request, close option or not (RFC 9931 section 8, updating
                    // RFC 9112): the bytes behind it may be the client's tunnel data
                    // sent optimistically, which read as a request would be smuggled. The handler's response goes out,
                    // then the input is drained so the refusal (a 407 the client needs) is not lost to a reset
                    watchingInput { handlerJob.join() }
                    linger()
                    break
                }
                if (lastRequest) break
                // a response that says `Connection: close` (the application's, a stopping server's, or an HTTP/1.0
                // response of unknown length that the close delimits, section 6.3 item 8) ends the connection: the server
                // MUST NOT process any further request received on it (RFC 9112 section 9.6), so the next one is read
                // only once this response's head shows it may be
                if (watchingInput { endsConnection.await() }) break
                if (safe) {
                    running.removeAll { it.isCompleted }
                    running += handlerJob
                } else {
                    // and before the handlers after it: the next request is read once this one's handler has ended
                    watchingInput { handlerJob.join() }
                }
                if (responseFailed.isCompleted) break
            }
            // no further request is read: the handlers still running answer what was read, under the same watch. No response
            // is queued any more, so the output ends (a FIN) after the last one, not after what a handler does then
            actorChannel.close()
            watchingInput { handlers.forEach { it.job.join() } }
        } catch (gone: IOException) {
            // the client went away: its input failed under a read or a watch, and nothing reaches it any more; or it ended its
            // side inside a request body (PeerTruncation, an incomplete message: RFC 9112 section 8), which no handler can
            // answer whole. Only then are the handlers cancelled; a malformed body is no IOException outcome
            // (readRequestBody: BodyOutcome.Malformed, answered 400)
            if (gone is ClientConnectionLost || gone is PeerTruncation || input.closedCause != null) cancelHandlers(gone)
        } finally {
            actorChannel.close()
            drainingHandle?.dispose()
            stopReading.cancel()
            readingEnded.cancel()
            tellers.forEach { it.cancel() }
        }
        // the writer ended the connection after a failed response (its FIN is out), or a handler failed: the client may still
        // be sending, and a close over unread input is a reset that can destroy the responses before it (RFC 9112 section 9.6)
        if (writerStopped.isCompleted || responseFailed.isCompleted) {
            try {
                linger()
            } catch (_: ClientConnectionLost) {
                // its handlers are cancelled, and nothing is left to protect the responses from
            }
        }
    }

/**
 * The safe methods (RFC 9110 section 9.2.1): pipelined requests with only these may be processed in parallel (RFC 9112
 * section 9.3.2); a request with any other method runs alone.
 */
private val SAFE_METHODS = setOf("GET", "HEAD", "OPTIONS", "TRACE")

/** The first and the longest pause between two looks at a call's close hook ([ClientClosed]) after the client closed. */
private val CLOSE_HOOK_FIRST_LOOK: Duration = 1.milliseconds
private val CLOSE_HOOK_LAST_LOOK: Duration = 512.milliseconds

/**
 * How long after its acceptance a connection that has received nothing is taken for new rather than idle when the server
 * stops: its first byte is waited for until then (within the request-head deadline and the stop's grace period), so a
 * first request that was on its way as the stop began is answered, not cut off without an answer ([startH1Pipeline]).
 * Short, since a silent new connection holds the stop for that long; Go's `Server.Shutdown` waits 5 s.
 */
internal val NEW_CONNECTION_FIRST_BYTE: Duration = 2.seconds

/**
 * Waits for the first byte of the next request head: true once it is there (or the input ended, which the parser
 * reports), false when [draining] completes first and nothing is there to read, or as soon as [readingEnded] completes
 * (no head read after it would be processed). A byte that arrives as [draining] completes is a head that started: true,
 * whichever side the race picked ([HeadLimitedInput.hasInput] after the wait ended). A stop that completed before the
 * wait began is the same: bytes ktor has already read from the socket (a connection accepted as the server stopped, or
 * handed over by the h2c preface check) are a head that started, read and answered. A connection that has received
 * nothing yet when the server stops gets until [firstByteBy] for its first byte ([NEW_CONNECTION_FIRST_BYTE]).
 */
@OptIn(InternalAPI::class)
private suspend fun awaitRequestStart(
    input: HeadLimitedInput,
    draining: Job,
    readingEnded: Job?,
    firstByteBy: TimeMark?,
): Boolean {
    if (readingEnded?.isCompleted == true) return false
    // the pipeline's own buffer and its source channel's (what ktor has already read from the socket; bytes the socket
    // still holds are not seen): no other coroutine reads the input here, so hasInput may look at both
    if (input.hasInput() || input.isClosedForRead) return true
    if (!draining.isCompleted) {
        val outcome =
            coroutineScope {
                val started =
                    async(start = CoroutineStart.UNDISPATCHED) {
                        input.awaitContent().also { requestStartForTest?.invoke(input.sourceForTest) }
                    }
                select {
                    started.onAwait { true }
                    draining.onJoin {
                        // the stop won, but a byte may have come with it: the wait is ended (joined, so nothing else reads
                        // the input meanwhile) and the input looked at again. A head that has started to arrive is read and
                        // answered, as the pipeline's contract says; a connection with nothing to read goes on below
                        started.cancelAndJoin()
                        when {
                            readingEnded?.isCompleted == true -> false
                            input.hasInput() -> true
                            else -> null
                        }
                    }
                }
            }
        if (outcome != null) return outcome
    }
    if (readingEnded?.isCompleted == true) return false
    // the server stops with nothing read: a new connection's first request may still be on its way
    val left = firstByteBy?.let { -it.elapsedNow() } ?: Duration.ZERO
    if (left <= Duration.ZERO) return false
    // awaitContent takes no byte: one that came as the bound fired is looked at again
    return withTimeoutOrNull(left) { input.awaitContent() } != null || input.hasInput()
}

@OptIn(InternalAPI::class)
private fun CoroutineScope.startPipelineWriter(
    actorChannel: Channel<ByteReadChannel>,
    timeout: Duration,
    sendTimeout: Duration,
    connection: H1Connection,
    unwritten: MutableStateFlow<Int>,
    activeHandlers: ActiveHandlers,
    stopped: CompletableJob,
    onEnd: (String) -> Unit,
): Job =
    launch(context = PipelineWriterName, start = CoroutineStart.UNDISPATCHED) {
        var failure: Throwable? = null
        try {
            pipelineWriterLoop(actorChannel, timeout, sendTimeout, connection, unwritten, activeHandlers, stopped, onEnd)
        } catch (cause: Throwable) {
            failure = cause
        } finally {
            actorChannel.close(failure)
            connection.output.close(keptCause(failure)) // the writer's own cancellation too: never the connection's clean end
            actorChannel.cancelPendingResponses(failure)
            // nothing more is written: the deadline of a request head the reader may still be reading starts now
            if (stopped.isCompleted) unwritten.value = 0
        }
    }

private fun Channel<ByteReadChannel>.cancelPendingResponses(cause: Throwable?) {
    var cancellationCause: Throwable? = cause
    while (true) {
        val response = tryReceive().getOrNull() ?: break
        cancellationCause = cancellationCause ?: IOException("Response writer has stopped")
        response.cancel(keptCause(cancellationCause))
    }
}

/**
 * `400 Bad Request` with `Connection: close` and a fixed text body. Ktor CIO sends the parser's message instead, and a
 * `ParserException` message embeds the header section read so far: cookies, credentials and the fields a front proxy
 * added would be echoed to the client (the class of Apache's CVE-2012-0053). Its version is HTTP/1.1: a server SHOULD
 * send the highest version it conforms to (RFC 9110 section 6.2), as it does for every other response.
 */
private fun badRequestPacket(head: Boolean = false): Source =
    RequestResponseBuilder()
        .apply {
            responseLine("HTTP/1.1", 400, "Bad Request")
            headerLine("Date", httpDateNow())
            headerLine("Connection", "close")
            headerLine("Content-Type", "text/plain; charset=utf-8")
            headerLine("Content-Length", BAD_REQUEST_BODY.size.toString())
            emptyLine()
            // to HEAD the server MUST NOT send content (RFC 9110 section 9.3.2); the fields stay as for GET
            if (!head) bytes(BAD_REQUEST_BODY)
        }.build()

private val BAD_REQUEST_BODY = "Bad Request".encodeToByteArray()

/**
 * The current time as a Date field value (IMF-fixdate). RFC 9110 section 6.6.1: an origin server with a clock MUST
 * generate a Date field in its 2xx, 3xx and 4xx responses and MAY in its 1xx and 5xx ones; the engine sends one on every
 * final response it writes or frames, unless the application set its own (as Ktor's DefaultHeaders plugin does).
 */
internal fun httpDateNow(): String = HTTP_DATE.now()

private val HTTP_DATE = HttpDateCache { getTimeMillis() }

/**
 * The Date field value for the time [clock] gives (milliseconds since the epoch), formatted once per second: IMF-fixdate
 * has a one-second resolution, so every response within a second shares one string (nginx and Go cache it the same
 * way). Safe from any thread: a race formats the same second twice at worst.
 */
@OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
internal class HttpDateCache(
    private val clock: () -> Long,
) {
    private class Formatted(
        val second: Long,
        val text: String,
    )

    private val last = kotlin.concurrent.atomics.AtomicReference<Formatted?>(null)

    fun now(): String {
        val millis = clock()
        val second = millis.floorDiv(1000L)
        last.load()?.let { if (it.second == second) return it.text }
        val text = GMTDate(second * 1000L).toHttpDate()
        last.store(Formatted(second, text))
        return text
    }
}

/**
 * A [status] response with `Connection: close`, a Location field when [location] is given, and [body] as `text/plain`
 * when given, else empty. To a [head] request the body's fields go out without it (RFC 9110 section 9.3.2: the server
 * MUST NOT send content in the response to HEAD).
 */
private fun closingResponsePacket(
    status: Int,
    reason: String,
    location: String? = null,
    body: String? = null,
    head: Boolean = false,
): Source {
    val content = body?.encodeToByteArray()
    return RequestResponseBuilder()
        .apply {
            responseLine("HTTP/1.1", status, reason)
            headerLine("Date", httpDateNow())
            if (location != null) headerLine("Location", location)
            headerLine("Connection", "close")
            if (content != null) headerLine("Content-Type", "text/plain; charset=utf-8")
            headerLine("Content-Length", (content?.size ?: 0).toString())
            emptyLine()
            if (content != null && !head) bytes(content)
        }.build()
}

/**
 * Queues an empty [status] response that closes the connection behind the responses already queued and ends the
 * pipeline.
 */
private suspend fun respondStatus(
    actorChannel: Channel<ByteReadChannel>,
    status: Int,
    reason: String,
) = respondClosing(actorChannel, closingResponsePacket(status, reason))

/**
 * Queues [packet], a complete response that closes the connection, behind the responses already queued, and ends the
 * pipeline. It waits for room in the queue rather than dropping the response when the queue is full: the refusal is the
 * answer the client MUST get (RFC 9112 sections 3.2 and 6.3 items 4 and 5: 400; RFC 6585 section 5: 431). A writer
 * held up by a slow earlier response is bounded by the send-stall and idle deadlines. Nothing is sent only when the
 * writer has already ended (the connection is gone).
 */
private suspend fun respondClosing(
    actorChannel: Channel<ByteReadChannel>,
    packet: Source,
) {
    val bc = ByteChannel()
    bc.writePacket(packet)
    bc.close()
    try {
        actorChannel.send(bc)
    } catch (_: ClosedSendChannelException) {
        bc.cancel(IOException("Response was not delivered"))
    }
    actorChannel.close()
}

/**
 * After a response that ends the connection while the client may still be sending (a refused head, a body not read): a
 * close over unread input makes the kernel send a reset, which can destroy that response before the client reads it
 * (RFC 9112 section 9.6: servers close in stages). Once the writer has finished (and half-closed), reads and drops the
 * input for up to [LINGER] (Go's closeWriteAndWait, nginx `lingering_close`), or until [draining] completes: a stopping
 * server does not wait out the linger of every refused connection.
 */
private suspend fun lingerAfterRefusal(
    connection: H1Connection,
    draining: Job?,
) {
    // an input that fails has ended too: the client went away, and nothing is left to protect the response from
    withTimeoutOrNull(lingerForTest ?: LINGER) {
        if (draining == null) {
            discardToEnd(connection.input)
        } else {
            coroutineScope {
                val discarded = async(start = CoroutineStart.UNDISPATCHED) { discardToEnd(connection.input) }
                select {
                    discarded.onAwait {}
                    draining.onJoin {}
                }
                discarded.cancel()
            }
        }
    }
}

/** `408 Request Timeout` (RFC 9110 section 15.5.9); its deadline starts only once earlier responses are written. */
private suspend fun respondRequestTimeout(actorChannel: Channel<ByteReadChannel>) = respondStatus(actorChannel, 408, "Request Timeout")

/**
 * No byte of a request body arrived for [timeout] (slow POST, R.U.D.Y.): the handler's read of the body fails with this
 * (as the cause of a `ChannelReadException`); the engine answers 408 when no response has started, and the connection
 * closes after the request.
 */
internal class RequestBodyTimeout(
    timeout: Duration,
) : IOException("No byte of the request body for $timeout")

/** The request head is larger than the limit of its [HeadLimitedInput]. */
private class RequestHeadTooLarge : Exception("The request head is too large")

/** The request head did not arrive within its deadline; [partial] when some of it did. */
private class RequestHeadTimeout(
    val partial: Boolean,
) : Exception("The request head did not arrive in time")

/** Cancels the read of a request head at its deadline; private, so no other cancellation is mistaken for it. */
private class HeadDeadline : CancellationException("request head deadline")

/** Ends the read of a request head when the reading ends for the connection's own sake (a failed response). */
private class ReadingEnded : CancellationException("no further request is processed")

/** How a watch of the input ([HeadLimitedInput.awaitEndUnread]) ended, other than at bytes pipelined behind the request. */
private sealed interface InputEnd {
    /** The client's half-close. */
    data object Clean : InputEnd

    /** The input failed: the client is gone. */
    class Failed(
        val cause: Throwable,
    ) : InputEnd
}

/** The connection's input failed while handlers ran and nothing read it: the client is gone. */
private class ClientConnectionLost(
    cause: Throwable,
) : IOException("the client's connection failed: ${cause.message}", cause)

/**
 * Parses the next request head from [input] within its size limit, or throws [RequestHeadTooLarge] when it is larger.
 */
private suspend fun readRequestHead(
    input: HeadLimitedInput,
    budget: Duration,
    unwritten: StateFlow<Int>,
    draining: Job?,
    readingEnded: Job? = null,
    firstByteBy: TimeMark? = null,
): Request? {
    input.startHead()
    val request =
        try {
            readRequestHeadInTime(input, budget, unwritten, draining, readingEnded, firstByteBy)
        } catch (e: Throwable) {
            // a head cut at the limit ends like a closed connection: an EOF, a parser error or no request at all
            if (input.exceeded && e !is RequestHeadTimeout) throw RequestHeadTooLarge()
            throw e
        }
    if (input.exceeded) {
        request?.release()
        throw RequestHeadTooLarge()
    }
    input.endHead()
    return request
}

/**
 * Parses the next request head, or throws [RequestHeadTimeout] when it is not complete [budget] after every earlier
 * response has been written ([unwritten] is zero), or [RequestHeadRefused] for a head [checkRequestHead] refuses. Waiting for the first byte separately tells an idle connection from
 * one that started a request. Returns null, as at the end of the input, when [draining] completes before a head starts,
 * and at once when [readingEnded] completes, also in the middle of a head (no head read after it is processed).
 */
@OptIn(InternalAPI::class)
private suspend fun readRequestHeadInTime(
    input: HeadLimitedInput,
    budget: Duration,
    unwritten: StateFlow<Int>,
    draining: Job?,
    readingEnded: Job?,
    firstByteBy: TimeMark?,
): Request? {
    var started = false
    // a head parsed as the deadline fires (the deadline cancels this scope from another thread after parseRequest returned,
    // before the scope completed) is the request, never a 408 for a head that arrived whole
    val parsed = kotlin.concurrent.atomics.AtomicReference<Request?>(null)
    try {
        return coroutineScope {
            val head = coroutineContext.job
            val deadline =
                if (budget == Duration.INFINITE) {
                    null
                } else {
                    launch {
                        unwritten.first { it <= 0 }
                        delay(budget)
                        head.cancel(HeadDeadline())
                    }
                }
            val ended =
                readingEnded?.let { e ->
                    launch {
                        e.join()
                        head.cancel(ReadingEnded())
                    }
                }
            try {
                // the server stopping ends a connection that is waiting for its next head (h1-client's draining)
                if (draining != null && !awaitRequestStart(input, draining, readingEnded, firstByteBy)) return@coroutineScope null
                started = input.skipEmptyLines()
                if (started) {
                    headStartedForTest?.invoke()
                    input.checkRequestHead()
                }
                // no suspension point between the return and the store
                parseRequest(input)?.also {
                    parsed.store(it)
                    headParsedForTest?.invoke(input.sourceForTest)
                }
            } finally {
                deadline?.cancel()
                ended?.cancel()
            }
        }
    } catch (e: CancellationException) {
        currentCoroutineContext().ensureActive() // the connection itself was cancelled: not a deadline
        parsed.load()?.let { return it }
        if (e is HeadDeadline) throw RequestHeadTimeout(started)
        if (e is ReadingEnded) return null
        throw e
    }
}

/**
 * Drops the empty lines (CRLF or LF) in front of a request line, which RFC 9112 section 2.2 lets a server ignore, and
 * returns once a byte of something else is there: true, a request has started; false when the input ended first. A bare LF
 * is skipped here whatever `http1 { allowBareLf }`: no line of a head ends there, and llhttp, which refuses a bare LF in a head,
 * skips one before it too.
 */
@OptIn(InternalAPI::class, InternalIoApi::class)
internal suspend fun ByteReadChannel.skipEmptyLines(): Boolean {
    while (true) {
        if (readBuffer.exhausted() && !awaitContent()) return false
        // read the buffered bytes in place, as Ktor's own line reader does (no peek source per line)
        when (readBuffer.buffer[0]) {
            LF -> {
                readBuffer.skip(1)
            }

            CR -> {
                if (!awaitContent(2)) return true
                if (readBuffer.buffer[1] != LF) return true
                readBuffer.skip(2)
            }

            else -> {
                return true
            }
        }
    }
}

private const val CR: Byte = '\r'.code.toByte()
private const val LF: Byte = '\n'.code.toByte()

private suspend fun respondBadRequest(
    actorChannel: Channel<ByteReadChannel>,
    head: Boolean,
) = respondClosing(actorChannel, badRequestPacket(head))

@OptIn(InternalAPI::class)
private suspend fun pipelineWriterLoop(
    channel: ReceiveChannel<ByteReadChannel>,
    timeout: Duration,
    sendTimeout: Duration,
    connection: H1Connection,
    unwritten: MutableStateFlow<Int>,
    activeHandlers: ActiveHandlers,
    stopped: CompletableJob,
    onEnd: (String) -> Unit,
) {
    while (true) {
        val next = channel.receiveUnlessIdle(timeout, activeHandlers)
        if (next == null) {
            // idle: the reader is waiting for a head that does not come, so the whole connection ends, not only this side
            onEnd("HTTP/1.1 connection idle for $timeout")
            break
        }
        pipelineResponseTakenForTest?.invoke(connection.output)
        val child = next.getOrNull() ?: break
        try {
            child.copyToClient(connection.output, sendTimeout)
        } catch (failed: FailedBeforeItsFirstByte) {
            // nothing of this response went out, so the connection can end cleanly: the responses before it are whole on
            // the wire, and none after it is sent in its place (KTOR-10037; upstream Ktor stops its writer the same way)
            stopped.complete()
            break
        } catch (cause: Throwable) {
            if (child is ByteWriteChannel) child.close(keptCause(cause))
            if (cause is ClientNotReading) {
                // the socket has taken nothing for [sendTimeout]: end the connection, its handler (blocked on this response) too
                connection.clientStoppedReading = true
                onEnd(cause.message ?: "HTTP/1.1 client stopped reading")
                break
            }
        } finally {
            unwritten.update { it - 1 }
        }
    }
}

/** The handlers of a connection that have not ended, for the writer's idle timeout. */
private class ActiveHandlers {
    private val count = MutableStateFlow(0)
    private val ends = Channel<Unit>(Channel.CONFLATED)

    /** No handler is running. */
    val none: Boolean get() = count.value <= 0

    /** Gets an element once a handler ended (one for several at once): [none] is then to be looked at again. */
    val onEnded: ReceiveChannel<Unit> get() = ends

    fun started() = count.update { it + 1 }

    fun ended() {
        count.update { it - 1 }
        ends.trySend(Unit)
    }
}

/**
 * The next response, or null when the connection was idle for [timeout]: the time counts from this call, with every earlier
 * response written, and from the end of the last of [activeHandlers]. No handler starts during the wait: its response is
 * queued before it. A response that comes as the timeout fires is either taken here or left in the channel (a select
 * takes one or the other), never taken and dropped.
 */
@OptIn(ExperimentalCoroutinesApi::class)
private suspend fun ReceiveChannel<ByteReadChannel>.receiveUnlessIdle(
    timeout: Duration,
    activeHandlers: ActiveHandlers,
): ChannelResult<ByteReadChannel>? {
    while (true) {
        var handlerEnded = false
        val taken =
            select<ChannelResult<ByteReadChannel>?> {
                onReceiveCatching { it }
                if (activeHandlers.none) {
                    onTimeout(timeout) { null }
                } else {
                    activeHandlers.onEnded.onReceive {
                        handlerEnded = true
                        null
                    }
                }
            }
        if (!handlerEnded) return taken
    }
}

/** A response failed with [cause] before any of its bytes went to the client: see [copyToClient]. */
private class FailedBeforeItsFirstByte(
    override val cause: Throwable,
) : IOException("a response failed before its first byte went out", cause)

/** The client took no bytes of a response for [timeout]. */
private class ClientNotReading(
    timeout: Duration,
) : IOException("HTTP/1.1 client stopped reading: nothing of the response taken for $timeout")

/**
 * Ktor's `copyTo`, with a deadline on every hand-over to the connection's [output]: a flush that does not return within
 * [stall] (the socket and the channel in front of it full, the client not reading) throws [ClientNotReading]. The deadline
 * is on progress, not on the response: each flush returns as soon as the socket takes data again, so a client that reads
 * slowly keeps its response, as nginx's `send_timeout` ("only between two successive write operations"). Waiting for the
 * application's next bytes has no deadline (a server-sent event stream may be quiet for long).
 */
@OptIn(InternalAPI::class)
private suspend fun ByteReadChannel.copyToClient(
    output: ByteWriteChannel,
    stall: Duration,
) {
    var sent = false
    try {
        while (!isClosedForRead) {
            val moved = readBuffer.transferTo(output.writeBuffer) > 0
            if (moved && !sent) {
                sent = true
                responseMovedForTest?.invoke()
            }
            // completedWithin: a flush the socket took as the stall deadline fired is progress, not a client that stopped
            completedWithin(stall) {
                output.flush()
                if (moved) responseFlushedForTest?.invoke(output)
                true
            } ?: throw ClientNotReading(stall)
            awaitContent()
        }
        // a response whose handler failed is "closed for read" too, also before this copy reached it (it waited behind
        // a pipelined one): it ends the connection, never with the next response sent in its place
        closedCause?.let { throw it }
    } catch (thrown: Throwable) {
        // a response channel cancelled with a CancellationException (an application's writer whose job was cancelled) is a
        // failed response, not this connection's cancellation: as such it would end the connection with a FIN, which ends a
        // response delimited by the close as complete (RFC 9112 section 6.3 item 8, section 8)
        val cause =
            if (thrown is CancellationException && currentCoroutineContext().isActive) {
                IOException("the response failed: ${thrown.message}", thrown)
            } else {
                thrown
            }
        cancel(keptCause(cause))
        // none of it went out: the caller ends the connection cleanly. Part of it went out: the output fails, so that no
        // last chunk follows and the connection ends with a reset or a TLS alert (from a TLS 1.2 server, which has none to
        // send, close_notify: a response that only the close delimits then ends like a whole one)
        if (!sent && cause !is ClientNotReading && cause !is CancellationException) throw FailedBeforeItsFirstByte(cause)
        output.close(keptCause(cause))
        throw cause
    }
}

/** `Expect: 100-continue` on an HTTP/1.1 request, the case `addHandlerForExpectedHeader` answers with `100 Continue`. */
private fun expectsContinue(
    fields: Headers,
    version: HttpProtocolVersion,
): Boolean = version != HttpProtocolVersion.HTTP_1_0 && fields["Expect"]?.lowercase() == "100-continue"

/** How the read of a request body ended. */
private sealed interface BodyOutcome {
    data object Complete : BodyOutcome

    /** No byte for the deadline ([RequestBodyTimeout]); the handler answers 408. */
    data object TimedOut : BodyOutcome

    /**
     * The framing was broken (a bad chunk, [MalformedChunkedBodyException]) and the response taken from the handler
     * ([CountedOutput.detach]): the pipeline writes the 400.
     */
    data object Malformed : BodyOutcome

    /**
     * The handler ended with the body unread ([settleUnreadBody]) or gave it up ([HandlerBody]), and the connection ends
     * instead of reading it.
     */
    data object Abandoned : BodyOutcome

    class ClientGone(
        val cause: IOException,
    ) : BodyOutcome {
        override fun toString(): String = "ClientGone($cause)"
    }
}

/**
 * A request body as the pipeline reads it, for what happens when the handler leaves it unread. Go's net/http reads at
 * most 256 KiB of such a body (`maxPostHandlerReadBytes`) and otherwise closes the connection after the response; so
 * does this, counting what is still to come from the client (bytes that have arrived cost nothing to drop), and a request that asked for `100 Continue` and was answered without it is not waited for at all (RFC 9110
 * section 10.1.1: the client may never send the body).
 */
private class RequestBody(
    val framing: RequestFraming,
    val input: HeadLimitedInput,
    val continueSent: Job?,
) {
    /** The whole body has been read. */
    @kotlin.concurrent.Volatile
    var complete: Boolean = false

    private enum class Rest { DRAINED, ENDS_CONNECTION }

    /** What happens to the rest of the body if the handler leaves it; null until decided, once ([endsConnectionAtResponse]). */
    private val rest =
        kotlin.concurrent.atomics
            .AtomicReference<Rest?>(null)

    /** Decided: the connection ends after this response (it said `Connection: close`). */
    val endsConnection: Boolean get() = rest.load() == Rest.ENDS_CONNECTION

    /** Bytes of the body that may still come: null when not known (chunked). */
    private fun remaining(): Long? = if (framing.chunked) null else (framing.contentLength - input.bodyBytesArrived).coerceAtLeast(0)

    /**
     * Whether the rest of the body is not worth reading: never coming (no `100 Continue`), known to be more than the cap,
     * or of unknown size (a chunked body not complete yet). The last is decided as the response head goes out, so the
     * head says `Connection: close` whenever the connection may end. Go drains up to the cap at that point instead
     * (chunkWriter.writeHeader), which consumes a body a handler still means to read while it responds (a streaming
     * echo) unless the handler opted into full duplex; there is no such opt-in here, so a chunked body the handler has
     * not read by its response ends the connection.
     */
    private fun notWorthReading(): Boolean =
        !complete && (continueSent?.isCompleted == false || (remaining() ?: Long.MAX_VALUE) > MAX_UNREAD_BODY_BYTES)

    /** No `100 Continue` went out for a request that asked for it: the client holds the body back, nothing to drain. */
    val continueWithheld: Boolean get() = continueSent?.isCompleted == false

    /**
     * At the response head, or once the handler ended without one: true when the connection is to end after the response,
     * which the head then says (RFC 9112 section 9.6). The first call decides for good: what the head said is what happens.
     */
    fun endsConnectionAtResponse(): Boolean {
        if (rest.load() == null) rest.compareAndSet(null, if (notWorthReading()) Rest.ENDS_CONNECTION else Rest.DRAINED)
        return endsConnection
    }
}

/** The most of an unread body still to come at the response that the pipeline reads (and drops) to keep the connection. */
internal const val MAX_UNREAD_BODY_BYTES: Long = 256 * 1024

/** Ends the read of a body its handler gave up and whose rest is not worth reading ([HandlerBody]). */
private class BodyGivenUp : IOException("the handler gave up the request body")

/**
 * Whether the read of a request body that ended with [cause] found it malformed: neither the connection nor the read was
 * lost, so the client gets a 400 (RFC 9112 sections 2.2 and 7.1).
 */
private fun isMalformedBody(cause: Throwable): Boolean =
    cause is MalformedChunkedBodyException || (cause !is IOException && cause !is CancellationException)

/**
 * The writing side of a request body's channel ([inner]). A handler may give the body up at any time: `cancel()` of its
 * channel, the end of a `receiveStream().use { }`, a copy that ran out of time. That ends [inner], and says nothing about
 * the client, whose bytes keep coming: they are read on and dropped here, so the body's end is found and the connection
 * can go on (Go's net/http reads on after a `Body.Close` alike). Once [MAX_UNREAD_BODY_BYTES] were dropped, what happens
 * is decided as for a body left unread ([RequestBody.endsConnectionAtResponse]): a rest not worth reading ends the read
 * with [BodyGivenUp].
 *
 * What fails the body reaches the handler through [cancel] first. A malformed body takes the response ([response]) from it
 * right before that, so an answer the handler gives to the failure of its read, on a thread of its own, never stands in the
 * response, whole or in part, when the pipeline comes to write its 400.
 */
@OptIn(InternalAPI::class)
private class HandlerBody(
    private val inner: ByteChannel,
    private val body: RequestBody,
    private val response: CountedOutput,
) : ByteWriteChannel {
    private val dropped = kotlinx.io.Buffer()

    /** The bytes dropped since the handler gave the body up. */
    private var count = 0L

    // given up is no end for the writer; its own end is the last thing it does
    override val isClosedForWrite: Boolean get() = false

    override val closedCause: Throwable? get() = null

    override val writeBuffer: kotlinx.io.Sink
        get() {
            if (inner.isClosedForWrite) return dropped
            return try {
                inner.writeBuffer
            } catch (e: Throwable) {
                if (inner.isClosedForWrite) dropped else throw e // given up right now
            }
        }

    override suspend fun flush() {
        if (!inner.isClosedForWrite) {
            try {
                inner.flush()
            } catch (e: Throwable) {
                currentCoroutineContext().ensureActive()
                if (!inner.isClosedForWrite) throw e
            }
        }
        if (dropped.exhausted()) return
        count += dropped.size
        dropped.clear()
        if (count > MAX_UNREAD_BODY_BYTES && body.endsConnectionAtResponse()) throw BodyGivenUp()
    }

    override suspend fun flushAndClose() = inner.flushAndClose()

    override fun cancel(cause: Throwable?) {
        if (cause != null && isMalformedBody(cause)) response.detach()
        inner.cancel(cause)
    }
}

/**
 * Reads [body] into [requestBody] for the handler; never throws but for a cancellation of its own. A body that is malformed
 * takes [response], the handler's, from it before the handler can see that ([CountedOutput.detach]).
 */
private suspend fun readRequestBody(
    body: RequestBody,
    requestBody: ByteChannel,
    response: CountedOutput,
): BodyOutcome =
    try {
        bodyReadStartForTest?.invoke()
        // complete before the handler can see the end: a chunked decoder closes its output itself
        body.framing.readBody(body.input, HandlerBody(requestBody, body, response), body.input.allowBareLf) { body.complete = true }
        BodyOutcome.Complete
    } catch (_: BodyGivenUp) {
        BodyOutcome.Abandoned
    } catch (cause: RequestBodyTimeout) {
        // the handler sees it through its read and is answered 408 (H1CallPhase); no further request on this connection,
        // and its response says so (the input completed `bodyTimedOut` before failing)
        requestBody.close(ChannelReadException("Failed to read request body", cause))
        BodyOutcome.TimedOut
    } catch (cause: CancellationException) {
        requestBody.close(ChannelReadException("Failed to read request body", cause))
        // the read was stopped; a cancellation that is not this coroutine's own is what the connection's input failed with
        currentCoroutineContext().ensureActive()
        BodyOutcome.ClientGone(IOException("the connection failed: ${cause.message}", cause))
    } catch (cause: Throwable) {
        // a malformed chunked body is an IOException too, but the client's mistake on a live connection, not its loss: the
        // pipeline answers 400 and closes whether or not the handler reads, and the handler's read fails with
        // [MalformedRequestBody]. The 400 is the pipeline's to write, once the handler (the response's writer) has stopped
        val malformed = isMalformedBody(cause)
        if (malformed) response.detach()
        requestBody.close(ChannelReadException("Failed to read request body", cause))
        if (malformed) BodyOutcome.Malformed else BodyOutcome.ClientGone(cause as IOException)
    } finally {
        requestBody.close()
    }

/**
 * The handler has ended while its body was still being read: a rest that is not worth reading ends the connection (the
 * reader is stopped); a small one ([RequestBody.endsConnectionAtResponse], decided by the response's head) is read and
 * dropped to its end, so the next request can follow.
 */
private suspend fun settleUnreadBody(
    body: RequestBody,
    reader: Deferred<BodyOutcome>,
    requestBody: ByteChannel,
): BodyOutcome {
    val dropped = !body.endsConnectionAtResponse()
    // joined: the reader must be off the input before anything else reads it (ByteChannel has one reader)
    if (!dropped) reader.cancelAndJoin()
    // the body is nobody's any more: the reader drops what still comes ([HandlerBody]). Read from here instead, the rest was
    // shared with whatever the handler left behind (a copy in another scope), whose end of the body, or read of it, failed
    // this read and the connection with it
    requestBody.cancel(IOException("The handler ended before reading the request body"))
    return if (dropped) reader.await() else BodyOutcome.Abandoned
}

/**
 * Whether the connection ends after the response to a request of [version] with the Connection field lines
 * [connection]: one with the `close` option (RFC 9112 section 9.6: the server MUST close after the response), in a list
 * and in any case, also next to `keep-alive`, or an HTTP/1.0 request without `keep-alive` (section 9.3, RFC 9112
 * appendix C.2.2). Ktor's `ConnectionOptions` read only the first line and took `keep-alive` over `close`, and an unknown
 * option alone as `keep-alive`. [H1Response] says `close` in the response whenever this holds.
 */
internal fun requestEndsConnection(
    version: HttpProtocolVersion?,
    connection: List<String>,
): Boolean = requestEndsConnection(version, connectionOptions(connection))

/** [requestEndsConnection] for the request's connection options [options], as [connectionOptions] reads them. */
internal fun requestEndsConnection(
    version: HttpProtocolVersion?,
    options: Set<String>,
): Boolean {
    if ("close" in options) return true
    return version != HttpProtocolVersion.HTTP_1_1 && "keep-alive" !in options
}

/**
 * Whether a request of [method] with the Upgrade field lines [upgrade] and the connection options [options] offers to
 * switch protocols (RFC 9110 section 7.8): a GET (the only method Ktor's upgrades answer) whose Upgrade lists at least one
 * protocol and whose Connection carries the `upgrade` option, which a sender of Upgrade MUST send. An Upgrade of only
 * empty list elements names no protocol to switch to (the server MUST NOT switch to one the client did not indicate).
 * The Upgrade of an HTTP/1.0 request never gets here: [requestFields] drops it, as the server MUST ignore it.
 */
internal fun offersUpgrade(
    method: String,
    upgrade: List<String>,
    options: Set<String>,
): Boolean = method == "GET" && "upgrade" in options && fieldListElements(upgrade).isNotEmpty()
