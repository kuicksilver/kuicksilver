// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
    io.kuicksilver.annotations.ExperimentalKuicksilverApi::class,
    kotlin.concurrent.atomics.ExperimentalAtomicApi::class,
)

package io.kuicksilver.ktor.client.h2

import io.ktor.client.call.UnsupportedContentTypeException
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.client.request.ResponseAdapterAttributeKey
import io.ktor.http.HeadersBuilder
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.util.date.GMTDate
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.runtime.H2ClientStream
import io.kuicksilver.http2.runtime.Http2Exception
import io.kuicksilver.http3.message.PriorityField
import io.kuicksilver.io.keptCause
import io.kuicksilver.ktor.client.Activity
import io.kuicksilver.ktor.client.CallHeldBody
import io.kuicksilver.ktor.client.ConsumedBody
import io.kuicksilver.ktor.client.DeclaredLengthBody
import io.kuicksilver.ktor.client.EngineEvents
import io.kuicksilver.ktor.client.ExpectationFailedRepeat
import io.kuicksilver.ktor.client.KuicksilverEngineConfig
import io.kuicksilver.ktor.client.MisdirectedRepeat
import io.kuicksilver.ktor.client.NeverIndexKey
import io.kuicksilver.ktor.client.NeverIndexedReceivedKey
import io.kuicksilver.ktor.client.PriorityUpdater
import io.kuicksilver.ktor.client.PriorityUpdaterKey
import io.kuicksilver.ktor.client.RequestBodySource
import io.kuicksilver.ktor.client.StatusRepeat
import io.kuicksilver.ktor.client.TransportProgress
import io.kuicksilver.ktor.client.baseConnectTimeoutMillis
import io.kuicksilver.ktor.client.bodyGoesAgain
import io.kuicksilver.ktor.client.bodySocketTimeoutMillis
import io.kuicksilver.ktor.client.claimSentRepeat
import io.kuicksilver.ktor.client.connectTimeoutException
import io.kuicksilver.ktor.client.connectTimeoutMillis
import io.kuicksilver.ktor.client.drainStall
import io.kuicksilver.ktor.client.h1.CONTINUE_TIMEOUT
import io.kuicksilver.ktor.client.h1.expectsContinue
import io.kuicksilver.ktor.client.h3.H3Pool.Companion.authority
import io.kuicksilver.ktor.client.h3.H3Pool.Companion.bodyChannel
import io.kuicksilver.ktor.client.h3.H3Pool.Companion.headersOf
import io.kuicksilver.ktor.client.h3.H3Pool.Companion.isReplayable
import io.kuicksilver.ktor.client.h3.KeptRequestBodyKey
import io.kuicksilver.ktor.client.ownDispatcher
import io.kuicksilver.ktor.client.priority
import io.kuicksilver.ktor.client.requestTarget
import io.kuicksilver.ktor.client.responseStatusOf
import io.kuicksilver.ktor.client.sentContent
import io.kuicksilver.ktor.client.socketTimeoutException
import io.kuicksilver.ktor.client.socketTimeoutMillis
import io.kuicksilver.ktor.client.statusRepeatOf
import io.kuicksilver.ktor.client.time
import io.kuicksilver.ktor.client.withSocketInactivityTimeout
import io.kuicksilver.ktor.client.withSocketTimeout
import io.kuicksilver.quic.StreamPriority
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.CoroutineContext
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeMark

/** The server did not process the request ([cause] says how): it may go again on another connection (RFC 9113 section 8.7). */
internal class H2NotProcessed(
    override val cause: Http2Exception,
    /** A body that cannot be produced again was (partly) taken: the request cannot go again. */
    val bodyConsumed: Boolean,
    /**
     * The call's own wait for the server's preface ended first: the connect budget is spent, so the pool makes no repeat of
     * it, on this connection or another.
     */
    val setupTimedOut: Boolean = false,
) : Exception(cause.message, cause)

/** `cookie` alone, never indexed on a connection other origins may share (one set for every request). */
private val COOKIE_ONLY: Set<String> = setOf("cookie")

/**
 * The fields of [data] that go on [conn] as literals never indexed (RFC 7541 section 6.2.3): the ones the request marked
 * (`neverIndex`), and on a connection other origins may share also `cookie`, so that no cookie enters the HPACK table
 * those origins' requests share (RFC 7541 section 7.1, ADR-0018). The one rule for every request on an HTTP/2
 * connection, whatever opens its stream (a request, a WebSocket's Extended CONNECT).
 */
internal fun neverIndexedOn(
    conn: H2Conn,
    data: HttpRequestData,
): Set<String> {
    val marked = data.attributes.getOrNull(NeverIndexKey)
    return when {
        !conn.mayCarryOthers -> marked.orEmpty()
        marked.isNullOrEmpty() -> COOKIE_ONLY
        else -> marked + "cookie"
    }
}

/** The server asked for HTTP/1.1 (HTTP_1_1_REQUIRED, RFC 9113 section 7). */
internal class H2Http11Required(
    override val cause: Http2Exception,
    /** As [H2NotProcessed.bodyConsumed]. */
    val bodyConsumed: Boolean,
    /**
     * The request may go again over HTTP/1.1: the server provably did not process it, or it is idempotent with a body
     * that can be sent again (RFC 9110 section 9.2.2), whether the server answered on its stream (RST_STREAM) or for the
     * whole connection (GOAWAY). Otherwise the call fails with [io.kuicksilver.ktor.client.Http11RequiredException]; the
     * route is marked either way.
     */
    val mayRepeat: Boolean,
) : Exception(cause.message, cause)

/** The server reset this stream with HTTP_1_1_REQUIRED. */
private fun isStreamHttp11Required(e: Http2Exception): Boolean =
    e is Http2Exception.StreamReset && e.byPeer && e.code == Http2ErrorCode.HTTP_1_1_REQUIRED

/**
 * Runs [release] (a stream's) where its exception has nowhere to go: a completion handler or a coroutine without a parent
 * would pass it to the uncaught-exception handler (fatal to an Android app). A release that throws gave the stream and
 * its slot back all the same (the exception is an engine callback's), so the call is not affected: it is logged at
 * [io.kuicksilver.quic.LogLevel.Warn], as the engine's other internal failures.
 */
internal inline fun releaseLogged(
    events: EngineEvents,
    stream: H2ClientStream,
    release: () -> Unit,
) {
    try {
        release()
    } catch (e: Throwable) {
        logReleaseFailure(events, stream, e)
    }
}

/**
 * Runs [release] while [failure] is in flight: an exception of the release is suppressed under it, never in its place,
 * and logged as by [releaseLogged], since a [failure] that is a cancellation (the caller's, a request timeout) is never
 * reported with what it carries.
 */
internal inline fun releaseUnder(
    events: EngineEvents,
    stream: H2ClientStream,
    failure: Throwable,
    release: () -> Unit,
) {
    try {
        release()
    } catch (e: Throwable) {
        if (e !== failure) failure.addSuppressed(e)
        logReleaseFailure(events, stream, e)
    }
}

/** [e], a release's exception for [stream], at Warn; a logger that throws is ignored. */
internal fun logReleaseFailure(
    events: EngineEvents,
    stream: H2ClientStream,
    e: Throwable,
) {
    runCatching {
        if (events.logger.isEnabled(io.kuicksilver.quic.LogLevel.Warn)) {
            events.logger.log(
                io.kuicksilver.quic.LogLevel.Warn,
                "the release of HTTP/2 stream ${stream.id} failed; the stream was given back",
                e,
            )
        }
    }
}

/**
 * The progress of a request body on [stream] that its source does not show: content already taken waits in the connection
 * for its turn behind other requests', which is no stall of the server's while the connection moves.
 */
private class SendProgress(
    private val stream: H2ClientStream,
) : TransportProgress {
    override suspend fun movedAt(): Long = stream.sendMovedAt

    override fun millisSince(at: Long): Long = stream.millisSince(at)
}

/** The request's priority: [priority] (the builder's), else a valid raw `Priority` header, else the defaults. */
private fun localPriority(data: HttpRequestData): StreamPriority =
    data.priority
        ?: data.headers
            .getAll("Priority")
            ?.joinToString(", ")
            ?.takeIf { PriorityField.isSignal(it) }
            ?.let { PriorityField.parse(it) }
        ?: StreamPriority.Default

/**
 * The request's regular fields for HTTP/2 (RFC 9113 section 8.2): lowercase names, no connection-specific fields (RFC 9110
 * section 7.6.1), no `proxy-authorization` (the proxy's, sent on the CONNECT only, RFC 9110 section 11.7.2: HTTP/2 goes to
 * the origin, over TLS or h2c, directly or through a tunnel) and no `host` (`:authority` carries it, section 8.3.1),
 * `content-length` when the body knows its length; all as `H3Pool.HOP_BY_HOP` filters them; the request's own
 * priority as the end-to-end `priority` field (RFC 9218 section 5; the core adds the RFC 7540 signal of section 2.1.1).
 */
private fun h2Fields(data: HttpRequestData): List<Pair<String, String>> {
    val fields = headersOf(data).fields
    val p = data.priority?.let { PriorityField.format(it) } ?: return fields
    return fields + ("priority" to p)
}

/**
 * One exchange on a stream of [conn] (reserved by the caller, which also emitted `connectionAcquired`). The request body
 * goes in its own coroutine while the response head is awaited, within the server's flow-control windows; the socket
 * timeout covers both as inactivity (a body that keeps moving, or waits only for its turn behind other requests' on a
 * connection that moves, never times out), and each wait of the body for the server's window until the response head
 * came; from then on the response decides, whose reads have the same timeout, as over HTTP/1.1 and HTTP/3. The stream is
 * released when the call ends (its body read or abandoned): one whose response is not all there is reset with CANCEL, one that
 * lacks only the server's END_STREAM is left open for it a little longer.
 *
 * Throws [H2NotProcessed] when the server provably did not process the request (only after the body could be sent
 * again) and [H2Http11Required] for HTTP_1_1_REQUIRED; any other failure is the call's.
 */
@OptIn(InternalAPI::class, DelicateCoroutinesApi::class)
internal suspend fun h2Exchange(
    conn: H2Conn,
    data: HttpRequestData,
    callContext: CoroutineContext,
    events: EngineEvents,
    // the engine's configuration: its socketTimeout when HttpTimeout sets none
    config: KuicksilverEngineConfig,
    // the stream is on another origin's connection (coalescing): a 421 is not the call's answer but [MisdirectedRepeat]
    misdirectedFails: Boolean = false,
    // test hook (H2Pool.continueWaitForTest): the wait of an `Expect: 100-continue` body for the answer, in place of
    // CONTINUE_TIMEOUT's
    continueWaitForTest: (suspend (H2ClientStream) -> Unit)? = null,
    // test hook (H2Pool.beforeBodyForTest): runs on the open stream, before the request's body may start
    beforeBodyForTest: (suspend (H2ClientStream) -> Unit)? = null,
    // how long the server's end is awaited once the request is written (H2Pool.serverEndWaitForTest)
    serverEndWait: Duration = SERVER_END_WAIT,
    // test hook (H2Pool.prefaceWaitForTest): the call's own wait for the server's preface, in place of its budget's end
    prefaceWaitForTest: (suspend () -> Unit)? = null,
    onReleased: (kept: Boolean) -> Unit,
): HttpResponseData {
    val requestTime = GMTDate()
    val url = data.url
    val body = data.sentContent()
    // defence in depth: KuicksilverEngine.route refuses such a body before any connection; HTTP/2 has no Upgrade (RFC 9113
    // section 8.6), so never open a stream that would go out as a request without its body
    if (body is OutgoingContent.ProtocolUpgrade) {
        onReleased(conn.client.isUsable) // the caller's reservation goes back: no stream was opened
        throw UnsupportedContentTypeException(body)
    }
    val hasBody = body !is OutgoingContent.NoContent
    // the request's own priority: its DATA (RFC 9218 section 9) and the RFC 7540 signal before the server's SETTINGS (2.1.1)
    val local = localPriority(data)
    val fields = h2Fields(data)
    // the length the request declares: its body is held to it (RFC 9113 section 8.1.1); a value that is no number is the
    // codec's to refuse
    val declaredLength = if (hasBody) fields.lastOrNull { it.first == "content-length" }?.second?.toLongOrNull() else null
    val stream: H2ClientStream =
        try {
            conn.client.open(
                data.method.value,
                url.protocol.name,
                url.authority(),
                url.requestTarget(data.method),
                fields,
                endStream = !hasBody,
                urgency = local.urgency,
                incremental = local.incremental,
                neverIndexed = neverIndexedOn(conn, data),
            )
        } catch (e: Http2Exception) {
            onReleased(conn.client.isUsable)
            if (e.notProcessed) throw H2NotProcessed(e, bodyConsumed = false)
            throw e
        } catch (e: Throwable) {
            onReleased(conn.client.isUsable)
            throw e
        }
    // the stream (and its reservation) goes back once: when the call ends, or at once when this attempt fails, so a
    // repeat never waits for the stream or the connection its own first attempt still holds
    // for HttpResponse.updatePriority: our own DATA follows the new priority in any case (as over HTTP/3), and the server
    // gets the signals it uses (RFC 9218 section 2.1.1: PRIORITY_UPDATE, an RFC 7540 PRIORITY frame, or both)
    data.attributes.put(
        PriorityUpdaterKey,
        PriorityUpdater { p ->
            stream.setPriority(p.urgency, p.incremental)
            stream.priorityUpdate(PriorityField.format(p) ?: "u=3", p.urgency)
        },
    )
    val released = kotlin.concurrent.atomics.AtomicBoolean(false)
    var sender: Job? = null

    // the channel this attempt's body is read from: the attempt ends it whenever it stops reading it, however that came
    // (its stream refused or reset, an answer before the body was sent, a failed or stalled send, the call's end), as over
    // HTTP/1.1 and HTTP/3. Whoever fills it waits for room in it for ever otherwise: a writer (one per attempt, in the
    // call's context) and with it the call's Job, which a repeat's stream is released by; for a streamed body the
    // application's own producer and its file. A streamed body that has started exists once, so no repeat wants its channel
    var source: ByteReadChannel? = null

    fun endSource(cause: Throwable?) {
        source?.cancel(keptCause(cause) ?: kotlinx.io.IOException("the HTTP/2 request body is no longer sent"))
    }

    fun release(cause: Throwable? = null) {
        if (!released.compareAndSet(false, true)) return
        sender?.cancel()
        try {
            endSource(cause) // also when the sender was cancelled before it ran; the application's channel, which may throw
        } finally {
            try {
                stream.release()
            } finally {
                // a release that throws gave the stream back all the same: connectionReleased goes out for it too
                onReleased(conn.client.isUsable)
            }
        }
    }
    val job = callContext[Job]
    if (job == null) {
        val e = IllegalStateException("a call without a Job")
        releaseUnder(events, stream, e) { release() }
        throw e
    }
    // in use until the call ends (its body read or abandoned), not just until the response head. A reader still waiting
    // sees why the call ended (the request timeout, the caller's exception), not the stream's own cancellation, as over
    // HTTP/1.1 and HTTP/3 (found by the engine interop bench against Ktor's Netty server)
    job.invokeOnCompletion { cause ->
        if (stream.onlyServerEndLeft) {
            // nothing is given up, whatever ended the call ([CallHeldBody]), and RFC 9113 section 8.1 lets a server answer before
            // it has read the request: a RST_STREAM now would drop the request's DATA still queued and may end the server's
            // work with it. The server's END_STREAM comes in a frame of its own; the stream stays open until then, within a bound
            if (cause != null) stream.body.cancel(cause)
            GlobalScope.launch(config.ownDispatcher + CoroutineName("kuicksilver-h2-server-end"), CoroutineStart.ATOMIC) {
                try {
                    awaitServerEnd(stream, maxOf(config.pool.drainStall(), MIN_DRAIN_STALL), serverEndWait, config.time.markNow())
                } finally {
                    releaseLogged(events, stream) { release(cause) }
                }
            }
            return@invokeOnCompletion
        }
        if (cause != null) stream.body.cancel(cause)
        releaseLogged(events, stream) { release(cause) }
    }
    val socketMillis = data.socketTimeoutMillis(config)
    val activity = socketMillis?.let { Activity() }
    var bodyStarted = false
    var held: ByteReadChannel? = null
    // the connection waits for the server's preface with its full connect timeout (H1Pool); a call whose budget was capped
    // waits for it only until its budget ends, then gives its stream up as a preface miss of its own (rv-plat12 m-C)
    val prefaceCut = kotlin.concurrent.atomics.AtomicBoolean(false)
    val ownWait = data.connectTimeoutMillis(config)
    val prefaceWatch =
        if (stream.openedBeforeServerSettings && !conn.client.serverSettingsReceived && ownWait < data.baseConnectTimeoutMillis(config)) {
            GlobalScope.launch(callContext.minusKey(Job) + CoroutineName("kuicksilver-h2-preface-wait")) {
                prefaceWaitForTest?.invoke() ?: kotlinx.coroutines.delay(ownWait)
                if (!conn.client.serverSettingsReceived) {
                    prefaceCut.store(true)
                    stream.cancel()
                }
            }
        } else {
            null
        }
    try {
        val head =
            withSocketInactivityTimeout(data, socketMillis, activity, onExpiry = { stream.cancel() }, transport = SendProgress(stream)) {
                if (hasBody) {
                    beforeBodyForTest?.invoke(stream)
                    // RFC 9110 section 10.1.1: with `Expect: 100-continue` the body waits for an answer, at most CONTINUE_TIMEOUT
                    if (expectsContinue(data)) {
                        continueWaitForTest?.invoke(stream) ?: stream.awaitAnswer(CONTINUE_TIMEOUT.inWholeMilliseconds)
                    }
                    // a response head may come before the body starts, from a server that answers while it reads (RFC 9113
                    // section 8.1: "HTTP/2 allows a server to send a complete response prior to the client sending an entire
                    // request"): the body goes all the same, a server waits for the content and the END_STREAM it was promised.
                    // It stays unsent when a final answer to its expectation came without a 100: RFC 9110 section 10.1.1 has a
                    // server send that instead of the 100 when the head alone decides, so it does not wait for the content. That
                    // holds as well when the wait had timed out just before: nothing was sent yet, and the timeout is for a
                    // server that says nothing. After a 100 the server waits for the content, whatever followed. It also stays
                    // unsent when the answer sends the request elsewhere, body and all, and when the stream failed (thrown here)
                    val early = if (stream.hasResponse) stream.response().status else null
                    val unwanted =
                        early != null &&
                            (
                                (expectsContinue(data) && !stream.hasContinue) ||
                                    statusRepeatOf(early, expectsContinue = false, coalesced = misdirectedFails) != null
                            )
                    if (!unwanted) {
                        bodyStarted = true
                        val content = bodyChannel(body, callContext, data.attributes.getOrNull(KeptRequestBodyKey))
                        if (content != null) {
                            source = content
                            // a cancellation of the body's own is its failure, not the call's
                            val read = RequestBodySource(content, job)
                            // held to the content-length the request's head carries, as over HTTP/1.1 and HTTP/3
                            val checked = declaredLength?.let { DeclaredLengthBody(read, it) } ?: read
                            val counted = activity?.let { ConsumedBody(checked, it) } ?: checked
                            sender =
                                GlobalScope
                                    .launch(callContext.minusKey(Job) + CoroutineName("kuicksilver-h2-request-body")) {
                                        try {
                                            stream.sendBody(counted, stallMillis = socketMillis) {
                                                data.socketTimeoutException(socketMillis, null)
                                            }
                                        } catch (e: CancellationException) {
                                            runCatching { endSource(e) } // [release] ends it again and tells what it throws
                                            throw e
                                        } catch (e: Throwable) {
                                            runCatching { endSource(e) } // [release] ends it again and tells what it throws
                                            // the stream is reset with it, so the response read fails with it too (unless it was complete)
                                            runCatching {
                                                if (events.logger.isEnabled(io.kuicksilver.quic.LogLevel.Debug)) {
                                                    events.logger.log(
                                                        io.kuicksilver.quic.LogLevel.Debug,
                                                        "HTTP/2 request body of stream ${stream.id} failed",
                                                        e,
                                                    )
                                                }
                                            }
                                        }
                                        // sent to its end (nothing left to end), or the stream takes no more of it
                                        runCatching { endSource(null) }
                                    }
                        }
                    }
                }
                stream.response()
            }
        prefaceWatch?.cancel()
        val status = responseStatusOf(head.status, head.receivedStatus)
        // the server is not authoritative for the request here (RFC 9110 section 7.4): its answer is dropped, and the catch
        // below gives the stream back (reset with CANCEL when unfinished) before the repeat, which then does not wait for it
        // a 417 to the expectation, while the request can still be sent whole (its content not started, or made anew): it
        // goes again without the expectation (RFC 9110 section 10.1.1, SHOULD), as over HTTP/1.1; the catch below gives
        // the stream back first
        when (statusRepeatOf(head.status, expectsContinue(data), coalesced = misdirectedFails)) {
            StatusRepeat.Kind.Misdirected -> {
                throw MisdirectedRepeat(!bodyGoesAgain(body.isReplayable()) { !bodyStarted })
            }

            StatusRepeat.Kind.ExpectationFailed -> {
                if (bodyGoesAgain(body.isReplayable()) { !bodyStarted }) throw ExpectationFailedRepeat()
            }

            null -> {}
        }
        val headers = HeadersBuilder().apply { for ((n, v) in head.fields) append(n, v) }.build()
        if (head.neverIndexed.isNotEmpty()) data.attributes.put(NeverIndexedReceivedKey, head.neverIndexed)
        val noBody = data.method == HttpMethod.Head || status == HttpStatusCode.NoContent || status == HttpStatusCode.NotModified
        // the call goes on while its body is read, also when Ktor completed the call's job before (an SSE session): the
        // stream is released only then (CallHeldBody)
        val bodyChannel: ByteReadChannel =
            if (noBody) {
                ByteReadChannel.Empty
            } else {
                CallHeldBody
                    .of(
                        stream.body.withSocketTimeout(data, data.bodySocketTimeoutMillis(config, headers[HttpHeaders.ContentType])),
                        callContext,
                    ).also { held = it }
            }
        val responseBody: Any =
            data.attributes.getOrNull(ResponseAdapterAttributeKey)?.adapt(data, status, headers, bodyChannel, data.body, callContext)
                ?: bodyChannel
        return HttpResponseData(status, requestTime, headers, HttpProtocolVersion.HTTP_2_0, responseBody, callContext)
    } catch (e: Throwable) {
        // a body handed to no one holds the call no longer
        held?.cancel(e)
        // this attempt is over: its stream must not hold the connection or a stream slot for the repeat. The call fails
        // with e (or goes again for it) whatever the release throws
        releaseUnder(events, stream, e) { release(e) }
        prefaceWatch?.cancel()
        // RFC 9113 section 3.4: the call's own wait for the preface ended (prefaceWatch) before the connection's. A request
        // whose HEADERS had not left by then was never sent, whether its content had started or not: not processed (below)
        if (prefaceCut.load() && !bodyStarted && (e as? Http2Exception)?.notProcessed != true) {
            data.attributes.put(io.kuicksilver.ktor.client.H2PrefaceMissedKey, Unit)
            throw data.connectTimeoutException(config, e)
        }
        if (e !is Http2Exception) throw e
        // RFC 9113 section 3.4: the request's HEADERS went out before the server's preface, which never came within the
        // connect timeout (the connection ended with SETTINGS_TIMEOUT). A request without content, or whose content had not
        // started, fails as a connect timeout (HttpRequestRetry may send it again: a server that never spoke HTTP/2 to us
        // took nothing more than its head); one whose content had started fails with the connection's end itself, so that
        // nothing takes it for a request that never left. One whose HEADERS had not left yet did not reach the server: it is
        // not processed (below)
        if (conn.client.serverPrefaceMissed && stream.openedBeforeServerSettings && !bodyStarted && !e.notProcessed) {
            // the value this call was given (its ct, or the budget it was cut to: namedConnectTimeoutMillis), whoever opened the connection
            data.attributes.put(io.kuicksilver.ktor.client.H2PrefaceMissedKey, Unit)
            throw data.connectTimeoutException(config, e)
        }
        val consumed = bodyStarted && !body.isReplayable()
        // on the stream, or for the whole connection: a GOAWAY with HTTP_1_1_REQUIRED reports the streams above its last
        // one as refused (not processed), and those up to it as lost with the connection: those may have been processed
        // (RFC 9113 section 8.7) and go again only when that is safe anyway. Only a reset or a lost connection counts: a
        // malformed or too large response on such a connection is the response's failure.
        val onStream = isStreamHttp11Required(e)
        val onConnection =
            (e is Http2Exception.StreamReset || e is Http2Exception.ConnectionClosed) &&
                conn.client.goAwayCode == Http2ErrorCode.HTTP_1_1_REQUIRED
        if (onStream || onConnection) {
            // RFC 9110 section 9.2.2 (owner decision 2026-11-05): even a reset of our own stream does not prove the server
            // did not act on the request, so a POST is not sent twice behind the application's back
            // one that may have been processed goes again only as the call's one repeat (claimSentRepeat)
            val mayRepeat = e.notProcessed || data.claimSentRepeat(body.isReplayable())
            throw H2Http11Required(e, consumed, mayRepeat)
        }
        // REFUSED_STREAM twice on one connection retires it (OkHttp RealConnection.trackFailure); the streams a GOAWAY
        // refuses are not counted (the connection is going away already, and one GOAWAY may refuse many), nor the stream
        // opened before the server's SETTINGS (RFC 9113 section 3.4): it went out before the server's limit was known, and
        // section 5.1.2 lets the server refuse it under a limit of 0
        if (e is Http2Exception.StreamReset && e.byPeer && e.code == Http2ErrorCode.REFUSED_STREAM && conn.client.goAwayCode == null &&
            !stream.openedBeforeServerSettings &&
            conn.refusedStreams.addAndFetch(1) >= 2
        ) {
            conn.client.shutdown()
        }
        if (e.notProcessed) throw H2NotProcessed(e, consumed, setupTimedOut = prefaceCut.load())
        throw e
    }
}

/**
 * Returns once the server ended [stream] (or it failed), or nothing of the request has moved for [stall] before that, or for
 * [written] when all of it is written.
 */
private suspend fun awaitServerEnd(
    stream: H2ClientStream,
    stall: Duration,
    written: Duration,
    from: TimeMark,
) {
    while (true) {
        val moved = stream.sendMovedAt
        val sinceMoved = if (moved == Long.MIN_VALUE) Duration.INFINITE else stream.millisSince(moved).milliseconds
        val left = (if (stream.allWritten) written else stall) - minOf(from.elapsedNow(), sinceMoved)
        if (left <= Duration.ZERO) return
        // nothing wakes this at the last write: it looks again before the shorter bound from there can have passed
        if (withTimeoutOrNull(minOf(left, written)) { stream.awaitServerEnd() } != null) return
    }
}

/** How long the server's END_STREAM is awaited once nothing of the request is left to write: a stream of its limit is held. */
internal val SERVER_END_WAIT = 1.seconds

/**
 * The least bound of [awaitServerEnd] for a request not all written: TCP's first two retransmissions at its least timeout
 * (RFC 6298 section 2.4).
 */
private val MIN_DRAIN_STALL = 3.seconds
