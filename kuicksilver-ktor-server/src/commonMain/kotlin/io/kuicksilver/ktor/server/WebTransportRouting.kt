// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.http.Url
import io.ktor.http.content.OutgoingContent
import io.ktor.server.application.ApplicationCall
import io.ktor.server.request.host
import io.ktor.server.request.port
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.RouteSelector
import io.ktor.server.routing.RouteSelectorEvaluation
import io.ktor.server.routing.RoutingResolveContext
import io.ktor.server.routing.route
import io.ktor.util.AttributeKey
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3ServerRequest
import io.kuicksilver.http3.WebTransportSession
import io.kuicksilver.http3.acceptWebTransport
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlin.coroutines.CoroutineContext

/**
 * The application code a session ends with when its [webTransport] handler throws; the reason is empty, so nothing of
 * the exception reaches the client. It shares the application's code space (0..2^32-1): a handler that closes with 1
 * itself looks the same to the client, so applications that tell the two apart use other codes for their own closes.
 */
@ExperimentalKuicksilverApi
public const val WEB_TRANSPORT_HANDLER_FAILED: Long = 1

/**
 * Serves WebTransport sessions (draft-ietf-webtrans-http3-17) on [path]: an Extended CONNECT whose `:protocol` is
 * `webtransport-h3` or `webtransport`, over HTTP/3, on an engine with `webTransport = true`. Nothing else matches the
 * route: HTTP/1.1 requests and other CONNECTs go on to the routes that follow, and a WebTransport request without a
 * matching route gets Ktor's 404 (one that another route answers with a 2xx gets 501: no session was accepted).
 *
 * [checkOrigin] sees the request's `origin` field (null when absent) and refuses the session with 403 when it returns
 * false; the default, [sameHostOrigin], admits the server's own origin and clients that send none (browsers always
 * do). The server picks the first of [protocols] (its preference order) the client offers, if any. Then the session is
 * accepted (200) and [handler] runs; when it returns the session is closed with code 0, when it throws with
 * [WEB_TRANSPORT_HANDLER_FAILED] and an empty reason, and the exception goes on to Ktor as a failed call does. Closing
 * resets the session's streams still open, so a handler that serves more than one exchange returns only after
 * `session.closed` completed (accept loops end on `WebTransportException.SessionClosed`), not right after its first
 * stream, whose echo could otherwise be reset before it arrives. A client that offers none of [protocols] gets the
 * session all the same, with a null `protocol`.
 */
@ExperimentalKuicksilverApi
public fun Route.webTransport(
    path: String,
    protocols: List<String> = emptyList(),
    checkOrigin: (origin: String?, call: ApplicationCall) -> Boolean = ::sameHostOrigin,
    handler: suspend (WebTransportSession) -> Unit,
): Route =
    route(path, HttpMethod("CONNECT")) {
        createChild(WebTransportSelector).handle {
            val request = call.attributes[WebTransportRequestKey]
            if (!checkOrigin(request.headers["origin"], call)) {
                call.respond(HttpStatusCode.Forbidden)
                return@handle
            }
            val protocol = protocols.firstOrNull { it in request.availableProtocols }
            call.respond(WebTransportUpgrade(protocol, handler))
        }
    }

/**
 * The default origin check of [webTransport]: no `origin` field (a client that is no browser), or an `http` or `https`
 * origin whose host and port are the request's (`:authority`, default ports filled in by scheme). The opaque origin
 * `null` (a sandboxed page, a `file:` page) and other schemes are refused.
 */
@ExperimentalKuicksilverApi
public fun sameHostOrigin(
    origin: String?,
    call: ApplicationCall,
): Boolean {
    if (origin == null) return true
    if (!origin.startsWith("https://") && !origin.startsWith("http://")) return false // "null" and other schemes
    val u =
        try {
            Url(origin)
        } catch (_: Exception) {
            return false
        }
    return u.host.equals(call.request.host(), ignoreCase = true) && u.port == call.request.port()
}

/** Set by the engine on an HTTP/3 WebTransport CONNECT: the request the session is accepted on. */
internal val WebTransportRequestKey = AttributeKey<Http3ServerRequest>("kuicksilver.WebTransportRequest")

/** Matches only calls the engine marked as WebTransport requests. */
private object WebTransportSelector : RouteSelector() {
    override suspend fun evaluate(
        context: RoutingResolveContext,
        segmentIndex: Int,
    ): RouteSelectorEvaluation =
        if (context.call.attributes.contains(WebTransportRequestKey)) {
            RouteSelectorEvaluation.Transparent
        } else {
            RouteSelectorEvaluation.FailedParameter
        }

    override fun toString(): String = "(WebTransport)"
}

/**
 * The route's answer: the engine's HTTP/3 response accepts the session with the headers Ktor gathered and runs
 * [handler] ([acceptAndRun]); [upgrade] is never called by this engine.
 */
internal class WebTransportUpgrade(
    private val protocol: String?,
    private val handler: suspend (WebTransportSession) -> Unit,
) : OutgoingContent.ProtocolUpgrade() {
    override suspend fun upgrade(
        input: ByteReadChannel,
        output: ByteWriteChannel,
        engineContext: CoroutineContext,
        userContext: CoroutineContext,
    ): Job = throw UnsupportedOperationException("a WebTransport session is accepted by the Kuicksilver engine over HTTP/3 only")

    /**
     * Accepts the session on [request] and runs the handler; [answered] runs once the stream has its answer, with the
     * status that went out (200, or 400 for a request the client could not make).
     */
    suspend fun acceptAndRun(
        request: Http3ServerRequest,
        headers: Http3Headers,
        /** Hears, once, that a draft-14 peer left the session without credit ([watchCreditStall]): the engine logs it. */
        onCreditStall: (String) -> Unit = {},
        /** Test hook: runs once a handler that threw has had its session closed, before its exception is thrown on. */
        afterFailureClosedForTest: (suspend () -> Unit)? = null,
        answered: (status: Int) -> Unit = {},
    ) {
        val session =
            try {
                request.acceptWebTransport(headers, protocol).also { answered(200) }
            } catch (_: Http3Exception.Settings) {
                answered(400)
                return // the client's fault (no SETTINGS or datagrams): it was answered with 400
            } catch (_: Http3Exception.MessageError) {
                answered(400)
                return // the client's fault (a request that rules out capsules): answered with 400
            }
        val watch = watchCreditStall(session, onCreditStall)
        try {
            handler(session)
        } catch (e: Throwable) {
            val code = if (e is CancellationException) 0L else WEB_TRANSPORT_HANDLER_FAILED
            withContext(NonCancellable) {
                runCatching { session.close(code) }
                afterFailureClosedForTest?.invoke()
            }
            throw e
        } finally {
            watch?.dispose()
        }
        // the handler returned: the session is closed with code 0, and close() waits for the peer's FIN. A client that
        // leaves once it read the close (its connection's end abandons the request) cancels that wait; the CONNECT is ended
        // in the connection's scope all the same, and the call, answered and closed cleanly, is not failed by it, as any call
        // answered before its cancellation. A session that ended otherwise (the connection lost under it, before any close)
        // keeps the cancellation as its call's failure; one whose cancellation has not come yet, or never does (the client
        // reset or stopped the CONNECT stream and its connection goes on), ends as cancelled by the session's end
        try {
            session.close()
        } catch (_: CancellationException) {
            // decided below, by how the session ended
        }
        if (!endedCleanly(session)) {
            currentCoroutineContext().ensureActive()
            abruptEnd(session)?.let { throw CancellationException("the WebTransport session was cut: ${it.message}", it) }
        }
    }
}

/** [session] is over, closed by either side (WT_CLOSE_SESSION or FIN) with no failure: no lost connection, no reset. */
@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
private fun endedCleanly(session: WebTransportSession): Boolean =
    session.closed.isCompleted && !session.closed.isCancelled && session.closed.getCompleted().cause == null

/** What ended [session] abruptly; null while it is open, and after a clean end. */
@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
private fun abruptEnd(session: WebTransportSession): Throwable? =
    if (!session.closed.isCompleted) null else session.closed.getCompletionExceptionOrNull() ?: session.closed.getCompleted().cause

/**
 * Calls [report] once when [session] says a draft-14 peer left it without flow-control credit
 * (`WebTransportDiagnostics.creditStall`); null for a session that cannot say. Dispose the handle when the session's
 * handler is done. [report] runs inside the session's own coroutine: what it throws (a failing logger) is dropped.
 */
@OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)
internal fun watchCreditStall(
    session: WebTransportSession,
    report: (String) -> Unit,
): kotlinx.coroutines.DisposableHandle? {
    val stall = (session as? io.kuicksilver.http3.WebTransportDiagnostics)?.creditStall ?: return null
    return stall.invokeOnCompletion { e -> if (e == null) logGuarded { report(stall.getCompleted()) } }
}
