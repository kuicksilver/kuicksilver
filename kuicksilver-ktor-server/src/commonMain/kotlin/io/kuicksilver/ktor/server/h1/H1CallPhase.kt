// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server.h1

import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.engine.EnginePipeline
import io.ktor.server.engine.handleFailure
import io.ktor.server.engine.logError
import io.ktor.server.response.respondText
import io.ktor.util.AttributeKey
import io.ktor.util.cio.ChannelIOException
import io.ktor.util.pipeline.PipelinePhase
import io.ktor.util.pipeline.execute
import io.kuicksilver.ktor.network.MAX_CAUSE_DEPTH
import io.kuicksilver.ktor.server.PluginEndResponse
import io.kuicksilver.ktor.server.contentFailure
import io.kuicksilver.ktor.server.ownFailure
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext

/** The phase of [installH1CallHandling], just before Ktor's own `EnginePipeline.Call`. */
private val H1CallPhase = PipelinePhase("KuicksilverH1Call")

/**
 * Runs the application for a call of this engine (HTTP/1.1, HTTP/2 or HTTP/3) in place of Ktor's default engine phase
 * (`defaultEnginePipeline`), which it follows with two differences. One phase for the three protocols: until 0.3.0-rc1
 * HTTP/3 calls went on to Ktor's, so a fix made here (the 408, the quiet end of a cancelled call) never reached them.
 *
 * - A request whose body stopped arriving ([RequestBodyTimeout] in the failure's causes) is answered `408 Request
 *   Timeout` with a fixed body and `Connection: close`, when nothing has answered it yet: the application, StatusPages
 *   included, runs first and its own answer stays. Ktor's handling maps no exception to 408 and would send a 500 with
 *   the exception's message; doing it per call also leaves any other request's 500 alone.
 * - The request body is not read to its end after the application (Ktor discards whatever is left, of any size): the
 *   connection's pipeline settles a body the handler left unread (it drains up to a cap or ends the connection); on
 *   HTTP/2 the released stream is reset (CANCEL), or stopped with NO_ERROR after a complete response; on HTTP/3 the
 *   request stream is stopped with H3_NO_ERROR once the response is complete (RFC 9114 section 4.1).
 *
 * As in Ktor's phase, a failure that is the connection's own (a `ChannelIOException`: the client went away) is only
 * logged (`logError`), and kept as the call's failure for the call site ([keptCallFailure]); every other one goes to
 * `handleFailure` with the routing call when there is one (logging, then a status from `defaultExceptionStatusCode`),
 * and is kept as well when the response was committed before it (nothing can answer it then: a cut response). Whatever
 * the application throws once the call's own coroutine was cancelled (the client reset the stream or went away, the
 * engine is stopping) is only logged too (a cancellation at debug) and ends the phase without throwing: past this phase
 * Ktor's last-resort handler would log it as an unhandled server error at ERROR (with its stack trace, per cancelled
 * request) and try a 500 on the dead stream. The engine's call sites go on with that failure after the pipeline
 * ([failureAfterPipeline]). The phase always ends with `finish()`, so interceptors that someone else added to
 * `EnginePipeline.Call` do not run for this engine's calls.
 */
internal fun EnginePipeline.installH1CallHandling() {
    insertPhaseBefore(EnginePipeline.Call, H1CallPhase)
    intercept(H1CallPhase) {
        val call =
            context as? H1Call ?: context as? io.kuicksilver.ktor.server.h2.H2Call
                ?: context as? io.kuicksilver.ktor.server.h3.H3Call ?: return@intercept
        (call.response as? PluginEndResponse)?.pluginsWait = true
        try {
            call.application.execute(call)
        } catch (thrown: Throwable) {
            val error =
                call.ownFailureBefore(thrown) ?: (if (thrown is CancellationException) call.failureBehindCancellation() else null) ?: thrown
            if (!currentCoroutineContext().isActive) {
                // the call's own coroutine was cancelled under it (the client's RST_STREAM, its connection gone, the
                // engine stopping): nobody is left to answer, and a cancellation is not a failure of the application.
                // Thrown on from here it would reach Ktor's last-resort handler (setupFallbackResponse,
                // EnginePipeline.Before), which logs whatever leaves an unanswered call as "Unhandled server error" at
                // ERROR, with its stack, and tries a 500 on the dead stream. Logged as Ktor's own phase logs it
                // (logError: a cancellation or an I/O failure at debug, the application's own exception at ERROR); the
                // engine's call site throws it again after the pipeline (failureAfterPipeline), so the call still ends
                // with it as its failure, and only then: a call answered before its cancellation is not failed by it
                call.attributes.put(KeptCallFailureKey, error)
                withContext(NonCancellable) { runCatching { logError(call, error) } }
                return@intercept
            }
            when {
                generateSequence(error) { it.cause }.any { it is RequestBodyTimeout } && !call.response.isCommitted -> {
                    // RFC 9110 section 15.5.9; the pipeline has marked the connection to close after this response
                    call.respondText(REQUEST_TIMEOUT_BODY, ContentType.Text.Plain, HttpStatusCode.RequestTimeout)
                }

                error is ChannelIOException -> {
                    // the connection's own failure (the client went away): only logged, but still the call's
                    // failure, which the call site reports (requestEnded) without answering it
                    logError(call, error)
                    call.attributes.put(KeptCallFailureKey, error)
                }

                else -> {
                    // a failure after the response was committed (its head went out: a streamed response the
                    // client cut, whose write failed with the connection's error, or the application's own failure
                    // mid-response) cannot be answered any more: handleFailure only logs it, and the call failed all
                    // the same, so it is kept for the call site (requestEnded) too. Dropped here, a cut response
                    // ended as a success
                    val committed = call.response.isCommitted
                    handleFailure(routingCallOf(call) ?: call, error)
                    if (committed) call.attributes.put(KeptCallFailureKey, error)
                }
            }
        } finally {
            // also when the error response fails in turn: Ktor's last-resort handler takes that exception, and the pipeline
            // would go on behind it with Ktor's own phase, which runs the application's pipeline again
            finish()
        }
    }
}

/**
 * What failed the HTTP/1.1 response of this call before [cause], a failure that came of the cancellation for a client that is
 * gone ([ClientGone] among its causes); null for any other [cause], and when the client went first. The engine cuts the
 * connection for a response that failed, and the pipeline, which sees the connection end, cancels the call, maybe before the
 * failure has got here (or while the application cleans up after it): the call then ended with "the client is gone" instead
 * of what failed its response.
 */
@OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
private fun ApplicationCall.ownFailureBefore(cause: Throwable): Throwable? {
    if (generateSequence(cause) { it.cause }.take(MAX_CAUSE_DEPTH).none { it is ClientGone }) return null
    return (response as? H1Response)?.failedWith?.let { contentFailure(it) }
}

/**
 * What this call failed with by itself, when its coroutine (this one) was cancelled for that or after it: what had failed its
 * response ([ownFailureBefore]), or what cancelled it from the inside ([ownFailure], a coroutine the application launched in
 * it). The cancellation the handler sees stands for that failure, which nothing else would log or report. Null otherwise.
 */
private suspend fun ApplicationCall.failureBehindCancellation(): Throwable? {
    val context = currentCoroutineContext()
    val cancellation = runCatching { context.ensureActive() }.exceptionOrNull() ?: return null
    return ownFailureBefore(cancellation) ?: ownFailure()
}

/**
 * Whether this call, which ends with [failure], ended by its own response ([ownFailureBefore]): its client was there until the
 * engine cut the connection for it, so the call is not [callIsGone][io.kuicksilver.ktor.server.callIsGone], cancelled or not.
 * Also when the handler caught what failed the response, or then ended with a cancellation of its own; a response that was
 * itself failed by a cancellation counts only with a [failure] that is none, for it may be the server's stop.
 */
internal fun H1Call.endedByItself(failure: Throwable?): Boolean {
    val failedWith = response.failedWith ?: return false
    return failedWith !is CancellationException || (failure != null && failure !is CancellationException)
}

/**
 * The routing call of [call], which Ktor's phase hands to `handleFailure`, and whose send pipeline has its route's
 * interceptors: Ktor keeps it under its `routingCallKey`, internal to Kotlin callers, whose name is "RoutingHandler" in 3.6
 * (docs/ktor-internal-api.md).
 */
internal fun routingCallOf(call: ApplicationCall): ApplicationCall? {
    val key = call.attributes.allKeys.firstOrNull { it.name == "RoutingHandler" } ?: return null
    @Suppress("UNCHECKED_CAST")
    return call.attributes.getOrNull(key as AttributeKey<Any>) as? ApplicationCall
}

/**
 * What [installH1CallHandling] logged and kept as the call's failure: what the application threw once its call's
 * coroutine was cancelled, or what had failed the response before that ([ownFailureBefore]), the connection's own failure
 * (a `ChannelIOException`), or a failure after the response was committed.
 */
private val KeptCallFailureKey = AttributeKey<Throwable>("KuicksilverKeptCallFailure")

/**
 * What the application threw once [this] call's coroutine was cancelled (the client's reset, its connection gone, the
 * engine stopping), the connection's own failure under the call (a `ChannelIOException`: the client went away), or a
 * failure after the response was committed (a streamed response the client cut): [installH1CallHandling] logged it and
 * ended the pipeline without throwing it, so that Ktor's last-resort handler would not log it again as an unhandled
 * server error. The engine's call site throws it after the pipeline, as the call's failure; it is already logged, and
 * nobody is left to answer, so the call site does not hand it to `handleFailure`. Null when the call ended any other
 * way, a call answered before its cancellation among them.
 */
internal fun ApplicationCall.keptCallFailure(): Throwable? = attributes.getOrNull(KeptCallFailureKey)

/**
 * The failure the engine's call site throws after the pipeline: what the call phase kept ([keptCallFailure]), or,
 * for a handler that took its call's cancellation and returned without answering, the cancellation itself, or the call's own
 * failure behind it ([failureBehindCancellation]) (kept as the
 * [keptCallFailure] from then on, so the call site does not answer it either). Null for a call that was not
 * cancelled, or that was answered before its cancellation: that one is not failed by it.
 */
internal suspend fun ApplicationCall.failureAfterPipeline(): Throwable? {
    keptCallFailure()?.let { return it }
    val context = currentCoroutineContext()
    val cancellation = runCatching { context.ensureActive() }.exceptionOrNull() ?: return null
    // a committed response is the call's answer, unless it is what failed (one refused before its head went out, say)
    if (response.isCommitted && ownFailureBefore(cancellation) == null) return null
    // a failure of the call's own that its handler kept to itself: logged here, as the call phase logs one it is thrown
    val own = failureBehindCancellation()?.also { withContext(NonCancellable) { runCatching { logError(this@failureAfterPipeline, it) } } }
    val failure = own ?: cancellation
    attributes.put(KeptCallFailureKey, failure)
    return failure
}

/** The fixed body of the 408 for a request body that stopped arriving: no exception message reaches the client. */
private const val REQUEST_TIMEOUT_BODY = "Request Timeout"
