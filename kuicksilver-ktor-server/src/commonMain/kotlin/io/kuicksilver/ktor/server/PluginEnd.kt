// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.http.HttpStatusCode
import io.ktor.server.application.PipelineCall
import io.ktor.server.application.call
import io.ktor.server.engine.EnginePipeline
import io.ktor.server.http.content.HttpStatusCodeContent
import io.ktor.server.response.ApplicationSendPipeline
import io.ktor.server.routing.RoutingCall
import io.kuicksilver.ktor.server.h1.routingCallOf
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/** What a response of this engine, on any protocol, tells [endForPlugins]. */
internal interface PluginEndResponse {
    /**
     * The application's pipeline has the call, and the plugins there have not heard of its end: from Ktor, once the send
     * pipeline is past the engine's own send ([markPluginEnds]), or from [endForPlugins].
     */
    var pluginsWait: Boolean

    /** The final response's head went out. */
    val headSent: Boolean

    /**
     * Commits the response with [status] and sends nothing: from then on Ktor's engine interceptor takes the call for
     * handled, so whatever still answers it sends nothing either. A response committed already only gets the status.
     */
    fun commitUnsent(status: HttpStatusCode)
}

/**
 * "Client Closed Request", the status nginx logs for a request whose client left before the response: no registered one
 * says it, and it never goes out. It is what plugins and `requestEnded` see of a call that was cancelled without a response.
 */
internal val CLIENT_CLOSED_REQUEST = HttpStatusCode(499, "Client Closed Request")

/** How long the plugins' ends may take in all, for a call nobody waits for ([KuicksilverApplicationEngine.pluginEndWait]). */
internal val PLUGIN_END_WAIT = 5.seconds

/**
 * Marks the calls whose plugins hear of the end from Ktor's send pipeline. `BaseApplicationEngine` puts the engine's send
 * first into [ApplicationSendPipeline.Engine]; this comes right after it, ahead of every plugin's interceptor there, so
 * it runs exactly when they do: once the send returned, never when it failed.
 */
internal fun EnginePipeline.markPluginEnds() {
    sendPipeline.intercept(ApplicationSendPipeline.Engine) {
        val response = call.response as? PluginEndResponse ?: engineResponseOf(call) as? PluginEndResponse
        response?.pluginsWait = false
    }
}

private fun engineResponseOf(call: PipelineCall) =
    call.attributes.getOrNull(io.ktor.server.engine.BaseApplicationResponse.EngineResponseAttributeKey)

/**
 * Whether a call that ends with [failure] has nobody left to answer: it was cancelled (this coroutine is the call's), or its
 * connection failed. Asked before the engine resets the call's stream: over HTTP/2 the reset itself cancels the call.
 */
internal suspend fun callIsGone(failure: Throwable?): Boolean = !currentCoroutineContext().isActive || failure is IOException

/**
 * Tells the plugins of the call that it is over, when Ktor did not. A plugin hears of it after the engine's send, in the
 * send pipeline ([ApplicationSendPipeline.Engine]: Ktor's `ResponseSent` hook, CallLogging's own): MicrometerMetrics lowers
 * its gauge of active requests there, CallLogging writes its line, DoubleReceive deletes its files. A call that was
 * cancelled under its handler sends nothing, and one whose response was cut fails in the engine's send, so for those Ktor
 * does not run it.
 *
 * The engine's call sites run this when the pipeline is over. The response is committed without a byte on the wire
 * ([PluginEndResponse.commitUnsent]), then the interceptors of that one phase run, those of the call's route among them.
 * The phases before it do not: StatusPages, compression, an application's transformations work on a response that goes
 * out, and here none does. A response that never went out ends as [CLIENT_CLOSED_REQUEST] when the call is [gone]
 * ([callIsGone]), else as 500, and one whose head went out keeps its status. An interceptor that fails is logged, one that
 * does not return is given up after [wait]; neither fails the call.
 */
internal suspend fun PipelineCall.endForPlugins(
    gone: Boolean,
    wait: Duration,
) {
    val response = response as? PluginEndResponse ?: return
    if (!response.pluginsWait) return
    response.pluginsWait = false
    val log = application.environment.log
    try {
        if (!response.headSent) response.commitUnsent(if (gone) CLIENT_CLOSED_REQUEST else HttpStatusCode.InternalServerError)
        // the routing call's pipeline is the application's with the interceptors of its route
        val routed = (routingCallOf(this) as? RoutingCall)?.pipelineCall ?: this
        val ends = ApplicationSendPipeline(application.developmentMode)
        for (interceptor in routed.response.pipeline.interceptorsForPhase(ApplicationSendPipeline.Engine)) {
            ends.intercept(ApplicationSendPipeline.Engine, interceptor)
        }
        // the call's coroutine is cancelled as a rule, and CallLogging suspends (its MDC)
        withContext(NonCancellable) {
            withTimeoutOrNull(wait) {
                ends.execute(routed, HttpStatusCodeContent(routed.response.status() ?: HttpStatusCode.InternalServerError))
            } ?: log.warn("${request.local.uri}: a plugin did not return from the end of the call within $wait")
        }
    } catch (e: Throwable) {
        runCatching { log.warn("${request.local.uri}: a plugin failed at the end of the call", e) }
    }
}
