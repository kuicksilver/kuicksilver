// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.Job
import kotlinx.coroutines.Runnable
import kotlin.concurrent.Volatile
import kotlin.coroutines.ContinuationInterceptor
import kotlin.coroutines.CoroutineContext

/**
 * The `engineContext` of one upgrade (`OutgoingContent.ProtocolUpgrade.upgrade`). Ktor's `WebSocketUpgrade` runs everything
 * of a session on it, the application's handler too, and never looks at the `userContext`. The handler may block, so it
 * belongs on the threads of the calls ([calls]); the loops that read and write the session's frames, answer its Pings and
 * send its own do not, and belong on the engine's ([engine]): a handler that blocks waits for the frames they bring.
 *
 * Ktor names those loops ([FRAME_LOOPS]), but for one: on the JVM a raw session hands each frame on in a coroutine with the
 * session's own name ([SESSION]), which a coroutine the application starts in a raw session has too. That one starts with
 * the session, before its handler ([HANDLER]), and nothing of the application's does. Whatever else there is, an upgrade
 * that is not Ktor's WebSocket included, runs on [calls].
 */
internal class UpgradeDispatcher(
    engine: CoroutineContext,
    calls: CoroutineContext,
) : CoroutineDispatcher() {
    private val engine = engine[ContinuationInterceptor] as CoroutineDispatcher
    private val calls = calls[ContinuationInterceptor] as CoroutineDispatcher

    // both written on the thread that starts the session, before the coroutines that read them are dispatched
    @Volatile private var relay: Job? = null

    @Volatile private var handlerStarted = false

    private fun of(context: CoroutineContext): CoroutineDispatcher {
        val name = context[CoroutineName]?.name
        if (name in FRAME_LOOPS) return engine
        if (name == HANDLER) handlerStarted = true
        if (name != SESSION) return calls
        val job = context[Job]
        if (relay == null && !handlerStarted) relay = job
        return if (job != null && job === relay) engine else calls
    }

    override fun dispatch(
        context: CoroutineContext,
        block: Runnable,
    ) = of(context).dispatch(context, block)

    override fun toString(): String = "UpgradeDispatcher(engine=$engine, calls=$calls)"

    /** Names of ktor-websockets and ktor-server-websockets 3.6.3 (docs/ktor-internal-api.md). */
    private companion object {
        /** `WebSocketReader`, `WebSocketWriter`, `ponger` and `pinger`. */
        val FRAME_LOOPS = setOf("ws-reader", "ws-writer", "ws-ponger", "ws-pinger")

        /** `RawWebSocketJvm` and `RawWebSocketCommon`. */
        const val SESSION = "raw-ws"

        /** `WebSocketUpgrade`. */
        const val HANDLER = "raw-ws-handler"
    }
}
