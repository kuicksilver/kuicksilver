// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)

package io.kuicksilver.ktor.client

import io.ktor.http.Url
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicReference
import kotlin.time.TimeSource

/** What one WinHTTP PAC call (`WinHttpGetProxyForUrl`) gave, as [runWinPac] tells its outcomes apart. */
internal sealed interface WinPacCall {
    /** The script ran: its answer. */
    class Answer(
        val answer: WinPacAnswer,
    ) : WinPacCall

    /** `ERROR_WINHTTP_AUTODETECTION_FAILED`: automatic detection (DHCP, then DNS) found no script. */
    object NoWpad : WinPacCall

    /** `ERROR_WINHTTP_LOGIN_FAILURE`: the script's server asked for credentials, which were not sent. */
    object LoginFailure : WinPacCall

    /** Any other failure: the script could not be fetched or run. */
    object Failed : WinPacCall
}

/**
 * How long a WPAD detection that found no script is remembered ([WpadFailures]): 5 minutes. Windows has no event this
 * engine follows for a network change, so the detection runs again after this time, also on the same network.
 */
internal const val WPAD_RETRY_MILLIS: Long = 5 * 60_000

/**
 * Remembers for [WPAD_RETRY_MILLIS] that automatic detection (WPAD) found no script, so the lookups in that time (each
 * route the engine's cache does not hold) skip DHCP and DNS detection instead of running it again.
 */
internal class WpadFailures(
    private val clock: ExpiryClock = ExpiryClock(),
) {
    /** [failedAt]: when detection last found no script, on the network [generation] counts to (its changes). */
    private class State(
        val generation: Long,
        val failedAt: ExpiryClock.Mark?,
    )

    private val state = AtomicReference(State(0, null))

    /** Detection found no script less than [WPAD_RETRY_MILLIS] ago. */
    fun recentlyFailed(): Boolean {
        val t = state.load().failedAt ?: return false
        return clock.elapsedMillis(t) < WPAD_RETRY_MILLIS
    }

    /** The network a detection starts on: its result is recorded only while that network lasts ([failed], [found]). */
    fun network(): Long = state.load().generation

    fun failed(network: Long) = record(network, clock.mark())

    fun found(network: Long) = record(network, null)

    private fun record(
        network: Long,
        failedAt: ExpiryClock.Mark?,
    ) {
        while (true) {
            val s = state.load()
            if (s.generation != network) return // a detection of an earlier network: the new one is detected anew
            if (state.compareAndSet(s, State(network, failedAt))) return
        }
    }

    /** A network change: the next lookup runs detection again (the new network may have a script). */
    fun onNetworkChanged() {
        while (true) {
            val s = state.load()
            if (state.compareAndSet(s, State(s.generation + 1, null))) return
        }
    }
}

/**
 * The URI WinHTTP hands the script for [url] ([pacTarget]): a `wss` URL whole only with [fullWebSocketUrl], only for the
 * settings' PAC URL ([configUrl], not automatic detection, [detect]), and only when that URL is `https` or local `file`
 * ([pacUrlIsPrivate]): a script over plain `http`, or one WPAD found, is as open to the local network as WPAD itself.
 */
internal fun winPacTarget(
    url: Url,
    detect: Boolean,
    configUrl: String?,
    fullWebSocketUrl: Boolean,
): String = pacTarget(url, fullWebSocketUrl && !detect && pacUrlIsPrivate(configUrl))

/**
 * Windows' proxy auto-configuration as WinHTTP and Internet Explorer run it: automatic detection (WPAD) first, then the
 * configuration script's URL. [call] is one `WinHttpGetProxyForUrl` call: with automatic detection when `detect`, else
 * with the script at `configUrl`; with `autoLogon`, the user's credentials go to a script server that asks for them.
 * Each call goes first without them and again with them only when the server asked (`ERROR_WINHTTP_LOGIN_FAILURE`), as
 * Microsoft documents for `fAutoLogonIfChallenged`. A detection that found no script is remembered in [wpad]; while it
 * is, detection is skipped. The answer is [WinPacAnswer.NoWpad] when detection found no script and no URL is set,
 * [WinPacAnswer.Failed] when a script could not be fetched or run.
 */
internal fun runWinPac(
    s: IeProxySettings,
    wpad: WpadFailures,
    call: (detect: Boolean, configUrl: String?, autoLogon: Boolean) -> WinPacCall,
): WinPacAnswer {
    fun once(
        detect: Boolean,
        configUrl: String?,
    ): WinPacCall = call(detect, configUrl, false).let { if (it === WinPacCall.LoginFailure) call(detect, configUrl, true) else it }
    var noWpad = false
    val network = wpad.network()
    if (s.autoDetect) {
        if (wpad.recentlyFailed()) {
            noWpad = true
        } else {
            when (val r = once(true, null)) {
                is WinPacCall.Answer -> {
                    wpad.found(network)
                    return r.answer
                }

                WinPacCall.NoWpad -> {
                    wpad.failed(network)
                    noWpad = true
                }

                // a script detection found that failed: the configured URL, if any, is next
                WinPacCall.LoginFailure, WinPacCall.Failed -> {
                    wpad.found(network)
                }
            }
        }
    }
    val url = s.autoConfigUrl
    if (url != null) return (once(false, url) as? WinPacCall.Answer)?.answer ?: WinPacAnswer.Failed
    return if (noWpad) WinPacAnswer.NoWpad else WinPacAnswer.Failed
}

/**
 * Runs a blocking PAC evaluation within [timeoutMillis]: WinHTTP's `WinHttpGetProxyForUrl` cannot be cancelled, and
 * its own timeouts bound only the script's download, not detection nor the script's run. Each call runs on a thread of
 * [Dispatchers.IO]; when it has not answered in time the lookup gives [WinPacAnswer.Failed] at once, and the call is
 * left to end on its thread with its answer dropped. At most [MAX_IN_FLIGHT] calls run at once: a lookup that finds that
 * many waits for one to end, within the same [timeoutMillis]. None starts while a call that overran still runs (those
 * lookups, and the ones waiting, give [WinPacAnswer.Failed] at once). A call overran once it ran for [timeoutMillis], so
 * one that started late, after a wait, does not count as such when its lookup gives up. The counts are taken atomically
 * before a call starts, so a script that hangs holds at most [MAX_IN_FLIGHT] threads, however many lookups race.
 */
internal class BoundedPac(
    private val timeoutMillis: Long,
    private val time: TimeSource = TimeSource.Monotonic,
    /** Test hook: runs once a call answered, still inside its bound. */
    private val answeredForTest: (suspend () -> Unit)? = null,
) {
    /** The calls started and not ended ([unfinished]), and of those the ones that [overran] their bound. */
    private data class Calls(
        val unfinished: Int,
        val overran: Int,
    )

    private val calls = MutableStateFlow(Calls(0, 0))

    /** Calls that have not ended yet (tests). */
    internal val unfinished: Flow<Int> get() = calls.map { it.unfinished }

    @OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class)
    suspend fun run(block: () -> WinPacAnswer): WinPacAnswer {
        // how long the lookup waited for its slot
        val waited =
            when (trySlot()) {
                true -> 0L
                false -> return WinPacAnswer.Failed
                null -> waitForSlot() ?: return WinPacAnswer.Failed
            }
        // RUNNING until the call ends (ENDED) or it is counted as one that overran first (OVERRAN)
        val state = AtomicInt(RUNNING)
        val call = GlobalScope.async(Dispatchers.IO) { block() }
        call.invokeOnCompletion {
            val late = !state.compareAndSet(RUNNING, ENDED)
            calls.update { Calls(it.unfinished - 1, if (late) it.overran - 1 else it.overran) }
        }

        fun countAsOverran() {
            if (call.isCompleted) return
            // counted before the state says so, so the end's decrement never comes first
            calls.update { it.copy(overran = it.overran + 1) }
            if (!state.compareAndSet(RUNNING, OVERRAN)) calls.update { it.copy(overran = it.overran - 1) }
        }
        var answered = false
        try {
            withTimeoutOrNull(timeoutMillis - waited) {
                call.await()
                answeredForTest?.invoke()
            }
            // the call keeps its answer: one that came as the bound fires is the answer (withTimeoutOrNull dropped it)
            @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
            val answer = if (call.isCompleted && call.getCompletionExceptionOrNull() == null) call.getCompleted() else null
            answered = answer != null
            return answer ?: WinPacAnswer.Failed
        } finally {
            if (!answered) {
                if (waited == 0L) {
                    countAsOverran()
                } else {
                    // it started that much later than its lookup: what it has left of its own bound
                    GlobalScope.launch {
                        withTimeoutOrNull(waited) { call.join() }
                        countAsOverran()
                    }
                }
            }
        }
    }

    /** Counts one more call; false when none may start (one that overran runs), null when [MAX_IN_FLIGHT] run. */
    private fun trySlot(): Boolean? {
        while (true) {
            val c = calls.value
            when {
                c.overran > 0 -> return false
                c.unfinished >= MAX_IN_FLIGHT -> return null
                calls.compareAndSet(c, c.copy(unfinished = c.unfinished + 1)) -> return true
            }
        }
    }

    /** Waits for a slot: how long that took (at least 1 ms), or null when none came within [timeoutMillis] or may be had. */
    private suspend fun waitForSlot(): Long? {
        val asked = time.markNow()
        var slot: Boolean? = null
        try {
            withTimeoutOrNull(timeoutMillis) {
                while (slot == null) {
                    calls.first { it.overran > 0 || it.unfinished < MAX_IN_FLIGHT }
                    slot = trySlot()
                }
            }
        } catch (e: CancellationException) {
            if (slot == true) giveSlotBack() // cancelled as it got the slot
            throw e
        }
        val millis = asked.elapsedNow().inWholeMilliseconds.coerceAtLeast(1)
        if (slot != true) return null
        if (millis < timeoutMillis) return millis
        giveSlotBack()
        return null
    }

    private fun giveSlotBack() = calls.update { it.copy(unfinished = it.unfinished - 1) }

    internal companion object {
        const val MAX_IN_FLIGHT: Int = 4
        private const val RUNNING = 0
        private const val OVERRAN = 1
        private const val ENDED = 2
    }
}
