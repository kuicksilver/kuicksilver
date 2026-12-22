// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    kotlinx.coroutines.DelicateCoroutinesApi::class,
    kotlinx.coroutines.ExperimentalCoroutinesApi::class,
    kotlin.concurrent.atomics.ExperimentalAtomicApi::class,
)

package io.kuicksilver.ktor.client.pac

import io.kuicksilver.ktor.client.h1.monotonicMillis
import kotlinx.coroutines.CloseableCoroutineDispatcher
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.newSingleThreadContext
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.time.Duration.Companion.milliseconds

/**
 * Runs PAC scripts on one thread of their own, each in its [PacContext] (kept per script source until the network
 * changes, at most [MAX_CONTEXTS], the least recently used released). A run's time limit counts from when it starts on that thread, not from when it was
 * queued behind others, nor from the preparation of a new script's text before it ([PacSource]: no script code runs then,
 * and the size cap bounds it). A slow preparation is so never taken for an overrun: it keeps the thread busy until it
 * ends, and each lookup queued behind it is bounded only by its caller's own overall limit (5 s, [evaluatePac]).
 * JavaScriptCore's public API cannot interrupt a script, so a run that overruns its limit gives no
 * answer and its thread is abandoned to it: the next run gets a new thread and new contexts. While [MAX_ABANDONED]
 * threads are abandoned no script runs (lookups give no answer, so the next setting or a direct connection); when an
 * abandoned run ends its thread and contexts are released and scripts run again. A hostile script can so hold at most
 * [MAX_ABANDONED] threads at a time. The DNS lookups a script makes are bounded by its run's limit ([PacRun]).
 */
internal object PacRunner {
    const val MAX_CONTEXTS: Int = 8
    const val MAX_ABANDONED: Int = 2
    private const val IDLE = Long.MIN_VALUE

    private class Worker(
        val dispatcher: CloseableCoroutineDispatcher,
    ) {
        /** Source key → (script, its context); touched only on [dispatcher]'s thread. */
        val contexts = LinkedHashMap<String, Pair<String, PacContext>>()

        /** When the run now on the thread started; [IDLE] when none runs. */
        val busySince = AtomicLong(IDLE)

        /** The network ([PacRunner.network]) the contexts were made on; touched only on [dispatcher]'s thread. */
        private var contextsOf = network.load()

        /**
         * [script]'s source made ready for a new context, or null when a context of [script] is held under [key]. The
         * engine's own work before a run's limit starts: no script code runs in it, and the script's size cap bounds it.
         * Contexts of an earlier network go first: a script's top-level code may have kept what that one was like
         * (`var ip = myIpAddress()`).
         */
        fun prepare(
            key: String,
            script: String,
        ): PacSource? {
            val current = network.load()
            if (contextsOf != current) releaseContexts()
            contextsOf = current
            return if (contexts[key]?.first == script) null else PacSource(script)
        }

        /** The answer of [script]'s context under [key], created from [source] ([prepare]) unless one is held. */
        fun find(
            key: String,
            script: String,
            source: PacSource?,
            url: String,
            host: String,
        ): String {
            val held = contexts.remove(key)
            val ctx =
                if (held != null && held.first == script) {
                    held.second
                } else {
                    held?.second?.close()
                    PacContext(checkNotNull(source) { "no source prepared" })
                }
            contexts[key] = script to ctx
            while (contexts.size > MAX_CONTEXTS) contexts.remove(contexts.keys.first())?.second?.close()
            return ctx.findProxy(url, host)
        }

        fun releaseContexts() {
            for ((_, c) in contexts.values) c.close()
            contexts.clear()
        }
    }

    /** Counts the network changes. */
    private val network = AtomicLong(0)

    /** A network change: every script's next run starts from a new context. */
    fun onNetworkChanged() {
        network.incrementAndFetch()
    }

    private val lock = Mutex()
    private var worker: Worker? = null
    private val abandonedCount = MutableStateFlow(0)
    private val clock = monotonicMillis()

    /** Tests: replaces the clock reading; null for the real one. */
    var nowForTest: (() -> Long)? = null

    internal fun now(): Long = nowForTest?.invoke() ?: clock()

    /** Tests: called on the PAC thread once a new script's text is ready for JavaScriptCore, before any of it runs. */
    var preparedForTest: (() -> Unit)? = null

    private val queued = MutableStateFlow(0)

    /** Lookups waiting for their run to start (tests). */
    val queuedForTest: StateFlow<Int> get() = queued

    /** Threads now abandoned to runs that overran their limit (tests). */
    val abandonedThreads: StateFlow<Int> get() = abandonedCount

    /**
     * `FindProxyForURL([url], [host])` of [script] (cached under [key]), or null when the script throws, answers no string,
     * or runs longer than [limitMillis] once it started; [PacNotAScriptException] when it does not load as a script. The
     * wait for its turn is bounded by the caller (a cancellation then gives up the queued run).
     */
    suspend fun findProxy(
        key: String,
        script: String,
        url: String,
        host: String,
        limitMillis: Long,
    ): String? {
        val w =
            lock.withLock {
                // a run that overran while its caller was cancelled (no accounting then) is found here
                worker?.let { cur ->
                    val since = cur.busySince.load()
                    if (since != IDLE && now() - since > limitMillis) abandon(cur)
                }
                if (abandonedCount.value >= MAX_ABANDONED) return null
                worker ?: Worker(newSingleThreadContext("kuicksilver-pac")).also { worker = it }
            }
        val started = CompletableDeferred<Long>()
        val call =
            GlobalScope.async(w.dispatcher) {
                // before the limit starts: the engine's own work on the script's text (no script code runs in it)
                val source = runCatching { w.prepare(key, script) }
                try {
                    ensureActive() // its caller gave up while the text was prepared: no run
                    val at = now()
                    w.busySince.store(at)
                    started.complete(at)
                    try {
                        PacRun.begin(at + limitMillis * 3 / 4)
                        source.mapCatching { w.find(key, script, it, url, host) }
                    } finally {
                        PacRun.end()
                        w.busySince.store(IDLE)
                    }
                } finally {
                    source.getOrNull()?.close()
                }
            }
        var answer: Result<String>? = null
        try {
            queued.update { it + 1 }
            try {
                started.await()
            } finally {
                queued.update { it - 1 }
            }
            // keptWithin: a run that answered as the limit fires is the answer, not a failure
            answer =
                io.kuicksilver.ktor.client
                    .keptWithin(limitMillis.milliseconds) { call.await() }
            (answer?.exceptionOrNull() as? PacNotAScriptException)?.let { throw it }
            return answer?.getOrNull()
        } finally {
            if (answer == null) {
                call.cancel() // a run not started yet never starts; one under way ends on its own
                val since = if (started.isCompleted) started.getCompleted() else null
                if (since != null && !call.isCompleted && now() - since >= limitMillis) {
                    withContext(NonCancellable) { lock.withLock { abandon(w) } }
                }
            }
        }
    }

    /** Gives [w]'s thread up to the run on it; under [lock]. When that run ends the thread and its contexts go. */
    private fun abandon(w: Worker) {
        if (worker !== w) return
        worker = null
        abandonedCount.update { it + 1 }
        GlobalScope
            .launch(w.dispatcher) {
                // queued behind the overrunning run: it runs once that run ended, on the same thread
                w.releaseContexts()
            }.invokeOnCompletion {
                abandonedCount.update { it - 1 }
                GlobalScope.launch(Dispatchers.Default) { w.dispatcher.close() }
            }
    }

    /** Tests: wait until no thread is abandoned. */
    suspend fun awaitNoneAbandoned() {
        abandonedCount.first { it == 0 }
    }
}

/**
 * The run under way on the PAC thread: the deadline of its DNS lookups and their answers, so a script that resolves
 * the same name again gets it at once. Touched only on that thread.
 */
@kotlin.native.concurrent.ThreadLocal
internal object PacRun {
    var deadline: Long = 0
        private set
    val answers = HashMap<Pair<String, Boolean>, List<String>>()

    fun begin(deadlineMillis: Long) {
        deadline = deadlineMillis
        answers.clear()
    }

    fun end() {
        deadline = 0
        answers.clear()
    }

    /** What remains of the run's DNS budget, in milliseconds (0 outside a run). */
    fun remaining(): Long = if (deadline == 0L) 0 else (deadline - PacRunner.now()).coerceAtLeast(0)
}
