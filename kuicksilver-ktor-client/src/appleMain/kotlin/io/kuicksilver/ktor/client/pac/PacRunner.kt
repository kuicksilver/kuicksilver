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
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.newSingleThreadContext
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.time.Duration.Companion.milliseconds

/**
 * Runs PAC scripts one after another on one thread, each in its [PacContext] (kept per script source until the network changes,
 * at most [MAX_CONTEXTS], the least recently used released). The thread never waits for DNS: a script that asks for a
 * name not looked up yet is interrupted, and runs again from its start once the answer is there ([PacDns]), so a slow
 * resolver delays the lookup that asked, not the ones behind it. The runs of one lookup share one limit, and its waits
 * for DNS have another, three quarters as long. A run's time limit counts from when it
 * starts on that thread, not from when it was queued behind others, nor from the preparation of a new script's text before it ([PacSource]: no script code runs then,
 * and the size cap bounds it). A slow preparation is so never taken for an overrun: it keeps the thread busy until it
 * ends, and each lookup queued behind it is bounded only by its caller's own overall limit (5 s, [evaluatePac]).
 * JavaScriptCore's public API cannot interrupt a script, so a run that overruns its limit gives no answer and its thread
 * is abandoned to it: the next run, and those queued behind it, get a new thread and new contexts. When the abandoned run
 * ends, its answer goes to nobody, its thread and contexts are released, and it counts no more.
 *
 * While it goes on, a lookup of the same script (the same text, whatever the network) gets no answer, at once and without
 * a run (each would cost one more thread), so the next setting or a direct connection; so does a lookup of any script
 * while [MAX_ABANDONED_PER_NETWORK] runs started on this network, or [MAX_ABANDONED] in all, go on. Once its run has ended
 * the script is run again: it was slow, on a busy device say, not endless. Scripts that never end so hold at most
 * [MAX_ABANDONED] threads.
 *
 * The network is read by the runner itself as each run starts ([SystemPacHost.network]), so it needs no engine that
 * follows the networks, and is one and the same however many engines there are. Networks it cannot tell apart share their
 * two threads, and one network that it takes for several is bounded by the total only.
 */
internal object PacRunner {
    /**
     * The most contexts kept on the PAC thread. A thread given up keeps its own until its run ends, and with
     * [MAX_ABANDONED] given up there is no thread in use, so at most [MAX_CONTEXTS] × [MAX_ABANDONED] = 32 contexts live
     * at a time, each a virtual machine of its own.
     */
    const val MAX_CONTEXTS: Int = 8

    /** The most threads given up to scripts of one network before no script runs on it. */
    const val MAX_ABANDONED_PER_NETWORK: Int = 2

    /** The most threads given up in all, whatever the number of network changes. */
    const val MAX_ABANDONED: Int = 4

    /** A run under way of [script], started on [network] ([PacRunner.currentNetwork]), over its limit after [until]. */
    private class Running(
        val script: String,
        val network: String,
        val until: Long,
    )

    /** In [Worker.running]: the thread is abandoned, and no further run starts on it. */
    private val GIVEN_UP = Running("", "", Long.MAX_VALUE)

    private class Worker(
        val dispatcher: CloseableCoroutineDispatcher,
    ) {
        /** Source key → (script, its context); touched only on [dispatcher]'s thread. */
        val contexts = LinkedHashMap<String, Pair<String, PacContext>>()

        /** The run now on the thread; null when none is, [GIVEN_UP] for good once the thread was abandoned to one. */
        val running = AtomicReference<Running?>(null)

        /** Completes when the thread is given up to the run on it: a lookup still queued behind it takes the next one. */
        val givenUp = CompletableDeferred<Unit>()

        /** The network the contexts were made on, and the [changes] reported by then; touched only on [dispatcher]'s thread. */
        private var contextsOf: Pair<String, Long>? = null

        /**
         * [script]'s source made ready for a new context, or null when a context of [script] is held under [key]. The
         * engine's own work before a run's limit starts: no script code runs in it, and the script's size cap bounds it.
         * Contexts of another network than [on] go first: a script's top-level code may have kept what that one was like
         * (`var ip = myIpAddress()`).
         */
        fun prepare(
            on: String,
            key: String,
            script: String,
        ): PacSource? {
            val current = on to changes.load()
            if (contextsOf != current) releaseContexts()
            contextsOf = current
            return if (contexts[key]?.first == script) null else PacSource(script)
        }

        /** Releases the context held under [key], if any. */
        fun drop(key: String) {
            contexts.remove(key)?.second?.close()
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
                    // before the new one is made: never more than [MAX_CONTEXTS]
                    while (contexts.size >= MAX_CONTEXTS) contexts.remove(contexts.keys.first())?.second?.close()
                    PacContext(checkNotNull(source) { "no source prepared" })
                }
            contexts[key] = script to ctx
            return ctx.findProxy(url, host)
        }

        fun releaseContexts() {
            for ((_, c) in contexts.values) c.close()
            contexts.clear()
        }
    }

    /** How a run on the PAC thread ended. */
    private sealed interface Run {
        /** With the script's answer, or its failure. */
        class Ended(
            val answer: Result<String>,
        ) : Run

        /** At names still to be looked up (a name and its family), after [tookMillis]. */
        class Interrupted(
            val names: List<Pair<String, Boolean>>,
            val tookMillis: Long,
        ) : Run
    }

    /** Counts the network changes engines reported. */
    private val changes = AtomicLong(0)

    /**
     * An engine saw a network change: every script's next run starts from a new context, also when the two networks read
     * alike here ([currentNetwork]). The bounds on abandoned threads do not depend on it: each engine reports a change for
     * itself, and one that starts reports its first network as one.
     */
    fun onNetworkChanged() {
        changes.incrementAndFetch()
    }

    private val lock = Mutex()
    private var worker: Worker? = null

    /** The runs that overran and still go on, each with a thread abandoned to it. */
    private val abandoned = MutableStateFlow<List<Running>>(emptyList())
    private val clock = monotonicMillis()

    /** Tests: replaces the clock reading; null for the real one. */
    var nowForTest: (() -> Long)? = null

    internal fun now(): Long = nowForTest?.invoke() ?: clock()

    /** Tests: replaces the reading of the current network ([currentNetwork]); null for the real one. */
    var networkForTest: (() -> String)? = null

    /** The network of now: equal values are one network. */
    fun currentNetwork(): String = networkForTest?.invoke() ?: SystemPacHost.network()

    /** Tests: called on the PAC thread once a new script's text is ready for JavaScriptCore, before any of it runs. */
    var preparedForTest: (() -> Unit)? = null

    private val queued = MutableStateFlow(0)

    /** Lookups waiting for their run to start (tests). */
    val queuedForTest: StateFlow<Int> get() = queued

    /** Threads now abandoned to runs that overran their limit (tests). */
    val abandonedThreads: Int get() = abandoned.value.size

    /**
     * `FindProxyForURL([url], [host])` of [script] (cached under [key]), or null when the script throws, answers no string,
     * or runs longer than [limitMillis] once it started; [PacNotAScriptException] when it does not load as a script. The
     * wait for its turn is bounded by the caller (a cancellation then gives up the queued run). [network] is
     * the lookup's own reading of [currentNetwork], for whether the script may run; the run reads it again as it starts. [onRefused] is called
     * when the null comes at once, as the script may not run now, not after a wait for a run or for DNS.
     */
    suspend fun findProxy(
        key: String,
        script: String,
        url: String,
        host: String,
        limitMillis: Long,
        network: String = currentNetwork(),
        onRefused: () -> Unit = {},
    ): String? {
        val answers = HashMap<Pair<String, Boolean>, List<String>>()
        var left = limitMillis
        var dnsLeft = limitMillis * 3 / 4
        var refused: (() -> Unit)? = onRefused
        var on: String? = network
        // each interruption adds an answer, and PacDns interrupts for at most PAC_MAX_DNS_LOOKUPS names: the runs end
        while (left > 0) {
            val run = run(key, script, url, host, answers, left, on, refused) ?: return null
            on = null
            refused = null
            when (run) {
                is Run.Ended -> {
                    (run.answer.exceptionOrNull() as? PacNotAScriptException)?.let { throw it }
                    return run.answer.getOrNull()
                }

                is Run.Interrupted -> {
                    left -= run.tookMillis
                    val asked = now()
                    answers += PacDns.resolve(run.names, dnsLeft)
                    dnsLeft -= now() - asked
                }
            }
        }
        return null
    }

    /**
     * One run of [script] with the DNS [answers] had so far, on [network] when the lookup has just read it; null when it ran longer than [limitMillis] or none may start
     * ([onRefused] when that is known without a wait).
     */
    private suspend fun run(
        key: String,
        script: String,
        url: String,
        host: String,
        answers: Map<Pair<String, Boolean>, List<String>>,
        limitMillis: Long,
        network: String?,
        onRefused: (() -> Unit)?,
    ): Run? {
        var waited = false
        var read = network
        while (true) {
            // completed as the run starts, cancelled when its lookup leaves the queue first: the one or the other
            val started = CompletableDeferred<Running>()
            val on = read ?: currentNetwork()
            read = null
            // queued under the lock: a worker given up takes no more runs, so none comes after the release of its contexts
            val (w, call) =
                lock.withLock {
                    // a run that overran while its caller was cancelled is found here, if not by then ([watch])
                    worker?.let { cur -> cur.running.load()?.let { if (now() > it.until) abandon(cur, it) } }
                    if (!mayRun(script, on)) {
                        if (!waited) onRefused?.invoke()
                        return null
                    }
                    waited = true
                    val w = worker ?: Worker(newSingleThreadContext("kuicksilver-pac")).also { worker = it }
                    queued.update { it + 1 } // before the run can start
                    w to start(w, started, key, script, url, host, answers, limitMillis)
                }
            var ended: Run? = null
            try {
                val mine =
                    try {
                        select {
                            started.onAwait { true }
                            w.givenUp.onAwait { false }
                        }
                    } finally {
                        queued.update { it - 1 }
                    }
                if (!mine) {
                    started.cancel()
                    if (started.isCancelled) continue // still queued: once more, on the next thread
                }
                // keptWithin: a run that answered as the limit fires is the answer, not a failure
                ended =
                    io.kuicksilver.ktor.client
                        .keptWithin(limitMillis.milliseconds) { call.await() }
                return ended
            } finally {
                if (ended == null) {
                    started.cancel() // a run not started yet never starts; one under way ends on its own
                    call.cancel()
                    if (!started.isCancelled) watch(w, call, started.getCompleted())
                }
            }
        }
    }

    /** Queues one run of [script] on [w]; [started] completes as its limit starts, and when it is cancelled first nothing runs. */
    private fun start(
        w: Worker,
        started: CompletableDeferred<Running>,
        key: String,
        script: String,
        url: String,
        host: String,
        answers: Map<Pair<String, Boolean>, List<String>>,
        limitMillis: Long,
    ): Deferred<Run?> =
        GlobalScope.async(w.dispatcher) {
            if (started.isCancelled || w.givenUp.isCompleted) return@async null
            val on = currentNetwork()
            // before the limit starts: the engine's own work on the script's text (no script code runs in it)
            val source = runCatching { w.prepare(on, key, script) }
            try {
                val at = now()
                val running = Running(script, on, at + limitMillis)
                // the thread was given up to the run before this one, just as that ended: the lookup takes the next thread
                if (!w.running.compareAndSet(null, running)) return@async null
                try {
                    if (!started.complete(running)) return@async null // its caller gave up while the text was prepared
                    PacRun.begin(answers)
                    val answer = source.mapCatching { w.find(key, script, it, url, host) }
                    if (PacRun.missing.isEmpty()) {
                        Run.Ended(answer)
                    } else {
                        // whatever the script made of the interruption is void. One it caught may have left its mark
                        // in the script's variables, so then the next run gets a new context
                        if (PacRun.interruptions > 1 || answer.exceptionOrNull() !is PacAwaitsDnsException) w.drop(key)
                        Run.Interrupted(PacRun.missing.toList(), now() - at)
                    }
                } finally {
                    PacRun.end()
                    w.running.compareAndSet(running, null) // not when the thread was given up to this run
                }
            } finally {
                source.getOrNull()?.close()
            }
        }

    /**
     * The lookup of [run], under way in [call] on [w]'s thread, waits for it no more: over its limit the thread is
     * abandoned to it, now or, when its caller left before, once it is (lookups may be queued behind it).
     */
    private suspend fun watch(
        w: Worker,
        call: Deferred<Run?>,
        run: Running,
    ) {
        if (call.isCompleted) return
        if (now() >= run.until) {
            withContext(NonCancellable) { lock.withLock { abandon(w, run) } }
            return
        }
        GlobalScope.launch {
            withTimeoutOrNull((run.until - now()).milliseconds) { call.join() }
            lock.withLock { if (now() >= run.until) abandon(w, run) }
        }
    }

    /** Whether [script] may run on the network [on]; under [lock]. */
    private fun mayRun(
        script: String,
        on: String,
    ): Boolean {
        val going = abandoned.value
        return going.size < MAX_ABANDONED &&
            going.count { it.network == on } < MAX_ABANDONED_PER_NETWORK &&
            going.none { it.script == script }
    }

    /**
     * Gives [w]'s thread up to [run], over its limit, unless that run has ended by now; under [lock]. Of the two, the end
     * of the run and this, one comes first ([Worker.running]), so a thread is given up once, to the run that is on it.
     * When that run ends the thread and its contexts go.
     */
    private fun abandon(
        w: Worker,
        run: Running,
    ) {
        if (!w.running.compareAndSet(run, GIVEN_UP)) return
        worker = null
        abandoned.update { it + run }
        w.givenUp.complete(Unit)
        GlobalScope
            .launch(w.dispatcher) {
                // behind the overrunning run, and the ones queued then (which their lookups took back): the last on the thread
                w.releaseContexts()
            }.invokeOnCompletion {
                abandoned.update { runs -> runs.filter { it !== run } }
                GlobalScope.launch(Dispatchers.Default) { w.dispatcher.close() }
            }
    }

    /** Tests: wait until no more than [count] threads are abandoned. */
    suspend fun awaitAbandonedAtMost(count: Int) {
        abandoned.first { it.size <= count }
    }

    /** Tests: wait until no thread is abandoned. */
    suspend fun awaitNoneAbandoned() = awaitAbandonedAtMost(0)
}

/**
 * The run under way on the PAC thread: the DNS answers its script has, and the names it asked for without one. Touched
 * only on that thread.
 */
@kotlin.native.concurrent.ThreadLocal
internal object PacRun {
    /** The answers by name and family (`true`: IPv4 only); null outside a run. */
    var answers: Map<Pair<String, Boolean>, List<String>>? = null
        private set

    /** What the script asked for that [answers] does not have, each once. */
    val missing = LinkedHashSet<Pair<String, Boolean>>()

    /** How often the script was interrupted for one of [missing]: more than once when it caught an interruption. */
    var interruptions = 0

    fun begin(known: Map<Pair<String, Boolean>, List<String>>) {
        end()
        answers = known
    }

    fun end() {
        answers = null
        missing.clear()
        interruptions = 0
    }
}
