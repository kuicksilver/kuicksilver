// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.http3.runtime

import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Settings
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.quic.quicConfig
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlinx.coroutines.test.TestDispatcher
import kotlin.test.assertTrue
import kotlin.time.Duration

/**
 * Both QUIC endpoints and both HTTP/3 sessions on one dispatcher in virtual time, for a test that looks at a moment ("just
 * before the timeout") or at a standstill ("the writer waits, whatever else could still run did"). Time passes only in
 * [pass]; what is due runs in order on the test's thread.
 */
internal class VirtualTime(
    sessions: (TestDispatcher) -> CoroutineDispatcher,
) {
    val scheduler = TestCoroutineScheduler()
    val dispatcher = StandardTestDispatcher(scheduler)

    /** What the HTTP/3 sessions run on: [dispatcher], or what the test wrapped it in. */
    val sessionDispatcher = sessions(dispatcher)
    val scope = CoroutineScope(SupervisorJob() + dispatcher)
    private val open = ArrayList<AutoCloseable>()

    /** The endpoints' clock, in nanoseconds: the virtual time, from a start above zero. */
    private val clock = { 2_000_000_000L + scheduler.currentTime * 1_000_000 }

    /** No idle timeout: a test that lets minutes pass is not about it. */
    private val quic = quicConfig { maxIdleTimeout = null }

    fun quicPair(): QuicPair = now { QuicPair.open(quic, dispatcher = dispatcher, clock = clock) }.also { open += it }

    /** A client's and the server's connection of [pair]. */
    fun connect(pair: QuicPair) = now { pair.connect(quic) }

    fun h3Pair(
        clientSettings: Http3Settings = Http3Settings.Default,
        serverSettings: Http3Settings = Http3Settings.Default,
    ): H3Pair =
        now {
            H3Pair.open(clientSettings, serverSettings, serverQuic = quic, clientQuic = quic, dispatcher = dispatcher, clock = clock)
        }.also { open += it }

    /** Closed with the test, in the reverse order. */
    fun <T : AutoCloseable> closing(resource: T): T = resource.also { open += it }

    /** Runs [block] on the test's dispatcher to its end, without time passing. */
    fun <T> now(block: suspend () -> T): T {
        val d = scope.async { block() }
        scheduler.runCurrent()
        assertTrue(d.isCompleted, "it waits for something that needs time")
        return d.getCompleted()
    }

    /** As [now], for a [block] with a step on a real thread (a system call off the dispatcher). Virtual time stands still. */
    fun <T> nowOffThread(
        what: String,
        block: suspend () -> T,
    ): T {
        val d = scope.async { block() }
        runBlocking {
            awaitCondition(what, Duration.parse("20s")) {
                scheduler.runCurrent()
                d.isCompleted
            }
        }
        return d.getCompleted()
    }

    fun pass(time: Duration) {
        scheduler.advanceTimeBy(time)
        scheduler.runCurrent()
    }

    /** Closes everything, whatever fails on the way; the failures are returned, the first one first. */
    internal fun end(): List<Throwable> {
        val failures = open.asReversed().mapNotNull { runCatching { it.close() }.exceptionOrNull() }
        val last = runCatching { scheduler.runCurrent() }.exceptionOrNull()
        scope.cancel()
        return failures + listOfNotNull(last)
    }
}

/** Runs [test] in a [VirtualTime]. [sessions]: what the HTTP/3 sessions run on, made from the test's dispatcher. */
internal fun virtualTest(
    sessions: (TestDispatcher) -> CoroutineDispatcher = { it },
    test: VirtualTime.() -> Unit,
) {
    val v = VirtualTime(sessions)
    H3Session.dispatcherForTest = v.sessionDispatcher
    try {
        // the test's own failure comes first: what the end finds is a consequence of it more often than not
        val failures = listOfNotNull(runCatching { v.test() }.exceptionOrNull()) + v.end()
        failures.firstOrNull()?.let { first ->
            failures.drop(1).forEach { if (it !== first) first.addSuppressed(it) }
            throw first
        }
    } finally {
        H3Session.dispatcherForTest = null
    }
}
