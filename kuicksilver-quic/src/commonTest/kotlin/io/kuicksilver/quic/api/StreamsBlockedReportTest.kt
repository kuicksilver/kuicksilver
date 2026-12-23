// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.runtime.ConnectionRuntime
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * RFC 9000 section 4.6: "An endpoint that is unable to open a new stream due to the peer's limits SHOULD send a STREAMS_BLOCKED frame":
 * at once, not with whatever the connection sends next, since a peer may give credit on it (ours announces the streams that
 * closed below its half window then).
 */
@OptIn(ExperimentalKuicksilverApi::class)
class StreamsBlockedReportTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** The connection owes nothing and waits for nothing, on either side: no packet is about to leave. */
    private suspend fun quiet(
        c: ConnectionRuntime,
        s: ConnectionRuntime,
    ) {
        assertTrue(c.awaitSendsSettled())
        assertTrue(s.awaitSendsSettled())
        assertTrue(c.awaitSendsSettled())
    }

    private suspend fun open(
        c: ConnectionRuntime,
        s: ConnectionRuntime,
    ): Pair<QuicStream, QuicStream> {
        val st = c.openBidi()
        st.output.writeFully(byteArrayOf(1), 0, 1)
        st.output.flush()
        return st to s.acceptStream().also { it.input.readExactly(1) }
    }

    private suspend fun finish(pair: Pair<QuicStream, QuicStream>) {
        val (st, ss) = pair
        st.output.flushAndClose()
        ss.output.flushAndClose()
        assertFalse(ss.input.awaitContent())
        assertFalse(st.input.awaitContent())
    }

    @Test fun anOpenerAtTheLimitOfAQuietConnectionGetsTheCreditThatCouldBeGiven() =
        runBlocking<Unit> {
            ApiPair.open(serverQuic = quicConfig { maxBidiStreams = 8 }).use { p ->
                withTimeout(20.seconds) {
                    val (ca, sa) = p.connect()
                    val c = ca as ConnectionRuntime
                    val s = sa as ConnectionRuntime
                    val open = List(8) { open(c, s) }
                    // one of eight closed: below the half window, so the server says nothing by itself
                    finish(open[0])
                    while (s.streamCountForTest > 7 || c.streamCountForTest > 7) yield()
                    quiet(c, s)
                    assertEquals(0L, withContext(c.loopDispatcherForTest) { c.core.streams.localStreamsOpenable(bidi = true) })
                    c.openBidi()
                }
            }
        }

    /** Many openers wait at a limit that stays: one report for all of them, and the loop goes on serving the connection. */
    @Test fun negative_manyWaitingOpenersReportTheLimitOnce() =
        runBlocking<Unit> {
            ApiPair.open(serverQuic = quicConfig { maxBidiStreams = 2 }).use { p ->
                withTimeout(30.seconds) {
                    val (ca, sa) = p.connect()
                    val c = ca as ConnectionRuntime
                    val s = sa as ConnectionRuntime
                    val first = open(c, s)
                    val second = open(c, s)
                    val opened = List(50) { async { open(c, s) } }
                    val given = launch { c.openBidi() }
                    while (c.tickerCountForTest < 51) yield()
                    given.cancelAndJoin() // a waiter that gives up takes nothing with it
                    // the loop is not kept busy by the waiters: the open streams still carry data
                    repeat(5) {
                        first.first.output.writeFully(byteArrayOf(2), 0, 1)
                        first.first.output.flush()
                        assertEquals(2, first.second.input.readExactly(1)[0])
                    }
                    assertEquals(1L, withContext(c.loopDispatcherForTest) { c.core.streams.blockedOpenReports })
                    finish(first)
                    finish(second)
                    // each stream that ends lets another waiter in
                    for (o in opened) launch { finish(o.await()) }
                    opened.awaitAll()
                }
            }
        }

    /** The connection ends while openers wait: they learn why, whichever of them flushed the report. */
    @Test fun negative_waitingOpenersEndWithTheConnection() =
        runBlocking<Unit> {
            ApiPair.open(serverQuic = quicConfig { maxBidiStreams = 0 }).use { p ->
                withTimeout(20.seconds) {
                    val (ca, sa) = p.connect()
                    val c = ca as ConnectionRuntime
                    val opened = List(3) { async { runCatching { c.openBidi() } } }
                    while (c.tickerCountForTest < 3) yield()
                    sa.close()
                    for (o in opened.awaitAll()) assertTrue(o.isFailure)
                    assertEquals(0, c.tickerCountForTest)
                }
            }
        }
}
