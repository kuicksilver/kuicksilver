// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.quic.api

import io.ktor.utils.io.writeFully
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.TestFrame
import io.kuicksilver.quic.awaitSendCredit
import io.kuicksilver.quic.nullOneRttFrames
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.runtime.ConnectionRuntime
import io.kuicksilver.quic.runtime.EndpointLoop
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * A sender that has data and no credit tells the peer (RFC 9000 sections 19.12, 19.13), also when the connection is quiet:
 * the write that is refused sends the report itself, with no other packet to carry it.
 */
class BlockedReportSendTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** A client whose first stream used up its credit of 16 KiB exactly, all of it acknowledged: nothing is in flight. */
    private class Spent(
        val pair: ApiPair,
        val client: QuicConnection,
        val server: QuicConnection,
        val stream: QuicStream,
        val reports: MutableStateFlow<Int>,
    ) {
        suspend fun <T> onLoop(block: () -> T): T = withContext((client as ConnectionRuntime).loopDispatcherForTest) { block() }

        /** On the loop: no credit is left, and the server acknowledged every byte. */
        fun spent() = client.core.run { streams.sendCredit(stream.id) == 0L && streams.sendBufferedBytes == 0L && cc.bytesInFlight == 0L }

        /** No old deadline (a PTO that has nothing to probe any more) sends for the writer: only its own flush sets the timer. */
        suspend fun still() =
            onLoop {
                assertEquals(0, reports.value, "nobody waits for credit yet")
                (pair.client as EndpointLoop).timers.remove(client.core)
            }
    }

    private fun spent(
        connection: Boolean,
        block: suspend CoroutineScope.(Spent) -> Unit,
    ) = runBlocking {
        withTimeout(60.seconds) {
            val quic =
                quicConfig {
                    flowControl {
                        if (connection) {
                            initialConnectionWindow = WINDOW.toLong()
                        } else {
                            initialStreamWindow = WINDOW.toLong()
                        }
                    }
                }
            ApiPair.open(serverQuic = quic).use { p ->
                val reports = MutableStateFlow(0)
                p.net.lose = { from, _, bytes ->
                    if (from == p.clientIo.localAddress) {
                        val n =
                            nullOneRttFrames(bytes).orEmpty().count {
                                if (connection) it is TestFrame.DataBlocked else it is TestFrame.StreamDataBlocked
                            }
                        reports.update { it + n }
                    }
                    false
                }
                val (c, s) = p.connect()
                val st = c.openBidi()
                st.output.writeFully(ByteArray(WINDOW) { it.toByte() })
                val t = Spent(p, c, s, st, reports)
                // nothing in flight is not all acknowledged: the pacer may still hold the end of the window back
                st.output.flush()
                while (!t.onLoop { c.core.state == ConnectionState.Confirmed && t.spent() }) yield()
                t.still()
                block(t)
            }
        }
    }

    /** The report of the refused writer and its repeats reach the wire. */
    private suspend fun Spent.reported() = withTimeout(20.seconds) { reports.first { it >= 3 } }

    /** The server reads what arrived, which gives credit. */
    private suspend fun Spent.readWindow(): ByteArray {
        val peer = server.acceptStream()
        return peer.input.readExactly(WINDOW)
    }

    @Test fun aWriteWithoutStreamCreditIsReported() =
        spent(connection = false) { t ->
            val writer = launch { t.stream.output.writeFully(byteArrayOf(1)) }
            t.reported()
            assertContentEquals(ByteArray(WINDOW) { it.toByte() }, t.readWindow())
            writer.join() // the reads gave credit
        }

    @Test fun aWaitForStreamCreditIsReported() =
        spent(connection = false) { t ->
            val waiter = launch { t.stream.awaitSendCredit() }
            t.reported()
            t.readWindow()
            waiter.join()
        }

    @Test fun aWriteWithoutConnectionCreditIsReported() =
        spent(connection = true) { t ->
            val next = t.client.openBidi()
            t.still()
            val writer = launch { next.output.writeFully(byteArrayOf(1)) }
            t.reported()
            t.readWindow()
            writer.join()
        }

    @Test fun aWaitForConnectionCreditIsReported() =
        spent(connection = true) { t ->
            val next = t.client.openBidi()
            t.still()
            val waiter = launch { next.awaitSendCredit() }
            t.reported()
            t.readWindow()
            waiter.join()
        }

    /**
     * Waits that come and go at one limit make one report. Every further frame is the repeat timer's, or the same report again
     * because no acknowledgement came in time (RFC 9000 section 13.3), as on a host that stood still: a few, never one a wait.
     */
    @Test fun negative_waitsThatComeAndGoSendOneReport() =
        spent(connection = false) { t ->
            val before = t.onLoop { t.client.core.streams.blockedEpoch }
            repeat(WAITS) {
                val waiter = launch(start = CoroutineStart.UNDISPATCHED) { t.stream.awaitSendCredit() }
                t.onLoop { } // the waiter's turn on the loop is over
                waiter.cancel()
                waiter.join()
            }
            val (made, sent, repeats) =
                t.onLoop { Triple(t.client.core.streams.blockedEpoch - before, t.reports.value, t.client.core.timers.blockedRepeats) }
            assertEquals(1, made, "one new report")
            assertTrue(sent - repeats in 1..WAITS / 10, "$sent sent, $repeats of them repeats")
        }

    /** A writer cancelled while its report is being sent keeps its bytes: they follow, once, when credit comes. */
    @Test fun aWriterCancelledWhileItsReportIsSentLosesNothing() =
        spent(connection = false) { t ->
            val reached = CompletableDeferred<Unit>()
            val open = CompletableDeferred<Unit>()
            t.pair.clientIo.beforeSend = {
                reached.complete(Unit)
                open.await()
            }
            val writer = launch { t.stream.output.writeFully(byteArrayOf(42)) }
            reached.await()
            writer.cancel()
            t.pair.clientIo.beforeSend = null
            open.complete(Unit)
            writer.join()
            val input = t.server.acceptStream().input
            input.readExactly(WINDOW)
            t.stream.output.writeFully(byteArrayOf(43))
            assertContentEquals(byteArrayOf(42, 43), input.readExactly(2))
        }

    private companion object {
        const val WINDOW = 16_384
        const val WAITS = 200
    }
}
