// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class)

package io.kuicksilver.quic.api

import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.MemoryDatagramIo
import io.kuicksilver.quic.MemoryNetwork
import io.kuicksilver.quic.NonSuspendingSend
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.runtime.EndpointLoop
import io.kuicksilver.quic.runtime.StreamRuntime
import io.kuicksilver.quic.runtime.flush
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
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
 * One flush serves every connection of the loop, whoever runs it: the round is finished for all of them (their packets sent,
 * their deadlines back in the timer heap) also when the application call that runs it is cancelled while the socket has no
 * room, and what a cancelled call handed to its connection is still sent.
 */
class CancelledFlushTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** One client endpoint with three connections, a stream open on each and its server end. */
    private class Three(
        val loop: EndpointLoop,
        val io: MemoryDatagramIo,
        val streams: List<QuicStream>,
        val peers: List<QuicStream>,
    ) {
        val cores = streams.map { (it as StreamRuntime).conn.core }

        /** On the loop: connection [i] has a byte to send and is due as after its timer: off the heap, on the dirty list. */
        fun due(i: Int) {
            cores[i].writeStream(streams[i].id, byteArrayOf(i.toByte()), 0, 1, false)
            loop.core.markDirty(cores[i])
            loop.timers.remove(cores[i])
        }

        /** Each connection of [which] has its deadline in the timer heap, and its byte reaches the server. */
        suspend fun served(which: Iterable<Int> = 0..2) {
            val lost = withContext(loop.dispatcher) { which.filter { cores[it].heapIndex < 0 && !cores[it].dirty } }
            assertTrue(lost.isEmpty(), "connections $lost have no timer and are not queued for a flush")
            for (i in which) assertContentEquals(byteArrayOf(i.toByte()), peers[i].input.readExactly(1), "connection $i")
        }

        /** The [at]-th send from now on waits until [open], once [reached]. */
        inner class Gate(
            at: Int,
        ) {
            val reached = CompletableDeferred<Unit>()
            val open = CompletableDeferred<Unit>()

            init {
                var n = 0
                io.beforeSend = {
                    if (++n == at) {
                        reached.complete(Unit)
                        open.await()
                    }
                }
            }
        }
    }

    private fun three(
        wrap: (MemoryDatagramIo) -> DatagramIo = { it },
        block: suspend CoroutineScope.(Three) -> Unit,
    ) = runBlocking {
        withTimeout(60.seconds) {
            val net = MemoryNetwork()
            val sio = net.open(CoreFixtures.serverAddr)
            val cio = net.open(CoreFixtures.clientAddr)
            val server =
                QuicEndpoint.bind(
                    sio.localAddress,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            this.server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                            runtime {
                                crypto = NullCryptoProvider
                                io = { sio }
                            }
                        }.build(),
                )
            val client =
                QuicEndpoint.bind(
                    cio.localAddress,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            runtime {
                                crypto = NullCryptoProvider
                                io = { wrap(cio) }
                            }
                        }.build(),
                )
            try {
                val streams = ArrayList<QuicStream>()
                val peers = ArrayList<QuicStream>()
                repeat(3) {
                    val accepted = async { server.accept() }
                    val c = client.connect(sio.localAddress, QuicClientConfig.Builder(CoreFixtures.client()).build())
                    val st = c.openBidi()
                    st.output.writeFully(byteArrayOf(9))
                    val peer = accepted.await().acceptStream()
                    peer.input.readExactly(1)
                    streams += st
                    peers += peer
                }
                coroutineScope { block(Three(client as EndpointLoop, cio, streams, peers)) }
            } finally {
                cio.beforeSend = null
                client.close()
                server.close()
            }
        }
    }

    /** The flush of all three connections, started on the loop in the task that made them due, runs in a job of its own. */
    private suspend fun CoroutineScope.flushAll(
        t: Three,
        at: Int,
    ): Pair<Job, Three.Gate> =
        withContext(t.loop.dispatcher) {
            for (i in 0..2) t.due(i)
            val gate = t.Gate(at)
            this@flushAll.launch(t.loop.dispatcher, CoroutineStart.UNDISPATCHED) { t.loop.flush(t.cores[2]) } to gate
        }

    @Test fun negative_aCallCancelledInItsFirstSendFinishesTheRoundForEveryConnection() = cancelledAt(1)

    @Test fun negative_aCallCancelledInItsSecondSendFinishesTheRoundForEveryConnection() = cancelledAt(2)

    @Test fun negative_aCallCancelledInItsLastSendFinishesTheRoundForEveryConnection() = cancelledAt(3)

    private fun cancelledAt(at: Int) =
        three { t ->
            val lostBefore = withContext(t.loop.dispatcher) { t.loop.sendFailures to t.loop.socketDrops }
            val (caller, gate) = flushAll(t, at)
            gate.reached.await()
            caller.cancel()
            gate.open.complete(Unit)
            caller.join()
            // the send it was cancelled in went through too: no batch counted as lost
            assertEquals(lostBefore, withContext(t.loop.dispatcher) { t.loop.sendFailures to t.loop.socketDrops })
            t.served()
        }

    /**
     * A connection whose timer fires while another call's flush waits for room is taken by that flush's next round: its
     * deadline is not lost with the call.
     */
    @Test fun negative_aTimerThatFiresDuringACancelledFlushIsNotLost() =
        three { t ->
            val gate = t.Gate(1)
            val caller =
                launch {
                    t.streams[0].output.writeFully(byteArrayOf(0))
                }
            gate.reached.await()
            val second = withContext(t.loop.dispatcher) { t.Gate(1).also { t.due(1) } }
            gate.open.complete(Unit)
            second.reached.await() // the same flush, its second round
            caller.cancel()
            second.open.complete(Unit)
            caller.join()
            t.served(0..1)
        }

    /**
     * A call cancelled while it waits for another flush: what it handed to its connection is sent all the same. The
     * connection is on the dirty list, and the timer coroutine is woken for it: here nothing else would flush.
     */
    @Test fun negative_aCallCancelledBeforeItsFlushStartsStillHasItsBytesSent() =
        three { t ->
            val unlock = CompletableDeferred<Unit>()
            val holder = holdLockWithIdleTimers(t, unlock)
            val rounds = withContext(t.loop.dispatcher) { t.loop.timerRoundsForTest }
            val st = t.streams[1] as StreamRuntime
            val before = st.sentToConnection
            val caller = launch { st.output.writeFully(byteArrayOf(1)) }
            // the bytes are handed over and the lock waited for in one task of the loop
            while (withContext(t.loop.dispatcher) { st.sentToConnection } == before) yield()
            withContext(t.loop.dispatcher) { assertEquals(rounds, t.loop.timerRoundsForTest, "the timer coroutine is idle") }
            caller.cancel()
            caller.join()
            withContext(t.loop.dispatcher) {
                assertTrue(t.cores[1].dirty, "the connection waits for the next flush")
                assertEquals(rounds + 1, t.loop.timerRoundsForTest, "the timer coroutine was woken for that flush")
            }
            unlock.complete(Unit)
            holder.join()
            t.served(1..1)
        }

    /** Holds the flush lock until [unlock], taken while the timer coroutine waits for a wake-up with no deadline in the heap. */
    private suspend fun CoroutineScope.holdLockWithIdleTimers(
        t: Three,
        unlock: CompletableDeferred<Unit>,
    ): Job {
        while (true) {
            // a round with an empty heap ends in a wait for the next wake-up
            val rounds =
                withContext(t.loop.dispatcher) {
                    t.cores.forEach { t.loop.timers.remove(it) }
                    t.loop.wake.trySend(Unit)
                    t.loop.timerRoundsForTest
                }
            while (withContext(t.loop.dispatcher) { t.loop.timerRoundsForTest } == rounds) yield()
            val idle = CompletableDeferred<Boolean>()
            val holder =
                launch(t.loop.dispatcher) {
                    t.loop.withFlushLockForTest {
                        // a packet handled meanwhile put its connection's deadline back
                        val none = t.loop.timers.peek() == null
                        idle.complete(none)
                        if (none) unlock.await()
                    }
                }
            if (idle.await()) return holder
            holder.join()
        }
    }

    /** A socket's own CancellationException is a failed send, also when the caller of the flush is cancelled already. */
    @Test fun negative_aSocketsCancellationInACancelledCallsFlushIsAFailedSend() = foreignCancellation { it }

    /** The same with a socket whose sends never suspend (the accelerated one). */
    @Test fun negative_aNonSuspendingSocketsCancellationInACancelledCallsFlushIsAFailedSend() = foreignCancellation { NonSuspending(it) }

    private fun foreignCancellation(wrap: (MemoryDatagramIo) -> DatagramIo) =
        three(wrap) { t ->
            val caller =
                withContext(t.loop.dispatcher) {
                    for (i in 0..2) t.due(i)
                    t.io.sendFailuresLeft = 1
                    t.io.sendFailure = CancellationException("the socket's own scope")
                    this@three.launch(t.loop.dispatcher, CoroutineStart.UNDISPATCHED) {
                        cancel()
                        t.loop.flush(t.cores[2])
                    }
                }
            caller.join()
            t.served() // the first one's byte goes again after its PTO
        }

    /** An endpoint closed while a cancelled call's flush waits for room ends as soon as the socket lets go. */
    @Test fun aCloseWaitsForACancelledFlushAndEnds() =
        three { t ->
            val (caller, gate) = flushAll(t, 2)
            gate.reached.await()
            t.loop.close()
            caller.cancel()
            gate.open.complete(Unit)
            t.loop.closeAndJoin()
            caller.join()
            assertTrue(t.loop.writersEndedForTest)
        }

    /** The accelerated socket's shape: `send` is `trySend`. */
    private class NonSuspending(
        private val inner: MemoryDatagramIo,
    ) : DatagramIo by inner,
        NonSuspendingSend {
        override fun takeEmsgsize(): Int = 0

        override fun takeRefused(): Int = 0

        override fun refusalToLog(): Int = 0
    }
}
