// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.MemoryDatagramIo
import io.kuicksilver.quic.PathEvent
import io.kuicksilver.quic.PathState
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicLimits
import io.kuicksilver.quic.TimeoutKind
import io.kuicksilver.quic.activePath
import io.kuicksilver.quic.core.silentClose
import io.kuicksilver.quic.moveTo
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.runtime.EndpointLoop
import io.kuicksilver.quic.runtime.flush
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.coroutines.CoroutineContext
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Who owns a path and its socket while [QuicConnection.addPath], [QuicConnection.migrate] or [QuicConnection.rebind] hands
 * them over: a caller cancelled at any point, or a connection that ends at any point, leaves neither behind and hangs no
 * call. The caller runs on a [StepDispatcher], so each test chooses the point.
 */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class MigrationHandoverTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Keeps what is dispatched to it until the test runs it, one piece at a time. */
    private class StepDispatcher : CoroutineDispatcher() {
        private val queue = Channel<Runnable>(Channel.UNLIMITED)

        override fun dispatch(
            context: CoroutineContext,
            block: Runnable,
        ) {
            queue.trySend(block)
        }

        /** Runs the next piece, once there is one. */
        suspend fun step() = held().run()

        /** The next piece, not run yet: its coroutine was resumed and does not know it. */
        suspend fun held(): Runnable = queue.receive()

        /** Runs pieces until [job] is over (its last piece ends it). */
        suspend fun finish(job: Job) {
            while (!job.isCompleted) step()
        }
    }

    /** The server refuses no address of a client that moves often; the client's validation timeout is short in real time. */
    private val anyAddress = quicConfig { limits = QuicLimits(newPathBurst = 64) }
    private val shortValidation = quicConfig { expert { initialRtt = 10.milliseconds } }

    private fun addr(n: Int) = InetSocketAddress("10.0.1.$n", 4000 + n)

    private suspend fun awaitState(
        c: QuicConnection,
        io: DatagramIo,
        state: PathState,
    ) {
        while (c.paths.none { it.localAddress == io.localAddress && it.state.value == state }) yield()
    }

    /** Waits until the loop dropped every connection of [loop] (the end of the closing period included). */
    private suspend fun awaitRetired(loop: EndpointLoop) {
        while (withContext(loop.dispatcher) { loop.runtimes.isNotEmpty() }) yield()
    }

    private suspend fun onlyPath(
        c: QuicConnection,
        io: MemoryDatagramIo,
        what: String,
    ) {
        assertTrue(io.closed, "$what: the new socket is closed")
        assertEquals(1, c.paths.size, "$what: the path is gone: ${c.paths}")
        assertFalse(c.closed.isCompleted, "$what: the connection stays")
    }

    @Test fun aMigrationCancelledDuringItsValidationLeavesNothingBehind() =
        runBlocking {
            ApiPair.open(serverQuic = anyAddress).use { p ->
                withTimeout(20.seconds) {
                    val (c, _) = p.connect()
                    // more often than a connection has paths (four): none of the attempts may keep one
                    repeat(5) { i ->
                        val io = p.net.open(addr(i + 1), deaf = true)
                        val job = async { c.migrate(io) }
                        awaitState(c, io, PathState.Validating)
                        job.cancel()
                        job.join()
                        onlyPath(c, io, "attempt $i")
                    }
                    val io = p.net.open(addr(100))
                    val change = c.migrate(io)
                    assertEquals(io.localAddress, change.new.localAddress)
                    assertEquals(change.new.id, c.activePath!!.id, "a migration over a network that answers still works")
                    c.close()
                }
            }
        }

    /**
     * The caller of [call] cancelled after each number of steps it takes, until a run ends before its cancellation: either the
     * call gave the caller its result, which [check]s, or the path and the socket are gone. A wait whose event came first is
     * no step of its own, so the whole is done again until one round had at least [atLeast] steps.
     */
    private suspend fun <T : Any> cancelledAfterEachStep(
        p: ApiPair,
        atLeast: Int,
        call: suspend (QuicConnection, MemoryDatagramIo) -> T,
        check: suspend (QuicConnection, MemoryDatagramIo, T) -> Unit,
    ) {
        var sockets = 0
        do {
            val steps = cancelledAfterEachStepOnce(p, { p.net.open(addr(++sockets)) }, call, check)
        } while (steps < atLeast)
    }

    private suspend fun <T : Any> cancelledAfterEachStepOnce(
        p: ApiPair,
        socket: () -> MemoryDatagramIo,
        call: suspend (QuicConnection, MemoryDatagramIo) -> T,
        check: suspend (QuicConnection, MemoryDatagramIo, T) -> Unit,
    ): Int {
        var steps = 1 // the first starts the call: before it the socket is the caller's
        while (true) {
            val (c, s) = p.connect()
            awaitSpareConnectionId(c)
            val d = StepDispatcher()
            val io = socket()
            var gave: T? = null
            val job = CoroutineScope(Job() + d).async { gave = call(c, io) }
            repeat(steps) { if (!job.isCompleted) d.step() }
            if (job.isCompleted) {
                check(c, io, assertNotNull(gave, "the call returned"))
                c.close()
                s.close()
                return steps
            }
            // what the call waits for has happened, and the caller has not heard of it: then it is cancelled
            val resumed = d.held()
            job.cancel()
            resumed.run()
            d.finish(job)
            val result = gave
            if (result == null) onlyPath(c, io, "cancelled after $steps steps") else check(c, io, result)
            c.close()
            s.close()
            steps++
        }
    }

    @Test fun aMigrationCancelledAtAnyPointLeavesNothingBehind() =
        runBlocking {
            ApiPair.open(serverQuic = anyAddress).use { p ->
                withTimeout(20.seconds) {
                    // addPath, the probe, its result and the switch
                    cancelledAfterEachStep(p, atLeast = 4, { c, io -> c.migrate(io) }) { c, _, change ->
                        assertEquals(change.new.id, c.activePath!!.id)
                    }
                }
            }
        }

    @Test fun anAddPathCancelledAtAnyPointLeavesNothingBehind() =
        runBlocking {
            ApiPair.open(serverQuic = anyAddress).use { p ->
                withTimeout(20.seconds) {
                    // the return of addPath
                    cancelledAfterEachStep(p, atLeast = 2, { c, io -> c.addPath(io) }) { _, io, _ -> assertFalse(io.closed) }
                }
            }
        }

    /** What `rebind` does with the socket it opened: the connection is on it and has left its old path, or the socket is closed. */
    @Test fun aRebindCancelledAtAnyPointLeavesOnePath() =
        runBlocking {
            ApiPair.open(serverQuic = anyAddress).use { p ->
                withTimeout(20.seconds) {
                    cancelledAfterEachStep(p, atLeast = 4, { c, io -> c.moveTo { io } }) { c, io, change ->
                        assertEquals(io.localAddress, c.activePath!!.localAddress)
                        while (change.old.state.value != PathState.Closed) yield()
                    }
                }
            }
        }

    @Test fun aRebindCancelledWhileItsSocketOpensClosesIt() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, _) = p.connect()
                    val io = p.net.open(addr(1))
                    val gate = CompletableDeferred<Unit>()
                    val job =
                        async(start = CoroutineStart.UNDISPATCHED) {
                            c.moveTo {
                                gate.await()
                                io
                            }
                        }
                    job.cancel()
                    gate.complete(Unit)
                    job.join()
                    onlyPath(c, io, "cancelled while it opened")
                    c.close()
                }
            }
        }

    /** A caller cancelled while the connection switches learns of the move it made: the switch and its report are one step. */
    @Test fun aCallerCancelledDuringTheSwitchGetsTheMove() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, _) = p.connect()
                    val io = p.net.open(addr(1))
                    var change: PathEvent.Changed? = null
                    val job = async(start = CoroutineStart.LAZY) { change = c.migrate(io) }
                    c.core.testBeforeSwitch = { job.cancel() }
                    job.start()
                    job.join()
                    assertTrue(job.isCancelled)
                    assertEquals(io.localAddress, change?.new?.localAddress, "the connection moved, and its caller knows")
                    assertEquals(io.localAddress, c.activePath!!.localAddress)
                    assertFalse(io.closed)
                    c.close()
                }
            }
        }

    @Test fun negative_aProbeOnAnEndedConnectionFailsWithItsReason() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, _) = p.connect()
                    awaitSpareConnectionId(c)
                    val first = c.paths.single()
                    val second = c.addPath(p.net.open(addr(1)))
                    assertTrue(second.probe())
                    c.close(7, "done")
                    val reason = c.closed.await()

                    suspend fun refused(what: String) {
                        for (path in listOf(first, second)) {
                            assertEquals(reason.toString(), assertFailsWith<QuicException.ConnectionLost>(what) { path.probe() }.toString())
                            assertEquals(
                                reason.toString(),
                                assertFailsWith<QuicException.ConnectionLost>(what) { path.switchTo() }.toString(),
                            )
                        }
                    }
                    refused("in the closing period")
                    awaitRetired(p.client as EndpointLoop)
                    refused("after the loop dropped the connection")
                    p.client.closeAndJoin()
                    refused("after the endpoint closed")
                }
            }
        }

    @Test fun negative_aSilentEndLeavesNoProbeWaiting() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, _) = p.connect()
                    awaitSpareConnectionId(c)
                    val path = c.paths.single()
                    val loop = p.client as EndpointLoop
                    withContext(loop.dispatcher) {
                        // as the idle timeout ends it: nothing is sent, and the loop drops it at once
                        c.core.silentClose(QuicException.ConnectionLost.Timeout(TimeoutKind.Idle, 30.seconds))
                        loop.flush(c.core)
                        assertTrue(loop.runtimes.isEmpty())
                    }
                    assertFailsWith<QuicException.ConnectionLost.Timeout> { path.probe() }
                    c.close()
                }
            }
        }

    @Test fun negative_aProbeAndAMigrationWaitingWhenTheConnectionEndsFailWithItsReason() =
        runBlocking {
            ApiPair.open(serverQuic = anyAddress).use { p ->
                withTimeout(20.seconds) {
                    supervisorScope {
                        val (c, _) = p.connect()
                        val probed = p.net.open(addr(1), deaf = true)
                        val moved = p.net.open(addr(2), deaf = true)
                        val probe = async { c.addPath(probed).probe() }
                        val move = async { c.migrate(moved) }
                        awaitState(c, probed, PathState.Validating)
                        awaitState(c, moved, PathState.Validating)
                        c.close(7, "done")
                        for (call in listOf(probe, move)) {
                            val e = assertFailsWith<QuicException.ConnectionLost.ApplicationClosed> { call.await() }
                            assertEquals(7L, e.code)
                        }
                        assertTrue(moved.closed, "the migration's socket is closed when it throws")
                        awaitRetired(p.client as EndpointLoop)
                        assertTrue(probed.closed)
                    }
                }
            }
        }

    /**
     * The connection ends after each number of steps a migration takes: it fails with the reason or it moved, and never hangs. A
     * wait whose event came first is no step (see [cancelledAfterEachStep]), so this goes on until one round had four of them.
     */
    @Test fun negative_aConnectionThatEndsAtAnyPointOfAMigrationEndsTheCall() =
        runBlocking {
            ApiPair.open(serverQuic = anyAddress).use { p ->
                withTimeout(20.seconds) {
                    val loop = p.client as EndpointLoop
                    var sockets = 0
                    var steps = 1
                    while (true) {
                        val (c, _) = p.connect(shortValidation)
                        awaitSpareConnectionId(c)
                        val d = StepDispatcher()
                        val io = p.net.open(addr(++sockets))
                        val job = CoroutineScope(Job() + d).async { runCatching { c.migrate(io) } }
                        repeat(steps) { if (!job.isCompleted) d.step() }
                        if (job.isCompleted) {
                            job.await().getOrThrow() // nothing ended this connection: it moved
                            c.close()
                            awaitRetired(loop)
                            if (steps >= 4) break
                            steps = 1
                            continue
                        }
                        val resumed = d.held()
                        c.close(7, "done")
                        awaitRetired(loop)
                        resumed.run()
                        d.finish(job)
                        val r = job.await()
                        val e = r.exceptionOrNull()
                        if (e != null) assertEquals(7L, (e as QuicException.ConnectionLost.ApplicationClosed).code, "after $steps steps")
                        assertTrue(io.closed, "after $steps steps")
                        steps++
                    }
                }
            }
        }
}
