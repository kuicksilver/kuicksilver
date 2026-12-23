// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.MemoryDatagramIo
import io.kuicksilver.quic.MigrationEvent
import io.kuicksilver.quic.NetworkMigrator
import io.kuicksilver.quic.PathEvent
import io.kuicksilver.quic.PathId
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.SocketDefunctException
import io.kuicksilver.quic.activePath
import io.kuicksilver.quic.quicConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * A [NetworkMigrator] whose connection loses the socket of its active path, in every order with the changes of the network:
 * while a network is up the connection ends up on a live socket there, and a move under way is not started over.
 */
@OptIn(ExperimentalKuicksilverApi::class)
class SocketLostDuringMigrationTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val enotconn = SocketDefunctException("socket defunct: sendmsg: Socket is not connected", 57)

    /** A followed connection: network `n` is the local address 10.0.n.x, `x` counting the sockets opened. */
    private inner class Followed(
        val p: ApiPair,
        val c: QuicConnection,
        val s: QuicConnection,
        scope: CoroutineScope,
    ) {
        val nets = Channel<Int?>(Channel.UNLIMITED)
        val opened = mutableListOf<MemoryDatagramIo>()
        val events = Channel<MigrationEvent<Int>>(Channel.UNLIMITED)
        val losses = Channel<PathId>(Channel.UNLIMITED)

        /** Runs before the socket numbered so is handed out (from 1). */
        var opening: suspend (Int) -> Unit = {}

        /** The sockets, by number, whose datagrams vanish. */
        var deaf = emptySet<Int>()

        val m =
            NetworkMigrator(c, nets.receiveAsFlow(), { n ->
                val i = opened.size + 1
                p.net.open(InetSocketAddress("10.0.$n.$i", 7000 + i), deaf = i in deaf).also {
                    opened += it
                    opening(i)
                }
            }, scope)
        private val collectors =
            listOf(
                scope.launch(start = CoroutineStart.UNDISPATCHED) { m.events.collect { events.send(it) } },
                scope.launch(start = CoroutineStart.UNDISPATCHED) {
                    c.pathEvents.collect { if (it is PathEvent.SocketLost) losses.send(it.path.id) }
                },
            )

        suspend fun startOn(n: Int) {
            m.start()
            nets.send(n)
            m.network.first { it == n }
        }

        /** The socket under the active path goes, and everyone who listens to the connection has heard of it. */
        suspend fun lose(io: MemoryDatagramIo) {
            io.failWith(enotconn)
            losses.receive()
            repeat(20) { yield() } // the migrator's collector runs on this thread too: whatever it does with the loss, it did
        }

        suspend fun moved(
            old: Int,
            new: Int,
        ): MigrationEvent.Migrated<Int> {
            val e = assertIs<MigrationEvent.Migrated<Int>>(events.receive())
            assertEquals(old to new, e.old to e.new)
            return e
        }

        /** The connection works, on the last socket opened, and every other one is closed. */
        suspend fun settled(sockets: Int) {
            assertEquals(sockets, opened.size, "sockets opened")
            assertEquals(opened.last().localAddress, c.activePath!!.localAddress)
            ping()
            while (opened.dropLast(1).any { !it.closed } || c.paths.size > 1) yield()
            assertTrue(events.tryReceive().isFailure, "one report per move")
            m.close()
            collectors.forEach { it.cancel() }
            c.close()
        }

        private suspend fun ping() {
            val st = c.openBidi()
            st.output.writeFully(byteArrayOf(1, 2, 3, 4), 0, 4)
            st.output.flushAndClose()
            val got = s.acceptStream()
            assertTrue(got.input.readExactly(4).contentEquals(byteArrayOf(1, 2, 3, 4)))
            got.output.flushAndClose()
        }
    }

    /** A short initial RTT keeps the validation timeout of a path that never answers short in real time. */
    private fun followed(body: suspend Followed.() -> Unit) =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect(quicConfig { expert { initialRtt = 10.milliseconds } })
                    awaitSpareConnectionId(c)
                    Followed(p, c, s, this).body()
                }
            }
        }

    @Test fun aLossWhileTheNewSocketOpensLeavesTheMoveGoing() =
        followed {
            startOn(1)
            val entered = CompletableDeferred<Unit>()
            val gate = CompletableDeferred<Unit>()
            opening = {
                entered.complete(Unit)
                gate.await()
            }
            nets.send(2)
            entered.await()
            lose(p.clientIo)
            gate.complete(Unit)
            moved(1, 2)
            settled(sockets = 1)
        }

    @Test fun aLossDuringTheValidationLeavesTheMoveGoing() =
        followed {
            startOn(1)
            val to = InetSocketAddress("10.0.2.1", 7001)
            p.net.hold(to) // the server's answer waits
            nets.send(2)
            p.net.awaitHeld(to, 1)
            lose(p.clientIo)
            p.net.release(to)
            moved(1, 2)
            settled(sockets = 1)
        }

    @Test fun aLossAfterAFailedMoveTriesTheCurrentNetworkAgain() =
        followed {
            startOn(1)
            deaf = setOf(1)
            nets.send(2)
            assertEquals(2, assertIs<MigrationEvent.Failed<Int>>(events.receive()).network)
            lose(p.clientIo)
            moved(1, 2)
            settled(sockets = 2)
        }

    @Test fun aLossDuringAMoveThatFailsTriesTheCurrentNetworkAgain() =
        followed {
            startOn(1)
            deaf = setOf(1)
            val entered = CompletableDeferred<Unit>()
            val gate = CompletableDeferred<Unit>()
            opening = {
                entered.complete(Unit)
                gate.await()
            }
            nets.send(2)
            entered.await()
            lose(p.clientIo)
            gate.complete(Unit)
            assertEquals(2, assertIs<MigrationEvent.Failed<Int>>(events.receive()).network)
            moved(1, 2)
            settled(sockets = 2)
        }

    @Test fun aNewSocketLostRightBeforeTheSwitchIsReplaced() =
        followed {
            startOn(1)
            m.beforeSwitch = {
                m.beforeSwitch = {}
                opened.single().failWith(enotconn)
            }
            nets.send(2)
            moved(1, 2)
            moved(2, 2)
            settled(sockets = 2)
        }

    @Test fun aLossDuringAMoveFollowedByAReturnToTheOldNetworkReplacesTheSocketThere() =
        followed {
            startOn(1)
            val entered = CompletableDeferred<Unit>()
            val gate = CompletableDeferred<Unit>()
            opening = {
                entered.complete(Unit)
                gate.await()
            }
            nets.send(2)
            entered.await()
            lose(p.clientIo)
            nets.send(1)
            repeat(20) { yield() }
            gate.complete(Unit)
            moved(1, 1)
            settled(sockets = 2)
        }

    @Test fun aSocketLostWithoutANetworkIsReplacedWhenTheSameNetworkReturns() =
        followed {
            startOn(1)
            nets.send(null)
            assertIs<MigrationEvent.NetworkLost>(events.receive())
            lose(p.clientIo)
            nets.send(1)
            moved(1, 1)
            settled(sockets = 1)
        }

    @Test fun aReplacementCutShortByALostNetworkStartsAgainWhenItReturns() =
        followed {
            startOn(1)
            val entered = CompletableDeferred<Unit>()
            val gate = CompletableDeferred<Unit>()
            opening = {
                entered.complete(Unit)
                gate.await()
            }
            lose(p.clientIo)
            entered.await()
            nets.send(null)
            repeat(20) { yield() }
            gate.complete(Unit)
            assertIs<MigrationEvent.NetworkLost>(events.receive())
            nets.send(1)
            moved(1, 1)
            settled(sockets = 2)
        }

    @Test fun aSocketLostBeforeTheFirstNetworkIsReplacedOnIt() =
        followed {
            m.start()
            repeat(20) { yield() } // it follows, and has no network yet
            lose(p.clientIo)
            nets.send(1)
            moved(1, 1)
            settled(sockets = 1)
        }

    @Test fun aSocketLostBeforeTheMigratorStartsIsReplacedOnTheFirstNetwork() =
        followed {
            lose(p.clientIo)
            m.start()
            nets.send(1)
            moved(1, 1)
            settled(sockets = 1)
        }

    @Test fun negative_aNetworkThatReturnsWithTheSocketAliveMovesNothing() =
        followed {
            startOn(1)
            nets.send(null)
            assertIs<MigrationEvent.NetworkLost>(events.receive())
            nets.send(1)
            nets.send(2)
            moved(1, 2)
            settled(sockets = 1)
        }
}
