// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.quic.runtime

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.readByte
import io.ktor.utils.io.writeByte
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.MemoryNetwork
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/**
 * The net under the core's timers in the endpoint loop: a connection whose deadline stays due after rounds of its timers
 * and polls that send nothing is woken again a millisecond later, not at once. The core reports no such deadline (the
 * simulator, [io.kuicksilver.quic.CorePair] and the fuzz harnesses check that in every round); the test hook stands for a
 * state nobody thought of. Without the net the timer coroutine would run that connection without pause, and every other
 * connection of the loop behind it.
 */
class StuckDeadlineNetTest {
    @Test fun aDeadlineNothingServesIsDelayedNotSpunOn() =
        runBlocking {
            withTimeout(60.seconds) {
                val net = MemoryNetwork()
                val serverAddr = InetSocketAddress("10.0.0.2", 2222)
                val sio = net.open(serverAddr)
                val cio = net.open(InetSocketAddress("10.0.0.1", 1111))
                val server =
                    QuicEndpoint.bind(
                        serverAddr,
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                this.server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                                runtime {
                                    crypto = NullCryptoProvider
                                    io = { sio }
                                }
                            }.build(),
                    ) as EndpointLoop
                val client =
                    QuicEndpoint.bind(
                        cio.localAddress,
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                runtime {
                                    crypto = NullCryptoProvider
                                    io = { cio }
                                }
                            }.build(),
                    ) as EndpointLoop
                try {
                    val accepted = async { server.accept() }
                    val c = client.connect(serverAddr, QuicClientConfig.Builder(CoreFixtures.client()).build()) as ConnectionRuntime
                    val sc = accepted.await()
                    val echo =
                        async {
                            val st = sc.acceptStream()
                            st.output.writeByte(st.input.readByte())
                            st.output.flush()
                        }
                    val seen = Channel<Unit>(Channel.UNLIMITED)
                    client.onStuckDeadlineForTest = { seen.trySend(Unit) }
                    val roundsBefore =
                        withContext(c.loopDispatcherForTest) {
                            c.core.testStuckDeadline = true
                            client.flush(c.core) // the heap takes the connection with its deadline in the past
                            client.timerRoundsForTest
                        }
                    val started = TimeSource.Monotonic.markNow()
                    val delays = 20
                    repeat(delays) {
                        assertNotNull(
                            withTimeoutOrNull(10.seconds) { seen.receive() },
                            "delay ${it + 1} of a stuck deadline never came: the timer coroutine spins on it",
                        )
                    }
                    val elapsed = started.elapsedNow()
                    val (rounds, stuck) =
                        withContext(c.loopDispatcherForTest) { client.timerRoundsForTest - roundsBefore to client.stuckDeadlinesForTest }
                    // 16 rounds at once (one timer may uncover another), then one round per delay; the handful more are the
                    // connection's own traffic waking the timer coroutine
                    assertTrue(rounds <= 16 + stuck + 50, "$rounds passes of the timer coroutine for $stuck delays")
                    assertTrue(elapsed >= (delays - 1).milliseconds, "$delays delays of a millisecond took $elapsed")
                    // the connection still works while its deadline is stuck, and the rest of the loop with it
                    val st = c.openBidi()
                    st.output.writeByte(42)
                    st.output.flush()
                    assertEquals(42, st.input.readByte())
                    echo.await()
                    // gone with its cause: the deadline lies ahead again and nothing more is counted
                    val after =
                        withContext(c.loopDispatcherForTest) {
                            c.core.testStuckDeadline = false
                            client.flush(c.core)
                            client.stuckDeadlinesForTest
                        }
                    c.close(0, "done")
                    sc.closed.await()
                    val atEnd = withContext(c.loopDispatcherForTest) { client.stuckDeadlinesForTest }
                    assertEquals(after, atEnd, "no delay without a stuck deadline")
                    assertEquals(0L, server.stuckDeadlinesForTest, "a healthy connection never needs the net")
                } finally {
                    client.onStuckDeadlineForTest = null
                    client.close()
                    server.close()
                }
            }
        }
}
