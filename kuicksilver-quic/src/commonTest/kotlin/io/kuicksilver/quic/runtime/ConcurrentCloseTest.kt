// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.runtime

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.KuicksilverLogger
import io.kuicksilver.quic.LogLevel
import io.kuicksilver.quic.MemoryDatagramIo
import io.kuicksilver.quic.MemoryNetwork
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicServerConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.Volatile
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * A close that finds another one under way. The endpoint's "closing" line is logged by the closing call itself, after it
 * took the close and before it started the work: the second call is made from there, so it always falls into that moment.
 */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class ConcurrentCloseTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private class WhileClosing : KuicksilverLogger {
        @Volatile var run: (() -> Unit)? = null

        override fun isEnabled(level: LogLevel): Boolean = level == LogLevel.Info

        override fun log(
            level: LogLevel,
            message: String,
            cause: Throwable?,
        ) {
            if (message.endsWith("closing")) run?.also { run = null }?.invoke()
        }
    }

    private class Second(
        val doneAtOnce: Boolean,
        val socketClosed: Deferred<Boolean>,
    )

    /** What a second call [again], made while [first] closes the endpoint, sees when it returns. */
    private fun secondClose(
        loops: Int = 1,
        first: suspend (QuicEndpoint) -> Unit,
        again: suspend (QuicEndpoint) -> Unit,
    ): Unit =
        runBlocking {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                val io = net.open(InetSocketAddress("10.0.0.2", 2222))
                val logger = WhileClosing()
                val endpoint = QuicEndpoint.bind(io.localAddress, serving(io, loops, logger))
                val scope = CoroutineScope(Dispatchers.Default)
                var second: Second? = null
                logger.run = {
                    val call =
                        scope.async(start = CoroutineStart.UNDISPATCHED) {
                            again(endpoint)
                            io.closed
                        }
                    second = Second(call.isCompleted, call)
                }
                first(endpoint)
                val s = assertNotNull(second, "the endpoint logged its close")
                assertFalse(s.doneAtOnce, "the second call returned before the first one began the work")
                assertTrue(s.socketClosed.await(), "the socket is closed when the second call returns")
            }
        }

    private fun serving(
        io: MemoryDatagramIo,
        loops: Int,
        log: KuicksilverLogger,
    ): QuicEndpointConfig =
        QuicEndpointConfig
            .Builder()
            .apply {
                server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                runtime {
                    crypto = NullCryptoProvider
                    this.io = { io }
                }
                this.loops = loops
                observability { logger = log }
            }.build()

    @Test fun negative_aSecondCloseAndJoinWaitsForTheFirst() = secondClose(first = { it.closeAndJoin() }, again = { it.closeAndJoin() })

    @Test fun negative_aCloseAndJoinWaitsForACloseUnderWay() = secondClose(first = { it.close() }, again = { it.closeAndJoin() })

    @Test fun negative_aShutdownWaitsForACloseUnderWay() = secondClose(first = { it.close() }, again = { it.shutdown(Duration.ZERO) })

    @Test fun aSecondCloseAndJoinOfAGroupWaitsForTheFirst() =
        secondClose(
            loops = 2,
            first = { it.closeAndJoin() },
            again = { it.closeAndJoin() },
        )

    /** The close of a group is the first caller's in all of its loops: its code, whoever waits for it. */
    @Test fun negative_aSecondCloseOfAGroupChangesNoCode() =
        runBlocking {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                val io = net.open(InetSocketAddress("10.0.0.2", 2222))
                val logger = WhileClosing()
                val group = QuicEndpoint.bind(io.localAddress, serving(io, loops = 4, log = logger)) as LoopGroup
                val clientIo = net.open(InetSocketAddress("10.0.0.1", 1111))
                val client =
                    QuicEndpoint.bind(
                        clientIo.localAddress,
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                runtime {
                                    crypto = NullCryptoProvider
                                    this.io = { clientIo }
                                }
                            }.build(),
                    )
                client.use {
                    // enough connections that loops beyond the first have some
                    val clients =
                        List(16) {
                            val accepted = async { group.accept() }
                            client
                                .connect(
                                    group.localAddress,
                                    QuicClientConfig.Builder(CoreFixtures.client()).build(),
                                ).also { accepted.await() }
                        }
                    assertTrue(group.connectionsPerLoopForTest().drop(1).sum() > 0)
                    val scope = CoroutineScope(Dispatchers.Default)
                    var second: Deferred<Unit>? = null
                    logger.run = { second = scope.async(start = CoroutineStart.UNDISPATCHED) { group.closeAndJoin() } }
                    group.closeWith(256, "first")
                    assertNotNull(second).await()
                    val codes = clients.map { assertIs<QuicException.ConnectionLost.ApplicationClosed>(it.closed.await()).code }
                    assertEquals(List(16) { 256L }, codes)
                }
            }
        }
}
