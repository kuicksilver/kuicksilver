// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, kotlin.concurrent.atomics.ExperimentalAtomicApi::class)

package io.kuicksilver.quic.runtime

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.MemoryNetwork
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.decrementAndFetch
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * `runtime { dispatcher }`: the endpoint loop's state is confined to its dispatcher, which holds only while no two of
 * its tasks run at once. The loop takes a supplied dispatcher through `limitedParallelism(1)`, so a dispatcher with
 * several threads cannot break that.
 */
class SuppliedDispatcherTest {
    private suspend fun bind(
        net: MemoryNetwork,
        port: Int,
        on: CoroutineDispatcher?,
        server: Boolean = false,
    ) = QuicEndpoint.bind(
        InetSocketAddress("10.0.0.1", port),
        QuicEndpointConfig
            .Builder()
            .apply {
                if (server) this.server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                runtime { crypto = NullCryptoProvider }
                runtime { io = { net.open(it) } }
                runtime { dispatcher = on }
            }.build(),
    ) as EndpointLoop

    @Test fun negative_aMultiThreadedDispatcherRunsTheLoopOneTaskAtATime(): Unit =
        runBlocking {
            withTimeout(60.seconds) {
                val net = MemoryNetwork()
                val loop = bind(net, 1, Dispatchers.Default)
                try {
                    assertNotSame<CoroutineDispatcher>(Dispatchers.Default, loop.dispatcher, "the loop does not run on the pool as it is")
                    // many tasks on the loop's dispatcher, each holding it for a moment: never two inside at once
                    val inside = AtomicInt(0)
                    val most = AtomicInt(0)
                    (0 until 400)
                        .map {
                            async(loop.dispatcher) {
                                val n = inside.incrementAndFetch()
                                while (true) {
                                    val m = most.load()
                                    if (n <= m || most.compareAndSet(m, n)) break
                                }
                                var spin = 0L
                                repeat(20_000) { spin += it } // long enough for another thread to come in, were one allowed
                                inside.decrementAndFetch()
                                spin
                            }
                        }.awaitAll()
                    assertEquals(1, most.load(), "tasks of the loop's dispatcher ran at the same time")
                } finally {
                    loop.close()
                }
            }
        }

    /** A connection works over a loop on a supplied multi-threaded dispatcher, with a server on another one. */
    @Test fun aConnectionWorksOnASuppliedPool(): Unit =
        runBlocking {
            withTimeout(60.seconds) {
                val net = MemoryNetwork()
                val server = bind(net, 2, Dispatchers.Default, server = true)
                val client = bind(net, 3, Dispatchers.Default)
                try {
                    val accepted = async { server.accept() }
                    val c = client.connect(server.localAddress, QuicClientConfig.Builder(CoreFixtures.client()).build())
                    val s = accepted.await()
                    val done = launch { s.closed.await() }
                    c.close(0, "bye")
                    done.join()
                } finally {
                    client.close()
                    server.close()
                }
            }
        }

    /** A dispatcher that cannot run one task at a time is refused at bind, with the option's name in the message. */
    @Test fun negative_anUnconfinedDispatcherIsRefused(): Unit =
        runBlocking {
            val e = assertFailsWith<IllegalArgumentException> { bind(MemoryNetwork(), 4, Dispatchers.Unconfined) }
            assertTrue("runtime { dispatcher }" in e.message.orEmpty(), e.message)
        }

    /** A single-threaded view supplied by the caller still serves two endpoints, and its own dispatcher is untouched. */
    @Test fun aSharedSingleThreadedDispatcherStillServesTwoEndpoints(): Unit =
        runBlocking {
            withTimeout(60.seconds) {
                val net = MemoryNetwork()
                val shared = Dispatchers.Default.limitedParallelism(1)
                val server = bind(net, 5, shared, server = true)
                val client = bind(net, 6, shared)
                val own = bind(net, 7, null)
                try {
                    assertTrue(own.dispatcher is LoopDispatcher, "the loop's own dispatcher is not wrapped again")
                    val accepted = async { server.accept() }
                    val c = client.connect(server.localAddress, QuicClientConfig.Builder(CoreFixtures.client()).build())
                    accepted.await()
                    c.close(0, "bye")
                } finally {
                    own.close()
                    client.close()
                    server.close()
                }
            }
        }
}
