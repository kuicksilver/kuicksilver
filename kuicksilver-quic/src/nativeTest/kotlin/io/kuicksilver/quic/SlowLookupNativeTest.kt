// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
    ExperimentalKuicksilverApi::class,
    kotlin.native.concurrent.ObsoleteWorkersApi::class,
)

package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.native.concurrent.TransferMode
import kotlin.native.concurrent.Worker
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * A host name whose lookup does not answer (`getaddrinfo` blocks its thread for the resolver's whole timeout): on
 * Kotlin/Native the lookup runs inside `connect` and `bind`, not when the address is built, as on the JVM.
 */
class SlowLookupNativeTest {
    private val name = InetSocketAddress("slow.test", 443)
    private val lo = InetSocketAddress("127.0.0.1", 0)

    /** The lookup of "slow.test": [entered] once it runs, and it blocks its thread until [answer], for 10 s at most. */
    private class SlowLookup {
        val entered = CompletableDeferred<Unit>()
        val answer = CompletableDeferred<ByteArray?>()

        fun run(): ByteArray? {
            entered.complete(Unit)
            // waited for on another thread: a nested runBlocking here would go on running the test's other coroutines on this one
            val waiter = Worker.start()
            try {
                return waiter
                    .execute(TransferMode.SAFE, { answer }) { a -> runBlocking { withTimeoutOrNull(10.seconds) { a.await() } } }
                    .result
            } finally {
                waiter.requestTermination()
            }
        }
    }

    private fun withSlowLookup(block: suspend kotlinx.coroutines.CoroutineScope.(SlowLookup) -> Unit) =
        runBlocking {
            val real = addressLookup
            val slow = SlowLookup()
            addressLookup = { if (it.ipLiteral() == "slow.test") slow.run() else real(it) }
            try {
                withTimeout(30.seconds) { block(slow) }
            } finally {
                slow.answer.complete(null)
                addressLookup = real
            }
        }

    private val nullCrypto = quicEndpointConfig { runtime { crypto = NullCryptoProvider } }
    private val clientConfig = QuicClientConfig.Builder(CoreFixtures.client()).build()

    /** The caller's thread stays free while the name is looked up, and the connection is made once it answered. */
    @Test fun connectByNameLeavesTheCallersThreadFree() =
        withSlowLookup { slow ->
            val server =
                QuicEndpoint.bind(
                    lo,
                    quicEndpointConfig {
                        server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                        runtime { crypto = NullCryptoProvider }
                    },
                )
            val client = QuicEndpoint.bind(lo, nullCrypto)
            try {
                val accepted = async { server.accept() }
                val c = async { client.connect(InetSocketAddress("slow.test", server.localAddress.port), clientConfig) }
                slow.entered.await() // this coroutine shares the caller's one thread
                slow.answer.complete(byteArrayOf(127, 0, 0, 1))
                assertEquals(
                    "127.0.0.1",
                    c
                        .await()
                        .paths
                        .single()
                        .remoteAddress
                        .ipLiteral(),
                )
                accepted.await()
            } finally {
                client.closeAndJoin()
                server.closeAndJoin()
            }
        }

    /** A cancelled `connect` returns while the lookup still blocks its thread, and starts no connection later. */
    @Test fun aCancelledConnectDoesNotWaitForTheLookup() =
        withSlowLookup { slow ->
            val client = QuicEndpoint.bind(lo, nullCrypto)
            try {
                val connecting = launch { client.connect(name, clientConfig) }
                slow.entered.await()
                connecting.cancelAndJoin()
                assertTrue(!slow.answer.isCompleted, "the lookup still runs")
                slow.answer.complete(byteArrayOf(127, 0, 0, 1))
                assertEquals(0, client.stats.connectionsCreated)
            } finally {
                client.closeAndJoin()
            }
        }

    /** Closing the endpoint ends the wait of a `connect` for its name. */
    @Test fun negative_closingTheEndpointEndsAConnectThatWaitsForItsName() =
        withSlowLookup { slow ->
            val client = QuicEndpoint.bind(lo, nullCrypto)
            val connecting = async(start = CoroutineStart.UNDISPATCHED) { runCatching { client.connect(name, clientConfig) } }
            slow.entered.await()
            client.close()
            val e = assertFailsWith<QuicException.EndpointClosing> { connecting.await().getOrThrow() }
            assertTrue(!slow.answer.isCompleted, "the lookup still runs: $e")
            client.closeAndJoin()
        }

    /** The bind address of an endpoint too: the caller's thread stays free, and a cancelled call returns. */
    @Test fun bindByNameLeavesTheCallersThreadFree() =
        withSlowLookup { slow ->
            val cancelled = launch { QuicEndpoint.bind(InetSocketAddress("slow.test", 0), nullCrypto) }
            slow.entered.await()
            cancelled.cancelAndJoin()
            assertTrue(!slow.answer.isCompleted, "the lookup still runs")
            val binding = async { QuicEndpoint.bind(InetSocketAddress("slow.test", 0), nullCrypto) }
            slow.answer.complete(byteArrayOf(127, 0, 0, 1))
            val e = binding.await()
            assertEquals("127.0.0.1", e.localAddress.ipLiteral())
            e.closeAndJoin()
        }
}
