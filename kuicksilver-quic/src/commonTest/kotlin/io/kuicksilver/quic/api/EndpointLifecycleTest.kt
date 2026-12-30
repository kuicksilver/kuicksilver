// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.ConnectionCreated
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.MemoryDatagramIo
import io.kuicksilver.quic.MemoryNetwork
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.ksl
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.runtime.EndpointLoop
import io.kuicksilver.testkit.virtualTest
import io.kuicksilver.tls.TrustConfig
import io.kuicksilver.tls.VerifyResult
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.CoroutineContext
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** Endpoint-level lifecycle of the runtime. */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class, InternalKuicksilverApi::class)
class EndpointLifecycleTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun closeAndJoinReturnsOnceTheSocketIsClosed() =
        virtualTest {
            val p = ApiPair.open()
            withTimeout(30.seconds) {
                // close() is asynchronous (CONNECTION_CLOSE and the socket close happen on the loop); closeAndJoin() waits for them (early user feedback)
                val (c, s) = p.connect()
                p.client.closeAndJoin()
                assertTrue(p.clientIo.closed, "the socket is closed when closeAndJoin returns")
                assertTrue(c.closed.isCompleted, "and so is the connection")
                assertFailsWith<QuicException.EndpointClosing> {
                    p.client.connect(p.server.localAddress, QuicClientConfig.Builder(CoreFixtures.client()).build())
                }
                p.server.closeAndJoin()
                assertTrue(s.closed.isCompleted)
            }
        }

    @Test fun cancelledConnectClosesTheConnection() =
        virtualTest {
            ApiPair.open(serverAnswers = false).use { p ->
                withTimeout(30.seconds) {
                    // a cancelled connect leaves nothing behind; the connection closes (one closing period, 3 PTO) instead of retrying until the handshake timeout
                    val loop = p.client as EndpointLoop
                    val job = launch { p.client.connect(p.server.localAddress, QuicClientConfig.Builder(CoreFixtures.client()).build()) }
                    awaitUntil("the loop has the connection", 10.seconds) { loop.core.connectionCount == 1 }
                    val closing = 333.milliseconds * 3 * 3 // 3 x PTO, with no RTT sample (RFC 9002 section 6.2.2)
                    job.cancel()
                    job.join()
                    pass(closing - 1.milliseconds)
                    assertEquals(1, loop.core.connectionCount, "it stays for its closing period of $closing (RFC 9000 section 10.2)")
                    pass(1.milliseconds)
                    assertEquals(0, loop.core.connectionCount, "the cancelled connection was retired")
                }
            }
        }

    @Test fun connectCancelledRightAfterAdoptionClosesTheConnection() =
        virtualTest {
            ApiPair.open(serverAnswers = false).use { p ->
                withTimeout(30.seconds) {
                    // cancellation at the withContext exit (after the loop adopted the connection) must not lose it either
                    val loop = p.client as EndpointLoop
                    val quick = quicConfig { expert { initialRtt = 20.milliseconds } } // a short closing period (3 PTO)
                    val config = QuicClientConfig.Builder(CoreFixtures.client()).apply { quic = quick }.build()
                    var adopted = 0 // counted on the loop
                    repeat(5) {
                        lateinit var job: Job
                        // on the loop, inside the block that adopts the connection: the caller is cancelled before that block returns
                        val cancelNow =
                            ConnectionCreated {
                                adopted++
                                job.cancel()
                            }
                        job = launch(cancelNow, CoroutineStart.LAZY) { p.client.connect(p.server.localAddress, config) }
                        job.join()
                    }
                    assertEquals(5, withContext(loop.dispatcher) { adopted }, "each connect was cancelled with its connection adopted")
                    awaitUntil("every connection retired", 5.seconds) { loop.core.connectionCount == 0 }
                    assertEquals(0, loop.core.connectionCount, "no cancelled connection was kept")
                }
            }
        }

    /**
     * A connect whose caller was cancelled while the handshake ran, the handshake over before the caller came to wait for
     * it (its thread was slow to get there, a timeout around the connect): waiting on a finished handshake returns without
     * looking at the caller's cancellation, and the connection must not go to a caller that is gone. It is closed at once
     * (CONNECTION_CLOSE, RFC 9000 section 10.2), not left to the idle timeout.
     */
    @Test fun negative_connectCancelledBeforeItWaitsForItsFinishedHandshakeClosesTheConnection() =
        virtualTest {
            ApiPair.open().use { p ->
                withTimeout(30.seconds) {
                    val loop = p.client as EndpointLoop
                    val accepted = async { p.server.accept() }
                    var held = false
                    val job =
                        launch(start = CoroutineStart.LAZY) {
                            p.client.connect(p.server.localAddress, QuicClientConfig.Builder(CoreFixtures.client()).build())
                        }
                    loop.connectAdoptedForTest = { handshake ->
                        loop.connectAdoptedForTest = null
                        job.cancel()
                        withContext(NonCancellable) { handshake.join() }
                        // the wait below is the one on a finished handshake: this caller got here cancelled
                        held = true
                    }
                    job.start()
                    job.join()
                    assertTrue(held, "the caller was held until its handshake was over")
                    assertTrue(job.isCancelled, "the connect was cancelled")
                    val s = withTimeout(5.seconds) { accepted.await() }
                    val lost = withTimeoutOrNull(5.seconds) { s.closed.await() }
                    val closedByClient = lost as? QuicException.ConnectionLost.ApplicationClosed
                    assertTrue(
                        closedByClient?.initiator == io.kuicksilver.quic.Initiator.Peer && closedByClient.reason == "connect cancelled",
                        "the client closed the connection of its cancelled connect: $lost",
                    )
                }
            }
        }

    /** A trust configuration whose verifier tells when it was entered and how it ended, and never answers by itself. */
    private class HeldVerifier {
        val entered = CompletableDeferred<Unit>()
        val ended = CompletableDeferred<Throwable>()
        val trust =
            TrustConfig.Custom { _, _, _ ->
                entered.complete(Unit)
                try {
                    awaitCancellation()
                } catch (e: Throwable) {
                    ended.complete(e)
                    throw e
                }
            }
    }

    /**
     * The verifier of the peer's certificate chain runs off the loop and may wait on the network. A connection that ends
     * while it runs (here: its connect is cancelled) cancels it; it used to run on, holding the chain and the TLS session,
     * for a verdict nothing would take.
     */
    @Test fun aVerifierStillRunningWhenItsConnectIsCancelledIsCancelled(): Unit =
        virtualTest {
            ApiPair.open(crypto = ksl).use { p ->
                withTimeout(30.seconds) {
                    val v = HeldVerifier()
                    val config = QuicClientConfig.Builder(CoreFixtures.client(trust = v.trust)).build()
                    val job = launch { runCatching { p.client.connect(p.server.localAddress, config) } }
                    v.entered.await() // the handshake waits for the verdict
                    assertTrue(!v.ended.isCompleted)
                    val from = elapsed
                    job.cancel()
                    job.join()
                    val end = withTimeoutOrNull(10.seconds) { v.ended.await() }
                    assertIs<CancellationException>(end, "the verifier of a connection that ended keeps running")
                    assertEquals(from, elapsed, "cancelled at once, not when the closing period ends")
                }
            }
        }

    /** The same when the handshake runs into its timeout while the verifier has not answered. */
    @Test fun aVerifierStillRunningAtTheHandshakeTimeoutIsCancelled(): Unit =
        virtualTest {
            ApiPair.open(crypto = ksl).use { p ->
                withTimeout(30.seconds) {
                    val v = HeldVerifier()
                    val config =
                        QuicClientConfig
                            .Builder(CoreFixtures.client(trust = v.trust))
                            .apply { quic = quicConfig { handshakeTimeout = 1.seconds } }
                            .build()
                    val from = elapsed
                    val failure = assertFailsWith<QuicException.ConnectionLost.Timeout> { p.client.connect(p.server.localAddress, config) }
                    assertEquals(1.seconds, elapsed - from, "at the timeout")
                    assertEquals(io.kuicksilver.quic.TimeoutKind.Handshake, failure.kind)
                    assertTrue(v.entered.isCompleted, "the handshake reached the verifier")
                    val end = withTimeoutOrNull(10.seconds) { v.ended.await() }
                    assertIs<CancellationException>(end, "the verifier of a handshake that timed out keeps running")
                    assertEquals(1.seconds, elapsed - from, "cancelled at once, not when the closing period ends")
                }
            }
        }

    /** The control: a verifier that answers is not cancelled, and its verdict is applied. */
    @Test fun aVerifierThatAnswersIsNotCancelled() =
        virtualTest {
            ApiPair.open(crypto = ksl).use { p ->
                withTimeout(30.seconds) {
                    var cancelled = false
                    val trust =
                        TrustConfig.Custom { chain, _, _ ->
                            try {
                                kotlinx.coroutines.yield()
                                VerifyResult.Accepted(chain)
                            } catch (e: CancellationException) {
                                cancelled = true
                                throw e
                            }
                        }
                    val accepted = async { p.server.accept() }
                    val c = p.client.connect(p.server.localAddress, QuicClientConfig.Builder(CoreFixtures.client(trust = trust)).build())
                    accepted.await()
                    assertTrue(!cancelled)
                    assertTrue((c as io.kuicksilver.quic.runtime.ConnectionRuntime).verifyJobForTest?.isCancelled == false)
                    c.close()
                }
            }
        }

    @Test fun acceptAfterCloseThrowsEvenWithQueuedConnections() =
        virtualTest {
            val p = ApiPair.open()
            withTimeout(30.seconds) {
                // close() makes accept() throw from then on, also when handshaken connections were still waiting in the queue
                p.client.connect(p.server.localAddress, QuicClientConfig.Builder(CoreFixtures.client()).build())
                // until the server side is queued (never accepted): after a fixed wait the queue could still be empty, and the
                // test then passed without a queued connection
                val serverLoop = p.server as EndpointLoop
                awaitUntil("a connection waits in the queue", 10.seconds) { serverLoop.pendingAcceptForTest == 1 }
                p.server.close()
                assertFailsWith<QuicException.EndpointClosing> { p.server.accept() }
                p.client.close()
            }
        }

    @Test fun payloadSizeAboveTheRuntimeSlotIsRefused() =
        virtualTest {
            // the loop's datagram slots hold 1500 bytes; advertising more would let peers send datagrams the runtime truncates
            assertFailsWith<IllegalArgumentException> { ApiPair.open(serverQuic = quicConfig { pathMtu { maxReceive = 9000 } }) }
            ApiPair.open().use { p ->
                assertFailsWith<IllegalArgumentException> {
                    p.client.connect(
                        p.server.localAddress,
                        QuicClientConfig
                            .Builder(CoreFixtures.client())
                            .apply {
                                quic =
                                    quicConfig { pathMtu { maxReceive = 9000 } }
                            }.build(),
                    )
                }
                assertEquals(0, (p.client as EndpointLoop).core.connectionCount)
            }
        }

    /** The server's socket: its first receive waits until [held] datagrams are queued and returns them in one batch, so they reach one admission round. */
    private class HoldIo(
        private val inner: MemoryDatagramIo,
        private val held: Int,
    ) : DatagramIo by inner {
        private var released = false

        override suspend fun receive(into: PacketBatch): Int {
            if (released) return inner.receive(into)
            while (inner.received < held) delay(5)
            released = true
            var n = 0
            repeat(held) { n += inner.receive(into) }
            return n
        }
    }

    /** A client socket that sends but never hears back: its Initials stand for spoofed-source ones (the server's replies go nowhere). */
    private class DeafIo(
        private val inner: MemoryDatagramIo,
    ) : DatagramIo by inner {
        override suspend fun receive(into: PacketBatch): Int = kotlinx.coroutines.awaitCancellation()
    }

    @Test fun negative_spoofedInitialsDoNotLockOutAdmission() =
        virtualTest {
            withTimeout(30.seconds) {
                // acceptQueue half-open handshakes from sources that never answer must not refuse a real client until they time out
                val net = MemoryNetwork()
                val serverAddr = InetSocketAddress("10.0.0.2", 2222)
                val server =
                    QuicEndpoint.bind(
                        serverAddr,
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                this.server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                                runtime { crypto = NullCryptoProvider }
                                acceptQueue = 2
                                runtime { io = { net.open(serverAddr) } }
                            }.build(),
                    )
                val loop = server as EndpointLoop

                suspend fun client(io: DatagramIo) =
                    QuicEndpoint.bind(
                        io.localAddress,
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                runtime { crypto = NullCryptoProvider }
                                runtime { this.io = { io } }
                            }.build(),
                    )
                val spoofed = (1..2).map { i -> client(DeafIo(net.open(InetSocketAddress("10.0.9.$i", 4000 + i)))) }
                val honest = client(net.open(InetSocketAddress("10.0.1.1", 1001)))
                try {
                    spoofed.forEach { ep ->
                        launch { runCatching { ep.connect(serverAddr, QuicClientConfig.Builder(CoreFixtures.client()).build()) } }
                    }
                    awaitUntil("both spoofed handshakes run", 10.seconds) { loop.handshakingForTest == 2 }
                    val c =
                        withTimeoutOrNull(5.seconds) {
                            honest.connect(serverAddr, QuicClientConfig.Builder(CoreFixtures.client()).build())
                        }
                    assertTrue(c != null, "a real client is admitted while ${loop.handshakingForTest} spoofed handshakes are in flight")
                } finally {
                    spoofed.forEach { it.close() }
                    honest.close()
                    server.close()
                }
            }
        }

    /** The waiter's dispatcher is a queue: what the hand-over resumed waits there until after the cancel. */
    @Test fun cancelledAcceptReleasesItsSlot() =
        virtualTest {
            withTimeout(30.seconds) {
                // an accept() cancelled just after the queue handed it a connection must not keep its slot (nor the connection)
                val net = MemoryNetwork()
                val serverAddr = InetSocketAddress("10.0.0.2", 2222)
                val server =
                    QuicEndpoint.bind(
                        serverAddr,
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                this.server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                                runtime { crypto = NullCryptoProvider }
                                acceptQueue = 2
                                runtime { io = { net.open(serverAddr) } }
                            }.build(),
                    )
                val clientIo = net.open(InetSocketAddress("10.0.1.1", 1001))
                val client =
                    QuicEndpoint.bind(
                        clientIo.localAddress,
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                runtime { crypto = NullCryptoProvider }
                                runtime { io = { clientIo } }
                            }.build(),
                    )
                val loop = server as EndpointLoop
                try {
                    repeat(3) {
                        val handed = loop.acceptHandOffsForTest
                        val resumed = Channel<Runnable>(Channel.UNLIMITED)
                        val held =
                            object : CoroutineDispatcher() {
                                override fun dispatch(
                                    context: CoroutineContext,
                                    block: Runnable,
                                ) {
                                    resumed.trySend(block)
                                }
                            }
                        val waiter = CoroutineScope(held).launch(start = CoroutineStart.UNDISPATCHED) { server.accept() }
                        val connect =
                            launch {
                                runCatching { client.connect(serverAddr, QuicClientConfig.Builder(CoreFixtures.client()).build()) }
                            }
                        // a leaked slot refuses the handshake instead
                        awaitUntil("handshake ${it + 1} to reach the accept queue", 1.seconds) { loop.acceptHandOffsForTest > handed }
                        val hand = resumed.receive() // the queue resumed the waiter, which has not run yet
                        waiter.cancel()
                        hand.run()
                        while (!waiter.isCompleted) resumed.receive().run()
                        assertTrue(waiter.isCancelled, "the connection was handed to a call that is gone")
                        connect.join()
                    }
                    awaitUntil("the slots to come back", 1.seconds) { loop.pendingAcceptForTest == 0 }
                    val accepted = async { server.accept() }
                    client.connect(serverAddr, QuicClientConfig.Builder(CoreFixtures.client()).build())
                    accepted.await()
                    assertEquals(0, loop.pendingAcceptForTest)
                } finally {
                    client.close()
                    server.close()
                }
            }
        }

    @Test fun refusedClientHearsTheClosePromptly() =
        virtualTest {
            withTimeout(30.seconds) {
                // the CONNECTION_CLOSE of a refused handshake leaves in the flush that refused it, not with the next event
                val net = MemoryNetwork()
                val serverAddr = InetSocketAddress("10.0.0.2", 2222)
                val sio = HoldIo(net.open(serverAddr), held = 2) // both Initials in one admission round: both handshakes complete
                val server =
                    QuicEndpoint.bind(
                        serverAddr,
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                this.server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                                runtime { crypto = NullCryptoProvider }
                                acceptQueue = 1
                                runtime { io = { sio } }
                            }.build(),
                    )
                val clients =
                    (1..2).map { i ->
                        val io = net.open(InetSocketAddress("10.0.1.$i", 1000 + i))
                        QuicEndpoint.bind(
                            io.localAddress,
                            QuicEndpointConfig
                                .Builder()
                                .apply {
                                    runtime { crypto = NullCryptoProvider }
                                    runtime { this.io = { io } }
                                }.build(),
                        )
                    }
                val loop = server as EndpointLoop
                try {
                    val outcomes =
                        clients
                            .map { ep ->
                                async {
                                    try {
                                        val c = ep.connect(serverAddr, QuicClientConfig.Builder(CoreFixtures.client()).build())
                                        withTimeoutOrNull(2.seconds) { c.closed.await() }
                                    } catch (e: QuicException.ConnectionLost) {
                                        e
                                    }
                                }
                            }.awaitAll()
                    val refused = outcomes.filterIsInstance<QuicException.ConnectionLost.TransportClosed>()
                    assertEquals(1, refused.size, "outcomes within 2 s: $outcomes")
                    assertEquals(TransportError.CONNECTION_REFUSED, refused.single().code)
                    assertEquals(0L, loop.flushesEndingDirtyForTest, "flushes that left a connection dirty")
                } finally {
                    clients.forEach { it.close() }
                    server.close()
                }
            }
        }

    @Test fun acceptBacklogNeverExceedsAcceptQueue() =
        virtualTest {
            withTimeout(30.seconds) {
                // nobody calls accept(): admission lets all six in (none waits yet), so this exercises the completion-time bound
                // alone: no more than acceptQueue wait, the connections that complete above it are refused with CONNECTION_REFUSED
                val net = MemoryNetwork()
                val serverAddr = InetSocketAddress("10.0.0.2", 2222)
                val sio = HoldIo(net.open(serverAddr), held = 6)
                val server =
                    QuicEndpoint.bind(
                        serverAddr,
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                this.server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                                runtime { crypto = NullCryptoProvider }
                                acceptQueue = 2
                                runtime { io = { sio } }
                            }.build(),
                    )
                val clients =
                    (1..6).map { i ->
                        val io = net.open(InetSocketAddress("10.0.1.$i", 1000 + i))
                        QuicEndpoint.bind(
                            io.localAddress,
                            QuicEndpointConfig
                                .Builder()
                                .apply {
                                    runtime { crypto = NullCryptoProvider }
                                    runtime { this.io = { io } }
                                }.build(),
                        )
                    }
                try {
                    val outcomes =
                        clients
                            .map { ep ->
                                async {
                                    try {
                                        val c: QuicConnection =
                                            ep.connect(
                                                serverAddr,
                                                QuicClientConfig.Builder(CoreFixtures.client()).build(),
                                            )
                                        withTimeoutOrNull(3.seconds) { c.closed.await() }
                                    } catch (e: QuicException.ConnectionLost) {
                                        e
                                    }
                                }
                            }.awaitAll()
                    val loop = server as EndpointLoop
                    assertTrue(loop.pendingAcceptForTest <= 2, "waiting for accept(): ${loop.pendingAcceptForTest}")
                    val refused = outcomes.filterIsInstance<QuicException.ConnectionLost.TransportClosed>()
                    assertEquals(4, refused.size, "outcomes: $outcomes")
                    assertTrue(refused.all { it.code == TransportError.CONNECTION_REFUSED }, "refusals: $refused")
                } finally {
                    clients.forEach { it.close() }
                    server.close()
                }
            }
        }
}
