// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, kotlin.concurrent.atomics.ExperimentalAtomicApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.http.HttpProtocolVersion
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.util.date.getTimeMillis
import io.kuicksilver.http2.runtime.Http2Exception
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicException
import io.kuicksilver.tls.ClientAuth
import java.net.InetSocketAddress
import java.net.SocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.thread
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * HTTP/3 wins, and only then does the server refuse the handshake: a UDP relay in front of the QUIC server lets the
 * server's datagrams through at once and holds every client datagram that follows the server's first answer (its
 * Certificate and Finished, then its requests) until the race is over: until the event listener's `raceEnded` names
 * HTTP/3, which the client's side of the handshake completing on the server's flight allows (RFC 9001 section 4.1.1).
 * With `RaceHeadStart.NoRace` (TCP only after HTTP/3 failed) nothing else can end the race, however loaded the host; the
 * hold is bounded ([HOLD_BOUND_MILLIS]) only so a broken run fails with a message instead of hanging. The request goes out
 * in 1-RTT, and the server's certificate_required comes after it. The server processed nothing of it (RFC 9001 section
 * 5.7), so the call goes over TCP, GET and POST alike, and fails there as over TCP: one fallback whose cause is the
 * alert's TransportClosed (CRYPTO_ERROR 0x0100 + 116). Before, a POST failed with that TransportClosed.
 *
 * The order needs the server's whole first flight to leave before the client says more: before it validated the client's
 * address the server sends at most three times what it received (RFC 9000 section 8.1), the client's Initial here. The
 * relay counts both, and the test fails loudly when a larger certificate would make the server wait for the held bytes.
 */
class ClientRefusedQuicHandshakeTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * Forwards UDP between one client and [upstream]: the client's datagrams after the server's first are held until
     * [release] (in order), or until [HOLD_BOUND_MILLIS] passed ([timedOut]). Counts the client's bytes before the hold
     * and the server's while it lasts.
     */
    private class HoldRelay(
        upstream: InetSocketAddress,
    ) {
        private val down: DatagramChannel = DatagramChannel.open().bind(InetSocketAddress("127.0.0.1", 0))
        private val up: DatagramChannel = DatagramChannel.open().bind(InetSocketAddress("127.0.0.1", 0))
        private val target = upstream
        private val lock = Any()
        private val held = ArrayList<ByteBuffer>()

        @Volatile private var client: SocketAddress? = null

        @Volatile private var holding = false

        @Volatile private var released = false

        /** The hold ended at its bound, not at [release]. */
        @Volatile var timedOut = false

        /** The client's bytes before the hold (its Initial), and the server's while it lasted. */
        val clientBytesBefore =
            java.util.concurrent.atomic
                .AtomicLong()
        val serverBytesWhileHeld =
            java.util.concurrent.atomic
                .AtomicLong()

        val port: Int get() = (down.localAddress as InetSocketAddress).port

        /** Lets the held datagrams go, in order, and every later one at once. */
        fun release() {
            synchronized(lock) {
                if (released) return
                released = true
                holding = false
                releasedLatch.countDown()
                for (b in held) runCatching { up.send(b, target) }
                held.clear()
            }
        }

        private val holdStarted = java.util.concurrent.CountDownLatch(1)
        private val releasedLatch = java.util.concurrent.CountDownLatch(1)

        private val bound =
            thread(isDaemon = true, name = "hold-relay-bound") {
                try {
                    holdStarted.await()
                    if (!releasedLatch.await(HOLD_BOUND_MILLIS, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                        timedOut = true
                        release()
                    }
                } catch (_: InterruptedException) {
                    // closed
                }
            }

        private val toServer =
            thread(isDaemon = true, name = "hold-relay-up") {
                while (true) {
                    val b = ByteBuffer.allocate(2048)
                    client = runCatching { down.receive(b) }.getOrNull() ?: break
                    b.flip()
                    synchronized(lock) {
                        if (holding) {
                            held += b
                            return@synchronized
                        }
                        if (!released) clientBytesBefore.addAndGet(b.remaining().toLong())
                        runCatching { up.send(b, target) }
                    }
                }
            }

        private val toClient =
            thread(isDaemon = true, name = "hold-relay-down") {
                val b = ByteBuffer.allocate(2048)
                while (true) {
                    b.clear()
                    runCatching { up.receive(b) }.getOrNull() ?: break
                    b.flip()
                    synchronized(lock) {
                        if (!released) {
                            holding = true
                            holdStarted.countDown()
                            serverBytesWhileHeld.addAndGet(b.remaining().toLong())
                        }
                    }
                    val to = client ?: continue
                    if (runCatching { down.send(b, to) }.isFailure) break
                }
            }

        fun close() {
            release()
            holdStarted.countDown()
            bound.interrupt()
            down.close()
            up.close()
            toServer.join()
            toClient.join()
            bound.join()
        }
    }

    private val alert = "TLS alert received from the peer: certificate_required (116)"

    private fun refused(post: Boolean) =
        h3Test {
            val (server, port) =
                testServer(configure = { http2 { enabled = true } }, tls = {
                    tls {
                        clientAuth = ClientAuth.Required
                        clientTrust = ClientFixtures.trust
                    }
                }) {
                    routing {
                        get("/") { call.respondText("unreachable") }
                        post("/") { call.respondText("unreachable") }
                    }
                }
            val relay = HoldRelay(InetSocketAddress("127.0.0.1", port))
            try {
                val origin = "https://127.0.0.1:$port"
                val store = InMemoryAltSvcStore()
                store.put(origin, listOf(AltSvcEntry("h3", null, relay.port, getTimeMillis() + 3_600_000, false)))
                val races = AtomicReference(emptyList<HttpProtocolVersion>())
                val fallbacks = AtomicReference(emptyList<Throwable>())
                val e =
                    assertFails {
                        testClient(Http3Discovery.Auto, engine = {
                            http3 {
                                altSvcStore = store
                                expert { raceHeadStart = RaceHeadStart.NoRace }
                            }
                            observability {
                                eventListener =
                                    object : KuicksilverEventListener() {
                                        override fun raceEnded(
                                            request: HttpRequestData,
                                            winner: HttpProtocolVersion,
                                            headStart: kotlin.time.Duration,
                                            h3Failure: Throwable?,
                                        ) {
                                            while (true) {
                                                val l = races.load()
                                                if (races.compareAndSet(l, l + winner)) break
                                            }
                                            // the race is over: the client's held Certificate, Finished and request may go
                                            if (winner == HttpProtocolVersion.HTTP_3_0) relay.release()
                                        }

                                        override fun fallback(
                                            request: HttpRequestData,
                                            cause: Throwable,
                                        ) {
                                            while (true) {
                                                val l = fallbacks.load()
                                                if (fallbacks.compareAndSet(l, l + cause)) break
                                            }
                                        }
                                    }
                            }
                        }).use { c ->
                            if (post) c.post("$origin/") { setBody("a body") } else c.get("$origin/")
                        }
                    }
                val what = if (post) "POST" else "GET"
                // the order holds only if the server's whole first flight left before the client said more: before address
                // validation the server sends at most 3 times what it received (RFC 9000 section 8.1), here the client's
                // Initial. With the test certificate the flight is about 2.5 KB for an Initial of 2.4 KB; one that fills the
                // budget (within a datagram of it) is a certificate too large for this test, whose server then waits for the
                // held bytes: it fails here by name, not by a changed order
                val initial = relay.clientBytesBefore.get()
                val flight = relay.serverBytesWhileHeld.get()
                assertTrue(
                    flight <= 3 * initial - 1200,
                    "$what: the server's first flight ($flight bytes) fills its anti-amplification budget, 3 times the " +
                        "client's Initial ($initial bytes): a larger certificate makes the server wait for the held bytes, and " +
                        "the race is no longer HTTP/3's",
                )
                assertTrue(
                    !relay.timedOut,
                    "$what: the race did not end within $HOLD_BOUND_MILLIS ms of the hold (no raceEnded for HTTP/3): " +
                        "the server's flight was $flight bytes for an Initial of $initial; got ${races.load()}: $e",
                )
                assertEquals(listOf(HttpProtocolVersion.HTTP_3_0), races.load(), "$what: HTTP/3 won the race: $e")
                val fell = fallbacks.load().singleOrNull() ?: kotlin.test.fail("$what: one fallback, got ${fallbacks.load()}: $e")
                assertTrue(
                    fell is QuicException.ConnectionLost.TransportClosed && fell.code == 0x0174L,
                    "$what: the fallback's cause $fell",
                )
                assertIs<Http2Exception.ConnectionClosed>(e, "$what fails as over TCP: $e")
                assertEquals("the connection was lost: $alert", e.message, what)
            } finally {
                relay.close()
                server.stopSuspend(100, 1000)
            }
        }

    @Test fun negative_aPostOnARefusedQuicHandshakeFailsAsOverTcp() = refused(post = true)

    @Test fun negative_aGetOnARefusedQuicHandshakeFailsAsOverTcp() = refused(post = false)

    private companion object {
        /** The hold's bound: a run whose race does not end fails with a message instead of hanging. */
        const val HOLD_BOUND_MILLIS = 20_000L
    }
}
