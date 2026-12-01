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
 * server's datagrams through at once and holds every client datagram that follows the server's first Handshake packet
 * (the client's Certificate and Finished, then its requests) until the race is over: until the event listener's
 * `raceEnded` names HTTP/3, which the client's side of the handshake completing on the server's flight allows (RFC 9001
 * section 4.1.1). With `RaceHeadStart.NoRace` (TCP only after HTTP/3 failed) nothing else can end the race, however loaded
 * the host; the hold is bounded ([HOLD_BOUND_MILLIS]) only so a broken run fails with a message instead of hanging. The
 * request goes out in 1-RTT, and the server's certificate_required comes after it. The server processed nothing of it (RFC
 * 9001 section 5.7), so the call goes over TCP, GET and POST alike, and fails there as over TCP: one fallback whose cause
 * is the alert's TransportClosed (CRYPTO_ERROR 0x0100 + 116). Before, a POST failed with that TransportClosed.
 *
 * The hold starts at a Handshake packet, not at the server's first datagram: the client's ClientHello takes two Initial
 * datagrams (its key shares), and the server acknowledges the first at once (RFC 9000 section 13.2.1), so a client slower
 * between the two than the server's acknowledgment (an Android 7 emulator) had its second one held: the server never got
 * its ClientHello, the handshake timed out, and TCP won. The server sends a Handshake packet only after the whole
 * ClientHello (RFC 9001 section 4.1.1), so the hold can never take part of it ([negative_aSlowClientHelloIsNotHeld]).
 *
 * The order needs the server's whole first flight to leave before the client says more: before it validated the client's
 * address the server sends at most three times what it received (RFC 9000 section 8.1), the client's Initial here. The
 * relay counts both, and the test fails loudly when a larger certificate would make the server wait for the held bytes.
 */
class ClientRefusedQuicHandshakeTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * Forwards UDP between one client and [upstream]: the client's datagrams after the server's first Handshake packet are
     * held until [release] (in order), or until [HOLD_BOUND_MILLIS] passed ([timedOut]). Counts the client's bytes before
     * the hold and the server's before the release. With [slowClientHello] the client's datagrams after its first wait for
     * the server's first datagram (its acknowledgment of the first) before they go on: the order of a client slower than
     * the server's acknowledgment.
     */
    private class HoldRelay(
        upstream: InetSocketAddress,
        private val slowClientHello: Boolean = false,
    ) {
        private val down: DatagramChannel = DatagramChannel.open().bind(InetSocketAddress("127.0.0.1", 0))
        private val up: DatagramChannel = DatagramChannel.open().bind(InetSocketAddress("127.0.0.1", 0))
        private val target = upstream
        private val lock = Any()
        private val held = ArrayList<ByteBuffer>()

        /** With [slowClientHello]: the client's datagrams after its first, until the server's first datagram. */
        private val slowed = ArrayList<ByteBuffer>()
        private var clientDatagrams = 0
        private var serverAnswered = false

        @Volatile private var client: SocketAddress? = null

        @Volatile private var holding = false

        @Volatile private var released = false

        /** The hold ended at its bound, not at [release]. */
        @Volatile var timedOut = false

        /** The hold started: the server sent a Handshake packet before the release. */
        @Volatile var holdBegan = false

        /** With [slowClientHello]: client datagrams the relay kept back until the server's first one. */
        @Volatile var slowedCount = 0

        /** Client datagrams forwarded to the server so far (before the release). */
        @Volatile var forwardedCount = 0

        /** How many client datagrams the server had when its first datagram came: -1 before it came. */
        @Volatile var answeredAfter = -1

        /** How many client datagrams the server had when the hold started: -1 before it started. */
        @Volatile var forwardedBeforeHold = -1

        /** The client's bytes before the hold (its Initial), and the server's before the release. */
        val clientBytesBefore =
            java.util.concurrent.atomic
                .AtomicLong()
        val serverBytesBefore =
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
                for (b in slowed) runCatching { up.send(b, target) }
                slowed.clear()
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

        /** Under [lock]: a client datagram that is not held. */
        private fun forward(b: ByteBuffer) {
            if (!released) {
                clientBytesBefore.addAndGet(b.remaining().toLong())
                forwardedCount++
            }
            runCatching { up.send(b, target) }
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
                        if (slowClientHello && !released && ++clientDatagrams > 1 && !serverAnswered) {
                            slowed += b
                            slowedCount++
                            return@synchronized
                        }
                        forward(b)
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
                            serverBytesBefore.addAndGet(b.remaining().toLong())
                            if (!holding && carriesHandshake(b)) {
                                holding = true
                                holdBegan = true
                                forwardedBeforeHold = forwardedCount
                                holdStarted.countDown()
                            }
                            // the client's slowed datagrams arrive now, after this one: the hold applies to them
                            if (!serverAnswered) {
                                serverAnswered = true
                                answeredAfter = forwardedCount
                                for (s in slowed) if (holding) held += s else forward(s)
                                slowed.clear()
                            }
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

    private fun refused(
        post: Boolean,
        slowClientHello: Boolean = false,
    ) =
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
            val relay = HoldRelay(InetSocketAddress("127.0.0.1", port), slowClientHello)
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
                val flight = relay.serverBytesBefore.get()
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
                assertEquals(
                    listOf(HttpProtocolVersion.HTTP_3_0),
                    races.load(),
                    "$what: HTTP/3 won the race (hold started: ${relay.holdBegan}, after ${relay.forwardedBeforeHold} client " +
                        "datagrams; the server's first came after ${relay.answeredAfter}, ${relay.slowedCount} kept back): $e",
                )
                assertTrue(relay.holdBegan, "$what: the hold started at the server's Handshake packet")
                // the ClientHello takes more than one datagram (its key shares), else the order under test cannot happen
                assertTrue(
                    relay.forwardedBeforeHold >= 2,
                    "$what: ${relay.forwardedBeforeHold} client datagram(s) before the hold: a ClientHello in one datagram " +
                        "cannot meet the server's acknowledgment between its datagrams",
                )
                // the order, however it came about (a client slow by itself, or the relay keeping its datagrams back): the
                // server answered when it had the ClientHello's first datagram alone
                if (slowClientHello) {
                    assertEquals(1, relay.answeredAfter, "$what: the server's first datagram came after the client's first alone")
                }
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

    /**
     * The order of the Android 7 emulator's run: the ClientHello's second Initial datagram reaches the server only after
     * the server acknowledged the first. The hold, which starts at the server's first Handshake packet, takes none of the
     * ClientHello, and HTTP/3 still wins the race.
     */
    @Test fun negative_aSlowClientHelloIsNotHeld() {
        refused(post = false, slowClientHello = true)
        refused(post = true, slowClientHello = true)
    }

    private companion object {
        /** The hold's bound: a run whose race does not end fails with a message instead of hanging. */
        const val HOLD_BOUND_MILLIS = 20_000L

        /** QUIC version 2's number (RFC 9369 section 3.1), whose long header types are numbered otherwise (section 3.2). */
        const val QUIC_V2 = 0x6b3343cf

        /**
         * Whether [d], a datagram from the server, carries a Handshake packet: its coalesced long header packets are walked
         * (RFC 9000 sections 12.2 and 17.2; the type bits are not under header protection, RFC 9001 section 5.4.1) up to a
         * short header one, which comes last.
         */
        fun carriesHandshake(d: ByteBuffer): Boolean {
            var p = d.position()
            val end = d.limit()

            fun varint(at: Int): Pair<Long, Int> {
                val first = d.get(at).toInt() and 0xff
                val n = 1 shl (first shr 6)
                var v = (first and 0x3f).toLong()
                for (i in 1 until n) v = (v shl 8) or (d.get(at + i).toLong() and 0xff)
                return v to n
            }
            return try {
                while (p < end) {
                    val first = d.get(p).toInt() and 0xff
                    if (first and 0x80 == 0) return false // a short header packet
                    val version = d.getInt(p + 1)
                    if (version == 0) return false // Version Negotiation
                    val type = (first shr 4) and 3
                    val v2 = version == QUIC_V2
                    if (type == (if (v2) 3 else 2)) return true
                    if (type == (if (v2) 0 else 3)) return false // Retry
                    var q = p + 5
                    q += 1 + (d.get(q).toInt() and 0xff) // Destination Connection ID
                    q += 1 + (d.get(q).toInt() and 0xff) // Source Connection ID
                    if (type == (if (v2) 1 else 0)) { // Initial: its Token
                        val (token, n) = varint(q)
                        if (token > end - q - n) return false
                        q += n + token.toInt()
                    }
                    val (length, n) = varint(q)
                    if (length > end - q - n) return false
                    p = q + n + length.toInt()
                }
                false
            } catch (_: IndexOutOfBoundsException) {
                false
            }
        }
    }
}
