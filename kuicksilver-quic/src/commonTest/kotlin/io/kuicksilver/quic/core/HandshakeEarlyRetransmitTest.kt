// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.CongestionController
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.NewReno
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.ksl
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.recovery.SpaceId
import io.kuicksilver.tls.KeyExchangeGroups
import io.kuicksilver.tls.QuicCrypto
import io.kuicksilver.tls.TlsConfig
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * RFC 9002 section 6.2.3, "Speeding up Handshake Completion": "When a server receives an Initial packet containing
 * duplicate CRYPTO data, it can assume the client did not receive all of the server's CRYPTO data sent in Initial packets,
 * or the client's estimated RTT is too small. ... an endpoint MAY, for a limited number of times per connection, send a
 * packet containing unacknowledged CRYPTO data earlier than the PTO expiry, subject to the address validation limits in
 * Section 8.1 of [QUIC-TRANSPORT]. Doing so at most once for each connection is adequate to quickly recover from a single
 * packet loss."
 */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class HandshakeEarlyRetransmitTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** A server whose own PTO lies far ahead (3 s), so that what it sends before then is not its timer's doing. */
    private fun pair() = CorePair(serverQuic = quicConfig { expert { initialRtt = 1.seconds } })

    /** Neither side's PTO (30 s) fires in a test: the client probes when the test says so ([probe]). */
    private fun quietPair(
        crypto: QuicCrypto = NullCryptoProvider,
        clientTls: TlsConfig = CoreFixtures.client(),
        serverTls: TlsConfig = CoreFixtures.server(),
        window: ((Int) -> CongestionController)? = null,
    ) = CorePair(
        clientTls = clientTls,
        serverTls = serverTls,
        clientQuic =
            quicConfig {
                handshakeTimeout = 60.seconds
                expert { initialRtt = 10.seconds }
            },
        serverQuic =
            quicConfig {
                handshakeTimeout = 60.seconds
                expert { initialRtt = 10.seconds }
                if (window != null) congestionController = { window(1200) }
            },
        crypto = crypto,
    )

    private fun hybrid(crypto: QuicCrypto = ksl): CorePair {
        val groups = KeyExchangeGroups(listOf(KeyExchangeGroups.X25519MLKEM768))
        return quietPair(crypto, CoreFixtures.client { keyExchangeGroups = groups }, CoreFixtures.server { keyExchangeGroups = groups })
    }

    /** The client offers no key share the server takes: a HelloRetryRequest, a second ClientHello and a ServerHello of two packets. */
    private fun helloRetryRequest(): CorePair {
        val second = KeyExchangeGroups.SECP256R1MLKEM768
        val offered = listOf(KeyExchangeGroups.X25519, KeyExchangeGroups.X25519MLKEM768, second)
        return quietPair(
            ksl,
            CoreFixtures.client { keyExchangeGroups = KeyExchangeGroups(offered) },
            CoreFixtures.server { keyExchangeGroups = KeyExchangeGroups(listOf(second)) },
        )
    }

    /** Runs [p] until the server's flight left, at [CorePair.now]; every datagram to the client is lost. */
    private fun loseTheFlight(p: CorePair): ConnectionCore {
        p.filterToClient = { _, _ -> false }
        assertTrue(p.runUntil(100.milliseconds, tick = 1.milliseconds) { p.server?.let { inFlight(it) > 0 } == true })
        assertEquals(0, p.server!!.earlyFlights)
        return p.server!!
    }

    private fun inFlight(s: ConnectionCore) = s.loss.space(SpaceId.Initial).ackElicitingInFlight

    /**
     * The client sends [count] Initial probes now, which reach the server [after] later: its CRYPTO data again, or a PING, as a
     * client sends whose own data is all acknowledged.
     */
    private fun probe(
        p: CorePair,
        after: Duration,
        ping: Boolean = false,
        count: Int = 1,
    ) {
        p.client.probePending[SpaceId.Initial.ordinal] = count
        if (!ping) p.client.requeueForProbe(SpaceId.Initial, Int.MAX_VALUE)
        val sent = p.sentToServer
        p.step()
        assertTrue(p.sentToServer - sent >= count, "the client's probes left")
        p.advance(after)
        p.step()
    }

    /**
     * [probe], and what it brings at once: the first early flight, the oldest unacknowledged Handshake packet's frames in it
     * (one packet more in that space) behind the ServerHello.
     */
    private fun probeBringsTheFlight(
        p: CorePair,
        after: Duration,
        ping: Boolean = false,
    ) {
        val s = p.server!!
        val handshake = s.loss.space(SpaceId.Handshake)
        val before = handshake.nextPn
        assertTrue(before > 0 && handshake.ackElicitingInFlight > 0, "Handshake data is unacknowledged")
        probe(p, after, ping)
        assertEquals(1, s.earlyFlights)
        assertEquals(before + 1, handshake.nextPn, "one Handshake packet goes with the ServerHello")
    }

    /**
     * The handshake completes on what is under way already: no PTO of the server fires. Its count is read after every step, as
     * an acknowledgement sets it back to 0.
     */
    private fun completesNow(p: CorePair) {
        p.filterToClient = { _, _ -> true }
        val start = p.now
        val s = p.server!!
        val done =
            p.runUntil(1.seconds) {
                assertEquals(0, s.stats.ptoCount, "a PTO of the server ${p.now - start} later")
                listOf(p.clientEvents, p.serverEvents).all { events -> events.any { it is ConnectionEvent.HandshakeCompleted } }
            }
        assertTrue(done, "client ${p.closedReason(p.clientEvents)}, server ${p.closedReason(p.serverEvents)}")
    }

    /**
     * The server's first flight is lost. The client's PTO repeats its ClientHello; the server answers that with its flight
     * at once, not with an ACK alone until its own PTO, three seconds after the flight.
     */
    @Test fun aRepeatedClientHelloBringsTheServersFlightAtOnce() {
        pair().use { p ->
            var repeatedAt: TimeMark? = null
            var initials = 0
            p.filterToServer = { _, b ->
                if (b[0].toInt() and 0xf0 == 0xc0 && ++initials >= 2 && repeatedAt == null) repeatedAt = p.now
                true
            }
            p.filterToClient = { _, _ -> repeatedAt != null } // everything the server sent before the repeat is lost
            val start = p.now
            assertTrue(p.handshake(), "client ${p.closedReason(p.clientEvents)}, server ${p.closedReason(p.serverEvents)}")
            val s = p.server!!
            assertEquals(1, s.earlyFlights, "the server retransmitted ahead of its timer")
            assertEquals(0, s.stats.ptoCount, "and no PTO of the server fired: its backoff is untouched")
            val afterRepeat = p.now - repeatedAt!!
            assertTrue(afterRepeat <= 50.milliseconds, "the handshake completed $afterRepeat after the client's repeat")
            assertTrue(p.now - start < 2900.milliseconds, "before the server's own PTO, 3 s after its flight: ${p.now - start}")
        }
    }

    /** A client whose ClientHello is all acknowledged probes with a PING (RFC 9002 section 6.2.4): it lacks the ServerHello as well. */
    @Test fun aPingProbeBringsTheServersFlightAtOnce() {
        quietPair().use { p ->
            val s = loseTheFlight(p)
            p.filterToClient = { _, _ -> true }
            probeBringsTheFlight(p, 60.milliseconds, ping = true)
            completesNow(p)
        }
    }

    /** A ServerHello with an ML-KEM key share takes two Initial packets: both go, as a client with one of them can answer neither. */
    @Test fun aServerHelloOfTwoPacketsIsRepeatedWhole() {
        hybrid().use { p ->
            val s = loseTheFlight(p)
            assertEquals(2, inFlight(s), "the ServerHello takes two packets")
            p.filterToClient = { _, _ -> true }
            probeBringsTheFlight(p, 60.milliseconds)
            p.step()
            assertTrue(p.client.writeKeys[2] != null, "one trip later the client has the Handshake keys")
            completesNow(p)
        }
    }

    /** The client has the first half of the ServerHello and says so: the other half goes, once 9/8 of the RTT passed since it left. */
    @Test fun theMissingHalfOfTheServerHelloIsRepeated() {
        hybrid().use { p ->
            var big = 0
            p.filterToClient = { _, b -> b[0].toInt() and 0xf0 == 0xc0 && b.size >= 1200 && ++big == 1 }
            assertTrue(p.runUntil(200.milliseconds, tick = 10.milliseconds) { p.server?.rtt?.hasSample == true })
            val s = p.server!!
            assertEquals(1, inFlight(s), "the second packet alone is unacknowledged")
            assertEquals(20.milliseconds, s.rtt.latest)
            p.filterToClient = { _, _ -> true }
            probeBringsTheFlight(p, 3.milliseconds, ping = true)
            completesNow(p)
        }
    }

    /** The ServerHello after a HelloRetryRequest: the second ClientHello brings nothing forward, a repeat of it does. */
    @Test fun aServerHelloAfterAHelloRetryRequestIsRepeatedWhole() {
        helloRetryRequest().use { p ->
            assertTrue(p.runUntil(1.seconds, tick = 50.milliseconds) { p.server?.writeKeys?.get(2) != null })
            val s = p.server!!
            assertEquals(100.milliseconds, s.rtt.latest, "the second ClientHello acknowledged the HelloRetryRequest")
            assertEquals(0, s.earlyFlights, "so nothing of the server's was left to repeat")
            p.toClient.clear()
            assertEquals(2, inFlight(s), "a ServerHello of two packets")
            probeBringsTheFlight(p, 113.milliseconds)
            completesNow(p)
        }
    }

    /**
     * The loss a handshake with a quic-go client met under 30 % loss: five flights of the server lost their first datagram, their
     * second or both (a sixth, on its PTO alone, would have come after 15 s), and once the client held the first half of the
     * ServerHello the server heard nothing of it. The client's probes before, repeated CRYPTO data and then PINGs, arrived, and so
     * did what acknowledged them. The handshake completes within the client's 10 s.
     */
    @Test fun theHandshakeCompletesThoughFiveFlightsLoseADatagram() {
        val groups = KeyExchangeGroups(listOf(KeyExchangeGroups.X25519MLKEM768))
        CorePair(
            clientTls = CoreFixtures.client { keyExchangeGroups = groups },
            serverTls = CoreFixtures.server { keyExchangeGroups = groups },
            clientQuic = quicConfig { expert { initialRtt = 67.milliseconds } }, // a first PTO of 200 ms, as quic-go's
            crypto = ksl,
        ).use { p ->
            var flight = 0
            var flightAt: TimeMark? = null
            var silent = false
            p.filterToClient = { _, b ->
                if (b.size < 700 || p.client.writeKeys[2] != null) {
                    true // an acknowledgement alone, or the client has the whole ServerHello: nothing more is lost
                } else {
                    val first = flightAt != p.now // the datagrams of one poll are one flight
                    flightAt = p.now
                    if (first) flight++
                    when (flight) {
                        1, 3 -> false
                        2 -> !first
                        4, 5 -> first.also { if (it) silent = true }
                        else -> true
                    }
                }
            }
            p.filterToServer = { _, _ -> !silent || p.client.writeKeys[2] != null }
            val start = p.now
            val done = p.runUntil(10.seconds, tick = 17.milliseconds) { p.clientEvents.any { it is ConnectionEvent.HandshakeCompleted } }
            assertTrue(done, "after ${p.now - start}, ${p.server!!.earlyFlights} early flights, $flight flights")
        }
    }

    /**
     * New CRYPTO data is the handshake going on, not a sign that the client lacks something: a second ClientHello whose packets
     * do not acknowledge the HelloRetryRequest (a peer may send that apart, and lose it) brings no copy of it.
     */
    @Test fun negative_newCryptoDataBringsNothingWhileTheHelloRetryRequestIsUnacknowledged() {
        helloRetryRequest().use { p ->
            assertTrue(p.runUntil(100.milliseconds, tick = 1.milliseconds) { p.server?.let { inFlight(it) > 0 } == true })
            val s = p.server!!
            val initial = s.loss.space(SpaceId.Initial)
            val received = s.stats.packetsReceived
            p.advance(50.milliseconds)
            p.deliver(p.client, p.toClient)
            p.drainEvents(p.client, p.clientEvents)
            val clientInitial = p.client.loss.space(SpaceId.Initial)
            val ack = clientInitial.ack
            ack.onAckFrameAcknowledged(ack.largestReceived) // the client's packets report the HelloRetryRequest no more
            p.step()
            assertEquals(2, p.toServer.size, "the second ClientHello takes two datagrams")
            p.advance(50.milliseconds)
            p.deliver(s, p.toServer)
            assertEquals(received + 2, s.stats.packetsReceived)
            assertFalse(s.rtt.hasSample)
            assertEquals(1, initial.ackElicitingInFlight, "the HelloRetryRequest is unacknowledged")
            assertTrue(p.now - initial.lastAckElicitingTime > EARLY_FLIGHT_INTERVAL, "and left long enough ago for a repeat")
            assertEquals(0, s.earlyFlights)
            completesNow(p)
        }
    }

    /** Two probes sent together (RFC 9002 section 6.2.4 allows two datagrams) bring the flight once, read in one batch or in two. */
    @Test fun negative_twoProbesTogetherBringTheFlightOnce() {
        for (ping in listOf(false, true)) {
            quietPair().use { p ->
                val s = loseTheFlight(p)
                probe(p, 60.milliseconds, ping, count = 2)
                assertEquals(1, s.earlyFlights, "both before the server's poll, ping $ping")
                val sent = s.stats.bytesSent
                probe(p, 1.milliseconds, ping)
                assertEquals(1, s.earlyFlights, "one behind it, ping $ping")
                assertTrue(s.stats.bytesSent - sent < 100, "an ACK alone: ${s.stats.bytesSent - sent} bytes")
            }
        }
    }

    /** A probe that left before the answer could arrive changes nothing: the time counts from when the flight last left. */
    @Test fun negative_aProbeBeforeTheAnswerCanArriveBringsNothing() {
        quietPair().use { p ->
            val s = loseTheFlight(p)
            probe(p, EARLY_FLIGHT_INTERVAL - 1.milliseconds)
            assertEquals(0, s.earlyFlights, "no RTT sample: the fixed interval")
            probe(p, 1.milliseconds)
            assertEquals(1, s.earlyFlights)
            probe(p, EARLY_FLIGHT_INTERVAL - 1.milliseconds)
            assertEquals(1, s.earlyFlights, "from the early flight on")
        }
        quietPair().use { p ->
            val s = loseTheFlight(p)
            s.rtt.onSample(600.milliseconds, Duration.ZERO, false, 25.milliseconds)
            probe(p, 600.milliseconds)
            assertEquals(0, s.earlyFlights, "the answer may be a little late (RFC 9002 section 6.1.2: 9/8 of the RTT)")
            probe(p, 75.milliseconds)
            assertEquals(1, s.earlyFlights)
        }
    }

    /**
     * At most [MAX_EARLY_FLIGHTS] times per connection. "An endpoint that always retransmits packets in response to receiving
     * packets that it cannot process risks creating an infinite exchange of packets."
     */
    @Test fun negative_theFlightIsBroughtForwardAtMostThreeTimes() {
        assertEquals(3, MAX_EARLY_FLIGHTS)
        quietPair().use { p ->
            val s = loseTheFlight(p)
            for (i in 1..8) {
                val sent = s.stats.bytesSent
                probe(p, 60.milliseconds, ping = i % 2 == 0)
                val more = s.stats.bytesSent - sent
                assertEquals(minOf(i, MAX_EARLY_FLIGHTS), s.earlyFlights, "probe $i")
                if (i <=
                    MAX_EARLY_FLIGHTS
                ) {
                    assertTrue(more in 1200..2400, "probe $i: a flight, $more")
                } else {
                    assertTrue(more < 100, "probe $i: $more")
                }
            }
            assertEquals(0, s.stats.ptoCount)
            for (space in SpaceId.entries) assertEquals(0, s.probePending[space.ordinal], "no probe owed in $space")
            completesAfterThePto(p, s)
        }
    }

    /** What is left is the PTO's: it repeats the flight as if nothing had been brought forward. */
    private fun completesAfterThePto(
        p: CorePair,
        s: ConnectionCore,
    ) {
        val sent = s.stats.bytesSent
        s.runDueTimers(s.loss.timeout())
        p.now = s.now
        assertEquals(1, s.stats.ptoCount)
        p.step()
        assertTrue(s.stats.bytesSent - sent >= 1200, "the PTO's probes")
    }

    /** Early flights put the server's PTO off (RFC 9002 section 6.2.1), each once: a client that probes on and on cannot. */
    @Test fun negative_theServersPtoStillComesWhileTheClientProbes() {
        CorePair(clientQuic = quicConfig { expert { initialRtt = 10.seconds } }).use { p ->
            val s = loseTheFlight(p)
            val left = p.now
            while (s.stats.ptoCount == 0) {
                probe(p, 60.milliseconds, ping = true)
                assertTrue(p.now - left < 60.milliseconds * MAX_EARLY_FLIGHTS + 1100.milliseconds, "one PTO after the last early flight")
            }
            assertEquals(MAX_EARLY_FLIGHTS, s.earlyFlights)
        }
    }

    /** Within the anti-amplification limit (RFC 9000 section 8.1): the server never sends more than three times what it received. */
    @Test fun negative_theEarlyRetransmissionStaysWithinTheAmplificationLimit() {
        for (crypto in listOf(NullCryptoProvider, ksl)) {
            for (ping in listOf(false, true)) {
                (if (crypto === ksl) hybrid(crypto) else quietPair(crypto)).use { p ->
                    val s = loseTheFlight(p)
                    repeat(6) {
                        probe(p, 60.milliseconds, ping)
                        assertFalse(s.addressValidated, "the client's address is not validated yet")
                        assertTrue(
                            s.stats.pathBytesSent <= 3 * s.stats.pathBytesReceived,
                            "sent ${s.stats.pathBytesSent}, received ${s.stats.pathBytesReceived}",
                        )
                    }
                    assertEquals(MAX_EARLY_FLIGHTS, s.earlyFlights)
                }
            }
        }
    }

    /** With no room under the limit for an Initial datagram nothing is brought forward, nor is the count used. */
    @Test fun negative_noEarlyFlightWithoutBudget() {
        quietPair().use { p ->
            val s = loseTheFlight(p)
            p.advance(60.milliseconds)
            val a = s.amplification
            a.onSent((a.budget() - 1199).toInt())
            s.now = p.now
            s.retransmitHandshakeEarly()
            assertEquals(0, s.earlyFlights)
            assertFalse(s.cryptoStreams.send[0].hasPending)
            probe(p, 1.milliseconds) // whose own bytes give room again
            assertEquals(1, s.earlyFlights)
        }
    }

    private class Window(
        private val cc: NewReno,
    ) : CongestionController by cc {
        var limit = Long.MAX_VALUE
        override val cwnd: Long get() = minOf(cc.cwnd, limit)
    }

    /**
     * An early flight is no PTO expiration, so RFC 9002 section 7 holds it: "An endpoint MUST NOT send a packet if it would cause
     * bytes_in_flight ... to be larger than the congestion window". A window without room does not use the count up.
     */
    @Test fun negative_anEarlyFlightStaysWithinTheCongestionWindow() {
        lateinit var w: Window
        quietPair(window = { Window(NewReno(it)).also { made -> w = made } }).use { p ->
            val s = loseTheFlight(p)
            w = s.cc as Window
            w.limit = s.cc.bytesInFlight + 1199
            probe(p, 60.milliseconds)
            assertEquals(0, s.earlyFlights)
            assertTrue(s.cc.bytesInFlight <= w.cwnd, "${s.cc.bytesInFlight} in flight, window ${w.cwnd}")
            w.limit = s.cc.bytesInFlight + 1200
            probe(p, 60.milliseconds)
            assertEquals(1, s.earlyFlights)
            assertTrue(s.cc.bytesInFlight <= w.cwnd, "${s.cc.bytesInFlight} in flight, window ${w.cwnd}")
        }
    }

    /** A probe that arrives behind a newer one, or a second time, is old news. */
    @Test fun negative_aReorderedOrDuplicatedProbeBringsNothing() {
        quietPair().use { p ->
            val s = loseTheFlight(p)
            p.client.probePending[SpaceId.Initial.ordinal] = 2
            p.step()
            val older = p.toServer.removeFirst()
            val newer = p.toServer.first()
            p.advance(60.milliseconds)
            p.step()
            assertEquals(1, s.earlyFlights)
            for (late in listOf(older, older, newer)) {
                p.advance(60.milliseconds)
                p.toServer += late
                p.step()
                assertEquals(1, s.earlyFlights)
            }
        }
    }

    /** All of the ServerHello acknowledged, one copy or the other: nothing is missing, whatever else is still in flight. */
    @Test fun negative_nothingIsBroughtForwardOnceTheServerHelloIsAcknowledged() {
        quietPair().use { p ->
            val s = loseTheFlight(p)
            p.advance(60.milliseconds)
            val first =
                s.loss
                    .space(SpaceId.Initial)
                    .sent
                    .first()
            s.cryptoStreams.send[0].onAcked(first.frames.cryptoOffset[0], first.frames.cryptoLength[0])
            probe(p, 60.milliseconds, ping = true)
            assertEquals(0, s.earlyFlights)
        }
    }

    /** A handshake without loss brings nothing forward, and neither does a client: the rule is the server's. */
    @Test fun negative_noRetransmissionWithoutARepeatedClientHello() {
        for (crypto in listOf(NullCryptoProvider, ksl)) { // ksl's ClientHello, with an ML-KEM key share, takes two datagrams
            for (tick in listOf(5.milliseconds, 150.milliseconds)) {
                CorePair(crypto = crypto).use { p ->
                    val done = p.runUntil(tick = tick) { p.serverEvents.any { it is ConnectionEvent.HandshakeCompleted } }
                    assertTrue(done)
                    assertEquals(0, p.server!!.earlyFlights)
                    assertEquals(0, p.client.earlyFlights)
                    assertEquals(0, p.server!!.stats.ptoCount)
                }
            }
        }
        // the server's ServerHello repeated to a client (its ACK was lost): the client brings nothing forward
        CorePair().use { p ->
            var dropped = 0
            p.filterToServer = { i, _ -> if (i in 1..3) false.also { dropped++ } else true }
            assertTrue(p.handshake(), "client ${p.closedReason(p.clientEvents)}")
            assertTrue(dropped > 0)
            assertEquals(0, p.client.earlyFlights)
        }
    }

    /** After the handshake the server brings nothing forward for a late copy of the ClientHello: its Initial keys are gone. */
    @Test fun negative_aLateRepeatAfterTheHandshakeChangesNothing() {
        CorePair().use { p ->
            assertTrue(p.handshake())
            assertTrue(p.runUntil { p.server!!.state == ConnectionState.Confirmed })
            p.server!!.retransmitHandshakeEarly()
            assertEquals(0, p.server!!.earlyFlights)
            for (space in SpaceId.entries) assertEquals(0, p.server!!.probePending[space.ordinal])
            assertNull(p.closedReason(p.serverEvents))
            assertTrue(p.serverEvents.any { it is ConnectionEvent.HandshakeCompleted })
        }
    }
}
