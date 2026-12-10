// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.recovery.SpaceId
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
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
    /** A server whose own PTO lies far ahead (3 s), so that what it sends before then is not its timer's doing. */
    private fun pair() = CorePair(serverQuic = quicConfig { expert { initialRtt = 1.seconds } })

    /**
     * The server's first flight is lost. The client's PTO repeats its ClientHello; the server answers that with its flight
     * at once, not with an ACK alone until its own PTO, three seconds after the flight.
     */
    @Test fun aRepeatedClientHelloBringsTheServersFlightAtOnce() {
        pair().use { p ->
            var repeatedAt: io.kuicksilver.quic.TimeMark? = null
            var initials = 0
            p.filterToServer = { _, b ->
                if (b[0].toInt() and 0xf0 == 0xc0 && ++initials >= 2 && repeatedAt == null) repeatedAt = p.now
                true
            }
            p.filterToClient = { _, _ -> repeatedAt != null } // everything the server sent before the repeat is lost
            val start = p.now
            assertTrue(p.handshake(), "client ${p.closedReason(p.clientEvents)}, server ${p.closedReason(p.serverEvents)}")
            val s = p.server!!
            assertTrue(s.handshakeRetransmittedEarly, "the server retransmitted ahead of its timer")
            assertEquals(0, s.stats.ptoCount, "and no PTO of the server fired: its backoff is untouched")
            val afterRepeat = p.now - repeatedAt!!
            assertTrue(afterRepeat <= 50.milliseconds, "the handshake completed $afterRepeat after the client's repeat")
            assertTrue(p.now - start < 2900.milliseconds, "before the server's own PTO, 3 s after its flight: ${p.now - start}")
        }
    }

    /**
     * Once per connection. The client's PTO sends its ClientHello twice (two probes, two datagrams): the server brings
     * its flight forward for the first and only acknowledges the second, and a further call changes nothing. "An endpoint
     * that always retransmits packets in response to receiving packets that it cannot process risks creating an infinite
     * exchange of packets."
     */
    @Test fun negative_theFlightIsBroughtForwardOnlyOnce() {
        pair().use { p ->
            var initials = 0
            p.filterToServer = { _, b ->
                if (b[0].toInt() and 0xf0 == 0xc0) initials++
                true
            }
            val answers = ArrayList<Int>() // what the server sent once the repeats had arrived, lost on the way
            p.filterToClient = { _, b ->
                if (initials >= 2) answers += b.size
                false
            }
            assertTrue(p.runUntil(2900.milliseconds) { initials >= 3 && p.server?.handshakeRetransmittedEarly == true })
            p.step()
            p.step()
            val s = p.server!!
            assertEquals(0, s.stats.ptoCount, "still before the server's own PTO")
            assertEquals(1, answers.count { it >= 1200 }, "one flight for two repeats: $answers")
            for (space in SpaceId.entries) assertEquals(0, s.probePending[space.ordinal], "no probe owed in $space")
            val sent = s.stats.bytesSent
            s.retransmitHandshakeEarly() // what a third repeat would call
            for (space in SpaceId.entries) assertEquals(0, s.probePending[space.ordinal], "a further repeat owes no probe in $space")
            p.step()
            assertEquals(sent, s.stats.bytesSent, "and sends nothing")
        }
    }

    /** Within the anti-amplification limit (RFC 9000 section 8.1): the server never sends more than three times what it received. */
    @Test fun negative_theEarlyRetransmissionStaysWithinTheAmplificationLimit() {
        pair().use { p ->
            var initials = 0
            p.filterToServer = { _, b ->
                if (b[0].toInt() and 0xf0 == 0xc0) initials++
                true
            }
            p.filterToClient = { _, _ -> false }
            var worst = 0L
            assertTrue(
                p.runUntil(2900.milliseconds) {
                    p.server?.let { s ->
                        if (!s.addressValidated) worst = maxOf(worst, s.stats.pathBytesSent - 3 * s.stats.pathBytesReceived)
                    }
                    initials >= 2 && p.server?.handshakeRetransmittedEarly == true
                },
            )
            p.step()
            val s = p.server!!
            assertTrue(s.handshakeRetransmittedEarly)
            assertFalse(s.addressValidated, "the client's address is not validated yet")
            assertTrue(
                s.stats.pathBytesSent <= 3 * s.stats.pathBytesReceived,
                "sent ${s.stats.pathBytesSent}, received ${s.stats.pathBytesReceived}",
            )
            assertTrue(worst <= 0, "at no step more than three times the bytes received")
        }
    }

    /** A handshake without loss brings nothing forward, and neither does a client: the rule is the server's. */
    @Test fun negative_noRetransmissionWithoutARepeatedClientHello() {
        CorePair().use { p ->
            assertTrue(p.handshake())
            assertFalse(p.server!!.handshakeRetransmittedEarly)
            assertFalse(p.client.handshakeRetransmittedEarly)
            assertEquals(0, p.server!!.stats.ptoCount)
        }
        // the server's ServerHello repeated to a client (its ACK was lost): the client brings nothing forward
        CorePair().use { p ->
            var dropped = 0
            p.filterToServer = { i, _ -> if (i in 1..3) false.also { dropped++ } else true }
            assertTrue(p.handshake(), "client ${p.closedReason(p.clientEvents)}")
            assertTrue(dropped > 0)
            assertFalse(p.client.handshakeRetransmittedEarly)
        }
    }

    /** After the handshake the server brings nothing forward for a late copy of the ClientHello: its Initial keys are gone. */
    @Test fun negative_aLateRepeatAfterTheHandshakeChangesNothing() {
        CorePair().use { p ->
            assertTrue(p.handshake())
            assertTrue(p.runUntil { p.server!!.state == ConnectionState.Confirmed })
            p.server!!.retransmitHandshakeEarly()
            assertFalse(p.server!!.handshakeRetransmittedEarly)
            for (space in SpaceId.entries) assertEquals(0, p.server!!.probePending[space.ordinal])
            assertNull(p.closedReason(p.serverEvents))
            assertTrue(p.serverEvents.any { it is ConnectionEvent.HandshakeCompleted })
        }
    }
}
