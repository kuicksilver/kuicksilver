// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.toByteArray
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.PathId
import io.kuicksilver.quic.PathState
import io.kuicksilver.quic.endpoint.EndpointPair
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * The server's handshake-time address changes (RFC 9000 sections 8.1, 8.2, 9.3.2 and 9.3.3), driven on the server's state directly:
 * the mirror of the flight to a second address, the candidate that keeps the address a move left, its adoption and its end. The
 * packet-level scenarios are in [PathTest].
 */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class HandshakeRebindGapsTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val other = InetSocketAddress("10.0.0.1", 40002)

    /**
     * The server of [p] after the client's first flight, its own flight delivered to the client, and the client's datagrams with 6000
     * bytes of stream data on top (its Handshake packets and the 1-RTT ones the server holds until the handshake's end), not delivered.
     */
    private fun handshakeWithClientData(p: EndpointPair): Triple<ConnectionCore, ConnectionCore, List<ByteArray>> {
        val c = p.connect()
        p.batch.clear()
        val n = c.poll(p.batch, p.now)
        var s: ConnectionCore? = null
        for (i in 0 until n) {
            val d = p.batch.buffer(i).toByteArray(p.batch.length(i))
            if (s == null) s = p.feed(p.server, d, p.clientAddr) else p.feedNoAdmit(p.server, d, p.clientAddr)
        }
        val srv = assertNotNull(s)
        p.batch.clear()
        val m = srv.poll(p.batch, p.now)
        for (i in 0 until m) p.feed(p.client, p.batch.buffer(i).toByteArray(p.batch.length(i)), p.serverAddr)
        val id = c.openStream(true)
        c.writeStream(id, ByteArray(6000) { 0x43 }, 0, 6000, false)
        val fromClient = ArrayList<ByteArray>()
        repeat(4) {
            p.batch.clear()
            val k = c.poll(p.batch, p.now)
            for (i in 0 until k) fromClient += p.batch.buffer(i).toByteArray(p.batch.length(i))
        }
        return Triple(srv, c, fromClient)
    }

    /** The server of [p] once the client's first flight arrived: it holds its 1-RTT keys and is still handshaking. */
    private fun midHandshake(p: EndpointPair): ConnectionCore {
        val c = p.connect()
        p.batch.clear()
        val n = c.poll(p.batch, p.now)
        var s: ConnectionCore? = null
        for (i in 0 until n) {
            val d = p.batch.buffer(i).toByteArray(p.batch.length(i))
            if (s == null) s = p.feed(p.server, d, p.clientAddr) else p.feedNoAdmit(p.server, d, p.clientAddr)
        }
        val srv = assertNotNull(s)
        assertEquals(ConnectionState.Handshaking, srv.state)
        assertNotNull(srv.writeKeys[3], "the ClientHello is complete: the server has its 1-RTT keys")
        return srv
    }

    /** An Initial from [other] inside a PTO of the client's last datagram: the flight is mirrored there (a candidate, no move). */
    private fun mirrored(s: ConnectionCore): Path {
        s.onHandshakeAddressChange(PathId.Initial, other, 1200, datagram = 100, initial = true, newest = true)
        val k = assertNotNull(s.handshakeCandidate, "an Initial inside the PTO opens the mirror")
        assertTrue(s.handshakeMirror)
        assertTrue(k.isRemote(other))
        assertTrue(k.handshakeCandidate)
        assertEquals(PathId.Initial, s.paths.active.id)
        assertFalse(s.paths.active.isRemote(other), "the active path did not move")
        return k
    }

    /**
     * The server's flight goes unanswered for a few PTOs, then the client is heard from another address, still in the handshake. RFC 9000
     * section 9.4: another IP starts over with a fresh RTT estimate, and so does the PTO backoff, measured where the client was; a
     * new port of the same IP keeps both. Going back to the first address is a change of IP like any other.
     */
    @Test fun theProbeTimeoutStartsOverForAnotherIpDuringTheHandshake() {
        val elsewhere = InetSocketAddress("10.0.0.9", 40002)
        for ((to, kept) in listOf(elsewhere to false, other to true)) {
            val p = EndpointPair()
            p.use { _ ->
                val s = midHandshake(p)
                backOff(p, s)
                s.onHandshakeAddressChange(PathId.Initial, to, 1200, datagram = 100, initial = false, newest = true)
                assertTrue(s.paths.active.isRemote(to), "a Handshake packet moves the path at once")
                assertEquals(ConnectionState.Handshaking, s.state)
                if (kept) {
                    assertTrue(s.stats.ptoCount >= 2, "$to: the same network path")
                } else {
                    assertEquals(0, s.stats.ptoCount, "$to")
                    backOff(p, s)
                    s.onHandshakeAddressChange(PathId.Initial, p.clientAddr, 1200, datagram = 101, initial = false, newest = true)
                    assertTrue(s.paths.active.isRemote(p.clientAddr))
                    assertEquals(0, s.stats.ptoCount, "back at the first address")
                }
            }
        }
    }

    /** What [s] sends is lost until its PTO backed off twice. */
    private fun backOff(
        p: EndpointPair,
        s: ConnectionCore,
    ) {
        s.paths.active.amplification.validated = true // the anti-amplification limit does not stop the probes
        for (i in 0 until 20) {
            p.batch.clear()
            s.poll(p.batch, p.now)
            if (s.stats.ptoCount >= 2) return
            p.now = maxOf(p.now, assertNotNull(s.nextTimeout()))
            s.onTimeout(p.now)
        }
        assertTrue(s.stats.ptoCount >= 2, "the PTO backed off")
    }

    /**
     * Once a Handshake packet shows the client holds its keys, the flight is no longer mirrored. A second address that got nothing of
     * it is dropped; one that got some is validated like any other new address, with a PATH_CHALLENGE (RFC 9000 section 8.2).
     */
    @Test fun negative_theMirrorEndsWithTheClientsHandshakeKeys() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val k = mirrored(s)
            s.handshakeMirrorDue = true
            s.onClientHandshakeKeys()
            assertFalse(s.handshakeMirror)
            assertFalse(s.handshakeMirrorDue, "no retransmission there is due any more")
            assertNull(s.handshakeCandidate, "nothing went to the second address: it is dropped")
            assertFalse(k.handshakeCandidate)
            s.onHandshakeAddressChange(PathId.Initial, InetSocketAddress("10.0.0.1", 40003), 1200, 200, initial = true, newest = true)
            assertNull(s.handshakeCandidate, "the client has its keys: no flight is mirrored any more")
            assertFalse(k in s.paths.all)
            assertNull(s.handshakeRebindFrom)
        }
        val q = EndpointPair()
        q.use { _ ->
            val s = midHandshake(q)
            val k = mirrored(s)
            s.handshakeMirrorSent = true
            s.handshakeMirrorDue = true
            s.onClientHandshakeKeys()
            assertFalse(s.handshakeMirror, "no more retransmissions there")
            assertFalse(s.handshakeMirrorDue)
            assertSame(k, s.handshakeCandidate, "the client may have read the flight there")
            assertEquals(PathState.Validating, k.state, "validated with a challenge of its own")
            assertTrue(k.challengePending)
        }
    }

    /**
     * A Handshake packet from [other] moves the active path there, led by a PATH_CHALLENGE; the address left becomes the candidate.
     * When the candidate answers its own challenge first, the active path takes its address back, validated, and nothing of the
     * candidate's validation stays: the candidate is gone, the address is validated for amplification (RFC 9000 section 8.1), and its
     * challenge data answers nothing any more.
     */
    @Test fun negative_theCandidateAnsweringFirstTakesThePathBack() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = s.paths.active
            val old = a.remote
            s.onHandshakeAddressChange(PathId.Initial, other, 1200, datagram = 100, initial = false, newest = true)
            assertTrue(a.isRemote(other), "a Handshake packet moves the path at once")
            assertEquals(PathState.Validating, a.state)
            val k = assertNotNull(s.handshakeCandidate)
            assertTrue(k.isRemote(old))
            s.startValidation(k)
            val d = s.newChallengeData(k)
            s.onPathResponse(d)
            assertEquals(PathState.Validated, k.state)
            assertFalse(k.challengePending, "no further PATH_CHALLENGE on the answered address")
            assertTrue(s.candidateAnswered)
            val resends = s.handshakeResendsAtOnceForTest
            s.handshakeFlightElsewhere = true
            s.finishPathResponses()
            assertFalse(s.handshakeFlightElsewhere, "from here on the flight goes to the adopted address only")
            assertEquals(resends + 1, s.handshakeResendsAtOnceForTest, "what went to the other address is resent here at once")
            assertSame(a, s.paths.active)
            assertTrue(a.isRemote(old), "back at the address that answered")
            assertEquals(PathState.Validated, a.state)
            assertTrue(a.amplification.validated)
            assertFalse(a.answers(d), "the validation that ended answers nothing")
            assertEquals(0, a.challengeRetries)
            assertNull(s.handshakeCandidate)
            assertFalse(k in s.paths.all)
            assertTrue(s.handshakeMovesFrozen)
        }
    }

    /** The active address that already answered its own challenge keeps the path: a later answer of the candidate only ends it. */
    @Test fun negative_aValidatedActiveAddressIsNotTakenByTheCandidate() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = s.paths.active
            s.onHandshakeAddressChange(PathId.Initial, other, 1200, datagram = 100, initial = false, newest = true)
            val k = assertNotNull(s.handshakeCandidate)
            s.startValidation(k)
            val d = s.newChallengeData(k)
            a.state = PathState.Validated
            s.onPathResponse(d)
            s.finishPathResponses()
            assertTrue(a.isRemote(other), "the active address stays")
            assertNull(s.handshakeCandidate, "the candidate ends")
            assertFalse(k in s.paths.all)
        }
    }

    /**
     * A candidate dropped after the handshake was confirmed leaves the active address to it: one the handshake did not validate yet
     * counts as validated by its completion (RFC 9000 section 8.1), as it would have at completion.
     */
    @Test fun negative_droppingTheCandidateAfterConfirmationValidatesTheActiveAddress() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val k = mirrored(s)
            val a = s.paths.active
            a.state = PathState.Unknown
            s.handshakeConfirmedAt = s.now
            s.dropHandshakeCandidate()
            assertFalse(k in s.paths.all)
            assertEquals(PathState.Validated, a.state)
            assertSame(a, s.paths.lastValidated)
            assertFalse(a.amplification.validated, "the path state only: RFC 9000 section 8.1's limit still needs a proof")
            assertTrue(a.amplification.budget() < Long.MAX_VALUE)
        }
    }

    /** A Handshake packet from [to]: the server moves the active path there (see [ConnectionCore.onHandshakeAddressChange]). */
    private fun ConnectionCore.handshakePacketFrom(
        to: InetSocketAddress,
        datagram: Long,
    ) = onHandshakeAddressChange(PathId.Initial, to, 1200, datagram, initial = false, newest = true)

    /**
     * RFC 9000 section 9.3.2: a newer packet from the address an unvalidated move left takes the path back. Nothing showed the client
     * was reached at that address, so it comes back unvalidated, with no challenge of its own while the other address is validated.
     */
    @Test fun negative_aRestoreToAnAddressNothingReachedLeavesItUnvalidated() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = s.paths.active
            val old = a.remote
            assertFalse(a.amplification.validated)
            s.handshakePacketFrom(other, 100)
            val fb = assertNotNull(s.handshakeFallback)
            assertFalse(fb.reached)
            val k = assertNotNull(s.handshakeCandidate)
            val d = s.newChallengeData(k)
            s.handshakeFlightElsewhere = true
            s.handshakePacketFrom(old, 101)
            assertFalse(a.answers(d), "no validation of it is under way any more")
            assertFalse(s.handshakeFlightElsewhere, "the flight goes to this address only from here on")
            assertEquals(1, s.handshakeRestores)
            assertTrue(a.isRemote(old))
            assertNull(s.handshakeFallback)
            assertEquals(PathState.Unknown, a.state, "validated by the client's Handshake packet or acknowledgements from here on")
            assertFalse(a.amplification.validated, "three times what arrived, no more (section 8.1)")
        }
    }

    /**
     * An acknowledgement of a packet sent to the address before the move shows the client was reached there: the restore takes the
     * address as validated for amplification (section 8.1), and while the other address of the rebind is still under validation it
     * answers a PATH_CHALLENGE of its own too, settled as validated if no answer comes (the first address to answer decides).
     */
    @Test fun negative_aRestoreToAnAddressTheClientWasReachedAtConfirmsIt() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = s.paths.active
            val old = a.remote
            s.handshakePacketFrom(other, 100)
            val fb = assertNotNull(s.handshakeFallback)
            s.onHandshakePathAcked(PathId.Initial.value, fb.epoch)
            assertTrue(fb.reached)
            s.handshakePacketFrom(old, 101)
            assertTrue(a.isRemote(old))
            assertTrue(a.amplification.validated)
            assertNotNull(s.handshakeCandidate, "the other address is still being validated")
            assertEquals(PathState.Validating, a.state)
            assertTrue(a.handshakeValidated, "settled as validated at its deadline if unanswered")
        }
    }

    /** The old address was validated before the move: its validation went to the candidate, which holds it while the move lasts. */
    private fun movedFromValidated(s: ConnectionCore): Path {
        val a = s.paths.active
        a.state = PathState.Validated
        a.validatedAt = s.now
        a.amplification.validated = true
        s.paths.lastValidated = a
        s.handshakePacketFrom(other, 100)
        val k = assertNotNull(s.handshakeCandidate)
        assertEquals(PathState.Validating, k.state, "a validated address left is validated again (section 9.3.3)")
        return a
    }

    /**
     * RFC 9000 section 9.3.2, "revert to using the last validated peer address when validation of a new peer address fails": at the
     * move's deadline the path goes back to the address it left, validated as it was, with the time it was validated then.
     */
    @Test fun negative_theRevertAtTheDeadlineRestoresTheValidatedAddress() {
        for (quic in budgets) {
            revertAtTheDeadline(quic)
        }
    }

    /**
     * The server limits the revert tests run under: the default, and T15's budget of a single new path (its reserve), which the
     * handshake-time moves and reverts never spend (Initial and Handshake packets pass no gate; RFC 9000 section 9.3.2 is reached
     * whatever the budget).
     */
    private val budgets =
        listOf(
            io.kuicksilver.quic.QuicConfig.Default,
            io.kuicksilver.quic.quicConfig { limits = io.kuicksilver.quic.QuicLimits(newPathBurst = 1) },
        )

    private fun revertAtTheDeadline(quic: io.kuicksilver.quic.QuicConfig) {
        val p = EndpointPair(serverQuic = quic)
        p.use { _ ->
            val s = midHandshake(p)
            val t0 = s.now
            val a = movedFromValidated(s)
            val fb = assertNotNull(s.handshakeFallback)
            s.now = fb.deadline + s.pto()
            s.revertHandshakeMove(fb)
            assertTrue(a.isRemote(fb.remote))
            assertEquals(PathState.Validated, a.state)
            assertEquals(t0, a.validatedAt, "validated when it was, not now")
            assertTrue(s.handshakeMovesFrozen, "no further handshake-time move")
            assertFalse(a.challengePending)
            assertNull(s.handshakeCandidate)
        }
    }

    /**
     * RFC 9000 section 9.3.2 after the handshake: the client's 1-RTT packets took the connection from the address a handshake-time
     * move went to onto a path of its own at the address the move left, and copies from the new address took it back, so the move's
     * fallback address is now another path's. The revert at the move's deadline goes to that path when the client was reached at its
     * address (one path per socket and peer address, as packets find their path: Paths.byRemote), never giving the active path the
     * same address as the other; when nothing showed the client there, the two paths' own validations decide.
     */
    @Test fun negative_aRevertAfterAMigrationAwayAndBackGoesToThePathAtTheFallbackAddress() {
        for (quic in budgets) {
            for ((reached, holderGone) in listOf(true to false, false to false, true to true)) {
                val p = EndpointPair(serverQuic = quic)
                p.use { _ ->
                    val s = midHandshake(p)
                    val a = s.paths.active
                    val old = a.remote
                    s.handshakePacketFrom(other, 100)
                    val fb = assertNotNull(s.handshakeFallback)
                    if (reached) s.onHandshakePathAcked(PathId.Initial.value, fb.epoch)
                    assertEquals(reached, fb.reached)
                    s.confirmHandshake()
                    s.rxDcidSeq = 0
                    s.activeDcidSeq = 0
                    a.lastRxDcidSeq = 0
                    if (!s.pathPacket(a.socket, old, 10, nonProbing = true, datagramBytes = 1200)) {
                        // a budget of one new path is its reserve: refused while the active path talks, the client's retransmission
                        // once it was quiet for a PTO takes it (the refused packet was not recorded, so it is no duplicate)
                        assertEquals(1, quic.limits.newPathBurst, "refused only with the single-path budget")
                        s.now += s.pto()
                        assertTrue(s.pathPacket(a.socket, old, 10, nonProbing = true, datagramBytes = 1200))
                    }
                    val q = assertNotNull(s.paths.byRemote(a.socket, old))
                    assertSame(q, s.paths.active, "the client's 1-RTT packet from the address the move left")
                    s.pathPacket(a.socket, other, 11, nonProbing = true, datagramBytes = 1200)
                    assertSame(a, s.paths.active, "a newer one from the address the move went to")
                    assertSame(fb, s.handshakeFallback, "nothing validated that address yet")
                    if (holderGone) s.paths.remove(q) // given up before the deadline (a fifth address took its slot)
                    s.now = fb.deadline
                    s.revertHandshakeMove(fb)
                    assertNull(s.handshakeFallback)
                    assertEquals(1, s.paths.all.count { it.socket == a.socket && it.isRemote(old) }, "one path per socket and address")
                    if (holderGone) {
                        assertSame(a, s.paths.active)
                        assertTrue(a.isRemote(old), "nothing else holds the address: the active path takes it back")
                        assertEquals(PathState.Validated, a.state)
                    } else if (reached) {
                        assertEquals(1, s.paths.all.count { it.socket == a.socket && it.isRemote(other) })
                        assertSame(q, s.paths.active, "back to the address the client was reached at")
                        assertEquals(PathState.Validated, q.state)
                        assertEquals(if (fb.validated) fb.validatedAt else s.now, q.validatedAt, "validated when the client was reached")
                    } else {
                        assertEquals(1, s.paths.all.count { it.socket == a.socket && it.isRemote(other) })
                        assertSame(a, s.paths.active, "no validated address to go back to: the validations under way decide")
                        assertEquals(PathState.Validating, a.state)
                        assertEquals(PathState.Validating, q.state)
                    }
                }
            }
        }
    }

    /**
     * RFC 9000 section 9.5 after a handshake-time move: the current ID went to the address the move went to and, with the candidate's
     * PATH_CHALLENGE, to the validated one it left; the client used our first ID (sequence 0) at both. After the handshake the client
     * changes to sequence 1 on the active path; a rebinding whose packets carry sequence 1 does not take the current ID: the client
     * never used sequence 1 at the address left.
     */
    @Test fun negative_anIdAHandshakeMoveTookToTwoAddressesFollowsOnlyTheFirstClientId() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = movedFromValidated(s)
            val old = assertNotNull(s.handshakeCandidate).remote
            val peer = assertNotNull(s.cids.currentPeer)
            val id = s.remoteCid
            p.batch.clear()
            val sent = s.poll(p.batch, p.now)
            assertTrue((0 until sent).any { p.batch.address(it) == old }, "the candidate's challenge to $old")
            assertTrue(peer.sentTowards(AddressClass.ipKey(old), old.port), "$id went to $old")
            s.confirmHandshake()
            s.handshakeFallback = null
            a.state = PathState.Validated
            a.amplification.validated = true
            s.dropHandshakeCandidate()
            leaveSpares(s, 0)
            s.activeDcidSeq = 0
            a.lastRxDcidSeq = 0
            var pn = s.largestNonProbingPn + 10
            s.rxDcidSeq = 1
            s.pathPacket(a.socket, a.remote, pn++, nonProbing = false, datagramBytes = 1200)
            assertEquals(1, s.activeDcidSeq)
            val n = InetSocketAddress("10.0.0.9", 40009)
            s.rxDcidSeq = 1
            s.pathPacket(a.socket, n, pn, nonProbing = true, datagramBytes = 1200)
            val np = assertNotNull(s.paths.byRemote(a.socket, n))
            assertSame(a, s.paths.active, "$id also went to $old, where the client used sequence 0 only")
            assertNull(s.dcidFor(np))
            p.batch.clear()
            s.poll(p.batch, p.now)
            assertFalse(peer.sentTowards(AddressClass.ipKey(n), n.port), "nothing left with $id toward $n")
        }
    }

    /**
     * The same through the mirror (RFC 9000 section 9.5): an Initial from another address before any Handshake packet of the client
     * sends the flight there too, with the current ID, while the active path stays; the client used our first ID at both. After the
     * handshake, with the client on sequence 1 on the active path, a rebinding with sequence 1 does not take the current ID.
     */
    @Test fun negative_anIdTheMirrorTookToTwoAddressesFollowsOnlyTheFirstClientId() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = s.paths.active
            mirrored(s)
            val peer = assertNotNull(s.cids.currentPeer)
            val id = s.remoteCid
            s.handshakeMirrorDue = true
            p.batch.clear()
            s.poll(p.batch, p.now)
            assertTrue(peer.sentTowards(AddressClass.ipKey(other), other.port), "the flight went to $other with $id")
            s.confirmHandshake()
            s.handshakeFallback = null
            a.state = PathState.Validated
            a.amplification.validated = true
            s.dropHandshakeCandidate()
            leaveSpares(s, 0)
            s.activeDcidSeq = 0
            a.lastRxDcidSeq = 0
            var pn = s.largestNonProbingPn + 10
            s.rxDcidSeq = 1
            s.pathPacket(a.socket, a.remote, pn++, nonProbing = false, datagramBytes = 1200)
            assertEquals(1, s.activeDcidSeq)
            val n = InetSocketAddress("10.0.0.9", 40009)
            s.rxDcidSeq = 1
            s.pathPacket(a.socket, n, pn, nonProbing = true, datagramBytes = 1200)
            val np = assertNotNull(s.paths.byRemote(a.socket, n))
            assertSame(a, s.paths.active, "$id also went to $other, where the client used sequence 0 only")
            assertNull(s.dcidFor(np))
        }
    }

    /**
     * A PTO finds the second address without the budget for a full datagram (RFC 9000 section 8.1): the retransmission of the flight
     * there stays due and leaves with the client's next Initial from it, not at a later PTO, whose interval doubles.
     */
    @Test fun aFlightTheSecondAddressesBudgetHoldsLeavesWithItsNextInitial() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            p.batch.clear()
            s.poll(p.batch, p.now)
            val k = mirrored(s)
            k.amplification.onSent(k.amplification.budget().toInt())

            fun towardsOther(): Int {
                p.batch.clear()
                val n = s.poll(p.batch, p.now)
                return (0 until n).count { p.batch.address(it) == other }
            }
            s.handshakeMirrorDue = true
            assertEquals(0, towardsOther(), "the budget is spent")
            assertTrue(s.receiver.countOnly(1200, other, PathId.Initial))
            assertTrue(towardsOther() in 1..3, "the flight leaves with the budget")
            assertTrue(k.amplification.sent <= 3 * k.amplification.received)
            assertTrue(s.receiver.countOnly(1200, other, PathId.Initial))
            assertEquals(0, towardsOther(), "once per PTO, whatever the address sends")
        }
    }

    /** Retires spare peer IDs of [s] until [keep] are left. */
    private fun leaveSpares(
        s: ConnectionCore,
        keep: Int,
    ) {
        fun spares() = s.cids.peerStateForTest().count { it.substringAfterLast(':').isEmpty() }
        while (spares() > keep) s.cids.releasePathPeer(s.cids.takePathPeer()!!)
    }

    /**
     * A newer packet from the validated address the move left, after the candidate's challenge to it expired unanswered: the address
     * is confirmed with a fresh validation period, never left validating with a deadline in the past.
     */
    @Test fun negative_aRestoreAfterTheCandidatesDeadlineStartsAFreshValidation() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = movedFromValidated(s)
            val fb = assertNotNull(s.handshakeFallback)
            s.now = s.handshakeCandidate!!.challengeDeadline + s.pto()
            s.handshakePacketFrom(fb.remote, 101)
            assertTrue(a.isRemote(fb.remote))
            assertEquals(PathState.Validating, a.state)
            assertTrue(a.challengeDeadline > s.now, "a validation period from now")
            assertTrue(a.handshakeValidated)
        }
    }

    /**
     * A revert while the handshake is still running: the flight went only to the old address, but nothing shows the client read it
     * there (the handshake did not complete), so the address comes back unvalidated.
     */
    @Test fun negative_aRevertDuringTheHandshakeDoesNotTakeTheFlightAsProof() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = s.paths.active
            s.handshakeFlightTo = a.remote
            s.handshakeFlightElsewhere = false
            s.handshakePacketFrom(other, 100)
            val fb = assertNotNull(s.handshakeFallback)
            assertTrue(fb.flightOnlyThere)
            s.now = fb.deadline
            s.revertHandshakeMove(fb)
            assertTrue(a.isRemote(fb.remote))
            assertFalse(fb.reached)
            assertFalse(a.amplification.validated)
            assertEquals(PathState.Unknown, a.state)
        }
    }

    /** An address a handshake-time move took the path to keeps its fallback: dropping the candidate after confirmation settles nothing there. */
    @Test fun negative_droppingTheCandidateLeavesAnUnprovenMoveToItsFallback() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = s.paths.active
            s.onHandshakeDatagramDone(other) // moved with the completing datagram: unvalidated, the fallback pending
            assertSame(a, s.handshakeFallback?.path)
            assertEquals(PathState.Unknown, a.state)
            s.handshakeConfirmedAt = s.now
            s.dropHandshakeCandidate()
            assertEquals(PathState.Unknown, a.state, "the fallback decides (revert at its deadline)")
            assertFalse(a.amplification.validated)
        }
    }

    /**
     * RFC 9000 section 9.4: a change of the peer's address to another IP starts congestion control and RTT over; a newer packet from
     * the candidate's address after the move was validated takes the path there and resets them again.
     */
    @Test fun negative_aMoveBackToTheCandidatesIpStartsCongestionOver() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = s.paths.active
            val old = a.remote
            val elsewhere = InetSocketAddress("10.0.0.9", 40002)
            assertNull(a.pmtud, "no DF on this socket: no DPLPMTUD")
            s.handshakePacketFrom(elsewhere, 100)
            assertNull(a.pmtud, "a new IP does not start DPLPMTUD where the socket cannot run it")
            s.onHandshakePathAcked(PathId.Initial.value, a.addressEpoch) // the new address reached the client
            assertNull(s.handshakeFallback)
            assertNotNull(s.handshakeCandidate)
            val cc = a.cc
            val rtt = a.rtt
            val search = Pmtud(upperBound = 1500, start = 1400)
            a.pmtud = search
            s.handshakePacketFrom(old, 101)
            assertTrue(a.isRemote(old))
            val restarted = assertNotNull(a.pmtud)
            assertTrue(restarted !== search, "DPLPMTUD starts over on the new IP (RFC 9000 section 14)")
            assertEquals(1200, restarted.current)
            assertTrue(a.cc !== cc, "a fresh congestion controller")
            assertTrue(a.rtt !== rtt, "a fresh RTT estimator")
        }
    }

    /**
     * Only the two addresses of the first rebind are ever the candidate: a third address with the port of one of them but another IP
     * is not one of them, so when the path leaves it, it is dropped rather than kept under validation.
     */
    @Test fun negative_aThirdAddressSharingAPortIsNotARebindAddress() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = s.paths.active
            val old = a.remote
            s.handshakePacketFrom(other, 100)
            val third = InetSocketAddress("10.0.0.9", other.port)
            s.handshakePacketFrom(third, 101)
            assertTrue(a.isRemote(third))
            s.handshakePacketFrom(old, 102) // back: the candidate takes the third address the path leaves
            assertTrue(a.isRemote(old))
            assertNull(s.handshakeCandidate, "the third address is dropped")
        }
    }

    /** The active address answering its own challenge decides for it: the candidate goes and no handshake-time move follows. */
    @Test fun negative_theActiveAddressAnsweringFirstFreezesTheMoves() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = s.paths.active
            s.handshakePacketFrom(other, 100)
            val d = s.newChallengeData(a)
            s.onPathResponse(d)
            assertEquals(PathState.Validated, a.state)
            assertNull(s.handshakeCandidate)
            assertTrue(s.handshakeMovesFrozen)
            s.handshakePacketFrom(InetSocketAddress("10.0.0.1", 40004), 101)
            assertTrue(a.isRemote(other), "frozen: the address stays until the handshake completes")
        }
    }

    /** A move whose new address became validated for amplification is not undone at the deadline (RFC 9000 section 9.3.2 needs a failed validation). */
    @Test fun negative_aValidatedMoveIsNotReverted() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = s.paths.active
            s.handshakePacketFrom(other, 100)
            val fb = assertNotNull(s.handshakeFallback)
            a.amplification.validated = true
            s.now = fb.deadline
            s.revertHandshakeMove(fb)
            assertTrue(a.isRemote(other))
            assertFalse(s.handshakeMovesFrozen)
        }
    }

    /**
     * The address left by the first move is validated again when it was validated for amplification (RFC 9000 section 9.3.3), also
     * when the path had not finished a PATH_CHALLENGE there (an address validated by a token or a Retry).
     */
    @Test fun negative_anAddressValidatedForAmplificationIsChallengedWhenLeft() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = s.paths.active
            assertEquals(PathState.Unknown, a.state)
            a.amplification.validated = true
            s.handshakePacketFrom(other, 100)
            val k = assertNotNull(s.handshakeCandidate)
            assertEquals(PathState.Validating, k.state)
            assertTrue(k.challengePending)
            assertFalse(k.handshakeValidated)
        }
    }

    /**
     * Back to the candidate's address after the new one was validated: a validation already under way there goes on with its
     * challenge data (an answer to it still validates), it is not started over.
     */
    @Test fun negative_aMoveBackKeepsTheValidationUnderWayThere() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = movedFromValidated(s)
            val k = assertNotNull(s.handshakeCandidate)
            val d = s.newChallengeData(k)
            s.onHandshakePathAcked(PathId.Initial.value, a.addressEpoch)
            assertNull(s.handshakeFallback)
            val old = k.remote
            s.handshakePacketFrom(old, 101)
            assertTrue(a.isRemote(old))
            assertEquals(PathState.Validating, a.state)
            assertTrue(a.answers(d), "the challenge sent to this address still counts")
        }
    }

    /**
     * RFC 9000 section 8.2.1 spaces PATH_CHALLENGEs per address: a handshake-time move leaves the time of the last one with the
     * address, on the candidate that holds it now (as a swap with the candidate does). The new address's first challenge leads the
     * first datagram there at once; the address left, challenged again (section 9.3.3), waits for a PTO after its last one.
     */
    @Test fun negative_aHandshakeMoveLeavesTheLastChallengesTimeWithItsAddress() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = s.paths.active
            a.state = PathState.Validated
            a.validatedAt = s.now
            a.amplification.validated = true
            s.paths.lastValidated = a
            val last = s.now
            a.lastChallengeAt = last // a PATH_CHALLENGE to the first address a moment ago
            s.handshakePacketFrom(other, 100)
            val k = assertNotNull(s.handshakeCandidate)
            assertTrue(a.isRemote(other))
            assertEquals(PathState.Validating, a.state)
            assertTrue(a.challengePending, "the new address's first PATH_CHALLENGE leaves at once")
            assertEquals(last, k.lastChallengeAt, "the last challenge's time stays with its address")
            assertEquals(PathState.Validating, k.state)
            assertFalse(k.challengePending, "the address left is challenged no sooner than a PTO after its last challenge")
            assertTrue(k.nextChallengeAt >= last + s.pto(), "its first challenge at ${k.nextChallengeAt - last} after the last one")
        }
    }

    /**
     * The guard of `challengeLeftAddress`: a candidate that takes a Validating state with no deadline (no order of ours leaves the
     * active path so, the move hands over the deadline with the challenges) validates its address again, with a deadline (RFC 9000
     * section 8.2.4: "SHOULD abandon path validation based on a timer"), rather than stay Validating with no timer that ends it.
     */
    @Test fun negative_aCandidateWithoutADeadlineValidatesAgain() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = s.paths.active
            a.amplification.validated = true
            s.startValidation(a)
            a.challengeDeadline = io.kuicksilver.quic.TimeMark.NEVER // the state the guard is for
            s.handshakePacketFrom(other, 100)
            val k = assertNotNull(s.handshakeCandidate)
            assertTrue(a.isRemote(other))
            assertEquals(PathState.Validating, k.state)
            assertTrue(k.challengeDeadline != io.kuicksilver.quic.TimeMark.NEVER, "a validating candidate with no deadline")
            assertTrue(k.challengePending || k.nextChallengeAt != io.kuicksilver.quic.TimeMark.NEVER, "and no challenge to come")
        }
    }

    /**
     * As above, with a PATH_CHALLENGE already sent to the address the active path leaves: the validation under way goes on with the
     * candidate that takes the address, its challenges included, so a PATH_RESPONSE to that challenge validates the address it was
     * sent to (RFC 9000 section 8.2.3). Its next challenge there keeps the section 8.2.1 gap from that one.
     */
    @Test fun negative_aChallengeInFlightToTheAddressLeftStillValidatesIt() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = s.paths.active
            a.amplification.validated = true
            s.startValidation(a)
            val d = s.newChallengeData(a)
            a.challengePending = false // sent, as the packet builder marks it
            val sentAt = s.now
            val old = a.remote
            s.handshakePacketFrom(other, 100)
            val k = assertNotNull(s.handshakeCandidate)
            assertTrue(k.isRemote(old))
            assertEquals(PathState.Validating, k.state)
            assertTrue(k.answers(d), "the challenge sent to $old goes with that address")
            assertFalse(a.answers(d), "the active path, now at $other, does not answer for $old")
            assertEquals(sentAt, k.lastChallengeAt)
            assertFalse(k.challengePending, "the next challenge there waits for the gap")
            s.onTimeout(k.nextChallengeAt) // the repeat timer: the gap is checked with the PTO of now
            if (k.challengePending) assertTrue(s.now - sentAt >= s.pto(), "a repeat ${s.now - sentAt} after the challenge, PTO ${s.pto()}")
            s.onPathResponse(d)
            assertEquals(PathState.Validated, k.state, "the answer validates the address it was sent to")
        }
    }

    /** Handshake-time moves are for the handshake only: once it completed, a late datagram's completion moves nothing (RFC 9000 section 9). */
    @Test fun negative_noHandshakeMoveAfterTheHandshake() {
        val p = EndpointPair()
        p.use { _ ->
            val c = p.connect()
            assertTrue(p.confirmed(c))
            repeat(5) { p.step() }
            val s = p.server.connections().single()
            val before = s.paths.active.remote
            s.onHandshakeDatagramDone(other)
            assertEquals(before, s.paths.active.remote)
        }
    }

    /**
     * The datagram that completes the ClientHello moves the path without a PATH_CHALLENGE (no ServerHello has left yet): any challenge
     * of the address before is forgotten, and the client's Handshake packet validates the new one. A Handshake packet validates the
     * active address only when the whole flight went there and nowhere else (RFC 9000 section 8.1).
     */
    @Test fun negative_theCompletingDatagramsMoveAndTheFlightRule() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = s.paths.active
            val d = s.newChallengeData(a)
            s.onHandshakeDatagramDone(other)
            assertTrue(a.isRemote(other))
            assertEquals(PathState.Unknown, a.state)
            assertFalse(a.answers(d))
            s.handshakeFlightTo = a.remote
            s.handshakeFlightElsewhere = true
            s.onInitialPathValidated(a.remote)
            assertFalse(a.amplification.validated, "part of the flight went elsewhere")
            s.handshakeFlightElsewhere = false
            s.onInitialPathValidated(a.remote)
            assertTrue(a.amplification.validated)
        }
        val q = EndpointPair()
        q.use { _ ->
            val s = midHandshake(q)
            val a = s.paths.active
            s.handshakeFlightTo = null
            s.handshakeFlightElsewhere = false
            s.onHandshakeFlightSent(a)
            assertEquals(a.remote, s.handshakeFlightTo)
            val k = mirrored(s)
            s.onHandshakeFlightSent(k)
            assertTrue(s.handshakeFlightElsewhere, "the flight went to a second address too")
        }
    }

    /** Bytes received from the address a move left are counted once per datagram (RFC 9000 section 8.1 counts datagrams' bytes). */
    @Test fun negative_theFallbackCreditsEachDatagramOnce() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            s.handshakePacketFrom(other, 100)
            val fb = assertNotNull(s.handshakeFallback)
            fb.credit(5, 100)
            fb.credit(5, 100)
            fb.credit(6, 50)
            assertEquals(150L, fb.receivedSince)
        }
    }

    /**
     * The handshake's validation of the active address while the other address of the rebind is still being validated: having been
     * reached proves the address, not that the client is still there, so it answers a challenge of its own too; at the deadline with
     * no answer it settles as validated and that is reported.
     */
    @Test fun negative_aReachedAddressIsConfirmedThenSettled() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = s.paths.active
            s.onHandshakeDatagramDone(other) // the move with the completing datagram: unvalidated, no challenge
            assertNotNull(s.handshakeCandidate)
            assertEquals(PathState.Unknown, a.state)
            s.onHandshakePathAcked(PathId.Initial.value, a.addressEpoch)
            assertEquals(PathState.Validating, a.state, "a challenge of its own")
            assertTrue(a.handshakeValidated)
            s.settleHandshakeValidated(a)
            assertEquals(PathState.Validated, a.state)
            assertFalse(a.challengePending)
            p.drain(s)
            assertTrue(p.events[s]!!.any { it is io.kuicksilver.quic.ConnectionEvent.PathValidated && it.path == a.id })
        }
    }

    /**
     * RFC 9000 section 8.1 again, when the bytes of a held packet's datagram count first toward a handshake-time move's accounting of
     * its address ([HandshakeFallback], as [HandshakeCredit]) with other datagrams after it: the path that takes that accounting knew
     * only the last datagram as counted, so the held packet, fed again once that path was gone, was credited its datagram a second time
     * (found by review). The held packet knows its datagram counted, whether the count came before it was held or after.
     */
    @Test fun negative_aHeldPacketCountedByAMoveWithLaterDatagramsIsNotCreditedTwice() {
        for (countFirst in listOf(false, true)) {
            val p = EndpointPair()
            p.use { _ ->
                val c = p.connect()
                p.batch.clear()
                val n = c.poll(p.batch, p.now)
                var s: ConnectionCore? = null
                for (i in 0 until n) {
                    val d = p.batch.buffer(i).toByteArray(p.batch.length(i))
                    if (s == null) s = p.feed(p.server, d, p.clientAddr) else p.feedNoAdmit(p.server, d, p.clientAddr)
                }
                val srv = assertNotNull(s)
                p.batch.clear()
                val m = srv.poll(p.batch, p.now)
                for (i in 0 until m) p.feed(p.client, p.batch.buffer(i).toByteArray(p.batch.length(i)), p.serverAddr)
                val id = c.openStream(true)
                c.writeStream(id, ByteArray(6000) { 0x43 }, 0, 6000, false)
                val fromClient = ArrayList<ByteArray>()
                repeat(4) {
                    p.batch.clear()
                    val k = c.poll(p.batch, p.now)
                    for (i in 0 until k) fromClient += p.batch.buffer(i).toByteArray(p.batch.length(i))
                }
                val held = fromClient.first { it[0].toInt() and 0x80 == 0 }
                val a = p.clientAddr
                // a move to the other address, the candidate at the address left dropped: a fallback for it, no path there
                srv.onHandshakeAddressChange(PathId.Initial, other, 1200, 1000, initial = false, newest = true)
                assertTrue(srv.paths.active.isRemote(other))
                srv.dropHandshakeCandidate()
                assertNull(srv.paths.byRemote(PathId.Initial, a))
                assertNotNull(srv.handshakeFallback)
                // D1 from there: an older Handshake packet the fallback counts, and the held 1-RTT one
                val d1 = srv.receiver.datagramSeq + 1
                if (countFirst) srv.onHandshakeAddressChange(PathId.Initial, a, held.size, d1, initial = false, newest = false)
                p.feedNoAdmit(p.server, held, a)
                assertEquals(d1, srv.receiver.datagramSeq)
                assertTrue(srv.receiver.bufferedCount > 0)
                if (!countFirst) srv.onHandshakeAddressChange(PathId.Initial, a, held.size, d1, initial = false, newest = false)
                // D2 from there, newest: the path goes back with D1 and D2 counted
                srv.onHandshakeAddressChange(PathId.Initial, a, 1200, d1 + 1000, initial = false, newest = true)
                assertTrue(srv.paths.active.isRemote(a), "restored")
                // and to the other address again, the candidate dropped
                srv.onHandshakeAddressChange(PathId.Initial, other, 1200, d1 + 2000, initial = false, newest = true)
                assertTrue(srv.paths.active.isRemote(other))
                srv.dropHandshakeCandidate()
                assertNull(srv.paths.byRemote(PathId.Initial, a))
                for (d in fromClient) if (d[0].toInt() and 0x80 != 0) p.feedNoAdmit(p.server, d, other)
                assertTrue(srv.state != ConnectionState.Handshaking, "complete")
                val q = assertNotNull(srv.paths.byRemote(PathId.Initial, a), "the held packet's path")
                assertEquals(0L, q.amplification.received, "D1 counted once (countFirst $countFirst)")
            }
        }
    }

    /**
     * As above with the move's accounting of a new address ([HandshakeCredit], no fallback): an Initial of datagram D1 counted it, a
     * 1-RTT packet of D1 was held behind it, D2 from there moved the path with both, and a move on dropped that address. The held
     * packet, fed again on a path made later at that address, is not credited D1 a second time (RFC 9000 section 8.1).
     */
    @Test fun negative_aHeldPacketAfterAnAddressCountIsNotCreditedTwice() {
        val p = EndpointPair()
        p.use { _ ->
            val (srv, _, fromClient) = handshakeWithClientData(p)
            val held = fromClient.first { it[0].toInt() and 0x80 == 0 }
            val x = InetSocketAddress("10.0.9.9", 41000)
            assertNull(srv.handshakeFallback)
            val d1 = srv.receiver.datagramSeq + 1
            srv.onHandshakeAddressChange(PathId.Initial, x, held.size, d1, initial = false, newest = false)
            assertNotNull(srv.handshakeCredit)
            p.feedNoAdmit(p.server, held, x)
            assertEquals(d1, srv.receiver.datagramSeq)
            assertTrue(srv.receiver.bufferedCount > 0)
            srv.onHandshakeAddressChange(PathId.Initial, x, 1200, d1 + 1000, initial = false, newest = true)
            assertTrue(srv.paths.active.isRemote(x))
            srv.onHandshakeAddressChange(PathId.Initial, other, 1200, d1 + 2000, initial = false, newest = true)
            assertTrue(srv.paths.active.isRemote(other))
            assertNull(srv.paths.byRemote(PathId.Initial, x))
            for (d in fromClient) if (d[0].toInt() and 0x80 != 0) p.feedNoAdmit(p.server, d, other)
            assertTrue(srv.state != ConnectionState.Handshaking, "complete")
            val q = assertNotNull(srv.paths.byRemote(PathId.Initial, x), "the held packet's path")
            assertEquals(0L, q.amplification.received, "D1 counted once")
        }
    }

    /**
     * RFC 9000 section 8.1 counts each byte received from an address once. A 1-RTT packet held for the handshake's end counted toward
     * its address's budget when its datagram arrived; when the path that held that address is gone by the time the packet is fed again
     * (a handshake-time move took the active path elsewhere and its candidate was dropped), the path made for the packet starts with
     * nothing received from it: until 0.3.0 it was credited the datagram again, and the server could send three times its bytes on
     * top of what it had already sent there.
     */
    @Test fun negative_aHeldPacketReplayedOnANewPathIsNotCreditedTwice() {
        val p = EndpointPair()
        p.use { _ ->
            val c = p.connect()
            p.batch.clear()
            val n = c.poll(p.batch, p.now)
            var s: ConnectionCore? = null
            for (i in 0 until n) {
                val d = p.batch.buffer(i).toByteArray(p.batch.length(i))
                if (s == null) s = p.feed(p.server, d, p.clientAddr) else p.feedNoAdmit(p.server, d, p.clientAddr)
            }
            val srv = assertNotNull(s)
            p.batch.clear()
            val m = srv.poll(p.batch, p.now)
            for (i in 0 until m) p.feed(p.client, p.batch.buffer(i).toByteArray(p.batch.length(i)), p.serverAddr)
            assertTrue(c.state != ConnectionState.Handshaking, "the client has the server's flight")
            val id = c.openStream(true)
            c.writeStream(id, ByteArray(6000) { 0x43 }, 0, 6000, false)
            val fromClient = ArrayList<ByteArray>()
            repeat(4) {
                p.batch.clear()
                val k = c.poll(p.batch, p.now)
                for (i in 0 until k) fromClient += p.batch.buffer(i).toByteArray(p.batch.length(i))
            }
            val held = fromClient.first { it[0].toInt() and 0x80 == 0 } // a datagram of 1-RTT packets only
            p.feedNoAdmit(p.server, held, p.clientAddr)
            assertEquals(ConnectionState.Handshaking, srv.state)
            assertTrue(srv.receiver.bufferedCount > 0, "held for the handshake's end")
            // the active path moves to [other] and the address left, its candidate, is dropped
            srv.handshakePacketFrom(other, 1000)
            assertTrue(srv.paths.active.isRemote(other))
            srv.dropHandshakeCandidate()
            assertNull(srv.paths.byRemote(PathId.Initial, p.clientAddr))
            for (d in fromClient) if (d[0].toInt() and 0x80 != 0) p.feedNoAdmit(p.server, d, other)
            assertTrue(srv.state != ConnectionState.Handshaking, "the client's Finished completed the handshake")
            val a = assertNotNull(srv.paths.byRemote(PathId.Initial, p.clientAddr), "the held packet's path")
            assertEquals(0L, a.amplification.received, "its datagram counted when it arrived, not again (section 8.1)")
        }
    }

    /**
     * Each handshake-time move to another IP starts the active path's congestion control over (RFC 9000 section 9.4); the controller it
     * had stays referenced by the packets sent to the old IP, so it is retired (`ConnectionCore.settleRetired`): over a dozen moves with
     * packets in flight at each address, every controller a packet refers to is the path's own or a retired one, and at most
     * `QuicLimits.retiredControllers` are retired.
     */
    @Test fun negative_repeatedHandshakeTimeIpChangesKeepTheControllersBounded() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            for (k in 0 until 12) {
                p.batch.clear()
                s.poll(p.batch, p.now) // the flight, in flight to the current address
                s.handshakePacketFrom(InetSocketAddress("10.9.$k.1", 40100 + k), 200L + k)
                p.batch.clear()
                s.poll(p.batch, p.now)
                val live = s.paths.all.map { it.cc }
                val retired = s.paths.retired.orEmpty()
                assertTrue(retired.size <= s.config.limits.retiredControllers, "move $k: ${retired.size} retired")
                for (cc in s.loss.controllersForTest()) {
                    assertTrue(live.any { it === cc } || retired.any { it === cc }, "move $k: a controller neither live nor retired")
                }
            }
        }
    }

    /**
     * A move to another IP during the handshake starts the active path's RTT estimator over at the new address's epoch; a migration
     * after the handshake to a path that never moved takes that path's epoch for loss detection, so its acknowledgements sample its
     * RTT (RFC 9002 section 5; RFC 9000 section 9.4 keeps only the old path's packets out).
     */
    @Test fun aMigrationAfterAHandshakeTimeIpChangeStillSamplesTheRtt() {
        val p = EndpointPair()
        p.use { _ ->
            val c = p.connect()
            p.step()
            p.clientSource = InetSocketAddress("10.0.5.1", 40000)
            repeat(60) { p.step() }
            assertTrue(p.confirmed(c))
            val s = p.server.connections().single()
            assertTrue(s.paths.active.isRemote(p.clientSource), "the server followed the move")
            assertTrue(s.paths.active.rttEpoch > 0, "its estimator started over during the handshake")
            p.clientSource = InetSocketAddress("10.0.6.1", 40000)
            val id = c.openStream(true)
            repeat(200) {
                c.writeStream(id, ByteArray(100) { 0x44 }, 0, 100, false)
                p.step()
            }
            val a = s.paths.active
            assertTrue(a.isRemote(p.clientSource), "migrated")
            assertTrue(a.rtt.hasSample, "the new path's acknowledgements give RTT samples")
            assertNull(p.closed(s))
        }
    }

    /**
     * A path the gate made for a 0-RTT packet from [x] during the handshake, its PATH_CHALLENGE ([data]) owed an answer there, with
     * more received from [x] than a handshake-time move counts and something sent there already.
     */
    private fun gatePathAt(
        s: ConnectionCore,
        x: InetSocketAddress,
        data: Long,
        pn: Long,
    ): Path {
        val socket = s.paths.active.socket
        assertTrue(s.admitsPacketFrom(socket, x, pn, 1200))
        s.onPathChallenge(data, socket, x)
        s.onEarlyPathPacket(socket, x)
        if (s.gatePath != null) s.settleAdmitted()
        val q = assertNotNull(s.paths.byRemote(socket, x))
        q.amplification.onReceived(3000)
        q.amplification.onSent(500)
        return q
    }

    /**
     * After a handshake-time move, restore or mirror took [x] for [p] while the gate's path [q] for a 0-RTT packet held it: one path
     * at [x] (packets find their path by socket and address: the fuzz invariant F9), [p], owing [q]'s PATH_RESPONSE there (RFC 9000
     * section 8.2.2, the same network path) and keeping the address's accounting (section 8.1): the larger count received, as each
     * counts datagrams of that address only, and all that either sent.
     */
    private fun assertMerged(
        s: ConnectionCore,
        p: Path,
        q: Path,
        x: InetSocketAddress,
        data: Long,
        received: Long,
        sent: Long,
    ) {
        assertTrue(p.isRemote(x))
        assertFalse(q in s.paths.all, "the gate's path went into the other")
        val all = s.paths.all
        for (i in all.indices) {
            for (j in i + 1 until all.size) {
                assertTrue(all[i].socket != all[j].socket || !all[i].isRemote(all[j].remote), "two paths at ${all[j].remote}")
            }
        }
        assertEquals(received, p.amplification.received, "the larger count received")
        assertEquals(sent, p.amplification.sent, "all sent there by either")
        assertEquals(data, s.paths.takeResponseFor(p), "the PATH_RESPONSE owed there")
    }

    /**
     * The endpoint describes a new server connection's socket once the datagrams queued for it were processed: a path one of them
     * made meanwhile (here the mirror's candidate, from a second Initial) took the portable capabilities the active path had then. It
     * gets the socket's with the description, as a path made after it does: ECN validated on it (RFC 9000 section 13.4.2: "for each
     * new connection, when switching to a server's preferred address, and on active connection migration to a new path") and
     * DPLPMTUD (section 14.2: "An endpoint SHOULD use DPLPMTUD"). Found by the connection fuzzer (`connectionNull`, copies of the
     * client's first Initial from two other addresses ahead of its own).
     */
    @Test fun negative_aPathMadeBeforeTheSocketWasDescribedGetsItsCapabilities() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val k = mirrored(s)
            assertFalse(k.caps.ecnSend, "made before the description: the portable capabilities")
            val caps =
                io.kuicksilver.quic.IoCapabilities(
                    ecnSend = true,
                    ecnReceive = true,
                    gsoMaxSegments = 1,
                    gro = false,
                    df = true,
                    batch = 1,
                )
            s.setPathCapabilities(PathId.Initial, caps)
            assertSame(caps, s.paths.active.caps)
            assertSame(caps, k.caps, "the candidate on the same socket too")
            assertTrue(k.ecn.state != io.kuicksilver.quic.EcnState.Disabled, "ECN validated on it")
            if (s.config.pmtud) assertNotNull(k.pmtud, "and DPLPMTUD")
        }
    }

    /**
     * Only the socket's first description reaches the paths already on it: a later one (what the socket reports after, through
     * `updateSocketCapabilities` for a loss, or a client describing its own path again) changes the path it names only, and the other
     * path's ECN validation and DPLPMTUD search go on as they were.
     */
    @Test fun aLaterDescriptionOfTheSocketLeavesItsOtherPathsAlone() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val k = mirrored(s)
            val caps =
                io.kuicksilver.quic.IoCapabilities(
                    ecnSend = true,
                    ecnReceive = true,
                    gsoMaxSegments = 1,
                    gro = false,
                    df = true,
                    batch = 1,
                )
            s.setPathCapabilities(PathId.Initial, caps)
            assertSame(caps, k.caps)
            val search = k.pmtud
            val ecn = k.ecn.state
            val again =
                io.kuicksilver.quic.IoCapabilities(
                    ecnSend = true,
                    ecnReceive = true,
                    gsoMaxSegments = 2,
                    gro = false,
                    df = true,
                    batch = 2,
                )
            s.setPathCapabilities(PathId.Initial, again)
            assertSame(again, s.paths.active.caps, "the path named")
            assertSame(caps, k.caps, "the other path keeps the first description")
            assertSame(search, k.pmtud, "its search goes on")
            assertEquals(ecn, k.ecn.state)
        }
    }

    /** A handshake-time move to an address the gate made a path at for a 0-RTT packet merges that path into the active one. */
    @Test fun aHandshakeMoveToAZeroRttPathsAddressMergesIt() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val x = InetSocketAddress("10.0.7.1", 40300)
            val q = gatePathAt(s, x, 91L, 5)
            val received = q.amplification.received
            val sent = q.amplification.sent
            s.handshakePacketFrom(x, 100)
            val a = s.paths.active
            // the move starts the address over and credits what came from it: less than the gate's path counted
            assertMerged(s, a, q, x, 91L, received, sent)
            p.batch.clear()
            assertTrue(s.paths.queueResponse(91L, a)) // owed again, as it was before the check took it
            val n = s.poll(p.batch, p.now)
            assertTrue((0 until n).any { p.batch.address(it) == x }, "the answer leaves on the merged path")
        }
    }

    /** The mirror's candidate at an address the gate made a path at for a 0-RTT packet takes that path. */
    @Test fun aMirrorAtAZeroRttPathsAddressMergesIt() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val q = gatePathAt(s, other, 92L, 5)
            val received = q.amplification.received
            val sent = q.amplification.sent
            val k = mirrored(s)
            assertMerged(s, k, q, other, 92L, received, sent)
        }
    }

    /** A restore to the address a move left, where the gate made a path for a 0-RTT packet since, takes that path. */
    @Test fun aRestoreToAZeroRttPathsAddressMergesIt() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val a = s.paths.active
            val old = a.remote
            val sentBefore = a.amplification.sent
            s.handshakePacketFrom(other, 100)
            s.dropHandshakeCandidate()
            assertNull(s.paths.byRemote(a.socket, old))
            val q = gatePathAt(s, old, 93L, 5)
            val received = q.amplification.received
            val sent = q.amplification.sent
            s.handshakePacketFrom(old, 200)
            assertSame(a, s.paths.active)
            assertNull(s.handshakeFallback, "restored")
            assertMerged(s, a, q, old, 93L, maxOf(received, a.amplification.received), sentBefore + sent)
        }
    }

    /**
     * RFC 9000 section 8.1 for a restore: the datagram that takes the path back counts toward the restored accounting, so a packet of
     * it held for the handshake's end is not credited it again ([PacketReceiver.markDatagramCredited]).
     */
    @Test fun aRestoreCountsTheDatagramBeingProcessed() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val old = s.paths.active.remote
            s.handshakePacketFrom(other, 100)
            s.dropHandshakeCandidate()
            s.receiver.datagramCredited = false
            s.onHandshakeAddressChange(PathId.Initial, old, 1200, s.receiver.creditSeq, initial = false, newest = true)
            assertTrue(s.paths.active.isRemote(old), "restored")
            assertTrue(s.receiver.datagramCredited, "the datagram counted there")
        }
    }

    /**
     * T16: a 0-RTT packet with a PATH_CHALLENGE from a new address during the handshake passes the gate as a 1-RTT one does: admitted,
     * its path is made and the challenge answered there (RFC 9000 section 8.2.2); with the budget spent, the whole packet is refused
     * and nothing is made.
     */
    @Test fun aZeroRttChallengeFromANewAddressIsAnsweredOrTheWholePacketIsRefused() {
        val p = EndpointPair()
        p.use { _ ->
            val s = midHandshake(p)
            val socket = s.paths.active.socket
            val x = InetSocketAddress("10.0.7.1", 40300)
            assertTrue(s.admitsPacketFrom(socket, x, 5, 1200))
            s.onPathChallenge(91L, socket, x)
            s.onEarlyPathPacket(socket, x)
            if (s.gatePath != null) s.settleAdmitted()
            val q = assertNotNull(s.paths.byRemote(socket, x), "a path for the 0-RTT packet's address")
            assertEquals(91L, s.paths.takeResponseFor(q), "its challenge answered there")
            val budget = assertNotNull(s.pathBudget)
            while (budget.take(s.now, activeQuiet = true)) {}
            val y = InetSocketAddress("10.0.7.2", 40301)
            val refused = s.newPathsRefused
            assertFalse(s.admitsPacketFrom(socket, y, 6, 1200), "the budget spent: refused")
            assertNull(s.paths.byRemote(socket, y))
            assertEquals(refused + 1, s.newPathsRefused)
        }
    }
}
