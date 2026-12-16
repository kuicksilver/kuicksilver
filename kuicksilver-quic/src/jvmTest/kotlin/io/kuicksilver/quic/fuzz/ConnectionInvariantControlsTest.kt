// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.fuzz

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.CongestionController
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.Cubic
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.core.fail
import io.kuicksilver.quic.core.hasDcidForTest
import io.kuicksilver.quic.fuzz.ConnProgram.DF
import io.kuicksilver.quic.fuzz.ConnProgram.ECN
import io.kuicksilver.quic.fuzz.ConnProgram.E_ECN_PATH
import io.kuicksilver.quic.fuzz.ConnProgram.LIVE
import io.kuicksilver.quic.fuzz.ConnProgram.num
import io.kuicksilver.quic.recovery.SpaceId
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Negative controls of the connection fuzzer's path and ECN invariants ([ConnectionInvariants], [MtuCheckedCc]): each corrupts
 * one thing a check covers, the way a bug would leave it, in an otherwise clean run, and the check must catch it. Without these a
 * check that silently stopped looking would let the fuzzer pass everything. The engine-side counterparts (a planted bug in
 * DPLPMTUD or ECN validation that the fuzzer must find) were run by hand; see the change that added these. One of them for the
 * check that judges a datagram by its path's MTU when its batch was built ([PmtuBatchInvariantTest]): PacketBuilder's limit for
 * a regular datagram in `poll` (`minOf(out.segmentSize, c.path.mtu)`) planted as `maxOf(path.mtu, the previous poll's MTU)` makes
 * all six programs of [PmtuBatchInvariantTest] fail ("client sent 7 datagrams above their path's MTU ... but only 6 probes").
 */
@OptIn(ExperimentalKuicksilverApi::class)
class ConnectionInvariantControlsTest {
    private fun caught(
        program: ByteArray,
        expected: String,
        tamper: (EndpointNet) -> Unit,
    ) {
        ConnectionFuzz(program, NullCryptoProvider).run() // the same run without the corruption passes
        val e = assertFailsWith<IllegalStateException> { ConnectionFuzz(program, NullCryptoProvider, tamper).run() }
        assertContains(e.message ?: "", expected)
    }

    private val transfer =
        ConnProgram
            .Builder(0)
            .app(0, 0, num(5000), byteArrayOf(1))
            .steps(10)
            .build()

    @Test fun negative_aPathResponseKeptWithAnIdToSendItIsCaught() {
        // F10: a response owed on the server's old path after the client moved, put in the queue after the poll as one a poll had
        // passed over would be, though the path holds a peer ID and its address is validated
        caught(ConnectionPathSeeds.programs.getValue("client-migration"), "after its poll, with an ID to send them") { net ->
            val s = net.serverCore ?: return@caught
            val p =
                s.paths.all.firstOrNull { it !== s.paths.active && it.amplification.validated && s.hasDcidForTest(it) }
                    ?: return@caught
            if (p.ownResponses == 0) s.paths.queueResponse(1L, p, null)
        }
    }

    @Test fun negative_aResponseKeptOnTheActivePathIsCaught() {
        // F10 on the active path: a response owed there put in the queue after a poll that sent less than its send quantum
        caught(transfer, "PATH_RESPONSEs on its active path after a poll of") { net ->
            val s = net.serverCore ?: return@caught
            if (s.paths.active.ownResponses == 0) s.paths.queueResponse(1L, s.paths.active, null)
        }
    }

    @Test fun negative_aSendQuantumTakenByProbesOfOtherPathsHoldsTheActiveResponsesOneRound() {
        // F10's quantum excuse, the case it is for: a BBR server (send quantum max(pacing rate / 1000, 2 x MSS), 3324 bytes here)
        // answers the client's three probes of new addresses in 3600 bytes, so its poll builds no datagram on the active path, and
        // the response a PATH_CHALLENGE that came in the same round owes there leaves with the next poll (RFC 9000 section 8.2.2:
        // "unless constrained by congestion control"). The challenge is queued just before the server polls the round the probes
        // came, so it does not depend on the client's own send quantum, which holds its datagram on the active path a round
        val program =
            ConnProgram
                .Builder(ConnProgram.SETUP, ConnProgram.BBR)
                .apply {
                    repeat(3) { step(4) }
                    repeat(3) { path(0, ConnProgram.E_MIGRATE, byteArrayOf(0)) }
                    repeat(10) { step(4) }
                }.build()
        var queued = false
        var held = 0
        var answered = false
        ConnectionFuzz(program, NullCryptoProvider, tamper = { net ->
            val s = net.serverCore ?: return@ConnectionFuzz
            if (!queued) {
                net.beforePoll = { side, c ->
                    if (side == 1 && !queued && c.paths.all.count { it !== c.paths.active && it.ownResponses > 0 } >= 3) {
                        queued = true
                        c.paths.queueResponse(0x5157L, c.paths.active, null)
                    }
                }
            }
            if (!queued) return@ConnectionFuzz
            val a = s.paths.active
            if (a.ownResponses > 0) {
                assertEquals(emptyList(), net.lastPollToActive[s])
                assertTrue((net.lastPollBytes[s] ?: 0) >= s.cc.sendQuantum)
                held++
            } else if (held > 0) {
                answered = true
            }
        }).run()
        assertEquals(1, held, "the response waits exactly one poll")
        assertTrue(answered)
    }

    @Test fun negative_aCountOfOwedResponsesThatDriftedFromTheQueueIsCaught() {
        // F10's counts: one more own response counted on the server's active path than its queue holds
        caught(ConnectionPathSeeds.programs.getValue("client-migration"), "own and 0 stray PATH_RESPONSEs, the queue holds") { net ->
            val s = net.serverCore ?: return@caught
            val a = s.paths.active
            if (a.ownResponses == 0) a.ownResponses = 1
        }
    }

    @Test fun negative_anMtuAboveWhatThePathDeliveredIsCaught() {
        // no DF: nothing above 1200 bytes ever crosses, so a raised MTU is one the network never confirmed
        caught(transfer, "above the largest datagram the network delivered") { net -> net.client.paths.active.mtu = 1400 }
    }

    @Test fun negative_aPathWithoutDplpmtudOnADfSocketIsCaught() {
        caught(
            ConnProgram
                .Builder(DF)
                .app(0, 0, num(5000), byteArrayOf(1))
                .steps(10)
                .build(),
            "runs no DPLPMTUD",
        ) { net ->
            net.client.paths.active.pmtud = null
        }
    }

    /**
     * The probes go uncounted: each is above the MTU its path had when its batch was built, so the check that judges datagrams by
     * that MTU (not the one a later Packet Too Big left, PmtuBatchInvariantTest) must still see them as oversized.
     */
    @Test fun negative_anOversizedDatagramThatIsNoCountedProbeIsCaught() {
        caught(
            ConnProgram
                .Builder(DF)
                .app(0, 0, num(20_000), byteArrayOf(1))
                .steps(30)
                .build(),
            "datagrams above their path's MTU",
        ) { net ->
            net.client.pmtudProbesSentForTest = 0
        }
    }

    @Test fun negative_aPathWithoutEcnOnAMarkingSocketIsCaught() {
        caught(
            ConnProgram
                .Builder(ECN)
                .app(0, 0, num(5000), byteArrayOf(1))
                .steps(10)
                .build(),
            "does not use ECN",
        ) { net ->
            net.client.paths.active.ecn =
                io.kuicksilver.quic.core
                    .EcnValidator()
        }
    }

    @Test fun negative_ecnValidatedOverABleachingPathIsCaught() {
        val bleached =
            ConnProgram
                .Builder(ECN or LIVE)
                .path(0, E_ECN_PATH, byteArrayOf(1))
                .steps(20)
                .app(0, 0, num(3000), byteArrayOf(1))
                .steps(10)
                .build()
        // a validator that took counts that never grew for marked packets as valid
        caught(bleached, "validated ECN though no marked datagram") { net ->
            val p = net.client.paths.active
            if (p.ecn.state !=
                io.kuicksilver.quic.EcnState.Capable
            ) {
                p.ecn.onAck(countsPresent = true, countsValid = true, newlyAckedMarked = 1)
            }
        }
    }

    /** A controller whose window grows with the datagram size: RFC 8899 section 3 forbids it. */
    @Test fun negative_aWindowRaisedByAnMtuUpdateIsCaught() {
        val violations = ArrayList<String>()
        val growing =
            object : CongestionController by Cubic() {
                private var w = 12_000L
                override val cwnd: Long get() = w

                override fun onMtuUpdate(maxDatagramSize: Int) {
                    w = 10L * maxDatagramSize
                }
            }
        val cc = MtuCheckedCc(growing, violations)
        cc.onMtuUpdate(1200)
        assertEquals(emptyList(), violations)
        cc.onMtuUpdate(1452)
        assertContains(violations.single(), "raised the congestion window")
    }

    /**
     * F6 judges the refusal of a packet, not what other packets do in the same handling: a server holds 1-RTT packets until its
     * handshake completes (RFC 9001 section 5.7) and feeds them inside the handling of the datagram that completed it. There one
     * held packet from a fifth address is refused (the budget of new paths is spent) and a later one, from the client's own
     * address, carries HANDSHAKE_DONE, which a server closes on (RFC 9000 section 19.20: PROTOCOL_VIOLATION). The close is that
     * packet's doing, so the run passes; the refusal and the close must both have happened, or the program tests nothing.
     */
    @Test fun negative_aRefusedHeldPacketIsJudgedApartFromTheReplayAroundIt() {
        var refusedHeld = 0
        var closedBy: QuicException.ConnectionLost? = null
        var wrapped: ((SpaceId, Long) -> Unit)? = null
        ConnectionFuzz(heldRefusalThenClose, NullCryptoProvider, tamper = { net ->
            val s = net.serverCore ?: return@ConnectionFuzz
            val hook = s.pathRefusedForTest
            if (hook != null && hook !== wrapped) {
                wrapped = { space, pn ->
                    if (s.receiver.creditSeq != s.receiver.datagramSeq) refusedHeld++
                    hook(space, pn)
                }
                s.pathRefusedForTest = wrapped
            }
            for (e in net.serverEvents) if (e is ConnectionEvent.Closed) closedBy = e.reason
        }).run()
        assertEquals(1, refusedHeld)
        val closed = closedBy as QuicException.ConnectionLost.TransportClosed
        assertEquals(TransportError.PROTOCOL_VIOLATION, closed.code)
        assertEquals(0x1eL, closed.frameType) // HANDSHAKE_DONE
    }

    /**
     * A tamper that runs [inject] on the server inside every refusal of `admitsPacketFrom` ([held]: the refused packet is a held one
     * fed again), [before] the invariants' own refusal hook (as a token spent inside the gate would be) or after it; [refusals]
     * counts them by kind, so a run shows that it reached the refusal the control is about.
     */
    private fun onRefusal(
        refusals: IntArray,
        before: Boolean,
        inject: (ConnectionCore, held: Boolean) -> Unit,
    ): (EndpointNet) -> Unit {
        var wrapped: ((SpaceId, Long) -> Unit)? = null
        return { net ->
            val s = net.serverCore
            val hook = s?.pathRefusedForTest
            if (s != null && hook != null && hook !== wrapped) {
                wrapped = { space, pn ->
                    val held = s.receiver.creditSeq != s.receiver.datagramSeq
                    refusals[if (held) 1 else 0]++
                    if (before) inject(s, held)
                    hook(space, pn)
                    if (!before) inject(s, held)
                }
                s.pathRefusedForTest = wrapped
            }
        }
    }

    /** F6 per packet: a glitch token spent after a held packet was refused, still inside its handling, is caught. */
    @Test fun negative_aTokenSpentAfterARefusedHeldPacketIsCaught() {
        val refusals = IntArray(2)
        ConnectionFuzz(heldRefusalThenClose, NullCryptoProvider, onRefusal(refusals, before = false) { _, _ -> }).run()
        assertEquals(1, refusals[1])
        val e =
            assertFailsWith<IllegalStateException> {
                ConnectionFuzz(
                    heldRefusalThenClose,
                    NullCryptoProvider,
                    onRefusal(IntArray(2), before = false) { s, held ->
                        if (held) s.glitch!!.spend(s.now)
                    },
                ).run()
            }
        assertContains(e.message ?: "", "server spent 1 glitch token(s) on a packet it refused")
    }

    /** F6 per packet: a close begun after a held packet was refused, still inside its handling, is caught. */
    @Test fun negative_aCloseAfterARefusedHeldPacketIsCaught() {
        val clean = IntArray(2)
        ConnectionFuzz(heldRefusalThenClose, NullCryptoProvider, onRefusal(clean, before = false) { _, _ -> }).run()
        assertEquals(1, clean[1])
        val refusals = IntArray(2)
        val e =
            assertFailsWith<IllegalStateException> {
                ConnectionFuzz(
                    heldRefusalThenClose,
                    NullCryptoProvider,
                    onRefusal(refusals, before = false) { s, held ->
                        if (held) s.fail(TransportError.PROTOCOL_VIOLATION, 0, "planted", null)
                    },
                ).run()
            }
        assertEquals(1, refusals[1])
        assertContains(e.message ?: "", "server closed while handling a packet it refused")
    }

    /**
     * F6 per packet: a glitch token spent by the gate itself on a refusal, before the refusal hook, is caught, for a held packet and
     * for one of the datagram being handled ([refusalInDatagram]).
     */
    @Test fun negative_aTokenSpentInsideTheGateOnARefusalIsCaught() {
        for (program in listOf(heldRefusalThenClose, refusalInDatagram)) {
            val refusals = IntArray(2)
            ConnectionFuzz(program, NullCryptoProvider, onRefusal(refusals, before = true) { _, _ -> }).run()
            assertEquals(true, refusals.sum() > 0)
            val e =
                assertFailsWith<IllegalStateException> {
                    ConnectionFuzz(
                        program,
                        NullCryptoProvider,
                        onRefusal(IntArray(2), before = true) { s, _ ->
                            s.glitch!!.spend(s.now)
                        },
                    ).run()
                }
            assertContains(e.message ?: "", "server spent 1 glitch token(s) on a packet it refused")
        }
    }

    /**
     * A refusal outside the handling of any datagram arms nothing for the next one. A server handshake that completes in
     * `resumeVerify` or `resumeSni` feeds its held packets there, so their refusals fall between two datagrams (the fuzzer's server
     * verifies no client certificate and picks no SNI later, so the refusal is made by hand here, between two rounds). The next
     * datagram's HANDSHAKE_DONE closes the server (RFC 9000 section 19.20), which is that datagram's doing.
     */
    @Test fun negative_aRefusalBetweenDatagramsArmsNothingForTheNext() {
        var round = 0
        var refusedOutside = false
        var closedBy: QuicException.ConnectionLost? = null
        val program =
            ConnProgram
                .Builder(0)
                .steps(3)
                .raw(0, 3, byteArrayOf(0x1e))
                .app(0, 0, num(10), byteArrayOf(0))
                .steps(3)
                .build()
        ConnectionFuzz(program, NullCryptoProvider, tamper = { net ->
            round++
            val s = net.serverCore
            val hook = s?.pathRefusedForTest
            if (s != null && hook != null && round == 4) {
                hook(SpaceId.Application, 1_000_000L) // a packet number nothing sent, so nothing records it
                refusedOutside = true
            }
            for (e in net.serverEvents) if (e is ConnectionEvent.Closed) closedBy = e.reason
        }).run()
        assertEquals(true, refusedOutside)
        val closed = closedBy as QuicException.ConnectionLost.TransportClosed
        assertEquals(TransportError.PROTOCOL_VIOLATION, closed.code)
        assertEquals(0x1eL, closed.frameType) // HANDSHAKE_DONE
    }

    /**
     * A tamper that wraps the invariants' refusal and packet-done hooks on the server once they exist: [refused] runs inside each
     * refusal, around the invariants' own hook ([inside] runs within it), and [done] after the invariants judged each packet.
     */
    private fun aroundRefusal(
        refused: (ConnectionCore, inside: () -> Unit) -> Unit,
        done: (ConnectionCore) -> Unit,
    ): (EndpointNet) -> Unit {
        var wrappedRefusal: ((SpaceId, Long) -> Unit)? = null
        var wrappedDone: (() -> Unit)? = null
        return { net ->
            val s = net.serverCore
            val refusal = s?.pathRefusedForTest
            val packetDone = s?.packetDoneForTest
            if (s != null && refusal != null && refusal !== wrappedRefusal) {
                wrappedRefusal = { space, pn -> refused(s) { refusal(space, pn) } }
                s.pathRefusedForTest = wrappedRefusal
            }
            if (s != null && packetDone != null && packetDone !== wrappedDone) {
                wrappedDone = {
                    packetDone()
                    done(s)
                }
                s.packetDoneForTest = wrappedDone
            }
        }
    }

    /**
     * F6's datagram check judges only the datagram's own refusal, never a Stateless Reset the receiver finds after its loop: a
     * datagram whose first packet failed is compared with the reset tokens (RFC 9000 section 10.3.1, "the comparison MUST be
     * performed"), and a refused 1-RTT packet behind it that ends in a valid token makes the connection drain. Here the drain is
     * made by hand once the refused packet of the datagram being handled is done, as `checkStatelessReset` makes it; no datagram
     * carried a valid reset, so the reset rule of the round's end catches the hand-made one, after F6 kept quiet.
     */
    @Test fun negative_aStatelessResetAfterARefusedPacketIsNoRefusalsDoing() {
        var drained = 0
        var pending = false
        val e =
            assertFailsWith<IllegalStateException> {
                ConnectionFuzz(
                    refusalInDatagram,
                    NullCryptoProvider,
                    aroundRefusal({ s, inside ->
                        if (!s.receiver.replayingForTest) pending = true
                        inside()
                    }) { s ->
                        if (pending && drained == 0) {
                            pending = false
                            drained++
                            s.state = ConnectionState.Draining
                            val reason = QuicException.ConnectionLost.StatelessReset()
                            s.closedReason = reason
                            s.events += ConnectionEvent.Closed(reason)
                        }
                    },
                ).run()
            }
        assertContains(e.message ?: "", "without a valid Stateless Reset in that round")
        assertEquals(1, drained)
    }

    /**
     * F6's datagram check is not armed by a held packet fed again, even one of the datagram being handled (a coalesced 1-RTT packet
     * held behind the Handshake packet that completes the handshake): its refusal is judged per packet, and what follows in the
     * datagram's handling is the Handshake packet's (here a close made by hand once the refused packet is done, as `checkTlsInput`
     * closes on Handshake CRYPTO left after the Finished, RFC 9001 section 4.1.3). The held packet is made one of the current
     * datagram by giving it that datagram's seq inside the refusal.
     */
    @Test fun negative_aHeldPacketOfTheCurrentDatagramArmsNoDatagramCheck() {
        var closed = 0
        var pending = false
        ConnectionFuzz(
            heldRefusalThenClose,
            NullCryptoProvider,
            aroundRefusal({ s, inside ->
                if (s.receiver.replayingForTest) {
                    val seq = s.receiver.creditSeq
                    s.receiver.creditSeq = s.receiver.datagramSeq
                    try {
                        inside()
                    } finally {
                        s.receiver.creditSeq = seq
                    }
                    pending = true
                } else {
                    inside()
                }
            }) { s ->
                if (pending && closed == 0) {
                    pending = false
                    closed++
                    s.fail(TransportError.PROTOCOL_VIOLATION, 0x06, "Handshake data after the Finished", null)
                }
            },
        ).run()
        assertEquals(1, closed)
    }

    /**
     * The per-packet check checks its own hooks: a packet whose done call is lost (an early return or `continue` placed between the
     * receiver's two calls) would leave its frame unjudged, so a start left over when the datagram is handled fails the round.
     */
    @Test fun negative_aLostPacketDoneIsCaught() {
        var dropped = 0
        var wrapped: (() -> Unit)? = null
        val e =
            assertFailsWith<IllegalStateException> {
                ConnectionFuzz(refusalInDatagram, NullCryptoProvider, tamper = { net ->
                    val s = net.serverCore
                    val done = s?.packetDoneForTest
                    if (s != null && done != null && done !== wrapped) {
                        wrapped = { if (dropped++ != 0) done() }
                        s.packetDoneForTest = wrapped
                    }
                }).run()
            }
        assertContains(e.message ?: "", "packet start/done unbalanced")
        assertEquals(true, dropped > 0)
    }
}

/**
 * The client's Finished is lost; four 1-RTT datagrams follow, each from a new address (NET rebind), the last one with HANDSHAKE_DONE
 * from the client's own address; the server holds them all until the Finished comes again with the PTO, then the three first make
 * paths, the fourth is refused and the fifth closes the connection ([ConnectionInvariantControlsTest.negative_aRefusedHeldPacketIsJudgedApartFromTheReplayAroundIt]).
 */
internal val heldRefusalThenClose: ByteArray =
    ConnProgram
        .Builder(ConnProgram.LIVE)
        .steps(3)
        .net(0, 0)
        .app(0, 0, num(10), byteArrayOf(0))
        .step()
        .apply {
            for (i in 0 until 4) {
                net(0, 8 or 2)
                if (i == 3) raw(0, 3, byteArrayOf(0x1e))
                app(0, 1, byteArrayOf(0), num(10))
                step()
            }
        }.step()
        .tick(10)
        .steps(3)
        .build()

/**
 * After the handshake the client's 1-RTT datagrams come from a new address five times in a row, 5 ms apart: the budget of new paths
 * runs out and the last are refused in the datagram being handled ([ConnectionInvariantControlsTest.negative_aTokenSpentInsideTheGateOnARefusalIsCaught]).
 */
internal val refusalInDatagram: ByteArray =
    ConnProgram
        .Builder(0)
        .app(0, 0, num(10), byteArrayOf(0))
        .step()
        .apply {
            for (i in 0 until 6) {
                net(0, 8 or 2)
                app(0, 1, byteArrayOf(0), num(10))
                step()
            }
        }.steps(3)
        .build()
