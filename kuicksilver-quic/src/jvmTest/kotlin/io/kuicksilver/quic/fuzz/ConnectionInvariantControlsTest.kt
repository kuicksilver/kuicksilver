// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.fuzz

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.CongestionController
import io.kuicksilver.quic.Cubic
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.core.hasDcidForTest
import io.kuicksilver.quic.fuzz.ConnProgram.DF
import io.kuicksilver.quic.fuzz.ConnProgram.ECN
import io.kuicksilver.quic.fuzz.ConnProgram.E_ECN_PATH
import io.kuicksilver.quic.fuzz.ConnProgram.LIVE
import io.kuicksilver.quic.fuzz.ConnProgram.num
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
}
