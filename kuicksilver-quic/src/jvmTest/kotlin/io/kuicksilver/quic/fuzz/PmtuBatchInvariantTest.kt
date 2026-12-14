// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.fuzz

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.fuzz.ConnProgram.DF
import io.kuicksilver.quic.fuzz.ConnProgram.E_ICMP
import io.kuicksilver.quic.fuzz.ConnProgram.E_MIGRATE
import io.kuicksilver.quic.fuzz.ConnProgram.E_MTU
import io.kuicksilver.quic.fuzz.ConnProgram.num
import io.kuicksilver.quic.ksl
import io.kuicksilver.tls.QuicCrypto
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * The PMTU invariant of [ConnectionInvariants] (RFC 8899 section 3: "A PL MUST NOT send a datagram (other than a probe packet) with
 * a size at the PL that is larger than the current PLPMTU") judges each datagram by the MTU its path had when the connection
 * built it, in one `poll`: a router's Packet Too Big that [EndpointNet] hands back while it still carries the rest of that batch
 * lowers the MTU of datagrams the connection had already built and sent, and those are no violation. Each program here runs DPLPMTUD up to a link's MTU, then narrows the link under batches of
 * full-size datagrams, with or without a router that answers, on either side, around a probe lost or a path that moves, and
 * must pass under Null crypto and real TLS. All but [negative_aSilentNarrowingIsABlackHole] fail when the check reads the live MTU
 * again (tools/fuzz/plants/ptb-inside-a-batch.patch).
 * The engine-side control (a builder that sends above its PLPMTU) is in [ConnectionInvariantControlsTest]'s header.
 */
@OptIn(ExperimentalKuicksilverApi::class)
class PmtuBatchInvariantTest {
    private fun one(v: Int) = byteArrayOf(v.toByte())

    private fun ConnProgram.Builder.run(
        n: Int,
        ms5: Int = 4,
    ) = apply { repeat(n) { step(ms5) } }

    private fun ConnProgram.Builder.bulk(
        side: Int,
        bytes: Long = 20_000,
    ) = app(side, 0, num(bytes), byteArrayOf(1))

    /**
     * [side]'s link carries 1300 bytes (answering larger ones with a Packet Too Big when [icmp]); the search goes above 1260. Without
     * the router the probes above the link fail only by loss (each after at least a second, RFC 8899 section 5.1.1): more time.
     */
    private fun searched(
        side: Int,
        icmp: Boolean,
    ) = ConnProgram
        .Builder(DF)
        .path(side, E_MTU, one(30))
        .apply { if (icmp) path(side, E_ICMP) }
        .bulk(side)
        .run(30)
        .tick(10)
        .run(20)
        .tick(10)
        .run(20)
        .apply {
            if (!icmp) {
                repeat(8) {
                    bulk(side, 3_000)
                    run(10)
                    tick(15)
                    run(10)
                }
            }
        }

    /** The link of [side] narrows to 1260 bytes under a batch of full-size datagrams of [side]. */
    private fun ConnProgram.Builder.narrowedUnderABatch(side: Int) =
        path(side, E_MTU, one(20))
            .bulk(side, 30_000)
            .run(40)
            .tick(10)
            .run(20)
            .tick(15)
            .run(20)

    private fun passes(
        program: ByteArray,
        crypto: QuicCrypto = NullCryptoProvider,
    ) {
        if (crypto !== NullCryptoProvider) KslLoader.ensureLoaded()
        var maxMtu = 0
        ConnectionFuzz(program, crypto, tamper = { net ->
            for (c in listOf(net.client, net.serverCore)) c?.paths?.all?.forEach { if (it.mtu > maxMtu) maxMtu = it.mtu }
        }).run()
        // the search did confirm a size above the base: the narrowing hit datagrams larger than the new link
        assertTrue(maxMtu > 1260, "the search never went above 1260 bytes (largest $maxMtu)")
    }

    /** The finding: a Packet Too Big for the first datagram of a client batch drops the MTU before the rest of the batch is seen. */
    @Test fun negative_aPacketTooBigInsideAClientBatchIsNoOversizedDatagram() {
        passes(searched(0, icmp = true).narrowedUnderABatch(0).build())
    }

    @Test fun negative_aPacketTooBigInsideAServerBatchIsNoOversizedDatagram() {
        passes(searched(1, icmp = true).narrowedUnderABatch(1).build())
    }

    @Test fun negative_aPacketTooBigInsideABatchUnderTls() {
        passes(searched(0, icmp = true).narrowedUnderABatch(0).build(), ksl)
        passes(searched(1, icmp = true).narrowedUnderABatch(1).build(), ksl)
    }

    /**
     * No router answers: the narrowed link is a black hole, the size falls back to 1200 by loss alone (RFC 8899 section 4.3). No
     * Packet Too Big lands inside a batch here, so this passes with the harness's old live-MTU check too: coverage that the
     * build-time MTU raises no false alarm on a black hole, not a guard of the finding.
     */
    @Test fun negative_aSilentNarrowingIsABlackHole() {
        passes(searched(0, icmp = false).narrowedUnderABatch(0).build())
        passes(searched(1, icmp = false).narrowedUnderABatch(1).build())
        passes(searched(0, icmp = false).narrowedUnderABatch(0).build(), ksl)
    }

    /**
     * A probe lost: the direction is blocked for the one round in which the 1260-byte probe goes (the client's 8th round, the
     * server's 6th: the trace with KUICKSILVER_FUZZ_TRACE=1 shows it sent, never received, and sent again after its PROBE_TIMER, RFC
     * 8899 section 5.2), the search goes on to the link's 1300 bytes, then the link narrows under a batch.
     */
    @Test fun negative_probesLostThenANarrowingInsideABatch() {
        for (side in 0..1) {
            passes(
                ConnProgram
                    .Builder(DF)
                    .path(side, E_MTU, one(30))
                    .path(side, E_ICMP)
                    .bulk(side)
                    .run(if (side == 0) 7 else 5)
                    .block(side)
                    .run(1)
                    .block(side)
                    .run(30)
                    .tick(10)
                    .run(20)
                    .tick(10)
                    .run(20)
                    .tick(15)
                    .run(20)
                    .narrowedUnderABatch(side)
                    .build(),
            )
        }
    }

    /** The client opens a path and moves to it while the old one's search ran and a probe may be in flight, then the link narrows. */
    @Test fun negative_migrationMidProbeThenANarrowingInsideABatch() {
        val program =
            searched(0, icmp = true)
                .bulk(0)
                .step(1)
                .path(0, E_MIGRATE, one(0))
                .run(10)
                .path(0, E_MIGRATE, one(1))
                .bulk(0)
                .run(30)
                .tick(10)
                .run(20)
                .narrowedUnderABatch(0)
                .build()
        passes(program)
        passes(program, ksl)
    }
}
