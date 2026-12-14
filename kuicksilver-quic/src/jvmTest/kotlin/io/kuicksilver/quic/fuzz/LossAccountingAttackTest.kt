// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.fuzz

import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.ksl
import java.io.ByteArrayOutputStream
import kotlin.test.Test

/**
 * Hand-made [ConnectionFuzz] programs against the bytes-in-flight accounting of the congestion controllers (RFC 9002 appendix
 * A.10 / B.8: a lost packet leaves the controller that counted it; section 6.4: so does a packet of discarded keys; RFC 9000
 * section 9.4: each new path's controller starts over). They keep packets of many controllers in flight and lose them together:
 * a peer changing its address again and again, the client opening and switching paths, a handshake whose addresses change before
 * its keys are discarded, long blackouts ended by PTOs, over NullCryptoProvider and real TLS, CUBIC and BBR. The run's
 * invariants (`ConnectionCore.recoveryViolationForTest` after every round) are the assertions. With
 * tools/fuzz/plants/losses-of-many-controllers.patch (the bound of nine controllers per detection put back) only
 * [serverLosesPacketsOfManyControllersAtOnce] fails, in its CUBIC, BBR and ECN-with-PMTUD programs over either crypto; its
 * small-limits program and the other tests pass with it too: they guard the neighbouring paths of the accounting.
 */
class LossAccountingAttackTest {
    private class Program(
        flags: Int,
        setup: Int? = null,
    ) {
        private val out = ByteArrayOutputStream().apply { write(flags or (if (setup != null) ConnProgram.SETUP else 0)) }

        init {
            if (setup != null) out.write(setup)
        }

        fun op(vararg b: Int) = apply { for (x in b) out.write(x) }

        /** APP open on [side] ([uni]directional or not) writing [n] (< 0xf8) bytes, no FIN. */
        fun open(
            side: Int,
            n: Int,
            uni: Boolean = false,
        ) = op(((if (uni) 8 else 0) shl 4) or (side shl 3) or 3, n, 0)

        /** NET on the datagrams towards the other side of [side]: 0 drop the first, 1 duplicate it; [rebind]: from a new IP. */
        fun net(
            side: Int,
            action: Int,
            rebind: Boolean = false,
        ) = op(((action or (if (rebind) 8 else 0)) shl 4) or (side shl 3) or 4)

        fun tick(arg: Int) = op((arg shl 4) or 5)

        fun block(side: Int) = op((1 shl 4) or (side shl 3) or 6)

        fun migrate(variant: Int) = op((ConnProgram.E_MIGRATE shl 4) or 7, variant)

        fun round() = op(7)

        fun bytes(): ByteArray = out.toByteArray()
    }

    private fun run(
        name: String,
        program: ByteArray,
    ) {
        KslLoader.ensureLoaded()
        for (tls in listOf(false, true)) {
            try {
                ConnectionFuzz(program, if (tls) ksl else NullCryptoProvider).run()
            } catch (e: Throwable) {
                throw AssertionError("$name (${if (tls) "tls" else "null"}): ${e.message}", e)
            }
        }
    }

    /** The server follows the client to a new IP each round (a fresh controller each time) while its datagrams are lost. */
    private fun serverFollowsAndLoses(
        p: Program,
        rounds: Int,
        drops: Int,
    ): Program {
        p.open(1, 200, uni = true)
        repeat(rounds) {
            p.open(0, 1).net(0, 1, rebind = true).tick(9)
            repeat(drops) { p.net(1, 0) }
        }
        return p.round()
    }

    @Test fun serverLosesPacketsOfManyControllersAtOnce() {
        run("server, CUBIC", serverFollowsAndLoses(Program(ConnProgram.NO_PMTUD), 14, 3).bytes())
        run("server, BBR", serverFollowsAndLoses(Program(ConnProgram.NO_PMTUD, setup = ConnProgram.BBR), 14, 3).bytes())
        run("server, ECN and PMTUD", serverFollowsAndLoses(Program(ConnProgram.ECN or ConnProgram.DF), 14, 3).bytes())
        run("server, small limits", serverFollowsAndLoses(Program(ConnProgram.SMALL or ConnProgram.NO_PMTUD), 20, 2).bytes())
    }

    @Test fun lostPacketsOfManyControllersAfterABlackoutAndPtos() {
        // both directions black for seconds of PTOs after the migrations, then the ACKs declare everything lost at once
        val p = serverFollowsAndLoses(Program(ConnProgram.NO_PMTUD), 12, 1)
        p
            .block(1)
            .block(0)
            .tick(15)
            .tick(15)
            .block(1)
            .block(0)
        repeat(6) { p.open(0, 1).round().tick(3) }
        run("blackout", p.bytes())
    }

    @Test fun clientPathsWithPacketsInFlightBothWays() {
        // the client opens and switches paths while datagrams of both sides are lost: each side's controllers of the paths it
        // left keep their packets until an ACK or a timer settles them
        val p = Program(ConnProgram.NO_PMTUD).open(1, 200, uni = true).open(0, 200)
        repeat(8) { i ->
            p
                .migrate(0)
                .round()
                .migrate(1)
                .round()
            p.open(0, 100).open(1, 100, uni = true)
            p.net(0, 0).net(1, 0).net(1, 0)
            p.net(0, 1, rebind = i % 2 == 0)
            p.tick(if (i % 3 == 0) 9 else 2)
        }
        repeat(4) { p.tick(9) }
        run("client paths", p.bytes())
    }

    @Test fun handshakeAddressChangesBeforeTheKeysAreDiscarded() {
        // LIVE: the client's Initial and Handshake flights come from new IPs and are lost in part, so the server's controllers of
        // the handshake addresses hold Initial/Handshake packets when those keys are discarded (RFC 9002 section 6.4)
        val p = Program(ConnProgram.LIVE or ConnProgram.NO_PMTUD)
        repeat(12) { i ->
            p.round().net(0, 1, rebind = true)
            if (i % 2 == 0) p.net(1, 0)
            p.tick(if (i % 4 == 3) 9 else 1)
        }
        p.open(1, 200, uni = true)
        repeat(10) {
            p
                .open(0, 1)
                .net(0, 1, rebind = true)
                .tick(9)
                .net(1, 0)
                .net(1, 0)
        }
        run("live handshake", p.bytes())
    }
}
