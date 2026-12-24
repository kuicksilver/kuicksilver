// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.ksl
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.tls.KeyExchangeGroups
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Handshakes of a real pair (ksl) under the loss of the interop runner's `handshakeloss` scenario, 30 % of the datagrams in each
 * direction, on fixed seeds: the anti-amplification limit and the bound on early flights (RFC 9002 section 6.2.3) hold in each, and
 * the share that completes within a quic-go client's 10 s is printed, not judged: which handshakes are unlucky depends on the
 * seeds. `KUICKSILVER_HANDSHAKE_LOSS_SEEDS` sets the handshakes per case; a comparison of two versions needs thousands.
 */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class HandshakeLossSeededTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val seeds = System.getenv("KUICKSILVER_HANDSHAKE_LOSS_SEEDS")?.toIntOrNull() ?: 5

    /** Which datagrams of one direction arrive: 30 % are lost, at most three in a row or in runs of three on average. */
    private enum class Loss { AtMostThreeInARow, RunsOfThree }

    private class Link(
        private val loss: Loss,
        private val rnd: Random,
    ) {
        private var run = 0
        private var bad = loss == Loss.RunsOfThree && rnd.nextDouble() < RATE

        fun passes(): Boolean =
            when (loss) {
                Loss.AtMostThreeInARow -> {
                    val lost = rnd.nextDouble() < RATE && run < 3
                    run = if (lost) run + 1 else 0
                    !lost
                }

                Loss.RunsOfThree -> {
                    val lost = bad
                    // leaves the bad state after three datagrams on average, and enters it as often as keeps RATE of them there
                    bad = if (bad) rnd.nextDouble() >= 1.0 / 3 else rnd.nextDouble() < RATE / (1 - RATE) / 3
                    !lost
                }
            }
    }

    /** What one case's handshakes came to. */
    private class Outcome {
        val times = ArrayList<Duration>()
        var earlyFlights = 0
        var serverBytes = 0L
    }

    private fun handshake(
        hybrid: Boolean,
        loss: Loss,
        clientRtt: Duration,
        seed: Long,
        out: Outcome,
    ) {
        val groups = KeyExchangeGroups(listOf(if (hybrid) KeyExchangeGroups.X25519MLKEM768 else KeyExchangeGroups.X25519))
        CorePair(
            clientTls = CoreFixtures.client { keyExchangeGroups = groups },
            serverTls = CoreFixtures.server { keyExchangeGroups = groups },
            clientQuic = quicConfig { expert { initialRtt = clientRtt } },
            crypto = ksl,
            seed = seed,
        ).use { p ->
            val rnd = Random(seed)
            val up = Link(loss, Random(rnd.nextLong()))
            val down = Link(loss, Random(rnd.nextLong()))
            p.filterToServer = { _, _ -> up.passes() }
            p.filterToClient = { _, _ -> down.passes() }
            val start = p.now
            val done =
                p.runUntil(LIMIT, tick = ONE_WAY) {
                    p.server?.let { s ->
                        val sent = s.stats.pathBytesSent
                        val received = s.stats.pathBytesReceived
                        assertTrue(s.addressValidated || sent <= 3 * received, "sent $sent, received $received, unvalidated")
                    }
                    p.clientEvents.any { it is ConnectionEvent.HandshakeCompleted }
                }
            if (done) out.times += p.now - start
            val early = p.server?.earlyFlights ?: 0
            assertTrue(early <= MAX_EARLY_FLIGHTS, "$early early flights")
            out.earlyFlights += early
            out.serverBytes += p.server?.stats?.bytesSent ?: 0
        }
    }

    @Test fun handshakesUnderHeavyLoss() {
        for (loss in Loss.entries) {
            for (clientRtt in listOf(67.milliseconds, 333.milliseconds)) { // a first PTO of 200 ms, as quic-go's, and of 1 s
                for (hybrid in listOf(false, true)) {
                    val out = Outcome()
                    for (seed in 0 until seeds) handshake(hybrid, loss, clientRtt, seed.toLong(), out)
                    val t = out.times.sorted()
                    println(
                        "handshake loss: $loss, client's initial RTT $clientRtt, ServerHello of ${if (hybrid) 2 else 1}: " +
                            "${t.size} of $seeds within $LIMIT, mean ${t.fold(Duration.ZERO) { a, b -> a + b } / maxOf(t.size, 1)}, " +
                            "p95 ${t.getOrNull(t.size * 95 / 100)}, ${out.earlyFlights} early flights, " +
                            "${out.serverBytes / seeds} bytes from the server",
                    )
                }
            }
        }
    }

    private companion object {
        const val RATE = 0.3

        /** The one-way delay, half the round trip of the interop scenario with its queues. */
        val ONE_WAY = 17.milliseconds

        /** quic-go's handshake timeout. */
        val LIMIT = 10.seconds
    }
}
