// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.quic.api

import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.DatagramPolicy
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.runtime.ConnectionRuntime
import io.kuicksilver.quic.trySendDatagram
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * One group's datagram flood, from another thread as fast as `trySendDatagram` returns, does not take another group's
 * datagrams (draft-ietf-webtrans-http3-16 sections 3.4 and 8, unchanged in -17 per the project's notes): group 2 sends 50
 * datagrams 20 ms apart while group 1 floods, and nearly all of them leave the client. Before, the bounded DROP_OLDEST
 * command channel in front of the fair queue let the flood push group 2's commands out: 3 of 50 arrived (review 4 of
 * 2026-11-27). With a blackout the queue holds what it can, and group 2 keeps a share of it.
 *
 * What is counted is what the client puts on the wire (the packets are plaintext under the null crypto), not what the
 * server reads: a loaded machine makes the in-memory network's receive buffer drop packets of both groups alike, which says
 * nothing about the sender's fairness.
 *
 * The end of a run is an event, not a time: the flood goes on until it put [FLOOD_AFTER] datagrams on the wire after group
 * 2's last send (group 2's queued datagrams compete with it for that long, a queue and an admission's worth three times
 * over), then the client sends until nothing is buffered. A blackout leaves the client's congestion window full of lost
 * packets, so after it nothing leaves before the next PTO probe, and the probe timeout doubles with every probe lost (RFC
 * 9002 section 6.2.1): after a blackout of a few seconds on a slow machine the next probe can come seconds after the path
 * returned. A fixed wait after the blackout ended before that probe and counted group 2 as starved (CI run 10, apple:
 * "group 2 kept 0 of the 3 it keeps alone"); [negative_aBlackoutEndingJustAfterAProbeLeavesTheOtherGroupItsShare] forces
 * that order.
 */
class DatagramFairnessJvmTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val runA = ByteArray(PAYLOAD) { 'A'.code.toByte() }
    private val runB = ByteArray(PAYLOAD) { 'B'.code.toByte() }

    /** The datagrams of [run] in one packet: runs of [PAYLOAD] bytes of it. */
    private fun count(
        bytes: ByteArray,
        run: ByteArray,
    ): Int {
        var n = 0
        var i = 0
        while (i + PAYLOAD <= bytes.size) {
            if (bytes[i] == run[0] && bytes.copyOfRange(i, i + PAYLOAD).contentEquals(run)) {
                n++
                i += PAYLOAD
            } else {
                i++
            }
        }
        return n
    }

    /** What group 2 put on the wire after the blackout (all of the run without one), and in the blackout. */
    private class Outcome(
        val sentB: Int,
        val darkB: Int,
    )

    /**
     * [blackout]: every packet is lost until group 2's last send; [relightAfterAProbe]: until the first packet the client
     * sends after that (a PTO probe: its congestion window is full of lost packets), so the next probe is a doubled probe
     * timeout away when the path returns.
     */
    private fun run(
        flood: Boolean,
        blackout: Boolean,
        relightAfterAProbe: Boolean = false,
    ): Outcome =
        runBlocking {
            ApiPair.open().use { p ->
                val (c, s) = p.connect()
                val rt = c as ConnectionRuntime
                val sentB = AtomicInteger()
                val darkB = AtomicInteger()
                val sentAAfter = AtomicInteger()
                val dark = AtomicBoolean(blackout)
                val after = AtomicBoolean(false) // group 2 sent its last datagram (and the blackout, if any, ended)
                val probe = AtomicReference<CompletableDeferred<Unit>?>(null)
                val floodCarried = CompletableDeferred<Unit>()
                val drained = CompletableDeferred<Unit>()
                val draining = AtomicBoolean(false)
                p.net.lose = { _, to, bytes ->
                    val toServer = to.port == SERVER_PORT
                    if (dark.get()) {
                        if (toServer) {
                            darkB.addAndGet(count(bytes, runB))
                            probe.getAndSet(null)?.complete(Unit)
                        }
                        true
                    } else {
                        if (toServer) {
                            sentB.addAndGet(count(bytes, runB))
                            if (after.get() && sentAAfter.addAndGet(count(bytes, runA)) >= FLOOD_AFTER) floodCarried.complete(Unit)
                        }
                        // released as a packet is built, before it is sent: this packet carries the last one
                        if (draining.get() && rt.datagramsQueuedForTest == 0) drained.complete(Unit)
                        false
                    }
                }
                val stop = AtomicBoolean(false)
                val floodJob =
                    if (flood) {
                        launch(Dispatchers.Default) {
                            while (!stop.get()) c.trySendDatagram(runA, DatagramPolicy.DropOldest, StreamPriority.Default, 1L)
                        }
                    } else {
                        null
                    }
                repeat(50) {
                    c.trySendDatagram(runB, DatagramPolicy.DropOldest, StreamPriority.Default, 2L)
                    delay(20) // a paced sender against a flood: the real loop and the real clock are what is tested
                }
                // the flood never suspends: a timeout must stop it too, or runBlocking waits for it past the guard
                try {
                    withTimeout(WITHIN) {
                        if (relightAfterAProbe) {
                            val next = CompletableDeferred<Unit>()
                            probe.set(next)
                            next.await()
                        }
                        after.set(true)
                        dark.set(false)
                        if (floodJob != null) floodCarried.await()
                        stop.set(true)
                        floodJob?.join()
                        draining.set(true)
                        if (rt.datagramsQueuedForTest == 0) drained.complete(Unit) // the last packet left before draining was set
                        drained.await()
                        // the loop finished the flush that built the last packet, so its send passed the hook
                        withContext(rt.loopDispatcherForTest) { }
                    }
                } finally {
                    stop.set(true)
                }
                c.close()
                s.close()
                Outcome(sentB.get(), darkB.get())
            }
        }

    @Test fun pacedSenderAlone() = assertEquals(50, run(flood = false, blackout = false).sentB)

    @Test fun negative_aFloodDoesNotTakeAPacedSendersDatagrams() {
        val got = run(flood = true, blackout = false).sentB
        assertTrue(got >= 48, "group 2 put $got of 50 on the wire against the flood")
    }

    @Test fun negative_aFloodDuringABlackoutLeavesTheOtherGroupItsShare() = assertShare(relightAfterAProbe = false)

    /**
     * The order of CI run 10: the path returns just after a PTO probe went into the blackout, so the client sends nothing
     * for a doubled probe timeout. Group 2's queued datagrams wait for it with the flood's and then leave.
     */
    @Test fun negative_aBlackoutEndingJustAfterAProbeLeavesTheOtherGroupItsShare() = assertShare(relightAfterAProbe = true)

    private fun assertShare(relightAfterAProbe: Boolean) {
        val alone = run(flood = false, blackout = true, relightAfterAProbe = relightAfterAProbe)
        val shared = run(flood = true, blackout = true, relightAfterAProbe = relightAfterAProbe)
        val what =
            "group 2 kept ${shared.sentB} (${shared.darkB} sent into the blackout) of the ${alone.sentB} it keeps alone " +
                "(${alone.darkB} sent into the blackout)"
        println(what) // in the report's stdout, for a run that passes too
        // the queue is full of the flood's datagrams when the path returns: group 2 keeps some of its own among them
        assertTrue(shared.sentB >= maxOf(1, alone.sentB / 3), what)
    }

    private companion object {
        const val PAYLOAD = 200
        const val SERVER_PORT = 2222

        /** The flood's datagrams on the wire after group 2's last send: three times a full queue and admission (32 + 32). */
        const val FLOOD_AFTER = 3 * 64

        /** A bound on a hang only: a probe after a blackout of a few seconds comes within a few seconds more. */
        val WITHIN = 60.seconds
    }
}
