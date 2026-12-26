// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.native.toByteArray
import io.kuicksilver.quic.CongestionController
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.Cubic
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.recovery.SpaceId
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * The rule of [ConnectionCore.poll] for a caller with a loop of its own: a poll that filled every slot is due again at once,
 * whatever it left behind, and one that did not is not. A small batch used to wait for the peer's next packet after each poll: 2 MB
 * at an RTT of 100 ms took 3 min 35 s with one slot and 0.9 s with 64.
 */
@OptIn(ExperimentalKuicksilverApi::class)
class FullBatchTest {
    private class Arrival(
        val at: TimeMark,
        val bytes: ByteArray,
    )

    /** What a run of [upload] cost. */
    private class Run(
        val elapsed: Duration,
        val polls: Int,
        val datagrams: Int,
    )

    /**
     * [bytes] from the client to the server over 50 ms each way, each end a loop as the documents describe it: it wakes for a datagram or
     * at [ConnectionCore.nextTimeout], runs due timers and polls once. A deadline still due after a poll that sent nothing would
     * make such a loop spin: it fails.
     */
    private fun upload(
        capacity: Int,
        bytes: Int,
        cc: () -> CongestionController,
    ): Run {
        val oneWay = 50.milliseconds
        val p = CorePair(clientQuic = CoreFixtures.wide { congestionController = cc }, serverQuic = CoreFixtures.wideWindows)
        val batch = PacketBatch(capacity)
        try {
            assertTrue(p.handshake())
            assertTrue(p.runUntil(tick = oneWay) { p.client.state == ConnectionState.Confirmed })
            p.runUntil(2.seconds, tick = oneWay) { false }
            val ends = listOf(p.client, p.server!!)
            val inbound = List(2) { ArrayDeque<Arrival>() }
            val id = p.client.openStream(true)
            assertEquals(bytes, p.client.writeStream(id, ByteArray(bytes), 0, bytes, true))
            val sink = ByteArray(65_536)
            val from = p.now
            var polls = 0
            var datagrams = 0
            var read = 0
            val touched = booleanArrayOf(true, true)
            while (read < bytes) {
                for (i in 0..1) {
                    val core = ends[i]
                    while (inbound[i].firstOrNull()?.let { it.at <= p.now } == true) {
                        val d = inbound[i].removeFirst().bytes
                        val source = if (i == 0) CoreFixtures.serverAddr else CoreFixtures.clientAddr
                        PacketBuffer.of(d).use { core.handleDatagram(it, d.size, source, Ecn.NotEct, p.now) }
                        touched[i] = true
                    }
                    if (core.nextTimeoutOrNever() <= p.now) {
                        core.onTimeout(p.now)
                        touched[i] = true
                    }
                    if (i == 1) {
                        while (true) {
                            val n = core.readStream(id, sink, 0, sink.size)
                            if (n <= 0) break
                            read += n
                        }
                    }
                    if (!touched[i]) continue
                    touched[i] = false
                    batch.clear()
                    val n = core.poll(batch, p.now)
                    polls++
                    datagrams += n
                    for (k in 0 until n) inbound[1 - i] += Arrival(p.now + oneWay, batch.buffer(k).toByteArray(batch.length(k)))
                    if (n == capacity) assertEquals(p.now, core.nextTimeoutOrNever(), "a full batch: poll again now")
                    if (n == 0) assertTrue(core.nextTimeoutOrNever() > p.now, "sent nothing, and asks for another poll at once")
                }
                var next = TimeMark.NEVER
                for (i in 0..1) {
                    next = minOf(next, ends[i].nextTimeoutOrNever(), inbound[i].firstOrNull()?.at ?: TimeMark.NEVER)
                }
                if (next > p.now) p.now = next
                assertTrue(p.now - from < 60.seconds, "capacity $capacity: $read of $bytes bytes after a minute")
            }
            return Run(p.now - from, polls, datagrams)
        } finally {
            batch.close()
            p.close()
        }
    }

    @Test fun aSmallBatchCostsCallsAndNoTime() {
        for (bytes in listOf(12_000, 400_000)) {
            val large = upload(64, bytes) { Cubic() }
            for (capacity in listOf(1, 4, 32)) {
                val r = upload(capacity, bytes) { Cubic() }
                val what = "$bytes bytes, $capacity slots: ${r.elapsed}, 64 slots: ${large.elapsed}"
                println("$what; ${r.polls} polls, ${r.datagrams} datagrams")
                assertTrue(r.elapsed <= large.elapsed + 5.milliseconds, what)
                assertTrue(r.polls <= 3 * r.datagrams + 10, "$capacity slots: ${r.polls} polls for ${r.datagrams} datagrams")
            }
        }
    }

    /** CUBIC with the largest send quantum a controller of the application may ask for: 54 datagrams, more than any batch here. */
    private class LargeQuantum(
        val inner: Cubic = Cubic(),
    ) : CongestionController by inner {
        override val cwnd: Long = 1_000_000

        override fun pacingRate(smoothedRtt: Duration): Long = 30_000_000

        override val sendQuantum: Int = 65_536
    }

    @Test fun aSendQuantumLargerThanTheBatchKeepsItsRate() {
        for (capacity in listOf(1, 4, 32)) {
            // 1 MB of window at 30 MB/s: 400 000 bytes leave in 14 ms and arrive 50 ms later
            val r = upload(capacity, 400_000) { LargeQuantum() }
            assertTrue(r.elapsed < 70.milliseconds, "$capacity slots: ${r.elapsed}")
        }
    }

    private fun withClient(block: (CorePair, ConnectionCore) -> Unit) {
        val p = CorePair()
        try {
            assertTrue(p.handshake())
            assertTrue(p.runUntil { p.client.state == ConnectionState.Confirmed })
            p.runUntil(1.seconds) { false }
            block(p, p.client)
        } finally {
            p.close()
        }
    }

    /** Polls one slot at a time as long as the deadline is now; the datagrams sent. */
    private fun drainOneByOne(
        p: CorePair,
        c: ConnectionCore,
    ): Int {
        val one = PacketBatch(1)
        var sent = 0
        try {
            while (true) {
                one.clear()
                val n = c.poll(one, p.now)
                sent += n
                if (c.nextTimeoutOrNever() > p.now) return sent
                assertEquals(1, n, "a poll that sends nothing asks for no other")
                assertTrue(sent < 100, "no end")
            }
        } finally {
            one.close()
        }
    }

    /** What is left in a full batch needs no stream data: a CRYPTO flight, control frames, probes each go at once, datagram by datagram. */
    @Test fun whateverIsLeftGoesAtOnce() {
        withClient { p, c ->
            c.cryptoStreams.send[3].enqueue(ByteArray(4_000), 0, 4_000, false)
            assertTrue(drainOneByOne(p, c) >= 4, "CRYPTO")
        }
        withClient { p, c ->
            c.probePending[SpaceId.Application.ordinal] = 2
            assertEquals(2, drainOneByOne(p, c), "two PTO probes")
        }
        withClient { p, c ->
            repeat(80) {
                val id = c.openStream(true)
                c.writeStream(id, ByteArray(1), 0, 1, false)
            }
            drainOneByOne(p, c)
            p.runUntil(1.seconds) { false }
            for (i in 0 until 80) {
                c.resetStream(4L * i, (1L shl 61) + i)
                c.stopSending(4L * i, (1L shl 61) + i)
            }
            assertTrue(drainOneByOne(p, c) >= 2, "RESET_STREAM and STOP_SENDING frames of 80 streams")
        }
    }

    @Test fun anAcknowledgmentBehindAFullBatchGoesAtOnce() {
        withClient { p, c ->
            val s = p.server!!
            val all = PacketBatch(64)
            try {
                s.writeStream(s.openStream(true), ByteArray(6_000), 0, 6_000, false)
                val n = s.poll(all, p.now)
                for (i in 0 until n) {
                    val d = all.buffer(i).toByteArray(all.length(i))
                    PacketBuffer.of(d).use { c.handleDatagram(it, d.size, CoreFixtures.serverAddr, Ecn.NotEct, p.now) }
                }
                val remote =
                    io.ktor.network.sockets
                        .InetSocketAddress("10.9.9.9", 5000)
                val id = c.addPath(remote, p.now, io.kuicksilver.quic.PathId(9))
                c.probePath(id, p.now)
                assertTrue(drainOneByOne(p, c) >= 2, "the other path's challenge took the slot, the ACK follows at once")
                assertTrue(
                    !c.loss
                        .space(SpaceId.Application)
                        .ack.ackRequired,
                    "acknowledged",
                )
            } finally {
                all.close()
            }
        }
    }

    @Test fun negative_aBatchWithoutSlotsAsksForNoPoll() {
        withClient { p, c ->
            c.writeStream(c.openStream(true), ByteArray(5_000), 0, 5_000, false)
            val none = PacketBatch(0)
            assertEquals(0, c.poll(none, p.now))
            assertTrue(c.nextTimeoutOrNever() > p.now, "nothing can ever be sent in it: no reason to come back at once")
            none.close()
        }
    }
}
