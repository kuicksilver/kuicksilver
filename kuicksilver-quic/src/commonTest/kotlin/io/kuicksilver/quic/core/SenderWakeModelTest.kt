// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.quic.core

import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.Dgram
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.quicConfig
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * A model of the send side: random writers against stream credit, connection credit, the send buffer, MAX_STREAMS, the congestion window,
 * the pacer, loss and resets at once, in virtual time. A core is polled only when its endpoint would: after a datagram, a
 * due timer, or an application's call. A writer that was refused writes again only after its StreamWritable.
 */
class SenderWakeModelTest {
    private class Writer(
        var left: Int,
    ) {
        var id = -1L
        var asleep = false
        var done = false
        var reset = false
        var got = 0
        var total = left
        var finSeen = false
    }

    private class Flight(
        val at: TimeMark,
        val d: Dgram,
    )

    private var refusals = 0

    private fun run(seed: Int) {
        val r = Random(seed)
        val streamWindow = r.nextInt(1_500, 40_000).toLong()
        val connWindow = r.nextInt(1_500, 60_000).toLong()
        val clientQuic = quicConfig { flowControl { maxSendBuffer = r.nextInt(2_000, 60_000).toLong() } }
        val serverQuic =
            quicConfig {
                flowControl {
                    initialStreamWindow = streamWindow
                    maxStreamWindow = maxOf(streamWindow, r.nextInt(1_500, 80_000).toLong())
                    initialConnectionWindow = connWindow
                    maxConnectionWindow = maxOf(connWindow, r.nextInt(1_500, 120_000).toLong())
                }
                expert { maxUniStreams = r.nextInt(1, 6).toLong() }
            }
        CorePair(CoreFixtures.client(), clientQuic = clientQuic, serverQuic = serverQuic, seed = seed.toLong()).use { p ->
            assertTrue(p.handshake(), "seed $seed: handshake")
            repeat(20) {
                p.step()
                p.advance(5.milliseconds)
            }
            val client = p.client
            val server = p.server!!
            p.clientEvents.removeAll { it !is ConnectionEvent.SessionTicket }
            p.serverEvents.clear()
            var loss = r.nextInt(0, 30)
            val delay = r.nextInt(1, 40).milliseconds
            val toServer = ArrayDeque<Flight>()
            val toClient = ArrayDeque<Flight>()
            while (p.toServer.isNotEmpty()) toServer += Flight(p.now + delay, p.toServer.removeFirst())
            while (p.toClient.isNotEmpty()) toClient += Flight(p.now + delay, p.toClient.removeFirst())
            val writers = List(r.nextInt(2, 9)) { Writer(r.nextInt(1, 60_000)) }
            val scratch = ByteArray(70_000)

            fun events() {
                p.drainEvents(client, p.clientEvents)
                for (e in p.clientEvents) {
                    if (e is ConnectionEvent.StreamWritable) writers.firstOrNull { it.id == e.id }?.asleep = false
                    if (e is ConnectionEvent.Closed) {
                        throw AssertionError(
                            "seed $seed: client closed ${e.reason}: " +
                                writers.joinToString {
                                    "${it.id}:left=${it.left},asleep=${it.asleep},reset=${it.reset},got=${it.got}/${it.total},fin=${it.finSeen}"
                                },
                        )
                    }
                }
                p.clientEvents.removeAll { it !is ConnectionEvent.SessionTicket }
                p.drainEvents(server, p.serverEvents)
                p.serverEvents.clear()
            }

            // an endpoint's flush: once, and again while the batch came back full
            fun flush(core: ConnectionCore) {
                val out = if (core === client) p.toServer else p.toClient
                val from = if (core === client) CoreFixtures.clientAddr else CoreFixtures.serverAddr
                while (true) {
                    val n = p.poll(core, out, from, toServer = core === client)
                    while (out.isNotEmpty()) {
                        val d = out.removeFirst()
                        if (r.nextInt(100) < loss) continue
                        (if (core === client) toServer else toClient) += Flight(p.now + delay, d)
                    }
                    if (n < p.batch.capacity) break
                }
                events()
            }

            fun open() {
                val w = writers.firstOrNull { it.id < 0 } ?: return
                w.id = client.openStream(false).also { flush(client) }
            }

            fun write(w: Writer): Boolean {
                if (w.id < 0 || w.asleep || w.done || w.reset) return false
                val want = minOf(w.left, r.nextInt(1, 20_000))
                val n = client.writeStream(w.id, scratch, 0, want, fin = want == w.left)
                w.left -= n
                if (n < want) {
                    refusals++
                    w.asleep = true
                } else if (w.left == 0) {
                    w.done = true
                }
                return true
            }

            fun read(
                w: Writer,
                max: Int,
            ): Boolean {
                if (w.id < 0 || w.finSeen) return false
                val n =
                    try {
                        server.readStream(w.id, scratch, 0, max)
                    } catch (e: IllegalStateException) {
                        return false // not open there yet
                    }
                if (n > 0) w.got += n
                if (n < 0) w.finSeen = true
                return n != 0
            }

            fun check(where: String) {
                for (w in writers) {
                    if (w.asleep && !w.reset) {
                        val room = client.streamWriteRoom(w.id, register = false)
                        assertTrue(room <= 0, "seed $seed $where: stream ${w.id} sleeps with room for $room bytes, ${w.left} left")
                    }
                }
            }

            fun nextEvent(): TimeMark {
                var t = minOf(client.nextTimeoutOrNever(), server.nextTimeoutOrNever())
                toServer.firstOrNull()?.let { t = minOf(t, it.at) }
                toClient.firstOrNull()?.let { t = minOf(t, it.at) }
                return t
            }

            fun turn() {
                var c = client.nextTimeoutOrNever() <= p.now
                if (c) client.onTimeout(p.now)
                var s = server.nextTimeoutOrNever() <= p.now
                if (s) server.onTimeout(p.now)
                while (toServer.isNotEmpty() && toServer.first().at <= p.now) {
                    p.deliver(server, ArrayDeque(listOf(toServer.removeFirst().d)))
                    s = true
                }
                while (toClient.isNotEmpty() && toClient.first().at <= p.now) {
                    p.deliver(client, ArrayDeque(listOf(toClient.removeFirst().d)))
                    c = true
                }
                events()
                if (c) flush(client)
                if (s) flush(server)
            }

            var resets = 0
            repeat(r.nextInt(20, 200)) {
                when (r.nextInt(10)) {
                    0, 1 -> {
                        open()
                    }

                    2, 3, 4 -> {
                        if (write(writers.random(r))) flush(client)
                    }

                    5, 6 -> {
                        if (read(writers.random(r), r.nextInt(1, 30_000))) flush(server)
                    }

                    7 -> {
                        if (r.nextInt(12) == 0 && resets++ < 2) {
                            val w = writers.random(r)
                            if (w.id >= 0 && !w.reset) {
                                client.resetStream(w.id, 1)
                                w.reset = true
                                flush(client)
                            }
                        }
                    }

                    else -> {
                        val t = nextEvent()
                        if (t != TimeMark.NEVER) p.now = maxOf(p.now, minOf(t, p.now + 200.milliseconds))
                        turn()
                    }
                }
                check("at random")
            }
            // the peer reads all from here on and nothing is lost: everything must end, driven by its own wakes alone
            loss = 0
            val start = p.now
            while (writers.any { !it.finSeen }) {
                var acted = true
                while (acted) {
                    acted = false
                    if (writers.any { it.id < 0 }) open()
                    for (w in writers) {
                        if (write(w)) {
                            acted = true
                            flush(client)
                        }
                        if (read(w, scratch.size)) {
                            acted = true
                            flush(server)
                        }
                    }
                }
                check("at the end")
                if (writers.all { it.finSeen }) break
                val t = nextEvent()
                val state = writers.joinToString { "${it.id}:left=${it.left},asleep=${it.asleep},got=${it.got}/${it.total}" }
                assertTrue(t != TimeMark.NEVER, "seed $seed: nothing will wake either side: $state")
                p.now = maxOf(p.now, t)
                assertTrue(
                    p.now - start < 60.seconds && client.state != ConnectionState.Closed,
                    "seed $seed: stalled ${p.now - start}: $state (timer ${client.earliestDeadlineName()})",
                )
                turn()
            }
            for (w in writers) if (!w.reset) assertTrue(w.got == w.total, "seed $seed: ${w.got} of ${w.total}")
        }
    }

    @Test fun everyRefusedWriterIsWoken() {
        for (seed in 1..SEEDS) run(seed)
        assertTrue(refusals > SEEDS, "the model reaches the refusals: $refusals")
    }

    private companion object {
        const val SEEDS = 100
    }
}
