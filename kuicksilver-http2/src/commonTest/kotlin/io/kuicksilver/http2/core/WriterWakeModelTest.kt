// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.core

import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.frame.Frame
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.SettingId
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * A model of the send side: random writers against the connection window, the stream windows, SETTINGS that shrink and grow them, turns by
 * priority, short polls, resets and writers that go away. A refused writer writes again only after its WindowAvailable, the
 * socket's writer polls only while wantsWrite, the timer runs only at nextTimeout. The windows are counted here apart from
 * the core, from the frames it wrote.
 */
class WriterWakeModelTest {
    private class Writer(
        val id: Int,
        var left: Int,
        var window: Long,
    ) {
        var asleep = false
        var gone = false
    }

    private var refusals = 0

    private fun run(seed: Int) {
        val r = Random(seed)
        var initial = r.nextInt(0, 70_000).toLong()
        val peer = RawH2Peer(Role.SERVER)
        peer.handshake(FrameEncoder.settings(intArrayOf(SettingId.INITIAL_WINDOW_SIZE), longArrayOf(initial)))
        var conn = 65_535L
        val writers = List(r.nextInt(1, 7)) { Writer(1 + 2 * it, r.nextInt(1, 120_000), initial) }
        for (w in writers) {
            peer.send(peer.headers(w.id))
            peer.core.sendHeaders(w.id, OK, endStream = false)
        }
        val scratch = ByteArray(120_000)

        fun events() {
            for (e in peer.events()) {
                if (e is H2Event.WindowAvailable) writers.first { it.id == e.streamId }.asleep = false
                assertFalse(e is H2Event.Closed, "seed $seed: closed ${peer.goAway()?.debug?.decodeToString()}")
            }
        }

        fun account(frames: List<Frame>) {
            for (f in frames) {
                if (f is Frame.Data) {
                    conn -= f.flowLength
                    writers.first { it.id == f.streamId }.window -= f.flowLength
                }
            }
        }

        fun write(w: Writer): Boolean {
            if (w.gone || w.asleep || w.left == 0) return false
            val n = peer.core.sendData(w.id, scratch, 0, w.left, endStream = true)
            w.left -= n
            if (n == 0) {
                refusals++
                w.asleep = true
            }
            return true
        }

        fun poll(max: Int) {
            if (peer.core.wantsWrite) account(peer.read(max))
            events()
        }

        fun timer(): Boolean {
            val t = peer.core.nextTimeout() ?: return false
            if (t > peer.now + 100 * MS) return false // not a turn's grace
            peer.now = maxOf(peer.now, t)
            peer.core.onTimeout(peer.now)
            events()
            peer.core.assertTimerCanSleep(peer.now)
            return true
        }

        fun settle() {
            var acted = true
            while (acted) {
                acted = false
                events()
                for (w in writers) while (write(w)) acted = true
                events()
                while (peer.core.wantsWrite) {
                    poll(Int.MAX_VALUE)
                    acted = true
                }
                if (!acted) acted = timer()
            }
            for (w in writers) {
                if (w.gone || w.left == 0) continue
                assertTrue(
                    conn <= 0 || w.window <= 0,
                    "seed $seed: stream ${w.id} sleeps with ${w.left} left, windows: connection $conn, stream ${w.window}",
                )
            }
        }

        fun credit(
            w: Writer?,
            n: Int,
        ) {
            if (w == null) {
                conn += n
                peer.send(FrameEncoder.windowUpdate(0, n))
            } else {
                w.window += n
                peer.send(FrameEncoder.windowUpdate(w.id, n))
            }
            events()
        }

        fun settings(v: Long) {
            for (w in writers) w.window += v - initial
            initial = v
            peer.send(FrameEncoder.settings(intArrayOf(SettingId.INITIAL_WINDOW_SIZE), longArrayOf(v)))
            events()
        }

        var changes = 0
        repeat(r.nextInt(10, 150)) {
            val w = writers.random(r)
            when (r.nextInt(14)) {
                0, 1, 2, 3 -> {
                    write(w)
                }

                4, 5 -> {
                    poll(if (r.nextBoolean()) Int.MAX_VALUE else r.nextInt(10, 20_000))
                }

                6 -> {
                    credit(null, r.nextInt(1, 30_000))
                }

                7, 8 -> {
                    if (!w.gone) credit(w, r.nextInt(1, 30_000))
                }

                9 -> {
                    if (changes++ < 6) settings(r.nextInt(0, 70_000).toLong())
                }

                10 -> {
                    if (!w.gone) peer.core.setPriority(w.id, r.nextInt(0, 8), r.nextBoolean())
                }

                11 -> {
                    peer.now += r.nextInt(0, 3_000_000)
                    peer.core.nextTimeout()?.let { if (it <= peer.now) peer.core.onTimeout(peer.now) }
                    events()
                }

                12 -> {
                    if (r.nextInt(8) == 0 && !w.gone && w.left > 0) {
                        w.gone = true
                        if (r.nextBoolean()) {
                            peer.send(FrameEncoder.rstStream(w.id, Http2ErrorCode.CANCEL.code))
                        } else {
                            peer.core.reset(w.id, Http2ErrorCode.INTERNAL_ERROR, peer.now)
                        }
                        events()
                        peer.core.release(w.id)
                    }
                }

                13 -> {
                    if (r.nextInt(4) == 0) settle()
                }
            }
        }
        settle()
        // the peer opens everything: all of it must go out
        settings(1L shl 20)
        for (w in writers) if (!w.gone && w.left > 0) credit(w, 1 shl 20)
        credit(null, 1 shl 24)
        settle()
        for (w in writers) assertTrue(w.gone || w.left == 0, "seed $seed: stream ${w.id} has ${w.left} left")
        peer.core.assertWriterCanSleep()
    }

    @Test fun everyRefusedWriterIsWoken() {
        for (seed in 1..SEEDS) run(seed)
        assertTrue(refusals > SEEDS, "the model reaches the refusals: $refusals")
    }

    private companion object {
        const val SEEDS = 1_000
    }
}
