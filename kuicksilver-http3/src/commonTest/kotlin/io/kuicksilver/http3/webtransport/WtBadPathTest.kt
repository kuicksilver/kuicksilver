// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.webtransport

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readByteArray
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.WebTransportBidiStream
import io.kuicksilver.http3.WebTransportException
import io.kuicksilver.http3.WebTransportSendStream
import io.kuicksilver.http3.WebTransportSession
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import io.kuicksilver.testkit.SeededPath
import io.kuicksilver.testkit.SourcedBytes
import io.kuicksilver.testkit.forEachSeed
import io.kuicksilver.testkit.mix
import io.kuicksilver.testkit.readFrom
import io.kuicksilver.testkit.sourceOf
import io.kuicksilver.testkit.virtualTest
import io.kuicksilver.testkit.writeTo
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * WebTransport streams of two sessions of one connection, both ways at once and under a tight data limit, on a network that
 * loses, doubles and reorders datagrams. They are accepted in whatever order they arrive in, and each is told by its bytes:
 * every one that was opened comes once, in its own session, with exactly what was written to it, and one that is reset with a
 * reliable offset (draft-ietf-webtrans-http3-17 section 4.4) with at least the bytes up to it.
 */
class WtBadPathTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** What is written on the stream [number] of [session]: how much, and after how much of it the writer resets the stream. */
    private class Plan(
        seed: Long,
        session: Int,
        number: Long,
    ) {
        val bytes = SourcedBytes(session, number)
        val random = Random(mix(seed) + session * 1000 + number)

        // at least a cell, by which the reader knows the stream
        val size = random.nextLong(SourcedBytes.CELL.toLong(), 20_000)
        val resetAt = if (random.nextInt(4) == 0) random.nextLong(SourcedBytes.CELL.toLong(), size + 1) else null
    }

    private class Run(
        private val seed: Long,
        private val session: Int,
        private val scope: CoroutineScope,
    ) {
        val read = ArrayList<Long>()

        private fun write(
            number: Long,
            to: WebTransportSendStream,
        ) = scope.launch {
            val plan = Plan(seed, session, number)
            plan.bytes.writeTo(to.output, plan.resetAt ?: plan.size, plan.random)
            if (plan.resetAt == null) to.output.flushAndClose() else to.reset(5, plan.resetAt)
        }

        /** Reads a stream that says itself which one it is; [then] gets its number. */
        private fun read(
            input: ByteReadChannel,
            then: (Long) -> Unit = {},
        ) = scope.launch {
            val first = input.readByteArray(SourcedBytes.CELL)
            val source = assertNotNull(sourceOf(first), "the first bytes of a stream are nobody's: ${first.toHexString()}")
            assertEquals(session to 0L, source.connection to source.offset, "a stream of session $session begins with $source")
            then(source.stream)
            val plan = Plan(seed, session, source.stream)
            val check = plan.bytes.check()
            check.accept(first)
            val failure = check.readFrom(input)
            if (plan.resetAt == null) {
                failure?.let { throw it }
                check.whole(plan.size)
            } else {
                assertEquals(5, assertIs<WebTransportException.StreamReset>(failure).code)
                assertEquals(plan.resetAt, check.received, "${plan.bytes}: the bytes before a reset with a reliable offset")
            }
            read += source.stream
        }

        /** One side: opens its streams, whose numbers begin at [from], and takes the peer's; an answer has its question's number + 100. */
        fun side(
            s: WebTransportSession,
            from: Long,
        ) {
            scope.launch {
                for (i in 0 until STREAMS) {
                    write(from + i, s.openUni())
                    val st: WebTransportBidiStream = s.openBidi()
                    write(from + STREAMS + i, st)
                    read(st.input) { assertEquals(from + STREAMS + i + 100, it, "the answer on this stream") }
                }
            }
            scope.launch { repeat(STREAMS) { read(s.acceptUni().input) } }
            scope.launch { repeat(STREAMS) { s.acceptBidi().let { st -> read(st.input) { write(it + 100, st) } } } }
        }
    }

    @Test fun everyStreamGetsItsOwnBytes() =
        forEachSeed(SEEDS) { seed ->
            virtualTest {
                H3Pair.open(wtLimits(data = LIMIT), wtLimits(data = LIMIT)).useScoped { p ->
                    val path = SeededPath(this@virtualTest, seed)
                    val sessions = List(2) { pair(p) }
                    p.quic.net.path = path
                    val runs =
                        coroutineScope {
                            sessions.mapIndexed { n, (client, server) ->
                                Run(seed, n, this).also {
                                    it.side(client, from = 0)
                                    it.side(server, from = 10)
                                }
                            }
                        }
                    val all = (0L until 2 * STREAMS) + (10L until 10 + 2 * STREAMS)
                    val answers = (0L until STREAMS).flatMap { listOf(it + STREAMS + 100, it + STREAMS + 110) }
                    for (r in runs) assertEquals((all + answers).sorted(), r.read.sorted(), "each stream once")
                    assertTrue(path.lost > 0 && path.overtaken > 0, "the path lost ${path.lost} and reordered ${path.overtaken}")
                }
            }
        }

    private companion object {
        const val SEEDS = 20

        /** Of each kind and side. */
        const val STREAMS = 4

        /** The session's data limit: less than a stream's bytes. */
        const val LIMIT = 8_000L
    }
}
