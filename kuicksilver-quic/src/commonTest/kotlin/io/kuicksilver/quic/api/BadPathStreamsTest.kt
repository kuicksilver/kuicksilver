// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.testkit.SeededPath
import io.kuicksilver.testkit.SourcedBytes
import io.kuicksilver.testkit.forEachSeed
import io.kuicksilver.testkit.mix
import io.kuicksilver.testkit.readFrom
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
import kotlin.test.assertTrue

/**
 * Two connections of one endpoint pair with streams of both kinds and both sides at once, under small windows, on a network
 * that loses, doubles and reorders datagrams (RFC 9000 section 2.2: a stream is an ordered byte stream): every stream ends with
 * exactly the bytes written to it, and one its writer resets on the way with a true beginning of them.
 */
class BadPathStreamsTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val small =
        quicConfig {
            flowControl {
                initialStreamWindow = 9_000
                maxStreamWindow = 20_000
                initialConnectionWindow = 25_000
                maxConnectionWindow = 60_000
            }
        }

    /** What one side writes on a stream: its bytes, how many, and after how many it resets the stream instead of ending it. */
    private class Plan(
        seed: Long,
        connection: Int,
        id: Long,
        fromClient: Boolean,
    ) {
        val bytes = SourcedBytes(connection, id * 2 + if (fromClient) 0 else 1)
        val random = Random(mix(seed) + connection * 1000 + bytes.stream)
        val size = random.nextLong(1, 40_000)
        val resetAt = if (random.nextInt(4) == 0) random.nextLong(0, size) else null
    }

    private class Run(
        val seed: Long,
    ) {
        var ended = 0
        var cut = 0

        suspend fun write(
            plan: Plan,
            stream: QuicStream,
            out: ByteWriteChannel,
        ) {
            plan.bytes.writeTo(out, plan.resetAt ?: plan.size, plan.random)
            if (plan.resetAt == null) out.flushAndClose() else stream.reset(5)
        }

        suspend fun read(
            plan: Plan,
            input: ByteReadChannel,
        ) {
            val check = plan.bytes.check()
            val failure = check.readFrom(input)
            if (plan.resetAt == null) {
                failure?.let { throw it }
                check.whole(plan.size)
                ended++
            } else {
                assertIs<QuicException.StreamError.Reset>(failure, "${plan.bytes} was reset")
                assertTrue(check.received <= plan.resetAt, "${check.received} of ${plan.resetAt}")
                cut++
            }
        }

        /** The side [fromClient] says of connection [n]: opens [STREAMS] streams of each kind and answers those of the peer. */
        fun CoroutineScope.side(
            n: Int,
            c: QuicConnection,
            fromClient: Boolean,
        ) {
            fun both(st: QuicStream) {
                launch { write(Plan(seed, n, st.id, fromClient), st, st.output) }
                launch { read(Plan(seed, n, st.id, !fromClient), st.input) }
            }
            launch {
                repeat(STREAMS) {
                    both(c.openBidi())
                    val uni = c.openUni()
                    launch { write(Plan(seed, n, uni.id, fromClient), uni, uni.output) }
                }
            }
            launch {
                repeat(2 * STREAMS) {
                    val st = c.acceptStream()
                    if (st.id and 2L == 0L) both(st) else launch { read(Plan(seed, n, st.id, !fromClient), st.input) }
                }
            }
        }
    }

    @Test fun everyStreamGetsItsOwnBytes() =
        forEachSeed(SEEDS) { seed ->
            virtualTest {
                ApiPair.open(serverQuic = small).use { p ->
                    val path = SeededPath(this, seed)
                    p.net.path = path
                    val run = Run(seed)
                    val pairs = List(CONNECTIONS) { p.connect(small) }
                    coroutineScope {
                        for ((n, pair) in pairs.withIndex()) {
                            with(run) {
                                side(n, pair.first, fromClient = true)
                                side(n, pair.second, fromClient = false)
                            }
                        }
                    }
                    assertEquals(CONNECTIONS * STREAMS * 6, run.ended + run.cut)
                    assertTrue(run.ended > 0 && run.cut > 0, "${run.ended} ended, ${run.cut} cut")
                    assertTrue(path.lost > 0 && path.overtaken > 0, "the path lost ${path.lost} and reordered ${path.overtaken}")
                }
            }
        }

    private companion object {
        const val SEEDS = 20
        const val CONNECTIONS = 2

        /** Of each kind and side. */
        const val STREAMS = 3
    }
}
