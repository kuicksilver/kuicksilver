// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.ktor.utils.io.InternalAPI::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.readAvailable
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.Http2Settings
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlinx.io.IOException
import java.util.concurrent.atomic.AtomicInteger
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * Every byte of 32 requests and responses at once on real threads, while others of them are reset or given up in the
 * middle: a piece of a body moves from its source into a DATA frame and from the frame to its reader without a copy of its
 * own, so an array used twice would show here as a byte of another place or stream.
 */
class H2ContentUnderCancelTest {
    /** The content of stream [seed]: bytes that tell the stream and the place. */
    private fun at(
        seed: Int,
        i: Long,
    ): Byte = ((i * 2_654_435_761L + seed * 40_503L) ushr 13).toByte()

    /** Responses and requests read to their end. */
    private val checked = AtomicInteger()
    private val received = AtomicInteger()

    /** Writes [size] bytes of [seed] in chunks and flushes of random sizes; gives up after [until] of them. */
    private suspend fun ByteWriteChannel.fillWith(
        seed: Int,
        size: Int,
        until: Int,
        random: Random,
    ) {
        var i = 0
        while (i < minOf(size, until)) {
            val n = minOf(if (random.nextInt(4) == 0) random.nextInt(1, 40_000) else random.nextInt(1, 3_000), size - i)
            val from = i
            writeBuffer.write(ByteArray(n) { at(seed, from + it.toLong()) })
            i += n
            if (random.nextInt(3) == 0) flush()
        }
        if (i < size) cancel(IOException("the source gave up")) else flushAndClose()
    }

    /** Reads this body of [seed], every byte checked, up to [until] bytes; returns how many came before its end. */
    private suspend fun ByteReadChannel.check(
        seed: Int,
        until: Int,
        random: Random,
    ): Int {
        val buf = ByteArray(random.nextInt(1, 20_000))
        var i = 0L
        while (i < until) {
            val n = readAvailable(buf, 0, buf.size)
            if (n < 0) return i.toInt()
            for (k in 0 until n) if (buf[k] != at(seed, i + k)) throw AssertionError("stream $seed: a wrong byte at ${i + k}")
            i += n
        }
        cancel(IOException("the reader gave up"))
        return i.toInt()
    }

    @Test fun everyByteArrivesInItsPlace() {
        repeat(ROUNDS) { round -> runBlocking { withTimeout(120.seconds) { round(round) } } }
        assertTrue(checked.get() >= ROUNDS * STREAMS / 4, "only ${checked.get()} responses were read to their end")
        assertTrue(received.get() >= ROUNDS * STREAMS / 4, "only ${received.get()} requests were read to their end")
    }

    private suspend fun round(round: Int) {
        val toServer = ByteChannel()
        val toClient = ByteChannel()
        val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
        try {
            val close = {
                toServer.close()
                toClient.close()
            }
            val server = H2ServerConnection.start(toServer, toClient, Http2Settings.Default, scope, close)
            val client = H2ClientConnection.start(toClient, toServer, Http2Settings.Default, scope, Duration.INFINITE, close)
            client.rt.prefaceReceived.await() // the server's stream limit is known
            val wrong = java.util.concurrent.ConcurrentLinkedQueue<Throwable>()
            scope.launch { for (r in server.requests) scope.launch { serve(r, wrong) } }
            (0 until STREAMS).map { k -> scope.async { call(client, round * STREAMS + k, wrong) } }.awaitAll()
            wrong.peek()?.let { throw AssertionError("round $round: ${it.message}", it) }
        } finally {
            scope.cancel()
        }
    }

    /** Answers with content of its own while it checks the request's; some responses are given up or reset part way. */
    private suspend fun serve(
        r: H2ServerStream,
        wrong: MutableCollection<Throwable>,
    ) {
        val seed = r.path.removePrefix("/").toInt()
        val random = Random(-seed)
        try {
            coroutineScope {
                launch {
                    runCatching {
                        val until = stopAt(seed, 1)
                        val n = r.body.check(seed, until, random)
                        if (until == Int.MAX_VALUE) {
                            assertEquals(SIZE, n, "the request of stream $seed ended in order")
                            received.incrementAndGet()
                        }
                    }.onFailure { if (it is AssertionError) wrong += it }
                }
                r.respond(200)
                val source = ByteChannel()
                launch { runCatching { source.fillWith(-seed, SIZE, stopAt(seed, 2), Random(seed + 7)) } }
                if (seed % 16 == 5) {
                    r.sendBody(source, end = false, stallMillis = null) { error("stall") }
                    r.reset(Http2ErrorCode.INTERNAL_ERROR)
                } else {
                    r.sendBody(source, stallMillis = null) { error("stall") }
                }
            }
        } catch (_: Exception) {
            // a stream that was reset, or the source that gave up
        } finally {
            r.release()
        }
    }

    private suspend fun call(
        client: H2ClientConnection,
        seed: Int,
        wrong: MutableCollection<Throwable>,
    ) {
        check(client.tryReserve()) { "no stream for $seed" }
        val s = client.open("POST", "https", "example.com", "/$seed", emptyList(), endStream = false)
        val random = Random(seed)
        try {
            coroutineScope {
                val source = ByteChannel()
                launch { runCatching { source.fillWith(seed, SIZE, stopAt(seed, 3), Random(seed + 9)) } }
                val sending = launch { runCatching { s.sendBody(source, stallMillis = null) { error("stall") } } }
                if (seed % 16 == 9) {
                    repeat(random.nextInt(60)) { yield() }
                    sending.cancel()
                }
                s.response()
                val until = stopAt(seed, 4)
                val n = s.body.check(-seed, until, random)
                if (until == Int.MAX_VALUE) {
                    assertEquals(SIZE, n, "stream $seed ended in order")
                    checked.incrementAndGet()
                }
                if (until != Int.MAX_VALUE) sending.cancel()
            }
        } catch (e: AssertionError) {
            wrong += e
        } catch (_: Exception) {
            // reset or given up on either side
        } finally {
            s.release()
        }
    }

    /** Where party [who] of stream [seed] gives up: each in one stream of 16, the others go to the end. */
    private fun stopAt(
        seed: Int,
        who: Int,
    ): Int = if (seed % 16 == who) 1 + (seed * 7_919 % SIZE) else Int.MAX_VALUE

    private companion object {
        const val ROUNDS = 6
        const val STREAMS = 32
        const val SIZE = 300_000
    }
}
