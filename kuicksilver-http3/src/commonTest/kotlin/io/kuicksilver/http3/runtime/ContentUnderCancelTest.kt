// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.ktor.utils.io.InternalAPI::class)

package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.readAvailable
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3ServerRequest
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import io.kuicksilver.testkit.WakesWithNothing
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.io.IOException
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Every byte of 32 requests and responses at once over QUIC, while others of them are given up in the middle: the buffer a
 * body is read through is made when its content comes and used again for the next piece, which must never show in a piece
 * that was handed on.
 */
class ContentUnderCancelTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** The content of stream [seed]: bytes that tell the stream and the place. */
    private fun at(
        seed: Int,
        i: Long,
    ): Byte = ((i * 2_654_435_761L + seed * 40_503L) ushr 13).toByte()

    /** Writes [SIZE] bytes of [seed] in chunks and flushes of random sizes; gives up after [until] of them. */
    private suspend fun ByteWriteChannel.fillWith(
        seed: Int,
        until: Int,
        random: Random,
    ) {
        var i = 0
        while (i < minOf(SIZE, until)) {
            val n = minOf(if (random.nextInt(4) == 0) random.nextInt(1, 40_000) else random.nextInt(1, 3_000), SIZE - i)
            val from = i
            writeBuffer.write(ByteArray(n) { at(seed, from + it.toLong()) })
            i += n
            if (random.nextInt(3) == 0) flush()
        }
        if (i < SIZE) cancel(IOException("the source gave up")) else flushAndClose()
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

    @Test fun everyByteArrivesInItsPlace() =
        h3Test {
            repeat(ROUNDS) { round ->
                H3Pair.open().useScoped { p ->
                    val serving = launch { repeat(STREAMS) { p.server.acceptRequest().let { r -> launch { serve(r) } } } }
                    val whole = (0 until STREAMS).map { k -> async { call(p, round * STREAMS + k) } }.awaitAll().count { it }
                    assertTrue(whole >= STREAMS / 2, "round $round: only $whole bodies were read to their end")
                    serving.cancel()
                }
            }
        }

    /** Only a channel closed for read has ended: a FIN after a wait that brought nothing would cut the body. */
    @Test fun aWaitThatBringsNothingIsNoEnd() =
        h3Test {
            H3Pair.open().useScoped { p ->
                fun source(seed: Int) =
                    WakesWithNothing(
                        listOf(null, ByteArray(3) { at(seed, it.toLong()) }, null, ByteArray(20_000) { at(seed, it + 3L) }, null),
                    )
                launch {
                    val r = p.server.acceptRequest()
                    assertEquals(20_003, r.body.check(1, Int.MAX_VALUE, Random(1)), "the request")
                    val w = r.respond(200)
                    w.output.fillWith(2, Int.MAX_VALUE, Random(2))
                    w.finish()
                }
                val response = p.client.request(http3Request("POST", "server.test", "/") { body = source(1) })
                assertEquals(SIZE, response.body.check(2, Int.MAX_VALUE, Random(3)), "the response")
            }
        }

    private suspend fun serve(r: Http3ServerRequest) {
        val seed = r.path!!.removePrefix("/").toInt()
        try {
            coroutineScope {
                launch {
                    val until = stopAt(seed, 1)
                    val n = ofExchange { r.body.check(seed, until, Random(-seed)) }
                    if (n != null && until == Int.MAX_VALUE) assertEquals(SIZE, n, "the request of stream $seed ended in order")
                }
                val w = r.respond(200)
                w.output.fillWith(-seed, stopAt(seed, 2), Random(seed + 7))
                w.finish()
            }
        } catch (_: Exception) {
            // a stream that was given up on either side
        }
    }

    /** Whether the response came whole; false for a stream that is given up. */
    private suspend fun call(
        p: H3Pair,
        seed: Int,
    ): Boolean {
        val until = stopAt(seed, 4)
        val n =
            ofExchange {
                coroutineScope {
                    val source = ByteChannel()
                    launch { ofExchange { source.fillWith(seed, stopAt(seed, 3), Random(seed + 9)) } }
                    val response = p.client.request(http3Request("POST", "server.test", "/$seed") { body = source })
                    response.body.check(-seed, until, Random(seed)).also { if (it >= until) source.cancel(IOException("no more")) }
                }
            }
        if (n == null || until != Int.MAX_VALUE) return false
        assertEquals(SIZE, n, "stream $seed ended in order")
        return true
    }

    /** [block]'s result, null when the exchange was given up; a wrong byte is an error and goes on. */
    private suspend fun <T> ofExchange(block: suspend () -> T): T? =
        try {
            block()
        } catch (_: Exception) {
            null
        }

    /** Where party [who] of stream [seed] gives up: each in one stream of 16, the others go to the end. */
    private fun stopAt(
        seed: Int,
        who: Int,
    ): Int = if (seed % 16 == who) 1 + (seed * 7_919 % SIZE) else Int.MAX_VALUE

    private companion object {
        const val ROUNDS = 3
        const val STREAMS = 32
        const val SIZE = 150_000
    }
}
