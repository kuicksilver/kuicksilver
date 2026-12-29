// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/** How a call that was not cancelled ends its stream: which end that is, and over HTTP/2 against a server written by hand. */
class OrderlyEndTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun onlyACancellationAtTheEndOfTheCausesIsTheCallers() {
        assertFalse(cancelledByCaller(null))
        assertFalse(cancelledByCaller(IOException("refused")))
        assertFalse(cancelledByCaller(CancellationException("the parent failed", IOException("refused"))))
        assertTrue(cancelledByCaller(CancellationException("left")))
        assertTrue(cancelledByCaller(CancellationException("the parent was cancelled", CancellationException("left"))))
    }

    private fun frame(
        type: Int,
        flags: Int,
        stream: Int,
        vararg payload: Byte,
    ): ByteArray = byteArrayOf(0, 0, payload.size.toByte(), type.toByte(), flags.toByte(), 0, 0, 0, stream.toByte()) + payload

    /** The client's frames on [this] until one of [type]: each as (type, flags, stream). */
    private suspend fun ByteReadChannel.framesUntil(type: Int): List<Triple<Int, Int, Int>> {
        val seen = ArrayList<Triple<Int, Int, Int>>()
        while (true) {
            val h = readByteArray(9).map { it.toInt() and 0xff }
            readByteArray((h[0] shl 16) or (h[1] shl 8) or h[2])
            seen += Triple(h[3], h[4], (h[5] shl 24) or (h[6] shl 16) or (h[7] shl 8) or h[8])
            if (h[3] == type) return seen
        }
    }

    /**
     * A POST answered with a 204 whose END_STREAM the server keeps for a frame of its own; [after] is the server, once the call
     * is over, with what it reads the client's frames from.
     */
    private suspend fun answeredWithoutEnd(
        engine: KuicksilverEngineConfig.() -> Unit = {},
        next: Boolean = false,
        after: suspend (ByteReadChannel, ByteWriteChannel) -> Unit,
    ) {
        val over = CompletableDeferred<Unit>()
        val served = CompletableDeferred<Unit>()
        tlsWithSilentUdp(listOf("h2"), silentUdp = false, handler = { _, _, input, output ->
            try {
                input.readByteArray(24) // the client preface
                output.writeFully(frame(SETTINGS, 0, 0))
                output.flush()
                input.framesUntil(DATA)
                output.writeFully(frame(HEADERS, END_HEADERS, 1, STATUS_204))
                output.flush()
                over.await()
                after(input, output)
                served.complete(Unit)
            } catch (e: Throwable) {
                served.completeExceptionally(e)
            }
        }) { port ->
            testClient(engine = engine).use { c ->
                assertEquals(HttpStatusCode.NoContent, c.post("https://127.0.0.1:$port/") { setBody("upload") }.status)
                over.complete(Unit)
                if (next) assertEquals("ok", c.get("https://127.0.0.1:$port/").bodyAsText())
                withTimeout(30.seconds) { served.await() }
            }
        }
    }

    /** The stream ends in order: no RST_STREAM comes, before the server's END_STREAM or after it. */
    @Test fun negative_h2A204WhoseEndComesInALaterFrameIsNotReset() =
        h3Test {
            answeredWithoutEnd(next = true) { input, output ->
                val before = input.framesUntil(HEADERS) // the next request's, on the same connection
                assertEquals(emptyList(), before.filter { it.first == RST_STREAM })
                output.writeFully(frame(DATA, END_STREAM, 1))
                output.writeFully(frame(HEADERS, END_HEADERS, 3, STATUS_200))
                output.writeFully(frame(DATA, END_STREAM, 3, *"ok".encodeToByteArray()))
                output.writeFully(frame(PING, 0, 0, *ByteArray(8)))
                output.flush()
                val rest = input.framesUntil(PING)
                assertEquals(emptyList(), rest.filter { it.first == RST_STREAM })
            }
        }

    /** The wait is bounded, by no less than three seconds: a server that never ends the stream gets RST_STREAM then. */
    @Test fun h2AStreamTheServerNeverEndsIsResetAtTheBound() =
        h3Test {
            answeredWithoutEnd(engine = { pool { idleTimeout = 50.milliseconds } }) { input, _ ->
                val from = TimeSource.Monotonic.markNow()
                val frames = withTimeout(20.seconds) { input.framesUntil(RST_STREAM) }
                assertEquals(1, frames.last().third)
                // the call ended a moment before the server learned of it
                assertTrue(from.elapsedNow() > 2.seconds, "reset after ${from.elapsedNow()}")
            }
        }

    private companion object {
        const val DATA = 0x0
        const val HEADERS = 0x1
        const val RST_STREAM = 0x3
        const val SETTINGS = 0x4
        const val PING = 0x6
        const val END_STREAM = 0x1
        const val END_HEADERS = 0x4

        // indexed fields of HPACK's static table (RFC 7541 appendix A): ":status: 200" and ":status: 204"
        const val STATUS_200 = 0x88.toByte()
        const val STATUS_204 = 0x89.toByte()
    }
}
