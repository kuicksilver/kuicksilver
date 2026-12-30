// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.asSource
import io.ktor.utils.io.copyTo
import io.ktor.utils.io.exhausted
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readByte
import io.ktor.utils.io.readFully
import io.ktor.utils.io.readLine
import io.ktor.utils.io.readRemaining
import io.ktor.utils.io.toByteArray
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlinx.io.Source
import kotlinx.io.buffered
import kotlinx.io.readByteArray
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * ktor-io's readers over a body whose failure comes between two of the accesses one read makes: a reader asks for the buffer more
 * than once, and what it gets the second time must not pass for the end of the body.
 */
class BodyReadersTest {
    // readRemaining: applications still use it
    @Suppress("DEPRECATION")
    @Test
    fun negative_noReaderTakesACutBodyForAWholeOne() =
        readersOfACutBody(
            mapOf(
                "readAvailable(ByteArray)" to { b ->
                    val piece = ByteArray(16)
                    var n = 0
                    while (true) {
                        val k = b.readAvailable(piece, 0, piece.size)
                        if (k < 0) break
                        n += k
                    }
                    n
                },
                "exhausted" to { b ->
                    var n = 0
                    while (!b.exhausted()) {
                        b.readByte()
                        n++
                    }
                    n
                },
                "readBuffer" to { b -> b.readBuffer().readByteArray().size },
                "readRemaining" to { b -> b.readRemaining().readByteArray().size },
                OF_A_KNOWN_SIZE to { b -> CUT_BODY.also { b.readFully(ByteArray(it)) } },
                "readLine" to { b ->
                    var n = 0
                    while (true) n += (b.readLine() ?: break).length + 1
                    n
                },
                "copyTo" to { b -> b.copyTo(ByteChannel()).toInt() },
                "asSource" to { b ->
                    b
                        .asSource()
                        .buffered()
                        .readByteArray()
                        .size
                },
                "toByteArray" to { b -> b.toByteArray().size },
            ),
        )
}

/** The bytes that came of the body before its failure: ten lines. */
internal const val CUT_BODY = 100

/** The one reader that asks for so many bytes, not for the body's end. */
private const val OF_A_KNOWN_SIZE = "readFully"

/** Every one of [readers], which read the whole body and return its size, against a failure at each of its first accesses. */
internal fun readersOfACutBody(readers: Map<String, suspend (ByteReadChannel) -> Int>) =
    runBlocking {
        val taken = ArrayList<String>()
        for ((name, read) in readers) {
            for (cancelled in listOf(false, true)) {
                for (at in 1..6) {
                    val body = CutBeforeAccess(at, cancelled)
                    val outcome = runCatching { withTimeout(10.seconds) { read(body) } }
                    val how = "$name, cut before access $at, the handler ${if (cancelled) "cancelled" else "not cancelled"}"
                    // a reader of a known size may have had all of it before the failure; one that reads to the end never got there
                    outcome.onSuccess { if (name != OF_A_KNOWN_SIZE || it < CUT_BODY) taken += "$how: $it bytes taken for the whole body" }
                    outcome.onFailure { assertTrue(body.seen, "$how: the reader got $it, and nobody was told before") }
                }
            }
        }
        assertEquals(emptyList(), taken)
    }

/** An engine's view of a body of [CUT_BODY] bytes whose pump fails it before the access number [at], or before a wait for more. */
@OptIn(InternalAPI::class)
private class CutBeforeAccess(
    private val at: Int,
    cancelled: Boolean,
) : ByteReadChannel {
    private val inner =
        BodyChannel().also { b ->
            val lines = ByteArray(CUT_BODY) { if (it % 10 == 9) '\n'.code.toByte() else 'a'.code.toByte() }
            b.put(lines, lines.size)
        }
    private var accesses = 0

    /** The failure was announced, as for the cancellation of the engine's handler. */
    var seen = false
        private set
    private val body =
        BodyReadChannel(
            inner,
            onFailureSeen = {
                seen = true
                cancelled
            },
        )

    private fun access(more: Boolean = false) {
        if (++accesses >= at || more) inner.cancel(IOException("the client reset the request"))
    }

    override val closedCause: Throwable? get() = body.closedCause
    override val isClosedForRead: Boolean get() = body.isClosedForRead
    override val readBuffer: Source get() {
        access()
        return body.readBuffer
    }

    override suspend fun awaitContent(min: Int): Boolean {
        access(more = inner.closedCause == null && !inner.readBuffer.request(min.toLong()))
        return body.awaitContent(min)
    }

    override fun cancel(cause: Throwable?) = body.cancel(cause)
}
