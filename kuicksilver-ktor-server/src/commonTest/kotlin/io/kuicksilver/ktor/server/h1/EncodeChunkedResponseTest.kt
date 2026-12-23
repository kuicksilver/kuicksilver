// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.ktor.utils.io.InternalAPI::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.ktor.server.h1

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.io.Buffer
import kotlinx.io.IOException
import kotlinx.io.readString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The last chunk is the word that the content is whole (RFC 9112 section 8: "A message body that uses the chunked transfer
 * coding is incomplete if the zero-sized chunk that terminates the encoding has not been received"): it follows content that
 * ended, and never content that failed, wherever the encoder is at that moment. In-memory channels, no real time.
 */
class EncodeChunkedResponseTest {
    private val lastChunk = "\r\n0\r\n\r\n"
    private val block = ByteArray(3 * 1024 * 1024) { 'x'.code.toByte() }

    private class Encoded(
        val wire: String,
        val cause: Throwable?,
        val answered: Boolean,
        val encoderOver: Boolean,
    )

    /**
     * What becomes of a response of [blocks] whose content meets [end] while the encoder waits for the client to read. A
     * second block leaves the content's writer waiting too.
     */
    private fun TestScope.encoded(
        blocks: Int = 1,
        end: TestScope.(ByteWriteChannel) -> Unit,
    ): Encoded {
        val response = ByteChannel()
        val output = CountedOutput(response)
        val encoder = encodeChunkedResponse(output)
        val content = encoder.channel
        val writer =
            backgroundScope.launch {
                runCatching {
                    repeat(blocks) {
                        content.writeFully(block)
                        content.flush()
                    }
                }
            }
        runCurrent()
        assertEquals(blocks == 1, writer.isCompleted, "the writer waits with its second block")
        end(content)
        runCurrent()
        assertFalse(encoder.job.isCompleted, "the encoder does not wait for the client")
        val wire = Buffer()
        repeat(100) {
            if (response.closedCause == null) response.readBuffer.transferTo(wire)
            runCurrent()
        }
        assertTrue(writer.isCompleted, "the content's writer is held")
        return Encoded(wire.readString(), response.closedCause, output.whole, encoder.job.isCompleted)
    }

    @Test fun negative_contentThatFailsWhileTheEncoderWaitsForRoomHasNoLastChunk() =
        runTest {
            val failures =
                listOf(
                    IOException("the source broke"),
                    CancellationException("the source was cancelled"),
                    IllegalStateException("the source failed"),
                )
            for (blocks in 1..2) {
                for (failure in failures) {
                    val case = "$blocks blocks, $failure"
                    val got = encoded(blocks) { it.cancel(failure) }
                    assertFalse(got.wire.endsWith(lastChunk), "$case: the last chunk went out")
                    assertNotNull(got.cause, "$case: the response is not cut")
                    assertFalse(got.answered, "$case: the handler counts as having answered")
                    assertTrue(got.encoderOver, "$case: the encoder is still at work")
                }
            }
        }

    @Test fun contentThatEndsWhileTheEncoderWaitsForRoomIsWhole() =
        runTest {
            // the end waits for the encoder; a failure after it finds the content whole and changes nothing
            for (late in listOf(null, IOException("late"))) {
                val got =
                    encoded { content ->
                        backgroundScope.launch { content.flushAndClose() }
                        runCurrent()
                        if (late != null) content.cancel(late)
                    }
                assertNull(got.cause, "$late")
                assertTrue(got.wire.endsWith(lastChunk), "$late")
                assertEquals(block.size, got.wire.count { it == 'x' }, "$late")
                assertTrue(got.answered, "$late")
                assertTrue(got.encoderOver, "$late")
            }
        }
}
