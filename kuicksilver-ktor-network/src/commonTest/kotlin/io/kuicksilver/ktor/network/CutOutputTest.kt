// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.close
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readFully
import io.ktor.utils.io.writeFully
import io.kuicksilver.io.keptCancellation
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * What the peer of a socket reads at the end. RFC 9112 section 8 takes a body that ends with the connection for complete
 * "unless an error was indicated by the underlying connection", so the connection ends in order (a FIN) only when the
 * application ended its output and all of it went out; output that stopped any other way, a cancellation included, ends the
 * connection with a reset.
 */
class CutOutputTest {
    private fun pair(block: suspend CoroutineScope.(sender: Socket, reader: Socket) -> Unit) =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            val server = bindTcp(selector, "127.0.0.1", 0)
            try {
                withTimeout(30.seconds) {
                    val reader = connectTcp(selector, InetSocketAddress("127.0.0.1", (server.localAddress as InetSocketAddress).port))
                    val sender = server.accept()
                    try {
                        block(sender, reader)
                    } finally {
                        reader.abort()
                        sender.abort()
                    }
                }
            } finally {
                server.close()
                selector.close()
            }
        }

    /** Reads [input] to its end: what ended it, or null for a clean end. */
    private suspend fun endOf(input: ByteReadChannel): Throwable? {
        val b = ByteArray(64 * 1024)
        while (true) {
            val n = runCatching { input.readAvailable(b, 0, b.size) }.getOrElse { return it }
            if (n < 0) return input.closedCause
        }
    }

    /** The sender writes [PART] of a longer body, the reader has read it, and [cut] stops the output. */
    private fun cutBy(cut: suspend (sender: Socket, output: ByteChannel, writeLoop: io.ktor.utils.io.ReaderJob) -> Unit) =
        pair { sender, reader ->
            val input = reader.openReadChannel()
            val output = ByteChannel(autoFlush = true)
            val loop = sender.attachForWriting(output)
            output.writeFully(PART)
            assertContentEquals(PART, ByteArray(PART.size).also { input.readFully(it) })
            cut(sender, output, loop)
            assertNotNull(endOf(input), "the reader took a cut stream for a complete one")
        }

    @Test fun negative_aCancelledWriteLoopEndsWithAReset() = cutBy { _, _, loop -> loop.job.cancel() }

    @Test fun negative_outputCancelledByTheApplicationEndsWithAReset() =
        cutBy { _, output, _ -> output.close(keptCancellation(CancellationException("the handler was cancelled"))) }

    @Test fun negative_aSocketWhoseJobIsCancelledEndsWithAReset() =
        cutBy { sender, _, _ ->
            sender.socketContext.cancel()
            sender.close()
        }

    /** The other order: the close begins, and the cancellation finds it draining. */
    @Test fun negative_aCloseCancelledWhileItDrainsEndsWithAReset() =
        cutTheDrain { sender ->
            sender.setCloseTimeout(null)
            sender.close()
            sender.socketContext.cancel()
        }

    /** The bound on a close's drain drops the rest of the output: the reader must not take what it got for all of it. */
    @Test fun negative_aCloseThatDropsTheRestEndsWithAReset() =
        cutTheDrain { sender ->
            sender.setCloseTimeout(50.milliseconds)
            sender.close()
        }

    /** The connection is full, as its reader reads nothing yet; [end] closes the sender, and only then the reader reads on. */
    private fun cutTheDrain(end: (Socket) -> Unit) =
        pair { sender, reader ->
            val output = sender.openWriteChannel(autoFlush = true)
            val writer = fillUntilStuck(output) { kernelBufferBytes(sender, reader) }
            end(sender)
            writer.await()
            sender.socketContext.join()
            assertNotNull(endOf(reader.openReadChannel()), "the reader took a cut stream for a complete one")
        }

    @Test fun outputTheApplicationEndedIsACleanEndAndTheOtherDirectionGoesOn() =
        pair { sender, reader ->
            val output = sender.openWriteChannel()
            output.writeFully(PART)
            output.flushAndClose()
            val input = reader.openReadChannel()
            assertContentEquals(PART, ByteArray(PART.size).also { input.readFully(it) })
            assertNull(endOf(input), "the end")
            val back = reader.openWriteChannel(autoFlush = true)
            back.writeFully(PART)
            assertContentEquals(PART, ByteArray(PART.size).also { sender.openReadChannel().readFully(it) })
        }

    /** A close sends what was written first, with or without a flush, and then ends in order. */
    @Test fun aCloseWithNothingLeftIsACleanEnd() {
        for (flushed in listOf(true, false)) {
            pair { sender, reader ->
                val output = sender.openWriteChannel()
                output.writeFully(PART)
                if (flushed) output.flush()
                sender.close()
                val input = reader.openReadChannel()
                assertContentEquals(PART, ByteArray(PART.size).also { input.readFully(it) })
                assertNull(endOf(input), "the end of a closed socket's stream")
            }
        }
    }

    /** What comes after the output's end does not take it back. */
    @Test fun aCancellationAfterTheEndKeepsTheCleanEnd() =
        pair { sender, reader ->
            val output = ByteChannel()
            val loop = sender.attachForWriting(output)
            output.writeFully(PART)
            output.flushAndClose()
            loop.job.join()
            sender.socketContext.cancel()
            sender.close()
            val input = reader.openReadChannel()
            assertContentEquals(PART, ByteArray(PART.size).also { input.readFully(it) })
            assertNull(endOf(input), "the end")
        }

    /** A socket nobody wrote to, or that was closed before it was used, ends in order too. */
    @Test fun aSocketWithoutOutputEndsInOrder() =
        pair { sender, reader ->
            sender.close()
            assertEquals(null, endOf(reader.openReadChannel()), "the end")
        }

    private companion object {
        val PART = ByteArray(1000) { it.toByte() }
    }
}
