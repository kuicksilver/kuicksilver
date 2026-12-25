// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.ReaderJob
import io.ktor.utils.io.WriterJob
import io.ktor.utils.io.cancel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The same on every platform's socket: once the application stopped reading (it cancelled its read channel), the
 * connection goes on for the output. The peer's bytes are read and dropped, up to [READ_DROP_LIMIT], the peer's end is still
 * seen, and a close or an abort ends it as before.
 */
class ReadLoopEndedEarlyTest {
    private class Stopped(
        val accepted: Socket,
        val client: Socket,
        val clientOut: ByteChannel,
        /** The client's write loop. */
        val sending: ReaderJob,
        /** The accepted socket's read loop, whose channel the application has cancelled. */
        val reading: WriterJob,
        val serverOut: ByteWriteChannel,
    )

    /** Runs [block] on a connection whose server stopped reading, with a response stuck on a full connection if [full]. */
    private fun stopped(
        full: Boolean,
        block: suspend CoroutineScope.(Stopped) -> Unit,
    ) = runBlocking {
        val selector = engineSelector(Dispatchers.IO)
        try {
            withTimeout(30.seconds) {
                val server = bindTcp(selector, "127.0.0.1", 0)
                val client = connectTcp(selector, InetSocketAddress("127.0.0.1", (server.localAddress as InetSocketAddress).port))
                val accepted = server.accept()
                try {
                    val clientOut = ByteChannel()
                    val sending = client.attachForWriting(clientOut)
                    val serverOut = accepted.openWriteChannel()
                    val request = ByteChannel()
                    val reading = accepted.attachForReading(request)
                    if (full) fillUntilStuck(serverOut, fill = 7) { kernelBufferBytes(accepted, client) }.cancelAndJoin()
                    request.cancel(IOException("the application stopped reading the request"))
                    block(Stopped(accepted, client, clientOut, sending, reading, serverOut))
                } finally {
                    client.abort()
                    accepted.abort()
                    server.close()
                }
            }
        } finally {
            selector.close()
        }
    }

    /** Until the read loop has taken [bytes] of the client's, or has ended. */
    private suspend fun CoroutineScope.taken(
        s: Stopped,
        bytes: Long,
    ) {
        val dropped = async { s.accepted.inputDroppedForTest()!!.first { it >= bytes } }
        select {
            dropped.onAwait {}
            s.reading.job.onJoin {}
        }
        dropped.cancel()
    }

    /** What the client reads to the end of the response: the bytes, and the failure that ended it, if one did. */
    private suspend fun readToEnd(client: Socket): Pair<Long, Throwable?> {
        val input = client.openDeliveringReadChannel()
        val b = ByteArray(65536)
        var got = 0L
        val end =
            runCatching {
                while (true) {
                    val n = input.readAvailable(b, 0, b.size)
                    if (n < 0) break
                    got += n
                }
            }.exceptionOrNull()
        return got to end
    }

    @Test fun negative_aClientsBytesAfterTheReadLoopEndedDoNotResetTheResponse() =
        stopped(full = true) { s ->
            s.clientOut.writeFully(ByteArray(1024))
            s.clientOut.flush()
            taken(s, 1024)
            s.clientOut.writeFully(ByteArray(1024))
            s.clientOut.flushAndClose()
            s.sending.job.join()
            s.reading.job.join() // the client's end is read: the close leaves nothing unread
            val before = s.accepted.bytesSent!!
            s.accepted.close()
            val (got, end) = readToEnd(s.client)
            s.accepted.socketContext.join()
            val sent = s.accepted.bytesSent!!
            val more = sent - before
            assertTrue(more >= 512 shl 10, "the server sent $more bytes more once the client read; $got bytes, then $end")
            assertNull(end, "the response ended in order")
            assertEquals(sent, got, "and whole")
        }

    /** The peer's half-close is seen without a close of this side, and the output goes on after it. */
    @Test fun thePeersEndAfterTheStopIsStillSeen() =
        stopped(full = false) { s ->
            s.clientOut.writeFully(ByteArray(1024))
            s.clientOut.flushAndClose()
            s.reading.job.join()
            assertEquals(1024L, s.accepted.inputDroppedForTest()!!.value)
            s.serverOut.writeFully(ByteArray(100_000))
            s.accepted.close()
            assertEquals(100_000L to null, readToEnd(s.client))
        }

    /** Without a close, a peer that never stops sending ends the read loop at the limit; the response still goes out. */
    @Test fun negative_aPeerThatSendsForEverHoldsTheReadLoopToTheLimit() =
        stopped(full = true) { s ->
            val flood = launch(Dispatchers.Default) { runCatching { while (true) s.clientOut.writeFully(ByteArray(16384)) } }
            s.reading.job.join()
            val dropped = s.accepted.inputDroppedForTest()!!.value
            assertTrue(dropped in READ_DROP_LIMIT..READ_DROP_LIMIT + 65536, "dropped $dropped")
            val before = s.accepted.bytesSent!!
            s.accepted.close()
            val (got, end) = readToEnd(s.client)
            s.accepted.socketContext.join()
            val more = s.accepted.bytesSent!! - before
            assertTrue(more >= 512 shl 10, "the server sent $more bytes more once the client read; $got bytes, then $end")
            flood.cancelAndJoin()
        }

    /** The close ends the wait for a silent peer at once: nothing is left to send. */
    @Test fun aCloseAfterTheStopEndsTheReadLoop() =
        stopped(full = false) { s ->
            s.accepted.close()
            s.accepted.socketContext.join()
            assertTrue(s.reading.job.isCompleted)
            assertEquals(0L to null, readToEnd(s.client))
        }

    /** An abort still resets: the client's read fails, no clean end. */
    @Test fun negative_anAbortAfterTheStopIsAReset() =
        stopped(full = true) { s ->
            s.clientOut.writeFully(ByteArray(1024))
            s.clientOut.flush()
            taken(s, 1024)
            assertFalse(s.reading.job.isCompleted, "the read loop goes on after the stop")
            s.accepted.abort()
            s.accepted.socketContext.join()
            assertIs<IOException>(readToEnd(s.client).second)
        }
}
