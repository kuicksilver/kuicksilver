// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.ReaderJob
import io.ktor.utils.io.WriterJob
import io.ktor.utils.io.cancel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.io.ConnectionEndedException
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.TlsConnection
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.completeWith
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException
import kotlin.concurrent.Volatile
import kotlin.coroutines.CoroutineContext
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.time.Duration.Companion.seconds

/**
 * What the application's channels of a [TlsSocket] report once the TCP socket under it has ended, in whatever order the
 * end arrives: the transport's failure is the peer's end, a [ConnectionEndedException.LocalClose] is this side's only.
 */
class TlsTransportEndTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** An in-memory socket whose job and whose channels the test ends. */
    private class EndedByTest(
        val memory: MemorySocket = MemorySocket(),
    ) : Socket by memory {
        override val socketContext: CompletableJob = Job()
        override val coroutineContext: CoroutineContext = socketContext + Dispatchers.Default

        @Volatile var output: ByteChannel? = null

        @Volatile var input: ByteChannel? = null

        override fun attachForReading(channel: ByteChannel): WriterJob {
            input = channel
            return memory.attachForReading(channel)
        }

        override fun attachForWriting(channel: ByteChannel): ReaderJob {
            output = channel
            return memory.attachForWriting(channel)
        }
    }

    private fun session(
        raw: EndedByTest = EndedByTest(),
        block: suspend CoroutineScope.(EndedByTest, TlsSocket) -> Unit,
    ) = runBlocking {
        val server = async(Dispatchers.Default) { TlsConnection.server(raw.memory.serverIn, raw.memory.serverOut, serverConfig()) }
        val client = withTimeout(20.seconds) { raw.tls(clientConfig()) }
        try {
            withTimeout(20.seconds) { server.await() }
            block(raw, client)
        } finally {
            client.abort()
            server.await().close()
            raw.memory.close()
        }
    }

    /** The write's failure; it fails at the latest when its channel has no room left. */
    private suspend fun failureOf(output: ByteWriteChannel): Throwable =
        assertNotNull(
            runCatching { withTimeout(20.seconds) { while (true) output.writeFully(CHUNK, 0, CHUNK.size) } }.exceptionOrNull(),
        )

    /** The read's failure. */
    private suspend fun failureOf(input: ByteReadChannel): Throwable =
        assertNotNull(runCatching { withTimeout(20.seconds) { input.readAvailable(ByteArray(1), 0, 1) } }.exceptionOrNull(), "a clean end")

    private fun reset() = IOException("the connection was reset")

    private fun assertLocal(
        expected: Boolean,
        failure: Throwable?,
        what: String,
    ) {
        assertNotNull(failure, "$what failed")
        assertFalse(failure is TimeoutCancellationException, "$what still waits")
        val local = generateSequence(failure) { it.cause }.any { it is ConnectionEndedException.LocalClose }
        assertEquals(expected, local, "$what reports this side's end: $failure")
    }

    /**
     * The TCP socket's job completes normally although its output failed (its loops keep the failure in their channels),
     * before any write of the application's met that failure.
     */
    @Test fun negative_aFailedTransportWhoseJobCompletesIsNoLocalClose() =
        session { raw, client ->
            val pump = client.pump()
            val w = client.openWriteChannel(autoFlush = true)
            val r = client.openReadChannel()
            raw.output!!.cancel(reset())
            raw.socketContext.complete()
            // the socket's end first: a write that met the failed output before it would name that failure itself
            withTimeout(20.seconds) { pump.await().job.join() }
            assertLocal(false, failureOf(w), "the write")
            assertLocal(false, failureOf(r), "the read")
        }

    /**
     * The same for a read channel opened after that end, and as the TCP socket's job ends, before that job's handlers of the
     * TLS socket ran.
     */
    @Test fun negative_aReadChannelOpenedAfterTheOutputFailedIsNoLocalClose() =
        openedAfter({ output }) { client -> mapOf("the read" to failureOf(client.openReadChannel())) }

    /** The transport's input failed, which nothing of the TLS socket met. */
    @Test fun negative_channelsOpenedAfterTheInputFailedAreNoLocalClose() =
        openedAfter({ input }) { client ->
            mapOf(
                "the read" to failureOf(client.openReadChannel()),
                "the write" to failureOf(client.openWriteChannel(autoFlush = true)),
            )
        }

    /** The transport's input failed under both channels: the write names that failure too. */
    @Test fun negative_aWriteAfterTheInputFailedIsNoLocalClose() =
        session { raw, client ->
            val pump = client.pump()
            val w = client.openWriteChannel(autoFlush = true)
            val r = client.openReadChannel()
            raw.input!!.cancel(reset())
            raw.socketContext.complete()
            withTimeout(20.seconds) { pump.await().job.join() } // the socket's end first, as above
            assertLocal(false, failureOf(w), "the write")
            assertLocal(false, failureOf(r), "the read")
        }

    /** [failed] fails, the TCP socket's job completes, and [open]'s channels meet that end: as the job completes, and after. */
    private fun openedAfter(
        failed: EndedByTest.() -> ByteChannel?,
        open: suspend (TlsSocket) -> Map<String, Throwable>,
    ) {
        for (asItEnds in listOf(true, false)) {
            val opened = CompletableDeferred<Map<String, Throwable>>()
            var socket: TlsSocket? = null
            val raw = EndedByTest()
            // registered before the TLS socket's handlers: runs before them
            if (asItEnds) raw.socketContext.invokeOnCompletion { opened.completeWith(runCatching { runBlocking { open(socket!!) } }) }
            session(raw) { _, client ->
                socket = client
                raw.failed()!!.cancel(reset())
                raw.socketContext.complete()
                if (!asItEnds) opened.complete(open(client))
                val failures = withTimeout(20.seconds) { opened.await() }
                val moment = if (asItEnds) "as" else "after"
                for ((what, failure) in failures) assertLocal(false, failure, "$what, $moment the job ended")
            }
        }
    }

    /** The write pump, once the application's channel is attached. */
    private fun TlsSocket.pump(): CompletableDeferred<ReaderJob> =
        CompletableDeferred<ReaderJob>().also { pump -> afterWritePumpStartForTest = { pump.complete(it) } }

    /** The same for a write channel opened after that end. */
    @Test fun negative_aWriteChannelOpenedAfterTheTransportFailedIsNoLocalClose() =
        session { raw, client ->
            raw.output!!.cancel(reset())
            raw.socketContext.complete()
            assertLocal(false, failureOf(client.openWriteChannel(autoFlush = true)), "the write")
        }

    /**
     * A write meets the transport's failure after the TCP socket's job has failed and before that job's handlers of the TLS
     * socket ran: a handler registered before them waits for the write.
     */
    @OptIn(InternalCoroutinesApi::class)
    @Test
    fun negative_aWriteThatFailsAsTheTcpSocketsJobFailsIsNoLocalClose() =
        runBlocking {
            val raw = EndedByTest()
            val writeFailed = Job()
            val reset = IOException("the connection was reset")
            raw.socketContext.invokeOnCompletion(onCancelling = true, invokeImmediately = true, handler = {
                raw.output?.cancel(reset)
                runBlocking { withTimeoutOrNull(20.seconds) { writeFailed.join() } }
            })
            val server = async(Dispatchers.Default) { TlsConnection.server(raw.memory.serverIn, raw.memory.serverOut, serverConfig()) }
            val client = withTimeout(20.seconds) { raw.tls(clientConfig()) }
            try {
                withTimeout(20.seconds) { server.await() }
                val w = client.openWriteChannel(autoFlush = true)
                val write = async(Dispatchers.Default) { failureOf(w).also { writeFailed.complete() } }
                raw.socketContext.completeExceptionally(reset)
                assertLocal(false, write.await(), "the write")
            } finally {
                client.abort()
                server.await().close()
                raw.memory.close()
            }
        }

    /** A TCP socket that ends without a failure of the transport was closed or cancelled on this side. */
    @Test fun aTcpSocketEndedOnThisSideIsALocalClose() {
        for (end in listOf<CompletableJob.() -> Unit>({ complete() }, { cancel() })) {
            session { raw, client ->
                val w = client.openWriteChannel(autoFlush = true)
                raw.socketContext.end()
                assertLocal(true, failureOf(w), "the write")
            }
        }
    }

    private companion object {
        val CHUNK = ByteArray(64 shl 10)
    }
}
