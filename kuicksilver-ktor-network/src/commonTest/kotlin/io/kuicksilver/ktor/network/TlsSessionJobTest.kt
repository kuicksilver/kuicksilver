// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.sockets.Socket
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.TlsConnection
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.job
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException
import kotlin.concurrent.Volatile
import kotlin.coroutines.CoroutineContext
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertNotSame
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The TLS session of a [TlsSocket] outlives the failure of the TCP socket's job, which on Kotlin/Native comes with every
 * failure of the transport: what the session holds is still read then. A cancellation of that job ends the session.
 */
class TlsSessionJobTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** [memory] with a job of its own, whose end leaves the transport under the session as it is. */
    private class OwnJobSocket(
        val memory: MemorySocket = MemorySocket(),
    ) : Socket by memory {
        override val socketContext: CompletableJob = Job()
        override val coroutineContext: CoroutineContext = socketContext + Dispatchers.Default

        /** Runs as this socket is closed, by the test's peer or by an abort of the TLS socket. */
        @Volatile var onClose: () -> Unit = {}

        override fun close() {
            onClose()
            memory.close()
        }
    }

    private fun sessionJob(raw: Socket): Job = TlsSocket.sessionContext(raw, raw.coroutineContext).job

    @Test fun theSessionsJobStandsWhenTheTcpSocketFails() {
        val raw = OwnJobSocket()
        val session = sessionJob(raw)
        assertNotSame<Job>(raw.socketContext, session, "a job of its own")
        raw.socketContext.completeExceptionally(IOException("the connection was reset"))
        assertTrue(raw.socketContext.isCancelled && raw.socketContext.isCompleted, "the TCP socket's job failed, and waits for no session")
        assertTrue(session.isActive, "the session's job")
    }

    /** The same for a socket that failed or ended before the session began. */
    @Test fun theSessionsJobStandsWhenTheTcpSocketHasEndedBefore() {
        val failed = OwnJobSocket().also { it.socketContext.completeExceptionally(IOException("the connection was reset")) }
        assertTrue(sessionJob(failed).isActive, "after a failure")
        val closed = OwnJobSocket().also { it.socketContext.complete() }
        assertTrue(sessionJob(closed).isActive, "after a close")
    }

    @Test fun negative_aCancelledTcpSocketCancelsTheSessionsJob() {
        val raw = OwnJobSocket()
        val session = sessionJob(raw)
        assertTrue(session.isActive, "before the cancellation")
        raw.socketContext.cancel()
        assertTrue(session.isCancelled, "the session's job")
        assertTrue(sessionJob(raw).isCancelled, "the job of a session on a socket cancelled before")
    }

    /** A job the caller chose is the session's parent as it is: its failure and its cancellation both end the session. */
    @Test fun aCallersOwnJobStaysTheSessionsParent() {
        val raw = OwnJobSocket()
        val context = Dispatchers.Default + Job() + CoroutineName("caller")
        assertSame(context, TlsSocket.sessionContext(raw, context))
    }

    /**
     * Through [tls]: the session still runs once the TCP socket's job has failed and all that hangs on that job has ended. The
     * TLS socket then releases it, the TCP socket first: the session is looked at in that close, whenever it comes.
     */
    @Test fun theSessionRunsOnAfterTheTcpSocketFailed() =
        runBlocking {
            val raw = OwnJobSocket()
            val server = async(Dispatchers.Default) { TlsConnection.server(raw.memory.serverIn, raw.memory.serverOut, serverConfig()) }
            val client = withTimeout(20.seconds) { raw.tls(clientConfig()) }
            try {
                withTimeout(20.seconds) { server.await() }
                val endedAtClose = CompletableDeferred<Boolean>()
                raw.onClose = {
                    // a session that is a child of the job would have ended before the job completes
                    val completed = runBlocking { withTimeoutOrNull(20.seconds) { raw.socketContext.join() } } != null
                    endedAtClose.complete(!completed || client.tls.pumpsEnded)
                }
                raw.socketContext.completeExceptionally(IOException("the connection was reset"))
                assertFalse(withTimeout(20.seconds) { endedAtClose.await() }, "the session's pumps")
            } finally {
                client.abort()
                server.await().close()
                raw.memory.close()
            }
        }
}
