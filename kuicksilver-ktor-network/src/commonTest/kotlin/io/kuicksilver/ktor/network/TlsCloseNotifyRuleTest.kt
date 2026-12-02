// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ClosedByteChannelException
import io.ktor.utils.io.readAvailable
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.TlsException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * RFC 9846 section 6.1: "Each party MUST send a "close_notify" alert before closing its write side of the connection, unless
 * it has already sent some error alert". A TLS socket's close that could not get its close_notify out (the socket's scope
 * cancelled while the close waits behind a peer that does not read, the close's bound passed first) ends the connection with
 * a reset, never a FIN: a FIN after the last records reads as a complete stream to a peer that takes a missing close_notify
 * lightly, and the stream was cut. Before, the close's cleanup closed the raw socket gracefully there: once the peer read on,
 * it got everything queued and a FIN.
 */
class TlsCloseNotifyRuleTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun negative_aCloseCancelledWhileItWaitsForTheWriterResetsTheConnection(): Unit =
        closeWithoutCloseNotify(bound = null, cancelScope = true)

    @Test fun negative_aCloseWhoseBoundPassesBeforeCloseNotifyResetsTheConnection(): Unit =
        closeWithoutCloseNotify(bound = 1.seconds, cancelScope = false)

    /**
     * The client fills the connection while the server does not read, then closes ([bound]): the close waits for the write
     * pump behind the full connection. [cancelScope]: the socket's scope is cancelled there; with a [bound], the server
     * waits for it to pass. Then the server reads to the end of the client's stream, which must be a reset.
     */
    private fun closeWithoutCloseNotify(
        bound: Duration?,
        cancelScope: Boolean,
    ): Unit =
        runBlocking {
            val accepted = CompletableDeferred<TlsSocket>()
            val readOn = CompletableDeferred<Unit>()
            val seen = CompletableDeferred<String>()
            val srv =
                LoopbackServer.start { s ->
                    accepted.complete(s)
                    readOn.await()
                    seen.complete(endOf(s.openReadChannel()))
                }
            val scope = Job()
            try {
                val c = withTimeout(20.seconds) { srv.client(context = scope) }
                try {
                    c.closeTimeout = bound
                    val s = withTimeout(20.seconds) { accepted.await() }
                    val writer = fillUntilStuck(c.openWriteChannel(autoFlush = true)) { kernelBufferBytes(c, s) }
                    c.close()
                    // the close took the application's channel (its writer fails now) and waits for the write pump, which
                    // waits behind the full connection
                    withTimeout(20.seconds) { writer.await() }
                    if (cancelScope) scope.cancel()
                    // with a bound, the server reads only once the close is over (its bound passed): read earlier, the close
                    // would still get its close_notify out in time
                    if (bound != null) withTimeout(bound + 20.seconds) { c.socketContext.join() }
                    readOn.complete(Unit)
                    assertEquals("reset", withTimeout(30.seconds) { seen.await() }, "how the client's stream ended")
                } finally {
                    c.abort()
                }
            } finally {
                readOn.complete(Unit)
                srv.close()
            }
        }

    /** Reads [r] to its end: "close_notify" (a clean end), "reset" (the transport failed), or "fin: <failure>" (a truncation). */
    private suspend fun endOf(r: ByteReadChannel): String {
        val buf = ByteArray(64 shl 10)
        val failure =
            runCatching { while (r.readAvailable(buf, 0, buf.size) >= 0) continue }.exceptionOrNull() ?: r.closedCause
                ?: return "close_notify"
        // a FIN without close_notify is the session's truncation alone; a reset carries the transport's failure under it
        val transport =
            generateSequence(failure) { it.cause }.any {
                it !is TlsException && it !is ClosedByteChannelException && it !is CancellationException
            }
        return if (transport) "reset" else "fin: $failure"
    }
}
