// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.kuicksilver.io.ConnectionEndedException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/**
 * A close that lands inside an attach (after the loop became the socket's, before the attach looks at the close flag
 * again) still releases the socket: the attach cancels its loop and throws, and the loop's end closes the descriptor.
 * Before, nothing ran at that loop's end: the close had found it running and left, and the attach had not yet asked to
 * be told, so the descriptor and its selector registration stayed open for the life of the process.
 */
class NativeAttachCloseTest {
    @Test fun negative_aCloseInsideAttachForReadingStillClosesTheDescriptor() = closeInsideAttach(abort = false) { it.openReadChannel() }

    @Test fun negative_aCloseInsideAttachForWritingStillClosesTheDescriptor() = closeInsideAttach(abort = false) { it.openWriteChannel() }

    @Test fun negative_anAbortInsideAttachForReadingStillClosesTheDescriptor() = closeInsideAttach(abort = true) { it.openReadChannel() }

    @Test fun negative_anAbortInsideAttachForWritingStillClosesTheDescriptor() = closeInsideAttach(abort = true) { it.openWriteChannel() }

    /** The other direction is attached and idle: the close has a loop to wait for on each side. */
    @Test fun negative_aCloseInsideTheSecondAttachStillClosesTheDescriptor() =
        closeInsideAttach(abort = false, first = { it.openWriteChannel() }) { it.openReadChannel() }

    @Test fun negative_aSecondCloseInsideAttachChangesNothing() = closeInsideAttach(abort = false, closes = 2) { it.openReadChannel() }

    private fun closeInsideAttach(
        abort: Boolean,
        closes: Int = 1,
        first: (Socket) -> Unit = {},
        attach: (Socket) -> Unit,
    ) = runBlocking {
        val selector = SelectorManager(Dispatchers.IO)
        val server = bindTcp(selector, "127.0.0.1", 0)
        try {
            val accepted = async { server.accept() }
            val socket = connectTcp(selector, InetSocketAddress("127.0.0.1", (server.localAddress as InetSocketAddress).port))
            val native = socket as NativeTcpSocket
            val peer = withTimeout(10.seconds) { accepted.await() }
            first(socket)
            var ran = false
            native.inAttachForTest = {
                native.inAttachForTest = null
                ran = true
                repeat(closes) { if (abort) socket.abort() else socket.close() }
                // the close's coroutine runs on another thread: it has seen the loop once it cancelled it (the read
                // loop), which is the moment it leaves; the wait is bounded, a write loop is never cancelled by a close
                val start = TimeSource.Monotonic.markNow()
                while (!native.readLoopCancelledForTest && start.elapsedNow() < 2.seconds) {
                    // spins: no coroutine here to suspend
                }
            }
            assertFailsWith<ConnectionEndedException.LocalClose> { attach(socket) }
            assertTrue(ran, "the attach never reached its second look at the close flag")
            // the socket's job completes once both loops ended and the descriptor went to the selector to be closed
            withTimeout(10.seconds) { socket.socketContext.join() }
            assertTrue(native.readLoopEnded && native.writeLoopEnded, native.stateForTest())
            peer.close()
        } finally {
            server.close()
            selector.close()
        }
    }
}
