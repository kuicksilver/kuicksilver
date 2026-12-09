// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.availableForRead
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeByte
import io.ktor.utils.io.writeFully
import io.kuicksilver.io.ConnectionEndedException
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import kotlinx.io.IOException
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * How the read side of a TCP socket of this module ends when the connection does not end with the peer's FIN, the same on
 * the JVM, Android and Kotlin/Native: a reset the read itself gets fails a channel opened with [openDeliveringReadChannel]
 * after the bytes received before it; a local [abort] or close fails the read side with an IOException that says so, never
 * a CancellationException (a reading coroutine would take it for its own) and never an end the peer did not send.
 */
class ReadSideFailureTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** The peer sends "hello" and resets the connection; the application reads only once its channel has failed. */
    @Test fun negative_aResetTheReadGetsKeepsTheBytesReceivedBefore() =
        withPair { client, peer ->
            val input = client.openDeliveringReadChannel()
            val output = client.openWriteChannel(autoFlush = true)
            val peerOut = peer.openWriteChannel()
            peerOut.writeFully("hello".encodeToByteArray())
            peerOut.flush()
            within({ "the peer's 5 bytes received (${input.availableForRead} so far)" }, 10.seconds, client, peer) {
                while (input.availableForRead < 5) yield() // received, not taken
            }
            peer.abort()
            // each write after a quiet 2 s brings another reset, as the peer's host answers a segment for a connection it no
            // longer has with one. The failure of 2026-12-05 here was no lost reset but a FIN the peer's abort sent ahead of
            // it (negative_anAbortSendsNoFinAheadOfItsReset): the abort's old order, held open, fails this wait with that
            // run's message field for field (9 bytes written, 8 refused, nothing sent, the read loop ended), since a read
            // side that ended with the FIN has no failure left to take. CI 20's failure kept no message and was most likely
            // the same; a reset at a zero window can be lost on macOS (TlsCloseNotifyRuleTest), and this connection has none
            var probes = 0
            var refused = 0
            within({ "the reset failed the read side ($probes bytes written after it, $refused refused)" }, 20.seconds, client, peer) {
                while (withTimeoutOrNull(2.seconds) { awaitFailed(input) } == null) {
                    probes++
                    try {
                        output.writeByte(0)
                    } catch (_: IOException) {
                        refused++
                    }
                }
            }
            val (read, failure) = within({ "the read to the end" }, 10.seconds, client, peer) { input.readToEnd() }
            assertEquals("hello", read, "the bytes received before the reset")
            assertNotNull(failure, "a reset connection read as an orderly end")
            assertFalse(failure is CancellationException, "the read side failed with $failure")
        }

    /**
     * An abort ends the application's write channel before the descriptor closes, and the write loop ends with it: that end
     * must not shut the output down, or a FIN leaves ahead of the reset and the peer reads the cut stream as complete
     * (RFC 9293 section 3.10.5: an abort sends a reset). The hook holds the abort until the peer's write loop has ended, so
     * a FIN that end would send is on the wire before the reset.
     */
    @Test fun negative_anAbortSendsNoFinAheadOfItsReset() =
        withPair { client, peer ->
            val input = client.openDeliveringReadChannel()
            val peerOut = peer.openWriteChannel()
            peerOut.writeFully("hello".encodeToByteArray())
            peerOut.flush()
            within({ "the peer's 5 bytes received (${input.availableForRead} so far)" }, 10.seconds, client, peer) {
                while (input.availableForRead < 5) yield()
            }
            var loopEnded: Boolean? = null
            peer.afterAbortChannelEndForTest {
                runBlocking {
                    loopEnded = withTimeoutOrNull(10.seconds) { while (peer.writeLoopEndedForTest() == false) delay(10) } != null
                    delay(300) // the loop's completion handlers run after it reads as completed
                }
            }
            peer.abort()
            assertEquals(true, loopEnded, "the peer's write loop did not end with its channel within 10 s")
            val (read, failure) = within({ "the read to the end" }, 20.seconds, client, peer) { input.readToEnd() }
            assertEquals("hello", read, "the bytes received before the abort")
            assertNotNull(failure, "an aborted connection read as an orderly end: a FIN left ahead of the reset")
            assertFalse(failure is CancellationException, "the read side failed with $failure")
        }

    @Test fun negative_aLocalAbortFailsADeliveringReadChannelWithAnIOException() =
        localEnd(delivering = true, expected = "The connection was aborted") { it.abort() }

    @Test fun negative_aLocalAbortFailsKtorsReadChannelWithAnIOException() =
        localEnd(delivering = false, expected = "The connection was aborted") { it.abort() }

    @Test fun negative_aLocalCloseFailsTheReadChannelWithAnIOException() =
        localEnd(
            delivering = true,
            expected = "Socket closed",
        ) { it.close() }

    /**
     * A cause the reader set by cancelling its channel itself (a socket timeout) stays the one the channel reports after the
     * socket closes: the close's "Socket closed" does not replace it.
     */
    @Test fun aReadersOwnCancelCauseOutlivesTheClose() =
        withPair { client, _ ->
            val input = client.openDeliveringReadChannel()
            val timeout = IOException("the socket timeout expired")
            input.cancel(timeout)
            client.close()
            client.socketContext.join()
            assertCause(timeout, input.closedCause)
        }

    /** The same over TLS: the application's channel and the session's input keep the reader's cause. */
    @Test fun aReadersOwnCancelCauseOutlivesTheTlsClose() =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            try {
                withTimeout(30.seconds) {
                    val server = bindTcp(selector, "127.0.0.1", 0)
                    val port = (server.localAddress as InetSocketAddress).port
                    val client = async { connectTcp(selector, InetSocketAddress("127.0.0.1", port)).tls(clientConfig()) }
                    val accepted = server.accept().tlsServer(serverConfig())
                    val sock = client.await()
                    val input = sock.openDeliveringReadChannel()
                    val timeout = IOException("the socket timeout expired")
                    val inputTimeout = IOException("the session's input was given up")
                    input.cancel(timeout)
                    sock.tls.input.cancel(inputTimeout)
                    sock.close()
                    sock.socketContext.join()
                    accepted.close()
                    server.close()
                    assertCause(timeout, input.closedCause)
                    assertCause(inputTimeout, sock.tls.input.closedCause)
                }
            } finally {
                selector.close()
            }
        }

    private fun assertCause(
        expected: Throwable,
        actual: Throwable?,
    ) {
        assertTrue(generateSequence(actual) { it.cause }.any { it === expected }, "the channel reports $actual, not $expected")
    }

    /** The client ends its own connection with [end] while its read loop waits for data the peer never sends. */
    private fun localEnd(
        delivering: Boolean,
        expected: String,
        end: (Socket) -> Unit,
    ) = withPair { client, _ ->
        val input = if (delivering) client.openDeliveringReadChannel() else client.openReadChannel()
        end(client)
        val (read, failure) = input.readToEnd()
        assertEquals("", read)
        assertNotNull(failure, "the read side ended as if the peer had closed")
        assertFalse(failure is CancellationException, "the read side failed with $failure")
        val messages = generateSequence(failure) { it.cause }.mapNotNull { it.message }.toList()
        assertTrue(messages.any { expected in it }, "the read side failed with $failure, not \"$expected\"")
        // our own end, by type: a caller tells it from the peer's without the message
        val end = generateSequence(failure) { it.cause }.filterIsInstance<ConnectionEndedException>().firstOrNull()
        assertTrue(end is ConnectionEndedException.LocalClose && expected in end.message.orEmpty(), "the read side failed with $failure")
    }

    /**
     * A connected pair on loopback for [block], bounded as a whole; the sockets and the listener close however it ends
     * (a failed or timed-out block left the listener open before: CI 20's leak sentinel counted it).
     */
    private fun withPair(block: suspend (client: Socket, peer: Socket) -> Unit) =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            try {
                val server = bindTcp(selector, "127.0.0.1", 0)
                try {
                    val port = (server.localAddress as InetSocketAddress).port
                    val client =
                        withTimeoutOrNull(10.seconds) { connectTcp(selector, InetSocketAddress("127.0.0.1", port)) }
                            ?: fail("the connect to the listener on $port: not within 10 s")
                    try {
                        val peer = withTimeoutOrNull(10.seconds) { server.accept() } ?: fail("the accept: not within 10 s")
                        try {
                            withTimeout(60.seconds) { block(client, peer) }
                        } finally {
                            peer.close()
                        }
                    } finally {
                        client.close()
                    }
                } finally {
                    server.close()
                }
            } finally {
                selector.close()
            }
        }

    /** [block] within [bound], or a failure that names the [step] and says where both sockets' close stands. */
    private suspend fun <T : Any> within(
        step: () -> String,
        bound: Duration,
        client: Socket,
        peer: Socket,
        block: suspend () -> T,
    ): T =
        withTimeoutOrNull(bound) { block() }
            ?: fail("${step()}: not within $bound; client ${rawStateForTest(client)}; peer ${rawStateForTest(peer)}")

    /** Waits, without reading, until [input] has failed. */
    private suspend fun awaitFailed(input: ByteReadChannel) {
        while (input.closedCause == null) yield()
    }

    /** What [this] gives up to its end, and the failure it ended with, if any. */
    private suspend fun ByteReadChannel.readToEnd(): Pair<String, Throwable?> {
        val out = StringBuilder()
        val b = ByteArray(64)
        val failure =
            runCatching {
                while (true) {
                    val n = readAvailable(b, 0, b.size)
                    if (n < 0) break
                    out.append(b.decodeToString(0, n))
                }
                closedCause?.let { throw it }
            }.exceptionOrNull()
        return out.toString() to failure
    }
}
