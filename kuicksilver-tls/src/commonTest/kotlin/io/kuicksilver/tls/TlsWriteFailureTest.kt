// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.tls

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.writeFully
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertFails
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * What a failure of the transport, or of the application's output, does to an established connection: whatever its type,
 * also a [CancellationException] that is not the connection's own (the transport's owner was cancelled), it fails
 * [TlsConnection.input] and [TlsConnection.output].
 */
class TlsWriteFailureTest {
    private val caches = TestCaches()

    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @AfterTest fun closeCaches() = caches.close()

    private fun withPair(
        pair: ChannelPair = ChannelPair(),
        block: suspend CoroutineScope.(TlsConnection, TlsConnection) -> Unit,
    ): Unit =
        runBlocking {
            val (cd, sd) = connect(TcpFixtures.client(), TcpFixtures.server(), pair, caches.new())
            val c = withTimeout(20.seconds) { cd.await() }
            val s = withTimeout(20.seconds) { sd.await() }
            try {
                // the server's tickets are behind us: from here on the client's drainer is asked only by what a test sends
                s.output.writeFully(byteArrayOf(1))
                s.output.flush()
                withTimeout(10.seconds) { c.input.readExactly(1) }
                block(c, s)
            } finally {
                c.close()
                s.close()
            }
        }

    /** [block] fails, and not for want of an answer: the [TlsException] behind its failure. */
    private suspend fun tlsFailureOf(block: suspend () -> Unit): TlsException {
        val e = assertFails { withTimeout(10.seconds) { block() } }
        assertTrue(e !is TimeoutCancellationException, "nothing failed the channel: $e")
        assertTrue(e !is CancellationException, "a caller nobody cancelled got a cancellation: $e")
        return assertIs(generateSequence(e) { it.cause }.firstOrNull { it is TlsException }, "no TlsException behind $e")
    }

    private fun Throwable.hasCause(marker: Throwable) = generateSequence(this) { it.cause }.any { it.message == marker.message }

    private val ownerCancelled = CancellationException("the transport's owner was cancelled (marker)")

    // ---- a cancellation that is not the connection's own ----

    /** The writer pump meets it: a writer of a long body gets the failure instead of waiting on a full buffer for good. */
    @Test fun negative_aCancelledTransportOutputFailsTheOutput() {
        val pair = ChannelPair()
        withPair(pair) { c, _ ->
            pair.clientOut.cancel(ownerCancelled)
            val e =
                tlsFailureOf {
                    repeat(5) {
                        c.output.writeFully(ByteArray(1 shl 20))
                        c.output.flush()
                    }
                }
            assertTrue(e.hasCause(ownerCancelled), "the cause chain of $e")
            tlsFailureOf { c.input.awaitContent() }
        }
    }

    /** The drainer pump meets it first (the server's KeyUpdate asks for a drain while the application is silent). */
    @Test fun negative_aCancelledTransportOutputMetByTheDrainerFailsBothChannels() {
        val pair = ChannelPair()
        withPair(pair) { c, s ->
            pair.clientOut.cancel(ownerCancelled)
            s.keyUpdate(requestPeer = true)
            s.output.writeFully(ByteArray(8) { it.toByte() })
            s.output.flush()
            withTimeout(10.seconds) { while (!c.output.isClosedForWrite) yield() }
            tlsFailureOf { c.input.awaitContent() }
        }
    }

    /** The reader pump meets it: the input fails as at any other end, never with a cancellation its reader did not have. */
    @Test fun negative_aCancelledTransportInputFailsTheInputWithATlsException() {
        val pair = ChannelPair()
        withPair(pair) { c, _ ->
            val waiting = async(start = CoroutineStart.UNDISPATCHED) { runCatching { c.input.awaitContent() } }
            pair.clientIn.cancel(ownerCancelled)
            withTimeout(10.seconds) { waiting.await() }
            tlsFailureOf { c.input.awaitContent() }
        }
    }

    /** The application cuts its own stream as [TlsConnection.output] says, with a plain cancellation: the connection fails. */
    @Test fun negative_anOutputCancelledWithACancellationFailsTheConnection() =
        withPair { c, _ ->
            c.output.cancel(CancellationException("the stream was cut", CancellationException("job")))
            tlsFailureOf { c.input.awaitContent() }
        }

    /** The same during the handshake: a [TlsException], not a cancellation the caller did not have. */
    @Test fun negative_aTransportCancelledDuringTheHandshakeIsATlsFailure(): Unit =
        runBlocking {
            for (role in TlsRole.entries) {
                for (writeSide in listOf(false, true)) {
                    val transportIn = ByteChannel(autoFlush = true)
                    val transportOut = ByteChannel(autoFlush = true)
                    if (writeSide) transportOut.cancel(ownerCancelled)
                    val handshake =
                        async(start = CoroutineStart.UNDISPATCHED) {
                            runCatching {
                                if (role == TlsRole.Client) {
                                    TlsConnection.client(transportIn, transportOut, TcpFixtures.client())
                                } else {
                                    TlsConnection.server(transportIn, transportOut, TcpFixtures.server())
                                }
                            }
                        }
                    // the client's ClientHello is out, or the server waits for it: the read is under way
                    transportIn.cancel(ownerCancelled)
                    val e = withTimeout(10.seconds) { handshake.await() }.exceptionOrNull()
                    assertIs<TlsException>(e, "$role, write side $writeSide")
                }
            }
        }

    /**
     * One job is the parent of the transport and of the connection, and its cancellation reaches the transport first, as a
     * socket's coroutines: that is the connection's own cancellation, and the channels fail with it.
     */
    @Test fun aCancelledCommonParentStaysACancellation(): Unit =
        runBlocking {
            repeat(30) { round ->
                val pair = ChannelPair()
                val parent = Job()
                launch(parent + Dispatchers.Unconfined) {
                    try {
                        awaitCancellation()
                    } catch (e: CancellationException) {
                        pair.clientOut.cancel(CancellationException("the socket was cancelled", e))
                        pair.clientIn.cancel(CancellationException("the socket was cancelled", e))
                    }
                }
                val cache = caches.new()
                val cd =
                    async(Dispatchers.Default) {
                        TlsConnection.client(pair.clientIn, pair.clientOut, TcpFixtures.client(), parent, cache)
                    }
                val sd = async(Dispatchers.Default) { TlsConnection.server(pair.serverIn, pair.serverOut, TcpFixtures.server()) }
                val c = withTimeout(20.seconds) { cd.await() }
                val s = withTimeout(20.seconds) { sd.await() }
                try {
                    parent.cancel()
                    withTimeout(10.seconds) { while (c.input.closedCause == null) yield() }
                    assertIs<CancellationException>(c.input.closedCause, "round $round")
                    withTimeout(10.seconds) { while (!c.output.isClosedForWrite) yield() }
                    assertIs<CancellationException>(c.output.closedCause, "round $round")
                } finally {
                    c.close()
                    s.close()
                }
            }
        }
}
