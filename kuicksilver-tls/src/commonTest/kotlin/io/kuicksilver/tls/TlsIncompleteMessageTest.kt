// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
    io.kuicksilver.annotations.DelicateKuicksilverApi::class,
    kotlinx.coroutines.ExperimentalCoroutinesApi::class,
)

package io.kuicksilver.tls

import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds

/**
 * RFC 9846 section 5.1: "Handshake messages MAY be coalesced into a single TLSPlaintext record or fragmented across several
 * records". While a post-handshake message is incomplete OpenSSL writes nothing: a write waits for the rest of the message,
 * without retrying meanwhile, goes out once it came, and fails with the connection when it cannot come any more. The server is
 * the side under test; the test writes the client's records itself ([Tls13Records]).
 */
class TlsIncompleteMessageTest {
    private val caches = TestCaches()

    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @AfterTest fun closeCaches() = caches.close()

    /** A KeyUpdate (update_not_requested) is 24, a 3-byte length of 1 and one body byte (RFC 9846 sections 4 and 4.7.3). */
    private val keyUpdateHeader = byteArrayOf(24, 0, 0, 1)
    private val keyUpdateBody = byteArrayOf(0)

    private class Side(
        val client: TlsConnection,
        val server: TlsConnection,
        val pair: ChannelPair,
        val records: Tls13Records,
    ) {
        suspend fun send(vararg record: ByteArray) {
            pair.clientOut.writeFully(record.fold(ByteArray(0)) { all, r -> all + r }) // one write: one transport read
            pair.clientOut.flush()
        }
    }

    /** Both sides connected, and the server holds the first record of a KeyUpdate whose second one has not come. */
    private fun withIncompleteMessage(block: suspend CoroutineScope.(Side) -> Unit): Unit =
        runBlocking {
            val log = KeylogSink.inMemory()
            val pair = ChannelPair()
            val client =
                TcpFixtures.client {
                    cipherSuites = CipherSuites(listOf("TLS_AES_128_GCM_SHA256"))
                    keylog = log
                }
            val (cd, sd) = connect(client, TcpFixtures.server(), pair, caches.new())
            val c = withTimeout(20.seconds) { cd.await() }
            val s = withTimeout(20.seconds) { sd.await() }
            try {
                val side = Side(c, s, pair, Tls13Records.of(log, "CLIENT_TRAFFIC_SECRET_0"))
                // the byte is handed over once its pass is done: read here, so the incomplete message behind it was read too
                side.send(
                    side.records.seal(Tls13Records.APPLICATION_DATA, byteArrayOf(7)),
                    side.records.seal(Tls13Records.HANDSHAKE, keyUpdateHeader),
                )
                assertContentEquals(byteArrayOf(7), withTimeout(10.seconds) { s.input.readExactly(1) })
                block(side)
            } finally {
                c.close()
                s.close()
            }
        }

    /** Until the server's write waits for its peer; a write that goes on trying instead fails the test. */
    private suspend fun awaitHeldWrite(s: TlsConnection) =
        withTimeout(10.seconds) {
            while (!s.writeAwaitsPeerForTest) {
                check(s.writesTriedForTest < 1000) { "the write was tried ${s.writesTriedForTest} times" }
                yield()
            }
        }

    @Test fun negative_aWriteWaitsForTheRestOfAMessageWithoutRetrying() =
        withIncompleteMessage { side ->
            val answer = ByteArray(40_000) { (it * 5).toByte() }
            side.server.output.writeFully(answer)
            side.server.output.flush()
            awaitHeldWrite(side.server)
            assertEquals(1, side.server.writesTriedForTest, "tries before the peer sent anything more")
            side.send(side.records.seal(Tls13Records.HANDSHAKE, keyUpdateBody))
            assertContentEquals(answer, withTimeout(10.seconds) { side.client.input.readExactly(answer.size) })
        }

    /** The rest that comes before the write: nothing waits. */
    @Test fun aMessageCompletedBeforeTheWriteHoldsNothing() =
        withIncompleteMessage { side ->
            side.send(side.records.seal(Tls13Records.HANDSHAKE, keyUpdateBody))
            side.server.output.writeFully(byteArrayOf(1, 2, 3))
            side.server.output.flush()
            assertContentEquals(byteArrayOf(1, 2, 3), withTimeout(10.seconds) { side.client.input.readExactly(3) })
        }

    /** The rest of the message comes a byte of its record at a time: the write is tried again at most once for each. */
    @Test fun negative_everyFurtherPieceIsOneMoreTryAtMost() =
        withIncompleteMessage { side ->
            side.server.output.writeFully(byteArrayOf(9))
            side.server.output.flush()
            awaitHeldWrite(side.server)
            val rest = side.records.seal(Tls13Records.HANDSHAKE, keyUpdateBody)
            for (b in rest) side.send(byteArrayOf(b))
            assertContentEquals(byteArrayOf(9), withTimeout(10.seconds) { side.client.input.readExactly(1) })
            assertTrue(side.server.writesTriedForTest <= rest.size + 2, "${side.server.writesTriedForTest} tries for ${rest.size} pieces")
        }

    private fun assertOutputFails(side: Side) =
        runBlocking {
            val e =
                assertFails {
                    withTimeout(10.seconds) {
                        while (true) {
                            side.server.output.writeFully(ByteArray(64 * 1024))
                            side.server.output.flush()
                        }
                    }
                }
            assertTrue(e !is TimeoutCancellationException, "the output of a connection that can write nothing more did not fail")
            assertIs<TlsException>(generateSequence(e) { it.cause }.firstOrNull { it is TlsException }, "$e")
        }

    /** The transport ends with the message incomplete: the write fails, also while nobody reads the input. */
    @Test fun negative_aWriteHeldAsTheTransportEndsFails() =
        withIncompleteMessage { side ->
            side.server.output.writeFully(byteArrayOf(1))
            awaitHeldWrite(side.server)
            side.pair.clientOut.flushAndClose()
            assertOutputFails(side)
        }

    /** The same for a write that comes after the end. */
    @Test fun negative_aWriteAfterTheTransportEndedOnAnIncompleteMessageFails() =
        withIncompleteMessage { side ->
            side.pair.clientOut.flushAndClose()
            assertFails { withTimeout(10.seconds) { side.server.input.readExactly(1) } }
            assertOutputFails(side)
        }

    /** Another record in the middle of the message (RFC 9846 section 5.1 forbids it): no try after it goes on for ever. */
    @Test fun negative_anAlertInsideTheMessageEndsAHeldWrite() =
        withIncompleteMessage { side ->
            side.server.output.writeFully(byteArrayOf(1))
            awaitHeldWrite(side.server)
            side.send(side.records.seal(Tls13Records.ALERT, byteArrayOf(1, 0))) // close_notify
            assertOutputFails(side)
            assertTrue(side.server.writesTriedForTest < 10, "${side.server.writesTriedForTest} tries")
        }

    /** A held write does not hold the connection: close() releases the session. */
    @Test fun aCloseEndsAHeldWrite() =
        withIncompleteMessage { side ->
            side.server.output.writeFully(byteArrayOf(1))
            awaitHeldWrite(side.server)
            side.server.close()
            withTimeout(10.seconds) { while (!side.server.nativeFreedForTest) yield() }
        }

    /** Nor does it hold shutdown(), whose bound counts from its call. */
    @Test fun negative_aShutdownOverAHeldWriteIsBounded() =
        withIncompleteMessage { side ->
            side.server.output.writeFully(byteArrayOf(1))
            awaitHeldWrite(side.server)
            runTest {
                // virtual time: nothing but the bound can end it
                side.server.shutdown()
                assertEquals(TlsConnection.SHUTDOWN_TIMEOUT.inWholeMilliseconds, currentTime)
            }
            assertEquals(false, side.server.closeNotifySent)
        }

    /** Until the server's close_notify waits for its peer. */
    private suspend fun awaitHeldClose(s: TlsConnection) = withTimeout(10.seconds) { while (!s.writeAwaitsPeerForTest) yield() }

    /** RFC 9846 section 6.1: a side sends close_notify before it closes; here once the peer's message is whole. */
    @Test fun aCloseWaitsForTheRestOfAMessage() =
        withIncompleteMessage { side ->
            side.server.output.flushAndClose()
            awaitHeldClose(side.server)
            assertEquals(false, side.server.closeNotifySent)
            side.send(side.records.seal(Tls13Records.HANDSHAKE, keyUpdateBody))
            assertEquals(-1, withTimeout(10.seconds) { side.client.input.readAvailable(ByteArray(1), 0, 1) }, "a clean end")
            assertEquals(0, side.server.writesTriedForTest)
        }

    /** What the application wrote goes out ahead of it. */
    @Test fun aHeldCloseKeepsWhatWasWritten() =
        withIncompleteMessage { side ->
            side.server.output.writeFully(byteArrayOf(1, 2, 3))
            side.server.output.flushAndClose()
            awaitHeldWrite(side.server)
            side.send(side.records.seal(Tls13Records.HANDSHAKE, keyUpdateBody))
            assertContentEquals(byteArrayOf(1, 2, 3), withTimeout(10.seconds) { side.client.input.readExactly(3) })
            assertEquals(-1, withTimeout(10.seconds) { side.client.input.readAvailable(ByteArray(1), 0, 1) }, "a clean end")
        }

    /** The rest of the message does not come: shutdown() ends within its bound, and close_notify does not count as sent. */
    @Test fun negative_aHeldCloseIsBounded() =
        withIncompleteMessage { side ->
            side.server.output.flushAndClose()
            awaitHeldClose(side.server)
            runTest {
                side.server.shutdown()
                assertEquals(TlsConnection.SHUTDOWN_TIMEOUT.inWholeMilliseconds, currentTime)
            }
            assertEquals(false, side.server.closeNotifySent)
        }

    /** The transport ends with the message incomplete: nothing more comes, and the close does not wait for it. */
    @Test fun negative_aHeldCloseEndsWithTheTransport() =
        withIncompleteMessage { side ->
            side.server.output.flushAndClose()
            awaitHeldClose(side.server)
            side.pair.clientOut.flushAndClose()
            withTimeout(10.seconds) { side.server.shutdown(drainTimeout = null) }
            assertEquals(false, side.server.closeNotifySent)
        }

    /** close() releases the session under a held close_notify. */
    @Test fun aCloseEndsAHeldCloseNotify() =
        withIncompleteMessage { side ->
            side.server.output.flushAndClose()
            awaitHeldClose(side.server)
            side.server.close()
            withTimeout(10.seconds) { while (!side.server.nativeFreedForTest) yield() }
        }

    /**
     * The application's stream fails under a held write: no alert can leave either, and [TlsConnection.abortOutput] says so
     * within its bound. The held write does not see the failure; the owner's close ends it.
     */
    @Test fun anAbortedOutputUnderAHeldWriteIsReportedInTimeAndEndsWithTheClose() =
        withIncompleteMessage { side ->
            side.server.output.writeFully(byteArrayOf(1))
            awaitHeldWrite(side.server)
            runTest { assertEquals(false, side.server.abortOutput(kotlinx.io.IOException("the stream failed"))) }
            side.server.close()
            withTimeout(10.seconds) { while (!side.server.nativeFreedForTest) yield() }
        }

    /**
     * A TLS 1.3 client has close_notify alone to end a failed output with, and OpenSSL writes none before the rest of its
     * server's message: the failure does not wait for the server, and the transport may not end in order.
     */
    @Test fun negative_aClientsFailedOutputDoesNotWaitForTheRestOfAMessage(): Unit =
        runBlocking {
            val log = KeylogSink.inMemory()
            val pair = ChannelPair()
            val client =
                TcpFixtures.client {
                    cipherSuites = CipherSuites(listOf("TLS_AES_128_GCM_SHA256"))
                    keylog = log
                }
            val (cd, sd) = connect(client, TcpFixtures.server(), pair, caches.new())
            val c = withTimeout(20.seconds) { cd.await() }
            val s = withTimeout(20.seconds) { sd.await() }
            try {
                val records = Tls13Records.of(log, "SERVER_TRAFFIC_SECRET_0")
                repeat(TlsConnection.TCP_TICKETS) { records.seal(Tls13Records.HANDSHAKE, ByteArray(1)) } // the numbers its own records took
                pair.serverOut.writeFully(
                    records.seal(Tls13Records.APPLICATION_DATA, byteArrayOf(7)) +
                        records.seal(Tls13Records.HANDSHAKE, keyUpdateHeader),
                )
                pair.serverOut.flush()
                assertContentEquals(byteArrayOf(7), withTimeout(10.seconds) { c.input.readExactly(1) })
                val sent = withTimeout(10.seconds) { c.abortOutput(kotlinx.io.IOException("the stream failed"), 1.hours) }
                assertEquals(false, sent)
                assertEquals(false, c.mayEndTransport)
            } finally {
                c.close()
                s.close()
            }
        }
}
