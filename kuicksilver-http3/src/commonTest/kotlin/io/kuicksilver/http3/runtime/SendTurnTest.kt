// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    kotlinx.coroutines.ExperimentalCoroutinesApi::class,
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
)

package io.kuicksilver.http3.runtime

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Role
import io.kuicksilver.http3.Http3ServerHost
import io.kuicksilver.http3.Http3ServerRequest
import io.kuicksilver.http3.Http3Settings
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.boundSendStall
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.receiveAborted
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds

/**
 * The bound on a response's wait for its client ([Http3ServerHost.sendStallTimeout]) counts the time the client holds the
 * response back, not the time its data waits for its turn behind other responses (RFC 9218 section 10), for the send buffer
 * or for the connection's credit they use, on a connection whose client takes what it is sent. Virtual time, which the
 * endpoints' clocks read too: the link to the client carries one datagram every [PASS] ms.
 */
class SendTurnTest {
    private val scheduler = TestCoroutineScheduler()
    private val dispatcher = StandardTestDispatcher(scheduler)
    private val scope = CoroutineScope(SupervisorJob() + dispatcher)
    private lateinit var pair: QuicPair
    private lateinit var client: QuicConnection
    private lateinit var transport: QuicConnection
    private lateinit var server: Http3Connection
    private lateinit var raw: RawPeer

    /** The link to the client loses everything from now on: the client is gone. */
    private var dead = false

    @BeforeTest fun setUp() {
        KslLoader.ensureLoaded()
        H3Session.dispatcherForTest = dispatcher
    }

    @AfterTest fun tearDown() {
        try {
            if (::pair.isInitialized) pair.close()
            scheduler.runCurrent()
        } finally {
            H3Session.dispatcherForTest = null
            scope.cancel()
        }
    }

    private val time: Long get() = scheduler.currentTime

    private fun pass(millis: Long) {
        scheduler.advanceTimeBy(millis)
        scheduler.runCurrent()
    }

    /** Lets time pass until [done]. */
    private fun passUntil(
        what: String,
        done: () -> Boolean,
    ) {
        val end = time + 100 * BOUND
        while (!done()) {
            assertTrue(time < end, "still not: $what")
            pass(PASS)
        }
    }

    private class Datagram(
        val from: InetSocketAddress,
        val to: InetSocketAddress,
        val bytes: ByteArray,
    )

    /** What goes to the client queues at a slow link, which drops what finds [QUEUE] datagrams waiting. */
    private fun slowLink() {
        val queue = Channel<Datagram>(QUEUE)
        var passing = false
        val toClient = pair.client.localAddress
        pair.net.drop = { from, to, bytes ->
            if (to != toClient || passing) {
                false
            } else {
                if (!dead) queue.trySend(Datagram(from, to, bytes))
                true
            }
        }
        scope.launch {
            for (d in queue) {
                delay(PASS)
                if (dead) continue
                passing = true
                pair.net.deliver(d.from, d.to, d.bytes)
                passing = false
            }
        }
    }

    /** A client with [stream] bytes of credit for each response and [connection] for all, raised only as it reads. */
    private fun open(
        stream: Long = STREAM,
        connection: Long = 8 * STREAM,
        sendBuffer: Long = 4_194_304,
        http3: Boolean = true,
    ) {
        val opened =
            scope.async {
                pair =
                    QuicPair.open(
                        quicConfig {
                            maxIdleTimeout = null
                            flowControl { maxSendBuffer = sendBuffer }
                        },
                        dispatcher = dispatcher,
                        clock = { 2_000_000_000L + time * 1_000_000 },
                    )
                val (c, s) =
                    pair.connect(
                        quicConfig {
                            maxIdleTimeout = null
                            flowControl {
                                initialStreamWindow = stream
                                maxStreamWindow = stream
                                initialConnectionWindow = connection
                                maxConnectionWindow = connection
                            }
                        },
                    )
                client = c
                transport = s
                if (!http3) return@async
                server = Http3Connection.start(s, Http3Role.Server, Http3Settings.Default, host = Http3ServerHost(BOUND.milliseconds))
                raw = RawPeer(c)
                raw.openControl(emptyList())
            }
        passUntil("connected") { opened.isCompleted }
        opened.getCompleted()
        pass(1)
        slowLink()
    }

    /** One response of [size] bytes and what the client sees of it. */
    private inner class Response(
        val stream: QuicStream,
        val request: Http3ServerRequest,
        size: Int,
    ) {
        /** Bytes the client read of it. */
        var got = 0

        /** When the server's write of it ended, and how. */
        val sent: Deferred<Pair<Long, Throwable?>> =
            scope.async {
                val failure =
                    runCatching {
                        val w = request.respond(200)
                        w.output.writeFully(ByteArray(size))
                        w.finish()
                    }.exceptionOrNull()
                time to failure
            }

        /** Reads up to [n] bytes; false at the end. */
        suspend fun read(n: Int): Boolean {
            val r = stream.input.readAvailable(ByteArray(n), 0, n)
            if (r > 0) got += r
            return r >= 0
        }

        /** The client reads it as it comes. */
        fun readAll() =
            scope.launch {
                runCatching {
                    do {
                        val more = read(16_384)
                    } while (more)
                }
            }

        fun assertCut(at: LongRange) {
            passUntil("cut") { sent.isCompleted }
            val (ended, failure) = sent.getCompleted()
            assertNotNull(failure, "the write reports a response that went out")
            assertTrue(ended in at, "cut at $ended, not in $at")
        }

        fun assertWhole(size: Int) {
            passUntil("sent and read") { sent.isCompleted && got >= size }
            assertEquals(null, sent.getCompleted().second)
        }

        fun assertReset() {
            val aborted = assertNotNull(stream.receiveAborted)
            passUntil("reset") { aborted.isCompleted }
            assertEquals(Http3ErrorCode.REQUEST_CANCELLED, assertIs<QuicException.StreamError.Reset>(aborted.getCompleted()).code)
        }
    }

    private fun respond(size: Int): Response {
        val taken =
            scope.async {
                val st = client.openBidi()
                st.output.writeFully(raw.headers(st.id, GET))
                st to server.acceptRequest()
            }
        passUntil("requested") { taken.isCompleted }
        val (st, req) = taken.getCompleted()
        return Response(st, req, size).also { scheduler.runCurrent() }
    }

    /** The client reads both responses; the later one's first byte leaves only after the earlier one, longer than the bound. */
    @Test fun negative_aResponseWaitingForItsTurnIsNotStalled() {
        open()
        val ahead = respond(LONG)
        val behind = respond(2 * STREAM.toInt())
        ahead.readAll()
        behind.readAll()
        passUntil("the later response's turn") { behind.got > 0 || behind.sent.isCompleted }
        assertTrue(time > 2 * BOUND, "the wait was longer than the bound: $time ms")
        ahead.assertWhole(LONG)
        behind.assertWhole(2 * STREAM.toInt())
    }

    /**
     * The same when a more urgent stream takes all the room each acknowledgment makes in the server's send buffer. On the
     * transport's streams, and the later write is one byte: until it ends the transport took nothing of it.
     */
    @Test fun negative_aStreamWaitingForTheSendBufferInUseIsNotStalled() {
        open(stream = 1L shl 20, connection = 1L shl 21, sendBuffer = BUFFER, http3 = false)
        val ahead = upload(LONG, urgency = 0)
        val behind = upload(1, urgency = 3)
        val waits = time
        val streams =
            scope.async {
                val first = client.acceptStream()
                var got = 0
                while (got < LONG) got += first.input.readAvailable(ByteArray(CREDIT), 0, CREDIT)
                client.acceptStream().input.readAvailable(ByteArray(CREDIT), 0, CREDIT)
            }
        passUntil("room for the later stream") { behind.isCompleted }
        val (taken, failure) = behind.getCompleted()
        assertEquals(null, failure)
        assertTrue(taken - waits > 2 * BOUND, "the wait was longer than the bound: ${taken - waits} ms")
        passUntil("both read") { streams.isCompleted }
        assertEquals(null, ahead.getCompleted().second)
        assertEquals(1, streams.getCompleted())
    }

    /**
     * A client that is gone makes no room in the send buffer: a stream that waits for it ends at the bound from what the
     * client last took. The stream that holds the buffer has no bound, so its own end cannot make the room.
     */
    @Test fun negative_aStreamWaitingForTheSendBufferIsStalledOnceTheClientIsGone() {
        open(stream = 1L shl 20, connection = 1L shl 21, sendBuffer = BUFFER, http3 = false)
        val ahead = upload(LONG, urgency = 0, bounded = false)
        val behind = upload(1, urgency = 3)
        scope.launch {
            // until the connection ends with the test
            runCatching {
                val first = client.acceptStream()
                do {
                    val n = first.input.readAvailable(ByteArray(CREDIT), 0, CREDIT)
                } while (n >= 0)
            }
        }
        pass(BOUND + BOUND / 2)
        assertFalse(behind.isCompleted)
        dead = true
        val gone = time
        passUntil("cut") { behind.isCompleted }
        val (at, failure) = behind.getCompleted()
        assertNotNull(failure)
        assertTrue(at in gone + BOUND - 5 * PASS..gone + BOUND + 5 * PASS, "gone at $gone, cut at $at")
        assertFalse(ahead.isCompleted, "the buffer was full all along")
    }

    /**
     * The same when a more urgent stream takes the connection's credit each time the client, reading slowly, raises it. On
     * the transport's streams: a write there holds all its bytes, so the first one never leaves credit between two pieces.
     */
    @Test fun negative_aStreamWaitingForConnectionCreditInUseIsNotStalled() {
        open(stream = 1L shl 20, connection = CREDIT.toLong(), http3 = false)
        val size = 8 * CREDIT
        val ahead = upload(size, urgency = 0)
        val behind = upload(100, urgency = 3)
        val streams =
            scope.async {
                val first = client.acceptStream()
                var got = 0
                while (got < size) {
                    delay(BOUND * 2 / 3)
                    val round = minOf(got + CREDIT, size)
                    while (got < round) got += first.input.readAvailable(ByteArray(CREDIT), 0, round - got)
                }
                client.acceptStream().input.readAvailable(ByteArray(CREDIT), 0, CREDIT)
            }
        passUntil("the later stream's turn") { behind.isCompleted }
        assertEquals(null, behind.getCompleted().second)
        assertTrue(time > 3 * BOUND, "the wait was longer than the bound: $time ms")
        passUntil("both read") { streams.isCompleted }
        assertEquals(null, ahead.getCompleted().second)
        assertEquals(100, streams.getCompleted())
    }

    /** Once the client raises no credit any more, the streams that wait for it end at the bound from the last it gave. */
    @Test fun negative_streamsWithoutConnectionCreditAreStalled() {
        open(stream = 1L shl 20, connection = CREDIT.toLong(), http3 = false)
        val all = listOf(upload(8 * CREDIT, urgency = 0), upload(100, urgency = 3))
        val reader =
            scope.async {
                val first = client.acceptStream()
                delay(BOUND / 2)
                var got = 0
                while (got < CREDIT) got += first.input.readAvailable(ByteArray(CREDIT), 0, CREDIT - got)
                time
            }
        passUntil("the client read what came first") { reader.isCompleted }
        val gave = reader.getCompleted()
        for (end in all) {
            passUntil("cut") { end.isCompleted }
            val (at, failure) = end.getCompleted()
            assertNotNull(failure)
            assertTrue(at in gave + BOUND - PASS..gave + BOUND + 20 * PASS, "gave at $gave, cut at $at")
        }
    }

    /** The server's write of [size] bytes on a stream of its own, held to the bound if [bounded]: when it ended, and how. */
    private fun upload(
        size: Int,
        urgency: Int,
        bounded: Boolean = true,
    ): Deferred<Pair<Long, Throwable?>> =
        scope
            .async {
                val st = transport.openUni()
                st.priority = StreamPriority(urgency, incremental = false)
                if (bounded) st.boundSendStall(BOUND.milliseconds, Http3ErrorCode.REQUEST_CANCELLED)
                val failure = runCatching { st.output.writeFully(ByteArray(size)) }.exceptionOrNull()
                time to failure
            }.also { scheduler.runCurrent() }

    /** A response the client does not read ends at the bound, however well it reads another. */
    @Test fun negative_aResponseTheClientDoesNotReadIsStalledWhileOthersMove() {
        open()
        val held = respond(2 * STREAM.toInt())
        val other = respond(LONG)
        other.readAll()
        passUntil("the other's turn") { other.got > 0 }
        // the last of the credit went out before the other response's first byte, and its acknowledgment came back
        held.assertCut(time + BOUND - 20 * PASS..time + BOUND + 20 * PASS)
        assertFalse(other.sent.isCompleted, "the other one still goes on")
        held.assertReset()
        other.assertWhole(LONG)
    }

    /** A client that is gone holds nothing longer than the bound after what it last took, whatever each response waits for. */
    @Test fun negative_aClientThatIsGoneStallsEveryResponse() {
        open()
        val all = listOf(respond(LONG), respond(2 * STREAM.toInt()))
        all.forEach { it.readAll() }
        pass(BOUND + BOUND / 2)
        all.forEach { assertFalse(it.sent.isCompleted) }
        dead = true
        val gone = time
        all.forEach { it.assertCut(gone + BOUND - 5 * PASS..gone + BOUND + 5 * PASS) }
    }

    /** Requests the client opens and cancels meanwhile are no progress of a response it does not read. */
    @Test fun negative_cancelledRequestsDoNotKeepAStalledResponseWaiting() {
        open(stream = 1L shl 20, connection = CREDIT.toLong())
        val held = respond(100_000)
        passUntil("the credit is spent") { time > 50 * PASS }
        val spent = time
        val others =
            scope.launch {
                while (true) {
                    delay(BOUND / 3)
                    val st = client.openBidi()
                    st.output.writeFully(raw.headers(st.id, GET))
                    server.acceptRequest()
                    st.stopSending(Http3ErrorCode.REQUEST_CANCELLED)
                    st.reset(Http3ErrorCode.REQUEST_CANCELLED)
                }
            }
        held.assertCut(BOUND..spent + BOUND + PASS)
        others.cancel()
        held.assertReset()
    }

    /** A response cancelled while it waits for its turn is reset at once; the one ahead of it goes on. */
    @Test fun aResponseCancelledWhileItWaitsForItsTurnIsReset() {
        open()
        val ahead = respond(LONG)
        val behind = respond(2 * STREAM.toInt())
        ahead.readAll()
        pass(BOUND + BOUND / 2) // inside the second look at the bound
        assertFalse(behind.sent.isCompleted)
        behind.sent.cancel()
        behind.assertReset()
        ahead.assertWhole(LONG)
    }

    private companion object {
        /** A datagram's time on the link, in ms. */
        const val PASS = 100L

        /** Datagrams that wait at the link. */
        const val QUEUE = 16
        const val BOUND = 20_000L

        /** More than the link and its queue hold, so a response the client reads never waits for credit. */
        const val STREAM = 131_072L

        /** The connection's credit where the streams wait for it: it goes out at once, within the congestion window. */
        const val CREDIT = 8_192

        /** The server's send buffer where the streams wait for room in it: more than the link and its queue hold. */
        const val BUFFER = 32_768L

        /** About 70 s of the link. */
        const val LONG = 800_000
    }
}
