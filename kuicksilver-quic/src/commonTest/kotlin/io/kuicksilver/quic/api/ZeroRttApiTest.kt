// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.ktor.utils.io.availableForRead
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.Ksl
import io.kuicksilver.native.KslConst
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.DatagramSendResult
import io.kuicksilver.quic.DatagramUnsupportedReason
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.ZeroRttOutcome
import io.kuicksilver.quic.awaitFinished
import io.kuicksilver.quic.awaitSendStopped
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.receiveAborted
import io.kuicksilver.quic.runtime.ConnectionRuntime
import io.kuicksilver.quic.runtime.EndpointLoop
import io.kuicksilver.quic.startDatagramGroup
import io.kuicksilver.tls.EarlyDataState
import io.kuicksilver.tls.KslQuicCrypto
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.update
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotSame
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** Streams per many-stream case: within the remembered stream limits (100), so every one opens in 0-RTT. */
private const val MANY_STREAMS = 32

/** 0-RTT through the public runtime API (ADR-0015): tickets kept per endpoint, connectEarly, early accept on the server. */
@OptIn(ExperimentalKuicksilverApi::class, ExperimentalAtomicApi::class)
class ZeroRttApiTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun clientConfig(
        mode: EarlyDataState = EarlyDataState.Allowed,
        quic: io.kuicksilver.quic.QuicConfig = io.kuicksilver.quic.QuicConfig.Default,
    ) = QuicClientConfig
        .Builder(CoreFixtures.client())
        .apply {
            earlyData = mode
            this.quic = quic
        }.build()

    private suspend fun QuicConnection.echo(text: String): String {
        val s = openBidi()
        s.output.writeFully(text.encodeToByteArray())
        s.output.flushAndClose()
        return s.input.readAll()
    }

    private suspend fun io.ktor.utils.io.ByteReadChannel.readAll(): String {
        val b = ByteArray(4096)
        var out = ""
        while (true) {
            val n = readAvailable(b, 0, b.size)
            if (n < 0) return out
            out += b.decodeToString(0, n)
        }
    }

    /** A first connection that leaves the client a ticket for [p]'s server. */
    private suspend fun ticketFrom(
        p: ApiPair,
        quic: io.kuicksilver.quic.QuicConfig = io.kuicksilver.quic.QuicConfig.Default,
    ) {
        coroutineScope {
            val served =
                async {
                    val c = p.server.accept()
                    val s = c.acceptStream()
                    s.output.writeFully(s.input.readAll().encodeToByteArray())
                    s.output.flushAndClose()
                }
            val first = p.client.connect(p.server.localAddress, clientConfig(quic = quic))
            assertEquals("one", first.echo("one"))
            val sessions = (p.client as EndpointLoop).sessions
            while (sessions.size() == 0) yield()
            first.close()
            served.await()
        }
    }

    /**
     * A uni stream sent and reset in 0-RTT, before the server's answer: done on our side at once, its final size stands
     * only once the server accepted, and then both sides agree on it. RESET_STREAM_AT keeping all 5 bytes makes the size
     * exact whatever left before the reset.
     */
    @Test fun earlyStreamResetBeforeTheAnswerHasItsSizeOnAccept(): Unit = earlyResetAccepted(admission = null)

    /** The same through a Retry (RFC 9000 section 17.2.5): the 0-RTT that follows it is accepted, the size is exact. */
    @Test fun earlyStreamResetThroughARetryHasItsSize(): Unit =
        earlyResetAccepted(admission = io.kuicksilver.quic.ConnectionAdmission.AlwaysRetry)

    private val withAt = quicConfig { expert { resetStreamAt = true } }

    private fun earlyResetAccepted(admission: io.kuicksilver.quic.ConnectionAdmission?): Unit =
        runBlocking {
            ApiPair.open(crypto = KslQuicCrypto, serverEarlyData = true, admission = admission, serverQuic = withAt).use { p ->
                withTimeout(20.seconds) {
                    ticketFrom(p, withAt)
                    val peerSize =
                        async {
                            val c = p.server.accept()
                            c.acceptStream().receivedFinalSize!!.await() to c.earlyDataAccepted
                        }
                    p.net.hold(p.clientIo.localAddress)
                    val second = p.client.connectEarly(p.server.localAddress, clientConfig(quic = withAt))
                    val st = second.openUni()
                    st.output.writeFully("early".encodeToByteArray())
                    st.output.flush()
                    st.resetAt(4, 5)
                    p.net.release(p.clientIo.localAddress)
                    second.awaitHandshake()
                    assertEquals(true, second.earlyDataAccepted)
                    assertEquals(5L, st.sentFinalSize!!.await())
                    assertEquals(5L to true, peerSize.await())
                    second.close()
                }
            }
        }

    /** Through a Retry to a server that refuses the ticket's early data: the stream fails, its size never stands. */
    @Test fun negative_earlyStreamResetThroughARetryThenARejectionFailsItsSize(): Unit =
        earlyResetRejected(io.kuicksilver.quic.ConnectionAdmission.AlwaysRetry)

    @Test fun negative_earlyStreamResetBeforeARejectionFailsItsSize(): Unit = earlyResetRejected(null)

    private fun earlyResetRejected(admission: io.kuicksilver.quic.ConnectionAdmission?): Unit =
        runBlocking {
            ApiPair.open(crypto = KslQuicCrypto, serverEarlyData = true).use { p ->
                withTimeout(20.seconds) {
                    ticketFrom(p)
                    // a restarted server has other ticket keys: it refuses the ticket's early data
                    val server =
                        p.restartServer(
                            quicConfig { flowControl { initialConnectionWindow = 700_000 } },
                            KslQuicCrypto,
                            admission = admission,
                        )
                    try {
                        launch { runCatching { server.accept() } } // ends with the server's close
                        p.net.hold(p.clientIo.localAddress)
                        val second = p.client.connectEarly(server.localAddress, clientConfig())
                        val st = second.openUni()
                        st.output.writeFully("early".encodeToByteArray())
                        st.output.flush()
                        st.reset(4)
                        p.net.release(p.clientIo.localAddress)
                        assertFailsWith<QuicException.StreamError.EarlyDataRejected> { st.sentFinalSize!!.await() }
                        second.awaitHandshake()
                        assertEquals(false, second.earlyDataAccepted)
                        second.close()
                    } finally {
                        server.close()
                    }
                }
            }
        }

    @Test fun negative_earlyStreamResetThenConnectionLossFailsItsSize(): Unit =
        runBlocking {
            ApiPair.open(crypto = KslQuicCrypto, serverEarlyData = true).use { p ->
                withTimeout(20.seconds) {
                    ticketFrom(p)
                    launch { runCatching { p.server.accept() } }
                    p.net.hold(p.clientIo.localAddress) // the answer never comes before the close
                    val second = p.client.connectEarly(p.server.localAddress, clientConfig())
                    val st = second.openUni()
                    st.output.writeFully("early".encodeToByteArray())
                    st.output.flush()
                    st.reset(4)
                    second.close()
                    assertFailsWith<QuicException.ConnectionLost> { st.sentFinalSize!!.await() }
                    p.net.release(p.clientIo.localAddress)
                }
            }
        }

    /**
     * Streams sent and reset in 0-RTT whose resets the server never acknowledges (nothing the client sends after its first
     * flight arrives): once the server accepted the 0-RTT, each stream's final size stands and its wrapper and ticker go, as
     * for a stream reset in 1-RTT ([StreamRetirementTest.streamResetByUsGoesAtRetirementAndFinishesAtTheAcknowledgment]);
     * only its `done` waits for the acknowledgment. A wrapper whose size was held for the answer stayed until the connection
     * ended before.
     */
    @Test fun acceptedEarlyStreamsResetAndNeverAcknowledgedLetTheirWrappersGo(): Unit =
        runBlocking {
            ApiPair.open(crypto = KslQuicCrypto, serverEarlyData = true).use { p ->
                withTimeout(20.seconds) {
                    ticketFrom(p)
                    val accepted = async { p.server.accept() }
                    p.net.hold(p.clientIo.localAddress) // the server's answer waits until the resets went out
                    val second = p.client.connectEarly(p.server.localAddress, clientConfig())
                    val rt = second as ConnectionRuntime
                    // the server handed the connection out at its acceptance of the 0-RTT: our ClientHello arrived, and from
                    // now on nothing of ours does, so no reset is ever acknowledged
                    accepted.await()
                    p.net.lose = { from, _, _ -> from == p.clientIo.localAddress }
                    val streams = List(MANY_STREAMS) { second.openUni() }
                    for (st in streams) {
                        st.output.writeFully("early".encodeToByteArray())
                        st.output.flush()
                        st.reset(4)
                    }
                    // a turn of the loop after the resets' tasks: every stream retired with its size held for the answer
                    val before =
                        withContext(rt.loopDispatcherForTest) {
                            Triple(rt.core.streams.zeroRttPending, rt.core.streams.resetAcksPendingForTest()[1], rt.streamCountForTest)
                        }
                    assertEquals(
                        Triple(true, MANY_STREAMS, MANY_STREAMS),
                        before,
                        "(answer pending, retired awaiting the ack, wrappers) before the answer",
                    )
                    p.net.release(p.clientIo.localAddress)
                    second.awaitHandshake()
                    assertEquals(true, second.earlyDataAccepted)
                    for (st in streams) assertEquals(5L, st.sentFinalSize!!.await(), "the size stands at the acceptance")
                    // the drain that reported the sizes retired the streams at its end; one more turn sees its result
                    val after =
                        withContext(rt.loopDispatcherForTest) {
                            // the runtime invariant ZeroRttRuntimeSeededTest checks after every answer
                            val kept = rt.streamIdsForTest.filter { rt.core.streams.retiredAndOfferedForTest(it) }
                            assertEquals(emptyList(), kept, "wrappers kept for streams retired and offered")
                            Triple(rt.streamCountForTest, rt.tickerCountForTest, rt.awaitingResetAck.size)
                        }
                    assertEquals(
                        Triple(0, 0, MANY_STREAMS),
                        after,
                        "(wrappers ${rt.streamIdsForTest}, tickers, awaiting the ack) after the answer",
                    )
                    // retired as a stream reset in 1-RTT is: both halves done, no STOP_SENDING can come for it any more
                    assertEquals(null, streams.first().awaitSendStopped())
                    val finished = streams.map { async { it.awaitFinished() } }
                    yield()
                    assertTrue(finished.none { it.isCompleted }, "finished before the resets were acknowledged")
                    second.close()
                    finished.awaitAll() // the connection's end completes them
                    p.net.lose = null
                }
            }
        }

    /**
     * The same streams when the server rejects the 0-RTT (a restarted server, other ticket keys): it never reads the 0-RTT
     * packets, so no reset of them is acknowledged either. Each stream fails with EarlyDataRejected and its wrapper goes, its
     * size never stands and its end comes at the rejection; nothing of them waits for an acknowledgment.
     */
    @Test fun negative_rejectedEarlyStreamsResetAndNeverAcknowledgedFailAndGo(): Unit =
        runBlocking {
            ApiPair.open(crypto = KslQuicCrypto, serverEarlyData = true).use { p ->
                withTimeout(20.seconds) {
                    ticketFrom(p)
                    val server = p.restartServer(quicConfig { flowControl { initialConnectionWindow = 700_000 } }, KslQuicCrypto)
                    try {
                        launch { runCatching { server.accept() } } // ends with the server's close
                        p.net.hold(p.clientIo.localAddress)
                        val second = p.client.connectEarly(server.localAddress, clientConfig())
                        val rt = second as ConnectionRuntime
                        val streams = List(MANY_STREAMS) { second.openUni() }
                        for (st in streams) {
                            st.output.writeFully("early".encodeToByteArray())
                            st.output.flush()
                            st.reset(4)
                        }
                        val before =
                            withContext(rt.loopDispatcherForTest) {
                                rt.core.streams.resetAcksPendingForTest()[1] to
                                    rt.streamCountForTest
                            }
                        assertEquals(MANY_STREAMS to MANY_STREAMS, before, "(retired awaiting the ack, wrappers) before the answer")
                        p.net.release(p.clientIo.localAddress)
                        for (st in streams) assertFailsWith<QuicException.StreamError.EarlyDataRejected> { st.sentFinalSize!!.await() }
                        second.awaitHandshake()
                        assertEquals(false, second.earlyDataAccepted)
                        for (st in streams) st.awaitFinished() // at the rejection, not at an acknowledgment
                        val after =
                            withContext(rt.loopDispatcherForTest) {
                                listOf(
                                    rt.streamCountForTest,
                                    rt.tickerCountForTest,
                                    rt.awaitingResetAck.size,
                                    rt.core.streams
                                        .resetAcksPendingForTest()
                                        .sum(),
                                )
                            }
                        assertEquals(
                            listOf(0, 0, 0, 0),
                            after,
                            "(wrappers, tickers, awaiting the ack, resets unacknowledged) after the rejection",
                        )
                        assertFailsWith<QuicException.StreamError.EarlyDataRejected> { streams.first().awaitSendStopped() }
                        second.close()
                    } finally {
                        server.close()
                    }
                }
            }
        }

    /**
     * Requests sent in 0-RTT and cancelled before the answer, as an HTTP/3 client cancels one (RFC 9114 section 4.1.1: reset
     * the sending part, abort reading): the server got each request and answered it, the answers wait, and our resets never
     * arrive. A regression guard, not the fix's test: the response's FIN comes in 1-RTT, which the client reads in the same
     * core call that settles the answer, so no runtime drain falls between the FIN and the settle and these streams never
     * take the path the fix changed (it passed before the fix too). The order where the FIN comes first is pinned in the stream manager
     * (`StreamStateTest.cancelledEarlyRequestWhoseResponseEndedBeforeTheAnswerIsOfferedAgainAtTheAcceptance`). Every wrapper
     * goes once the server accepted and the response ended, never only at an acknowledgment of the reset.
     */
    @Test fun acceptedEarlyRequestsCancelledAndNeverAcknowledgedLetTheirWrappersGo(): Unit =
        runBlocking {
            ApiPair.open(crypto = KslQuicCrypto, serverEarlyData = true).use { p ->
                withTimeout(20.seconds) {
                    ticketFrom(p)
                    val answered = CompletableDeferred<Unit>()
                    launch {
                        val c = p.server.accept()
                        repeat(MANY_STREAMS) {
                            val s = c.acceptStream()
                            s.input.readAll()
                            s.output.writeFully("response".encodeToByteArray())
                            s.output.flushAndClose()
                        }
                        answered.complete(Unit)
                    }
                    p.net.hold(p.clientIo.localAddress) // the server's answers wait
                    val second = p.client.connectEarly(p.server.localAddress, clientConfig())
                    val rt = second as ConnectionRuntime
                    val streams =
                        List(MANY_STREAMS) {
                            second.openBidi().also {
                                it.output.writeFully("request".encodeToByteArray())
                                it.output.flushAndClose()
                            }
                        }
                    answered.await() // every request arrived and was answered: from now on nothing of ours arrives
                    p.net.lose = { from, _, _ -> from == p.clientIo.localAddress }
                    for (st in streams) {
                        st.reset(0x10c) // H3_REQUEST_CANCELLED
                        st.stopSending(0x10c)
                    }
                    assertEquals(true, withContext(rt.loopDispatcherForTest) { rt.core.streams.zeroRttPending }, "no answer yet")
                    p.net.release(p.clientIo.localAddress)
                    second.awaitHandshake()
                    assertEquals(true, second.earlyDataAccepted)
                    for (st in streams) assertEquals(8L, st.receivedFinalSize!!.await(), "the response's end arrived")
                    val left =
                        withTimeoutOrNull(10.seconds) {
                            // each check is a turn of the loop: the response's end may still be on its way
                            while (withContext(rt.loopDispatcherForTest) { rt.streamCountForTest + rt.tickerCountForTest } > 0) yield()
                        }
                    assertTrue(left != null, "wrappers ${withContext(rt.loopDispatcherForTest) { rt.streamIdsForTest }} after the answer")
                    second.close()
                    p.net.lose = null
                }
            }
        }

    @Test fun connectEarlySendsRequestIn0Rtt(): Unit =
        runBlocking {
            ApiPair.open(crypto = KslQuicCrypto, serverEarlyData = true).use { p ->
                withTimeout(20.seconds) {
                    val earlyRequestRead = CompletableDeferred<Unit>()
                    val server =
                        async {
                            repeat(2) {
                                val c = p.server.accept()
                                val s = c.acceptStream()
                                val got = s.input.readAll()
                                val tag = "${c.earlyDataAccepted}/${s.receivedEarly}"
                                if (it == 1) earlyRequestRead.complete(Unit)
                                s.output.writeFully("$got:$tag".encodeToByteArray())
                                s.output.flushAndClose()
                            }
                        }
                    val first = p.client.connect(p.server.localAddress, clientConfig())
                    assertEquals("one:null/false", first.echo("one"))
                    val sessions = (p.client as EndpointLoop).sessions
                    while (sessions.size() == 0) yield() // the ticket arrives after the handshake
                    first.close()
                    // the server's answers wait until it has read the whole request: a caller that resumes only after the
                    // handshake completed would rightly send it in 1-RTT (seen once on a loaded host), and the test is about 0-RTT
                    p.net.hold(p.clientIo.localAddress)
                    val second = p.client.connectEarly(p.server.localAddress, clientConfig())
                    val s = second.openBidi()
                    s.output.writeFully("two".encodeToByteArray())
                    s.output.flushAndClose()
                    earlyRequestRead.await()
                    assertEquals(false, second.isHandshakeComplete, "the request was sent before the handshake completed")
                    p.net.release(p.clientIo.localAddress)
                    assertEquals("two:true/true", s.input.readAll(), "accepted early and answered")
                    second.awaitHandshake()
                    assertEquals(true, second.earlyDataAccepted)
                    server.await()
                }
            }
        }

    /**
     * `QuicStream.receivedEarly` holds for every stream with 0-RTT data: by the time a byte of it can be read, the stream
     * says it may be a replay.
     */
    @Test fun negative_everyStreamWithEarlyDataSaysSo(): Unit = earlyDataOnTwoStreams(EarlyReader.AfterTheEvent)

    /** The same when a reader takes the bytes before the runtime saw the core's event for them. */
    @Test fun negative_earlyDataReadBeforeItsEventSaysSo(): Unit = earlyDataOnTwoStreams(EarlyReader.BeforeTheEvent)

    /** The same when the reader that took the bytes is cancelled while its flush waits: they are read before any event. */
    @Test fun negative_earlyDataOfACancelledReaderSaysSo(): Unit = earlyDataOnTwoStreams(EarlyReader.CancelledInItsFlush)

    private enum class EarlyReader { AfterTheEvent, BeforeTheEvent, CancelledInItsFlush }

    private fun earlyDataOnTwoStreams(reader: EarlyReader): Unit =
        runBlocking {
            ApiPair.open(crypto = KslQuicCrypto, serverEarlyData = true).use { p ->
                withTimeout(20.seconds) {
                    ticketFrom(p)
                    p.net.hold(p.clientIo.localAddress) // the handshake cannot complete
                    val accepted = async { p.server.accept() }
                    val second = p.client.connectEarly(p.server.localAddress, clientConfig())
                    val low = second.openBidi()
                    val high = second.openBidi()
                    high.output.writeFully("high".encodeToByteArray())
                    high.output.flush()
                    val c = accepted.await()
                    val first = c.acceptStream()
                    val next = c.acceptStream()
                    assertEquals(low.id to high.id, first.id to next.id)
                    val buf = ByteArray(16)
                    assertEquals(4, next.input.readAvailable(buf, 0, buf.size))
                    assertTrue(next.receivedEarly)
                    // the lower stream's packets are kept on the way until the server's loop is done with the higher one's
                    val kept = AtomicReference(emptyList<ByteArray>())
                    p.net.lose = { from, _, b -> (from == p.clientIo.localAddress).also { if (it) kept.update { l -> l + b } } }
                    low.output.writeFully("low".encodeToByteArray())
                    low.output.flush()
                    val lowPackets = kept.load()
                    assertTrue(lowPackets.isNotEmpty(), "flushed")
                    p.net.lose = { from, _, b -> from == p.clientIo.localAddress && lowPackets.none { it === b } }
                    if (reader == EarlyReader.AfterTheEvent) {
                        for (b in lowPackets) p.net.deliver(p.clientIo.localAddress, p.serverIo.localAddress, b)
                        assertEquals(3, first.input.readAvailable(buf, 0, buf.size))
                    } else {
                        val rt = c as ConnectionRuntime
                        withContext(rt.loopDispatcherForTest) {
                            // the core takes the packets and the reader pulls in the same task: nothing drained the events
                            for (b in lowPackets) {
                                val data = PacketBuffer.of(b)
                                try {
                                    rt.core.handleDatagram(data, b.size, p.clientIo.localAddress, Ecn.NotEct, rt.core.now)
                                } finally {
                                    data.close()
                                }
                            }
                            if (reader == EarlyReader.CancelledInItsFlush) {
                                (p.server as EndpointLoop).withFlushLockForTest {
                                    // it takes the bytes from the core, then waits for the lock
                                    val cut = launch(start = CoroutineStart.UNDISPATCHED) { first.input.awaitContent() }
                                    assertEquals(3, first.input.availableForRead, "taken from the core")
                                    assertTrue(cut.isActive, "it waits in its flush")
                                    cut.cancelAndJoin()
                                    assertEquals(3, first.input.readAvailable(buf, 0, buf.size))
                                    assertTrue(first.receivedEarly, "its data came in 0-RTT, and no event was drained")
                                }
                            } else {
                                assertEquals(3, first.input.readAvailable(buf, 0, buf.size))
                            }
                        }
                    }
                    assertTrue(first.receivedEarly, "its data came in 0-RTT")
                    assertEquals(false, c.isHandshakeComplete)
                    p.net.lose = null
                    p.net.release(p.clientIo.localAddress)
                    c.awaitHandshake()
                    assertTrue(first.receivedEarly, "and stays so after the handshake")
                    second.close()
                }
            }
        }

    /** Every native key a 1-RTT and a 0-RTT connection made is freed by the time both endpoints closed (found by the soak harness). */
    @Test fun keysOfResumedConnectionsAreFreed(): Unit =
        runBlocking {
            for (early in listOf(false, true)) {
                val before = Ksl.liveObjects()[KslConst.LIVE_KEY]
                val p = ApiPair.open(crypto = KslQuicCrypto, serverEarlyData = true)
                withTimeout(20.seconds) {
                    val server =
                        async {
                            repeat(4) {
                                val c = p.server.accept()
                                val s = c.acceptStream()
                                val got = s.input.readAll()
                                s.output.writeFully(got.encodeToByteArray())
                                s.output.flushAndClose()
                                c.closed.await()
                            }
                        }
                    val sessions = (p.client as EndpointLoop).sessions
                    repeat(4) {
                        val c =
                            if (early) {
                                p.client.connectEarly(p.server.localAddress, clientConfig())
                            } else {
                                p.client.connect(p.server.localAddress, QuicClientConfig.Builder(CoreFixtures.client()).build())
                            }
                        assertEquals("x$it", c.echo("x$it"))
                        c.awaitHandshake()
                        if (early) while (sessions.size() == 0) yield()
                        c.close()
                    }
                    server.await()
                }
                p.client.closeAndJoin()
                p.server.closeAndJoin()
                // other tests' endpoints may still be finishing their close (they only free keys): never more than before
                val after = Ksl.liveObjects()[KslConst.LIVE_KEY]
                assertTrue(
                    after <= before,
                    "native keys left after ${if (early) "0-RTT" else "1-RTT"} connections: $before before, $after after",
                )
            }
        }

    @Test fun streamsOpenedEarlyAndAfterTheHandshake(): Unit =
        runBlocking {
            ApiPair.open(crypto = KslQuicCrypto, serverEarlyData = true).use { p ->
                withTimeout(20.seconds) {
                    val server =
                        async {
                            repeat(2) {
                                val c = p.server.accept()
                                repeat(if (it == 0) 1 else 2) {
                                    val s = c.acceptStream()
                                    if (s.id and 2L != 0L) {
                                        launch { s.input.readAll() } // the uni stream ends only after the echo
                                    } else {
                                        val got = s.input.readAll()
                                        s.output.writeFully("$got!".encodeToByteArray())
                                        s.output.flushAndClose()
                                    }
                                }
                            }
                        }
                    val first = p.client.connect(p.server.localAddress, clientConfig())
                    assertEquals("one!", first.echo("one"))
                    val sessions = (p.client as EndpointLoop).sessions
                    while (sessions.size() == 0) yield()
                    first.close()
                    val second = p.client.connectEarly(p.server.localAddress, clientConfig())
                    val u = second.openUni()
                    u.output.writeFully("control".encodeToByteArray())
                    u.output.flush()
                    second.awaitHandshake()
                    assertEquals("after!", second.echo("after"), "a stream opened after the handshake on a 0-RTT connection")
                    u.output.flushAndClose()
                    server.await()
                }
            }
        }

    /** Datagrams of a connection in 0-RTT: the ticket remembers the server's support and size, and they leave with the first flight. */
    @Test fun datagramsLeaveIn0Rtt(): Unit =
        runBlocking {
            ApiPair.open(crypto = KslQuicCrypto, serverEarlyData = true).use { p ->
                withTimeout(20.seconds) {
                    ticketFrom(p)
                    val received = CompletableDeferred<List<Int>>()
                    val server =
                        async {
                            val c = p.server.accept()
                            received.complete(
                                c.datagrams
                                    .take(2)
                                    .toList()
                                    .map { it.data.size },
                            )
                            c
                        }
                    p.net.hold(p.clientIo.localAddress) // no answer reaches the client before the server read the datagrams
                    val second = p.client.connectEarly(p.server.localAddress, clientConfig())
                    assertTrue(second.peerSupportsDatagrams)
                    val size = second.maxDatagramSize.value
                    assertTrue(size > 1100, "$size")
                    assertEquals(DatagramSendResult.Sent, second.trySendDatagram(ByteArray(size)))
                    second.sendDatagram(ByteArray(5))
                    assertEquals(DatagramSendResult.TooLarge(size), second.trySendDatagram(ByteArray(size + 1)))
                    assertEquals(listOf(5, size), received.await().sorted())
                    assertEquals(false, second.isHandshakeComplete)
                    p.net.release(p.clientIo.localAddress)
                    second.awaitHandshake()
                    assertEquals(true, second.earlyDataAccepted)
                    second.close()
                    server.await()
                }
            }
        }

    /**
     * The server refuses the 0-RTT and takes no datagrams any more: those still queued (the congestion window let only some leave) are
     * dropped, none is sent, and the connection goes on.
     */
    @Test fun negative_datagramsQueuedEarlyAreDroppedWhenTheServerTakesNone(): Unit =
        runBlocking {
            ApiPair.open(crypto = KslQuicCrypto, serverEarlyData = true).use { p ->
                withTimeout(20.seconds) {
                    ticketFrom(p)
                    val server = p.restartServer(quicConfig { datagrams { maxFrameSize = null } }, KslQuicCrypto)
                    try {
                        val serving =
                            async {
                                val s = server.accept().acceptStream()
                                s.output.writeFully(s.input.readAll().encodeToByteArray())
                                s.output.flushAndClose()
                            }
                        p.net.hold(p.clientIo.localAddress)
                        val second = p.client.connectEarly(server.localAddress, clientConfig())
                        val rt = second as ConnectionRuntime
                        repeat(30) { assertEquals(DatagramSendResult.Sent, second.trySendDatagram(ByteArray(1000))) }
                        while (withContext(rt.loopDispatcherForTest) { rt.core.zeroRttPacketsSealed } == 0L) yield()
                        assertTrue(rt.datagramsQueuedForTest > 0, "the window took all of them")
                        p.net.release(p.clientIo.localAddress)
                        second.awaitHandshake()
                        assertEquals(false, second.earlyDataAccepted)
                        assertEquals(false, second.peerSupportsDatagrams)
                        assertEquals(0, second.maxDatagramSize.value)
                        while (rt.datagramsQueuedForTest > 0) yield()
                        assertEquals(
                            DatagramSendResult.Unsupported(DatagramUnsupportedReason.PeerDoesNotSupport),
                            second.trySendDatagram(ByteArray(1)),
                        )
                        assertEquals("on", second.echo("on"))
                        serving.await()
                        second.close()
                    } finally {
                        server.close()
                    }
                }
            }
        }

    /**
     * RFC 9001 section 4.6.2: the server restarted with another configuration and rejects the ticket's 0-RTT; the stream
     * opened early fails with [QuicException.StreamError.EarlyDataRejected] (the client "MUST reset the state of all
     * streams"), nothing of it reaches the server, and the connection serves a new stream.
     */
    @Test fun rejectedZeroRttFailsEarlyStreamsAndTheConnectionGoesOn(): Unit =
        runBlocking {
            ApiPair.open(crypto = KslQuicCrypto, serverEarlyData = true).use { p ->
                withTimeout(20.seconds) {
                    val firstServer =
                        async {
                            val c = p.server.accept()
                            val s = c.acceptStream()
                            s.output.writeFully(s.input.readAll().encodeToByteArray())
                            s.output.flushAndClose()
                        }
                    val first = p.client.connect(p.server.localAddress, clientConfig())
                    assertEquals("one", first.echo("one"))
                    val sessions = (p.client as EndpointLoop).sessions
                    while (sessions.size() == 0) yield()
                    first.close()
                    firstServer.await()
                    val server = p.restartServer(quicConfig { flowControl { initialConnectionWindow = 700_000 } }, KslQuicCrypto)
                    try {
                        val seen = mutableListOf<String>()
                        val serving =
                            async {
                                val c = server.accept()
                                val s = c.acceptStream()
                                val got = s.input.readAll()
                                seen += got
                                s.output.writeFully("$got!".encodeToByteArray())
                                s.output.flushAndClose()
                            }
                        // the server's answers wait until the early stream is written: it must leave in 0-RTT
                        p.net.hold(p.clientIo.localAddress)
                        val second = p.client.connectEarly(server.localAddress, clientConfig())
                        val early = second.openBidi()

                        // its datagram group, as HTTP/3 reports one
                        @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                        second.startDatagramGroup(early.id)

                        // asked for before the rejection: the drop completes it (ReceiveAbortedTest has the reset and the FIN)
                        @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                        val aborted = early.receiveAborted!!
                        early.output.writeFully("two".encodeToByteArray())
                        early.output.flushAndClose()
                        assertEquals(false, second.isHandshakeComplete)
                        p.net.release(p.clientIo.localAddress)
                        val e = assertFailsWith<QuicException.StreamError.EarlyDataRejected> { early.input.readAll() }
                        assertEquals(early.id, assertIs<QuicException.StreamError.EarlyDataRejected>(aborted.await()).streamId)
                        assertEquals(early.id, e.streamId)
                        val rt = second as ConnectionRuntime
                        assertEquals(
                            listOf(0, 0, 0),
                            withContext(rt.loopDispatcherForTest) { rt.datagramGroupsForTest },
                            "its datagram group is left",
                        )
                        // negative: the FIN left in 0-RTT, but the rejection dropped the stream, so its size never stood
                        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                        assertFailsWith<QuicException.StreamError.EarlyDataRejected> { early.sentFinalSize!!.await() }
                        second.awaitHandshake()
                        assertEquals(false, second.earlyDataAccepted)
                        assertEquals("three!", second.echo("three"), "a new stream after the rejection")
                        serving.await()
                        assertEquals(listOf("three"), seen, "nothing of the rejected stream reached the server")
                        second.close()
                    } finally {
                        server.close()
                    }
                }
            }
        }

    /** The rejection reaches every early stream, `earlyDataAccepted` and the listener, whatever the application's handlers throw. */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class, kotlinx.coroutines.InternalCoroutinesApi::class)
    @Test
    fun negative_rejectionWithHandlersThatThrowReachesEveryStream(): Unit =
        runBlocking {
            val told = CompletableDeferred<ZeroRttOutcome>()
            val listener =
                object : io.kuicksilver.quic.ConnectionListener {
                    override fun onZeroRtt(
                        connection: io.kuicksilver.quic.ConnectionInfo,
                        outcome: ZeroRttOutcome,
                    ) {
                        told.complete(outcome)
                    }
                }
            ApiPair.open(crypto = KslQuicCrypto, serverEarlyData = true, clientListener = listener).use { p ->
                withTimeout(20.seconds) {
                    ticketFrom(p)
                    val server = p.restartServer(quicConfig { flowControl { initialConnectionWindow = 700_000 } }, KslQuicCrypto)
                    try {
                        launch {
                            runCatching {
                                val s = server.accept().acceptStream()
                                s.output.writeFully(s.input.readAll().encodeToByteArray())
                                s.output.flushAndClose()
                            }
                        }
                        p.net.hold(p.clientIo.localAddress)
                        val second = p.client.connectEarly(server.localAddress, clientConfig())
                        val streams = List(3) { second.openBidi() }
                        for (st in streams.take(2)) {
                            for (d in listOf(st.sentFinalSize!!, st.receivedFinalSize!!, st.receiveAborted!!)) {
                                d.invokeOnCompletion { throw IllegalStateException("handler (test)") }
                            }
                        }
                        for (st in streams) {
                            st.output.writeFully("early".encodeToByteArray())
                            st.output.flush()
                        }
                        p.net.release(p.clientIo.localAddress)
                        for (st in streams) {
                            assertFailsWith<QuicException.StreamError.EarlyDataRejected> { st.sentFinalSize!!.await() }
                            assertFailsWith<QuicException.StreamError.EarlyDataRejected> { st.receivedFinalSize!!.await() }
                            assertFailsWith<QuicException.StreamError.EarlyDataRejected> { st.awaitSendStopped() }
                            st.awaitFinished()
                        }
                        assertEquals(ZeroRttOutcome.Rejected, told.await())
                        second.awaitHandshake()
                        assertEquals(false, second.earlyDataAccepted)
                        assertEquals("three", second.echo("three"), "a new stream after the rejection")
                        second.close()
                    } finally {
                        server.close()
                    }
                }
            }
        }

    /**
     * QC-1 (review 2026-10-28): the core drops the early streams and restarts their IDs while it handles the server's
     * flight; the runtime learns it when it drains the events, after the flush that follows. A flush stalled in a socket
     * send (a socket without room) parks the receive path in between. A stream opened in that window takes the
     * freed ID 0: it must get a wrapper of its own, not the early stream's, and a reset the application issues on the
     * early stream meanwhile must not reach the new one.
     */
    @Test fun streamOpenedBeforeTheRuntimeSawTheRejectionIsItsOwn(): Unit =
        runBlocking {
            ApiPair.open(crypto = KslQuicCrypto, serverEarlyData = true).use { p ->
                withTimeout(20.seconds) {
                    val firstServer =
                        async {
                            val c = p.server.accept()
                            val s = c.acceptStream()
                            s.output.writeFully(s.input.readAll().encodeToByteArray())
                            s.output.flushAndClose()
                        }
                    val first = p.client.connect(p.server.localAddress, clientConfig())
                    assertEquals("one", first.echo("one"))
                    val loop = p.client as EndpointLoop
                    while (loop.sessions.size() == 0) yield()
                    first.close()
                    firstServer.await()
                    val server = p.restartServer(quicConfig { flowControl { initialConnectionWindow = 700_000 } }, KslQuicCrypto)
                    try {
                        val seen = mutableListOf<String>()
                        val serving =
                            async {
                                val c = server.accept()
                                val s = c.acceptStream()
                                val got = s.input.readAll()
                                seen += got
                                s.output.writeFully("$got!".encodeToByteArray())
                                s.output.flushAndClose()
                            }
                        p.net.hold(p.clientIo.localAddress)
                        val second = p.client.connectEarly(server.localAddress, clientConfig()) as ConnectionRuntime
                        val early = second.openBidi()
                        early.output.writeFully("two".encodeToByteArray())
                        early.output.flushAndClose()
                        assertEquals(false, second.isHandshakeComplete)
                        // the flush that follows the core's rejection stalls in a send before it drains the events
                        val reached = CompletableDeferred<Unit>()
                        val gate = CompletableDeferred<Unit>()
                        p.clientIo.beforeSend = {
                            if (!reached.isCompleted && !second.core.streams.isOpen(early.id)) {
                                reached.complete(Unit)
                                gate.await()
                            }
                        }
                        p.net.release(p.clientIo.localAddress)
                        reached.await()
                        val opening = async { second.openBidi() }
                        // open() took the freed ID and now waits for the stalled flush
                        while (!withContext(second.loopDispatcherForTest) { second.core.streams.isOpen(early.id) }) yield()
                        early.reset(9) // the application gives the early stream up before it learnt of the rejection
                        withContext(second.loopDispatcherForTest) {} // the launched reset ran
                        p.clientIo.beforeSend = null
                        gate.complete(Unit)
                        val fresh = opening.await()
                        assertEquals(early.id, fresh.id, "the rejection freed the ID")
                        assertNotSame(early, fresh, "the new stream got the early stream's wrapper")
                        withContext(second.loopDispatcherForTest) {
                            assertSame<Any?>(fresh, second.streams[fresh.id], "the core's live stream has its wrapper")
                        }
                        assertFailsWith<QuicException.StreamError.EarlyDataRejected> { early.input.readAll() }
                        fresh.output.writeFully("three".encodeToByteArray())
                        fresh.output.flushAndClose()
                        assertEquals("three!", fresh.input.readAll(), "the early stream's reset reached the new stream")
                        serving.await()
                        assertEquals(listOf("three"), seen)
                        second.close()
                    } finally {
                        server.close()
                    }
                }
            }
        }

    /**
     * Found by the 0-RTT runtime invariant test. RFC 9001 section 4.6.2: the client "MUST reset the state of all streams,
     * including application state bound to those streams". A STOP_SENDING watcher (`awaitSendStopped`, which HTTP/3 keeps on
     * each critical stream) on a stream the rejection dropped waited for the rest of the connection; it now ends with
     * [QuicException.StreamError.EarlyDataRejected].
     */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    @Test
    fun negative_sendStoppedWatcherOfARejectedStreamEnds(): Unit =
        runBlocking {
            ApiPair.open(crypto = KslQuicCrypto, serverEarlyData = true).use { p ->
                withTimeout(20.seconds) {
                    val firstServer =
                        async {
                            val c = p.server.accept()
                            val s = c.acceptStream()
                            s.output.writeFully(s.input.readAll().encodeToByteArray())
                            s.output.flushAndClose()
                        }
                    val first = p.client.connect(p.server.localAddress, clientConfig())
                    assertEquals("one", first.echo("one"))
                    val sessions = (p.client as EndpointLoop).sessions
                    while (sessions.size() == 0) yield()
                    first.close()
                    firstServer.await()
                    val server = p.restartServer(quicConfig { flowControl { initialConnectionWindow = 700_000 } }, KslQuicCrypto)
                    try {
                        p.net.hold(p.clientIo.localAddress)
                        val second = p.client.connectEarly(server.localAddress, clientConfig())
                        val early = second.openUni()
                        early.output.writeFully("control".encodeToByteArray())
                        early.output.flush()
                        val watcher = async { runCatching { early.awaitSendStopped() }.exceptionOrNull() }
                        p.net.release(p.clientIo.localAddress)
                        second.awaitHandshake()
                        assertEquals(false, second.earlyDataAccepted)
                        val e = withTimeoutOrNull(5.seconds) { watcher.await() }
                        assertIs<QuicException.StreamError.EarlyDataRejected>(e, "the watcher of the dropped stream ended")
                        assertTrue(second.closed.isActive, "the connection goes on")
                        second.close()
                    } finally {
                        server.close()
                    }
                }
            }
        }

    @Test fun requiredWithoutTicketFails(): Unit =
        runBlocking {
            ApiPair.open(crypto = KslQuicCrypto, serverEarlyData = true).use { p ->
                withTimeout(20.seconds) {
                    assertFailsWith<QuicException.ConnectionLost.ZeroRttRejected> {
                        p.client.connectEarly(p.server.localAddress, clientConfig(EarlyDataState.Required))
                    }
                }
            }
        }

    @Test fun earlyDataDisabledByDefault(): Unit =
        runBlocking {
            ApiPair.open(crypto = KslQuicCrypto).use { p ->
                withTimeout(20.seconds) {
                    val server = async { p.server.accept() }
                    val c = p.client.connectEarly(p.server.localAddress, QuicClientConfig.Builder(CoreFixtures.client()).build())
                    assertTrue(server.await().earlyDataAccepted == null && c.earlyDataAccepted == null)
                    assertEquals(0, (p.client as EndpointLoop).sessions.size(), "no tickets kept without the opt-in")
                }
            }
        }
}
