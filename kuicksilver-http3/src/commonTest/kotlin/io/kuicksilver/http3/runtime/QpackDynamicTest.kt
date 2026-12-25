// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readFully
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.frame.ControlFrames
import io.kuicksilver.http3.frame.FrameHeaders
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.frame.SettingsId
import io.kuicksilver.http3.frame.StreamType
import io.kuicksilver.http3.frame.VarInt
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.qpack.QpackEncoder
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.awaitSendStopped
import io.kuicksilver.quic.inputTakenForTest
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.readAhead
import io.kuicksilver.quic.receivedAll
import io.kuicksilver.quic.sendCredit
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Delay
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestDispatcher
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

class QpackDynamicTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val dyn = http3Settings { qpack { enableDynamicTable() } }
    private val headers =
        Http3Headers.of(
            "user-agent" to "kuicksilver-test/1.0 (dynamic table)",
            "x-request-context" to "tenant=alpha; region=eu-west-3; build=12345",
        )

    @Test fun dynamicTableUsedWhenBothEnable() =
        h3Test {
            H3Pair.open(clientSettings = dyn, serverSettings = dyn).useScoped { p ->
                p.client.peerSettings
                    .filterNotNull()
                    .first()
                launch {
                    repeat(20) {
                        p.server
                            .acceptRequest()
                            .respond(200, headers)
                            .finish()
                    }
                }
                val sizes =
                    (0 until 20).map {
                        p.client.request(get("/same", headers)).also { it.body.readAllBytesQuietly() }
                        p.client.session.qpack.lastEncodedSize
                    }
                assertTrue(sizes.drop(1).max() * 10 < sizes[0] * 3, "sizes $sizes")
                assertTrue(p.client.session.qpack.encoderInserts > 0 && p.server.session.qpack.encoderInserts > 0)
            }
        }

    /**
     * RFC 9204 section 3.2.4 indexes the dynamic table by the count of inserts, so both ends must have every insert in
     * the order it was made. An insert is in our encoder's table the moment a field section is encoded; its instruction
     * then goes out on the encoder stream whatever becomes of the caller. Here the caller is cancelled while the
     * instructions of its request wait to be written: they are still written, and the requests after it, which use the
     * entries, decode at the server to the same fields. Lost with the caller, every later insert had the wrong index at
     * the server.
     */
    @Test fun negative_aCallerCancelledWithItsInsertsUnwrittenStillSendsThem() =
        h3Test {
            H3Pair.open(clientSettings = dyn, serverSettings = dyn).useScoped { p ->
                p.client.peerSettings
                    .filterNotNull()
                    .first()
                p.server.peerSettings
                    .filterNotNull()
                    .first()
                val session = p.client.session
                val held = CompletableDeferred<Unit>()
                val release = CompletableDeferred<Unit>()
                session.beforeEncoderInstructionsForTest = {
                    // the encoder stream may still carry an instruction of its own (the table capacity the peer's
                    // settings allow) when the request starts: only the request's inserts are held
                    if (withContext(session.dispatcher) { session.qpack.encoderInserts } > 0) {
                        held.complete(Unit)
                        release.await()
                    }
                }
                val call = launch(start = CoroutineStart.UNDISPATCHED) { p.client.request(get("/cancelled", headers)) }
                withTimeout(5.seconds) { held.await() }
                val made = withContext(session.dispatcher) { session.qpack.encoderInserts }
                assertTrue(made > 0, "the request made inserts")
                call.cancel()
                call.join()
                session.beforeEncoderInstructionsForTest = null
                release.complete(Unit)
                val other = Http3Headers.of("x-other" to "a second value that is inserted after the first ones")
                val seen = ArrayList<Http3Headers>()
                launch {
                    repeat(3) {
                        val r = p.server.acceptRequest()
                        seen += r.headers
                        r.respond(200).finish()
                    }
                }
                for (h in listOf(other, headers, other)) {
                    p.client
                        .request(get("/next", h))
                        .body
                        .readAllBytesQuietly()
                }
                assertEquals(
                    listOf(other, headers, other).map { it.fields.toSet() },
                    seen.map { s -> s.fields.filter { f -> f.first.startsWith("x-") || f.first == "user-agent" }.toSet() },
                )
                awaitCondition("the server's table holding every insert the client made") {
                    val ours = withContext(session.dispatcher) { session.qpack.encoderTableForTest() }
                    val theirs =
                        withContext(p.server.session.dispatcher) {
                            p.server.session.qpack
                                .decoderTableForTest()
                        }
                    ours.first == theirs.first && ours.third == theirs.third
                }
                assertFalse(session.closed.isCompleted, "the connection is open")
            }
        }

    /**
     * The connection ends while an encode waits for its instructions to be written, and an encode comes after the writer
     * is gone: neither waits for a write that cannot happen any more; both fail with the connection's reason.
     */
    @Test fun negative_encodesWaitingForTheEncoderStreamEndWithTheConnection() =
        h3Test {
            H3Pair.open(clientSettings = dyn, serverSettings = dyn).useScoped { p ->
                p.client.peerSettings
                    .filterNotNull()
                    .first()
                val session = p.client.session
                val held = CompletableDeferred<Unit>()
                session.beforeEncoderInstructionsForTest = {
                    held.complete(Unit)
                    awaitCancellation() // the writer never gets to write
                }
                val call = async(start = CoroutineStart.UNDISPATCHED) { runCatching { p.client.request(get("/held", headers)) } }
                withTimeout(5.seconds) { held.await() }
                assertTrue(session.encoderQueuedForTest > 0, "instructions wait in the queue")
                p.client.close()
                val failure = withTimeout(5.seconds) { call.await() }.exceptionOrNull()
                assertTrue(failure is Http3Exception, "the waiting request failed with $failure")
                withTimeout(5.seconds) { session.job.join() }
                assertEquals(0L, session.encoderQueuedForTest, "nothing is left queued")
                val late =
                    runCatching {
                        withTimeout(5.seconds) {
                            withContext(session.dispatcher) {
                                session.qpack.encode(
                                    8,
                                    listOf("x-late" to "an insert after the connection's end"),
                                )
                            }
                        }
                    }.exceptionOrNull()
                assertTrue(late is Http3Exception, "an encode with an insert after the end fails with the connection's reason: $late")
            }
        }

    /**
     * A Stream Cancellation made by a coroutine that is already cancelled still goes out (review 2026-10-28 quic-h3.md R1): a
     * body pump whose own cancellation brought it to its catch (a request whose trailers were refused cancels it) is such a
     * coroutine, and withContext's entry check threw there, which runCatching hid. The peer's encoder then kept the stream's
     * references (entries it cannot evict, a blocked-stream slot it never gets back).
     */
    @Test fun streamCancellationFromACancelledCoroutineGoesOut() =
        h3Test {
            H3Pair.open(clientSettings = dyn, serverSettings = dyn).useScoped { p ->
                p.client.peerSettings
                    .filterNotNull()
                    .first()
                p.server.peerSettings
                    .filterNotNull()
                    .first()
                val st =
                    p.client.session.quic
                        .openBidi()
                launch(start = CoroutineStart.UNDISPATCHED) {
                    coroutineContext.job.cancel()
                    runCatching { p.client.session.cancelSections(st) }
                }.join()
                assertEquals(1L, withContext(p.client.session.dispatcher) { p.client.session.qpack.streamCancellationsMade }, "made")
                awaitCondition("the server's encoder receiving the Stream Cancellation") {
                    p.server.session.qpack.peerStreamCancellations >=
                        1L
                }
            }
        }

    /**
     * Decoder-stream bytes drained by a flush that a cancelled coroutine runs are not lost (review 2026-10-28 quic-h3.md R2):
     * the drain took every pending instruction, other streams' included, and the write then threw at its hop to the
     * dispatcher. A QPACK cancellation made by a cancelled coroutine, then one made normally: the peer gets both.
     */
    @Test fun decoderStreamBytesDrainedByACancelledFlushStillGoOut() =
        h3Test {
            H3Pair.open(clientSettings = dyn, serverSettings = dyn).useScoped { p ->
                p.client.peerSettings
                    .filterNotNull()
                    .first()
                p.server.peerSettings
                    .filterNotNull()
                    .first()
                val qpack = p.client.session.qpack
                launch(start = CoroutineStart.UNDISPATCHED) {
                    coroutineContext.job.cancel()
                    runCatching { withContext(p.client.session.dispatcher + NonCancellable) { qpack.cancelStream(4) } }
                }.join()
                launch(start = CoroutineStart.UNDISPATCHED) {
                    withContext(p.client.session.dispatcher) {
                        coroutineContext.job.cancel()
                        runCatching { qpack.cancelStream(8) }
                    }
                }.join()
                withContext(p.client.session.dispatcher) { qpack.cancelStream(12) }
                awaitCondition("the server's encoder receiving all three Stream Cancellations") {
                    p.server.session.qpack.peerStreamCancellations >= 3L
                }
                assertEquals(3L, p.server.session.qpack.peerStreamCancellations)
            }
        }

    /**
     * The decoder stream's output never makes its caller wait (review S1 of 1d574fc8 and adcfc423): a peer that grants our
     * decoder stream no more credit (it never reads it) used to block every QPACK cancellation, which runs NonCancellable,
     * so a request could no longer be cancelled. With 64 bytes of stream credit and a 1 KiB send buffer, a thousand
     * cancellations each return at once and the connection lives.
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    @Test
    fun qpackCancellationsDoNotWaitForDecoderStreamCredit() =
        h3Test {
            QuicPair.open(serverQuic = quicConfig { flowControl { initialStreamWindow = 64 } }).use { q ->
                val (c, s) = q.connect(quicConfig { flowControl { maxSendBuffer = 1024 } })
                RawPeer(s).openControl() // and never reads the client's streams
                val client = Http3Connection.client(c, dyn)
                // outside the test's scope: a regression that blocks in a NonCancellable section cannot be cancelled, and the
                // test must fail with its message, not hang waiting for it
                val done = kotlin.concurrent.atomics.AtomicInt(0)
                val cancels =
                    kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.Default).launch {
                        for (i in 0 until 1000) {
                            withContext(client.session.dispatcher) { client.session.qpack.cancelStream(4L * i) }
                            done.addAndFetch(1)
                        }
                    }
                withTimeoutOrNull(10.seconds) { cancels.join() }
                    ?: error("QPACK cancellations waited for credit on the decoder stream: ${done.load()} of 1000 returned in 10 s")
                assertFalse(client.closed.isCompleted, "the connection ended")
            }
        }

    /** Decoder-stream bytes the peer does not take pile up only to a bound: past it the connection ends with H3_EXCESSIVE_LOAD. */
    @Test fun negative_decoderStreamBytesThePeerDoesNotTakeAreBounded() =
        h3Test {
            QuicPair.open(serverQuic = quicConfig { flowControl { initialStreamWindow = 64 } }).use { q ->
                val (c, s) = q.connect(quicConfig { flowControl { maxSendBuffer = 1024 } })
                RawPeer(s).openControl()
                val client = Http3Connection.client(c, dyn)
                client.session.decoderQueueLimit = 512
                for (i in 0 until 1000) withContext(client.session.dispatcher) { client.session.qpack.cancelStream(4L * i) }
                val end =
                    withTimeoutOrNull(5.seconds) { client.closed.await() }
                        ?: error("the connection still lives with more than 512 decoder-stream bytes queued")
                assertEquals(Http3ErrorCode.EXCESSIVE_LOAD, (end as Http3Exception.Protocol).h3Code)
            }
        }

    /** Runs on [base]; while [aside] is a list, what is dispatched here waits in it instead. */
    @OptIn(kotlinx.coroutines.InternalCoroutinesApi::class)
    private class HeldDispatcher(
        private val base: TestDispatcher,
    ) : CoroutineDispatcher(),
        Delay by base {
        var aside: ArrayList<Runnable>? = null

        override fun dispatch(
            context: CoroutineContext,
            block: Runnable,
        ) {
            aside?.add(block) ?: base.dispatch(context, block)
        }
    }

    /**
     * A write of ours that meets the peer's STOP_SENDING on our control, QPACK encoder or decoder stream is the closing of a
     * critical stream: RFC 9114 section 6.2.1 and RFC 9204 section 4.2 make that a connection error
     * H3_CLOSED_CRITICAL_STREAM (review S-b; before, the failed write ended the connection with H3_INTERNAL_ERROR). The
     * coroutine that watches for the stop ends the connection with the same code
     * ([negative_aStoppedCriticalStreamEndsTheConnectionWithoutAWrite]): here it is set aside, so only the write can.
     */
    @Test fun negative_aStoppedCriticalStreamIsClosedCriticalStream() {
        for (target in listOf(StreamType.CONTROL, StreamType.QPACK_ENCODER, StreamType.QPACK_DECODER)) {
            virtualTest(sessions = ::HeldDispatcher) {
                val (c, s) = connect(quicPair())
                val client = now { Http3Connection.client(c, dyn) }
                val session = client.session
                val stream =
                    now {
                        RawPeer(s).openControl(
                            listOf(SettingsId.QPACK_MAX_TABLE_CAPACITY to 4096L, SettingsId.QPACK_BLOCKED_STREAMS to 16L),
                        )
                        var st = s.acceptStream()
                        while (st.readVarInt() != target) st = s.acceptStream()
                        st
                    }
                // the encoder makes no insert once it knows its stream was stopped (no credit): its write is under way before
                val underWay = target == StreamType.QPACK_ENCODER
                val writer = CompletableDeferred<Unit>()
                session.beforeEncoderInstructionsForTest = { writer.await() }
                val write =
                    scope.async(start = CoroutineStart.LAZY) {
                        runCatching {
                            withContext(session.dispatcher) {
                                when (target) {
                                    StreamType.CONTROL -> session.sendControl(FrameType.GOAWAY, ControlFrames.goAwayPayload(0))
                                    StreamType.QPACK_ENCODER -> session.qpack.encode(0, listOf("x-unique" to "a value to insert"))
                                    else -> session.qpack.cancelStream(0)
                                }
                            }
                        }
                    }
                if (underWay) write.start()
                scheduler.runCurrent()
                assertEquals(underWay, session.encoderQueuedForTest > 0, "the encoder's instructions wait for their writer")
                val held = sessionDispatcher as HeldDispatcher
                val watcher = ArrayList<Runnable>()
                held.aside = watcher
                now { stream.stopSending(0x3ff) }
                held.aside = null
                assertEquals(1, watcher.size, "the stop woke the coroutine that watches for it, and nothing else")
                assertFalse(client.closed.isCompleted)
                writer.complete(Unit)
                write.start()
                scheduler.runCurrent()
                assertTrue(write.isCompleted, "type $target: the write still waits")
                // the decoder stream's writer has the failure: a cancellation does not wait for its instruction
                assertEquals(target != StreamType.QPACK_DECODER, write.getCompleted().isFailure, "type $target: $write")
                assertTrue(client.closed.isCompleted, "type $target: the write that met the stop left the connection open")
                val end = assertIs<Http3Exception.Protocol>(client.closed.getCompleted())
                assertEquals(Http3ErrorCode.CLOSED_CRITICAL_STREAM, end.h3Code, "type $target: $end")
                assertEquals(Initiator.Local, end.initiator)
                assertEquals(Http3ErrorCode.CLOSED_CRITICAL_STREAM, now { peerSawClose(s) }, "type $target: what the peer is told")
                watcher.forEach { held.dispatch(EmptyCoroutineContext, it) }
            }
        }
    }

    /**
     * A STOP_SENDING on one of our critical streams ends the connection with H3_CLOSED_CRITICAL_STREAM by itself, without a
     * later write of ours meeting it (RFC 9114 section 6.2.1, RFC 9204 section 4.2: "closed at any point"; review S1 of
     * 286f66eb, which noticed the stop only at the next write there).
     */
    @Test fun negative_aStoppedCriticalStreamEndsTheConnectionWithoutAWrite() =
        h3Test {
            for (target in listOf(StreamType.CONTROL, StreamType.QPACK_ENCODER, StreamType.QPACK_DECODER)) {
                QuicPair.open().use { q ->
                    val (c, s) = q.connect()
                    RawPeer(s).openControl()
                    launch {
                        runCatching {
                            while (true) {
                                val st = s.acceptStream()
                                if (st.readVarInt() == target) st.stopSending(0x3ff)
                            }
                        }
                    }
                    // the stop can also come while the critical streams are still being opened: then client() itself fails
                    // with the same error (see negative_aStopWhileOpeningStartsNoSecondAttempt), which is the same outcome
                    val end =
                        withTimeoutOrNull(5.seconds) {
                            val client =
                                try {
                                    Http3Connection.client(c, dyn)
                                } catch (e: Http3Exception) {
                                    return@withTimeoutOrNull e
                                }
                            client.closed.await()
                        } ?: error("the connection still lives 5 s after the peer stopped critical stream type $target")
                    assertEquals(Http3ErrorCode.CLOSED_CRITICAL_STREAM, (end as Http3Exception.Protocol).h3Code, "type $target: $end")
                    coroutineContext.cancelChildren()
                }
            }
        }

    /**
     * A stop met while the critical streams are being opened ends the connection with H3_CLOSED_CRITICAL_STREAM and ends
     * the attempts too: no second one starts on a connection already closing. (When the attempt answered "open them
     * again", the closing session's cancellation still ended the loop in its wait for the handshake, so this passed then
     * too; it guards the end of the loop, whichever way it comes.)
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    @Test
    fun negative_aStopWhileOpeningStartsNoSecondAttempt() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                RawPeer(s).openControl()
                val starts = kotlin.concurrent.atomics.AtomicInt(0)
                val made = CompletableDeferred<H3Session>()
                H3Session.createdForTest = { session ->
                    if (!session.isServer && made.complete(session)) {
                        session.criticalAttemptHookForTest = { step, _ ->
                            if (step == H3Session.AttemptStep.Started && starts.addAndFetch(1) == 1) {
                                // what a write on a stream the peer stopped throws
                                throw io.kuicksilver.quic.QuicException.StreamError
                                    .Stopped(2, 0x3ff, io.kuicksilver.quic.Initiator.Peer)
                            }
                        }
                    }
                }
                try {
                    // the start fails with the connection
                    val start = runCatching { Http3Connection.client(c, dyn) }.exceptionOrNull() as? Http3Exception.Protocol
                    assertEquals(Http3ErrorCode.CLOSED_CRITICAL_STREAM, start?.h3Code, "the start: $start")
                    val session = made.await()
                    val end = session.closed.await() as Http3Exception.Protocol
                    assertEquals(Http3ErrorCode.CLOSED_CRITICAL_STREAM, end.h3Code, "$end")
                    // the attempts run on the session's one thread: whatever followed the failure there has run by now
                    withContext(session.dispatcher) {}
                    assertEquals(1, starts.load(), "no second attempt after the connection failed")
                } finally {
                    H3Session.createdForTest = null
                }
            }
        }

    @Test fun defaultIsStaticOnly() =
        h3Test {
            H3Pair.open().useScoped { p ->
                launch {
                    repeat(10) {
                        p.server
                            .acceptRequest()
                            .respond(200, headers)
                            .finish()
                    }
                }
                repeat(10) {
                    p.client
                        .request(get("/", headers))
                        .body
                        .readAllBytesQuietly()
                }
                assertEquals(0, p.client.session.qpack.encoderInserts)
                assertEquals(0, p.server.session.qpack.encoderInserts)
            }
        }

    /** A raw client with a dynamic-table encoder; [encoderStream] carries its instructions whenever the test decides. */
    private class DynClient(
        val quic: QuicConnection,
    ) {
        val raw = RawPeer(quic)
        val enc = QpackEncoder()
        lateinit var encoderStream: QuicStream

        suspend fun start(settings: List<Pair<Long, Long>> = emptyList()) {
            raw.openControl(settings)
            encoderStream = raw.uni(StreamType.QPACK_ENCODER)
            enc.onPeerSettings(4096, 16)
        }

        suspend fun sendEncoder(bytes: ByteArray) {
            encoderStream.output.writeFully(bytes)
            encoderStream.output.flush()
        }
    }

    /** Bytes of the server's QPACK decoder stream, collected in the background. */
    private fun kotlinx.coroutines.CoroutineScope.serverDecoderStream(c: QuicConnection): MutableStateFlow<ByteArray> {
        val got = MutableStateFlow(ByteArray(0))
        launch {
            runCatching {
                while (true) {
                    val s = c.acceptStream()
                    val t = s.readVarInt()
                    if (t ==
                        StreamType.QPACK_DECODER
                    ) {
                        launch {
                            runCatching {
                                val b = ByteArray(256)
                                while (true) {
                                    val n = s.input.readAvailable(b, 0, b.size)
                                    if (n <
                                        0
                                    ) {
                                        break
                                    }
                                    got.update { it + b.copyOf(n) }
                                }
                            }
                        }
                    }
                }
            }
        }
        return got
    }

    /**
     * RFC 9204 section 2.2.1: "While blocked, encoded field section data SHOULD remain in the blocked stream's flow-control
     * window". A request field section of about 10 KB that waits for an insert is not read off a 16 KiB stream window: the client
     * gets no credit back for it while another request on the connection is answered.
     */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    @Test
    fun blockedSectionStaysInTheStreamWindow() =
        h3Test {
            QuicPair.open(serverQuic = quicConfig { flowControl { initialStreamWindow = 16_384 } }).use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s, dyn)
                val raw = RawPeer(c)
                raw.openControl()
                // a static-only section with its prefix replaced: Required Insert Count 1 (encoded 2), Base 1
                val fields = GET + ("x-pad" to "v".repeat(12_000))
                val st = c.openBidi()
                val static = QpackEncoder().encode(st.id, fields)
                val block = byteArrayOf(0x02, 0x00) + static.copyOfRange(2, static.size)
                val frame = FrameHeaders.frame(FrameType.HEADERS, block)
                assertTrue(frame.size > 9_000, "${frame.size} bytes")
                st.output.writeFully(frame)
                st.output.flush()
                val left = 16_384L - frame.size
                // another request, answered: the server ran meanwhile, and a read of the blocked bytes would have sent credit
                launch { server.acceptRequest().respond(204).finish() }
                val other = c.openBidi()
                other.output.writeFully(raw.headers(other.id, GET))
                // the complete 204 stopped the rest of the request (RFC 9114 section 4.1) before its FIN left
                assertEquals(Http3ErrorCode.NO_ERROR, withTimeout(10.seconds) { other.awaitSendStopped() })
                other.finishRequest()
                other.input.readAllBytes()
                assertEquals(left, st.sendCredit(), "credit came back for a blocked section")
                st.reset(Http3ErrorCode.REQUEST_CANCELLED)
            }
        }

    /**
     * RFC 9204 section 2.2.1 behind a DATA frame read in pieces: trailers that wait for an insert follow 20 000 bytes of
     * DATA that arrive in two parts. The limit on what the transport takes is the end of the DATA frame, not a distance
     * from each read, so when the trailers block nothing past their prefix has been taken; they decode once the insert
     * arrives.
     */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    @Test
    fun blockedTrailersAfterDataInPiecesStayUnread() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s, dyn)
                val dc = DynClient(c)
                dc.start()
                val st = c.openBidi()
                val static = QpackEncoder()
                val body = ByteArray(20_000) { it.toByte() }
                val data = FrameHeaders.frame(FrameType.DATA, body)
                val head = FrameHeaders.frame(FrameType.HEADERS, static.encode(st.id, POST))
                st.output.writeFully(head + data.copyOf(8_000))
                st.output.flush()
                val req = withTimeout(5.seconds) { server.acceptRequest() } as ServerRequestImpl
                // the body ends only with the trailers (they come before the FIN): its 20 000 bytes, not its end
                val read = async { ByteArray(body.size).also { req.body.readFully(it, 0, it.size) } }
                // the rest of the DATA once the server read part of it, then trailers that need an insert, and FIN
                withTimeout(5.seconds) { while (req.stream.readAhead == Long.MAX_VALUE) delay(5) }
                val trailers = dc.enc.encode(st.id, listOf("x-trailer" to "after-the-insert"))
                val ins = dc.enc.drainEncoderStream()
                val trailersFrame = FrameHeaders.frame(FrameType.HEADERS, trailers)
                st.output.writeFully(data.copyOfRange(8_000, data.size) + trailersFrame)
                st.output.flushAndClose()
                assertContentEquals(body, withTimeout(5.seconds) { read.await() })
                // blocked on its prefix: nothing of the section beyond it was taken from the stream's window
                awaitBlocked(server, 1)
                assertTrue(!req.trailers.isCompleted, "the trailers wait for the insert")
                assertEquals(0L, req.stream.readAhead, "read ahead past the section's prefix")
                // what the transport gave up: the request's HEADERS, the DATA, the trailers' frame header and their one-byte
                // Required Insert Count prefix, and not a byte more
                val prefixEnd = head.size + data.size + (trailersFrame.size - trailers.size) + 1L
                assertEquals(prefixEnd, req.stream.inputTakenForTest, "taken past the trailers' prefix")
                dc.sendEncoder(ins)
                assertEquals("after-the-insert", withTimeout(5.seconds) { req.trailers.await() }?.get("x-trailer"))
            }
        }

    @Test fun blockedHeaderDecodedAfterLateInsert() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s, dyn)
                val dc = DynClient(c)
                dc.start()
                val decoderBytes = serverDecoderStream(c)
                val st = c.openBidi()
                val block = dc.enc.encode(st.id, GET + ("x-custom" to "late-insert-value"))
                val ins = dc.enc.drainEncoderStream()
                assertTrue(ins.isNotEmpty())
                st.output.writeFully(FrameHeaders.frame(FrameType.HEADERS, block))
                st.output.flushAndClose()
                val accepted = CompletableDeferred<String?>()
                launch { accepted.complete(server.acceptRequest().headers["x-custom"]) }
                awaitBlocked(server, 1)
                assertTrue(!accepted.isCompleted) // blocked: the entry is not there yet
                dc.sendEncoder(ins)
                assertEquals("late-insert-value", withTimeout(5.seconds) { accepted.await() })
                // Section Acknowledgment
                withTimeout(5.seconds) { while (!decoderBytes.value.contains((0x80 or st.id.toInt()).toByte())) delay(20) }
            }
        }

    /**
     * A datagram for a request that came whole (HEADERS and FIN received) but whose HEADERS are still QPACK-blocked is
     * dropped, not kept for it (review S2 of 62cef960): RFC 9297 section 2.1 has a datagram after the receive side closed
     * "silently dropped". It was kept, and the GET was then aborted with H3_DATAGRAM_ERROR once its HEADERS decoded.
     */
    @Test fun aDatagramForAWholeRequestWithBlockedHeadersIsDropped() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server =
                    Http3Connection.server(
                        s,
                        http3Settings {
                            qpack { enableDynamicTable() }
                            enableConnectProtocol = true
                            webTransport { enabled = true }
                        },
                    )
                val dc = DynClient(c)
                dc.start(io.kuicksilver.http3.webtransport.wtClientSettings)
                withTimeout(5.seconds) { server.peerSettings.filterNotNull().first() }
                val st = c.openBidi()
                val block = dc.enc.encode(st.id, GET + ("x-custom" to "late-insert-value"))
                val ins = dc.enc.drainEncoderStream()
                st.output.writeFully(FrameHeaders.frame(FrameType.HEADERS, block))
                st.output.flushAndClose()
                awaitCondition("the GET's HEADERS and FIN all arriving while its HEADERS are blocked") {
                    withContext(server.session.dispatcher) {
                        server.session.pendingHeaders[st.id]
                            ?.first
                            ?.receivedAll
                    } == true
                }
                c.sendDatagram(VarInt.encode(st.id / 4) + byteArrayOf(1))
                awaitCondition("the server receiving the datagram") {
                    withContext(server.session.dispatcher) { server.session.datagrams.receivedCount } > 0
                }
                assertEquals(0, withContext(server.session.dispatcher) { server.session.datagrams.pendingCount }, "the datagram was kept")
                val served = async { server.acceptRequest().respond(204).finish() }
                dc.sendEncoder(ins)
                val answer = ByteArray(64)
                val n = withTimeout(5.seconds) { st.input.readAvailable(answer, 0, answer.size) }
                assertTrue(n > 0, "the GET got no response")
                served.await()
            }
        }

    /** Waits until [n] streams of [server] wait for QPACK inserts: the condition a blocked section is tested under. */
    private suspend fun awaitBlocked(
        server: Http3Connection,
        n: Int,
    ) = awaitCondition(
        "$n blocked stream(s)",
    ) { withContext(server.session.dispatcher) { server.session.qpack.blockedStreamsForTest } == n }

    /** A field section that references dynamic entry 0 (RIC = 1, Base = 1) with nothing ever inserted. */
    private fun blockedSection(): ByteArray = byteArrayOf(0x02, 0x00, 0x80.toByte())

    @Test fun negative_qpackBlockedStreams() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s, dyn)
                RawPeer(c).openControl()
                peerMayHaveClosed {
                    repeat(17) {
                        val st = c.openBidi()
                        st.output.writeFully(FrameHeaders.frame(FrameType.HEADERS, blockedSection()))
                        st.output.flush()
                    }
                }
                assertEquals(Http3ErrorCode.QPACK_DECOMPRESSION_FAILED, peerSawClose(c))
                server.closed.await()
            }
        }

    /**
     * RFC 9204 section 2.1.2: a stream is blocked while its section's Required Insert Count is above our Insert Count,
     * and "an encoder MUST limit the number of streams that could become blocked to the value of
     * SETTINGS_QPACK_BLOCKED_STREAMS at all times". With a limit of 1: stream A is blocked at its section's prefix, its
     * insert arrives while the rest of its HEADERS is still on the way, and the encoder, within its limit, sends stream B
     * that needs a newer insert. A is no longer blocked then, so B is the one blocked stream, not a second one: no
     * QPACK_DECOMPRESSION_FAILED, and both requests arrive.
     */
    @Test fun negative_aSectionWhoseInsertsArrivedIsNoLongerCountedAsBlocked() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val server =
                    Http3Connection.server(
                        s,
                        http3Settings {
                            qpack {
                                maxTableCapacity = 4096
                                blockedStreams = 1
                            }
                        },
                    )
                val dc = DynClient(c)
                dc.start()
                val qpack = server.session.qpack

                suspend fun blocked() = withContext(server.session.dispatcher) { qpack.blockedStreamsForTest }
                val a = c.openBidi()
                val blockA = dc.enc.encode(a.id, GET + ("x-a" to "the first inserted value"))
                val insA = dc.enc.drainEncoderStream()
                assertTrue(insA.isNotEmpty())
                val frameA = FrameHeaders.frame(FrameType.HEADERS, blockA)
                // the frame header and the section's two-byte prefix; the field lines are withheld
                val cut = frameA.size - blockA.size + 2
                a.output.writeFully(frameA.copyOf(cut))
                a.output.flush()
                awaitCondition("stream A blocked at its prefix") { blocked() == 1 }
                dc.sendEncoder(insA)
                awaitCondition("stream A no longer counted as blocked once its insert arrived") { blocked() == 0 }
                val b = c.openBidi()
                val blockB = dc.enc.encode(b.id, GET + ("x-b" to "the second inserted value"))
                val insB = dc.enc.drainEncoderStream()
                assertTrue(insB.isNotEmpty())
                b.output.writeFully(FrameHeaders.frame(FrameType.HEADERS, blockB))
                b.output.flushAndClose()
                awaitCondition("stream B blocked, alone") { blocked() == 1 }
                assertFalse(server.closed.isCompleted, "one blocked stream is within the limit")
                dc.sendEncoder(insB)
                a.output.writeFully(frameA.copyOfRange(cut, frameA.size))
                a.output.flushAndClose()
                val seen =
                    withTimeout(5.seconds) {
                        List(2) { server.acceptRequest() }.associate { it.streamId to (it.headers["x-a"] ?: it.headers["x-b"]) }
                    }
                assertEquals(mapOf(a.id to "the first inserted value", b.id to "the second inserted value"), seen)
                assertFalse(server.closed.isCompleted)
                assertEquals(0, blocked())
            }
        }

    @Test fun sixteenBlockedStreamsAreAllowed() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s, dyn)
                RawPeer(c).openControl()
                repeat(16) {
                    val st = c.openBidi()
                    st.output.writeFully(FrameHeaders.frame(FrameType.HEADERS, blockedSection()))
                    st.output.flush()
                }
                awaitBlocked(server, 16) // every one of them was read and counted
                assertTrue(!server.closed.isCompleted)
            }
        }

    @Test fun resetBlockedStreamSendsCancellation() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s, dyn)
                RawPeer(c).openControl()
                val decoderBytes = serverDecoderStream(c)
                val st = c.openBidi()
                st.output.writeFully(FrameHeaders.frame(FrameType.HEADERS, blockedSection()))
                st.output.flush()
                awaitBlocked(server, 1) // reset while it is blocked, not before its HEADERS were read
                st.reset(Http3ErrorCode.REQUEST_CANCELLED)
                // Stream Cancellation
                withTimeout(5.seconds) { while (!decoderBytes.value.contains((0x40 or st.id.toInt()).toByte())) delay(20) }
            }
        }

    /**
     * Request trailers blocked on the dynamic table when the peer resets the stream (RFC 9204 section 2.1.2): the body
     * fails with the reset as an [Http3Exception], not the runtime's internal abandonment signal, and the stream gets one
     * Stream Cancellation (section 4.4.2), not two.
     */
    @Test fun resetWhileTrailersBlockedFailsBodyWithTheReset() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s, dyn)
                val raw = RawPeer(c)
                raw.openControl()
                val decoderBytes = serverDecoderStream(c)
                val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "server.test", ":path" to "/")
                val st = c.openBidi()
                st.output.writeFully(raw.headers(st.id, post) + raw.data("x".encodeToByteArray()))
                st.output.writeFully(FrameHeaders.frame(FrameType.HEADERS, blockedSection()))
                st.output.flush()
                val req = server.acceptRequest()
                awaitBlocked(server, 1) // the trailers are blocked
                st.reset(Http3ErrorCode.REQUEST_CANCELLED)
                val failure = withTimeout(5.seconds) { runCatching { req.body.readAllBytes() }.exceptionOrNull() }
                val chain = generateSequence(failure) { it.cause }.toList()
                assertTrue(chain.none { it is StreamAbandoned }, "internal signal leaked: $chain")
                assertTrue(chain.any { it is Http3Exception }, "no Http3Exception in $chain")
                val cancellation = (0x40 or st.id.toInt()).toByte()
                withTimeout(5.seconds) { while (!decoderBytes.value.contains(cancellation)) delay(20) }
                // one cancellation was made, and none is made after it: counted where they are made, with the stream over
                // (unblocked) and the session's dispatcher run past the reset's handling, not after a fixed wait
                awaitBlocked(server, 0)
                assertEquals(1L, withContext(server.session.dispatcher) { server.session.qpack.streamCancellationsMade }, "made")
                assertEquals(1, decoderBytes.value.count { it == cancellation }, "Stream Cancellations: ${decoderBytes.value.toList()}")
            }
        }

    /**
     * Request trailers blocked on a dynamic-table entry, then the FIN and the client's CONNECTION_CLOSE: the request stream
     * came whole, so the drain grace does not cut its reader, but no insert can arrive any more (the peer's encoder stream
     * is gone with the connection): the body fails with the connection's end instead of waiting forever.
     */
    @Test fun trailersBlockedWhenTheConnectionEndsFailTheBody() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s, dyn)
                server.session.drainTimer = { awaitCancellation() } // no grace cut: the wait has to end by itself
                val raw = RawPeer(c)
                raw.openControl()
                val st = c.openBidi()
                st.output.writeFully(raw.headers(st.id, POST) + raw.data("x".encodeToByteArray()))
                st.output.writeFully(FrameHeaders.frame(FrameType.HEADERS, blockedSection()))
                st.output.flushAndClose()
                val req = withTimeout(5.seconds) { server.acceptRequest() } as ServerRequestImpl
                withTimeout(5.seconds) { while (!req.stream.receivedAll) delay(5) }
                c.close(Http3ErrorCode.NO_ERROR, "")
                val failure = withTimeout(5.seconds) { runCatching { req.body.readAllBytes() }.exceptionOrNull() }
                val chain = generateSequence(failure) { it.cause }.toList()
                assertTrue(chain.none { it is StreamAbandoned }, "internal signal leaked: $chain")
                assertTrue(chain.any { it is Http3Exception }, "no Http3Exception in $chain")
            }
        }

    /**
     * A request stream reset before any of its HEADERS were read: the section may have been sent (and counted by the peer's
     * encoder) and then lost or discarded with the reset, so it gets a Stream Cancellation too (RFC 9204 section 4.4.2).
     */
    @Test fun resetBeforeHeadersSendsCancellation() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                Http3Connection.server(s, dyn)
                RawPeer(c).openControl()
                val decoderBytes = serverDecoderStream(c)
                val st = c.openBidi()
                st.reset(Http3ErrorCode.REQUEST_CANCELLED)
                // Stream Cancellation
                withTimeout(5.seconds) { while (!decoderBytes.value.contains((0x40 or st.id.toInt()).toByte())) delay(20) }
            }
        }
}

internal suspend fun io.ktor.utils.io.ByteReadChannel.readAllBytesQuietly() {
    val b = ByteArray(4096)
    while (readAvailable(b, 0, b.size) >=
        0
    ) { }
}
