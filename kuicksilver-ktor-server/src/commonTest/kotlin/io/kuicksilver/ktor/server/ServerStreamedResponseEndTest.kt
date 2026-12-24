// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.http.content.OutgoingContent
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writer
import io.kuicksilver.http2.runtime.Http2Exception
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.quicConfig
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The end of a response the application streams (`respondBytesWriter` and the like) over HTTP/2 and HTTP/3, where the
 * engine sends the content while the application writes: the handler goes on, and the call ends, once the content has gone
 * out, with the reason as its failure when it did not (as on HTTP/1.1, where the application writes to the connection).
 */
class ServerStreamedResponseEndTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val ended = EndedCalls()
    private val log = CapturedLog()

    /** What `respondBytesWriter` threw in the handler of `/`, null when it returned. */
    private val thrown = CompletableDeferred<Throwable?>()

    /** Completed once the application wrote all of its content. */
    private val written = CompletableDeferred<Unit>()

    private suspend fun withServer(
        stall: Boolean = false,
        module: Application.() -> Unit,
        block: suspend (port: Int) -> Unit,
    ) {
        val (server, port) =
            tlsServer(
                configure = {
                    observability { eventListener = ended.listener }
                    if (stall) sendStallTimeoutForTest = 1.seconds
                },
                log = log,
                module = module,
            )
        try {
            block(port)
        } finally {
            server.stop(100, 500)
        }
    }

    /** `/` streams [size] bytes with a length of [declared], and tells how it ended. */
    private fun Application.streams(
        size: Int,
        declared: Long?,
    ) = answers { call ->
        call.respondBytesWriter(contentLength = declared) {
            writeFully(ByteArray(size))
            written.complete(Unit)
        }
    }

    /** `/` answers with [answer], and tells how it ended. */
    private fun Application.answers(answer: suspend (ApplicationCall) -> Unit) {
        routing {
            get("/") {
                try {
                    answer(call)
                    thrown.complete(null)
                } catch (e: Throwable) {
                    thrown.complete(e)
                    throw e
                }
            }
        }
    }

    private suspend fun h2(
        port: Int,
        window: Long? = null,
        block: suspend (RawH2Client) -> Unit,
    ) = RawH2Client.connect(port).use { raw ->
        if (window == null) raw.preface() else raw.preface(0x4 to window) // SETTINGS_INITIAL_WINDOW_SIZE
        raw.headers(1, RawH2Client.get())
        block(raw)
    }

    /** GET / on a client whose streams get a window of [window] bytes and that reads nothing by itself. */
    private suspend fun h3(
        port: Int,
        window: Long? = null,
        block: suspend (QuicStream) -> Unit,
    ) {
        val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
        try {
            val quic =
                quicConfig {
                    if (window != null) {
                        flowControl {
                            initialStreamWindow = window
                            maxStreamWindow = window
                        }
                    }
                }
            val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")), quic)
            try {
                c.peerSettings.filterNotNull().first()
                val st = c.quic.openBidi()
                st.output.writeFully(rawHeadersFrame(rawFieldSection(RawH2Client.get())))
                st.output.flushAndClose()
                block(st)
            } finally {
                c.close()
            }
        } finally {
            ep.close()
        }
    }

    private suspend fun oneCause(): Throwable? = ended.await(1).single()

    @Test fun negative_anH2ContentShorterThanItsLengthFailsTheCall() =
        serverTest {
            withServer(module = { streams(3, 10) }) { port ->
                h2(port) { raw ->
                    assertNotNull(raw.await { it.type == RawFrame.RST_STREAM })
                    assertIs<IOException>(withTimeout(10.seconds) { thrown.await() })
                    val cause = assertIs<IOException>(oneCause())
                    assertEquals(true, "content-length 10" in cause.message.orEmpty(), "$cause")
                }
            }
            log.assertLogged("WARN", "3 bytes of content, content-length 10")
        }

    @Test fun negative_anH3ContentShorterThanItsLengthFailsTheCall() =
        h3ServerTest {
            withServer(module = { streams(3, 10) }) { port ->
                h3(port) {
                    assertIs<IOException>(withTimeout(10.seconds) { thrown.await() })
                    val cause = assertIs<IOException>(oneCause())
                    assertEquals(true, "content-length 10" in cause.message.orEmpty(), "$cause")
                }
            }
            log.assertLogged("WARN", "3 bytes of content, content-length 10")
        }

    /** The client opens no window for content the application has long written: the stall deadline is the call's failure. */
    @Test fun negative_anH2ClientThatTakesNothingFailsTheCall() =
        serverTest {
            withServer(stall = true, module = { streams(1000, null) }) { port ->
                h2(port, window = 0) { raw ->
                    val reset = assertNotNull(raw.await(within = 15.seconds) { it.type == RawFrame.RST_STREAM })
                    assertEquals(0x8L, reset.errorCode)
                    assertIs<IOException>(oneCause())
                }
            }
        }

    /** The client resets the stream while the content the application has written waits for its window. */
    @Test fun negative_anH2ResponseTheClientCutsFailsTheCall() =
        serverTest {
            withServer(module = { streams(1000, 1000) }) { port ->
                h2(port, window = 100) { raw ->
                    assertNotNull(raw.await { it.type == RawFrame.DATA })
                    written.await()
                    raw.rstStream(1, 0x8)
                    assertIs<Http2Exception.StreamReset>(oneCause())
                }
            }
            assertEquals(emptyList(), log.callLines) // the client's doing: no warning
        }

    @Test fun negative_anH3ResponseTheClientCutsFailsTheCall() =
        h3ServerTest {
            withServer(module = { streams(100_000, 100_000) }) { port ->
                h3(port, window = 4096) { st ->
                    written.await()
                    st.stopSending(Http3ErrorCode.REQUEST_CANCELLED)
                    assertNotNull(oneCause())
                }
            }
            assertEquals(emptyList(), log.callLines)
        }

    /** A response that went out whole is no failure, also when its client leaves right after reading it. */
    @Test fun aContentThatWentOutWholeEndsTheCallWithoutAFailure() =
        h3ServerTest {
            withServer(module = { streams(20_000, 20_000) }) { port ->
                h2(port) { raw -> assertNotNull(raw.await { it.stream == 1 && it.type == RawFrame.DATA && it.endStream }) }
                h3(port) { st ->
                    val b = ByteArray(16_384)
                    var n = 0
                    while (n >= 0) n = st.input.readOrFail(b)
                }
                assertEquals(listOf<Throwable?>(null, null), ended.await(2))
                assertNull(thrown.await())
            }
            assertEquals(emptyList(), log.callLines)
        }

    /** The handler's own end of its response, as a timeout around it is; not the call's cancellation. */
    private class GaveUp : CancellationException("the handler gave up")

    /**
     * The handler gives up a response its client takes no more of, once the client has the start of it: the wait or the write
     * ends with the handler's own cancellation, and the client sees the response cut without taking any more.
     */
    private fun givenUp(respond: suspend (ApplicationCall) -> Unit) =
        h3ServerTest {
            for (protocol in listOf("HTTP/2", "HTTP/3")) {
                val giveUp = CompletableDeferred<Unit>()
                val thrown = CompletableDeferred<Throwable?>()
                val gaveUp: suspend (ApplicationCall) -> Unit = { call ->
                    coroutineScope {
                        val response =
                            launch {
                                try {
                                    respond(call)
                                    thrown.complete(null)
                                } catch (e: Throwable) {
                                    thrown.complete(e)
                                }
                            }
                        giveUp.await()
                        response.cancel(GaveUp())
                    }
                    throw IllegalStateException("given up")
                }
                withServer(module = { answers(gaveUp) }) { port ->
                    if (protocol == "HTTP/2") {
                        h2(port, window = 100) { raw ->
                            assertNotNull(raw.await { it.type == RawFrame.DATA })
                            giveUp.complete(Unit)
                            assertIs<GaveUp>(withTimeout(10.seconds) { thrown.await() }, protocol)
                            assertEquals(0x8L, assertNotNull(raw.await { it.type == RawFrame.RST_STREAM }).errorCode)
                        }
                    } else {
                        h3(port, window = 4096) { st ->
                            st.receivedOffset!!.first { it == 4096L }
                            giveUp.complete(Unit)
                            assertIs<GaveUp>(withTimeout(10.seconds) { thrown.await() }, protocol)
                            withTimeout(10.seconds) { st.receivedFinalSize!!.await() } // the reset, nothing read
                        }
                    }
                }
            }
        }

    @Test fun negative_aHandlerThatGivesUpItsWaitCutsTheResponse() =
        givenUp { call ->
            call.respondBytesWriter {
                writeFully(
                    ByteArray(10_000),
                )
            }
        }

    @Test fun negative_aHandlerThatGivesUpUnderItsWriterCutsTheResponse() = givenUp { call -> call.respondBytesWriter { writeOn() } }

    @Test fun negative_aHandlerThatGivesUpBytesInHandCutsTheResponse() = givenUp { call -> call.respondBytes(ByteArray(3_000_000)) }

    @Test fun negative_aHandlerThatGivesUpAChannelCutsTheResponse() =
        givenUp { call ->
            call.respond(
                object : OutgoingContent.ReadChannelContent() {
                    override fun readFrom() = ByteReadChannel(ByteArray(3_000_000))
                },
            )
        }

    /** The engine stops while a response waits for its client: the call ends with the stop, not after the client. */
    @Test fun negative_aStopEndsAResponseThatWaitsForItsClient() =
        serverTest {
            val (server, port) =
                tlsServer(configure = { observability { eventListener = ended.listener } }, log = log) { streams(1000, null) }
            h2(port, window = 0) {
                written.await()
                server.stopSuspend(100, 5_000)
                assertNotNull(oneCause())
            }
        }

    /**
     * An answer whose content does not match its length of 10, over HTTP/2 and HTTP/3: the call fails with that, whatever
     * [answer] sees of it, and one warning says so.
     */
    private fun negativeLength(
        actual: String,
        answer: suspend (ApplicationCall) -> Unit,
    ) = h3ServerTest {
        withServer(module = { answers(answer) }) { port ->
            h2(port) { raw ->
                assertNotNull(raw.await { it.type == RawFrame.RST_STREAM })
                assertReason("HTTP/2", ended.await(1)[0], actual)
            }
            h3(port) { assertReason("HTTP/3", ended.await(2)[1], actual) }
        }
        assertEquals(2, log.callLines.size, "${log.lines}")
        for (l in log.callLines) assertTrue(l.level == "WARN" && actual in l.message && "content-length 10" in l.message, "$l")
    }

    private fun assertReason(
        protocol: String,
        cause: Throwable?,
        actual: String,
    ) {
        val e = assertIs<IOException>(cause, "$protocol: $cause")
        assertTrue(actual in e.message.orEmpty() && "content-length 10" in e.message.orEmpty(), "$protocol: $e")
    }

    /** Writes until the response takes no more. */
    private suspend fun ByteWriteChannel.writeOn(): Nothing {
        while (true) {
            writeFully(ByteArray(10_000))
            flush()
        }
    }

    /** The content passes its length while the application still writes: its write fails, by whatever the engine ended it with. */
    @Test fun negative_aContentThatPassesItsLengthFailsItsWriter() =
        negativeLength("more content") { call -> call.respondBytesWriter(contentLength = 10) { writeOn() } }

    /** The writer that takes no notice of its failed write ends as if all were well. */
    @Test fun negative_aWriterThatHidesItsFailedWriteHidesNothingFromTheCall() =
        negativeLength("more content") { call ->
            call.respondBytesWriter(contentLength = 10) {
                try {
                    writeOn()
                } catch (_: Throwable) {
                }
            }
        }

    @Test fun negative_bytesInHandThatPassTheirLengthFailTheCall() =
        negativeLength("more content") { call ->
            call.respond(
                object : OutgoingContent.ByteArrayContent() {
                    override val contentLength = 10L

                    override fun bytes() = ByteArray(3_000_000) // more than the response's channel holds
                },
            )
        }

    /** Content the application says is empty and has a length. */
    @Test fun negative_noContentWithALengthFailsTheCall() =
        negativeLength("content") { call ->
            call.respond(
                object : OutgoingContent.NoContent() {
                    override val contentLength = 10L
                },
            )
        }

    /** A plugin's wrapper around the content is answered by a second pass of the engine: the warning goes out once. */
    @Test fun negative_wrappedContentWithAWrongLengthIsReportedOnce() =
        negativeLength("3 bytes") { call ->
            val inner =
                object : OutgoingContent.WriteChannelContent() {
                    override val contentLength = 10L

                    override suspend fun writeTo(channel: ByteWriteChannel) = channel.writeFully(ByteArray(3))
                }
            call.respond(
                object : OutgoingContent.ContentWrapper(inner) {
                    override fun copy(delegate: OutgoingContent) = error("not used")
                },
            )
        }

    /** What a writer throws of its own is the call's failure, with the response cut for it or for its length. */
    @Test fun negative_aWritersOwnFailureIsTheCalls() =
        h3ServerTest {
            withServer(
                module = {
                    answers { call ->
                        call.respondBytesWriter(contentLength = 10) {
                            try {
                                writeOn()
                            } catch (e: Throwable) {
                                throw IllegalStateException("the writer's own", e)
                            }
                        }
                    }
                },
            ) { port ->
                h2(port) { assertEquals("the writer's own", ended.await(1)[0]?.message) }
                h3(port) { assertEquals("the writer's own", ended.await(2)[1]?.message) }
            }
            assertEquals(2, log.lines.count { it.level == "WARN" && "content-length 10" in it.message }, "${log.lines}")
        }

    /** A source of the application's that fails is no fault of the response's length, though it says the same of itself. */
    @Test fun negative_aFailedSourceIsNoWrongLength() =
        h3ServerTest {
            withServer(
                module = {
                    answers { call ->
                        call.respondBytesWriter(contentLength = 10) {
                            writeFully(ByteArray(3))
                            throw IOException("the source: 3 bytes of content, content-length 10")
                        }
                    }
                },
            ) { port ->
                h2(port) { assertEquals("the source: 3 bytes of content, content-length 10", ended.await(1)[0]?.message) }
                h3(port) { assertEquals("the source: 3 bytes of content, content-length 10", ended.await(2)[1]?.message) }
            }
            assertEquals(emptyList(), log.callLines.filter { it.level == "WARN" })
        }

    private class SourceFailed : IOException("the source failed")

    /** The writer's own I/O failure is the call's as the writer threw it, not as the channel and the reset it led to say it. */
    @Test fun negative_aWritersOwnIoFailureStaysItself() =
        h3ServerTest {
            withServer(
                module = {
                    answers { call ->
                        call.respondBytesWriter {
                            writeFully(ByteArray(3))
                            throw SourceFailed()
                        }
                    }
                },
            ) { port ->
                h2(port) { assertIs<SourceFailed>(ended.await(1)[0]) }
                h3(port) { assertIs<SourceFailed>(ended.await(2)[1]) }
            }
        }

    /**
     * An I/O failure the writer ends with after the client's reset came of it, whether the reset ended a write or another wait
     * of the writer's ([wait]): the reset is the call's failure.
     */
    private fun ioFailureAfterTheReset(wait: suspend ByteWriteChannel.() -> Unit) =
        serverTest {
            withServer(
                module = {
                    answers { call ->
                        call.respondBytesWriter {
                            try {
                                wait()
                            } catch (_: Throwable) {
                                throw SourceFailed()
                            }
                        }
                    }
                },
            ) { port ->
                h2(port, window = 100) { raw ->
                    assertNotNull(raw.await { it.type == RawFrame.DATA })
                    raw.rstStream(1, 0x8)
                    assertIs<Http2Exception.StreamReset>(oneCause())
                }
            }
            assertEquals(emptyList(), log.callLines)
        }

    @Test fun negative_aWritersIoFailureAfterTheClientsResetIsTheReset() = ioFailureAfterTheReset { writeOn() }

    @Test fun negative_anIoFailureOfAWriterTheResetCancelledIsTheReset() =
        ioFailureAfterTheReset {
            writeFully(ByteArray(10))
            flush()
            awaitCancellation()
        }

    /** The client cuts a response whose application still writes: its reset is the call's failure, not the failed write. */
    @Test fun negative_anH2ResponseTheClientCutsUnderItsWriterFailsWithTheReset() =
        serverTest {
            withServer(module = { answers { call -> call.respondBytesWriter { writeOn() } } }) { port ->
                h2(port, window = 100) { raw ->
                    assertNotNull(raw.await { it.type == RawFrame.DATA })
                    raw.rstStream(1, 0x8)
                    assertIs<Http2Exception.StreamReset>(oneCause())
                }
            }
            assertEquals(emptyList(), log.callLines)
        }

    /**
     * An answer whose source ends with a cancellation of its own while the call goes on: the response is cut and the call
     * fails with an I/O failure that carries the cancellation, over every protocol alike. The call itself was not cancelled,
     * so a bare CancellationException would say something else.
     */
    private fun sourceCancelled(answer: suspend (ApplicationCall) -> Unit) =
        h3ServerTest {
            withServer(module = { answers(answer) }) { port ->
                h2(port) { raw ->
                    assertNotNull(raw.await { it.type == RawFrame.RST_STREAM })
                    assertSourceCancelled("HTTP/2", ended.await(1)[0])
                }
                h3(port) { st ->
                    withTimeout(10.seconds) { st.receivedFinalSize!!.await() }
                    assertSourceCancelled("HTTP/3", ended.await(2)[1])
                }
                runCatching { rawHttp(port, "GET / HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n") }
                assertSourceCancelled("HTTP/1.1", ended.await(3)[2])
            }
        }

    private fun assertSourceCancelled(
        protocol: String,
        cause: Throwable?,
    ) {
        assertIs<IOException>(cause, "$protocol: $cause")
        assertTrue(generateSequence<Throwable>(cause) { it.cause }.any { it is CancellationException }, "$protocol: $cause")
    }

    private fun content(
        length: Long? = null,
        source: () -> ByteReadChannel,
    ) = object : OutgoingContent.ReadChannelContent() {
        override val contentLength = length

        override fun readFrom() = source()
    }

    @Test fun negative_aSourceCancelledBeforeItsReadFailsTheCall() =
        sourceCancelled { call -> call.respond(content { ByteChannel().apply { cancel(CancellationException("upstream gone")) } }) }

    @Test fun negative_aSourceOfAKnownLengthThatIsCancelledFailsTheCall() =
        sourceCancelled { call -> call.respond(content(10) { ByteChannel().apply { cancel(CancellationException("upstream gone")) } }) }

    /** The source is cancelled while the response waits for more of it. */
    @Test fun negative_aSourceWhoseJobIsCancelledUnderTheResponseFailsTheCall() =
        sourceCancelled { call ->
            val upstream = Job()
            val source =
                CoroutineScope(upstream).writer {
                    channel.writeFully(ByteArray(3))
                    channel.flush()
                    upstream.cancel(CancellationException("upstream gone"))
                    awaitCancellation()
                }
            call.respond(content { source.channel })
        }

    /** The writer ends the response's channel with a cancellation itself, and returns; with and without a length. */
    @Test fun negative_aWriterThatCancelsItsChannelFailsTheCall() {
        for (length in listOf(null, 10L)) {
            ended.causes.value = emptyList()
            sourceCancelled { call ->
                call.respondBytesWriter(contentLength = length) {
                    writeFully(ByteArray(3))
                    cancel(CancellationException("upstream gone"))
                }
            }
        }
    }

    /**
     * The writer cancels its channel and returns only once that has ended the connection or the stream: over HTTP/1.1 the
     * engine cuts the connection for the failed response and cancels the call for the lost connection. The response had failed
     * before that, so the call ends with the writer's failure, not with a client that is gone.
     */
    @Test fun negative_aWriterThatOutlivesTheCutItCausedFailsTheCallWithItsOwnFailure() =
        sourceCancelled { call ->
            val job = call.coroutineContext.job
            call.respondBytesWriter {
                writeFully(ByteArray(3))
                flush()
                cancel(CancellationException("upstream gone"))
                // over HTTP/1.1 the cancellation comes at once; a protocol that does not cancel the call waits the bound out
                val cancelled = Job(job) // ends with the call's cancellation
                withContext(NonCancellable) { withTimeoutOrNull(1.seconds) { cancelled.join() } }
                cancelled.complete()
            }
        }

    /** A source that ends within the handler's own timeout: the timeout is what the handler sees, on every protocol. */
    @Test fun negative_aWritersOwnTimeoutStaysATimeout() =
        h3ServerTest {
            val seen = CompletableDeferred<List<Throwable?>>()
            withServer(
                module = {
                    val all = ArrayList<Throwable?>()
                    routing {
                        get("/") {
                            val e = runCatching { call.respondBytesWriter { throw GaveUp() } }.exceptionOrNull()
                            all += e
                            if (all.size == 3) seen.complete(all.toList())
                        }
                    }
                },
            ) { port ->
                h2(port) { assertNotNull(it.await { f -> f.type == RawFrame.RST_STREAM }) }
                h3(port) { st -> withTimeout(10.seconds) { st.receivedFinalSize!!.await() } }
                runCatching { rawHttp(port, "GET / HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n") }
                for (e in withTimeout(10.seconds) { seen.await() }) assertIs<GaveUp>(e)
            }
        }

    /** A source that is cancelled with its call is no failure of the source: the call ends with its own cancellation. */
    @Test fun negative_aSourceCancelledWithItsCallEndsTheCallAsCancelled() =
        serverTest {
            withServer(
                module = {
                    answers { call ->
                        val source =
                            CoroutineScope(call.coroutineContext).writer {
                                channel.writeFully(ByteArray(3))
                                channel.flush()
                                awaitCancellation()
                            }
                        call.respond(content { source.channel })
                    }
                },
            ) { port ->
                h2(port) { raw ->
                    assertNotNull(raw.await { it.type == RawFrame.DATA })
                    raw.rstStream(1, 0x8)
                    assertIs<CancellationException>(withTimeout(10.seconds) { thrown.await() })
                }
            }
        }
}
