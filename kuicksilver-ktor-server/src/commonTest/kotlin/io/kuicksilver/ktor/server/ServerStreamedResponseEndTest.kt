// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.application.Application
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.utils.io.writeFully
import io.kuicksilver.http2.runtime.Http2Exception
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.quicConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.milliseconds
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

    /** `/` streams [size] bytes with a length of [declared], within [within] if any, and tells how it ended. */
    private fun Application.streams(
        size: Int,
        declared: Long?,
        within: kotlin.time.Duration? = null,
    ) {
        routing {
            get("/") {
                try {
                    val respond: suspend () -> Unit = {
                        call.respondBytesWriter(contentLength = declared) {
                            writeFully(ByteArray(size))
                            written.complete(Unit)
                        }
                    }
                    if (within == null) respond() else withTimeout(within) { respond() }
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
            assertEquals(emptyList(), log.lines) // the client's doing: no warning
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
            assertEquals(emptyList(), log.lines)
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
            assertEquals(emptyList(), log.lines)
        }

    /** The handler's own timeout ends its wait for the client, as that timeout, and the response is cut. */
    @Test fun aHandlersTimeoutEndsItsResponseOverH2() =
        serverTest {
            withServer(module = { streams(1000, null, within = 200.milliseconds) }) { port ->
                h2(port, window = 0) { raw ->
                    val reset = assertNotNull(raw.await { it.type == RawFrame.RST_STREAM })
                    assertEquals(0x8L, reset.errorCode)
                    assertIs<TimeoutCancellationException>(withTimeout(10.seconds) { thrown.await() })
                    assertNotNull(oneCause())
                }
            }
        }

    @Test fun aHandlersTimeoutEndsItsResponseOverH3() =
        h3ServerTest {
            withServer(module = { streams(100_000, null, within = 200.milliseconds) }) { port ->
                h3(port, window = 4096) {
                    assertIs<TimeoutCancellationException>(withTimeout(10.seconds) { thrown.await() })
                    assertNotNull(oneCause())
                }
            }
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
}
