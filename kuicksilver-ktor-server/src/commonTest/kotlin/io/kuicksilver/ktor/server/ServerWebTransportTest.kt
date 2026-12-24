// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.http.HttpStatusCode
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.response.respondText
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.utils.io.copyTo
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.webTransport
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeout
import kotlinx.io.readString
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** WebTransport sessions through Ktor routing: `webTransport("/path") { session -> }`. */
class ServerWebTransportTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val wt =
        http3Settings {
            enableConnectProtocol = true
            webTransport { enabled = true }
        }

    private fun wtReq(
        path: String = "/wt",
        origin: String? = "https://server.test",
    ) = http3Request("CONNECT", "server.test", path) {
        headers = Http3Headers(listOfNotNull(origin?.let { "origin" to it }))
    }

    private suspend fun <T> h3(
        port: Int,
        block: suspend (Http3Connection) -> T,
    ): T {
        val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
        try {
            val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")), settings = wt)
            try {
                return block(c)
            } finally {
                c.close()
            }
        } finally {
            ep.close()
        }
    }

    @Test fun echoRoute() =
        h3ServerTest {
            val (server, port) =
                tlsServer({ http3 { webTransport { enabled = true } } }) {
                    routing {
                        webTransport("/wt") { session ->
                            val st = session.acceptBidi()
                            st.input.copyTo(st.output)
                            st.output.flushAndClose()
                            session.sendDatagram(session.receiveDatagram())
                            session.closed.await()
                        }
                    }
                }
            try {
                h3(port) { c ->
                    val session = c.webTransport(wtReq())
                    val st = session.openBidi()
                    st.output.writeFully("ping".encodeToByteArray())
                    st.output.flushAndClose()
                    assertEquals("ping", withTimeout(5.seconds) { st.input.readBuffer().readString() })
                    session.trySendDatagram(byteArrayOf(1, 2, 3))
                    assertContentEquals(byteArrayOf(1, 2, 3), withTimeout(5.seconds) { session.receiveDatagram() })
                    session.close(0, "done")
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    @Test fun unknownPathIs404() =
        h3ServerTest {
            val (server, port) = tlsServer({ http3 { webTransport { enabled = true } } }) { routing { webTransport("/wt") { } } }
            try {
                h3(port) { c ->
                    assertEquals(404, assertFailsWith<Http3Exception.ConnectRejected> { c.webTransport(wtReq("/other")) }.status)
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    @Test fun negative_foreignOriginIs403() =
        h3ServerTest {
            val ran = CompletableDeferred<Unit>()
            val (server, port) =
                tlsServer(
                    { http3 { webTransport { enabled = true } } },
                ) { routing { webTransport("/wt") { ran.complete(Unit) } } }
            try {
                h3(port) { c ->
                    val e = assertFailsWith<Http3Exception.ConnectRejected> { c.webTransport(wtReq(origin = "https://evil.test")) }
                    assertEquals(403, e.status)
                }
                assertFalse(ran.isCompleted)
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /** A client without Origin (no browser) is not checked by the default; a browser always sends one. */
    @Test fun noOriginIsAccepted() =
        h3ServerTest {
            val (server, port) = tlsServer({ http3 { webTransport { enabled = true } } }) { routing { webTransport("/wt") { } } }
            try {
                h3(port) { c -> withTimeout(5.seconds) { c.webTransport(wtReq(origin = null)).closed.await() } }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    @Test fun handlerReturnClosesSession() =
        h3ServerTest {
            val (server, port) = tlsServer({ http3 { webTransport { enabled = true } } }) { routing { webTransport("/wt") { } } }
            try {
                h3(port) { c ->
                    val info = withTimeout(5.seconds) { c.webTransport(wtReq()).closed.await() }
                    assertEquals(0L, info.code)
                    assertEquals(null, info.cause)
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /**
     * The session is closed before the handler's exception goes on to Ktor, so the client sees the close before the server
     * logs the failure: the log is read once both calls ended (`requestEnded` comes after the call phase logged), never
     * right after the client's view of them (CI run 50335031687 read it too early and found nothing).
     */
    @Test fun handlerExceptionClosesWithError() =
        h3ServerTest {
            var calls = 0
            val log = CapturedLog()
            val ended = EndedCalls()
            val (server, port) =
                tlsServer({
                    http3 { webTransport { enabled = true } }
                    observability { eventListener = ended.listener }
                }, log = log) {
                    routing { webTransport("/wt") { if (calls++ == 0) throw IllegalStateException("boom") } }
                }
            try {
                h3(port) { c ->
                    val info = withTimeout(5.seconds) { c.webTransport(wtReq()).closed.await() }
                    assertEquals(WEB_TRANSPORT_HANDLER_FAILED, info.code)
                    assertEquals("", info.reason) // the exception's message stays on the server
                }
                // the server lives on and serves the next session
                h3(port) { c -> assertEquals(0L, withTimeout(5.seconds) { c.webTransport(wtReq()).closed.await() }.code) }
                // both calls ended on the server, the first with the handler's exception (logged before it ended), the other cleanly
                ended.awaitBoth()
                // the failure reaches the application log (an error with the handler's exception), not the test output
                log.assertLogged("ERROR", "CONNECT - /wt", "boom")
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /**
     * The order CI run 50335031687 met, forced: the failed session's close reached the client, the next session was served
     * and its client gone, and the failure was still on its way to the log (held by the engine's hook). Nothing is logged
     * yet then, and the wait for both calls' end still finds the ERROR line once the failure goes on. Here the first
     * client is gone too by then (the call's coroutine is cancelled under the failure).
     */
    @Test fun negative_handlerFailureLoggedAfterTheClientSawTheClose() = failureLoggedAfterTheClose(clientGone = true)

    /** As above, with the first client still connected when the failure goes on (the call is not cancelled under it). */
    @Test fun negative_handlerFailureLoggedWhileItsClientStaysConnected() = failureLoggedAfterTheClose(clientGone = false)

    private fun failureLoggedAfterTheClose(clientGone: Boolean) =
        h3ServerTest {
            var calls = 0
            val log = CapturedLog()
            val ended = EndedCalls()
            val held = CompletableDeferred<Unit>()
            val release = CompletableDeferred<Unit>()
            val (server, port) =
                tlsServer({
                    http3 { webTransport { enabled = true } }
                    observability { eventListener = ended.listener }
                }, log = log) {
                    routing { webTransport("/wt") { if (calls++ == 0) throw IllegalStateException("boom") } }
                }
            server.engine.afterWebTransportFailureClosedForTest = {
                held.complete(Unit)
                release.await()
            }
            try {
                h3(port) { c ->
                    assertEquals(WEB_TRANSPORT_HANDLER_FAILED, withTimeout(5.seconds) { c.webTransport(wtReq()).closed.await() }.code)
                    withTimeout(5.seconds) { held.await() }
                    if (!clientGone) {
                        nextSessionServedBeforeTheLog(port, ended, log)
                        release.complete(Unit)
                        ended.awaitBoth()
                    }
                }
                if (clientGone) {
                    nextSessionServedBeforeTheLog(port, ended, log)
                    release.complete(Unit)
                    ended.awaitBoth()
                }
                log.assertLogged("ERROR", "CONNECT - /wt", "boom")
            } finally {
                release.complete(Unit)
                server.stopSuspend(100, 1000)
            }
        }

    /** Serves a second session to its end while the first one's failure is held: nothing is logged at ERROR yet. */
    private suspend fun nextSessionServedBeforeTheLog(
        port: Int,
        ended: EndedCalls,
        log: CapturedLog,
    ) {
        h3(port) { c -> assertEquals(0L, withTimeout(5.seconds) { c.webTransport(wtReq()).closed.await() }.code) }
        ended.await(1) // the second call ended first
        assertTrue(log.lines.none { it.level == "ERROR" }, "the held failure is not logged yet: ${log.lines}")
    }

    /**
     * A session whose handler returned ends its call without a cause, also when the client leaves without its own FIN once
     * it read the close: the engine's wait for that FIN is cancelled then, but the call was answered and its session closed
     * cleanly (a call answered before its cancellation is not failed by it). Before, `requestEnded` reported "the client
     * abandoned the request".
     */
    @Test fun negative_aClientThatLeavesRightAfterTheCloseDoesNotFailTheCall() =
        h3ServerTest {
            val ended = EndedCalls()
            val (server, port) =
                tlsServer({
                    http3 { webTransport { enabled = true } }
                    observability { eventListener = ended.listener }
                }) { routing { webTransport("/wt") { } } }
            try {
                h3(port) { c ->
                    c.peerSettings.filterNotNull().first()
                    val st = rawExtendedConnect(c.quic, "webtransport-h3", "/wt", listOf("origin" to "https://server.test"))
                    // the 200, the server's WT_CLOSE_SESSION and its FIN; this side never sends its FIN, the connection closes
                    val frames = rawFrames(withTimeout(5.seconds) { st.input.readFullBody() })
                    // Required Insert Count 0, Base 0, then the static entry 25 `:status: 200` (RFC 9204 appendix A)
                    assertContentEquals(byteArrayOf(0, 0, 0xD9.toByte()), frames.first().second.copyOfRange(0, 3), "accepted")
                }
                val causes = ended.await(1)
                assertEquals(listOf<Throwable?>(null), causes)
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /**
     * A handler that takes its call's cancellation and returns while the connection is up gets its session closed cleanly
     * (code 0 at the client), and its call ends as that end decides: without a cause, as any call answered before its
     * cancellation. Before, the cancellation that the close met was the call's failure.
     */
    @Test fun negative_aHandlerThatTakesItsCancellationAndReturnsEndsItsCallAsItsSessionEnded() =
        h3ServerTest {
            val ended = EndedCalls()
            val (server, port) =
                tlsServer({
                    http3 { webTransport { enabled = true } }
                    observability { eventListener = ended.listener }
                }) {
                    routing {
                        webTransport("/wt") {
                            kotlinx.coroutines.currentCoroutineContext()[kotlinx.coroutines.Job]!!.cancel()
                            try {
                                kotlinx.coroutines.yield()
                            } catch (_: kotlinx.coroutines.CancellationException) {
                                // taken, and the handler returns
                            }
                        }
                    }
                }
            try {
                h3(port) { c ->
                    assertEquals(0L, withTimeout(5.seconds) { c.webTransport(wtReq()).closed.await() }.code)
                    // the client stays connected until the call ended
                    assertEquals(listOf<Throwable?>(null), ended.await(1))
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /**
     * A session cut before its close (the client's connection went away under it) still fails its call, also when its
     * handler takes no cancellation and returns once the session ended: its end has the connection's loss as its cause, so
     * the call's cancellation stands.
     */
    @Test fun negative_aSessionCutBeforeItsCloseFailsItsCall() =
        h3ServerTest {
            val ended = EndedCalls()
            val started = CompletableDeferred<Unit>()
            val end = CompletableDeferred<io.kuicksilver.http3.WebTransportCloseInfo>()
            val (server, port) =
                tlsServer({
                    http3 { webTransport { enabled = true } }
                    observability { eventListener = ended.listener }
                }) {
                    routing {
                        webTransport("/wt") { session ->
                            started.complete(Unit)
                            end.complete(kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) { session.closed.await() })
                        }
                    }
                }
            try {
                h3(port) { c ->
                    c.peerSettings.filterNotNull().first()
                    rawExtendedConnect(c.quic, "webtransport-h3", "/wt", listOf("origin" to "https://server.test"))
                    withTimeout(5.seconds) { started.await() }
                } // the connection closes under the session
                assertTrue(withTimeout(5.seconds) { end.await() }.cause != null, "the session ended by the connection's loss")
                val causes = ended.await(1)
                assertTrue(causes.single() is kotlinx.coroutines.CancellationException, "requestEnded causes: $causes")
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /**
     * A client that stops the CONNECT stream (STOP_SENDING, no WT_CLOSE_SESSION, no FIN) ends the session abruptly: its end
     * has a cause (draft-17 section 6: closed "abruptly", not cleanly), so the session is not taken as closed cleanly, and a
     * handler that returns once the client went away leaves its call with the cancellation. Before, the stop's end had no
     * cause, and the call ended as if the session had been closed.
     */
    @Test fun negative_aClientThatStopsTheConnectStreamDoesNotEndTheSessionCleanly() =
        h3ServerTest {
            val ended = EndedCalls()
            val started = CompletableDeferred<Unit>()
            val end = CompletableDeferred<io.kuicksilver.http3.WebTransportCloseInfo>()
            val (server, port) =
                tlsServer({
                    http3 { webTransport { enabled = true } }
                    observability { eventListener = ended.listener }
                }) {
                    routing {
                        webTransport("/wt") { session ->
                            started.complete(Unit)
                            end.complete(session.closed.await())
                            try {
                                kotlinx.coroutines.awaitCancellation() // the client's going away
                            } catch (_: kotlinx.coroutines.CancellationException) {
                                // taken, and the handler returns
                            }
                        }
                    }
                }
            try {
                h3(port) { c ->
                    c.peerSettings.filterNotNull().first()
                    val st = rawExtendedConnect(c.quic, "webtransport-h3", "/wt", listOf("origin" to "https://server.test"))
                    withTimeout(5.seconds) { started.await() } // the session was accepted
                    st.stopSending(io.kuicksilver.http3.Http3ErrorCode.NO_ERROR)
                    val info = withTimeout(10.seconds) { end.await() }
                    assertEquals(0L to "", info.code to info.reason)
                    assertTrue(info.cause is io.kuicksilver.http3.WebTransportException.SessionClosed, "an abrupt end: $info")
                } // the connection closes: the request is abandoned
                val causes = ended.await(1)
                assertTrue(causes.single() is kotlinx.coroutines.CancellationException, "requestEnded causes: $causes")
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /**
     * The handler returns as soon as its session was cut, while the client's connection goes on, so nothing cancels the call:
     * it still fails, as one whose cancellation came before the handler returned.
     */
    @Test fun negative_aCutSessionFailsItsCallWithoutTheCallsCancellation() =
        h3ServerTest {
            val ended = EndedCalls()
            val started = CompletableDeferred<Unit>()
            val (server, port) =
                tlsServer({
                    http3 { webTransport { enabled = true } }
                    observability { eventListener = ended.listener }
                }) {
                    routing {
                        webTransport("/wt") { session ->
                            started.complete(Unit)
                            session.closed.await()
                        }
                    }
                }
            try {
                h3(port) { c ->
                    c.peerSettings.filterNotNull().first()
                    val st = rawExtendedConnect(c.quic, "webtransport-h3", "/wt", listOf("origin" to "https://server.test"))
                    withTimeout(5.seconds) { started.await() }
                    st.stopSending(io.kuicksilver.http3.Http3ErrorCode.NO_ERROR)
                    val cause = ended.await(1).single() // the client is still connected
                    assertTrue(cause is kotlinx.coroutines.CancellationException, "requestEnded cause: $cause")
                    val causes = generateSequence<Throwable>(cause) { it.cause }.toList()
                    val closed = causes.filterIsInstance<io.kuicksilver.http3.WebTransportException.SessionClosed>()
                    assertTrue(closed.isNotEmpty(), "it says how the session ended: $causes")
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /**
     * Waits until both calls of a test ended, and checks that one of them ended with the handler's exception (the call
     * phase logged it before) and the other, whose handler returned, without a cause.
     */
    private suspend fun EndedCalls.awaitBoth() {
        val all = await(2)
        assertEquals(1, all.count { it is IllegalStateException && it.message == "boom" }, "requestEnded causes: $all")
        assertEquals(1, all.count { it == null }, "the session whose handler returned ended cleanly: $all")
    }

    @Test fun protocolNegotiatedByRoute() =
        h3ServerTest {
            val (server, port) =
                tlsServer({ http3 { webTransport { enabled = true } } }) {
                    routing { webTransport("/wt", protocols = listOf("v2", "v1")) { it.closed.await() } }
                }
            try {
                h3(port) { c ->
                    val s = c.webTransport(wtReq(), protocols = listOf("v1", "v2"))
                    assertEquals("v2", s.protocol) // the server's preference
                    s.close()
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    @Test fun webTransportOffByDefault() =
        h3ServerTest {
            val (server, port) = tlsServer { routing { webTransport("/wt") { } } }
            try {
                h3(port) { c ->
                    val ps = withTimeout(5.seconds) { c.peerSettings.filterNotNull().first() }
                    assertFalse(ps.webTransport)
                    assertFailsWith<Http3Exception.Settings> { c.webTransport(wtReq()) }
                    // the token as a plain Extended CONNECT is answered as before
                    assertEquals(501, assertFailsWith<Http3Exception.ConnectRejected> { c.connect(wtReq(), "webtransport-h3") }.status)
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    @Test fun h1RequestNeverMatchesWebTransportRoute() =
        h3ServerTest {
            val ran = CompletableDeferred<Unit>()
            val (server, port) =
                tlsServer(
                    { http3 { webTransport { enabled = true } } },
                ) { routing { webTransport("/wt") { ran.complete(Unit) } } }
            try {
                val resp = rawHttp(port, "GET /wt HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n")
                // Ktor's answer when the path matches a route of another method (the route is a CONNECT route)
                assertEquals("HTTP/1.1 405 Method Not Allowed", resp.lineSequence().first().trim())
                assertFalse(ran.isCompleted)
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /** The opaque origin `null` (a sandboxed page) and other schemes are refused by the default check. */
    @Test fun negative_opaqueOriginIs403() =
        h3ServerTest {
            val (server, port) = tlsServer({ http3 { webTransport { enabled = true } } }) { routing { webTransport("/wt") { } } }
            try {
                h3(port) { c ->
                    for (origin in listOf("null", "file://server.test", "chrome-extension://server.test")) {
                        val e = assertFailsWith<Http3Exception.ConnectRejected>(origin) { c.webTransport(wtReq(origin = origin)) }
                        assertEquals(403, e.status, origin)
                    }
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /** Another route that answers the WebTransport CONNECT with a 2xx would fake a session: it is turned into 501. */
    @Test fun negative_plainRouteCannotFakeASession() =
        h3ServerTest {
            lateinit var reported: Channel<HttpStatusCode?>
            val (server, port) =
                tlsServer({ http3 { webTransport { enabled = true } } }) {
                    reported = reportedStatuses()
                    routing { route("/wt") { handle { call.respondText("not a session") } } }
                }
            try {
                h3(port) { c -> assertEquals(501, assertFailsWith<Http3Exception.ConnectRejected> { c.webTransport(wtReq()) }.status) }
                // the call reports the status that went out, not the route's 200
                assertEquals(HttpStatusCode.NotImplemented, withTimeout(5.seconds) { reported.receive() })
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /**
     * A WebTransport CONNECT that rules out capsules (content-type, RFC 9297 section 3.2) is answered 400 by the library;
     * the call reports that 400 rather than the upgrade's 101.
     */
    @Test fun negative_capsuleRuleBreakingSessionRequestReports400() =
        h3ServerTest {
            lateinit var reported: Channel<HttpStatusCode?>
            val (server, port) =
                tlsServer({ http3 { webTransport { enabled = true } } }) {
                    reported = reportedStatuses()
                    routing { webTransport("/wt") { } }
                }
            try {
                h3(port) { c ->
                    c.peerSettings.filterNotNull().first()
                    val extra = listOf("origin" to "https://server.test", "content-type" to "text/plain")
                    val st = rawExtendedConnect(c.quic, "webtransport-h3", "/wt", extra)
                    val frames = rawFrames(withTimeout(5.seconds) { st.input.readFullBody() })
                    // Required Insert Count 0, Base 0, then the static entry 67 `:status: 400` (RFC 9204 appendix A)
                    assertContentEquals(byteArrayOf(0, 0, 0xFF.toByte(), 0x04), frames.first().second.copyOfRange(0, 4))
                    assertEquals(HttpStatusCode.BadRequest, withTimeout(5.seconds) { reported.receive() })
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }
}
