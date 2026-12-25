// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)

package io.kuicksilver.ktor.server

import io.ktor.http.HttpHeaders
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.content.ByteArrayContent
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.install
import io.ktor.server.engine.connector
import io.ktor.server.http.HttpRequestLifecycle
import io.ktor.server.request.receiveText
import io.ktor.server.response.header
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.network.abort
import io.kuicksilver.ktor.network.tls
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.job
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.update
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration.Companion.seconds

/**
 * An HTTP/1.1 client that goes away while its request's handler runs and the pipeline reads nothing of the connection
 * (the handler has not answered yet, or streams its response without writing): the connection's input failing (a reset,
 * a TLS session that ended without close_notify) cancels the handlers of the connection, so the call ends with a cause.
 * Before, nothing noticed it until the server stopped. A client that half-closes after a complete request (a FIN over
 * cleartext, close_notify over TLS) is not gone: RFC 9112 section 9.6, "a TCP connection that is half-closed by the
 * client does not delimit a request message, nor does it imply that the client is no longer interested in a response",
 * so its handler runs on and the response reaches it.
 *
 * A streamed response the client cut reports a cause in `requestEnded` too: the write failure under a committed response,
 * which Ktor's call phase only logs (nothing can answer it any more), was the end of a call that otherwise looked
 * successful.
 */
class ServerH1ClientGoneTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @AfterTest fun hooks() {
        io.kuicksilver.ktor.server.h1.inputEndedForTest = null
        io.kuicksilver.ktor.server.h1.inputWatchForTest = null
        io.kuicksilver.ktor.server.h1.headParsedForTest = null
    }

    /**
     * Completes [then] in the next watch of a connection's input, once [bytes] wait unread in that [input] (null: the one of the
     * next request head read): the watch then goes on over them (in the same coroutine, with nothing in between), so it
     * always meets them, and a handler that waits for [then] answers only after they arrived.
     */
    @OptIn(io.ktor.utils.io.InternalAPI::class)
    private fun whenPipelined(
        bytes: Int,
        then: CompletableDeferred<Unit>,
        input: ByteReadChannel? = null,
    ) {
        val source = CompletableDeferred<ByteReadChannel>()
        if (input != null) source.complete(input) else io.kuicksilver.ktor.server.h1.headParsedForTest = { source.complete(it) }
        io.kuicksilver.ktor.server.h1.inputWatchForTest = {
            io.kuicksilver.ktor.server.h1.inputWatchForTest = null
            check(source.await().awaitContent(bytes)) { "the input ended before the pipelined request" }
            then.complete(Unit)
        }
    }

    /** What the event listener heard of the first call that is not `/ok`: its cause (null for a call that succeeded). */
    private class Ended : KuicksilverServerEventListener() {
        val cause = CompletableDeferred<Throwable?>()

        /** The status the call ended with; set before [cause]. */
        @Volatile var status: Int? = null

        override fun requestEnded(
            protocol: HttpProtocolVersion,
            call: ApplicationCall,
            cause: Throwable?,
        ) {
            if (call.request.local.uri == "/ok") return
            status = call.response.status()?.value
            this.cause.complete(cause)
        }
    }

    /** The engine's log lines, every level. */
    private class Lines : io.kuicksilver.quic.KuicksilverLogger {
        val lines =
            kotlin.concurrent.atomics
                .AtomicReference(emptyList<Pair<io.kuicksilver.quic.LogLevel, String>>())

        override fun isEnabled(level: io.kuicksilver.quic.LogLevel): Boolean = true

        override fun log(
            level: io.kuicksilver.quic.LogLevel,
            message: String,
            cause: Throwable?,
        ) {
            lines.update { it + (level to message) }
        }

        /** Whether a line at [level] says that a connection failed for [what]. */
        fun connectionFailed(
            level: io.kuicksilver.quic.LogLevel,
            what: String,
        ): Boolean = lines.load().any { (l, m) -> l == level && "TCP connection" in m && what in m }
    }

    /** A raw HTTP/1.1 client connection, cleartext or TLS, that can read part of a response, half-close or reset. */
    private class Conn(
        private val selector: SelectorManager,
        val socket: Socket,
        val input: ByteReadChannel,
        val output: ByteWriteChannel,
    ) {
        suspend fun send(text: String) {
            output.writeStringUtf8(text)
            output.flush()
        }

        /** Reads until [text] has arrived (the bytes read so far returned), or fails once the input ends first. */
        suspend fun readUntil(text: String): String {
            val out = StringBuilder()
            val b = ByteArray(8192)
            while (text !in out) {
                val n = input.readOrFail(b)
                if (n < 0) fail("the connection ended before \"$text\": $out")
                out.append(b.decodeToString(0, n))
            }
            return out.toString()
        }

        /** Reads to the end of the input. */
        suspend fun readToEnd(): String {
            val out = StringBuilder()
            val b = ByteArray(8192)
            while (true) {
                val n = input.readOrFail(b)
                if (n < 0) return out.toString()
                out.append(b.decodeToString(0, n))
            }
        }

        /** The client's half-close: a FIN over cleartext, close_notify over TLS; it reads on. */
        suspend fun halfClose() = output.flushAndClose()

        /** The client goes away at once: SO_LINGER 0, a reset. */
        @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
        fun reset() {
            socket.abort()
            selector.close()
        }

        fun close() {
            socket.close()
            selector.close()
        }

        companion object {
            @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
            suspend fun open(
                port: Int,
                tls: Boolean,
            ): Conn {
                val selector = SelectorManager(Dispatchers.IO)
                val tcp =
                    io.kuicksilver.ktor.network
                        .connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                val socket: Socket = if (tls) tcp.tls(ServerFixtures.clientTls()) else tcp
                val w = socket.openWriteChannel(autoFlush = true)
                val r = (socket as? io.kuicksilver.ktor.network.TlsSocket)?.openReadChannel() ?: socket.openReadChannel()
                return Conn(selector, socket, r, w)
            }
        }
    }

    /**
     * A server on a loopback port, TLS or cleartext, whose event listener is [ended]; a cleartext one also takes [engine]
     * (test hooks) and logs to [log] when it is given.
     */
    private suspend fun server(
        tls: Boolean,
        ended: Ended,
        module: Application.() -> Unit,
        log: Lines? = null,
        engine: KuicksilverApplicationEngine.Configuration.() -> Unit = {},
        block: suspend (Int) -> Unit,
    ) {
        val server =
            if (tls) {
                tlsServer({ observability { eventListener = ended } }, module = module).first
            } else {
                kuicksilverServer(null, configure = {
                    observability {
                        eventListener = ended
                        if (log != null) logger = log
                    }
                    engine()
                    connector {
                        host = "127.0.0.1"
                        port = 0
                    }
                }, module = module).also { it.startSuspend(false) }
            }
        try {
            block(
                server.engine
                    .resolvedConnectors()
                    .first()
                    .port,
            )
        } finally {
            server.stop(100, 500)
        }
    }

    /** A handler that waits for ever and reports its cancellation. */
    private class Idle {
        val started = CompletableDeferred<Unit>()
        val cancelled = CompletableDeferred<CancellationException>()

        suspend fun run(beforeWait: suspend () -> Unit = {}): Nothing {
            try {
                beforeWait()
                started.complete(Unit)
                awaitCancellation()
            } catch (e: CancellationException) {
                cancelled.complete(e)
                throw e
            }
        }
    }

    private suspend fun clientResetsWhileTheHandlerWaits(
        tls: Boolean,
        request: String,
        streamed: Boolean = false,
        route: Application.(Idle) -> Unit,
    ) {
        val idle = Idle()
        val ended = Ended()
        server(tls, ended, { route(idle) }) { port ->
            val c = Conn.open(port, tls)
            c.send(request)
            withTimeout(10.seconds) { idle.started.await() }
            // a streamed response's head and first bytes are out: the pipeline reads the next head meanwhile
            if (streamed) withTimeout(10.seconds) { c.readUntil("first") }
            c.reset()
            val cancelled = withTimeout(10.seconds) { idle.cancelled.await() }
            val cause = generateSequence<Throwable>(cancelled) { it.cause }.toList()
            assertTrue(cause.any { it is kotlinx.io.IOException }, "cancelled for the connection's failure: $cause")
            assertNotNull(withTimeout(10.seconds) { ended.cause.await() }, "requestEnded reports the cut call with a cause")
        }
    }

    /** An idle GET that has not answered: the pipeline waits for its response head. */
    @Test fun negative_aClientResetCancelsAnUnansweredHandler() =
        serverTest {
            for (tls in listOf(false, true)) {
                clientResetsWhileTheHandlerWaits(tls, "GET /idle HTTP/1.1\r\nHost: server.test\r\n\r\n") { idle ->
                    routing { get("/idle") { idle.run() } }
                }
            }
        }

    /** The same for a POST whose body the handler has read (unsafe: it runs alone, the next head waits for it). */
    @Test fun negative_aClientResetCancelsAnUnansweredHandlerAfterItsBody() =
        serverTest {
            for (tls in listOf(false, true)) {
                clientResetsWhileTheHandlerWaits(
                    tls,
                    "POST /idle HTTP/1.1\r\nHost: server.test\r\nContent-Length: 5\r\n\r\nhello",
                ) { idle ->
                    routing { post("/idle") { idle.run { assertEquals("hello", call.receiveText()) } } }
                }
            }
        }

    /** The last request of its connection (`Connection: close`): the pipeline reads no further head, it only waits. */
    @Test fun negative_aClientResetCancelsTheHandlerOfTheLastRequest() =
        serverTest {
            for (tls in listOf(false, true)) {
                clientResetsWhileTheHandlerWaits(tls, "GET /idle HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n") { idle ->
                    routing { get("/idle") { idle.run() } }
                }
            }
        }

    /** A GET whose streamed response went quiet after its first bytes: the pipeline reads the next head meanwhile. */
    @Test fun negative_aClientResetCancelsAQuietStreamedResponse() =
        serverTest {
            for (tls in listOf(false, true)) {
                clientResetsWhileTheHandlerWaits(tls, "GET /stream HTTP/1.1\r\nHost: server.test\r\n\r\n", streamed = true) { idle ->
                    routing {
                        get("/stream") {
                            call.respondBytesWriter {
                                writeStringUtf8("first")
                                flush()
                                idle.run()
                            }
                        }
                    }
                }
            }
        }

    /** A POST whose streamed response went quiet: unsafe, so the pipeline waits for its handler before the next head. */
    @Test fun negative_aClientResetCancelsAQuietStreamedResponseToAPost() =
        serverTest {
            for (tls in listOf(false, true)) {
                clientResetsWhileTheHandlerWaits(
                    tls,
                    "POST /stream HTTP/1.1\r\nHost: server.test\r\nContent-Length: 0\r\n\r\n",
                    streamed = true,
                ) { idle ->
                    routing {
                        post("/stream") {
                            call.respondBytesWriter {
                                writeStringUtf8("first")
                                flush()
                                idle.run()
                            }
                        }
                    }
                }
            }
        }

    /** GET /stream of a TLS client, answered by [answer], until `requestEnded`; [then] runs once the client has read "first". */
    private suspend fun causeOfStream(
        answer: suspend (ApplicationCall) -> Unit,
        then: suspend (Conn) -> Unit,
    ): List<Throwable> {
        val ended = Ended()
        var causes = emptyList<Throwable>()
        server(tls = true, ended, { routing { get("/stream") { answer(call) } } }) { port ->
            val c = Conn.open(port, tls = true)
            try {
                c.send("GET /stream HTTP/1.1\r\nHost: server.test\r\n\r\n")
                withTimeout(10.seconds) { c.readUntil("first") }
                then(c)
                causes = generateSequence(withTimeout(10.seconds) { ended.cause.await() }) { it.cause }.toList()
            } finally {
                c.close()
            }
        }
        return causes
    }

    /**
     * The engine cuts the connection of a response that failed, and cancels the call for the connection it lost: the writer
     * here cancels its channel and returns only after that cancellation. The response had failed before, so the call ends with
     * the writer's failure, not with a client that is gone.
     */
    @Test fun negative_aResponseThatFailedBeforeItsCutEndsTheCallWithItsOwnFailure() =
        serverTest {
            val seen = CompletableDeferred<Unit>()
            val cancelled = CompletableDeferred<Unit>()
            val causes =
                causeOfStream(
                    answer = { call ->
                        val callsEnd = Job(call.coroutineContext.job) // ends with the call's cancellation
                        call.respondBytesWriter {
                            writeStringUtf8("first")
                            flush()
                            seen.await()
                            cancel(CancellationException("upstream gone"))
                            withContext(NonCancellable) { callsEnd.join() }
                            cancelled.complete(Unit)
                        }
                    },
                ) {
                    seen.complete(Unit)
                    withTimeout(10.seconds) { cancelled.await() }
                }
            assertTrue(causes.first() is kotlinx.io.IOException, "$causes")
            assertTrue(causes.any { it.message == "upstream gone" }, "$causes")
        }

    /**
     * A response the engine refused before its head (a Content-Length its content does not have), and then the client leaves
     * while the application cleans up: the call ends with that failure, and as 500, not as one whose client left (499).
     */
    @Test fun negative_aResponseRefusedBeforeItsHeadEndsAsAFailedCallNotAsAGoneClient() =
        serverTest {
            val ended = Ended()
            val refused = CompletableDeferred<Unit>()
            server(tls = false, ended, {
                routing {
                    get("/refused") {
                        call.response.header(HttpHeaders.ContentLength, "5")
                        try {
                            call.respond(ByteArrayContent(ByteArray(3)))
                        } finally {
                            refused.complete(Unit)
                            awaitCancellation() // a cleanup that suspends: it ends with the call's cancellation
                        }
                    }
                }
            }) { port ->
                val c = Conn.open(port, tls = false)
                try {
                    c.send("GET /refused HTTP/1.1\r\nHost: server.test\r\n\r\n")
                    withTimeout(10.seconds) { refused.await() }
                    c.reset()
                    val cause = assertNotNull(withTimeout(10.seconds) { ended.cause.await() }, "no cause")
                    val causes = generateSequence(cause) { it.cause }.toList()
                    assertTrue(causes.none { it is CancellationException }, "$causes")
                    assertEquals(500, ended.status, "$causes")
                } finally {
                    c.close()
                }
            }
        }

    /**
     * The same when the handler keeps the refusal to itself, and returns or ends with a cancellation of its own only after its
     * call was cancelled for the client's leaving.
     */
    @Test fun negative_aRefusedResponseTheHandlerKeptToItselfEndsAsAFailedCall() =
        serverTest {
            for (cancels in listOf(false, true)) {
                val ended = Ended()
                val refused = CompletableDeferred<Unit>()
                server(tls = false, ended, {
                    routing {
                        get("/refused") {
                            val callsEnd = Job(call.coroutineContext.job)
                            call.response.header(HttpHeaders.ContentLength, "5")
                            runCatching { call.respond(ByteArrayContent(ByteArray(3))) }
                            refused.complete(Unit)
                            withContext(NonCancellable) { callsEnd.join() }
                            if (cancels) throw CancellationException("the application's own")
                        }
                    }
                }) { port ->
                    val c = Conn.open(port, tls = false)
                    try {
                        c.send("GET /refused HTTP/1.1\r\nHost: server.test\r\n\r\n")
                        withTimeout(10.seconds) { refused.await() }
                        c.reset()
                        val cause = assertNotNull(withTimeout(10.seconds) { ended.cause.await() }, "no cause, cancels=$cancels")
                        val causes = generateSequence(cause) { it.cause }.toList()
                        assertTrue(causes.none { it is CancellationException }, "cancels=$cancels: $causes")
                        assertEquals(500, ended.status, "cancels=$cancels: $causes")
                    } finally {
                        c.close()
                    }
                }
            }
        }

    /** The same when the cancellation meets the application as it cleans up after the failed response. */
    @Test fun negative_aCleanupCancelledAfterAFailedResponseKeepsTheResponsesFailure() =
        serverTest {
            val seen = CompletableDeferred<Unit>()
            val failure = IllegalStateException("export failed")
            val causes =
                causeOfStream(
                    answer = { call ->
                        try {
                            call.respondBytesWriter {
                                writeStringUtf8("first")
                                flush()
                                seen.await()
                                throw failure
                            }
                        } finally {
                            awaitCancellation() // a cleanup that suspends: it ends with the call's cancellation
                        }
                    },
                ) { seen.complete(Unit) }
            assertTrue(causes.any { it.message == failure.message }, "$causes")
        }

    /** A client that really left first stays the cause, whatever the writer then fails its response with. */
    @Test fun negative_aResponseFailedAfterTheClientLeftEndsTheCallAsTheClientsLeaving() =
        serverTest {
            val causes =
                causeOfStream(
                    answer = { call ->
                        call.respondBytesWriter {
                            try {
                                writeStringUtf8("first")
                                flush()
                                awaitCancellation()
                            } catch (e: CancellationException) {
                                cancel(kotlinx.io.IOException("export aborted"))
                                throw e
                            }
                        }
                    },
                ) { it.reset() }
            assertTrue(causes.any { it.message.orEmpty().startsWith("the client is gone") }, "$causes")
            assertTrue(causes.none { it.message == "export aborted" }, "$causes")
        }

    /**
     * A client that half-closes after its complete request still gets its answer (RFC 9112 section 9.6): the handler is
     * held until the pipeline has seen the input's clean end (the hook), then answers; it is never cancelled. Over TLS the
     * half-close is close_notify (RFC 9846 section 6.1: it closes the sender's write side only).
     */
    @Test fun aHalfClosedClientIsNotGone() =
        serverTest {
            for (tls in listOf(false, true)) {
                val seen = CompletableDeferred<Boolean>()
                io.kuicksilver.ktor.server.h1.inputEndedForTest = { failed -> seen.complete(failed) }
                val idle = Idle()
                val ended = Ended()
                server(tls, ended, {
                    routing {
                        get("/gate") {
                            idle.started.complete(Unit)
                            try {
                                val failed = withTimeout(10.seconds) { seen.await() }
                                call.respondText("answered failed=$failed")
                            } catch (e: CancellationException) {
                                idle.cancelled.complete(e)
                                throw e
                            }
                        }
                    }
                }) { port ->
                    val c = Conn.open(port, tls)
                    try {
                        c.send("GET /gate HTTP/1.1\r\nHost: server.test\r\n\r\n")
                        withTimeout(10.seconds) { idle.started.await() }
                        c.halfClose()
                        val resp = withTimeout(10.seconds) { c.readToEnd() }
                        assertTrue(resp.startsWith("HTTP/1.1 200"), "tls=$tls: $resp")
                        assertTrue(resp.endsWith("answered failed=false"), "tls=$tls: $resp")
                        assertTrue(!idle.cancelled.isCompleted, "tls=$tls: the handler was cancelled")
                        assertEquals(null, withTimeout(10.seconds) { ended.cause.await() }, "tls=$tls")
                    } finally {
                        c.close()
                    }
                }
            }
        }

    /**
     * The watch is no reader: a request pipelined behind an unanswered one is read and answered in order once the first
     * answers, byte for byte, and the first's handler is not cancelled.
     */
    @Test fun aPipelinedRequestBehindAnUnansweredOneIsServedInOrder() =
        serverTest {
            for (tls in listOf(false, true)) {
                val release = CompletableDeferred<Unit>()
                val idle = Idle()
                val ended = Ended()
                server(tls, ended, {
                    routing {
                        get("/first") {
                            idle.started.complete(Unit)
                            release.await()
                            call.respondText("one")
                        }
                        get("/ok") { call.respondText("two") }
                    }
                }) { port ->
                    val c = Conn.open(port, tls)
                    val second = "GET /ok HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n"
                    whenPipelined(second.length, release)
                    try {
                        c.send("GET /first HTTP/1.1\r\nHost: server.test\r\n\r\n")
                        withTimeout(10.seconds) { idle.started.await() }
                        c.send(second)
                        val resp = withTimeout(10.seconds) { c.readToEnd() }
                        assertTrue(resp.indexOf("one") in 0 until resp.indexOf("two"), "tls=$tls: $resp")
                        assertEquals(null, withTimeout(10.seconds) { ended.cause.await() }, "tls=$tls")
                    } finally {
                        c.close()
                    }
                }
            }
        }

    /**
     * A TLS client whose transport ends without close_notify (a FIN after the request, no alert): the session's
     * truncation (RFC 9846 section 6.1) is a failed input, not the client's half-close, so the unanswered handler is
     * cancelled with the TLS failure as its cause. The client runs its session over its own TCP channels, so it can end
     * the transport behind the session's back. It pins the documented behaviour only: it stays green with the watch's
     * catch of a failed input removed, so it is no proof of that catch.
     */
    @Test fun negative_aTlsTruncationCancelsAnUnansweredHandler() =
        serverTest {
            val idle = Idle()
            val ended = Ended()
            server(tls = true, ended, { routing { get("/idle") { idle.run() } } }) { port ->
                val selector = SelectorManager(Dispatchers.IO)
                val session = kotlinx.coroutines.Job()
                try {
                    val tcp =
                        io.kuicksilver.ktor.network
                            .connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                    try {
                        val rawOut = tcp.openWriteChannel(autoFlush = true)
                        val tls =
                            io.kuicksilver.tls.TlsConnection.client(
                                tcp.openReadChannel(),
                                rawOut,
                                ServerFixtures.clientTls(),
                                Dispatchers.IO + session,
                            )
                        tls.output.writeStringUtf8("GET /idle HTTP/1.1\r\nHost: server.test\r\n\r\n")
                        tls.output.flush()
                        withTimeout(10.seconds) { idle.started.await() }
                        rawOut.flushAndClose() // a FIN, and no close_notify before it
                        val cancelled = withTimeout(10.seconds) { idle.cancelled.await() }
                        val chain = generateSequence<Throwable>(cancelled) { it.cause }.toList()
                        assertTrue(chain.any { it is io.kuicksilver.tls.TlsException }, "cancelled for the truncation: $chain")
                        assertNotNull(withTimeout(10.seconds) { ended.cause.await() }, "requestEnded reports the call with a cause")
                    } finally {
                        tcp.close()
                    }
                } finally {
                    session.cancel()
                    selector.close()
                }
            }
        }

    /**
     * A watch that fails for another reason than the input (a bug: here an IllegalStateException the hook throws in the
     * watch's place) is no client that went away: it is not taken for one (no "client is gone" cancellation of the
     * handlers, no `ClientConnectionLost`), it fails the connection with its own cause, and the connection ends. The hook
     * holds the watch until the handler runs: the handler goes to the user dispatcher while the watch starts at once, and a
     * watch that threw first cancelled the handler before it ran (the wall-clock order this test once relied on).
     */
    @Test fun negative_aWatchFailureThatIsNoInputFailureIsNotAGoneClient() =
        serverTest {
            val idle = Idle()
            val bug = IllegalStateException("not the input")
            io.kuicksilver.ktor.server.h1.inputWatchForTest = {
                io.kuicksilver.ktor.server.h1.inputWatchForTest = null
                idle.started.await()
                throw bug
            }
            val log = Lines()
            server(tls = false, Ended(), { routing { get("/idle") { idle.run() } } }, log) { port ->
                val c = Conn.open(port, tls = false)
                try {
                    c.send("GET /idle HTTP/1.1\r\nHost: server.test\r\n\r\n")
                    withTimeout(10.seconds) { idle.started.await() }
                    val cancelled = withTimeout(10.seconds) { idle.cancelled.await() }
                    val chain = generateSequence<Throwable>(cancelled) { it.cause }.toList()
                    assertTrue(bug in chain, "the connection fails with the watch's own cause: $chain")
                    assertTrue(
                        chain.none {
                            it.message.orEmpty().startsWith(
                                "the client is gone",
                            ) || it::class.simpleName == "ClientConnectionLost"
                        },
                        "not taken for a client that went away: $chain",
                    )
                    val rest = withTimeout(10.seconds) { runCatching { c.readToEnd() } }
                    assertTrue(rest.isFailure || rest.getOrNull() == "", "no answer from the cancelled handler: $rest")
                } finally {
                    c.close()
                }
            }
            // a failure that is no I/O one stands for a bug: it is logged as a warning (after the stop, the connection's end)
            val warned = log.connectionFailed(io.kuicksilver.quic.LogLevel.Warn, "not the input")
            assertTrue(warned, "a warning for the bug: ${log.lines.load()}")
        }

    /**
     * The other order, the one hosted CI hit: the watch fails before the handler has reached the application. The engine's
     * hook holds the handler right before it goes to the user dispatcher, and the watch throws once it is held. The
     * connection fails with the watch's own cause and ends without an answer, the held handler is cancelled with that
     * cause, and none of the application runs (the interceptor stands for it). The failure is logged as a warning.
     * Held at the hook is the same state as CI's, waiting inside the dispatch to the user dispatcher: `withContext`
     * dispatches cancellably, so a handler cancelled before the dispatcher runs it never starts its block either.
     */
    @Test fun negative_aWatchFailureBeforeTheHandlerRunsEndsTheConnection() =
        serverTest {
            val bug = IllegalStateException("not the input")
            val held = CompletableDeferred<Unit>()
            val heldCancelled = CompletableDeferred<CancellationException>()
            io.kuicksilver.ktor.server.h1.inputWatchForTest = {
                io.kuicksilver.ktor.server.h1.inputWatchForTest = null
                held.await()
                throw bug
            }
            val reached = CompletableDeferred<Unit>()
            val log = Lines()
            server(tls = false, Ended(), {
                intercept(io.ktor.server.application.ApplicationCallPipeline.Setup) { reached.complete(Unit) }
                routing { get("/idle") { call.respondText("never") } }
            }, log, engine = {
                h1BeforeApplicationForTest = {
                    held.complete(Unit)
                    try {
                        awaitCancellation()
                    } catch (e: CancellationException) {
                        heldCancelled.complete(e)
                        throw e
                    }
                }
            }) { port ->
                val c = Conn.open(port, tls = false)
                try {
                    c.send("GET /idle HTTP/1.1\r\nHost: server.test\r\n\r\n")
                    val cancelled = withTimeout(10.seconds) { heldCancelled.await() }
                    val chain = generateSequence<Throwable>(cancelled) { it.cause }.toList()
                    assertTrue(bug in chain, "the held handler is cancelled with the watch's own cause: $chain")
                    val rest = withTimeout(10.seconds) { runCatching { c.readToEnd() } }
                    assertTrue(rest.isFailure || rest.getOrNull() == "", "no answer: $rest")
                } finally {
                    c.close()
                }
            }
            assertTrue(!reached.isCompleted, "none of the application ran")
            val warned = log.connectionFailed(io.kuicksilver.quic.LogLevel.Warn, "not the input")
            assertTrue(warned, "a warning for the bug: ${log.lines.load()}")
        }

    /**
     * Two handlers of one connection at once (a quiet streamed GET and the unanswered GET pipelined behind it, safe ones run
     * in parallel): the client's reset cancels both, not only the one the pipeline waits for.
     */
    @Test fun negative_aClientResetCancelsEveryHandlerOfTheConnection() =
        serverTest {
            for (tls in listOf(false, true)) {
                val streaming = Idle()
                val waiting = Idle()
                server(tls, Ended(), {
                    routing {
                        get("/stream") {
                            call.respondBytesWriter {
                                writeStringUtf8("first")
                                flush()
                                streaming.run()
                            }
                        }
                        get("/idle") { waiting.run() }
                    }
                }) { port ->
                    val c = Conn.open(port, tls)
                    c.send("GET /stream HTTP/1.1\r\nHost: server.test\r\n\r\n")
                    withTimeout(10.seconds) { c.readUntil("first") }
                    c.send("GET /idle HTTP/1.1\r\nHost: server.test\r\n\r\n")
                    withTimeout(10.seconds) { waiting.started.await() }
                    c.reset()
                    withTimeout(10.seconds) { streaming.cancelled.await() }
                    withTimeout(10.seconds) { waiting.cancelled.await() }
                }
            }
        }

    /**
     * A handler that has given its whole response, of a known length, chunked, empty or to HEAD, and works on: the client's
     * reset cancels the handler pipelined behind it, which has not answered, and not this one, whose call ends without a
     * cause (as over HTTP/2 and HTTP/3). The handlers are cancelled in the order of their requests, so once the second one
     * has been cancelled the first one would have been.
     */
    @Test fun negative_aHandlerThatAnsweredIsNotCancelledWithTheOthers() =
        serverTest {
            for (tls in listOf(false, true)) {
                for (request in listOf("GET /text", "GET /chunked", "GET /empty", "HEAD /text")) {
                    val waiting = Idle()
                    val finished = CompletableDeferred<Throwable?>()
                    val goOn = CompletableDeferred<Unit>()
                    val ended = Ended()
                    server(tls, ended, {
                        intercept(io.ktor.server.application.ApplicationCallPipeline.Call) {
                            val path = context.request.local.uri
                            if (path == "/waits") waiting.run()
                            when (path) {
                                "/text" -> {
                                    context.respondText("whole")
                                }

                                "/chunked" -> {
                                    context.respondBytesWriter { writeStringUtf8("whole") }
                                }

                                else -> {
                                    context.respond(io.ktor.http.HttpStatusCode.NoContent)
                                }
                            }
                            finished.complete(runCatching { goOn.await() }.exceptionOrNull())
                        }
                    }) { port ->
                        val c = Conn.open(port, tls)
                        c.send("$request HTTP/1.1\r\nHost: server.test\r\n\r\n")
                        withTimeout(10.seconds) { c.readUntil(if (request == "GET /chunked") "0\r\n\r\n" else "\r\n\r\n") }
                        c.send("GET /waits HTTP/1.1\r\nHost: server.test\r\n\r\n")
                        withTimeout(10.seconds) { waiting.started.await() }
                        c.reset()
                        withTimeout(10.seconds) { waiting.cancelled.await() }
                        goOn.complete(Unit)
                        assertEquals(null, withTimeout(10.seconds) { finished.await() }, "tls=$tls $request")
                    }
                }
            }
        }

    /**
     * Ktor's `HttpRequestLifecycle { cancelCallOnClose = true }`, for the application or for one route: a client that ends
     * its side in order while the handler runs, also right behind its request, cancels the call, which ends with a cause
     * and without a response.
     */
    @Test fun negative_theRequestLifecyclePluginCancelsACallWhoseClientCloses() =
        serverTest {
            for (tls in listOf(false, true)) {
                for (onRoute in listOf(false, true)) {
                    for (atOnce in listOf(false, true)) {
                        val idle = Idle()
                        val ended = Ended()
                        server(tls, ended, {
                            if (!onRoute) install(HttpRequestLifecycle) { cancelCallOnClose = true }
                            routing {
                                route("/idle") {
                                    if (onRoute) install(HttpRequestLifecycle) { cancelCallOnClose = true }
                                    post { idle.run() }
                                }
                            }
                        }) { port ->
                            val c = Conn.open(port, tls)
                            try {
                                c.send("POST /idle HTTP/1.1\r\nHost: server.test\r\nContent-Length: 2\r\n\r\nab")
                                if (!atOnce) withTimeout(10.seconds) { idle.started.await() }
                                c.halfClose()
                                val case = "tls=$tls onRoute=$onRoute atOnce=$atOnce"
                                assertNotNull(withTimeout(10.seconds) { ended.cause.await() }, "$case: ended without a cause")
                                assertEquals("", withTimeout(10.seconds) { c.readToEnd() }, case)
                                if (!atOnce) assertTrue(idle.cancelled.isCompleted, "$case: the handler still runs")
                            } finally {
                                c.close()
                            }
                        }
                    }
                }
            }
        }

    /** What the guide says of work that has to be finished: under `NonCancellable` it is, and the handler stops after it. */
    @Test fun workUnderNonCancellableIsFinishedAfterTheClientIsGone() =
        serverTest {
            val watched = CompletableDeferred<Unit>()
            io.kuicksilver.ktor.server.h1.inputEndedForTest = { failed -> if (failed) watched.complete(Unit) }
            val started = CompletableDeferred<Unit>()
            val finished = CompletableDeferred<Unit>()
            val stopped = CompletableDeferred<Unit>()
            server(tls = false, Ended(), {
                routing {
                    post("/work") {
                        try {
                            withContext(NonCancellable) {
                                started.complete(Unit)
                                watched.await()
                                finished.complete(Unit)
                            }
                            awaitCancellation()
                        } finally {
                            stopped.complete(Unit)
                        }
                    }
                }
            }) { port ->
                val c = Conn.open(port, tls = false)
                c.send("POST /work HTTP/1.1\r\nHost: server.test\r\nContent-Length: 0\r\n\r\n")
                withTimeout(10.seconds) { started.await() }
                c.reset()
                withTimeout(10.seconds) { finished.await() }
                withTimeout(10.seconds) { stopped.await() }
            }
        }

    /** The plugin leaves a call that has answered in full alone, as a reset does, and nothing changes without `cancelCallOnClose`. */
    @Test fun theRequestLifecyclePluginLeavesOtherCallsAlone() =
        serverTest {
            for (cancel in listOf(false, true)) {
                val clean = CompletableDeferred<Unit>()
                io.kuicksilver.ktor.server.h1.inputEndedForTest = { failed -> if (!failed) clean.complete(Unit) }
                val finished = CompletableDeferred<Throwable?>()
                val goOn = CompletableDeferred<Unit>()
                val answers = CompletableDeferred<Unit>()
                server(tls = false, Ended(), {
                    install(HttpRequestLifecycle) { cancelCallOnClose = cancel }
                    intercept(io.ktor.server.application.ApplicationCallPipeline.Call) {
                        if (cancel) context.respondText("whole")
                        answers.complete(Unit)
                        val failure = runCatching { goOn.await() }.exceptionOrNull()
                        if (!cancel) context.respondText("whole")
                        finished.complete(failure)
                    }
                }) { port ->
                    val c = Conn.open(port, tls = false)
                    try {
                        c.send("POST /work HTTP/1.1\r\nHost: server.test\r\nContent-Length: 0\r\n\r\n")
                        withTimeout(10.seconds) { answers.await() }
                        c.halfClose()
                        withTimeout(10.seconds) { clean.await() }
                        goOn.complete(Unit)
                        assertEquals(null, withTimeout(10.seconds) { finished.await() }, "cancelCallOnClose=$cancel")
                        assertTrue(withTimeout(10.seconds) { c.readToEnd() }.endsWith("whole"), "cancelCallOnClose=$cancel")
                    } finally {
                        c.close()
                    }
                }
            }
        }

    /**
     * The watch takes nothing of what waits behind the request: an unsafe request pipelined behind a running safe one has
     * its body still unread while the pipeline waits for the safe handler (under a watch); its handler then reads the body
     * whole, and the responses go out in order. Once with the whole request behind a handler that has not answered, and once
     * with the head read already, behind a handler still at work on its content.
     */
    @Test fun aBodyPipelinedBehindARunningHandlerIsReadWhole() =
        serverTest {
            for ((tls, answering) in listOf(false to false, true to false, false to true, true to true)) {
                val release = CompletableDeferred<Unit>()
                val headRead = CompletableDeferred<Unit>()
                val first = Idle()
                server(tls, Ended(), {
                    routing {
                        get("/first") {
                            first.started.complete(Unit)
                            if (answering) {
                                call.respondBytesWriter {
                                    writeStringUtf8("one")
                                    flush()
                                    release.await()
                                }
                            } else {
                                release.await()
                                call.respondText("one")
                            }
                        }
                        post("/ok") { call.respondText("echo=" + call.receiveText()) }
                    }
                }) { port ->
                    val c = Conn.open(port, tls)
                    val head = "POST /ok HTTP/1.1\r\nHost: server.test\r\nContent-Length: 5\r\nConnection: close\r\n\r\n"
                    if (answering) {
                        var heads = 0
                        io.kuicksilver.ktor.server.h1.headParsedForTest = {
                            if (++heads == 2) {
                                whenPipelined("hello".length, release, it) // the wait for the first handler comes next
                                headRead.complete(Unit)
                            }
                        }
                    } else {
                        whenPipelined(head.length + "hello".length, release)
                    }
                    try {
                        c.send("GET /first HTTP/1.1\r\nHost: server.test\r\n\r\n")
                        withTimeout(10.seconds) { first.started.await() }
                        if (answering) {
                            c.send(head)
                            withTimeout(10.seconds) { headRead.await() }
                            c.send("hello")
                        } else {
                            c.send(head + "hello")
                        }
                        val resp = withTimeout(10.seconds) { c.readToEnd() }
                        assertTrue(resp.indexOf("one") in 0 until resp.indexOf("echo=hello"), "tls=$tls answering=$answering: $resp")
                    } finally {
                        c.close()
                    }
                }
            }
        }

    /**
     * A streamed response the client cuts by resetting the connection: the call ends with a cause in `requestEnded`,
     * whichever side sees the cut first (the connection's writer, or the handler's write into a response it failed).
     */
    @Test fun negative_aStreamedResponseTheClientCutsEndsWithACause() =
        serverTest {
            for (tls in listOf(false, true)) {
                val ended = Ended()
                server(tls, ended, {
                    routing {
                        get("/stream") {
                            call.respondBytesWriter {
                                writeStringUtf8("first")
                                flush()
                                val chunk = ByteArray(16 * 1024)
                                while (true) {
                                    writeFully(chunk)
                                    flush()
                                }
                            }
                        }
                    }
                }) { port ->
                    val c = Conn.open(port, tls)
                    c.send("GET /stream HTTP/1.1\r\nHost: server.test\r\n\r\n")
                    withTimeout(10.seconds) { c.readUntil("first") }
                    c.reset()
                    assertNotNull(withTimeout(10.seconds) { ended.cause.await() }, "tls=$tls: requestEnded without a cause")
                }
            }
        }
}
