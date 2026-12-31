// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.preparePost
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.content.OutgoingContent
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.tls.TlsRole
import io.kuicksilver.tls.tlsConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.update
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * `Expect: 100-continue` over HTTP/2 and HTTP/3 (RFC 9110 section 10.1.1), as over HTTP/1.1 (ClientH1Test): never on a
 * request without content, and a 417 to it is answered by the same request without the expectation.
 */
@OptIn(ExperimentalAtomicApi::class, io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
class ClientExpectTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** What a server saw of each request: its method, its `expect` fields and its body's length. */
    private class Seen {
        private val all = AtomicReference(emptyList<String>())

        fun add(
            method: String,
            expect: List<String>,
            body: Long,
        ) = all.update { it + "$method expect=$expect body=$body" }

        fun list(): List<String> = all.load()
    }

    private suspend fun ByteReadChannel.length(): Long {
        val b = ByteArray(4096)
        var n = 0L
        while (true) {
            val k = readAvailable(b, 0, b.size)
            if (k < 0) return n
            n += k
        }
    }

    /** A body the engine can make again (a writer), and one it cannot (the application's channel). */
    private fun writer(text: String) =
        object : OutgoingContent.WriteChannelContent() {
            override suspend fun writeTo(channel: io.ktor.utils.io.ByteWriteChannel) {
                channel.writeStringUtf8(text)
            }
        }

    private fun streamed(text: String) =
        object : OutgoingContent.ReadChannelContent() {
            override fun readFrom() = ByteReadChannel(text.encodeToByteArray())
        }

    /**
     * HTTP/2: a request with an expectation gets 417 while its body waits for the answer; it goes again without the
     * expectation, whatever the body (none of it was sent). A request without content carries no expectation at all.
     * Before, the 417 was the call's answer, and the GET went out with `expect: 100-continue`.
     */
    @Test fun negative_h2RepeatsWithoutTheExpectationAfterA417() =
        clientTest {
            val seen = Seen()
            tlsH2WithSilentUdp(onRequest = { _, r ->
                val expect = r.fields.filter { it.first == "expect" }.map { it.second }
                if (expect.isNotEmpty()) {
                    seen.add(r.method, expect, -1)
                    r.respond(417, emptyList())
                    r.sendBody(ByteReadChannel("no expectations here".encodeToByteArray()))
                } else {
                    seen.add(r.method, expect, r.body.length())
                    r.respond(200, listOf("content-type" to "text/plain"))
                    r.sendBody(ByteReadChannel("ok".encodeToByteArray()))
                }
            }) { port, _ ->
                testClient().use { c ->
                    val url = "https://127.0.0.1:$port/"
                    for (body in listOf(writer("hello"), streamed("hello"), "hello")) {
                        val r =
                            c.post(url) {
                                header(HttpHeaders.Expect, "100-continue")
                                setBody(body)
                            }
                        assertEquals(HttpProtocolVersion.HTTP_2_0, r.version)
                        assertEquals(200, r.status.value, "$body")
                        assertEquals("ok", r.bodyAsText())
                        assertEquals(2, r.kuicksilverDiagnostics?.attempts, "the 417 and the repeat")
                    }
                    val get = c.get(url) { header(HttpHeaders.Expect, "100-continue") }
                    assertEquals(200, get.status.value)
                    assertEquals(1, get.kuicksilverDiagnostics?.attempts)
                }
            }
            val post = listOf("POST expect=[100-continue] body=-1", "POST expect=[] body=5")
            assertEquals(post + post + post + "GET expect=[] body=0", seen.list())
        }

    /** A server that answers 417 to every request: the one repeat does not loop, its 417 is the call's answer. */
    @Test fun negative_h2A417ToTheRepeatIsTheAnswer() =
        clientTest {
            val seen = Seen()
            tlsH2WithSilentUdp(onRequest = { _, r ->
                seen.add(r.method, r.fields.filter { it.first == "expect" }.map { it.second }, -1)
                r.respond(417, emptyList())
                r.sendBody(ByteReadChannel(ByteArray(0)))
            }) { port, _ ->
                testClient().use { c ->
                    val r =
                        c.post("https://127.0.0.1:$port/") {
                            header(HttpHeaders.Expect, "100-continue")
                            setBody("hello")
                        }
                    assertEquals(417, r.status.value)
                    assertEquals(2, r.kuicksilverDiagnostics?.attempts)
                }
            }
            assertEquals(listOf("POST expect=[100-continue] body=-1", "POST expect=[] body=-1"), seen.list())
        }

    /** An HTTP/3 server on loopback that records each request and answers 417 to one with an expectation, else 200 "ok". */
    private suspend fun CoroutineScope.expectingH3(
        seen: Seen,
        always417: Boolean = false,
        teInto: AtomicReference<List<String>>? = null,
        // a 100 and the head of a 200 at once to every request, then its content's length
        continues: Boolean = false,
    ): Http3Endpoint {
        val tls =
            tlsConfig(TlsRole.Server) {
                alpn = listOf(Http3Endpoint.H3)
                identity = ClientFixtures.identity()
            }
        val ep =
            Http3Endpoint.bind(
                InetSocketAddress("127.0.0.1", 0),
                QuicEndpointConfig.Builder().apply { server = QuicServerConfig.Builder(tls).build() }.build(),
            )
        launch {
            runCatching {
                while (true) {
                    val conn = ep.accept()
                    launch {
                        runCatching {
                            while (true) {
                                val r = conn.acceptRequest()
                                launch {
                                    runCatching {
                                        teInto?.update { l ->
                                            l + (
                                                "h3 " +
                                                    r.headers.fields
                                                        .filter { it.first == "te" }
                                                        .map { it.second }
                                            )
                                        }
                                        val expect =
                                            r.headers.fields
                                                .filter { it.first == "expect" }
                                                .map { it.second }
                                        if (continues) {
                                            r.sendInformational(100)
                                            val w = r.respond(200, Http3Headers.Empty)
                                            w.output.flush()
                                            w.output.writeStringUtf8("${r.body.length()}")
                                            w.finish()
                                            return@runCatching
                                        }
                                        val refuse = always417 || expect.isNotEmpty()
                                        // a refused request is answered before its body is read (the client does not wait)
                                        seen.add(r.method, expect, if (refuse) -1 else r.body.length())
                                        val w = r.respond(if (refuse) 417 else 200, Http3Headers.Empty)
                                        w.output.writeStringUtf8(if (refuse) "" else "ok")
                                        w.finish()
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        return ep
    }

    /**
     * HTTP/3, the same: a request whose body can be made again goes once more without the expectation; one without content
     * carries none. A streamed body the stream took from before the 417 came (over HTTP/3 the body does not wait for the
     * answer, which the section allows; the order is forced here) has partly gone out, so that 417 is the call's answer.
     * Before, HTTP/3 had no handling of the expectation.
     */
    @Test fun negative_h3RepeatsWithoutTheExpectationAfterA417() =
        h3Test {
            coroutineScope {
                val seen = Seen()
                val ep = expectingH3(seen)
                try {
                    testClient(Http3Discovery.H3Only).use { c ->
                        val url = "https://127.0.0.1:${ep.localAddress.port}/"
                        for (body in listOf(writer("hello"), "hello")) {
                            val r =
                                c.post(url) {
                                    header(HttpHeaders.Expect, "100-continue")
                                    setBody(body)
                                }
                            assertEquals(HttpProtocolVersion.HTTP_3_0, r.version)
                            assertEquals(200, r.status.value, "$body")
                            assertEquals("ok", r.bodyAsText())
                            assertEquals(2, r.kuicksilverDiagnostics?.attempts, "the 417 and the repeat")
                        }
                        val get = c.get(url) { header(HttpHeaders.Expect, "100-continue") }
                        assertEquals(200, get.status.value)
                        assertEquals(1, get.kuicksilverDiagnostics?.attempts)
                        // the sender first: the decision on the 417 waits until it took a byte
                        (c.engine as KuicksilverEngine).h3.expectationFailedForTest = { mark ->
                            kotlinx.coroutines.withTimeout(10_000) {
                                kotlin.test.assertNotNull(kotlin.test.assertNotNull(mark).touchedForTest).await()
                            }
                        }
                        val once =
                            c.post(url) {
                                header(HttpHeaders.Expect, "100-continue")
                                setBody(streamed("hello"))
                            }
                        assertEquals(417, once.status.value, "a body that exists once is not sent again")
                        assertEquals(1, once.kuicksilverDiagnostics?.attempts)
                    }
                    val post = listOf("POST expect=[100-continue] body=-1", "POST expect=[] body=5")
                    assertEquals(post + post + "GET expect=[] body=0" + "POST expect=[100-continue] body=-1", seen.list())
                } finally {
                    ep.close()
                    coroutineContext.job.children.forEach { it.cancel() }
                }
            }
        }

    /**
     * HTTP/3, the 100 and the final head before the body: the call has its response while the sender still stands at its
     * gate, and the whole body goes after that (the 100 asked for it, RFC 9110 section 10.1.1).
     */
    @Test fun h3AFinalAnswerBehindA100LeavesTheBodyToBeSent() =
        h3Test {
            coroutineScope {
                val ep = expectingH3(Seen(), continues = true)
                try {
                    testClient(Http3Discovery.H3Only).use { c ->
                        val gate = kotlinx.coroutines.CompletableDeferred<Unit>()
                        (c.engine as KuicksilverEngine).h3.beforeTakeForTest = { gate.await() }
                        val length =
                            c
                                .preparePost("https://127.0.0.1:${ep.localAddress.port}/") {
                                    header(HttpHeaders.Expect, "100-continue")
                                    setBody(streamed("hello"))
                                }.execute { r ->
                                    assertEquals(200, r.status.value)
                                    gate.complete(Unit)
                                    r.bodyAsText()
                                }
                        assertEquals("5", length)
                    }
                } finally {
                    ep.close()
                    coroutineContext.job.children.forEach { it.cancel() }
                }
            }
        }

    /**
     * HTTP/3, a streamed body (one that exists once) the stream has not taken a byte of when the 417 comes: it is kept and
     * the request goes once more without the expectation, with the whole body (RFC 9110 section 10.1.1, SHOULD). Before,
     * every streamed body's 417 was the call's answer, also when none of the body had gone out. The first attempt's sender
     * is held at its gate until the decision, which stops it; the repeat's is not held.
     */
    @Test fun negative_h3RepeatsAStreamedBodyNotYetTakenAfterA417() =
        h3Test {
            coroutineScope {
                val seen = Seen()
                val ep = expectingH3(seen)
                try {
                    testClient(Http3Discovery.H3Only).use { c ->
                        val pool = (c.engine as KuicksilverEngine).h3
                        val body =
                            io.ktor.utils.io
                                .ByteChannel()
                        val gate = kotlinx.coroutines.CompletableDeferred<Unit>()
                        pool.beforeTakeForTest = { gate.await() }
                        val marks = AtomicReference<io.kuicksilver.ktor.client.h3.TouchedBody.Mark?>(null)
                        pool.expectationFailedForTest = { mark ->
                            marks.store(mark)
                            pool.beforeTakeForTest = null
                            body.writeStringUtf8("hello")
                            body.flushAndClose()
                        }
                        val r =
                            c.post("https://127.0.0.1:${ep.localAddress.port}/") {
                                header(HttpHeaders.Expect, "100-continue")
                                setBody(body)
                            }
                        assertEquals(200, r.status.value, "the repeat answered")
                        assertEquals("ok", r.bodyAsText())
                        assertEquals(2, r.kuicksilverDiagnostics?.attempts, "the 417 and the repeat")
                        val mark = kotlin.test.assertNotNull(marks.load(), "a streamed body has a mark")
                        assertEquals(false, mark.touched, "the first attempt took nothing")
                    }
                    assertEquals(listOf("POST expect=[100-continue] body=-1", "POST expect=[] body=5"), seen.list())
                } finally {
                    ep.close()
                    coroutineContext.job.children.forEach { it.cancel() }
                }
            }
        }

    /**
     * The attack on the keep: the sender took a byte of the streamed body before the 417 was decided on. Some of the body
     * went out, so it cannot be sent whole again: the 417 is the call's answer, one attempt, and the kept repeat never
     * happens (the touch and the keep are one atomic decision).
     */
    @Test fun negative_h3A417AfterTheStreamedBodyWasTakenIsTheAnswer() =
        h3Test {
            coroutineScope {
                val seen = Seen()
                val ep = expectingH3(seen)
                try {
                    testClient(Http3Discovery.H3Only).use { c ->
                        val pool = (c.engine as KuicksilverEngine).h3
                        val body =
                            io.ktor.utils.io
                                .ByteChannel()
                        pool.expectationFailedForTest = { mark ->
                            body.writeStringUtf8("hello")
                            body.flushAndClose()
                            // the sender first: the decision waits until it took a byte
                            kotlinx.coroutines.withTimeout(10_000) {
                                kotlin.test.assertNotNull(kotlin.test.assertNotNull(mark).touchedForTest).await()
                            }
                        }
                        val r =
                            c.post("https://127.0.0.1:${ep.localAddress.port}/") {
                                header(HttpHeaders.Expect, "100-continue")
                                setBody(body)
                            }
                        assertEquals(417, r.status.value)
                        assertEquals(1, r.kuicksilverDiagnostics?.attempts)
                    }
                    assertEquals(listOf("POST expect=[100-continue] body=-1"), seen.list())
                } finally {
                    ep.close()
                    coroutineContext.job.children.forEach { it.cancel() }
                }
            }
        }

    /** A kept streamed body's repeat that gets a 417 again: that 417 is the answer (one repeat, no loop). */
    @Test fun negative_h3A417ToTheRepeatOfAKeptStreamedBodyIsTheAnswer() =
        h3Test {
            coroutineScope {
                val seen = Seen()
                val ep = expectingH3(seen, always417 = true)
                try {
                    testClient(Http3Discovery.H3Only).use { c ->
                        val pool = (c.engine as KuicksilverEngine).h3
                        val body =
                            io.ktor.utils.io
                                .ByteChannel()
                        val gate = kotlinx.coroutines.CompletableDeferred<Unit>()
                        pool.beforeTakeForTest = { gate.await() }
                        pool.expectationFailedForTest = {
                            pool.beforeTakeForTest = null
                            pool.expectationFailedForTest = null
                            body.writeStringUtf8("hello")
                            body.flushAndClose()
                        }
                        val r =
                            c.post("https://127.0.0.1:${ep.localAddress.port}/") {
                                header(HttpHeaders.Expect, "100-continue")
                                setBody(body)
                            }
                        assertEquals(417, r.status.value)
                        assertEquals(2, r.kuicksilverDiagnostics?.attempts)
                    }
                    assertEquals(listOf("POST expect=[100-continue] body=-1", "POST expect=[] body=-1"), seen.list())
                } finally {
                    ep.close()
                    coroutineContext.job.children.forEach { it.cancel() }
                }
            }
        }

    /**
     * A content that opens a new channel per readFrom() (as a file's does): the channels it opened. With [prefilled] each
     * channel holds that many bytes at once, so a sender reaches its gate ([H3Pool.beforeTakeForTest]) before its first take
     * instead of waiting for content.
     */
    private class FreshChannels(
        private val prefilled: Int = 0,
    ) : OutgoingContent.ReadChannelContent() {
        val made = AtomicReference(emptyList<io.ktor.utils.io.ByteChannel>())

        private fun io.ktor.utils.io.ByteChannel.trySendBytes(n: Int) {
            // a few bytes fit the channel's buffer: the write does not suspend
            kotlinx.coroutines.runBlocking {
                writeFully(ByteArray(n) { 'x'.code.toByte() })
                flush()
            }
        }

        override fun readFrom(): ByteReadChannel =
            io.ktor.utils.io.ByteChannel().also { ch ->
                if (prefilled > 0) ch.trySendBytes(prefilled)
                made.update { it + ch }
            }
    }

    /**
     * The repeat after a 417 sends the very channel the first attempt kept untouched: a content that opens a new channel per
     * readFrom() is asked once, and the server gets the bytes written into that first channel.
     */
    @Test fun negative_h3TheRepeatAfterA417TakesTheKeptChannel() =
        h3Test {
            coroutineScope {
                val seen = Seen()
                val ep = expectingH3(seen)
                try {
                    testClient(Http3Discovery.H3Only).use { c ->
                        val pool = (c.engine as KuicksilverEngine).h3
                        val content = FreshChannels()
                        val gate = kotlinx.coroutines.CompletableDeferred<Unit>()
                        pool.beforeTakeForTest = { gate.await() }
                        pool.expectationFailedForTest = {
                            pool.beforeTakeForTest = null
                            val ch = content.made.load().single()
                            ch.writeStringUtf8("hello")
                            ch.flushAndClose()
                        }
                        val r =
                            c.post("https://127.0.0.1:${ep.localAddress.port}/") {
                                header(HttpHeaders.Expect, "100-continue")
                                setBody(content)
                            }
                        assertEquals(200, r.status.value)
                        assertEquals(2, r.kuicksilverDiagnostics?.attempts)
                        assertEquals(1, content.made.load().size, "readFrom() was called once: the repeat took the kept channel")
                    }
                    assertEquals(listOf("POST expect=[100-continue] body=-1", "POST expect=[] body=5"), seen.list())
                } finally {
                    ep.close()
                    coroutineContext.job.children.forEach { it.cancel() }
                }
            }
        }

    /**
     * The kept channel is the call's from the keep on: a call cancelled while the first attempt's sender is still waited for
     * (held here past its cancellation) cancels the application's channel, which no repeat will read. Before, the hand-off
     * to the repeat, and with it the release at the call's end, came only after that wait.
     */
    @Test fun negative_aCallCancelledWhileTheSenderIsJoinedEndsTheKeptChannel() =
        h3Test {
            coroutineScope {
                val seen = Seen()
                val ep = expectingH3(seen)
                val hold = kotlinx.coroutines.CompletableDeferred<Unit>()
                try {
                    testClient(Http3Discovery.H3Only).use { c ->
                        val pool = (c.engine as KuicksilverEngine).h3
                        val content = FreshChannels(prefilled = 5)
                        // the first sender ignores its cancellation until released: the decision's join waits for it
                        pool.beforeTakeForTest = { kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) { hold.await() } }
                        val decided = kotlinx.coroutines.CompletableDeferred<Unit>()
                        pool.expectationFailedForTest = {
                            pool.beforeTakeForTest = null
                            decided.complete(Unit)
                        }
                        val call =
                            launch {
                                c.post("https://127.0.0.1:${ep.localAddress.port}/") {
                                    header(HttpHeaders.Expect, "100-continue")
                                    setBody(content)
                                }
                            }
                        decided.await()
                        // the next suspension of the call after the hook is the join of the held sender
                        call.cancel()
                        hold.complete(Unit)
                        call.join()
                        val ch = content.made.load().single()
                        kotlinx.coroutines.withTimeout(10_000) { while (ch.closedCause == null) kotlinx.coroutines.yield() }
                        assertEquals(1, content.made.load().size)
                    }
                } finally {
                    hold.complete(Unit)
                    ep.close()
                    coroutineContext.job.children.forEach { it.cancel() }
                }
            }
        }

    /**
     * Kept, but the first attempt's sender does not end within the connect timeout (held past its cancellation): it may
     * still read the channel, so the body cannot be sent whole again. The call fails with RequestBodyConsumedException, as
     * after a 421, and the application's channel is cancelled; the 417's own body was already given up.
     */
    @Test fun negative_aKeptBodyWhoseSenderDoesNotEndFailsAsConsumed() =
        h3Test {
            coroutineScope {
                val seen = Seen()
                val ep = expectingH3(seen)
                val hold = kotlinx.coroutines.CompletableDeferred<Unit>()
                try {
                    testClient(Http3Discovery.H3Only, engine = { connectTimeout = kotlin.time.Duration.parse("1s") }).use { c ->
                        val pool = (c.engine as KuicksilverEngine).h3
                        val body = FreshChannels(prefilled = 5)
                        pool.beforeTakeForTest = { kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) { hold.await() } }
                        pool.expectationFailedForTest = { pool.beforeTakeForTest = null }
                        // the decision gave the body up: the held sender may go now (its call waits for it to end)
                        pool.keptSenderLeftForTest = { hold.complete(Unit) }
                        val url = "https://127.0.0.1:${ep.localAddress.port}/"
                        // a first request sets the connection up within the short connect timeout
                        assertEquals(200, c.get(url).status.value)
                        val e =
                            kotlin.test.assertFailsWith<RequestBodyConsumedException> {
                                c.post(url) {
                                    header(HttpHeaders.Expect, "100-continue")
                                    setBody(body)
                                }
                            }
                        // the 417 is in the cause chain (coroutines may put a recovered copy of the exception in front)
                        assertTrue(generateSequence<Throwable>(e) { it.cause }.any { it is ExpectationFailedRepeat }, "$e")
                        val ch = body.made.load().single()
                        assertTrue(ch.closedCause != null, "the application's channel was cancelled")
                    }
                    assertEquals(listOf("GET expect=[] body=0", "POST expect=[100-continue] body=-1"), seen.list())
                } finally {
                    hold.complete(Unit)
                    ep.close()
                    coroutineContext.job.children.forEach { it.cancel() }
                }
            }
        }

    /** The one repeat does not loop over HTTP/3 either. */
    @Test fun negative_h3A417ToTheRepeatIsTheAnswer() =
        h3Test {
            coroutineScope {
                val seen = Seen()
                val ep = expectingH3(seen, always417 = true)
                try {
                    testClient(Http3Discovery.H3Only).use { c ->
                        val r =
                            c.post("https://127.0.0.1:${ep.localAddress.port}/") {
                                header(HttpHeaders.Expect, "100-continue")
                                setBody("hello")
                            }
                        assertEquals(417, r.status.value)
                        assertEquals(2, r.kuicksilverDiagnostics?.attempts)
                    }
                    assertEquals(listOf("POST expect=[100-continue] body=-1", "POST expect=[] body=-1"), seen.list())
                } finally {
                    ep.close()
                    coroutineContext.job.children.forEach { it.cancel() }
                }
            }
        }

    /**
     * `TE: trailers` reaches the server over HTTP/2 and HTTP/3 (RFC 9113 section 8.2.2, RFC 9114 section 4.2: the one
     * value the field may have there), and another value does not: the request goes out without the field instead of
     * failing in the codec. Before, the engine dropped the field whatever it said.
     */
    @Test fun negative_teTrailersReachesTheServer() =
        clientTest {
            val te = AtomicReference(emptyList<String>())
            tlsH2WithSilentUdp(onRequest = { _, r ->
                te.update { l -> l + ("h2 " + r.fields.filter { it.first == "te" }.map { it.second }) }
                r.respond(200, emptyList())
                r.sendBody(ByteReadChannel("ok".encodeToByteArray()))
            }) { port, _ ->
                testClient().use { c ->
                    assertEquals("ok", c.get("https://127.0.0.1:$port/") { header("TE", "trailers") }.bodyAsText())
                    assertEquals("ok", c.get("https://127.0.0.1:$port/") { header("TE", "gzip") }.bodyAsText())
                }
            }
            if (quicServerExpected) {
                coroutineScope {
                    val ep = expectingH3(Seen(), teInto = te)
                    try {
                        testClient(Http3Discovery.H3Only).use { c ->
                            val url = "https://127.0.0.1:${ep.localAddress.port}/"
                            assertEquals("ok", c.get(url) { header("TE", "trailers") }.bodyAsText())
                            assertEquals("ok", c.get(url) { header("TE", "gzip") }.bodyAsText())
                        }
                    } finally {
                        ep.close()
                        coroutineContext.job.children.forEach { it.cancel() }
                    }
                }
                assertEquals(listOf("h2 [trailers]", "h2 []", "h3 [trailers]", "h3 []"), te.load())
            } else {
                assertEquals(listOf("h2 [trailers]", "h2 []"), te.load())
            }
        }
}
