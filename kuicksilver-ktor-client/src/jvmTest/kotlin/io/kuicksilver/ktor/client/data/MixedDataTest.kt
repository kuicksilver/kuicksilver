// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.data

import io.ktor.client.HttpClient
import io.ktor.http.HttpProtocolVersion
import io.ktor.utils.io.writeLong
import io.kuicksilver.http3.WebTransportException
import io.kuicksilver.http3.WebTransportSession
import io.kuicksilver.ktor.client.Http3Discovery
import io.kuicksilver.ktor.client.TestServer
import io.kuicksilver.ktor.client.data.MixedData.Companion.settled
import io.kuicksilver.ktor.client.testClient
import io.kuicksilver.ktor.client.testServer
import io.kuicksilver.ktor.client.webTransport
import io.kuicksilver.native.KslLoader
import io.kuicksilver.testkit.givenSeed
import io.kuicksilver.testkit.withSeed
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/**
 * Whether every byte that arrives is the one its stream was given, with several connections at once over HTTP/1.1, HTTP/2,
 * HTTP/3 and WebTransport, both directions, while others are cancelled, reset and closed in the middle of their writes. What
 * arrives is the whole or, of an exchange that was cut, a true beginning, never with an end that makes it look whole.
 *
 * The seed fixes what is sent, in which pieces and where it is cut, not how the threads take turns: a failure's seed makes it
 * likelier again, not certain. The long form is for a rare fault, with
 * `:kuicksilver-ktor-client:jvmTest --tests '*MixedDataTest*' -Pkuicksilver.mixedData.minutes=15`.
 */
class MixedDataTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun everyByteThatArrivesIsItsStreams() = run(rounds = 1, maxSize = 1L shl 18)

    /** The same for `kuicksilver.mixedData.minutes`, with larger transfers. */
    @Test fun everyByteThatArrivesIsItsStreamsForLong() {
        val minutes = System.getProperty("kuicksilver.mixedData.minutes")?.toDouble() ?: return
        val until = TimeSource.Monotonic.markNow() + minutes.minutes
        var seed = givenSeed() ?: Random.nextLong(1, 1_000_000_000)
        while (until.hasNotPassedNow()) {
            run(rounds = 4, maxSize = 1L shl 21, seed)
            seed++
        }
    }

    private fun run(
        rounds: Int,
        maxSize: Long,
        seed: Long = givenSeed() ?: Random.nextLong(1, 1_000_000_000),
    ) = withSeed(seed) {
        val data = MixedData(seed, maxSize)
        runBlocking(Dispatchers.Default) {
            val (server, port) = server(data)
            try {
                val ended =
                    withTimeoutOrNull((rounds + 1).minutes) {
                        val all =
                            launch {
                                for (protocol in Protocol.entries) {
                                    repeat(CLIENTS) { n -> launch { lane(data, protocol, n + 1, port, rounds) } }
                                }
                                launch {
                                    repeat(rounds) {
                                        for (p in Protocol.entries) {
                                            cancelledClient(data, p, port)
                                        }
                                    }
                                }
                                launch { repeat(rounds) { stoppedServer(data) } }
                            }
                        select {
                            all.onJoin { }
                            data.failed.onAwait { all.cancelAndJoin() }
                        }
                    }
                if (ended == null) data.found("the run did not end, and not read to their end: ${data.unread()}")
            } finally {
                server.stopSuspend(100, 2000)
            }
            // the readers of what was cut end with their connections
            if (!data.failed.isCompleted) {
                withTimeoutOrNull(1.minutes) { data.reading.first { it == 0 } }
                    ?: data.found("a reader did not end")
            }
        }
        println("MixedDataTest seed=$seed: ${data.bytes.get()} bytes, whole ${data.whole}, cut ${data.cut}")
        assertEquals(emptyList(), data.findings.toList(), "wrong bytes, or failures nobody asked for")
        for (p in Protocol.entries) {
            assertTrue(
                (data.cut["${p.name} torn"]?.get() ?: 0) >= 1,
                "$p: transfers cut by a cancelled client or a stopped server: ${data.cut}",
            )
            for (n in 1..CLIENTS) {
                val lane = "${p.name} $n"
                assertTrue((data.whole[lane]?.get() ?: 0) >= KINDS, "$lane: whole transfers: ${data.whole}")
                assertTrue((data.cut[lane]?.get() ?: 0) >= 1, "$lane: cut transfers: ${data.cut}")
            }
        }
    }

    private suspend fun server(data: MixedData): Pair<TestServer, Int> =
        testServer(configure = {
            http2 { enabled = true }
            http3 { webTransport { enabled = true } }
        }, log = Unheard) { data.module(this) }

    private enum class Protocol(
        val version: HttpProtocolVersion,
    ) {
        H1(HttpProtocolVersion.HTTP_1_1),
        H2(HttpProtocolVersion.HTTP_2_0),
        H3(HttpProtocolVersion.HTTP_3_0),
        WebTransport(HttpProtocolVersion.HTTP_3_0),
        ;

        /** [patience]: how long a request waits on a server that says nothing, and for a new connection to it; long, for a slow host. */
        fun client(patience: Duration = 60.seconds): HttpClient =
            when (this) {
                H1 -> {
                    testClient(engine = {
                        http2 { enabled = false }
                        socketTimeout = patience
                    })
                }

                H2 -> {
                    testClient(engine = {
                        http2 { enabled = true }
                        socketTimeout = patience
                    })
                }

                H3, WebTransport -> {
                    testClient(Http3Discovery.H3Only, engine = { connectTimeout = patience })
                }
            }

        /** The connection its bytes name: 101 is the first client of HTTP/1.1, whose pool opens several to run requests at once. */
        fun connection(client: Int) = (ordinal + 1) * 100 + client
    }

    /** What an exchange is: which directions it has, how it is cut, and which one. */
    private class Kind(
        val up: Boolean,
        val down: Boolean,
        val cut: Cut = Cut.None,
        val cutUp: Boolean = up,
    )

    /** One client whose workers run every kind of exchange [rounds] times, in an order of the seed's. */
    private suspend fun lane(
        data: MixedData,
        protocol: Protocol,
        n: Int,
        port: Int,
        rounds: Int,
    ) {
        val connection = protocol.connection(n)
        val name = "${protocol.name} $n"
        protocol.client().use { client ->
            val url = "https://127.0.0.1:$port"
            coroutineScope {
                val lane =
                    if (protocol ==
                        Protocol.WebTransport
                    ) {
                        Session(this, data, client.webTransport("$url/wt"))
                    } else {
                        Http(data, client, url, protocol.version)
                    }
                val kinds = List(rounds) { KIND_LIST }.flatten().shuffled(Random(data.seed + connection))
                val todo = Channel<Kind>(Channel.UNLIMITED).also { c -> kinds.forEach { c.trySend(it) } }
                todo.close()
                List(WORKERS) {
                    launch {
                        for (k in todo) {
                            val e = data.exchange(name, connection, k.up, k.down, k.cut, k.cutUp, independent = lane is Session)
                            one(data, lane, e)
                        }
                    }
                }.joinAll()
                lane.end()
            }
        }
    }

    /** One exchange to its end; one that was not to be cut must not fail. */
    private suspend fun one(
        data: MixedData,
        lane: Lane,
        e: Exchange,
    ) = coroutineScope {
        val job =
            async {
                try {
                    lane.run(e)
                    null
                } catch (x: Throwable) {
                    x
                }
            }
        val cancelled = listOfNotNull(e.up, e.down).firstOrNull { it.cut == Cut.WriterCancelled }
        if (cancelled != null && lane is Http) {
            select {
                cancelled.reached.onAwait { }
                job.onAwait { }
            }
            job.cancelAndJoin()
        } else {
            val failure = job.await()
            val whole = listOfNotNull(e.up, e.down).all { it.cut == Cut.None }
            if (whole && failure != null) data.fell("${e.lane}: exchange ${e.id} failed: $failure")
            // the readers of what was not cut, on the server too, come to their end
            for (t in listOfNotNull(e.up, e.down)) if (t.cut == Cut.None) t.judged.await()
        }
    }

    private interface Lane {
        suspend fun run(e: Exchange)

        suspend fun end()
    }

    private class Http(
        private val data: MixedData,
        private val client: HttpClient,
        private val url: String,
        private val version: HttpProtocolVersion,
    ) : Lane {
        override suspend fun run(e: Exchange) = data.request(client, url, version, e)

        override suspend fun end() = Unit
    }

    /** A WebTransport session: an exchange with both directions is a bidirectional stream, one with one a unidirectional stream. */
    private class Session(
        scope: CoroutineScope,
        private val data: MixedData,
        private val session: WebTransportSession,
    ) : Lane {
        /** The exchanges that wait for a stream of the server's. */
        private val asked = ConcurrentHashMap<Long, Exchange>()
        private val accepting =
            scope.launch {
                try {
                    while (true) {
                        val st = session.acceptUni()
                        launch {
                            settled {
                                val e = data.exchangeOf(st.input) ?: return@settled
                                if (asked.remove(e.id) == null) {
                                    data.found("a stream for exchange ${e.id}, which asked for none or had it already")
                                } else {
                                    data.read(e.lane, e.down!!, st.input).also { if (!it) st.stopSending(7) }
                                }
                            }
                        }
                    }
                } catch (_: WebTransportException.SessionClosed) {
                }
            }

        override suspend fun run(e: Exchange) {
            val up = e.up
            val down = e.down
            if (up != null && down != null) {
                val st = session.openBidi()
                st.output.writeLong(e.id)
                coroutineScope {
                    val writer = async { runCatching { data.writeStream(up, st.output) { st.reset(it, NUMBER) } } }
                    val reader = async { runCatching { data.read(e.lane, down, st.input).also { if (!it) st.stopSending(7) } } }
                    val ends = listOf(writer, reader).awaitAll()
                    ends.firstNotNullOfOrNull { it.exceptionOrNull() }?.let { throw it }
                }
            } else {
                if (down != null) asked[e.id] = e
                val st = session.openUni()
                st.output.writeLong(e.id)
                if (up != null) data.writeStream(up, st.output, st::reset) else st.output.flushAndClose()
                // a reset stream may never reach the server's application
                if (up?.cut == Cut.None) up.judged.await()
                if (down != null) {
                    select {
                        down.judged.onAwait { }
                        session.closed.onAwait { }
                    }
                }
            }
        }

        override suspend fun end() {
            session.close(0, "done")
            accepting.join()
        }
    }

    /**
     * A client cancelled while its connections carry data both ways; the ones of the other clients go on. Not closed: a client's
     * `close` lets the requests under way come to their end.
     */
    private suspend fun cancelledClient(
        data: MixedData,
        protocol: Protocol,
        port: Int,
    ) {
        val client = protocol.client()
        try {
            torn(data, protocol, client, protocol.connection(50), port, tear = { client.cancel() })
        } finally {
            client.close()
        }
    }

    /**
     * A server stopped at once under all protocols: it closes its sockets while handlers write (H1CloseUnderWriteTest). The
     * reset that ends a full connection does not always reach a client on macOS's loopback, whose side then stays open and
     * silent, and a request the server refused is sent again, to a port where nobody is: hence the clients' short patience.
     */
    private suspend fun stoppedServer(data: MixedData) {
        val (server, port) = server(data)
        val clients =
            Protocol.entries.associateWith {
                // a session is opened once, while the server is up, and ends with its connection
                if (it == Protocol.WebTransport) it.client() else it.client(patience = 3.seconds)
            }
        val once = AtomicInteger()
        val all = CompletableDeferred<Unit>()
        try {
            coroutineScope {
                for ((p, c) in clients) {
                    launch {
                        torn(data, p, c, p.connection(60), port, together = {
                            if (once.incrementAndGet() == clients.size) all.complete(Unit)
                            all.await()
                        })
                    }
                }
                all.await()
                server.stopSuspend(0, 0)
            }
        } finally {
            withContext(NonCancellable) { server.stopSuspend(0, 0) }
            clients.values.forEach { it.close() }
        }
    }

    /** Runs [TORN] exchanges with data both ways; once each has some of it on its way and [together] is over, the writers go on and [tear] runs. */
    private suspend fun torn(
        data: MixedData,
        protocol: Protocol,
        client: HttpClient,
        connection: Int,
        port: Int,
        together: suspend () -> Unit = {},
        tear: () -> Unit = {},
    ) = coroutineScope {
        val url = "https://127.0.0.1:$port"
        val lane =
            if (protocol ==
                Protocol.WebTransport
            ) {
                Session(this, data, client.webTransport("$url/wt"))
            } else {
                Http(data, client, url, protocol.version)
            }
        val exchanges = List(TORN) { data.exchange("${protocol.name} torn", connection, up = it != 0, down = it != 1, Cut.Torn) }
        val jobs = exchanges.map { launch { one(data, lane, it) } }
        for ((e, job) in exchanges.zip(jobs)) {
            for (t in listOfNotNull(e.up, e.down)) {
                select {
                    t.reached.onAwait { }
                    job.onJoin { }
                }
            }
        }
        together()
        for (e in exchanges) for (t in listOfNotNull(e.up, e.down)) t.tearing.complete(Unit)
        tear()
        jobs.joinAll()
    }

    private companion object {
        /** The bytes of an exchange's number, which arrive also of a stream that is reset. */
        const val NUMBER = Long.SIZE_BYTES.toLong()

        /** Clients of each protocol, and the exchanges each runs at once. */
        const val CLIENTS = 2
        const val WORKERS = 3

        /** Exchanges under way as a client or a server is closed. */
        const val TORN = 3

        val KIND_LIST =
            listOf(
                Kind(up = false, down = true),
                Kind(up = false, down = true),
                Kind(up = true, down = false),
                Kind(up = true, down = false),
                Kind(up = true, down = true),
                Kind(up = true, down = true),
                Kind(up = false, down = true, Cut.WriterBreaks),
                Kind(up = false, down = true, Cut.ReaderLeaves),
                Kind(up = true, down = false, Cut.WriterBreaks),
                Kind(up = true, down = false, Cut.ReaderLeaves),
                Kind(up = true, down = false, Cut.WriterCancelled),
                Kind(up = true, down = true, Cut.WriterCancelled),
                Kind(up = true, down = true, Cut.WriterBreaks, cutUp = false),
            )

        /** Of them, those that are not cut. */
        const val KINDS = 6
    }
}
