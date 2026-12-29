// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.data

import io.ktor.client.HttpClient
import io.ktor.client.request.parameter
import io.ktor.client.request.preparePost
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.content.OutgoingContent
import io.ktor.server.application.Application
import io.ktor.server.request.receiveChannel
import io.ktor.server.response.respond
import io.ktor.server.response.respondText
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.util.logging.KtorSimpleLogger
import io.ktor.util.logging.Logger
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readLong
import io.ktor.utils.io.writeBuffer
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeLong
import io.kuicksilver.http3.WebTransportException
import io.kuicksilver.http3.WebTransportSession
import io.kuicksilver.ktor.server.webTransport
import io.kuicksilver.testkit.CorruptDataError
import io.kuicksilver.testkit.SourcedBytes
import io.kuicksilver.testkit.SourcedCheck
import io.kuicksilver.testkit.sourceOf
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.yield
import kotlinx.io.Buffer
import kotlinx.io.EOFException
import kotlinx.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random

/** How a transfer may end before its last byte. */
internal enum class Cut {
    /** It may not: every byte arrives. */
    None,

    /** The writer breaks off at the cut (its handler throws, its stream is reset). */
    WriterBreaks,

    /** The reader leaves, or is cancelled, once it has read as far as the cut. */
    ReaderLeaves,

    /** The writer's side is cancelled inside a write, once it is past the cut. */
    WriterCancelled,

    /** The client is cancelled, or the server stopped, under it. */
    Torn,
}

/** One direction of one exchange: [size] bytes of [source], cut at [at] in the way [cut] says. */
internal class Transfer(
    val source: SourcedBytes,
    val size: Long,
    val cut: Cut,
    val at: Long,
    val random: Long,
) {
    /** As far as [at]: whoever is to cut it does so now. */
    val reached = CompletableDeferred<Unit>()

    /** Its writer waits at [at] for this where both directions are [Cut.Torn]: a quick connection is not done before the others got as far. */
    val tearing = CompletableDeferred<Unit>()

    /** Its reader has said what it found. */
    val judged = CompletableDeferred<Unit>()
}

/** One exchange, which client and server both know by its [id]: what goes up and what comes down. */
internal class Exchange(
    val id: Long,
    val lane: String,
    val up: Transfer?,
    val down: Transfer?,
    /** The response, or the request, says its length before its bytes. */
    val declared: Boolean,
)

/**
 * The traffic of [MixedDataTest]: exchanges of [SourcedBytes], made from [seed], and what their readers found. Client and server
 * run in one process, on purpose: on the JVM they then share kotlinx-io's pool of segments with each other and all connections.
 */
internal class MixedData(
    val seed: Long,
    private val maxSize: Long,
) {
    private val ids = AtomicLong()
    private val open = ConcurrentHashMap<Long, Exchange>()

    /** Wrong bytes, wrong ends and failures nobody asked for. */
    val findings = ConcurrentLinkedQueue<String>()

    /** There is one: the run ends at once, as a stream with wrong bytes may leave its other side waiting for good. */
    val failed = CompletableDeferred<Unit>()

    fun found(what: String) {
        findings += what
        failed.complete(Unit)
    }

    /** An exchange failed that was not to: once the run ends for something found, they all do. */
    fun fell(what: String) {
        if (!failed.isCompleted) found(what)
    }

    /** What should have been read to its end and was not, for a run that does not end. */
    fun unread(): String =
        open.values
            .flatMap { e ->
                listOfNotNull(e.up, e.down).filter { it.cut == Cut.None && !it.judged.isCompleted }.map { "${e.lane}: ${it.source}" }
            }.joinToString()

    /** The exchange whose number a WebTransport stream begins with, or null with a finding. */
    suspend fun exchangeOf(input: ByteReadChannel): Exchange? {
        val id =
            try {
                input.readLong()
            } catch (e: EOFException) {
                found("a WebTransport stream ended before its exchange's number")
                return null
            }
        open[id]?.let { return it }
        val next = ByteArray(SourcedBytes.CELL * 8)
        val n = input.readAvailable(next, 0, next.size)
        found(
            "a WebTransport stream begins with no exchange's number ($id), then come bytes of ${sourceOf(
                next,
                0,
                maxOf(n, 0),
            ) ?: "nobody"}",
        )
        return null
    }

    /** Transfers read to their end, and those cut before it, by lane. */
    val whole = ConcurrentHashMap<String, AtomicLong>()
    val cut = ConcurrentHashMap<String, AtomicLong>()
    val bytes = AtomicLong()

    /** Readers at work. */
    val reading = MutableStateFlow(0)

    fun count(
        of: ConcurrentHashMap<String, AtomicLong>,
        lane: String,
    ) = of.computeIfAbsent(lane) { AtomicLong() }.incrementAndGet()

    /**
     * A new exchange of [connection], each direction present as asked; [cut] is for the direction [cutUp] names. The other one goes
     * on to its end where a stream's directions are [independent], as over WebTransport; a request falls with its response.
     */
    fun exchange(
        lane: String,
        connection: Int,
        up: Boolean,
        down: Boolean,
        cut: Cut = Cut.None,
        cutUp: Boolean = up,
        independent: Boolean = false,
    ): Exchange {
        val other = if (cut == Cut.None || (independent && cut != Cut.Torn)) Cut.None else Cut.Torn
        val id = ids.incrementAndGet()
        val r = Random(seed * 1_000_003 + id)

        fun transfer(
            direction: Int,
            how: Cut,
        ): Transfer {
            // most are small, some fill windows; a cut one goes on well past its cut, so that it is cut inside a write
            val size =
                when (how) {
                    Cut.None -> r.nextLong(1, 1L shl r.nextInt(4, Long.SIZE_BITS - maxSize.countLeadingZeroBits()))
                    Cut.Torn -> maxSize * 32
                    else -> maxSize
                }
            return Transfer(
                SourcedBytes(connection, id * 2 + direction),
                size,
                how,
                if (how ==
                    Cut.None
                ) {
                    size
                } else {
                    r.nextLong(0, size / 4)
                },
                r.nextLong(),
            )
        }
        return Exchange(
            id,
            lane,
            if (up) transfer(0, if (cutUp) cut else other) else null,
            if (down) transfer(1, if (cutUp) other else cut) else null,
            declared = r.nextBoolean(),
        ).also { e ->
            if (cut != Cut.Torn) for (t in listOfNotNull(e.up, e.down)) t.tearing.complete(Unit)
            open[id] = e
        }
    }

    private fun find(id: Long): Exchange? =
        open[id].also {
            if (it ==
                null
            ) {
                found("exchange $id was never made: its number came in wrong")
            }
        }

    /** Writes [t], in pieces of every size and in each of ktor's ways, from one array that is used again at once; [beforeLast] runs before the last piece. */
    suspend fun write(
        t: Transfer,
        out: ByteWriteChannel,
        beforeLast: suspend () -> Unit = {},
    ) {
        val r = Random(t.random)
        val again = ByteArray(PIECE)
        var at = 0L
        val until = if (t.cut == Cut.WriterBreaks) t.at else t.size
        while (at < until) {
            val n = minOf(if (r.nextInt(8) == 0) r.nextInt(1, 40) else r.nextInt(1, PIECE), (until - at).toInt())
            if (at + n == until) {
                out.flush()
                beforeLast()
            }
            t.source.fill(again, at, 0, n)
            if (r.nextBoolean()) out.writeFully(again, 0, n) else out.writeBuffer(Buffer().also { it.write(again, 0, n) })
            at += n
            if (r.nextInt(3) == 0) out.flush()
            if (at >= t.at && !t.reached.isCompleted) {
                out.flush()
                t.reached.complete(Unit)
                t.tearing.await()
            }
        }
        out.flush()
        t.reached.complete(Unit)
    }

    /**
     * Reads [t] from [input] and checks every byte; true when it came whole. In half of the transfers the segments of the channel
     * are kept a while before they are looked at: one that was given back to the pool too early is then someone else's.
     */
    suspend fun read(
        lane: String,
        t: Transfer,
        input: ByteReadChannel,
    ): Boolean {
        reading.update { it + 1 }
        val check = t.source.check()
        try {
            val ended = Reader(t, input, check).run()
            if (ended) {
                check.whole(t.size)
                count(whole, lane)
            } else {
                check.prefix()
                count(cut, lane)
            }
            return ended
        } catch (e: CorruptDataError) {
            found("$lane ${t.cut} of ${t.size} bytes: ${e.message}")
            throw e
        } catch (e: Throwable) {
            try {
                check.prefix()
            } catch (c: CorruptDataError) {
                found("$lane ${t.cut} of ${t.size} bytes, then $e: ${c.message}")
            }
            if (t.cut == Cut.None &&
                e !is CancellationException
            ) {
                fell("$lane: ${t.source} failed after ${check.received} of ${t.size} bytes: $e")
            }
            count(cut, lane)
            throw e
        } finally {
            bytes.addAndGet(check.received)
            t.judged.complete(Unit)
            reading.update { it - 1 }
        }
    }

    private class Reader(
        private val t: Transfer,
        private val input: ByteReadChannel,
        private val check: SourcedCheck,
    ) {
        private val r = Random(t.random + 1)
        private val piece = ByteArray(r.nextInt(1, PIECE))
        private val kept = ArrayDeque<Buffer>()

        private fun look(keep: Int) {
            while (kept.size > keep) {
                val b = kept.removeFirst()
                while (!b.exhausted()) check.accept(piece, 0, b.readAtMostTo(piece))
            }
        }

        /** True when the input ended by itself. */
        suspend fun run(): Boolean {
            val keeps = r.nextBoolean()
            var got = 0L
            try {
                while (true) {
                    if (t.cut == Cut.ReaderLeaves && got >= t.at) {
                        t.reached.complete(Unit)
                        return false
                    }
                    val n: Int
                    if (keeps) {
                        val b = input.readBuffer(max = r.nextLong(1, PIECE.toLong()))
                        n = if (b.size == 0L && input.isClosedForRead) -1 else b.size.toInt()
                        kept.addLast(b)
                        if (r.nextInt(4) == 0) yield()
                        look(KEPT)
                    } else {
                        n = input.readAvailable(piece, 0, piece.size)
                        if (n > 0) check.accept(piece, 0, n)
                    }
                    if (n < 0) {
                        input.closedCause?.let { throw it }
                        return true
                    }
                    got += n
                }
            } finally {
                look(0)
            }
        }
    }

    /** What is sent for [t], with its length in front when [declared]. */
    inner class Content(
        private val t: Transfer,
        declared: Boolean,
        private val after: Job? = null,
    ) : OutgoingContent.WriteChannelContent() {
        override val contentLength: Long? = if (declared) t.size else null

        override suspend fun writeTo(channel: ByteWriteChannel) {
            write(t, channel) { after?.join() }
            if (t.cut == Cut.WriterBreaks) throw IOException("cut (the test)")
        }
    }

    /** The server's side. */
    fun module(application: Application) =
        application.routing {
            post("/x") {
                val e = find(call.request.queryParameters["id"]!!.toLong()) ?: return@post
                coroutineScope {
                    val up = e.up?.let { t -> launch { settled { read(e.lane, t, call.receiveChannel()) } } }
                    val down = e.down
                    if (down != null) {
                        // the response's end is the exchange's: the request is read before it
                        call.respond(Content(down, e.declared, after = up))
                    } else {
                        up?.join()
                        call.respondText("read")
                    }
                }
            }
            webTransport("/wt") { serve(it) }
        }

    private suspend fun serve(session: WebTransportSession) =
        coroutineScope {
            launch {
                accepting {
                    val st = session.acceptBidi()
                    launch {
                        settled {
                            val e = exchangeOf(st.input) ?: return@settled
                            coroutineScope {
                                launch { settled { read(e.lane, e.up!!, st.input).also { if (!it) st.stopSending(7) } } }
                                settled { writeStream(e.down!!, st.output, st::reset) }
                            }
                        }
                    }
                }
            }
            accepting {
                val st = session.acceptUni()
                launch {
                    settled {
                        val e = exchangeOf(st.input) ?: return@settled
                        // a stream the client only asks for comes back as one of the server's own
                        e.up?.let { t -> read(e.lane, t, st.input).also { if (!it) st.stopSending(7) } }
                        e.down?.let { t ->
                            val back = session.openUni()
                            back.output.writeLong(e.id)
                            writeStream(t, back.output) { back.reset(it, Long.SIZE_BYTES.toLong()) }
                        }
                    }
                }
            }
        }

    /** Writes [t] to a stream of its own; one that breaks off there ends with a reset, from another coroutine in the middle of a write. */
    suspend fun writeStream(
        t: Transfer,
        out: ByteWriteChannel,
        reset: (Long) -> Unit,
    ) = coroutineScope {
        if (t.cut == Cut.WriterCancelled) {
            launch {
                t.reached.await()
                reset(9)
            }
        }
        write(t, out)
        if (t.cut == Cut.WriterBreaks) reset(9) else out.flushAndClose()
    }

    /** The client's side of an exchange over HTTP. */
    suspend fun request(
        client: HttpClient,
        url: String,
        version: HttpProtocolVersion,
        e: Exchange,
    ) {
        client
            .preparePost("$url/x") {
                parameter("id", e.id)
                e.up?.let { setBody(Content(it, e.declared)) }
            }.execute { response: HttpResponse ->
                if (response.version != version) found("${e.lane}: went over ${response.version}")
                val down = e.down ?: return@execute
                read(e.lane, down, response.bodyAsChannel())
            }
    }

    companion object {
        /** No piece written or read at once is larger. */
        const val PIECE = 40_000

        /** Buffers a reader holds before it looks at the first. */
        const val KEPT = 4

        /** A cut exchange fails in many ways; what counts was noted by its reader ([read]). */
        suspend fun settled(block: suspend () -> Unit) {
            try {
                block()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
            }
        }

        private suspend fun accepting(accept: suspend () -> Unit) {
            try {
                while (true) accept()
            } catch (_: WebTransportException.SessionClosed) {
            }
        }
    }
}

/** The log of a server whose handlers the test makes fail by the hundred: what counts is with the readers. */
internal object Unheard : Logger by KtorSimpleLogger("io.kuicksilver.test") {
    override fun warn(message: String) = Unit

    override fun warn(
        message: String,
        cause: Throwable,
    ) = Unit

    override fun error(message: String) = Unit

    override fun error(
        message: String,
        cause: Throwable,
    ) = Unit
}
