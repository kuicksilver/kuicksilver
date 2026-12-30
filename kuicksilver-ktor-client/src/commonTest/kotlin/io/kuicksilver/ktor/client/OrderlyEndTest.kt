// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.request.prepareGet
import io.ktor.client.request.preparePost
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpStatement
import io.ktor.client.statement.bodyAsChannel
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.discard
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.peerEndWaitForTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/** How the end of a call ends its stream, over HTTP/2 and HTTP/3, against servers that write their frames by hand. */
class OrderlyEndTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun frame(
        type: Int,
        flags: Int,
        stream: Int,
        vararg payload: Byte,
    ): ByteArray = byteArrayOf(0, 0, payload.size.toByte(), type.toByte(), flags.toByte(), 0, 0, 0, stream.toByte()) + payload

    /** A head on stream 1: 200 and "content-length: 2" (a literal without indexing, name 28 of HPACK's static table). */
    private val twoBytes = frame(HEADERS, END_HEADERS, 1, STATUS_200, 0x0f, 0x0d, 1, '2'.code.toByte())

    /** The client's frames on [this] until one of [type]: each as (type, flags, stream). */
    private suspend fun ByteReadChannel.framesUntil(type: Int): List<Triple<Int, Int, Int>> {
        val seen = ArrayList<Triple<Int, Int, Int>>()
        while (true) {
            val h = readByteArray(9).map { it.toInt() and 0xff }
            readByteArray((h[0] shl 16) or (h[1] shl 8) or h[2])
            seen += Triple(h[3], h[4], (h[5] shl 24) or (h[6] shl 16) or (h[7] shl 8) or h[8])
            if (h[3] == type) return seen
        }
    }

    /**
     * A POST answered with [answer], whose END_STREAM the server keeps for a frame of its own, and ended by [call]; [after] is
     * the server, once the call is over, with what it reads the client's frames from.
     */
    private suspend fun answeredWithoutEnd(
        answer: ByteArray = frame(HEADERS, END_HEADERS, 1, STATUS_204),
        engine: KuicksilverEngineConfig.() -> Unit = {},
        before: (KuicksilverEngine) -> Unit = {},
        call: suspend (HttpStatement) -> Unit = { it.execute { r -> assertEquals(HttpStatusCode.NoContent, r.status) } },
        next: suspend (HttpClient, port: Int) -> Unit = { _, _ -> },
        after: suspend (ByteReadChannel, ByteWriteChannel) -> Unit,
    ) {
        val over = CompletableDeferred<Unit>()
        val served = CompletableDeferred<Unit>()
        tlsWithSilentUdp(listOf("h2"), silentUdp = false, handler = { _, _, input, output ->
            try {
                input.readByteArray(24) // the client preface
                output.writeFully(frame(SETTINGS, 0, 0))
                output.flush()
                // the whole request: one still being written when the call ends is reset
                do {
                    val data = input.framesUntil(DATA).last()
                } while (data.second and END_STREAM == 0)
                output.writeFully(answer)
                output.flush()
                over.await()
                after(input, output)
                served.complete(Unit)
            } catch (e: Throwable) {
                served.completeExceptionally(e)
            }
        }) { port ->
            testClient(engine = engine).use { c ->
                before(c.engine as KuicksilverEngine)
                call(c.preparePost("https://127.0.0.1:$port/") { setBody("upload") })
                over.complete(Unit)
                next(c, port)
                withTimeout(30.seconds) { served.await() }
            }
        }
    }

    /** The stream ends in order: no RST_STREAM comes, before the server's END_STREAM or after it. */
    private fun endsInOrder(
        answer: ByteArray,
        call: suspend (HttpStatement) -> Unit,
    ) = h3Test {
        answeredWithoutEnd(
            answer,
            before = { it.h1.h2.serverEndWaitForTest = STRETCHED },
            call = call,
            next = { c, port -> assertEquals("ok", c.get("https://127.0.0.1:$port/").bodyAsText()) },
        ) { input, output ->
            val before = input.framesUntil(HEADERS) // the next request's, on the same connection
            assertEquals(emptyList(), before.filter { it.first == RST_STREAM })
            output.writeFully(frame(DATA, END_STREAM, 1))
            output.writeFully(frame(HEADERS, END_HEADERS, 3, STATUS_200))
            output.writeFully(frame(DATA, END_STREAM, 3, *"ok".encodeToByteArray()))
            output.writeFully(frame(PING, 0, 0, *ByteArray(8)))
            output.flush()
            val rest = input.framesUntil(PING)
            assertEquals(emptyList(), rest.filter { it.first == RST_STREAM })
        }
    }

    @Test fun negative_h2A204WhoseEndComesInALaterFrameIsNotReset() =
        endsInOrder(frame(HEADERS, END_HEADERS, 1, STATUS_204)) { it.execute { r -> assertEquals(HttpStatusCode.NoContent, r.status) } }

    /** A body read to its content-length is whole before its END_STREAM, however the call ends. */
    @Test fun negative_h2AResponseReadToItsContentLengthIsNotReset() =
        endsInOrder(twoBytes + frame(DATA, 0, 1, *"no".encodeToByteArray())) {
            it.execute { r -> assertEquals("no", r.bodyAsChannel().readByteArray(2).decodeToString()) }
        }

    /** One left with content unread is reset at once. */
    @Test fun h2AResponseLeftUnreadIsReset() =
        h3Test {
            answeredWithoutEnd(twoBytes + frame(DATA, 0, 1, 'n'.code.toByte()), call = {
                it.execute { r -> r.bodyAsChannel().readByteArray(1) }
            }) { input, _ ->
                withTimeout(SOON) { input.framesUntil(RST_STREAM) }
            }
        }

    /** The wait is short once the request is written: a server that never ends the stream gets RST_STREAM, and the slot is free. */
    @Test fun h2AStreamTheServerNeverEndsIsResetSoon() =
        h3Test {
            answeredWithoutEnd { input, _ ->
                val from = TimeSource.Monotonic.markNow()
                val frames = withTimeout(SOON) { input.framesUntil(RST_STREAM) }
                assertEquals(1, frames.last().third)
                // the call ended a moment before the server learned of it
                assertTrue(from.elapsedNow() > 500.milliseconds, "reset after ${from.elapsedNow()}")
            }
        }

    /**
     * A connection the pool has let go of, past its lifetime, still finishes a stream when the client is closed: the close
     * gives it the time it gives the others, and a server that reads late has the whole request.
     */
    @Test fun negative_h2TheClientsCloseWaitsForAConnectionThePoolLetGo() = h2ClosesBehindALateEnd { it.close() }

    /** The pool's own close of it, with the client open, waits for the server's end of the stream too. */
    @Test fun negative_h2ThePoolsOwnCloseWaitsForAServerThatEndsTheStreamLate() = h2ClosesBehindALateEnd {}

    private fun h2ClosesBehindALateEnd(close: (HttpClient) -> Unit) =
        h3Test {
            val closing = CompletableDeferred<Unit>()
            answeredWithoutEnd(
                engine = { pool { maxConnectionLifetime = 1.milliseconds } },
                before = {
                    it.h1.h2.serverEndWaitForTest = STRETCHED
                    it.h1.orderlyCloseTimeoutForTest = STRETCHED
                },
                next = { c, _ ->
                    val h1 = (c.engine as KuicksilverEngine).h1
                    while (h1.h2.connectionsForTest().isNotEmpty()) h1.evictExpired()
                    close(c)
                    closing.complete(Unit)
                },
            ) { input, output ->
                closing.await()
                // well inside the close's bound; the close used to cut the connection at once, which ends the input
                assertNull(withTimeoutOrNull(200.milliseconds) { input.framesUntil(RST_STREAM) }, "the stream is left alone")
                output.writeFully(frame(DATA, END_STREAM, 1))
                output.flush()
            }
        }

    // HTTP/3, against a server that writes its frames by hand

    /** Runs [block] against a server that gives each request stream to [answer], with the bytes it writes as they are. */
    private suspend fun rawH3(
        answer: suspend (QuicStream) -> Unit,
        block: suspend (HttpClient, port: Int) -> Unit,
    ) = coroutineScope {
        val endpoint = quicServer("h3")
        val serving =
            launch {
                val quic = endpoint.accept()
                quic.openUni().output.apply {
                    writeFully(byteArrayOf(0x00, 0x04, 0x00)) // the control stream and its SETTINGS
                    flush()
                }
                while (true) {
                    val st = runCatching { quic.acceptStream() }.getOrNull() ?: break // the client closed the connection
                    if (st.id % 4 != 0L) continue // the client's own unidirectional ones
                    launch { runCatching { answer(st) } }
                }
            }
        try {
            testClient(Http3Discovery.H3Only).use { block(it, endpoint.localAddress.port) }
        } finally {
            serving.cancel()
            endpoint.close()
        }
    }

    private suspend fun QuicStream.send(vararg bytes: Byte) {
        output.writeFully(bytes)
        output.flush()
    }

    /** What follows the content-length's last byte: a reader that waits for the end sees it, it is never one. */
    private fun faultAfterTheContent(fault: suspend (QuicStream) -> Unit) =
        h3Test {
            val read = CompletableDeferred<Unit>()
            rawH3(answer = { st ->
                st.send(*H3_TWO_BYTES, *H3_DATA_NO)
                read.await()
                fault(st)
                awaitCancellation()
            }) { c, port ->
                var early = true
                val e =
                    assertFails {
                        c.prepareGet("https://127.0.0.1:$port/").execute { r ->
                            val ch = r.bodyAsChannel()
                            assertEquals("no", ch.readByteArray(2).decodeToString())
                            early = ch.isClosedForRead
                            read.complete(Unit)
                            withTimeout(10.seconds) { while (!ch.isClosedForRead) ch.readAvailable(ByteArray(16)) }
                        }
                    }
                assertFalse(early, "closed for read before the end came")
                assertTrue(e is IOException, "$e")
            }
        }

    /** RFC 9114 section 4.1.2: more DATA than the content-length is malformed, and "Clients MUST NOT accept a malformed response". */
    @Test fun negative_h3MoreDataThanTheContentLengthFailsAReaderThatWaitsForTheEnd() = faultAfterTheContent { it.send(*H3_DATA_NO) }

    @Test fun negative_h3AResetBehindTheContentFailsAReaderThatWaitsForTheEnd() =
        faultAfterTheContent {
            it.reset(Http3ErrorCode.INTERNAL_ERROR)
        }

    /** More calls than the server allows streams, none of which it ever ends: each frees its stream soon after its call. */
    @Test fun negative_h3StreamsTheServerNeverEndsDoNotHoldItsLimit() =
        h3Test {
            rawH3(answer = {
                it.input.discard() // a stream not read to its end is not over, however the client ended it
                it.send(*H3_204)
                awaitCancellation()
            }) { c, port ->
                withTimeout(20.seconds) {
                    repeat(QuicConfig.Default.maxBidiStreams.toInt() + 1) {
                        assertEquals(HttpStatusCode.NoContent, c.get("https://127.0.0.1:$port/").status)
                    }
                }
            }
        }

    /**
     * A close waits for a server to end a stream whose request is over: the client's own within its second, the pool's until
     * the wait for that end is given up.
     */
    @Test fun negative_h3AStreamTheServerNeverEndsDoesNotHoldACloseLong() =
        h3Test {
            for (clients in listOf(true, false)) {
                rawH3(answer = {
                    it.input.discard()
                    it.send(*H3_204)
                    awaitCancellation()
                }) { c, port ->
                    val engine = c.engine as KuicksilverEngine
                    c.get("https://127.0.0.1:$port/")
                    val conn = engine.h3.connectionsForTest().single()
                    if (clients) {
                        // the stream's own wait is of no help here
                        conn.quic.peerEndWaitForTest(STRETCHED)
                        c.close()
                    } else {
                        c.closeHttp3Connections()
                    }
                    if (clients) {
                        withTimeout(SOON) { conn.closed.await() }
                    } else {
                        // eight probe timeouts of a slow host may take long: who closed it tells, not when. The transport's own idle
                        // timeout is what would end it otherwise
                        val end = withTimeout(60.seconds) { conn.quic.closed.await() }
                        assertEquals(Initiator.Local, assertIs<QuicException.ConnectionLost.ApplicationClosed>(end).initiator)
                    }
                }
            }
        }

    private companion object {
        const val DATA = 0x0
        const val HEADERS = 0x1
        const val RST_STREAM = 0x3
        const val SETTINGS = 0x4
        const val PING = 0x6
        const val END_STREAM = 0x1
        const val END_HEADERS = 0x4

        // indexed fields of HPACK's static table (RFC 7541 appendix A): ":status: 200" and ":status: 204"
        const val STATUS_200 = 0x88.toByte()
        const val STATUS_204 = 0x89.toByte()

        /** Far above the second a server's end is awaited, far below `pool { idleTimeout }`. */
        val SOON = 10.seconds

        /** In place of the second a server's end is awaited, where the server does end the stream: a slow host's steps fit in. */
        val STRETCHED = 60.seconds

        // HEADERS and DATA frames with QPACK's static table (RFC 9204 appendix A): ":status: 204" is 64, ":status: 200" 25, and
        // "content-length" the name of 4
        val H3_204 = byteArrayOf(0x01, 4, 0, 0, 0xff.toByte(), 0x01)
        val H3_TWO_BYTES = byteArrayOf(0x01, 6, 0, 0, 0xd9.toByte(), 0x54, 1, '2'.code.toByte())
        val H3_DATA_NO = byteArrayOf(0x00, 2) + "no".encodeToByteArray()
    }
}
