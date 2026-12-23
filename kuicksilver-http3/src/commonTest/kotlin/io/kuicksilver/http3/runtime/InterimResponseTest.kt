// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.frame.FrameHeaders
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.frame.VarInt
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.qpack.QpackEncoder
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.sendCredit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.Buffer
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * Interim responses on a stream whose client gives no credit: every HEADERS frame of the exchange goes out whole and in
 * turn (RFC 9114 section 7.1: a frame is its type, its length and that many bytes), whatever becomes of the callers.
 */
class InterimResponseTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun interim(padding: Int) = Http3Headers.of("link" to "x".repeat(padding))

    private fun head(
        status: Int,
        headers: Http3Headers = Http3Headers.Empty,
    ): ByteArray = FrameHeaders.frame(FrameType.HEADERS, QpackEncoder().encode(0, listOf(":status" to status.toString()) + headers.fields))

    /** The frames of [bytes], which must end with the last one's end. */
    private fun frames(bytes: ByteArray): List<ByteArray> {
        val out = ArrayList<ByteArray>()
        var p = 0
        while (p < bytes.size) {
            val typeLen = VarInt.encodedLength(bytes[p])
            val lenLen = VarInt.encodedLength(bytes[p + typeLen])
            val end = p + typeLen + lenLen + VarInt.read(bytes, p + typeLen, bytes.size).toInt()
            assertTrue(end <= bytes.size, "a frame at $p of ${bytes.size} bytes says it ends at $end")
            out += bytes.copyOfRange(p, end)
            p = end
        }
        return out
    }

    /** What the server's stream holds and could not hand to the transport. */
    @OptIn(InternalAPI::class)
    private fun held(st: QuicStream): Long = runCatching { (st.output.writeBuffer as Buffer).size }.getOrDefault(0)

    /**
     * A request whose client granted [WINDOW] bytes, all used by one interim response: the next write waits for credit,
     * which comes once the client reads ([QuicStream.input] of the stream handed to [block]).
     */
    private fun withoutCredit(
        trailers: Boolean = false,
        block: suspend Exchange.() -> Unit,
    ) = h3Test {
        val small =
            quicConfig {
                flowControl {
                    initialStreamWindow = WINDOW
                    maxStreamWindow = WINDOW
                }
            }
        QuicPair.open().useScoped { q ->
            val (c, s) = q.connect(small)
            val server = Http3Connection.server(s, http3Settings { maxFieldSectionSize = 4096 })
            val raw = RawPeer(c)
            raw.openControl()
            val st = c.openBidi()
            st.output.writeFully(raw.headers(st.id, POST))
            if (trailers) st.output.flush() else st.output.flushAndClose()
            val r = server.acceptRequest() as ServerRequestImpl
            val padding = (1..2 * WINDOW.toInt()).first { head(103, interim(it)).size.toLong() == WINDOW }
            r.sendInformational(103, interim(padding))
            assertEquals(0L, r.stream.sendCredit(), "credit left")
            Exchange(this, st, r, head(103, interim(padding)), raw, server.session).block()
        }
    }

    private class Exchange(
        scope: CoroutineScope,
        val client: QuicStream,
        val r: ServerRequestImpl,
        val first: ByteArray,
        val raw: RawPeer,
        val session: H3Session,
    ) : CoroutineScope by scope

    /** Starts an interim response of [padding] and returns once its frame waits for credit. */
    private suspend fun Exchange.blockedInterim(padding: Int = 100): Deferred<Result<Unit>> {
        val job = async(start = CoroutineStart.UNDISPATCHED) { runCatching { r.sendInformational(103, interim(padding)) } }
        awaitCondition("the interim response waiting for credit") { held(r.stream) > 0 }
        return job
    }

    /** The caller gives up while the frame waits: it is not cut, and the final response follows it. */
    @Test fun negative_anInterimResponseWhoseCallerWasCancelledIsNeverCut() =
        withoutCredit {
            blockedInterim().cancelAndJoin()
            val rest = async { client.input.readAllBytes() }
            r.respond(200).finish()
            val got = frames(withTimeout(5.seconds) { rest.await() })
            assertEquals(3, got.size)
            assertContentEquals(first, got[0])
            assertContentEquals(head(103, interim(100)), got[1])
            assertContentEquals(head(200), got[2])
        }

    /** Interim and final responses of several coroutines at once: one frame after the other, the final one last. */
    @Test fun negative_framesOfSeveralCallersAreNeverInterleaved() =
        withoutCredit {
            blockedInterim()
            val second = launch(start = CoroutineStart.UNDISPATCHED) { r.sendInformational(103, interim(200)) }
            val waiting = launch(start = CoroutineStart.UNDISPATCHED) { r.sendInformational(103, interim(300)) }
            waiting.cancelAndJoin() // cancelled while another frame is being written
            second.cancelAndJoin()
            val final = launch(start = CoroutineStart.UNDISPATCHED) { r.respond(200).finish() }
            val got = frames(withTimeout(5.seconds) { client.input.readAllBytes() })
            withTimeout(5.seconds) { final.join() }
            assertContentEquals(first, got.first())
            assertContentEquals(head(200), got.last())
            val allowed = listOf(100, 200, 300).map { head(103, interim(it)).toList() }
            for (f in got.drop(1).dropLast(1)) assertTrue(f.toList() in allowed, "a frame of ${f.size} bytes")
        }

    /** Interim responses that wait behind another one when the final response is asked for: none is dropped, and it goes last. */
    @Test fun negative_interimResponsesAskedForBeforeTheFinalOneGoOutBeforeIt() =
        withoutCredit {
            val interims = listOf(100, 200, 300)
            val calls =
                interims.map { padding ->
                    async(start = CoroutineStart.UNDISPATCHED) { runCatching { r.sendInformational(103, interim(padding)) } }
                }
            awaitCondition("the first of them waiting for credit") { held(r.stream) > 0 }
            val final = async(start = CoroutineStart.UNDISPATCHED) { runCatching { r.respond(200).finish() } }
            awaitCondition("the final response's claim") { r.responseStarted }
            // one asked for after the final response is refused, and told so while that one still waits
            val late = withTimeout(5.seconds) { runCatching { r.sendInformational(103, interim(400)) } }.exceptionOrNull()
            assertEquals("the final response was already started", assertIs<IllegalStateException>(late).message)
            val got = frames(withTimeout(5.seconds) { client.input.readAllBytes() })
            for (call in calls + final) withTimeout(5.seconds) { call.await() }.getOrThrow()
            val expected = listOf(first) + interims.map { head(103, interim(it)) } + head(200)
            assertEquals(expected.map { it.toList() }, got.map { it.toList() })
        }

    /** The request is reset while an interim response waits: its caller and the final response's fail, the request ends. */
    @Test fun negative_aResetEndsABlockedInterimResponseAndWhoWaitsBehindIt() =
        withoutCredit {
            val blocked = blockedInterim()
            val final = async(start = CoroutineStart.UNDISPATCHED) { runCatching { r.respond(200) } }
            r.reset(0x10c)
            assertTrue(withTimeout(5.seconds) { blocked.await() }.isFailure)
            assertTrue(withTimeout(5.seconds) { final.await() }.isFailure)
            val e = assertFailsWith<QuicException.StreamError.Reset> { withTimeout(5.seconds) { client.input.readAllBytes() } }
            assertEquals(0x10cL, e.code)
            awaitEnded()
        }

    /** The final response's caller gives up while it waits behind an interim one: the stream is reset, the request ends. */
    @Test fun negative_aFinalResponseCancelledBehindABlockedInterimOneEndsTheRequest() =
        withoutCredit {
            blockedInterim()
            launch(start = CoroutineStart.UNDISPATCHED) { r.respond(200) }.cancelAndJoin()
            assertIs<QuicException.StreamError.Reset>(
                runCatching { withTimeout(5.seconds) { client.input.readAllBytes() } }.exceptionOrNull(),
            )
            awaitEnded()
        }

    /** The runtime's own 431 (trailers above our limit) goes behind an interim response that is being written. */
    @Test fun negative_the431ForTrailersNeverCutsAnInterimResponse() =
        withoutCredit(trailers = true) {
            blockedInterim()
            val big = List(8) { "x-$it" to "y".repeat(1000) }
            // the runtime refuses the trailers from their frame's length and stops the rest of the request
            peerStopped(Http3ErrorCode.EXCESSIVE_LOAD) {
                client.output.writeFully(raw.headers(client.id, big))
                client.output.flushAndClose()
            }
            awaitCondition("the runtime's claim of the response") { r.responseStarted }
            val got = frames(withTimeout(5.seconds) { client.input.readAllBytes() })
            assertEquals(3, got.size)
            assertContentEquals(first, got[0])
            assertContentEquals(head(103, interim(100)), got[1])
            assertContentEquals(head(431), got[2])
        }

    private suspend fun Exchange.awaitEnded() =
        awaitCondition("the request leaving the session's books") {
            withContext(session.dispatcher) { session.activeServerRequests.isEmpty() }
        }

    private companion object {
        const val WINDOW = 1024L
    }
}
