// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Response
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.frame.ControlFrames
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.frame.VarInt
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.awaitReceivedAll
import io.kuicksilver.quic.awaitSendsSettled
import io.kuicksilver.quic.sentToConnection
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.update
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * How the client ends an exchange. One that is complete: the response came whole and the request went out whole, its FIN included, but the
 * server has not acknowledged that FIN ("Data Sent", RFC 9000 section 3.1). [Http3Response.cancel], which the Ktor engine
 * calls at the end of every call, then sends neither RESET_STREAM nor STOP_SENDING: a server may answer before it has read
 * the whole request (RFC 9114 section 4.1), and a RESET_STREAM lets it discard the rest (RFC 9000 section 3.2). Whatever is
 * not complete is still abandoned both ways (RFC 9114 section 4.1.1).
 *
 * The server is a [RawPeer] that answers the request's head. The network loses what the client sends from a chosen moment,
 * so the FIN is unacknowledged every time and the server gets it, and a tail lost with it, only from loss recovery.
 */
@OptIn(ExperimentalAtomicApi::class)
class RequestFinishedTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private class Exchange(
        val pair: QuicPair,
        val quic: QuicConnection,
        val client: Http3Connection,
        val server: QuicConnection,
        val raw: RawPeer,
    ) {
        private val sent = AtomicReference(emptyList<ByteArray>())

        /** Runs as each datagram of the client leaves, on its loop. */
        @Volatile var leaves: ((ByteArray) -> Unit)? = null

        /** What the client sends is lost. */
        @Volatile var lossy = false

        init {
            pair.net.tap = { _, to, bytes ->
                if (to == pair.server.localAddress) {
                    sent.update { it + bytes }
                    leaves?.invoke(bytes)
                }
            }
            pair.net.drop = { _, to, _ -> lossy && to == pair.server.localAddress }
        }

        /** The datagrams of the client with a STOP_SENDING or a RESET_STREAM of stream 0, each as (stop, reset). */
        fun aborts(): List<Pair<Boolean, Boolean>> =
            sent.load().map { it.has(byteArrayOf(0x05, 0) + CANCELLED) to it.has(byteArrayOf(0x04, 0) + CANCELLED) }.filter {
                it.first ||
                    it.second
            }

        /** The server's answer to a request it need not have read: whole, or its head and a part of its body. */
        suspend fun answer(
            st: QuicStream,
            whole: Boolean = true,
        ) {
            val head = raw.headers(st.id, listOf(":status" to "200", "content-length" to "2"))
            st.output.writeFully(if (whole) head + raw.data(OK) else head + raw.data(OK.copyOf(1)))
            if (whole) st.output.flushAndClose() else st.output.flush()
        }
    }

    private fun exchange(block: suspend CoroutineScope.(Exchange) -> Unit) =
        virtualTest {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val raw = RawPeer(s)
                raw.openControl()
                block(Exchange(q, c, Http3Connection.client(c), s, raw))
            }
        }

    /** The exchange ends with nothing sent for it, and the connection owes nothing and serves the next one. */
    private suspend fun CoroutineScope.assertLeftAlone(x: Exchange) {
        assertTrue(x.quic.awaitSendsSettled())
        assertEquals(emptyList(), x.aborts(), "(STOP_SENDING, RESET_STREAM) of a complete exchange")
        x.client.session.afterRequestHeadersForTest = null
        val next = async { x.client.request(http3Request("GET", "server.test", "/")) }
        x.answer(x.server.acceptBidi())
        assertContentEquals(OK, next.await().body.readAllBytes())
    }

    @Test fun negative_aGetAnsweredInFullIsNotResetBeforeItsFinIsAcknowledged() =
        exchange { x ->
            x.client.session.afterRequestHeadersForTest = { st ->
                st.awaitReceivedAll()
                x.lossy = true // the FIN, and what follows it
            }
            val call = async { x.client.request(http3Request("GET", "server.test", "/")) }
            val st = x.server.acceptBidi()
            x.answer(st)
            val response = call.await()
            assertContentEquals(OK, response.body.readAllBytes())
            response.cancel()
            x.lossy = false
            val head = st.input.readAllBytes() // throws at a RESET_STREAM; its end is the FIN, sent again
            assertEquals(FrameType.HEADERS, head[0].toLong())
            assertLeftAlone(x)
        }

    /** A POST whose head and first part arrived, and whose response came whole; [Http3Response] and the server's stream. */
    private suspend fun CoroutineScope.answeredPost(
        x: Exchange,
        body: ByteReadChannel,
    ): Pair<Http3Response, QuicStream> {
        val call = async { x.client.request(http3Request("POST", "server.test", "/") { this.body = body }) }
        val st = x.server.acceptBidi()
        x.answer(st)
        val response = call.await()
        assertContentEquals(OK, response.body.readAllBytes())
        return response to st
    }

    @Test fun negative_theTailOfAnAnsweredUploadReachesTheServerAfterTheCall() =
        exchange { x ->
            val body = ByteChannel()
            val (response, st) = answeredPost(x, body)
            x.lossy = true
            body.writeFully(TAIL)
            body.flushAndClose()
            (response as ResponseImpl).awaitSettled()
            response.cancel()
            x.lossy = false
            assertUploaded(st, TAIL)
            assertLeftAlone(x)
        }

    /** The call ends while the sender's close, whose FIN has just left, has not returned: its cancellation resets nothing. */
    @Test fun negative_aSenderCancelledAsItsFinLeavesDoesNotResetTheUpload() =
        exchange { x ->
            val body = ByteChannel()
            val (response, st) = answeredPost(x, body)
            val stream = (response as ResponseImpl).stream
            val head = stream.sentToConnection()!!
            val end = x.raw.data(TAIL).size
            body.writeFully(TAIL)
            body.flush()
            awaitCondition("the tail's hand-over") { stream.sentToConnection() == head + end }
            // an empty STREAM frame with the FIN: type (OFF and FIN, LEN or not), the stream, the offset
            val offset = VarInt.encode(head + end)
            var cancelled = false
            x.leaves = { d ->
                if (!cancelled && FIN_TYPES.any { d.has(byteArrayOf(it, 0) + offset) }) {
                    cancelled = true
                    response.cancel()
                }
            }
            body.flushAndClose()
            assertUploaded(st, TAIL)
            assertTrue(cancelled, "the FIN's packet was not seen")
            assertLeftAlone(x)
        }

    /** The server reads [st] to its FIN (a RESET_STREAM throws), and the request's content is [expected]. */
    private suspend fun assertUploaded(
        st: QuicStream,
        expected: ByteArray,
    ) {
        assertContentEquals(expected, RawPeer.contentOf(st.input.readAllBytes()))
    }

    private suspend fun Exchange.firstAbort(): Pair<Boolean, Boolean> {
        awaitCondition("the abandon") { aborts().isNotEmpty() }
        return aborts().first()
    }

    /** The response is not whole: both frames go, in one packet, as the FIN of the request is not acknowledged. */
    @Test fun anUnfinishedResponseIsStillAbandonedBothWays() =
        exchange { x ->
            x.client.session.afterRequestHeadersForTest = { x.lossy = true }
            val call = async { x.client.request(http3Request("GET", "server.test", "/")) }
            x.answer(x.server.acceptBidi(), whole = false)
            call.await().cancel()
            assertEquals(true to true, x.firstAbort())
        }

    /** The response is whole, the upload's source has not ended: only the request is left to abandon. */
    @Test fun anUnfinishedUploadIsStillReset() =
        exchange { x ->
            val body = ByteChannel()
            val (response, _) = answeredPost(x, body)
            response.cancel()
            assertEquals(false to true, x.firstAbort())
            assertTrue(body.isClosedForWrite, "the upload's writer is released")
        }

    /**
     * An answered POST whose sender has handed over everything and the FIN, and ended, while the congestion window holds a part
     * of it back, as nothing of it is acknowledged ([Exchange.lossy]); with the server's stream and what was uploaded.
     */
    private suspend fun CoroutineScope.heldBackUpload(x: Exchange): Triple<Http3Response, QuicStream, ByteArray> {
        val body = ByteChannel()
        val (response, st) = answeredPost(x, body)
        x.lossy = true
        val sent = ByteArray(200 * 1024) { it.toByte() }
        body.writeFully(sent)
        body.flushAndClose()
        (response as ResponseImpl).awaitSettled()
        assertTrue(response.stream.output.isClosedForWrite, "the FIN is the transport's")
        assertTrue(response.stream.sentToConnection()!! > sent.size, "so is every byte")
        assertFalse(x.quic.stats.bytesSent > sent.size, "a part of it has not left")
        return Triple(response, st, sent)
    }

    /** The caller cancels (RFC 9114 section 4.1.1): what has not left is not sent any more, and holds no memory. */
    @Test fun anUploadWhoseFinHasNotLeftIsStillReset() =
        exchange { x ->
            val (response, _) = heldBackUpload(x)
            response.cancel()
            assertEquals(false to true, x.firstAbort())
        }

    // a call that ended in order: Http3Response.release

    private fun Http3Response.end() = release(STALL)

    /** A 204 whose own FIN the client has not seen: its response is stopped, the upload sent whole goes on to the server. */
    @Test fun negative_theTailOfAnUploadAnsweredWithoutContentReachesTheServer() =
        exchange { x ->
            val body = ByteChannel()
            val call = async { x.client.request(http3Request("POST", "server.test", "/") { this.body = body }) }
            val st = x.server.acceptBidi()
            st.output.writeFully(x.raw.headers(st.id, listOf(":status" to "204")))
            st.output.flush()
            val response = call.await() as ResponseImpl
            x.lossy = true
            body.writeFully(TAIL)
            body.flushAndClose()
            awaitCondition("the FIN's hand-over") { response.stream.output.isClosedForWrite }
            response.end()
            assertEquals(true to false, x.firstAbort())
            x.lossy = false
            assertUploaded(st, TAIL)
            assertEquals(emptyList(), x.aborts().filter { it.second }, "RESET_STREAM")
        }

    /** Handed over whole, held back by the congestion window: it drains, and the stream closes normally. */
    @Test fun negative_anAnsweredUploadThatHasNotAllLeftDrainsAfterTheCall() =
        exchange { x ->
            val (response, st, sent) = heldBackUpload(x)
            response.end()
            x.lossy = false
            assertUploaded(st, sent)
            assertLeftAlone(x)
        }

    /** What drains is bounded: a server that acknowledges nothing gets the reset once nothing has moved for the bound. */
    @Test fun negative_anUploadThatStopsMovingAfterTheCallIsReset() =
        exchange { x ->
            val (response, _, _) = heldBackUpload(x)
            response.end()
            val output = (response as ResponseImpl).stream.output
            val early = withTimeoutOrNull(STALL - PROMPT) { awaitCondition("the reset", STALL) { output.closedCause != null } }
            assertNull(early, "reset before the bound: ${output.closedCause}")
            assertEquals(emptyList(), x.aborts(), "before the bound")
            // the acknowledgement of what came before the loss may still have counted as movement
            awaitCondition("the reset at the bound", MAX_ACK_DELAY + PROMPT * 2) { output.closedCause != null }
            // the window is full: the frame leaves with the next probe
            awaitCondition("the RESET_STREAM", STALL) { x.aborts().isNotEmpty() }
            assertEquals(false to true, x.aborts().first())
        }

    /** The upload's source has not ended when the call does: abandoned, and with a response not whole both in one packet. */
    @Test fun anUploadStillGoingWhenTheCallEndsIsReset() {
        for (whole in listOf(true, false)) {
            exchange { x ->
                val body = ByteChannel()
                val call = async { x.client.request(http3Request("POST", "server.test", "/") { this.body = body }) }
                x.answer(x.server.acceptBidi(), whole)
                val response = call.await()
                if (whole) assertContentEquals(OK, response.body.readAllBytes())
                response.end()
                assertEquals(!whole to true, x.firstAbort())
                assertTrue(body.isClosedForWrite, "the upload's writer is released")
            }
        }
    }

    // the client's own close of a connection whose server is stopping

    private suspend fun Exchange.goAway() {
        raw.control.output.writeFully(raw.frame(FrameType.GOAWAY, ControlFrames.goAwayPayload(4)))
        raw.control.output.flush()
        awaitCondition("the GOAWAY") { client.goAwayReceived.value != null }
    }

    /** After a GOAWAY the client closes once its last exchange is over: not before a lost tail of it was sent again. */
    @Test fun negative_theCloseAfterAGoAwayWaitsForTheTailOfTheLastUpload() =
        exchange { x ->
            val body = ByteChannel()
            val (response, st) = answeredPost(x, body)
            x.goAway()
            x.lossy = true
            body.writeFully(TAIL)
            body.flushAndClose()
            (response as ResponseImpl).awaitSettled()
            response.end()
            x.lossy = false
            assertUploaded(st, TAIL)
            assertEquals(Http3ErrorCode.NO_ERROR, peerSawClose(x.server))
        }

    /** That wait has a bound: a server that acknowledges nothing does not hold the connection. */
    @Test fun negative_theCloseAfterAGoAwayDoesNotWaitForAServerThatAcknowledgesNothing() =
        exchange { x ->
            val body = ByteChannel()
            val (response, _) = answeredPost(x, body)
            x.goAway()
            x.lossy = true
            body.writeFully(TAIL)
            body.flushAndClose()
            (response as ResponseImpl).awaitSettled()
            withTimeout(IDLE_CLOSE_SETTLE + PROMPT) { x.client.closed.await() }
        }

    private companion object {
        /** Far below the connection's idle timeout, which would end the stalled upload with the connection. */
        val STALL = 5.seconds

        /** H3_REQUEST_CANCELLED (0x10c) as a two-byte variable-length integer. */
        val CANCELLED = byteArrayOf(0x41, 0x0c).also { check(Http3ErrorCode.REQUEST_CANCELLED == 0x10cL) }
        val OK = "ok".encodeToByteArray()
        val TAIL = ByteArray(300) { it.toByte() }
        val FIN_TYPES = listOf<Byte>(0x0d, 0x0f)

        fun ByteArray.has(frame: ByteArray): Boolean = (0..size - frame.size).any { i -> frame.indices.all { this[i + it] == frame[it] } }

        /** The response is read and the request's sender has ended. */
        suspend fun ResponseImpl.awaitSettled() {
            val settled = kotlinx.coroutines.CompletableDeferred<Unit>()
            whenSettled { settled.complete(Unit) }
            settled.await()
        }
    }
}
