// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * RFC 9114 section 4.1.1: a request is cancelled "by abruptly terminating any directions of a stream that are still
 * open", which is a RESET_STREAM and a STOP_SENDING. The two are handed to the transport in one turn of its loop, so
 * they leave in one packet: sent in two, a server that acts on the first (it ends the exchange, answers the stop with
 * its own reset) did so before the second arrived, and a loss of one packet left the request half-cancelled until a
 * retransmission.
 */
class RequestAbortTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun ByteArray.has(frame: ByteArray): Boolean =
        (0..size - frame.size).any { i -> frame.indices.all { this[i + it] == frame[it] } }

    /** H3_REQUEST_CANCELLED (0x10c) as a two-byte variable-length integer. */
    private val cancelled = byteArrayOf(0x41, 0x0c)

    /**
     * The client's datagrams from now on (the endpoints run null crypto: the frames are plain); returns the first one that
     * carries a STOP_SENDING or a RESET_STREAM of [streamId] with H3_REQUEST_CANCELLED, as whether it has (stop, reset).
     */
    private fun H3Pair.firstAbortPacket(streamId: Long): suspend () -> Pair<Boolean, Boolean> {
        assertEquals(Http3ErrorCode.REQUEST_CANCELLED, 0x10cL)
        assertTrue(streamId in 0..63, "a one-byte stream id")
        val stop = byteArrayOf(0x05, streamId.toByte()) + cancelled
        val reset = byteArrayOf(0x04, streamId.toByte()) + cancelled
        val sent = Channel<ByteArray>(Channel.UNLIMITED)
        val server = quic.server.localAddress
        quic.net.tap = { _, to, bytes -> if (to == server) sent.trySend(bytes) }
        return {
            withTimeout(5.seconds) {
                var found: Pair<Boolean, Boolean>? = null
                while (found == null) {
                    val d = sent.receive()
                    if (d.has(stop) || d.has(reset)) found = d.has(stop) to d.has(reset)
                }
                found
            }
        }
    }

    /** `Http3Response.cancel`: the response is abandoned while its body and the request's body are still open. */
    @Test fun negative_aCancelledResponseSendsItsStopAndItsResetInOnePacket() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val release = CompletableDeferred<Unit>()
                launch {
                    val r = p.server.acceptRequest()
                    r.respond(200)
                    release.await() // the response stays open
                }
                val body = ByteChannel()
                val resp = p.client.request(http3Request("POST", "server.test", "/") { this.body = body })
                val first = p.firstAbortPacket(resp.streamId)
                resp.cancel()
                assertEquals(true to true, first(), "(STOP_SENDING, RESET_STREAM) in the first packet with either")
                release.complete(Unit)
            }
        }

    /** A caller cancelled before the response came: the exchange is abandoned by the session itself. */
    @Test fun negative_aCancelledRequestSendsItsStopAndItsResetInOnePacket() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val accepted = CompletableDeferred<Unit>()
                val release = CompletableDeferred<Unit>()
                launch {
                    p.server.acceptRequest()
                    accepted.complete(Unit)
                    release.await() // never answered
                }
                val body = ByteChannel()
                val call =
                    async(start = CoroutineStart.UNDISPATCHED) {
                        p.client.request(http3Request("POST", "server.test", "/") { this.body = body })
                    }
                body.writeFully(ByteArray(10))
                body.flush()
                withTimeout(5.seconds) { accepted.await() }
                val first = p.firstAbortPacket(0)
                call.cancel()
                assertEquals(true to true, first(), "(STOP_SENDING, RESET_STREAM) in the first packet with either")
                release.complete(Unit)
            }
        }

    /**
     * Cancelled twice, and once more after another exchange completed on the connection: the later calls find both
     * halves abandoned and change nothing (a second RESET_STREAM with another final size would be a connection error,
     * RFC 9000 section 4.5), so the connection goes on serving requests.
     */
    @Test fun negative_aResponseCancelledAgainLeavesTheConnectionAlone() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val release = CompletableDeferred<Unit>()
                launch {
                    p.server.acceptRequest().respond(200)
                    val second = p.server.acceptRequest()
                    second.respond(204).finish()
                    release.await()
                }
                val body = ByteChannel()
                val resp = p.client.request(http3Request("POST", "server.test", "/") { this.body = body })
                val first = p.firstAbortPacket(resp.streamId)
                resp.cancel()
                resp.cancel()
                assertEquals(true to true, first())
                assertEquals(204, withTimeout(5.seconds) { p.client.request(http3Request("GET", "server.test", "/")) }.status)
                resp.cancel()
                assertEquals(
                    null,
                    p.client.session.closed
                        .takeIf { it.isCompleted },
                )
                release.complete(Unit)
            }
        }
}
