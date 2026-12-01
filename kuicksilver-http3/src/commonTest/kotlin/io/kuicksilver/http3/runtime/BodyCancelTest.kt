// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.cancel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readFully
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import kotlinx.coroutines.async
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** The STOP_SENDING code the peer sent on [st]: waits until our output is closed by it. */
private suspend fun stoppedCode(st: QuicStream): Long {
    withTimeout(5.seconds) { while (!st.output.isClosedForWrite) yield() }
    val stop =
        generateSequence(st.output.closedCause) { it.cause }.filterIsInstance<QuicException.StreamError.Stopped>().firstOrNull()
    return stop?.code ?: throw AssertionError("output closed without STOP_SENDING: ${st.output.closedCause}")
}

/**
 * An application that cancels a body it no longer wants releases the stream at once with STOP_SENDING, not only when
 * the peer happens to send more: a peer that pauses would otherwise keep the stream and its flow-control credit.
 */
class BodyCancelTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun cancelledRequestBodyStopsTheStreamAtOnce() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                val st = c.openBidi()
                val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "server.test", ":path" to "/")
                st.output.writeFully(raw.headers(st.id, post) + raw.data("part".encodeToByteArray()))
                st.output.flush() // and then nothing more: the client pauses
                val req = withTimeout(5.seconds) { server.acceptRequest() }
                withTimeout(5.seconds) { req.body.readFully(ByteArray(4)) } // the pump has handed over all it got
                req.body.cancel()
                assertEquals(Http3ErrorCode.NO_ERROR, stoppedCode(st))
            }
        }

    @Test fun cancelledResponseBodyStopsTheStreamAtOnce() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val raw = RawPeer(s)
                raw.openControl()
                val client = Http3Connection.client(c)
                val response = async { client.request(http3Request("GET", "server.test", "/")) }
                val st = withTimeout(5.seconds) { s.acceptBidi() }
                st.output.writeFully(raw.headers(st.id, listOf(":status" to "200")) + raw.data("part".encodeToByteArray()))
                st.output.flush() // and then nothing more: the server pauses
                val body = withTimeout(5.seconds) { response.await() }.body
                withTimeout(5.seconds) { body.readFully(ByteArray(4)) } // the pump has handed over all it got
                body.cancel()
                assertEquals(Http3ErrorCode.REQUEST_CANCELLED, stoppedCode(st))
            }
        }

    /**
     * The response's pump cancelled on its own, while the connection lives (RequestStream's pump, the connection's closed
     * not completed): the body fails with that cancellation, never with a clean end. The pump cancelled the body's channel
     * with its JobCancellationException, which ktor-io drops on Android and a JVM without -ea (createCopy() is null): the
     * reader took the cut body for the whole. In the debug mode of the JVM tests the cause's type tells; with
     * `-Dkotlinx.coroutines.debug=off` the clean end itself.
     */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    @Test
    fun negative_aCancelledResponsePumpFailsTheBodyWithAKeptCause() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val raw = RawPeer(s)
                raw.openControl()
                val client = Http3Connection.client(c)
                val response = async { client.request(http3Request("GET", "server.test", "/")) }
                val st = withTimeout(5.seconds) { s.acceptBidi() }
                st.output.writeFully(raw.headers(st.id, listOf(":status" to "200")) + raw.data("part".encodeToByteArray()))
                st.output.flush() // and then nothing more: the body is cut here
                val r = withTimeout(5.seconds) { response.await() }
                withTimeout(5.seconds) { r.body.readFully(ByteArray(4)) }
                (r as ResponseImpl).pump.cancel()
                val failure =
                    withTimeout(5.seconds) {
                        runCatching { while (r.body.readAvailable(ByteArray(16), 0, 16) >= 0) { } }.exceptionOrNull()
                    }
                assertTrue(failure != null, "the body of a cancelled pump ended cleanly")
                val cause = r.body.closedCause
                assertIs<kotlinx.coroutines.CancellationException>(cause, "the body's cause")
                assertFalse(
                    cause is kotlinx.coroutines.CopyableThrowable<*>,
                    "a cause re-created through createCopy(), null outside the debug mode: $cause",
                )
            }
        }
}
