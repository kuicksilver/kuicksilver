// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.readByte
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.frame.FrameHeaders
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.frame.SettingsCodec
import io.kuicksilver.http3.frame.StreamType
import io.kuicksilver.http3.frame.VarInt
import io.kuicksilver.http3.qpack.QpackEncoder
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.awaitSendStopped
import kotlinx.io.readByteArray

/** A hand-driven HTTP/3 peer on a raw QUIC connection, for protocol-violation tests. */
internal class RawPeer(
    val quic: QuicConnection,
) {
    private val qpack = QpackEncoder()
    lateinit var control: QuicStream

    suspend fun openControl(
        settings: List<Pair<Long, Long>> = emptyList(),
        sendSettings: Boolean = true,
    ): QuicStream {
        control = quic.openUni()
        control.output.writeFully(VarInt.encode(StreamType.CONTROL))
        if (sendSettings) control.output.writeFully(FrameHeaders.frame(FrameType.SETTINGS, SettingsCodec.encode(settings)))
        peerMayHaveClosed { control.output.flush() }
        return control
    }

    suspend fun uni(
        type: Long,
        body: ByteArray = ByteArray(0),
        fin: Boolean = false,
    ): QuicStream {
        val s = quic.openUni()
        s.output.writeFully(VarInt.encode(type) + body)
        peerMayHaveClosed { if (fin) s.output.flushAndClose() else s.output.flush() }
        return s
    }

    fun headers(
        streamId: Long,
        fields: List<Pair<String, String>>,
    ): ByteArray = FrameHeaders.frame(FrameType.HEADERS, qpack.encode(streamId, fields))

    fun data(payload: ByteArray): ByteArray = FrameHeaders.frame(FrameType.DATA, payload)

    companion object {
        /** A DATA frame carrying [payload]. */
        fun dataFrame(payload: ByteArray): ByteArray = FrameHeaders.frame(FrameType.DATA, payload)

        /** The content of a message read whole from its stream: what its DATA frames carry. */
        fun contentOf(message: ByteArray): ByteArray {
            val content = kotlinx.io.Buffer()
            var at = 0

            fun varInt(): Long {
                val n = VarInt.encodedLength(message[at])
                return VarInt.read(message, at, message.size).also { at += n }
            }
            while (at < message.size) {
                val type = varInt()
                val length = varInt().toInt()
                if (type == FrameType.DATA) content.write(message, at, at + length)
                at += length
            }
            return content.readByteArray()
        }
    }

    fun frame(
        type: Long,
        payload: ByteArray,
    ): ByteArray = FrameHeaders.frame(type, payload)
}

/**
 * Runs a write of a protocol-violation test, tolerating the peer's reaction arriving first: these tests provoke a
 * STOP_SENDING or a connection close and assert it afterwards, and on a fast host it can land before the flush
 * returns (seen on GitHub's Linux runners). Any other failure propagates.
 */
internal suspend fun peerMayHaveClosed(write: suspend () -> Unit) {
    try {
        write()
    } catch (e: Throwable) {
        val byPeer =
            generateSequence(e) { it.cause }.any {
                it is QuicException.StreamError.Stopped || it is QuicException.ConnectionLost
            }
        if (!byPeer) throw e
    }
}

/**
 * [peerMayHaveClosed] for a write the peer may answer with STOP_SENDING [code] before it returns: only that STOP_SENDING
 * is tolerated (stricter: a connection close or another code propagates).
 */
internal suspend fun peerStopped(
    code: Long,
    write: suspend () -> Unit,
) {
    try {
        write()
    } catch (e: Throwable) {
        val stopped = generateSequence(e) { it.cause }.filterIsInstance<QuicException.StreamError.Stopped>().firstOrNull() ?: throw e
        kotlin.test.assertEquals(code, stopped.code, "STOP_SENDING code")
    }
}

/**
 * [peerMayHaveClosed] for wrong bytes the peer answers by closing the connection with [code]: only that close, the peer's own,
 * may end the write (a write sends by itself, so the flush after it can meet the close already).
 */
internal suspend fun peerClosed(
    code: Long,
    write: suspend () -> Unit,
) {
    try {
        write()
    } catch (e: Throwable) {
        val close = generateSequence(e) { it.cause }.filterIsInstance<QuicException.ConnectionLost.ApplicationClosed>().firstOrNull()
        if (close?.initiator != Initiator.Peer || close.code != code) throw e
    }
}

internal suspend fun QuicStream.readVarInt(): Long {
    val first = input.readByte()
    val n = VarInt.encodedLength(first)
    val b = ByteArray(n)
    b[0] = first
    for (i in 1 until n) b[i] = input.readByte()
    return VarInt.read(b, 0, n)
}

/** The next bidirectional stream the peer opened (acceptStream also returns its unidirectional ones). */
internal suspend fun QuicConnection.acceptBidi(): QuicStream {
    while (true) {
        val s = acceptStream()
        if (s.id and 2L == 0L) return s
    }
}

internal val GET = listOf(":method" to "GET", ":scheme" to "https", ":authority" to "server.test", ":path" to "/")

internal val POST = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "server.test", ":path" to "/")

/**
 * In virtual time: what needs no timer is done within this. Below the timers a wait could hide behind: a delayed
 * acknowledgment (25 ms), a first probe timeout (999 ms), every deadline of HTTP/3. Not below all of them: on a path without
 * delay the loss delay is 1 ms (RFC 9002 section 6.1.2, kGranularity) and a probe timeout with an RTT sample little more.
 */
internal val PROMPT = kotlin.time.Duration.parse("5ms")

/**
 * RFC 9002 section 6.2.2: the first probe timeout of a connection without an RTT sample, 3 * 333 ms. A flight the network
 * dropped comes again then.
 */
internal val FIRST_PTO = kotlin.time.Duration.parse("999ms")

/** RFC 9000 section 18.2: the default max_ack_delay, which the acknowledgment of a lone packet may take. */
internal val MAX_ACK_DELAY = kotlin.time.Duration.parse("25ms")

/** Over a [io.kuicksilver.http3.MemoryNet] with a delay of 50 ms each way. */
internal val ROUND_TRIP = kotlin.time.Duration.parse("100ms")

/** The bound of a wait: [PROMPT] in virtual time, where a longer one met a timer that is not meant; else [real]. */
internal suspend fun atMost(real: kotlin.time.Duration): kotlin.time.Duration = if (inVirtualTime()) PROMPT else real

private suspend fun inVirtualTime() = kotlinx.coroutines.currentCoroutineContext()[io.kuicksilver.tls.RuntimeSeams] != null

/**
 * Waits until [check] holds, looking again after each yield (no delay; in virtual time after a millisecond of it), and
 * fails with "[what] did not happen within [timeout]" ([atMost] 5 s without one) when it does not: a test's wait names what
 * it waited for.
 */
internal suspend fun awaitCondition(
    what: String,
    timeout: kotlin.time.Duration? = null,
    check: suspend () -> Boolean,
) {
    val bound = timeout ?: atMost(kotlin.time.Duration.parse("5s"))
    kotlinx.coroutines.withTimeoutOrNull(bound) { while (!check()) io.kuicksilver.testkit.beforeNextLook() }
        ?: kotlin.test.fail("$what did not happen within $bound")
}

/**
 * Waits until the peer's STOP_SENDING for [st] arrived and failed its output, so the next write or flush on it meets the
 * stop: a test hook between two writes uses it to let the stop win that race every time. Returns the stop's code. A
 * missing stop is an assertion failure, not a cancellation: inside a `launch` a cancellation ends only that child, and
 * the test would pass with the assertions after it never run.
 */
@OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
internal suspend fun awaitOutputStopped(st: QuicStream): Long {
    val bound = atMost(kotlin.time.Duration.parse("5s"))
    val code =
        kotlinx.coroutines.withTimeoutOrNull(bound) { st.awaitSendStopped() }
            ?: throw AssertionError("no STOP_SENDING on stream ${st.id} within $bound (or the stream ended without one)")
    awaitCondition("the stop failing the output") { st.output.closedCause != null }
    return code
}

/**
 * Ends this request stream with its FIN where the server may already have answered: RFC 9114 section 4.1 lets a server
 * whose response is complete stop the rest of the request with STOP_SENDING H3_NO_ERROR, and a stop that arrives before
 * the FIN leaves fails the write with it (seen on the Android emulator and macosArm64 in CI). Only the peer's H3_NO_ERROR
 * stop is taken; any other failure, a stop with another code included, propagates.
 */
internal suspend fun QuicStream.finishRequest() {
    try {
        output.flushAndClose()
    } catch (e: Throwable) {
        val stop = generateSequence(e) { it.cause }.filterIsInstance<QuicException.StreamError.Stopped>().firstOrNull()
        if (stop?.initiator != Initiator.Peer || stop.code != Http3ErrorCode.NO_ERROR) throw e
    }
}

/**
 * Waits until [s]'s drainers hold no reader that ended and, with [requestStreams], none of a request stream; a wait that must
 * succeed (each reader leaves the list when it ends, `H3Session.drains`).
 */
@OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
internal suspend fun awaitNoEndedDrainer(
    s: H3Session,
    requestStreams: Boolean = true,
) {
    suspend fun held(): String? =
        kotlinx.coroutines.withContext(s.dispatcher) {
            s.drainers
                .load()
                .filter { !it.job.isActive || (requestStreams && it.stream != null) }
                .joinToString { "${it.stream?.id ?: "uni"} (${if (it.job.isActive) "active" else "ended"})" }
                .ifEmpty { null }
        }
    kotlinx.coroutines.withTimeoutOrNull(kotlin.time.Duration.parse("10s")) { while (held() != null) kotlinx.coroutines.yield() }
        ?: kotlin.test.fail("the server's drainers still hold ${held()} after its readers ended")
}

/**
 * What [send] gives the network for [to] arrives back to back once it returned, in the order sent: a stream's last bytes and
 * the CONNECTION_CLOSE after them, say, before the receiver's application runs.
 */
internal suspend fun io.kuicksilver.http3.QuicPair.inOneBatch(
    to: io.ktor.network.sockets.InetSocketAddress,
    send: suspend () -> Unit,
) {
    val held =
        ArrayList<Triple<io.ktor.network.sockets.InetSocketAddress, io.ktor.network.sockets.InetSocketAddress, ByteArray>>()
    net.drop = { from, dest, bytes -> dest == to && held.add(Triple(from, dest, bytes)) }
    send()
    net.drop = null
    kotlin.test.assertTrue(held.size > 1, "the bytes and the close are in ${held.size} datagram(s)")
    for ((from, dest, bytes) in held) net.deliver(from, dest, bytes)
}
