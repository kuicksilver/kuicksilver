// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.DatagramSendResult
import io.kuicksilver.quic.StreamPriority
import kotlinx.coroutines.flow.Flow

/**
 * The bidirectional data stream of an Extended CONNECT (RFC 9220), with the HTTP datagrams bound to it (RFC 9297). Bytes
 * written to [output] travel in DATA frames; closing it ends our direction with a FIN, once what was written went out
 * (see [output]). WebSocket frames (RFC 6455) or capsules go inside.
 */
@SubclassOptInRequired(ExperimentalKuicksilverApi::class)
public interface Http3Stream {
    /** The QUIC id of the CONNECT request stream; HTTP datagrams carry it divided by 4 (quarter stream ID, RFC 9297 section 2.1). */
    public val streamId: Long

    /**
     * Bytes the peer sent in DATA frames; it ends at the peer's FIN, independently of [output] (RFC 9114 section 4.4). When the
     * connection is lost it gives the bytes it still holds, then fails with the connection's error.
     */
    public val input: ByteReadChannel

    /**
     * Bytes for the peer, sent as DATA frames; closing it ends our direction with a FIN and leaves [input] readable.
     *
     * A write, a flush and the close hand the bytes to the stream's sender and return; they do not wait for the bytes, or
     * the FIN, to reach the transport, let alone the peer. The sender forwards them in order as the peer's flow-control
     * credit allows, and sends the FIN after the last of them. So `output.flushAndClose()` returning does not mean the
     * tail was sent: closing the connection, or resetting the stream, right after it can still discard what the peer has
     * not acknowledged (RFC 9000 section 3.1: a reset drops data not yet delivered, and a connection's close ends every
     * stream). To end a tunnel in order, close [output] and read [input] to the peer's own end before closing the
     * connection: a peer that answers a FIN with its FIN has received everything. Cancelling [output] with a cause
     * abandons our direction with a reset in place of the FIN.
     */
    public val output: ByteWriteChannel

    /** The transport scheduling of our sending on this stream (RFC 9218 urgency and incremental); changes apply at once. */
    public var priority: StreamPriority

    /** The peer's header section: the CONNECT request's fields on the server, the 2xx response's fields on the client (RFC 9220 section 3). */
    public val headers: Http3Headers

    /**
     * HTTP datagrams received for this stream. While nobody collects, the newest `datagrams { receiveQueue }` of the QUIC
     * configuration are kept (128, at most 1 MiB; four times that for all streams of the connection besides the newest of each), and
     * `ConnectionStats.datagramsDropped` counts those dropped for them. The bound of all streams is for those whose exchange
     * goes on: of a stream that is over, what was not collected stays as long as the application holds the stream. The flow ends once [input]'s side of
     * the stream closed (the peer's FIN or reset, or our STOP_SENDING): datagrams arriving after that are dropped (RFC 9297
     * section 2.1); those received before are still delivered. A stream whose protocol has no datagram semantics (`websocket`,
     * RFC 9220; a classic CONNECT) gets none: a datagram for it aborts it with H3_DATAGRAM_ERROR (RFC 9297 section 2).
     */
    public val datagrams: Flow<ByteArray>

    /**
     * Sends an HTTP datagram on this stream without waiting: when the transport's queue is full, the oldest one in it that was
     * sent this way is dropped (`ConnectionStats.datagramsDroppedSend`), which suits real-time data; [sendDatagram] waits
     * instead. `Unsupported` until both sides sent `SETTINGS_H3_DATAGRAM=1` (RFC 9297 section
     * 2.1.1), `Closed` once our send side is closed — [output] closed (FIN) or failed, or [reset] — since datagrams must
     * not be sent then (RFC 9297 section 2.1); `TooLarge` with `max` 0 when the peer's `max_datagram_frame_size` leaves
     * no room for the Quarter Stream ID, so not even an empty HTTP datagram fits; and always `Closed` on a stream whose
     * protocol has no datagram semantics
     * (`websocket`, a classic CONNECT; RFC 9297 section 2: "HTTP Datagrams MUST only be sent with an association to an HTTP
     * request that explicitly supports them").
     */
    public fun trySendDatagram(payload: ByteArray): DatagramSendResult

    /**
     * [trySendDatagram] that waits for room in the transport's queue instead of dropping: nothing it accepted is dropped for
     * room, though a datagram may be lost on the network like any other. The room is this stream's own, so another stream's
     * datagrams do not hold it up (QuicConfig's `datagrams { sendQueue }` says how much it is); callers that wait are served in
     * the order they came. It throws on unsupported or
     * oversized payloads, and IllegalStateException once our send side is closed or on a stream without datagram semantics.
     * The wait ends the same way: with the connection, with our send side, when the payload no longer fits (noticed once
     * those that waited before it are through), or when the caller is cancelled. A call that threw has sent nothing. A peer
     * that went silent ends the wait through the idle timeout; without one (`idleTimeout` off) the call may wait for ever:
     * put it into `withTimeout`.
     *
     * Returning means queued, not sent. RFC 9297 section 2.1 allows no datagram once our send side is closed: the FIN of a
     * closed [output] leaves behind the datagrams accepted before it, waiting for them for at most 2 s. Those that still wait
     * then, at a [reset], or when the peer stops the stream, are dropped, and counted in `ConnectionStats.datagramsDroppedSend`.
     */
    public suspend fun sendDatagram(payload: ByteArray)

    /**
     * Aborts sending with [code] (RESET_STREAM). On a client, H3_REQUEST_REJECTED goes out as H3_REQUEST_CANCELLED (RFC
     * 9114 section 4.1.1: clients MUST NOT use it).
     */
    public fun reset(code: Long)

    /** Asks the peer to stop sending with [code] (STOP_SENDING); on a client, H3_REQUEST_REJECTED as for [reset]. */
    public fun stopSending(code: Long)

    /**
     * Speaks the Capsule Protocol (RFC 9297 section 3) on this stream from now on: [input], [output] and [datagrams] then
     * belong to the returned [CapsuleStream] and must not be used directly. Call it at most once per stream, before
     * reading [input] or writing [output]. Only an Extended CONNECT whose protocol has datagram semantics speaks it: the
     * Capsule Protocol "only applies to definitions of new HTTP upgrade tokens" (section 3.2), which a classic CONNECT
     * has not and `websocket` (RFC 9220) does not use, so on those streams IllegalStateException is thrown and the stream
     * is left as it was.
     *
     * Checks RFC 9297 section 3.2 first. When the peer's message breaks it (a `content-length`, `content-type` or
     * `transfer-encoding` field, or a 204, 205 or 206 response), the stream is reset and stopped with H3_MESSAGE_ERROR and
     * [Http3Exception.MessageError] is thrown; when our own message does, IllegalStateException is thrown and the stream
     * is left as it was.
     *
     * Implementations outside this library (test fakes) need not override it: the default throws
     * UnsupportedOperationException.
     *
     * @throws IllegalStateException when called a second time, on a classic CONNECT or `websocket` stream, or when our own
     *   message breaks section 3.2.
     */
    @ExperimentalKuicksilverApi
    public fun useCapsuleProtocol(config: CapsuleConfig = CapsuleConfig()): CapsuleStream =
        throw UnsupportedOperationException("this Http3Stream does not implement the Capsule Protocol")
}
