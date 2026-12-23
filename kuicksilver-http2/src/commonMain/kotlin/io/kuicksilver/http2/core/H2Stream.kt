// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.core

/** Stream states of RFC 9113 section 5.1 (the reserved states are not kept: we never push and refuse pushes). */
internal enum class StreamState { OPEN, HALF_CLOSED_LOCAL, HALF_CLOSED_REMOTE, CLOSED }

/** Something a stream has to send, in order: a field list (HPACK-encoded only when it is written) or an encoded DATA frame. */
internal sealed interface OutItem {
    class Fields(
        val fields: List<Pair<String, String>>,
        val endStream: Boolean,
        /** Names whose fields go as literals never indexed (RFC 7541 section 6.2.3). */
        val neverIndexed: Set<String> = emptySet(),
    ) : OutItem

    class Data(
        val frame: ByteArray,
        /** The payload length, taken from both send windows when queued and given back if the frame is dropped. */
        val length: Int,
    ) : OutItem {
        /**
         * Taken from the stream's send window. False after a SETTINGS shrank SETTINGS_INITIAL_WINDOW_SIZE before the frame
         * was written: its stream window was given back, and it is taken again from the new window when the frame goes out
         * (RFC 9113 section 6.9.2), in pieces when less is available. The connection window keeps its charge: "A SETTINGS
         * frame cannot alter the connection flow-control window."
         */
        var streamCharged = true

        /**
         * Taken from the connection's send window. A frame holds connection window only while it can be written: one that
         * waits for its stream window ([H2ConnectionCore.stalled]) gives it back, so the window it cannot use goes to the
         * other streams, and takes it again when it is written.
         */
        var connCharged = true

        /** Both windows are taken: the frame can be written as it is. */
        val charged: Boolean get() = streamCharged && connCharged
    }
}

/** One stream of an [H2ConnectionCore]. */
internal class H2Stream(
    val id: Int,
    /** Opened by us. */
    val local: Boolean,
    var state: StreamState,
    /** The peer's window for our DATA (may go negative after a SETTINGS change, section 6.9.2). */
    var sendWindow: Long,
    val recv: RecvWindow,
) {
    /** What waits for [H2ConnectionCore.poll]: field lists and at most one DATA frame. */
    val out = ArrayDeque<OutItem>()

    /** In the core's queue of streams whose next item is a field list. */
    var scheduled = false

    /** RFC 9218 urgency (0 most urgent) and incremental parameter the core sends this stream's DATA by ([DataScheduler]). */
    var urgency = 3
    var incremental = false

    /** A CONNECT: it gets a share of the DATA whatever its urgency (RFC 9218 section 10.1). */
    var tunnel = false

    /** In the core's [DataScheduler]: a DATA frame is queued, or the writer was told to hand over its next one by [refillBy]. */
    var dataReady = false

    /**
     * Its place in the [DataScheduler]'s round-robin, the lowest first: behind every stream there when it first had something
     * to send, and again after each frame it sent; 0 before the first.
     */
    var place = 0L

    /**
     * Until when (nanoseconds, the core's clock) the other streams' DATA waits for this stream's writer, which was just
     * woken with bytes in hand ([H2Event.WindowAvailable]) and hands over its next frame at once; after it the others go on.
     */
    var refillBy = -1L

    /** A DATA frame of this stream is queued: [H2ConnectionCore.sendData] accepts no more until it is written. */
    var dataQueued = false

    /**
     * Tiny increments to this stream's window the peer may still send for free ([H2ConnectionCore.TINY_CREDIT]): one more
     * for each DATA frame we write on it, at most [H2ConnectionCore.TINY_CREDITS_HELD].
     */
    var tinyAllowance = 1

    /** See [H2ConnectionCore.sendMovedAt]. */
    var movedAt = Long.MIN_VALUE

    /** [H2ConnectionCore.sendData] accepted less than offered: report [H2Event.WindowAvailable] when it can take more. */
    var wantsWindow = false

    /** How many bytes its writer still held then. */
    var wanted = 0

    /** In the core's [DataScheduler] among those that only the connection window holds back. */
    var awaitsConnection = false

    /** Connection window set aside for its writer, which was told of it, until [grantUntil] ([H2ConnectionCore.wakeBlocked]). */
    var grant = 0L
    var grantUntil = 0L

    /** Stream credit (WINDOW_UPDATE increment) waiting to be written; dropped when the stream closes (section 6.4). */
    var pendingCredit = 0L

    /** Delivered content the application has not consumed yet: credited to the connection when the stream is dropped. */
    var unconsumed = 0L

    /** Receive side: a final (non-1xx) field section arrived, so DATA and trailers may follow (section 8.1). */
    var finalHeadersReceived = false

    /** Receive side: the decoded size of the interim (1xx) field sections so far (RFC 9110 section 15.2: any number of them). */
    var interimBytes = 0L

    /** Send side: the first field section was written (its HPACK encoding is on the wire): the stream is no longer idle to the peer. */
    var headersSent = false

    /** Counts toward the limit of the side that opened it ([H2ConnectionCore.localOpen]). */
    var counted = true

    /** The driver said it is done with the stream ([H2ConnectionCore.release]), or does not know it yet ([held]). */
    var released = false

    /** Server: the request waits for a handler to return, and what came for it is kept here; null once it is reported. */
    var held: HeldRequest? = null

    /** Ours, released while it still counted ([H2ConnectionCore.releasedOpen]). */
    var releasedOpen = false

    /** Released after a complete response with the request still open: RST_STREAM NO_ERROR follows the last frame (section 8.1). */
    var stopPeerAfterFlush = false
}
