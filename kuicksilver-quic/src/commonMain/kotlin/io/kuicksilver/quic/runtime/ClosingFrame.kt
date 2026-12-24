// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.runtime

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicStream

/**
 * The last frame of the protocol above a connection: HTTP/3's GOAWAY, which RFC 9114 section 5.3 wants "in the same packet as
 * the QUIC CONNECTION_CLOSE frame". The transport asks for it as it closes the connection with an application code, whoever
 * closes it (the connection's own close, the endpoint's), so nothing waits for it and no close goes without it.
 */
@InternalKuicksilverApi
public interface ClosingFrame {
    /**
     * This side closes the connection with the application [code]. [firstUnseenBidi] is the ID of the first bidirectional
     * stream of the peer's that this side never saw anything of, and never will. [send] puts a whole frame on a stream of ours
     * of [io.kuicksilver.quic.StreamPriority.Critical], to leave in the packet of the CONNECTION_CLOSE; false when the
     * stream cannot take it now (no credit, or a write to it is under way): it then goes without. On the endpoint's loop:
     * no blocking, nothing of another thread's but what it publishes. At most once in a connection's life.
     */
    public fun onClosing(
        code: Long,
        firstUnseenBidi: Long,
        send: (QuicStream, ByteArray) -> Boolean,
    )

    /** Sets a connection's [ClosingFrame]. */
    public companion object {
        /** [frame] is asked when [connection] closes; no effect on a connection of another implementation. */
        @OptIn(ExperimentalKuicksilverApi::class)
        public fun set(
            connection: QuicConnection,
            frame: ClosingFrame,
        ) {
            (connection as? ConnectionRuntime)?.closingFrame = frame
        }
    }
}
