// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3

import io.kuicksilver.annotations.InternalKuicksilverApi
import kotlin.time.Duration

/**
 * What the server engine above an [Http3Endpoint] settles for its connections ([Http3Endpoint.serverHost]). An application
 * of the raw HTTP/3 API sets none of it: it bounds its own handlers.
 */
@InternalKuicksilverApi
public class Http3ServerHost(
    /**
     * How long a write on a request stream waits for a client that takes nothing: an interim or final response head, the
     * content, trailers, the FIN, what a tunnel sends, and the answers this layer makes itself. Then the stream is
     * reset with H3_REQUEST_CANCELLED (RFC 9114 section 4.1.1: "When a server abandons a response after partial
     * processing") and the write fails. Positive; null for no bound.
     */
    public val sendStallTimeout: Duration? = null,
) {
    init {
        require(sendStallTimeout == null || sendStallTimeout.isPositive()) { "sendStallTimeout must be positive, or null" }
    }
}
