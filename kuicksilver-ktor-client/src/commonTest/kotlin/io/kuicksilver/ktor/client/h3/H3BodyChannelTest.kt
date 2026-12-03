// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.h3

import io.ktor.client.call.UnsupportedContentTypeException
import io.ktor.http.content.OutgoingContent
import io.kuicksilver.ktor.client.h3.H3Pool.Companion.bodyChannel
import io.kuicksilver.ktor.client.protocolUpgradeBody
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

/**
 * The backstop behind KuicksilverEngine.route: a body that takes over the connection never becomes a request without
 * its body over HTTP/3 (RFC 9114 section 4.5), even when a caller skips the engine's own refusal.
 */
class H3BodyChannelTest {
    @Test fun negative_aProtocolUpgradeBodyHasNoChannel() {
        assertFailsWith<UnsupportedContentTypeException> { bodyChannel(protocolUpgradeBody(), EmptyCoroutineContext) }
    }

    @Test fun aBodyWithoutContentHasNoChannel() {
        assertNull(bodyChannel(object : OutgoingContent.NoContent() {}, EmptyCoroutineContext))
    }
}
