// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.sockets.InetSocketAddress
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.time.Duration.Companion.seconds

/**
 * What `SO_REUSEADDR` on a listener of a fixed port means on Apple's kernels: a wildcard address and a specific one may hold
 * the port side by side; the same address stays refused (`ListenerRebindTest` has that on every POSIX system).
 */
class ListenerOverlapAppleTest {
    @Test fun aSpecificAddressListensNextToTheWildcard() = nextTo(first = "0.0.0.0", second = "127.0.0.1")

    @Test fun theWildcardListensNextToASpecificAddress() = nextTo(first = "127.0.0.1", second = "0.0.0.0")

    private fun nextTo(
        first: String,
        second: String,
    ) = runBlocking {
        val selector = engineSelector(Dispatchers.IO)
        try {
            withTimeout(30.seconds) {
                val one = bindTcp(selector, first, 0)
                val port = (one.localAddress as InetSocketAddress).port
                val other = bindTcp(selector, second, port)
                assertEquals(port, (other.localAddress as InetSocketAddress).port)
                assertFails("a third listener on $second") { bindTcp(selector, second, port).close() }
                other.close()
                one.close()
            }
        } finally {
            selector.close()
        }
    }
}
