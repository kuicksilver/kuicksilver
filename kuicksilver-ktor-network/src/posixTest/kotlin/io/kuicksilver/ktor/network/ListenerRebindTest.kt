// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.ServerSocket
import io.ktor.network.sockets.openReadChannel
import io.ktor.utils.io.readAvailable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.time.Duration.Companion.seconds

/** A server comes back on its port at once: the connections of its last run do not hold the port, a listener does. */
class ListenerRebindTest {
    private fun ServerSocket.port() = (localAddress as InetSocketAddress).port

    private fun test(block: suspend CoroutineScope.(SelectorManager) -> Unit) =
        runBlocking {
            val selector = engineSelector(Dispatchers.IO)
            try {
                withTimeout(30.seconds) { block(selector) }
            } finally {
                selector.close()
            }
        }

    /**
     * The end that closes first keeps the connection in TIME_WAIT for a while (RFC 9293 section 3.6.1). A server that
     * closed one of its connections and stopped can listen on the same port again meanwhile, as on the JVM (which sets
     * SO_REUSEADDR on a listening socket on POSIX). Twice: after a listener whose port the system picked, and after one that
     * asked for it. Linux looks at the option of the connections too, which they have from the listener that accepted them.
     */
    @Test fun aListenerTakesThePortItsClosedConnectionsStillRemember() =
        test { selector ->
            val port = rememberedPort(selector, 0)
            assertEquals(port, rememberedPort(selector, port))
            val second = bindTcp(selector, "127.0.0.1", port)
            assertEquals(port, second.port())
            // and it serves
            val again = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
            second.accept().close()
            again.close()
            second.close()
        }

    /** The port of a listener on [at] that is closed, as is its one connection, by the server's end first. */
    private suspend fun rememberedPort(
        selector: SelectorManager,
        at: Int,
    ): Int {
        val first = bindTcp(selector, "127.0.0.1", at)
        val port = first.port()
        val client = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
        val accepted = first.accept()
        accepted.close() // the server's end closes first: TIME_WAIT is on its side
        awaitDescriptorClosed(accepted)
        assertEquals(-1, client.openReadChannel().readAvailable(ByteArray(1), 0, 1), "the client saw the server's end")
        client.close()
        awaitDescriptorClosed(client)
        first.close()
        awaitDescriptorClosed(first)
        return port
    }

    /** Two listeners never share an address and port: the second bind fails while the first listens, and works after it. */
    @Test fun negative_aSecondListenerOnTheSameAddressFails() =
        test { selector ->
            val first = bindTcp(selector, "127.0.0.1", 0)
            val port = first.port()
            assertFails("a second listener bound the port of a listening one") { bindTcp(selector, "127.0.0.1", port).close() }
            first.close()
            awaitDescriptorClosed(first)
            val fixed = bindTcp(selector, "127.0.0.1", port)
            assertFails("a second listener bound a fixed port in use") { bindTcp(selector, "127.0.0.1", port).close() }
            fixed.close()
        }
}
