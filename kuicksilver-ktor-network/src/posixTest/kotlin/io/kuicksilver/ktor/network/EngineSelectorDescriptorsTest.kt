// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.ServerSocket
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.InternalKuicksilverApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import platform.posix.close
import platform.posix.dup
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * Lets this process open [limit] descriptors at least: returns what restores the old limit, or null when the system does not
 * allow as many.
 */
internal expect fun raiseDescriptorLimit(limit: Int): (() -> Unit)?

/** The engines' selector serves a socket whatever its descriptor's number. */
class EngineSelectorDescriptorsTest {
    private suspend fun connect(
        selector: SelectorManager,
        server: ServerSocket,
    ): Pair<Socket, Socket> {
        val client = connectTcp(selector, InetSocketAddress("127.0.0.1", (server.localAddress as InetSocketAddress).port))
        return client to server.accept()
    }

    /** A byte each way, each read by a read that waits for it. */
    private suspend fun assertEchoes(
        ends: Pair<Socket, Socket>,
        what: String,
    ) = kotlinx.coroutines.coroutineScope {
        for ((from, to) in listOf(ends, ends.second to ends.first)) {
            val input = to.openReadChannel()
            val read = async(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) { input.readAvailable(ByteArray(1), 0, 1) }
            from.openWriteChannel(autoFlush = true).writeFully(byteArrayOf(1))
            assertEquals(1, withTimeout(10.seconds) { read.await() }, what)
        }
    }

    @Test fun aSocketWithAHighDescriptorWorksAndLeavesTheOthersAlone() =
        runBlocking {
            val restore = raiseDescriptorLimit(2048)
            if (restore == null) {
                println("skipped: this process may not open 2048 descriptors")
                return@runBlocking
            }
            val deaths = mutableListOf<Throwable>()
            val selector = engineSelector(Dispatchers.IO) { deaths += it }
            val held = ArrayList<Int>()
            val sockets = ArrayList<Socket>()
            try {
                val server = bindTcp(selector, "127.0.0.1", 0)
                val low = connect(selector, server)
                sockets += low.toList()
                do held += dup((server as NativeTcpServerSocket).descriptor) while (held.last() in 0 until 1100)
                assertTrue(held.last() >= 1100, "a descriptor of every number below is open")
                val high = connect(selector, server)
                sockets += high.toList()
                assertTrue((high.first as NativeTcpSocket).descriptor > 1100, "the client's descriptor is a high one")
                assertTrue((high.second as NativeTcpSocket).descriptor > 1100, "the server's descriptor is a high one")
                assertEchoes(high, "a byte over the high descriptors")
                assertEchoes(low, "a byte over the low descriptors")
                server.close()
            } finally {
                held.forEach { close(it) }
                sockets.forEach { it.close() }
                selector.close()
                restore()
            }
            assertEquals(emptyList(), deaths, "the selection loop's end")
        }
}
