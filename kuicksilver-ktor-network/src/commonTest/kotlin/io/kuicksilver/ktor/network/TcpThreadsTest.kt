// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFalse
import kotlin.time.Duration.Companion.seconds

/** TCP sockets accept, read, write and end while the application blocks every thread of `Dispatchers.IO` ([TcpThreads]). */
class TcpThreadsTest {
    /** [open]: the connection is there before the threads are blocked, its loops waiting in the selector; else made after. */
    private fun echoesWhileBlocked(open: Boolean): Unit =
        runBlocking {
            // a selector given Dispatchers.IO does not select there
            val selector = engineSelector(Dispatchers.IO)
            try {
                withTimeout(60.seconds) {
                    val listener = bindTcp(selector, "127.0.0.1", 0)

                    suspend fun pair() =
                        coroutineScope {
                            val accepted = async { listener.accept() }
                            connectTcp(selector, listener.localAddress as InetSocketAddress) to accepted.await()
                        }
                    val before = if (open) pair() else null
                    val streams = before?.let { (c, s) -> listOf(c, s).map { it.openReadChannel() to it.openWriteChannel() } }
                    withIoThreadsBlocked {
                        withTimeout(20.seconds) {
                            val (c, s) = before ?: pair()
                            val (client, server) = streams ?: listOf(c, s).map { it.openReadChannel() to it.openWriteChannel() }
                            // more than the kernel's buffers and the channels hold: both write loops wait for room meanwhile
                            val data = ByteArray(8 shl 20) { (it * 7).toByte() }
                            coroutineScope {
                                launch(Dispatchers.Default) {
                                    client.second.writeFully(data)
                                    client.second.flush()
                                }
                                val got = server.first.readByteArray(data.size)
                                launch(Dispatchers.Default) {
                                    server.second.writeFully(got)
                                    server.second.flush()
                                }
                                assertContentEquals(data, client.first.readByteArray(data.size))
                            }
                            // the end of the connection arrives too, and the descriptors are released
                            c.close()
                            assertFalse(server.first.awaitContent())
                            s.close()
                            c.socketContext.join()
                            s.socketContext.join()
                        }
                    }
                    listener.close()
                }
            } finally {
                selector.close()
            }
        }

    @Test fun anOpenConnectionGoesOnWhileTheIoThreadsAreBlocked() = echoesWhileBlocked(open = true)

    @Test fun aConnectionIsMadeWhileTheIoThreadsAreBlocked() = echoesWhileBlocked(open = false)
}
