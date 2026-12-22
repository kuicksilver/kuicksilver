// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectInterest
import io.ktor.network.selector.Selectable
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.port
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.nio.channels.ServerSocketChannel
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * NIO closes the descriptor of a channel its selector knows with the next selection only: [closeAndJoin] of a listener that
 * waited for a connection returns after that selection, not once the close was asked for.
 */
class NioListenerReleaseTest {
    @Test fun negative_theWaitDoesNotEndBeforeTheSelectionThatReleasesTheListener(): Unit =
        runBlocking {
            val real = SelectorManager(Dispatchers.IO)
            val accepts = CompletableDeferred<ServerSocketChannel>()
            val asked = CompletableDeferred<Unit>()
            val go = CompletableDeferred<Unit>()
            val holding =
                object : SelectorManager by real {
                    override suspend fun select(
                        selectable: Selectable,
                        interest: SelectInterest,
                    ) {
                        (selectable.channel as? ServerSocketChannel)?.let { accepts.complete(it) }
                        if (interest == SelectInterest.WRITE) {
                            asked.complete(Unit)
                            go.await()
                        }
                        real.select(selectable, interest)
                    }
                }
            try {
                val listener = bindTcp(holding, "127.0.0.1", 0)
                val accepting = async(start = CoroutineStart.UNDISPATCHED) { runCatching { listener.accept() } }
                val channel = accepts.await()
                withTimeout(10.seconds) { while (!channel.isRegistered) kotlinx.coroutines.yield() }
                accepting.cancelAndJoin()
                val closing = async(start = CoroutineStart.UNDISPATCHED) { listener.closeAndJoin() }
                withTimeout(10.seconds) { asked.await() }
                assertFalse(closing.isCompleted, "the wait ended before the selection")
                go.complete(Unit)
                withTimeout(10.seconds) { closing.await() }
                assertTrue(!channel.isOpen && !channel.isRegistered, "the listener is still the selector's")
                bindTcp(real, "127.0.0.1", listener.port).closeAndJoin()
            } finally {
                real.close()
            }
        }
}
