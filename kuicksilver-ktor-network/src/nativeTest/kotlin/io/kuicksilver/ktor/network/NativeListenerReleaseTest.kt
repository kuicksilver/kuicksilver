// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.Selectable
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.port
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.time.Duration.Companion.seconds

/** The selector's thread closes a listener's descriptor: [closeAndJoin] returns after that, not once it was asked for. */
class NativeListenerReleaseTest {
    @Test fun negative_theWaitDoesNotEndWhileTheSelectorStillHoldsTheDescriptor(): Unit =
        runBlocking {
            val real = SelectorManager(Dispatchers.IO)
            val told = CompletableDeferred<Selectable>()
            val holding =
                object : SelectorManager by real {
                    override fun notifyClosed(selectable: Selectable) {
                        told.complete(selectable)
                    }
                }
            try {
                val listener = bindTcp(holding, "127.0.0.1", 0)
                val closing = async(start = CoroutineStart.UNDISPATCHED) { listener.closeAndJoin() }
                val held = withTimeout(10.seconds) { told.await() }
                assertFalse(closing.isCompleted, "the wait ended with the descriptor open")
                assertFails("the port was free: this test holds nothing") { bindTcp(real, "127.0.0.1", listener.port).close() }
                real.notifyClosed(held)
                withTimeout(10.seconds) { closing.await() }
                bindTcp(real, "127.0.0.1", listener.port).closeAndJoin()
            } finally {
                real.close()
            }
        }
}
