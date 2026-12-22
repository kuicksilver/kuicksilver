// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.port
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.time.Duration.Companion.seconds

/**
 * A listener is gone when its [closeAndJoin] returns: the system refuses a bind to a port that a socket still listens on, so
 * a bind right after it tells. Each platform's own test holds the selector to show that the wait is for its close.
 */
class ListenerReleaseTest {
    private suspend fun bindAgain(
        selector: SelectorManager,
        port: Int,
    ) = withTimeout(10.seconds) { bindTcp(selector, "127.0.0.1", port).closeAndJoin() }

    @Test fun thePortOfAListenerThatNeverAcceptedBindsAgain(): Unit =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            try {
                repeat(20) {
                    val listener = bindTcp(selector, "127.0.0.1", 0)
                    withTimeout(10.seconds) { listener.closeAndJoin() }
                    bindAgain(selector, listener.port)
                }
            } finally {
                selector.close()
            }
        }

    /** Its accept waits in the selector, was given up, or took a connection that stays open: none holds the port. */
    @Test fun thePortOfAListenerThatAcceptedBindsAgainWhileTheConnectionStaysOpen(): Unit =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            try {
                repeat(20) { round ->
                    val listener = bindTcp(selector, "127.0.0.1", 0)
                    val accepting = async(start = CoroutineStart.UNDISPATCHED) { runCatching { listener.accept() } }
                    val client =
                        if (round % 3 == 0) {
                            connectTcp(selector, InetSocketAddress("127.0.0.1", listener.port)).also {
                                withTimeout(10.seconds) { accepting.await() }.getOrThrow()
                            }
                        } else {
                            null
                        }
                    if (round % 3 == 1) accepting.cancelAndJoin()
                    withTimeout(10.seconds) { listener.closeAndJoin() }
                    if (client == null) bindAgain(selector, listener.port)
                    withTimeout(10.seconds) { runCatching { accepting.await().getOrNull()?.close() } }
                    client?.close()
                }
            } finally {
                selector.close()
            }
        }

    /** Closed twice, by two callers, or on a selector that is closed or whose scope was cancelled: the wait ends all the same. */
    @Test fun theWaitEndsWhateverBecameOfTheListenerAndItsSelector(): Unit =
        runBlocking {
            for (end in listOf<(SelectorManager, Job) -> Unit>({ s, _ -> s.close() }, { _, job -> job.cancel() }, { _, _ -> })) {
                val job = Job()
                val selector = SelectorManager(Dispatchers.IO + job)
                val listener = bindTcp(selector, "127.0.0.1", 0)
                val accepting = async(start = CoroutineStart.UNDISPATCHED) { runCatching { listener.accept() } }
                end(selector, job)
                val first = async(start = CoroutineStart.UNDISPATCHED) { listener.closeAndJoin() }
                withTimeout(10.seconds) {
                    listener.closeAndJoin()
                    first.await()
                    listener.closeAndJoin()
                }
                accepting.cancel()
                val other = SelectorManager(Dispatchers.IO)
                bindAgain(other, listener.port)
                other.close()
                selector.close()
                job.cancel()
            }
        }
}
