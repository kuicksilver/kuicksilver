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
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The descriptor of a listener is closed when its [closeAndJoin] returns ([listenerReleased]), so nothing of it holds the
 * port. Each platform's own test holds the selector to show that the wait is for its close. The selector is the engines'
 * ([engineSelector]): ktor-network's own on Kotlin/Native never closes a descriptor when its scope is cancelled before its
 * loop first ran.
 */
class ListenerReleaseTest {
    @Test fun aListenerThatNeverAcceptedIsReleased(): Unit =
        runBlocking {
            val selector = engineSelector(Dispatchers.IO)
            try {
                repeat(20) {
                    val listener = bindTcp(selector, "127.0.0.1", 0)
                    withTimeout(10.seconds) { listener.closeAndJoin() }
                    assertTrue(listenerReleased(listener), "the descriptor is open after the wait")
                }
            } finally {
                selector.close()
            }
        }

    /** Its accept waits in the selector, was given up, or took a connection that stays open: none keeps the listener. */
    @Test fun aListenerThatAcceptedIsReleasedWhileTheConnectionStaysOpen(): Unit =
        runBlocking {
            val selector = engineSelector(Dispatchers.IO)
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
                    assertTrue(listenerReleased(listener), "round $round: the descriptor is open after the wait")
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
                val selector = engineSelector(Dispatchers.IO + job)
                val listener = bindTcp(selector, "127.0.0.1", 0)
                val accepting = async(start = CoroutineStart.UNDISPATCHED) { runCatching { listener.accept() } }
                end(selector, job)
                val first = async(start = CoroutineStart.UNDISPATCHED) { listener.closeAndJoin() }
                withTimeout(10.seconds) {
                    listener.closeAndJoin()
                    first.await()
                    listener.closeAndJoin()
                }
                assertTrue(listenerReleased(listener), "the descriptor is open after the wait")
                accepting.cancel()
                selector.close()
                job.cancel()
            }
        }
}
