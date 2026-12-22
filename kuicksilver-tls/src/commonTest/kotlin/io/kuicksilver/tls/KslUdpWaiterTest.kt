// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.tls

import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.seconds

/** [KslUdpWaiter]: one thread for many sockets; what it reports is test_udp_wait.c's, here its handles and other threads. */
class KslUdpWaiterTest {
    @BeforeTest fun load() {
        KslLoader.ensureLoaded()
    }

    private fun socket() = KslUdpSocket.open(KslUdpSocket.encodeAddress(byteArrayOf(127, 0, 0, 1), 0), 0)

    @Test fun aSocketClosedFromAnotherThreadEndsTheWait() {
        if (!KslUdpSocket.supported) return
        runBlocking {
            withTimeout(30.seconds) {
                KslUdpWaiter.openOrNull()!!.use { waiter ->
                    val stays = socket()
                    repeat(100) { n ->
                        val closed = socket()
                        val ready = ByteArray(2)
                        val wait = async(Dispatchers.Default) { waiter.wait(listOf(stays, closed), 2, ready, -1) }
                        if (n % 2 == 0) yield()
                        closed.close() // returns: the wait lets go of the socket
                        assertEquals(1, wait.await())
                        assertContentEquals(byteArrayOf(0, 1), ready)
                        assertEquals(1, waiter.wait(listOf(stays, closed), 2, ready, -1), "closed before the wait")
                    }
                    stays.close()
                }
            }
        }
    }

    /** The native object goes once every thread has left it, whichever is last. */
    @Test fun aCloseEndsTheWaitWhileOthersWake() {
        if (!KslUdpSocket.supported) return
        runBlocking {
            withTimeout(30.seconds) {
                val s = socket()
                repeat(200) {
                    val waiter = KslUdpWaiter.openOrNull()!!
                    val wait = async(Dispatchers.Default) { waiter.wait(listOf(s), 1, ByteArray(1), -1) }
                    val wakes = List(3) { launch(Dispatchers.Default) { repeat(20) { waiter.wake() } } }
                    waiter.close()
                    assertEquals(0, wait.await())
                    wakes.forEach { it.join() }
                    waiter.close()
                    waiter.wake()
                    assertEquals(0, waiter.wait(listOf(s), 1, ByteArray(1), -1), "a closed waiter waits for nothing")
                }
                s.close()
            }
        }
    }

    @Test fun negative_moreSocketsThanTheArraysHold() {
        if (!KslUdpSocket.supported) return
        KslUdpWaiter.openOrNull()!!.use { waiter ->
            assertFailsWith<IllegalArgumentException> { waiter.wait(emptyList(), 1, ByteArray(1), 0) }
            assertEquals(0, waiter.wait(emptyList(), 0, ByteArray(0), 0))
        }
    }
}
