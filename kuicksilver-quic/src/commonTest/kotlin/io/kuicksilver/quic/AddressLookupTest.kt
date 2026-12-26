// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)

package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/** [AddressLookup] over a lookup that blocks its thread until the test answers it. */
class AddressLookupTest {
    private val at = InetSocketAddress("127.0.0.1", 443)
    private val answered = byteArrayOf(10, 0, 0, 1)

    /** Lookups hold [AddressLookup.MAX_IN_FLIGHT] threads at most; one that waits for a thread and is given up never runs. */
    @Test fun lookupsAreBoundedAndAWaitingOneCanBeGivenUp() =
        runBlocking {
            withTimeout(30.seconds) {
                val gate = CompletableDeferred<ByteArray>()
                val entered = Channel<Unit>(Channel.UNLIMITED)
                val running =
                    List(AddressLookup.MAX_IN_FLIGHT) {
                        async {
                            AddressLookup.find(at) {
                                entered.trySend(Unit)
                                runBlocking { gate.await() }
                            }
                        }
                    }
                repeat(AddressLookup.MAX_IN_FLIGHT) { entered.receive() }
                val ran = AtomicInt(0)
                val waiting =
                    launch(start = CoroutineStart.UNDISPATCHED) {
                        AddressLookup.find(at) {
                            ran.incrementAndFetch()
                            answered
                        }
                    }
                waiting.cancelAndJoin()
                val last = async(start = CoroutineStart.UNDISPATCHED) { AddressLookup.find(at) { answered } }
                gate.complete(answered)
                assertContentEquals(answered, last.await())
                running.awaitAll()
                assertEquals(0, ran.load(), "the lookup nobody waited for")
            }
        }

    /** The endpoint's close ends the wait, before the lookup answers and when it is already closed; a failure comes as it is. */
    @Test fun negative_aClosedEndpointEndsTheWaitAndAFailureComesAsItIs() =
        runBlocking {
            withTimeout(30.seconds) {
                val gate = CompletableDeferred<ByteArray>()
                val closed = CompletableDeferred<Unit>()
                val entered = CompletableDeferred<Unit>()
                val waiting =
                    async {
                        runCatching {
                            AddressLookup.find(at, closed) {
                                entered.complete(Unit)
                                runBlocking { gate.await() }
                            }
                        }
                    }
                entered.await()
                closed.complete(Unit)
                assertFailsWith<QuicException.EndpointClosing> { waiting.await().getOrThrow() }
                assertFailsWith<QuicException.EndpointClosing> { AddressLookup.find(at, closed) { answered } }
                gate.complete(answered)
                val failure = IllegalStateException("no answer")
                assertSame(failure, assertFailsWith<IllegalStateException> { AddressLookup.find(at) { throw failure } })
            }
        }

    /** In a virtual test no deadline passes while a lookup works, however long it takes. */
    @Test fun aLookupInVirtualTimeIsNotOvertakenByADeadline() =
        virtualTest {
            val found =
                withTimeout(10.seconds) {
                    AddressLookup.find(at) {
                        val from = TimeSource.Monotonic.markNow()
                        while (from.elapsedNow() < 50.milliseconds) { }
                        answered
                    }
                }
            assertContentEquals(answered, found)
            assertEquals(Duration.ZERO, elapsed)
        }
}
