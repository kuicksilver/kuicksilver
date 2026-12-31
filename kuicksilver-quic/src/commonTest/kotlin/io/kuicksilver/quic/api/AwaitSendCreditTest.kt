// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.quic.api

import io.ktor.utils.io.writeFully
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.awaitSendCredit
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.runtime.ConnectionRuntime
import io.kuicksilver.quic.runtime.StreamRuntime
import io.kuicksilver.quic.sendCredit
import io.kuicksilver.testkit.VirtualTestScope
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * `QuicStream.awaitSendCredit` returns 0 once the stream takes no more writes, also while it waits: the peer's STOP_SENDING
 * and a local reset end the wait. It waited on a tick that only StreamWritable moved, and the core sends none for a reset
 * stream (review of 2026-11-26).
 */
class AwaitSendCreditTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun waitThenEnd(stop: Boolean) =
        virtualTest {
            ApiPair.open(serverQuic = quicConfig { flowControl { initialStreamWindow = 16_384 } }).use { p ->
                val (c, s) = p.connect()
                val st = c.openBidi()
                st.output.writeFully(ByteArray(16_384), 0, 16_384)
                st.output.flush()
                awaitUntil("the credit to be used up", 1.seconds) { st.sendCredit() == 0L }
                val waiter = async { st.awaitSendCredit() }
                pass(5.seconds)
                assertEquals(1, (st as StreamRuntime).creditWaitersForTest, "the call waits")
                assertFalse(waiter.isCompleted, "it waits as long as nothing happens")
                val ended = elapsed
                val peer = s.acceptStream()
                if (stop) peer.stopSending(7) else st.reset(3)
                assertEquals(0L, withTimeoutOrNull(5.seconds) { waiter.await() })
                assertTrue(elapsed - ended <= 25.milliseconds, "it ended with the stream, not later: ${elapsed - ended}")
                c.close()
                s.close()
            }
        }

    @Test fun negative_peerStopEndsTheWait() = waitThenEnd(stop = true)

    @Test fun negative_localResetEndsTheWait() = waitThenEnd(stop = false)

    /**
     * Two calls wait on one stream and one is cancelled. The core knows one refused writer per stream: the cancelled call gave
     * it up for both, and the other slept with credit there until the connection ended.
     */
    private fun withTwoWaiters(test: suspend TwoWaiters.(VirtualTestScope) -> Unit) =
        virtualTest {
            withTimeout(30.seconds) {
                ApiPair.open(serverQuic = quicConfig { flowControl { initialStreamWindow = 16_384 } }).use { p ->
                    val (c, s) = p.connect()
                    val st = c.openBidi()
                    st.output.writeFully(ByteArray(16_384), 0, 16_384)
                    st.output.flush()
                    val loop = (c as ConnectionRuntime).loopDispatcherForTest
                    awaitUntil("the credit to be used up", 1.seconds) { st.sendCredit() == 0L }
                    val kept = async(start = CoroutineStart.UNDISPATCHED) { st.awaitSendCredit() }
                    val other = async(start = CoroutineStart.UNDISPATCHED) { st.awaitSendCredit() }
                    val waits = TwoWaiters(c, s, st, kept, other)
                    awaitUntil("both calls to wait", 1.seconds) { withContext(loop) { waits.registered } == 2 }
                    // the stream counts as blocked once the last credited byte was sent
                    awaitUntil("the stream to be blocked", 1.seconds) { waits.blocked() }
                    waits.test(this@virtualTest)
                }
            }
        }

    private class TwoWaiters(
        val connection: ConnectionRuntime,
        val peer: io.kuicksilver.quic.QuicConnection,
        val stream: io.kuicksilver.quic.QuicStream,
        val kept: kotlinx.coroutines.Deferred<Long>,
        val other: kotlinx.coroutines.Deferred<Long>,
    ) {
        /** Read on the loop. */
        val registered: Int get() = (stream as StreamRuntime).creditWaitersForTest

        /** The peer reads all it got, which raises the stream's limit. */
        suspend fun grantCredit() {
            peer.acceptStream().input.readExactly(16_384)
        }

        suspend fun blocked(): Boolean = withContext(connection.loopDispatcherForTest) { connection.core.streams.flowBlocked() }
    }

    @Test fun aWaiterIsWokenByCreditAfterAnotherOneWasCancelled() =
        withTwoWaiters {
            other.cancelAndJoin()
            grantCredit()
            assertTrue(withTimeoutOrNull(10.seconds) { kept.await() }.let { it != null && it > 0 }, "credit came, the waiter sleeps on")
        }

    @Test fun bothWaitersAreWokenByCredit() =
        withTwoWaiters {
            grantCredit()
            assertTrue(kept.await() > 0)
            assertTrue(other.await() > 0)
            assertEquals(0, withContext(connection.loopDispatcherForTest) { registered }, "no wait is left counted")
        }

    @Test fun theLastWaiterCancelledGivesTheWriterUp() =
        withTwoWaiters {
            kept.cancelAndJoin()
            assertTrue(blocked(), "one still waits")
            other.cancelAndJoin()
            assertTrue(!blocked(), "nobody waits: the stream is not blocked any more")
            // and a wait that starts after that is registered anew
            val again = kotlinx.coroutines.CoroutineScope(currentCoroutineContext()).async { stream.awaitSendCredit() }
            it.awaitUntil("the new wait to be registered", 1.seconds) { blocked() }
            grantCredit()
            assertTrue(again.await() > 0)
        }
}
