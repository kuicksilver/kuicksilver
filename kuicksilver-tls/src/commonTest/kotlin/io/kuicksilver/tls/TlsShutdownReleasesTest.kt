// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.tls

import io.ktor.utils.io.writeFully
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.time.Duration.Companion.seconds

/**
 * [TlsConnection.shutdown] "then releases the native session": also when it does not run to its end, because its caller was
 * cancelled or the owner's `afterSent` failed. The connections here have the default context, whose job nothing else ends.
 */
class TlsShutdownReleasesTest {
    private val caches = TestCaches()

    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @AfterTest fun closeCaches() = caches.close()

    private fun withPair(
        pair: ChannelPair = ChannelPair(),
        block: suspend kotlinx.coroutines.CoroutineScope.(TlsConnection, TlsConnection) -> Unit,
    ): Unit =
        runBlocking {
            val (cd, sd) = connect(TcpFixtures.client(), TcpFixtures.server(), pair, caches.new())
            val c = withTimeout(20.seconds) { cd.await() }
            val s = withTimeout(20.seconds) { sd.await() }
            try {
                block(c, s)
            } finally {
                c.close()
                s.close()
            }
        }

    /** Closed as the shutdown returned (the input fails at once), and the native session goes once the pumps have stopped. */
    private suspend fun assertReleased(c: TlsConnection) {
        assertNotNull(c.input.closedCause, "the connection was left open")
        withTimeout(10.seconds) { while (!c.nativeFreedForTest) yield() }
    }

    /** Cancelled while it waits for the close_notify of a peer that never answers. */
    @Test fun negative_aShutdownCancelledWhileItWaitsForThePeerReleasesTheSession() =
        withPair { c, _ ->
            val job = launch { c.shutdown() }
            withTimeout(10.seconds) { while (!c.closeNotifySent) yield() }
            job.cancelAndJoin()
            assertReleased(c)
        }

    /** Cancelled while what is queued waits for room on a full transport. */
    @Test fun negative_aShutdownCancelledWhileItDrainsReleasesTheSession() =
        withPair(BoundedChannelPair()) { c, _ ->
            c.output.writeFully(ByteArray(3 shl 19)) // more than the server and the transport take while nobody reads
            c.output.flush()
            val job = launch(start = CoroutineStart.UNDISPATCHED) { c.shutdown(drainTimeout = null) }
            job.cancelAndJoin()
            assertReleased(c)
        }

    /** `finally { tls.shutdown() }` in a coroutine cancelled already. */
    @Test fun negative_aShutdownInACancelledCoroutineReleasesTheSession() =
        withPair { c, _ ->
            val job =
                launch(start = CoroutineStart.UNDISPATCHED) {
                    try {
                        awaitCancellation()
                    } finally {
                        c.shutdown()
                    }
                }
            job.cancelAndJoin()
            assertReleased(c)
        }

    /** The owner's `afterSent` failed: the failure is the caller's, and the session is released all the same. */
    @Test fun negative_aFailedAfterSentReleasesTheSession() =
        withPair { c, _ ->
            assertFailsWith<IllegalStateException> {
                withTimeout(10.seconds) { c.shutdown(drainTimeout = null, afterSent = { error("the owner's end failed") }) }
            }
            assertReleased(c)
        }
}
