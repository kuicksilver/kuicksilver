// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server.h1

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.kuicksilver.ktor.server.serverTest
import kotlinx.io.readString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * The contract of [HeadLimitedInput.cancel]: it may come from any thread, so it only marks the buffer, and the reader
 * empties it at its next read; a read under way keeps what it took (as ktor-client's copy of this class does). Today
 * the cancel's callers are the input's own readers, so this guards the contract, not a path that races now. A cancel
 * that emptied the buffer at once answered a read that had its four bytes taken that the input had ended. The hook
 * lands the cancel exactly as the read moves bytes.
 */
@OptIn(InternalAPI::class)
class HeadLimitedInputCancelTest {
    @Test fun negative_aCancelUnderAReadKeepsWhatTheReadTook() =
        serverTest {
            var cancelOnce = true
            val input =
                HeadLimitedInput(ByteReadChannel("abcd".encodeToByteArray()), maxHeadBytes = 1024, movedForTest = {
                    if (cancelOnce) it.cancel(null)
                    cancelOnce = false
                })
            assertTrue(input.awaitContent(4), "the read under way keeps the bytes it took")
            assertEquals("abcd", input.readBuffer.readString())
        }

    @Test fun aCancelDropsWhatIsBufferedAtTheNextRead() =
        serverTest {
            var cancelOnce = true
            val input =
                HeadLimitedInput(ByteReadChannel("abcdefgh".encodeToByteArray()), maxHeadBytes = 1024, movedForTest = {
                    if (cancelOnce) it.cancel(null)
                    cancelOnce = false
                })
            assertTrue(input.awaitContent(2))
            assertEquals("ab", input.readBuffer.readString(2))
            assertFalse(input.awaitContent(1), "the rest was dropped by the next read, and the source has ended")
        }
}
