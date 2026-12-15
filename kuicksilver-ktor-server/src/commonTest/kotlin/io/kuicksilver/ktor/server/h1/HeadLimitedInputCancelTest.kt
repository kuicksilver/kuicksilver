// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server.h1

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.kuicksilver.ktor.server.serverTest
import kotlinx.io.readString
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * [HeadLimitedInput.cancel] from another coroutine than its reader: an upgraded connection's end cancels the input while
 * the WebSocket frame guard, whose cancellation does not wait for it, may still be reading. The cancel used to empty the
 * buffer at once, from the cancelling thread, under the read: the bytes the read had just taken were gone (here: a read
 * that had its four bytes answered that the input ended), and from another thread `Buffer.clear` could break the
 * buffer's segments under the read (ktor-client's copy of this class had that fixed). The hook lands the cancel exactly
 * as the read moves bytes.
 */
@OptIn(InternalAPI::class)
class HeadLimitedInputCancelTest {
    @AfterTest fun hooks() {
        headInputMovedForTest = null
    }

    @Test fun negative_aCancelUnderAReadKeepsWhatTheReadTook() =
        serverTest {
            val input = HeadLimitedInput(ByteReadChannel("abcd".encodeToByteArray()), maxHeadBytes = 1024)
            headInputMovedForTest = { it.cancel(null) }
            assertTrue(input.awaitContent(4), "the read under way keeps the bytes it took")
            headInputMovedForTest = null
            assertEquals("abcd", input.readBuffer.readString())
        }

    @Test fun aCancelDropsWhatIsBufferedAtTheNextRead() =
        serverTest {
            val input = HeadLimitedInput(ByteReadChannel("abcdefgh".encodeToByteArray()), maxHeadBytes = 1024)
            headInputMovedForTest = { it.cancel(null) }
            assertTrue(input.awaitContent(2))
            headInputMovedForTest = null
            assertEquals("ab", input.readBuffer.readString(2))
            assertFalse(input.awaitContent(1), "the rest was dropped by the next read, and the source has ended")
        }
}
