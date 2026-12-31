// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteReadChannel
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.frame.VarInt
import io.kuicksilver.testkit.beforeNextLook
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration.Companion.milliseconds

/**
 * A HEADERS section (a response head, a request's trailers) read whole as `maxHeaderBlockTime` fires is the section:
 * the timeout lands after the read returned and before the deadline's scope completed, and the stream
 * must not fail with H3_REQUEST_CANCELLED for a frame that arrived.
 */
class SectionDeadlineRaceTest {
    @Test fun negative_aSectionReadAsItsDeadlineFiresIsTheSection() =
        virtualTest {
            val payload = byteArrayOf(0, 0, 0x51)
            var reached = false
            val frames =
                RequestFrames(
                    ByteReadChannel(VarInt.encode(FrameType.HEADERS) + VarInt.encode(payload.size.toLong()) + payload),
                    isServerSide = true,
                    maxHeadersFrame = 1024,
                    sectionDeadline = 100.milliseconds,
                    streamId = 0,
                    afterSectionForTest = { job ->
                        // the block completes through a resumption, as the read of a section on the wire does
                        withContext(NonCancellable) { while (!job.isCancelled) beforeNextLook() } // the deadline fires
                        reached = true
                    },
                )
            val headers = assertIs<RequestFrame.Headers>(frames.next(), "the section read as the deadline fired")
            assertTrue(reached, "the deadline fired before the section was handed over")
            assertEquals(100.milliseconds, elapsed)
            assertContentEquals(payload, headers.block)
        }
}
