// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteReadChannel
import io.kuicksilver.http3.frame.FrameHeaders
import io.kuicksilver.http3.frame.FrameType
import kotlinx.coroutines.runBlocking
import java.lang.management.ManagementFactory
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** What the request-stream frame reader allocates for a HEADERS frame, measured on the thread that reads it. */
class RequestFramesAllocationTest {
    /**
     * RFC 9114 section 10.5 (memory a peer can make us commit): a HEADERS frame that declares 16 MiB and brings five bytes
     * costs the reader its chunk and a buffer segment, with and without a hook that reads the QPACK prefix first.
     */
    @Test fun negative_aDeclaredLengthAllocatesNothing() {
        val declared = 16 * 1024 * 1024
        val header = ByteArray(16)
        val cut = header.copyOf(FrameHeaders.write(FrameType.HEADERS, declared.toLong(), header, 0)) + ByteArray(5)
        val mx = ManagementFactory.getThreadMXBean() as com.sun.management.ThreadMXBean
        for (prefixFirst in listOf(false, true)) {
            val hook: (suspend (Long) -> Unit)? = if (prefixFirst) ({ }) else null

            fun allocated(): Long =
                runBlocking {
                    val frames =
                        RequestFrames(
                            ByteReadChannel(cut),
                            isServerSide = true,
                            maxHeadersFrame = 2L * declared,
                            beforeFieldSection = hook,
                        )
                    val before = mx.currentThreadAllocatedBytes
                    assertFailsWith<IncompleteFrame> { frames.next() }
                    mx.currentThreadAllocatedBytes - before
                }
            allocated() // loads the classes
            val bytes = allocated()
            assertTrue(bytes in 1..MOST, "prefix read first $prefixFirst: $bytes bytes allocated for 5 that arrived")
        }
    }

    private companion object {
        /** Room for the reader's chunk (4 KiB), a buffer segment (8 KiB) and the exception with its stack trace. */
        const val MOST = 64L * 1024
    }
}
