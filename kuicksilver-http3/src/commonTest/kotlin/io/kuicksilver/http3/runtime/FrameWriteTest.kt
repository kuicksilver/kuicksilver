// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.ktor.utils.io.InternalAPI::class)

package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteWriteChannel
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.testkit.virtualTest
import kotlinx.io.Buffer
import kotlinx.io.Sink
import kotlinx.io.readByteArray
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/** A frame goes to the stream's transport whole: every hand-over costs a turn on the connection's loop and may cost a packet. */
class FrameWriteTest {
    /** An output that hands over at every write, as the QUIC stream's does; [handed] is what each hand-over took. */
    private class HandsOverEveryWrite : ByteWriteChannel {
        val handed = ArrayList<ByteArray>()
        private val buffer = Buffer()
        override val autoFlush: Boolean get() = true
        override val isClosedForWrite: Boolean get() = false
        override val closedCause: Throwable? get() = null
        override val writeBuffer: Sink get() = buffer

        override suspend fun flush() {
            if (!buffer.exhausted()) handed += buffer.readByteArray()
        }

        override suspend fun flushAndClose() = flush()

        override fun cancel(cause: Throwable?) = Unit
    }

    /** RFC 9114 section 7.1: type, length, payload. */
    @Test fun aFrameIsHandedOverOnceWithItsHeader() =
        virtualTest {
            val out = HandsOverEveryWrite()
            out.writeFrame(FrameType.DATA, byteArrayOf(9, 1, 2, 3, 9), 1, 3)
            assertEquals(1, out.handed.size, "hand-overs of one frame")
            assertContentEquals(byteArrayOf(0, 3, 1, 2, 3), out.handed.single())
        }

    @Test fun aFrameWithoutPayloadIsHandedOver() =
        virtualTest {
            val out = HandsOverEveryWrite()
            out.writeFrame(FrameType.DATA, ByteArray(0))
            assertContentEquals(byteArrayOf(0, 0), out.handed.single())
        }
}
