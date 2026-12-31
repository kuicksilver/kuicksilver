// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.ktor.utils.io.InternalAPI::class)

package io.kuicksilver.ktor.server.h1

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.availableForRead
import io.kuicksilver.ktor.server.h2PrefaceAtOnce
import io.kuicksilver.ktor.server.startsWithH2Preface
import kotlinx.coroutines.runBlocking
import java.lang.management.ManagementFactory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Looking at a head that stays in the input leaves its segment to kotlinx-io's pool: a peek that stopped inside the segment
 * and was dropped kept a shared copy of it, and the pool never took the segment back (8 KiB allocated anew per request).
 */
class HeadSegmentReuseTest {
    private val head = "GET /a HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n".encodeToByteArray()

    /** Bytes one [round] allocates on this thread: the least of several batches, since other threads use the same pool. */
    private fun perRound(round: suspend () -> Unit): Long =
        runBlocking {
            val mx = ManagementFactory.getThreadMXBean() as com.sun.management.ThreadMXBean
            repeat(ROUNDS) { round() }
            (1..BATCHES).minOf {
                val before = mx.currentThreadAllocatedBytes
                repeat(ROUNDS) { round() }
                (mx.currentThreadAllocatedBytes - before) / ROUNDS
            }
        }

    @Test fun theHeadCheckReturnsTheSegment() {
        val bytes =
            perRound {
                val input = HeadLimitedInput(ByteReadChannel(head), maxHeadBytes = 65_536)
                input.startHead()
                input.checkRequestHead()
                assertEquals(head.size, input.availableForRead, "the head stays in the input")
                input.readBuffer.skip(head.size.toLong())
            }
        assertTrue(bytes < SEGMENT, "$bytes bytes allocated per checked head: its segment was not reused")
    }

    @Test fun thePrefaceCheckReturnsTheSegment() {
        val bytes =
            perRound {
                // differs from the preface at its third octet
                val input = ByteReadChannel("PRX / HTTP/1.1\r\nHost: example.com\r\n\r\n".encodeToByteArray())
                assertFalse(input.startsWithH2Preface())
                input.readBuffer.skip(input.availableForRead.toLong())
            }
        assertTrue(bytes < SEGMENT, "$bytes bytes allocated per checked preface: its segment was not reused")
    }

    @Test fun thePrefaceCheckAtOnceReturnsTheSegment() {
        val bytes =
            perRound {
                val input = ByteReadChannel("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\nthe first frame".encodeToByteArray())
                assertTrue(input.h2PrefaceAtOnce())
                input.readBuffer.skip(input.availableForRead.toLong())
            }
        assertTrue(bytes < SEGMENT, "$bytes bytes allocated per checked preface: its segment was not reused")
    }

    private companion object {
        /** The size of a kotlinx-io segment. */
        const val SEGMENT = 8_192L
        const val ROUNDS = 2_000
        const val BATCHES = 5
    }
}
