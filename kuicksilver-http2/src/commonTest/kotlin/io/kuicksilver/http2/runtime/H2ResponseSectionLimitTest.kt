// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.http2.runtime

import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.core.GET
import io.kuicksilver.http2.frame.Frame
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.H2
import io.kuicksilver.http2.frame.SettingId
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** A server's own head and trailers above the client's SETTINGS_MAX_HEADER_LIST_SIZE (RFC 9113 section 6.5.2). */
class H2ResponseSectionLimitTest {
    private val big = listOf("x-big" to "v".repeat(1_000))

    /**
     * Each is refused with the public failure, sends nothing and leaves the stream as it was: an interim head, the final one
     * and the trailers within the limit still go out, on the same HPACK state.
     */
    @Test fun negative_aSectionAboveTheClientsLimitIsRefusedAndTheStreamGoesOn() =
        runTest {
            val w = MemoryWire()
            val server = H2ServerConnection.start(w.toServer, w.toClient, Http2Settings.Default, backgroundScope, { w.close() }, nanos())
            val peer = HandWrittenPeer(w.toClient, w.toServer, clientPreface = false, nanos())
            peer.readIn(this)
            val limit = FrameEncoder.settings(intArrayOf(SettingId.MAX_HEADER_LIST_SIZE), longArrayOf(500))
            peer.write(H2.PREFACE, limit, FrameEncoder.settingsAck(), peer.head(1, GET, endStream = true))
            val s = server.requests.receive()
            runCurrent()

            fun sent() = peer.frames.map { it.second }.filter { it is Frame.Headers || it is Frame.RstStream }

            for (end in listOf(false, true)) assertFailsWith<Http2Exception.FieldSectionTooLarge> { s.respond(200, big, endStream = end) }
            assertFailsWith<Http2Exception.FieldSectionTooLarge> { s.respond(103, big) }
            runCurrent()
            assertEquals(emptyList(), sent())
            assertFalse(s.failed)
            s.respond(200, listOf("x-small" to "v"))
            val e = assertFailsWith<Http2Exception.FieldSectionTooLarge> { s.trailers(big) }
            assertFalse(e.notProcessed)
            runCurrent()
            assertEquals(1, sent().size)
            s.trailers(listOf("x-end" to "v"))
            runCurrent()
            val heads = sent().map { it as Frame.Headers }
            assertEquals(listOf(false, true), heads.map { it.endStream })
            assertTrue(heads.all { it.fragment.size < 100 })
        }
}
