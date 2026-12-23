// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalCoroutinesApi::class)

package io.kuicksilver.http2.runtime

import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.frame.Frame
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * A request given up says whether it reached the server ([Http2Exception.notProcessed]): one whose HEADERS the writer had
 * not taken is dropped from the queue, so nothing of it goes out (RFC 9113 section 5.1), and it may go again elsewhere;
 * one whose HEADERS were taken may have been processed. The two are decided in the core's section, never apart.
 */
class H2CancelBeforeHeadTest {
    @Test fun negative_aRequestCancelledBeforeItsHeadWentOutWasNotProcessed() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer()
            val hold = CompletableDeferred<Unit>()
            client.rt.writerPassForTest = { hold.await() }
            val s = client.request(endStream = false)
            runCurrent()
            s.cancel()
            assertTrue(assertFailsWith<Http2Exception.StreamReset> { s.response() }.notProcessed)
            hold.complete(Unit)
            runCurrent()
            assertEquals(emptyList(), peer.frames.map { it.second }.filter { it is Frame.Headers && it.streamId == s.id })
            assertEquals(emptyList<Http2ErrorCode?>(), peer.resets(s.id))
            s.release()
            // the connection goes on
            val next = client.request()
            runCurrent()
            peer.write(peer.head(next.id, listOf(":status" to "200"), endStream = true))
            assertEquals(200, next.response().status)
            next.release()
        }

    @Test fun negative_aRequestCancelledAfterItsHeadWentOutMayHaveBeenProcessed() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer()
            val s = client.request(endStream = false)
            runCurrent()
            s.cancel()
            assertFalse(assertFailsWith<Http2Exception.StreamReset> { s.response() }.notProcessed)
            runCurrent()
            assertEquals(listOf<Http2ErrorCode?>(Http2ErrorCode.CANCEL), peer.resets(s.id))
            s.release()
        }
}
