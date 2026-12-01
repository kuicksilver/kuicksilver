// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.ktor.utils.io.InternalAPI::class)

package io.kuicksilver.ktor.client.h3

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * [TouchedBody]'s cancel when the server stopped the request stream (STOP_SENDING) before a byte of the application's
 * channel was taken: found on Windows, where a 421's STOP_SENDING (H3_NO_ERROR) ended the request's head flush, and the
 * cancel it made ended the application's channel that the 421's repeat was to send (ClientCoalescingTest's streamed-body
 * cases failed with the stop). The cancel now waits for the call's end ([TouchedBody.settle]), and a channel kept for the
 * repeat by then is never cancelled by it.
 */
class TouchedBodyTest {
    private val stop = QuicException.StreamError.Stopped(4, 0x100, Initiator.Peer)

    @Test fun aStopBeforeAByteIsTakenLeavesTheChannelForTheRepeat() {
        val app = ByteChannel()
        val mark = TouchedBody.Mark()
        val body = TouchedBody(app, mark)
        body.cancel(stop)
        assertNull(app.closedCause, "the application's channel is not cancelled by the stop")
        assertTrue(mark.keep(), "the untouched channel is kept for the 421's repeat")
        body.settle()
        assertNull(app.closedCause, "kept: the repeat owns it, the call's end does not cancel it")
        runBlocking { app.writeStringUtf8("streamed") } // the application can still write it
    }

    @Test fun negative_aStopWithoutARepeatCancelsTheChannelAtTheCallsEnd() {
        val app = ByteChannel()
        val body = TouchedBody(app, TouchedBody.Mark())
        body.cancel(stop)
        assertNull(app.closedCause, "not before the call's end")
        body.settle()
        assertIs<QuicException.StreamError.Stopped>(app.closedCause, "${app.closedCause}")
        body.settle() // once
    }

    /**
     * A stop that comes after the body settled (the response's final head came, or the call ended, and the watch of the
     * call's end was disposed) is not put off: nothing would apply it later, and the application's writer would wait.
     */
    @Test fun negative_aStopAfterTheSettleCancelsAtOnce() {
        val app = ByteChannel()
        val body = TouchedBody(app, TouchedBody.Mark())
        body.settle()
        assertNull(app.closedCause, "nothing was put off")
        body.cancel(stop)
        assertIs<QuicException.StreamError.Stopped>(app.closedCause, "${app.closedCause}")
    }

    @Test fun negative_anotherCancelOrATakenByteCancelsAtOnce() {
        val app = ByteChannel()
        TouchedBody(app, TouchedBody.Mark()).cancel(IllegalStateException("the call failed"))
        assertEquals("the call failed", app.closedCause?.message, "any other cause ends the channel at once")
        val app2 = ByteChannel()
        val mark = TouchedBody.Mark()
        assertTrue(mark.take(), "a byte taken")
        TouchedBody(app2, mark).cancel(stop)
        assertIs<QuicException.StreamError.Stopped>(app2.closedCause, "a touched body is consumed: ended at once")
        val app3 = ByteChannel()
        TouchedBody(app3, TouchedBody.Mark()).cancel(QuicException.StreamError.Stopped(4, 0x100, Initiator.Local))
        assertTrue(app3.closedCause != null, "this side's own stop is no answer of the server")
    }
}
