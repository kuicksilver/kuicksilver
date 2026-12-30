// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3ResponseWriter
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.cancelOnAbandonment
import io.kuicksilver.http3.giveUp
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A response whose handler is cancelled between the hand-over of its FIN and the return of the close that made it: the
 * response went out whole, so it is complete (RFC 9114 section 4.1) and is not reset (section 4.1.1 has a server abort one
 * it abandons "after partial processing"). The packet with the FIN is lost, so a RESET_STREAM would take its place, and the
 * cancellation comes from the endpoint's loop as that packet leaves: the closing coroutine has yet to run again.
 */
class ResponseFinRaceTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** [finish] ends the response, whose content is written; [cancel] runs, with its job, as the FIN's packet leaves. */
    private fun cancelledAsTheFinLeaves(
        finish: suspend (Http3ResponseWriter) -> Unit,
        /** The server's stream ends right after the FIN: the client's side is not looked at. */
        ended: Boolean = false,
        cancel: CoroutineScope.(Http3ResponseWriter, Job, H3Session) -> Unit,
    ) = virtualTest {
        QuicPair.open().useScoped { q ->
            val (c, s) = q.connect()
            val server = Http3Connection.server(s)
            val raw = RawPeer(c)
            raw.openControl()
            val st = c.openBidi()
            st.output.writeFully(raw.headers(st.id, GET))
            st.output.flushAndClose()
            val r = server.acceptRequest() as ServerRequestImpl
            var abandoned: Throwable? = null
            r.cancelOnAbandonment { abandoned = it }
            val w = r.respond(200)
            w.output.writeFully(CONTENT)
            w.output.flush()
            var out: ByteWriteChannel? = null
            server.session.beforeResponseFinForTest = { out = it.output }
            server.session.atResponseContentEndForTest = { out = it.output }
            var lost = false
            var finishing: Job? = null
            q.net.drop = { from, _, _ ->
                val fin = !lost && from == q.server.localAddress && out?.isClosedForWrite == true
                if (fin) {
                    lost = true
                    if (ended) r.stream.reset(Http3ErrorCode.REQUEST_CANCELLED)
                    cancel(w, finishing!!, server.session)
                }
                fin
            }
            finishing = launch(start = CoroutineStart.LAZY) { finish(w) }
            finishing.start()
            finishing.join()
            // throws at a RESET_STREAM
            if (!ended) assertContentEquals(CONTENT, RawPeer.contentOf(st.input.readAllBytes()))
            assertTrue(lost, "the FIN's packet was not seen")
            assertTrue(r.respondedInFull, "a response that went out whole counts as complete")
            assertNull(abandoned, "the handler of a whole response was cancelled")
        }
    }

    @Test fun negative_aFinishWithTrailersCancelledAsItsFinLeavesIsComplete() =
        cancelledAsTheFinLeaves({ it.finish(Http3Headers.of("x-end" to "1")) }) { _, finishing, _ -> finishing.cancel() }

    /**
     * The stream ends (the client's STOP_SENDING, the connection) between the FIN and the cancelled close: the output has a cause
     * by the time the close looks, and the response went out whole all the same.
     */
    @Test fun negative_aStreamEndedRightAfterTheFinWasAnsweredInFull() =
        cancelledAsTheFinLeaves({ it.finish(Http3Headers.of("x-end" to "1")) }, ended = true) { _, finishing, _ -> finishing.cancel() }

    @Test fun negative_aFinishCancelledAsTheClosedOutputsFinLeavesIsComplete() =
        cancelledAsTheFinLeaves({
            it.output.flushAndClose()
            it.finish()
        }) { _, finishing, _ -> finishing.cancel() }

    @Test fun negative_aResponseGivenUpAsTheClosedOutputsFinLeavesIsComplete() =
        cancelledAsTheFinLeaves({ it.output.flushAndClose() }) { w, _, _ ->
            launch(start = CoroutineStart.UNDISPATCHED) { w.giveUp(CancellationException("the handler's write was cancelled")) }
        }

    /**
     * The client closes the connection as it has the response: the session's coroutines end with it, the one that sends what the
     * application wrote and closes the stream after it among them. The handler, which goes on, then ends its response in order.
     */
    @Test fun negative_aClosedOutputWhoseFinTheConnectionsEndFollowsIsComplete() = connectionEndsAsTheFinLeaves(streamEnds = false)

    /** The stream has a cause by then, which the end of the response does not fail with. */
    @Test fun negative_aClosedOutputWhoseFinBothEndsFollowIsComplete() = connectionEndsAsTheFinLeaves(streamEnds = true)

    private fun connectionEndsAsTheFinLeaves(streamEnds: Boolean) =
        cancelledAsTheFinLeaves({
            it.output.flushAndClose()
            (it as ResponseWriterImpl).pump.join()
            it.finish()
        }, ended = streamEnds) { _, _, session ->
            session.onTransportClosed(QuicException.ConnectionLost.ApplicationClosed(Http3ErrorCode.NO_ERROR, "", Initiator.Peer))
        }

    private companion object {
        val CONTENT = ByteArray(1000) { it.toByte() }
    }
}
