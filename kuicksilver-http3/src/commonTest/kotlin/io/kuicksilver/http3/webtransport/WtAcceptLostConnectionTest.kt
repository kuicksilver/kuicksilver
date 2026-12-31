// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.http3.webtransport

import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.acceptWebTransport
import io.kuicksilver.http3.runtime.H3Session
import io.kuicksilver.http3.runtime.awaitCondition
import io.kuicksilver.http3.useScoped
import io.kuicksilver.http3.webTransport
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.LeakRegistry
import io.kuicksilver.testkit.beforeNextLook
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * A WebTransport accept abandoned after its 200 (its caller cancelled, as the engine cancels a handler whose connection is
 * gone) leaves no server session that no one ends and no CONNECT stream that no one ends: either no session was made and
 * the exchange is aborted (RFC 9114 section 4.1.1), or the one made is over ([WebTransportSession.closed] completes).
 */
class WtAcceptLostConnectionTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * The accept's caller is cancelled in that gap once its connection is gone: before, the session was made first, and its
     * registration, a dispatch the cancellation skipped, never ran, so nothing ended it.
     */
    @Test fun negative_anAcceptCancelledBeforeTheRegistrationLeavesNoSession() =
        virtualTest {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val mark = LeakRegistry.mark()
                val reached = CompletableDeferred<Unit>()
                val lost = CompletableDeferred<Unit>()
                // the hook cancels its own caller and returns: the accept then dispatches with a cancelled caller, as a
                // handler the engine cancelled once the connection was gone
                p.server.session.beforeWtSessionForTest = {
                    reached.complete(Unit)
                    lost.await()
                    currentCoroutineContext().cancel()
                }
                val accept = launch { p.server.acceptRequest().acceptWebTransport() }
                val client = p.client.webTransport(wtReq())
                withTimeout(10.seconds) { reached.await() }
                p.client.session.quic
                    .close(0x100, "gone")
                lost.complete(Unit)
                accept.join()
                assertTrue(accept.isCancelled, "the accept was not cancelled")
                withTimeout(10.seconds) { client.closed.await() }
                assertNoSessionLeft(mark)
            }
        }

    /**
     * The accept goes on once the connection is gone: the session it makes and returns is over, with no one left to end
     * it otherwise (the connection's scope, where its end would run, is over by then).
     */
    @Test fun negative_aSessionMadeAfterTheConnectionIsGoneIsOver() =
        virtualTest {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val mark = LeakRegistry.mark()
                val reached = CompletableDeferred<Unit>()
                val release = CompletableDeferred<Unit>()
                p.server.session.beforeWtSessionForTest = {
                    reached.complete(Unit)
                    release.await()
                }
                val accept = async { runCatching { p.server.acceptRequest().acceptWebTransport() } }
                val client = p.client.webTransport(wtReq())
                withTimeout(10.seconds) { reached.await() }
                p.client.session.quic
                    .close(0x100, "gone")
                withTimeout(10.seconds) { client.closed.await() }
                // the connection's scope over too: the session's end launched into it then never runs
                withTimeout(10.seconds) {
                    p.server.session.job
                        .join()
                }
                release.complete(Unit)
                val server = assertNotNull(withTimeout(10.seconds) { accept.await() }.getOrNull(), "the accept failed")
                val info = withTimeoutOrNull(10.seconds) { server.closed.await() }
                assertTrue(info != null, "the session made after its connection was gone never ended")
                assertNoSessionLeft(mark)
            }
        }

    /**
     * On a live connection, an accept cancelled before its session is made aborts the exchange with H3_REQUEST_CANCELLED
     * (RFC 9114 section 4.1.1): the client's session ends, the connection stays. Before, nothing ended the answered
     * CONNECT stream, and the client kept a session the server did not have.
     */
    @Test fun negative_anAcceptCancelledOnALiveConnectionAbortsItsExchange() =
        virtualTest {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val mark = LeakRegistry.mark()
                val go = CompletableDeferred<Unit>()
                p.server.session.beforeWtSessionForTest = {
                    go.await()
                    currentCoroutineContext().cancel()
                }
                val accept = launch { p.server.acceptRequest().acceptWebTransport() }
                val client = p.client.webTransport(wtReq())
                go.complete(Unit)
                accept.join()
                assertTrue(accept.isCancelled, "the accept was not cancelled")
                val info = assertNotNull(withTimeoutOrNull(10.seconds) { client.closed.await() }, "the client's session never ended")
                assertTrue(info.cause != null, "the exchange was not aborted")
                assertFalse(p.client.session.quic.closed.isCompleted, "the connection ended")
                assertNoSessionLeft(mark)
            }
        }

    /**
     * On a live connection, an accept cancelled as its 200 goes out (the answer's own dispatch, which throws on return)
     * aborts the exchange as well: the client, which has the 200, has its session end.
     */
    @Test fun negative_anAcceptCancelledAsItsAnswerGoesOutAbortsItsExchange() =
        virtualTest {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val mark = LeakRegistry.mark()
                val accept = launch { p.server.acceptRequest().acceptWebTransport() }
                p.server.session.afterResponseHeadersForTest = { accept.cancel() }
                val client = runCatching { p.client.webTransport(wtReq()) }.getOrNull()
                accept.join()
                assertTrue(accept.isCancelled, "the accept was not cancelled")
                if (client != null) {
                    val info = withTimeoutOrNull(10.seconds) { client.closed.await() }
                    assertTrue(info?.cause != null, "the client's session was not aborted: $info")
                }
                assertFalse(p.client.session.quic.closed.isCompleted, "the connection ended")
                awaitCondition("the exchange ending on the server", 10.seconds) { pending(p.server.session) == 0 }
                assertNoSessionLeft(mark)
            }
        }

    /**
     * On a live connection, an accept cancelled while its session is made and started (withContext throws on return) closes
     * that session as the application would (code 0): before, a started session sat on a CONNECT stream no handler owned.
     */
    @Test fun negative_anAcceptCancelledAsItsSessionStartsClosesIt() =
        virtualTest {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val mark = LeakRegistry.mark()
                val accept = launch { p.server.acceptRequest().acceptWebTransport() }
                p.server.session.afterWtSessionForTest = { accept.cancel() }
                val client = p.client.webTransport(wtReq())
                accept.join()
                assertTrue(accept.isCancelled, "the accept was not cancelled")
                val info = assertNotNull(withTimeoutOrNull(10.seconds) { client.closed.await() }, "the client's session never ended")
                assertEquals(0L, info.code, "the session was not closed as the application would close it")
                assertEquals(null, info.cause, "the session was reset, not closed as the application would close it")
                assertFalse(p.client.session.quic.closed.isCompleted, "the connection ended")
                assertNoSessionLeft(mark)
            }
        }

    private suspend fun pending(s: H3Session): Int = withContext(s.dispatcher) { s.activeServerRequests.size }

    private suspend fun assertNoSessionLeft(mark: Long) {
        val left =
            withTimeoutOrNull(10.seconds) {
                while (LeakRegistry.openSince(mark).any { it.kind == "h3.webTransport" }) beforeNextLook()
            }
        assertEquals(
            emptyList(),
            if (left == null) LeakRegistry.openSince(mark).filter { it.kind == "h3.webTransport" }.map { it.id } else emptyList(),
            "WebTransport sessions still open 10 s after the accept was abandoned",
        )
    }
}
