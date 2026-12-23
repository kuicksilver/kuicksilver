// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.http3.runtime

import io.kuicksilver.http3.H3Fixtures
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.withHttp3Endpoints
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * `maxConnectionLifetime` of an HTTP/3 server endpoint: RFC 9114 section 5.2, "Servers SHOULD send a GOAWAY frame when the
 * closing of a connection is known in advance". The connection gets GOAWAY when its lifetime is over, so the requests in
 * flight finish and new ones go to another connection; the transport's own cut comes later
 * (`Http3ServerQuicConfigTest.theTransportsLifetimeLeavesTimeForTheGoAway`). In virtual time.
 */
class ConnectionLifetimeTest {
    private val scheduler = TestCoroutineScheduler()
    private val dispatcher = StandardTestDispatcher(scheduler)
    private val scope = CoroutineScope(SupervisorJob() + dispatcher)
    private lateinit var client: Http3Connection
    private lateinit var server: Http3Connection

    @BeforeTest fun setUp() {
        KslLoader.ensureLoaded()
        H3Session.dispatcherForTest = dispatcher
    }

    @AfterTest fun tearDown() {
        scope.cancel()
        scheduler.runCurrent() // the endpoints close
        H3Session.dispatcherForTest = null
    }

    private fun pass(time: Duration) {
        scheduler.advanceTimeBy(time)
        scheduler.runCurrent()
    }

    private fun connect(lifetime: Duration?) {
        val ready =
            scope.async {
                val up = CompletableDeferred<Unit>()
                launch {
                    withHttp3Endpoints(dispatcher, { maxConnectionLifetime = lifetime }) { s, c ->
                        val accepted = async { s.accept() }
                        client = c.connect(s.localAddress, H3Fixtures.client())
                        server = accepted.await()
                        up.complete(Unit)
                        awaitCancellation()
                    }
                }
                up.await()
            }
        scheduler.runCurrent()
        assertTrue(::server.isInitialized, "no connection without time passing: $ready")
    }

    private fun request(path: String) = scope.async { runCatching { client.request(http3Request("GET", "server.test", path)) } }

    @Test fun negative_aConnectionPastItsLifetimeFinishesItsRequests() {
        connect(10.minutes)
        val held = request("/held")
        scheduler.runCurrent()
        val atServer = scope.async { server.acceptRequest() }
        scheduler.runCurrent()
        pass(10.minutes - 1.seconds)
        assertNull(client.goAwayReceived.value, "GOAWAY before the lifetime is over")
        pass(5.seconds) // the lifetime, and the two frames of the GOAWAY round
        assertNotNull(client.goAwayReceived.value, "no GOAWAY at the end of the lifetime")
        // a new request is told to go elsewhere, safe to repeat; the one in flight finishes
        val late = request("/late")
        scheduler.runCurrent()
        assertIs<Http3Exception.RequestNotProcessed>(late.getCompleted().exceptionOrNull())
        assertFalse(held.isCompleted)
        pass(1.minutes)
        scope.launch { atServer.getCompleted().respond(200).finish() }
        scheduler.runCurrent()
        assertEquals(200, held.getCompleted().getOrThrow().status)
        pass(10.seconds)
        val end = assertIs<Http3Exception.Protocol>(server.closed.getCompleted())
        assertEquals(Http3ErrorCode.NO_ERROR, end.h3Code)
    }

    /** Without a lifetime (the default) a connection is not told to go. */
    @Test fun withoutALifetimeNoGoAwayIsSent() {
        connect(null)
        pass((60 * 24).minutes)
        assertNull(client.goAwayReceived.value)
        assertFalse(client.closed.isCompleted)
    }

    /** A connection that ended before its lifetime leaves nothing behind that waits for it. */
    @Test fun negative_aConnectionClosedEarlierIsNotWaitedFor() {
        connect(10.minutes)
        scope.launch { client.close() }
        scheduler.runCurrent()
        assertTrue(server.closed.isCompleted)
        val job = assertNotNull(server.session.scope.coroutineContext[Job])
        assertTrue(job.isCompleted, "its scope still holds a timer")
        pass(20.minutes)
    }
}
