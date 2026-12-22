// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds

/**
 * `Http3Endpoint.shutdown`: RFC 9114 section 5.2, "Servers SHOULD send a GOAWAY frame when the closing of a connection is
 * known in advance". The grace is an hour in these tests: a shutdown that returns ended by itself, not at its deadline.
 */
@OptIn(ExperimentalKuicksilverApi::class)
class Http3EndpointShutdownTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun endpoints(block: suspend CoroutineScope.(server: Http3Endpoint, client: Http3Endpoint) -> Unit): Unit =
        runBlocking {
            withTimeout(30.seconds) { withHttp3Endpoints { server, client -> coroutineScope { block(server, client) } } }
        }

    private suspend fun assertRefused(client: Http3Connection) {
        val e = assertFailsWith<Http3Exception.RequestNotProcessed> { client.request(http3Request("GET", "server.test", "/late")) }
        assertTrue(e.neverSent)
    }

    /** The client learns of it at once, sends nothing more, and gets the answer that was on its way; then the endpoint is closed. */
    @Test fun negative_aShutdownTellsTheClientAndFinishesItsRequest() =
        endpoints { server, client ->
            val accepted = async { server.accept() }
            val c = client.connect(server.localAddress, H3Fixtures.client())
            val s = accepted.await()
            val call = async { c.request(http3Request("GET", "server.test", "/")) }
            val req = s.acceptRequest()
            val shutdown = launch { server.shutdown(1.hours) }
            withTimeout(10.seconds) { c.goAwayReceived.filterNotNull().first() }
            assertRefused(c)
            req.respond(204).finish()
            assertEquals(204, call.await().status)
            withTimeout(10.seconds) { shutdown.join() }
            assertEquals(Http3ErrorCode.NO_ERROR, assertIs<Http3Exception.Protocol>(c.closed.await()).h3Code)
        }

    /** A connection whose handshake was over before the shutdown and that is accepted during it gets its GOAWAY too. */
    @Test fun negative_aConnectionAcceptedDuringTheShutdownIsToldToo() =
        endpoints { server, client ->
            val c = client.connect(server.localAddress, H3Fixtures.client())
            val shutdown = launch(start = CoroutineStart.UNDISPATCHED) { server.shutdown(1.hours) }
            server.accept()
            withTimeout(10.seconds) { c.goAwayReceived.filterNotNull().first() }
            withTimeout(10.seconds) { shutdown.join() }
        }

    /** The application's own GOAWAY next to the shutdown, and a second shutdown, change nothing. */
    @Test fun aGoAwayOfItsOwnAndASecondShutdownAreHarmless() =
        endpoints { server, client ->
            val accepted = async { server.accept() }
            val c = client.connect(server.localAddress, H3Fixtures.client())
            val s = accepted.await()
            val own = launch { s.goAway() }
            launch { server.shutdown(1.hours) }
            val second = launch { server.shutdown(1.hours) }
            own.join()
            withTimeout(10.seconds) { second.join() }
            assertIs<Http3Exception.Protocol>(c.closed.await())
        }

    /** A caller that gives up waiting has shut the endpoint down all the same: its connections were told. */
    @Test fun negative_aShutdownWhoseCallerIsCancelledStillTellsTheClients() =
        endpoints { server, client ->
            val accepted = async { server.accept() }
            val c = client.connect(server.localAddress, H3Fixtures.client())
            accepted.await()
            launch(start = CoroutineStart.UNDISPATCHED) { server.shutdown(1.hours) }.cancelAndJoin()
            withTimeout(10.seconds) { c.goAwayReceived.filterNotNull().first() }
        }

    /** A client's endpoint: its connections issue no more requests, and the running one still ends. */
    @Test fun negative_aClientsShutdownStopsNewRequestsAndFinishesTheRunningOne() =
        endpoints { server, client ->
            val accepted = async { server.accept() }
            val c = client.connect(server.localAddress, H3Fixtures.client())
            val s = accepted.await()
            val call = async { c.request(http3Request("GET", "server.test", "/")) }
            val req = s.acceptRequest()
            val shutdown = launch { client.shutdown(1.hours) }
            withTimeout(10.seconds) { s.goAwayReceived.filterNotNull().first() }
            assertRefused(c)
            req.respond(204).finish()
            assertEquals(204, call.await().status)
            client.close() // ends the grace
            withTimeout(10.seconds) { shutdown.join() }
        }

    /** Ended connections are forgotten: an endpoint that serves for months does not collect them. */
    @Test fun negative_anEndedConnectionIsNotKept() =
        endpoints { server, client ->
            repeat(3) {
                val accepted = async { server.accept() }
                val c = client.connect(server.localAddress, H3Fixtures.client())
                val s = accepted.await()
                assertEquals(1 to 1, server.connectionsForTest to client.connectionsForTest)
                c.close(Http3ErrorCode.NO_ERROR, "")
                assertIs<Throwable>(s.closed.await())
                assertEquals(0 to 0, server.connectionsForTest to client.connectionsForTest)
            }
        }
}
