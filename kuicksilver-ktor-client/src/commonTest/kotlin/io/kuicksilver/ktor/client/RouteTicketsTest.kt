// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.kuicksilver.http3.UdpProxyTemplate
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.SessionCache
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotSame
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** The tickets of proxied connections, per proxy route ([RouteTickets]): apart, bounded, and released with the engine. */
class RouteTicketsTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun route(proxy: String) = TicketRoute(proxy, null)

    @Test fun aRouteKeepsItsCache() =
        clientTest {
            val t = RouteTickets()
            val a = t.of(route("a"))
            assertNotSame(a, t.of(route("b")))
            assertSame(a, t.of(route("a")))
            t.close()
        }

    /** Equal credentials are one route whatever their instance: they take one place, and no other proxy's tickets go. */
    @Test fun negative_equalCredentialsTakeOnePlace() =
        clientTest {
            val t = RouteTickets()
            val other = t.of(route("other"))
            val first = t.of(ResolvedProxy.https("p.test", 443, ProxyCredentials("u", "pw")).ticketRoute)
            repeat(RouteTickets.MAX_ROUTES * 2) {
                assertSame(first, t.of(ResolvedProxy.https("p.test", 443, ProxyCredentials("u", "pw")).ticketRoute))
            }
            assertSame(other, t.of(route("other")))
            t.close()
        }

    /** What makes another route: the proxy's scheme, host, port, user or password, over TCP and for CONNECT-UDP alike. */
    @Test fun negative_anotherValueIsAnotherRoute() {
        fun udp(
            authority: String,
            credentials: ProxyCredentials? = null,
        ) = ConnectUdpProxy(UdpProxyTemplate.wellKnown(authority), credentials).ticketRoute

        fun user(password: String) = ProxyCredentials("u", password)
        val routes =
            listOf(
                ResolvedProxy.http("p.test", 443),
                ResolvedProxy.https("p.test", 443),
                ResolvedProxy.https("q.test", 443),
                ResolvedProxy.https("p.test", 444),
                ResolvedProxy.socks5("p.test", 443),
                ResolvedProxy.socks5("p.test", 443, remoteDns = false),
                ResolvedProxy.https("p.test", 443, user("secret-1")),
                ResolvedProxy.https("p.test", 443, user("secret-2")),
                ResolvedProxy.https("p.test", 443, ProxyCredentials("v", "secret-1")),
            ).map { it.ticketRoute } +
                listOf(udp("p.test"), udp("q.test"), udp("p.test", user("secret-1")), udp("p.test", user("secret-2")))
        assertEquals(routes.size, routes.toSet().size)
        assertEquals(udp("p.test", user("secret-1")), udp("p.test", user("secret-1")))
        assertFalse(routes.any { "secret" in it.toString() }, "a password in a route's text")
    }

    /** The routes used last are kept, and no more of them however many proxies a resolver names. */
    @Test fun negative_theRoutesKeptAreBounded() =
        clientTest {
            val t = RouteTickets()
            val a = t.of(route("a"))
            repeat(RouteTickets.MAX_ROUTES * 3) {
                t.of(route("r$it"))
                assertSame(a, t.of(route("a")), "the route in use was dropped")
            }
            assertNull(t.peekForTest(route("r0")))
            repeat(RouteTickets.MAX_ROUTES) { t.of(route("s$it")) }
            assertNull(t.peekForTest(route("a")), "the route used least recently")
            t.close()
        }

    /** A connection being set up as the engine closes gets a cache, and nothing of it is kept. */
    @Test fun negative_nothingIsKeptAfterTheClose() =
        clientTest {
            val t = RouteTickets()
            t.of(route("a"))
            t.close()
            t.of(route("a"))
            assertNull(t.peekForTest(route("a")))
            assertEquals(0, t.size())
            t.close() // again: nothing to do
        }

    /** One tunnelled request, whose ticket is then in the route's cache; [block] gets the client, its URL and that cache. */
    private suspend fun withATunnelledTicket(block: suspend (HttpClient, url: String, RouteTickets, SessionCache, ProxySeen) -> Unit) {
        oneRequestTlsOrigin { originPort, origin ->
            tlsProxy(originPort) { proxyPort, _ ->
                val proxy = ResolvedProxy.https("proxy.internal", proxyPort)
                testClient(engine = {
                    familyResolverForTest = { _, v6 -> if (v6) emptyList() else listOf(IpAddress.parse("127.0.0.1").toTcp()) }
                    proxies { resolver = ProxyResolver { proxy } }
                }).use { c ->
                    val url = "https://server.test:$originPort/"
                    assertEquals("ok", c.get(url).bodyAsText())
                    val h1 = (c.engine as KuicksilverEngine).h1
                    val cache = checkNotNull(h1.tunnelSessions.peekForTest(proxy.ticketRoute)) { "no cache of the route's own" }
                    assertTrue(cache.size() > 0, "no ticket kept")
                    assertEquals(cache.size(), h1.tunnelSessions.size())
                    assertEquals(0, h1.sessions.size(), "a tunnelled connection's ticket among the direct ones")
                    block(c, url, h1.tunnelSessions, cache, origin)
                }
            }
        }
    }

    /** The tickets of a dropped route are released, and its next connection makes a full handshake. */
    @Test fun negative_aDroppedRoutesTicketsAreReleased() =
        clientTest {
            withATunnelledTicket { c, url, tickets, cache, origin ->
                repeat(RouteTickets.MAX_ROUTES) { tickets.of(route("r$it")) }
                assertEquals(0, cache.size(), "tickets of a dropped route")
                assertEquals("ok", c.get(url).bodyAsText())
                assertEquals(listOf(false, false), origin.resumed())
            }
        }

    /** A setup whose call is cancelled while it waits to release the oldest route's tickets still releases them. */
    @Test fun negative_aCancelledSetupReleasesTheRouteItDrops() =
        clientTest {
            withATunnelledTicket { _, _, tickets, cache, _ ->
                repeat(RouteTickets.MAX_ROUTES - 1) { tickets.of(route("r$it")) }
                assertTrue(cache.size() > 0)
                val releasing = CompletableDeferred<Unit>()
                val goOn = CompletableDeferred<Unit>()
                tickets.releasingForTest = {
                    releasing.complete(Unit)
                    goOn.await()
                }
                coroutineScope {
                    val setup = launch { tickets.of(route("one more")) }
                    releasing.await()
                    setup.cancel()
                    val held = cache.size()
                    goOn.complete(Unit) // before the assertion: a failed one must not leave the setup waiting
                    assertTrue(held > 0, "released before the wait ended")
                }
                tickets.releasingForTest = null
                assertEquals(0, cache.size(), "tickets nothing releases any more")
            }
        }

    /** Closing the client releases them with the direct connections' (`engineCloseDropsItsSessions`). */
    @Test fun negative_closingTheEngineReleasesThem() =
        clientTest {
            withATunnelledTicket { c, _, tickets, cache, _ ->
                c.close()
                (c.engine as KuicksilverEngine).cleanup.join()
                assertEquals(0, cache.size())
                assertEquals(0, tickets.size())
            }
        }
}
