// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.ktor.client.h3.PATH_HISTORY_MILLIS
import io.kuicksilver.ktor.client.h3.QuicPath
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.ktor.server.KuicksilverApplicationEngine
import io.kuicksilver.ktor.server.webTransport
import io.kuicksilver.quic.ConnectionInfo
import io.kuicksilver.quic.ConnectionListener
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.ipLiteral
import io.kuicksilver.tls.ServerTlsOverride
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/** 0-RTT and the address race (RFC 8305) of a name whose first address never answers QUIC, as on a host without IPv6. */
class ClientEarlyDataAddressTest {
    private val loopback6 = TcpAddress(ByteArray(16).also { it[15] = 1 }, 0)
    private val loopback4 = TcpAddress(byteArrayOf(127, 0, 0, 1), 0)

    /** The [address] at [url]'s port as the client knows it: every destination is its own source here. */
    private fun path(
        address: TcpAddress,
        url: String,
    ) = QuicPath(address.withPort(url.substringAfterLast(':').removeSuffix("/").toInt()), address)

    private val HttpClient.pool get() = (engine as KuicksilverEngine).h3

    /** Waits for what another coroutine is about to do; the test's own bound ends it. */
    private suspend fun until(done: () -> Boolean) = withContext(Dispatchers.Default) { while (!done()) yield() }

    /**
     * A server on 127.0.0.1 and a socket that swallows everything on ::1 at the same port, [names] that have both addresses,
     * and an `H3Only` client with 0-RTT whose first connection to each got a ticket and is closed. [block] gets the first
     * name's URL, and in `tried` every address a connection attempt went to, in order. [ios]: the client's sockets.
     */
    private fun resumedBehindASilentAddress(
        source: (TcpAddress) -> TcpAddress? = { it },
        names: List<String> = listOf("server.test"),
        ios: FaultyIos = FaultyIos(),
        timeout: Duration = 5.seconds,
        ipv4Answers: MutableStateFlow<Boolean> = MutableStateFlow(true),
        server: KuicksilverApplicationEngine.Configuration.() -> Unit = {},
        engine: KuicksilverEngineConfig.() -> Unit = {},
        block: suspend (HttpClient, String, tried: MutableList<String>) -> Unit,
    ) = h3Test {
        if (!ipv6LoopbackAvailable()) return@h3Test skipTest("no IPv6 loopback")
        val configure: KuicksilverApplicationEngine.Configuration.() -> Unit = {
            http3 { earlyData { enabled = true } }
            server()
        }
        val (running, silent, port) =
            bindOnSamePort(
                { p ->
                    testServer(
                        port = p,
                        configure = configure,
                        tls = { tls { sniSelector = { ServerTlsOverride(ClientFixtures.identity()) } } },
                    ) {
                        routing {
                            get("/") { call.respondText("ok") }
                            webTransport("/wt") { awaitCancellation() }
                        }
                    }.let { (s, bound) -> s to bound }
                },
                { it.stop(100, 500) },
                { p -> DatagramIo.open(InetSocketAddress("::1", p)).let { it to it.localAddress.port } },
                { it.close() },
            )
        val tried = ArrayList<String>()
        try {
            testClient(Http3Discovery.H3Only, engine = {
                connectTimeout = timeout
                http3 {
                    earlyData { enabled = true }
                    endpointIoForTest = { local -> ios.open(local) }
                }
                familyResolverForTest = { _, v6 ->
                    if (!v6) ipv4Answers.first { it }
                    listOf(if (v6) loopback6 else loopback4)
                }
                sourceForTest = source
                engine()
            }).use { c ->
                c.pool.endpointChosenForTest = { remote, _ -> tried += remote.ipLiteral() }
                for (name in names) {
                    repeat(2) { assertEquals("ok", c.get("https://$name:$port/").bodyAsText()) } // the ticket arrives meanwhile
                }
                // ::1 raced once, then known to be silent; without a source it goes first or last, as the answers come
                if (source(loopback6) == null) tried.removeAll { it == "::1" } else assertEquals("::1", tried.removeAt(0))
                assertEquals(names.map { "127.0.0.1" }, tried)
                assertEquals(names.size, c.pool.ticketsForTest(), "tickets to resume with")
                c.pool.dropConnectionsForTest().forEach { it.close() }
                tried.clear()
                block(c, "https://${names.first()}:$port/", tried)
            }
        } finally {
            silent.close()
            running.stop(100, 500)
        }
    }

    /**
     * One request on a new connection, whose path carries nothing until the pool has the connection: only one handed out
     * before its handshake gets there.
     */
    private suspend fun getEarly(
        c: HttpClient,
        url: String,
        ios: FaultyIos,
    ) = coroutineScope {
        val handedOut = CompletableDeferred<Unit>()
        c.pool.attemptConnectedForTest = { handedOut.complete(Unit) }
        ios.cut()
        val response = async { c.get(url) }
        handedOut.await()
        ios.heal()
        val r = response.await()
        assertEquals(HttpProtocolVersion.HTTP_3_0, r.version)
        assertEquals("ok", r.bodyAsText())
        val conn = c.pool.connectionsForTest().single()
        conn.quic.awaitHandshake()
        assertEquals(true, conn.quic.earlyDataAccepted, "resumed with 0-RTT")
    }

    /** The resumed connection goes to the address the first one completed its handshake with, and its request goes early. */
    @Test fun aResumedConnectionGoesToTheAddressThatAnswered() {
        val ios = FaultyIos()
        resumedBehindASilentAddress(ios = ios) { c, url, tried ->
            getEarly(c, url, ios)
            assertEquals(listOf("127.0.0.1"), tried)
        }
    }

    /** Repeated reconnects keep going to the address that answers, early each time. */
    @Test fun everyReconnectGoesEarly() {
        val ios = FaultyIos()
        resumedBehindASilentAddress(ios = ios) { c, url, tried ->
            repeat(3) {
                getEarly(c, url, ios)
                assertEquals("ok", c.get(url).bodyAsText()) // the next ticket arrives meanwhile
                c.pool.dropConnectionsForTest().forEach { it.close() }
            }
            assertEquals(List(3) { "127.0.0.1" }, tried)
        }
    }

    /** The next request raced both addresses and got its answer on a connection whose handshake had completed. */
    private suspend fun racesAgain(
        c: HttpClient,
        url: String,
        tried: MutableList<String>,
    ) {
        assertEquals("ok", c.get(url).bodyAsText())
        assertEquals(listOf("::1", "127.0.0.1"), tried)
        assertTrue(
            c.pool
                .connectionsForTest()
                .single()
                .quic.isHandshakeComplete,
            "handed out before its handshake",
        )
    }

    /**
     * The IPv6 answer comes first and its attempt starts before the IPv4 answer is there: the ticket waits for the address
     * the server's last handshake completed with. [source6]: the source the system has for the IPv6 address.
     */
    private fun ipv6StartsBeforeTheIpv4Answer(source6: TcpAddress?) {
        val answer4 = MutableStateFlow(true)
        resumedBehindASilentAddress(source = { if (it.isIpv6) source6 else it }, ipv4Answers = answer4) { c, url, tried ->
            if (source6 != null) { // else nothing is known of ::1 as it is
                c.pool.clearResumptionBackoff(null)
                c.pool.reachabilityForTest.answered(path(loopback4, url), "server.test")
            }
            answer4.value = false
            c.pool.endpointChosenForTest = { remote, _ ->
                tried += remote.ipLiteral()
                answer4.value = true
            }
            assertEquals("ok", c.get(url).bodyAsText())
            assertEquals(listOf("::1", "127.0.0.1"), tried)
            val conn = c.pool.connectionsForTest().single()
            conn.quic.awaitHandshake()
            assertEquals(true, conn.quic.earlyDataAccepted, "resumed with 0-RTT")
        }
    }

    @Test fun negative_aNewAddressLeavesTheTicketWhileTheOtherFamilyIsAwaited() = ipv6StartsBeforeTheIpv4Answer(source6 = loopback6)

    /** As on a host without IPv6, where nothing is ever known of such an address. */
    @Test fun negative_anAddressWithoutASourceLeavesTheTicketToTheOneThatAnswered() = ipv6StartsBeforeTheIpv4Answer(source6 = null)

    /**
     * What was learned on one network says nothing about the next (RFC 8305 section 4, MUST NOT): the addresses race again,
     * and the resumed connection to the first one, which never answers, holds no request although it could send 0-RTT.
     */
    @Test fun negative_aNewNetworkTrustsNoAddressBeforeItAnswered() =
        resumedBehindASilentAddress { c, url, tried ->
            c.pool.clearResumptionBackoff(null) // what the engine calls on a network change
            racesAgain(c, url, tried)
        }

    /** The same for a setup that began before the change. */
    @Test fun negative_aSetupBegunBeforeANetworkChangeTrustsNoAddress() =
        resumedBehindASilentAddress { c, url, tried ->
            c.pool.reachabilityForTest.answered(path(loopback6, url))
            c.pool.beforeSetupForTest = { c.pool.clearResumptionBackoff(null) }
            racesAgain(c, url, tried)
        }

    /** The same when the engine is told of no network: the system sends from another address, so through another interface. */
    @Test fun negative_anotherSourceAddressTrustsNoAddressBeforeItAnswered() {
        val otherInterface = listOf(TcpAddress(ByteArray(16).also { it[15] = 2 }, 0), TcpAddress(byteArrayOf(127, 0, 0, 9), 0))
        var moved = false
        resumedBehindASilentAddress(source = { d -> if (moved) otherInterface.first { it.isIpv6 == d.isIpv6 } else d }) { c, url, tried ->
            moved = true
            racesAgain(c, url, tried)
        }
    }

    /**
     * An address that answered and then went silent costs the requests of one setup: its 0-RTT connection fails at the
     * connect timeout, and the next setup, of another origin with a ticket of its own, races the addresses again instead of
     * trusting it, also before the coroutine that watches the failed handshake ran.
     */
    @Test fun negative_anAddressThatStoppedAnsweringIsRacedAgain() =
        resumedBehindASilentAddress(names = listOf("a.wild.test", "b.wild.test"), timeout = 2.seconds) { c, url, tried ->
            c.pool.reachabilityForTest.answered(path(loopback6, url))
            val watcher = CompletableDeferred<Unit>()
            c.pool.earlyHandshakeOverForTest = { watcher.await() }
            assertFails { c.get(url) }
            assertEquals(listOf("::1"), tried, "the address that answered goes early, alone")
            tried.clear()
            assertEquals("ok", c.get(url.replace("a.wild", "b.wild")).bodyAsText())
            assertEquals(listOf("::1", "127.0.0.1"), tried)
            watcher.complete(Unit)
        }

    /** What is known of the address does not keep the failed connection. */
    @Test fun aFailedEarlyConnectionIsForgotten() =
        resumedBehindASilentAddress(timeout = 1.seconds) { c, url, _ ->
            val r = c.pool.reachabilityForTest
            val v6 = path(loopback6, url)
            r.answered(v6)
            val watcher = CompletableDeferred<Unit>()
            c.pool.earlyHandshakeOverForTest = { watcher.await() }
            assertFails { c.get(url) }
            assertEquals(1, r.earlyForTest(v6))
            assertFalse(r.answers(v6))
            watcher.complete(Unit)
            until { r.earlyForTest(v6) == 0 }
            assertFalse(r.answers(v6))
        }

    /**
     * An address that stayed silent while the race was won by one that had not answered either is not known to be
     * unreachable: with the whole network down, every address is silent.
     */
    @Test fun negative_anOutageMakesNoAddressSilent() {
        val ios = FaultyIos()
        resumedBehindASilentAddress(ios = ios, timeout = 1.seconds) { c, url, tried ->
            c.pool.clearResumptionBackoff(null)
            c.pool.reachabilityForTest.answered(path(loopback4, url))
            ios.cut()
            assertFails { c.get(url) }
            assertEquals(listOf("::1", "127.0.0.1"), tried)
            assertFalse(c.pool.reachabilityForTest.silent(path(loopback6, url)))
            ios.heal()
            tried.clear()
            racesAgain(c, url, tried)
        }
    }

    /** Once the connection that won early completes its handshake, the address that stayed silent before it is noted. */
    @Test fun aSilentAddressIsNotedWhenTheEarlyWinnerAnswers() =
        resumedBehindASilentAddress { c, url, tried ->
            c.pool.clearResumptionBackoff(null)
            c.pool.reachabilityForTest.answered(path(loopback4, url))
            assertEquals("ok", c.get(url).bodyAsText())
            assertEquals(listOf("::1", "127.0.0.1"), tried)
            until { c.pool.reachabilityForTest.silent(path(loopback6, url)) }
        }

    /** The race was over before the address had a connection attempt delay to answer in: that says nothing about it. */
    @Test fun negative_anAddressCutShortIsNotSilent() {
        val ipv6Answers = MutableStateFlow(true)
        val opened = MutableStateFlow(0)
        resumedBehindASilentAddress(engine = {
            network { happyEyeballsDelay = 1.seconds }
            observability {
                connectionListener =
                    object : ConnectionListener {
                        override fun onOpened(connection: ConnectionInfo) = opened.update { it + 1 }
                    }
            }
            familyResolverForTest = { _, v6 ->
                if (v6) ipv6Answers.first { it }
                listOf(if (v6) loopback6 else loopback4)
            }
        }) { c, url, tried ->
            c.pool.clearResumptionBackoff(null)
            ipv6Answers.value = false
            val before = opened.value
            c.pool.endpointChosenForTest = { remote, _ ->
                tried += remote.ipLiteral()
                ipv6Answers.value = true
            }
            // 127.0.0.1 wins as soon as ::1 has sent its first packets
            c.pool.attemptConnectedForTest = { opened.first { it == before + 2 } }
            assertEquals("ok", c.get(url).bodyAsText())
            assertEquals(listOf("127.0.0.1", "::1"), tried)
            assertFalse(c.pool.reachabilityForTest.silent(path(loopback6, url)))
        }
    }

    /** An attempt that ended itself without an answer, before the next one was due, counts as silent too. */
    @Test fun anAddressWhoseHandshakeTimedOutIsNoted() =
        resumedBehindASilentAddress(engine = {
            network { happyEyeballsDelay = 2.seconds }
            quicHandshakeTimeoutForTest = 1.seconds
        }) { c, url, _ ->
            assertTrue(c.pool.reachabilityForTest.silent(path(loopback6, url)))
        }

    /** A further WebTransport connection of an origin goes by the same knowledge as its first one. */
    @Test fun aFurtherWebTransportConnectionPassesTheSilentAddress() =
        resumedBehindASilentAddress(server = {
            http3 {
                webTransport {
                    enabled = true
                    maxSessionsPerConnection = 1
                }
            }
        }) { c, url, tried ->
            val sessions = List(2) { c.webTransport("${url}wt") }
            assertEquals(listOf("127.0.0.1", "127.0.0.1"), tried)
            sessions.forEach { it.close() }
        }

    /** A call cancelled while its resumed attempt waits for the silent address's handshake closes that connection. */
    @Test fun negative_aCallCancelledDuringTheRaceLeavesNoConnection() =
        resumedBehindASilentAddress { c, url, tried ->
            c.pool.clearResumptionBackoff(null)
            val waits = CompletableDeferred<Unit>()
            c.pool.raceAwaitsHandshakeForTest = { waits.complete(Unit) }
            val endpoint = CompletableDeferred<Http3Endpoint>()
            c.pool.endpointChosenForTest = { remote, ep ->
                tried += remote.ipLiteral()
                endpoint.complete(ep)
            }
            coroutineScope {
                val call = launch { c.get(url) }
                waits.await()
                val ep = endpoint.await()
                val before = ep.stats.handshakesFailedOther
                call.cancelAndJoin()
                until { ep.stats.handshakesFailedOther > before }
            }
            assertEquals(listOf("::1"), tried)
            assertEquals(emptyList(), c.pool.connectionsForTest())
            assertEquals("ok", c.get(url).bodyAsText()) // the next call sets up its own
        }

    /**
     * A server on 127.0.0.1 whose name got a second IPv4 address in front, 127.0.0.2, where nothing answers, after the
     * client's first connection got a ticket and closed.
     */
    private fun resumedWithANewAddressInFront(
        source: (TcpAddress) -> TcpAddress? = { it },
        offered: List<TcpAddress> = listOf(TcpAddress(byteArrayOf(127, 0, 0, 2), 0), loopback4),
        history: (() -> Long)? = null,
        block: suspend (HttpClient, String, tried: MutableList<String>) -> Unit,
    ) = h3Test {
        val (server, port) =
            testServer(configure = { http3 { earlyData { enabled = true } } }) { routing { get("/") { call.respondText("ok") } } }
        val tried = ArrayList<String>()
        var answer = listOf(loopback4)
        try {
            testClient(Http3Discovery.H3Only, engine = {
                connectTimeout = 5.seconds
                http3 { earlyData { enabled = true } }
                familyResolverForTest = { _, v6 -> if (v6) emptyList() else answer }
                sourceForTest = source
                historyMillisForTest = history
            }).use { c ->
                val pool = c.pool
                pool.endpointChosenForTest = { remote, _ -> tried += remote.ipLiteral() }
                val url = "https://server.test:$port/"
                repeat(2) { assertEquals("ok", c.get(url).bodyAsText()) } // the ticket arrives meanwhile
                assertTrue(pool.ticketsForTest() > 0, "no ticket to resume with")
                pool.dropConnectionsForTest().forEach { it.close() }
                tried.clear()
                answer = offered
                block(c, url, tried)
            }
        } finally {
            server.stop(100, 500)
        }
    }

    /** A name that moved: its last address is no longer offered, so the new one resumes, and waits for its handshake. */
    @Test fun aNameThatMovedResumesAtItsNewAddress() =
        resumedWithANewAddressInFront(offered = listOf(loopback4)) { c, url, _ ->
            c.pool.clearResumptionBackoff(null) // 127.0.0.1 is a new address again
            c.pool.reachabilityForTest.answered(path(TcpAddress(byteArrayOf(127, 0, 0, 9), 0), url), "server.test")
            val attempts = ArrayList<String>()
            c.pool.resumptionForTest = { remote, resume, early -> attempts += "${remote.ipLiteral()} resume=$resume early=$early" }
            assertEquals("ok", c.get(url).bodyAsText())
            assertEquals(listOf("127.0.0.1 resume=true early=false"), attempts)
        }

    /**
     * RFC 8305 section 4: the history "SHOULD be flushed whenever a device changes the network to which it is attached".
     * This engine is told of no network, so what it knows of an address lasts an hour: after it the address wins with a
     * completed handshake only, and that handshake starts the next hour.
     */
    @Test fun negative_anAddressIsTrustedForAnHourAfterItsHandshake() {
        var now = 0L
        resumedWithANewAddressInFront(offered = listOf(loopback4), history = { now }) { c, url, _ ->
            val attempts = ArrayList<String>()
            c.pool.resumptionForTest = { _, resume, early -> attempts += "resume=$resume early=$early" }
            val known = c.pool.reachabilityForTest
            val here = path(loopback4, url)
            for (passed in listOf(PATH_HISTORY_MILLIS - 1, PATH_HISTORY_MILLIS, 1L)) {
                now += passed
                c.pool.dropConnectionsForTest().forEach { it.close() }
                assertEquals("ok", c.get(url).bodyAsText())
                // told once the handshake of a connection handed out early is over
                until { known.answers(here) && known.earlyForTest(here) == 0 }
            }
            assertEquals(listOf(true, false, true), attempts.map { it.endsWith("early=true") }, "$attempts")
        }
    }

    /** RFC 8305 section 4: "prefers used addresses over unused ones". */
    @Test fun aUsedAddressGoesBeforeANewOne() =
        resumedWithANewAddressInFront { c, url, tried ->
            assertEquals("ok", c.get(url).bodyAsText())
            assertEquals(listOf("127.0.0.1"), tried)
            val conn = c.pool.connectionsForTest().single()
            conn.quic.awaitHandshake()
            assertEquals(true, conn.quic.earlyDataAccepted, "resumed with 0-RTT")
        }

    /** Where an earlier rule puts the new address first, its attempt leaves the only ticket to the one that answered. */
    @Test fun negative_anAddressThatNeverAnsweredDoesNotTakeTheTicket() =
        // RFC 6724 section 6, Rule 2: the source for 127.0.0.1 has another scope, the one for 127.0.0.2 the same
        resumedWithANewAddressInFront(source = { d ->
            if (d.bytes.last().toInt() == 1) TcpAddress(byteArrayOf(10, 0, 0, 1), 0) else d
        }) { c, url, tried ->
            assertEquals("ok", c.get(url).bodyAsText())
            assertEquals(listOf("127.0.0.2", "127.0.0.1"), tried)
            val conn = c.pool.connectionsForTest().single()
            conn.quic.awaitHandshake()
            assertEquals(true, conn.quic.earlyDataAccepted, "resumed with 0-RTT")
        }
}
