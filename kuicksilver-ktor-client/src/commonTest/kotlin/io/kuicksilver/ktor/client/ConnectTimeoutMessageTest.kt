// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.network.sockets.ConnectTimeoutException
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocket
import io.ktor.client.request.get
import io.ktor.network.selector.SelectorManager
import io.kuicksilver.native.KslLoader
import io.kuicksilver.testkit.SteppedTestScope
import io.kuicksilver.testkit.steppedTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.channels.Channel
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * A `ConnectTimeoutException` names the connect timeout that fired, also when it is the engine's own `connectTimeout`
 * and Ktor's `HttpTimeout` is not installed: Ktor's `ConnectTimeoutException(request, cause)` reads the plugin's alone and
 * said `connect_timeout=unknown ms`.
 */
class ConnectTimeoutMessageTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun assertNames(
        millis: Long,
        e: ConnectTimeoutException,
    ) {
        assertTrue("connect_timeout=$millis ms" in e.message.orEmpty(), "${e.message}")
    }

    /** What [call] fails with as its connect timeout of [millis] ends, the clock standing still from then on; [connecting] returns once it runs. */
    private suspend fun SteppedTestScope.timedOut(
        millis: Long,
        connecting: suspend () -> Unit,
        call: suspend () -> Unit,
    ): ConnectTimeoutException {
        val running = async(seams.dispatcher) { runCatching { call() } }
        connecting()
        clock.awaitTimer(millis.milliseconds)
        clock.advanceOverSeveral(millis.milliseconds)
        return assertIs<ConnectTimeoutException>(running.await().exceptionOrNull())
    }

    /** A name server that never answers, and its questions. */
    private class SilentDns {
        val asked = Channel<Unit>(Channel.UNLIMITED)
        val dns =
            Dns {
                asked.send(Unit)
                awaitCancellation()
            }
    }

    @Test fun aNameLookupTimeoutNamesTheEnginesConnectTimeout() =
        steppedTest {
            val silent = SilentDns()
            testClient(engine = {
                seamsForTest = seams
                connectTimeout = 300.milliseconds
                network { dns = silent.dns }
            }).use { c ->
                assertNames(300, timedOut(300, { silent.asked.receive() }) { c.get("https://never.test/") })
            }
        }

    @Test fun aWebSocketsLookupTimeoutNamesTheEnginesConnectTimeout() =
        steppedTest {
            val silent = SilentDns()
            testClient(engine = {
                seamsForTest = seams
                connectTimeout = 300.milliseconds
                network { dns = silent.dns }
            }, block = { install(WebSockets) }).use { c ->
                assertNames(300, timedOut(300, { silent.asked.receive() }) { c.webSocket("wss://never.test/") {} })
            }
        }

    @Test fun httpTimeoutsConnectTimeoutIsTheOneNamed() =
        steppedTest {
            val silent = SilentDns()
            testClient(engine = {
                seamsForTest = seams
                connectTimeout = 30.seconds
                network { dns = silent.dns }
            }, block = { install(HttpTimeout) { connectTimeoutMillis = 250 } }).use { c ->
                assertNames(250, timedOut(250, { silent.asked.receive() }) { c.get("https://never.test/") })
            }
        }

    /**
     * rv-plat13 m-3: a call under a budget (an endpoint's attempt) names the value it was given, its ct or the budget it
     * was cut to, never what was left as the timeout fired, nor as the call came to its connect: 7 ms of each budget are gone by then.
     */
    @Test fun aTimeoutUnderABudgetNamesTheValueTheCallWasGiven() =
        steppedTest {
            val silent = SilentDns()
            testClient(engine = {
                seamsForTest = seams
                connectTimeout = 30.seconds
                network { dns = silent.dns }
            }, block = { install(HttpTimeout) { connectTimeoutMillis = 400 } }).use { c ->
                for ((left, named) in listOf(400L to 400L, 300L to 300L)) {
                    val e =
                        timedOut(left - 7, { silent.asked.receive() }) {
                            c.get("https://never.test/") {
                                attributes.put(
                                    ConnectBudgetKey,
                                    ConnectBudget.attempt(seams.time, 400.milliseconds, left.milliseconds),
                                )
                                clock.advance(7.milliseconds)
                            }
                        }
                    assertNames(named, e)
                }
            }
        }

    /** An HTTP/3 client with a connect timeout of 400 ms, and the port of a UDP socket that answers nothing. */
    private fun silentQuicServer(call: suspend (HttpClient, port: Int) -> Unit): ConnectTimeoutException {
        val failure = CompletableDeferred<ConnectTimeoutException>()
        steppedTest {
            val selector = SelectorManager(Dispatchers.IO)
            val (udp, port) = udpOn(selector, 0)
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    seamsForTest = seams
                    connectTimeout = 400.milliseconds
                    quicHandshakeTimeoutForTest = 30.seconds
                }).use { c -> failure.complete(timedOut(400, { udp.receive() }) { call(c, port) }) }
            } finally {
                udp.close()
                selector.close()
            }
        }
        @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
        return failure.getCompleted()
    }

    /** A WebTransport session's connect timeout names the session's URL, as every other call's does. */
    @Test fun aWebTransportConnectTimeoutNamesTheUrl() {
        var url = ""
        val e =
            silentQuicServer { c, port ->
                url = "https://127.0.0.1:$port/wt?x=1"
                @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                c.webTransport(url)
            }
        assertNames(400, e)
        assertTrue("url=$url" in e.message.orEmpty(), "${e.message}")
    }

    @Test fun aQuicSetupTimeoutNamesTheEnginesConnectTimeout() =
        assertNames(400, silentQuicServer { c, port -> c.get("https://127.0.0.1:$port/") })
}
