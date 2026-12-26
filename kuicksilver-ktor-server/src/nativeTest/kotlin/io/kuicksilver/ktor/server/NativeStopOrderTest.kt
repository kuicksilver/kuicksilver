// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    io.kuicksilver.annotations.ExperimentalKuicksilverApi::class,
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
)

package io.kuicksilver.ktor.server

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationStopPreparing
import io.ktor.server.application.ApplicationStopping
import io.ktor.server.engine.embeddedServer
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.http3Request
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlin.concurrent.Volatile
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

/**
 * What a call in flight finds while the server stops. On Kotlin/Native Ktor closes the application before it stops the
 * engine (docs/guide/server.md, "Stopping a Kotlin/Native server"): the guide's subscriber, which is for Kotlin/Native
 * only, gives it the JVM's order.
 */
class NativeStopOrderTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** What an application keeps open while it runs: a database pool, a client. */
    private class Pool {
        @Volatile var open = true
    }

    private val inHandler = CompletableDeferred<Unit>()
    private val stopping = Job()

    /** `/pool` uses the pool, and `/scope` a coroutine of the application, once the stop has begun. */
    private fun Application.module() {
        val pool = Pool()
        monitor.subscribe(ApplicationStopping) { pool.open = false }
        monitor.subscribe(ApplicationStopPreparing) { stopping.complete() }
        routing {
            get("/pool") {
                inHandler.complete(Unit)
                stopping.join()
                call.respondText(if (pool.open) "the pool is open" else "the pool is closed")
            }
            get("/scope") {
                inHandler.complete(Unit)
                stopping.join()
                call.respondText(call.application.async { "the scope is active" }.await())
            }
        }
    }

    /** The answer to a call for [path] that is in flight when [server] stops. */
    private suspend fun answerDuringStop(
        server: Server,
        path: String,
    ): String {
        val port =
            server.engine
                .resolvedConnectors()
                .single()
                .port
        val client = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
        try {
            return coroutineScope {
                val c = client.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                val answer =
                    async {
                        val r = c.request(http3Request("GET", "server.test", path))
                        r.status to r.body.readFullBody().decodeToString()
                    }
                inHandler.await()
                val stop = launch(Dispatchers.Default) { server.stop() }
                val (status, text) = answer.await()
                c.close()
                stop.join()
                assertFalse(server.engine.stopWasForcedForTest, "the stop ran out its grace period")
                assertEquals(200, status)
                text
            }
        } finally {
            client.closeAndJoin()
        }
    }

    private fun recipe(module: Application.() -> Unit): Server {
        val identity = ServerFixtures.identity()
        // guide:ktor:stop-engine-first
        val server =
            embeddedServer(Kuicksilver, configure = {
                shutdownGracePeriod = 3_000
                shutdownTimeout = 4_000
                tlsConnector {
                    tls { this.identity = identity }
                    port = 0
                    host = "127.0.0.1"
                }
            }) { module() }
        server.monitor.subscribe(ApplicationStopping) {
            server.engine.stop(server.engineConfig.shutdownGracePeriod, server.engineConfig.shutdownTimeout)
        }
        server.start(wait = false)

        return server
    }

    private suspend fun answer(path: String) = answerDuringStop(recipe { module() }, path)

    @Test fun aCallInFlightFindsWhatTheApplicationClosesOnStopping() = h3ServerTest { assertEquals("the pool is open", answer("/pool")) }

    @Test fun aCallInFlightFindsTheScopeOfTheApplication() = h3ServerTest { assertEquals("the scope is active", answer("/scope")) }

    /** A module that fails has Ktor close the application, and so the subscriber stop an engine that never started. */
    @Test fun negative_aFailedModuleOpensNoPort() =
        serverTest {
            lateinit var engine: KuicksilverApplicationEngine
            assertFailsWith<IllegalStateException> {
                recipe {
                    engine = this.engine as KuicksilverApplicationEngine
                    error("no database")
                }
            }
            assertEquals(emptyList(), engine.tcpSelectorsForTest, "connectors opened by the stop")
        }
}
