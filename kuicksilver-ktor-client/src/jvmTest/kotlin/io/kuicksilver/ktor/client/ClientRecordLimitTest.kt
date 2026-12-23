// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    io.kuicksilver.annotations.ExperimentalKuicksilverApi::class,
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
    io.kuicksilver.annotations.DelicateKuicksilverApi::class,
)

package io.kuicksilver.ktor.client

import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.content.OutgoingContent
import io.ktor.server.engine.embeddedServer
import io.ktor.server.request.receiveText
import io.ktor.server.response.respondText
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.ktor.server.H2cMode
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.KslTestHooks
import io.kuicksilver.tls.TlsConnection
import io.kuicksilver.tls.TrustConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withTimeout
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import io.kuicksilver.ktor.server.Kuicksilver as KuicksilverServer

/**
 * RFC 9325 section 4.4 on the client's connections: a TLS 1.2 session whose keys near the records they may protect takes no
 * more requests (HTTP/2: GOAWAY, RFC 9113 section 6.8; HTTP/1.1: it leaves the pool), those in flight finish, and the next
 * ones go on a new connection. Every session's limit is lowered to [RECORDS] through the native test hooks.
 */
class ClientRecordLimitTest {
    @BeforeTest fun lowerTheLimit() {
        KslLoader.ensureLoaded()
        KslTestHooks.require()
        TlsConnection.handshakeCompletedForTest = { c -> c.withSslForTest { KslTestHooks.setRecordLimit(it, RECORDS) } }
    }

    @AfterTest fun restore() {
        TlsConnection.handshakeCompletedForTest = null
    }

    /** Runs [block] with a client and the URL of a TLS 1.2 server that echoes a POST; answers how many connections were made. */
    private suspend fun connectionsOf(
        alpn: String,
        block: suspend (io.ktor.client.HttpClient, String) -> Unit,
    ): Int {
        val backend =
            embeddedServer(KuicksilverServer, configure = {
                plainConnector {
                    host = "127.0.0.1"
                    port = 0
                    h2c = H2cMode.WithHttp11
                    allowMisdirectedHosts = true
                }
            }) { routing { post("/") { call.respondText("ok " + call.receiveText()) } } }
        backend.startSuspend(false)
        try {
            val port =
                backend.engine
                    .resolvedConnectors()
                    .first()
                    .port
            return Tls12KslServer.with(port, alpn = listOf(alpn)) { s ->
                testClient(engine = {
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    connectTimeout = 20.seconds
                    tls { trust = TrustConfig.AnchoredCa(listOf(Certificate(RsaTestCert.root))) }
                }).use { block(it, "https://server.test:${s.port}/") }
                generateSequence { s.outcomes.tryReceive().getOrNull() }.count { it.failure == null }
            }
        } finally {
            backend.stopSuspend(0, 0)
        }
    }

    private suspend fun io.ktor.client.HttpClient.echo(
        url: String,
        text: String,
        version: HttpProtocolVersion,
    ) {
        val r = post(url) { setBody(text) }
        assertEquals(version, r.version)
        assertEquals("ok $text", r.bodyAsText())
    }

    @Test fun http11RequestsMoveToANewConnectionBeforeTheLimit() =
        clientTest {
            val made = connectionsOf("http/1.1") { c, url -> for (i in 1..REQUESTS) c.echo(url, "$i", HttpProtocolVersion.HTTP_1_1) }
            assertTrue(made in 2..REQUESTS / 10, "$made connections")
        }

    @Test fun http2RequestsMoveToANewConnectionBeforeTheLimit() =
        clientTest {
            val made = connectionsOf("h2") { c, url -> for (i in 1..REQUESTS) c.echo(url, "$i", HttpProtocolVersion.HTTP_2_0) }
            assertTrue(made in 2..REQUESTS / 10, "$made connections")
        }

    @Test fun http2RequestsAtOnceMoveToANewConnectionBeforeTheLimit() =
        clientTest {
            val made =
                connectionsOf("h2") { c, url ->
                    coroutineScope {
                        (1..4)
                            .map { worker ->
                                async { for (i in 1..REQUESTS / 4) c.echo(url, "$worker-$i", HttpProtocolVersion.HTTP_2_0) }
                            }.awaitAll()
                    }
                }
            assertTrue(made >= 2, "$made connections")
        }

    /** The request in flight as the connection winds down ends on it, its body still being sent. */
    @Test fun anHttp2RequestInFlightEndsOnItsConnection() =
        clientTest {
            val finish = CompletableDeferred<Unit>()
            val started = CompletableDeferred<Unit>()
            val slow =
                object : OutgoingContent.WriteChannelContent() {
                    override suspend fun writeTo(channel: ByteWriteChannel) {
                        channel.writeStringUtf8("first,")
                        channel.flush()
                        started.complete(Unit)
                        finish.await()
                        channel.writeStringUtf8("last")
                    }
                }
            val made =
                connectionsOf("h2") { c, url ->
                    coroutineScope {
                        val inFlight = async { c.post(url) { setBody(slow) }.bodyAsText() }
                        withTimeout(20.seconds) { started.await() }
                        for (i in 1..REQUESTS) c.echo(url, "$i", HttpProtocolVersion.HTTP_2_0)
                        finish.complete(Unit)
                        assertEquals("ok first,last", withTimeout(20.seconds) { inFlight.await() })
                    }
                }
            assertTrue(made >= 2, "$made connections")
        }

    private companion object {
        const val RECORDS = 160L
        const val REQUESTS = 300
    }
}
