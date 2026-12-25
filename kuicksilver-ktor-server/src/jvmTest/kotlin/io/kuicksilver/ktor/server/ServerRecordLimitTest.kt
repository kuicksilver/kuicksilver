// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.server.request.receiveText
import io.ktor.server.response.respondText
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.KslTestHooks
import io.kuicksilver.tls.TlsConnection
import io.kuicksilver.tls.TlsVersions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * RFC 9325 section 4.4 on the server's connections: before a TLS 1.2 session runs out of the records its keys may protect, the
 * server asks the client for a new connection, over HTTP/2 with GOAWAY (RFC 9113 section 6.8) and over HTTP/1.1 with
 * `Connection: close` (RFC 9112 section 9.6), and every request is answered. The client is the JDK's HttpClient, which does
 * not send a POST a second time; every session's limit is lowered to [RECORDS] through the native test hooks. Over HTTP/2 its
 * sending thread may still open a stream on the connection whose GOAWAY (and PING) its reading thread has answered; the server
 * never takes that request, so the test sends it again, and fails when the server had taken it.
 */
class ServerRecordLimitTest {
    private val handshakes = AtomicInteger()

    @BeforeTest fun lowerTheLimit() {
        KslLoader.ensureLoaded()
        KslTestHooks.require()
        TlsConnection.handshakeCompletedForTest = { c ->
            handshakes.incrementAndGet()
            c.withSslForTest { KslTestHooks.setRecordLimit(it, RECORDS) }
        }
    }

    @AfterTest fun restore() {
        TlsConnection.handshakeCompletedForTest = null
    }

    private fun postsAreAllAnswered(version: HttpClient.Version) =
        serverTest {
            val taken = ConcurrentHashMap.newKeySet<String>()
            val (server, port) =
                tlsServer(configure = {
                    http3 { enabled = false }
                }, connector = {
                    tls {
                        identity = tls12RsaIdentity()
                        versions = TlsVersions.Tls12And13
                    }
                    allowMisdirectedHosts = true // the RSA leaf names server.test only
                }) {
                    routing {
                        post("/") {
                            val body = call.receiveText()
                            assertTrue(taken.add(body), "request $body came twice")
                            call.respondText("ok $body")
                        }
                    }
                }
            try {
                val client =
                    HttpClient
                        .newBuilder()
                        .version(version)
                        .sslContext(trustAnyContext())
                        .sslParameters(
                            javax.net.ssl
                                .SSLParameters()
                                .apply { protocols = arrayOf("TLSv1.2") },
                        ).connectTimeout(java.time.Duration.ofSeconds(10))
                        .build()
                var closes = 0
                var again = 0
                withContext(Dispatchers.IO) {
                    for (i in 1..REQUESTS) {
                        val post = {
                            client.send(
                                HttpRequest
                                    .newBuilder(URI("https://127.0.0.1:$port/"))
                                    .POST(HttpRequest.BodyPublishers.ofString("$i"))
                                    .build(),
                                HttpResponse.BodyHandlers.ofString(),
                            )
                        }
                        val r =
                            try {
                                post()
                            } catch (e: IOException) {
                                if (version != HttpClient.Version.HTTP_2 || "$i" in taken) throw e
                                again++
                                post()
                            }
                        assertEquals(version, r.version())
                        assertEquals("ok $i", r.body())
                        if (r.headers().firstValue("connection").orElse("") == "close") closes++
                    }
                }
                assertTrue(again < handshakes.get(), "$again requests sent again over ${handshakes.get()} connections")
                assertTrue(handshakes.get() in 2..REQUESTS / 10, "${handshakes.get()} connections")
                if (version == HttpClient.Version.HTTP_1_1) assertEquals(handshakes.get() - 1, closes, "each but the last was closed so")
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun http11PostsAreAllAnsweredAcrossTheLimit() = postsAreAllAnswered(HttpClient.Version.HTTP_1_1)

    @Test fun http2PostsAreAllAnsweredAcrossTheLimit() = postsAreAllAnswered(HttpClient.Version.HTTP_2)

    private companion object {
        const val RECORDS = 160L
        const val REQUESTS = 300
    }
}
