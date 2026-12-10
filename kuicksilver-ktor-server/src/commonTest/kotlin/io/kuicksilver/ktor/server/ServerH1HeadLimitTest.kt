// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.server.engine.connector
import io.ktor.server.engine.embeddedServer
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** The request-head size limit on a real socket; the boundaries are in `h1.H1PipelineHeadLimitTest`. */
class ServerH1HeadLimitTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * 4 MiB of header fields (1024 lines of 4 KiB, each under Ktor's 8 KiB line limit; the line count limit is raised out
     * of their way, to its most, and they are refused before reaching it) get 431 and the connection closes;
     * before, they were buffered and the request was served (0.2.1 review). The client sends all of it before
     * reading, so the server must drain what follows the refused head for the client to see the answer.
     */
    @Test fun negative_headerSectionSizeIsBounded() =
        serverTest {
            val server =
                embeddedServer(Kuicksilver, configure = {
                    connector {
                        host = "127.0.0.1"
                        port = 0
                    }
                    http1 { maxFieldLines = 1_000 }
                }) { routing { get("/") { call.respondText("root") } } }
            server.startSuspend(false)
            try {
                val port =
                    server.engine
                        .resolvedConnectors()
                        .first()
                        .port
                val field = "X-Pad: " + "p".repeat(4000) + "\r\n"
                val resp =
                    withTimeout(20.seconds) {
                        rawHttp(port, "GET / HTTP/1.1\r\nHost: s\r\n" + field.repeat(1024) + "Connection: close\r\n\r\n", tls = null)
                    }
                assertTrue(resp.startsWith("HTTP/1.1 431 Request Header Fields Too Large\r\n"), resp.take(200))
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The number of field lines is bounded on a real socket, and by the engine's options: by default a head of 13,101
     * three-byte lines, well inside the byte limit, gets 431 and the connection closes, and the application is not called;
     * `http1 { maxFieldLines, maxRequestHeadSize }` move the limits.
     */
    @Test fun negative_fieldLineCountIsBounded() =
        serverTest {
            suspend fun answer(
                lines: Int,
                configure: KuicksilverApplicationEngine.Configuration.() -> Unit = {},
                value: String = "x",
            ): Pair<String, Int> {
                var calls = 0
                val server =
                    embeddedServer(Kuicksilver, configure = {
                        connector {
                            host = "127.0.0.1"
                            port = 0
                        }
                        configure()
                    }) {
                        routing {
                            get("/") {
                                calls++
                                call.respondText("root")
                            }
                        }
                    }
                server.startSuspend(false)
                try {
                    val port =
                        server.engine
                            .resolvedConnectors()
                            .first()
                            .port
                    // Host and Connection are two of the lines
                    val head = "GET / HTTP/1.1\r\nHost: s\r\n" + "a:$value\r\n".repeat(lines - 2) + "Connection: close\r\n\r\n"
                    return withTimeout(20.seconds) { rawHttp(port, head, tls = null) } to calls
                } finally {
                    server.stop(100, 500)
                }
            }
            val (refused, calls) = answer(13_103)
            assertTrue(refused.startsWith("HTTP/1.1 431 Request Header Fields Too Large\r\n"), refused.take(200))
            assertTrue(refused.contains("\r\nConnection: close\r\n"), refused.take(300))
            assertTrue(calls == 0, "the application saw a refused head")
            assertTrue(answer(100).first.startsWith("HTTP/1.1 200 "), "the default limit is 100 lines")
            assertTrue(answer(101).first.startsWith("HTTP/1.1 431 "), "one line over the default")

            val raised: KuicksilverApplicationEngine.Configuration.() -> Unit = { http1 { maxFieldLines = 300 } }
            assertTrue(answer(300, raised).first.startsWith("HTTP/1.1 200 "), "a raised limit")
            assertTrue(answer(301, raised).first.startsWith("HTTP/1.1 431 "), "one line over a raised limit")

            val small: KuicksilverApplicationEngine.Configuration.() -> Unit = { http1 { maxRequestHeadSize = 1_024 } }
            // 30 lines of 24 bytes are under 1 KiB, 50 are over it (and both under the 100 lines)
            assertTrue(answer(30, small, "v".repeat(20)).first.startsWith("HTTP/1.1 200 "), "under a lowered head size")
            assertTrue(answer(50, small, "v".repeat(20)).first.startsWith("HTTP/1.1 431 "), "over a lowered head size")
        }
}
