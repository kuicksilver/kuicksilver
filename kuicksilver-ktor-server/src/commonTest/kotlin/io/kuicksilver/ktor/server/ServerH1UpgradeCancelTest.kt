// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.http.Headers
import io.ktor.http.HttpHeaders
import io.ktor.http.content.OutgoingContent
import io.ktor.http.headersOf
import io.ktor.server.application.Application
import io.ktor.server.engine.connector
import io.ktor.server.engine.embeddedServer
import io.ktor.server.response.respond
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.coroutines.CoroutineContext
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * An HTTP/1.1 upgrade whose call is cancelled while its session still writes. respondUpgrade ended the upgraded output
 * with flushAndClose in its finally, from the call's coroutine, while the session's writer (the upgrade's job, which the
 * cancelled call no longer waited for) could be inside a write of it: ktor-io moves a channel's write buffer in that call
 * without a lock. The output is now cancelled instead, which touches neither buffer, and a session cut by a cancellation
 * ends with a reset, not with the FIN of a stream that ended whole.
 */
class ServerH1UpgradeCancelTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** How the session's last write ended. */
    private val sessionEnd = CompletableDeferred<Throwable>()

    private val routes: Application.() -> Unit = {
        routing {
            get("/up") {
                val writing = CompletableDeferred<Unit>()
                val responding =
                    launch {
                        call.respond(
                            object : OutgoingContent.ProtocolUpgrade() {
                                override val headers: Headers =
                                    headersOf(HttpHeaders.Upgrade to listOf("foo"), HttpHeaders.Connection to listOf("Upgrade"))

                                override suspend fun upgrade(
                                    input: ByteReadChannel,
                                    output: ByteWriteChannel,
                                    engineContext: CoroutineContext,
                                    userContext: CoroutineContext,
                                ): Job =
                                    CoroutineScope(engineContext).launch {
                                        try {
                                            output.writeStringUtf8("switched")
                                            output.flush()
                                            writing.complete(Unit)
                                            val chunk = ByteArray(1024)
                                            while (true) {
                                                output.writeFully(chunk)
                                                output.flush()
                                            }
                                        } catch (e: Throwable) {
                                            sessionEnd.complete(e)
                                        }
                                    }
                            },
                        )
                    }
                writing.await()
                responding.cancel() // the call's response is cancelled while the session writes
                responding.join()
            }
        }
    }

    @Test fun negative_anUpgradeCancelledUnderItsWritingSessionEndsWithAReset() =
        serverTest {
            val server =
                embeddedServer(Kuicksilver, configure = {
                    connector {
                        host = "127.0.0.1"
                        port = 0
                    }
                }, module = routes)
            server.startSuspend(false)
            try {
                val port =
                    server.engine
                        .resolvedConnectors()
                        .first()
                        .port
                val read =
                    runCatching {
                        withTimeout(20.seconds) {
                            rawHttp(port, "GET /up HTTP/1.1\r\nHost: s\r\nConnection: Upgrade\r\nUpgrade: foo\r\n\r\n", tls = null)
                        }
                    }
                assertTrue(read.isFailure, "the cut session ended cleanly, as if whole: ${read.getOrNull()?.take(80)}")
                val end = withTimeout(10.seconds) { sessionEnd.await() }
                val cancelled =
                    generateSequence(end) { it.cause }.any {
                        it.message?.contains("cancelled while its upgraded session ran") ==
                            true
                    }
                assertNotNull(end)
                assertTrue(cancelled, "the session's output was not cancelled by the call's end: $end")
            } finally {
                server.stop(100, 500)
            }
        }
}
