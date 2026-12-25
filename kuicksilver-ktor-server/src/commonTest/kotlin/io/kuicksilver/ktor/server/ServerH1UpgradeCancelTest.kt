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
import io.kuicksilver.ktor.server.h1.pipelineResponseTakenForTest
import io.kuicksilver.ktor.server.h1.responseFlushedForTest
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.coroutines.CoroutineContext
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * An HTTP/1.1 upgrade whose call is cancelled while its session still writes. respondUpgrade ended the upgraded output
 * with flushAndClose in its finally, from the call's coroutine, while the session's writer (the upgrade's job, which the
 * cancelled call no longer waited for) could be inside a write of it: ktor-io moves a channel's write buffer in that call
 * without a lock. The output is now cancelled instead, which touches neither buffer, and a session cut by a cancellation
 * ends with a reset, not with the FIN of a stream that ended whole.
 *
 * Which of the two ends the client sees depends on whether the connection's writer had moved any of the response before the
 * cancel: a response that failed before its first byte went out ends the connection cleanly (the pipeline's
 * FailedBeforeItsFirstByte, KTOR-10037), and the client then reads nothing at all, not even the 101, which no client can take
 * for a whole session. Both orders are forced here with the pipeline's test hooks: unforced, a slow emulator met the second
 * order, and the test read its empty clean end as a whole session.
 */
class ServerH1UpgradeCancelTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @AfterTest fun resetHooks() {
        responseFlushedForTest = null
        pipelineResponseTakenForTest = null
    }

    /** How the session's last write ended. */
    private val sessionEnd = CompletableDeferred<Throwable>()

    /**
     * Awaited by the session after its first few bytes, before it writes without end; the handler cancels the call's response
     * only once the session is at that.
     */
    private var beforeTheFlood: suspend () -> Unit = {}

    /** Completed once the handler's cancel of the response has returned (the response's output is cancelled by then). */
    private val cancelDone = Job()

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
                                            beforeTheFlood()
                                            val chunk = ByteArray(1024)
                                            while (true) {
                                                output.writeFully(chunk)
                                                output.flush()
                                                writing.complete(Unit)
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
                cancelDone.complete()
            }
        }
    }

    /**
     * How the client's raw read of the connection ended: what it read until a clean end, or the failure (a reset). A
     * connection that never ends is neither: it fails the test, the deadline is outside the result.
     */
    private suspend fun readUpgraded(port: Int): Result<String> =
        withTimeout(20.seconds) {
            try {
                Result.success(rawHttp(port, "GET /up HTTP/1.1\r\nHost: s\r\nConnection: Upgrade\r\nUpgrade: foo\r\n\r\n", tls = null))
            } catch (e: Throwable) {
                currentCoroutineContext().ensureActive()
                Result.failure(e)
            }
        }

    /** Runs the upgrade against a server and hands [check] how the client's raw read of the connection ended. */
    private fun upgradeAndCancel(check: suspend (read: Result<String>) -> Unit) =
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
                check(readUpgraded(port))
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

    @Test fun negative_anUpgradeCancelledUnderItsWritingSessionEndsWithAReset() {
        // the order where part of the response is out: the cancel comes after the writer's first flush of response bytes to
        // the connection, which may carry only the 101 head (the session's bytes may follow it or not), and the writer moves
        // nothing more before the cancel (the slow emulator's order): any part out must end with a reset. The session floods
        // its output only then, so that no more than its first bytes are on the wire: with some hundred kilobytes on their
        // way, macOS loses a reset (SO_LINGER 0) now and then, and the client waits for ever
        val onTheWire = Job()
        responseFlushedForTest = {
            onTheWire.complete()
            cancelDone.join()
        }
        beforeTheFlood = { onTheWire.join() }
        upgradeAndCancel { read ->
            assertTrue(read.isFailure, "the cut session ended cleanly, as if whole: ${read.getOrNull()?.take(80)}")
        }
    }

    @Test fun negative_anUpgradeCancelledBeforeItsFirstByteWentOutSendsNothing() {
        // the losing order (an empty read with a clean end on a slow emulator): the connection's writer takes the response
        // only after the cancel, so none of it (the 101 head, the session's first bytes) ever goes out, and the connection
        // ends cleanly with nothing sent. The hook runs inside the writer's idle-timeout completedWithin, which it cannot
        // trip: the handler cancels as soon as the session has written, with no wait of its own
        pipelineResponseTakenForTest = { cancelDone.join() }
        upgradeAndCancel { read ->
            assertTrue(read.isSuccess, "a response none of which went out reset the connection: ${read.exceptionOrNull()}")
            assertEquals("", read.getOrThrow(), "part of a cut upgrade went out and then ended cleanly, as if whole")
        }
    }

    /**
     * An upgrade that failed (its [OutgoingContent.ProtocolUpgrade.upgrade] threw, not a cancellation) after its session
     * wrote: the connection ends with a reset, never with the clean end of a session that ended whole (over TLS: an
     * internal_error alert, then the FIN). The upgrade fails only once part of the response is out: one none of which went
     * out may still end cleanly with nothing sent (the pipeline's FailedBeforeItsFirstByte, as above). Before, the engine
     * ended the output in order: the client read the 101 and the session's bytes, then a clean end.
     */
    @Test fun negative_aFailedUpgradeEndsWithAReset() =
        serverTest {
            val onTheWire = Job()
            responseFlushedForTest = { onTheWire.complete() }
            val server =
                embeddedServer(Kuicksilver, configure = {
                    connector {
                        host = "127.0.0.1"
                        port = 0
                    }
                }, module = {
                    routing {
                        get("/up") {
                            call.respond(
                                object : OutgoingContent.ProtocolUpgrade() {
                                    override val headers: Headers =
                                        headersOf(HttpHeaders.Upgrade to listOf("foo"), HttpHeaders.Connection to listOf("Upgrade"))

                                    override suspend fun upgrade(
                                        input: ByteReadChannel,
                                        output: ByteWriteChannel,
                                        engineContext: CoroutineContext,
                                        userContext: CoroutineContext,
                                    ): Job {
                                        output.writeStringUtf8("switched")
                                        output.flush()
                                        onTheWire.join()
                                        throw IllegalStateException("the upgrade failed")
                                    }
                                },
                            )
                        }
                    }
                })
            server.startSuspend(false)
            try {
                val port =
                    server.engine
                        .resolvedConnectors()
                        .first()
                        .port
                val read = readUpgraded(port)
                assertTrue(onTheWire.isCompleted, "the upgrade failed before any of its response was out")
                assertTrue(read.isFailure, "a failed upgrade ended cleanly, as if whole: ${read.getOrNull()?.take(120)}")
            } finally {
                server.stop(100, 500)
            }
        }
}
