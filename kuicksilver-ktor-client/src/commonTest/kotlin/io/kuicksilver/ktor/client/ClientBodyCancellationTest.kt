// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.http.content.OutgoingContent
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * A request body that ends with a CancellationException of its own (a `withTimeout` in its writer, a channel its producer
 * cancelled) while nobody cancelled the call: the call fails with an [kotlinx.io.IOException] that says so and has the
 * body's exception as its cause, over every protocol. Handed on as it is, it reads as the caller's own cancellation and a
 * `launch` ends with it in silence. The call's own cancellation stays one.
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)
class ClientBodyCancellationTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private enum class Protocol { H1, H2, H3 }

    /** A server of [protocol] that reads the first 5 bytes of a request's content, completes [reached] and answers nothing. */
    private suspend fun silentServer(
        protocol: Protocol,
        reached: CompletableDeferred<Unit>,
        block: suspend (HttpClient, url: String) -> Unit,
    ) {
        val run: suspend (Int, Http3Discovery?) -> Unit = { port, discovery ->
            testClient(discovery).use { block(it, "https://127.0.0.1:$port/") }
        }
        when (protocol) {
            Protocol.H1 -> {
                tlsH1WithSilentUdp(silentUdp = false, handler = { _, input, _ ->
                    input.readRequestHead()
                    input.readByteArray(5)
                    reached.complete(Unit)
                    while (input.awaitContent()) input.readByteArray(1) // until the client closes
                }) { run(it, null) }
            }

            Protocol.H2 -> {
                tlsH2WithSilentUdp(onRequest = { _, r ->
                    r.body.readByteArray(5)
                    reached.complete(Unit)
                    awaitCancellation()
                }) { port, _ -> run(port, null) }
            }

            Protocol.H3 -> {
                RawH3Server.run(onRequest = { _, r ->
                    r.body.readByteArray(5)
                    reached.complete(Unit)
                    awaitCancellation()
                }) { run(it.port, Http3Discovery.H3Only) }
            }
        }
    }

    /** "hello", then [then] once the server has it: from a writer, or from the application's channel. */
    private suspend fun body(
        writer: Boolean,
        length: Long?,
        reached: CompletableDeferred<Unit>,
        scope: kotlinx.coroutines.CoroutineScope,
        then: suspend (ByteWriteChannel) -> Unit,
    ): OutgoingContent =
        if (writer) {
            object : OutgoingContent.WriteChannelContent() {
                override val contentLength: Long? = length

                override suspend fun writeTo(channel: ByteWriteChannel) {
                    channel.writeStringUtf8("hello")
                    channel.flush()
                    reached.await()
                    then(channel)
                }
            }
        } else {
            val channel = ByteChannel()
            channel.writeStringUtf8("hello")
            channel.flush()
            scope.launch {
                reached.await()
                then(channel)
            }
            object : OutgoingContent.ReadChannelContent() {
                override val contentLength: Long? = length

                override fun readFrom(): ByteReadChannel = channel
            }
        }

    private suspend fun bodyThatCancelsItself(protocol: Protocol) {
        for (writer in listOf(true, false)) {
            for (length in listOf(null, 100L)) {
                val row = "$protocol, ${if (writer) "a timeout in the writer" else "a cancelled channel"}, length $length"
                val reached = CompletableDeferred<Unit>()
                silentServer(protocol, reached) { c, url ->
                    coroutineScope {
                        val content =
                            body(writer, length, reached, this) { channel ->
                                if (writer) {
                                    withTimeout(1.milliseconds) { awaitCancellation() }
                                } else {
                                    channel.cancel(CancellationException(GAVE_UP))
                                }
                            }
                        val e =
                            assertNotNull(
                                withTimeout(20.seconds) { runCatching { c.post(url) { setBody(content) } } }.exceptionOrNull(),
                                row,
                            )
                        assertTrue(currentCoroutineContext().isActive, row)
                        assertTrue(e !is CancellationException, "$row: the call failed with $e")
                        val chain = generateSequence(e) { it.cause }.take(10).toList()
                        assertTrue(
                            chain.any { it is kotlinx.io.IOException && "the request's body" in it.message.orEmpty() },
                            "$row: $chain",
                        )
                        if (writer) {
                            assertTrue(chain.any { it is TimeoutCancellationException }, "$row: $chain")
                        } else {
                            assertTrue(chain.any { it is CancellationException && it.message == GAVE_UP }, "$row: $chain")
                        }
                    }
                }
            }
        }
    }

    @Test fun negative_aBodyThatCancelsItselfFailsTheCallWithItsReasonH1() = clientTest { bodyThatCancelsItself(Protocol.H1) }

    @Test fun negative_aBodyThatCancelsItselfFailsTheCallWithItsReasonH2() = clientTest { bodyThatCancelsItself(Protocol.H2) }

    @Test fun negative_aBodyThatCancelsItselfFailsTheCallWithItsReasonH3() = h3Test { bodyThatCancelsItself(Protocol.H3) }

    /** The other order: the call is cancelled while its body goes out, and the body ends because of that. */
    private suspend fun cancelledCall(protocol: Protocol) {
        for (writer in listOf(true, false)) {
            val row = "$protocol, ${if (writer) "a writer" else "a channel"}"
            val reached = CompletableDeferred<Unit>()
            silentServer(protocol, reached) { c, url ->
                coroutineScope {
                    val producer = kotlinx.coroutines.Job()
                    val content =
                        body(writer, null, reached, kotlinx.coroutines.CoroutineScope(coroutineContext + producer)) { awaitCancellation() }
                    val failure = CompletableDeferred<Throwable?>()
                    val call =
                        async {
                            val r = runCatching { c.post(url) { setBody(content) } }
                            failure.complete(r.exceptionOrNull())
                        }
                    withTimeout(20.seconds) { reached.await() }
                    call.cancel(CancellationException("the user left"))
                    val e = withTimeout(20.seconds) { failure.await() }
                    assertIs<CancellationException>(e, "$row: $e")
                    assertEquals("the user left", e.message, row)
                    producer.cancelAndJoin()
                }
            }
        }
    }

    @Test fun negative_aCancelledCallWithABodyStaysCancelledH1() = clientTest { cancelledCall(Protocol.H1) }

    @Test fun negative_aCancelledCallWithABodyStaysCancelledH2() = clientTest { cancelledCall(Protocol.H2) }

    @Test fun negative_aCancelledCallWithABodyStaysCancelledH3() = h3Test { cancelledCall(Protocol.H3) }

    private companion object {
        const val GAVE_UP = "the producer gave up"
    }
}
