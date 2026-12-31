// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ServerRequest
import io.kuicksilver.http3.Http3Settings
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.time.Duration.Companion.seconds

/**
 * A hand-run HTTP/3 server on 127.0.0.1 with the test certificate, for tests that look at the client's connections from
 * the server's side: every connection is kept, in the order accepted, with how it ended, and each request goes to
 * [onRequest] with the number of its connection (0 is the first).
 */
internal class RawH3Server private constructor(
    private val endpoint: QuicEndpoint,
    private val scope: CoroutineScope,
    private val settings: Http3Settings,
    private val onRequest: suspend CoroutineScope.(connection: Int, request: Http3ServerRequest) -> Unit,
) {
    /** One accepted connection. [h3] completes once its HTTP/3 session runs. */
    class Accepted(
        val quic: QuicConnection,
    ) {
        val h3 = CompletableDeferred<Http3Connection>()

        val closed: Boolean get() = quic.closed.isCompleted

        /** Sends GOAWAY on this connection (it returns once the frames are queued; the round goes on in the background). */
        suspend fun goAway(on: CoroutineScope) {
            val c = withTimeout(10.seconds) { h3.await() }
            on.launch { runCatching { c.goAway() } }
        }

        /** How the connection ended, awaited. */
        suspend fun ended(): QuicException = withTimeout(10.seconds) { quic.closed.await() }
    }

    val accepted = MutableStateFlow<List<Accepted>>(emptyList())
    val port: Int get() = endpoint.localAddress.port

    /** The connection number [index], awaited. */
    suspend fun connection(index: Int): Accepted = withTimeout(10.seconds) { accepted.first { it.size > index }[index] }

    private fun serve() {
        scope.launch {
            while (true) {
                val quic = acceptUnlessCancelled { endpoint.accept() }
                val c = Accepted(quic)
                val index = accepted.value.size
                accepted.update { it + c }
                scope.launch {
                    runCatching {
                        val h3 = Http3Connection.server(quic, settings)
                        c.h3.complete(h3)
                        while (true) {
                            val r = h3.acceptRequest()
                            scope.launch { runCatching { onRequest(index, r) } }
                        }
                    }
                }
            }
        }
    }

    companion object {
        /** Runs [block] with a server, on [port] (0: a free one), that hands its requests to [onRequest]. */
        suspend fun <T> run(
            port: Int = 0,
            settings: Http3Settings = Http3Settings.Default,
            onRequest: suspend CoroutineScope.(connection: Int, request: Http3ServerRequest) -> Unit = { _, r -> r.answer() },
            block: suspend CoroutineScope.(RawH3Server) -> T,
        ): T {
            val endpoint = quicServer("h3", port = port)
            val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
            try {
                val server = RawH3Server(endpoint, scope, settings, onRequest)
                server.serve()
                return kotlinx.coroutines.coroutineScope { block(server) }
            } finally {
                scope.cancel()
                endpoint.close()
            }
        }
    }
}

/** 200 with [text] as its body. */
internal suspend fun Http3ServerRequest.answer(text: String = "ok") {
    val w = respond(200)
    w.output.writeFully(text.encodeToByteArray())
    w.finish()
}
