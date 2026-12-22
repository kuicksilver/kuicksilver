// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.cancel
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.http3.runtime.H3Session
import io.kuicksilver.http3.runtime.acceptBidi
import io.kuicksilver.http3.webtransport.resetCode
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.quicConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlin.coroutines.CoroutineContext
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds

/**
 * QUIC's default code 0 is no HTTP/3 code (a peer reads it as H3_NO_ERROR, RFC 9114 section 9), so whatever the QUIC layer
 * ends for HTTP/3 carries one: a client's stream H3_REQUEST_CANCELLED (section 4.1.1: "Client SHOULD use the error code
 * H3_REQUEST_CANCELLED to cancel requests"), a connection on which HTTP/3 did not start H3_NO_ERROR (section 8.1).
 */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class Http3EndpointCodesTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** An [Http3Endpoint] client and a server of the QUIC layer alone, whose clients may open [uniStreams] streams. */
    private fun withQuicServer(
        uniStreams: Long = 100,
        block: suspend CoroutineScope.(server: QuicEndpoint, client: Http3Endpoint) -> Unit,
    ): Unit =
        runBlocking {
            withTimeout(30.seconds) {
                val net = MemoryNet()
                val serverIo = net.open(InetSocketAddress("10.0.0.2", 443))
                val clientIo = net.open(InetSocketAddress("10.0.0.1", 1111))
                val server =
                    QuicEndpoint.bind(
                        serverIo.localAddress,
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                this.server =
                                    QuicServerConfig
                                        .Builder(H3Fixtures.server())
                                        .apply { quic = quicConfig { expert { maxUniStreams = uniStreams } } }
                                        .build()
                                runtime {
                                    crypto = NullCryptoProvider
                                    io = { serverIo }
                                }
                            }.build(),
                    )
                val client =
                    Http3Endpoint.bind(
                        clientIo.localAddress,
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                runtime {
                                    crypto = NullCryptoProvider
                                    io = { clientIo }
                                }
                            }.build(),
                    )
                try {
                    coroutineScope { block(server, client) }
                } finally {
                    client.close()
                    server.close()
                }
            }
        }

    /** What the QUIC layer ends by itself (an open cancelled as it returns, an output cancelled) has the client's code. */
    @Test fun negative_aStreamTheTransportEndsCarriesRequestCancelled() =
        withQuicServer { server, client ->
            val accepted = async { server.accept() }
            val c = client.connect(server.localAddress, H3Fixtures.client())
            val st = c.quic.openBidi()
            st.output.writeFully(byteArrayOf(1))
            st.output.flush()
            val seen = accepted.await().acceptBidi()
            st.output.cancel(IOException("given up"))
            assertEquals(Http3ErrorCode.REQUEST_CANCELLED, resetCode(seen))
        }

    /** A server without room for our three streams (section 6.2): the start waits, and its caller gives up meanwhile. */
    @Test fun negative_aConnectCancelledWhileHttp3StartsClosesWithNoError() =
        withQuicServer(uniStreams = 2) { server, client ->
            val started = CompletableDeferred<Unit>()
            val one = Dispatchers.Default.limitedParallelism(1)
            H3Session.criticalStreamsDeadlineForTest = 1.hours
            H3Session.dispatcherForTest =
                object : CoroutineDispatcher() {
                    override fun dispatch(
                        context: CoroutineContext,
                        block: Runnable,
                    ) {
                        started.complete(Unit) // the session's first step
                        one.dispatch(context, block)
                    }
                }
            try {
                val connecting = async { client.connect(server.localAddress, H3Fixtures.client()) }
                val s = server.accept()
                started.await()
                connecting.cancelAndJoin()
                assertEquals(
                    Http3ErrorCode.NO_ERROR,
                    assertIs<QuicException.ConnectionLost.ApplicationClosed>(s.closed.await()).code,
                )
            } finally {
                H3Session.dispatcherForTest = null
                H3Session.criticalStreamsDeadlineForTest = null
            }
        }
}
