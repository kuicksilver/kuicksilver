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
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CancellationException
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
import kotlin.test.assertFailsWith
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

    /** RFC 9114 section 5.2: an endpoint closed by the application ends its connections with H3_NO_ERROR, not code 0 (H3 has no code 0). */
    @Test fun closingAnEndpointClosesItsConnectionsWithH3NoError() =
        virtualTest {
            withTimeout(30.seconds) {
                val net = MemoryNet(seams)

                suspend fun endpoint(
                    host: String,
                    serves: Boolean = true,
                ): Http3Endpoint {
                    val socket = net.open(InetSocketAddress(host, 443))
                    return Http3Endpoint.bind(
                        socket.localAddress,
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                if (serves) server = QuicServerConfig.Builder(H3Fixtures.server()).build()
                                runtime {
                                    crypto = NullCryptoProvider
                                    io = { socket }
                                }
                            }.build(),
                    )
                }

                // the code on the wire (Http3Exception normalizes an unknown code such as 0 to H3_NO_ERROR)
                suspend fun assertPeerSentNoError(c: Http3Connection) {
                    val e = assertIs<QuicException.ConnectionLost.ApplicationClosed>(c.quic.closed.await())
                    assertEquals(Http3ErrorCode.NO_ERROR, e.code, "$e")
                    assertEquals(Initiator.Peer, e.initiator)
                }
                val client = endpoint("10.0.0.1", serves = false)
                val servers = listOf(endpoint("10.0.0.2"), endpoint("10.0.0.3"))
                try {
                    val (first, second) =
                        servers.map { server ->
                            val accepted = async { server.accept() }
                            client.connect(server.localAddress, H3Fixtures.client()) to accepted.await()
                        }
                    servers[0].close()
                    assertPeerSentNoError(first.first)
                    first.second.closed.await()
                    // and the client side: closing the client endpoint closes with H3_NO_ERROR too
                    client.close()
                    assertPeerSentNoError(second.second)
                } finally {
                    client.close()
                    servers.forEach { it.close() }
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
                assertClosedWithNoError(s)
            } finally {
                H3Session.dispatcherForTest = null
                H3Session.criticalStreamsDeadlineForTest = null
            }
        }

    /**
     * [connectEarly][Http3Endpoint.connectEarly] whose HTTP/3 does not start: the connection has no owner, so it is closed,
     * as [connect][Http3Endpoint.connect]'s is.
     */
    @Test fun negative_aConnectEarlyWhoseHttp3DoesNotStartClosesWithNoError() =
        withQuicServer { server, client ->
            for (failure in listOf(CancellationException("given up"), IOException("no session"))) {
                val accepted = async { server.accept() }
                Http3Endpoint.earlyTransportForTest = { throw failure }
                val e =
                    try {
                        runCatching { client.connectEarly(server.localAddress, H3Fixtures.client()) }.exceptionOrNull()
                    } finally {
                        Http3Endpoint.earlyTransportForTest = null
                    }
                assertEquals(failure.message, e?.message)
                assertClosedWithNoError(accepted.await())
                assertEquals(0, client.connectionsForTest)
            }
        }

    /**
     * [accept][Http3Endpoint.accept] cut while HTTP/3 starts on the connection it took: nobody else has that connection, so
     * it is closed, and the next one is accepted. A failure of the start itself closes it too, and the same call goes on.
     */
    @Test fun negative_anAcceptedConnectionWhoseHttp3DoesNotStartIsClosed(): Unit =
        runBlocking {
            withTimeout(30.seconds) {
                val net = MemoryNet()
                val serverIo = net.open(InetSocketAddress("10.0.0.2", 443))
                val clientIo = net.open(InetSocketAddress("10.0.0.1", 1111))
                val server =
                    Http3Endpoint.bind(
                        serverIo.localAddress,
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                this.server = QuicServerConfig.Builder(H3Fixtures.server()).build()
                                runtime {
                                    crypto = NullCryptoProvider
                                    io = { serverIo }
                                }
                            }.build(),
                    )
                val client =
                    QuicEndpoint.bind(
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
                val failures = ArrayDeque(listOf(CancellationException("given up"), IOException("no session")))
                H3Session.createdForTest = { session ->
                    failures.removeFirstOrNull()?.let {
                        session.job.cancel() // it never starts: nothing else ends its record in the leak sentinel
                        throw it
                    }
                }
                try {
                    val cut = client.connect(server.localAddress, QuicClientConfig.Builder(H3Fixtures.client()).build())
                    assertEquals("given up", assertFailsWith<CancellationException> { server.accept() }.message)
                    assertClosedWithNoError(cut)
                    val failed = client.connect(server.localAddress, QuicClientConfig.Builder(H3Fixtures.client()).build())
                    val accepting = async { server.accept() }
                    assertClosedWithNoError(failed)
                    val good = client.connect(server.localAddress, QuicClientConfig.Builder(H3Fixtures.client()).build())
                    val c = accepting.await()
                    assertEquals(false, c.closed.isCompleted)
                    assertEquals(1, server.connectionsForTest)
                    good.close()
                } finally {
                    H3Session.createdForTest = null
                    client.close()
                    server.close()
                }
            }
        }

    /** The peer of [c] closed it with H3_NO_ERROR, not with QUIC's code 0. */
    private suspend fun assertClosedWithNoError(c: QuicConnection) =
        assertEquals(Http3ErrorCode.NO_ERROR, assertIs<QuicException.ConnectionLost.ApplicationClosed>(c.closed.await()).code)
}
