// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, ExperimentalAtomicApi::class)

package io.kuicksilver.http3.connectudp

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.kuicksilver.http3.Capsule
import io.kuicksilver.http3.CapsuleProtocol
import io.kuicksilver.http3.CapsuleStream
import io.kuicksilver.http3.ConnectUdp
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3Stream
import io.kuicksilver.http3.UdpProxyConfig
import io.kuicksilver.http3.UdpTargetFilter
import io.kuicksilver.http3.UdpTunnel
import io.kuicksilver.http3.connectUdp
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.runtime.h3Test
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.DatagramSendResult
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.quicConfig
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import kotlinx.io.IOException
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Ending a tunnel is bounded: when the peer gives no flow-control credit for the capsules still queued, the request stream
 * is reset once the close timeout ran out (RFC 9298 section 3.1: closing the socket "MUST close the request stream").
 */
class TunnelCloseBoundTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    // no HTTP/3 datagrams: the tunnel's payloads go as DATAGRAM capsules on the stream, under its flow control
    private val capsulesOnly =
        http3Settings {
            enableConnectProtocol = true
            h3Datagram = false
        }
    private val smallWindow =
        quicConfig {
            flowControl {
                initialStreamWindow = 16_384
                maxStreamWindow = 16_384
            }
        }
    private val payload = ByteArray(60_000)

    /** A tunnel whose client reads nothing, with the proxy's capsule writer waiting for credit, ended by [end]. */
    private suspend fun stalledProxy(
        idle: Boolean,
        end: suspend (Http3Stream) -> Unit,
    ) {
        val pair = H3Pair.open(serverSettings = capsulesOnly, clientSettings = capsulesOnly, clientQuic = smallWindow)
        ProxyRig(pair) { f -> UdpProxyConfig(targetFilter = UdpTargetFilter.AllowAll, linkMtu = 65_535, socketFactory = f) }.use { r ->
            r.serveAll()
            val impl = r.proxy.impl
            impl.closeTimeout = 200.milliseconds
            if (idle) impl.idleTimeoutForTest = 3.seconds
            val stream =
                pair.client.connect(
                    http3Request("CONNECT", "server.test", "/.well-known/masque/udp/192.0.2.50/5000/") {
                        headers = Http3Headers(listOf(CapsuleProtocol.Enabled))
                    },
                    ConnectUdp.PROTOCOL,
                )

            suspend fun judged() {
                val before = impl.fromTargets.load() + impl.clientBusy.load()
                pair.quic.net.deliver(echoAt, r.proxySocket(1), payload)
                withTimeout(10.seconds) { impl.changes.first { impl.fromTargets.load() + impl.clientBusy.load() > before } }
            }
            // until the proxy takes no more of the target's payloads for the client
            while (true) {
                val taken = impl.fromTargets.load()
                val moved =
                    withTimeoutOrNull(1.seconds) {
                        while (impl.fromTargets.load() == taken) {
                            judged()
                            yield()
                        }
                        true
                    }
                if (moved == null) break
            }
            end(stream)
            withTimeout(20.seconds) { r.proxy.activeTunnels.first { it == 0 } }
            val e = assertFailsWith<Throwable> { withTimeout(10.seconds) { stream.input.readAllBytes() } }
            assertEquals(Http3ErrorCode.CONNECT_ERROR, h3Code(e), "$e")
        }
    }

    @Test fun negative_aProxyTunnelTheClientEndsIsResetWhenItsCapsulesCannotLeave() =
        h3Test { stalledProxy(idle = false) { it.output.flushAndClose() } }

    @Test fun negative_anIdleProxyTunnelIsResetWhenItsCapsulesCannotLeave() = h3Test { stalledProxy(idle = true) { } }

    @Test fun negative_aClientTunnelIsResetWhenItsCapsulesCannotLeave() =
        h3Test {
            val pair = H3Pair.open(serverSettings = capsulesOnly, clientSettings = capsulesOnly, serverQuic = smallWindow)
            pair.useScoped { p ->
                val accepted = async { p.server.acceptRequest().acceptConnect(Http3Headers(listOf(CapsuleProtocol.Enabled))) }
                val tunnel: UdpTunnel = p.client.connectUdp(template, "192.0.2.50", 5000, closeTimeout = 200.milliseconds)
                val stream = accepted.await()
                while (withTimeoutOrNull(1.seconds) { tunnel.send(payload) } != null) yield()
                withTimeout(20.seconds) { tunnel.close() }
                val e = assertFailsWith<Throwable> { withTimeout(10.seconds) { stream.input.readAllBytes() } }
                assertEquals(Http3ErrorCode.CONNECT_ERROR, h3Code(e), "$e")
                withTimeout(10.seconds) { tunnel.payloads.toList() } // the tunnel is over: its payloads end
                tunnel.close() // again: nothing more to do
            }
        }

    private class Fake(
        override val stream: Http3Stream,
        private val onClose: suspend () -> Unit,
    ) : CapsuleStream {
        override val capsules: Flow<Capsule> = emptyFlow()
        override val datagrams: Flow<ByteArray> = emptyFlow()

        override suspend fun send(capsule: Capsule) = Unit

        override fun trySendDatagram(payload: ByteArray): DatagramSendResult = DatagramSendResult.Closed

        override suspend fun sendDatagram(payload: ByteArray) = Unit

        override suspend fun close() = onClose()
    }

    private class Resets : Http3Stream {
        val calls = ArrayList<String>()
        override val streamId: Long = 0
        override val input = ByteReadChannel.Empty
        override val output = ByteChannel()
        override var priority: StreamPriority = StreamPriority.Default
        override val headers: Http3Headers = Http3Headers.Empty
        override val datagrams: Flow<ByteArray> = emptyFlow()

        override fun trySendDatagram(payload: ByteArray): DatagramSendResult = DatagramSendResult.Closed

        override suspend fun sendDatagram(payload: ByteArray) = Unit

        override fun reset(code: Long) {
            calls += "reset ${code.toString(16)}"
        }

        override fun stopSending(code: Long) {
            calls += "stop ${code.toString(16)}"
        }
    }

    /** What counts as an ended stream: a close that returned or failed, however late; never one the bound cut short. */
    @Test fun closeOrResetByOutcome() =
        runTest {
            val expired = listOf("reset 10f", "stop 10f")
            for ((name, outcome, close) in listOf<Triple<String, List<String>, suspend () -> Unit>>(
                Triple("at once", emptyList()) { },
                Triple("just in time", emptyList()) { delay(999.milliseconds) },
                Triple("failed", emptyList()) { throw IOException("reset by the peer") },
                Triple("another's cancellation", emptyList()) { throw CancellationException("the writer's") },
                Triple("never", expired) { awaitCancellation() },
                Triple("too late", expired) { delay(1001.milliseconds) },
                Triple("never, failing when cut", expired) {
                    try {
                        awaitCancellation()
                    } catch (e: CancellationException) {
                        throw CancellationException("in its own words", e)
                    }
                },
            )) {
                val s = Resets()
                assertEquals(outcome.isEmpty(), closeOrReset(Fake(s, close), s, 1.seconds), name)
                assertEquals(outcome, s.calls, name)
            }
        }
}
