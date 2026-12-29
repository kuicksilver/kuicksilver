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
import io.kuicksilver.http3.activeRequestsForTest
import io.kuicksilver.http3.connectUdp
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.DatagramSendResult
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.testkit.VirtualTestScope
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * Ending a tunnel is bounded: when the peer gives no flow-control credit for the capsules still queued, however few,
 * the request stream is reset once the close timeout ran out (RFC 9298 section 3.1: closing the socket
 * "MUST close the request stream").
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
    private val closeTimeout = 200.milliseconds

    /** One [payload] on the stream: the capsule's type and length, the Context ID, the payload. */
    private val capsuleSize = 1 + 4 + 1 + payload.size

    /**
     * How many payloads wait for a peer that reads nothing. Its HTTP/3 layer takes less than 100 KiB before it stops giving
     * credit; what is left waits at the sender: less than its stream writer's channel holds (1 MiB), about as much, and more
     * than that channel and the capsule queue together.
     */
    private val backlogs = listOf(10, 20, 100)

    /** A tunnel with [payloads] sent by its target, whose client has read nothing, once the client or the idle timeout ended it. */
    private suspend fun VirtualTestScope.proxyTunnelEnded(
        payloads: Int,
        idle: Boolean,
        closeTimeout: Duration,
        ended: suspend (ProxyRig, Http3Stream) -> Unit,
    ) {
        val pair = H3Pair.open(serverSettings = capsulesOnly, clientSettings = capsulesOnly, clientQuic = smallWindow)
        ProxyRig(
            pair,
            seams = seams,
        ) { f -> UdpProxyConfig(targetFilter = UdpTargetFilter.AllowAll, linkMtu = 65_535, socketFactory = f) }.use { r ->
            val impl = r.proxy.impl
            impl.closeTimeout = closeTimeout
            r.serveAll()
            val stream =
                pair.client.connect(
                    http3Request("CONNECT", "server.test", "/.well-known/masque/udp/192.0.2.50/5000/") {
                        headers = Http3Headers(listOf(CapsuleProtocol.Enabled))
                    },
                    ConnectUdp.PROTOCOL,
                )
            repeat(payloads) {
                // forwarded, or dropped once the capsule queue is full
                val before = impl.fromTargets.load() + impl.clientBusy.load()
                pair.quic.net.deliver(echoAt, r.proxySocket(1), payload)
                withTimeout(10.seconds) { impl.changes.first { impl.fromTargets.load() + impl.clientBusy.load() > before } }
            }
            if (idle) {
                pass(r.proxy.config.idleTimeout) // since the last payload
            } else {
                stream.output.flushAndClose()
            }
            ended(r, stream)
        }
    }

    private suspend fun VirtualTestScope.resetOnceTheTimeoutRanOut(idle: Boolean) {
        for (n in backlogs) {
            proxyTunnelEnded(n, idle, closeTimeout) { r, stream ->
                val from = elapsed
                withTimeout(10.seconds) { r.proxy.activeTunnels.first { it == 0 } }
                assertEquals(closeTimeout, elapsed - from, "$n payloads: the tunnel ended")
                // the proxy is done with the stream, not only with the tunnel, though its client has read nothing yet
                withTimeout(10.seconds) {
                    r.pair.server.activeRequestsForTest
                        .first { it == 0 }
                }
                val e = assertFailsWith<Throwable>("$n payloads") { withTimeout(10.seconds) { stream.input.readAllBytes() } }
                assertEquals(Http3ErrorCode.CONNECT_ERROR, h3Code(e), "$n payloads: $e")
            }
        }
    }

    @Test fun negative_aProxyTunnelTheClientEndsIsResetWhenItsCapsulesCannotLeave() =
        virtualTest {
            resetOnceTheTimeoutRanOut(
                idle = false,
            )
        }

    @Test fun negative_anIdleProxyTunnelIsResetWhenItsCapsulesCannotLeave() = virtualTest { resetOnceTheTimeoutRanOut(idle = true) }

    /** Capsules that leave in time are followed by the FIN, never by a reset; the tunnel counts until then. */
    @Test fun aBacklogTheClientReadsInTimeEndsWithAFin() =
        virtualTest {
            for (n in listOf(24, 40)) {
                proxyTunnelEnded(n, idle = false, closeTimeout = 1.minutes) { r, stream ->
                    // a proxy slower than its target drops what its full queue cannot take
                    val sent =
                        r.proxy.impl.fromTargets
                            .load()
                            .toInt()
                    assertTrue(sent * capsuleSize > 1 shl 20, "more than the stream's writer holds: $sent of $n")
                    assertEquals(sent * capsuleSize, withTimeout(10.seconds) { stream.input.readAllBytes() }.size)
                    withTimeout(10.seconds) { r.proxy.activeTunnels.first { it == 0 } }
                }
            }
        }

    /** What the client's side takes in without its application reading has left the proxy, and so has the FIN behind it. */
    @Test fun aBacklogTheClientHoldsEndsWithAFin() =
        virtualTest {
            // more than the stream's window, less than the 64 KiB of an unread body the client's HTTP/3 layer takes
            proxyTunnelEnded(1, idle = false, closeTimeout = 1.minutes) { r, stream ->
                withTimeout(10.seconds) { r.proxy.activeTunnels.first { it == 0 } }
                assertEquals(capsuleSize, withTimeout(10.seconds) { stream.input.readAllBytes() }.size)
            }
        }

    @Test fun negative_aClientTunnelIsResetWhenItsCapsulesCannotLeave() =
        virtualTest {
            for (n in backlogs) {
                val pair = H3Pair.open(serverSettings = capsulesOnly, clientSettings = capsulesOnly, serverQuic = smallWindow)
                pair.useScoped { p ->
                    val accepted = async { p.server.acceptRequest().acceptConnect(Http3Headers(listOf(CapsuleProtocol.Enabled))) }
                    val tunnel: UdpTunnel = p.client.connectUdp(template, "192.0.2.50", 5000, closeTimeout = closeTimeout)
                    val stream = accepted.await()
                    // more than the queue holds: the rest of the sends fail with the close
                    val sends = launch(start = CoroutineStart.UNDISPATCHED) { runCatching { repeat(n) { tunnel.send(payload) } } }
                    val from = elapsed
                    withTimeout(10.seconds) { tunnel.close() }
                    assertEquals(closeTimeout, elapsed - from, "$n payloads: close() returned")
                    withTimeout(10.seconds) { p.client.activeRequestsForTest.first { it == 0 } }
                    val e = assertFailsWith<Throwable>("$n payloads") { withTimeout(10.seconds) { stream.input.readAllBytes() } }
                    assertEquals(Http3ErrorCode.CONNECT_ERROR, h3Code(e), "$n payloads: $e")
                    withTimeout(10.seconds) { tunnel.payloads.toList() } // the tunnel is over: its payloads end
                    tunnel.close() // again: nothing more to do
                    withTimeout(10.seconds) { sends.join() }
                }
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
