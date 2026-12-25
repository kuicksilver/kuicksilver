// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testing

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.ipLiteral
import io.kuicksilver.tls.TlsIdentity
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** MTU black holes, NAT rebind, ECN marking and a second client path in the simulator. */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class SimLinkTest {
    @BeforeTest fun load() {
        KslLoader.ensureLoaded()
        SimScenario.defaultTls =
            { SimScenario.nullTls(TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())) }
    }

    private val t0 = TimeMark(1_000_000_000L)

    private fun link(params: LinkParams) = SimLink(params, Random(1), "test")

    private fun deliveredSizes(
        l: SimLink,
        at: TimeMark,
    ) = l.due(at).map { it.bytes.size }

    @Test fun mtuDropsLargerDatagrams() {
        val l = link(LinkParams(mtu = 1300))
        l.send(ByteArray(1300), Ecn.NotEct, t0)
        l.send(ByteArray(1301), Ecn.NotEct, t0)
        assertEquals(listOf(1300), deliveredSizes(l, t0 + 1.seconds))
        assertEquals(1L, l.dropped)
    }

    @Test fun setMtuMidRunAffectsOnlyLaterDatagrams() {
        val l = link(LinkParams())
        l.send(ByteArray(1400), Ecn.NotEct, t0)
        l.mtu = 1300
        l.send(ByteArray(1400), Ecn.NotEct, t0 + 1.milliseconds)
        assertEquals(
            listOf(1400),
            deliveredSizes(l, t0 + 1.seconds),
            "the datagram already on the wire still arrives; the later one hits the black hole",
        )
    }

    @Test fun bleachClearsEcn() {
        val l = link(LinkParams(ecn = EcnMarking.Bleach))
        l.send(ByteArray(100), Ecn.Ect0, t0)
        l.send(ByteArray(100), Ecn.Ce, t0)
        assertEquals(listOf(Ecn.NotEct, Ecn.NotEct), l.due(t0 + 1.seconds).map { it.ecn })
    }

    @Test fun ceRateMarksEctOnly() {
        val l = link(LinkParams(ecn = EcnMarking.CeRate(1.0)))
        l.send(ByteArray(100), Ecn.Ect0, t0)
        l.send(ByteArray(100), Ecn.NotEct, t0)
        l.send(ByteArray(100), Ecn.Ect1, t0)
        assertEquals(listOf(Ecn.Ce, Ecn.NotEct, Ecn.Ce), l.due(t0 + 1.seconds).map { it.ecn })
        val pass = link(LinkParams())
        pass.send(ByteArray(100), Ecn.Ect0, t0)
        assertEquals(listOf(Ecn.Ect0), pass.due(t0 + 1.seconds).map { it.ecn })
    }

    @Test fun rebindChangesSourceAddressSeenByServer() {
        Simulator(seed = 11, LinkParams()).use { sim ->
            val (ct, st) = SimScenario.defaultTls!!()
            val conn = sim.connect(tlsClient = ct, tlsServer = st)
            assertTrue(sim.runUntil(5.seconds) { conn.handshakeDone }.finished)
            assertEquals(40000, sim.lastClientSourceSeenByServer!!.port)
            sim.rebindClient(port = 40001)
            assertEquals(40001, sim.clientAddress.port)
            assertEquals("10.0.0.1", sim.clientAddress.ipLiteral(), "the same host")
            val r = SimScenario.transfer(sim, 64 shl 10, connection = conn) // traffic after the rebind
            assertTrue(r.finished, "${r.violations}")
            assertEquals(40001, sim.lastClientSourceSeenByServer!!.port, "the server now sees the new source port")
        }
    }

    /**
     * A port-only rebind keeps the client's literal: built from `hostname`, the new address took the name of a reverse DNS
     * lookup on the JVM and Android (127.0.0.1 became "localhost/127.0.0.1"). The loopback has a name on every usual host,
     * so the old code fails here; the fixed one passes whatever the host's resolver says.
     */
    @Test fun rebindKeepsTheLiteral() {
        Simulator(seed = 13, LinkParams()).use { sim ->
            sim.clientAddress = InetSocketAddress("127.0.0.1", 40000)
            sim.rebindClient(port = 40001)
            assertEquals(40001, sim.clientAddress.port)
            assertEquals("127.0.0.1", sim.clientAddress.ipLiteral())
            assertEquals(InetSocketAddress("127.0.0.1", 40001).toString(), sim.clientAddress.toString())
        }
    }

    /**
     * The client moves to another port and its old address lives on as a second path: what the server still sends there (its
     * PATH_CHALLENGE to the previous path, RFC 9000 section 9.3.3) takes that path's link, with that link's loss alone.
     */
    @Test fun secondPathIndependentLoss() {
        fun deliveredWith(loss: Double): Pair<Long, Long> =
            Simulator(seed = 12, LinkParams()).use { sim ->
                val old = InetSocketAddress(sim.clientAddress.ipLiteral(), sim.clientAddress.port)
                val idx = sim.addClientPath(old, LinkParams(lossRate = loss))
                assertEquals(1, idx)
                val r =
                    SimScenario.transfer(sim, 256 shl 10, atBytes = 64L shl 10, midway = {
                        assertEquals(0L, sim.pathDelivered(idx), "nothing on the second path before the move")
                        sim.rebindClient(port = 40001)
                    })
                assertTrue(r.finished && r.violations.isEmpty(), "loss $loss of the second path does not touch the first: ${r.violations}")
                assertEquals(0L, sim.misrouted, "the old address has a link")
                sim.pathDelivered(0) to sim.pathDelivered(idx)
            }
        val (_, alive) = deliveredWith(0.0)
        val (first, dead) = deliveredWith(1.0)
        assertTrue(alive > 0, "datagrams to the old address travel on the second path")
        assertEquals(0L, dead, "the second path's own loss takes them")
        assertTrue(first > 0, "and nothing of the first path's")
    }

    @Test fun seedStillReproducesRun() {
        fun run() =
            Simulator(42, LinkParams(lossRate = 0.03, reorderRate = 0.02, ecn = EcnMarking.CeRate(0.1))).use {
                SimScenario.transfer(it, 256 shl 10)
            }
        val a = run()
        val b = run()
        assertTrue(a.finished && b.finished)
        assertEquals(a.traceHash, b.traceHash)
    }
}
