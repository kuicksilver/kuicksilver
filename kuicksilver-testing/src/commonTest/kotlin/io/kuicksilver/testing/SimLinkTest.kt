// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testing

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.EcnState
import io.kuicksilver.quic.IoCapabilities
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.ipLiteral
import io.kuicksilver.tls.TlsIdentity
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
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

    /** Both apply on a limited link: the time in the queue and on the wire, then the path's own jitter, which reorders. */
    @Test fun jitterAppliesOnALimitedLink() {
        val rate = 8_000_000L // 1000 bytes are 1 ms on the wire
        val l = link(LinkParams(delay = 10.milliseconds, jitter = 5.milliseconds, bandwidthBitsPerSecond = rate))
        repeat(50) { l.send(ByteArray(1000) { _ -> it.toByte() }, Ecn.NotEct, t0) }
        assertEquals(t0 + 50.milliseconds, l.busyUntil, "jitter does not slow the link itself")
        val arrivals = ArrayList<Pair<TimeMark, Byte>>()
        while (true) {
            val at = l.nextArrival() ?: break
            for (d in l.due(at)) arrivals += at to d.bytes[0]
        }
        assertEquals(50, arrivals.size)
        val late = arrivals.map { (at, i) -> at - (t0 + 10.milliseconds + (i + 1).milliseconds) }
        assertTrue(late.all { it >= 0.milliseconds && it < 5.milliseconds }, "$late")
        assertTrue(late.toSet().size > 40, "each datagram has its own: $late")
        assertTrue(arrivals.map { it.second } != (0 until 50).map { it.toByte() }, "a jitter above the gap between datagrams reorders them")
    }

    private val ecnCapabilities = IoCapabilities(ecnSend = true, ecnReceive = true, gsoMaxSegments = 1, gro = false, df = false, batch = 1)

    /** Every impairment of the link changes the run: a parameter that did nothing would leave the trace as it is. */
    @Test fun everyParameterChangesTheRun() {
        fun hash(params: LinkParams): Long =
            Simulator(7, params, pathCapabilities = ecnCapabilities).use {
                val r = SimScenario.transfer(it, 256 shl 10)
                // the null protector takes a changed packet for a whole one, so corruption breaks the connection here
                if (params.corruptRate == 0.0) assertTrue(r.finished && r.violations.isEmpty(), "$params: ${r.violations}")
                r.traceHash
            }
        val bw = 20_000_000L
        val runs =
            listOf(
                LinkParams(),
                LinkParams(delay = 11.milliseconds),
                LinkParams(jitter = 5.milliseconds),
                LinkParams(bandwidthBitsPerSecond = bw),
                LinkParams(bandwidthBitsPerSecond = bw, jitter = 5.milliseconds),
                LinkParams(bandwidthBitsPerSecond = bw, queueLimitBytes = 10_000),
                LinkParams(lossRate = 0.02),
                LinkParams(lossMask = setOf(20)),
                LinkParams(burstLoss = BurstLoss(20, 3)),
                LinkParams(reorderRate = 0.1),
                LinkParams(duplicateRate = 0.1),
                LinkParams(corruptRate = 0.02),
                LinkParams(ecn = EcnMarking.Bleach),
                LinkParams(ecn = EcnMarking.CeRate(0.1)),
            )
        val same = runs.groupBy { hash(it) }.values.filter { it.size > 1 }
        assertTrue(same.isEmpty(), "equal runs: $same")
    }

    /** An endpoint that marks nothing leaves a link that marks or bleaches nothing to do: said, not run as if it tested ECN. */
    @Test fun negative_ecnImpairmentsNeedAnEndpointThatMarks() {
        for (ecn in listOf(EcnMarking.Bleach, EcnMarking.CeRate(0.1))) {
            val e = assertFailsWith<IllegalArgumentException> { Simulator(1, LinkParams(ecn = ecn)).close() }
            assertTrue("pathCapabilities" in e.message.orEmpty(), e.message)
            assertFailsWith<IllegalArgumentException> { Simulator(1, LinkParams(), LinkParams(ecn = ecn)).close() }
            Simulator(1, LinkParams()).use { sim ->
                assertFailsWith<IllegalArgumentException> { sim.addClientPath(InetSocketAddress("10.0.0.3", 1), LinkParams(ecn = ecn)) }
            }
            Simulator(1, LinkParams(ecn = ecn), pathCapabilities = ecnCapabilities).close()
        }
        Simulator(1, LinkParams(ecn = EcnMarking.CeRate(0.0))).close()
    }

    @Test fun seedStillReproducesRun() {
        fun run(seed: Long) =
            Simulator(
                seed,
                LinkParams(jitter = 2.milliseconds, lossRate = 0.03, reorderRate = 0.02, ecn = EcnMarking.CeRate(0.1)),
                pathCapabilities = ecnCapabilities,
            ).use { sim ->
                val (ct, st) = SimScenario.defaultTls!!()
                val conn = sim.connect(tlsClient = ct, tlsServer = st)
                SimScenario.transfer(sim, 256 shl 10, connection = conn).also { r ->
                    assertTrue(r.finished && r.violations.isEmpty(), "${r.violations}")
                    assertEquals(EcnState.Capable, conn.client.stats.ecnState, "the marks arrive and are reported back")
                }
            }
        assertEquals(run(42).traceHash, run(42).traceHash)
        assertTrue(run(42).traceHash != run(43).traceHash, "another seed is another run")
    }
}
