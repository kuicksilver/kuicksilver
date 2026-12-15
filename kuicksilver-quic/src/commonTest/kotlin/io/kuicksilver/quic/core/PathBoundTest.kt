// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.EcnState
import io.kuicksilver.quic.endpoint.EndpointPair
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * The bounded tail of congestion controllers (`ConnectionCore.settleRetired`): a controller outlives its path only while its packets
 * may be acknowledged, at most `QuicLimits.retiredControllers` of them, so with the four paths at most eight are referenced at all,
 * whatever number of addresses the peer used. Past that the oldest one's packets are abandoned: out of flight without a congestion
 * signal, their frames sent again on the active path (RFC 9002 sections 6.4 and 7; RFC 9000 section 9.4).
 */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class PathBoundTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** A budget of new paths (MigrationBudgetTest) that never runs out: every address the peer uses gets a path here. */
    private fun connected(): Pair<EndpointPair, ConnectionCore> {
        val p =
            EndpointPair(serverQuic = io.kuicksilver.quic.quicConfig { limits = io.kuicksilver.quic.QuicLimits(newPathBurst = 100_000) })
        val c = p.connect()
        assertTrue(p.confirmed(c))
        repeat(30) { p.step() }
        return p to c
    }

    private fun address(k: Int) = InetSocketAddress("10.${1 + k / 200}.${k % 200}.9", 40000 + k % 7)

    /** Every bound of the tail at once on [s]: paths, controllers referenced, the ring, and loss detection's own accounting. */
    private fun assertBounded(
        s: ConnectionCore,
        at: String,
    ) {
        assertTrue(s.paths.all.size <= 4, "$at: ${s.paths.all.size} paths")
        val referenced = s.loss.controllersForTest()
        val live = s.paths.all.map { it.cc }
        val retired = s.paths.retired.orEmpty()
        assertTrue(retired.size <= 4, "$at: ${retired.size} retired controllers")
        for (cc in referenced) {
            assertTrue(live.any { it === cc } || retired.any { it === cc }, "$at: a controller referenced that is neither live nor retired")
        }
        assertTrue(referenced.size <= 8, "$at: ${referenced.size} controllers referenced")
        for (i in s.paths.all.indices) {
            for (j in i + 1 until s.paths.all.size) {
                val a = s.paths.all[i]
                val b = s.paths.all[j]
                assertTrue(a.socket != b.socket || !a.isRemote(b.remote), "$at: two paths at ${b.remote}")
            }
        }
        assertNull(s.recoveryViolationForTest(), at)
    }

    /**
     * T1: a client whose every packet comes from a new IP while nothing of the server's reaches it (no ACK of the server's packets ever
     * comes back): each address costs the server a path, a controller and the PATH_CHALLENGEs it counts. Paths stay at four, and the
     * controllers whose packets are still in flight at eight: until 0.3.0 each evicted path left its controller referenced by its packets
     * for as long as they stayed unacknowledged, so the number grew with the addresses.
     */
    @Test fun aPeerChurningAddressesKeepsAtMostEightControllers() {
        val (p, c) = connected()
        p.use { _ ->
            val s = p.server.connections().single()
            val id = c.openStream(true)
            p.filterToClient = { _, _ -> false }
            p.clientListensOnSource = false
            for (k in 0 until 150) {
                p.clientSource = address(k)
                c.writeStream(id, ByteArray(40) { 0x41 }, 0, 40, false)
                p.step()
                assertBounded(s, "after address $k")
            }
            assertTrue(s.packetsAbandoned > 0, "the oldest controllers' packets were abandoned")
            assertEquals(s.packetsAbandoned, s.stats.packetsAbandoned, "in the stats")
            assertNull(p.closed(s))
        }
    }

    /**
     * T2, T3: the packets of an abandoned controller carried the server's stream data; once the client is reachable again on its last
     * address, that data is sent again on the active path and arrives whole. The abandonment is no loss: the active path's ECN
     * validation does not fail for ECT-marked packets the network never lost, and DPLPMTUD keeps its size (RFC 9000 section 13.4.2.1
     * counts packets "deemed lost"; RFC 8899 takes a verdict only from the network).
     */
    @Test fun abandonedPacketsAreSentAgainOnTheActivePathWithoutACongestionSignal() {
        val (p, c) = connected()
        p.use { _ ->
            val s = p.server.connections().single()
            val id = c.openStream(true)
            val sid = s.openStream(true)
            val body = ByteArray(30_000) { (it % 251).toByte() }
            s.writeStream(sid, body, 0, body.size, true)
            p.filterToClient = { _, _ -> false }
            p.clientListensOnSource = false
            val lostBefore = s.lostPackets
            for (k in 0 until 40) {
                p.clientSource = address(k)
                c.writeStream(id, ByteArray(40) { 0x42 }, 0, 40, false)
                p.step()
                assertBounded(s, "after address $k")
            }
            val abandoned = s.packetsAbandoned
            assertTrue(abandoned > 0, "packets were abandoned")
            assertEquals(lostBefore, s.lostPackets, "an abandonment is not counted as a loss (no ACK came: nothing was detected lost)")
            for (q in s.paths.all) assertTrue(q.ecn.state != EcnState.Failed, "no path's ECN failed from abandoned packets")
            p.clientListensOnSource = true
            p.filterToClient = { _, _ -> true }
            val got = ByteArray(body.size)
            var have = 0
            repeat(3000) {
                if (have < body.size) {
                    p.step()
                    while (have < body.size) {
                        val n = c.readStream(sid, got, have, body.size - have)
                        if (n <= 0) break
                        have += n
                    }
                }
            }
            assertEquals(body.size, have, "the stream arrived whole")
            assertTrue(got.contentEquals(body))
            assertBounded(s, "at the end")
            assertNull(p.closed(s))
        }
    }

    /**
     * T4: once everything in flight was acknowledged, no retired controller is kept, and no lost-packet record refers to one (the ring
     * never extends a controller's life).
     */
    @Test fun aRetiredControllerIsReleasedOnceNothingIsInFlight() {
        val (p, c) = connected()
        p.use { _ ->
            val s = p.server.connections().single()
            val id = c.openStream(true)
            p.filterToClient = { _, _ -> false }
            p.clientListensOnSource = false
            for (k in 0 until 6) {
                p.clientSource = address(k)
                c.writeStream(id, ByteArray(40) { 0x41 }, 0, 40, false)
                p.step()
            }
            assertTrue(
                s.paths.retired
                    .orEmpty()
                    .isNotEmpty(),
                "controllers were retired with packets in flight",
            )
            p.clientListensOnSource = true
            p.filterToClient = { _, _ -> true }
            repeat(500) { p.step() }
            assertTrue(
                s.paths.retired
                    .orEmpty()
                    .isEmpty(),
                "released: ${s.paths.retired?.size}",
            )
            val live = s.paths.all.map { it.cc }
            assertTrue(s.loss.controllersForTest().all { cc -> live.any { it === cc } }, "only live controllers are referenced")
            assertNull(p.closed(s))
        }
    }

    /**
     * A retired controller that is a path's own again (the path it was retired from came back, or took it over) keeps its lost-packet
     * records when nothing is stored any more: a late acknowledgement of a packet declared lost still reaches it as a spurious loss;
     * only the controllers no path has are let go.
     */
    @Test fun aRetiredControllerAPathHasAgainKeepsItsLostRecords() {
        val (p, _) = connected()
        p.use { _ ->
            val s = p.server.connections().single()
            repeat(100) { p.step() }
            assertTrue(s.loss.storesNothing(), "quiet: nothing stored")
            val cc = s.paths.active.cc
            val lost = s.loss.space(io.kuicksilver.quic.recovery.SpaceId.Application).lostCc
            lost[0] = cc // a record of a packet the active path's controller declared lost
            s.paths.retire(cc)
            s.settleRetired()
            assertTrue(
                s.paths.retired
                    .orEmpty()
                    .isEmpty(),
                "settled",
            )
            assertSame(cc, lost[0], "the live path's controller keeps its record")
        }
    }

    /**
     * T17: a client's `closePath` with packets in flight on that path retires its controller like any removal (a client has no gate):
     * kept while they may be acknowledged, then released.
     */
    @Test fun aClosedClientPathWithPacketsInFlightRetiresItsController() {
        val p = EndpointPair()
        val c = p.connect()
        assertTrue(p.confirmed(c))
        p.use { _ ->
            val id = c.addPath(p.serverAddr, p.now)
            p.filterToServer = { _, _ -> false }
            c.probePath(id, p.now)
            p.step()
            val cc = c.paths.byId(id)!!.cc
            assertTrue(cc.bytesInFlight > 0, "the probe is in flight")
            c.closePath(id)
            assertTrue(
                c.paths.retired
                    .orEmpty()
                    .any { it === cc },
                "retired with its probe in flight",
            )
            p.filterToServer = { _, _ -> true }
            repeat(500) { p.step() }
            assertTrue(
                c.paths.retired
                    .orEmpty()
                    .none { it === cc },
                "released once nothing of it is in flight",
            )
            assertTrue(c.loss.controllersForTest().none { it === cc })
        }
    }
}
