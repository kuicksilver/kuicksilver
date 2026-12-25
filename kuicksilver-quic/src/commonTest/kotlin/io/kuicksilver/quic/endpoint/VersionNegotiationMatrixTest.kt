// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.endpoint

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.quic.ConnectionAdmission
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.VersionProfile
import io.kuicksilver.quic.core.ServerEarlyData
import io.kuicksilver.quic.core.useTicket
import io.kuicksilver.quic.ksl
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.tls.EarlyDataState
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * Every client's choice of versions against every server's (RFC 9368, RFC 9369), each with one datagram of the handshake lost,
 * overtaken by the next or doubled, with and without a Retry: the version both sides end in, and that they talk in it.
 */
@OptIn(ExperimentalKuicksilverApi::class)
class VersionNegotiationMatrixTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val v1 = VersionProfile.V1
    private val v2 = VersionProfile.V2

    private class Peer(
        val versions: List<VersionProfile>,
        first: VersionProfile? = null,
    ) {
        val quic: QuicConfig =
            quicConfig {
                versions = this@Peer.versions
                expert { initialVersion = first }
            }
        val flight = first ?: versions[0]

        override fun toString() = versions.joinToString(",", "[", "]") { name(it) } + " from ${name(flight)}"

        private fun name(v: VersionProfile) = if (v == VersionProfile.V1) "v1" else "v2"
    }

    private val clients =
        listOf(
            Peer(listOf(v1)),
            Peer(listOf(v2)),
            Peer(listOf(v1, v2)),
            Peer(listOf(v2, v1)),
            Peer(listOf(v2, v1), first = v1),
            Peer(listOf(v1, v2), first = v2),
        )
    private val servers = listOf(Peer(listOf(v1)), Peer(listOf(v2)), Peer(listOf(v1, v2)), Peer(listOf(v2, v1)))

    /**
     * The version of the connection, or null when there is none in common. The server speaks the version of the client's flight:
     * its own first version that the client lists (compatible negotiation, RFC 9368 section 2.3). Else its Version Negotiation
     * packet: the client's own first version that the server speaks (section 2.2).
     */
    private fun expected(
        c: Peer,
        s: Peer,
    ): VersionProfile? = if (c.flight in s.versions) s.versions.first { it in c.versions } else c.versions.firstOrNull { it in s.versions }

    private enum class Event { None, Lost, Overtaken, Twice }

    private fun give(
        p: EndpointPair,
        toServer: Boolean,
        d: ByteArray,
    ) {
        val b = PacketBuffer.of(d)
        try {
            if (toServer) {
                p.server.handleDatagram(b, d.size, p.clientAddr, Ecn.NotEct, p.now)
            } else {
                p.client.handleDatagram(b, d.size, p.serverAddr, Ecn.NotEct, p.now)
            }
        } finally {
            b.close()
        }
    }

    /** One connection with [event] at datagram [at] of one direction; what went wrong, or null. */
    private fun connect(
        c: Peer,
        s: Peer,
        retry: Boolean,
        event: Event,
        eventToServer: Boolean,
        at: Int,
    ): String? {
        val p = EndpointPair(crypto = ksl, serverQuic = s.quic) { if (retry) admission = ConnectionAdmission.AlwaysRetry }
        var held: ByteArray? = null

        fun filter(toServer: Boolean) =
            { i: Int, b: ByteArray ->
                val overtaken = held
                if (toServer != eventToServer) {
                    true
                } else if (event == Event.Overtaken && i == at + 1 && overtaken != null) {
                    give(p, toServer, b)
                    give(p, toServer, overtaken)
                    false
                } else if (i != at) {
                    true
                } else {
                    if (event == Event.Overtaken) held = b
                    if (event == Event.Twice) give(p, toServer, b)
                    event == Event.None || event == Event.Twice
                }
            }
        p.filterToServer = filter(true)
        p.filterToClient = filter(false)
        p.use { _ ->
            val conn = p.connect(c.quic)
            val ok = p.confirmed(conn)
            val want = expected(c, s)
            if (want == null) {
                p.runUntil { p.closed(conn) != null }
                val r = p.closed(conn)
                return if (r is QuicException.ConnectionLost.VersionNegotiation) null else "no version in common, closed: $r"
            }
            val sc = p.server.connections().singleOrNull()
            if (!ok || sc == null) return "no handshake: client ${p.closed(conn)}, server ${sc?.let { p.closed(it) }}"
            if (conn.version != want || sc.version != want) return "client ${conn.version}, server ${sc.version}, expected $want"
            // the first keys of 1-RTT and the updated ones carry the labels of the version too (RFC 9369 section 3.3.2)
            if (!p.runUntil(2.seconds) { conn.initiateKeyUpdate(p.now) }) return "no key update"
            val id = conn.openStream(bidi = true)
            conn.writeStream(id, "hello".encodeToByteArray(), 0, 5, fin = true)
            val read = p.runUntil(3.seconds) { p.events[sc].orEmpty().any { it is ConnectionEvent.StreamReadable && it.id == id } }
            return if (read) null else "no data after the key update: ${p.closed(conn)}, ${p.closed(sc)}"
        }
    }

    @Test fun everyPairOfVersionListsEndsInTheExpectedVersion() {
        val bad = ArrayList<String>()
        for (c in clients) {
            for (s in servers) {
                for (retry in listOf(false, true)) {
                    fun run(
                        event: Event,
                        toServer: Boolean,
                        at: Int,
                    ) {
                        connect(c, s, retry, event, toServer, at)?.let {
                            val direction = if (toServer) "to the server" else "to the client"
                            bad += "client $c, server $s, retry $retry, $event $direction $at: $it"
                        }
                    }
                    run(Event.None, true, 0)
                    for (event in listOf(Event.Lost, Event.Overtaken, Event.Twice)) {
                        for (toServer in listOf(true, false)) for (at in 0..4) run(event, toServer, at)
                    }
                }
            }
        }
        assertTrue(bad.isEmpty(), "${bad.size} failed:\n${bad.take(5).joinToString("\n")}")
    }

    /**
     * 0-RTT stays in the original version whatever the negotiated one (RFC 9369 section 4.1): sent around the server's switch, with
     * one of the client's datagrams lost or up to three late, its data arrives once.
     */
    @Test fun zeroRttAroundTheSwitchArrivesOnce() {
        val register = ZeroRttReplayRegister(Random(5))
        var accepted = 0
        for (at in 0..4) {
            for (late in 0..3) { // 0: lost
                val label = "datagram $at ${if (late == 0) "lost" else "$late late"}"
                val first =
                    CorePair(
                        crypto = ksl,
                        clientEarly = EarlyDataState.Allowed,
                        serverEarly = ServerEarlyData.of(QuicConfig.Default, CoreFixtures.server().alpn, null, register),
                    )
                val ticket =
                    first.use { p ->
                        assertTrue(p.handshake())
                        assertTrue(p.runUntil(2.seconds) { p.clientEvents.any { it is ConnectionEvent.SessionTicket } })
                        p.keep(
                            p.clientEvents
                                .filterIsInstance<ConnectionEvent.SessionTicket>()
                                .last()
                                .ticket,
                        )
                    }
                val server = servers[3].quic
                var id = -1L
                val p =
                    CorePair(
                        clientQuic = clients[2].quic,
                        serverQuic = server,
                        crypto = ksl,
                        clientEarly = EarlyDataState.Allowed,
                        serverEarly = ServerEarlyData.of(server, CoreFixtures.server().alpn, null, register),
                        clientSetup = { c: ConnectionCore ->
                            assertTrue(c.useTicket(ticket))
                            id = c.openStream(bidi = true)
                            c.writeStream(id, ByteArray(3000) { 65 }, 0, 3000, fin = true)
                        },
                    )
                var held: ByteArray? = null
                p.filterToServer = { i, b ->
                    val h = held
                    val s = p.server
                    if (late > 0 && i == at + late && h != null && s != null) {
                        val buf = PacketBuffer.of(h)
                        s.handleDatagram(buf, h.size, CoreFixtures.clientAddr, Ecn.NotEct, p.now)
                        buf.close()
                    }
                    if (i == at) held = b
                    i != at
                }
                p.use { _ ->
                    assertTrue(p.handshake(), "$label: ${p.closedReason(p.clientEvents)}")
                    var got = 0
                    val buf = ByteArray(8192)
                    p.runUntil(5.seconds) {
                        val n = p.server!!.readStream(id, buf, 0, buf.size)
                        if (n > 0) got += n
                        got >= 3000
                    }
                    assertEquals(3000, got, label)
                    assertEquals(v2, p.client.version, label)
                    assertEquals(v2, p.server!!.version, label)
                    if (p.client.earlyDataAccepted == true) accepted++
                }
            }
        }
        // the runs are about 0-RTT data, not about its repetition in 1-RTT
        assertTrue(accepted >= 12, "0-RTT accepted in $accepted of 20")
    }
}
