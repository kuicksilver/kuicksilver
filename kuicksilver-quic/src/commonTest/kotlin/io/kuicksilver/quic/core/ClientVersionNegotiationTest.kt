// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.native.toByteArray
import io.kuicksilver.quic.CongestionController
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.IoCapabilities
import io.kuicksilver.quic.NewReno
import io.kuicksilver.quic.PathId
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.VersionProfile
import io.kuicksilver.quic.ksl
import io.kuicksilver.quic.qlog.QlogLifecycleTest
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.wire.PacketHeaderCodec
import io.kuicksilver.quic.wire.PacketHeaderView
import io.kuicksilver.quic.wire.VersionNegotiationPacket
import io.kuicksilver.tls.TlsRole
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class ClientVersionNegotiationTest {
    // ---- pre-release review leftover (VN restart kept the first flight in bytesInFlight) ----
    @Test fun vnRestartResetsCongestionState() {
        val p = CorePair(clientQuic = quicConfig { versions = listOf(VersionProfile.V2, VersionProfile.V1) }, crypto = ksl)
        var fed = false
        p.filterToServer = { _, b ->
            if (!fed) {
                fed = true
                feed(p, vn(b, 0x00000001))
                false
            } else {
                true
            }
        }
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil(limit = 2.seconds) { false }
            assertEquals(0L, p.client.stats.bytesInFlight, "the first flight of the abandoned version is not counted forever")
        }
    }

    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** A Version Negotiation packet answering the client's Initial [initial] with [versions]. */
    private fun vn(
        initial: ByteArray,
        vararg versions: Int,
    ): ByteArray {
        val b = PacketBuffer.of(initial)
        val out = PacketBuffer.allocate(1200)
        try {
            val v = PacketHeaderView()
            check(PacketHeaderCodec.parse(b, 0, initial.size, 8, v))
            val n = VersionNegotiationPacket.write(out, b, v.scidOff, v.scidLen, b, v.dcidOff, v.dcidLen, versions, 0x12, 1200)
            return out.toByteArray(n)
        } finally {
            b.close()
            out.close()
        }
    }

    private fun feed(
        p: CorePair,
        bytes: ByteArray,
    ) {
        val b = PacketBuffer.of(bytes)
        try {
            p.client.handleDatagram(b, bytes.size, CoreFixtures.serverAddr, Ecn.NotEct, p.now)
        } finally {
            b.close()
        }
        p.drainEvents(p.client, p.clientEvents)
    }

    @Test fun vnWithoutOurVersionFails() {
        val p = CorePair(crypto = ksl)
        p.filterToServer = { _, _ -> false }
        p.use { _ ->
            p.step()
            feed(p, vn(p.lastClientInitial!!, 0x0a0a0a0a, 0x1a2a3a4a))
            val r = p.closedReason(p.clientEvents)
            assertIs<QuicException.ConnectionLost.VersionNegotiation>(r)
            assertEquals(listOf(0x0a0a0a0a, 0x1a2a3a4a), r.offered)
            assertEquals(listOf(1), r.supported)
        }
    }

    @Test fun vnRestartsWithOtherConfiguredVersion() {
        val p = CorePair(clientQuic = quicConfig { versions = listOf(VersionProfile.V2, VersionProfile.V1) }, crypto = ksl)
        var fed = false
        p.filterToServer = { _, b ->
            if (!fed) {
                fed = true
                feed(p, vn(b, 0x00000001))
                false
            } else {
                true
            }
        }
        p.use { _ ->
            assertTrue(p.handshake(), "client=${p.closedReason(p.clientEvents)} server=${p.closedReason(p.serverEvents)}")
            assertEquals(VersionProfile.V1, p.client.version)
            assertEquals(VersionProfile.V1, p.server!!.version)
            assertNull(p.closedReason(p.clientEvents))
        }
    }

    /**
     * quic-events-04 section 5.1: "Upon receiving a version negotiation packet from the server, the client logs this event with
     * client_versions set and server_versions to the versions in the version negotiation packet and chosen_version to the version
     * it will use for the next initial packet"; "The absence of chosen_version implies no overlap was found".
     */
    @Test fun aVersionNegotiationIsInTheTrace() {
        for (offered in listOf(VersionProfile.V1.version, 0x0a1a2a3a)) {
            val traces = QlogLifecycleTest.Traces()
            val p =
                CorePair(
                    clientQuic =
                        quicConfig {
                            qlog = traces
                            versions = listOf(VersionProfile.V2, VersionProfile.V1)
                        },
                    crypto = ksl,
                )
            p.use { _ ->
                var fed = false
                p.filterToServer = { _, b ->
                    val first = !fed
                    fed = true
                    if (first) feed(p, vn(b, offered, 0x1a2a3a4a))
                    !first
                }
                val overlap = offered == VersionProfile.V1.version
                assertEquals(overlap, p.handshake())
                val logged =
                    QlogLifecycleTest()
                        .events(traces.of(TlsRole.Client))
                        .filter { it["name"] == "transport:version_information" }
                        .map { it["data"] }
                val ours = listOf("6b3343cf", "00000001")
                val expected =
                    if (overlap) {
                        listOf(
                            mapOf(
                                "server_versions" to listOf("00000001", "1a2a3a4a"),
                                "client_versions" to ours,
                                "chosen_version" to "00000001",
                            ),
                            mapOf("server_versions" to listOf("00000001"), "client_versions" to ours, "chosen_version" to "00000001"),
                        )
                    } else {
                        listOf(mapOf("server_versions" to listOf("0a1a2a3a", "1a2a3a4a"), "client_versions" to ours))
                    }
                assertEquals<List<Any?>>(expected, logged)
            }
        }
    }

    private fun headerVersion(b: ByteArray): Int = (1..4).fold(0) { v, i -> (v shl 8) or (b[i].toInt() and 0xff) }

    /**
     * A pair whose client gets a Version Negotiation packet for [offered] alone while its server speaks [server]. Nothing of the
     * abandoned attempt reaches the server: its Initials have the connection IDs of the new one.
     */
    private fun restartedInto(
        client: List<VersionProfile>,
        first: VersionProfile?,
        server: List<VersionProfile>,
        offered: VersionProfile,
    ): CorePair {
        val p =
            CorePair(
                clientQuic =
                    quicConfig {
                        versions = client
                        expert { initialVersion = first }
                    },
                serverQuic = quicConfig { versions = server },
                crypto = ksl,
            )
        var fed = false
        var restarted = false
        p.filterToServer = { _, b ->
            if (!fed) {
                fed = true
                feed(p, vn(b, offered.version))
            } else if (headerVersion(b) == offered.version) {
                restarted = true
            }
            restarted
        }
        return p
    }

    /**
     * RFC 9368 section 4: after a Version Negotiation packet "the client would have selected the same version if it received a
     * Version Negotiation packet that listed the versions in the server's Available Versions field, plus the Negotiated Version.
     * If the client would have selected a different version, the client MUST close the connection with a version negotiation
     * error". The server that speaks the first version would never have sent the packet; that it then upgrades the second
     * attempt back to the first version (compatible negotiation) does not make the packet right.
     */
    @Test fun negative_aServerThatSpeaksTheFirstVersionContradictsTheVersionNegotiation() {
        val v1 = VersionProfile.V1
        val v2 = VersionProfile.V2

        class Case(
            val client: List<VersionProfile>,
            val first: VersionProfile?,
            val server: List<VersionProfile>,
            val offered: VersionProfile,
        )
        for (c in listOf(
            Case(listOf(v2, v1), null, listOf(v2, v1), v1), // upgraded back to v2
            Case(listOf(v1, v2), null, listOf(v1, v2), v2), // and back to v1
            Case(listOf(v2, v1), null, listOf(v1, v2), v1), // stays in the second version
            Case(listOf(v1, v2), null, listOf(v2, v1), v2),
            Case(listOf(v2, v1), v1, listOf(v2, v1), v2), // the second version is the preferred one: still not what it said
            Case(listOf(v2, v1), v1, listOf(v1, v2), v2),
        )) {
            restartedInto(c.client, c.first, c.server, c.offered).use { p ->
                val label = "client ${c.client} first ${c.first} server ${c.server}"
                p.runUntil { p.closedReason(p.clientEvents) != null || p.client.handshakeConfirmedAt != null }
                val r = p.closedReason(p.clientEvents)
                assertIs<QuicException.ConnectionLost.TransportClosed>(r, "$label: in ${p.client.version}, closed: $r")
                assertEquals(0x11L, r.code, "$label: ${r.reason}")
            }
        }
    }

    /**
     * RFC 9369 section 5: "Clients MUST NOT use a session ticket or token from a QUIC version 1 connection to initiate a
     * QUIC version 2 connection, and vice versa." The attempt restarted after Version Negotiation is in another version than
     * the one the token was kept for: its Initials carry no token.
     */
    @Test fun negative_theRestartedAttemptPresentsNoTokenOfTheFirstVersion() {
        val p = CorePair(clientQuic = quicConfig { versions = listOf(VersionProfile.V2, VersionProfile.V1) }, crypto = ksl)
        p.use { _ ->
            p.client.initialToken = ByteArray(40) { 9 } // kept from a version 2 connection to this server

            fun tokenLength(initial: ByteArray): Int {
                val b = PacketBuffer.of(initial)
                try {
                    val v = PacketHeaderView()
                    check(PacketHeaderCodec.parse(b, 0, initial.size, 8, v))
                    return v.tokenLen
                } finally {
                    b.close()
                }
            }
            var first: ByteArray? = null
            p.filterToServer = { _, b ->
                if (first == null) first = b
                false
            }
            p.step()
            val v2Initial = first!!
            assertEquals(40, tokenLength(v2Initial), "the version 2 attempt presents its token")
            feed(p, vn(v2Initial, 0x00000001))
            assertEquals(VersionProfile.V1, p.client.version)
            var restarted: ByteArray? = null
            p.filterToServer = { _, b ->
                if (restarted == null) restarted = b
                true
            }
            p.step()
            assertEquals(0, tokenLength(restarted!!), "the version 1 attempt presents none")
            assertTrue(p.handshake())
        }
    }

    @Test fun negative_vnListsOwnVersion() {
        val p = CorePair(crypto = ksl)
        p.use { _ ->
            p.step()
            feed(p, vn(p.lastClientInitial!!, 0x00000001, 0x0a0a0a0a))
            assertNull(p.closedReason(p.clientEvents))
            assertEquals(VersionProfile.V1, p.client.version)
            assertTrue(p.handshake())
        }
    }

    @Test fun negative_versionNegotiationAfterInitial() {
        val p = CorePair(crypto = ksl)
        p.use { _ ->
            assertTrue(p.runUntil { p.client.hasHandshakeKeys })
            feed(p, vn(p.lastClientInitial!!, 0x0a0a0a0a))
            assertNull(p.closedReason(p.clientEvents))
            assertTrue(p.handshake())
        }
    }

    /** RFC 9000 section 6.2: a client that already acted on a Version Negotiation packet discards any later one; a forged second VN must not end the restarted attempt. */
    @Test fun negative_secondVnIgnored() {
        val p = CorePair(clientQuic = quicConfig { versions = listOf(VersionProfile.V2, VersionProfile.V1) }, crypto = ksl)
        var n = 0
        p.filterToServer =
            { _, b ->
                when (n++) {
                    0 -> {
                        feed(p, vn(b, 0x00000001))
                        false
                    }

                    1 -> {
                        feed(p, vn(b, 0x0a0a0a0a))
                        true
                    }

                    else -> {
                        true
                    }
                }
            }
        p.use { _ ->
            assertTrue(p.handshake(), "client=${p.closedReason(p.clientEvents)}")
            assertEquals(VersionProfile.V1, p.client.version)
            assertNull(p.closedReason(p.clientEvents))
        }
    }

    /**
     * Review finding 15, RFC 9000 section 6.2: "A client MUST discard any Version Negotiation packet if it has received and
     * successfully processed any other packet". A processed Retry counts: a VN echoing the original IDs afterwards used to end the
     * connection (or restart it with the Retry state left over).
     */
    @Test fun negative_versionNegotiationAfterRetryIgnored() {
        val p = CorePair(crypto = ksl)
        p.filterToServer = { _, _ -> false }
        p.use { _ ->
            p.step()
            val first = p.lastClientInitial!!
            p.client.onRetry(
                io.kuicksilver.quic.wire
                    .ConnectionId(ByteArray(8) { 0x42 }),
                ByteArray(16) { 7 },
            )
            feed(p, vn(first, 0x0a0a0a0a))
            assertNull(p.closedReason(p.clientEvents), "the Version Negotiation after a Retry is discarded")
            assertNull(p.client.receivedVnVersions)
        }
    }

    /**
     * The attempt restarted after Version Negotiation has a fresh congestion controller, while its datagrams keep the configured size:
     * the controller counts in it (RFC 9002 section 7.2: max_datagram_size).
     */
    @Test fun theRestartedAttemptsControllerKnowsTheDatagramSize() {
        val sizes = ArrayList<IntArray>()
        val p =
            CorePair(
                clientQuic =
                    quicConfig {
                        versions = listOf(VersionProfile.V2, VersionProfile.V1)
                        pathMtu { initial = 1400 }
                        congestionController = {
                            val size = intArrayOf(1200).also { sizes += it }
                            val inner = NewReno()
                            object : CongestionController by inner {
                                override fun onMtuUpdate(maxDatagramSize: Int) {
                                    size[0] = maxDatagramSize
                                    inner.onMtuUpdate(maxDatagramSize)
                                }
                            }
                        }
                    },
                crypto = ksl,
            )
        var initial = ByteArray(0)
        p.filterToServer = { _, b ->
            initial = b
            false
        }
        p.use { _ ->
            p.client.setPathCapabilities(
                PathId.Initial,
                IoCapabilities(ecnSend = false, ecnReceive = false, gsoMaxSegments = 1, gro = false, df = true, batch = 1),
            )
            p.step()
            assertEquals(1400, p.client.path.mtu)
            val before = sizes.size
            feed(p, vn(initial, 0x00000001))
            assertEquals(VersionProfile.V1, p.client.version)
            assertEquals(before + 1, sizes.size, "a controller of its own")
            assertEquals(1400, p.client.path.mtu)
            assertEquals(1400, sizes.last()[0])
        }
    }

    /**
     * RFC 8999 section 6: "An endpoint MUST ignore a packet that contains no Supported Version fields or contains a truncated
     * Supported Version value." Each such packet is dropped and counted, and the handshake it met goes on.
     */
    private fun ignored(malformed: (initial: ByteArray) -> ByteArray) {
        val p = CorePair(clientQuic = quicConfig { versions = listOf(VersionProfile.V1, VersionProfile.V2) }, crypto = ksl)
        var fed = false
        p.filterToServer = { _, b ->
            if (!fed) {
                fed = true
                val dropped = p.client.stats.datagramsDropped
                feed(p, malformed(b))
                assertEquals(dropped + 1, p.client.stats.datagramsDropped, "dropped")
                assertNull(p.client.receivedVnVersions, "not acted on")
            }
            true
        }
        p.use { _ ->
            assertTrue(p.handshake(), "client=${p.closedReason(p.clientEvents)} server=${p.closedReason(p.serverEvents)}")
            assertTrue(fed)
            assertEquals(VersionProfile.V1, p.client.version, "no restart in another version")
            assertNull(p.closedReason(p.clientEvents))
        }
    }

    @Test fun negative_versionNegotiationWithoutVersionsIsIgnored() = ignored { vn(it) }

    @Test fun negative_versionNegotiationWithATruncatedVersionIsIgnored() {
        for (extra in 1..3) {
            ignored { vn(it, 0x0a0a0a0a) + ByteArray(extra) } // no version of ours: it would have ended the attempt
            ignored { vn(it, VersionProfile.V2.version) + ByteArray(extra) } // one of ours: it would have restarted it
            ignored { vn(it) + ByteArray(extra) } // nothing but a truncated one
        }
    }

    /** An ignored packet uses nothing up: a well-formed Version Negotiation after it is acted on as the first one. */
    @Test fun aWellFormedVersionNegotiationAfterAnIgnoredOneCounts() {
        val p = CorePair(clientQuic = quicConfig { versions = listOf(VersionProfile.V2, VersionProfile.V1) }, crypto = ksl)
        var fed = false
        p.filterToServer = { _, b ->
            val first = !fed
            if (first) {
                fed = true
                feed(p, vn(b))
                feed(p, vn(b, 0x00000001))
            }
            !first
        }
        p.use { _ ->
            assertTrue(p.handshake())
            assertEquals(VersionProfile.V1, p.client.version)
        }
    }
}
