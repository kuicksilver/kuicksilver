// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.VersionProfile
import io.kuicksilver.quic.ksl
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.tls.KeyExchangeGroups
import io.kuicksilver.tls.QuicCrypto
import io.kuicksilver.tls.QuicTlsSession
import io.kuicksilver.tls.ServerTlsOverride
import io.kuicksilver.tls.TlsConfig
import io.kuicksilver.tls.TlsEvent
import io.kuicksilver.tls.TlsRole
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * RFC 8446 section 4.1.2 (RFC 9846 section 4.2.2): after a HelloRetryRequest "the client MUST send the same ClientHello without
 * modification, except" for a listed few extensions; quic_transport_parameters is not one. The first transport parameters are
 * the peer's: the version is chosen from them once (RFC 9368 section 2.3), an identical second set changes nothing and another
 * one ends the handshake with illegal_parameter. [CorePair.close] checks that every native object is closed.
 */
@OptIn(ExperimentalKuicksilverApi::class)
class SecondClientHelloTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val v1v2 = quicConfig { versions = listOf(VersionProfile.V1, VersionProfile.V2) }
    private val v2v1 = quicConfig { versions = listOf(VersionProfile.V2, VersionProfile.V1) }

    private val illegalParameter = 0x100L + 47

    /** [QuicCrypto] whose sessions of [role] hand their events through [change], which may alter one, add some after it or keep it back. */
    private class ChangedEvents(
        private val inner: QuicCrypto,
        private val role: TlsRole,
        private val change: (TlsEvent) -> List<TlsEvent>,
    ) : QuicCrypto by inner {
        override fun newSession(config: TlsConfig) = wrap(inner.newSession(config), config)

        override fun newSession(
            config: TlsConfig,
            earlyData: Boolean,
        ) = wrap(inner.newSession(config, earlyData), config)

        private fun wrap(
            s: QuicTlsSession,
            config: TlsConfig,
        ): QuicTlsSession {
            if (config.role != role) return s
            val queued = ArrayDeque<TlsEvent>()
            return object : QuicTlsSession by s {
                override fun nextEvent(): TlsEvent? {
                    while (queued.isEmpty()) queued += change(s.nextEvent() ?: return null)
                    return queued.removeFirst()
                }
            }
        }
    }

    /** A pair whose server answers the first ClientHello with a HelloRetryRequest: it takes no group the client sent a share for. */
    private fun retried(crypto: QuicCrypto) =
        CorePair(
            clientQuic = v1v2,
            serverQuic = v2v1,
            crypto = crypto,
            clientTls =
                CoreFixtures.client {
                    keyExchangeGroups = KeyExchangeGroups(listOf(KeyExchangeGroups.X25519, KeyExchangeGroups.SECP256R1))
                },
            serverTls =
                CoreFixtures.server {
                    keyExchangeGroups = KeyExchangeGroups(listOf(KeyExchangeGroups.SECP384R1, KeyExchangeGroups.SECP256R1))
                },
        )

    /** The versions the server core went through until the handshake ended either way. */
    private fun serverVersions(p: CorePair): List<VersionProfile> {
        val seen = ArrayList<VersionProfile>()
        p.runUntil {
            p.server?.version?.let { if (it != seen.lastOrNull()) seen += it }
            p.closedReason(p.serverEvents) != null || p.serverEvents.any { it is ConnectionEvent.HandshakeCompleted }
        }
        return seen
    }

    private fun assertRefused(
        p: CorePair,
        events: List<ConnectionEvent>,
    ) {
        val r = p.closedReason(events)
        assertIs<QuicException.ConnectionLost.TransportClosed>(r, "closed: $r")
        assertEquals(illegalParameter, r.code, r.reason)
    }

    @Test fun theUpgradeGoesThroughAHelloRetryRequest() {
        var hellos = 0
        val crypto =
            ChangedEvents(ksl, TlsRole.Client) {
                if (it is TlsEvent.CryptoData && it.data[0].toInt() == 1) hellos++
                listOf(it)
            }
        retried(crypto).use { p ->
            assertEquals(listOf(VersionProfile.V1, VersionProfile.V2), serverVersions(p))
            assertTrue(p.handshake())
            assertEquals(2, hellos, "the server sent a HelloRetryRequest")
            assertEquals(VersionProfile.V2, p.client.version)
        }
    }

    @Test fun negative_aSecondClientHelloWithAnotherVersionListIsRefused() {
        val list = byteArrayOf(0, 0, 0, 1, 0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf.toByte())
        var hellos = 0
        var changed = 0
        val crypto =
            ChangedEvents(ksl, TlsRole.Client) { e ->
                if (e is TlsEvent.CryptoData && e.data[0].toInt() == 1 && ++hellos == 2) {
                    val d = e.data
                    for (i in 0..d.size - list.size) {
                        if (list.indices.all { d[i + it] == list[it] }) {
                            byteArrayOf(0, 0, 0, 1).copyInto(d, i + 8)
                            changed++
                        }
                    }
                }
                listOf(e)
            }
        retried(crypto).use { p ->
            assertEquals(listOf(VersionProfile.V1, VersionProfile.V2), serverVersions(p), "the version is chosen once")
            assertEquals(1, changed)
            assertRefused(p, p.serverEvents)
            assertTrue(p.runUntil { p.closedReason(p.clientEvents) != null }, "the client reads the close")
        }
    }

    /** Where the extension [type] of the ClientHello [d] starts (its type field; RFC 9846 section 4.2.2 for the fields before it). */
    private fun extensionAt(
        d: ByteArray,
        type: Int,
    ): Int {
        fun u8(i: Int) = d[i].toInt() and 0xff

        fun u16(i: Int) = (u8(i) shl 8) or u8(i + 1)
        var i = 38
        i += 1 + u8(i) // legacy_session_id
        i += 2 + u16(i) // cipher_suites
        i += 1 + u8(i) // legacy_compression_methods
        i += 2 // the length of the extensions
        while (u16(i) != type) i += 4 + u16(i + 2)
        return i
    }

    /** The ClientHello [d] whose quic_transport_parameters (0x39) are an extension of an unknown type. */
    private fun withoutTransportParameters(d: ByteArray) = d.copyOf().also { it[extensionAt(it, 0x39)] = 0xff.toByte() }

    /** The ClientHello [d] with a legacy_session_id of 32 bytes in place of the empty one. */
    private fun withSessionId(d: ByteArray): ByteArray {
        assertEquals(0, d[38].toInt())
        val out = d.copyOfRange(0, 38) + byteArrayOf(32) + ByteArray(32) { 0x5a } + d.copyOfRange(39, d.size)
        val n = out.size - 4
        for (i in 1..3) out[i] = (n ushr (8 * (3 - i))).toByte()
        return out
    }

    /** ksl whose client hands its [which]th ClientHello through [change]; null keeps it back. */
    private fun clientHello(
        which: Int,
        change: (ByteArray) -> ByteArray?,
    ): QuicCrypto {
        var hellos = 0
        return ChangedEvents(ksl, TlsRole.Client) { e ->
            if (e is TlsEvent.CryptoData && e.data[0].toInt() == 1 && ++hellos == which) {
                listOfNotNull(change(e.data)?.let { TlsEvent.CryptoData(e.level, it) })
            } else {
                listOf(e)
            }
        }
    }

    /** The code of the CONNECTION_CLOSE the client reads, which is the one the server closed with. */
    private fun assertClientReads(
        code: Long,
        p: CorePair,
        what: String,
    ) {
        assertTrue(p.runUntil { p.closedReason(p.clientEvents) != null }, "$what: the client reads the close")
        for (events in listOf(p.serverEvents, p.clientEvents)) {
            val r = p.closedReason(events)
            assertIs<QuicException.ConnectionLost.TransportClosed>(r, "$what: $r")
            assertEquals(code, r.code, "$what: ${r.reason}")
        }
        assertTrue(p.serverEvents.none { it is ConnectionEvent.HandshakeCompleted }, what)
    }

    /** RFC 9001 section 8.2: missing_extension (0x016d), whichever ClientHello lacks the transport parameters. */
    @Test fun negative_aClientHelloWithoutTransportParametersIsMissingExtension() {
        for (which in 1..2) {
            retried(clientHello(which, ::withoutTransportParameters)).use { assertClientReads(0x16d, it, "ClientHello $which of 2") }
        }
        CorePair(crypto = clientHello(1, ::withoutTransportParameters)).use { assertClientReads(0x16d, it, "the only ClientHello") }
        // the ClientHello is looked at a second time after the pause for the identity, which makes it no second one
        val identity = ServerTlsOverride(CoreFixtures.server().identity!!)
        val paused = CoreFixtures.server { sniSelector = { identity } }
        CorePair(crypto = clientHello(1, ::withoutTransportParameters), serverTls = paused).use {
            assertClientReads(0x16d, it, "the only ClientHello, after a pause")
        }
    }

    /** RFC 9001 section 8.4: PROTOCOL_VIOLATION, for a second ClientHello as for the first. */
    @Test fun negative_aSessionIdInEitherClientHelloIsAProtocolViolation() {
        for (which in 1..2) {
            retried(clientHello(which, ::withSessionId)).use { assertClientReads(0x0a, it, "ClientHello $which") }
        }
    }

    /**
     * The second ClientHello in CRYPTO frames of a few cuts, in order and in reverse: with a session ID it is refused all the same,
     * and unchanged it completes the handshake.
     */
    @Test fun aSecondClientHelloInAnyFramesIsReadToItsSessionId() {
        fun v4(x: Int) = byteArrayOf((0x80 or (x ushr 24)).toByte(), (x ushr 16).toByte(), (x ushr 8).toByte(), x.toByte())
        for (cuts in listOf(listOf(1), listOf(3, 38), listOf(38, 39), listOf(2, 4, 5, 6, 37, 100))) {
            for (reversed in listOf(false, true)) {
                for (sessionId in listOf(false, true)) {
                    val what = "cuts $cuts reversed $reversed session ID $sessionId"
                    var hello: ByteArray? = null
                    val crypto =
                        clientHello(2) {
                            hello = if (sessionId) withSessionId(it) else it
                            null
                        }
                    retried(crypto).use { p ->
                        assertTrue(p.runUntil { hello != null }, what)
                        val h = hello!!
                        val start =
                            p.client.cryptoStreams.send[0]
                                .written
                                .toInt()
                        val ends = cuts + h.size
                        val frames =
                            ends.mapIndexed { i, end ->
                                val from = if (i == 0) 0 else ends[i - 1]
                                0 to byteArrayOf(0x06) + v4(start + from) + v4(end - from) + h.copyOfRange(from, end)
                            }
                        p.client.testInjectFrames.addAll(if (reversed) frames.reversed() else frames)
                        if (sessionId) {
                            assertClientReads(0x0a, p, what)
                        } else {
                            assertTrue(p.handshake(), "$what: ${p.closedReason(p.serverEvents)}")
                        }
                    }
                }
            }
        }
    }

    /** The core on its own, whatever [QuicCrypto] reports the parameters twice, on either side. */
    @Test fun theSameTransportParametersAgainChangeNothing() {
        for (role in TlsRole.entries) {
            var reports = 0
            val crypto =
                ChangedEvents(ksl, role) {
                    if (it is TlsEvent.PeerTransportParameters) {
                        reports++
                        // a version of the second report is not looked at either: the first one settled it
                        listOf(it, TlsEvent.PeerTransportParameters(it.encoded.copyOf(), VersionProfile.V1.version))
                    } else {
                        listOf(it)
                    }
                }
            CorePair(clientQuic = v1v2, serverQuic = v2v1, crypto = crypto).use { p ->
                assertTrue(p.handshake(), "$role: ${p.closedReason(p.clientEvents)} ${p.closedReason(p.serverEvents)}")
                assertEquals(1, reports)
                assertEquals(VersionProfile.V2, p.client.version)
                assertEquals(VersionProfile.V2, p.server!!.version)
            }
        }
    }

    @Test fun negative_otherTransportParametersInASecondReportAreRefused() {
        for (role in TlsRole.entries) {
            val crypto =
                ChangedEvents(ksl, role) {
                    if (it is TlsEvent.PeerTransportParameters) {
                        // a parameter both sides would accept on its own: an unknown one at the end (RFC 9000 section 18.1)
                        val other = it.encoded + byteArrayOf(0x40, 0x7a, 0)
                        listOf(it, TlsEvent.PeerTransportParameters(other, it.negotiatedVersion))
                    } else {
                        listOf(it)
                    }
                }
            CorePair(clientQuic = v1v2, serverQuic = v2v1, crypto = crypto).use { p ->
                val events = if (role == TlsRole.Client) p.clientEvents else p.serverEvents
                assertTrue(p.runUntil { p.closedReason(events) != null }, "$role completed the handshake")
                assertRefused(p, events)
            }
        }
    }

    /** The key a second switch would replace is closed, and the read key of the original version stays the first one. */
    @Test fun aSecondSwitchOfTheServerClosesTheKeyItReplaces() {
        CorePair(clientQuic = v1v2, serverQuic = QuicConfig.Default, crypto = ksl).use { p ->
            p.filterToClient = { _, _ -> false }
            assertTrue(p.runUntil { p.server != null })
            val s = p.server!!
            val original = assertNotNull(s.readKeys[0])
            s.switchServerVersion(VersionProfile.V2)
            s.switchServerVersion(VersionProfile.V1)
            assertSame(original, s.initialReadOriginal)
        }
    }
}
