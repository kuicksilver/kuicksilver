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

    /** [QuicCrypto] whose sessions of [role] hand their events through [change], which may alter one or add some after it. */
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
                    if (queued.isEmpty()) queued += change(s.nextEvent() ?: return null)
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
