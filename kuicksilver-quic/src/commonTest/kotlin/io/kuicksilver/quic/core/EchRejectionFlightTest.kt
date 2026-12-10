// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.of
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.EchTestKeys
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TestCerts
import io.kuicksilver.tls.ClientAuth
import io.kuicksilver.tls.EchConfigList
import io.kuicksilver.tls.EchKey
import io.kuicksilver.tls.EchServerKeys
import io.kuicksilver.tls.KslQuicCrypto
import io.kuicksilver.tls.TlsIdentity
import io.kuicksilver.tls.TrustConfig
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * RFC 9849 sections 6.1.6 and 6.1.7 over QUIC: a client whose ECH the server rejected completes its handshake for the
 * public_name (an empty Certificate when asked for one, no CertificateVerify, its Finished) and then aborts with
 * ech_required (CRYPTO_ERROR 0x179). The flight goes out with the CONNECTION_CLOSE: the server reads the client's
 * Finished (its handshake completes) before the close.
 */
@OptIn(ExperimentalKuicksilverApi::class)
class EchRejectionFlightTest {
    private fun listOf(pem: String): EchConfigList {
        val body = pem.substringAfter("-----BEGIN ECHCONFIG-----").substringBefore("-----END ECHCONFIG-----")
        return EchConfigList.parseBase64(body.lines().joinToString(""))
    }

    @Test fun aRejectedClientSendsItsFlightThenEchRequired() {
        for (askForCertificate in kotlin.collections.listOf(false, true)) {
            val client =
                CoreFixtures.client(alpn = "hq-interop") {
                    ech { configList = listOf(EchTestKeys.A) }
                    identity = TlsIdentity.fromDer(kotlin.collections.listOf(TestCerts.client), TestCerts.clientKey.copyOf())
                }
            val server =
                CoreFixtures.server {
                    ech { keys = EchServerKeys(kotlin.collections.listOf(EchKey(EchTestKeys.B))) }
                    if (askForCertificate) {
                        clientAuth = ClientAuth.Optional
                        trust = TrustConfig.AnchoredCa(kotlin.collections.listOf(CoreFixtures.testCa))
                    }
                }
            CorePair(client, server, crypto = KslQuicCrypto).use { p ->
                // the server drains on the CONNECTION_CLOSE and drives its TLS no more; the flight that came with it was
                // handed to its TLS session, which completes on it. A draining connection frees the session at its next
                // poll (RFC 9000 section 10.2.2), so it is read right before that
                var done = false
                var drive: io.kuicksilver.tls.DriveResult? = null
                var emptyCertificate = false
                p.runUntil { p.server != null }
                // the client's closing datagram is the Initial copy of its CONNECTION_CLOSE, then the Handshake packet with
                // the flight and its own copy. A server acts on nothing behind the first CONNECTION_CLOSE it reads (RFC 9000
                // section 10.2.2), so the flight is read here from the Handshake packet alone, as by a server that no longer
                // has its Initial keys
                p.filterToServer = { _, b ->
                    val tail = if (p.client.closeFrame != null) behindTheInitial(b) else null
                    if (tail != null) p.toServer += io.kuicksilver.quic.Dgram(tail, CoreFixtures.clientAddr)
                    tail == null
                }
                p.server!!.beforeCryptoReleaseForTest = {
                    val session = p.server!!.handshake.session
                    drive = session.drive()
                    while (true) {
                        val ev = session.nextEvent() ?: break
                        if (ev is io.kuicksilver.tls.TlsEvent.HandshakeDone) done = true
                        if (ev is io.kuicksilver.tls.TlsEvent.Keys) ev.protector.close()
                    }
                    emptyCertificate = session.peerCertificates.isEmpty()
                }
                p.runUntil {
                    p.closedReason(p.serverEvents) != null &&
                        p.closedReason(p.clientEvents) != null &&
                        p.server!!.cryptoReleasedForTest
                }
                val atServer = assertIs<QuicException.ConnectionLost.TransportClosed>(p.closedReason(p.serverEvents))
                assertEquals(Initiator.Peer, atServer.initiator)
                assertEquals(0x100L + 121, atServer.code, "ech_required (CRYPTO_ERROR 0x179)")
                assertTrue(drive !is io.kuicksilver.tls.DriveResult.Failed, "$drive")
                assertTrue(done, "the server read the client's Finished before the close (askForCertificate=$askForCertificate)")
                assertTrue(emptyCertificate, "the client sent an empty Certificate")
            }
        }
    }

    /** What follows the Initial packet a datagram starts with, or null when it starts with none or holds nothing more. */
    private fun behindTheInitial(datagram: ByteArray): ByteArray? {
        val b =
            io.kuicksilver.native.PacketBuffer
                .of(datagram)
        try {
            val v =
                io.kuicksilver.quic.wire
                    .PacketHeaderView()
            if (!io.kuicksilver.quic.wire.PacketHeaderCodec
                    .parse(b, 0, datagram.size, 8, v)
            ) {
                return null
            }
            if (v.type != io.kuicksilver.quic.wire.PacketType.Initial || v.packetEnd >= datagram.size) return null
            return datagram.copyOfRange(v.packetEnd, datagram.size)
        } finally {
            b.close()
        }
    }
}
