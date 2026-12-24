// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class)

package io.kuicksilver.tls

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** QUIC resumption and 0-RTT at the TLS layer (ADR-0015): tickets, the early-data verdict, the configuration context. */
class QuicEarlyDataTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** An admission that remembers what it saw: the second hello with the same ticket is refused (a replay register). */
    private class SetAdmission : EarlyDataAdmission {
        val seen = ArrayList<ByteArray>()
        val released = ArrayList<ByteArray>()

        override fun admit(ticketId: ByteArray): Boolean {
            if (seen.any { it.contentEquals(ticketId) }) return false
            seen += ticketId
            return true
        }

        override fun release(ticketId: ByteArray) {
            released += ticketId
            seen.removeAll { it.contentEquals(ticketId) }
        }
    }

    private class Run(
        val pump: Pump,
        val clientEvents: List<TlsEvent>,
        val earlyLevels: Pair<Int, Int>,
    )

    /** A handshake; returns the tickets the client received and the 0-RTT keys each side got. */
    private fun handshake(
        client: QuicTlsSession,
        server: QuicTlsSession,
    ): Run {
        client.setTransportParameters(Fixtures.tp)
        server.setTransportParameters(Fixtures.tp)
        val events = ArrayList<TlsEvent>()
        var clientEarly = 0
        var serverEarly = 0
        val p = Pump(client, server)
        p.onEvent = { fromClient, ev ->
            if (fromClient) events += ev
            if (ev is TlsEvent.Keys && ev.level == EncryptionLevel.EarlyData) {
                if (fromClient) {
                    assertEquals(Direction.Write, ev.direction)
                    clientEarly++
                } else {
                    assertEquals(Direction.Read, ev.direction)
                    serverEarly++
                }
            }
        }
        p.run()
        return Run(p, events, clientEarly to serverEarly)
    }

    private fun tickets(r: Run): List<QuicSessionTicket> = r.clientEvents.filterIsInstance<TlsEvent.SessionTicket>().map { it.ticket }

    private fun firstTicket(
        server: () -> QuicTlsSession,
        context: ByteArray = byteArrayOf(1),
    ): QuicSessionTicket {
        val s = server()
        assertTrue(s.enableEarlyData(context, SetAdmission()))
        val r = handshake(KslQuicCrypto.newSession(Fixtures.client(), earlyData = true), s)
        assertTrue(r.pump.cs.done && r.pump.ss.done)
        val t = tickets(r)
        assertTrue(t.isNotEmpty(), "a full handshake issues tickets (two NewSessionTickets, the newest one kept)")
        t.drop(1).forEach { it.close() }
        r.pump.close()
        return t[0]
    }

    /** ADR-0011 (review T4): a QUIC client verifies the cached chain again before it offers a ticket; an expired one is not offered. */
    @Test fun negative_resumeRechecksCachedChain() {
        val ticket = firstTicket({ KslQuicCrypto.newSession(Fixtures.server(), earlyData = true) })
        val c = KslQuicCrypto.newSession(Fixtures.client(), earlyData = true)
        resumptionClockSkewForTest = 101L * 366 * 24 * 3600 // past the test certificates' notAfter (2126)
        try {
            assertTrue(!c.resume(ticket), "an expired cached chain is not resumed")
            assertTrue(!c.enableEarlyData(null, null), "and carries no 0-RTT")
        } finally {
            resumptionClockSkewForTest = 0
            c.close()
        }
        val again = firstTicket({ KslQuicCrypto.newSession(Fixtures.server(), earlyData = true) })
        val c2 = KslQuicCrypto.newSession(Fixtures.client(), earlyData = true)
        try {
            assertTrue(c2.resume(again), "control: a current chain resumes")
        } finally {
            c2.close()
        }
    }

    /** The pins hold on the path kept with a ticket, whoever kept it: one that misses them is not offered. */
    @Test fun negative_aTicketWhosePathMissesThePinsIsNotOffered() {
        val ca = TrustConfig.AnchoredCa(listOf(Fixtures.testCa))
        for ((pin, resumes) in listOf(TestCerts.proxy to false, TestCerts.testCa to true)) {
            val ticket = firstTicket({ KslQuicCrypto.newSession(Fixtures.server(), earlyData = true) })
            val pinned = TrustConfig.Pinned(setOf(Certificate(pin).spkiSha256), PinScope.AnyInValidatedChain, ca)
            val c = KslQuicCrypto.newSession(Fixtures.client(trust = pinned), earlyData = true)
            try {
                assertEquals(resumes, c.resume(ticket))
                assertEquals(!resumes, ticket.closed, "a ticket that is not offered is released")
            } finally {
                c.close()
            }
        }
    }

    /**
     * A QUIC server that misses the client's pins never sees its Finished, and the reason is the pins'. They are judged with
     * the certificate: the client's side of the handshake does not complete either, so it has none of the values a session
     * takes over at its end, as it would if the pins were compared only then.
     */
    @Test fun negative_aServerThatMissesThePinsNeverCompletesTheHandshake() {
        val ca = TrustConfig.AnchoredCa(listOf(Fixtures.testCa))
        for ((pin, matches) in listOf(TestCerts.proxy to false, TestCerts.testCa to true)) {
            val pinned = TrustConfig.Pinned(setOf(Certificate(pin).spkiSha256), PinScope.AnyInValidatedChain, ca)
            val client = KslQuicCrypto.newSession(Fixtures.client(trust = pinned))
            val r = handshake(client, KslQuicCrypto.newSession(Fixtures.server()))
            try {
                assertEquals(matches, r.pump.ss.done, "whether the server's handshake completed")
                assertEquals(matches, client.negotiatedAlpn != null, "whether the client's did, whatever it said of it")
                assertEquals(matches, client.keyExchangeGroup != null)
                if (matches) continue
                val failed = assertIs<DriveResult.Failed>(r.pump.cs.last)
                assertEquals(42, failed.alert)
                val reason = assertIs<VerifyReason.PinMismatch>(assertIs<TlsException.Verify>(failed.exception).reason)
                assertEquals(listOf(Certificate(TestCerts.server).spkiSha256, Fixtures.testCa.spkiSha256), reason.chainPins)
            } finally {
                r.pump.close()
            }
        }
    }

    /**
     * RFC 9846 section 4.7.1: "Clients MUST NOT use tickets for longer than 7 days after issuance", also when the holder kept
     * the ticket itself after the cache gave it out.
     */
    @Test fun negative_aTicketHeldPastSevenDaysIsNotResumed() {
        for ((days, resumes) in listOf(6 to true, 8 to false)) {
            var now = 1_000_000L
            val e = firstTicket({ KslQuicCrypto.newSession(Fixtures.server(), earlyData = true) }).entry
            // the same native session, aged by a clock of the test's own
            val aged =
                SessionCache.Entry(
                    e.session,
                    e.chain,
                    e.validated,
                    created = now,
                    identityTag = e.identityTag,
                    stapleUntil = e.stapleUntil,
                    clock = TicketClock({ now }, { now }),
                )
            now += days * 24L * 3600
            val c = KslQuicCrypto.newSession(Fixtures.client(), earlyData = true)
            try {
                assertEquals(resumes, c.resume(QuicSessionTicket(aged)), "held for $days days")
                assertEquals(!resumes, aged.closed, "its secret is released when it is refused")
            } finally {
                c.close()
            }
        }
    }

    /**
     * RFC 9846 section 4.7.1: a ticket's max_early_data_size is what the client may send "when using this ticket". A 0-RTT
     * ticket resumed on a server that no longer allows early data is renewed without the extension, and the renewed ticket
     * carries no 0-RTT (OpenSSL's client kept the old ticket's value, so the next connection offered 0-RTT the server had
     * withdrawn).
     */
    @Test fun negative_renewedTicketWithoutEarlyDataCarriesNo0Rtt() {
        val ticket = firstTicket({ KslQuicCrypto.newSession(Fixtures.server(), earlyData = true) })
        val c = KslQuicCrypto.newSession(Fixtures.client(), earlyData = true)
        assertTrue(c.resume(ticket))
        val s = KslQuicCrypto.newSessionForTest(Fixtures.server(), ticketsWithoutEarlyData = true)
        val r = handshake(c, s)
        try {
            assertTrue((r.pump.s as KslQuicTlsSession).sessionReusedForTest, "resumed")
            val renewed = tickets(r)
            assertEquals(1, renewed.size, "a resumption issues one fresh ticket")
            val next = KslQuicCrypto.newSession(Fixtures.client(), earlyData = true)
            try {
                assertTrue(next.resume(renewed[0]))
                assertFalse(next.enableEarlyData(null, null), "the renewed ticket allows no 0-RTT")
            } finally {
                next.close()
            }
        } finally {
            r.pump.close()
        }
    }

    @Test fun zeroRttAcceptedOnResumption() {
        val ticket = firstTicket({ KslQuicCrypto.newSession(Fixtures.server(), earlyData = true) })
        val c = KslQuicCrypto.newSession(Fixtures.client(), earlyData = true)
        assertTrue(c.resume(ticket))
        assertTrue(c.enableEarlyData(null, null), "the ticket allows early data")
        val s = KslQuicCrypto.newSession(Fixtures.server(), earlyData = true)
        val admission = SetAdmission()
        assertTrue(s.enableEarlyData(byteArrayOf(1), admission))
        val r = handshake(c, s)
        try {
            assertEquals(1 to 1, r.earlyLevels, "0-RTT write key on the client, read key on the server")
            assertEquals(true, c.earlyDataAccepted)
            assertEquals(true, s.earlyDataAccepted)
            assertEquals(1, admission.seen.size)
            assertEquals(32, admission.seen[0].size, "the ticket identity is key_name and iv")
            assertTrue(admission.released.isEmpty())
            assertEquals(1, tickets(r).size, "a resumption issues one fresh ticket")
            tickets(r).forEach { it.close() }
        } finally {
            r.pump.close()
        }
    }

    @Test fun negative_0rttReplayRejected() {
        val ticket = firstTicket({ KslQuicCrypto.newSession(Fixtures.server(), earlyData = true) })
        val c = KslQuicCrypto.newSession(Fixtures.client(), earlyData = true)
        c.resume(ticket)
        c.enableEarlyData(null, null)
        c.setTransportParameters(Fixtures.tp)
        c.drive()
        val hello = ArrayList<ByteArray>()
        while (true) {
            val ev = c.nextEvent() ?: break
            if (ev is TlsEvent.CryptoData) hello += ev.data
            if (ev is TlsEvent.Keys) ev.protector.close()
        }
        val admission = SetAdmission()
        val verdicts =
            (0 until 2).map {
                val s = KslQuicCrypto.newSession(Fixtures.server(), earlyData = true)
                s.enableEarlyData(byteArrayOf(1), admission)
                s.setTransportParameters(Fixtures.tp)
                hello.forEach { b -> s.provide(EncryptionLevel.Initial, b) }
                s.drive()
                while (true) {
                    val ev = s.nextEvent() ?: break
                    if (ev is TlsEvent.Keys) ev.protector.close()
                }
                s.earlyDataAccepted.also { s.close() }
            }
        assertEquals(listOf<Boolean?>(true, false), verdicts, "the replayed ClientHello gets no early data")
        c.close()
    }

    @Test fun contextMismatchRejectsEarlyDataButResumes() {
        val ticket = firstTicket({ KslQuicCrypto.newSession(Fixtures.server(), earlyData = true) }, byteArrayOf(1))
        val c = KslQuicCrypto.newSession(Fixtures.client(), earlyData = true)
        c.resume(ticket)
        assertTrue(c.enableEarlyData(null, null))
        val s = KslQuicCrypto.newSession(Fixtures.server(), earlyData = true)
        val admission = SetAdmission()
        s.enableEarlyData(byteArrayOf(2), admission)
        val r = handshake(c, s)
        try {
            assertEquals(1 to 0, r.earlyLevels)
            assertEquals(false, c.earlyDataAccepted)
            assertEquals(false, s.earlyDataAccepted)
            assertTrue(r.pump.cs.done && r.pump.ss.done)
            assertEquals(1, admission.released.size, "a refused hello gives its reservation back")
            tickets(r).forEach { it.close() }
        } finally {
            r.pump.close()
        }
    }

    /**
     * RFC 8446 section 4.2.10 (RFC 9846 section 4.3.10): early data only under "the selected cipher suite" of the PSK. A ticket
     * from an AES-128-GCM connection, resumed on a server (same process ticket keys) that can only pick ChaCha20-Poly1305 (the
     * same hash, so the PSK itself is still usable): 0-RTT is refused and the handshake completes in 1-RTT.
     */
    @Test fun negative_zeroRttUnderAnotherCipherSuiteRejected() {
        val aes = {
            KslQuicCrypto.newSession(
                Fixtures.server { cipherSuites = CipherSuites(listOf(CipherSuites.AES_128_GCM)) },
                earlyData = true,
            )
        }
        val chacha = Fixtures.server { cipherSuites = CipherSuites(listOf(CipherSuites.CHACHA20_POLY1305)) }
        val ticket = firstTicket(aes)
        val c = KslQuicCrypto.newSession(Fixtures.client(), earlyData = true)
        assertTrue(c.resume(ticket))
        assertTrue(c.enableEarlyData(null, null), "the ticket allows early data")
        val s = KslQuicCrypto.newSession(chacha, earlyData = true)
        assertTrue(s.enableEarlyData(byteArrayOf(1), SetAdmission()))
        val r = handshake(c, s)
        try {
            assertTrue(r.pump.cs.done && r.pump.ss.done, "the handshake completes in 1-RTT")
            assertEquals(
                Aead.CHACHA20_POLY1305,
                r.pump.ss.keys
                    .last()
                    .aead,
                "the server selected ChaCha20-Poly1305",
            )
            assertEquals(1 to 0, r.earlyLevels, "the client wrote 0-RTT, the server installed no 0-RTT key")
            assertEquals(false, c.earlyDataAccepted)
            assertEquals(false, s.earlyDataAccepted)
            tickets(r).forEach { it.close() }
        } finally {
            r.pump.close()
        }
        // the control: the same suite on both connections accepts
        val again = firstTicket(aes)
        val c2 = KslQuicCrypto.newSession(Fixtures.client(), earlyData = true)
        assertTrue(c2.resume(again))
        assertTrue(c2.enableEarlyData(null, null))
        val s2 = aes()
        assertTrue(s2.enableEarlyData(byteArrayOf(1), SetAdmission()))
        val r2 = handshake(c2, s2)
        try {
            assertEquals(true, s2.earlyDataAccepted, "the same suite accepts 0-RTT")
            tickets(r2).forEach { it.close() }
        } finally {
            r2.pump.close()
        }
    }

    @Test fun ticketWithoutEarlyDataPermissionGivesNoZeroRtt() {
        val ticket = firstTicket({ KslQuicCrypto.newSessionForTest(Fixtures.server(), ticketsWithoutEarlyData = true) })
        val c = KslQuicCrypto.newSession(Fixtures.client(), earlyData = true)
        assertTrue(c.resume(ticket))
        assertFalse(c.enableEarlyData(null, null), "the ticket carries no early_data")
        assertNull(c.earlyDataAccepted)
        c.close()
    }

    /**
     * Fuzzing finding (zeroRttHello): reading the early-data verdict of a session whose handshake failed threw the native
     * layer's KslException, which the session contract keeps inside. It reads as "no early data".
     */
    @Test fun negative_earlyDataVerdictAfterFailedHandshake() {
        val s = KslQuicCrypto.newSession(Fixtures.server(), earlyData = true)
        try {
            assertTrue(s.enableEarlyData(byteArrayOf(1), SetAdmission()))
            s.setTransportParameters(Fixtures.tp)
            s.provide(EncryptionLevel.Initial, byteArrayOf(1, 0, 0, 4, 3, 3, 0, 0))
            assertIs<DriveResult.Failed>(s.drive())
            assertNull(s.earlyDataAccepted, "a failed hello got no early data")
        } finally {
            s.close()
        }
    }

    @Test fun noTicketsWithoutEarlyDataOption() {
        val s = KslQuicCrypto.newSession(Fixtures.server())
        val r = handshake(KslQuicCrypto.newSession(Fixtures.client(), earlyData = true), s)
        try {
            assertTrue(r.pump.cs.done)
            assertTrue(tickets(r).isEmpty(), "a QUIC server issues tickets only with 0-RTT on")
        } finally {
            r.pump.close()
        }
    }

    @Test fun clientHelloScanFindsTicketIdentity() {
        val ticket = firstTicket({ KslQuicCrypto.newSession(Fixtures.server(), earlyData = true) })
        val c = KslQuicCrypto.newSession(Fixtures.client(), earlyData = true)
        c.resume(ticket)
        c.enableEarlyData(null, null)
        c.setTransportParameters(Fixtures.tp)
        c.drive()
        var hello = ByteArray(0)
        while (true) {
            val ev = c.nextEvent() ?: break
            if (ev is TlsEvent.CryptoData && ev.level == EncryptionLevel.Initial) hello += ev.data
            if (ev is TlsEvent.Keys) ev.protector.close()
        }
        c.close()
        val whole = ClientHelloScan().feed(hello, 0, hello.size)
        assertNotNull(whole)
        assertTrue(whole.earlyData)
        val id = assertNotNull(whole.ticketId)
        val scan = ClientHelloScan()
        var bytewise: ClientHelloScan.Result? = null
        for (i in hello.indices) bytewise = scan.feed(hello, i, 1) ?: bytewise
        assertContentEquals(id, assertNotNull(bytewise).ticketId, "byte-by-byte feeding finds the same identity")
        val plain = ClientHelloScan().feed(hello.copyOf(40), 0, 40)
        assertNull(plain, "incomplete")
        val huge = byteArrayOf(1, 0x01, 0, 0) // a 64 KiB ClientHello
        assertEquals(false, ClientHelloScan().feed(huge, 0, 4)?.earlyData, "beyond the bound: decided, no early data")
    }
}
