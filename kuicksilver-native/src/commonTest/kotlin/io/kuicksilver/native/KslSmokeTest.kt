// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.native

import io.kuicksilver.annotations.InternalKuicksilverApi
import kotlinx.coroutines.async
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** The bindings against the real native library: the same checks on every platform (JVM, Android, Native). */
class KslSmokeTest {
    private val tp = byteArrayOf(0x01, 0x02, 0x67, 0x10)
    private val alpnH3 = byteArrayOf(2, 'h'.code.toByte(), '3'.code.toByte())

    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun abiVersionMatches() = assertEquals(KSL_ABI_VERSION, Ksl.abiVersion())

    /** The boot clock through the bindings: there, and never going back. */
    @Test fun theBootClockGoesOn() {
        var last = BootClock.nanos()
        repeat(1_000) {
            val now = BootClock.nanos()
            assertTrue(now >= last, "$now after $last")
            last = now
        }
    }

    /** `ksl_live_objects` through the bindings: a context and a key handle count while they live (the soak sampler reads these). */
    @Test fun liveObjectsCountContextsAndKeys() {
        val before = Ksl.liveObjects()
        assertEquals(KslConst.LIVE_COUNT, before.size)
        val ctx = Ksl.ctxNew(KslConst.SERVER)
        val k = Ksl.pkeyNew(TestCerts.serverKey.copyOf())
        val during = Ksl.liveObjects()
        Ksl.pkeyFree(k)
        Ksl.ctxFree(ctx)
        val after = Ksl.liveObjects()
        assertEquals(before[KslConst.LIVE_CTX] + 1, during[KslConst.LIVE_CTX])
        assertEquals(before[KslConst.LIVE_PKEY] + 1, during[KslConst.LIVE_PKEY])
        assertEquals(before[KslConst.LIVE_CTX], after[KslConst.LIVE_CTX])
        assertEquals(before[KslConst.LIVE_PKEY], after[KslConst.LIVE_PKEY])
    }

    /** ABI 5: a parsed key handle serves a context after the caller dropped its own reference; garbage and a foreign key are refused. */
    @Test fun pkeyHandleSetsIdentity() {
        val k = Ksl.pkeyNew(TestCerts.serverKey.copyOf())
        val ctx = Ksl.ctxNew(KslConst.SERVER)
        try {
            Ksl.ctxSetIdentityKey(ctx, listOf(TestCerts.server), k)
            Ksl.pkeyFree(k)
            Ksl.ctxFreeze(ctx)
        } finally {
            Ksl.ctxFree(ctx)
        }
        // input that does not parse is a bad argument, not "not supported" (which callers read as a call in the wrong state)
        assertEquals(
            KslConst.E_BAD_ARG,
            assertFailsWith<KslException.Internal> { Ksl.pkeyNew(byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x00)) }.packed,
        )
        assertEquals(KslConst.E_BAD_ARG, assertFailsWith<KslException.Internal> { Ksl.spkiSha256(byteArrayOf(0x30, 0x00)) }.packed)
        assertEquals(KslConst.E_NOT_SUPPORTED, assertFailsWith<KslException.Internal> { Ksl.sha2(512, byteArrayOf(1)) }.packed)
        val other = Ksl.pkeyNew(TestCerts.clientKey.copyOf())
        val ctx2 = Ksl.ctxNew(KslConst.SERVER)
        try {
            assertFailsWith<KslException.Internal> { Ksl.ctxSetIdentityKey(ctx2, listOf(TestCerts.server), other) }
        } finally {
            Ksl.ctxFree(ctx2)
            Ksl.pkeyFree(other)
        }
    }

    @Test fun versionStringMentionsOpenSsl411() = assertTrue(Ksl.version().contains("OpenSSL 4.1.1"), Ksl.version())

    // the shim is versioned by its ABI (the library file names carry it too), not by the Maven version it ships in
    @Test fun versionStringNamesTheKslAbi() = assertTrue(Ksl.version().startsWith("ksl abi ${Ksl.abiVersion()} / OpenSSL "), Ksl.version())

    @Test fun ctxFreezeRejectsMutation() {
        val ctx = Ksl.ctxNew(KslConst.SERVER)
        try {
            Ksl.ctxFreeze(ctx)
            val e = assertFailsWith<KslException.Internal> { Ksl.ctxSetOption(ctx, KslConst.OPT_NUM_TICKETS, 1) }
            assertEquals(KslConst.E_CTX_FROZEN, e.packed)
            assertTrue(e.isKsl)
        } finally {
            Ksl.ctxFree(ctx)
        }
    }

    /** tcpFeed/Drain/Write/Read check the Kotlin array range before any native call, on every platform. */
    @Test fun negative_tcpArrayBoundsChecked() {
        val ctx = Ksl.ctxNew(KslConst.CLIENT)
        val ssl = Ksl.sslNew(ctx, KslConst.MODE_TCP)
        try {
            val a = ByteArray(4)
            assertFailsWith<IndexOutOfBoundsException> { Ksl.tcpFeed(ssl, a, 2, 4) }
            assertFailsWith<IndexOutOfBoundsException> { Ksl.tcpDrain(ssl, a, 1, 4) }
            assertFailsWith<IndexOutOfBoundsException> { Ksl.tcpWrite(ssl, a, -1, 2) }
            assertFailsWith<IndexOutOfBoundsException> { Ksl.tcpRead(ssl, a, 0, 5) }
            assertFailsWith<IndexOutOfBoundsException> { Ksl.tcpFeed(ssl, a, 1, Int.MAX_VALUE) }
        } finally {
            Ksl.sslFree(ssl)
            Ksl.ctxFree(ctx)
        }
    }

    @Test fun serverPauseModeIsRejected() {
        val ctx = Ksl.ctxNew(KslConst.SERVER)
        try {
            assertEquals(
                KslConst.E_SERVER_PAUSE_FORBIDDEN,
                assertFailsWith<KslException.Internal> {
                    Ksl.ctxSetOption(ctx, KslConst.OPT_VERIFY_MODE, KslConst.VERIFY_PAUSE)
                }.packed,
            )
        } finally {
            Ksl.ctxFree(ctx)
        }
    }

    private class Side(
        val ssl: Long,
    ) {
        var done = false
        val keys = ArrayList<Long>()
        var tp: ByteArray? = null
        val ev = KslEvent()
    }

    private fun pump(
        c: Side,
        s: Side,
        rounds: Int = 40,
    ): Pair<Int, Int> {
        var rc = KslConst.OK
        var rs = KslConst.OK
        repeat(rounds) {
            var progressed = false
            for ((me, peer) in listOf(c to s, s to c)) {
                val r = Ksl.drive(me.ssl)
                if (me === c) rc = r else rs = r
                while (Ksl.quicNextEvent(me.ssl, me.ev)) {
                    progressed = true
                    when (me.ev.type) {
                        KslConst.EV_CRYPTO_SEND -> Ksl.quicProvide(peer.ssl, me.ev.level, me.ev.payload, 0, me.ev.payload.size)
                        KslConst.EV_KEY -> me.keys += me.ev.key
                        KslConst.EV_TRANSPORT_PARAMS -> me.tp = me.ev.payload
                        KslConst.EV_HANDSHAKE_DONE -> me.done = true
                    }
                }
            }
            if (c.done && s.done && !progressed) return rc to rs
        }
        return rc to rs
    }

    private fun handshake(
        serverChain: List<ByteArray>,
        serverKey: ByteArray,
        body: (Side, Side) -> Unit,
    ) {
        val cc = Ksl.ctxNew(KslConst.CLIENT)
        val sc = Ksl.ctxNew(KslConst.SERVER)
        Ksl.ctxSetAlpn(cc, alpnH3)
        Ksl.ctxSetAlpn(sc, alpnH3)
        Ksl.ctxSetRoots(cc, listOf(TestCerts.testCa))
        Ksl.ctxSetIdentity(sc, serverChain, serverKey)
        val c = Side(Ksl.sslNew(cc, KslConst.MODE_QUIC))
        val s = Side(Ksl.sslNew(sc, KslConst.MODE_QUIC))
        try {
            Ksl.sslSet(c.ssl, KslConst.SET_SNI, "server.test".encodeToByteArray())
            Ksl.sslSet(c.ssl, KslConst.SET_VERIFY_NAME, "server.test".encodeToByteArray())
            Ksl.quicSetTransportParams(c.ssl, tp)
            Ksl.quicSetTransportParams(s.ssl, tp)
            body(c, s)
        } finally {
            (c.keys + s.keys).forEach(Ksl::keyFree)
            Ksl.sslFree(c.ssl)
            Ksl.sslFree(s.ssl)
            Ksl.ctxFree(cc)
            Ksl.ctxFree(sc)
        }
    }

    @Test fun quicHandshakeInMemory() =
        handshake(listOf(TestCerts.server), TestCerts.serverKey) { c, s ->
            pump(c, s)
            assertTrue(c.done && s.done, "both sides done")
            assertEquals(4, c.keys.size)
            assertEquals(4, s.keys.size)
            assertTrue(c.keys.all { it != 0L })
            assertContentEquals("h3".encodeToByteArray(), Ksl.sslGet(c.ssl, KslConst.GET_ALPN))
            assertContentEquals(tp, c.tp)
            assertContentEquals(tp, s.tp)
            assertEquals(2, Ksl.sslPeerChain(c.ssl, KslConst.CHAIN_VALIDATED).size)
            assertContentEquals(TestCerts.server, Ksl.sslPeerChain(c.ssl, KslConst.CHAIN_PRESENTED)[0])
            assertContentEquals(
                Ksl.sslExportKeyingMaterial(c.ssl, "t", byteArrayOf(1), 32),
                Ksl.sslExportKeyingMaterial(s.ssl, "t", byteArrayOf(1), 32),
            )
        }

    @Test fun eventLargerThanBufferNotLost() =
        handshake(listOf(TestCerts.serverBigChain, TestCerts.intermediate), TestCerts.serverBigChainKey) { c, s ->
            // the big-chain leaf is ~14 KB: the server's CRYPTO flight exceeds the bindings' initial event buffer
            pump(c, s)
            assertTrue(c.done && s.done, "handshake with a 14 KB certificate completes")
            assertTrue(Ksl.sslPeerChain(c.ssl, KslConst.CHAIN_PRESENTED)[0].size > 12_000)
        }

    @Test fun forgottenVerifyNameFails() {
        val cc = Ksl.ctxNew(KslConst.CLIENT)
        Ksl.ctxSetAlpn(cc, alpnH3)
        Ksl.ctxSetRoots(cc, listOf(TestCerts.testCa))
        val ssl = Ksl.sslNew(cc, KslConst.MODE_QUIC)
        try {
            Ksl.quicSetTransportParams(ssl, tp)
            assertEquals(KslConst.E_NO_VERIFY_NAME, assertFailsWith<KslException.Internal> { Ksl.drive(ssl) }.packed)
            assertFailsWith<KslException.Internal> { Ksl.sslSet(ssl, KslConst.SET_VERIFY_NAME, "".encodeToByteArray()) }
        } finally {
            Ksl.sslFree(ssl)
            Ksl.ctxFree(cc)
        }
    }

    @Test fun sealOpenRoundTripAndWrongTag() {
        val dcid = byteArrayOf(0x83.toByte(), 0x94.toByte(), 0xc8.toByte(), 0xf0.toByte(), 0x3e, 0x51, 0x57, 0x08)
        val w = Ksl.keyInitial(dcid, false, KslConst.DIR_WRITE, 1)
        val r = Ksl.keyInitial(dcid, true, KslConst.DIR_READ, 1)
        val header = PacketBuffer.of(byteArrayOf(0xc3.toByte(), 0, 0, 0, 1))
        val payload = PacketBuffer.allocate(64)
        try {
            val plain = ByteArray(40) { (it * 3).toByte() }
            payload.copyFrom(plain, 0, 0, 40)
            assertEquals(56, Ksl.seal(w, 2, header, 0, 5, payload, 0, 40))
            assertEquals(40, Ksl.open(r, 2, header, 0, 5, payload, 0, 56))
            assertContentEquals(plain, payload.toByteArray(40))
            Ksl.seal(w, 2, header, 0, 5, payload, 0, 40)
            payload[10] = (payload[10].toInt() xor 1).toByte()
            assertFailsWith<KslException.Internal> { Ksl.open(r, 2, header, 0, 5, payload, 0, 56) }
            val mask = ByteArray(5)
            Ksl.headerMask(w, payload, 4, mask)
            assertTrue(mask.any { it != 0.toByte() })
        } finally {
            Ksl.keyFree(w)
            Ksl.keyFree(r)
            header.close()
            payload.close()
        }
    }

    /**
     * An offset plus a length past Int.MAX_VALUE must not wrap around the bounds check: the native side adds the offset to the
     * buffer's address unchecked. The seal case comes first: before the fix it reached ksl_seal, which refused on its own, and the
     * other cases would have read about 2 GiB past the buffer.
     */
    @Test fun negative_packetProtectionBoundsDoNotOverflow() {
        val dcid = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)
        val w = Ksl.keyInitial(dcid, false, KslConst.DIR_WRITE, 1)
        val r = Ksl.keyInitial(dcid, true, KslConst.DIR_READ, 1)
        val reset = Ksl.keyRandom(KslConst.EKEY_RESET)
        val header = PacketBuffer.allocate(8)
        val payload = PacketBuffer.allocate(64)
        val big = Int.MAX_VALUE
        try {
            assertFailsWith<IndexOutOfBoundsException> { Ksl.seal(w, 0, header, 0, 5, payload, 1, big) }
            assertFailsWith<IndexOutOfBoundsException> { Ksl.seal(w, 0, header, 1, big, payload, 0, 16) }
            assertFailsWith<IndexOutOfBoundsException> { Ksl.open(r, 0, header, 0, 5, payload, 1, big) }
            assertFailsWith<IndexOutOfBoundsException> { Ksl.open(r, 0, header, big, 2, payload, 0, 32) }
            assertFailsWith<IndexOutOfBoundsException> { Ksl.headerMask(w, payload, big - 8, ByteArray(5)) }
            assertFailsWith<IndexOutOfBoundsException> { Ksl.keyMac16(reset, payload, 1, big, ByteArray(16), 0) }
            assertFailsWith<IndexOutOfBoundsException> { Ksl.keyMac16(reset, payload, 0, 8, ByteArray(16), big - 8) }
        } finally {
            Ksl.keyFree(w)
            Ksl.keyFree(r)
            Ksl.keyFree(reset)
            header.close()
            payload.close()
        }
    }

    @Test fun cryptoHelpers() {
        assertEquals(32, Ksl.sha2(256, byteArrayOf()).size)
        assertEquals(48, Ksl.sha2(384, byteArrayOf()).size)
        assertTrue(Ksl.rand(16).any { it != 0.toByte() })
        assertEquals(16, Ksl.hkdfExpandLabel(KslConst.HASH_SHA256, ByteArray(32), "key", byteArrayOf(), 16).size)
        assertContentEquals(TestCerts.serverSpkiSha256, Ksl.spkiSha256(TestCerts.server))
        val sig = Ksl.sign(KslConst.SIG_ECDSA_P256, TestCerts.serverKey, "m".encodeToByteArray())
        assertTrue(sig.size >= 64)
    }

    /**
     * A certificate or a key is exactly one DER object (RFC 5280 section 4.1): a byte after it is refused through both bindings,
     * by the crypto helpers and by every framed certificate list, as `ksl_pkey_new` refuses a key with bytes after it.
     */
    @Test fun negative_derInputWithTrailingBytesIsRefused() {
        val cert = TestCerts.server + 0.toByte()
        assertEquals(KslConst.E_BAD_ARG, assertFailsWith<KslException.Internal> { Ksl.spkiSha256(cert) }.packed)
        assertFailsWith<KslException.Internal> { Ksl.sign(KslConst.SIG_ECDSA_P256, TestCerts.serverKey + 0.toByte(), byteArrayOf(1)) }
        val client = Ksl.ctxNew(KslConst.CLIENT)
        val server = Ksl.ctxNew(KslConst.SERVER)
        try {
            assertFailsWith<KslException> { Ksl.ctxSetRoots(client, listOf(TestCerts.testCa + 0.toByte())) }
            assertFailsWith<KslException> { Ksl.ctxSetIdentity(server, listOf(cert), TestCerts.serverKey) }
            Ksl.ctxSetRoots(client, listOf(TestCerts.testCa))
            Ksl.ctxSetIdentity(server, listOf(TestCerts.server), TestCerts.serverKey)
        } finally {
            Ksl.ctxFree(client)
            Ksl.ctxFree(server)
        }
    }
}

/** Sessions on different threads must not share the event buffer (double free / cross-wired CRYPTO otherwise). */
class ConcurrentSessionsTest {
    @kotlin.test.BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun handshake(): Boolean {
        val tp = byteArrayOf(0x01, 0x02, 0x67, 0x10)
        val alpn = byteArrayOf(2, 'h'.code.toByte(), '3'.code.toByte())
        val cc = Ksl.ctxNew(KslConst.CLIENT)
        val sc = Ksl.ctxNew(KslConst.SERVER)
        Ksl.ctxSetAlpn(cc, alpn)
        Ksl.ctxSetAlpn(sc, alpn)
        Ksl.ctxSetRoots(cc, listOf(TestCerts.testCa))
        Ksl.ctxSetIdentity(sc, listOf(TestCerts.server), TestCerts.serverKey)
        val c = Ksl.sslNew(cc, KslConst.MODE_QUIC)
        val s = Ksl.sslNew(sc, KslConst.MODE_QUIC)
        val ec = KslEvent()
        val es = KslEvent()
        val keys = ArrayList<Long>()
        var cd = false
        var sd = false
        try {
            Ksl.sslSet(c, KslConst.SET_SNI, "server.test".encodeToByteArray())
            Ksl.sslSet(c, KslConst.SET_VERIFY_NAME, "server.test".encodeToByteArray())
            Ksl.quicSetTransportParams(c, tp)
            Ksl.quicSetTransportParams(s, tp)
            repeat(40) {
                for ((me, peer, ev) in listOf(Triple(c, s, ec), Triple(s, c, es))) {
                    Ksl.drive(me)
                    while (Ksl.quicNextEvent(me, ev)) {
                        when (ev.type) {
                            KslConst.EV_CRYPTO_SEND -> {
                                Ksl.quicProvide(peer, ev.level, ev.payload, 0, ev.payload.size)
                            }

                            KslConst.EV_KEY -> {
                                keys +=
                                    ev.key
                            }

                            KslConst.EV_HANDSHAKE_DONE -> {
                                if (me == c) cd = true else sd = true
                            }
                        }
                    }
                }
                if (cd && sd) return true
            }
            return false
        } finally {
            keys.forEach(Ksl::keyFree)
            Ksl.sslFree(c)
            Ksl.sslFree(s)
            Ksl.ctxFree(cc)
            Ksl.ctxFree(sc)
        }
    }

    @Test fun eightParallelHandshakesWithPrivateEventBuffers() =
        kotlinx.coroutines.runBlocking {
            val results =
                kotlinx.coroutines.coroutineScope {
                    (1..8).map { async(kotlinx.coroutines.Dispatchers.Default) { (1..5).all { handshake() } } }.map { it.await() }
                }
            assertTrue(results.all { it }, "every parallel handshake completes: $results")
        }
}
