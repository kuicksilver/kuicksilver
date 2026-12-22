// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.native

import io.kuicksilver.annotations.InternalKuicksilverApi
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** What the C side receives for an empty array: the same through JNI and through cinterop. */
class KslArgumentsTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** RFC 9001 section 5.2: the client's Destination Connection ID "could be any length up to 20 bytes, including zero length". */
    @Test fun initialKeysOfAZeroLengthConnectionId() {
        for (version in listOf(1, 0x6b3343cf)) {
            val w = Ksl.keyInitial(ByteArray(0), false, KslConst.DIR_WRITE, version)
            val r = Ksl.keyInitial(ByteArray(0), true, KslConst.DIR_READ, version)
            val other = Ksl.keyInitial(ByteArray(1), true, KslConst.DIR_READ, version)
            val header = PacketBuffer.of(byteArrayOf(0xc3.toByte(), 0, 0, 0, 1))
            val payload = PacketBuffer.allocate(64)
            try {
                val plain = ByteArray(40) { (it * 3).toByte() }
                payload.copyFrom(plain, 0, 0, 40)
                assertEquals(56, Ksl.seal(w, 2, header, 0, 5, payload, 0, 40))
                assertEquals(40, Ksl.open(r, 2, header, 0, 5, payload, 0, 56))
                assertContentEquals(plain, payload.toByteArray(40))
                Ksl.seal(w, 2, header, 0, 5, payload, 0, 40)
                assertFailsWith<KslException.Internal> { Ksl.open(other, 2, header, 0, 5, payload, 0, 56) }
            } finally {
                listOf(w, r, other).forEach(Ksl::keyFree)
                header.close()
                payload.close()
            }
        }
    }

    /**
     * RFC 5705 section 4: "If no context is provided, it then computes" without the context's length, so an empty context and
     * none give different values in TLS 1.2. RFC 9846 section 7.5 makes them one in TLS 1.3.
     */
    @Test fun anEmptyExporterContextIsAContext() {
        for (tls13 in listOf(false, true)) {
            session(tls13) { c, s ->
                val none = Ksl.sslExportKeyingMaterial(c, "EXPORTER-x", null, 32)
                val empty = Ksl.sslExportKeyingMaterial(c, "EXPORTER-x", ByteArray(0), 32)
                assertContentEquals(none, Ksl.sslExportKeyingMaterial(s, "EXPORTER-x", null, 32))
                assertContentEquals(empty, Ksl.sslExportKeyingMaterial(s, "EXPORTER-x", ByteArray(0), 32))
                assertEquals(tls13, none.contentEquals(empty), "TLS 1.${if (tls13) 3 else 2}")
            }
        }
    }

    private fun session(
        tls13: Boolean,
        body: (Long, Long) -> Unit,
    ) {
        val cc = Ksl.ctxNew(KslConst.CLIENT)
        val sc = Ksl.ctxNew(KslConst.SERVER)
        var c = 0L
        var s = 0L
        try {
            for (ctx in listOf(cc, sc)) {
                Ksl.ctxSetOption(ctx, KslConst.OPT_MIN_VERSION, if (tls13) 0x0304 else 0x0303)
                Ksl.ctxSetOption(ctx, KslConst.OPT_MAX_VERSION, if (tls13) 0x0304 else 0x0303)
            }
            Ksl.ctxSetRoots(cc, listOf(TestCerts.testCa))
            Ksl.ctxSetIdentity(sc, listOf(TestCerts.server), TestCerts.serverKey)
            c = Ksl.sslNew(cc, KslConst.MODE_TCP)
            s = Ksl.sslNew(sc, KslConst.MODE_TCP)
            Ksl.sslSet(c, KslConst.SET_VERIFY_NAME, "server.test".encodeToByteArray())
            val buf = ByteArray(32 * 1024)
            var (cDone, sDone) = false to false
            repeat(10) {
                if (!cDone) cDone = Ksl.drive(c) == KslConst.OK
                move(c, s, buf)
                if (!sDone) sDone = Ksl.drive(s) == KslConst.OK
                move(s, c, buf)
            }
            assertTrue(cDone && sDone, "both sides done")
            body(c, s)
        } finally {
            if (c != 0L) Ksl.sslFree(c)
            if (s != 0L) Ksl.sslFree(s)
            Ksl.ctxFree(cc)
            Ksl.ctxFree(sc)
        }
    }

    private fun move(
        from: Long,
        to: Long,
        buf: ByteArray,
    ) {
        while (true) {
            val n = Ksl.tcpDrain(from, buf, 0, buf.size)
            if (n <= 0) return
            var at = 0
            while (at < n) at += Ksl.tcpFeed(to, buf, at, n - at).also { check(it > 0) }
        }
    }
}
