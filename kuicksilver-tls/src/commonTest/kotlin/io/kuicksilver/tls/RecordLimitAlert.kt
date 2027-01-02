// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class, kotlin.concurrent.atomics.ExperimentalAtomicApi::class)

package io.kuicksilver.tls

import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.native.Ksl
import io.kuicksilver.native.KslConst
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlinx.io.IOException
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * RFC 9846 section 5.5: "Implementations MUST either close the connection or do a key update ... prior to reaching these
 * limits". A session whose keys come within one record of their limit ends there, and ksl queues internal_error where an
 * alert can be sent (a TLS 1.3 server). The alert leaves on the transport before the failure ends the connection, so the peer
 * reads internal_error, not a bare end, and the connection counts as alerted ([TlsConnection.abortOutput]: the socket then
 * ends with a FIN instead of a reset). [lowerRecordLimit] sets a session's record limit through the native test hooks
 * (kuicksilver-native/src/testhooks), here 4 records.
 */
internal fun recordLimitEndsWithInternalError(lowerRecordLimit: (ssl: Long, records: Long) -> Unit): Unit =
    runBlocking {
        KslLoader.ensureLoaded()
        val (cd, sd) = connect(TcpFixtures.client(), TcpFixtures.server())
        val c = withTimeout(10.seconds) { cd.await() }
        val s = withTimeout(10.seconds) { sd.await() }
        try {
            firstReadOver(s)
            s.withSslForTest { lowerRecordLimit(it, 4) }
            for (i in 1..3) {
                s.output.writeFully(byteArrayOf(i.toByte()), 0, 1)
                s.output.flush()
                assertEquals(i.toByte(), withTimeout(10.seconds) { c.input.readExactly(1) }[0], "record $i under the keys")
            }
            runCatching {
                s.output.writeFully(byteArrayOf(4), 0, 1)
                s.output.flush()
            }
            val seen =
                runCatching {
                    withTimeout(10.seconds) {
                        val buf = ByteArray(64)
                        while (c.input.readAvailable(buf, 0, buf.size) >= 0) continue
                        c.input.closedCause?.let { throw it }
                    }
                }
            var cause = seen.exceptionOrNull()
            while (cause != null && cause !is TlsException.AlertReceived) cause = cause.cause
            assertEquals(80, cause?.code, "the client saw $seen, not internal_error")
            assertTrue(s.abortOutput(IOException("the stream failed at the record limit")), "the session counts as alerted")
            assertFalse(s.recordLimitNear.isCompleted, "a TLS 1.3 session has KeyUpdate: nothing is wound down")
        } finally {
            c.close()
            s.close()
        }
    }

/**
 * The same limit where no alert can be sent (a TLS 1.2 server, whose version has no KeyUpdate either): the record the limit
 * keeps for the end carries close_notify, and the connection counts as ended in order ([TlsConnection.abortOutput]).
 */
internal fun recordLimitEndsWithCloseNotify(lowerRecordLimit: (ssl: Long, records: Long) -> Unit): Unit =
    withTls12Client { s, client, pair ->
        firstReadOver(s)
        s.withSslForTest { lowerRecordLimit(it, 4) }
        for (i in 1..3) {
            s.output.writeFully(byteArrayOf(i.toByte()), 0, 1)
            s.output.flush()
            assertEquals(i.toByte(), withTimeout(10.seconds) { rawReadByte(client, pair.clientIn) }, "record $i under the keys")
        }
        runCatching {
            s.output.writeFully(byteArrayOf(4), 0, 1)
            s.output.flush()
        }
        assertEquals(null, withTimeout(10.seconds) { rawReadByte(client, pair.clientIn) }, "close_notify behind the last record")
        assertTrue(s.abortOutput(IOException("the stream failed at the record limit")), "the session counts as ended")
        assertFalse(s.alertSent)
    }

/**
 * The same limit over a transport that takes nothing more: the session's last word cannot leave, and the application's writer
 * still gets the failure, once the bound of that word passed; the transport may not end in order then. For the alert (a TLS
 * 1.3 server) and for close_notify (a TLS 1.2 server).
 */
internal fun recordLimitOverAFullTransportFailsTheWriter(lowerRecordLimit: (ssl: Long, records: Long) -> Unit) {
    suspend fun check(
        s: TlsConnection,
        pair: HeldServerPair,
    ) {
        s.withSslForTest { lowerRecordLimit(it, 1) }
        pair.held.store(true)
        val failure =
            runCatching {
                withTimeout(20.seconds) {
                    while (true) s.output.writeFully(ByteArray(1 shl 20)) // waits for room until the session fails its output
                }
            }.exceptionOrNull()
        assertTrue(failure !is TimeoutCancellationException, "the writer still waits")
        assertTrue(pair.waited.load(), "the session said nothing at its limit")
        assertFalse(s.mayEndTransport, "a FIN would follow neither an alert nor close_notify")
    }
    runBlocking {
        KslLoader.ensureLoaded()
        val pair = HeldServerPair()
        val (cd, sd) = connect(TcpFixtures.client(), TcpFixtures.server(), pair)
        val c = withTimeout(10.seconds) { cd.await() }
        val s = withTimeout(10.seconds) { sd.await() }
        try {
            // the server's tickets left, and no pump writes to the transport before it is held
            s.output.writeFully(byteArrayOf(1), 0, 1)
            s.output.flush()
            withTimeout(10.seconds) { c.input.readExactly(1) }
            withTimeout(10.seconds) { while (!s.drainerIdleForTest || s.plaintextSent < 1) yield() }
            check(s, pair)
        } finally {
            c.close()
            s.close()
        }
    }
    val pair = HeldServerPair()
    withTls12Client(pair) { s, _, _ -> check(s, pair) }
}

/** A [ChannelPair] whose server's transport takes nothing more once [held]: a flush [waited] and never returns. */
private class HeldServerPair : ChannelPair() {
    val held = AtomicBoolean(false)
    val waited = AtomicBoolean(false)
    private val inner get() = super.serverOut
    override val serverOut: ByteWriteChannel =
        object : ByteWriteChannel by inner {
            override suspend fun flush() {
                if (held.load()) {
                    waited.store(true)
                    awaitCancellation()
                }
                inner.flush()
            }
        }
}

/**
 * RFC 9325 section 4.4: "When a sender is approaching CL, the implementation SHOULD initiate a new handshake". A TLS 1.2
 * session cannot replace its keys, so [TlsConnection.recordLimitNear] completes while an eighth of the records is left, for
 * the protocol above to move to a new connection, and what is written after it still goes out.
 */
internal fun recordLimitNearIsToldBeforeTheLimit(lowerRecordLimit: (ssl: Long, records: Long) -> Unit): Unit =
    withTls12Client { s, client, pair ->
        s.withSslForTest { lowerRecordLimit(it, 80) }

        // one record a byte: the raw client has decrypted it before the next one is written
        suspend fun record(value: Int) {
            s.output.writeFully(byteArrayOf(value.toByte()), 0, 1)
            s.output.flush()
            assertEquals(value.toByte(), withTimeout(10.seconds) { rawReadByte(client, pair.clientIn) }, "record $value")
        }
        for (i in 1..60) record(i)
        assertFalse(s.recordLimitNear.isCompleted, "a quarter of the records is left")
        for (i in 61..75) record(i)
        withTimeout(10.seconds) { s.recordLimitNear.join() }
        for (i in 76..78) record(i)
    }

/**
 * Waits until the session's reader looked for input once and waits for the transport. A read ends the session two records before
 * the limit (it may have to write one, and the alert needs the other), so a first read that came late, after the second record,
 * would end it before the test wrote its third.
 */
private suspend fun firstReadOver(s: TlsConnection): Unit = withTimeout(10.seconds) { while (s.drainWakeupsForTest == 0) yield() }

/** A server and a raw client held to TLS 1.2, connected. */
private fun withTls12Client(
    pair: ChannelPair = ChannelPair(),
    block: suspend (TlsConnection, Long, ChannelPair) -> Unit,
): Unit =
    runBlocking {
        KslLoader.ensureLoaded()
        val accepted =
            async { TlsConnection.server(pair.serverIn, pair.serverOut, TcpFixtures.server { versions = TlsVersions.Tls12And13 }) }
        val ctx = Ksl.ctxNew(KslConst.CLIENT)
        try {
            Ksl.ctxSetAlpn(ctx, byteArrayOf(2, 'x'.code.toByte(), '1'.code.toByte()))
            Ksl.ctxSetOption(ctx, KslConst.OPT_MIN_VERSION, KslConst.TLS1_2)
            Ksl.ctxSetOption(ctx, KslConst.OPT_MAX_VERSION, KslConst.TLS1_2)
            Ksl.ctxSetOption(ctx, KslConst.OPT_VERIFY_MODE, KslConst.VERIFY_NONE)
            Ksl.ctxFreeze(ctx)
            val ssl = Ksl.sslNew(ctx, KslConst.MODE_TCP)
            try {
                assertEquals(KslConst.OK, withTimeout(10.seconds) { rawHandshake(ssl, pair.clientIn, pair.clientOut) })
                val s = withTimeout(10.seconds) { accepted.await() }
                try {
                    assertEquals(TlsVersion.Tls12, s.protocolVersion)
                    block(s, ssl, pair)
                } finally {
                    s.close()
                }
            } finally {
                Ksl.sslFree(ssl)
            }
        } finally {
            Ksl.ctxFree(ctx)
        }
    }

/** The next byte the server sent; null at its close_notify. */
private suspend fun rawReadByte(
    ssl: Long,
    input: io.ktor.utils.io.ByteReadChannel,
): Byte? {
    val buf = ByteArray(4096)
    val plain = ByteArray(1)
    while (true) {
        val n = Ksl.tcpRead(ssl, plain, 0, 1)
        if (n == 1) return plain[0]
        if (n == -KslConst.EOF) return null
        check(n == -KslConst.WANT_READ) { "tcpRead answered $n" }
        val got = input.readAvailable(buf, 0, buf.size)
        check(got >= 0) { "the server ended the connection" }
        var off = 0
        while (off < got) off += Ksl.tcpFeed(ssl, buf, off, got - off)
    }
}
