// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, DelicateKuicksilverApi::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.tls

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.Ksl
import io.kuicksilver.native.KslConst
import io.kuicksilver.native.KslException
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * How this side ends its writes when it gives a handshake up before it completed: its deadline passed, its caller was
 * cancelled, the peer ended its own side. RFC 9846 section 6.1: "Each party MUST send a "close_notify" alert before closing
 * its write side of the connection, unless it has already sent some error alert"; "user_canceled: This alert notifies the
 * recipient that the sender is canceling the handshake for some reason unrelated to a protocol failure. [...] This alert
 * MUST be followed by a "close_notify"". Where OpenSSL can send neither the transport fails instead of ending. Virtual time:
 * the deadline passes once both sides have nothing left to do.
 */
class GivenUpHandshakeTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** A raw `ksl` session, driven by hand and stopped where the test wants it. */
    private class Peer(
        role: Int,
        version: Int,
        groups: String?,
        private val input: ByteReadChannel,
        private val output: ByteWriteChannel,
    ) : AutoCloseable {
        private val ctx = Ksl.ctxNew(role)
        private val ssl: Long
        private val buf = ByteArray(32 * 1024)

        init {
            Ksl.ctxSetAlpn(ctx, byteArrayOf(2, 'x'.code.toByte(), '1'.code.toByte()))
            Ksl.ctxSetOption(ctx, KslConst.OPT_MIN_VERSION, version)
            Ksl.ctxSetOption(ctx, KslConst.OPT_MAX_VERSION, version)
            if (groups != null) Ksl.ctxSetGroups(ctx, groups)
            if (role == KslConst.SERVER) {
                Ksl.ctxSetIdentity(ctx, listOf(TestCerts.server), TestCerts.serverKey.copyOf())
            } else {
                Ksl.ctxSetOption(ctx, KslConst.OPT_VERIFY_MODE, KslConst.VERIFY_NONE)
            }
            Ksl.ctxFreeze(ctx)
            ssl = Ksl.sslNew(ctx, KslConst.MODE_TCP)
        }

        /** Drives the session and writes what it has to say, at most its first [records] records. */
        suspend fun speak(records: Int = Int.MAX_VALUE) {
            Ksl.drive(ssl)
            val n = Ksl.tcpDrain(ssl, buf, 0, buf.size)
            check(n in 1 until buf.size) { "the peer has a flight to send" }
            var end = 0
            repeat(records) { if (end < n) end += 5 + u16(buf, end + 3) }
            output.writeFully(buf, 0, minOf(end, n))
            output.flush()
        }

        suspend fun say(bytes: ByteArray) {
            output.writeFully(bytes)
            output.flush()
        }

        /** Takes this side's next flight, whatever is there. */
        suspend fun listen() {
            val n = input.readAvailable(buf, 0, buf.size)
            check(n > 0) { "a flight arrives" }
            feed(n)
        }

        private fun feed(n: Int) {
            var off = 0
            while (off < n) off += Ksl.tcpFeed(ssl, buf, off, n - off).also { check(it > 0) }
        }

        /** Reads to the end: the code of the fatal alert that ends the peer's handshake. */
        suspend fun alert(): Int {
            while (true) {
                try {
                    Ksl.drive(ssl)
                } catch (e: KslException.Internal) {
                    assertEquals(0x100, e.alert and 0x100, "an alert that was received: ${e.message}")
                    return e.alert and 0xff
                }
                listen()
            }
        }

        override fun close() {
            Ksl.sslFree(ssl)
            Ksl.ctxFree(ctx)
        }
    }

    /** Everything left on the channel as record types, the alerts in full, and how it ended. */
    private suspend fun rest(channel: ByteReadChannel): String {
        val bytes = ArrayList<Byte>()
        val buf = ByteArray(16 * 1024)
        while (true) {
            val n = runCatching { channel.readAvailable(buf, 0, buf.size) }.getOrDefault(-1)
            if (n < 0) break
            repeat(n) { bytes += buf[it] }
        }
        if (channel.closedCause != null) return FAILED
        val all = bytes.toByteArray()
        val seen = ArrayList<String>()
        var off = 0
        while (off < all.size) {
            val length = u16(all, off + 3)
            seen += if (all[off].toInt() == 21 && length == 2) "${all[off + 5]}:${all[off + 6]}" else "${all[off]}"
            off += 5 + length
        }
        assertEquals(all.size, off, "whole records")
        return (seen + "end").joinToString(" ")
    }

    private enum class By { Deadline, Cancellation }

    /**
     * [config] against a raw peer of [version] that follows [script] and is silent after it; this side then gives up by its
     * deadline and, in a second run, because its caller is cancelled. [check] gets the peer and what the peer can still read.
     */
    private fun givesUp(
        config: TlsConfig.Builder.() -> Unit = {},
        role: TlsRole,
        version: Int = KslConst.TLS1_3,
        peerGroups: String? = null,
        pair: () -> ChannelPair = { ChannelPair() },
        script: suspend TestScope.(Peer) -> Unit = {},
        check: suspend (Peer, ByteReadChannel) -> Unit,
    ) {
        for (by in By.entries) {
            val sessions = Ksl.liveObjects()[KslConst.LIVE_SSL]
            runTest {
                val p = pair()
                val client = role == TlsRole.Client
                val block: TlsConfig.Builder.() -> Unit = {
                    versions = TlsVersions.Tls12And13
                    handshakeTimeout = 5.seconds
                    config()
                }
                val built = if (client) TcpFixtures.client(block) else TcpFixtures.server(block)
                val cache = SessionCache()
                val start =
                    async {
                        try {
                            if (client) {
                                TlsConnection.client(p.clientIn, p.clientOut, built, EmptyCoroutineContext, cache)
                            } else {
                                TlsConnection.server(p.serverIn, p.serverOut, built)
                            }
                            null
                        } catch (t: Throwable) {
                            t
                        }
                    }
                val peerIn = if (client) p.serverIn else p.clientIn
                Peer(
                    if (client) KslConst.SERVER else KslConst.CLIENT,
                    version,
                    peerGroups,
                    peerIn,
                    if (client) p.serverOut else p.clientOut,
                ).use { peer ->
                    script(peer)
                    if (by == By.Cancellation) {
                        runCurrent()
                        val before = currentTime
                        start.cancelAndJoin()
                        assertEquals(before, currentTime, "a cancelled caller waits for nothing")
                    } else {
                        assertTrue(assertIs<TlsException.Protocol>(start.await()).isHandshakeTimeout)
                        assertTrue(currentTime <= 6_000, "the end waits for the peer no longer than its bound: $currentTime ms")
                    }
                    check(peer, peerIn)
                }
                cache.close()
            }
            // the native session is freed once the end was said; on another thread, so it is waited for
            runBlocking { withTimeout(20.seconds) { while (Ksl.liveObjects()[KslConst.LIVE_SSL] > sessions) yield() } }
        }
    }

    private fun reads(expected: String): suspend (Peer, ByteReadChannel) -> Unit = { _, channel -> assertEquals(expected, rest(channel)) }

    @Test fun negative_aClientWhoseServerIsSilentCancelsInOrder() = givesUp(role = TlsRole.Client, check = reads("22 $CANCELED"))

    @Test fun negative_aServerWhoseClientIsSilentCancelsInOrder() = givesUp(role = TlsRole.Server, check = reads(CANCELED))

    /** The ClientHello arrives in part. */
    @Test fun negative_aServerWithHalfAClientHelloCancelsInOrder() =
        givesUp(
            role = TlsRole.Server,
            script = { it.say(byteArrayOf(22, 3, 1, 1, 0, 1, 0, 0, 0xfc.toByte(), 3, 3)) },
            check = reads(CANCELED),
        )

    /** The TLS 1.2 server's first record holds its ServerHello alone, or its whole flight; neither side protects anything yet. */
    @Test fun negative_aTls12ClientCancelsInOrderInsideTheServersFlight() =
        givesUp(
            role = TlsRole.Client,
            version = KslConst.TLS1_2,
            script = {
                it.listen()
                it.speak(records = 1)
            },
            check = reads(CANCELED),
        )

    /** Its ChangeCipherSpec and Finished are out: OpenSSL sends nothing before the server's Finished. */
    @Test fun negative_aTls12ClientThatHasFinishedFailsItsTransport() =
        givesUp(
            role = TlsRole.Client,
            version = KslConst.TLS1_2,
            script = {
                it.listen()
                it.speak()
            },
            check = reads(FAILED),
        )

    @Test fun negative_aTls12ServerCancelsInOrderWhileItAwaitsTheKeyExchange() =
        givesUp(
            role = TlsRole.Server,
            version = KslConst.TLS1_2,
            script = {
                it.speak()
                it.listen()
            },
            check = reads(CANCELED),
        )

    /** The ServerHello alone: the handshake keys are in use, and OpenSSL sends nothing under them. */
    @Test fun negative_aTls13ClientInsideTheServersFlightFailsItsTransport() =
        givesUp(
            role = TlsRole.Client,
            script = {
                it.listen()
                it.speak(records = 1)
            },
            check = reads(FAILED),
        )

    @Test fun negative_aTls13ServerThatAwaitsTheFinishedFailsItsTransport() =
        givesUp(
            role = TlsRole.Server,
            script = {
                it.speak()
                it.listen()
            },
            check = reads(FAILED),
        )

    /** A HelloRetryRequest starts no protection: both sides can still say it. */
    @Test fun negative_aRetriedHandshakeIsCancelledInOrderOnBothSides() {
        givesUp(
            role = TlsRole.Client,
            peerGroups = "secp384r1",
            script = {
                it.listen()
                it.speak()
            },
            check = { _, channel -> assertEquals("22 $CANCELED", rest(channel).removePrefix("20 ")) },
        )
        givesUp(
            config = { keyExchangeGroups = KeyExchangeGroups(listOf(KeyExchangeGroups.SECP384R1)) },
            role = TlsRole.Server,
            peerGroups = "*X25519:secp384r1",
            script = {
                it.speak()
                it.listen()
            },
            check = reads(CANCELED),
        )
    }

    /** The certificate's verdict is awaited: it becomes a refusal, and OpenSSL sends its alert, encrypted under TLS 1.3. */
    @Test fun negative_aClientWhoseVerifierIsStillAskedSendsAnAlert() {
        for (version in listOf(KslConst.TLS1_2, KslConst.TLS1_3)) {
            givesUp(
                config = { trust = TrustConfig.Custom { _, _, _ -> awaitCancellation() } },
                role = TlsRole.Client,
                version = version,
                script = {
                    it.listen()
                    it.speak()
                },
                check = { peer, channel ->
                    assertEquals(INTERNAL_ERROR, peer.alert())
                    assertEquals("end", rest(channel))
                },
            )
        }
    }

    @Test fun negative_aServerWhoseSelectorIsStillAskedCancelsInOrder() =
        givesUp(
            config = { sniSelector = { awaitCancellation() } },
            role = TlsRole.Server,
            script = { it.speak() },
            check = reads(CANCELED),
        )

    /**
     * The transport takes nothing more, before a server's session exists too: the wait for room is bounded ([givesUp] checks
     * it), then the transport fails.
     */
    @Test fun negative_aPeerThatReadsNothingDoesNotHoldTheEnd() {
        for (role in TlsRole.entries) givesUp(role = role, pair = { NoRoomPair() }, check = reads(FAILED))
    }

    /** A transport that takes one piece of 8 bytes in each direction until somebody reads it. */
    private class NoRoomPair : ChannelPair() {
        private val c2s = BoundedPipe(chunk = 8)
        private val s2c = BoundedPipe(chunk = 8)
        override val clientIn: ByteReadChannel get() = s2c.read
        override val clientOut: ByteWriteChannel get() = c2s.write
        override val serverIn: ByteReadChannel get() = c2s.read
        override val serverOut: ByteWriteChannel get() = s2c.write
    }

    /** Both sides give the handshake up while a HelloRetryRequest leaves it in plaintext: the peer's cancellation is answered. */
    @Test fun negative_aCancelledRetryIsAnsweredWithCloseNotify() =
        runTest {
            for (closing in listOf(byteArrayOf(), byteArrayOf(21, 3, 3, 0, 2, 1, 90))) {
                val p = ChannelPair()
                val start =
                    async {
                        val config = TcpFixtures.server { keyExchangeGroups = KeyExchangeGroups(listOf(KeyExchangeGroups.SECP384R1)) }
                        runCatching { TlsConnection.server(p.serverIn, p.serverOut, config) }.exceptionOrNull()
                    }
                Peer(KslConst.CLIENT, KslConst.TLS1_3, "*X25519:secp384r1", p.clientIn, p.clientOut).use { peer ->
                    peer.speak()
                    peer.listen()
                    peer.say(closing + byteArrayOf(21, 3, 3, 0, 2, 1, 0))
                    assertEquals("the peer ended the TLS handshake with close_notify", start.await()?.message)
                    assertEquals("1:0 end", rest(p.clientIn))
                }
            }
        }

    /** What ends the handshake is neither the deadline nor the caller: a peer's end is answered by close_notify alone. */
    @Test fun negative_aPeerThatEndsItsSideIsAnsweredWithCloseNotify() =
        runTest {
            for (closing in listOf(byteArrayOf(), byteArrayOf(21, 3, 3, 0, 2, 1, 0))) {
                val p = ChannelPair()
                p.serverOut.writeFully(closing)
                p.serverOut.flushAndClose()
                val failure = runCatching { TlsConnection.client(p.clientIn, p.clientOut, TcpFixtures.client()) }.exceptionOrNull()
                assertIs<TlsException.Protocol>(failure)
                assertEquals("22 1:0 end", rest(p.serverIn), "closed with ${closing.size} bytes")
            }
        }

    /** A failure of this side's own before anything is protected, here the session that cannot be built: internal_error (section 6.2). */
    @Test fun negative_aFailureOfThisSideIsNamedInAnAlert() =
        runTest {
            val p = ChannelPair()
            val config = TcpFixtures.client { serverName = null }
            val failure = runCatching { TlsConnection.client(p.clientIn, p.clientOut, config) }.exceptionOrNull()
            assertIs<TlsException.Config>(failure)
            assertEquals("2:80 end", rest(p.serverIn))
        }

    private companion object {
        const val INTERNAL_ERROR = 80

        /** user_canceled, close_notify, and the transport's end in order. */
        const val CANCELED = "1:90 1:0 end"

        /** The transport failed: its owner resets it. */
        const val FAILED = "failed"

        fun u16(
            b: ByteArray,
            at: Int,
        ): Int = ((b[at].toInt() and 0xff) shl 8) or (b[at + 1].toInt() and 0xff)
    }
}
