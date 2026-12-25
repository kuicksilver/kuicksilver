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
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlinx.io.Buffer
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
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

        /** The handshake completed: what comes now is read, not driven. */
        private var done = false

        init {
            Ksl.ctxSetAlpn(ctx, byteArrayOf(2, 'x'.code.toByte(), '1'.code.toByte()))
            Ksl.ctxSetOption(ctx, KslConst.OPT_MIN_VERSION, version)
            Ksl.ctxSetOption(ctx, KslConst.OPT_MAX_VERSION, version)
            if (groups != null) Ksl.ctxSetGroups(ctx, groups)
            if (role == KslConst.SERVER) {
                Ksl.ctxSetIdentity(ctx, listOf(TestCerts.server), TestCerts.serverKey.copyOf())
            } else {
                Ksl.ctxSetIdentity(ctx, listOf(TestCerts.client), TestCerts.clientKey.copyOf())
                Ksl.ctxSetOption(ctx, KslConst.OPT_VERIFY_MODE, KslConst.VERIFY_NONE)
            }
            Ksl.ctxFreeze(ctx)
            ssl = Ksl.sslNew(ctx, KslConst.MODE_TCP)
        }

        /** Drives the session and writes what it has to say, at most its first [records] records, and [then] with it. */
        suspend fun speak(
            records: Int = Int.MAX_VALUE,
            then: ByteArray = byteArrayOf(),
        ) {
            done = Ksl.drive(ssl) == KslConst.OK
            val n = Ksl.tcpDrain(ssl, buf, 0, buf.size)
            check(n in 1 until buf.size) { "the peer has a flight to send" }
            var end = 0
            var left = records
            while (left-- > 0 && end < n) end += 5 + u16(buf, end + 3)
            output.writeFully(buf.copyOf(minOf(end, n)) + then)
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

        /** Reads to the end: the code of the fatal alert that ends the peer's handshake, or its session once that completed. */
        suspend fun alert(): Int {
            while (true) {
                try {
                    if (done) Ksl.tcpRead(ssl, buf, 0, buf.size) else done = Ksl.drive(ssl) == KslConst.OK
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

    /** Everything left on the channel as record types, the alerts in full, and how it ended; [size] gets the bytes there were. */
    private suspend fun rest(
        channel: ByteReadChannel,
        size: (Int) -> Unit = {},
    ): String {
        val bytes = ArrayList<Byte>()
        val buf = ByteArray(16 * 1024)
        while (true) {
            val n = runCatching { channel.readAvailable(buf, 0, buf.size) }.getOrDefault(-1)
            if (n < 0) break
            repeat(n) { bytes += buf[it] }
        }
        if (channel.closedCause != null) return FAILED
        val all = bytes.toByteArray()
        size(all.size)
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

    private enum class By { Deadline, Cancellation, Context }

    /**
     * [config] against a raw peer of [version] that follows [script] and is silent after it; this side then gives up by its
     * deadline and, in a second and a third run, because its caller or the job of its context is cancelled. [ownWork]: the
     * deadline passes over this side's work, not over a silent peer. [check] gets the peer and what the peer can still read.
     */
    private fun givesUp(
        config: TlsConfig.Builder.() -> Unit = {},
        role: TlsRole,
        version: Int = KslConst.TLS1_3,
        peerGroups: String? = null,
        pair: () -> ChannelPair = { ChannelPair() },
        ownWork: Boolean = false,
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
                val context = Job()
                val start =
                    async {
                        try {
                            if (client) {
                                TlsConnection.client(p.clientIn, p.clientOut, built, context, cache)
                            } else {
                                TlsConnection.server(p.serverIn, p.serverOut, built, context)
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
                    } else if (by == By.Context) {
                        runCurrent()
                        val before = currentTime
                        context.cancel()
                        val failure = assertIs<TlsException.Protocol>(start.await(), "the call was not cancelled itself")
                        assertTrue("its context was cancelled" in failure.message.orEmpty(), "$failure")
                        assertEquals(before, currentTime, "a call whose context is cancelled waits for nothing")
                        assertEquals(0, context.children.count(), "left on the context's job")
                    } else {
                        val failure = assertIs<TlsException.Protocol>(start.await())
                        assertTrue(failure.isHandshakeTimeout)
                        assertEquals(!ownWork, failure.isSilentPeerTimeout)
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
                ownWork = true,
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
            ownWork = true,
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

    /**
     * A transport to the client whose room this test gives: a flush waits for it, as ktor's own channel does once it is full,
     * and what was written stays; with nothing written it does not wait. [onWait] is told of each wait, by its number.
     */
    private class HeldPair(
        private val onWait: HeldPair.(Int) -> Unit,
    ) : ChannelPair() {
        var room = CompletableDeferred(Unit)
        private var waits = 0
        private val to = super.serverOut

        @OptIn(io.ktor.utils.io.InternalAPI::class)
        private val held =
            object : ByteWriteChannel by to {
                override val autoFlush: Boolean get() = true

                private suspend fun awaitRoom() {
                    if (room.isCompleted || (to.writeBuffer as Buffer).exhausted()) return
                    onWait(++waits)
                    room.await()
                }

                override suspend fun flush() {
                    awaitRoom()
                    to.flush()
                }

                override suspend fun flushAndClose() {
                    awaitRoom()
                    to.flushAndClose()
                }
            }
        override val serverOut: ByteWriteChannel get() = held
    }

    /** The first wait runs into the deadline; the second, that of the end, is given its room once it waits. */
    private fun CoroutineScope.lateRoom() = HeldPair { wait -> if (wait == 2) launch { room.complete(Unit) } }

    /** A server over [pair]: how its handshake failed. */
    private fun CoroutineScope.serverThatWaitsForRoom(
        pair: HeldPair,
        context: Job = Job(),
        config: TlsConfig.Builder.() -> Unit = {},
    ) = async {
        val built =
            TcpFixtures.server {
                versions = TlsVersions.Tls12And13
                handshakeTimeout = 5.seconds
                config()
            }
        runCatching { TlsConnection.server(pair.serverIn, pair.serverOut, built, context) }.exceptionOrNull()
    }

    /**
     * The deadline passes in the middle of a flight larger than one drain (16 KiB) and smaller than what ksl holds (17 KiB):
     * the rest of it goes out before the alerts, which would sit inside its last record otherwise.
     */
    @Test fun negative_aFlightThatWaitsForRoomIsFinishedBeforeTheAlerts() =
        runTest {
            val pair = lateRoom().also { it.room = CompletableDeferred() }
            Peer(KslConst.CLIENT, KslConst.TLS1_2, null, pair.clientIn, pair.clientOut).use { peer ->
                peer.speak()
                val copies = (16_700 - TestCerts.server.size) / (TestCerts.testCa.size + 3)
                val chain = listOf(TestCerts.server) + List(copies) { TestCerts.testCa }
                val start = serverThatWaitsForRoom(pair) { identity = TlsIdentity.fromDer(chain, TestCerts.serverKey.copyOf()) }
                var size = 0
                val seen = rest(pair.clientIn) { size = it }
                assertTrue(size - 14 in 16 * 1024 + 1..17 * 1024, "a flight of ${size - 14} bytes")
                assertTrue(assertIs<TlsException.Protocol>(start.await()).isHandshakeTimeout)
                assertEquals(CANCELED, seen.trimStart('2', ' '), "the flight in whole records, then the alerts: $seen")
            }
        }

    /** The handshake completed, and the tickets behind it wait for room past the deadline: OpenSSL sends an alert after them. */
    @Test fun negative_aServerWhoseTicketsWaitForRoomSendsAnAlertBehindThem() =
        runTest {
            val pair = lateRoom()
            Peer(KslConst.CLIENT, KslConst.TLS1_3, null, pair.clientIn, pair.clientOut).use { peer ->
                val start = serverThatWaitsForRoom(pair)
                peer.speak()
                peer.listen()
                pair.room = CompletableDeferred()
                peer.speak()
                assertEquals(INTERNAL_ERROR, peer.alert())
                val failure = assertIs<TlsException.Protocol>(start.await())
                assertTrue(failure.isHandshakeTimeout)
                assertEquals(false, failure.isSilentPeerTimeout, "the peer had finished its handshake")
                assertEquals("end", rest(pair.clientIn))
            }
        }

    /** The context's job is cancelled while the end waits for room, after the deadline: that wait ends, the failure stays. */
    @Test fun negative_aContextCancelledWhileTheEndWaitsForRoomEndsTheWait() =
        runTest {
            val context = Job()
            val pair = HeldPair { wait -> if (wait == 2) launch { context.cancel() } }
            pair.room = CompletableDeferred()
            Peer(KslConst.CLIENT, KslConst.TLS1_2, null, pair.clientIn, pair.clientOut).use { peer ->
                peer.speak()
                val start = serverThatWaitsForRoom(pair, context)
                assertTrue(assertIs<TlsException.Protocol>(start.await()).isHandshakeTimeout)
                assertTrue(context.isCancelled, "the end waited")
                assertTrue(currentTime <= 5_000, "no longer than the context: $currentTime ms")
                assertEquals(FAILED, rest(pair.clientIn))
            }
        }

    /** A transport cancelled under a handshake whose caller and context live on fails the call and names the transport, not them. */
    @Test fun negative_aCancelledTransportFailsTheCallAndNamesTheTransport() =
        runTest {
            val p = ChannelPair()
            val context = Job()
            val cache = SessionCache()
            val start =
                async {
                    assertFailsWith<TlsException.Protocol> {
                        TlsConnection.client(p.clientIn, p.clientOut, TcpFixtures.client(), context, cache)
                    }
                }
            runCurrent() // the ClientHello is out, the answer awaited
            p.clientIn.cancel(CancellationException("the socket is gone"))
            val failure = start.await()
            assertTrue("the transport was cancelled" in failure.message.orEmpty(), "$failure")
            assertTrue(context.isActive)
            assertEquals(0, context.children.count(), "left on the context's job")
            cache.close()
            context.cancel()
        }

    /**
     * The application's own code cancels the context and returns: the handshake meets a session that is closed already, which
     * is a cancellation all the same and no failure of this side.
     */
    @Test fun negative_aSelectorThatCancelsTheContextCancelsInOrder() =
        runTest {
            val context = Job()
            val pair = HeldPair { }
            Peer(KslConst.CLIENT, KslConst.TLS1_3, null, pair.clientIn, pair.clientOut).use { peer ->
                peer.speak()
                val start =
                    serverThatWaitsForRoom(pair, context) {
                        sniSelector = {
                            context.cancel()
                            null
                        }
                    }
                val failure = assertIs<TlsException.Protocol>(start.await())
                assertTrue("its context was cancelled" in failure.message.orEmpty(), "$failure")
                assertEquals(CANCELED, rest(pair.clientIn))
            }
        }

    /**
     * A fatal alert of the peer arrives with its ClientHello, and the flight that answered that waits for room past the
     * deadline: the alert ended the session, and nothing is owed to the peer behind the flight.
     */
    @Test fun negative_aPeersAlertNeedsNoAnswerWhenTheDrainBehindItIsCutShort() =
        runTest {
            val pair = lateRoom().also { it.room = CompletableDeferred() }
            Peer(KslConst.CLIENT, KslConst.TLS1_2, null, pair.clientIn, pair.clientOut).use { peer ->
                peer.speak(then = byteArrayOf(21, 3, 3, 0, 2, 2, INTERNAL_ERROR.toByte()))
                val start = serverThatWaitsForRoom(pair)
                assertTrue(assertIs<TlsException.Protocol>(start.await()).isHandshakeTimeout)
                val seen = rest(pair.clientIn)
                assertEquals("end", seen.trimStart('2', ' '), "the flight, then the end: $seen")
            }
        }

    /** The deadline passes while a refusal's alert waits for room: the refusal stays the failure, and room is not awaited again. */
    @Test fun negative_aDeadlineOverARefusalsAlertLeavesTheRefusal() =
        runTest {
            val pair = HeldPair { }
            Peer(KslConst.CLIENT, KslConst.TLS1_3, null, pair.clientIn, pair.clientOut).use { peer ->
                val start =
                    serverThatWaitsForRoom(pair) {
                        clientAuth = ClientAuth.Required
                        trust =
                            TrustConfig.Pinned(
                                setOf(Certificate(TestCerts.proxy).spkiSha256),
                                base = TrustConfig.AnchoredCa(listOf(Fixtures.testCa)),
                            )
                    }
                peer.speak()
                peer.listen()
                pair.room = CompletableDeferred()
                peer.speak()
                assertIs<VerifyReason.PinMismatch>(assertIs<TlsException.Verify>(start.await()).reason)
                assertTrue(currentTime <= 5_000, "the end comes with the deadline: $currentTime ms")
                assertEquals(FAILED, rest(pair.clientIn))
            }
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
