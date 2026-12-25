// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, DelicateKuicksilverApi::class)

package io.kuicksilver.tls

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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * What the peer reads when this side gives a connection up after its handshake completed. RFC 9846 section 6.1: "Each party
 * MUST send a "close_notify" alert before closing its write side of the connection, unless it has already sent some error
 * alert"; section 6.2: "Whenever an implementation encounters a fatal error condition, it SHOULD send an appropriate fatal
 * alert". OpenSSL can send an alert there from a TLS 1.3 server and a TLS 1.2 client; from the other two close_notify alone, which
 * the first rule asks for. The peer is a raw `ksl` session: it tells an
 * alert, close_notify, the transport's end and its failure apart, and can be held to TLS 1.2, which [TlsConfig] cannot.
 */
class GivenUpConnectionTest {
    private val caches = TestCaches()

    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @AfterTest fun close() {
        TlsConnection.handshakeLoopEndedForTest = null
        TlsConnection.handshakeCompletedForTest = null
        caches.close()
    }

    private val ca = TrustConfig.AnchoredCa(listOf(Fixtures.testCa))
    private val otherPins by lazy { TrustConfig.Pinned(setOf(Certificate(TestCerts.proxy).spkiSha256), base = ca) }

    /** Empty at first; asked again as the first contact is stored, it has [stored], another connection's key. */
    private class Store(
        val stored: SpkiSha256? = null,
        val again: suspend () -> Unit = {},
        val onPut: suspend () -> Unit = {},
    ) : TofuStore {
        private var looks = 0

        override suspend fun get(name: String): SpkiSha256? {
            if (looks++ == 0) return null
            again()
            return stored
        }

        override suspend fun put(
            name: String,
            pin: SpkiSha256,
        ) = onPut()
    }

    /**
     * A raw peer of [role] held to [version]: its handshake, then its reads to the end; the alert's code, with [DURING_THE_HANDSHAKE] before the
     * peer's own handshake was complete, or one of the ends.
     */
    private suspend fun peer(
        role: Int,
        version: Int,
        pair: ChannelPair,
        established: CompletableDeferred<Unit>,
    ): Int {
        val server = role == KslConst.SERVER
        val input = if (server) pair.serverIn else pair.clientIn
        val output = if (server) pair.serverOut else pair.clientOut
        val ctx = Ksl.ctxNew(role)
        try {
            Ksl.ctxSetAlpn(ctx, byteArrayOf(2, 'x'.code.toByte(), '1'.code.toByte()))
            Ksl.ctxSetOption(ctx, KslConst.OPT_MIN_VERSION, version)
            Ksl.ctxSetOption(ctx, KslConst.OPT_MAX_VERSION, version)
            if (server) {
                Ksl.ctxSetIdentity(ctx, listOf(TestCerts.server), TestCerts.serverKey.copyOf())
            } else {
                Ksl.ctxSetIdentity(ctx, listOf(TestCerts.client), TestCerts.clientKey.copyOf())
                Ksl.ctxSetOption(ctx, KslConst.OPT_VERIFY_MODE, KslConst.VERIFY_NONE)
            }
            Ksl.ctxFreeze(ctx)
            val ssl = Ksl.sslNew(ctx, KslConst.MODE_TCP)
            try {
                val buf = ByteArray(16 * 1024)
                while (true) {
                    val rc =
                        try {
                            if (established.isCompleted) Ksl.tcpRead(ssl, buf, 0, buf.size) else Ksl.drive(ssl)
                        } catch (e: KslException.Internal) {
                            assertEquals(0x100, e.alert and 0x100, "an alert that was received: ${e.message}")
                            val completed = established.isCompleted
                            established.complete(Unit) // nobody waits for a handshake that ended
                            return (e.alert and 0xff) + if (completed) 0 else DURING_THE_HANDSHAKE
                        }
                    while (true) {
                        val n = Ksl.tcpDrain(ssl, buf, 0, buf.size)
                        if (n <= 0) break
                        output.writeFully(buf, 0, n)
                    }
                    output.flush()
                    if (!established.isCompleted && rc == KslConst.OK) {
                        established.complete(Unit)
                        continue
                    }
                    if (established.isCompleted && rc == -KslConst.EOF) return CLOSE_NOTIFY
                    assertEquals(if (established.isCompleted) -KslConst.WANT_READ else KslConst.WANT_READ, rc, "no application data")
                    val n = runCatching { input.readAvailable(buf, 0, buf.size) }.getOrDefault(-1)
                    if (n < 0 && !established.isCompleted) return NOT_ESTABLISHED
                    if (n < 0) return if (input.closedCause == null) TRUNCATED else FAILED
                    var off = 0
                    while (off < n) off += Ksl.tcpFeed(ssl, buf, off, n - off).also { check(it > 0) }
                }
            } finally {
                Ksl.sslFree(ssl)
            }
        } finally {
            Ksl.ctxFree(ctx)
        }
    }

    /**
     * [config] against a raw peer held to [version]: how this side failed, and what the peer read. In [virtualTime] a deadline
     * passes once both sides have nothing left to do. [afterHandshake] runs once both handshakes are complete, before this
     * side decides what follows its own.
     */
    private fun run(
        config: TlsConfig,
        version: Int,
        pair: ChannelPair = ChannelPair(),
        context: CoroutineContext = EmptyCoroutineContext,
        virtualTime: Boolean = false,
        afterHandshake: () -> Unit = {},
        meanwhile: suspend (Job) -> Unit = {},
    ): Pair<Throwable?, Int> {
        val body: suspend CoroutineScope.() -> Pair<Throwable?, Int> = {
            val client = config.role == TlsRole.Client
            // this side decides nothing after its handshake before the peer's is complete: a transport that fails drops what the
            // peer has not read yet
            val established = CompletableDeferred<Unit>()
            val own = if (client) pair.clientIn else pair.serverIn
            TlsConnection.handshakeLoopEndedForTest = { c ->
                if (c.transportInForTest === own) {
                    established.await()
                    afterHandshake()
                }
            }
            val peer = async { peer(if (client) KslConst.SERVER else KslConst.CLIENT, version, pair, established) }
            val start =
                async {
                    try {
                        if (client) {
                            TlsConnection.client(pair.clientIn, pair.clientOut, config, context, caches.new()).close()
                        } else {
                            TlsConnection.server(pair.serverIn, pair.serverOut, config, context).close()
                        }
                        null
                    } catch (t: Throwable) {
                        t
                    }
                }
            withTimeout(20.seconds) {
                meanwhile(start)
                val failure = if (start.isCancelled) null else start.await()
                failure to peer.await()
            }
        }
        if (!virtualTime) return runBlocking(Dispatchers.Default, body)
        var result: Pair<Throwable?, Int>? = null
        runTest { result = body() }
        return checkNotNull(result)
    }

    private fun client(
        trust: TrustConfig,
        block: TlsConfig.Builder.() -> Unit = {},
    ) = TcpFixtures.client {
        versions = TlsVersions.Tls12And13
        this.trust = trust
        block()
    }

    /** Both versions: the alert where OpenSSL can send one, close_notify in the other. */
    private fun bothVersions(
        tls12: Int,
        tls13: Int,
        config: () -> TlsConfig,
        virtualTime: Boolean = false,
        afterHandshake: () -> Unit = {},
        check: (Throwable?) -> Unit,
    ) {
        for ((version, expected) in listOf(KslConst.TLS1_2 to tls12, KslConst.TLS1_3 to tls13)) {
            val (failure, read) = run(config(), version, virtualTime = virtualTime, afterHandshake = afterHandshake)
            check(failure)
            assertEquals(expected, read, "TLS ${if (version == KslConst.TLS1_2) "1.2" else "1.3"}")
        }
    }

    /** A client's pins are judged with the server's certificate: an alert under both versions, before either handshake completed. */
    @Test fun negative_aServerThatMissesThePinsReadsAnAlertUnderBothVersions() {
        bothVersions(BAD_CERTIFICATE + DURING_THE_HANDSHAKE, BAD_CERTIFICATE + DURING_THE_HANDSHAKE, { client(otherPins) }) {
            assertIs<VerifyReason.PinMismatch>(assertIs<TlsException.Verify>(it).reason)
        }
        val generic = HANDSHAKE_FAILURE + DURING_THE_HANDSHAKE
        bothVersions(generic, generic, { client(otherPins) { expert { genericAlerts = true } } }) { assertIs<TlsException.Verify>(it) }
    }

    /**
     * `TrustConfig.Tofu`, and another connection's first contact stored another key while this one's handshake ran: refused as
     * its pin would be, only later.
     */
    @Test fun negative_aFirstContactRefusedAsItIsStoredNamesItsAlertOrSendsCloseNotify() {
        val other = Certificate(TestCerts.proxy).spkiSha256
        bothVersions(BAD_CERTIFICATE, CLOSE_NOTIFY, { client(TrustConfig.Tofu(Store(other))) }) {
            assertIs<VerifyReason.PinMismatch>(assertIs<TlsException.Verify>(it).reason)
        }
        val (_, read) = run(client(TrustConfig.Tofu(Store(other))) { expert { genericAlerts = true } }, KslConst.TLS1_2)
        assertEquals(HANDSHAKE_FAILURE, read, "genericAlerts")
    }

    private fun pinningServer(block: TlsConfig.Builder.() -> Unit = {}) =
        TcpFixtures.server {
            versions = TlsVersions.Tls12And13
            clientAuth = ClientAuth.Required
            trust = otherPins
            block()
        }

    /** A server's pins the same; a TLS 1.3 client's handshake is complete when its certificate arrives. */
    @Test fun negative_aClientThatMissesThePinsReadsAnAlertUnderBothVersions() {
        bothVersions(BAD_CERTIFICATE + DURING_THE_HANDSHAKE, BAD_CERTIFICATE, { pinningServer() }) {
            assertIs<VerifyReason.PinMismatch>(assertIs<TlsException.Verify>(it).reason)
        }
        bothVersions(
            HANDSHAKE_FAILURE + DURING_THE_HANDSHAKE,
            HANDSHAKE_FAILURE,
            { pinningServer { expert { genericAlerts = true } } },
        ) { assertIs<TlsException.Verify>(it) }
    }

    /** The client CA is replaced once the handshake is complete: a refusal that comes too late for TLS 1.2's messages. */
    @Test fun negative_aServersRefusalAfterTheHandshakeNamesItsAlertOrSendsCloseNotify() {
        val other = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.otherCa)))
        for (generic in listOf(false, true)) {
            lateinit var clientCa: TrustConfig.ReloadableCa
            val server = {
                clientCa = TrustConfig.reloadable(ca)
                pinningServer {
                    trust = clientCa
                    expert { genericAlerts = generic }
                }
            }
            bothVersions(
                CLOSE_NOTIFY,
                if (generic) HANDSHAKE_FAILURE else UNKNOWN_CA,
                server,
                afterHandshake = { clientCa.reload(other) },
            ) {
                assertIs<VerifyReason.UnknownIssuer>(assertIs<TlsException.Verify>(it).reason)
            }
        }
    }

    /** A transport that holds a few KiB: the alert goes out behind what is still queued on it. */
    @Test fun negative_aRefusalReachesThePeerOverANarrowTransport() {
        val (failure, read) = run(pinningServer(), KslConst.TLS1_3, BoundedChannelPair())
        assertIs<TlsException.Verify>(failure)
        assertEquals(BAD_CERTIFICATE, read)
    }

    /** The store fails when it is asked again, or when it takes the pin. */
    @Test fun negative_aStoreThatFailsAfterTheHandshakeEndsWithAnAlertOrCloseNotify() {
        val boom = IllegalStateException("store unavailable")
        for (store in listOf({ Store(again = { throw boom }) }, { Store(onPut = { throw boom }) })) {
            bothVersions(INTERNAL_ERROR, CLOSE_NOTIFY, { client(TrustConfig.Tofu(store())) }) {
                assertEquals(boom.message, assertIs<TlsException.Protocol>(it).cause?.message)
            }
        }
    }

    @Test fun negative_aDeadlineThatPassesAfterTheHandshakeSendsAnAlertOrCloseNotify() =
        bothVersions(
            INTERNAL_ERROR,
            CLOSE_NOTIFY,
            { client(TrustConfig.Tofu(Store(onPut = { awaitCancellation() }))) { handshakeTimeout = 2.seconds } },
            virtualTime = true,
        ) { assertTrue(assertIs<TlsException.Protocol>(it).isHandshakeTimeout) }

    /** What follows a server's last flight holds it past the deadline (its tickets wait for room, say). */
    @Test fun negative_aServersDeadlineThatPassesAfterTheHandshakeSendsAnAlertOrCloseNotify() {
        TlsConnection.handshakeCompletedForTest = { awaitCancellation() }
        val server = {
            TcpFixtures.server {
                versions = TlsVersions.Tls12And13
                handshakeTimeout = 2.seconds
            }
        }
        bothVersions(CLOSE_NOTIFY, INTERNAL_ERROR, server, virtualTime = true) {
            assertTrue(assertIs<TlsException.Protocol>(it).isHandshakeTimeout)
        }
    }

    /** The caller gives up while the store is asked. */
    @Test fun negative_aCallerCancelledAfterTheHandshakeSendsAnAlertOrCloseNotify() {
        for ((version, expected) in listOf(KslConst.TLS1_2 to INTERNAL_ERROR, KslConst.TLS1_3 to CLOSE_NOTIFY)) {
            val asked = CompletableDeferred<Unit>()
            val store =
                Store(onPut = {
                    asked.complete(Unit)
                    awaitCancellation()
                })
            val (_, read) =
                run(client(TrustConfig.Tofu(store)), version) {
                    asked.await()
                    it.cancelAndJoin()
                }
            assertEquals(expected, read)
        }
    }

    /** The job of the connection's context is cancelled while the store is asked: the store's wait ends with it. */
    @Test fun negative_aContextCancelledAfterTheHandshakeSendsAnAlertOrCloseNotify() {
        for ((version, expected) in listOf(KslConst.TLS1_2 to INTERNAL_ERROR, KslConst.TLS1_3 to CLOSE_NOTIFY)) {
            val asked = CompletableDeferred<Unit>()
            val store =
                Store(onPut = {
                    asked.complete(Unit)
                    awaitCancellation()
                })
            val job = Job()
            val (failure, read) =
                run(client(TrustConfig.Tofu(store)), version, context = job) {
                    asked.await()
                    job.cancel()
                }
            assertTrue("its context was cancelled" in assertIs<TlsException.Protocol>(failure).message.orEmpty(), "$failure")
            assertEquals(expected, read)
        }
    }

    /** The connection's own job ends as the handshake does, and nothing in the handshake fails. */
    @Test fun negative_aJobThatEndsWithTheHandshakeSendsAnAlertOrCloseNotify() {
        for ((version, expected) in listOf(KslConst.TLS1_2 to INTERNAL_ERROR, KslConst.TLS1_3 to CLOSE_NOTIFY)) {
            val job = Job()
            val store = Store(onPut = { job.cancel(CancellationException("the engine stops")) })
            val (failure, read) = run(client(TrustConfig.Tofu(store)), version, context = job)
            assertIs<TlsException.Protocol>(failure)
            assertEquals(expected, read)
        }
    }

    /**
     * The peer that cancels: user_canceled and the close_notify that follows it (section 6.1) are the clean end close_notify
     * alone is, also once the handshake completed.
     */
    @Test fun aPeersCancellationAfterTheHandshakeEndsTheInputCleanly(): Unit =
        runBlocking {
            for (canceled in listOf(false, true)) {
                val log = KeylogSink.inMemory()
                val pair = ChannelPair()
                val config =
                    TcpFixtures.client {
                        cipherSuites = CipherSuites(listOf("TLS_AES_128_GCM_SHA256"))
                        keylog = log
                    }
                val (cd, sd) = connect(config, TcpFixtures.server(), pair, caches.new())
                val c = withTimeout(20.seconds) { cd.await() }
                val s = withTimeout(20.seconds) { sd.await() }
                try {
                    val records = Tls13Records.of(log, "CLIENT_TRAFFIC_SECRET_0")
                    if (canceled) pair.clientOut.writeFully(records.seal(Tls13Records.ALERT, byteArrayOf(1, 90)))
                    pair.clientOut.writeFully(records.seal(Tls13Records.ALERT, byteArrayOf(1, 0)))
                    pair.clientOut.flush()
                    assertEquals(-1, withTimeout(10.seconds) { s.input.readAvailable(ByteArray(1), 0, 1) }, "user_canceled: $canceled")
                    assertNull(s.input.closedCause)
                } finally {
                    c.close()
                    s.close()
                }
            }
        }

    private companion object {
        const val CLOSE_NOTIFY = 0
        const val HANDSHAKE_FAILURE = 40
        const val BAD_CERTIFICATE = 42
        const val UNKNOWN_CA = 48
        const val INTERNAL_ERROR = 80

        /** Added to the code of an alert that ended the peer's handshake, not a connection it had. */
        const val DURING_THE_HANDSHAKE = 1000

        /** The transport ended in order with neither an alert nor close_notify. */
        const val TRUNCATED = -1

        /** The transport failed: its owner resets it. */
        const val FAILED = -3
        const val NOT_ESTABLISHED = -2
    }
}
