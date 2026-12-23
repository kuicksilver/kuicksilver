// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.tls

import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.Ksl
import io.kuicksilver.native.KslConst
import io.kuicksilver.native.KslException
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * What the peer reads when this side gives a connection up after its handshake completed. RFC 9846 section 6.1: "Each party
 * MUST send a "close_notify" alert before closing its write side of the connection, unless it has already sent some error
 * alert"; section 6.2: "Whenever an implementation encounters a fatal error condition, it SHOULD send an appropriate fatal
 * alert". OpenSSL can send an alert there from a TLS 1.3 server and a TLS 1.2 client. The peer is a raw `ksl` session: it
 * tells an alert, close_notify and a bare end of the transport apart, and can be held to TLS 1.2, which [TlsConfig] cannot.
 */
class GivenUpConnectionTest {
    private val caches = TestCaches()

    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @AfterTest fun close() = caches.close()

    private val ca = TrustConfig.AnchoredCa(listOf(Fixtures.testCa))
    private val otherPins by lazy { TrustConfig.Pinned(setOf(Certificate(TestCerts.proxy).spkiSha256), base = ca) }

    private class Store(
        val again: suspend () -> Unit = {},
        val onPut: suspend () -> Unit = {},
    ) : TofuStore {
        private var looks = 0

        override suspend fun get(name: String): SpkiSha256? {
            if (looks++ > 0) again()
            return null
        }

        override suspend fun put(
            name: String,
            pin: SpkiSha256,
        ) = onPut()
    }

    /** A raw peer of [role] held to [version]: its handshake, then its reads to the end; the alert's code or one of the ends. */
    private suspend fun peer(
        role: Int,
        version: Int,
        pair: ChannelPair,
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
                var established = false
                while (true) {
                    val rc =
                        try {
                            if (established) Ksl.tcpRead(ssl, buf, 0, buf.size) else Ksl.drive(ssl)
                        } catch (e: KslException.Internal) {
                            assertTrue(established, "the peer's handshake completes")
                            assertEquals(0x100, e.alert and 0x100, "an alert that was received: ${e.message}")
                            return e.alert and 0xff
                        }
                    while (true) {
                        val n = Ksl.tcpDrain(ssl, buf, 0, buf.size)
                        if (n <= 0) break
                        output.writeFully(buf, 0, n)
                    }
                    output.flush()
                    if (!established && rc == KslConst.OK) {
                        established = true
                        continue
                    }
                    if (established && rc == -KslConst.EOF) return CLOSE_NOTIFY
                    assertEquals(if (established) -KslConst.WANT_READ else KslConst.WANT_READ, rc, "no application data")
                    val n = input.readAvailable(buf, 0, buf.size)
                    if (n < 0) return if (established) TRUNCATED else NOT_ESTABLISHED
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

    /** [config] against a raw peer held to [version]: how this side failed, and what the peer read. */
    private fun run(
        config: TlsConfig,
        version: Int,
        pair: ChannelPair = ChannelPair(),
        context: CoroutineContext = EmptyCoroutineContext,
        meanwhile: suspend (Job) -> Unit = {},
    ): Pair<Throwable?, Int> =
        runBlocking(Dispatchers.Default) {
            val client = config.role == TlsRole.Client
            val peer = async { peer(if (client) KslConst.SERVER else KslConst.CLIENT, version, pair) }
            val own =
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
                meanwhile(own)
                val failure = if (own.isCancelled) null else own.await()
                failure to peer.await()
            }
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
        check: (Throwable?) -> Unit,
    ) {
        for ((version, expected) in listOf(KslConst.TLS1_2 to tls12, KslConst.TLS1_3 to tls13)) {
            val (failure, read) = run(config(), version)
            check(failure)
            assertEquals(expected, read, "TLS ${if (version == KslConst.TLS1_2) "1.2" else "1.3"}")
        }
    }

    @Test fun negative_aStoreThatFailsAfterTheHandshakeEndsTheConnectionInOrder() {
        val boom = IllegalStateException("store unavailable")
        for (store in listOf({ Store(again = { throw boom }) }, { Store(onPut = { throw boom }) })) {
            bothVersions(INTERNAL_ERROR, CLOSE_NOTIFY, { client(TrustConfig.Tofu(store())) }) {
                assertEquals(boom.message, assertIs<TlsException.Protocol>(it).cause?.message)
            }
        }
    }

    @Test fun negative_aDeadlineThatPassesAfterTheHandshakeEndsTheConnectionInOrder() =
        bothVersions(
            INTERNAL_ERROR,
            CLOSE_NOTIFY,
            { client(TrustConfig.Tofu(Store(onPut = { awaitCancellation() }))) { handshakeTimeout = 2.seconds } },
        ) { assertTrue(assertIs<TlsException.Protocol>(it).isHandshakeTimeout) }

    @Test fun negative_aClientsRefusalAfterTheHandshakeNamesItsAlertWhereItCan() {
        bothVersions(BAD_CERTIFICATE, CLOSE_NOTIFY, { client(otherPins) }) {
            assertIs<VerifyReason.PinMismatch>(assertIs<TlsException.Verify>(it).reason)
        }
        val (_, read) = run(client(otherPins) { expert { genericAlerts = true } }, KslConst.TLS1_2)
        assertEquals(HANDSHAKE_FAILURE, read, "genericAlerts")
    }

    private fun pinningServer(block: TlsConfig.Builder.() -> Unit = {}) =
        TcpFixtures.server {
            versions = TlsVersions.Tls12And13
            clientAuth = ClientAuth.Required
            trust = otherPins
            block()
        }

    @Test fun negative_aServersRefusalAfterTheHandshakeNamesItsAlertWhereItCan() {
        bothVersions(CLOSE_NOTIFY, BAD_CERTIFICATE, { pinningServer() }) {
            assertIs<VerifyReason.PinMismatch>(assertIs<TlsException.Verify>(it).reason)
        }
        val (_, read) = run(pinningServer { expert { genericAlerts = true } }, KslConst.TLS1_3)
        assertEquals(HANDSHAKE_FAILURE, read, "genericAlerts")
    }

    /** A transport that holds a few KiB: the alert goes out behind what is still queued on it. */
    @Test fun negative_aRefusalReachesThePeerOverANarrowTransport() {
        val (failure, read) = run(pinningServer(), KslConst.TLS1_3, BoundedChannelPair())
        assertIs<TlsException.Verify>(failure)
        assertEquals(BAD_CERTIFICATE, read)
    }

    /** The caller gives up while the store is asked: no failure of the connection, a clean end. */
    @Test fun negative_aCallerCancelledAfterTheHandshakeEndsTheConnectionInOrder() {
        for (version in listOf(KslConst.TLS1_2, KslConst.TLS1_3)) {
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
            assertEquals(CLOSE_NOTIFY, read)
        }
    }

    /** The connection's own job ends as the handshake does, and nothing in the handshake fails. */
    @Test fun negative_aJobThatEndsWithTheHandshakeEndsTheConnectionInOrder() {
        for (version in listOf(KslConst.TLS1_2, KslConst.TLS1_3)) {
            val job = Job()
            val store = Store(onPut = { job.cancel(CancellationException("the engine stops")) })
            val (failure, read) = run(client(TrustConfig.Tofu(store)), version, context = job)
            assertIs<TlsException.Protocol>(failure)
            assertEquals(CLOSE_NOTIFY, read)
        }
    }

    private companion object {
        const val CLOSE_NOTIFY = 0
        const val HANDSHAKE_FAILURE = 40
        const val BAD_CERTIFICATE = 42
        const val INTERNAL_ERROR = 80

        /** The transport ended with neither an alert nor close_notify. */
        const val TRUNCATED = -1
        const val NOT_ESTABLISHED = -2
    }
}
