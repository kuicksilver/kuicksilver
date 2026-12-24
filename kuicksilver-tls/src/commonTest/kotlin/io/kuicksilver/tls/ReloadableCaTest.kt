// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalAtomicApi::class, ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.tls

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotSame
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * [TrustConfig.ReloadableCa]: rotating the CA bundle a server verifies client certificates with. Handshakes that start after
 * a reload verify against the new bundle, one already started against both; established connections are not affected; a session from before the reload is not resumed (RFC 9846 section 4.7.1: "A server MAY treat a ticket as
 * valid for a shorter period"), so a client whose CA was dropped cannot resume its way back in.
 */
class ReloadableCaTest {
    /** Session caches of this test's own handshakes, closed after it (their native sessions). */
    private val caches = TestCaches()

    @AfterTest fun closeCaches() = caches.close()

    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val testCa = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.testCa)))
    private val otherCa = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.otherCa)))
    private val both = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.testCa), Certificate(TestCerts.otherCa)))

    /** A client certificate issued by the test CA. */
    private fun clientA() = TcpFixtures.client { identity = TlsIdentity.fromDer(listOf(TestCerts.client), TestCerts.clientKey.copyOf()) }

    /** A client certificate issued by the other CA. */
    private fun clientB() =
        TcpFixtures.client { identity = TlsIdentity.fromDer(listOf(TestCerts.clientOtherCa), TestCerts.clientOtherCaKey.copyOf()) }

    private fun server(trust: TrustConfig) =
        TcpFixtures.server {
            clientAuth = ClientAuth.Required
            this.trust = trust
        }

    private suspend fun open(
        client: TlsConfig,
        server: TlsConfig,
        cache: SessionCache = caches.new(),
    ): Pair<TlsConnection, TlsConnection> {
        val (cd, sd) = connect(client, server, clientCache = cache)
        return withTimeout(20.seconds) { cd.await() to sd.await() }
    }

    /** The server side of a handshake that must fail on the client certificate, with the reason. */
    private suspend fun refused(
        client: TlsConfig,
        server: TlsConfig,
        cache: SessionCache = caches.new(),
    ): VerifyReason {
        val (cd, sd) = connect(client, server, clientCache = cache)
        val e = assertFailsWith<TlsException.Verify> { withTimeout(20.seconds) { sd.await() } }
        runCatching { withTimeout(20.seconds) { cd.await() }.close() }
        return e.reason
    }

    private suspend fun exchange(
        c: TlsConnection,
        s: TlsConnection,
    ) {
        val up = ByteArray(512) { it.toByte() }
        withTimeout(20.seconds) {
            c.output.writeFully(up, 0, up.size)
            c.output.flush()
            assertContentEquals(up, s.input.readExactly(up.size))
            s.output.writeFully(up, 0, up.size)
            s.output.flush()
            assertContentEquals(up, c.input.readExactly(up.size))
        }
    }

    @Test fun newHandshakesVerifyAgainstTheReloadedBundle(): Unit =
        runBlocking {
            val r = TrustConfig.reloadable(testCa)
            val server = server(r)
            val (c1, s1) = open(clientA(), server)
            assertEquals(Certificate(TestCerts.client), s1.peerCertificates[0])
            assertIs<VerifyReason.UnknownIssuer>(refused(clientB(), server), "control: the other CA is not trusted yet")
            r.reload(otherCa)
            assertSame(otherCa, r.current)
            val (c2, s2) = open(clientB(), server)
            assertEquals(Certificate(TestCerts.clientOtherCa), s2.peerCertificates[0], "the new CA's client is accepted")
            exchange(c1, s1) // the connection from before the reload goes on
            exchange(c2, s2)
            listOf(c1, s1, c2, s2).forEach { it.close() }
        }

    @Test fun negative_oldCaRejectedAfterReload(): Unit =
        runBlocking {
            val r = TrustConfig.reloadable(testCa)
            val server = server(r)
            val (c, s) = open(clientA(), server)
            c.close()
            s.close()
            r.reload(otherCa)
            assertIs<VerifyReason.UnknownIssuer>(refused(clientA(), server), "a client of the dropped CA is refused")
        }

    /**
     * A TCP connection accepted before a reload whose ClientHello arrives after it is verified against the new bundle: the
     * bundle is taken when the ClientHello is there, not at accept, so a client of a dropped CA cannot connect early and
     * send its hello late.
     */
    @Test fun negative_connectionAcceptedBeforeReloadUsesTheBundleOfItsClientHello(): Unit =
        runBlocking(Dispatchers.Default) {
            val r = TrustConfig.reloadable(testCa)
            val server = server(r)
            val pair = ChannelPair()
            // undispatched: the server runs until it waits for the ClientHello, which has not been sent
            val sd =
                async(start = CoroutineStart.UNDISPATCHED) { runCatching { TlsConnection.server(pair.serverIn, pair.serverOut, server) } }
            r.reload(otherCa)
            val cd =
                async {
                    runCatching {
                        TlsConnection.client(
                            pair.clientIn,
                            pair.clientOut,
                            clientA(),
                            EmptyCoroutineContext,
                            caches.new(),
                        )
                    }
                }
            val e =
                assertIs<TlsException.Verify>(withTimeout(20.seconds) { sd.await() }.exceptionOrNull(), "the old CA's client is refused")
            assertIs<VerifyReason.UnknownIssuer>(e.reason)
            withTimeout(20.seconds) { cd.await() }.getOrNull()?.close()
        }

    /**
     * A transport that holds back the client's second flight (its Certificate, CertificateVerify, Finished): the
     * ClientHello and the server's flight pass, [serverFlight] completes once the server's first bytes are on their way to
     * the client (so the server has its context), and nothing more goes from client to server until [gate] completes.
     */
    private class GatedPair(
        scope: CoroutineScope,
    ) : ChannelPair() {
        private val clientOutCh = ByteChannel(autoFlush = true)
        private val serverInCh = ByteChannel(autoFlush = true)
        private val serverOutCh = ByteChannel(autoFlush = true)
        private val clientInCh = ByteChannel(autoFlush = true)
        val serverFlight = CompletableDeferred<Unit>()
        val gate = CompletableDeferred<Unit>()
        override val clientIn: ByteReadChannel get() = clientInCh
        override val clientOut: ByteWriteChannel get() = clientOutCh
        override val serverIn: ByteReadChannel get() = serverInCh
        override val serverOut: ByteWriteChannel get() = serverOutCh

        init {
            scope.launch {
                val buf = ByteArray(16 * 1024)
                while (true) {
                    val n = clientOutCh.readAvailable(buf, 0, buf.size)
                    if (n < 0) break
                    if (serverFlight.isCompleted) gate.await() // the client's second flight waits for the gate
                    serverInCh.writeFully(buf, 0, n)
                    serverInCh.flush()
                }
                serverInCh.flushAndClose()
            }
            scope.launch {
                val buf = ByteArray(16 * 1024)
                while (true) {
                    val n = serverOutCh.readAvailable(buf, 0, buf.size)
                    if (n < 0) break
                    serverFlight.complete(Unit) // before the client can see it, so before it can answer
                    clientInCh.writeFully(buf, 0, n)
                    clientInCh.flush()
                }
                clientInCh.flushAndClose()
            }
        }
    }

    /** Runs a handshake whose client Certificate reaches the server only after [between] ran (the ClientHello before it). */
    private suspend fun CoroutineScope.gated(
        forwarders: CoroutineScope,
        client: TlsConfig,
        server: TlsConfig,
        cache: SessionCache = caches.new(),
        between: () -> Unit,
    ): Pair<Result<TlsConnection>, Result<TlsConnection>> {
        val pair = GatedPair(forwarders)
        val sd = async { runCatching { TlsConnection.server(pair.serverIn, pair.serverOut, server) } }
        val cd =
            async { runCatching { TlsConnection.client(pair.clientIn, pair.clientOut, client, EmptyCoroutineContext, cache) } }
        withTimeout(20.seconds) { pair.serverFlight.await() }
        between()
        pair.gate.complete(Unit)
        return withTimeout(20.seconds) { cd.await() to sd.await() }
    }

    /**
     * The client's ClientHello arrives before a reload and its Certificate after: the certificate is checked against the
     * bundle current when the handshake completes, so a client of the removed CA is refused (no timing of its flights gets
     * it verified against a bundle that was already replaced).
     */
    @Test fun negative_certificateArrivingAfterReloadIsCheckedAgainstTheNewBundle(): Unit =
        runBlocking(Dispatchers.Default) {
            // the forwarders run until cancelled: outside this test's scope, which would otherwise wait for them
            val fwd = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            try {
                val r = TrustConfig.reloadable(testCa)
                val server = server(r)
                val (c0, s0) = gated(fwd, clientA(), server) {}
                assertEquals(Certificate(TestCerts.client), s0.getOrThrow().peerCertificates[0], "control: the gate alone changes nothing")
                c0.getOrThrow().close()
                s0.getOrThrow().close()
                val (c1, s1) = gated(fwd, clientA(), server) { r.reload(otherCa) }
                val e = assertIs<TlsException.Verify>(s1.exceptionOrNull(), "the removed CA's client is refused")
                assertIs<VerifyReason.UnknownIssuer>(e.reason)
                val refused = c1.getOrThrow() // a TLS 1.3 client: its handshake completed first
                try {
                    refused.assertRefusedWith(48, "unknown_ca")
                } finally {
                    refused.close()
                }
                r.reload(both)
                val (c2, s2) = gated(fwd, clientA(), server) { r.reload(TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.testCa)))) }
                assertEquals(Certificate(TestCerts.client), s2.getOrThrow().peerCertificates[0], "a reload that keeps its CA lets it in")
                c2.getOrThrow().close()
                s2.getOrThrow().close()
            } finally {
                fwd.cancel()
            }
        }

    /**
     * A bundle is a set of anchors: the same certificates in another order or repeated are the same bundle, so a reload to
     * such a bundle keeps the tickets (the session ID context is the same) and the shared context.
     */
    @Test fun reorderedOrRepeatedCertificatesAreTheSameBundle(): Unit =
        runBlocking {
            val a = Certificate(TestCerts.testCa)
            val b = Certificate(TestCerts.otherCa)
            assertTrue(sameBundle(TrustConfig.AnchoredCa(listOf(a, b)), TrustConfig.AnchoredCa(listOf(b, a, a))))
            assertFalse(sameBundle(TrustConfig.AnchoredCa(listOf(a, b)), TrustConfig.AnchoredCa(listOf(a))), "control")
            val r = TrustConfig.reloadable(TrustConfig.AnchoredCa(listOf(a, b)))
            val server = server(r)
            val cache = caches.new()
            val (c0, s0) = open(clientA(), server, cache)
            exchange(c0, s0)
            val ctx = s0.contextForTest
            c0.close()
            s0.close()
            r.reload(TrustConfig.AnchoredCa(listOf(b, a, b)))
            val (c1, s1) = open(clientA(), server, cache)
            assertTrue(c1.sessionReused && s1.sessionReused, "the ticket resumes under the reordered bundle")
            assertSame(ctx, s1.contextForTest, "and the shared context serves it")
            c1.close()
            s1.close()
        }

    /** Runs [block] with a scope for the gated transports' forwarders, cancelled afterwards. */
    private fun withForwarders(block: suspend CoroutineScope.(CoroutineScope) -> Unit): Unit =
        runBlocking(Dispatchers.Default) {
            val fwd = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            try {
                block(fwd)
            } finally {
                fwd.cancel()
            }
        }

    private fun crossClient() =
        TcpFixtures.client {
            identity =
                TlsIdentity.fromDer(
                    listOf(RecheckCerts.clientViaCross, RecheckCerts.intermediateByX),
                    RecheckCerts.clientViaCrossKey.copyOf(),
                )
        }

    private val rootX = TrustConfig.AnchoredCa(listOf(Certificate(RecheckCerts.rootX)))
    private val crossSignedByY = TrustConfig.AnchoredCa(listOf(Certificate(RecheckCerts.intermediateByY)))

    /**
     * The recheck applies OpenSSL's security level as a handshake does: a bundle reloaded to a 1024-bit RSA root (below
     * level 2) does not let in a client whose ClientHello came before the reload, as it would not a fresh one.
     */
    @Test fun negative_recheckRefusesAnAnchorBelowTheSecurityLevel(): Unit =
        withForwarders { fwd ->
            val leaf = Certificate(RecheckCerts.clientUnderWeakRoot)
            val r = TrustConfig.reloadable(TrustConfig.AnchoredCa(listOf(leaf))) // the leaf itself as the anchor: passes at level 2
            val server = server(r)
            val client =
                TcpFixtures.client {
                    identity = TlsIdentity.fromDer(listOf(RecheckCerts.clientUnderWeakRoot), RecheckCerts.clientUnderWeakRootKey.copyOf())
                }
            val weak = TrustConfig.AnchoredCa(listOf(Certificate(RecheckCerts.weakRoot)))
            val (c0, s0) = gated(fwd, client, server) {}
            assertEquals(leaf, s0.getOrThrow().peerCertificates[0], "control: anchored at the leaf")
            c0.getOrThrow().close()
            s0.getOrThrow().close()
            val (c1, s1) = gated(fwd, client, server) { r.reload(weak) }
            assertIs<VerifyReason.WeakKey>(assertIs<TlsException.Verify>(s1.exceptionOrNull()).reason, "the recheck: CA key too small")
            c1.getOrThrow().assertRefusedWith(42, "the client's handshake was over: it reads the alert")
            c1.getOrThrow().close()
            assertIs<VerifyReason.WeakKey>(refused(client, server), "a fresh handshake under the weak bundle is refused alike")
        }

    /**
     * Pins over a ReloadableCa are checked on the path built under the new bundle. The client's intermediate is signed by the
     * pinned root X, and the client passes under {X}. The reload makes the bundle {the same intermediate, cross-signed by an
     * unpinned root Y}: that intermediate certificate itself is the new bundle's only anchor, so the path built under it is
     * the client's leaf and that anchor, without X, and the client is refused with PinMismatch although its chain verifies.
     */
    @Test fun negative_recheckChecksCaPinsOnTheNewPath(): Unit =
        withForwarders { fwd ->
            val r = TrustConfig.reloadable(rootX)
            val pins = TrustConfig.Pinned(setOf(Certificate(RecheckCerts.rootX).spkiSha256), PinScope.AnyInValidatedChain, base = r)
            val server = server(pins)
            val (c0, s0) = gated(fwd, crossClient(), server) {}
            assertEquals(Certificate(RecheckCerts.clientViaCross), s0.getOrThrow().peerCertificates[0], "control: the path through X")
            c0.getOrThrow().close()
            s0.getOrThrow().close()
            val (c1, s1) = gated(fwd, crossClient(), server) { r.reload(crossSignedByY) }
            assertIs<VerifyReason.PinMismatch>(assertIs<TlsException.Verify>(s1.exceptionOrNull()).reason, "the new path has no pin")
            c1.getOrThrow().assertRefusedWith(42, "the client's handshake was over: it reads the alert")
            c1.getOrThrow().close()
            assertIs<VerifyReason.PinMismatch>(refused(crossClient(), server), "as a fresh handshake under the new bundle")
        }

    /**
     * A reload to a bundle with the same certificates changes nothing, also for a resumed handshake running across it (which
     * holds only the client's leaf, so a recheck through an intermediate could not pass). Its counterpart, documented: a
     * resumption across a reload that changed the certificates fails unless the leaf chains to the new bundle on its own.
     */
    @Test fun reloadWithTheSameCertificatesLeavesHandshakesAlone(): Unit =
        withForwarders { fwd ->
            val r = TrustConfig.reloadable(rootX)
            val server = server(r)
            val cache = caches.new()
            val (c0, s0) = gated(fwd, crossClient(), server, cache) {}
            exchange(c0.getOrThrow(), s0.getOrThrow()) // the tickets arrive before the data
            c0.getOrThrow().close()
            s0.getOrThrow().close()
            val (c1, s1) =
                gated(
                    fwd,
                    crossClient(),
                    server,
                    cache,
                ) { r.reload(TrustConfig.AnchoredCa(listOf(Certificate(RecheckCerts.rootX)))) }
            assertTrue(s1.getOrThrow().sessionReused, "resumed across a reload to the same certificates")
            exchange(c1.getOrThrow(), s1.getOrThrow())
            c1.getOrThrow().close()
            s1.getOrThrow().close()
            val ctxBefore = r.current
            val (c2, s2) = gated(fwd, crossClient(), server, cache) {}
            assertTrue(s2.getOrThrow().sessionReused, "the tickets stayed valid")
            assertTrue(sameBundle(ctxBefore, s2.getOrThrow().contextForTest.trustSnapshot), "and the shared context too")
            exchange(c2.getOrThrow(), s2.getOrThrow())
            c2.getOrThrow().close()
            s2.getOrThrow().close()
            val (c3, s3) =
                gated(fwd, crossClient(), server, cache) {
                    r.reload(TrustConfig.AnchoredCa(listOf(Certificate(RecheckCerts.rootX), Certificate(TestCerts.otherCa))))
                }
            assertTrue(s3.isFailure, "documented fail-closed case: a resumption with an intermediate across a changed bundle")
            c3.getOrNull()?.close()
        }

    /**
     * The recheck of a connection under an SNI override builds its context unshared: the identity's registry holds only the
     * context the handshake itself took for that answer (under the bundle current at its ClientHello).
     */
    @Test fun recheckUnderAnSniOverrideRegistersNothing(): Unit =
        withForwarders { fwd ->
            val r = TrustConfig.reloadable(testCa)
            val overrideIdentity = TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())
            val server =
                TcpFixtures.server {
                    sniSelector = { ServerTlsOverride(overrideIdentity, clientAuth = ClientAuth.Required, trust = r) }
                }
            val (c, s) = gated(fwd, clientA(), server) { r.reload(both) }
            assertEquals(Certificate(TestCerts.client), s.getOrThrow().peerCertificates[0], "the client's CA stays: accepted")
            c.getOrThrow().close()
            s.getOrThrow().close()
            assertEquals(1, overrideIdentity.serverContexts.contextsForTest().size, "the recheck registered nothing more")
            overrideIdentity.close()
        }

    /**
     * Runs a handshake whose ClientHello reaches the server in two parts, [between] between them: the server has taken its
     * context, and the bundle of that moment, at the first. [block] gets what each side made of it.
     */
    @OptIn(ExperimentalCoroutinesApi::class)
    private suspend fun CoroutineScope.helloInTwo(
        scope: CoroutineScope,
        client: TlsConfig,
        server: TlsConfig,
        cache: SessionCache = caches.new(),
        between: () -> Unit,
    ): Pair<Result<TlsConnection>, Result<TlsConnection>> {
        val pair = ChannelPair()
        val held = ByteChannel(autoFlush = true)
        val clock = TestCoroutineScheduler()
        val sd = scope.async(StandardTestDispatcher(clock)) { TlsConnection.server(held, pair.serverOut, server) }
        val cd = scope.async { TlsConnection.client(pair.clientIn, pair.clientOut, client, EmptyCoroutineContext, cache) }
        val hello = withTimeout(20.seconds) { pair.serverIn.readExactly(5) }
        held.writeFully(hello)
        held.flush()
        clock.runCurrent() // the server has its context and waits for the rest
        between()
        val forward =
            scope.launch {
                val buf = ByteArray(16 * 1024)
                while (true) {
                    val n = pair.serverIn.readAvailable(buf, 0, buf.size)
                    if (n < 0) break
                    held.writeFully(buf, 0, n)
                    held.flush()
                }
            }
        withTimeout(20.seconds) {
            while (!sd.isCompleted) {
                clock.runCurrent()
                yield()
            }
        }
        val s = runCatching { sd.await() }
        val c = withTimeout(20.seconds) { runCatching { cd.await() } }
        forward.cancel()
        return c to s
    }

    /**
     * The bundles a handshake follows are those of the context it runs under. The server's own is replaced while the
     * ClientHello arrives, and the answer to it is an override with a trust of its own: its client is held to that alone.
     */
    @Test fun aReloadOfTheServersBundleLeavesTheClientsOfAnOverrideAlone(): Unit =
        withForwarders { scope ->
            for (overriding in listOf(false, true)) {
                val r = TrustConfig.reloadable(testCa)
                val identity = TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())
                val server =
                    TcpFixtures.server {
                        clientAuth = ClientAuth.Required
                        trust = r
                        if (overriding) {
                            sniSelector = { ServerTlsOverride(identity, clientAuth = ClientAuth.Required, trust = testCa) }
                        }
                    }
                val (c, s) = helloInTwo(scope, clientA(), server) { r.reload(otherCa) }
                if (overriding) {
                    assertEquals(Certificate(TestCerts.client), s.getOrThrow().peerCertificates[0], "the override's CA")
                    s.getOrThrow().close()
                } else {
                    val e = assertIs<TlsException.Verify>(s.exceptionOrNull(), "control: the server's own bundle was replaced")
                    assertIs<VerifyReason.UnknownIssuer>(e.reason)
                }
                c.getOrNull()?.close()
                identity.close()
            }
        }

    /**
     * A ticket holds only the client's leaf, so a bundle that replaced its own while the ClientHello came cannot judge the
     * client by it: the ticket is not resumed, and the full handshake's certificate passes both bundles.
     */
    @Test fun negative_aTicketOfferedWhileItsBundleIsReplacedIsNotResumed(): Unit =
        withForwarders { scope ->
            for (replaced in listOf(true, false)) {
                val r = TrustConfig.reloadable(testCa)
                val server = server(r)
                val cache = caches.new()
                val (c0, s0) = open(clientA(), server, cache)
                exchange(c0, s0) // the client has its tickets
                c0.close()
                s0.close()
                val (c, s) = helloInTwo(scope, clientA(), server, cache) { if (replaced) r.reload(both) }
                assertEquals(!replaced, s.getOrThrow().sessionReused, if (replaced) "a full handshake" else "control: resumed")
                assertEquals(!replaced, c.getOrThrow().sessionReused)
                assertEquals(Certificate(TestCerts.client), s.getOrThrow().peerCertificates[0])
                c.getOrThrow().close()
                s.getOrThrow().close()
            }
        }

    /** The context a replaced bundle is judged with lives as long as the handshake, and goes with it. */
    @Test fun theContextOfAReloadedBundleGoesWithTheHandshake(): Unit =
        withForwarders { fwd ->
            val r = TrustConfig.reloadable(testCa)
            val server = server(r)
            val made = ArrayList<KslContext>()
            val rechecks = AtomicInt(0)
            ClientCaFollower.followedForTest = { made += it }
            KslContext.recheckedForTest = { rechecks.addAndFetch(1) }
            try {
                val (c, s) = gated(fwd, clientA(), server) { r.reload(both) }
                assertEquals(Certificate(TestCerts.client), s.getOrThrow().peerCertificates[0], "its CA stays: accepted")
                assertEquals(1, made.size, "one context for the one replacement")
                assertEquals(0, rechecks.load(), "the certificate was judged under it: not verified again")
                assertTrue(made[0].isFreed, "and it is gone with the handshake")
                c.getOrThrow().close()
                s.getOrThrow().close()
                made.clear()
                val (c1, s1) = gated(fwd, clientA(), server) { r.reload(otherCa) }
                assertTrue(s1.isFailure)
                assertEquals(1, made.size)
                withTimeout(20.seconds) { while (!made[0].isFreed) yield() } // freed with the failed session, off this thread
                c1.getOrNull()?.close()
            } finally {
                ClientCaFollower.followedForTest = null
                KslContext.recheckedForTest = null
            }
        }

    /** The same over QUIC: the server's flight is out (the ClientHello was processed) when the bundle is reloaded. */
    @Test fun negative_quicCertificateArrivingAfterReloadIsCheckedAgainstTheNewBundle() {
        val r = TrustConfig.reloadable(testCa)
        val config =
            Fixtures.server {
                clientAuth = ClientAuth.Required
                trust = r
            }
        val client = Fixtures.client { identity = TlsIdentity.fromDer(listOf(TestCerts.client), TestCerts.clientKey.copyOf()) }

        fun run(reload: TrustConfig.AnchoredCa?): Pump {
            val c = KslQuicCrypto.newSession(client)
            val s = KslQuicCrypto.newSession(config)
            c.setTransportParameters(Fixtures.tp)
            s.setTransportParameters(Fixtures.tp)
            val p = Pump(c, s)
            var reloaded = false
            p.onEvent = { fromClient, ev ->
                // the server's first flight: the ClientHello is in, the client's Certificate not yet
                if (!fromClient && ev is TlsEvent.CryptoData && !reloaded && reload != null) {
                    reloaded = true
                    r.reload(reload)
                }
            }
            p.run()
            return p
        }
        val ok = run(null)
        assertTrue(ok.ss.done, "control")
        ok.close()
        val refused = run(otherCa)
        val failed = assertIs<DriveResult.Failed>(refused.ss.last, "the removed CA's client is refused")
        assertIs<VerifyReason.UnknownIssuer>(assertIs<TlsException.Verify>(failed.exception).reason)
        refused.close()
        (config.identity as TlsIdentity.InMemory).close()
    }

    /**
     * Sessions are keyed by the bundle's certificates, not only their keys: a CA re-issued on the same key (here with a path
     * length constraint added) is another bundle, so a ticket from before the reload is not resumed under it.
     */
    @Test fun negative_caReissuedOnTheSameKeyVoidsTickets(): Unit =
        runBlocking {
            val ca1 = Certificate(ReissuedCaCerts.ca1)
            val ca2 = Certificate(ReissuedCaCerts.ca2)
            assertEquals(ca1.spkiSha256, ca2.spkiSha256, "control: one key")
            val r = TrustConfig.reloadable(TrustConfig.AnchoredCa(listOf(ca1)))
            val server = server(r)
            val client =
                TcpFixtures.client { identity = TlsIdentity.fromDer(listOf(ReissuedCaCerts.client), ReissuedCaCerts.clientKey.copyOf()) }
            val cache = caches.new()
            val (c0, s0) = open(client, server, cache)
            exchange(c0, s0)
            c0.close()
            s0.close()
            val (c1, s1) = open(client, server, cache)
            assertTrue(c1.sessionReused && s1.sessionReused, "control: the ticket resumes under the same bundle")
            exchange(c1, s1)
            c1.close()
            s1.close()
            r.reload(TrustConfig.AnchoredCa(listOf(ca2)))
            val (c2, s2) = open(client, server, cache)
            assertTrue(!c2.sessionReused && !s2.sessionReused, "the re-issued CA is another bundle")
            c2.close()
            s2.close()
        }

    /** The registry never takes a context of a bundle replaced while it was built: it serves its handshake unshared. */
    @Test fun contextBuiltAcrossAReloadIsNotShared() {
        val r = TrustConfig.reloadable(testCa)
        val config =
            tlsConfig(TlsRole.Server) {
                alpn = listOf("h3")
                identity = TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())
                clientAuth = ClientAuth.Required
                trust = r
            }
        val registry = SharedServerContexts()
        val read = r.current // the bundle the handshake read before the reload
        val made =
            registry.acquire(config, quic = true, quicTickets = false, earlyData = false, ca = read) {
                r.reload(otherCa) // lands while the context is built
                KslContext.create(config, quic = true).ctx // one reference: the builder's
            }!!
        val next = registry.acquire(config, true, false, false, r.current) { KslContext.create(config, quic = true).ctx }!!
        assertNotSame(made, next, "the context built across the reload was not registered")
        made.release()
        assertTrue(made.isFreed, "freed with its handshake: the registry holds no reference")
        next.release()
        assertFalse(next.isFreed, "the current bundle's context is kept")
        registry.close()
        assertTrue(next.isFreed)
        config.identity.let { (it as TlsIdentity.InMemory).close() }
    }

    /**
     * A ticket from before a reload resumes nothing: the client runs a full handshake and its certificate is verified
     * against the new bundle. With the client's CA dropped, its ticket does not get it back in.
     */
    @Test fun negative_ticketIssuedBeforeCaReloadIsNotResumed(): Unit =
        runBlocking {
            val r = TrustConfig.reloadable(testCa)
            val server = server(r)
            val cache = caches.new()
            val (c0, s0) = open(clientA(), server, cache)
            exchange(c0, s0) // the server's tickets travel before its data
            c0.close()
            s0.close()
            val (c1, s1) = open(clientA(), server, cache)
            assertTrue(c1.sessionReused && s1.sessionReused, "control: before the reload the ticket resumes")
            exchange(c1, s1)
            c1.close()
            s1.close()
            r.reload(TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.testCa), Certificate(TestCerts.otherCa))))
            val (c2, s2) = open(clientA(), server, cache)
            assertTrue(!c2.sessionReused && !s2.sessionReused, "a ticket from before the reload is not resumed")
            exchange(c2, s2)
            c2.close()
            s2.close()
            val (c3, s3) = open(clientA(), server, cache)
            assertTrue(c3.sessionReused && s3.sessionReused, "a ticket issued under the new bundle resumes")
            exchange(c3, s3)
            c3.close()
            s3.close()
            r.reload(otherCa)
            assertIs<VerifyReason.UnknownIssuer>(refused(clientA(), server, cache), "the cached ticket does not let the old CA's client in")
        }

    /**
     * A reload drops the server's shared context of the old bundle (QUIC sessions here: they release their context when
     * closed, synchronously): it serves the connections that hold it and is freed with the last of them.
     */
    @Test fun reloadReplacesTheSharedContext() {
        val r = TrustConfig.reloadable(testCa)
        val id = TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())
        val config =
            tlsConfig(TlsRole.Server) {
                alpn = listOf("h3")
                identity = id
                clientAuth = ClientAuth.Required
                trust = r
            }

        fun session() = KslQuicCrypto.newSession(config) as KslQuicTlsSession
        val a1 = session()
        val a2 = session()
        val ctxA = a1.context
        assertSame(ctxA, a2.context, "one context per bundle, shared")
        r.reload(otherCa)
        val b = session()
        assertNotSame(ctxA, b.context, "the first handshake after the reload builds one with the new bundle")
        assertSame(otherCa, b.context.trustSnapshot)
        assertSame(b.context, session().also { it.close() }.context, "and the next ones share it")
        a1.close()
        assertFalse(ctxA.isFreed, "the old context serves its last connection")
        a2.close()
        assertTrue(ctxA.isFreed, "and goes with it: the registry let go of it at the reload")
        b.close()
        assertFalse(b.context.isFreed, "the current bundle's context is kept for the next handshake")
        id.close()
        assertTrue(b.context.isFreed)
    }

    @Test fun negative_bundleWithoutAValidCertificateRefused() {
        var now = nowSeconds()
        val ca = Certificate(TestCerts.testCa)
        val r = TrustConfig.ReloadableCa(testCa) { now }
        val expired = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.expired)))
        val e = assertFailsWith<TlsException.Config> { r.reload(expired) }
        assertTrue("no certificate" in e.message.orEmpty(), e.message)
        assertSame(testCa, r.current, "the bundle in use stays")
        val notYet = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.notYetValid)))
        assertFailsWith<TlsException.Config> { r.reload(notYet) }
        // one valid certificate is enough: an expired one beside it never anchors a chain anyway
        val mixed = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.expired), ca))
        r.reload(mixed)
        assertSame(mixed, r.current)
        now = ca.notAfterEpochSeconds + 1
        assertFailsWith<TlsException.Config>("on the clock of the bundle") { r.reload(testCa) }
        assertFailsWith<TlsException.Config>("not a starting point either") { TrustConfig.reloadable(expired) }
    }

    /** basicConstraints `cA` as the bundle warnings read it: CA certificates true, leaves false. */
    @Test fun caFlagOfCertificates() {
        assertTrue(Certificate(TestCerts.testCa).isCa)
        assertTrue(Certificate(TestCerts.otherCa).isCa)
        assertTrue(Certificate(TestCerts.intermediate).isCa)
        assertTrue(Certificate(ReissuedCaCerts.ca2).isCa, "with a path length")
        assertFalse(Certificate(TestCerts.client).isCa)
        assertFalse(Certificate(TestCerts.server).isCa)
    }

    @Test fun negative_clientConfigurationRefusesReloadableCa() {
        val r = TrustConfig.reloadable(testCa)
        assertFailsWith<TlsException.Config> { TcpFixtures.client { trust = r } }
        assertFailsWith<TlsException.Config> {
            TcpFixtures.client { trust = TrustConfig.Pinned(setOf(Certificate(TestCerts.client).spkiSha256), base = r) }
        }
        assertFailsWith<TlsException.Config>("ExpectedName takes Platform, AnchoredCa or Custom") {
            TrustConfig.ExpectedName("server.test", r)
        }
    }

    @Test fun pinnedOverReloadableCaChecksPinsAndTheCurrentBundle(): Unit =
        runBlocking {
            val r = TrustConfig.reloadable(testCa)
            val server = server(TrustConfig.Pinned(setOf(Certificate(TestCerts.clientOtherCa).spkiSha256), base = r))
            assertIs<VerifyReason.UnknownIssuer>(refused(clientB(), server), "pinned but not under the bundle")
            r.reload(otherCa)
            val (c, s) = open(clientB(), server)
            assertEquals(Certificate(TestCerts.clientOtherCa), s.peerCertificates[0])
            c.close()
            s.close()
            r.reload(TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.testCa), Certificate(TestCerts.otherCa))))
            assertIs<VerifyReason.PinMismatch>(refused(clientA(), server), "under the bundle but not pinned")
        }
}
