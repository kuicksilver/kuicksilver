// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class, io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.tls

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.writeFully
import io.kuicksilver.native.Ksl
import io.kuicksilver.native.KslConst
import io.kuicksilver.native.KslException
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlinx.io.readByteArray
import kotlin.concurrent.Volatile
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * This side's input fails with the peer's fatal alert [code]: the peer refused it after its handshake had completed here.
 * Never a clean end, which is the peer's close_notify alone.
 */
internal suspend fun TlsConnection.assertRefusedWith(
    code: Int,
    message: String = "",
) {
    val e = assertFails(message) { withTimeout(10.seconds) { input.awaitContent() } }
    val alert = generateSequence(e) { it.cause }.firstOrNull { it is TlsException.AlertReceived }
    assertEquals(code, assertIs<TlsException.AlertReceived>(alert, "$message: $e").code, message)
}

/**
 * This side's handshake completed, and the peer gave the connection up without an alert: the input fails with the transport,
 * never as at the peer's close_notify.
 */
internal suspend fun TlsConnection.assertNoCleanEnd() {
    val e = assertFails { withTimeout(10.seconds) { input.awaitContent() } }
    assertIs<TlsException.Protocol>(generateSequence(e) { it.cause }.firstOrNull { it is TlsException }, "$e")
    assertNotNull(input.closedCause)
    assertFalse(peerAlerted)
}

/**
 * [connect], and the server's connection once its handshake completed. The client decides nothing after its own before that:
 * a transport that fails drops what the server has not read yet, the client's Finished included.
 */
internal suspend fun connectServerFirst(
    client: TlsConfig,
    server: TlsConfig,
    clientCache: SessionCache = SessionCache.Default,
): Pair<Deferred<TlsConnection>, TlsConnection> {
    val pair = ChannelPair()
    val serverDone = CompletableDeferred<Unit>()
    TlsConnection.handshakeLoopEndedForTest = { c -> if (c.transportInForTest === pair.clientIn) serverDone.await() }
    try {
        val (cd, sd) = connect(client, server, pair, clientCache)
        return cd to withTimeout(10.seconds) { sd.await() }
    } finally {
        serverDone.complete(Unit)
        TlsConnection.handshakeLoopEndedForTest = null
    }
}

/**
 * A peer whose certificate is refused learns that it was: RFC 9846 section 6.2, "it SHOULD send an appropriate fatal alert",
 * the alert of [VerifyReason] ([VerifyReason.alertCode]). Pins, and a client CA reloaded before the certificate came, are
 * judged with the certificate, so the refusal leaves before this side's handshake completes, on every version and role; the
 * peer's is not complete either, except a TLS 1.3 client's, which had the server's Finished before it sent its certificate
 * and reads the alert afterwards. What only shows once this side's handshake completed is an alert where OpenSSL can send
 * one; elsewhere the transport fails. The peer never reads a refusal as the clean end of a stream, nor the end of a side
 * that gave up once its handshake had completed.
 */
class TlsRefusalAlertTest {
    private val caches = TestCaches()

    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @AfterTest fun closeCaches() {
        TlsConnection.handshakeLoopEndedForTest = null
        refusing.cancel()
        caches.close()
    }

    /** The sides that refuse run here: their failure is what a test looks at, not the test's own. */
    private val refusing = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    /** A pin nobody here has, over the CA both sides' certificates come from (made after [load]: the hash is ksl's). */
    private val notPinned by lazy {
        TrustConfig.Pinned(setOf(Certificate(TestCerts.proxy).spkiSha256), base = TrustConfig.AnchoredCa(listOf(Fixtures.testCa)))
    }

    private val otherCa by lazy { TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.otherCa))) }

    private fun clientWithIdentity(block: TlsConfig.Builder.() -> Unit = {}) =
        TcpFixtures.client {
            identity = TlsIdentity.fromDer(listOf(TestCerts.client), TestCerts.clientKey.copyOf())
            block()
        }

    private fun pinningServer(block: TlsConfig.Builder.() -> Unit = {}) =
        TcpFixtures.server {
            clientAuth = ClientAuth.Required
            trust = notPinned
            block()
        }

    private suspend fun assertPinMismatch(refusing: Deferred<TlsConnection>) =
        assertIs<VerifyReason.PinMismatch>(
            assertIs<TlsException.Verify>(runCatching { withTimeout(10.seconds) { refusing.await() } }.exceptionOrNull()).reason,
        )

    private fun refusedClient(
        server: TlsConfig,
        code: Int,
    ): Unit =
        runBlocking {
            val (cd, sd) = connect(clientWithIdentity(), server, clientCache = caches.new())
            assertPinMismatch(sd)
            val c = withTimeout(10.seconds) { cd.await() } // the client's TLS 1.3 handshake is over before the server decides
            try {
                c.assertRefusedWith(code)
                assertTrue(c.peerAlerted)
            } finally {
                c.close()
            }
        }

    @Test fun negative_aClientRefusedByItsPinGetsBadCertificate() = refusedClient(pinningServer(), 42)

    @Test fun negative_genericAlertsHideTheReasonOfALateRefusalToo() = refusedClient(pinningServer { expert { genericAlerts = true } }, 40)

    @Test fun negative_aClientRefusedByThePinOfAnSniOverrideGetsBadCertificate() =
        refusedClient(
            TcpFixtures.server {
                sniSelector =
                    {
                        ServerTlsOverride(
                            TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf()),
                            clientAuth = ClientAuth.Required,
                            trust = notPinned,
                        )
                    }
            },
            42,
        )

    /** The client refuses the server: the server's handshake never completes, and says why. */
    private fun refusedServer(
        client: TlsConfig,
        code: Int,
    ): Unit =
        runBlocking {
            val (cd, sd) = connect(client, TcpFixtures.server(), clientCache = caches.new())
            assertPinMismatch(cd)
            assertEquals(code, assertFailsWith<TlsException.AlertReceived> { withTimeout(10.seconds) { sd.await() } }.code)
        }

    /** The pins are judged before the client's Finished: a TLS 1.3 client could send no alert after it. */
    @Test fun negative_aServerRefusedByATls13ClientsPinsGetsBadCertificate() = refusedServer(TcpFixtures.client { trust = notPinned }, 42)

    @Test fun negative_genericAlertsHideTheReasonOfAPinRefusalToo() =
        refusedServer(
            TcpFixtures.client {
                trust = notPinned
                expert { genericAlerts = true }
            },
            40,
        )

    /** The reason names the pins of the path that was judged and the host they are for, whoever compared them. */
    @Test fun negative_aPinRefusalReportsTheChainItJudged(): Unit =
        runBlocking {
            val (cd, sd) = connect(TcpFixtures.client { trust = notPinned }, TcpFixtures.server(), clientCache = caches.new())
            val e = assertFailsWith<TlsException.Verify> { withTimeout(10.seconds) { cd.await() } }
            val r = assertIs<VerifyReason.PinMismatch>(e.reason)
            assertEquals(listOf(Certificate(TestCerts.server).spkiSha256, Fixtures.testCa.spkiSha256), r.chainPins)
            assertEquals("server.test", r.host)
            assertEquals(listOf(Certificate(TestCerts.server)), e.chain)
            sd.closeIfMade()
        }

    /**
     * Pins judged with the certificate are exactly the pins [Verification.pinCheck] judges on the same path, for every
     * certificate of it, both scopes and a set with other keys: never less strict, never more. A refusal is the native
     * verdict's: only that one reaches the server as an alert, a TLS 1.3 client has none to send later.
     */
    @Test fun negative_pinsJudgedInTheHandshakeAreThePinsOfTheValidatedPath(): Unit =
        runBlocking {
            val server =
                TcpFixtures.server {
                    identity =
                        TlsIdentity.fromDer(
                            listOf(TestCerts.serverViaIntermediate, TestCerts.intermediate),
                            TestCerts.serverViaIntermediateKey.copyOf(),
                        )
                }
            val path = listOf(TestCerts.serverViaIntermediate, TestCerts.intermediate, TestCerts.testCa).map(::Certificate)
            val elsewhere = Certificate(TestCerts.proxy).spkiSha256
            val ca = TrustConfig.AnchoredCa(listOf(Fixtures.testCa))
            var accepted = 0
            for (scope in PinScope.entries) {
                for (pins in path.map { setOf(it.spkiSha256, elsewhere) } + listOf(setOf(elsewhere))) {
                    val config = TcpFixtures.client { trust = TrustConfig.Pinned(pins, scope, ca) }
                    val passes = Verification(config).pinCheck(path) is VerifyResult.Accepted
                    val (cd, sd) = connect(config, server, clientCache = caches.new())
                    if (passes) {
                        withTimeout(10.seconds) { cd.await() }.close()
                        withTimeout(10.seconds) { sd.await() }.close()
                        accepted++
                    } else {
                        assertPinMismatch(cd)
                        assertEquals(42, assertFailsWith<TlsException.AlertReceived> { withTimeout(10.seconds) { sd.await() } }.code)
                    }
                }
            }
            assertEquals(4, accepted, "the leaf under both scopes, and the two above it for the chain")
        }

    /** A transport output with no room once [full]: a flush says so in [waiting] and waits for good. */
    @OptIn(InternalAPI::class)
    private class FullOutput(
        private val inner: ByteWriteChannel,
    ) : ByteWriteChannel by inner {
        @Volatile var full = false
        val waiting = CompletableDeferred<Unit>()

        override suspend fun flush() {
            if (full) {
                waiting.complete(Unit)
                awaitCancellation()
            }
            inner.flush()
        }
    }

    /**
     * The client CA is replaced once the handshake completed, and the caller gives up (its own deadline, a stop) while the
     * alert waits for room: no alert left, so the transport fails.
     */
    @Test fun negative_aRefusalWhoseAlertIsCutShortFailsTheTransport(): Unit =
        runBlocking {
            val pair = ChannelPair()
            val out = FullOutput(pair.serverOut)
            val clientCa = TrustConfig.reloadable(TrustConfig.AnchoredCa(listOf(Fixtures.testCa)))
            val server =
                TcpFixtures.server {
                    clientAuth = ClientAuth.Required
                    trust = clientCa
                }
            TlsConnection.handshakeLoopEndedForTest = { c ->
                if (c.transportInForTest === pair.serverIn) {
                    clientCa.reload(otherCa)
                    out.full = true
                }
            }
            try {
                val cd = async(Dispatchers.Default) { TlsConnection.client(pair.clientIn, pair.clientOut, clientWithIdentity()) }
                val sd = async(Dispatchers.Default) { TlsConnection.server(pair.serverIn, out, server) }
                withTimeout(10.seconds) { out.waiting.await() }
                sd.cancelAndJoin()
                assertIs<TlsException.Verify>(resetCause(pair.serverOut))
                withTimeout(10.seconds) { cd.await() }.close()
            } finally {
                TlsConnection.handshakeLoopEndedForTest = null
            }
        }

    /**
     * What the owner of a transport is told to reset it with: a [TlsException], not a cancellation, which a socket's writer
     * takes for its own end and answers with a FIN.
     */
    private fun resetCause(out: ByteWriteChannel): TlsException {
        val cause = assertNotNull(out.closedCause, "the transport ended as if the stream were complete")
        assertTrue(cause !is CancellationException, "the transport's owner got a cancellation: $cause")
        return assertIs(generateSequence(cause) { it.cause }.firstOrNull { it is TlsException }, "$cause")
    }

    /** The transport's owner sees its end, and nothing to reset it for. */
    private fun assertClosedCleanly(
        out: ByteWriteChannel,
        message: String = "",
    ) {
        assertTrue(out.isClosedForWrite, "$message: the transport is still open")
        assertEquals(null, out.closedCause, message)
    }

    /**
     * [out] was closed behind the plaintext records of [alerts] (warnings): what the transport's other end, [reader], gets last,
     * and all it gets when [alone].
     */
    private suspend fun assertClosedBehind(
        vararg alerts: Int,
        out: ByteWriteChannel,
        reader: ByteReadChannel,
        alone: Boolean = false,
    ) {
        assertClosedCleanly(out)
        val records = alerts.flatMap { listOf<Byte>(21, 3, 3, 0, 2, 1, it.toByte()) }
        val read = reader.readBuffer().readByteArray().toList()
        assertEquals(records, if (alone) read else read.takeLast(records.size))
    }

    /**
     * A client gives up once its handshake completed for OpenSSL, before [TlsConnection.client] returned: the server's is
     * complete too, and it reads no clean end. [giveUp] gets the job the client runs in and the connection's own parent.
     */
    private fun abandonedClient(
        config: TlsConfig = TcpFixtures.client(),
        giveUp: suspend (caller: Job, context: Job) -> Unit,
    ): Unit =
        runBlocking {
            val pair = ChannelPair()
            val context = Job()
            val done = CompletableDeferred<Unit>()
            val serverDone = CompletableDeferred<Unit>()
            TlsConnection.handshakeCompletedForTest = { c ->
                if (c.transportInForTest === pair.clientIn) {
                    serverDone.await() // it has read the client's Finished
                    giveUp(currentCoroutineContext().job, context)
                }
            }
            try {
                refusing.launch {
                    runCatching { TlsConnection.client(pair.clientIn, pair.clientOut, config, context, caches.new()).close() }
                    done.complete(Unit)
                }
                val s = withTimeout(10.seconds) { TlsConnection.server(pair.serverIn, pair.serverOut, TcpFixtures.server()) }
                try {
                    serverDone.complete(Unit)
                    withTimeout(10.seconds) { done.await() }
                    resetCause(pair.clientOut)
                    val e = assertFails { withTimeout(10.seconds) { s.input.awaitContent() } }
                    assertIs<TlsException.Protocol>(generateSequence(e) { it.cause }.firstOrNull { it is TlsException }, "$e")
                } finally {
                    s.close()
                }
            } finally {
                TlsConnection.handshakeCompletedForTest = null
                context.cancel()
            }
        }

    @Test fun negative_aCallerCancelledAfterTheHandshakeFailsTheTransport() =
        abandonedClient { caller, _ ->
            caller.cancel()
            awaitCancellation()
        }

    @Test fun negative_aContextCancelledAfterTheHandshakeFailsTheTransport() = abandonedClient { _, context -> context.cancel() }

    @Test fun negative_aStoreThatFailsAfterTheHandshakeFailsTheTransport() =
        abandonedClient(
            TcpFixtures.client {
                trust =
                    TrustConfig.Tofu(
                        object : TofuStore {
                            override suspend fun get(name: String): SpkiSha256? = null

                            override suspend fun put(
                                name: String,
                                pin: SpkiSha256,
                            ): Unit = throw IllegalStateException("store unavailable")
                        },
                    )
            },
        ) { _, _ -> }

    /** One whole TLS record of [from], put into [to] ([ByteWriteChannel.flush]ed): a peer's next message, and no more of what it sent. */
    private suspend fun passOneRecord(
        from: ByteReadChannel,
        to: ByteWriteChannel,
    ) {
        val header = from.readExactly(5)
        val body = from.readExactly(((header[3].toInt() and 0xff) shl 8) or (header[4].toInt() and 0xff))
        to.writeFully(header)
        to.writeFully(body)
        to.flush()
    }

    /**
     * A TLS 1.3 server gives up between its Finished and the client's: the client's handshake is complete, so it could take the
     * end of the transport for the end of a stream. RFC 9846 section 6.1: "Each party MUST send a "close_notify" alert before
     * closing its write side of the connection, unless it has already sent some error alert"; the server can send neither
     * there, so its transport fails. The server runs on a clock of its own, which [giveUp] may move.
     */
    @OptIn(ExperimentalCoroutinesApi::class)
    private fun abandonedServer(
        config: TlsConfig = TcpFixtures.server(),
        giveUp: (call: Job, context: Job, clock: TestCoroutineScheduler) -> Unit,
    ): Throwable? =
        runBlocking {
            val pair = ChannelPair()
            val held = ByteChannel(autoFlush = true)
            val context = Job()
            val clock = TestCoroutineScheduler()

            suspend fun runServerUntil(done: Job) =
                withTimeout(30.seconds) {
                    while (!done.isCompleted) {
                        clock.runCurrent()
                        yield()
                    }
                }
            val server =
                refusing.async(StandardTestDispatcher(clock)) { TlsConnection.server(held, pair.serverOut, config, context) }
            val client =
                refusing.async { TlsConnection.client(pair.clientIn, pair.clientOut, TcpFixtures.client(), Job(), caches.new()) }
            try {
                withTimeout(10.seconds) { passOneRecord(pair.serverIn, held) } // the ClientHello; the client's Finished stays here
                runServerUntil(client)
                val c = client.await() // it has the server's Finished
                try {
                    giveUp(server, context, clock)
                    runServerUntil(server)
                    resetCause(pair.serverOut)
                    val e = assertFails { withTimeout(10.seconds) { c.input.awaitContent() } }
                    assertIs<TlsException.Protocol>(generateSequence(e) { it.cause }.firstOrNull { it is TlsException }, "$e")
                    runCatching { server.await() }.exceptionOrNull()
                } finally {
                    c.close()
                }
            } finally {
                context.cancel()
            }
        }

    @Test fun negative_aServerCancelledBeforeTheClientsFinishedFailsTheTransport() {
        val e = abandonedServer { call, _, _ -> call.cancel() }
        assertIs<CancellationException>(e, "the caller's own cancellation stays one")
    }

    @Test fun negative_aServersContextCancelledBeforeTheClientsFinishedFailsTheTransport() {
        val e = abandonedServer { _, context, _ -> context.cancel() }
        assertIs<TlsException.Protocol>(e, "the call was not cancelled itself")
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun negative_aServersDeadlineBeforeTheClientsFinishedFailsTheTransport() {
        val e = abandonedServer(TcpFixtures.server { handshakeTimeout = 60.seconds }) { _, _, clock -> clock.advanceTimeBy(61.seconds) }
        assertTrue(assertIs<TlsException.Protocol>(e).isHandshakeTimeout)
    }

    /**
     * A side cancelled earlier, while it waits for the other's first flight or in the application's own code, still writes in
     * plaintext: whichever side it is, it says that it cancels and closes its transport behind that.
     */
    @Test fun negative_aSideCancelledDuringTheHandshakeCancelsInOrder(): Unit =
        runBlocking {
            val pair = ChannelPair()
            val client = refusing.async { TlsConnection.client(pair.clientIn, pair.clientOut, TcpFixtures.client()) }
            val asked = CompletableDeferred<Unit>()
            val waiting =
                TcpFixtures.server {
                    sniSelector = {
                        asked.complete(Unit)
                        awaitCancellation()
                    }
                }
            val server = refusing.async { TlsConnection.server(pair.serverIn, pair.serverOut, waiting) }
            withTimeout(10.seconds) { asked.await() } // the client has sent its hello and waits for the answer
            client.cancelAndJoin()
            assertClosedBehind(USER_CANCELED, CLOSE_NOTIFY, out = pair.clientOut, reader = pair.serverIn)
            server.cancelAndJoin()
            assertClosedBehind(USER_CANCELED, CLOSE_NOTIFY, out = pair.serverOut, reader = pair.clientIn, alone = true)
        }

    /**
     * A server that waits for the ClientHello, [received] bytes of which came, and is ended by [end], in virtual time: it says
     * that it cancels and closes its transport at once, and nothing of the call stays on its context's job. RFC 9846 section
     * 6.1 asks for the close_notify of "each party" before it closes its write side, one that has said nothing yet included.
     * Returns what the call threw.
     */
    private fun endedBeforeTheClientHello(
        received: Int = 0,
        end: suspend TestScope.(call: Job, context: Job) -> Unit,
    ): Throwable? {
        var thrown: Throwable? = null
        runTest {
            val pair = ChannelPair()
            val context = Job()
            val config = TcpFixtures.server { handshakeTimeout = 60.seconds }
            val call =
                launch {
                    thrown = runCatching { TlsConnection.server(pair.serverIn, pair.serverOut, config, context) }.exceptionOrNull()
                }
            if (received > 0) {
                pair.clientOut.writeFully(byteArrayOf(22, 3, 1, 2, 0), 0, received) // of a handshake record's header
                pair.clientOut.flush()
            }
            testScheduler.runCurrent()
            assertTrue(!pair.serverOut.isClosedForWrite && call.isActive, "it waits for the ClientHello")
            end(call, context)
            testScheduler.runCurrent()
            assertTrue(call.isCompleted, "the call goes on")
            assertClosedBehind(USER_CANCELED, CLOSE_NOTIFY, out = pair.serverOut, reader = pair.clientIn, alone = true)
            assertEquals(0, context.children.count(), "left on the context's job")
        }
        return thrown
    }

    @Test fun negative_aServersDeadlineBeforeTheClientHelloClosesTheTransport() {
        val e = endedBeforeTheClientHello { _, _ -> testScheduler.advanceTimeBy(60.seconds) }
        assertTrue(assertIs<TlsException.Protocol>(e).isHandshakeTimeout)
    }

    @Test fun negative_aServerCancelledBeforeTheClientHelloClosesTheTransport() {
        assertIs<CancellationException>(endedBeforeTheClientHello { call, _ -> call.cancel() }, "the caller's own cancellation stays one")
    }

    @Test fun negative_aServersContextCancelledBeforeTheClientHelloClosesTheTransport() {
        assertIs<TlsException.Protocol>(endedBeforeTheClientHello { _, context -> context.cancel() })
    }

    /** The session exists from the ClientHello's first byte on; what this side writes is still plaintext. */
    @Test fun negative_aServerEndedAfterTheFirstByteOfTheClientHelloCancelsInOrder() {
        assertIs<CancellationException>(endedBeforeTheClientHello(received = 1) { call, _ -> call.cancel() })
        assertIs<TlsException.Protocol>(endedBeforeTheClientHello(received = 1) { _, context -> context.cancel() })
    }

    /** A peer that connects and leaves (a probe of the port): its end is answered with close_notify alone. */
    @Test fun negative_aPeerThatLeavesBeforeItsClientHelloFailsTheCallAndClosesTheTransport(): Unit =
        runBlocking {
            val pair = ChannelPair()
            pair.clientOut.flushAndClose()
            assertFailsWith<TlsException.Protocol> {
                withTimeout(10.seconds) { TlsConnection.server(pair.serverIn, pair.serverOut, TcpFixtures.server()) }
            }
            assertClosedBehind(CLOSE_NOTIFY, out = pair.serverOut, reader = pair.clientIn, alone = true)
        }

    /** The context's job ends the wait as it is cancelled, though it completes only after the children it still waits for. */
    @Test fun negative_aServersContextCancelledUnderItsOtherWorkClosesTheTransportAtOnce() {
        val release = CompletableDeferred<Unit>()
        val e =
            endedBeforeTheClientHello { call, context ->
                val scope = CoroutineScope(context + StandardTestDispatcher(testScheduler))
                val other = scope.launch(start = CoroutineStart.UNDISPATCHED) { withContext(NonCancellable) { release.await() } }
                context.cancel()
                testScheduler.runCurrent()
                assertTrue(!context.isCompleted, "it waits for its other child")
                assertTrue(call.isCompleted, "the call does not")
                release.complete(Unit)
                other.join()
            }
        assertIs<TlsException.Protocol>(e)
    }

    /** A context that ended before the call began, without a ClientHello and with the start of one. */
    @Test fun negative_aServerOnAnEndedContextClosesTheTransport(): Unit =
        runBlocking {
            for (received in 0..1) {
                val pair = ChannelPair()
                pair.clientOut.writeFully(ByteArray(received) { 22 })
                pair.clientOut.flush()
                val ended = Job().apply { cancel() }
                assertFailsWith<TlsException.Protocol> {
                    withTimeout(10.seconds) { TlsConnection.server(pair.serverIn, pair.serverOut, TcpFixtures.server(), ended) }
                }
                assertClosedBehind(USER_CANCELED, CLOSE_NOTIFY, out = pair.serverOut, reader = pair.clientIn, alone = true)
            }
        }

    /** The context's end reaches a client that waits for the server's flight, and a server in its application's own code. */
    @Test fun negative_aContextCancelledWhileTheHandshakeWaitsCancelsInOrder(): Unit =
        runBlocking {
            val pair = ChannelPair()
            val (clientContext, serverContext) = Job() to Job()
            val asked = CompletableDeferred<Unit>()
            val waiting =
                TcpFixtures.server {
                    sniSelector = {
                        asked.complete(Unit)
                        awaitCancellation()
                    }
                }
            val client =
                refusing.async { TlsConnection.client(pair.clientIn, pair.clientOut, TcpFixtures.client(), clientContext, caches.new()) }
            val server = refusing.async { TlsConnection.server(pair.serverIn, pair.serverOut, waiting, serverContext) }
            withTimeout(10.seconds) { asked.await() }
            clientContext.cancel()
            assertFailsWith<TlsException.Protocol> { withTimeout(5.seconds) { client.await() } }
            assertClosedBehind(USER_CANCELED, CLOSE_NOTIFY, out = pair.clientOut, reader = pair.serverIn)
            serverContext.cancel()
            assertFailsWith<TlsException.Protocol> { withTimeout(5.seconds) { server.await() } }
            assertClosedBehind(USER_CANCELED, CLOSE_NOTIFY, out = pair.serverOut, reader = pair.clientIn, alone = true)
        }

    /** A session that cannot be built (no reference identifier) leaves no transport behind that nobody ends. */
    @Test fun negative_aSessionThatCannotBeBuiltClosesTheTransportBehindItsAlert(): Unit =
        runBlocking {
            val pair = ChannelPair()
            assertFailsWith<TlsException.Config> {
                TlsConnection.client(pair.clientIn, pair.clientOut, TcpFixtures.client { serverName = null })
            }
            assertClosedCleanly(pair.clientOut)
            val read = pair.serverIn.readBuffer().readByteArray()
            assertEquals(listOf<Byte>(21, 3, 3, 0, 2, 2, 80), read.toList(), "internal_error")
        }

    /** A handshake that ended with an alert, sent or received, ends the transport cleanly: a reset could erase the alert. */
    @Test fun negative_aHandshakeEndedByAnAlertClosesBothTransportsCleanly(): Unit =
        runBlocking {
            val untrusting = TcpFixtures.client { trust = TrustConfig.AnchoredCa(listOf(Certificate(RevocationCerts.rvRoot))) }
            val noProtocol = TcpFixtures.client { alpn = listOf("other") }
            for ((config, refusedBy) in listOf(untrusting to "the client", noProtocol to "the server")) {
                val pair = ChannelPair()
                val (cd, sd) = connect(config, TcpFixtures.server(), pair, caches.new())
                val (sender, receiver) = if (refusedBy == "the client") cd to sd else sd to cd
                assertFails(refusedBy) { withTimeout(10.seconds) { sender.await() } }
                assertFailsWith<TlsException.AlertReceived>(refusedBy) { withTimeout(10.seconds) { receiver.await() } }
                for (out in listOf(pair.clientOut, pair.serverOut)) assertClosedCleanly(out, refusedBy)
            }
        }

    /** A session of a raw ksl peer of [version] alone (a TlsConfig cannot cap itself at TLS 1.2); [block] gets it. */
    private suspend fun rawPeer(
        role: Int,
        version: Int = KslConst.TLS1_2,
        block: suspend (Long) -> Unit,
    ) {
        val ctx = Ksl.ctxNew(role)
        try {
            if (role == KslConst.CLIENT) {
                Ksl.ctxSetAlpn(ctx, byteArrayOf(2, 'x'.code.toByte(), '1'.code.toByte()))
                Ksl.ctxSetIdentity(ctx, listOf(TestCerts.client), TestCerts.clientKey.copyOf())
            } else {
                Ksl.ctxSetIdentity(ctx, listOf(TestCerts.server), TestCerts.serverKey.copyOf())
            }
            Ksl.ctxSetOption(ctx, KslConst.OPT_MIN_VERSION, version)
            Ksl.ctxSetOption(ctx, KslConst.OPT_MAX_VERSION, version)
            Ksl.ctxSetOption(ctx, KslConst.OPT_VERIFY_MODE, KslConst.VERIFY_NONE)
            Ksl.ctxFreeze(ctx)
            val ssl = Ksl.sslNew(ctx, KslConst.MODE_TCP)
            try {
                block(ssl)
            } finally {
                Ksl.sslFree(ssl)
            }
        } finally {
            Ksl.ctxFree(ctx)
        }
    }

    /**
     * Handshakes ([established] completes with it) and reads on until the peer ends: the alert it failed the session with,
     * null when the transport just ended. [onFirstFlight] runs once the peer's first bytes are here, before any answer to them.
     */
    private suspend fun readToTheEnd(
        ssl: Long,
        input: ByteReadChannel,
        output: ByteWriteChannel,
        established: CompletableDeferred<Unit> = CompletableDeferred(),
        onFirstFlight: () -> Unit = {},
    ): Int? {
        val buf = ByteArray(16 * 1024)
        var done = false
        var heard = false
        while (true) {
            try {
                if (!done) done = Ksl.drive(ssl) == KslConst.OK
                if (done) established.complete(Unit)
                while (done) {
                    val r = Ksl.tcpRead(ssl, buf, 0, buf.size)
                    check(r != -KslConst.EOF) { "a clean end" }
                    if (r <= 0) break
                }
            } catch (e: KslException.Internal) {
                return e.alert
            }
            while (true) {
                val n = Ksl.tcpDrain(ssl, buf, 0, buf.size)
                if (n <= 0) break
                output.writeFully(buf, 0, n)
            }
            output.flush()
            val n = runCatching { input.readAvailable(buf, 0, buf.size) }.getOrDefault(-1) // a failed transport ends it too
            if (n < 0) return null
            if (!heard) onFirstFlight()
            heard = true
            var off = 0
            while (off < n) off += Ksl.tcpFeed(ssl, buf, off, n - off)
        }
    }

    /** A TLS 1.2 client judges its pins with the certificate too, long before the server's handshake is over. */
    @Test fun negative_aServerRefusedByATls12ClientGetsBadCertificate(): Unit =
        runBlocking {
            rawPeer(KslConst.SERVER) { ssl ->
                val pair = ChannelPair()
                val client =
                    refusing.async {
                        val config =
                            TcpFixtures.client {
                                alpn = emptyList()
                                versions = TlsVersions.Tls12And13
                                trust = notPinned
                            }
                        TlsConnection.client(pair.clientIn, pair.clientOut, config)
                    }
                val established = CompletableDeferred<Unit>()
                assertEquals(0x100 or 42, withTimeout(10.seconds) { readToTheEnd(ssl, pair.serverIn, pair.serverOut, established) })
                assertFalse(established.isCompleted, "the server's handshake never completed")
                assertPinMismatch(client)
            }
        }

    /**
     * A TLS 1.2 client presents a certificate to [server], which refuses it: what the client read, whether its handshake had
     * completed by then, and the refusal. [onServerFlight] runs between the server's ClientHello and the client's certificate.
     */
    private fun refusedByATls12Server(
        server: TlsConfig,
        onServerFlight: () -> Unit = {},
        onServerDone: suspend (clientDone: Job) -> Unit = {},
    ): Triple<Int?, Boolean, TlsException.Verify> =
        runBlocking {
            var end: Int? = null
            var refusal: TlsException.Verify? = null
            val established = CompletableDeferred<Unit>()
            rawPeer(KslConst.CLIENT) { ssl ->
                val pair = ChannelPair()
                TlsConnection.handshakeLoopEndedForTest = { c -> if (c.transportInForTest === pair.serverIn) onServerDone(established) }
                val refused = refusing.async { TlsConnection.server(pair.serverIn, pair.serverOut, server) }
                end = withTimeout(10.seconds) { readToTheEnd(ssl, pair.clientIn, pair.clientOut, established, onServerFlight) }
                refusal = assertIs<TlsException.Verify>(runCatching { withTimeout(10.seconds) { refused.await() } }.exceptionOrNull())
                if (end == null) assertIs<TlsException.Verify>(resetCause(pair.serverOut)) else assertClosedCleanly(pair.serverOut)
            }
            Triple(end, established.isCompleted, refusal!!)
        }

    private fun tls12Server(trust: TrustConfig) =
        TcpFixtures.server {
            versions = TlsVersions.Tls12And13
            clientAuth = ClientAuth.Required
            this.trust = trust
        }

    /** A TLS 1.2 server has no message to send an alert with after its Finished: its pins are judged before it. */
    @Test fun negative_aClientRefusedByATls12ServersPinsGetsBadCertificate() {
        val (end, established, e) = refusedByATls12Server(tls12Server(notPinned))
        assertEquals(0x100 or 42, end)
        assertFalse(established, "the client's handshake never completed")
        assertIs<VerifyReason.PinMismatch>(e.reason)
    }

    /** The pins are those of the context the handshake runs under, an SNI override's here. */
    @Test fun negative_aClientRefusedByATls12OverridesPinsGetsBadCertificate() {
        val server =
            TcpFixtures.server {
                versions = TlsVersions.Tls12And13
                sniSelector =
                    {
                        ServerTlsOverride(
                            TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf()),
                            clientAuth = ClientAuth.Required,
                            trust = notPinned,
                        )
                    }
            }
        val (end, established, e) = refusedByATls12Server(server)
        assertEquals(0x100 or 42, end)
        assertFalse(established)
        assertIs<VerifyReason.PinMismatch>(e.reason)
    }

    /** The client CA is replaced between the ClientHello and the client's certificate: judged with the certificate too. */
    @Test fun negative_aClientOfACaReplacedBeforeItsCertificateGetsUnknownCa() {
        val clientCa = TrustConfig.reloadable(TrustConfig.AnchoredCa(listOf(Fixtures.testCa)))
        val (end, established, e) = refusedByATls12Server(tls12Server(clientCa), onServerFlight = { clientCa.reload(otherCa) })
        assertEquals(0x100 or 48, end)
        assertFalse(established)
        assertIs<VerifyReason.UnknownIssuer>(e.reason)
    }

    /**
     * A client of [version] whose second flight reaches a server that trusts [clientCa] in two parts: [cut] picks the length of
     * the first among the ends of the flight's records. The server runs on a clock of its own, so it has driven what came and
     * waits for more when [beforeFirst] and [beforeRest] run.
     */
    @OptIn(ExperimentalCoroutinesApi::class)
    private fun serverOfAFlightInTwo(
        version: Int,
        clientCa: TrustConfig,
        cut: (recordEnds: List<Int>) -> Int,
        beforeFirst: () -> Unit,
        beforeRest: () -> Unit,
        block: (Result<TlsConnection>) -> Unit,
    ): Unit =
        runBlocking {
            rawPeer(KslConst.CLIENT, version) { ssl ->
                val pair = ChannelPair()
                val clock = TestCoroutineScheduler()
                val server =
                    refusing.async(StandardTestDispatcher(clock)) {
                        TlsConnection.server(pair.serverIn, pair.serverOut, tls12Server(clientCa))
                    }
                val buf = ByteArray(32 * 1024)

                suspend fun send(bytes: ByteArray) {
                    pair.clientOut.writeFully(bytes)
                    pair.clientOut.flush()
                    clock.runCurrent()
                }

                fun written(): ByteArray {
                    Ksl.drive(ssl)
                    return buf.copyOf(Ksl.tcpDrain(ssl, buf, 0, buf.size).coerceAtLeast(0))
                }
                send(written())
                var flight = ByteArray(0)
                while (flight.isEmpty()) {
                    val n = withTimeout(10.seconds) { pair.clientIn.readAvailable(buf, 0, buf.size) }
                    var off = 0
                    while (off < n) off += Ksl.tcpFeed(ssl, buf, off, n - off)
                    flight = written()
                }
                val ends = ArrayList<Int>()
                while ((ends.lastOrNull() ?: 0) < flight.size) {
                    val at = ends.lastOrNull() ?: 0
                    ends += at + 5 + (flight[at + 3].toInt() and 0xff shl 8) + (flight[at + 4].toInt() and 0xff)
                }
                val first = cut(ends)
                beforeFirst()
                send(flight.copyOf(first))
                assertFalse(server.isCompleted, "the server waits for the rest")
                beforeRest()
                send(flight.copyOfRange(first, flight.size))
                withTimeout(10.seconds) {
                    while (!server.isCompleted) {
                        clock.runCurrent()
                        yield()
                    }
                }
                val made = runCatching { server.await() }
                try {
                    block(made)
                } finally {
                    made.getOrNull()?.close()
                    clock.runCurrent()
                }
            }
        }

    /** The bundles a server's handshakes were given while they ran, and how often a chain was verified again after one. */
    private fun followed(block: (made: List<KslContext>, rechecks: () -> Int) -> Unit) {
        val made = ArrayList<KslContext>()
        var rechecks = 0
        ClientCaFollower.followedForTest = { made += it }
        KslContext.recheckedForTest = { rechecks++ }
        try {
            block(made) { rechecks }
        } finally {
            ClientCaFollower.followedForTest = null
            KslContext.recheckedForTest = null
        }
    }

    /**
     * Replaced twice, the certificate is held to the last bundle, whatever the one between would have said: the server had
     * taken that one when the first byte of the client's flight came, and gives it up when the first bundle is back.
     */
    @Test fun aClientCaReplacedAndPutBackBeforeTheCertificateLetsItIn() {
        for (version in listOf(KslConst.TLS1_2, KslConst.TLS1_3)) {
            followed { made, rechecks ->
                val first = TrustConfig.AnchoredCa(listOf(Fixtures.testCa))
                val clientCa = TrustConfig.reloadable(first)
                serverOfAFlightInTwo(
                    version,
                    clientCa,
                    cut = { 1 },
                    beforeFirst = { clientCa.reload(otherCa) },
                    beforeRest = {
                        assertEquals(1, made.size, "the session has the bundle between")
                        assertTrue(sameBundle(otherCa, made[0].trustSnapshot))
                        assertFalse(made[0].isFreed)
                        clientCa.reload(first)
                    },
                ) { server ->
                    assertEquals(Certificate(TestCerts.client), server.getOrThrow().peerCertificates[0])
                    assertEquals(1, made.size, "the first bundle needs no context of its own")
                    assertTrue(made[0].isFreed, "and the one between is gone")
                    assertEquals(0, rechecks(), "judged under the current bundle: nothing to verify again")
                }
            }
        }
    }

    /**
     * Replaced between the client's certificate, already judged, and its Finished: the session is not given the new bundle,
     * which would judge nothing any more, and the check at the end of the handshake applies it.
     */
    @Test fun negative_aCaReplacedBetweenTheCertificateAndTheFinishedRefusesTheClient() {
        for ((version, records) in listOf(KslConst.TLS1_2 to 5, KslConst.TLS1_3 to 3)) {
            followed { made, rechecks ->
                val clientCa = TrustConfig.reloadable(TrustConfig.AnchoredCa(listOf(Fixtures.testCa)))
                serverOfAFlightInTwo(
                    version,
                    clientCa,
                    cut = { ends ->
                        // TLS 1.2: Certificate, ClientKeyExchange, CertificateVerify, ChangeCipherSpec, Finished;
                        // TLS 1.3: Certificate, CertificateVerify, Finished
                        assertEquals(records, ends.size, "one message per record, the certificate's first")
                        ends[0]
                    },
                    beforeFirst = {},
                    beforeRest = { clientCa.reload(otherCa) },
                ) { server ->
                    val e = assertIs<TlsException.Verify>(server.exceptionOrNull())
                    assertIs<VerifyReason.UnknownIssuer>(e.reason)
                    assertEquals(0, made.size, "no context for a bundle that comes after the certificate")
                    assertEquals(1, rechecks())
                }
            }
        }
    }

    /**
     * Replaced once a TLS 1.2 server's handshake completed, before the connection was handed out: the client is refused
     * still, and as OpenSSL has no alert to send there the transport fails.
     */
    @Test fun negative_aClientRefusedAfterATls12ServersHandshakeReadsNoCleanEnd() {
        val clientCa = TrustConfig.reloadable(TrustConfig.AnchoredCa(listOf(Fixtures.testCa)))
        val (end, established, e) =
            refusedByATls12Server(tls12Server(clientCa)) { clientDone ->
                clientDone.join() // a transport that failed under the client's handshake would end it anyway
                clientCa.reload(otherCa)
            }
        assertEquals(null, end, "no alert")
        assertTrue(established, "the client had finished its handshake")
        assertIs<VerifyReason.UnknownIssuer>(e.reason)
    }

    private companion object {
        const val CLOSE_NOTIFY = 0
        const val USER_CANCELED = 90
    }
}
