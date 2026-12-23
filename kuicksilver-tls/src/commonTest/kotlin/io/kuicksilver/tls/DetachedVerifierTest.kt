// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * A platform verifier blocks its thread while it fetches an issuer or a revocation status (Windows CryptoAPI, a JDK trust
 * manager with revocation checking on). Its caller only waits for it: the handshake's deadline and a cancellation end the
 * wait at once, and the verdict that comes later goes nowhere. Skipped on Linux Native, where `Platform` is OpenSSL.
 */
class DetachedVerifierTest {
    private val entered = CompletableDeferred<Unit>()
    private val gate = CompletableDeferred<Unit>()
    private val left = CompletableDeferred<Unit>()

    @BeforeTest fun load() {
        KslLoader.ensureLoaded()
        // the thread is held, as by a system call: a cancellation does not reach the gate's wait
        platformForTest = { chain, _, _, _ ->
            entered.complete(Unit)
            runBlocking { gate.await() }
            left.complete(Unit)
            PlatformVerdict(VerifyResult.Accepted(chain), chain)
        }
    }

    @AfterTest fun release() {
        gate.complete(Unit)
        platformForTest = null
    }

    private val chain = listOf(Certificate(TestCerts.server))
    private val host = HostName.normalize("server.test")
    private val platform = TcpFixtures.client { trust = TrustConfig.Platform }

    @Test fun negative_aCancelledCallerDoesNotWaitForTheVerifier() {
        if (platformTrustViaOpenSsl) return
        runBlocking {
            val caller = launch(Dispatchers.Default) { Verification(platform).verify(chain, host) }
            withTimeout(10.seconds) { entered.await() }
            val ended = withTimeoutOrNull(10.seconds) { caller.cancelAndJoin() }
            val stillHeld = !left.isCompleted
            gate.complete(Unit)
            assertNotNull(ended, "the cancelled caller waited for the verifier")
            assertTrue(stillHeld, "the verifier was still blocked")
            withTimeout(10.seconds) { left.await() } // it ends on its thread, its verdict dropped
        }
    }

    @Test fun negative_theHandshakeDeadlineDoesNotWaitForTheVerifier() {
        if (platformTrustViaOpenSsl) return
        runBlocking {
            val client =
                TcpFixtures.client {
                    trust = TrustConfig.Platform
                    handshakeTimeout = 3.seconds // time enough to reach the verifier on a loaded machine
                }
            val cache = SessionCache()
            val (cd, sd) = connect(client, TcpFixtures.server(), clientCache = cache)
            withTimeout(10.seconds) { entered.await() }
            val outcome = withTimeoutOrNull(10.seconds) { runCatching { cd.await() } }
            gate.complete(Unit)
            assertNotNull(outcome, "the handshake outlived its deadline")
            val e = assertFailsWith<TlsException.Protocol> { outcome.getOrThrow() }
            assertTrue(e.isHandshakeTimeout, "$e")
            sd.closeIfMade()
            cache.close()
        }
    }

    @Test fun aVerdictInTimeIsTheVerdict() {
        if (platformTrustViaOpenSsl) return
        gate.complete(Unit)
        val r = runBlocking { Verification(platform).verify(chain, host) }
        assertEquals(chain, (r as VerifyResult.Accepted).validatedChain)
    }

    /** Callers that gave up while they waited for a thread leave no work behind the call that hangs. */
    @Test fun negative_aCallCancelledBeforeItsThreadNeverRuns(): Unit =
        runBlocking {
            val one = Dispatchers.Default.limitedParallelism(1)
            val held =
                launch(start = CoroutineStart.UNDISPATCHED) {
                    detached(one) {
                        entered.complete(Unit)
                        runBlocking { gate.await() }
                    }
                }
            var ran = false
            try {
                withTimeout(10.seconds) { entered.await() }
                val queued = launch(start = CoroutineStart.UNDISPATCHED) { detached(one) { ran = true } }
                withTimeout(10.seconds) { queued.cancelAndJoin() }
            } finally {
                gate.complete(Unit) // also when a wait above failed: runBlocking waits for the held call before it reports that
            }
            withTimeout(10.seconds) { held.join() }
            assertEquals(1, detached(one) { 1 }) // behind the cancelled one on the same thread
            assertFalse(ran)
        }

    @Test fun aFailureIsTheCallers(): Unit =
        runBlocking {
            assertFailsWith<NotImplementedError> { detached { throw NotImplementedError("not yet") } }
            // its own cancellation is not this caller's
            assertFailsWith<CancellationException> { detached { throw CancellationException("its own") } }
            assertTrue(isActive)
        }

    /** The caller's context goes with the call: what an application's trust manager reads from it stays readable. */
    @Test fun theCallersContextElementsAreKept(): Unit =
        runBlocking {
            val name = withContext(CoroutineName("caller")) { detached { currentCoroutineContext()[CoroutineName] } }
            assertEquals("caller", name?.name)
        }
}
