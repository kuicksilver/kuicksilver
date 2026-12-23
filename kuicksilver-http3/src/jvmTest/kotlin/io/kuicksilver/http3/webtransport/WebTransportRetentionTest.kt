// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.http3.webtransport

import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.runtime.h3Test
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import java.lang.ref.WeakReference
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** A closed WebTransport session is unreachable while its connection lives on (a peer cycling sessions grows nothing). */
class WebTransportRetentionTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * Opens and closes one session on [p], with a stream each way that carried a byte when [streams]; weak references to
     * both sides' sessions once both slots are free again.
     */
    private suspend fun CoroutineScope.openAndClose(
        p: H3Pair,
        streams: Boolean = false,
    ): List<WeakReference<Any>> {
        val (client, server) = sessions(p)
        if (streams) {
            for ((from, to) in listOf(client to server, server to client)) {
                val out = from.openUni()
                out.output.writeFully(byteArrayOf(1))
                out.output.flushAndClose()
                assertContentEquals(
                    byteArrayOf(1),
                    withTimeout(5.seconds) { to.acceptUni() }.input.readAllBytes(),
                )
            }
        }
        val refs = listOf<WeakReference<Any>>(WeakReference(client), WeakReference(server))
        client.close(1, "done")
        withTimeout(5.seconds) {
            client.closed.await()
            server.closed.await()
            p.client.session.wtIdle
                .first { it }
            p.server.session.wtIdle
                .first { it }
        }
        return refs
    }

    @Test fun aClosedSessionIsNotHeldByItsConnection() = notHeld(streams = false)

    /** The same for sessions with flow control that opened streams and wrote on them, so took turns with the others. */
    @Test fun aClosedSessionThatOpenedAndWroteStreamsIsNotHeldByItsConnection() = notHeld(streams = true)

    /** A connection's turns (draft-ietf-webtrans-http3-17 section 8) hold nothing of a session once it had its turn. */
    @Test fun aSessionThatHadItsTurnsIsNotHeldByTheQueue() =
        runBlocking {
            val q = WtFairQueue(16_384)

            suspend fun turns(): List<WeakReference<Any>> =
                List(100) {
                    val key = Any()
                    repeat(3) { q.inTurn(key, 3, 1) {} }
                    WeakReference(key)
                }
            val refs = turns()
            collect(refs)
            assertEquals(0, refs.count { it.get() != null }, "keys still reachable")
            assertTrue(q.idleForTest)
        }

    private suspend fun collect(refs: List<WeakReference<Any>>) {
        // the coroutines that ended the sessions may still be returning on the connection's threads: collected
        // within a bound, never by a closed session's connection
        withTimeoutOrNull(5.seconds) {
            while (refs.any { it.get() != null }) {
                System.gc()
                delay(10)
            }
        }
    }

    private fun notHeld(streams: Boolean) =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val refs = openAndClose(p, streams) // no frame of this test keeps them
                collect(refs)
                for ((i, r) in refs.withIndex()) {
                    assertNull(
                        r.get(),
                        "the ${if (i == 0) "client's" else "server's"} closed session is still reachable while its connection is open",
                    )
                }
            }
        }
}
