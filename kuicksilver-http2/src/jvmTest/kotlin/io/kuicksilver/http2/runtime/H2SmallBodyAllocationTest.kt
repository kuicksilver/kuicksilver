// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readAvailable
import io.kuicksilver.http2.Http2Settings
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.lang.management.ManagementFactory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration

/** What an exchange with a few bytes each way allocates, both sides on one thread. */
class H2SmallBodyAllocationTest {
    /** A stream's sender takes what its body needs: it had a 16 KiB buffer of its own, on either side, for any body. */
    @Test fun aSmallExchangeAllocatesNoFullPiece() =
        runBlocking {
            val scope = CoroutineScope(coroutineContext + Job())
            val w = MemoryWire()
            val server = H2ServerConnection.start(w.toServer, w.toClient, Http2Settings.Default, scope, { w.close() })
            val client = H2ClientConnection.start(w.toClient, w.toServer, Http2Settings.Default, scope, Duration.INFINITE, { w.close() })
            client.rt.prefaceReceived.await()
            scope.launch {
                for (r in server.requests) {
                    r.respond(200)
                    r.sendBody(ByteReadChannel("hello".encodeToByteArray()), stallMillis = null) { error("stall") }
                    r.awaitClientEnd()
                    r.release()
                }
            }
            val buf = ByteArray(100)

            suspend fun exchange() {
                assertTrue(client.tryReserve())
                val s = client.open("POST", "https", "example.com", "/", emptyList(), endStream = false)
                s.sendBody(ByteReadChannel("hi".encodeToByteArray()), stallMillis = null) { error("stall") }
                s.response()
                assertEquals(5, s.body.readAvailable(buf, 0, buf.size))
                assertEquals(-1, s.body.readAvailable(buf, 0, buf.size))
                s.release()
            }
            val mx = ManagementFactory.getThreadMXBean() as com.sun.management.ThreadMXBean
            val bytes =
                (0..BATCHES).minOf {
                    val before = mx.currentThreadAllocatedBytes
                    repeat(ROUNDS) { exchange() }
                    (mx.currentThreadAllocatedBytes - before) / ROUNDS
                }
            scope.cancel()
            println("an exchange of 2 and 5 bytes: $bytes bytes allocated")
            assertTrue(bytes < MOST, "$bytes bytes allocated for an exchange of 2 and 5 bytes")
        }

    private companion object {
        const val ROUNDS = 1_000
        const val BATCHES = 5

        /** Room for the exchange's objects; the two buffers alone took 32 KiB. */
        const val MOST = 32L * 1024
    }
}
