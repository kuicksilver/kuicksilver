// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalCoroutinesApi::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readBuffer
import io.kuicksilver.http2.http2Settings
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.io.readByteArray
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Our client against our server on a connection whose every stream is taken (RFC 9113 section 5.1.2). */
class H2HeldRequestTest {
    /**
     * Calls cancelled on a full connection make room for others at once, while their handlers still run: the new requests, one
     * with content streamed once, wait for those to return and are served, never refused, on the same connection.
     */
    @Test fun negative_requestsAfterCancelledOnesOnAFullConnectionAreServed() =
        runTest {
            val (client, server) = h2Pair(http2Settings { maxConcurrentStreams = 2 })
            client.awaitServerSettings()
            val busy = CompletableDeferred<Unit>()
            var running = 0
            var most = 0
            backgroundScope.launch {
                for (r in server.requests) {
                    launch {
                        most = maxOf(most, ++running)
                        if (r.method == "GET" && r.path == "/") busy.await() // does not notice that its call is gone
                        val body = r.body.readBuffer().readByteArray()
                        runCatching {
                            r.respond(200)
                            r.sendBody(ByteReadChannel(body))
                        }
                        running--
                        r.release()
                    }
                }
            }
            val cancelled = List(2) { client.request() }
            runCurrent()
            assertEquals(2, running)
            assertFalse(client.tryReserve())
            for (c in cancelled) c.release()
            assertTrue(client.tryReserve())
            val get = client.open("GET", "https", "example.com", "/next", emptyList(), endStream = true)
            val post = client.request(endStream = false)
            val content = ByteArray(200_000) { (it * 13).toByte() }
            backgroundScope.launch { post.sendBody(ByteReadChannel(content), stallMillis = null) { error("no bound") } }
            runCurrent()
            assertEquals(2, running, "the two cancelled ones")
            busy.complete(Unit)
            assertEquals(200, get.response().status)
            assertEquals(200, post.response().status)
            assertContentEquals(content, post.body.readBuffer().readByteArray())
            assertEquals(2, most, "handlers at once")
            assertTrue(client.isUsable)
            get.release()
            post.release()
        }
}
