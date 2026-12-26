// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, InternalKuicksilverApi::class, ExperimentalAtomicApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.network.sockets.ConnectTimeoutException
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.http.HttpProtocolVersion
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * A server that lowers SETTINGS_MAX_CONCURRENT_STREAMS while an upload runs and another request waits for the
 * client's writer (RFC 9113 section 5.1.2), over TLS on loopback: the request above the new limit is not sent there.
 */
class ClientH2LoweredLimitTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun frame(
        type: Int,
        flags: Int,
        stream: Int,
        payload: ByteArray = ByteArray(0),
    ): ByteArray = byteArrayOf(0, 0, payload.size.toByte(), type.toByte(), flags.toByte()) + int32(stream) + payload

    private fun int32(v: Int) = byteArrayOf((v ushr 24).toByte(), (v shr 16).toByte(), (v shr 8).toByte(), v.toByte())

    /** One parameter of a SETTINGS frame. */
    private fun setting(
        id: Int,
        value: Int,
    ) = byteArrayOf(0, id.toByte()) + int32(value)

    /** SETTINGS with SETTINGS_MAX_CONCURRENT_STREAMS. */
    private fun limit(streams: Int) = frame(4, 0, 0, setting(3, streams))

    /** One connection's server: answers each request at its END_STREAM. */
    private inner class Server(
        private val input: ByteReadChannel,
        private val output: ByteWriteChannel,
    ) {
        /** The streams of the HEADERS, in order. */
        val heads = ArrayList<Int>()

        /** How many [heads] had come with the acknowledgement of each SETTINGS. */
        val headsAtAck = ArrayList<Int>()
        private val lock = Mutex()

        suspend fun write(vararg f: ByteArray) =
            lock.withLock {
                f.forEach { output.writeFully(it) }
                output.flush()
            }

        suspend fun run(onData: () -> Unit = {}) {
            input.readByteArray(24) // the client's preface
            write(limit(100))
            while (true) {
                val head = runCatching { input.readByteArray(9) }.getOrNull() ?: break
                val type = head[3].toInt()
                val flags = head[4].toInt()
                val stream = head[8].toInt()
                input.readByteArray(((head[1].toInt() and 0xff) shl 8) or (head[2].toInt() and 0xff))
                if (type == 4) if (flags and 1 == 0) write(frame(4, 1, 0)) else headsAtAck += heads.size
                if (type == 1) heads += stream
                if (type == 0) onData()
                if (type <= 1 && flags and 1 == 1) write(frame(1, 0x5, stream, byteArrayOf(0x88.toByte()))) // :status 200
            }
        }
    }

    /** Completes [second] once two requests have their connection. */
    private class Acquired : KuicksilverEventListener() {
        val second = CompletableDeferred<Unit>()
        private val count = AtomicInt(0)

        override fun connectionAcquired(
            request: HttpRequestData,
            protocol: HttpProtocolVersion,
            reused: Boolean,
        ) {
            if (count.incrementAndFetch() == 2) second.complete(Unit)
        }
    }

    /** Stops the client's writer before its next frame. */
    private class Hold {
        @Volatile var on = false
        val reached = CompletableDeferred<Unit>()
        val end = CompletableDeferred<Unit>()

        suspend fun pass() {
            if (!on) return
            reached.complete(Unit)
            end.await()
        }
    }

    private suspend fun HttpClient.send(
        port: Int,
        body: Any,
    ): Int = post("https://127.0.0.1:$port/") { setBody(body) }.status.value

    /**
     * An upload runs on the first connection, its next bytes held at the client's writer, a second POST is opened behind
     * them, and the server's limit comes down to [lowered]; [then] goes on from there with the second POST under way.
     */
    private fun lowered(
        lowered: Int,
        maxPerRoute: Int,
        then: suspend (first: Server, queued: suspend () -> Unit, second: kotlinx.coroutines.Deferred<Int>) -> Unit,
        after: (servers: List<Server>) -> Unit,
    ) = clientTest {
        val servers = ArrayList<Server>()
        val uploading = CompletableDeferred<Unit>()
        val acquired = Acquired()
        tlsWithSilentUdp(listOf("h2"), silentUdp = false, handler = { _, _, input, output ->
            Server(input, output).also { servers += it }.run { uploading.complete(Unit) }
        }) { port ->
            testClient(engine = {
                pool { maxConnectionsPerRoute = maxPerRoute }
                observability { eventListener = acquired }
            }).use { c ->
                val h1 = (c.engine as KuicksilverEngine).h1
                val hold = Hold()
                val started = AtomicInt(0)
                h1.afterH2StartForTest = { client, _ -> if (started.incrementAndFetch() == 1) client.writerPassForTest = hold::pass }
                coroutineScope {
                    val body = ByteChannel()
                    val upload = async { c.send(port, body as ByteReadChannel) }
                    body.writeFully(ByteArray(10))
                    body.flush()
                    withTimeout(20.seconds) { uploading.await() }
                    val conn = h1.h2.connectionsForTest().single()
                    hold.on = true
                    body.writeFully(ByteArray(10))
                    body.flush()
                    withTimeout(20.seconds) { hold.reached.await() }
                    val before = h1.pool.queuedForTest.value
                    val second = async { c.send(port, ByteArray(10)) }
                    withTimeout(20.seconds) { acquired.second.await() }
                    servers[0].write(limit(lowered))
                    val changes = h1.h2.watch(conn.route)
                    withTimeout(20.seconds) { changes.first { conn.client.peerMaxConcurrentStreams == lowered.toLong() } }
                    h1.h2.unwatch(conn.route)
                    hold.on = false
                    hold.end.complete(Unit)
                    then(servers[0], { withTimeout(20.seconds) { h1.pool.queuedForTest.first { it > before } } }, second)
                    body.flushAndClose()
                    assertEquals(200, withTimeout(20.seconds) { upload.await() })
                }
                after(servers)
            }
        }
    }

    /** The queued POST was not sent, so it goes, once, on another connection. */
    @Test fun negative_aRequestAboveTheNewLimitGoesOnAnotherConnection() =
        lowered(1, maxPerRoute = 2, then = { _, _, second ->
            assertEquals(200, withTimeout(20.seconds) { second.await() })
        }) { servers ->
            assertEquals(listOf(1), servers[0].heads, "no HEADERS above the limit")
            assertEquals(1, servers[1].heads.size, "sent once")
        }

    /** The route has one connection, whose limit is 0 for a while: the request waits in the pool, and the raise wakes it. */
    @Test fun negative_aRequestWaitsWhileTheLimitIsZeroAndTheRaiseWakesIt() =
        lowered(0, maxPerRoute = 1, then = { first, queued, second ->
            queued()
            assertTrue(second.isActive)
            first.write(limit(100))
            assertEquals(200, withTimeout(20.seconds) { second.await() })
        }) { servers ->
            assertEquals(1, servers.size)
            assertEquals(listOf(1, 1), servers[0].headsAtAck.takeLast(2), "nothing was sent at the limit 0")
            assertEquals(2, servers[0].heads.size)
            assertTrue(servers[0].heads[1] > servers[0].heads[0])
        }

    /** A route of one connection, which served a request and is idle at the limit 0; [block] gets its server and them all. */
    private fun paused(
        engine: KuicksilverEngineConfig.() -> Unit = {},
        block: suspend (c: HttpClient, port: Int, first: Server, servers: List<Server>) -> Unit,
    ) = clientTest {
        val servers = ArrayList<Server>()
        tlsWithSilentUdp(listOf("h2"), silentUdp = false, handler = { _, _, input, output ->
            Server(input, output).also { servers += it }.run()
        }) { port ->
            testClient(engine = {
                pool { maxConnectionsPerRoute = 1 }
                engine()
            }).use { c ->
                val h2 = (c.engine as KuicksilverEngine).h1.h2
                assertEquals(200, c.send(port, ByteArray(10)))
                val conn = h2.connectionsForTest().single()
                val changes = h2.watch(conn.route)
                servers[0].write(limit(0))
                withTimeout(20.seconds) { changes.first { conn.client.peerMaxConcurrentStreams == 0L } }
                h2.unwatch(conn.route)
                block(c, port, servers[0], servers)
            }
        }
    }

    /**
     * RFC 9113 section 6.5.2: a limit of 0 "SHOULD NOT be treated as special by endpoints". A server that pauses this way
     * keeps its connection: the requests wait for it, open no other, and the raise serves them all.
     */
    @Test fun negative_aPauseAtTheLimitZeroCostsNoConnectionAndNoRequest() =
        paused { c, port, first, servers ->
            val pool = (c.engine as KuicksilverEngine).h1.pool
            val before = pool.queuedForTest.value
            coroutineScope {
                val requests = List(10) { async { c.send(port, ByteArray(10)) } }
                withTimeout(20.seconds) { pool.queuedForTest.first { it >= before + requests.size } }
                assertTrue(requests.all { it.isActive })
                assertEquals(1, first.heads.size, "nothing was sent at the limit 0")
                first.write(limit(100))
                assertEquals(List(10) { 200 }, withTimeout(20.seconds) { requests.awaitAll() })
            }
            assertEquals(1, servers.size)
            assertEquals(11, first.heads.size)
        }

    /** A server that never raises the limit again: the wait ends with the connect timeout, and the connection stays. */
    @Test fun negative_theWaitAtTheLimitZeroEndsWithTheConnectTimeout() =
        paused(engine = { connectTimeout = 1.seconds }) { c, port, first, servers ->
            assertFailsWith<ConnectTimeoutException> { withTimeout(20.seconds) { c.send(port, ByteArray(10)) } }
            assertEquals(1, servers.size)
            assertEquals(1, first.heads.size)
        }
}
