// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class, io.ktor.utils.io.InternalAPI::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.availableForRead
import io.ktor.utils.io.cancel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.hpack.HpackEncoder
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.io.Buffer
import kotlinx.io.IOException
import kotlinx.io.readByteArray
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Seeded orders of requests, responses, resets, losses, releases and flushes that are held or fail, against what the output saw:
 * the handler of a failed stream is told exactly when no flush that returned had all of its response ([H2WholeResponseTest]
 * has the cases one by one).
 */
class H2WholeResponseFuzzTest {
    /** A server's output that knows which responses' ends a flush that returned has covered; [flushing] holds or fails one. */
    private class SeenOutput(
        val to: ByteChannel = ByteChannel(),
    ) : ByteWriteChannel by to {
        var flushing: suspend () -> Unit = {}
        private val unparsed = Buffer()
        private var parsed = 0L
        private var flushed = 0L

        /** Where in the output the last frame of each stream's response ends. */
        private val ends = HashMap<Int, Long>()

        fun whole(id: Int): Boolean = (ends[id] ?: Long.MAX_VALUE) <= flushed

        override suspend fun flush() {
            to.flush()
            val chunk = ByteArray(16_384)
            while (to.availableForRead > 0) unparsed.write(chunk, 0, to.readAvailable(chunk))
            val taken = parsed + unparsed.size
            while (unparsed.size >= 9) {
                val length = (0L..2L).fold(0L) { n, i -> (n shl 8) or (unparsed[i].toLong() and 0xff) }
                if (unparsed.size < 9 + length) break
                val head = unparsed.readByteArray(9)
                unparsed.skip(length)
                parsed += 9 + length
                val id = (5..8).fold(0) { n, i -> (n shl 8) or (head[i].toInt() and 0xff) }
                if (head[3] in 0..1 && head[4].toInt() and 1 == 1) ends[id] = parsed // DATA or HEADERS with END_STREAM
            }
            flushing()
            flushed = taken
        }
    }

    /** One connection of [seed]'s: [run] ends it and returns what was wrong. */
    private class Run(
        val seed: Int,
        val test: TestScope,
    ) {
        private val random = Random(seed)
        private val scope = CoroutineScope(test.backgroundScope.coroutineContext + Job(test.backgroundScope.coroutineContext.job))
        private val input = ByteChannel()
        private val output = SeenOutput()
        private val hpack = HpackEncoder()
        private val requests = ArrayList<H2ServerStream>()
        private val answered = HashSet<Int>()
        private val released = HashSet<Int>()
        private val told = HashMap<Int, Int>()
        private val wrong = ArrayList<String>()
        private var flush: CompletableDeferred<Unit>? = null
        private var pass: CompletableDeferred<Unit>? = null
        private lateinit var server: H2ServerConnection

        /** Failed streams whose handler was told, and those that had a whole response. */
        var cut = 0
        var whole = 0

        private suspend fun send(frame: ByteArray) {
            runCatching {
                input.writeFully(frame)
                input.flush()
            }
        }

        private fun maybeRun() {
            if (random.nextBoolean()) test.runCurrent()
        }

        private suspend fun open() {
            if (requests.size == 12 || server.isClosed) return
            val fields = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "example.com", ":path" to "/")
            send(FrameEncoder.headers(2 * requests.size + 1, hpack.encode(fields), false, true, -1))
            test.runCurrent()
            val r = server.requests.tryReceive().getOrNull() ?: return
            requests += r
            r.invokeOnFailure {
                told[r.id] = (told[r.id] ?: 0) + 1
                // a release resets what is not answered, and says so with its cancellation
                if (r.id in released && it !is CancellationException) wrong += "${r.id} told after its release"
            }
        }

        private fun answer(
            r: H2ServerStream,
            bytes: Int,
        ) {
            if (!answered.add(r.id)) return
            scope.launch {
                runCatching {
                    r.respond(if (bytes == 0) 204 else 200, endStream = bytes == 0)
                    if (bytes > 0) r.sendBody(ByteReadChannel(ByteArray(bytes))) { error("no stall") }
                }
            }
        }

        private fun letFlush() {
            flush.also { flush = null }?.complete(Unit)
        }

        private fun letPass() {
            pass.also { pass = null }?.complete(Unit)
        }

        private suspend fun end() {
            when (random.nextInt(5)) {
                0 -> server.shutdown()
                1 -> server.goAway(Http2ErrorCode.ENHANCE_YOUR_CALM)
                2 -> server.rt.lost(IOException("lost"))
                3 -> input.close()
                4 -> flush.also { flush = null }?.completeExceptionally(IOException("the flush failed"))
            }
        }

        private suspend fun step() {
            val r = requests.randomOrNull(random)
            when (random.nextInt(15)) {
                in 0..2 -> {
                    open()
                }

                in 3..6 -> {
                    r?.let { answer(it, SIZES.random(random)) }
                    maybeRun()
                }

                7 -> {
                    if (flush == null) flush = CompletableDeferred()
                }

                8 -> {
                    letFlush()
                    test.runCurrent()
                }

                in 9..10 -> {
                    r?.let { send(FrameEncoder.rstStream(it.id, Http2ErrorCode.CANCEL.code)) }
                    maybeRun()
                }

                11 -> {
                    val held = pass != null
                    letPass()
                    if (!held || random.nextInt(4) > 0) pass = CompletableDeferred() // one take at a time, mostly
                    test.runCurrent()
                }

                12 -> {
                    if (r != null && random.nextInt(3) == 0 && released.add(r.id)) r.release()
                }

                13 -> {
                    if (random.nextInt(3) == 0) end() else test.runCurrent()
                }

                // several ends in one take of the writer's, the last of them cut
                14 -> {
                    if (pass != null) for (each in requests) answer(each, 16_384)
                }
            }
        }

        suspend fun run(): List<String> {
            server =
                H2ServerConnection.start(input, output, Http2Settings.Default, scope, {
                    input.cancel(IOException("closed"))
                    output.to.cancel(IOException("closed"))
                }, test.nanos())
            server.rt.writerPassForTest = { pass?.await() }
            output.flushing = {
                flush?.let { if (random.nextInt(4) == 0) withContext(NonCancellable) { it.await() } else it.await() }
            }
            send("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".encodeToByteArray())
            send(byteArrayOf(0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0x10, 0, 0, 0)) // SETTINGS_INITIAL_WINDOW_SIZE 2^28
            send(FrameEncoder.windowUpdate(0, 1 shl 28))
            test.runCurrent()
            // half of the runs start at a writer held before several responses, more than it takes at once
            if (random.nextBoolean()) {
                repeat(6) { open() }
                pass = CompletableDeferred()
                flush = CompletableDeferred()
            }
            repeat(30) { step() }
            if (random.nextBoolean()) {
                letFlush()
                letPass()
                test.runCurrent()
            }
            server.abort(IOException("the end"))
            test.runCurrent()
            letFlush()
            letPass()
            test.runCurrent()
            check()
            scope.coroutineContext.job.cancel()
            return wrong
        }

        private suspend fun check() {
            for (r in requests) {
                val times = told[r.id] ?: 0
                if (times > 1) wrong += "${r.id} told $times times"
                if (r.failure == null) {
                    if (times > 0) wrong += "${r.id} told without a failure"
                    continue
                }
                if (times > 0) cut++ else whole++
                if (times > 0 && output.whole(r.id)) wrong += "${r.id} had its whole response and was told"
                if (times == 0 && !output.whole(r.id) && r.id !in released) wrong += "${r.id} was cut and not told"
            }
            // no time has passed: whatever waits for a flush ends with the writer, not with its bound
            if (scope.coroutineContext.job.children
                    .any()
            ) {
                wrong += "a coroutine is left"
            }
            for (r in requests) if (released.add(r.id)) r.release()
            if (server.openRequests.value != 0) wrong += "${server.openRequests.value} requests open"
        }
    }

    @Test fun aFailedStreamsHandlerIsToldExactlyWhenItsResponseWasCut() =
        runTest {
            var cut = 0
            var whole = 0
            val wrong = ArrayList<String>()
            for (seed in 0 until SEEDS) {
                val run = Run(seed, this)
                run.run().takeIf { it.isNotEmpty() }?.let { wrong += "seed $seed: $it" }
                cut += run.cut
                whole += run.whole
            }
            assertEquals(emptyList(), wrong.take(5), "${wrong.size} of $SEEDS seeds")
            assertTrue(cut > SEEDS && whole > SEEDS / 2, "the seeds no longer meet both: $cut cut, $whole whole")
        }

    private companion object {
        const val SEEDS = 300
        val SIZES = listOf(0, 10, 5_000, 16_384, 16_384, 16_384, 16_384, 60_000)
    }
}
