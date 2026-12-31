// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.qlog

import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QlogSink
import io.kuicksilver.quic.QlogTrace
import io.kuicksilver.quic.api.ApiPair
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.testkit.virtualTest
import io.kuicksilver.tls.TlsRole
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.coroutines.CoroutineContext
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** [AsyncQlogSink]: the endpoint loop only queues; a slow sink loses records, never throughput. */
@OptIn(ExperimentalKuicksilverApi::class, ExperimentalAtomicApi::class)
class AsyncQlogSinkTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** The writer's thread while a call into the sink blocks it (a stalled disk, an NFS mount gone away): what it is to run waits for [open]. */
    private class StalledThread : CoroutineDispatcher() {
        private val waiting = ArrayDeque<Runnable>()
        private var stalled = true

        override fun dispatch(
            context: CoroutineContext,
            block: Runnable,
        ) {
            if (stalled) waiting += block else block.run()
        }

        fun open() {
            stalled = false
            while (waiting.isNotEmpty()) waiting.removeFirst().run()
        }
    }

    private class CountingSink : QlogSink {
        val opened = AtomicInt(0)
        val records = AtomicInt(0)
        val closed = AtomicInt(0)

        override fun open(
            odcidHex: String,
            role: TlsRole,
        ): QlogTrace {
            opened.incrementAndFetch()
            return object : QlogTrace {
                override fun write(record: String) {
                    records.incrementAndFetch()
                }

                override fun close() {
                    closed.incrementAndFetch()
                }
            }
        }
    }

    @Test fun aStalledSinkDoesNotStallTheLoop(): Unit =
        virtualTest {
            val stalled = CountingSink()
            val writer = StalledThread()
            val sink = AsyncQlogSink(stalled, queueCapacity = 16, dispatcher = writer)
            ApiPair.open(serverQuic = quicConfig { qlog = sink }).use { p ->
                withTimeout(20.seconds) {
                    // the server traces into a sink that blocks forever: the handshake and 256 KiB still go through
                    val payload = ByteArray(256 * 1024) { it.toByte() }
                    val (client, server) = p.connect()
                    val served =
                        async {
                            val s = server.acceptStream()
                            val b = ByteArray(16 * 1024)
                            var total = 0
                            while (true) {
                                val n = s.input.readAvailable(b, 0, b.size)
                                if (n < 0) break
                                total += n
                            }
                            s.output.writeFully(total.toString().encodeToByteArray())
                            s.output.flushAndClose()
                        }
                    val s = client.openBidi()
                    s.output.writeFully(payload)
                    s.output.flushAndClose()
                    val b = ByteArray(32)
                    val n = s.input.readAvailable(b, 0, b.size)
                    assertEquals(payload.size.toString(), b.decodeToString(0, n))
                    served.await()
                }
                // nothing new is queued from here on: what reaches the sink is what the queue held
                p.client.closeAndJoin()
                p.server.closeAndJoin()
                assertTrue(sink.dropped > 0, "the bounded queue overflowed instead of blocking: ${sink.dropped}")
                assertEquals(0, stalled.opened.load() + stalled.records.load(), "nothing reached the stalled sink yet")
                writer.open()
                withTimeout(10.seconds) { sink.flush() }
                assertEquals(1, stalled.opened.load(), "the server's one trace")
                assertTrue(stalled.records.load() in 1..16, "at most the queue's capacity was kept: ${stalled.records.load()}")
            }
            sink.close()
        }

    private class MemorySink : QlogSink {
        val traces = ArrayList<StringBuilder>() // the writer's thread; read after flush()
        val closed = MutableStateFlow(0)

        override fun open(
            odcidHex: String,
            role: TlsRole,
        ): QlogTrace {
            val sb = StringBuilder()
            traces += sb
            return object : QlogTrace {
                override fun write(record: String) {
                    sb.append(record)
                }

                override fun close() {
                    closed.update { it + 1 }
                }
            }
        }
    }

    /** The HTTP/3 field-value opt-in is the delegate's: off by default, and a wrapper never turns it on or off (CWE-532). */
    @Test fun headerValuesAreTheDelegatesChoice() {
        val off =
            object : QlogSink {
                override fun open(
                    odcidHex: String,
                    role: TlsRole,
                ): QlogTrace? = null
            }
        val on =
            object : QlogSink by off {
                override val logHeaderValues: Boolean get() = true
            }
        assertEquals(false, off.logHeaderValues, "the default")
        AsyncQlogSink(off).use { assertEquals(false, it.logHeaderValues) }
        AsyncQlogSink(on).use { assertEquals(true, it.logHeaderValues) }
        assertEquals(false, DirectoryQlogSink("unused").logHeaderValues)
        assertEquals(true, DirectoryQlogSink("unused", 1, 1, logHeaderValues = true).logHeaderValues)
    }

    @Test fun sampleEveryTracesOneConnectionInN(): Unit =
        runBlocking {
            val mem = MemorySink()
            val sink = AsyncQlogSink(mem, sampleEvery = 3)
            val traces = List(7) { sink.open("0$it", TlsRole.Server) }
            assertEquals(listOf(0, 3, 6), traces.indices.filter { traces[it] != null })
            assertNotNull(traces[0]).write("a")
            assertNull(traces[1])
            sink.flush()
            assertEquals(3, mem.traces.size)
            assertEquals("a", mem.traces[0].toString())
            sink.close()
        }

    @Test fun recordsKeepTheirOrderAndCloseClosesLiveTraces(): Unit =
        virtualTest {
            val mem = MemorySink()
            val writer = StalledThread()
            val sink = AsyncQlogSink(mem, dispatcher = writer)
            val a = assertNotNull(sink.open("aa", TlsRole.Client))
            val b = assertNotNull(sink.open("bb", TlsRole.Client))
            repeat(100) { a.write("$it,") }
            b.write("x")
            a.close()
            a.write("after close") // ignored
            assertEquals(0, mem.traces.size, "all of it waits for the writer")
            writer.open() // from here on the writer runs inside the calls
            sink.flush()
            assertEquals((0 until 100).joinToString("") { "$it," }, mem.traces[0].toString())
            assertEquals(1, mem.closed.value)
            sink.close() // b is still open: closed with the sink, its record kept
            assertEquals(2, mem.closed.value)
            assertEquals("x", mem.traces[1].toString())
        }

    /** A sink whose first trace throws [failure] out of the call [failing] names; every trace records what reached it. */
    private class ThrowingSink(
        private val failing: String,
        private val failure: Throwable,
    ) : QlogSink {
        val records = HashMap<String, String>()
        val closed = ArrayList<String>()

        override fun open(
            odcidHex: String,
            role: TlsRole,
        ): QlogTrace {
            val bad = odcidHex == "aa"
            if (bad && failing == "open") throw failure
            return object : QlogTrace {
                override fun write(record: String) {
                    if (bad && failing == "write") throw failure
                    records[odcidHex] = (records[odcidHex] ?: "") + record
                }

                override fun close() {
                    closed += odcidHex
                    if (bad && failing == "close") throw failure
                }
            }
        }
    }

    /**
     * What a delegate throws ends the trace of its connection only ([AsyncQlogSink.failures]), a CancellationException (a sink
     * that uploads under a timeout of its own) included: the other traces go on, [AsyncQlogSink.flush] answers and
     * [AsyncQlogSink.close] closes what is open. Unconfined: the writer runs inside the calls.
     */
    @Test fun negative_aCancellationOutOfTheDelegateEndsItsTraceOnly() =
        runTest {
            for (failing in listOf("open", "write", "close")) {
                val delegate = ThrowingSink(failing, kotlinx.coroutines.CancellationException("upload timed out"))
                val sink = AsyncQlogSink(delegate, dispatcher = Dispatchers.Unconfined)
                val a = assertNotNull(sink.open("aa", TlsRole.Server))
                val b = assertNotNull(sink.open("bb", TlsRole.Server))
                a.write("x")
                a.write("x")
                a.close()
                b.write("y")
                withTimeout(10.seconds) { sink.flush() }
                assertEquals("y", delegate.records["bb"], failing)
                assertEquals(1L, sink.failures, failing)
                withTimeout(10.seconds) { sink.flush() }
                assertEquals(if (failing == "open") emptyList() else listOf("aa"), delegate.closed, failing)
                sink.close()
                assertTrue("bb" in delegate.closed, "$failing: the open trace is closed with the sink")
            }
        }

    /**
     * A dispatcher that refuses tasks once [closed], as a closed `ExecutorCoroutineDispatcher` does: the task's job is cancelled
     * and the task runs elsewhere to see it (here: at once).
     */
    private class ClosableDispatcher : CoroutineDispatcher() {
        var closed = false

        override fun dispatch(
            context: CoroutineContext,
            block: Runnable,
        ) {
            if (closed) context[Job]!!.cancel(kotlinx.coroutines.CancellationException("The task was rejected"))
            block.run()
        }
    }

    /** The application closed the dispatcher it gave the sink: the writer is over, and nothing waits for it or queues behind it. */
    @Test fun negative_aClosedDispatcherEndsTheSink() =
        runTest {
            val mem = MemorySink()
            val dispatcher = ClosableDispatcher()
            val sink = AsyncQlogSink(mem, dispatcher = dispatcher)
            val a = assertNotNull(sink.open("aa", TlsRole.Server))
            a.write("x")
            dispatcher.closed = true
            withTimeout(10.seconds) { sink.flush() } // this call's own task is the one refused
            assertEquals(1, mem.closed.value, "the open trace was closed")
            a.write("y")
            a.close()
            assertEquals("x", mem.traces.single().toString())
            assertNull(sink.open("bb", TlsRole.Server), "nothing would write the trace")
            sink.close()
        }

    /**
     * [AsyncQlogSink.flush] waits "until the writer is over" when the dispatcher was closed, so the delegate's open traces are closed
     * by then. The refused task is kept here until the test runs it, as Dispatchers.IO may be slow to; in it the writer drops the
     * barrier it was handed before it closes the traces, and the caller of flush runs as soon as it is answered (Unconfined).
     */
    @Test fun negative_aFlushTheWriterNeverTookReturnsOnlyAfterTheTracesWereClosed() =
        runTest {
            val order = ArrayList<String>()
            val delegate =
                object : QlogSink {
                    override fun open(
                        odcidHex: String,
                        role: TlsRole,
                    ): QlogTrace =
                        object : QlogTrace {
                            override fun write(record: String) = Unit

                            override fun close() {
                                order += "trace closed"
                            }
                        }
                }
            var refused: Runnable? = null
            var closed = false
            val dispatcher =
                object : CoroutineDispatcher() {
                    override fun dispatch(
                        context: CoroutineContext,
                        block: Runnable,
                    ) {
                        if (!closed) return block.run()
                        context[Job]!!.cancel(kotlinx.coroutines.CancellationException("The task was rejected"))
                        refused = block
                    }
                }
            val sink = AsyncQlogSink(delegate, dispatcher = dispatcher)
            assertNotNull(sink.open("aa", TlsRole.Server))
            closed = true
            val flush =
                launch(Dispatchers.Unconfined) {
                    sink.flush()
                    order += "flush returned"
                }
            assertEquals(emptyList(), order, "the writer has not run yet")
            assertNotNull(refused, "the task of the flush was refused").run()
            withTimeout(10.seconds) { flush.join() }
            assertEquals(listOf("trace closed", "flush returned"), order)
            sink.close()
        }

    /** [AsyncQlogSink.close] does not wait; a flush after it does, for all that was queued and for the traces' end. */
    @Test fun negative_aFlushAfterCloseReturnsOnlyOnceTheQueueIsWritten(): Unit =
        virtualTest {
            val stalled = CountingSink()
            val writer = StalledThread()
            val sink = AsyncQlogSink(stalled, dispatcher = writer)
            val a = assertNotNull(sink.open("aa", TlsRole.Server))
            a.write("x")
            a.write("y")
            sink.close()
            val flush = launch(Dispatchers.Unconfined) { sink.flush() }
            pass(5.seconds)
            assertTrue(flush.isActive, "the queue is not written yet")
            writer.open()
            withTimeout(10.seconds) { flush.join() }
            assertEquals(2, stalled.records.load())
            assertEquals(1, stalled.closed.load(), "the open trace was closed")
        }

    /** The same for a dispatcher that was closed before the sink was made: the writer never ran. */
    @Test fun negative_aDispatcherClosedFromTheStartLeavesNothingWaiting() =
        runTest {
            val sink = AsyncQlogSink(MemorySink(), dispatcher = ClosableDispatcher().also { it.closed = true })
            withTimeout(10.seconds) { sink.flush() }
            assertNull(sink.open("aa", TlsRole.Server))
            sink.close()
        }

    /** The platform's own dispatcher, closed by the application under the sink. */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class, kotlinx.coroutines.DelicateCoroutinesApi::class)
    @Test
    fun negative_aClosedThreadEndsTheSink(): Unit =
        runBlocking {
            val mem = MemorySink()
            val thread = kotlinx.coroutines.newSingleThreadContext("qlog-test")
            val sink = AsyncQlogSink(mem, dispatcher = thread)
            val a = assertNotNull(sink.open("aa", TlsRole.Server))
            a.write("x")
            withTimeout(10.seconds) { sink.flush() }
            // the writer answers a flush before it waits for the next record, and one still awake would take what is queued
            // without a look at its dispatcher: a task of its thread that ran after it says it waits
            withContext(thread) {}
            thread.close()
            withTimeout(10.seconds) { sink.flush() } // this call's own task is the one refused
            assertEquals("x", mem.traces.single().toString())
            assertEquals(1, mem.closed.value, "the open trace was closed")
            assertNull(sink.open("bb", TlsRole.Server), "nothing would write the trace")
            a.close()
            sink.close()
        }
}
