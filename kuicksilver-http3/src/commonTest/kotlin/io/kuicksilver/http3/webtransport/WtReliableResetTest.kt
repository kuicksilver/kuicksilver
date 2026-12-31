// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.http3.webtransport

import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.WebTransportException
import io.kuicksilver.http3.WebTransportReceiveStream
import io.kuicksilver.http3.frame.SettingsId
import io.kuicksilver.http3.frame.StreamType
import io.kuicksilver.http3.frame.VarInt
import io.kuicksilver.http3.runtime.FIRST_PTO
import io.kuicksilver.http3.runtime.H3Session
import io.kuicksilver.http3.runtime.PROMPT
import io.kuicksilver.http3.runtime.awaitCondition
import io.kuicksilver.http3.runtime.h3Test
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QlogSink
import io.kuicksilver.quic.QlogTrace
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.sendCredit
import io.kuicksilver.quic.sentToConnection
import io.kuicksilver.testkit.virtualTest
import io.kuicksilver.tls.TlsRole
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.withTimeout
import kotlinx.io.readString
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/** The Reliable Size of every RESET_STREAM_AT the client's qlog shows it sent. */
private class SentReliableSizes : QlogSink {
    /** Written on the endpoint loop only, read by the test. */
    @kotlin.concurrent.Volatile var sizes: List<Long> = emptyList()

    override fun open(
        odcidHex: String,
        role: TlsRole,
    ): QlogTrace? =
        if (role != TlsRole.Client) {
            null
        } else {
            object : QlogTrace {
                override fun write(record: String) {
                    if ("packet_sent" !in record) return
                    sizes = sizes +
                        Regex("\"frame_type\":\"reset_stream_at\"[^}]*\"reliable_size\":(\\d+)").findAll(record).map {
                            it.groupValues[1].toLong()
                        }
                }

                override fun close() {}
            }
        }
}

/** A server that grants [stream] bytes of a stream, and [connection] of all, and more only as its application reads. */
private fun smallWindow(
    stream: Long,
    connection: Long = 786_432,
): QuicConfig =
    quicConfig {
        expert { resetStreamAt = true }
        flowControl { initialStreamWindow = stream }
        flowControl { maxStreamWindow = stream }
        flowControl { initialConnectionWindow = connection }
        flowControl { maxConnectionWindow = connection }
    }

/**
 * Waits until [n] streams wait for [server]'s application. The server read their headers by then and reads no more of them,
 * so what is written after this takes the peer's credit and gives none back until the application accepts the stream. A
 * header that arrives together with what follows it is read with it, which gives the credit of both back.
 */
private suspend fun awaitUnaccepted(
    server: io.kuicksilver.http3.WebTransportSession,
    n: Int,
) = awaitCondition("$n streams waiting for an accept") {
    val s = server as WtSessionImpl
    kotlinx.coroutines.withContext(s.dispatcherForTest) { s.waitingForTest } == n
}

/** Keeps the calling thread until [done] holds, without suspending; the bound only stops a hang. */
private fun holdUntil(done: () -> Boolean) {
    val since = TimeSource.Monotonic.markNow()
    var held = true
    while (held && since.elapsedNow() < 5.seconds) held = !done()
}

/** The bytes [s] delivers before its reset, and the reset's application code. */
private suspend fun prefixAndReset(s: WebTransportReceiveStream): Pair<ByteArray, Long?> {
    var got = ByteArray(0)
    val buf = ByteArray(1024)
    val e =
        assertFailsWith<Throwable> {
            withTimeout(10.seconds) {
                while (true) {
                    val n = s.input.readAvailable(buf, 0, buf.size)
                    if (n < 0) break
                    got += buf.copyOf(n)
                }
            }
        }
    val reset = generateSequence(e) { it.cause }.filterIsInstance<WebTransportException.StreamReset>().first()
    return got to reset.code
}

/**
 * draft-ietf-webtrans-http3-17 section 4.4: "WebTransport implementations MUST use the RESET_STREAM_AT frame when resetting
 * a WebTransport data stream, with a Reliable Size set to the size of the WebTransport header on that stream plus any
 * offset provided by the application"; draft-ietf-webtrans-overview section 4.3, "abort send side" with an offset.
 */
class WtReliableResetTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * The first [reliableOffset] bytes reach the peer's application although every packet of the client was lost when
     * they were written, and the reset follows them; the Reliable Size is the header (3 bytes: type 0x54, a 2-byte varint, and Session ID 0)
     * plus the offset.
     */
    @Test fun theReliablePrefixReachesThePeerThroughLoss() =
        virtualTest {
            val sizes = SentReliableSizes()
            H3Pair
                .open(
                    clientSettings = wtOn,
                    serverSettings = wtOn,
                    clientQlog = sizes,
                ).useScoped { p ->
                    val (client, server) = sessions(p)
                    val clientAddr =
                        p.client.quic.paths
                            .first()
                            .localAddress
                    var lost = 0
                    p.quic.net.drop = { from, _, _ -> (from == clientAddr).also { if (it) lost++ } } // the header and the data are lost
                    val out = client.openUni()
                    out.output.writeFully("hello world".encodeToByteArray())
                    out.output.flush()
                    out.reset(5, reliableOffset = 5)
                    pass(PROMPT)
                    assertTrue(lost > 0, "nothing was lost")
                    p.quic.net.drop = null
                    val st = withTimeout(FIRST_PTO) { server.acceptUni() }
                    val (got, code) = prefixAndReset(st)
                    assertEquals(5L, code)
                    assertTrue(3L + 5 in sizes.sizes, "${sizes.sizes}")
                    assertContentEquals("hello".encodeToByteArray(), got.copyOf(minOf(got.size, 5)))
                    assertTrue(got.size >= 5, "${got.size} bytes before the reset")
                }
        }

    /** An offset beyond the bytes written before the call is cut to them; new writes fail at once. */
    @Test fun negative_anOffsetBeyondTheWrittenBytesIsCutToThem() =
        h3Test {
            val sizes = SentReliableSizes()
            H3Pair
                .open(
                    clientSettings = wtOn,
                    serverSettings = wtOn,
                    clientQlog = sizes,
                ).useScoped { p ->
                    val (client, server) = sessions(p)
                    val out = client.openUni()
                    out.output.writeFully("abc".encodeToByteArray())
                    out.output.flush()
                    out.reset(7, reliableOffset = 1_000)
                    assertFailsWith<Throwable> {
                        out.output.writeFully("more".encodeToByteArray())
                        out.output.flush()
                    }
                    val (got, code) = prefixAndReset(withTimeout(10.seconds) { server.acceptUni() })
                    assertEquals(7L, code)
                    assertContentEquals("abc".encodeToByteArray(), got)
                    withTimeout(10.seconds) { while (sizes.sizes.isEmpty()) kotlinx.coroutines.yield() }
                    assertEquals(listOf(3L + 3), sizes.sizes.distinct())
                }
        }

    /**
     * The output was already closed and its pump ended (the FIN sent, lost here, so not acknowledged): the reset with a
     * reliable offset still goes, with the header plus the offset as its Reliable Size.
     */
    @Test fun aReliableResetAfterTheFinStillGoes() =
        h3Test {
            val sizes = SentReliableSizes()
            H3Pair
                .open(
                    clientSettings = wtOn,
                    serverSettings = wtOn,
                    clientQlog = sizes,
                ).useScoped { p ->
                    val (client, server) = sessions(p)
                    val clientAddr =
                        p.client.quic.paths
                            .first()
                            .localAddress
                    p.quic.net.drop = { from, _, _ -> from == clientAddr }
                    val out = client.openUni()
                    out.output.writeFully("abc".encodeToByteArray())
                    out.output.flushAndClose()
                    withTimeout(10.seconds) { while (!(out as WtStreamImpl).outputEndedForTest) kotlinx.coroutines.yield() }
                    out.reset(7, reliableOffset = 2)
                    p.quic.net.drop = null
                    val (got, code) = prefixAndReset(withTimeout(10.seconds) { server.acceptUni() })
                    assertEquals(7L, code)
                    assertContentEquals("ab".encodeToByteArray(), got.copyOf(minOf(got.size, 2)))
                    assertTrue(3L + 2 in sizes.sizes, "${sizes.sizes}")
                }
        }

    /**
     * A reset with a reliable offset waits for the peer's flow-control credit (the server gives 2 bytes and reads nothing),
     * without a deadline; a later plain reset takes over at once, with the bytes already sent kept: Reliable Size = header
     * + 2, never the asked 8.
     */
    @Test fun negative_aLaterResetTakesOverAReliableResetWaitingForCredit() =
        h3Test {
            val sizes = SentReliableSizes()
            H3Pair
                .open(
                    clientSettings = wtOn,
                    serverSettings = wtLimits(data = 2),
                    clientQlog = sizes,
                ).useScoped { p ->
                    val (client, server) = sessions(p)
                    val out = client.openUni()
                    out.output.writeFully("abcdefghij".encodeToByteArray())
                    out.output.flush()
                    out.reset(5, reliableOffset = 8)
                    val c = client as WtSessionImpl
                    withTimeout(10.seconds) {
                        while (kotlinx.coroutines.withContext(c.dispatcherForTest) { c.flow!!.sentForTest[WtFlow.DATA_BLOCKED] ?: 0 } ==
                            0
                        ) {
                            kotlinx.coroutines.yield()
                        }
                    }
                    out.reset(9)
                    val (got, code) = prefixAndReset(withTimeout(10.seconds) { server.acceptUni() })
                    assertEquals(9L, code)
                    assertContentEquals("ab".encodeToByteArray(), got)
                    withTimeout(10.seconds) { while (sizes.sizes.isEmpty()) kotlinx.coroutines.yield() }
                    assertEquals(listOf(3L + 2), sizes.sizes.distinct())
                }
        }

    /**
     * Section 4.4: "The error code from a WebTransport stream reset MUST be delivered unchanged". On a session without
     * WebTransport flow control: 11 bytes are with the transport, 3 more are written and the stream is reset with an
     * offset of 5, below what was sent, before the pump took the 3 (the two calls run on the session's dispatcher, so the
     * pump cannot run between them). The pump then found room for -6 bytes, its write threw, and the stream was reset
     * with code 0 in place of the application's 5.
     */
    @Test fun negative_aReliableResetBelowTheBytesSentKeepsItsCodeWithOutputStillBuffered() =
        h3Test {
            val sizes = SentReliableSizes()
            H3Pair
                .open(
                    clientSettings = wtOn,
                    serverSettings = wtLimits(bidi = 0, uni = 0, data = 0), // no flow control declared: the session has none
                    clientQlog = sizes,
                ).useScoped { p ->
                    val (client, server) = sessions(p)
                    val c = client as WtSessionImpl
                    assertEquals(null, c.flow, "the session runs without flow control")
                    val out = client.openUni() as WtStreamImpl
                    out.output.writeFully("hello world".encodeToByteArray())
                    out.output.flush()
                    awaitCondition("the 11 bytes handed to the transport") { out.pumpedForTest == 11L }
                    kotlinx.coroutines.withContext(c.dispatcherForTest) {
                        out.output.writeFully("abc".encodeToByteArray())
                        out.output.flush()
                        out.reset(5, reliableOffset = 5)
                    }
                    val (got, code) = prefixAndReset(withTimeout(10.seconds) { server.acceptUni() })
                    assertEquals(5L, code)
                    assertContentEquals("hello".encodeToByteArray(), got.copyOf(minOf(got.size, 5)))
                    withTimeout(10.seconds) { while (sizes.sizes.isEmpty()) kotlinx.coroutines.yield() }
                    assertEquals(listOf(3L + 5), sizes.sizes.distinct())
                }
        }

    /**
     * Section 4.4: the reset "MUST use the RESET_STREAM_AT frame ... with a Reliable Size set to the size of the
     * WebTransport header on that stream plus any offset provided by the application". The peer grants 2 bytes and reads
     * nothing; of 10 written, 2 are sent and the pump waits for credit. A reset keeping 1 byte needs nothing more from
     * the peer: it goes at once, with its code, without any new credit. It used to wait for the pump, which waited for
     * credit the peer may never give.
     */
    @Test fun negative_aReliableResetWhoseBytesWereSentDoesNotWaitForCredit() =
        h3Test {
            val sizes = SentReliableSizes()
            H3Pair
                .open(
                    clientSettings = wtOn,
                    serverSettings = wtLimits(data = 2),
                    clientQlog = sizes,
                ).useScoped { p ->
                    val (client, server) = sessions(p)
                    val out = client.openUni() as WtStreamImpl
                    out.output.writeFully("abcdefghij".encodeToByteArray())
                    out.output.flush()
                    val c = client as WtSessionImpl
                    awaitCondition("the pump blocked on the session's data credit") {
                        kotlinx.coroutines.withContext(c.dispatcherForTest) { c.flow!!.sentForTest[WtFlow.DATA_BLOCKED] ?: 0 } != 0
                    }
                    assertEquals(2L, out.pumpedForTest)
                    out.reset(5, reliableOffset = 1)
                    // sent before the server's application takes the stream, whose reading is what gives credit back
                    awaitCondition("the RESET_STREAM_AT leaving without new credit") { sizes.sizes.isNotEmpty() }
                    assertEquals(listOf(3L + 1), sizes.sizes.distinct())
                    val (got, code) = prefixAndReset(withTimeout(10.seconds) { server.acceptUni() })
                    assertEquals(5L, code)
                    assertContentEquals("a".encodeToByteArray(), got.copyOf(minOf(got.size, 1)))
                    awaitCondition("the output pump ending") { out.outputEndedForTest }
                    // the same call again, and a plain reset after it: the stream is reset already, nothing changes
                    out.reset(5, reliableOffset = 1)
                    out.reset(9)
                    assertEquals(listOf(3L + 1), sizes.sizes.distinct())
                }
        }

    /**
     * The other side of the credit wait: the offset lies beyond what the peer's credit let through, so the reset has to
     * wait, and when the credit comes the pump sends up to the offset and no further (it had asked for all 10 bytes before
     * the reset; what it is granted beyond the offset stays unsent).
     */
    @Test fun negative_aReliableResetWaitingForCreditSendsNothingBeyondItsOffset() =
        h3Test {
            val sizes = SentReliableSizes()
            H3Pair
                .open(
                    clientSettings = wtOn,
                    serverSettings = wtLimits(data = 2),
                    clientQlog = sizes,
                ).useScoped { p ->
                    val (client, server) = sessions(p)
                    val out = client.openUni() as WtStreamImpl
                    out.output.writeFully("abcdefghij".encodeToByteArray())
                    out.output.flush()
                    val c = client as WtSessionImpl
                    awaitCondition("the pump blocked on the session's data credit") {
                        kotlinx.coroutines.withContext(c.dispatcherForTest) { c.flow!!.sentForTest[WtFlow.DATA_BLOCKED] ?: 0 } != 0
                    }
                    out.reset(5, reliableOffset = 4)
                    // the server's application reads: its credit comes back, far more than the two bytes still owed
                    val st = withTimeout(10.seconds) { server.acceptUni() }
                    val (got, code) = prefixAndReset(st)
                    assertEquals(5L, code)
                    assertContentEquals("abcd".encodeToByteArray(), got)
                    assertEquals(4L, out.pumpedForTest, "bytes handed to the transport")
                    withTimeout(10.seconds) { while (sizes.sizes.isEmpty()) kotlinx.coroutines.yield() }
                    assertEquals(listOf(3L + 4), sizes.sizes.distinct())
                }
        }

    /**
     * [negative_aReliableResetWhoseBytesWereSentDoesNotWaitForCredit] on a session without WebTransport flow control, where
     * only QUIC's credit holds the pump: the peer grants 1000 bytes of the stream (3 of them the header's) and reads
     * nothing. An offset inside the chunk being written, below what was sent of it, goes at once.
     */
    @Test fun negative_aReliableResetInsideAPartlySentChunkDoesNotWaitForCredit() =
        partlySentChunk { client, server, out, sizes ->
            assertEquals(null, (client as WtSessionImpl).flow, "the session runs without flow control")
            out.reset(5, reliableOffset = 500)
            // before the server's application takes the stream, whose reading is what gives credit back
            awaitCondition("the RESET_STREAM_AT leaving without new credit") { sizes.sizes.isNotEmpty() }
            assertEquals(listOf(3L + 500), sizes.sizes.distinct())
            awaitCondition("the output pump ending") { out.outputEndedForTest }
            val (got, code) = prefixAndReset(withTimeout(10.seconds) { server.acceptUni() })
            assertEquals(5L, code)
            assertContentEquals(pattern(500), got.copyOf(500))
        }

    /** The offset lies beyond the credit: the reset waits, and as credit comes the pump sends up to the offset, no further. */
    @Test fun negative_aReliableResetWaitingForQuicCreditSendsNothingBeyondItsOffset() =
        partlySentChunk { _, server, out, sizes ->
            out.reset(5, reliableOffset = 5_000)
            assertEquals(emptyList(), sizes.sizes)
            val (got, code) = prefixAndReset(withTimeout(10.seconds) { server.acceptUni() })
            assertEquals(5L, code)
            assertContentEquals(pattern(5_000), got)
            assertEquals(5_000L, out.pumpedForTest, "bytes handed to the transport")
            awaitCondition("the RESET_STREAM_AT") { sizes.sizes.isNotEmpty() }
            assertEquals(listOf(3L + 5_000), sizes.sizes.distinct())
        }

    /**
     * The offset lies within the next grant of credit, and the pump is known to wait for it when the reset comes: what it
     * may write is asked after that wait, so the grant (1000 bytes) is used up to the offset and no further.
     */
    @Test fun negative_aReliableResetWhileThePumpWaitsForCreditStopsInsideTheNextGrant() =
        withAndWithoutFlowControl { flowControl ->
            partlySentChunk(flowControl) { client, server, out, sizes ->
                assertEquals(flowControl, (client as WtSessionImpl).flow != null)
                out.reset(5, reliableOffset = 1_100)
                val (got, code) = prefixAndReset(withTimeout(10.seconds) { server.acceptUni() })
                assertEquals(5L, code)
                assertContentEquals(pattern(1_100), got)
                assertEquals(1_100L, out.pumpedForTest, "bytes handed to the transport")
                awaitCondition("the RESET_STREAM_AT") { sizes.sizes.isNotEmpty() }
                assertEquals(listOf(3L + 1_100), sizes.sizes.distinct())
            }
        }

    /**
     * The application cancels its output with a cause while the pump waits for more, and resets the stream with an offset
     * beyond what it wrote before the pump met that cause: the reset goes with its own code, not with the 0 of an output given
     * up without a reset.
     */
    @Test fun negative_aReliableResetAfterAFailedOutputKeepsItsCode() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn, serverQuic = smallWindow(stream = 1000)).useScoped { p ->
                val (client, server) = sessions(p)
                val out = client.openUni() as WtStreamImpl
                out.output.writeFully(pattern(10))
                out.output.flush()
                awaitCondition("the bytes sent") { out.pumpedForTest == 10L }
                // the pump runs on the session's dispatcher too, so it meets the cause once this block is done
                kotlinx.coroutines.withContext((client as WtSessionImpl).dispatcherForTest) {
                    out.output.cancel(kotlinx.io.IOException("the source failed"))
                    out.reset(5, reliableOffset = 20_000)
                }
                val (got, code) = prefixAndReset(withTimeout(10.seconds) { server.acceptUni() })
                assertEquals(5L, code)
                assertContentEquals(pattern(10), got)
            }
        }

    /** The same when a later reset lowers the offset during that wait: the last one asked for counts. */
    @Test fun negative_aLaterReliableResetLowersTheOffsetWhileThePumpWaitsForCredit() =
        withAndWithoutFlowControl { flowControl ->
            partlySentChunk(flowControl) { _, server, out, sizes ->
                out.reset(5, reliableOffset = 1_900)
                out.reset(9, reliableOffset = 1_100)
                val (got, code) = prefixAndReset(withTimeout(10.seconds) { server.acceptUni() })
                assertEquals(9L, code)
                assertContentEquals(pattern(1_100), got)
                assertEquals(1_100L, out.pumpedForTest, "bytes handed to the transport")
                awaitCondition("the RESET_STREAM_AT") { sizes.sizes.isNotEmpty() }
                assertEquals(listOf(3L + 1_100), sizes.sizes.distinct())
            }
        }

    /**
     * A later reset raises the offset after the pump took a chunk under the first one's: the bytes between the two offsets
     * were flushed before either call, so they are delivered, in their place.
     */
    @Test fun negative_aLaterReliableResetRaisesTheOffsetOfAChunkTakenUnderTheFirst() =
        withAndWithoutFlowControl { flowControl ->
            val reset: (WtStreamImpl) -> Unit = { it.reset(5, reliableOffset = 2_000) }
            partlySentChunk(flowControl, written = 30_000, beforeThePump = reset) { _, server, out, sizes ->
                out.reset(9, reliableOffset = 20_000)
                val (got, code) = prefixAndReset(withTimeout(10.seconds) { server.acceptUni() })
                assertEquals(9L, code)
                assertContentEquals(pattern(20_000), got)
                awaitCondition("the RESET_STREAM_AT") { sizes.sizes.isNotEmpty() }
                assertEquals(listOf(3L + 20_000), sizes.sizes.distinct())
            }
        }

    /** A later plain reset takes over the waiting one at once and keeps the bytes sent, those of the unfinished chunk too. */
    @Test fun negative_aLaterResetKeepsTheBytesSentOfAnUnfinishedChunk() =
        partlySentChunk { _, server, out, sizes ->
            out.reset(5, reliableOffset = 5_000)
            out.reset(9)
            awaitCondition("the RESET_STREAM_AT leaving without new credit") { sizes.sizes.isNotEmpty() }
            assertEquals(listOf(1000L), sizes.sizes.distinct())
            val (got, code) = prefixAndReset(withTimeout(10.seconds) { server.acceptUni() })
            assertEquals(9L, code)
            assertContentEquals(pattern(997), got)
        }

    /** A second reset with a reliable offset takes over from the first, whichever offset is higher: code and offset are its own. */
    @Test fun negative_aLaterReliableResetTakesOverWithItsOwnOffset() =
        partlySentChunk { _, server, out, sizes ->
            out.reset(5, reliableOffset = 2_000)
            out.reset(9, reliableOffset = 5_000)
            val (got, code) = prefixAndReset(withTimeout(10.seconds) { server.acceptUni() })
            assertEquals(9L, code)
            assertContentEquals(pattern(5_000), got)
            awaitCondition("the RESET_STREAM_AT") { sizes.sizes.isNotEmpty() }
            assertEquals(listOf(3L + 5_000), sizes.sizes.distinct())
        }

    /**
     * The later reset comes after the pump found the first one's offset reached and before the pump stopped for it: it takes
     * over, and every byte up to its own offset is delivered, as all of them were flushed.
     */
    @Test fun negative_aLaterReliableResetAsThePumpReachesTheFirstOffsetDeliversUpToItsOwn() =
        withAndWithoutFlowControl { flowControl ->
            // the first offset at the end of a chunk, where the pump looks before it takes the next one, inside one, and
            // below what was sent already, where the call itself sends the reset
            for (first in listOf(16_384L, 2_500L, 500L)) {
                partlySentChunk(flowControl, written = 30_000) { _, server, out, sizes ->
                    val raised = CompletableDeferred<Unit>()
                    out.beforeSettleForTest = { if (raised.complete(Unit)) out.reset(9, reliableOffset = 20_000) }
                    out.reset(5, reliableOffset = first)
                    val (got, code) = prefixAndReset(withTimeout(10.seconds) { server.acceptUni() })
                    assertTrue(raised.isCompleted)
                    assertEquals(9L, code)
                    assertContentEquals(pattern(20_000), got)
                    awaitCondition("the RESET_STREAM_AT") { sizes.sizes.isNotEmpty() }
                    assertEquals(listOf(3L + 20_000), sizes.sizes.distinct())
                }
            }
        }

    /**
     * The pump stopped at the first reset's offset, which then goes with its own code and offset: a later reset of either
     * kind, or the session's end, that comes before the frame left changes nothing.
     */
    @Test fun negative_aResetAfterThePumpStoppedAtTheOffsetChangesNothing() =
        withAndWithoutFlowControl { flowControl ->
            val laterOnes =
                listOf<(WtStreamImpl) -> Unit>(
                    { it.reset(9, reliableOffset = 20_000) },
                    { it.reset(9, reliableOffset = 1_000) },
                    { it.reset(9) },
                    { it.gone() },
                )
            for (later in laterOnes) {
                partlySentChunk(flowControl, written = 30_000) { _, server, out, sizes ->
                    val stopped = CompletableDeferred<Unit>()
                    out.settledForTest = { if (stopped.complete(Unit)) later(out) }
                    out.reset(5, reliableOffset = 2_500)
                    val (got, code) = prefixAndReset(withTimeout(10.seconds) { server.acceptUni() })
                    assertTrue(stopped.isCompleted)
                    assertEquals(5L, code)
                    assertContentEquals(pattern(2_500), got)
                    awaitCondition("the RESET_STREAM_AT") { sizes.sizes.isNotEmpty() }
                    assertEquals(listOf(3L + 2_500), sizes.sizes.distinct())
                    awaitCondition("the output pump ending") { out.outputEndedForTest }
                }
            }
        }

    /**
     * A plain reset on another thread took over from a waiting one and its frame has not left yet when the pump finds the
     * output at its end: the pump sends no FIN, so the stream ends with the reset.
     */
    @Test fun negative_aResetTakingOverLeavesThePumpNoFin() =
        withAndWithoutFlowControl { flowControl ->
            h3Test {
                H3Pair
                    .open(clientSettings = wtOn, serverSettings = if (flowControl) wtOn else wtLimits(bidi = 0, uni = 0, data = 0))
                    .useScoped { p ->
                        val (client, server) = sessions(p)
                        val out = client.openUni() as WtStreamImpl
                        awaitUnaccepted(server, 1)
                        val tookOver = CompletableDeferred<Unit>()
                        var finSent = true
                        out.settledForTest = {
                            tookOver.complete(Unit)
                            holdUntil { out.outputEndedForTest } // the frame leaves only once the pump ended
                            finSent = out.st.output.isClosedForWrite // the reset closes it only after this
                        }
                        // the pump runs on the session's dispatcher too, so it does nothing before this block is done, and the
                        // block never suspends
                        val later =
                            kotlinx.coroutines.withContext((client as WtSessionImpl).dispatcherForTest) {
                                out.output.writeFully("abc".encodeToByteArray())
                                out.output.flush()
                                out.reset(5, reliableOffset = 1_000)
                                val later = async(kotlinx.coroutines.Dispatchers.Default) { out.reset(9) }
                                holdUntil { tookOver.isCompleted }
                                later
                            }
                        later.await()
                        assertTrue(tookOver.isCompleted)
                        assertTrue(out.outputEndedForTest)
                        assertEquals(false, finSent, "the pump ended the stream with a FIN")
                        val (_, code) = prefixAndReset(withTimeout(10.seconds) { server.acceptUni() })
                        assertEquals(9L, code)
                    }
            }
        }

    /** The session's end takes over the waiting reset the same way. */
    @Test fun negative_theSessionsEndTakesOverAReliableResetWaitingForQuicCredit() =
        partlySentChunk { client, _, out, sizes ->
            out.reset(5, reliableOffset = 5_000)
            client.close(0, "")
            awaitCondition("the RESET_STREAM_AT leaving without new credit") { sizes.sizes.isNotEmpty() }
            assertEquals(listOf(1000L), sizes.sizes.distinct())
            awaitCondition("the output pump ending") { out.outputEndedForTest }
        }

    /**
     * The session's credit is taken once for every byte, however many writes a chunk needs: 100,000 bytes over a stream
     * window of 1000 use 100,000 of it, also when the session's own limit makes the pump wait.
     */
    @Test fun aChunkSentInPartsUsesTheSessionsCreditOnce() =
        h3Test {
            for (limit in listOf(1_000_000L, 20_000L)) {
                H3Pair
                    .open(clientSettings = wtOn, serverSettings = wtLimits(data = limit), serverQuic = smallWindow(stream = 1000))
                    .useScoped { p ->
                        val (client, server) = sessions(p)
                        val c = client as WtSessionImpl
                        val out = client.openUni()
                        val all = pattern(100_000)
                        val writer =
                            async {
                                out.output.writeFully(all)
                                out.output.flushAndClose()
                            }
                        val got = withTimeout(10.seconds) { server.acceptUni().input.readAllBytesOf() }
                        writer.await()
                        assertContentEquals(all, got)
                        assertEquals(100_000L, kotlinx.coroutines.withContext(c.dispatcherForTest) { c.flow!!.sendDataForTest.second })
                    }
            }
        }

    private fun withAndWithoutFlowControl(test: (Boolean) -> Unit) = listOf(true, false).forEach(test)

    /**
     * A session with or without WebTransport flow control whose client wrote [written] bytes on a stream the server grants
     * 1000 bytes of; [beforeThePump] runs after the write and before the output pump took any of it. [block] runs once the
     * 1000 bytes are sent and the pump, with the rest of its chunk in hand, waits for the peer's credit.
     */
    private fun partlySentChunk(
        flowControl: Boolean = false,
        written: Int = 16_384,
        beforeThePump: (WtStreamImpl) -> Unit = {},
        block: suspend kotlinx.coroutines.CoroutineScope.(
            io.kuicksilver.http3.WebTransportSession,
            io.kuicksilver.http3.WebTransportSession,
            WtStreamImpl,
            SentReliableSizes,
        ) -> Unit,
    ) = h3Test {
        val sizes = SentReliableSizes()
        H3Pair
            .open(
                clientSettings = wtOn,
                serverSettings = if (flowControl) wtOn else wtLimits(bidi = 0, uni = 0, data = 0),
                serverQuic = smallWindow(stream = 1000),
                clientQlog = sizes,
            ).useScoped { p ->
                val (client, server) = sessions(p)
                val out = client.openUni() as WtStreamImpl
                awaitUnaccepted(server, 1)
                val waiting = CompletableDeferred<Unit>()
                out.beforeCreditWaitForTest = { if (out.st.sentToConnection() == 1000L) waiting.complete(Unit) }
                // the pump runs on the session's dispatcher too, so it takes nothing before this block is done
                kotlinx.coroutines.withContext((client as WtSessionImpl).dispatcherForTest) {
                    out.output.writeFully(pattern(written))
                    out.output.flush()
                    beforeThePump(out)
                }
                withTimeout(5.seconds) { waiting.await() }
                block(client, server, out, sizes)
            }
    }

    /**
     * Another stream of the connection takes the connection's credit between the pump's look at it and its write, so the
     * write itself waits with a part of its bytes gone. A reset whose offset lies within them goes at once; one beyond them
     * goes once the bytes up to its offset are with the peer. Neither waits for the credit of the whole write, with or
     * without WebTransport flow control.
     */
    @Test fun negative_aReliableResetDoesNotWaitForTheRestOfAWriteThatLostItsCredit() =
        h3Test {
            for (flowControl in listOf(true, false)) {
                for (beyond in listOf(-50L, 0L, 200L)) {
                    val sizes = SentReliableSizes()
                    H3Pair
                        .open(
                            clientSettings = wtOn,
                            serverSettings = if (flowControl) wtOn else wtLimits(bidi = 0, uni = 0, data = 0),
                            serverQuic = smallWindow(stream = 20_000, connection = 5_000),
                            clientQlog = sizes,
                        ).useScoped { p ->
                            val (client, server) = sessions(p)
                            // streams of the session the server's application leaves unread, so their credit stays taken
                            val others =
                                List(2) {
                                    p.client.quic.openUni().also {
                                        it.output.writeFully(VarInt.encode(StreamType.WT_UNI) + VarInt.encode(client.sessionId))
                                    }
                                }
                            val out = client.openUni() as WtStreamImpl
                            awaitUnaccepted(server, 3)
                            var first = true
                            out.beforeWriteForTest = {
                                if (first) {
                                    others[0].output.writeFully(ByteArray(2_600))
                                    // some 100 bytes are left for the pump: fewer when the connection's own streams take some
                                    others[1].output.writeFully(ByteArray((others[1].sendCredit() - 100).toInt()))
                                }
                                first = false
                            }
                            out.output.writeFully(pattern(16_384))
                            out.output.flush()
                            awaitCondition("the write waiting with a part of it sent") {
                                out.pumpedForTest > 0 && out.st.sendCredit() == 0L
                            }
                            val sent = out.pumpedForTest
                            assertTrue(sent in 51..100, "$sent bytes of the write sent")
                            val offset = sent + beyond
                            out.reset(5, reliableOffset = offset)
                            if (beyond > 0) {
                                assertEquals(emptyList(), sizes.sizes)
                                // credit for a part of the write comes back: more than the offset needs, less than the write
                                val read = withTimeout(5.seconds) { server.acceptUni() }
                                assertEquals(others[0].id, read.streamId)
                                read.input.readByteArray(2_600)
                            }
                            awaitCondition("the RESET_STREAM_AT leaving") { sizes.sizes.isNotEmpty() }
                            assertEquals(listOf(3L + offset), sizes.sizes.distinct())
                            awaitCondition("the output pump ending") { out.outputEndedForTest }
                            assertTrue(out.pumpedForTest < 4_000, "the write never got the credit for all of it: ${out.pumpedForTest}")
                        }
                }
            }
        }

    /**
     * The same lost credit, and a later reset that comes after the peer had the bytes up to the first one's offset and before
     * the waiting write was stopped for it: the write goes on, up to the later offset at least.
     */
    @Test fun negative_aLaterReliableResetAsThePeerHasTheFirstOffsetDeliversUpToItsOwn() =
        h3Test {
            for (flowControl in listOf(true, false)) {
                val sizes = SentReliableSizes()
                H3Pair
                    .open(
                        clientSettings = wtOn,
                        serverSettings = if (flowControl) wtOn else wtLimits(bidi = 0, uni = 0, data = 0),
                        serverQuic = smallWindow(stream = 20_000, connection = 5_000),
                        clientQlog = sizes,
                    ).useScoped { p ->
                        val (client, server) = sessions(p)
                        val other = p.client.quic.openUni()
                        other.output.writeFully(VarInt.encode(StreamType.WT_UNI) + VarInt.encode(client.sessionId))
                        val out = client.openUni() as WtStreamImpl
                        awaitUnaccepted(server, 2)
                        var first = true
                        out.beforeWriteForTest = {
                            if (first) other.output.writeFully(ByteArray((other.sendCredit() - 1_000).toInt()))
                            first = false
                        }
                        out.output.writeFully(pattern(16_384))
                        out.output.flush()
                        // all the write got is with the peer, so the first offset is met by the watch on it, not by the pump
                        awaitCondition("the write waiting with a part of it delivered") {
                            val sent = out.pumpedForTest
                            sent > 0 && out.st.sendCredit() == 0L && out.st.sendReleased!!.value >= 3 + sent
                        }
                        val raised = CompletableDeferred<Unit>()
                        out.beforeSettleForTest = { if (raised.complete(Unit)) out.reset(9, reliableOffset = 16_000) }
                        // one byte more than was sent: with it at the peer, the write still waits for all the rest
                        out.reset(5, reliableOffset = out.pumpedForTest + 1)
                        val read = withTimeout(5.seconds) { server.acceptUni() }
                        assertEquals(other.id, read.streamId)
                        val reader = async { runCatching { read.input.readByteArray(5_000) } }
                        withTimeout(5.seconds) { raised.await() }
                        val (got, code) = prefixAndReset(withTimeout(10.seconds) { server.acceptUni() })
                        reader.cancel()
                        assertEquals(9L, code)
                        assertTrue(got.size >= 16_000, "${got.size} bytes before the reset")
                        assertContentEquals(pattern(got.size), got)
                        assertEquals(listOf(3L + 16_000), sizes.sizes.distinct())
                    }
            }
        }

    /**
     * The application's write buffer belongs to its writer: a reset with a reliable offset from another coroutine closes
     * the output without touching what a write in progress put there. What the writer flushed is delivered up to the
     * offset; the rest was not written as far as the reset goes, and the writer's next write fails.
     */
    @OptIn(io.ktor.utils.io.InternalAPI::class)
    @Test
    fun negative_aReliableResetLeavesTheWritersBufferAlone() =
        h3Test {
            for (offset in listOf(2L, 100L)) {
                val sizes = SentReliableSizes()
                H3Pair.open(clientSettings = wtOn, serverSettings = wtOn, clientQlog = sizes).useScoped { p ->
                    val (client, server) = sessions(p)
                    val out = client.openUni() as WtStreamImpl
                    out.output.writeFully("hello".encodeToByteArray())
                    out.output.flush()
                    awaitCondition("the flushed bytes handed to the transport") { out.pumpedForTest == 5L }
                    val held = out.output.writeBuffer // a write that has its buffer and is not done
                    held.write("abc".encodeToByteArray())
                    out.reset(5, reliableOffset = offset)
                    assertEquals(3L, (held as kotlinx.io.Buffer).size, "the writer's bytes stay in its buffer")
                    held.write("def".encodeToByteArray())
                    assertEquals("abcdef", held.copy().readString())
                    assertFailsWith<kotlinx.io.IOException> { out.output.writeFully("more".encodeToByteArray()) }
                    val (got, code) = prefixAndReset(withTimeout(10.seconds) { server.acceptUni() })
                    assertEquals(5L, code)
                    val kept = minOf(offset, 5L)
                    assertContentEquals("hello".encodeToByteArray().copyOf(kept.toInt()), got.copyOf(kept.toInt()))
                    awaitCondition("the RESET_STREAM_AT") { sizes.sizes.isNotEmpty() }
                    assertEquals(listOf(3L + kept), sizes.sizes.distinct())
                }
            }
        }

    /**
     * Writers on other threads, reset at any point of their writes: every stream delivers an unbroken prefix of what was
     * written, at least up to the offset or what was flushed, then the application's code; the writer meets a closed
     * channel and nothing else.
     */
    @Test fun negative_aReliableResetBesideAWriterDeliversAnUnbrokenPrefix() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val (client, server) = sessions(p)
                val all = pattern(60_000)
                repeat(60) { round ->
                    val out = client.openUni() as WtStreamImpl
                    val flushed = kotlinx.coroutines.CompletableDeferred<Unit>()
                    val writer =
                        async(kotlinx.coroutines.Dispatchers.Default) {
                            var at = 0
                            runCatching {
                                while (at < all.size) {
                                    val n = minOf(1 + (at * 7 + round) % 997, all.size - at)
                                    out.output.writeFully(all, at, at + n)
                                    at += n
                                    if (at > 2_000 && !flushed.isCompleted) {
                                        out.output.flush()
                                        flushed.complete(Unit)
                                    }
                                }
                            }.exceptionOrNull()
                        }
                    flushed.await()
                    out.reset(5, reliableOffset = 2_000)
                    val failure = withTimeout(10.seconds) { writer.await() }
                    if (failure != null) assertTrue(failure is kotlinx.io.IOException, "round $round: $failure")
                    val (got, code) = prefixAndReset(withTimeout(10.seconds) { server.acceptUni() })
                    assertEquals(5L, code, "round $round")
                    assertTrue(got.size >= 2_000, "round $round: ${got.size} bytes")
                    assertContentEquals(all.copyOf(got.size), got, "round $round")
                }
            }
        }

    /** A negative offset is refused before anything happens; the stream still writes and ends. */
    @Test fun negative_aNegativeOffsetIsRefused() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val (client, server) = sessions(p)
                val out = client.openUni()
                assertFailsWith<IllegalArgumentException> { out.reset(1, reliableOffset = -1) }
                out.output.writeFully("ok".encodeToByteArray())
                out.output.flushAndClose()
                val st = withTimeout(10.seconds) { server.acceptUni() }
                assertContentEquals("ok".encodeToByteArray(), withTimeout(10.seconds) { st.input.readAllBytesOf() })
            }
        }

    /**
     * A draft-02 session has no RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset section 3: "An endpoint MUST NOT
     * send a RESET_STREAM_AT frame unless the peer advertised support"): an offset above 0 is refused with
     * IllegalStateException and resets nothing; offset 0 is the plain reset, RESET_STREAM.
     *
     * Every packet of the client is lost until the packet carrying the stream's bytes was lost (awaited after the refused
     * call; the packets are plaintext, so the drop sees the bytes): only retransmission brings the header and the bytes
     * then, and they reach the server because nothing was reset (the refused call's code, 4, never arrives either). The plain reset
     * goes only once the server has the stream: RESET_STREAM ends the retransmission of the header too (RFC 9000 section
     * 3.1), and draft-ietf-webtrans-http3-02 section 4.3 accepts that: "resetting a stream may result in that data being
     * discarded. Because of that, WebTransport application error codes are best effort, as the WebTransport stack is not
     * always capable of associating the reset code with a session."
     */
    @Test fun negative_aReliableOffsetWithoutResetStreamAtIsRefused() =
        h3Test {
            val draft02Only = setOf(SettingsId.WT_ENABLED_DRAFT17, SettingsId.WT_ENABLED_DRAFT16, SettingsId.WT_MAX_SESSIONS_DRAFT14)
            H3Session.createdForTest = { it.ourSettingsForTest = { l -> l.filter { (id, _) -> id !in draft02Only } } }
            try {
                H3Pair
                    .open(clientSettings = wtOn, serverSettings = wtOn, serverQuic = QuicConfig.Default, clientQuic = QuicConfig.Default)
                    .useScoped { p ->
                        val (client, server) = sessions(p)
                        assertEquals(WtVersion.Draft02, (client as WtSessionImpl).version)
                        val clientAddr =
                            p.client.quic.paths
                                .first()
                                .localAddress
                        val bytes = "refused-offset".encodeToByteArray()
                        val lost = CompletableDeferred<Unit>()
                        p.quic.net.drop = { from, _, datagram ->
                            (from == clientAddr).also { if (it && datagram.holds(bytes)) lost.complete(Unit) }
                        }
                        val out = client.openUni()
                        out.output.writeFully(bytes)
                        out.output.flush()
                        assertFailsWith<IllegalStateException> { out.reset(4, reliableOffset = 2) }
                        withTimeout(10.seconds) { lost.await() }
                        p.quic.net.drop = null
                        val st = withTimeout(10.seconds) { server.acceptUni() }
                        assertContentEquals(bytes, withTimeout(10.seconds) { st.input.readByteArray(bytes.size) })
                        out.reset(3, reliableOffset = 0)
                        val (_, code) = prefixAndReset(st)
                        assertEquals(3L, code)
                    }
            } finally {
                H3Session.createdForTest = null
            }
        }
}

/** [n] bytes in which a lost, repeated or moved piece shows. */
private fun pattern(n: Int): ByteArray = ByteArray(n) { (it * 31 + it / 251).toByte() }

private suspend fun io.ktor.utils.io.ByteReadChannel.readAllBytesOf(): ByteArray {
    var all = ByteArray(0)
    val buf = ByteArray(1024)
    while (true) {
        val n = readAvailable(buf, 0, buf.size)
        if (n < 0) return all
        all += buf.copyOf(n)
    }
}

/** Whether [part] occurs in this array. */
private fun ByteArray.holds(part: ByteArray): Boolean = (0..size - part.size).any { i -> part.indices.all { this[i + it] == part[it] } }
