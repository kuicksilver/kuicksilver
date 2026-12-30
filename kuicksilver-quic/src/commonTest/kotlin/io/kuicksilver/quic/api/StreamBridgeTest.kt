// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.ktor.utils.io.cancel
import io.ktor.utils.io.close
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readByte
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QlogSink
import io.kuicksilver.quic.QlogTrace
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.receivedAll
import io.kuicksilver.quic.sendCredit
import io.kuicksilver.testkit.virtualTest
import io.kuicksilver.tls.TlsRole
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlinx.io.readByteArray
import kotlin.concurrent.Volatile
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class StreamBridgeTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun <T> causes(t: Throwable): Sequence<Throwable> = generateSequence(t) { it.cause }

    @Test fun slowReaderBackpressureNoGrowth() =
        virtualTest {
            ApiPair.open().use { p ->
                withTimeout(90.seconds) {
                    val (c, s) = p.connect()
                    val total = 32 shl 20
                    val data = ByteArray(total) { (it * 7).toByte() } // more than the send buffer (4 MiB) plus the peer's window can hold
                    val writer =
                        async {
                            val st = c.openBidi()
                            st.output.writeFully(data, 0, data.size)
                            st.output.flushAndClose()
                            st
                        }
                    val st = s.acceptStream()
                    pass(5.seconds)
                    // the reader takes nothing, so the windows it advertised at the start are all the sender may use: 512 KiB of
                    // the stream's, within 768 KiB of the connection's. The sender's own count is what flow control holds back
                    // (the receiver's bytes in flight, asserted here before, are its acknowledgements: always next to nothing)
                    val window = 786_432L
                    val sent = c.stats.bytesSent
                    assertTrue(sent < 2 * window, "the sender is held by flow control: $sent bytes sent of $total while the reader sleeps")
                    val received = s.stats.bytesReceived
                    assertTrue(received < 2 * window, "the receiver holds no more than it gave credit for: $received bytes")
                    assertTrue(received >= 524_288L, "and the stream's window was used: $received bytes")
                    assertFalse(writer.isCompleted, "writer blocked while the reader sleeps")
                    assertContentEquals(data, st.input.readExactly(total))
                    writer.await()
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun cancelledReaderSendsStopSendingConnectionSurvives() =
        virtualTest {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openBidi()
                    st.output.writeFully(byteArrayOf(1), 0, 1)
                    st.output.flush()
                    val ss = s.acceptStream()
                    ss.input.readExactly(1)
                    assertFailsWith<TimeoutCancellationException> { withTimeout(5.seconds) { ss.input.readByte() } }
                    ss.input.cancel() // the reader gives up the stream
                    val e =
                        assertFailsWith<Throwable> {
                            repeat(100) {
                                st.output.writeFully(ByteArray(1000), 0, 1000)
                                st.output.flush()
                                delay(20)
                            }
                        }
                    assertTrue(
                        causes<Throwable>(e).any {
                            it is QuicException.StreamError.Stopped && it.code == 0L &&
                                it.initiator == Initiator.Peer
                        },
                        "$e",
                    )
                    val again = c.openBidi()
                    again.output.writeFully(byteArrayOf(2), 0, 1)
                    again.output.flushAndClose()
                    assertContentEquals(byteArrayOf(2), s.acceptStream().input.readExactly(1))
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun outputCloseWithCauseSendsResetStream() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openBidi()
                    st.output.writeFully(byteArrayOf(1), 0, 1)
                    st.output.flush()
                    val ss = s.acceptStream()
                    ss.input.readExactly(1)
                    st.output.close(IllegalStateException("give up"))
                    val e = assertFailsWith<Throwable> { withTimeout(10.seconds) { ss.input.readExactly(1) } }
                    assertTrue(
                        causes<Throwable>(e).any {
                            it is QuicException.StreamError.Reset &&
                                it.code == 0L &&
                                it.initiator == Initiator.Peer
                        },
                        "$e",
                    )
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun resetSurfacesAsStreamErrorReset() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openBidi()
                    st.output.writeFully(byteArrayOf(1), 0, 1)
                    st.output.flush()
                    val ss = s.acceptStream()
                    ss.input.readExactly(1)
                    st.reset(7)
                    val e = assertFailsWith<Throwable> { withTimeout(10.seconds) { ss.input.readExactly(1) } }
                    val r = causes<Throwable>(e).filterIsInstance<QuicException.StreamError.Reset>().first()
                    assertEquals(st.id, r.streamId)
                    assertEquals(7L, r.code)
                    assertEquals(Initiator.Peer, r.initiator)
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun finDeliversEof() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openBidi()
                    st.output.writeFully(byteArrayOf(9), 0, 1)
                    st.output.flushAndClose()
                    val ss = s.acceptStream()
                    assertContentEquals(byteArrayOf(9), ss.input.readExactly(1))
                    assertTrue(ss.input.readAvailable(ByteArray(4), 0, 4) < 0, "EOF after FIN")
                    c.close()
                    s.close()
                }
            }
        }

    /**
     * A connection that ends before the peer's FIN is not an end of stream: `readAvailable` throws the connection's reason
     * instead of returning -1, which the interop client took for a complete download (0.2.0 release gate).
     */
    @Test fun connectionClosedByPeerFailsReads() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openBidi()
                    st.output.writeFully(byteArrayOf(1), 0, 1)
                    st.output.flush()
                    val ss = s.acceptStream()
                    ss.input.readExactly(1)
                    c.close(7, "boom")
                    val e = assertFailsWith<Throwable> { withTimeout(10.seconds) { ss.input.readAvailable(ByteArray(4), 0, 4) } }
                    val lost = causes<Throwable>(e).filterIsInstance<QuicException.ConnectionLost.ApplicationClosed>().first()
                    assertEquals(7L, lost.code)
                    assertEquals(Initiator.Peer, lost.initiator)
                    assertFalse(ss.input.isClosedForRead, "a failed stream is not at its end")
                    assertIs<QuicException.ConnectionLost>(ss.input.closedCause)
                    // every later read fails the same way: the truncation cannot be missed by a second loop
                    assertFailsWith<Throwable> { ss.input.readAvailable(ByteArray(4), 0, 4) }
                    assertFailsWith<Throwable> { ss.input.readByte() }
                    s.close()
                }
            }
        }

    /** Our own close (a protocol violation we detected, an idle timeout) fails the reads of our streams the same way. */
    @Test fun localCloseFailsReads() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openBidi()
                    st.output.writeFully(byteArrayOf(1), 0, 1)
                    st.output.flush()
                    val ss = s.acceptStream()
                    ss.input.readExactly(1)
                    s.close(3, "local")
                    val e = assertFailsWith<Throwable> { withTimeout(10.seconds) { ss.input.readAvailable(ByteArray(4), 0, 4) } }
                    val lost = causes<Throwable>(e).filterIsInstance<QuicException.ConnectionLost.ApplicationClosed>().first()
                    assertEquals(3L, lost.code)
                    assertEquals(Initiator.Local, lost.initiator)
                    c.close()
                }
            }
        }

    /** `resetStreamAtEnabled` tells the application that both sides advertised `reset_stream_at` (WebTransport needs it). */
    @Test fun resetStreamAtEnabledWhenBothSidesAdvertiseIt() =
        runBlocking {
            val on = quicConfig { expert { resetStreamAt = true } }
            ApiPair.open(serverQuic = on).use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect(on)
                    assertTrue(c.resetStreamAtEnabled)
                    assertTrue(s.resetStreamAtEnabled)
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun negative_resetStreamAtNotEnabledWithOneSideOnly() =
        runBlocking {
            ApiPair.open(serverQuic = quicConfig { expert { resetStreamAt = true } }).use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    assertFalse(c.resetStreamAtEnabled)
                    assertFalse(s.resetStreamAtEnabled)
                    c.close()
                    s.close()
                }
            }
        }

    /** RESET_STREAM_AT through the stream API: the reader gets exactly the reliable bytes, then the reset (never -1). */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    @Test
    fun resetAtDeliversThePrefixThenTheReset() =
        runBlocking {
            val on = io.kuicksilver.quic.quicConfig { expert { resetStreamAt = true } }
            ApiPair.open(serverQuic = on).use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect(on)
                    val st = c.openUni()
                    val data = ByteArray(100_000) { it.toByte() }
                    st.output.writeFully(data, 0, data.size)
                    st.output.flush()
                    st.resetAt(5, 70_000)
                    val ss = s.acceptStream()
                    // bytes read before the reset arrived may go past the reliable size; the reliable ones always arrive
                    val got = kotlinx.io.Buffer()
                    val buf = ByteArray(8192)
                    val e =
                        assertFailsWith<Throwable> {
                            withTimeout(10.seconds) {
                                while (true) {
                                    val n = ss.input.readAvailable(buf, 0, buf.size)
                                    if (n < 0) error("-1: a reset stream read as complete")
                                    got.write(buf, 0, n)
                                }
                            }
                        }
                    assertTrue(causes<Throwable>(e).any { it is QuicException.StreamError.Reset && it.code == 5L }, "$e")
                    val bytes = got.readByteArray()
                    assertTrue(bytes.size >= 70_000, "${bytes.size} bytes")
                    assertContentEquals(data.copyOf(bytes.size), bytes)
                    c.close()
                    s.close()
                }
            }
        }

    /** RESET_STREAM mid-stream: `readAvailable` throws the reset, never -1. */
    @Test fun resetMidStreamFailsReadAvailable() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openBidi()
                    st.output.writeFully(byteArrayOf(1), 0, 1)
                    st.output.flush()
                    val ss = s.acceptStream()
                    ss.input.readExactly(1)
                    st.reset(7)
                    val e = assertFailsWith<Throwable> { withTimeout(10.seconds) { ss.input.readAvailable(ByteArray(4), 0, 4) } }
                    val r = causes<Throwable>(e).filterIsInstance<QuicException.StreamError.Reset>().first()
                    assertEquals(7L, r.code)
                    assertEquals(Initiator.Peer, r.initiator)
                    assertFalse(ss.input.isClosedForRead, "a reset stream is not at its end")
                    c.close()
                    s.close()
                }
            }
        }

    /** A FIN whose data was all read is the end of the stream, and stays so when the connection ends afterwards. */
    @Test fun finThenConnectionLossStaysEof() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openBidi()
                    st.output.writeFully(byteArrayOf(9), 0, 1)
                    st.output.flushAndClose()
                    val ss = s.acceptStream()
                    assertContentEquals(byteArrayOf(9), ss.input.readExactly(1))
                    assertTrue(ss.input.readAvailable(ByteArray(4), 0, 4) < 0, "EOF after FIN")
                    assertTrue(ss.input.isClosedForRead)
                    assertEquals(null, ss.input.closedCause)
                    c.close(7, "boom")
                    s.closed.await()
                    assertTrue(ss.input.readAvailable(ByteArray(4), 0, 4) < 0, "still EOF after the connection ended")
                    assertEquals(null, ss.input.closedCause)
                    s.close()
                }
            }
        }

    /**
     * Data and FIN, then CONNECTION_CLOSE right behind them (Firefox closing a WebTransport session), all received before
     * the application reads: the connection's end takes none of it, the stream reads whole and ends cleanly.
     */
    @Test fun dataAndFinThenConnectionCloseReadWholeThenEof() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openBidi()
                    st.output.writeFully(byteArrayOf(1), 0, 1)
                    st.output.flush()
                    val ss = s.acceptStream()
                    ss.input.readExactly(1)
                    val data = ByteArray(1000) { (it * 3).toByte() } // one packet: all of it leaves before the close
                    st.output.writeFully(data, 0, data.size)
                    st.output.flushAndClose()
                    c.close(7, "bye")
                    s.closed.await() // the close was processed before any read below
                    assertContentEquals(data, ss.input.readExactly(data.size))
                    assertTrue(ss.input.readAvailable(ByteArray(4), 0, 4) < 0, "EOF: the FIN came before the close")
                    assertTrue(ss.input.isClosedForRead)
                    assertEquals(null, ss.input.closedCause)
                }
            }
        }

    /**
     * [receivedAll]: false while the FIN is missing; true once it arrived after every byte, also when it comes alone behind
     * bytes nobody read yet (no new readable bytes for the core to report); and it is final when the connection's end is
     * seen, for the stream that came whole and for the one cut short.
     */
    @Test fun receivedAllFollowsTheFinAndOutlivesTheClose() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openBidi()
                    st.output.writeFully(byteArrayOf(1, 2, 3), 0, 3)
                    st.output.flush()
                    val whole = s.acceptStream()
                    val other = c.openBidi()
                    other.output.writeFully(byteArrayOf(9), 0, 1)
                    other.output.flush()
                    val cut = s.acceptStream()
                    assertFalse(whole.receivedAll, "no FIN yet")
                    st.output.flushAndClose() // the FIN alone
                    withTimeout(5.seconds) { while (!whole.receivedAll) yield() }
                    c.close(7, "bye")
                    s.closed.await()
                    assertTrue(whole.receivedAll)
                    assertFalse(cut.receivedAll, "a stream cut short by the close")
                    assertContentEquals(byteArrayOf(1, 2, 3), whole.input.readExactly(3))
                    assertTrue(whole.input.readAvailable(ByteArray(4), 0, 4) < 0)
                    assertTrue(whole.receivedAll, "read to its end")
                }
            }
        }

    /** Data without a FIN, then CONNECTION_CLOSE: the bytes received are read, then reads fail with the connection's end. */
    @Test fun dataWithoutFinThenConnectionCloseReadsTheBytesThenFails() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openBidi()
                    st.output.writeFully(byteArrayOf(1), 0, 1)
                    st.output.flush()
                    val ss = s.acceptStream()
                    ss.input.readExactly(1)
                    st.output.writeFully(byteArrayOf(2, 3, 4), 0, 3)
                    st.output.flush()
                    c.close(7, "bye")
                    s.closed.await()
                    assertContentEquals(byteArrayOf(2, 3, 4), ss.input.readExactly(3))
                    val e = assertFailsWith<Throwable> { ss.input.readAvailable(ByteArray(4), 0, 4) }
                    val lost = causes<Throwable>(e).filterIsInstance<QuicException.ConnectionLost.ApplicationClosed>().first()
                    assertEquals(7L, lost.code)
                    assertFalse(ss.input.isClosedForRead, "a stream cut short is not at its end")
                    assertIs<QuicException.ConnectionLost>(ss.input.closedCause)
                    assertFailsWith<Throwable> { ss.input.readByte() }
                    s.close()
                }
            }
        }

    /**
     * A reader already waiting when the connection goes, with nothing more held: its read fails with the connection's end,
     * never answers as if the stream had ended (readAvailable 0 or -1 made an HTTP/3 body look complete).
     */
    @Test fun waitingReaderFailsWhenTheConnectionGoes() =
        virtualTest {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openBidi()
                    st.output.writeFully(byteArrayOf(1), 0, 1)
                    st.output.flush()
                    val ss = s.acceptStream()
                    ss.input.readExactly(1)
                    val read = async { runCatching { ss.input.readAvailable(ByteArray(4), 0, 4) } }
                    assertFailsWith<TimeoutCancellationException> { withTimeout(5.seconds) { read.await() } } // it waits
                    c.close(7, "bye")
                    val r = read.await()
                    val e = assertNotNull(r.exceptionOrNull(), "the waiting read answered ${r.getOrNull()}")
                    assertTrue(causes<Throwable>(e).any { it is QuicException.ConnectionLost.ApplicationClosed }, "$e")
                    s.close()
                }
            }
        }

    /**
     * A reader waiting when RESET_STREAM_AT arrives with everything up to its reliable size already read: the read fails with
     * the reset, never answers as if the stream had ended.
     */
    @Test fun waitingReaderFailsOnResetAtOfWhatItRead() =
        virtualTest {
            val on = io.kuicksilver.quic.quicConfig { expert { resetStreamAt = true } }
            ApiPair.open(serverQuic = on).use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect(on)
                    val st = c.openUni()
                    st.output.writeFully(ByteArray(10) { it.toByte() }, 0, 10)
                    st.output.flush()
                    val ss = s.acceptStream()
                    ss.input.readExactly(10)
                    val read = async { runCatching { ss.input.readAvailable(ByteArray(4), 0, 4) } }
                    assertFailsWith<TimeoutCancellationException> { withTimeout(5.seconds) { read.await() } }
                    st.resetAt(5, 10)
                    val r = read.await()
                    val e = assertNotNull(r.exceptionOrNull(), "the waiting read answered ${r.getOrNull()}")
                    assertTrue(causes<Throwable>(e).any { it is QuicException.StreamError.Reset && it.code == 5L }, "$e")
                    c.close()
                    s.close()
                }
            }
        }

    /** A reset before the close still fails the reads at once: the data it abandons is not delivered (RFC 9000 section 3.2). */
    @Test fun resetThenConnectionCloseFailsAtOnce() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openBidi()
                    st.output.writeFully(byteArrayOf(1), 0, 1)
                    st.output.flush()
                    val ss = s.acceptStream()
                    ss.input.readExactly(1)
                    st.output.writeFully(byteArrayOf(2, 3, 4), 0, 3)
                    st.output.flush()
                    st.reset(5)
                    c.close(7, "bye")
                    s.closed.await()
                    val e = assertFailsWith<Throwable> { ss.input.readAvailable(ByteArray(4), 0, 4) }
                    assertTrue(causes<Throwable>(e).any { it is QuicException.StreamError.Reset && it.code == 5L }, "$e")
                }
            }
        }

    /**
     * Data still buffered in the channel (written without a flush: `output` is auto-flushing, so `writeFully` sends at once)
     * leaves with the FIN in one STREAM frame on `flushAndClose`: no FIN-only frame in a packet of its own after the data
     * (interop `zerortt` with quiche: its hq server handled one FIN-only read per pass and left the last nine 0-RTT requests
     * unanswered).
     *
     * The stream's first transmission is what is asserted, not the number of packets with a STREAM frame: a PTO probe or a
     * loss resends the frame (RFC 9002 section 6.2.4), and a host slow enough for the probe to leave before the server's
     * ACK came counted two (CI run 50399913365, Android 7.0 AVD); [probeResendingTheFrameKeepsTheContract] holds the ACKs
     * back to make that probe every time.
     */
    @OptIn(io.ktor.utils.io.InternalAPI::class)
    @Test
    fun flushAndCloseSendsDataAndFinInOnePacket() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val sink = PacketsWithStreamFrames()
                    val (c, s) = p.connect(quicConfig { qlog = sink })
                    val st = c.openBidi()
                    val req = "GET /a-file-name\r\n".encodeToByteArray()
                    st.output.writeBuffer.write(req, 0, req.size)
                    st.output.flushAndClose()
                    val ss = s.acceptStream()
                    assertContentEquals(req, ss.input.readExactly(req.size))
                    assertTrue(ss.input.readAvailable(ByteArray(4), 0, 4) < 0, "EOF after FIN")
                    sink.assertDataAndFinInOneFrame(st.id, req.size)
                    c.close()
                    s.close()
                }
            }
        }

    /**
     * The server's ACKs held back until the client's PTO resent the stream: a second packet with a STREAM frame, and the
     * first transmission still carried the data and the FIN in one frame (the count the test above asserted before failed
     * here every time). The resend may split them, by design ([io.kuicksilver.quic.stream.SendStream.nextRange]).
     */
    @OptIn(io.ktor.utils.io.InternalAPI::class)
    @Test
    fun probeResendingTheFrameKeepsTheContract() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val sink = PacketsWithStreamFrames()
                    val (c, s) = p.connect(quicConfig { qlog = sink })
                    p.net.hold(p.clientIo.localAddress)
                    val st = c.openBidi()
                    val req = "GET /a-file-name\r\n".encodeToByteArray()
                    st.output.writeBuffer.write(req, 0, req.size)
                    st.output.flushAndClose()
                    val ss = s.acceptStream()
                    assertContentEquals(req, ss.input.readExactly(req.size))
                    sink.sent.first { it >= 2 } // the probe: no ACK reached the client (or a record could not be read)
                    sink.assertReadable()
                    p.net.release(p.clientIo.localAddress)
                    assertTrue(ss.input.readAvailable(ByteArray(4), 0, 4) < 0, "EOF after FIN")
                    sink.assertDataAndFinInOneFrame(st.id, req.size)
                    assertTrue(sink.packets.size >= 2, "the frame was resent: ${sink.packets}")
                    c.close()
                    s.close()
                }
            }
        }

    /**
     * Requests closed together on many streams share packets: each `flushAndClose` hands its data and FIN to the core and
     * lets the closes already queued on the loop do the same before the packet is built (interop `zerortt`: one 303-byte
     * packet per request filled the initial window before the last 0-RTT requests left, and the runner counts what then
     * went in 1-RTT).
     *
     * The closes are queued on the loop's dispatcher before any of them runs: that is the case the yield covers. Calls that
     * reach the loop from another thread one by one share packets only as far as they arrive before the first close's turn
     * comes back, which depends on thread scheduling (on a loaded macOS host 21 of 30 runs took 3 packets when the ten
     * closes were dispatched from the test's thread).
     *
     * As above, the packets of the streams' first transmissions are counted, not every packet with a STREAM frame: a probe
     * that resends them is a second one ([probeResendingTheFrameKeepsTheContract]).
     */
    @OptIn(io.ktor.utils.io.InternalAPI::class)
    @Test
    fun concurrentClosesShareAPacket() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val sink = PacketsWithStreamFrames()
                    val (c, s) = p.connect(quicConfig { qlog = sink })
                    val req = "GET /a-file-name-of-some-length\r\n".encodeToByteArray()
                    val streams = List(10) { c.openBidi().also { it.output.writeBuffer.write(req, 0, req.size) } }
                    val loop = (streams[0] as io.kuicksilver.quic.runtime.StreamRuntime).loop.dispatcher
                    withContext(loop) { streams.map { st -> async { st.output.flushAndClose() } }.forEach { it.await() } }
                    repeat(10) { assertContentEquals(req, s.acceptStream().input.readExactly(req.size)) }
                    for (st in streams) sink.assertDataAndFinInOneFrame(st.id, req.size)
                    val firsts = streams.map { st -> sink.firstPacketOf(st.id) }.toSet()
                    assertEquals(1, firsts.size, "10 requests first sent in packets $firsts")
                    c.close()
                    s.close()
                }
            }
        }

    /** The client's sent packets that carry a STREAM frame, with those frames, in the order they were sent. */
    private class PacketsWithStreamFrames : QlogSink {
        class Frame(
            val id: Long,
            val offset: Long,
            val length: Int,
            val fin: Boolean,
        ) {
            override fun toString() = "stream $id [$offset, +$length)${if (fin) " fin" else ""}"
        }

        class Packet(
            val pn: Long,
            val frames: List<Frame>,
        ) {
            override fun toString() = "#$pn $frames"
        }

        // the client's loop writes, the test's thread reads: a new list per packet, published whole
        @Volatile var packets: List<Packet> = emptyList()
            private set

        /** A record that could not be read: the packets after it are missing. */
        @Volatile var broken: Throwable? = null

        /** How many there are so far, to wait for one; a record that could not be read wakes the waiter too. */
        val sent = MutableStateFlow(0)

        /** The number of the packet that first carried a STREAM frame of stream [id]. */
        fun firstPacketOf(id: Long): Long {
            val first = packets.firstOrNull { p -> p.frames.any { it.id == id } }
            return assertNotNull(first, "stream $id sent nothing: $packets").pn
        }

        /** Every record so far could be read. */
        fun assertReadable() {
            broken?.let { throw AssertionError("a qlog record could not be read", it) }
        }

        /**
         * Stream [id]'s first STREAM frame carried all its [size] bytes and the FIN: the frames after it, a probe's or a
         * loss's, can only resend those bytes.
         */
        fun assertDataAndFinInOneFrame(
            id: Long,
            size: Int,
        ) {
            assertReadable()
            val frames = packets.flatMap { p -> p.frames.filter { it.id == id } }
            val first = assertNotNull(frames.firstOrNull(), "stream $id sent nothing: $packets")
            assertTrue(first.offset == 0L && first.length == size && first.fin, "data and FIN in one frame first: $packets")
        }

        override fun open(
            odcidHex: String,
            role: TlsRole,
        ): QlogTrace? =
            if (role != TlsRole.Client) {
                null
            } else {
                object : QlogTrace {
                    override fun write(record: String) {
                        if (!record.contains("packet_sent") || !record.contains("\"frame_type\":\"stream\"")) return
                        // a throw here would end the trace in silence (QlogTrace.write) and hide the packets after it
                        try {
                            add(record)
                        } catch (e: Throwable) {
                            if (broken == null) broken = e
                            sent.value = Int.MAX_VALUE
                        }
                    }

                    override fun close() {}
                }
            }

        private fun add(record: String) {
            val json =
                io.kuicksilver.quic.qlog.StrictJson
                    .parse(record.trim('\u001e', '\n')) as Map<*, *>
            val data = json["data"] as Map<*, *>
            val pn = ((data["header"] as Map<*, *>)["packet_number"] as Double).toLong()
            val frames =
                (data["frames"] as List<*>).map { it as Map<*, *> }.filter { it["frame_type"] == "stream" }.map {
                    Frame(
                        (it["stream_id"] as Double).toLong(),
                        (it["offset"] as Double).toLong(),
                        (it["length"] as Double).toInt(),
                        it["fin"] == true,
                    )
                }
            packets = packets + Packet(pn, frames)
            sent.value = packets.size
        }
    }

    @Test fun cancelledFlushLosesNoBytes() =
        virtualTest {
            ApiPair.open().use { p ->
                withTimeout(60.seconds) {
                    // a flush cancelled while the core's send buffer is full keeps every byte it had not handed over
                    val (c, s) = p.connect()
                    val st = c.openBidi()
                    val chunk = 48 * 1024
                    var next = 0

                    fun chunkOf(i: Int) = ByteArray(chunk) { (i * 31 + it / 7).toByte() }
                    val writer =
                        launch {
                            while (true) {
                                val i = next++
                                st.output.writeFully(chunkOf(i), 0, chunk)
                            }
                        }
                    pass(5.seconds) // the server is not reading
                    assertEquals(0L, st.sendCredit(), "the writer used all its credit")
                    assertTrue(writer.isActive, "it waits, in a flush")
                    writer.cancelAndJoin()
                    val total = next + 20
                    val reader =
                        async {
                            val ss = s.acceptStream()
                            val got = ByteArray(total * chunk)
                            var off = 0
                            while (true) {
                                val n =
                                    ss.input.readAvailable(
                                        got,
                                        off,
                                        got.size - off,
                                    )
                                ; if (n <
                                    0
                                ) {
                                    break
                                }
                                off += n
                                if (off ==
                                    got.size
                                ) {
                                    assertTrue(ss.input.readAvailable(ByteArray(1), 0, 1) < 0, "more bytes than written")
                                    break
                                }
                            }
                            got.copyOf(off)
                        }
                    while (next < total) {
                        val i = next++
                        st.output.writeFully(chunkOf(i), 0, chunk)
                    }
                    st.output.flushAndClose()
                    val got = reader.await()
                    assertEquals(total * chunk, got.size, "received bytes")
                    for (i in 0 until total) assertContentEquals(chunkOf(i), got.copyOfRange(i * chunk, (i + 1) * chunk), "chunk $i")
                    c.close()
                    s.close()
                }
            }
        }
}

private fun assertFalse(
    v: Boolean,
    msg: String,
) = assertTrue(!v, msg)
