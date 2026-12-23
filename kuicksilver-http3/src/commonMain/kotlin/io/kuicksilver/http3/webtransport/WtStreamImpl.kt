// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    io.kuicksilver.annotations.ExperimentalKuicksilverApi::class,
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
    kotlin.concurrent.atomics.ExperimentalAtomicApi::class,
)

package io.kuicksilver.http3.webtransport

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.WebTransportBidiStream
import io.kuicksilver.http3.WebTransportException
import io.kuicksilver.http3.runtime.ApplicationSideFailure
import io.kuicksilver.http3.runtime.H3Session
import io.kuicksilver.http3.runtime.KeptCauseWriteChannel
import io.kuicksilver.http3.runtime.applicationSide
import io.kuicksilver.http3.runtime.handOver
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.awaitSendCredit
import io.kuicksilver.quic.sendCredit
import io.kuicksilver.quic.sentToConnection
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.io.IOException
import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.decrementAndFetch

/**
 * A WebTransport stream past its header (signal or type, then Session ID). The application's [input] and [output] are
 * channels of their own, pumped to and from the QUIC stream, so its errors reach the application in WebTransport terms:
 * the peer's RESET_STREAM as [WebTransportException.StreamReset], its STOP_SENDING as
 * [WebTransportException.StreamStopped], with the application code mapped back from the HTTP/3 space (section 4.4).
 * The input holds at most one 16 KiB chunk besides what the application has not read ([WtInput]): the transport's stream
 * window holds the peer back beyond that, and with flow control the credit follows what the application read. The output
 * buffers what ktor-io's `ByteChannel` holds before a writer suspends (1 MiB) plus one chunk. The application cancelling
 * [input] sends STOP_SENDING, and cancelling [output] RESET_STREAM_AT keeping our header (section 4.4), with application
 * code 0.
 */
internal class WtStreamImpl(
    private val scope: CoroutineScope,
    internal val st: QuicStream,
    private val readable: Boolean,
    internal val writable: Boolean,
    /** Bytes of the stream header we wrote (signal or type, Session ID); 0 for a stream the peer opened. */
    private val headerLength: Int,
    private val onDone: (WtStreamImpl) -> Unit,
    /** The session's flow control (draft-ietf-webtrans-http3-17 section 5) for our bytes, or null when it is not enabled. */
    private val flow: WtSessionFlow? = null,
    /** The count of the peer's bytes on [input] against the session's limit, or null without flow control. */
    private val inCount: WtInCount? = null,
    /** The session's turns at, and its share of, the connection's send buffer (draft-17 section 8), with flow control. */
    private val turns: WtSendTurns? = null,
    /** RESET_STREAM_AT is on for the connection (`reset_stream_at` on both sides): a reset may keep a reliable offset. */
    private val reliableResets: Boolean = false,
    /** The highest application code of a reset or STOP_SENDING, either way ([WtVersion.maxStreamErrorCode]). */
    private val maxCode: Long = WtErrorCodes.MAX_APPLICATION_CODE,
) : WebTransportBidiStream {
    override val streamId: Long get() = st.id
    private val outCh = ByteChannel()

    /**
     * The application cancelling its input stops the peer at once (code 0), not only when the peer sends more; what it read
     * goes to the session's flow control as consumed, from the session's dispatcher.
     */
    private val inCh: WtInput =
        WtInput(
            onRead = { n -> if (inCount != null) scope.launch { inCount.read(n) } },
            onCancel = {
                if (readable && inPump?.isCompleted == false) {
                    runCatching { st.stopSending(WtErrorCodes.toHttp3(0)) }
                    inPump.cancel()
                }
            },
        )
    override val input: ByteReadChannel get() = inCh

    // a writer's cancellation (ktor's `writer {}` under a cancelled job) resets the stream, never ends it with a FIN
    private val keptOutput = KeptCauseWriteChannel(outCh)
    override val output: ByteWriteChannel get() = keptOutput
    private val inPump: Job?
    private val outPump: Job?

    /** Body bytes taken from the session's credit (flow control; session dispatcher only). */
    private var outCounted = 0L

    /** Body bytes whose write to the transport returned (written by the output pump only), for a transport that counts none. */
    @Volatile private var written = 0L

    /**
     * Body bytes handed to the transport: what it took of the stream less our header, so of a write that waits for the
     * peer's credit the part that went counts too. Read by the output pump and by a reset, on any thread.
     */
    private val pumped: Long get() = st.sentToConnection()?.let { maxOf(0L, it - headerLength) } ?: written

    /** How a reset ends the output: null in [ending] while none was asked for. */
    private sealed interface Ending

    /** A reset with a reliable offset ([reset] with two arguments) that goes once the bytes up to it are handed over. */
    private class PendingReset(
        val code: Long,
        val reliableOffset: Long,
    ) : Ending

    /** The reset is chosen, its code and offset too: who set this sends the frame, and nothing changes it any more. */
    private object Settled : Ending

    /**
     * A later reset may replace a pending one until it is [Settled], from any thread. So whoever finds that a pending reset
     * can go sets [Settled] in place of that very one ([settle]), in one step, and stops the pump only then: a later reset
     * either came first, and the pump goes on to its offset, or finds the stream settled and changes nothing.
     */
    private val ending = AtomicReference<Ending?>(null)

    /** [pumped] (a test hook). */
    internal val pumpedForTest: Long get() = pumped

    /** Test hook: runs before each write of body bytes to the transport, once the credit and the room for it were asked. */
    internal var beforeWriteForTest: (suspend () -> Unit)? = null

    /** Test hook: runs before each wait of the output pump for the peer's QUIC credit, once the pump chose what to write. */
    internal var beforeCreditWaitForTest: (() -> Unit)? = null

    /** Test hook: runs once a pending reset was found ready to go, before it is settled. */
    internal var beforeSettleForTest: (() -> Unit)? = null

    /** Test hook: runs once a reset was settled, before its frame is handed to the transport. */
    internal var settledForTest: (() -> Unit)? = null

    /** Test hook: the output pump ended (the FIN went, or a reset). */
    internal val outputEndedForTest: Boolean get() = outPump?.isCompleted ?: true

    /** Body bytes the pump may still hand to the transport: up to a pending reset's offset, none once one is settled, else any. */
    private fun room(): Long =
        when (val e = ending.load()) {
            null -> Long.MAX_VALUE
            is PendingReset -> e.reliableOffset - pumped
            Settled -> 0
        }

    /**
     * Sends [p] if it is still the pending reset, cut to the bytes handed over, and says whether it did: false when a later
     * reset or the session's end took over, or [p] was settled already.
     */
    private fun settle(p: PendingReset): Boolean {
        beforeSettleForTest?.invoke()
        if (!ending.compareAndSet(p, Settled)) return false
        settledForTest?.invoke()
        runCatching { st.resetAt(p.code, headerLength + minOf(p.reliableOffset, pumped)) }
        return true
    }

    /** Whether the pump has nothing more to write because of a reset; one whose offset is reached is settled here. */
    private fun resetReached(): Boolean {
        while (true) {
            val e = ending.load() ?: return false
            if (e !is PendingReset) return true
            if (pumped < e.reliableOffset) return false
            if (settle(e)) return true
            // a later reset took over just now, and its own offset counts
        }
    }

    /**
     * This stream's place in the session's data credit, made now, when the session hands the stream to the application:
     * the session serves its streams' credit in that order ([WtSessionFlow.Sender]).
     */
    private val credit = if (writable) flow?.sender() else null

    /** This stream's bytes in the session's share of the send buffer. */
    private val account = if (writable) turns?.follow(scope, st, headerLength) else null

    init {
        inPump = if (readable) scope.launch { pumpIn() } else null.also { inCh.finish() }
        outPump = if (writable) scope.launch { pumpOut() } else null.also { outCh.close() }
        // a pump cancelled before it ran (the connection ended first, or the application stopped the stream as it accepted it)
        // still ends its channel, so the application never hangs on it, and abandons the rest: its bytes count as consumed
        // (section 5.6), as when the running pump is cancelled. Counted on the session's dispatcher; a second call changes nothing
        inPump?.invokeOnCompletion { e ->
            if (e != null) {
                inCh.fail(IOException("the WebTransport stream $streamId stopped reading", e))
                if (inCount != null) scope.launch { inCount.abandon() }
            }
        }
        outPump?.invokeOnCompletion { e ->
            if (e !=
                null
            ) {
                outCh.cancel(IOException("the WebTransport stream $streamId stopped writing", e))
            }
            // the stream's place in the session's credit goes when the writer ends, ran or not (one cancelled before it
            // first ran never reaches its own finally); on the session's dispatcher, and a second close changes nothing
            if (credit != null) scope.launch { credit.close() }
        }
        if (flow != null && writable) {
            // section 5.4: a reset stream counts its final size, so both sides agree on the credit it used. Once the size
            // is fixed (our reset, the one answering the peer's STOP_SENDING, or the FIN) the pump takes no more credit (a
            // wait for it ends at once), so what it took and never sent is given back once and for all
            scope.launch {
                val f = runCatching { st.sentFinalSize?.await() }.getOrNull() ?: return@launch
                credit?.close()
                flow.sentFinal(outCounted, maxOf(0L, f - headerLength))
            }
        }
        val pumps = listOfNotNull(inPump, outPump)
        val left = AtomicInt(pumps.size)
        for (p in pumps) {
            p.invokeOnCompletion {
                if (left.decrementAndFetch() == 0) onDone(this)
            }
        }
    }

    private suspend fun pumpIn() {
        val buf = ByteArray(CHUNK)
        try {
            while (true) {
                val n = st.input.readAvailable(buf, 0, buf.size)
                if (n < 0) break
                inCount?.taken(n)
                inCh.deliver(buf.copyOf(n))
            }
            st.input.closedCause?.let { throw it }
            inCh.finish()
            inCount?.delivered()
        } catch (e: CancellationException) {
            inCount?.abandon() // we stopped reading: the rest counts as consumed once its final size is known
            inCh.fail(IOException("the WebTransport stream $streamId stopped reading", e))
            throw e
        } catch (e: Throwable) {
            inCount?.abandon() // reset by the peer, or stopped: nobody reads the rest
            val cause = H3Session.transportCause(e)
            if (cause == null) {
                // the application cancelled its input while the pump wrote into it: stop the peer (code 0)
                runCatching { st.stopSending(WtErrorCodes.toHttp3(0)) }
            }
            // the peer's reset: the bytes the transport delivered before it (with RESET_STREAM_AT, the reliable prefix,
            // draft-17 section 4.4) are still read, then the reset
            if (cause is QuicException.StreamError.Reset) inCh.failAfterData(map(e)) else inCh.fail(map(e))
        }
    }

    private suspend fun pumpOut() {
        val buf = ByteArray(CHUNK)
        try {
            chunks@ while (true) {
                // everything given was written: the place in the session's credit stays only if more bytes are here at once
                credit?.idle()
                if (resetReached()) break // a reset's reliable bytes are all handed over
                val read = applicationSide { outCh.readAvailable(buf, 0, buf.size) }
                if (read < 0) break
                // a reset with a reliable offset may come during any wait of this loop, at or below what was already sent,
                // and a later one may move the offset either way. So the room is asked before every write, and a chunk is
                // never cut to it: the pump goes on to the next chunk only once this one went whole, or it ends with the
                // reset settled, which no later one can change
                var off = 0
                var taken = 0 // of the session's credit, for bytes not written yet
                while (off < read) {
                    if (resetReached()) break@chunks
                    val want = minOf((read - off).toLong(), room()).toInt()
                    if (want <= 0) continue // another reset came in between: look again
                    if (credit != null && taken == 0) {
                        // counted before the write: a reset that cuts the write short is settled by the final size
                        taken = credit.take(want)
                        // the sending half is over (reset, or stopped by the peer): its own failure tells why
                        if (taken == 0) throw st.output.closedCause ?: IOException("WebTransport stream $streamId: sending ended")
                        outCounted += taken
                    }
                    val wrote = write(buf, off, if (credit != null) minOf(want, taken) else want)
                    off += wrote
                    if (credit != null) taken -= wrote
                }
                st.output.handOver()
            }
            if (ending.load() != null) {
                // no FIN: a reset went, or a pending one goes now that the pump ends with all that was flushed handed over,
                // before its offset ([reset] with two arguments)
            } else if (outCh.closedCause != null) {
                // the application cancelled its output: the stream is abandoned, not ended
                abandon(WtErrorCodes.toHttp3(0))
            } else {
                st.output.flushAndClose()
            }
        } catch (thrown: Throwable) {
            val ofApplication = thrown is ApplicationSideFailure
            val e = if (thrown is ApplicationSideFailure) thrown.failure else thrown
            if (e is CancellationException && !(ofApplication && currentCoroutineContext().isActive)) {
                outCh.cancel(IOException("the WebTransport stream $streamId stopped writing", e))
                throw e
            }
            // a pending reset goes with its own code as the pump ends ([reset] with two arguments)
            if ((ofApplication || H3Session.transportCause(e) == null) && ending.load() == null) {
                // the application cancelled its output while the pump waited on it (with another connection's failure, when it
                // relays one): the stream is abandoned (code 0)
                abandon(WtErrorCodes.toHttp3(0))
            }
            outCh.cancel(map(e))
        } finally {
            // nothing more is taken for this stream: its place and what was kept for it go to the streams after it
            credit?.close()
        }
    }

    /**
     * Writes up to [max] bytes of [buf] from [from] on and returns how many. The transport gets only what it takes at once
     * (the peer's QUIC credit for the stream and the connection), and the pump waits for that credit before the write, not in
     * it. What a pending reset lets through ([room]) is asked after the wait, so a reset with a reliable offset that came
     * meanwhile is met before anything beyond its offset goes, with or without the session's flow control; 0 when it lets
     * nothing more through. Only a write already begun when the reset comes may go beyond the offset, by at most itself.
     * With the session's flow control, in turn with the connection's other sessions (section 8), and a stream the peer
     * stopped reading waits outside the turn, never holding it ([WtSendTurns.run]). Flushed before the next wait for
     * credit, as the peer's WT_MAX_DATA follows what it received.
     */
    private suspend fun write(
        buf: ByteArray,
        from: Int,
        max: Int,
    ): Int {
        val wrote =
            if (turns != null && account != null) {
                turns.run(account, max.toLong(), { room() }, { st.sendCredit() }, { awaitCredit() }) { m ->
                    writeNow(buf, from, m)
                }
            } else {
                val credit = awaitCredit()
                val left = minOf(max.toLong(), room())
                if (left <= 0) return 0
                // no credit at all: the stream takes no more writes, and this one fails with the reason
                (if (credit > 0) minOf(left, credit) else left).toInt().also { writeNow(buf, from, it) }
            }
        written += wrote
        return wrote
    }

    /** The peer's QUIC credit for this stream, once there is some; 0 when the stream takes no more writes. */
    private suspend fun awaitCredit(): Long {
        beforeCreditWaitForTest?.invoke()
        return st.awaitSendCredit()
    }

    private suspend fun writeNow(
        buf: ByteArray,
        from: Int,
        n: Int,
    ) {
        beforeWriteForTest?.invoke()
        st.output.writeFully(buf, from, from + n) // start and end index
        st.output.handOver()
    }

    private fun map(e: Throwable): Throwable =
        when (val q = H3Session.transportCause(e)) {
            is QuicException.StreamError.Reset -> {
                WebTransportException.StreamReset(WtErrorCodes.fromHttp3(q.code, maxCode))
            }

            is QuicException.StreamError.Stopped -> {
                if (q.initiator == Initiator.Peer) {
                    WebTransportException.StreamStopped(WtErrorCodes.fromHttp3(q.code, maxCode))
                } else {
                    IOException("WebTransport stream $streamId: we stopped reading it", e)
                }
            }

            else -> {
                e
            }
        }

    override fun reset(code: Long) {
        val h = WtErrorCodes.toHttp3(code, maxCode)
        check(writable) { "stream $streamId is receive-only" }
        abandon(h)
        outPump?.cancel()
        outCh.cancel(IOException("WebTransport stream $streamId reset locally with $code"))
    }

    override fun reset(
        code: Long,
        reliableOffset: Long,
    ) {
        require(reliableOffset >= 0) { "reliableOffset $reliableOffset is negative" }
        if (reliableOffset == 0L) return reset(code)
        val h = WtErrorCodes.toHttp3(code, maxCode)
        check(writable) { "stream $streamId is receive-only" }
        check(reliableResets) {
            "stream $streamId: a reliable offset needs RESET_STREAM_AT, which this connection does not have (draft-02, or no " +
                "reset_stream_at on both sides)"
        }
        // the output takes no more; the pump hands over what was flushed up to the offset, then the reset goes (draft-17
        // section 4.4: the header plus the application's offset, cut to what was flushed before the call). Also when the
        // pump had already ended (the output closed, the FIN sent but not all acknowledged). A later reset, or the
        // session's end, takes over ([abandon]) and this one no longer goes
        val p = PendingReset(h, reliableOffset)
        while (true) {
            val e = ending.load()
            if (e == Settled) return // a reset went already
            if (ending.compareAndSet(e, p)) break
        }
        // closed without a cause, so the pump still reads what was flushed, then the end. Not `close()`: that first moves the
        // writer's buffer into the channel, on this thread, while a writer on another may be in the middle of a write there
        // (kotlinx-io buffers have no lock). What was never flushed stays the writer's and was not written
        outCh.cancel(null)
        if (pumped >= reliableOffset) {
            // every reliable byte is with the transport already, so the reset needs nothing more from the pump: it goes
            // now. The pump may be waiting for the peer's credit (the session's, or QUIC's) for bytes beyond the offset
            // that will never be sent; left to the pump's end, the reset waited for credit the peer might never give,
            // with the stream, its slots and the credit it held all kept meanwhile. A pump that is not waiting stops at its
            // next look, and sends neither a FIN nor a reset of its own. Not settled here: the pump did it, or a later reset
            // took over and sees to its own end
            if (settle(p)) {
                outPump!!.cancel()
                outCh.cancel(IOException("WebTransport stream $streamId reset locally with $code"))
            }
            return
        }
        val pump = outPump!!
        // the pump stops at the offset by itself, unless another stream took the connection's credit just before its write,
        // which then waits for credit for bytes beyond the offset too. Once the peer has the bytes up to the offset, nothing
        // more is needed from it
        val delivered =
            st.sendReleased?.let { released ->
                scope.launch {
                    released.first { it >= headerLength + reliableOffset }
                    if (settle(p)) pump.cancel() // else a later reset took over, whose offset may be higher
                }
            }
        pump.invokeOnCompletion {
            delivered?.cancel()
            settle(p) // when the pump ended before the offset: the bytes flushed were fewer, or the stream is over
        }
    }

    override fun stopSending(code: Long) {
        val h = WtErrorCodes.toHttp3(code, maxCode)
        check(readable) { "stream $streamId is send-only" }
        runCatching { st.stopSending(h) }
        inPump?.cancel()
        inCh.fail(IOException("WebTransport stream $streamId stopped locally with $code"))
    }

    /** The session is over: both directions end with WT_SESSION_GONE (section 6). */
    fun gone() {
        if (writable) abandon(Http3ErrorCode.WT_SESSION_GONE)
        if (readable) runCatching { st.stopSending(Http3ErrorCode.WT_SESSION_GONE) }
        inPump?.cancel()
        outPump?.cancel()
        val e = WebTransportException.SessionClosed("the WebTransport session of stream $streamId is closed")
        inCh.fail(e)
        outCh.cancel(e)
        inCount?.stop()
    }

    /**
     * Resets our sending side with [code] by RESET_STREAM_AT keeping the header we wrote as the reliable size (draft-17
     * section 4.4: "WebTransport implementations MUST use the RESET_STREAM_AT frame [RESET-STREAM-AT] when resetting a
     * WebTransport data stream, with a Reliable Size set to the size of the WebTransport header on that stream plus any
     * offset provided by the application"; without one ([reset] with an offset) it is the header alone, which also meets
     * draft-16 and -14's "at least the size of the WebTransport header"), so the peer can still tell which session the
     * reset belongs to; on a stream the peer opened our side carries no header (size 0). A
     * session of draft-14 or later exists only with `reset_stream_at` on both sides (section 3.1, [wtTransportGap]), so
     * the frame always goes; only a draft-02 session (browsers), whose draft predates the frame, may lack it, and the
     * transport then sends the RESET_STREAM that draft-02 uses.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private fun abandon(code: Long) {
        // over a reset with a reliable offset still waiting for credit: it resets now and keeps what was already sent. One
        // that is settled goes as it is, with its own code
        val e = ending.exchange(Settled)
        if (e == Settled) return
        settledForTest?.invoke()
        val kept = if (e is PendingReset) minOf(e.reliableOffset, pumped) else 0L
        runCatching { st.resetAt(code, headerLength + kept) }
    }

    private companion object {
        const val CHUNK = 16_384
    }
}
