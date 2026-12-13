// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.http3.runtime

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http3.Http3Settings
import io.kuicksilver.http3.qpack.DecodeResult
import io.kuicksilver.http3.qpack.QpackDecoder
import io.kuicksilver.http3.qpack.QpackEncoder
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** The stream of a blocked field section was reset by the peer while it waited. */
internal class StreamAbandoned : Exception("stream abandoned while blocked")

/**
 * QPACK of one connection (RFC 9204 section 2): the codecs plus the order rules between their streams. Encoder-stream
 * instructions are written before the field section that needs them; decoder-stream instructions leave after each
 * decoded section or batch of inserts. Runs on the session's single-threaded dispatcher.
 */
internal class QpackRuntime(
    settings: Http3Settings,
    /**
     * Takes encoder-stream instructions without suspending; the result completes once they were written. From this call
     * on they are the session's to send, whatever becomes of the coroutine that encoded.
     */
    private val encoderOut: (ByteArray) -> Deferred<Unit>,
    private val decoderOut: (ByteArray) -> Unit,
    /** The connection's qlog events (`qpack:state_updated`, `qpack:stream_state_updated`); null when it is not traced. */
    private val qlog: H3Qlog? = null,
    /** The encoder stream's send credit now (RFC 9204 section 2.1.3): inserts that would not fit are not made. */
    private val encoderCredit: suspend () -> Long = { Long.MAX_VALUE },
) {
    private val encoder = QpackEncoder(settings.encoderMaxTableCapacity)
    private val decoder = QpackDecoder(settings.qpackMaxTableCapacity, settings.qpackBlockedStreams.toInt(), settings.maxFieldSectionSize)
    private val encLock = Mutex()
    private val decLock = Mutex()
    private val inserts = MutableStateFlow(0L)

    /** Counts the peer's decoder-stream inputs, so [awaitDecodable] looks again after each. */
    private val decoderInput = MutableStateFlow(0L)

    /** The QPACK states last logged, ours ([QpackEncoder]) and the peer's ([QpackDecoder]): an event only when one changed. */
    private var loggedLocal: String? = null
    private var loggedRemote: String? = null

    private fun logLocalState() {
        val q = qlog ?: return
        if (!q.enabled) return
        val state = H3Qlog.qpackState(encoder.tableCapacity, encoder.tableSize, encoder.knownReceivedCount, encoder.insertCount)
        if (state != loggedLocal) {
            loggedLocal = state
            q.qpackStateUpdated("local", state)
        }
    }

    private fun logRemoteState() {
        val q = qlog ?: return
        if (!q.enabled) return
        val state = H3Qlog.qpackState(decoder.tableCapacity, decoder.tableSize, decoder.knownReceivedCount, decoder.insertCount)
        if (state != loggedRemote) {
            loggedRemote = state
            q.qpackStateUpdated("remote", state)
        }
    }

    private fun logStream(
        streamId: Long,
        blocked: Boolean,
    ) {
        val q = qlog ?: return
        if (q.enabled) q.qpackStreamStateUpdated(streamId, blocked)
    }

    /** Bytes the last field section cost (its block plus the encoder-stream instructions it needed) and inserts made by our encoder. */
    var lastEncodedSize: Int = 0
        private set
    val encoderInserts: Long get() = encoder.insertCount

    /** Stream Cancellations our decoder made, sent or not (a test hook). */
    val streamCancellationsMade: Long get() = decoder.cancellationsMade

    /** Stream Cancellations the peer's decoder sent our encoder (a test hook). */
    val peerStreamCancellations: Long get() = encoder.streamCancellationsReceived

    suspend fun onPeerSettings(
        peerMaxTableCapacity: Long,
        peerBlockedStreams: Long,
    ) = encLock.withLock {
        encoder.onPeerSettings(peerMaxTableCapacity, peerBlockedStreams)
        val b = encoder.drainEncoderStream()
        logLocalState()
        // queued, in order ahead of every insert made after it; the reader of the peer's control stream does not wait for it
        if (b.isNotEmpty()) encoderOut(b)
    }

    suspend fun encode(
        streamId: Long,
        fields: List<Pair<String, String>>,
        neverIndexed: Set<String> = emptySet(),
    ): ByteArray {
        var written: Deferred<Unit>? = null
        val block =
            encLock.withLock {
                // the credit is asked of the transport (a hop onto its loop) only when an insert is possible at all
                val budget = if (encoder.capacity == 0L) 0L else encoderCredit()
                // from here to the hand-over nothing suspends: a cancellation cannot come between an insert into our table
                // and its instruction's place in the encoder stream's queue (RFC 9204 section 3.2.4: both tables must hold
                // every insert, in order)
                val block = encoder.encode(streamId, fields, budget, neverIndexed)
                val ins = encoder.drainEncoderStream()
                if (ins.isNotEmpty()) {
                    logLocalState()
                    written = encoderOut(ins)
                }
                lastEncodedSize = block.size + ins.size
                block
            }
        // the section goes out after its own instructions (a section that only refers to another caller's inserts may
        // overtake them; the encoder counts it as possibly blocking, RFC 9204 section 2.1.2); a caller cancelled here stops
        // waiting, and the instructions are written all the same
        written?.await()
        return block
    }

    /**
     * Decoded or TooLarge; a blocked section waits for the encoder stream (QpackError when the blocked-stream budget is
     * exceeded). While it waits it also wakes for [watch]: a stream the peer reset, or one no insert can reach any more, is
     * cancelled (RFC 9204 section 4.4.2) and [StreamAbandoned] is thrown.
     */
    suspend fun decode(
        streamId: Long,
        block: ByteArray,
        watch: (() -> EndWatch)? = null,
    ): DecodeResult {
        while (true) {
            when (val r = decoder.decode(streamId, block)) {
                is DecodeResult.Blocked -> {
                    decoder.markBlocked(streamId)
                    logStream(streamId, blocked = true)
                    awaitInsertCount(streamId, r.requiredInsertCount, watch)
                    logStream(streamId, blocked = false)
                }

                else -> {
                    flushDecoder()
                    return r
                }
            }
        }
    }

    /**
     * Before a field section's bytes are read: RFC 9204 section 2.2.1, "While blocked, encoded field section data SHOULD
     * remain in the blocked stream's flow-control window". A section whose prefix (the [encodedRic] its first bytes give)
     * references inserts not yet received counts as blocked and waits for them here, so the rest of it stays unread in the
     * transport and the peer gets no credit back for it; [watch] as in [decode]. It counts only while it waits: once the
     * inserts arrived it is unblocked, and [decode] finds it decodable when the section was read.
     */
    suspend fun awaitInserts(
        streamId: Long,
        encodedRic: Long,
        watch: (() -> EndWatch)? = null,
    ) {
        val ric = decoder.requiredInsertCount(encodedRic)
        if (ric <= decoder.insertCount) return
        decoder.markBlocked(streamId)
        logStream(streamId, blocked = true)
        awaitInsertCount(streamId, ric, watch)
        // its inserts are here: the stream is not blocked any more (section 2.1.2 counts a stream while its Required Insert
        // Count is above our Insert Count), however long the rest of the section takes to arrive. Counted until it was
        // decoded, it took a place a compliant encoder was entitled to use for another stream
        decoder.unblock(streamId)
        logStream(streamId, blocked = false)
    }

    /** Waits until [count] inserts arrived, or gives [streamId] up (Stream Cancellation, [StreamAbandoned]) by [watch]. */
    private suspend fun awaitInsertCount(
        streamId: Long,
        count: Long,
        watch: (() -> EndWatch)?,
    ) = coroutineScope {
        val arrived = launch { inserts.first { it >= count } }
        try {
            if (watch == null) arrived.join() else watch().await(arrived)
        } catch (e: StreamAbandoned) {
            cancelStream(streamId)
            throw e
        } finally {
            arrived.cancel()
        }
    }

    suspend fun onPeerEncoderStream(
        bytes: ByteArray,
        len: Int,
    ) {
        decoder.onEncoderStream(bytes, 0, len)
        inserts.value =
            decoder.insertCount
        flushDecoder()
        logRemoteState()
    }

    suspend fun onPeerDecoderStream(
        bytes: ByteArray,
        len: Int,
    ) = encLock.withLock {
        try {
            encoder.onDecoderStream(bytes, 0, len)
        } finally {
            decoderInput.value++
        }
        logLocalState()
    }

    /**
     * Returns once every field section our encoder sent on [streamId] can be decoded by the peer: none of them refers to
     * an insert its decoder has not acknowledged (RFC 9204 section 2.1.2), or each was acknowledged or cancelled (section
     * 4.4). A response whose stream the peer acknowledged whole may still be unreadable until then.
     */
    suspend fun awaitDecodable(streamId: Long) {
        decoderInput.first { !encoder.isBlocking(streamId) }
    }

    /**
     * Client, the server rejected 0-RTT (RFC 9001 section 4.6.2): what the codecs hold unsent was made for the early streams
     * the server never saw, and goes. Before the handshake completes nothing of the server has been read, so the decoder
     * can only hold Stream Cancellations of early requests, and the encoder, which knows no peer SETTINGS yet, nothing (it
     * uses the dynamic table only after them, RFC 9204 section 3.2.3: settings stored for 0-RTT bound what the client
     * sends, but never turn the dynamic table on before the server's own SETTINGS).
     */
    fun onEarlyDataRejected() {
        decoder.drainDecoderStream()
        encoder.drainEncoderStream()
    }

    /** Streams whose section waits for the peer's encoder stream (a test hook; the session's dispatcher). */
    val blockedStreamsForTest: Int get() = decoder.blockedCount

    /** Fuzzing probes: our encoder's and our decoder's dynamic tables (insert count, capacity, entries). */
    internal fun encoderTableForTest() = encoder.tableForTest()

    internal fun decoderTableForTest() = decoder.tableForTest()

    /** The stream was abandoned before its field sections were all decoded. */
    suspend fun cancelStream(streamId: Long) {
        decoder.cancelStream(streamId)
        flushDecoder()
    }

    /**
     * Hands what the decoder holds for the peer's encoder to the decoder stream's queue ([decoderOut] never suspends: the
     * session writes the queue in order), so a cancelled caller loses nothing and no caller waits for the peer's credit.
     */
    private suspend fun flushDecoder() =
        decLock.withLock {
            val b = decoder.drainDecoderStream()
            if (b.isNotEmpty()) decoderOut(b)
        }
}
