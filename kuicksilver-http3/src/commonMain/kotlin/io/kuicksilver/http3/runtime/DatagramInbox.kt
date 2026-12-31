// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.http3.runtime

import io.kuicksilver.native.SpinLock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.FlowCollector
import kotlin.concurrent.Volatile

/**
 * What one connection holds of the HTTP datagrams its applications have not taken: a [DatagramInbox] per stream with the
 * newest [perStream] (`datagrams { receiveQueue }`) and at most [bytesPerStream]. What the streams hold besides the newest
 * datagram of each is at most four times as much for all of them together, so a peer that opens many streams and sends to
 * each cannot multiply the first bound by their number. Past the total the oldest datagram of the stream that holds the most
 * goes. The newest datagram of a stream always stays and is no part of the total: streams that hold one each take no room
 * from the others.
 */
internal class DatagramInboxes(
    val perStream: Int,
) {
    val bytesPerStream: Long = maxOf(MIN_BYTES, perStream * BYTES_PER_DATAGRAM)
    private val total = perStream * TOTAL
    private val totalBytes = bytesPerStream * TOTAL

    /** Of every inbox of the connection and of what is below. Sections are a few operations; nothing in them suspends. */
    val lock = SpinLock()

    /** Datagrams, and their bytes, that the streams hold besides the newest of each. */
    private var spare = 0L
    private var spareBytes = 0L

    /** The inboxes that have a datagram to give up. */
    private val several = LinkedHashSet<DatagramInbox>()

    /** Under [lock]: what [inbox] holds besides its newest datagram changed by [count] datagrams and [bytes]. */
    fun changed(
        inbox: DatagramInbox,
        count: Int,
        bytes: Long,
    ) {
        spare += count
        spareBytes += bytes
        if (inbox.spare > 0) several += inbox else several -= inbox
    }

    /** Under [lock]: drops what is above the total; how many datagrams that were. */
    fun shrink(): Int {
        var dropped = 0
        while (spare > total || spareBytes > totalBytes) {
            val most = (if (spare > total) several.maxByOrNull { it.spare } else several.maxByOrNull { it.spareBytes }) ?: break
            most.dropOldest()
            dropped++
        }
        return dropped
    }

    /** Datagrams and bytes that count against the total now (tests). */
    val spareForTest: Pair<Long, Long> get() = lock.withLock { spare to spareBytes }

    private companion object {
        /** The bounds of the whole connection, as a multiple of one stream's (as for datagrams that wait to be sent). */
        const val TOTAL = 4L
        const val MIN_BYTES = 1_048_576L

        /** More than a QUIC datagram carries on an Ethernet path: only DATAGRAM capsules, or jumbo frames, meet the bytes first. */
        const val BYTES_PER_DATAGRAM = 2048L
    }
}

/**
 * The received HTTP datagrams of one stream until its reader takes them: the only queue between the transport and the
 * application, whatever runs on the stream (the Capsule Protocol, a WebTransport session, a CONNECT-UDP tunnel), so a burst
 * is cut in one place, by one bound, and each datagram cut is counted once ([dropped]). Offered to on the session's
 * dispatcher; read from any thread. A datagram leaves only inside [receive] while the receiver runs (as in [HandOffQueue]),
 * so a receiver that is cancelled before it returned loses none.
 */
internal class DatagramInbox(
    private val all: DatagramInboxes,
    private val dropped: (Int) -> Unit,
) {
    private val items = ArrayDeque<ByteArray>()

    /** Bytes of [items], under the lock. */
    private var bytes = 0L

    /** What [all] counts of [items], under the lock: those besides the newest one, and their bytes. */
    var spare = 0
        private set
    var spareBytes = 0L
        private set

    /** The stream's exchange is over ([release]). */
    private var released = false

    /** QUIC datagrams may still come: the stream's receive side is open. */
    private var quicOpen = true

    /** DATAGRAM capsules may still come: the Capsule Protocol's reader runs. */
    private var capsulesOpen = false
    private var over = false
    private val filled = Channel<Unit>(Channel.CONFLATED)

    /** Whether a QUIC datagram's payload is delivered; it acts on one that is not. Null: every one is. Written under the lock. */
    @Volatile private var admits: ((ByteArray) -> Boolean)? = null

    /** [admitOnly] judges what waited here, outside the lock: readers wait for the outcome, which goes ahead of what came meanwhile. */
    private var judging = false

    /** Nothing is left to wait for but what is here. */
    private val closed: Boolean get() = !judging && (over || (!quicOpen && !capsulesOpen))

    /** Runs in [offer] between the judgement and the queue (tests). */
    internal var judgedForTest: (() -> Unit)? = null

    /** A QUIC datagram for the stream arrived. */
    fun offer(payload: ByteArray) {
        val test = admits
        if (test != null && !test(payload)) return
        judgedForTest?.invoke()
        if (add(payload, fromCapsule = false, judgedBy = test)) return
        // the test came after the look at it above; there is only one ([admitOnly])
        val late = admits
        if (late == null || late(payload)) add(payload, fromCapsule = false, judgedBy = late)
    }

    /** A DATAGRAM capsule arrived; its parser judged it. */
    fun offerCapsule(payload: ByteArray) {
        add(payload, fromCapsule = true, judgedBy = null)
    }

    /** False, and nothing done, when a QUIC datagram was not judged by the test of now. */
    private fun add(
        payload: ByteArray,
        fromCapsule: Boolean,
        judgedBy: ((ByteArray) -> Boolean)?,
    ): Boolean {
        val lost =
            all.lock.withLock {
                if (!fromCapsule && judgedBy !== admits) return false
                if (over || !(if (fromCapsule) capsulesOpen else quicOpen)) {
                    1
                } else {
                    items.addLast(payload)
                    bytes += payload.size
                    trim()
                }
            }
        filled.trySend(Unit)
        if (lost > 0) dropped(lost)
        return true
    }

    /** Under the lock, after every change: tells [all] what it counts of this inbox, nothing once that is the reader's alone. */
    private fun recount() {
        // a released stream counts until its capsules ended too: those in its buffers still come here
        val mine = released && (over || !capsulesOpen)
        val count = if (mine) 0 else maxOf(0, items.size - 1)
        val size = if (count == 0) 0L else bytes - items.last().size
        val moreCount = count - spare
        val moreBytes = size - spareBytes
        spare = count
        spareBytes = size
        all.changed(this, moreCount, moreBytes)
    }

    /** Under the lock: drops what is above this stream's bound and the connection's; how many datagrams that were. */
    private fun trim(): Int {
        var n = 0
        while (items.size > 1 && (items.size > all.perStream || bytes > all.bytesPerStream)) {
            dropOldest()
            n++
        }
        recount()
        return n + all.shrink()
    }

    /** Under the lock. */
    fun dropOldest() {
        takeOut()
    }

    /** Under the lock: the oldest datagram, out of the queue and of the counts. */
    private fun takeOut(): ByteArray? {
        val first = items.removeFirstOrNull() ?: return null
        bytes -= first.size
        recount()
        return first
    }

    /** The Capsule Protocol starts on the stream: its DATAGRAM capsules come here too. Before the reader runs. */
    fun openCapsules() = all.lock.withLock { capsulesOpen = true }

    /**
     * From now on [test] decides on every QUIC datagram's payload, on those that wait here first. Once at most. [test] runs
     * outside the lock: it may reset the stream.
     */
    fun admitOnly(test: (ByteArray) -> Boolean) {
        val waiting =
            all.lock.withLock {
                check(admits == null) { "the datagrams of this stream are judged already" }
                admits = test
                judging = true
                buildList {
                    while (true) add(takeOut() ?: break)
                }
            }
        var kept = emptyList<ByteArray>()
        try {
            kept = waiting.filter(test)
        } finally {
            val lost =
                all.lock.withLock {
                    judging = false
                    for (payload in kept.asReversed()) {
                        items.addFirst(payload) // ahead of what came meanwhile
                        bytes += payload.size
                    }
                    trim()
                }
            filled.trySend(Unit)
            if (lost > 0) dropped(lost)
        }
    }

    /** No more QUIC datagrams: the stream's receive side ended. Those here stay to be read. */
    fun endQuic() = end { quicOpen = false }

    /** No more DATAGRAM capsules. */
    fun endCapsules() = end { capsulesOpen = false }

    /** What runs on the stream (a WebTransport session) is over: nothing more is taken in. Those here stay to be read. */
    fun close() = end { over = true }

    /**
     * The stream's exchange is over. Once its DATAGRAM capsules ended too, what is left here is its reader's alone, no part of
     * the connection's total: such streams are bounded each by itself, and their number by how many the application holds.
     */
    fun release() = end { released = true }

    private inline fun end(what: () -> Unit) {
        all.lock.withLock {
            what()
            recount()
        }
        filled.trySend(Unit)
    }

    /** The oldest datagram; null once none is left and none will come. */
    suspend fun receive(): ByteArray? {
        while (true) {
            var more = false
            var ended = false
            val first =
                all.lock.withLock {
                    (if (judging) null else takeOut()).also {
                        more = it != null && items.isNotEmpty()
                        ended = it == null && closed
                    }
                }
            if (more) filled.trySend(Unit) // another reader may have slept through the one signal for several datagrams
            if (first != null) return first
            if (ended) return null
            await()
        }
    }

    /** Waits for a signal of [filled], as [HandOffQueue] does: one cancelled meanwhile passes on the signal it may have consumed. */
    private suspend fun await() {
        try {
            filled.receive()
        } catch (e: CancellationException) {
            filled.trySend(Unit)
            throw e
        }
        if (all.lock.withLock { closed }) filled.trySend(Unit) // the next one that waits finds the end itself
    }

    /**
     * The datagrams as a flow, as [HandOffQueue.asFlow] has its elements: the collector's job is checked before one is taken, not
     * after. It calls [receive] itself, not through a function it is given: a call in a loop that more than one class may
     * take can end in an abort on Android 7 (docs/spec/art7-deopt-loops.md).
     */
    fun asFlow(): Flow<ByteArray> =
        object : Flow<ByteArray> {
            override suspend fun collect(collector: FlowCollector<ByteArray>) {
                while (true) {
                    currentCoroutineContext().ensureActive()
                    collector.emit(receive() ?: break)
                }
            }
        }

    companion object {
        /** Of a stream without datagrams. */
        fun closed(): DatagramInbox = DatagramInbox(DatagramInboxes(1)) {}.also { it.endQuic() }
    }

    /** Datagrams that wait here now (tests). */
    val heldForTest: Int get() = all.lock.withLock { items.size }
}
