// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.http3.runtime

import io.kuicksilver.native.SpinLock
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlin.concurrent.Volatile

/**
 * What one connection holds of the HTTP datagrams its applications have not taken: a [DatagramInbox] per stream with the
 * newest [perStream] (`datagrams { receiveQueue }`) and at most [bytesPerStream], and four times as much for all streams
 * together, so a peer that opens many streams and sends to each cannot multiply the first bound by their number. Past the
 * total the oldest datagram of the stream that holds the most goes: a stream whose reader keeps up loses nothing to those
 * whose readers do not. The newest datagram of a stream always stays, one per stream at most above the total.
 */
internal class DatagramInboxes(
    val perStream: Int,
) {
    val bytesPerStream: Long = maxOf(MIN_BYTES, perStream * BYTES_PER_DATAGRAM)
    private val total = perStream * TOTAL
    private val totalBytes = bytesPerStream * TOTAL

    /** Of every inbox of the connection and of what is below. Sections are a few operations; nothing in them suspends. */
    val lock = SpinLock()
    private var held = 0L
    private var heldBytes = 0L

    /** The inboxes that have a datagram to give up: those with more than one. */
    private val several = LinkedHashSet<DatagramInbox>()

    /** Under [lock]: [inbox] now holds [size] datagrams, after it took in ([sign] 1) or gave out (-1) one of [bytes]. */
    fun changed(
        inbox: DatagramInbox,
        size: Int,
        sign: Int,
        bytes: Int,
    ) {
        held += sign
        heldBytes += sign * bytes
        if (size > 1) several += inbox else several -= inbox
    }

    /** Under [lock]: [inbox] with its [size] datagrams of [bytes] counts here no more. */
    fun forget(
        inbox: DatagramInbox,
        size: Int,
        bytes: Long,
    ) {
        held -= size
        heldBytes -= bytes
        several -= inbox
    }

    /** Under [lock]: drops what is above the total; how many datagrams that were. */
    fun shrink(): Int {
        var dropped = 0
        while (held > total || heldBytes > totalBytes) {
            val most = (if (held > total) several.maxByOrNull { it.count } else several.maxByOrNull { it.bytes }) ?: break
            most.dropOldest()
            dropped++
        }
        return dropped
    }

    /** Datagrams and bytes held now for all streams (tests). */
    val heldForTest: Pair<Long, Long> get() = lock.withLock { held to heldBytes }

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
 * so a receiver that is cancelled loses none.
 */
internal class DatagramInbox(
    private val all: DatagramInboxes,
    private val dropped: (Int) -> Unit,
) {
    private val items = ArrayDeque<ByteArray>()

    /** Bytes of [items], under the lock. */
    var bytes = 0L
        private set

    /** Size of [items], under the lock. */
    val count: Int get() = items.size

    /** [all] counts what this inbox holds; false once the stream's exchange is over ([release]). */
    private var counted = true

    /** QUIC datagrams may still come: the stream's receive side is open. */
    private var quicOpen = true

    /** DATAGRAM capsules may still come: the Capsule Protocol's reader runs. */
    private var capsulesOpen = false
    private var over = false
    private val filled = Channel<Unit>(Channel.CONFLATED)

    /** Whether a QUIC datagram's payload is delivered; it acts on one that is not. Null: every one is. */
    @Volatile private var admits: ((ByteArray) -> Boolean)? = null

    private val closed: Boolean get() = over || (!quicOpen && !capsulesOpen)

    /** A QUIC datagram for the stream arrived. */
    fun offer(payload: ByteArray) {
        if (admits?.invoke(payload) != false) add(payload, fromCapsule = false)
    }

    /** A DATAGRAM capsule arrived; its parser judged it. */
    fun offerCapsule(payload: ByteArray) = add(payload, fromCapsule = true)

    private fun add(
        payload: ByteArray,
        fromCapsule: Boolean,
    ) {
        val lost =
            all.lock.withLock {
                if (over || !(if (fromCapsule) capsulesOpen else quicOpen)) {
                    1
                } else {
                    items.addLast(payload)
                    bytes += payload.size
                    if (counted) all.changed(this, items.size, 1, payload.size)
                    trim()
                }
            }
        filled.trySend(Unit)
        if (lost > 0) dropped(lost)
    }

    /** Under the lock: drops what is above this stream's bound and the connection's; how many datagrams that were. */
    private fun trim(): Int {
        var n = 0
        while (items.size > 1 && (items.size > all.perStream || bytes > all.bytesPerStream)) {
            dropOldest()
            n++
        }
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
        if (counted) all.changed(this, items.size, -1, first.size)
        return first
    }

    /** The Capsule Protocol starts on the stream: its DATAGRAM capsules come here too. Before the reader runs. */
    fun openCapsules() = all.lock.withLock { capsulesOpen = true }

    /** From now on [test] decides on every QUIC datagram's payload, on those that wait here first. */
    fun admitOnly(test: (ByteArray) -> Boolean) {
        admits = test
        val waiting =
            all.lock.withLock {
                buildList {
                    while (true) add(takeOut() ?: break)
                }
            }
        val kept = waiting.filter(test) // outside the lock: it may reset the stream
        val lost =
            all.lock.withLock {
                for (payload in kept.asReversed()) {
                    items.addFirst(payload) // ahead of what came meanwhile
                    bytes += payload.size
                    if (counted) all.changed(this, items.size, 1, payload.size)
                }
                trim()
            }
        filled.trySend(Unit)
        if (lost > 0) dropped(lost)
    }

    /** No more QUIC datagrams: the stream's receive side ended. Those here stay to be read. */
    fun endQuic() = end { quicOpen = false }

    /** No more DATAGRAM capsules. */
    fun endCapsules() = end { capsulesOpen = false }

    /** What runs on the stream (a WebTransport session) is over: nothing more is taken in. Those here stay to be read. */
    fun close() = end { over = true }

    /** The stream's exchange is over: what is left here is its reader's alone, no part of the connection's total. */
    fun release() =
        all.lock.withLock {
            if (counted) all.forget(this, items.size, bytes)
            counted = false
        }

    private inline fun end(what: () -> Unit) {
        all.lock.withLock(what)
        filled.trySend(Unit)
    }

    /** The oldest datagram; null once none is left and none will come. */
    suspend fun receive(): ByteArray? {
        while (true) {
            var more = false
            var ended = false
            val first =
                all.lock.withLock {
                    takeOut().also {
                        more = items.isNotEmpty()
                        ended = it == null && closed
                    }
                }
            if (more) filled.trySend(Unit) // another reader may have slept through the one signal for several datagrams
            if (first != null) return first
            if (ended) return null
            awaitSignal(filled) { all.lock.withLock { closed } }
        }
    }

    fun asFlow(): Flow<ByteArray> = handOffFlow(::receive)

    companion object {
        /** Of a stream without datagrams. */
        fun closed(): DatagramInbox = DatagramInbox(DatagramInboxes(1)) {}.also { it.endQuic() }
    }

    /** Datagrams that wait here now (tests). */
    val heldForTest: Int get() = all.lock.withLock { items.size }
}
