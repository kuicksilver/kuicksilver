// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.quic

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.SpinLock
import kotlinx.coroutines.CancellableContinuation
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.yield
import kotlin.concurrent.Volatile
import kotlin.coroutines.resume
import kotlin.reflect.KClass
import kotlin.time.Duration.Companion.milliseconds

/** A socket of the library that can wait for datagrams together with others of its kind ([ReceiveGroup]). */
internal interface GroupReceive : QueuedReceive {
    /** Closed: nothing more is received. */
    val receiveEnded: Boolean

    /** What sockets of this kind wait on together, or null when the process has no descriptors left for one. */
    fun openGroupWait(): GroupWait?
}

/** The place where one thread waits for many sockets of one kind. */
internal interface GroupWait : AutoCloseable {
    /**
     * Blocks the calling thread until one of `sockets[0, n)` has something for its receiver or is closed, or until [wake].
     * `ready[i]` is then 1 for those, 0 for the others. A socket's last receive found nothing. One caller at a time.
     */
    fun await(
        sockets: List<GroupReceive>,
        n: Int,
        ready: ByteArray,
    )

    /** Ends the [await] in progress, or the next one; nothing once closed. Any thread. */
    fun wake()

    /** Lets go of what it holds for sockets closed since; by the thread that awaits, between two [await]s. May use up a [wake]. */
    fun tidy() {}
}

/**
 * Receives on many sockets without a blocked thread for each: sockets that have nothing wait together, up to [PER_WAIT] of
 * them on one thread (a view of `Dispatchers.IO` with one thread, which that dispatcher does not count among its own), while
 * their receivers are suspended. A socket's own [DatagramIo.receive] blocks a thread of `Dispatchers.IO` while it waits, for an
 * endpoint's one socket the right trade; a CONNECT-UDP proxy has a socket for every tunnel.
 *
 * Works for the library's sockets that would block, [KslDatagramIo] and the JVM's portable one; any other (Kotlin/Native's
 * portable one, which suspends, an application's own) is received on as before. A thread runs and descriptors are held only
 * while sockets are in the group. Members are used from any thread, each by one receiver at a time.
 */
@InternalKuicksilverApi
public class ReceiveGroup {
    private val lock = SpinLock()
    private val lanes = ArrayList<Lane>()

    /** Threads the group waits on now (tests). */
    internal val lanesForTest: Int get() = lock.withLock { lanes.size }

    /** Takes [io] into the group; its receiver uses the answer in place of [io] until it closes it. */
    public fun join(io: DatagramIo): Member {
        val socket = io as? GroupReceive ?: return Member(io, null, null)
        lock.withLock { roomFor(socket)?.also { it.members++ } }?.let { return Member(io, socket, it) }
        // opened outside the lock (system calls); one too many when two joins meet here
        val wait = socket.openGroupWait() ?: return Member(io, null, null)
        var spare = true
        val lane =
            lock.withLock {
                val l =
                    roomFor(socket) ?: Lane(socket::class, wait).also {
                        lanes += it
                        spare = false
                    }
                l.members++
                l
            }
        if (spare) wait.close()
        return Member(io, socket, lane)
    }

    private fun roomFor(socket: GroupReceive): Lane? = lanes.firstOrNull { it.kind == socket::class && it.members < PER_WAIT }

    /** One socket's place in the group. */
    @InternalKuicksilverApi
    public class Member internal constructor(
        private val io: DatagramIo,
        private val socket: GroupReceive?,
        private var lane: Lane?,
    ) : AutoCloseable {
        /** Looks at the socket in a row that the wait said had something and that had no datagram. */
        private var empty = 0

        /** The last look at the socket found nothing: the next receive waits first. */
        private var drained = false

        /**
         * Fills free slots of [into] (from `count`) and returns how many, suspending until something came for the socket: 0 when
         * that was no datagram (one that was dropped, an ICMP report: [UnreachableReports], [PacketTooBigSource]). A socket that
         * takes in reports may also answer 0 once before it waits: a look that finds no datagram takes the reports that came
         * from the system, which then no longer calls the socket ready, so the caller asks for them first. Throws once the
         * socket is closed or broken, as [DatagramIo.receive].
         */
        public suspend fun receive(into: PacketBatch): Int {
            val lane = lane
            if (socket == null || lane == null || lane.broken) return io.receive(into)
            if (into.count >= into.capacity) return 0
            if (!drained) {
                yield() // a socket that always has datagrams never suspends below
                val queued = socket.receiveQueued(into)
                if (queued > 0) {
                    empty = 0
                    return queued
                }
                if (socket.receiveEnded) throw IllegalStateException("datagram io closed")
                drained = true
                if (io is UnreachableReports) return 0
            }
            // a condition that keeps the socket ready without a datagram, or a flood of ones that are dropped, costs no more
            // than a look in EMPTY_PAUSE
            if (empty >= EMPTY_LOOKS) delay(EMPTY_PAUSE)
            if (!lane.awaitReady(socket)) return io.receive(into)
            val n = socket.receiveQueued(into)
            drained = n == 0
            if (n > 0) {
                empty = 0
            } else {
                if (socket.receiveEnded) throw IllegalStateException("datagram io closed")
                empty++
            }
            return n
        }

        /** Leaves the group, once no [receive] is in progress; the socket stays as it is. Idempotent. */
        override fun close() {
            lane?.leave()
            lane = null
        }
    }

    private class Waiting(
        val socket: GroupReceive,
        val receiver: CancellableContinuation<Boolean>,
    )

    /** One thread and the sockets that wait on it. */
    internal inner class Lane(
        val kind: KClass<*>,
        private val wait: GroupWait,
    ) {
        private val dispatcher = Dispatchers.IO.limitedParallelism(1)

        // under the group's lock
        var members = 0
        private val waiting = ArrayList<Waiting>()
        private var running = false

        /** The thread is in [GroupWait.await] or about to be, with what was [waiting] then: a change needs a wake. */
        private var blocked = false
        private var left = false

        /** The system refused the wait: the members receive on their sockets themselves. */
        @Volatile
        var broken = false
            private set

        /** Suspends until [socket] has something or is closed; false when this lane cannot wait. */
        suspend fun awaitReady(socket: GroupReceive): Boolean =
            suspendCancellableCoroutine { c ->
                val w = Waiting(socket, c)
                if (change {
                        if (!broken) waiting += w
                        !broken
                    }
                ) {
                    // the thread may still wait for the socket: it reads nothing, and the next pass has it no more
                    c.invokeOnCancellation { lock.withLock { waiting.remove(w) } }
                } else {
                    c.resume(false)
                }
            }

        fun leave() {
            change {
                members--
                left = true
                !broken
            }
        }

        /** Runs [block] under the lock and, when it answers true, sees to it that the thread takes the change in. */
        private inline fun change(block: () -> Boolean): Boolean {
            var start = false
            var wake = false
            val done =
                lock.withLock {
                    val r = block()
                    if (r) {
                        start = !running
                        running = true
                        wake = blocked
                        blocked = false // one wake is enough until the next pass
                    }
                    r
                }
            if (start) CoroutineScope(dispatcher).launch { run() }
            if (wake) wait.wake()
            return done
        }

        /** The thread's: passes until nothing waits. */
        private fun run() {
            val pass = ArrayList<Waiting>()
            val sockets = ArrayList<GroupReceive>()
            val woken = ArrayList<Waiting>()
            var ready = ByteArray(16)
            try {
                while (true) {
                    // before the pass is taken: a wake from here on is for the wait below
                    if (lock.withLock { left.also { left = false } }) wait.tidy()
                    pass.clear()
                    var ended = false
                    var last = false
                    lock.withLock {
                        pass.addAll(waiting)
                        blocked = pass.isNotEmpty()
                        ended = pass.isEmpty() && !left
                        if (ended) {
                            running = false
                            last = members == 0
                            if (last) lanes.remove(this)
                        }
                    }
                    if (last) wait.close()
                    if (ended) return
                    if (pass.isEmpty()) continue
                    sockets.clear()
                    pass.mapTo(sockets) { it.socket }
                    if (ready.size < pass.size) ready = ByteArray(maxOf(pass.size, ready.size * 2))
                    wait.await(sockets, pass.size, ready)
                    lock.withLock {
                        blocked = false
                        // one whose receiver was cancelled is not there any more
                        for (i in pass.indices) if (ready[i] != 0.toByte() && waiting.remove(pass[i])) woken += pass[i]
                    }
                    woken.forEach { it.receiver.resume(true) }
                    woken.clear()
                }
            } catch (_: Throwable) {
                // out of memory for the wait, a descriptor limit lowered since: every receiver goes back to its own socket
                val all =
                    lock.withLock {
                        broken = true
                        running = false
                        lanes.remove(this)
                        waiting.toList().also { waiting.clear() }
                    }
                wait.close()
                all.forEach { it.receiver.resume(false) }
            }
        }
    }

    internal companion object {
        /** Sockets on one thread: each pass costs a look at every one of them. */
        const val PER_WAIT = 512
        private const val EMPTY_LOOKS = 16
        private val EMPTY_PAUSE = 10.milliseconds
    }
}
