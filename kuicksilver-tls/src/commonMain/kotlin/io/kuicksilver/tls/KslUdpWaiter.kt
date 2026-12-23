// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, ExperimentalAtomicApi::class)

package io.kuicksilver.tls

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.Ksl
import io.kuicksilver.native.KslConst
import io.kuicksilver.native.KslLoader
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/**
 * One thread waits here for many [KslUdpSocket]s (`ksl_udp_waiter`), where a blocking [KslUdpSocket.receive] takes a thread for
 * each. [wait] reads nothing: the socket's receiver then takes what came with a receive that does not wait.
 *
 * Thread safety: one thread is in [wait] at a time; [wake] and [close] may be called from any thread, the native object is
 * freed once no one is inside. A socket waited for is not received on meanwhile; its [KslUdpSocket.shutdown] or
 * [KslUdpSocket.close] ends the wait, which reports it ready.
 */
@InternalKuicksilverApi
public class KslUdpWaiter private constructor(
    private val handle: Long,
) : AutoCloseable {
    // bit 30 = closed, the bits below it = callers inside a native call
    private val state = AtomicInt(0)

    // the waiting thread's
    private var handles = LongArray(INITIAL)

    /**
     * Blocks until one of `sockets[0, n)` has something to read, an ICMP report queued ([KslUdpSocket.takeUnreachable]), or is
     * shut down, for at most [timeoutMs] (0 polls, negative waits without limit), or until [wake] or [close]. `ready[i]` is then
     * 1 for each socket to look at (which may still hold nothing), 0 for the others. Returns how many those are: 0 after a
     * timeout, a wake and a close. Only sockets whose last receive found nothing: what it left over of a GRO train is not seen.
     * Throws [IllegalStateException] when the system refuses the wait.
     */
    public fun wait(
        sockets: List<KslUdpSocket>,
        n: Int,
        ready: ByteArray,
        timeoutMs: Int,
    ): Int {
        require(n <= MAX_SOCKETS && n <= sockets.size && n <= ready.size) { "$n sockets" }
        if (handles.size < n) handles = LongArray(maxOf(n, minOf(handles.size * 2, MAX_SOCKETS)))
        ready.fill(0, 0, n)
        if (!enter()) return 0
        try {
            // a socket shut down has no handle to give (its native object may be gone): 0, which is ready at once
            for (i in 0 until n) handles[i] = if (sockets[i].enter()) sockets[i].handle else 0
            try {
                val r = Ksl.udpWait(handle, handles, n, ready, timeoutMs)
                check(r >= 0) { "waiting for $n UDP sockets failed" }
                return r
            } finally {
                for (i in 0 until n) if (handles[i] != 0L) sockets[i].leave()
            }
        } finally {
            leave()
        }
    }

    /** Ends the [wait] in progress, or the next one when there is none; nothing after [close]. */
    public fun wake() {
        if (!enter()) return
        try {
            Ksl.udpWaiterWake(handle)
        } finally {
            leave()
        }
    }

    /** Ends a [wait] in progress; every later one answers 0. Idempotent. */
    override fun close() {
        while (true) {
            val s = state.load()
            if (s and CLOSED != 0) return
            // counted in with the step that closes, so the object is there for the wake
            if (state.compareAndSet(s, (s or CLOSED) + 1)) break
        }
        try {
            Ksl.udpWaiterWake(handle)
        } finally {
            leave()
        }
    }

    private fun enter(): Boolean {
        while (true) {
            val s = state.load()
            if (s and CLOSED != 0) return false
            if (state.compareAndSet(s, s + 1)) return true
        }
    }

    /** Whoever leaves a closed waiter last frees it: no one enters it any more. */
    private fun leave() {
        if (state.addAndFetch(-1) == CLOSED) Ksl.udpWaiterFree(handle)
    }

    public companion object {
        /** Sockets one [wait] takes. */
        public const val MAX_SOCKETS: Int = KslConst.UDP_WAIT_MAX
        private const val INITIAL = 16
        private const val CLOSED = 1 shl 30

        /** A new waiter, or null when the process is out of descriptors or the platform has no [KslUdpSocket]. */
        public fun openOrNull(): KslUdpWaiter? {
            KslLoader.ensureLoaded()
            val h = Ksl.udpWaiterNew()
            return if (h == 0L) null else KslUdpWaiter(h)
        }
    }
}
