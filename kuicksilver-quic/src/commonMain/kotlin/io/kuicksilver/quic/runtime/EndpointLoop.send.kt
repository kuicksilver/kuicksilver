// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, ExperimentalAtomicApi::class, InternalKuicksilverApi::class)

package io.kuicksilver.quic.runtime

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.DfFamilyRestricted
import io.kuicksilver.quic.LogLevel
import io.kuicksilver.quic.NonSuspendingSend
import io.kuicksilver.quic.PATH_MTU_FLOOR
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.PathId
import io.kuicksilver.quic.PathMtuRefusedException
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.RefusedSlots
import io.kuicksilver.quic.SocketDefunctException
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.core.earliestDeadlineName
import io.kuicksilver.quic.core.failInternal
import io.kuicksilver.quic.core.idleDeadline
import io.kuicksilver.quic.core.onEmsgsize
import io.kuicksilver.quic.core.releaseCryptoIfDraining
import io.kuicksilver.quic.emit
import io.kuicksilver.quic.ipFamilyOf
import io.kuicksilver.quic.runtime.EndpointLoop.Companion.FLUSH_ROUNDS
import io.kuicksilver.quic.sameIpAs
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.time.Duration

// Sending: the flush of every connection that has something to write, and what a send error or a full socket does to the datagram.

/** Sends [out]: in one call when every slot uses the endpoint socket, otherwise slot by slot through each path's socket. */
private inline fun EndpointLoop.sendOutWith(
    rt: ConnectionRuntime,
    out: PacketBatch,
    sendOrLose: (target: DatagramIo, batch: PacketBatch, rt: ConnectionRuntime) -> Unit,
) {
    var mixed = false
    for (i in 0 until out.count) if (out.path(i) != PathId.Initial) mixed = true
    if (!mixed) {
        sendOrLose(io, out, rt)
        return
    }
    for (i in 0 until out.count) {
        val n = out.length(i)
        out.buffer(i).copyTo(copy, 0, 0, n)
        single.clear()
        single.buffer(0).copyFrom(copy, 0, 0, n)
        single.setLength(0, n)
        single.setAddress(0, out.address(i)!!)
        single.setLocalAddress(0, out.localAddress(i))
        single.setEcn(0, out.ecn(i))
        val target = ioFor(rt, out.path(i), out.address(i))
        if (target == null) {
            lose(1, rt) // its socket is gone (the preferred address went down): loss recovery or the close deals with it
            continue
        }
        sendOrLose(target, single, rt)
    }
}

/**
 * True while no socket this loop sends on can suspend a send: the endpoint's, its preferred-address sockets and every path
 * socket are [NonSuspendingSend]s (the accelerated socket, or a loop's view of one a group shares), whose `send` is `trySend`. A flush then runs without a coroutine frame ([flushNow]).
 */
private fun EndpointLoop.sendsNeverSuspend(): Boolean {
    if (io !is NonSuspendingSend || suspendingPathSockets) return false
    val p = preferredIos
    for (i in 0 until p.size) if (p[i] !is NonSuspendingSend) return false
    return true
}

/**
 * A send that throws (EPERM from a filter, an unreachable route, a socket closed under a closing endpoint) loses this batch,
 * one that takes only part of it (a full send buffer) loses the rest, and one the kernel refused for single datagrams loses
 * those ([RefusedSlots.takeRefused], [PathMtuRefusedException.left]); loss detection repairs them, and [rt]'s connection
 * counts them (any other throwing send counts its whole batch, so the count may exceed what was really lost when a caller's
 * own socket fails mid-batch). It never propagates: it would end a loop coroutine.
 */
private suspend fun EndpointLoop.sendOrLose(
    target: DatagramIo,
    batch: PacketBatch,
    rt: ConnectionRuntime?,
) = sendOrLoseWith(target, batch, rt) { full -> if (full) target.trySend(batch) else target.send(batch) }

/** [sendOrLose]'s body; [send] sends [batch] on [target] (`trySend` once the socket refused part of a batch in this flush). */
private inline fun EndpointLoop.sendOrLoseWith(
    target: DatagramIo,
    batch: PacketBatch,
    rt: ConnectionRuntime?,
    send: (full: Boolean) -> Int,
) {
    var counted = 0
    var withoutDf = emptyList<io.ktor.network.sockets.InetSocketAddress>()
    val lost =
        if (isDefunct(target)) {
            batch.count // a lost socket is not written again: its paths wait for a move to a new one
        } else {
            try {
                withoutDf = skipSlotsWithoutDf(target, batch, copy)
                // a socket that already refused part of a batch in this flush (after its one wait for room) is not waited on
                // again: the flush holds flushLock, so each wait would stall ACKs and timers of every other connection
                val full = isFullThisFlush(target)
                val sent = if (batch.count == 0) 0 else send(full).coerceIn(0, batch.count)
                // a datagram of this batch the kernel refused as too large: a DPLPMTUD hint (RFC 8899 section 4.6). Taken after
                // every batch, stateless ones (rt null) too, so a refusal is never charged to the next connection's batch
                if (target is NonSuspendingSend) {
                    val tooBig = target.takeEmsgsize()
                    if (rt != null && tooBig > 0) {
                        val to = slotOfLength(batch, tooBig)
                        if (tooBig <= PATH_MTU_FLOOR) {
                            // DF in DO mode (probe refused) met a cached path MTU below QUIC's floor; a refusal that matches no
                            // datagram of this batch is not this connection's, and one whose length several destinations share
                            // (a probe on another path) cannot be placed: the socket reports only the length
                            if (to != null) rt.onPathMtuRefused(tooBig, target, to)
                        } else {
                            rt.core.onEmsgsize(tooBig)
                            core.markDirty(rt.core)
                        }
                    }
                }
                if (sent < batch.count && !full) fullThisFlush.add(target)
                // the socket answers for a datagram the kernel refused as for one it sent (ADR-0006, slot loss): only counted here
                val refused = if (target is RefusedSlots) target.takeRefused().coerceIn(0, sent) else 0
                if (refused > 0 && target is NonSuspendingSend) logRefusal(target)
                counted = sent - refused
                observer.datagramsSent += counted
                batch.count - counted
            } catch (e: QuicException.DontFragmentUnavailable) {
                // no DF for this destination's address family: nothing goes out without it, the connection has no viable path
                sendFailures++
                rt?.onDontFragmentUnavailable(e, target, null)
                batch.count
            } catch (e: PathMtuRefusedException) {
                sendFailures++
                if (rt != null && e.size <= PATH_MTU_FLOOR) rt.onPathMtuRefused(e.size, target, e.destination)
                observer.datagramsSent += e.left
                batch.count - e.left
            } catch (e: SocketDefunctException) {
                sendFailures++
                // a server's own socket serves every client: one refused destination must not take it down
                if (target !== io || clientOnly) socketLost(target, e)
                batch.count
            } catch (e: Throwable) {
                // a CancellationException too: a flush is not cancelled ([flush]), so it is the socket's own failure
                sendFailures++
                batch.count
            } finally {
                // slots the socket skipped for want of DF towards their family (no QUIC without DF): not sent, and their path
                // fails (it closes, or the connection ends, so their packets leave loss and congestion state with it). Taken
                // even when the send threw part-way through the batch: they are this batch's, never the next one's
                val refused = (target as? DfFamilyRestricted)?.takeDfRefusals().orEmpty()
                if (refused.isNotEmpty()) {
                    reportWithoutDf(refused, target, rt)
                    observer.datagramsSkippedNoDf += refused.size
                    observer.datagramsSent -= minOf(refused.size, counted) // the socket answered for them as if sent
                }
                if (withoutDf.isNotEmpty()) {
                    reportWithoutDf(withoutDf, target, rt)
                    observer.datagramsSkippedNoDf += withoutDf.size
                }
            }
        }
    if (lost > 0) lose(lost, rt)
}

/** A datagram of [target], a [NonSuspendingSend], the system refused, said once per errno and socket: nothing else tells an address that left the host from loss. */
private fun EndpointLoop.logRefusal(target: DatagramIo) {
    val errno = (target as NonSuspendingSend).refusalToLog()
    if (errno == 0) return
    observer.logger.emit(LogLevel.Warn) {
        "the system refused to send a datagram on the UDP socket ${target.localAddress} (errno $errno): lost, and counted in " +
            "datagramsDroppedSocket like every later one; a local address that left this host, a firewall, a missing route or " +
            "an ICMP error about a peer does this (logged once per errno and socket)"
    }
}

/** The destinations [refused] by [target] for want of DF in its latest send, or kept from it, reported to [rt]. */
private fun reportWithoutDf(
    refused: List<io.ktor.network.sockets.InetSocketAddress>,
    target: DatagramIo,
    rt: ConnectionRuntime?,
) {
    for (to in refused) {
        val family = ipFamilyOf(to)
        val e = QuicException.DontFragmentUnavailable(family, "this socket has no DF for ${family?.label ?: to}")
        rt?.onDontFragmentUnavailable(e, target, to)
    }
}

/**
 * Takes the slots of [batch] for the family [target] has no DF for ([DatagramIo.noDontFragmentFamily]) out of it, before the
 * send: an application's own socket only names the family (RFC 9000 section 14: "UDP datagrams MUST NOT be fragmented at the
 * IP layer"). Not for a socket of the library, which skips and reports them itself ([DfFamilyRestricted]). The other slots
 * keep their order. Returns the destinations of those taken out.
 */
internal fun skipSlotsWithoutDf(
    target: DatagramIo,
    batch: PacketBatch,
    scratch: ByteArray,
): List<io.ktor.network.sockets.InetSocketAddress> {
    val family = target.noDontFragmentFamily ?: return emptyList()
    if ((target as? DfFamilyRestricted)?.noDfFamily != null) return emptyList()
    val skipped = ArrayList<io.ktor.network.sockets.InetSocketAddress>()
    var kept = 0
    for (i in 0 until batch.count) {
        val to = batch.address(i)
        if (to != null && ipFamilyOf(to) == family) {
            skipped += to
            continue
        }
        if (kept != i) {
            val n = batch.length(i)
            batch.buffer(i).copyTo(scratch, 0, 0, n)
            batch.buffer(kept).copyFrom(scratch, 0, 0, n)
            batch.setLength(kept, n)
            if (to != null) batch.setAddress(kept, to)
            batch.setLocalAddress(kept, batch.localAddress(i))
            batch.setEcn(kept, batch.ecn(i))
            batch.setPath(kept, batch.path(i))
        }
        kept++
    }
    batch.count = kept
    return skipped
}

/**
 * The one destination of the slots of [batch] that are [length] bytes long, or null when none is, or when such slots go to
 * more than one destination (the accelerated socket reports a refused datagram by its length only, so the refusal cannot be
 * placed on a path; a later batch places it).
 */
internal fun slotOfLength(
    batch: PacketBatch,
    length: Int,
): io.ktor.network.sockets.InetSocketAddress? {
    var found: io.ktor.network.sockets.InetSocketAddress? = null
    for (i in 0 until batch.count) {
        if (batch.length(i) != length) continue
        val a = batch.address(i) ?: continue
        if (found == null) {
            found = a
        } else if (!found.sameIpAs(a)) {
            return null
        }
    }
    return found
}

internal fun EndpointLoop.lose(
    n: Int,
    rt: ConnectionRuntime?,
) {
    socketDrops += n
    if (rt != null) rt.core.datagramsDroppedSocket += n
}

/** By index: an iterator per send would allocate. */
private fun EndpointLoop.isFullThisFlush(target: DatagramIo): Boolean {
    for (i in 0 until fullThisFlush.size) if (fullThisFlush[i] === target) return true
    return false
}

/**
 * Drains events, sends what the dirty connections have to send, retires closed ones, re-arms their timers. Loop dispatcher
 * only; [touched] joins the dirty list first. Runs on the loop's thread for every received batch, timer and application
 * write, so it allocates nothing on its own when it cannot suspend ([sendsNeverSuspend], the accelerated socket): then it
 * takes the lock without waiting and calls [flushBody] directly, and only the suspending path gets a coroutine frame.
 *
 * A flush works for every connection of the loop, whoever calls it: one that is on the dirty list may be on it for its
 * timer, which left the heap for this flush ([timerTicks]). So the caller's cancellation never cuts it short: a call
 * cancelled while it waits for its turn leaves [touched] on the dirty list and wakes the timer coroutine for it, and one
 * that has its turn finishes the round first (a socket's wait for room, the only suspension, is short).
 */
internal suspend fun EndpointLoop.flush(
    touched: ConnectionCore? = null,
    signalTimer: Boolean = true,
) {
    // the admission path's refusals of the batch just handled, to the listener (bounded by RefusalReports)
    core.refusals?.drain { remote, reason -> observer.refused(remote, reason) }
    if (released) return // a coroutine resumed after the close job freed the batches
    if (touched != null) core.markDirty(touched) // before any wait: a flush under way takes it in its next round
    if (sendsNeverSuspend() && flushLock.tryLock()) {
        try {
            flushNow(signalTimer)
        } finally {
            flushLock.unlock()
        }
        return
    }
    flushSuspending(signalTimer)
}

/** [flush] when no send can suspend; `flushLock` held. */
private fun EndpointLoop.flushNow(signalTimer: Boolean) {
    flushBody(
        signalTimer,
        sendOut = { rt, out -> sendOutWith(rt, out) { t, b, r -> sendOrLoseWith(t, b, r) { t.trySend(b) } } },
        sendStateless = { t, b -> sendOrLoseWith(t, b, null) { t.trySend(b) } },
    )
}

/** [flush] through the lock, each send through [sendOrLose] (it may wait for room). */
private suspend fun EndpointLoop.flushSuspending(signalTimer: Boolean) {
    try {
        flushLock.lock()
    } catch (e: CancellationException) {
        wake.trySend(Unit) // the flush under way may be past its rounds: the timer coroutine's takes what is dirty
        throw e
    }
    try {
        withContext(NonCancellable) {
            flushBody(
                signalTimer,
                sendOut = { rt, out -> sendOutWith(rt, out) { t, b, r -> sendOrLose(t, b, r) } },
                sendStateless = { t, b -> sendOrLose(t, b, null) },
            )
        }
    } finally {
        flushLock.unlock()
    }
}

/**
 * The deadline [c] goes back into the timer heap with after a flush polled it at [now]: its own next one, with one
 * exception, the net under every timer of the core. A deadline is a function of the connection's state, and every
 * deadline the core reports is one that its timers or the poll after them serve (its harnesses check that). Should one
 * be reported that neither serves, the connection is woken again [STUCK_DEADLINE_DELAY] later,
 * [EndpointLoop.stuckDeadlinesForTest] counts it and the loop logs it once. One timer may uncover another that is due
 * (lost packets declared, then the PTO): up to [DUE_ROUNDS] rounds in a row that send nothing run at once.
 */
private fun EndpointLoop.rearmAfterFlush(
    c: ConnectionCore,
    now: TimeMark,
): TimeMark {
    val next = c.nextTimeoutOrNever()
    val ran = c.timersRan
    c.timersRan = false
    if (next > now) {
        c.dueRoundsUnsent = 0
        return next
    }
    // still due. Before its timers ran the timer coroutine takes it next; after them, a poll that sent nothing makes this
    // a round without effect (one that sent reset the count)
    if (!ran || ++c.dueRoundsUnsent <= DUE_ROUNDS) return next
    stuckDeadlinesForTest++
    if (stuckDeadlineLogged.compareAndSet(0, 1)) {
        observer.logger.emit(LogLevel.Warn) {
            "a connection's deadline (${c.earliestDeadlineName()}) was reported that no timer serves; it is woken every " +
                "$STUCK_DEADLINE_DELAY until its state changes (logged once per endpoint loop; please report it)"
        }
    }
    onStuckDeadlineForTest?.invoke()
    return now + STUCK_DEADLINE_DELAY
}

/** Rounds of timers and a poll that sent nothing a due deadline gets before [rearmAfterFlush] delays it. */
private const val DUE_ROUNDS = 16

/** How much later a connection whose deadline nothing serves is woken again ([rearmAfterFlush]). */
private val STUCK_DEADLINE_DELAY: Duration = Duration.parse("1ms")

/**
 * [rt]'s connection failed with [e] in a flush: it ends and its application is told. Never throws, whatever fails again on
 * the way (the same drain, say): out of here a failure would end the endpoint with every other connection.
 */
private fun EndpointLoop.failAlone(
    rt: ConnectionRuntime,
    e: Throwable,
    now: TimeMark,
) {
    val c = rt.core
    try {
        c.failInternal(e, now)
        rt.drainEvents()
    } catch (again: Throwable) {
        uncaught(again)
        // its Closed event may be lost with the drain that failed; each step of `failed` is guarded on its own
        rt.failed(QuicException.ConnectionLost.Internal("internal error: ${e.message ?: e::class.simpleName}", e))
    }
    if (c.state == ConnectionState.Closing) core.markDirty(c) // the next round sends its CONNECTION_CLOSE
}

/** What a flush does, with its two kinds of send passed in; `flushLock` held, nothing cancels it. */
private inline fun EndpointLoop.flushBody(
    signalTimer: Boolean,
    sendOut: (rt: ConnectionRuntime, out: PacketBatch) -> Unit,
    sendStateless: (target: DatagramIo, batch: PacketBatch) -> Unit,
) {
    if (released) return // freed while this flush waited for the lock
    val now = timeAwake()
    val dirty = core.dirty // the live list: this round and the ones after see what is marked meanwhile
    if (dirty.isEmpty() && !core.hasStateless) return
    val head = timers.peek()?.heapDeadline ?: TimeMark.NEVER
    fullThisFlush.clear()
    // connections marked dirty while this flush runs (a refusal in onHandshakeCompleted, a failure marking others) get
    // further rounds here: their CONNECTION_CLOSE must not wait for the next datagram or timer
    try {
        var rounds = 0
        while (dirty.isNotEmpty() && rounds++ < FLUSH_ROUNDS) {
            // the list is copied (into a list kept for it, by index: no copy or iterator allocated per flush): a flush can
            // retire connections, and a failure inside one marks others dirty
            val list = flushRound
            list.clear()
            for (i in 0 until dirty.size) list.add(dirty[i])
            core.clearDirty()
            for (k in 0 until list.size) {
                val c = list[k]
                val rt = runtimes[c] ?: continue
                try {
                    // a connection closing: its CONNECTION_CLOSE goes to the socket first, and the application side of the end
                    // (failing streams, waking waiters, the listener's onClosed) follows; the paths' addresses are what the send needs
                    if (c.state == ConnectionState.Closing) rt.refreshPathRemotes() else rt.drainEvents()
                    outBatch.clear()
                    // held for a drain past its idle deadline: nothing goes out (an application write would restart the timer,
                    // RFC 9000 section 10.1; the core's poll refuses it too) until the drain decides
                    if (!(c.idleHeld && c.idleDeadline() <= now) && c.poll(outBatch, now) > 0) {
                        sendOut(rt, outBatch)
                        c.dueRoundsUnsent = 0
                    }
                    rt.drainEvents()
                    // a poll that drained the connection (a held CONNECTION_CLOSE replayed with keys TLS installed in it) left its
                    // keys for after the events: they go now, not at a later poll the draining period may never bring
                    // (RFC 9000 section 10.2.2)
                    if (c.state == ConnectionState.Draining) c.releaseCryptoIfDraining()
                    rt.tick()
                } catch (e: Throwable) {
                    // a CancellationException too: out of a callback, it is that connection's failure
                    failAlone(rt, e, now)
                }
                if (c.state ==
                    ConnectionState.Closed
                ) {
                    handshakeEnded(rt)
                    rt.finish()
                    timers.remove(c)
                    core.noteClock(now) // the IDs a moved connection leaves behind are kept from now, not from its last event
                    core.remove(c)
                    runtimes.remove(c)?.forgotten()
                    if (shuttingDown && runtimes.isEmpty()) drained.complete(Unit)
                } else {
                    // held for a drain while its idle deadline stays passed: no timer of it runs until the drain decides
                    timers.update(c, if (c.idleHeld && c.idleDeadline() <= now) TimeMark.NEVER else rearmAfterFlush(c, now))
                }
            }
        }
    } finally {
        // the round's connections are not kept past the flush, also when it ends in an exception: a closed one would stay
        // reachable from the loop
        flushRound.clear()
    }
    if (dirty.isNotEmpty()) wake.trySend(Unit) // still more after the bounded rounds: the timer coroutine flushes again
    outBatch.clear()
    if (core.pollStateless(outBatch) > 0) sendStateless(io, outBatch)
    if (core.dirty.isNotEmpty()) flushesEndingDirtyForTest++
    val newHead = timers.peek()?.heapDeadline ?: TimeMark.NEVER
    if (signalTimer && newHead < head) wake.trySend(Unit)
}
