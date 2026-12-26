// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.PacketBatch
import kotlinx.coroutines.delay
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.update
import kotlin.time.Duration

/**
 * An engine endpoint's socket on a network that cuts UDP flows: once [cut], [n] more datagram batches pass each way,
 * then nothing, until [heal]. [receiveDelay] holds every received batch that long before the endpoint sees it (a path
 * with a longer RTT; batches that wait behind one another add up).
 */
@OptIn(ExperimentalAtomicApi::class)
internal class FaultyIo(
    private val d: DatagramIo,
) : DatagramIo by d {
    private val sendLeft = AtomicInt(Int.MAX_VALUE)
    private val receiveLeft = AtomicInt(Int.MAX_VALUE)

    @kotlin.concurrent.Volatile var receiveDelay: Duration = Duration.ZERO

    fun cut(n: Int) {
        sendLeft.store(n)
        receiveLeft.store(n)
    }

    fun heal() = cut(Int.MAX_VALUE)

    private fun pass(
        left: AtomicInt,
        count: Int,
    ): Boolean {
        while (true) {
            val l = left.load()
            if (l == Int.MAX_VALUE) return true
            if (l < count) {
                left.store(0)
                return false
            }
            if (left.compareAndSet(l, l - count)) return true
        }
    }

    override suspend fun send(batch: PacketBatch): Int = if (pass(sendLeft, batch.count)) d.send(batch) else batch.count

    override fun trySend(batch: PacketBatch): Int = if (pass(sendLeft, batch.count)) d.trySend(batch) else batch.count

    override suspend fun receive(into: PacketBatch): Int {
        while (true) {
            val before = into.count
            val n = d.receive(into)
            if (n > 0 && receiveDelay.isPositive()) delay(receiveDelay)
            if (n <= 0 || pass(receiveLeft, n)) return n
            into.count = before // dropped on the way
        }
    }
}

/** [d], with [leaves] called for each batch it is given to send, before it goes. */
internal class WatchedIo(
    private val d: DatagramIo,
    private val leaves: (PacketBatch) -> Unit,
) : DatagramIo by d {
    override suspend fun send(batch: PacketBatch): Int {
        leaves(batch)
        return d.send(batch)
    }

    override fun trySend(batch: PacketBatch): Int {
        leaves(batch)
        return d.trySend(batch)
    }
}

/** The connection ID a client's connection gives itself in its handshake packets (RFC 9000 section 17.2); null: a short header. */
internal fun PacketBatch.sourceConnectionId(i: Int): String? {
    val b = buffer(i)
    if (b[0].toInt() and 0x80 == 0) return null
    val source = 6 + b[5]
    return (1..b[source]).joinToString(":") { b[source + it].toString() }
}

/** Every [FaultyIo] an engine opened, and the faults for those it opens later (an endpoint bound at the first HTTP/3 attempt). */
@OptIn(ExperimentalAtomicApi::class)
internal class FaultyIos {
    val opened = AtomicReference(emptyList<FaultyIo>())

    @kotlin.concurrent.Volatile private var cutAt: Int? = null

    @kotlin.concurrent.Volatile private var delay: Duration = Duration.ZERO

    fun cut(n: Int = 0) {
        cutAt = n
        opened.load().forEach { it.cut(n) }
    }

    fun heal() {
        cutAt = null
        opened.load().forEach { it.heal() }
    }

    fun delayReceived(d: Duration) {
        delay = d
        opened.load().forEach { it.receiveDelay = d }
    }

    suspend fun open(local: InetSocketAddress): DatagramIo =
        FaultyIo(DatagramIo.open(local)).also { f ->
            cutAt?.let { f.cut(it) }
            f.receiveDelay = delay
            opened.update { it + f }
        }
}

/**
 * Holds what the engine's endpoints receive once a client handshake completed on this side, until [release]: a server's
 * answer to the client's Finished (a certificate_required alert, RFC 9846 section 4.5.1.3) then reaches the client only
 * when the test says so, whatever the host's timing. [keylog] arms the hold at `CLIENT_TRAFFIC_SECRET_0`, which TLS
 * derives as it reads the server's Finished, before the client's own Finished goes out; [open] is `endpointIoForTest`.
 * Every new handshake arms it again.
 */
@OptIn(ExperimentalAtomicApi::class)
internal class ReceiveGate {
    private val held = AtomicReference<kotlinx.coroutines.CompletableDeferred<Unit>?>(null)

    /** Handshakes that armed the hold. */
    val armed = AtomicInt(0)

    @OptIn(io.kuicksilver.annotations.DelicateKuicksilverApi::class)
    val keylog =
        io.kuicksilver.tls.KeylogSink { line ->
            if (line.startsWith("CLIENT_TRAFFIC_SECRET_0 ")) {
                held.compareAndSet(null, kotlinx.coroutines.CompletableDeferred())
                armed.addAndFetch(1)
            }
        }

    /** Holds what comes from now on, without a handshake that arms it. */
    fun hold() {
        held.compareAndSet(null, kotlinx.coroutines.CompletableDeferred())
    }

    /** Lets the held datagrams through; whether the hold was armed. */
    fun release(): Boolean = held.exchange(null)?.complete(Unit) == true

    suspend fun open(local: InetSocketAddress): DatagramIo = Held(DatagramIo.open(local))

    private inner class Held(
        private val d: DatagramIo,
    ) : DatagramIo by d {
        override suspend fun receive(into: PacketBatch): Int {
            val n = d.receive(into)
            held.load()?.await()
            return n
        }
    }
}
