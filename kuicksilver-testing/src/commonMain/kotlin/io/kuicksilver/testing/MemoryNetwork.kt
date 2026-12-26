// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, ExperimentalAtomicApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.testing

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.toByteArray
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.IoCapabilities
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.ipLiteral
import io.kuicksilver.quic.sameIpAs
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.yield
import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.fetchAndIncrement
import kotlin.concurrent.atomics.incrementAndFetch

/**
 * An in-memory UDP network for application tests: no sockets, no ports, the same behaviour on every platform. Each
 * [open] binds a [DatagramIo] at an address; a datagram reaches the socket bound to its destination or vanishes, like
 * UDP. Plug it into an endpoint with `quicEndpointConfig { io = { network.open(it) } }`; a client migrates by passing
 * `network.open(newAddress)` to `migrate`. Safe to share between endpoint loops running on different threads.
 *
 * Like UDP sockets, each socket holds at most [receiveBuffer] unread datagrams and drops (and counts in [dropped]) what
 * arrives on top; a datagram larger than the receiver's slot is dropped, not truncated; `open` on port 0 binds a free
 * ephemeral port when [assignEphemeralPorts] is true.
 *
 * A socket opened on `0.0.0.0` or `::` takes what is sent to its port at any address of either family that has no socket of
 * its own, as the library's dual-stack sockets do on their host, and says which address that was (`PacketBatch.localAddress`).
 * It sends from the address a slot names there; without one, from the destination's own address with the socket's port, since
 * to such a socket the whole network is one host. A datagram sent *to* `0.0.0.0` or `::` goes to `127.0.0.1` or `::1`.
 *
 * @param receiveBuffer Unread datagrams a socket holds before it drops new ones; at least 1.
 * @param assignEphemeralPorts Whether `open` on port 0 picks a free port (49152 and up) instead of binding port 0 itself.
 */
public class MemoryNetwork
    @ExperimentalKuicksilverApi
    constructor(
        @property:ExperimentalKuicksilverApi
        public val receiveBuffer: Int,
        @property:ExperimentalKuicksilverApi
        public val assignEphemeralPorts: Boolean = true,
    ) {
        /** A network whose sockets hold 256 unread datagrams and assign ephemeral ports. */
        public constructor() : this(DEFAULT_RECEIVE_BUFFER)

        init {
            require(receiveBuffer >= 1) { "receiveBuffer must be at least 1" }
        }

        // addresses compare by their bytes and zone (find, isCut: sameIpAs): `::1` and `0:0:0:0:0:0:0:1` are one socket on
        // every platform, though Kotlin/Native's InetSocketAddress compares the text it was made with, and `fe80::1%1` and
        // `fe80::1%2` are two, though java.net's equality leaves the IPv6 zone out (so a map key holds a list, and the cut
        // addresses are a list)
        // copied on write, each snapshot shareable before it is published (io.kuicksilver.native.SharedMap): opens and closes
        // of several threads copy the same snapshot at once
        private val sockets = io.kuicksilver.native.SharedMap<InetSocketAddress, List<MemorySocket>>()
        private val cutAddresses = AtomicReference<List<InetSocketAddress>>(emptyList())
        private val droppedCount = AtomicLong(0)
        private val nextEphemeral = AtomicLong(EPHEMERAL_FIRST.toLong())

        /** Largest datagram the network carries (bytes); bigger ones vanish, like a path that drops instead of fragmenting. */
        @Volatile public var mtu: Int = 65_535

        /** Datagrams that found no socket at their destination, crossed a [cut] address, exceeded [mtu] or the receiver's slot, or met a full receive buffer. */
        public val dropped: Long get() = droppedCount.load()

        /**
         * Binds a socket at [local]; IllegalStateException while another open socket holds the address (`0.0.0.0` and `::` are
         * one address, and leave the others free). Closing the socket frees it. Port 0 binds a free ephemeral port of the same
         * host when [assignEphemeralPorts] is true (the socket's `localAddress` says which).
         */
        public fun open(local: InetSocketAddress): DatagramIo = open(local, IoCapabilities.Portable)

        /**
         * As the other `open`, a socket with [capabilities] instead of those of a plain one. A datagram's ECN mark arrives when the
         * sender has `ecnSend` and the receiver `ecnReceive`, and one receive takes up to `batch` datagrams. The rest only tells
         * the endpoint what to do: `df` starts path MTU discovery (against [mtu]), and the network carries each datagram by itself
         * whatever `gsoMaxSegments` and `gro` say.
         */
        @ExperimentalKuicksilverApi
        public fun open(
            local: InetSocketAddress,
            capabilities: IoCapabilities,
        ): DatagramIo {
            require(capabilities.batch >= 1) { "a socket receives at least 1 datagram per call" }
            // the host as its literal: `hostname` is a reverse DNS lookup on the JVM and Android (the name, not the literal,
            // would then name the bound address)
            while (true) {
                val current = sockets.load()
                val address = if (local.port == 0 && assignEphemeralPorts) ephemeral(local.ipLiteral(), current) else local
                check(boundAt(current, address) == null) { "$address is already bound on this MemoryNetwork" }
                val socket = MemorySocket(this, address, receiveBuffer, capabilities)
                if (sockets.compareAndSet(current, current + (address to (current[address].orEmpty() + socket)))) return socket
            }
        }

        /** The next free port of [host] in 49152..65535 (RFC 6335 dynamic ports), wrapping around. */
        private fun ephemeral(
            host: String,
            bound: Map<InetSocketAddress, List<MemorySocket>>,
        ): InetSocketAddress {
            repeat(EPHEMERAL_COUNT) {
                val port = EPHEMERAL_FIRST + (nextEphemeral.fetchAndIncrement() - EPHEMERAL_FIRST).mod(EPHEMERAL_COUNT.toLong()).toInt()
                val candidate = InetSocketAddress(host, port)
                // a port no socket shadows: a wildcard one has it at every address
                val taken =
                    bound.values.any { list ->
                        list.any {
                            it.localAddress.port == port &&
                                (it.wildcard || isUnspecified(candidate) || it.localAddress.sameIpAs(candidate))
                        }
                    }
                if (!taken) return candidate
            }
            throw IllegalStateException("no free ephemeral port on $host")
        }

        /** From now on nothing reaches [address] and nothing it sends arrives: the address went dark (a dead Wi-Fi). */
        public fun cut(address: InetSocketAddress) {
            update(cutAddresses) { it + address }
        }

        /** Undoes [cut]. */
        public fun restore(address: InetSocketAddress) {
            update(cutAddresses) { list -> list.filterNot { it.sameIpAs(address) } }
        }

        /** Carries [bytes] from [sender], which names [source] or leaves it to the network, to whatever is bound at [to]. */
        internal fun deliver(
            sender: MemorySocket,
            source: InetSocketAddress?,
            to: InetSocketAddress,
            bytes: ByteArray,
            ecn: Ecn,
        ) {
            val cut = cutAddresses.load()
            val bound = sockets.load()
            var reached = to
            var target = find(bound, to)
            if ((target == null || target.wildcard) && isUnspecified(to)) {
                // an IPv4-mapped ::ffff:0.0.0.0 is IPv4, whether or not the platform keeps its text
                reached = InetSocketAddress(if ('.' in to.ipLiteral()) "127.0.0.1" else "::1", to.port)
                target = find(bound, reached)
            }
            val from =
                when {
                    !sender.wildcard -> sender.localAddress
                    source != null && !isUnspecified(source) -> source
                    else -> InetSocketAddress(reached.ipLiteral(), sender.localAddress.port)
                }
            val dark =
                isCut(cut, from) || isCut(cut, reached) || isCut(cut, sender.localAddress) ||
                    (target != null && isCut(cut, target.localAddress))
            if (dark || bytes.size > mtu || target == null || !target.offer(MemoryDatagram(bytes, from, reached, ecn))) countDrop()
        }

        internal fun countDrop() {
            droppedCount.incrementAndFetch()
        }

        internal fun unbind(socket: MemorySocket) {
            sockets.update {
                val here = it[socket.localAddress].orEmpty()
                when {
                    socket !in here -> it
                    here.size == 1 -> it - socket.localAddress
                    else -> it + (socket.localAddress to here.filter { s -> s !== socket })
                }
            }
        }

        /**
         * The socket a datagram to [a] reaches: the one bound there, else a wildcard one of that port. Among the map's own hit
         * first, else among all, each confirmed by [sameIpAs] (bytes and zone: the map's equality is java.net's on the JVM, which
         * leaves the zone out, and the text on Kotlin/Native).
         */
        private fun find(
            bound: Map<InetSocketAddress, List<MemorySocket>>,
            a: InetSocketAddress,
        ): MemorySocket? {
            bound[a]?.firstOrNull { it.localAddress.sameIpAs(a) }?.let { return it }
            var wildcard: MemorySocket? = null
            for (list in bound.values) {
                for (s in list) {
                    if (s.localAddress.sameIpAs(a)) return s
                    if (s.wildcard && s.localAddress.port == a.port) wildcard = s
                }
            }
            return wildcard
        }

        /** The socket that keeps [a] from being bound: one at the same address, `0.0.0.0` and `::` being the same. */
        private fun boundAt(
            bound: Map<InetSocketAddress, List<MemorySocket>>,
            a: InetSocketAddress,
        ): MemorySocket? = find(bound, a)?.takeIf { !it.wildcard || isUnspecified(a) }

        private fun isCut(
            cut: List<InetSocketAddress>,
            a: InetSocketAddress,
        ): Boolean = cut.isNotEmpty() && cut.any { it.sameIpAs(a) }

        internal companion object {
            private val ANY = listOf(InetSocketAddress("0.0.0.0", 0), InetSocketAddress("::", 0))

            /** Whether [a] is `0.0.0.0`, its IPv4-mapped form or `::`, in any spelling. */
            fun isUnspecified(a: InetSocketAddress): Boolean {
                // only these texts hold no other digit; the address made anew has the port ANY has
                val text = a.ipLiteral()
                return text.none { it in '1'..'9' } && InetSocketAddress(text, 0).let { at -> ANY.any { it.sameIpAs(at) } }
            }

            const val DEFAULT_RECEIVE_BUFFER = 256
            const val EPHEMERAL_FIRST = 49152
            const val EPHEMERAL_COUNT = 65536 - EPHEMERAL_FIRST
        }

        private inline fun <T> update(
            ref: AtomicReference<T>,
            f: (T) -> T,
        ) {
            while (true) {
                val v = ref.load()
                if (ref.compareAndSet(v, f(v))) return
            }
        }
    }

/** What a [MemorySocket]'s inbox holds: [to] is the address it was sent to. */
internal class MemoryDatagram(
    val bytes: ByteArray,
    val from: InetSocketAddress,
    val to: InetSocketAddress,
    val ecn: Ecn,
)

/** One socket of a [MemoryNetwork]: an inbox of [receiveBuffer] datagrams. */
internal class MemorySocket(
    private val network: MemoryNetwork,
    override val localAddress: InetSocketAddress,
    receiveBuffer: Int,
    private val caps: IoCapabilities,
) : DatagramIo {
    private val inbox = Channel<MemoryDatagram>(receiveBuffer)
    override val capabilities: StateFlow<IoCapabilities> = MutableStateFlow(caps)

    /** Bound to every address: `0.0.0.0` or `::`. */
    val wildcard: Boolean = MemoryNetwork.isUnspecified(localAddress)

    fun offer(datagram: MemoryDatagram): Boolean = inbox.trySend(datagram).isSuccess

    override suspend fun receive(into: PacketBatch): Int {
        if (into.count >= into.capacity) return 0
        // like a socket: a non-empty buffer answers at once, after a yield, so a receiver on a busy socket shares its dispatcher;
        // the yield comes before the take, so a receiver cancelled there loses nothing
        @OptIn(ExperimentalCoroutinesApi::class)
        if (!inbox.isEmpty) yield()
        val first = into.count
        while (into.count == first) take(inbox.tryReceive().getOrNull() ?: inbox.receive(), into)
        while (into.count < into.capacity && into.count - first < caps.batch) take(inbox.tryReceive().getOrNull() ?: break, into)
        return into.count - first
    }

    private fun take(
        d: MemoryDatagram,
        into: PacketBatch,
    ) {
        if (d.bytes.size > into.segmentSize) {
            network.countDrop() // too large for the slot: dropped like a DF datagram, never truncated
            return
        }
        val i = into.count
        into.buffer(i).copyFrom(d.bytes, 0, 0, d.bytes.size)
        into.setLength(i, d.bytes.size)
        into.setAddress(i, d.from)
        if (wildcard) into.setLocalAddress(i, d.to)
        into.setEcn(i, if (caps.ecnReceive) d.ecn else Ecn.NotEct)
    }

    override suspend fun send(batch: PacketBatch): Int = trySend(batch)

    /** Hands every addressed slot to the network (what happens there is UDP's business) and counts those; a closed socket sends nothing. */
    override fun trySend(batch: PacketBatch): Int {
        if (closed) return 0
        var sent = 0
        for (i in 0 until batch.count) {
            network.deliver(
                this,
                batch.localAddress(i),
                batch.address(i) ?: continue,
                batch.buffer(i).toByteArray(batch.length(i)),
                if (caps.ecnSend) batch.ecn(i) else Ecn.NotEct,
            )
            sent++
        }
        return sent
    }

    @Volatile private var closed = false

    override fun close() {
        closed = true
        if (inbox.close()) network.unbind(this)
    }
}
