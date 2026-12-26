// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testing

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.toByteArray
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.EndpointCore
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.ipLiteral
import io.kuicksilver.quic.sameIpAs
import io.kuicksilver.tls.QuicCrypto
import io.kuicksilver.tls.TlsConfig
import kotlinx.coroutines.runBlocking
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.nanoseconds

/** Outcome of a simulator run. */
public class SimResult(
    public val finished: Boolean,
    public val elapsed: Duration,
    public val traceHash: Long,
    public val violations: List<String>,
)

/** The two cores of a simulated connection and what the scenario observed about them. */
@OptIn(ExperimentalKuicksilverApi::class)
public class SimConnection internal constructor(
    public val client: ConnectionCore,
) {
    public var server: ConnectionCore? = null
        internal set
    public val clientEvents: MutableList<ConnectionEvent> = ArrayList()
    public val serverEvents: MutableList<ConnectionEvent> = ArrayList()
    public var maxPtoCount: Int = 0
        internal set
    public val handshakeDone: Boolean get() =
        clientEvents.any { it is ConnectionEvent.HandshakeCompleted } &&
            serverEvents.any { it is ConnectionEvent.HandshakeCompleted }

    public fun closed(): QuicException.ConnectionLost? =
        (clientEvents + serverEvents).filterIsInstance<ConnectionEvent.Closed>().firstOrNull()?.reason
}

/**
 * A deterministic network between two cores under virtual time: every random choice comes from [seed],
 * so a run reproduces byte for byte with [NullCryptoProvider] (OpenSSL draws its own randomness for key shares).
 * Its batch and both endpoint cores hold native memory on Kotlin/Native: [close] it (`use {}`) when the run is over. One
 * simulator runs one connection: a second [connect] fails.
 *
 * Link parameters that would do nothing are refused with an IllegalArgumentException: an [EcnMarking] other than
 * [EcnMarking.Pass] when `pathCapabilities` (by default those of a plain socket) mark no datagram.
 */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)
public class Simulator(
    public val seed: Long,
    clientToServer: LinkParams,
    serverToClient: LinkParams = clientToServer,
    private val crypto: QuicCrypto = NullCryptoProvider,
    private val pathCapabilities: io.kuicksilver.quic.IoCapabilities = io.kuicksilver.quic.IoCapabilities.Portable,
) : AutoCloseable {
    init {
        requireEcn(clientToServer)
        requireEcn(serverToClient)
    }

    private fun requireEcn(link: LinkParams) =
        require(pathCapabilities.ecnSend || link.ecn == EcnMarking.Pass || (link.ecn as? EcnMarking.CeRate)?.rate == 0.0) {
            "$link marks or bleaches ECN, but the endpoints send no ECN mark: pass pathCapabilities with ecnSend"
        }

    public var now: TimeMark = TimeMark(1_000_000_000L)
        private set
    private val random = Random(seed)
    private val c2s = SimLink(clientToServer, Random(seed * 31 + 1), "c2s")
    internal val s2c = SimLink(serverToClient, Random(seed * 31 + 2), "s2c")

    /** The links to and from the server's preferred address ([connect] with `preferredAddress`): the same impairments. */
    private val c2sPreferred = SimLink(clientToServer, Random(seed * 31 + 3), "c2s-preferred")
    private val s2cPreferred = SimLink(serverToClient, Random(seed * 31 + 4), "s2c-preferred")
    private var preferred: InetSocketAddress? = null

    /** The socket id the server endpoint uses for its preferred address (`PREFERRED_SOCKET` inside kuicksilver-quic). */
    private val preferredSocket = io.kuicksilver.quic.PathId(-1)

    /** The client's current source address as the server sees it; [rebindClient] changes it (NAT rebind). */
    public var clientAddress: InetSocketAddress = InetSocketAddress("10.0.0.1", 40000)
        internal set
    private val serverAddr = InetSocketAddress("10.0.0.2", 443)

    /** Extra client paths (migration tests drive them): each has its own local address and link pair; index 0 is the first path. */
    private class ClientPath(
        val local: InetSocketAddress,
        val c2s: SimLink,
        val s2c: SimLink,
    )

    private val extraPaths = ArrayList<ClientPath>()

    /** Test hook: the source address of the last client datagram the server endpoint received. */
    public var lastClientSourceSeenByServer: InetSocketAddress? = null
        private set
    private val batch = PacketBatch(32)
    private var conn: SimConnection? = null
    private val clientEndpoint: EndpointCore =
        try {
            EndpointCore(
                QuicEndpointConfig.Builder().apply { runtime { crypto = this@Simulator.crypto } }.build(),
                Random(seed + 3),
            )
        } catch (e: Throwable) {
            batch.close() // native memory: nothing else would free it
            throw e
        }
    private var serverEndpoint: EndpointCore? = null
    private val invariants = SimInvariants()
    private var traceHash = Fnv1a64.BASIS
    private val start = now

    /** Scenario hook: drop the next client datagram (tail-loss tests). */
    public var dropNextClientToServer: Boolean
        get() = c2s.dropNext
        set(v) {
            c2s.dropNext = v
        }

    /** The timers of both endpoints ([useTimers]); null: exact, every deadline is served at its very time. */
    private var clientTimer: SimTimer? = null
    private var serverTimer: SimTimer? = null

    /** The application worked on that side since the last step ([applicationWorked]). */
    private var clientWorked = false
    private var serverWorked = false

    /**
     * From now on the endpoints' timers fire as [model] says and each endpoint is polled only when its loop would; call it before the
     * run. A scenario that writes or reads between steps then reports it with [applicationWorked]. Off by default.
     */
    internal fun useTimers(model: TimerModel) {
        clientTimer = SimTimer(model, Random(seed * 31 + 5))
        serverTimer = SimTimer(model, Random(seed * 31 + 6))
    }

    /** The application of [core]'s side wrote, read or opened something: its loop polls it at once ([useTimers]). */
    internal fun applicationWorked(core: ConnectionCore) {
        if (core === conn?.client) clientWorked = true else serverWorked = true
    }

    /** Scenario hook: a value that must keep changing while the link is alive (bytes delivered to the application). */
    public var progress: Long = 0

    /** Changes the MTU of either direction mid-run (null — unlimited): datagrams already on the wire still arrive. */
    public fun setMtu(
        clientToServer: Int?,
        serverToClient: Int?,
    ) {
        c2s.mtu = clientToServer
        s2c.mtu = serverToClient
    }

    /** NAT rebind: from now on the server sees the client's datagrams from a new port and/or host. */
    public fun rebindClient(
        port: Int? = null,
        host: String? = null,
    ) {
        // the literal: `hostname` is a reverse DNS lookup on the JVM and Android, and the new address would carry its name
        clientAddress =
            InetSocketAddress(host ?: clientAddress.ipLiteral(), port ?: clientAddress.port)
    }

    /** Adds a client path with its own local address and link impairments; returns its index (the first path is 0). Traffic moves there only when the core switches paths. */
    public fun addClientPath(
        local: InetSocketAddress,
        params: LinkParams,
    ): Int {
        requireEcn(params)
        val k = extraPaths.size + 1
        extraPaths +=
            ClientPath(
                local,
                SimLink(params, Random(seed * 31 + 100 + 2 * k), "c2s#$k"),
                SimLink(params, Random(seed * 31 + 101 + 2 * k), "s2c#$k"),
            )
        return k
    }

    /** Datagrams delivered through the server's preferred address so far (both directions). */
    @ExperimentalKuicksilverApi
    public val preferredDelivered: Long get() = c2sPreferred.delivered + s2cPreferred.delivered

    /** Datagrams delivered on path [index] so far (both directions). */
    public fun pathDelivered(index: Int): Long =
        if (index ==
            0
        ) {
            c2s.delivered + s2c.delivered
        } else {
            extraPaths[index - 1].let { it.c2s.delivered + it.s2c.delivered }
        }

    public fun connect(
        client: QuicConfig = QuicConfig.Default,
        server: QuicConfig = QuicConfig.Default,
        tlsClient: TlsConfig,
        tlsServer: TlsConfig,
    ): SimConnection = connect(client, server, tlsClient, tlsServer, null)

    /** [connect] to a server that offers [preferredAddress] (RFC 9000 section 9.6), reached through links of its own with the same impairments. */
    @ExperimentalKuicksilverApi
    public fun connect(
        client: QuicConfig = QuicConfig.Default,
        server: QuicConfig = QuicConfig.Default,
        tlsClient: TlsConfig,
        tlsServer: TlsConfig,
        preferredAddress: io.kuicksilver.quic.PreferredAddress?,
    ): SimConnection {
        preferred = preferredAddress?.ipv4 ?: preferredAddress?.ipv6
        // one connection per simulator: replacing the server would free the cores the first SimConnection still points at
        check(serverEndpoint == null) { "a Simulator runs one connection; make another Simulator for the next" }
        serverEndpoint =
            EndpointCore(
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        this.server =
                            QuicServerConfig
                                .Builder(tlsServer)
                                .apply {
                                    quic = server
                                    this.preferredAddress = preferredAddress
                                }.build()
                        ; runtime { crypto = this@Simulator.crypto }
                    }.build(),
                Random(seed + 5),
            )
        val c = SimConnection(clientEndpoint.connect(QuicClientConfig.Builder(tlsClient).apply { quic = client }.build(), serverAddr, now))
        c.client.setPathCapabilities(io.kuicksilver.quic.PathId.Initial, pathCapabilities)
        conn =
            c
        return c
    }

    private fun hash(
        b: ByteArray,
        dir: Int,
        ecn: Ecn,
        from: InetSocketAddress,
    ) {
        var h = traceHash
        h = Fnv1a64.mix(h, dir.toLong())
        h = Fnv1a64.mix(h, b.size.toLong())
        h = Fnv1a64.mix(h, now.nanos)
        h = Fnv1a64.mix(h, ecn.ordinal.toLong())
        h = Fnv1a64.mix(h, from.port.toLong())
        traceHash = h
    }

    private fun poll(
        core: ConnectionCore,
        link: SimLink,
    ) {
        batch.clear()
        val n = core.poll(batch, now)
        for (i in 0 until n) {
            val bytes = batch.buffer(i).toByteArray(batch.length(i))
            link.send(bytes, batch.ecn(i), now)
        }
    }

    private fun deliver(
        ep: EndpointCore,
        link: SimLink,
        from: InetSocketAddress,
        dir: Int,
        socket: io.kuicksilver.quic.PathId = io.kuicksilver.quic.PathId.Initial,
    ): ConnectionCore? {
        var last: ConnectionCore? = null
        for (d in link.due(now)) {
            hash(d.bytes, dir, d.ecn, from)
            if (dir ==
                1
            ) {
                lastClientSourceSeenByServer = from
            }
            val b = PacketBuffer.allocate(d.bytes.size)
            try {
                b.copyFrom(d.bytes, 0, 0, d.bytes.size)
                ep.handleDatagram(b, d.bytes.size, from, d.ecn, now, socket)?.let {
                    last =
                        it
                }
            } finally {
                b.close()
            }
        }
        val before = ep.connectionCount
        if (ep.processPending(now) > 0 &&
            last == null
        ) {
            last = ep.connections().last().takeIf { ep.connectionCount > before }
        }
        return last
    }

    private var closed = false

    /**
     * Frees the batch and both endpoint cores, with every connection they hold (native memory on Kotlin/Native); the
     * simulator cannot run afterwards. A second call does nothing.
     */
    override fun close() {
        if (closed) return
        closed = true
        try {
            serverEndpoint?.close()
        } finally {
            serverEndpoint = null
            try {
                clientEndpoint.close()
            } finally {
                batch.close()
            }
        }
    }

    /** Datagrams the connection under test sent in the current step, per side ([settleDeadline]). */
    private var clientSent = 0
    private var serverSent = 0

    /** The side's loop has a reason to poll in this step; always with exact timers. */
    private var clientPolled = true
    private var serverPolled = true

    /**
     * [core]'s timers ran in this step, it took no datagram since and its poll sent nothing ([sent] is 0): it must not ask
     * to be woken at or before now again. A loop driven by [ConnectionCore.nextTimeout] calls it at once then, as this does:
     * timers and [poll] again, until it sends or its deadline lies ahead. One timer may uncover another that is due (lost
     * packets declared, then the PTO), so a few rounds are in order; a deadline still due after [DEADLINE_ROUNDS] of them is
     * one nothing serves: a violation.
     */
    private inline fun settleDeadline(
        core: ConnectionCore,
        sent: () -> Int,
        poll: () -> Unit,
    ) {
        var rounds = 0
        while (sent() == 0 && core.state != ConnectionState.Closed && core.nextTimeoutOrNever() <= now) {
            if (++rounds > DEADLINE_ROUNDS) {
                invariants.stuckDeadline(core, now, DEADLINE_ROUNDS)
                return
            }
            core.onTimeout(now)
            poll()
        }
    }

    private fun pollEndpoint(
        ep: EndpointCore,
        link: SimLink,
    ) {
        for (core in ep.connections()) {
            if (!clientPolled) continue
            batch.clear()
            val n = core.poll(batch, now)
            if (core === conn?.client) clientSent += n
            for (i in 0 until n) {
                val bytes = batch.buffer(i).toByteArray(batch.length(i))
                // a client datagram to the server's preferred address takes that address's link
                val toPreferred = preferred?.let { p -> batch.address(i)?.sameIpAs(p) } == true
                (if (toPreferred) c2sPreferred else link).send(bytes, batch.ecn(i), now)
            }
        }
        batch.clear()
        val n = ep.pollStateless(batch)
        for (i in 0 until
            n) {
            link.send(batch.buffer(i).toByteArray(batch.length(i)), batch.ecn(i), now)
        }
    }

    /** Server datagrams travel on the link of the client address they are sent to; one addressed to a port the client no longer has (after a rebind) is lost, as in the real network. */
    private fun pollServer(ep: EndpointCore) {
        for (core in ep.connections()) {
            if (!serverPolled) continue
            batch.clear()
            val n = core.poll(batch, now)
            if (core === conn?.server) serverSent += n
            for (i in 0 until n) {
                val bytes = batch.buffer(i).toByteArray(batch.length(i))
                if (batch.path(i) == preferredSocket) {
                    if (batch.address(i)!!.sameIpAs(clientAddress)) s2cPreferred.send(bytes, batch.ecn(i), now) else misrouted++
                } else {
                    routeToClient(bytes, batch.ecn(i), batch.address(i)!!)
                }
            }
        }
        batch.clear()
        val n = ep.pollStateless(batch)
        for (i in 0 until n) routeToClient(batch.buffer(i).toByteArray(batch.length(i)), batch.ecn(i), batch.address(i)!!)
    }

    private fun routeToClient(
        bytes: ByteArray,
        ecn: Ecn,
        to: InetSocketAddress,
    ) {
        if (to.sameIpAs(clientAddress)) {
            s2c.send(bytes, ecn, now)
            return
        }
        for (p in extraPaths) {
            if (p.local.sameIpAs(to)) {
                p.s2c.send(bytes, ecn, now)
                return
            }
        }
        misrouted++
    }

    /** Server datagrams addressed to no current client address (dropped). */
    public var misrouted: Long = 0
        private set

    private fun drain(
        core: ConnectionCore,
        into: MutableList<ConnectionEvent>,
    ) {
        while (true) {
            val e =
                core.nextEvent() ?: break
            into += e
            if (e is ConnectionEvent.VerifyRequested) core.resumeVerify(runBlocking { e.session.verifyPeer(e.chain) }, now)
            if (e is ConnectionEvent.TrustCommitRequested) {
                core.resumeTrustCommit(runBlocking { runCatching { e.session.commitTrust() } }.exceptionOrNull(), now)
            }
            // a server's sniSelector answers at once, inside the step: virtual time does not move while it runs
            if (e is ConnectionEvent.SniRequested) core.resumeSni(runBlocking { e.session.selectSni(e.clientHello) }, now)
        }
    }

    /** One virtual step: fire due timers, deliver due datagrams, poll both cores, check invariants. */
    private fun step() {
        val c = conn ?: return
        clientSent = 0
        serverSent = 0
        val clientFired = clientTimer?.fired(now) != false
        val serverFired = serverTimer?.fired(now) != false
        val clientBefore = c.client.stats.bytesReceived
        val serverBefore = c.server?.stats?.bytesReceived ?: 0
        val clientTimed = clientFired && c.client.nextTimeoutOrNever() <= now
        if (clientTimed) c.client.onTimeout(now)
        val timedServer = c.server?.takeIf { serverFired && it.nextTimeoutOrNever() <= now }
        timedServer?.onTimeout(now)
        val clientHad = if (clientTimed) c.client.stats.bytesReceived else 0
        val serverHad = timedServer?.stats?.bytesReceived ?: 0
        val sep = serverEndpoint!!
        deliver(sep, c2s, clientAddress, 1)?.let {
            if (c.server ==
                null
            ) {
                c.server = it
                it.setPathCapabilities(io.kuicksilver.quic.PathId.Initial, pathCapabilities)
            }
        }
        for (p in extraPaths) deliver(sep, p.c2s, p.local, 1)?.let { if (c.server == null) c.server = it }
        deliver(sep, c2sPreferred, clientAddress, 1, preferredSocket)
        c.server?.let { drain(it, c.serverEvents) }
        deliver(clientEndpoint, s2c, serverAddr, 2)
        for (p in extraPaths) deliver(clientEndpoint, p.s2c, serverAddr, 2)
        preferred?.let { deliver(clientEndpoint, s2cPreferred, it, 2) }
        drain(c.client, c.clientEvents)
        clientTimer?.let { clientPolled = clientTimed || clientWorked || c.client.stats.bytesReceived != clientBefore || !c.handshakeDone }
        serverTimer?.let {
            serverPolled = timedServer != null || serverWorked || (c.server?.stats?.bytesReceived ?: 0) != serverBefore || !c.handshakeDone
        }
        clientWorked = false
        serverWorked = false
        pollEndpoint(clientEndpoint, c2s)
        pollServer(sep)
        c.server?.let { drain(it, c.serverEvents) }
        drain(c.client, c.clientEvents)
        // a datagram taken since the timers ran may have armed one that is due already: the next step's timers serve it
        if (clientTimed && c.client.stats.bytesReceived == clientHad) {
            settleDeadline(c.client, { clientSent }) {
                pollEndpoint(clientEndpoint, c2s)
                drain(c.client, c.clientEvents)
            }
        }
        timedServer?.let {
            if (it.stats.bytesReceived == serverHad) {
                settleDeadline(it, { serverSent }) {
                    pollServer(sep)
                    drain(it, c.serverEvents)
                }
            }
        }
        clientTimer?.update(c.client.nextTimeoutOrNever(), now)
        serverTimer?.update(c.server?.nextTimeoutOrNever() ?: TimeMark.NEVER, now)
        c.maxPtoCount = maxOf(c.maxPtoCount, c.client.stats.ptoCount, c.server?.stats?.ptoCount ?: 0)
        val alive = c.closed() == null
        invariants.check(c.client, now, progress, alive, c.handshakeDone)
        c.server?.let { invariants.check(it, now, progress, alive, c.handshakeDone) }
    }

    /** Runs until [done] or until [limit] of virtual time passed; time jumps to the next timer or arrival. */
    public fun runUntil(
        limit: Duration,
        done: () -> Boolean,
    ): SimResult {
        val end = now + limit
        while (now < end) {
            step()
            if (done()) return SimResult(true, now - start, traceHash, invariants.violations.toList())
            val c = conn!!
            var next: TimeMark? = null

            fun consider(t: TimeMark?) {
                if (t != null && t > now && (next == null || t < next!!)) next = t
            }
            val ct = clientTimer
            val st = serverTimer
            if (ct == null || st == null) {
                consider(c.client.nextTimeout())
                consider(c.server?.nextTimeout())
                // a poll that stopped at a full batch is due again at once, which no time after now stands for
                if ((clientSent > 0 && c.client.nextTimeoutOrNever() <= now) ||
                    (serverSent > 0 && c.server?.let { it.nextTimeoutOrNever() <= now } == true)
                ) {
                    consider(now + 1.nanoseconds)
                }
            } else {
                consider(ct.wake)
                consider(st.wake)
                if (clientWorked || serverWorked) consider(now + SimTimer.DUE_NOW)
            }
            consider(c2s.nextArrival())
            consider(s2c.nextArrival())
            consider(c2sPreferred.nextArrival())
            consider(s2cPreferred.nextArrival())
            for (p in extraPaths) {
                consider(p.c2s.nextArrival())
                consider(p.s2c.nextArrival())
            }
            val n = next
            // idle gaps advance in bounded steps so scenarios can inject work
            now = if (n == null || n > now + 50.milliseconds) now + 50.milliseconds else n
            if (c.closed() != null && c2s.pending == 0 && s2c.pending == 0 && c2sPreferred.pending == 0 && s2cPreferred.pending == 0 &&
                !done()
            ) {
                return SimResult(false, now - start, traceHash, invariants.violations + listOf("connection closed: ${c.closed()}"))
            }
        }
        step()
        return SimResult(done(), now - start, traceHash, invariants.violations.toList())
    }
}

/** Rounds of timers and poll the simulator gives a due deadline: a chain of timers ends well within them. */
private const val DEADLINE_ROUNDS = 16

/**
 * FNV-1a 64 (Fowler, Noll, Vo): offset basis 14695981039346656037 (0xcbf29ce484222325), prime 1099511628211. Reference values:
 * "" cbf29ce484222325, "a" af63dc4c8601ec8c, "abc" e71fa2190541574b (TraceHashTest). The simulator's trace hash mixes whole
 * values per datagram into it with [mix], starting from [BASIS].
 */
internal object Fnv1a64 {
    val BASIS: Long = 0xcbf29ce484222325uL.toLong()
    const val PRIME: Long = 1099511628211L

    fun mix(
        h: Long,
        v: Long,
    ): Long = (h xor v) * PRIME

    fun of(bytes: ByteArray): Long = bytes.fold(BASIS) { h, b -> mix(h, (b.toInt() and 0xff).toLong()) }
}
