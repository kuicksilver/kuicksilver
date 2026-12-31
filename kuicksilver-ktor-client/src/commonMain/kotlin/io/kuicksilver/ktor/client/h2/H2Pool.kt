// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client.h2

import io.kuicksilver.http2.runtime.H2ClientConnection
import io.kuicksilver.io.ConnectionEndedException
import io.kuicksilver.ktor.client.CloseAll
import io.kuicksilver.ktor.client.evictEldest
import io.kuicksilver.ktor.client.h1.IdleElsewhere
import io.kuicksilver.ktor.client.h1.PoolLimits
import io.kuicksilver.ktor.client.h1.PooledConnection
import io.kuicksilver.ktor.client.h1.SpinLock
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update

/**
 * One HTTP/2 connection in the TCP pool: it holds one slot of its route in the HTTP/1.1 [io.kuicksilver.ktor.client.h1.ConnectionPool]
 * (`pool { maxConnectionsPerRoute }` and `pool { maxConnections }` count TCP connections, whatever they carry) from adoption until it
 * closes, and is never put on the idle list: [H2Pool] hands out its streams instead.
 */
internal class H2Conn(
    val client: H2ClientConnection,
    route: String,
    createdAt: Long,
    override val remoteIp: ByteArray? = null,
    /** The TCP socket's addresses (the proxy's through one) and whether a proxy carries it, for the call diagnostics. */
    val localAddress: io.ktor.network.sockets.InetSocketAddress? = null,
    val remoteAddress: io.ktor.network.sockets.InetSocketAddress? = null,
    val viaProxy: Boolean = false,
    /**
     * Where a direct TLS connection is connected to (the literal its Happy Eyeballs race won with) and the chain its server
     * presented: what coalescing checks another origin against ([io.kuicksilver.ktor.client.checkCoalescing]). Null and
     * empty for a connection through a proxy and for h2c, which never carry another origin.
     */
    val destination: io.kuicksilver.ktor.client.h3.Destination? = null,
    val peerChain: List<io.kuicksilver.tls.Certificate> = emptyList(),
    /** The host the connection was set up for (its certificate's first check), its staple's bound, its ECH outcome. */
    val ownHost: String = "",
    val stapleUntil: Long = 0L,
    val echAccepted: Boolean = false,
    /** Whether the TLS session was resumed (its [peerChain] is the full handshake's, kept with the ticket). */
    val resumed: Boolean = false,
    /**
     * Whether requests of other origins may come on it (`pool { coalescing }` and a direct TLS connection): then no request
     * on it lets HPACK index `cookie` (RFC 7541 section 7.1), so one origin's requests cannot probe another's cookies
     * through the shared dynamic table.
     */
    val mayCarryOthers: Boolean = false,
    /**
     * The TLS version its handshake negotiated, for the call diagnostics and coalescing; null for h2c, which never carries
     * another origin (a peer without it counts as TLS 1.2: the stricter side).
     */
    val tlsVersion: io.kuicksilver.tls.TlsVersion? = null,
) : PooledConnection(route, createdAt) {
    /** The other origins this connection was checked for, and those that got 421 on it (ADR-0018). */
    val hosts =
        io.kuicksilver.ktor.client
            .CoalescedHosts()

    /** What coalescing checks another origin against; null for a connection that never carries one. */
    val peer: io.kuicksilver.ktor.client.CoalescingPeer? by lazy {
        destination?.takeIf { peerChain.isNotEmpty() }?.let {
            io.kuicksilver.ktor.client
                .CoalescingPeer(ownHost, it, peerChain, stapleUntil, echAccepted, hosts, tlsVersion ?: io.kuicksilver.tls.TlsVersion.Tls12)
        }
    }

    /** REFUSED_STREAM answers so far: the second retires the connection (OkHttp's `RealConnection.trackFailure`). */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    val refusedStreams: kotlin.concurrent.atomics.AtomicInt = kotlin.concurrent.atomics.AtomicInt(0)

    override val isOpen: Boolean get() = client.isUsable

    /**
     * The hard close: for a connection that has ended already (its transport closed, this is a no-op) or whose orderly close
     * ran out of its bound ([H2Pool.closeAll]). A live connection is closed in order instead: [closeOrderly] or
     * [H2ClientConnection.shutdown] (idle eviction, the lifetime, the engine's close) or [H2ClientConnection.abortInOrder]
     * (a peer that does not answer a health PING).
     */
    override fun closeTransport() {
        client.abort(ConnectionEndedException.LocalClose("the HTTP/2 connection was closed by the client"))
    }

    /** GOAWAY (NO_ERROR, RFC 9113 section 6.8), then the transport's own end; for a connection taken out of use while idle. */
    override fun closeTransportOrderly() = client.shutdown()
}

/**
 * The HTTP/2 connections of the engine by route (the HTTP/1.1 route key: scheme, host, port and proxy). One connection per
 * route while it has a free stream under the server's SETTINGS_MAX_CONCURRENT_STREAMS; a full one makes room for a second,
 * within `pool { maxConnectionsPerRoute }` (the TCP pool's slots). Requests that wait for a stream or a slot watch their route's
 * `signal`, which every change bumps: a released stream, new SETTINGS, a GOAWAY, a connection that came or went. Routes
 * without connections and watchers are dropped at once, so the map is bounded by the live connections and the waiters.
 * A connection without streams is not used past `idleTimeout`, and makes room for another route when the pool is full
 * ([takeOldest]). A network change retires them all ([onNetworkChanged]).
 * With `pool { coalescing }` a request may also take a stream on a connection of another route ([coalescingCandidates],
 * RFC 9113 section 9.1.1; ADR-0018); the connection stays filed under its own route.
 */
internal class H2Pool(
    private val limits: PoolLimits,
    private val clock: () -> Long,
) : IdleElsewhere {
    /** A dial in flight ([tryStartDial]). */
    class Dial(
        val route: String,
        /** Where it connects to, for a dial that goes elsewhere than the origin (an endpoint of its HTTPS records); else null. */
        val target: String?,
    ) {
        /** Its failure when it ended, null when it got a connection or was abandoned. */
        val outcome = kotlinx.coroutines.CompletableDeferred<Throwable?>()
    }

    private class Route {
        val conns = ArrayList<H2Conn>()

        /**
         * Counts the route's changes, under the lock: what a dial decision compares against ([tryStartDial]). [signal]
         * publishes it after the lock is released, never inside: a waiter on `Dispatchers.Unconfined` resumes inline in
         * the publishing thread and takes the lock again at once ([reserve]), which would spin on a lock its own thread
         * holds (the rule ConnectionPoolUnconfinedTest guards).
         */
        var version = 0L

        /** [version] for waiters, published outside the lock; it only grows, and may lag the counter for a moment. */
        val signal = MutableStateFlow(0L)

        /** Requests that may use HTTP/2 are connecting to these targets: the others for the same target wait (RFC 9113 section 9.1). */
        val dials = ArrayList<Dial>(1)
        var watchers = 0
    }

    private val lock = SpinLock()
    private val routes = HashMap<String, Route>()

    /** Routes whose last TLS connection negotiated HTTP/1.1 (no wait for a connect in flight there); at most [MAX_KNOWN]. */
    private val speaksH1 = LinkedHashMap<String, Unit>()

    /**
     * Whether a request that may use HTTP/2 may connect to [target] for [route] now. RFC 9113 section 9.1: clients "SHOULD NOT
     * open more than one HTTP/2 connection to a given host and port pair, where the host is derived from a URI, a selected
     * alternative service [ALT-SVC], or a configured proxy"; ALPN tells only after the handshake, so while one such connect is
     * in flight the others to the same target wait for its outcome on the route's signal (as Go's `dialCall` dedups dials per address) and then use its
     * connection, or connect in parallel when it turned out HTTP/1.1. A route known to speak HTTP/1.1 never waits. [seen] is
     * the route's [version] from before the caller last looked for a stream ([reserve]): a change since (a connection
     * registered, a stream freed, new SETTINGS) refuses too, so the caller looks again, and so does a connection of the route
     * that still waits for the server's SETTINGS (its one stream is taken until they come) or has room by now.
     * A dial to another target ([Dial.target]) is not waited for: its outcome says nothing about this one.
     * [DialStart.Dialer] means the caller dials and must call [endDial]; a refusal because of the dial
     * in flight hands out that dial's outcome ([DialStart.Join]) in the same lock section as the decision, so a dial that
     * ends right after it is still the one the caller waits for (rv-plat15 MINOR-1).
     */
    fun tryStartDial(
        route: String,
        seen: Long,
        target: String? = null,
    ): DialStart {
        val now = clock()
        return lock.withLock {
            if (route in speaksH1) return@withLock DialStart.Dialer(Dial(route, target))
            val r = routes.getOrPut(route) { Route() }
            val inFlight = r.dials.firstOrNull { it.target == target }
            when {
                inFlight != null -> {
                    DialStart.Join(inFlight.outcome)
                }

                // a connection of the route still waits for the server's SETTINGS (it carries its first request only, RFC
                // 9113 section 3.4), or has room now (its SETTINGS or a released stream came after the caller looked, and
                // the bump that tells it follows): the caller waits for that bump and looks again instead of dialling. A
                // connection that never gets its SETTINGS ends and is removed, which bumps too
                r.conns.any { c ->
                    c.client.isUsable && !expired(c, now) &&
                        (!c.client.serverSettingsReceived || c.client.reservedStreams < c.client.peerMaxConcurrentStreams)
                } -> {
                    DialStart.LookAgain
                }

                // the route changed since the caller found no stream (a connection registered, a stream freed, new
                // SETTINGS): it looks again before anything is dialled; checked under the lock that register and endDial
                // bump under, so no change slips between the look and this decision
                r.version != seen -> {
                    DialStart.LookAgain
                }

                else -> {
                    DialStart.Dialer(Dial(route, target).also { r.dials += it })
                }
            }
        }
    }

    /** What [tryStartDial] decided. */
    sealed interface DialStart {
        /** The caller dials, and must end [dial] with [endDial]. */
        class Dialer(
            val dial: Dial,
        ) : DialStart

        /** Refused: the route changed, or a connection of it has or will have room; the caller waits for a change. */
        data object LookAgain : DialStart

        /**
         * Refused because of the dial in flight: the joiner rule (docs/spec/endpoint-selection.md, T3, as H3Pool's
         * joinSetup). [dial]'s outcome is the dial's failure, which the waiting request takes as its own, or null (a
         * connection, or a dialer that was cancelled: the request looks again, and dials itself within what its own budget
         * has left).
         */
        class Join(
            val dial: kotlinx.coroutines.Deferred<Throwable?>,
        ) : DialStart
    }

    /**
     * The connect of [tryStartDial], [dial], ended: [h2] true or false when it negotiated a protocol, null when it failed; [failure]
     * the failure the waiting requests take ([DialStart.Join]), null when the dialer was cancelled (abandoned).
     * A dial of before the last network change ended for the others then ([onNetworkChanged]), and touches no newer one.
     */
    fun endDial(
        dial: Dial,
        h2: Boolean?,
        failure: Throwable? = null,
    ) {
        val route = dial.route
        var changed: Pair<MutableStateFlow<Long>, Long>? = null
        lock.withLock {
            when (h2) {
                true -> {
                    speaksH1.remove(route)
                }

                false -> {
                    speaksH1.remove(route)
                    speaksH1[route] = Unit
                    speaksH1.evictEldest(MAX_KNOWN)
                }

                null -> {}
            }
            routes[route]?.let {
                it.dials.remove(dial)
                it.version++ // in the same section as the end of the dial: a decision sees both or neither
                changed = it.signal to it.version
                prune(route, it)
            }
        }
        // outside the lock, as the signal (a waiter on Dispatchers.Unconfined resumes inline and takes the lock again)
        dial.outcome.complete(failure)
        changed?.let { publish(it.first, it.second) }
    }

    /** A stream on a usable connection of [route], reserved; null when none has one free. */
    fun reserve(route: String): H2Conn? {
        for (c in current(route)) if (c.client.tryReserve()) return c
        return null
    }

    /** The usable connections of [route] within their lifetime and idle time, with or without a free stream. */
    fun usable(route: String): List<H2Conn> = current(route).filter { it.client.isUsable }

    /**
     * The connections of [route] that did not expire. One that did and has no streams is closed here: the reaper's timer may
     * stand still while the device sleeps, and the connection would hold its slot until it runs.
     */
    private fun current(route: String): List<H2Conn> {
        val list = lock.withLock { routes[route]?.conns?.toList() } ?: return emptyList()
        val now = clock()
        val (expired, current) = list.partition { expired(it, now) }
        for (c in expired) {
            if (!c.client.retireIfIdle()) continue // its streams finish; no new ones
            remove(c)
            c.closeOrderly()
        }
        return current
    }

    /**
     * The network changed: a connection to the old one's path may be dead without a word (its socket is not told), so every
     * connection takes no new streams and closes with the last it has, and no request waits for a dial begun before: the
     * dial goes on for the request that began it.
     */
    fun onNetworkChanged() {
        val conns = ArrayList<H2Conn>()
        val dials = ArrayList<Dial>()
        lock.withLock {
            for ((key, r) in routes.toList()) {
                if (r.conns.isEmpty() && r.dials.isEmpty()) continue // nothing changes for its watchers
                conns += r.conns
                dials += r.dials
                r.conns.clear()
                r.dials.clear()
                r.version++
                prune(key, r)
            }
        }
        for (c in conns) {
            c.client.retire()
            bump(c.route)
        }
        for (d in dials) {
            d.outcome.complete(null)
            bump(d.route)
        }
    }

    /**
     * The connection without streams idle for longest, out of the pool and taking no more, for the caller to close. Not one
     * a request is looking at ([watch]), which takes its stream next, nor one still waiting for the server's SETTINGS (its
     * first request is on its way). A connection whose server allows no streams serves nobody and may always go.
     */
    override fun takeOldest(idleBefore: Long): H2Conn? =
        lock.withLock {
            while (true) {
                var oldest: H2Conn? = null
                var since = idleBefore
                for (r in routes.values) {
                    for (c in r.conns) {
                        val client = c.client
                        if (!client.isUsable || !client.serverSettingsReceived || client.reservedStreams != 0) continue
                        if (r.watchers > 0 && client.peerMaxConcurrentStreams > 0) continue
                        val at = client.idleSinceMillis
                        if (at < since) {
                            oldest = c
                            since = at
                        }
                    }
                }
                val c = oldest ?: return@withLock null
                if (!c.client.retireIfIdle()) continue // a request got its stream first
                routes[c.route]?.let {
                    it.conns.remove(c)
                    it.version++
                    prune(c.route, it)
                }
                return@withLock c
            }
            @Suppress("UNREACHABLE_CODE")
            null
        }

    /** Whether [route] has a connection without streams. */
    fun hasIdle(route: String): Boolean =
        lock.withLock { routes[route]?.conns?.any { it.client.isUsable && it.client.reservedStreams == 0 } == true }

    /**
     * The connections of routes other than [route] that may carry another origin's request (RFC 9113 section 9.1.1, ADR-0018):
     * direct over TLS ([H2Conn.destination]), usable, within their lifetime, the server's SETTINGS in and a stream free under
     * its limit (a full one is not waited for: the request takes a connection of its own). Whether one may carry the
     * request's origin is the caller's check ([io.kuicksilver.ktor.client.checkCoalescing]).
     */
    fun coalescingCandidates(route: String): List<H2Conn> {
        val now = clock()
        val list = lock.withLock { routes.filterKeys { it != route }.values.flatMap { it.conns } }
        return list.filter {
            it.peer != null && it.client.isUsable && !expired(it, now) &&
                it.client.serverSettingsReceived && it.client.reservedStreams < it.client.peerMaxConcurrentStreams
        }
    }

    /** Whether [route] has an HTTP/2 connection (usable or not). */
    fun has(route: String): Boolean = lock.withLock { routes[route]?.conns?.isNotEmpty() == true }

    /**
     * Adds [c], adopted by the TCP pool already, to its route. False when [current] says no (the network changed since its
     * dial began): then no other request gets it. Asked under the lock, so [onNetworkChanged] either finds [c] here or was
     * seen by [current].
     */
    fun register(
        c: H2Conn,
        current: () -> Boolean = { true },
    ): Boolean {
        val (signal, v) =
            lock.withLock {
                if (!current()) return false
                val r = routes.getOrPut(c.route) { Route() }
                r.conns += c
                r.version++ // in the same section: a dial decision sees the connection or the change
                r.signal to r.version
            }
        publish(signal, v)
        return true
    }

    /**
     * The connections not ended yet, on a route or [remove]d from it to finish their streams: [closeAll] gives both its bound.
     * Under [lock].
     */
    private val open = HashSet<H2Conn>()

    /** [c] was connected; [ended] follows once it is over. */
    fun opened(c: H2Conn) {
        lock.withLock { open += c }
    }

    /** [c] is over: it leaves its route, if it is still there, and [closeAll]. */
    fun ended(c: H2Conn) {
        lock.withLock { open -= c }
        remove(c)
    }

    /** Drops [c] from its route (closed, or retired: its streams finish but it takes no new ones). */
    fun remove(c: H2Conn) {
        lock.withLock {
            val r = routes[c.route] ?: return@withLock
            r.conns.remove(c)
            prune(c.route, r)
        }
        bump(c.route)
    }

    /** Something changed on [route]: its watchers look again. */
    fun bump(route: String) {
        val changed =
            lock.withLock {
                routes[route]?.let {
                    it.version++
                    it.signal to it.version
                }
            } ?: return
        publish(changed.first, changed.second)
    }

    /** Outside the lock: the waiters may resume inline here (see [Route.version]). */
    private fun publish(
        signal: MutableStateFlow<Long>,
        v: Long,
    ) {
        signal.update { maxOf(it, v) }
    }

    /** The change count of [route] (0 for a route not tracked): read it before looking for a stream ([tryStartDial]). */
    fun version(route: String): Long = lock.withLock { routes[route]?.version ?: 0L }

    /** The change signal of [route], held until [unwatch]. */
    fun watch(route: String): StateFlow<Long> =
        lock.withLock {
            val r = routes.getOrPut(route) { Route() }
            r.watchers++
            r.signal
        }

    fun unwatch(route: String) {
        lock.withLock {
            val r = routes[route] ?: return@withLock
            r.watchers--
            prune(route, r)
        }
    }

    private fun prune(
        route: String,
        r: Route,
    ) {
        if (r.conns.isEmpty() && r.watchers <= 0 && r.dials.isEmpty()) routes.remove(route)
    }

    /** Not for a new request: past its lifetime, or without streams for `idleTimeout`. */
    private fun expired(
        c: H2Conn,
        now: Long,
    ): Boolean = pastLifetime(c, now) || (c.client.reservedStreams == 0 && now - c.client.idleSinceMillis >= limits.idleTimeoutMillis)

    private fun pastLifetime(
        c: H2Conn,
        now: Long,
    ): Boolean = limits.maxLifetimeMillis != Long.MAX_VALUE && now - c.createdAt >= limits.maxLifetimeMillis

    /**
     * Retires connections without streams past `idleTimeout` (GOAWAY, then closed) and connections past
     * `maxConnectionLifetime` (no new streams; closed when their streams are done); returns the milliseconds until the
     * next of these, null when there is none to wait for.
     */
    fun evictExpired(): Long? {
        val now = clock()
        var next: Long? = null
        val retire = ArrayList<H2Conn>()

        fun at(d: Long) {
            next = next?.let { minOf(it, d) } ?: d
        }
        val all = lock.withLock { routes.values.flatMap { it.conns } }
        for (c in all) {
            if (pastLifetime(c, now)) {
                retire += c
                continue
            }
            if (limits.maxLifetimeMillis != Long.MAX_VALUE) at(c.createdAt + limits.maxLifetimeMillis - now)
            if (c.client.reservedStreams == 0) {
                val idleFor = now - c.client.idleSinceMillis
                if (idleFor >= limits.idleTimeoutMillis) retire += c else at(limits.idleTimeoutMillis - idleFor)
            }
        }
        val closes = CloseAll()
        for (c in retire) {
            remove(c)
            closes.run { c.client.shutdown() } // GOAWAY (NO_ERROR); the transport closes when the last stream is done
        }
        closes.rethrow()
        return next
    }

    /**
     * Closes every connection (the engine is closing; its calls are done): GOAWAY (NO_ERROR, RFC 9113 section 6.8), written
     * and closed in order, within [bound]; a connection still open after it is closed at once.
     */
    suspend fun closeAll(bound: kotlin.time.Duration) {
        val all =
            lock.withLock {
                val l = open + routes.values.flatMap { it.conns }
                routes.values.forEach { it.conns.clear() }
                routes.values.removeAll { it.watchers <= 0 }
                l
            }
        for (c in all) c.client.shutdown()
        kotlinx.coroutines.withTimeoutOrNull(bound) { for (c in all) c.client.awaitClosed() }
        for (c in all) c.close()
    }

    /**
     * Test hook: replaces the wait of an `Expect: 100-continue` request's body for the server's answer (at most
     * CONTINUE_TIMEOUT, RFC 9110 section 10.1.1), so a test holds the body back until an event (the answer itself)
     * instead of racing a wall-clock bound.
     */
    @kotlin.concurrent.Volatile
    internal var continueWaitForTest: (suspend (io.kuicksilver.http2.runtime.H2ClientStream) -> Unit)? = null

    /** Test hook: runs on a request's open stream before its body may start, so a test has the answer arrive in that gap. */
    @kotlin.concurrent.Volatile
    internal var beforeBodyForTest: (suspend (io.kuicksilver.http2.runtime.H2ClientStream) -> Unit)? = null

    /** Test hook: stretches [SERVER_END_WAIT], so that a server's late END_STREAM does not race the clock. */
    @kotlin.concurrent.Volatile
    internal var serverEndWaitForTest: kotlin.time.Duration = SERVER_END_WAIT

    /**
     * Test hook: replaces a request's own wait for the server's preface, which ends with the request's connect budget and
     * before the connection's, so a test ends it at an event.
     */
    @kotlin.concurrent.Volatile
    internal var prefaceWaitForTest: (suspend () -> Unit)? = null

    /** Tests: the open connections. */
    internal fun connectionsForTest(): List<H2Conn> = lock.withLock { routes.values.flatMap { it.conns } }

    /** Connections (the resource probe). */
    val connectionCount: Int get() = lock.withLock { routes.values.sumOf { it.conns.size } }

    /** Streams in use on them (the resource probe). */
    val streamCount: Int get() = lock.withLock { routes.values.flatMap { it.conns } }.sumOf { it.client.reservedStreams }

    /** Routes tracked (tests: bounded by the connections and the waiters). */
    val routeCount: Int get() = lock.withLock { routes.size }

    private companion object {
        const val MAX_KNOWN = 1000
    }
}

/**
 * Routes whose server answered HTTP_1_1_REQUIRED (RFC 9113 section 7): their new connections offer only `http/1.1` for
 * 5 minutes, doubling at each new refusal up to 2 days ([io.kuicksilver.ktor.client.BackoffSchedule], as the broken
 * alternatives), on the boot clock, at most 1000 routes (the least recently marked go first), all forgotten on a network
 * change (another network may reach a server or middlebox that speaks HTTP/2).
 */
internal class H2RefusedRoutes(
    private val clock: () -> Long = {
        io.kuicksilver.ktor.client
            .bootTimeMillis()
    },
) {
    private class Mark(
        val until: Long,
        val level: Int,
    )

    private val lock = SpinLock()
    private val marks = LinkedHashMap<String, Mark>()

    /**
     * [route]'s server refused HTTP/2: no HTTP/2 there for the next period, one level longer than the last. A mark while the
     * route is refused changes nothing: no connection offers HTTP/2 then, so it is the same refusal seen by another stream
     * of the connection that got it.
     */
    fun mark(route: String) {
        lock.withLock {
            val now = clock()
            val last = marks[route]
            if (last != null && last.until > now) return
            val level = last?.let { it.level + 1 } ?: 0
            marks.remove(route)
            marks[route] =
                Mark(
                    now +
                        io.kuicksilver.ktor.client.BackoffSchedule
                            .periodMillis(level),
                    level,
                )
            marks.evictEldest(io.kuicksilver.ktor.client.MAX_REMEMBERED_ROUTES)
        }
    }

    fun isRefused(route: String): Boolean = lock.withLock { (marks[route]?.until ?: return@withLock false) > clock() }

    val size: Int get() = lock.withLock { marks.size }

    /** The network changed: every refusal is forgotten. */
    fun onNetworkChanged() = lock.withLock { marks.clear() }

    /** The clock the marks run on (tests: the engine's runs on the boot clock). */
    internal val clockForTest: () -> Long get() = clock
}
