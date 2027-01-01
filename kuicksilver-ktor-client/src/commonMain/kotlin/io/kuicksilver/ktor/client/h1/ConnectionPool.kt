// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    ExperimentalAtomicApi::class,
    kotlinx.coroutines.ExperimentalCoroutinesApi::class,
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
)

package io.kuicksilver.ktor.client.h1

import io.ktor.client.engine.ClientEngineClosedException
import io.kuicksilver.ktor.client.CloseAll
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/**
 * The library's lock for short sections that never suspend (`io.kuicksilver.native.SpinLock`): the pool is also entered
 * from completion handlers, which cannot suspend.
 */
internal typealias SpinLock = io.kuicksilver.native.SpinLock

/**
 * A connection a [ConnectionPool] accounts for: it holds one slot of its route and of the pool from [ConnectionPool.adopt]
 * until it is closed or the pool drops it, and the slot comes back exactly once whoever gets there first.
 */
internal abstract class PooledConnection(
    /** The route (origin and proxy) it serves. */
    val route: String,
    /** When it was opened, on the pool's clock. */
    val createdAt: Long,
) {
    private val closedFlag = AtomicInt(0)
    private val slotFlag = AtomicInt(0)

    /** The IP address (4 or 16 bytes) of the peer its socket is connected to (a proxy's, through one); null when unknown. */
    open val remoteIp: ByteArray? get() = null

    /** Set by [ConnectionPool.adopt]; null for a connection no pool accounts for. */
    internal var pool: ConnectionPool<*>? = null

    /** When it went idle, on the pool's clock; guarded by the pool's lock. */
    internal var idleSince: Long = 0

    /** Its neighbours in the pool's list of all idle connections, oldest first; guarded by the pool's lock. */
    internal var idleOlder: PooledConnection? = null
    internal var idleNewer: PooledConnection? = null

    /** The network it was dialled on ([ConnectionPool.network]); set by [ConnectionPool.adopt]. */
    internal var network: Long = 0

    /** Whether [close] ran. */
    val closed: Boolean get() = closedFlag.load() != 0

    /** Whether it can carry another exchange: not closed and the peer has not closed it (stale-socket detection). */
    abstract val isOpen: Boolean

    /** Closes the transport; called once. */
    protected abstract fun closeTransport()

    /**
     * Closes the connection and gives its slot back; idempotent and safe from any thread. A close of its own in progress
     * ([claimClose]) is aborted: the connection closes now.
     */
    fun close() {
        if (closedFlag.compareAndSet(0, 1)) closeTransport() else abortClaimedClose()
        pool?.slotReturned(this)
    }

    /**
     * [close] for a connection that ends in order (idle, or its last exchange complete): the transport says goodbye
     * first where it can (TLS close_notify, RFC 9846 section 6.1), bounded; the slot comes back at once.
     */
    fun closeOrderly() {
        if (closedFlag.compareAndSet(0, 1)) closeTransportOrderly() else abortClaimedClose()
        pool?.slotReturned(this)
    }

    /** Closes the transport in order; called once, instead of [closeTransport]. */
    protected open fun closeTransportOrderly(): Unit = closeTransport()

    /**
     * [close] that drops what is still queued for the peer: the transport ends at once with a reset where it has one (a TCP
     * socket with `SO_LINGER` 0), so nothing more leaves after this call. For a connection whose writer did not finish (a
     * WebSocket session cut by its close wait), where a graceful close would keep sending what it had queued.
     */
    fun abort() {
        if (closedFlag.compareAndSet(0, 1)) abortTransport() else abortClaimedClose()
        pool?.slotReturned(this)
    }

    /** Ends the transport at once, dropping what is queued; called once, instead of [closeTransport]. */
    protected open fun abortTransport(): Unit = closeTransport()

    /**
     * For a close of its own (one that waits for the peer): true for the one caller that may close the transport; that
     * caller gives the slot back with [slotBack] when it is done. [close] and [closeOrderly] meanwhile give the slot back at
     * once and abort that close ([abortClaimedClose]): a pool or an engine that closes the connection ends it now, as
     * any other.
     */
    protected fun claimClose(): Boolean = closedFlag.compareAndSet(0, 1)

    /** Aborts a close [claimClose] allowed, which closes the transport at once; nothing when there is none. */
    protected open fun abortClaimedClose() {}

    /** Gives the slot back after a close [claimClose] allowed. */
    protected fun slotBack() {
        pool?.slotReturned(this)
    }

    /** True for the one caller that gives the slot back. */
    internal fun claimSlot(): Boolean = slotFlag.compareAndSet(0, 1)

    /**
     * Starts watching the connection, about to go idle, in [scope]: [onSignal] runs once the peer closed it or sent bytes
     * no request asked for (RFC 9112 section 9.5: "Implementations SHOULD constantly monitor open connections for a
     * received closure signal"). The watch reads nothing; one already running is kept. Nothing by default (no input).
     */
    internal open fun startIdleWatch(
        scope: CoroutineScope,
        onSignal: () -> Unit,
    ) {}

    /**
     * Ends the watch [startIdleWatch] started, and waits until it no longer touches the input: the connection was taken
     * for an exchange, which reads the input alone.
     */
    internal open suspend fun stopIdleWatch() {}

    /**
     * Whether the watch saw the peer's close or bytes no request asked for ([startIdleWatch]'s signal). Read once the
     * watch is over ([stopIdleWatch]); false by default (no watch).
     */
    internal open val signalledWhileIdle: Boolean get() = false
}

/**
 * How long a route's idle connections beyond `maxIdleConnectionsPerRoute` stay reusable at least. They are closed by a pass
 * of the reaper, which one signal brings a grace after the first of them; those it finds still in their grace go together in
 * the next pass, a grace after the last of them, so one can stay idle for almost twice as long. Requests in parallel come and go
 * together: between two rounds of them nearly all connections are idle for an instant, and closing the surplus right then
 * dials it again for the next round. Long enough for a pause between two bursts of one page or screen, short enough that a
 * phone gives the sockets back in the radio's active time after the burst rather than waking it later. CIO keeps its idle
 * connections as long (`keepAliveTime`).
 */
internal const val SURPLUS_GRACE_MILLIS: Long = 5_000

/**
 * Limits of a [ConnectionPool].
 *
 * @property maxTotal connections open at once, idle ones included (CIO's `maxConnectionsCount`).
 * @property maxPerRoute connections open at once to one route (CIO's `endpoint.maxConnectionsPerRoute`).
 * @property maxIdlePerRoute idle connections kept per route for [idleTimeoutMillis]; 0 keeps none at all.
 * @property idleTimeoutMillis how long an idle connection is kept; [Long.MAX_VALUE] for ever.
 * @property maxLifetimeMillis age after which a connection is not reused; [Long.MAX_VALUE] for none.
 * @property surplusGraceMillis how long a route keeps an idle connection beyond [maxIdlePerRoute] at least.
 */
internal class PoolLimits(
    val maxTotal: Int,
    val maxPerRoute: Int,
    val maxIdlePerRoute: Int,
    val idleTimeoutMillis: Long,
    val maxLifetimeMillis: Long,
    val surplusGraceMillis: Long = SURPLUS_GRACE_MILLIS,
) {
    init {
        require(maxTotal > 0) { "pool { maxConnections } must be positive, was $maxTotal" }
        require(maxPerRoute > 0) { "pool { maxConnectionsPerRoute } must be positive, was $maxPerRoute" }
        require(maxIdlePerRoute >= 0) { "pool { maxIdleConnectionsPerRoute } must not be negative, was $maxIdlePerRoute" }
        require(idleTimeoutMillis > 0) { "pool { idleTimeout } must be positive" }
        require(maxLifetimeMillis > 0) { "pool { maxConnectionLifetime } must be positive, or null" }
    }
}

/**
 * Idle connections that hold slots of a [ConnectionPool] without being on its idle list (HTTP/2 connections without
 * streams). Called under the pool's lock: an implementation takes only its own locks and never enters the pool.
 */
internal fun interface IdleElsewhere {
    /**
     * Takes the connection idle for longest out of use, so nobody can get it any more, and returns it for the pool to close;
     * null when none is idle, or none since before [idleBefore] (on the pool's clock).
     */
    fun takeOldest(idleBefore: Long): PooledConnection?
}

/**
 * Connection limits and keep-alive for HTTP/1.1: at most [PoolLimits.maxTotal] connections and [PoolLimits.maxPerRoute] per
 * route, idle ones included; requests beyond that wait in one FIFO queue (a waiter is served as soon as its route has an
 * idle connection or room, so a full route does not hold up others). When only the total is exhausted and another route has
 * idle connections ([IdleElsewhere] included), one is closed to make room: the oldest idle one of a route that has more than
 * [PoolLimits.maxIdlePerRoute] of them, else the oldest of all. Idle connections expire after
 * [PoolLimits.idleTimeoutMillis] ([evictExpired]) and are never reused past it or past [PoolLimits.maxLifetimeMillis]. A route's
 * idle connections beyond [PoolLimits.maxIdlePerRoute] stay reusable for [PoolLimits.surplusGraceMillis] at least, and less
 * than twice that; then the oldest ones are closed down to the limit, also by [evictExpired] ([onSurplus] asks for that pass). A
 * route without connections or waiters is dropped from the map at once, so the map is bounded by the live connections and
 * waiters. Connections dialled before the network changed ([onNetworkChanged]) finish what they carry and are not reused.
 *
 * Every state change runs under a [SpinLock] and never suspends; connections are closed and waiters resumed outside it
 * (a waiter on `Dispatchers.Unconfined` resumes inline and may enter the pool again at once).
 */
internal class ConnectionPool<C : PooledConnection>(
    private val limits: PoolLimits,
    /**
     * Where the idle connections are watched for the peer's close ([PooledConnection.startIdleWatch]); null: not watched
     * (tests of the pool alone).
     */
    private val idleWatchers: CoroutineScope? = null,
    /** Other idle connections that hold slots of this pool; null: none. */
    private val idleElsewhere: IdleElsewhere? = null,
    /**
     * A route has more idle connections than it keeps, and no pass of [evictExpired] knows: one is due within
     * [PoolLimits.surplusGraceMillis]. Called outside the lock, once until a pass found no surplus; must not block.
     */
    private val onSurplus: () -> Unit = {},
    private val now: () -> Long,
) {
    private class Route<C>(
        val key: String,
    ) {
        /** Connections open to this route (in use, idle, or being opened under a permit). */
        var live = 0

        /** Changed only through [addIdle] and [removeIdle], which keep the list over all routes with it. */
        val idle = ArrayDeque<C>()
        var waiting = 0
    }

    /** Completed with an idle connection, or with null: a permit to open one, the slot already counted. */
    private class Waiter<C>(
        val route: String,
    ) {
        val result = CompletableDeferred<C?>()

        /** Under the lock, when it leaves the queue: whether it was granted [connection] (null: a permit) or failed by shutdown. */
        var granted = false
        var connection: C? = null
    }

    private val lock = SpinLock()
    private val routes = HashMap<String, Route<C>>()
    private val waiters = ArrayDeque<Waiter<C>>()
    private var total = 0
    private var shutDown = false

    /** The ends of the list of every route's idle connections in the order they went idle ([PooledConnection.idleNewer]). */
    private var idleOldest: PooledConnection? = null
    private var idleNewest: PooledConnection? = null

    /** The routes with more than [PoolLimits.maxIdlePerRoute] idle connections; changed by [addIdle] and [removeIdle]. */
    private val surplusRoutes = ArrayList<Route<C>>()

    /** [onSurplus] was called, or [evictExpired] counted a surplus into its next expiry: a pass is due. */
    private var trimDue = false

    /**
     * Counts the network changes ([onNetworkChanged]). A dial reads it as it begins and gives it to [adopt]: a connection
     * dialled on an earlier network serves the request it was opened for and is not kept.
     */
    @kotlin.concurrent.Volatile
    var network: Long = 0
        private set

    /** Waiters and idle connections looked at under the lock so far (tests: what a release costs). */
    internal var examinedForTest: Long = 0
        private set

    /** Connections open, idle ones and permits included (tests). */
    val liveCount: Int get() = lock.withLock { total }

    /** Idle connections (tests). */
    val idleCount: Int get() = lock.withLock { routes.values.sumOf { it.idle.size } }

    /** Routes the pool tracks (tests: bounded by live connections and waiters). */
    val routeCount: Int get() = lock.withLock { routes.size }

    /** Requests waiting for a connection (tests). */
    val waiterCount: Int get() = lock.withLock { waiters.size }

    private val queued = MutableStateFlow(0)

    /** How many requests have had to wait for a connection so far (tests: wait for a request to be queued, no polling). */
    val queuedForTest: StateFlow<Int> get() = queued

    /**
     * An idle connection to [route], or null: the caller holds a permit and must open a connection, then [adopt] it or
     * [releasePermit] when that fails. Waits in FIFO order while the limits are reached. Cancellation while waiting
     * gives back whatever was granted meanwhile, so a slot is never lost or counted twice. An idle connection comes with
     * its watch over ([PooledConnection.stopIdleWatch]): the caller is its input's only reader.
     */
    suspend fun acquire(route: String): C? {
        while (true) return stopWatch(take(route) ?: return null) ?: continue
    }

    /** [acquire] without a permit and without a wait: an idle connection of [route], or null when there is none. */
    suspend fun acquireIdle(route: String): C? {
        while (true) {
            val toClose = ArrayList<PooledConnection>()
            val c =
                lock.withLock {
                    if (shutDown) throw ClientEngineClosedException()
                    routes[route]?.let { takeIdle(it, toClose) }
                }
            toClose.forEach { it.close() }
            return stopWatch(c ?: return null) ?: continue
        }
    }

    /** Whether [route] has an idle connection. */
    fun hasIdle(route: String): Boolean = lock.withLock { routes[route]?.idle?.isNotEmpty() == true }

    /** Ends the watch of [c], just taken from the idle list, for [acquire]; null when it had signalled: [c] is closed. */
    private suspend fun stopWatch(c: C): C? {
        afterTakeForTest?.invoke(c)
        // the connection left the idle list under the lock, so the watch can no longer close it ([closeIfIdle]); its
        // end is waited for also by a caller cancelled meanwhile, who settles what it got as any other
        withContext(NonCancellable) { c.stopIdleWatch() }
        // the watch signalled between the take's look and its own end: the server closed the connection, or sent bytes
        // no request asked for (an unsolicited 408), which the caller would read as its response (RFC 9112 section 9.2:
        // the client "MUST NOT consider that data to be a valid response" and "SHOULD close the connection"). The
        // caller never sees it: it is closed here and another one taken, or a permit given. A close or bytes that
        // come once the watch is over are the exchange's to see
        if (!c.signalledWhileIdle) return c
        c.close()
        return null
    }

    /** Runs after a take and before the taken connection's watch is stopped (tests: a signal in between). */
    @kotlin.concurrent.Volatile internal var afterTakeForTest: (suspend (C) -> Unit)? = null

    private suspend fun take(route: String): C? {
        val toClose = ArrayList<PooledConnection>()
        val waiter: Waiter<C>
        try {
            waiter =
                lock.withLock {
                    if (shutDown) throw ClientEngineClosedException()
                    val r = routes.getOrPut(route) { Route(route) }
                    takeIdle(r, toClose)?.let { return it }
                    if (grantPermit(r, toClose)) return null
                    Waiter<C>(route).also {
                        waiters.addLast(it)
                        r.waiting++
                    }
                }
        } finally {
            closeAll(toClose)
        }
        queued.update { it + 1 }
        try {
            return waiter.result.await()
        } catch (e: CancellationException) {
            val granted =
                lock.withLock {
                    if (waiters.remove(waiter)) {
                        routes[route]?.let {
                            it.waiting--
                            prune(it)
                        }
                        null
                    } else {
                        // it left the queue under the lock (its result may still be on its way): hand back what it was given
                        waiter.takeIf { it.granted }
                    }
                }
            if (granted != null) {
                val c = granted.connection
                if (c == null) releasePermit(route) else release(c)
            }
            throw e
        }
    }

    /**
     * Accounts [c], opened under a permit from [acquire]; from now on its [PooledConnection.close] gives the slot back. It
     * may be of another kind than [C] (an HTTP/2 connection in the HTTP/1.1 pool): such a one holds its slot until it is
     * closed and is never released to the idle list. [network] is the pool's [ConnectionPool.network] as its dial began.
     */
    fun adopt(
        c: PooledConnection,
        network: Long = this.network,
    ) {
        c.network = network
        c.pool = this
    }

    /**
     * The device moved to another network: the idle connections are closed, and those in use are not reused once their
     * exchange is over ([release]). Requests that wait are served with what that frees.
     */
    fun onNetworkChanged() {
        val toClose = ArrayList<PooledConnection>()
        val served = ArrayList<Waiter<C>>()
        lock.withLock {
            network++
            for (r in routes.values.toList()) dropIdle(r, toClose)
            dispatch(toClose, served)
        }
        resumeAll(served)
        closeAll(toClose)
    }

    /**
     * Closes the idle connections of [route]: one of them turned out closed by the server, and the others were idle as long
     * or longer.
     */
    fun closeIdle(route: String) {
        val toClose = ArrayList<PooledConnection>()
        val served = ArrayList<Waiter<C>>()
        lock.withLock {
            routes[route]?.let { dropIdle(it, toClose) }
            dispatch(toClose, served)
        }
        resumeAll(served)
        closeAll(toClose)
    }

    /** Whether requests wait for a connection. */
    val hasWaiters: Boolean get() = lock.withLock { waiters.isNotEmpty() }

    /** A connection of [IdleElsewhere] may have gone idle: waiters that need its slot are served. */
    fun serveWaiters() {
        val toClose = ArrayList<PooledConnection>()
        val served = ArrayList<Waiter<C>>()
        lock.withLock { dispatch(toClose, served) }
        resumeAll(served)
        closeAll(toClose)
    }

    /** A permit from [acquire] whose connection could not be opened. */
    fun releasePermit(route: String) {
        val toClose = ArrayList<PooledConnection>()
        val served = ArrayList<Waiter<C>>()
        lock.withLock {
            routes[route]?.let { freeSlot(it) }
            dispatch(toClose, served)
        }
        resumeAll(served)
        closeAll(toClose)
    }

    /**
     * [c] finished an exchange and may be reused: it goes to the first waiter of its route, else to the idle list, also
     * beyond the idle limit (for a while: [PoolLimits.surplusGraceMillis]); it is closed instead when it is no longer open,
     * past its lifetime, of an earlier network, when the route keeps no idle connections, or when another route, itself below
     * its limit, waits for room under the total limit. Returns whether it stays open (handed to a waiter or kept idle).
     */
    fun release(c: C): Boolean {
        if (c.closed) return false
        // looked at before the watch starts, while the releasing exchange is still the input's only reader: a close or
        // bytes that came already are seen here; once the watch runs, isOpen answers from what the watch saw
        val openAtRelease = c.isOpen
        // before anyone can take it: whoever does stops this watch first ([acquire]). A close or bytes that come later
        // are seen by the watch once the connection is idle, and it is closed
        idleWatchers?.let { scope -> c.startIdleWatch(scope) { closeIfIdle(c) } }
        val toClose = ArrayList<PooledConnection>()
        val served = ArrayList<Waiter<C>>()
        var surplus = false
        val kept =
            lock.withLock {
                val r = routes[c.route]
                if (shutDown || r == null || !openAtRelease || !c.isOpen || c.network != network || pastLifetime(c, now())) {
                    toClose += c
                    return@withLock false
                }
                val first = if (r.waiting > 0) waiters.firstOrNull { it.route == c.route } else null
                if (first != null) {
                    waiters.remove(first)
                    r.waiting--
                    grant(first, c, served)
                    return@withLock true
                }
                // a waiter of another route needs the slot more than this route needs an idle connection, if it can use it
                if (limits.maxIdlePerRoute == 0 || aWaiterNeedsASlot()) {
                    if (c.claimSlot()) freeSlot(r)
                    toClose += c
                    dispatch(toClose, served)
                    return@withLock false
                }
                c.idleSince = now()
                addIdle(r, c)
                if (!trimDue && r.idle.size > limits.maxIdlePerRoute) {
                    trimDue = true
                    surplus = true
                }
                true
            }
        if (surplus) onSurplus()
        resumeAll(served)
        closeAll(toClose)
        return kept
    }

    /**
     * Closes [c] in order when it is still idle (the peer closed it, or sent bytes no request asked for, while it was
     * idle); nothing when it was taken meanwhile, or closed. Under the lock, so an idle connection is either taken or
     * closed, never both. Returns whether it closed it.
     */
    fun closeIfIdle(c: C): Boolean {
        val toClose = ArrayList<PooledConnection>()
        val served = ArrayList<Waiter<C>>()
        val removed =
            lock.withLock {
                val r = routes[c.route] ?: return false
                if (!removeIdle(r, c)) return false
                if (c.claimSlot()) freeSlot(r)
                toClose += c
                dispatch(toClose, served)
                true
            }
        resumeAll(served)
        closeAll(toClose)
        return removed
    }

    /** Called by [PooledConnection.close]: the slot comes back and the next waiter is served. */
    internal fun slotReturned(c: PooledConnection) {
        if (!c.claimSlot()) return
        val toClose = ArrayList<PooledConnection>()
        val served = ArrayList<Waiter<C>>()
        lock.withLock {
            val r = routes[c.route]
            if (r != null) {
                removeIdle(r, c)
                freeSlot(r)
            }
            dispatch(toClose, served)
        }
        resumeAll(served)
        closeAll(toClose)
    }

    /**
     * Closes idle connections past the idle timeout or their lifetime, ones the peer closed, and each route's oldest ones
     * beyond the idle limit once they were idle for [PoolLimits.surplusGraceMillis]; returns the milliseconds until the
     * next idle connection expires or a route's whole surplus is due, or null when none is idle.
     */
    fun evictExpired(): Long? {
        val toClose = ArrayList<PooledConnection>()
        val served = ArrayList<Waiter<C>>()
        var next: Long? = null
        lock.withLock {
            val t = now()
            trimDue = false

            fun dueIn(d: Long) {
                next = next?.let { n -> minOf(n, d) } ?: d
            }
            for (r in routes.values.toList()) {
                for (c in r.idle.toList()) {
                    if (t >= expiry(c) || !c.isOpen) {
                        removeIdle(r, c)
                        if (c.claimSlot()) freeSlotNoPrune(r)
                        toClose += c
                    }
                }
                while (r.idle.size > limits.maxIdlePerRoute) {
                    val c = r.idle.first() // idle for longest: the list is in the order they went idle
                    if (t < saturatedAdd(c.idleSince, limits.surplusGraceMillis)) {
                        // one more pass for all that are left, when the grace of the last of them is over: requests of one
                        // burst end within milliseconds of each other, and a pass for each would wake the device for each
                        val last = r.idle[r.idle.size - limits.maxIdlePerRoute - 1]
                        trimDue = true
                        dueIn(saturatedAdd(last.idleSince, limits.surplusGraceMillis) - t)
                        break
                    }
                    removeIdle(r, c)
                    if (c.claimSlot()) freeSlotNoPrune(r)
                    toClose += c
                }
                for (c in r.idle) dueIn(expiry(c) - t)
                prune(r)
            }
            dispatch(toClose, served)
        }
        resumeAll(served)
        closeAll(toClose)
        return next
    }

    /** Calls [onSurplus] again when a pass is due: the time [evictExpired] gave for it was lost. */
    fun repeatSurplusSignal() {
        if (lock.withLock { trimDue }) onSurplus()
    }

    /**
     * Closes the idle connections and fails the waiters; later [acquire] calls fail. Both fail with Ktor's
     * [ClientEngineClosedException] (as the CIO engine), never a bare CancellationException a caller takes for its own.
     */
    fun shutdown() {
        val toClose = ArrayList<PooledConnection>()
        val failed =
            lock.withLock {
                shutDown = true
                for (r in routes.values.toList()) dropIdle(r, toClose)
                val w = waiters.toList()
                waiters.clear()
                routes.values.forEach { it.waiting = 0 }
                routes.values.removeAll { it.live == 0 }
                w
            }
        failed.forEach { it.result.completeExceptionally(ClientEngineClosedException()) }
        closeAll(toClose)
    }

    // ---- under the lock ----

    /** Whether a request waits only for room under the total: one whose own route is full gains nothing from a freed slot. */
    private fun aWaiterNeedsASlot(): Boolean {
        if (waiters.isEmpty() || total < limits.maxTotal) return false
        for (r in routes.values) {
            examinedForTest++
            if (r.waiting > 0 && r.live < limits.maxPerRoute) return true
        }
        return false
    }

    private fun takeIdle(
        r: Route<C>,
        toClose: MutableList<PooledConnection>,
    ): C? {
        if (r.idle.isEmpty()) return null
        val t = now()
        while (true) {
            val c = r.idle.lastOrNull() ?: return null // most recently used first: the likeliest to be alive
            removeIdle(r, c)
            // the idle timeout here too: the reaper's timer may stand still while the device sleeps, and run late after it
            if (c.isOpen && !pastLifetime(c, t) && t < saturatedAdd(c.idleSince, limits.idleTimeoutMillis)) return c
            if (c.claimSlot()) freeSlotNoPrune(r)
            toClose += c
        }
    }

    /** Counts a new connection to [r] when the limits allow, closing the oldest idle one if only the total is full. */
    private fun grantPermit(
        r: Route<C>,
        toClose: MutableList<PooledConnection>,
    ): Boolean {
        if (r.live >= limits.maxPerRoute) return false
        if (total >= limits.maxTotal && !evictOldestIdle(r, toClose)) return false
        r.live++
        total++
        return true
    }

    /**
     * Closes an idle connection so its slot can go to [asking], which stays in the map: the oldest of the routes that have
     * more than they keep ([surplusRoutes]: a route within its limit loses none before them), else the one idle for longest,
     * of whatever route. False when nothing is idle, whichever route asks.
     */
    private fun evictOldestIdle(
        asking: Route<C>,
        toClose: MutableList<PooledConnection>,
    ): Boolean {
        examinedForTest++
        var surplus: C? = null
        for (r in surplusRoutes) {
            val first = r.idle.first()
            if (first.idleSince < (surplus?.idleSince ?: Long.MAX_VALUE)) surplus = first
        }
        val oldest = idleOldest
        val c = surplus ?: idleElsewhere?.takeOldest(oldest?.idleSince ?: Long.MAX_VALUE) ?: oldest ?: return false
        toClose += c
        routes[c.route]?.let { r ->
            removeIdle(r, c)
            if (c.claimSlot()) freeSlotNoPrune(r)
            if (r !== asking) prune(r)
        }
        return true
    }

    private fun addIdle(
        r: Route<C>,
        c: C,
    ) {
        r.idle.addLast(c)
        if (r.idle.size == limits.maxIdlePerRoute + 1) surplusRoutes += r
        c.idleOlder = idleNewest
        idleNewest?.idleNewer = c
        idleNewest = c
        if (idleOldest == null) idleOldest = c
    }

    /** Whether [c] was idle. */
    private fun removeIdle(
        r: Route<C>,
        c: PooledConnection,
    ): Boolean {
        // a take has the last one and a trim the first; only a connection that ended on its own is searched for
        when {
            r.idle.lastOrNull() === c -> r.idle.removeLast()
            r.idle.firstOrNull() === c -> r.idle.removeFirst()
            !r.idle.removeAll { it === c } -> return false
        }
        if (r.idle.size == limits.maxIdlePerRoute) surplusRoutes.remove(r)
        val older = c.idleOlder
        val newer = c.idleNewer
        if (older == null) idleOldest = newer else older.idleNewer = newer
        if (newer == null) idleNewest = older else newer.idleOlder = older
        c.idleOlder = null
        c.idleNewer = null
        return true
    }

    /** Takes every idle connection of [r] for the caller to close. */
    private fun dropIdle(
        r: Route<C>,
        toClose: MutableList<PooledConnection>,
    ) {
        for (c in r.idle.toList()) {
            removeIdle(r, c)
            if (c.claimSlot()) freeSlotNoPrune(r)
            toClose += c
        }
        prune(r)
    }

    /**
     * Serves waiters in FIFO order; one that cannot be served yet keeps its place, later ones of other routes may go. The
     * pass ends once the total is full and nothing is idle: no later waiter can be served then, so a freed slot costs the
     * waiters up to the one it goes to. The served ones are resumed by the caller once the lock is released ([resumeAll]).
     */
    private fun dispatch(
        toClose: MutableList<PooledConnection>,
        served: MutableList<Waiter<C>>,
    ) {
        if (waiters.isEmpty()) return
        val it = waiters.iterator()
        while (it.hasNext()) {
            val w = it.next()
            examinedForTest++
            val r = routes.getValue(w.route) // a route with waiters stays in the map
            val idle = takeIdle(r, toClose)
            if (idle == null && r.live >= limits.maxPerRoute) continue // this route is full; another waiter's may not be
            if (idle == null && !grantPermit(r, toClose)) break
            it.remove()
            r.waiting--
            grant(w, idle, served)
        }
    }

    /** Records what [w] gets (a cancelled waiter hands it back from this record); its result is completed by [resumeAll]. */
    private fun grant(
        w: Waiter<C>,
        c: C?,
        served: MutableList<Waiter<C>>,
    ) {
        w.granted = true
        w.connection = c
        served += w
    }

    private fun freeSlot(r: Route<C>) {
        freeSlotNoPrune(r)
        prune(r)
    }

    private fun freeSlotNoPrune(r: Route<C>) {
        r.live--
        total--
    }

    private fun prune(r: Route<C>) {
        if (r.live == 0 && r.waiting == 0) routes.remove(r.key)
    }

    /** When idle [c] is to be closed at the latest: the end of its idle timeout or of its lifetime. */
    private fun expiry(c: C): Long =
        minOf(saturatedAdd(c.idleSince, limits.idleTimeoutMillis), saturatedAdd(c.createdAt, limits.maxLifetimeMillis))

    private fun pastLifetime(
        c: C,
        t: Long,
    ): Boolean = t >= saturatedAdd(c.createdAt, limits.maxLifetimeMillis)

    /** Outside the lock: hands the served waiters what [grant] recorded. */
    private fun resumeAll(l: List<Waiter<C>>) {
        for (w in l) w.result.complete(w.connection)
    }

    /** Connections the pool closes are idle or done with their exchange: in order. A close that throws is thrown once every other one ran. */
    private fun closeAll(l: List<PooledConnection>) {
        if (l.isEmpty()) return
        val closes = CloseAll()
        for (c in l) closes.run { c.closeOrderly() }
        closes.rethrow()
    }

    private companion object {
        fun saturatedAdd(
            a: Long,
            b: Long,
        ): Long = if (b > Long.MAX_VALUE - a) Long.MAX_VALUE else a + b
    }
}
