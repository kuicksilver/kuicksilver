// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    io.kuicksilver.annotations.ExperimentalKuicksilverApi::class,
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
    kotlin.concurrent.atomics.ExperimentalAtomicApi::class,
)

package io.kuicksilver.quic.runtime

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.LeakRegistry
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.ConnectionStats
import io.kuicksilver.quic.Datagram
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.DatagramPolicy
import io.kuicksilver.quic.DatagramSendResult
import io.kuicksilver.quic.DatagramUnsupportedReason
import io.kuicksilver.quic.LogLevel
import io.kuicksilver.quic.PathChangeReason
import io.kuicksilver.quic.PathEvent
import io.kuicksilver.quic.PathFailureReason
import io.kuicksilver.quic.PathId
import io.kuicksilver.quic.PathState
import io.kuicksilver.quic.PathValidationException
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicPath
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.SocketDefunctException
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.core.Path
import io.kuicksilver.quic.core.closeInternal
import io.kuicksilver.quic.core.dropHandshakeCandidate
import io.kuicksilver.quic.core.failAt
import io.kuicksilver.quic.core.failInternal
import io.kuicksilver.quic.core.handshakeTimeout
import io.kuicksilver.quic.core.idleDeadline
import io.kuicksilver.quic.core.localCidBySeq
import io.kuicksilver.quic.core.localCidSeqOn
import io.kuicksilver.quic.core.onPathFailed
import io.kuicksilver.quic.core.probeUnsettledNow
import io.kuicksilver.quic.core.pto
import io.kuicksilver.quic.core.remoteCidOn
import io.kuicksilver.quic.core.remoteCidSeqOn
import io.kuicksilver.quic.core.repeatCloseNow
import io.kuicksilver.quic.core.sendsSettled
import io.kuicksilver.quic.core.sendsUnsettled
import io.kuicksilver.quic.core.silentClose
import io.kuicksilver.quic.core.takeReceivedTokens
import io.kuicksilver.quic.emit
import io.kuicksilver.quic.sameIpAs
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.CertificateCompression
import io.kuicksilver.tls.TlsException
import io.kuicksilver.tls.TlsRole
import io.kuicksilver.tls.VerifyReason
import io.kuicksilver.tls.VerifyResult
import io.kuicksilver.tls.refusalAlert
import io.kuicksilver.tls.stapleUntil
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.concurrent.Volatile
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** The runtime half of one connection: events → deferreds and channels, application calls → commands on the loop. */
@OptIn(ExperimentalKuicksilverApi::class, kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
internal class ConnectionRuntime(
    private val loop: EndpointLoop,
    override val core: ConnectionCore,
) : QuicConnection {
    internal val handshake = CompletableDeferred<Unit>()

    /**
     * How long a stream that drains ([StreamRuntime.stopSendingAndDrain]) waits for the peer's end once nothing of ours is
     * outstanding: a stream of the peer's limit is held meanwhile. Longer in a test whose peer does end it.
     */
    @kotlin.concurrent.Volatile
    internal var peerEndWait: kotlin.time.Duration = 1.seconds

    /** The leak sentinel's record of this connection (0 in production): closed once the loop forgot it ([forgotten]). */
    private val leakId = LeakRegistry.open("quic.connection")

    /** The loop dropped this connection from its table: it is released, or goes with the endpoint's core. */
    internal fun forgotten() = LeakRegistry.close(leakId, core.timers.closedLateBy)

    /** Tests: this connection's leak record. */
    internal val leakIdForTest: Long get() = leakId

    /** The end of the closing or draining period last told the registry ([noteClosingPeriod]); loop only. */
    private var closingPeriodNoted: io.kuicksilver.quic.TimeMark? = null

    /**
     * Tells the leak sentinel's record that this connection is in its closing or draining period (RFC 9000 section 10.2) and
     * when that ends: it stays in the loop's table until then by design, which is no slow teardown (an in-process server's
     * connection that drains for 3 x PTO before its first RTT sample, about 3 s, after its client went away mid-handshake).
     * Nothing in production (the record is 0) beyond the state check. Loop only.
     */
    private fun noteClosingPeriod() {
        if (leakId == 0L) return
        if (core.state != ConnectionState.Closing && core.state != ConnectionState.Draining) return
        val end = core.timers.closeDeadline ?: return
        if (end == closingPeriodNoted) return
        closingPeriodNoted = end
        LeakRegistry.closing(leakId, end - loop.now(), core.timers.closePto)
    }

    private val closedDeferred = CompletableDeferred<QuicException.ConnectionLost>()
    override val closed: Deferred<QuicException.ConnectionLost> get() = closedDeferred

    /**
     * Peer streams waiting for acceptStream; at most the stream limits we granted, as none of them is counted closed before it is
     * handed out. A stream taken by an acceptStream caller cancelled while being resumed goes back to the queue (at its end), so
     * an application polling acceptStream under a timeout gets it from its next call; the channel is only ever closed, never
     * cancelled, and trySend is lock-free. Once it is closed (the connection ended) [abandonUndelivered] gives the stream up.
     */
    private val accepted: Channel<StreamRuntime> =
        Channel(Channel.UNLIMITED, onUndeliveredElement = { if (!requeue(it)) abandonUndelivered(it) })

    private fun requeue(s: StreamRuntime): Boolean = accepted.trySend(s).isSuccess

    internal val streams = HashMap<Long, StreamRuntime>() // internal for the resource probe

    /**
     * The `done` of retired streams whose StreamFinished waits for our reset's acknowledgment (their wrappers are gone).
     * Made by its first entry and let go once empty: a connection that reset a stream once keeps no table for its life.
     */
    private var resetAckWaits: HashMap<Long, kotlinx.coroutines.CompletableDeferred<Unit>>? = null

    /** [resetAckWaits] as it is now (internal for the resource probes). */
    internal val awaitingResetAck: Map<Long, kotlinx.coroutines.CompletableDeferred<Unit>> get() = resetAckWaits.orEmpty()

    /** Completes and forgets the wait for [id]'s reset acknowledgment, if there is one; drops the table once empty. */
    private fun endResetAckWait(id: Long) {
        val m = resetAckWaits ?: return
        m.remove(id)?.complete(Unit)
        if (m.isEmpty()) resetAckWaits = null
    }

    /** Signalled after every poll: writers and stream openers retry. */
    private val tickers = ArrayList<Channel<Unit>>()

    /** Tickers of [open] calls waiting for the peer's stream limit; StreamsAvailable wakes them. */
    private val openWaiters = ArrayList<Channel<Unit>>()
    internal var serverSide = false

    /**
     * Server: decided for the accept queue (at 0-RTT acceptance or at handshake completion): handed to it, or refused with
     * CONNECTION_REFUSED because it was full. Loop dispatcher only.
     */
    internal var handedOff = false

    @Volatile private var earlyAccepted: Boolean? = null
    override val earlyDataAccepted: Boolean? get() = earlyAccepted

    @Volatile private var certificateCompression: CertificateCompression? = null
    override val peerCertificateCompression: CertificateCompression? get() = certificateCompression

    override suspend fun awaitHandshake() {
        handshake.await()
    }

    override val isHandshakeComplete: Boolean get() = handshake.isCompleted && !handshake.isCancelled

    /** `QuicConnection.wasEarlyDataAccepted`: [earlyDataAccepted] as a final class's member. */
    internal val earlyAcceptedNow: Boolean? get() = earlyAccepted

    /** `QuicConnection.wasHandshakeConfirmed`: the core's confirmation time, set on the loop and kept after the end. */
    internal val wasHandshakeConfirmed: Boolean get() = core.handshakeConfirmedAt != null

    /** A server connection still handshaking, counted by its loop against the accept queue. Loop dispatcher only. */
    internal var handshaking = false

    @Volatile private var finished = false

    @Volatile private var certificates: List<Certificate> = emptyList()

    /** The handshake's ECH outcome and its staple's freshness bound (client), read once on the loop at completion. */
    @Volatile internal var handshakeEchStatus: io.kuicksilver.tls.EchStatus = io.kuicksilver.tls.EchStatus.None
        private set

    @Volatile internal var handshakeStapleUntil: Long = 0L
        private set

    // known from the start (the identity snapshot a server's session took), replaced once by an sniSelector's choice (selectSni),
    // before any request: a server serves 0-RTT requests before its handshake completes; read here, there and at HandshakeCompleted
    @Volatile private var ownCertificates: List<Certificate> = core.localCertificates

    /** Live stream wrappers (test hook): finished streams leave the map. */
    internal val streamCountForTest: Int get() = streams.size

    /** The loop's dispatcher (tests that order work against the loop). */
    internal val loopDispatcherForTest: CoroutineDispatcher get() = loop.dispatcher

    /** The loop's dispatcher, where the core is touched. */
    internal val loopDispatcher: CoroutineDispatcher get() = loop.dispatcher

    /** See the extension of this name in QuicEndpoint.kt. */
    internal fun reportHandlerFailure(e: Throwable) = loop.handlerFailed(e)

    /** See the extension of this name in QuicEndpoint.kt. */
    internal fun reportFailedClose(
        socket: io.kuicksilver.quic.DatagramIo,
        e: Throwable,
    ) = loop.closeFailed(socket, e)

    /** See the extension of this name in QuicEndpoint.kt. */
    internal val lastResort: kotlinx.coroutines.CoroutineExceptionHandler get() = loop.lastResort

    /** The endpoint's ([io.kuicksilver.quic.seams]). */
    internal val seams: io.kuicksilver.tls.RuntimeSeams? get() = loop.seams

    /** See [io.kuicksilver.quic.holdPeerStreamCredit]. */
    internal fun holdPeerBidiCredit() {
        loop.scope.launch { core.holdPeerBidiStreamCredit() }
    }

    internal val tickerCountForTest: Int get() = tickers.size
    internal val pathCountForTest: Int get() = pathList.size
    internal val streamIdsForTest: List<Long> get() = streams.keys.toList()

    internal val role = core.role

    /** What a [io.kuicksilver.quic.ConnectionListener] and the logger know this connection by: its original DCID in hex (its qlog name). */
    @OptIn(ExperimentalKuicksilverApi::class)
    override val info: io.kuicksilver.quic.ConnectionInfo =
        io.kuicksilver.quic.ConnectionInfo(
            core.odcid.toString(),
            role,
            this,
            { core.remoteAddress },
            { pathInfos },
            { pathChangeCount },
            { negotiatedVersion },
        )

    // ---- path diagnostics (ConnectionInfo.paths) ----

    /** The paths as last published by the loop, the active one first; replaced as a whole, read from any thread. */
    @Volatile private var pathInfos: List<io.kuicksilver.quic.PathInfo> = emptyList()

    /** Path changes so far ([ConnectionInfo.pathChanges][io.kuicksilver.quic.ConnectionInfo.pathChanges]); written on the loop. */
    @Volatile private var pathChangeCount = 0

    /** Set once the listener heard `onOpened`: `onPathsUpdated` never comes before it. Loop dispatcher only. */
    internal var openedReported = false

    /**
     * What [pathInfos] was built from, per path (four slots, as many paths as the core keeps; more paths than slots
     * rebuild the list at every drain, which stays correct): the path id, its state, whether it was active, its peer
     * address (by identity: the core replaces the object when the address changes), the sequence of our ID seen on it
     * and the peer ID it sends with (by identity). Compared at every drain without allocating; a difference rebuilds
     * the list. Loop dispatcher only. Four, not eight: the six arrays are held by every connection for its life
     * (IdleFootprintTest).
     */
    private val shownIds = IntArray(SHOWN_PATHS)
    private val shownStates = arrayOfNulls<PathState>(SHOWN_PATHS)
    private val shownActive = BooleanArray(SHOWN_PATHS)
    private val shownRemotes = arrayOfNulls<InetSocketAddress>(SHOWN_PATHS)

    /** Bit i: path i had a known local address, which a server's path may learn once ([io.kuicksilver.quic.core.Path.local]). */
    private var shownLocalsKnown = 0
    private val shownLocalSeqs = LongArray(SHOWN_PATHS)
    private val shownRemoteCids = arrayOfNulls<io.kuicksilver.quic.wire.ConnectionId>(SHOWN_PATHS)
    private var shown = -1 // -1: nothing published yet

    /** Publishes [pathInfos] anew when anything [shownIds] and its siblings record changed. Loop dispatcher only. */
    private fun refreshPathInfos() {
        if (finished) return // the application side ended (onClosed went out): the last list stays, nothing follows it
        val all = core.paths.all
        val active = core.paths.active
        var changed = shown != all.size || all.size > shownIds.size
        if (!changed) {
            for (i in 0 until all.size) { // by index: this runs at every drain, an iterator would be its only allocation
                val p = all[i]
                if (shownIds[i] != p.id.value || shownStates[i] != p.state || shownActive[i] != (p === active) ||
                    shownRemotes[i] !== p.remote || shownLocalSeqs[i] != core.localCidSeqOn(p) ||
                    shownRemoteCids[i] !== core.remoteCidOn(p) || (shownLocalsKnown ushr i and 1 == 1) != (p.local != null)
                ) {
                    changed = true
                    break
                }
            }
        }
        if (!changed) return
        if (openedOn == null) openedOn = active.local
        val n = minOf(all.size, shownIds.size)
        shownLocalsKnown = 0
        for (i in 0 until n) {
            val p = all[i]
            shownIds[i] = p.id.value
            shownStates[i] = p.state
            shownActive[i] = p === active
            shownRemotes[i] = p.remote
            shownLocalSeqs[i] = core.localCidSeqOn(p)
            shownRemoteCids[i] = core.remoteCidOn(p)
            if (p.local != null) shownLocalsKnown = shownLocalsKnown or (1 shl i)
        }
        for (i in n until shownIds.size) {
            shownStates[i] = null
            shownRemotes[i] = null
            shownRemoteCids[i] = null
        }
        shown = all.size
        val list = ArrayList<io.kuicksilver.quic.PathInfo>(all.size)
        for (i in 0 until all.size) if (all[i] === active) list += pathInfoOf(all[i], true)
        for (i in 0 until all.size) if (all[i] !== active) list += pathInfoOf(all[i], false)
        pathInfos = list
        if (openedReported) loop.observer.pathsUpdated(this, list)
    }

    @OptIn(ExperimentalKuicksilverApi::class)
    private fun pathInfoOf(
        p: io.kuicksilver.quic.core.Path,
        active: Boolean,
    ): io.kuicksilver.quic.PathInfo {
        val localSeq = core.localCidSeqOn(p)
        val localCid = core.localCidBySeq(localSeq)
        val remoteCid = core.remoteCidOn(p)
        val local = p.local ?: pathList.firstOrNull { it.id == p.id }?.localAddress ?: localOf(p)
        return io.kuicksilver.quic.PathInfo(
            p.id,
            local,
            p.remote,
            p.state,
            active,
            localCid?.toString(),
            if (localCid == null) -1L else localSeq,
            remoteCid?.toString(),
            if (remoteCid == null) -1L else core.remoteCidSeqOn(p),
        )
    }

    /** The 0-RTT outcome went to the observer already (loop dispatcher only). */
    internal var zeroRttReported = false

    init {
        core.qlog?.onFailure = { e -> loop.observer.qlogFailed(this, e) } // LogLevel.Warn: a failing qlog sink
    }

    /** See [io.kuicksilver.quic.qlogRecorder]: null when the connection is not traced. */
    internal val qlogRecorder: io.kuicksilver.quic.QlogRecorder? = core.qlog?.let { QueuedQlogRecorder(it) }

    /**
     * Queues the events of the layer above in the connection's [io.kuicksilver.quic.qlog.QlogWriter] and has the loop write
     * them: one drain task at a time is scheduled, the first event after a drain started schedules the next, so no event
     * waits for a transport event to be written and a burst costs one task.
     */
    private inner class QueuedQlogRecorder(
        private val writer: io.kuicksilver.quic.qlog.QlogWriter,
    ) : io.kuicksilver.quic.QlogRecorder {
        private val drainScheduled = kotlin.concurrent.atomics.AtomicInt(0)
        override val enabled: Boolean get() = writer.takesHttp3Events
        override val logHeaderValues: Boolean = core.config.qlog?.logHeaderValues == true

        override fun record(
            name: String,
            data: String,
        ) {
            if (!writer.enqueue(name, data, loop.now())) return
            if (drainScheduled.compareAndSet(0, 1)) {
                loop.scope.launch {
                    drainScheduled.store(0)
                    writer.drainExternal(loop.now())
                }
            }
        }
    }

    // ---- paths ----

    /** The path the connection sends on, as last seen by the loop (any thread reads it; the loop re-checks before acting). */
    @Volatile internal var activePathId: PathId = PathId.Initial
        private set

    /** Copy-on-write: mutated on the loop, read from application threads through [paths]. */
    @Volatile private var pathList: List<PathRuntime> =
        listOf(PathRuntime(this, loop, PathId.Initial, loop.localAddress, null, core.remoteAddress))
    private val pathEventFlow = MutableSharedFlow<PathEvent>(extraBufferCapacity = 64)

    init {
        // the first list from the start (made on the loop, which creates the runtime): the path the connection opens on,
        // with the handshake's connection IDs; the listener hears only later lists, from onOpened on
        refreshPathInfos()
    }

    override val paths: List<QuicPath> get() = pathList.filter { it.stateFlow.value != PathState.Closed }
    override val pathEvents: Flow<PathEvent> get() = pathEventFlow

    private fun pathRuntime(id: PathId): PathRuntime =
        pathList.firstOrNull {
            it.id == id
        } ?: PathRuntime(this, loop, id, localOf(core.paths.byId(id)), null, lastRemote(id)).also {
            pathList = pathList + it
        } // a path the peer moved to (server side) is on one of the endpoint's sockets, the preferred address's too

    /** Our address on [p]: the one its datagrams reached where the socket tells, else the address of its socket. */
    private fun localOf(p: io.kuicksilver.quic.core.Path?): InetSocketAddress =
        p?.local ?: p?.let { loop.ioOf(this, it) }?.localAddress ?: loop.localAddress

    /** The first address of ours the peer is known to have reached: still this host's once the connection moved to another path. */
    @Volatile internal var openedOn: InetSocketAddress? = null
        private set

    /** The address the endpoint is bound to, whatever path this connection is on. */
    internal val endpointAddress: InetSocketAddress get() = loop.localAddress

    /** The addresses of the endpoint's preferred-address sockets, one per family offered, whatever path this connection is on. */
    internal val endpointPreferredAddresses: List<InetSocketAddress> get() = loop.preferredAddresses

    override suspend fun addPath(io: DatagramIo): QuicPath = adoptPath(io)

    /**
     * [addPath]: until it returns, the path and [io] are this call's, and every other way out (a failure, a cancellation, also
     * one that comes as the finished path is on its way to the caller) closes them.
     */
    private suspend fun adoptPath(io: DatagramIo): PathRuntime {
        var path: PathRuntime? = null // set on the loop; it owns io from then on
        try {
            return withContext(loop.dispatcher) {
                if (finished) throw closedDeferred.await()
                // connect() returns at handshake completion; migration needs the confirmation that follows within one round trip (RFC 9000 section 9)
                if (core.state !=
                    ConnectionState.Confirmed
                ) {
                    val ticker = newTicker()
                    try {
                        while (core.state !=
                            ConnectionState.Confirmed
                        ) {
                            if (finished) throw closedDeferred.await()
                            ticker.receive()
                        }
                    } finally {
                        removeTicker(ticker)
                    }
                }
                val id = core.addPath(core.remoteAddress, loop.now())
                core.setPathCapabilities(id, io.capabilities.value)
                val rt = PathRuntime(this@ConnectionRuntime, loop, id, io.localAddress, io, core.remoteAddress)
                path = rt
                pathList = pathList + rt
                rt.receiver = loop.receiveOn(io, core, id)
                rt
            }
        } catch (e: Throwable) {
            val made = path
            if (made == null) loop.closeSocket(io) else abandon(made)
            throw e
        }
    }

    /**
     * Closes [p], made for a move that did not happen, with its socket. It stays if the connection came to send on it
     * meanwhile. Completes in a cancelled caller too.
     */
    private suspend fun abandon(p: PathRuntime) =
        withContext(NonCancellable) {
            withContext(loop.dispatcher) { if (core.path.id != p.id) closePath(p) }
        }

    /** Throws the reason of a connection that ended: nothing completes what starts to wait on it after that. Loop dispatcher only. */
    internal suspend fun throwIfEnded() {
        if (finished) throw closedDeferred.await()
    }

    override suspend fun migrate(newIo: DatagramIo): PathEvent.Changed {
        val p = adoptPath(newIo)
        // until the connection moved, every way out leaves it where it was and closes the path and newIo: a failed validation, no
        // unused connection ID of the server's left for the validated path (RFC 9000 section 9.5), the end of the connection, a
        // cancelled caller
        try {
            if (!p.probe()) throw PathValidationException(p.failureReason ?: PathFailureReason.ValidationTimeout)
            val caller = currentCoroutineContext()
            // the switch and its report are one step: a caller cancelled from here on still learns of the path the connection left.
            // Two contexts, as a hop to another dispatcher drops its result for a cancelled caller
            return withContext(NonCancellable) {
                withContext(loop.dispatcher) {
                    caller.ensureActive()
                    val old = pathRuntime(core.path.id)
                    p.switchTo()
                    PathEvent.Changed(old, p, PathChangeReason.ActiveMigration)
                }
            }
        } catch (e: Throwable) {
            abandon(p)
            throw e
        }
    }

    /**
     * Suspends until the peer gave us a connection ID no path used yet (RFC 9000 section 9.5), so a new path can be probed; throws the
     * connection's [QuicException.ConnectionLost] once it is gone. `NetworkMigrator` waits here after a
     * [PathFailureReason.NoSpareConnectionId] failure, then migrates again.
     */
    internal suspend fun awaitSpareConnectionId() {
        withContext(loop.dispatcher) {
            val ticker = newTicker()
            try {
                while (true) {
                    if (finished) throw closedDeferred.await()
                    if (core.cids.hasSparePeer()) return@withContext
                    ticker.receive()
                }
            } finally {
                removeTicker(ticker)
            }
        }
    }

    /**
     * The socket [io] is gone (null: the endpoint's own): each live path on it reports [PathEvent.SocketLost] once. The paths
     * stay (the active one cannot go before a move); the loop no longer touches the socket. A client whose active path lost its
     * socket before the handshake is confirmed ends at once with [QuicException.ConnectionLost.NoViablePath]: it may not migrate
     * yet (RFC 9000 section 9) and can neither send its Finished nor receive HANDSHAKE_DONE, so only the idle timeout would end
     * it. Loop dispatcher only.
     */
    internal fun onSocketLost(
        io: DatagramIo?,
        cause: SocketDefunctException,
    ) {
        if (finished) return
        for (p in pathList) {
            if (p.io !== io || p.socketLost || p.stateFlow.value == PathState.Closed) continue
            p.socketLost = true
            pathEventFlow.tryEmit(PathEvent.SocketLost(p, cause))
        }
        val unconfirmed = core.state == ConnectionState.Handshaking || core.state == ConnectionState.Established
        if (role == TlsRole.Client && unconfirmed && pathList.any { it.id == core.path.id && it.socketLost }) {
            core.silentClose(QuicException.ConnectionLost.NoViablePath())
            drainEvents()
        }
    }

    /** Whether the active path's socket is gone ([onSocketLost]), as the loop last saw it; any thread, also once the connection ended. */
    internal val activeSocketLost: Boolean get() = pathList.any { it.id == activePathId && it.socketLost }

    /**
     * Ends the connection with [QuicException.ConnectionLost.NoViablePath] if the socket of its active path is gone, as
     * [onSocketLost] does before the handshake is confirmed: for an owner that has no other socket to move it to. Nothing is
     * sent (nothing could leave). False when the path has its socket (a migration may have moved the connection meanwhile) or
     * the connection is over.
     */
    internal suspend fun endIfSocketLost(): Boolean =
        withContext(loop.dispatcher) {
            val over = finished || core.state == ConnectionState.Closing || core.state == ConnectionState.Draining
            if (over || pathList.none { it.id == core.path.id && it.socketLost }) return@withContext false
            core.silentClose(QuicException.ConnectionLost.NoViablePath(SocketDefunctException("the connection's socket is gone")))
            drainEvents()
            true
        }

    /**
     * The path whose datagrams to [to] (null: not known) leave on [target], each path's socket resolved as the send resolves it
     * ([ioFor]): a server's path may be on a preferred-address socket, and a client's probe of the preferred address on the socket of
     * the application's path that carries it. The core's paths, not [pathList]: one under its first validation has no
     * [PathRuntime] yet. Null when no path of this connection sends there.
     */
    private fun pathSentOn(
        target: DatagramIo,
        to: InetSocketAddress?,
    ): Path? = core.paths.all.firstOrNull { loop.ioOf(this, it) === target && (to == null || it.remote.sameIpAs(to)) }

    /**
     * Nothing can go out on [p], which is not the active path (RFC 9000 section 14: "MUST immediately cease sending QUIC packets"): it
     * is closed with its [PathRuntime]; one that has none, being validated by the connection itself, fails its validation as at
     * its timeout, and is closed.
     */
    private fun dropRefusedPath(p: Path) {
        val rt = pathList.firstOrNull { it.id == p.id }
        if (rt != null) {
            closePath(rt)
        } else if (p.handshakeCandidate) {
            core.dropHandshakeCandidate()
        } else {
            if (p.state == PathState.Validating) core.onPathFailed(p)
            core.closePath(p.id)
        }
        loop.core.markDirty(core)
    }

    /**
     * The system refused one of this connection's datagrams of [size] bytes (at most 1200), sent on [target] to [to], as above
     * the path MTU it cached ([io.kuicksilver.quic.PathMtuRefusedException]): that path cannot carry QUIC, and in DO mode every
     * later datagram on it meets the same refusal. RFC 9000 section 14: the endpoint "MUST immediately cease sending QUIC
     * packets, except for those in PMTU probes or those containing CONNECTION_CLOSE frames, on the affected path". A path
     * other than the active one is closed; on the active one the connection ends with a CONNECTION_CLOSE of NO_VIABLE_PATH
     * (a small packet may still fit; an HTTP/3 client falls back to TCP) instead of losing datagrams until the idle timeout.
     * Loop dispatcher only.
     */
    internal fun onPathMtuRefused(
        size: Int,
        target: DatagramIo,
        to: InetSocketAddress?,
    ) {
        if (finished || core.state == ConnectionState.Closing || core.state == ConnectionState.Draining) return
        val p = pathSentOn(target, to)
        // a refusal for a destination none of this connection's paths on that socket has is not this connection's
        if (p == null && to != null) return
        if (p != null && p.id != core.path.id) {
            loop.observer.logger.emit(LogLevel.Warn) {
                "a $size-byte datagram to ${p.remote} refused as above the path MTU the system cached (EMSGSIZE): closing that path"
            }
            dropRefusedPath(p)
            return
        }
        loop.observer.logger.emit(LogLevel.Warn) {
            "a $size-byte datagram refused as above the path MTU the system cached (EMSGSIZE: DF in DO mode after an ICMP message " +
                "claiming less than 1200); closing the connection: no viable path"
        }
        core.failAt(loop.now(), TransportError.NO_VIABLE_PATH, "path MTU below 1200 (EMSGSIZE)", null)
        loop.core.markDirty(core)
        drainEvents()
    }

    /**
     * A datagram of this connection on [target] to [to] (null: not known) was not sent because the socket has no DF for that
     * address family ([e]; the other half of a dual-stack socket has it): no QUIC without DF (RFC 9000 section 14). As
     * [onPathMtuRefused]: a path other than the active one is closed; on the active one the connection ends with a
     * CONNECTION_CLOSE of NO_VIABLE_PATH caused by [e] (which can only go out where the socket has DF; towards that family it
     * is refused like the rest). A destination none of this connection's paths on that socket has is not its own. Loop
     * dispatcher only.
     */
    internal fun onDontFragmentUnavailable(
        e: QuicException.DontFragmentUnavailable,
        target: DatagramIo,
        to: InetSocketAddress?,
    ) {
        if (finished || core.state == ConnectionState.Closing || core.state == ConnectionState.Draining) return
        val p = pathSentOn(target, to)
        if (p == null && to != null) return
        if (p != null && p.id != core.path.id) {
            loop.observer.logger.emit(LogLevel.Warn) { "${e.message}; closing the path to ${p.remote}" }
            dropRefusedPath(p)
            return
        }
        loop.observer.logger.emit(LogLevel.Warn) { "${e.message}; closing the connection: no viable path" }
        core.failAt(loop.now(), TransportError.NO_VIABLE_PATH, "no Don't Fragment for this address family", e)
        loop.core.markDirty(core)
        drainEvents()
    }

    /** Loop dispatcher only; never called for the active path. */
    internal fun closePath(p: PathRuntime) {
        if (core.pathState(p.id) != PathState.Closed &&
            core.path.id != p.id
        ) {
            core.closePath(p.id)
        }
        p.receiver?.cancel()
        p.closeIo()
        p.stateFlow.value = PathState.Closed
        pathList =
            pathList - p
        if (!p.validation.isCompleted) p.validation.complete(false)
    }

    private fun onPathEvent(e: ConnectionEvent) {
        when (e) {
            is ConnectionEvent.PathValidated -> {
                loop.observer.pathValidated(this, true)
                val p = pathRuntime(e.path)
                p.stateFlow.value = PathState.Validated
                if (!p.validation.isCompleted) p.validation.complete(true)
                pathEventFlow.tryEmit(PathEvent.Validated(p))
            }

            is ConnectionEvent.PathFailed -> {
                loop.observer.pathValidated(this, false)
                val p = pathRuntime(e.path)
                // a probe that waited for a peer ID and gave up leaves the path validated (ConnectionCore.onProbeWaitOver)
                p.stateFlow.value = if (core.pathState(e.path) == PathState.Validated) PathState.Validated else PathState.Failed
                p.failureReason = e.reason
                if (!p.validation.isCompleted) p.validation.complete(false)
                pathEventFlow.tryEmit(PathEvent.Failed(p, e.reason))
            }

            is ConnectionEvent.PathChanged -> {
                activePathId = e.new
                pathChangeCount++
                val o = pathRuntime(e.old)
                val n = pathRuntime(e.new)
                o.stateFlow.value =
                    core.pathState(e.old)
                n.stateFlow.value = core.pathState(e.new)
                val change = PathEvent.Changed(o, n, e.reason)
                pathEventFlow.tryEmit(change)
                loop.observer.pathChanged(this, change)
            }

            else -> {
                return
            }
        }
        prunePaths()
    }

    /**
     * Closes the runtimes of paths the core dropped to make room for a new one (at most four paths, the oldest that is
     * neither active nor last validated nor under validation goes): without this a server whose peer keeps moving would
     * keep one runtime per address it ever saw. Loop dispatcher only.
     */

    /** The peer address of every path the core had at the start of this drain or the last one ([PathRemotes]). Loop dispatcher only. */
    private val seenRemotes = PathRemotes()

    /** Each path reports its own peer address ([PathRuntime.remote]); a handshake-time rebinding moves it. Loop dispatcher only. */
    internal fun refreshPathRemotes() {
        val all = core.paths.all
        for (i in 0 until all.size) {
            val p = all[i]
            seenRemotes.note(p.id.value, p.remote)
        }
        val list = pathList
        for (i in 0 until list.size) { // by index: the loop runs this for every flush, an iterator would be its only allocation
            val p = list[i]
            val r = core.paths.byId(p.id)?.remote ?: continue
            if (r !== p.remote) p.remote = r
        }
    }

    /** Drops the remembered addresses of paths the core no longer has, once their events were drained. */
    private fun forgetDroppedRemotes() = seenRemotes.retain { core.paths.byId(PathId(it)) != null }

    /** The peer address of path [id]: the core's, else the one last seen for it, else the connection's. */
    private fun lastRemote(id: PathId): InetSocketAddress {
        core.paths.byId(id)?.let { return it.remote }
        return seenRemotes.remoteOf(id.value) ?: core.remoteAddress
    }

    private fun prunePaths() {
        for (p in pathList) if (p.id != activePathId && core.paths.byId(p.id) == null) closePath(p)
    }

    // ---- datagrams (RFC 9221) ----
    private val sendQueue =
        DatagramSendQueue(core.config.datagramSendQueue, core.config.datagramSendQueueBytes) { core.streams.isSendOpen(it) }
            .also { core.datagramSender = it }

    internal val datagramReceiveQueue: Int get() = core.config.datagramReceiveQueue

    internal fun countDatagramsDropped(n: Int) {
        core.datagramsDroppedAbove.fetchAndAdd(n.toLong())
    }

    /** Loop only: the send side of stream [id] ended (its reset queued, its FIN sent, the stream dropped): its datagrams go. */
    private fun datagramsEnd(id: Long) {
        sendQueue.endGroup(id)
        core.datagramsDroppedSend = sendQueue.dropped
    }

    /** What [DatagramPolicy.Reject] senders hold in the send queue, as datagrams and bytes (a test hook). */
    internal val datagramsKeptForTest: Pair<Long, Long> get() = sendQueue.keptForTest

    /** Datagrams buffered on the send side (commands not yet applied plus the queue), as seen from any thread (test hook). */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    internal val datagramsQueuedForTest: Int get() = sendQueue.count.load()

    /** The send queue's records of datagram groups: registered, taken out and not drained yet, with loop state (a test hook, loop only). */
    internal val datagramGroupsForTest: List<Int>
        get() = listOf(sendQueue.admissionCountForTest, sendQueue.closingCountForTest, sendQueue.groupCountForTest)
    private val maxDatagramSizeFlow = MutableStateFlow(0)

    /**
     * The core's datagram state as last drained, in one volatile word so a caller never sees half an update: [NO_DATAGRAMS]
     * while the peer advertised no `max_datagram_frame_size` (or before its parameters, without remembered ones), else the core's payload limit,
     * -1 when the peer's limit (1) leaves room for no frame at all.
     */
    @kotlin.concurrent.Volatile private var datagramLimit = NO_DATAGRAMS

    @ExperimentalKuicksilverApi
    override val peerSupportsDatagrams: Boolean get() = datagramLimit != NO_DATAGRAMS

    /** The core's `reset_stream_at` negotiation (both sides) as last drained. */
    @kotlin.concurrent.Volatile private var resetStreamAtBoth = false

    @ExperimentalKuicksilverApi
    override val resetStreamAtEnabled: Boolean get() = resetStreamAtBoth
    override val maxDatagramSize: StateFlow<Int> get() = maxDatagramSizeFlow

    /**
     * One wake-up for the collectors of [datagrams]: the core reports the first datagram of an empty queue only, and one of
     * the collectors takes it. It passes it on while others may wait: after its read when more is queued, and when it leaves.
     */
    private val datagramSignal = Channel<Unit>(Channel.CONFLATED)
    private val datagramCollectors = kotlin.concurrent.atomics.AtomicInt(0)

    /**
     * Applies queued send commands on the loop and flushes; one coroutine per connection, woken per burst. Made and started by
     * the first datagram queued: most connections send none, and such a connection ends with no job to cancel (a cancelled job
     * builds a CancellationException, a stack capture per connection on Kotlin/Native; P.3).
     */
    private val datagramDrainer = kotlin.concurrent.atomics.AtomicReference<Job?>(null)

    private fun startDatagramDrainer() {
        if (datagramDrainer.load() != null) return
        val job = loop.scope.launch(start = CoroutineStart.LAZY) { drainDatagrams() }
        if (datagramDrainer.compareAndSet(null, job)) job.start() else job.cancel() // another caller made one first
    }

    private suspend fun drainDatagrams() {
        try {
            for (u in sendQueue.signal) {
                // a pass takes what was admitted when it started; senders that keep flooding get the next pass after the
                // loop's other work (ACKs, timers, other connections), not at its cost
                val more = sendQueue.drain { loop.flush(core) }
                core.datagramsDroppedSend = sendQueue.dropped // what the pass dropped after its last flush
                if (more) {
                    sendQueue.signal.trySend(Unit)
                    kotlinx.coroutines.yield()
                }
            }
        } catch (e: Throwable) {
            // our own cancellation goes on; a CancellationException out of the application's datagram key is the connection's failure
            if (e is CancellationException) kotlinx.coroutines.currentCoroutineContext().ensureActive()
            if (!finished) {
                core.failInternal(e, loop.now())
                loop.flush(core)
            }
        }
    }

    private fun datagramPrecheck(size: Int): DatagramSendResult? {
        if (core.config.maxDatagramFrameSize == 0L) return DatagramSendResult.Unsupported(DatagramUnsupportedReason.Disabled)
        // RFC 9221 section 3: any max_datagram_frame_size above 0 is support; a small one only bounds the payload
        val max = datagramLimit
        if (max == NO_DATAGRAMS) return DatagramSendResult.Unsupported(DatagramUnsupportedReason.PeerDoesNotSupport)
        // max is never below 0: at a peer limit of 1 (max -1) not even an empty datagram fits, and that is TooLarge(0)
        if (size > max) return DatagramSendResult.TooLarge(maxOf(max, 0))
        return null
    }

    override fun trySendDatagram(
        data: ByteArray,
        policy: DatagramPolicy,
    ): DatagramSendResult = trySendDatagram(data, policy, -1)

    @ExperimentalKuicksilverApi
    override fun trySendDatagram(
        data: ByteArray,
        policy: DatagramPolicy,
        priority: StreamPriority,
    ): DatagramSendResult = trySendDatagram(data, policy, urgencyOf(priority))

    /** See [io.kuicksilver.quic.trySendDatagram] with a group. */
    internal fun trySendGrouped(
        data: ByteArray,
        policy: DatagramPolicy,
        priority: StreamPriority,
        group: Long,
    ): DatagramSendResult = trySendDatagram(data, policy, urgencyOf(priority), group)

    /** See [io.kuicksilver.quic.startDatagramGroup]. */
    internal fun startDatagramGroup(group: Long) = sendQueue.startGroup(group)

    /** See [io.kuicksilver.quic.endDatagramGroup]. */
    internal fun endDatagramGroup(group: Long) {
        loop.scope.launch {
            datagramsEnd(group)
            for (t in tickers) t.trySend(Unit) // [awaitDatagramsLeft]
        }
    }

    /** See [io.kuicksilver.quic.wakeDatagramSenders]. */
    internal fun wakeDatagramSenders(group: Long) = sendQueue.wakeWaiting(group)

    /** See [io.kuicksilver.quic.awaitDatagramsLeft]. */
    internal suspend fun awaitDatagramsLeft(
        group: Long,
        bound: Duration,
    ) {
        if (sendQueue.count.load() == 0) return
        withContext(loop.dispatcher) {
            val ticker = newTicker()
            try {
                withTimeoutOrNull(bound) {
                    while (!finished && sendQueue.holds(group)) if (ticker.receiveCatching().isClosed) break
                } ?: datagramsEnd(group)
            } finally {
                removeTicker(ticker)
            }
        }
    }

    /** See [io.kuicksilver.quic.sendDatagram] with a group. */
    internal suspend fun sendGrouped(
        data: ByteArray,
        policy: DatagramPolicy,
        priority: StreamPriority,
        group: Long,
        admissible: () -> Unit,
    ): Unit = sendDatagram(data, policy, urgencyOf(priority), group, admissible)

    private fun trySendDatagram(
        data: ByteArray,
        policy: DatagramPolicy,
        urgency: Int,
        group: Long = DatagramSendQueue.NO_GROUP,
    ): DatagramSendResult {
        datagramPrecheck(data.size)?.let { return it }
        // not QueueFull: a caller retrying on that would spin; a try-method answers instead of throwing
        if (finished) return DatagramSendResult.Closed
        if (!sendQueue.offer(data.copyOf(), policy, urgency, group)) return DatagramSendResult.QueueFull
        startDatagramDrainer()
        return DatagramSendResult.Sent
    }

    override suspend fun sendDatagram(
        data: ByteArray,
        policy: DatagramPolicy,
    ): Unit = sendDatagram(data, policy, -1)

    @ExperimentalKuicksilverApi
    override suspend fun sendDatagram(
        data: ByteArray,
        policy: DatagramPolicy,
        priority: StreamPriority,
    ): Unit = sendDatagram(data, policy, urgencyOf(priority))

    /** The urgency a datagram of [priority] is scheduled with ([io.kuicksilver.quic.DatagramSender.nextUrgency]); a critical one goes first. */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    private fun urgencyOf(priority: StreamPriority): Int = if (priority === StreamPriority.Critical) -1 else priority.urgency

    private suspend fun sendDatagram(
        data: ByteArray,
        policy: DatagramPolicy,
        urgency: Int,
        group: Long = DatagramSendQueue.NO_GROUP,
        admissible: () -> Unit = {},
    ) {
        requireDatagramFits(data.size)
        if (finished) throw closedDeferred.await()
        val copy = data.copyOf()
        if (!sendQueue.offer(copy, policy, urgency, group)) {
            try {
                sendQueue.offerWaiting(copy, urgency, group) {
                    if (finished) throw DatagramsOver()
                    admissible()
                    requireDatagramFits(copy.size) // the path MTU or the peer's limit may have changed while it waited
                }
            } catch (_: DatagramsOver) {
                throw closedDeferred.await()
            }
        }
        startDatagramDrainer()
    }

    /** The connection ended while a datagram's sender waited for room. */
    private class DatagramsOver : Exception()

    /** [datagramPrecheck] for the calls that throw. */
    private fun requireDatagramFits(size: Int) {
        when (val r = datagramPrecheck(size)) {
            is DatagramSendResult.TooLarge -> {
                throw QuicException.DatagramTooLarge(size, r.max)
            }

            is DatagramSendResult.Unsupported -> {
                throw QuicException.DatagramUnsupported(r.reason)
            }

            else -> {}
        }
    }

    /** Pull-based: the core's own 128-entry queue is the only buffer, so what nobody collects is dropped there and counted. */
    override val datagrams: Flow<Datagram> get() =
        flow {
            datagramCollectors.fetchAndAdd(1)
            try {
                while (true) {
                    // read into the loop's scratch and copied out on the loop, in one task (EndpointLoop.scratch)
                    val d =
                        withContext(loop.dispatcher) {
                            if (finished) {
                                CLOSED
                            } else {
                                val n = core.readDatagram(loop.scratch, 0)
                                if (n >= 0 && core.datagramQueue.size > 0 && datagramCollectors.load() > 1) datagramSignal.trySend(Unit)
                                if (n >= 0) loop.scratch.copyOf(n) else null
                            }
                        }
                    if (d === CLOSED) throw closedDeferred.await()
                    if (d != null) {
                        emit(Datagram(d))
                    } else if (datagramSignal.receiveCatching().isClosed) {
                        throw closedDeferred.await() // failed() closes the signal without a cause
                    }
                }
            } finally {
                // it may have taken the wake-up and not read (a cancellation); a collector that starts now reads before it waits
                if (datagramCollectors.fetchAndAdd(-1) > 1) datagramSignal.trySend(Unit)
            }
        }

    private fun isLocal(id: Long) = (id and 1L == 0L) == (role == io.kuicksilver.tls.TlsRole.Client)

    internal fun drainEvents() {
        loop.beforeDrainForTest?.invoke(this)
        refreshPathRemotes()
        noteClosingPeriod()
        val limit = core.datagramPayloadLimit
        val now = if (core.peerAcceptsDatagrams) limit else NO_DATAGRAMS
        if (now != datagramLimit) {
            datagramLimit = now
            sendQueue.wakeWaiting() // a datagram that waits for room may no longer fit at all
        }
        resetStreamAtBoth = core.streams.peerResetStreamAt
        val max = maxOf(limit, 0)
        if (max != maxDatagramSizeFlow.value) maxDatagramSizeFlow.value = max
        if (core.datagramsNeverSent && !sendQueue.isEmpty) sendQueue.dropQueued() // queued in 0-RTT on the remembered limit
        core.datagramsDroppedSend = sendQueue.dropped
        while (true) {
            val e = core.nextEvent() ?: break
            when (e) {
                ConnectionEvent.HandshakeCompleted, is ConnectionEvent.TrustCommitRequested -> {
                    core.trustCommitAwaited = false // committed below, under a bound of this runtime's own
                    negotiatedVersion = core.version // settled: no switch after the handshake (RFC 9368 section 2)
                    earlyAccepted = core.earlyDataAccepted
                    certificateCompression = core.peerCertificateCompression // read once, on the loop, like the certificates
                    certificates = core.peerCertificates // read once, on the loop: the TLS object is not shared across threads
                    handshakeEchStatus = core.handshake.session.echStatus
                    handshakeStapleUntil = core.handshake.session.stapleUntil
                    ownCertificates = core.localCertificates
                    group = core.keyExchangeGroup
                    alpn = core.negotiatedAlpn
                    // a Tofu first contact is remembered before the application gets the connection (the store may suspend: off
                    // the loop); a store that fails fails the connection, as over TCP
                    val session = core.handshake.session
                    if (!serverSide && session.trustCommitPending) {
                        // the core is Connected, so its handshake timer is off: the commit gets what is left of it
                        val left = core.timers.handshakeDeadline?.let { it - loop.now() } ?: core.config.handshakeTimeout
                        loop.scope.launch(loop.workers) { commitTrustThenComplete(session, left) }
                    } else {
                        completeHandshake()
                    }
                }

                is ConnectionEvent.VerifyRequested -> {
                    // one verification at a time: a second request (the attempt restarted after Version Negotiation) is for a
                    // new TLS session, and nothing would take the answer of the first
                    verifyJob?.cancel()
                    verifyJob = loop.scope.launch(loop.workers) { verify(e) }
                    if (finished) verifyJob?.cancel() // ended while this event waited: nothing will apply the verdict
                }

                is ConnectionEvent.SniRequested -> {
                    sniJob = loop.scope.launch(loop.workers) { selectSni(e) }
                    if (finished) sniJob?.cancel() // ended while this event waited: nothing will apply the selection
                }

                is ConnectionEvent.SessionTicket -> {
                    loop.storeTicket(core.tlsConfig, e.ticket)
                }

                ConnectionEvent.EarlyDataAccepted -> {
                    // a server chose the version with the ClientHello's transport parameters, before it accepted the early data
                    if (serverSide) negotiatedVersion = core.version
                    earlyAccepted = true
                    loop.observer.zeroRtt(this, io.kuicksilver.quic.ZeroRttOutcome.Accepted)
                    alpn = core.negotiatedAlpn // read on the loop: an early-accepted connection reaches accept() before completion
                    // a server hands the connection to accept() now: the application can answer in 0.5-RTT (ADR-0015)
                    if (serverSide) loop.onHandshakeCompleted(this)
                }

                ConnectionEvent.EarlyDataRejected -> {
                    // the core dropped every stream we opened (RFC 9001 section 4.6.2) and reuses their IDs: the wrappers made before
                    // fail and go; one made since (a stream opened while this event waited) names a live stream and stays. Before
                    // earlyDataAccepted turns false: whoever reads that on another thread sees the dropped streams failed
                    for (s in streams.values.filter { !it.current }) dropRejected(s)
                    // retired streams of ours waiting for a reset's acknowledgment were dropped by the core too
                    awaitingResetAck.keys
                        .filter {
                            io.kuicksilver.quic.stream.StreamIds
                                .isLocal(it, core.role)
                        }.forEach { endResetAckWait(it) }
                    earlyAccepted = false
                    loop.observer.zeroRtt(this, io.kuicksilver.quic.ZeroRttOutcome.Rejected)
                }

                is ConnectionEvent.StreamOpened -> {
                    // seen only after the end (a flush that waited in its send while the endpoint failed): nobody can accept
                    // it any more, and nothing would end a wrapper made now
                    if (finished) continue
                    accepted.trySend(
                        stream(e.id).also {
                            it.noteEarly()
                            it.handOut.store(StreamRuntime.QUEUED)
                        },
                    )
                }

                is ConnectionEvent.StreamReadable -> {
                    wrapper(e.id)?.let {
                        it.noteReceived(core.streamHighestReceived(e.id))
                        it.updateReceivedAll()
                        it.noteEarly()
                        it.signalReadable()
                    }
                }

                is ConnectionEvent.StreamWritable -> {
                    wrapper(e.id)?.let {
                        it.ticker.trySend(Unit) // the core wakes only the writers it refused, for what held each back
                        it.creditTick()
                        if (it.watchingSend) it.noteSendReleased(core.streamSendReleased(e.id))
                    }
                }

                is ConnectionEvent.StreamReset -> {
                    val s = wrapper(e.id)
                    s?.peerReset(e.code, e.afterData)
                    if (s == null || !s.deferReset()) core.takeStreamBytes(e.id, NO_BYTES, 0, 0)
                }

                // the reset is surfaced: acknowledge it in the core (ResetRecvd -> ResetRead) so the half retires, MAX_STREAMS credit returns and
                // StreamFinished follows; for a stream still waiting for acceptStream that happens when acceptStream hands it out
                is ConnectionEvent.StopSendingReceived -> {
                    wrapper(e.id)?.peerStopped(e.code)
                }

                is ConnectionEvent.StreamFinalSize -> {
                    if (e.sending) datagramsEnd(e.id)
                    wrapper(e.id)?.finalSize(e.sending, e.size)
                }

                is ConnectionEvent.StreamFinished -> {
                    wrapper(e.id)?.let {
                        streams.remove(e.id)
                        it.finished()
                    } ?: endResetAckWait(e.id)
                }

                // both halves done and consumed: the wrapper and its ticker go
                is ConnectionEvent.StreamsAvailable -> {
                    for (t in openWaiters) t.trySend(Unit)
                }

                is ConnectionEvent.Closed -> {
                    failed(e.reason)
                }

                is ConnectionEvent.PathValidated, is ConnectionEvent.PathFailed, is ConnectionEvent.PathChanged -> {
                    onPathEvent(e)
                }

                ConnectionEvent.DatagramsReadable -> {
                    datagramSignal.trySend(Unit)
                }

                is ConnectionEvent.MtuUpdated -> {} // maxDatagramSize follows through the check at the top of drainEvents
            }
        }
        // retired streams whose StreamFinished waits for the acknowledgment of our reset: their channels and ticker go now
        // (a peer that leaves those acknowledgments out must not pile wrappers up), only the completion of `done` stays. A
        // stream of our 0-RTT whose final size is held for the server's answer keeps its wrapper until that answer: the
        // answer settles the size on it (reported, or failed by a rejection or the connection's end), and only 0-RTT
        // streams within the remembered limits can be such. An acceptance offers it here again, after its size, and it goes
        // then (StreamManager.settleHeldUntilAnswer); a rejection or the connection's end fails and removes it
        core.streams.takeRetiredAwaitingAck()?.let { ids ->
            for (id in ids) {
                if (core.streams.heldForAnswer(id)) continue
                val s = wrapper(id) ?: continue
                streams.remove(id)
                s.retired()
                (resetAckWaits ?: HashMap<Long, kotlinx.coroutines.CompletableDeferred<Unit>>().also { resetAckWaits = it })[id] =
                    s.done
            }
        }
        if (core.receivedTokens != null) {
            val tokens = core.takeReceivedTokens()
            val store = tokenStore
            val remote = tokenRemote
            if (store != null && remote != null) {
                // NEW_TOKEN comes in 1-RTT packets, after the handshake: the version is the negotiated one, which is the
                // version the token originates from (RFC 9369 section 5), whatever version the connection started in
                val key = io.kuicksilver.quic.tokenStoreKey(tokenServerName, remote, core.version)
                for (t in tokens) loop.storeToken(store, key, t)
            }
        }
        syncPathStates()
        forgetDroppedRemotes()
        refreshPathInfos()
    }

    /**
     * Each path's [QuicPath.state] as the core holds it now. The core settles some states without a path event: the handshake
     * validates the path a connection opens on (RFC 9000 section 8.1, on both ends), a deferred section 9.3.3 re-validation of
     * the path a peer left starts on a timer, a postponed probe leaves the path validated, a probe of a path the connection left
     * meanwhile starts its validation on a timer (onProbeWaitOver), and a path may be dropped to make room for another (its
     * runtime is closed as [prunePaths] closes one). A switch of the active path, a revert included, comes with its PathChanged
     * event, whose handler sets the state. By index: the loop runs this for every drain. Loop dispatcher only.
     */
    private fun syncPathStates() {
        var dropped = false
        val list = pathList
        for (i in 0 until list.size) {
            val p = list[i]
            if (p.stateFlow.value == PathState.Closed) continue
            if (core.paths.byId(p.id) == null) {
                if (p.id != activePathId) dropped = true
                continue
            }
            val st = core.pathState(p.id)
            if (st != p.stateFlow.value) p.stateFlow.value = st
        }
        if (dropped) prunePaths()
    }

    /**
     * Client: where NEW_TOKEN tokens of this connection go (`QuicClientConfig.tokenStore`; null: dropped), and what
     * their key names: the server name (null: none) and the address the connection was made to.
     */
    internal var tokenStore: io.kuicksilver.quic.QuicTokenStore? = null
    internal var tokenServerName: String? = null
    internal var tokenRemote: io.ktor.network.sockets.InetSocketAddress? = null

    /** The handshake completed and what it had to remember is stored: the application gets the connection. Loop dispatcher only. */
    private fun completeHandshake() {
        handshake.complete(Unit)
        try {
            loop.observer.handshakeCompleted(this)
        } finally {
            loop.onHandshakeCompleted(this) // a server connection reaches accept() whatever the callback did
        }
    }

    /**
     * Stores a Tofu first contact's key ([io.kuicksilver.tls.QuicTlsSession.commitTrust]) within [left] of the
     * handshake timeout, then completes the handshake; fails the connection with the TLS alert when the store has another
     * key by now, with the store's error, or with a
     * [io.kuicksilver.quic.TimeoutKind.Handshake] timeout when the store did not answer in time (its call is
     * cancelled). A store that returned as the deadline fired committed: the handshake completes. A failure is told to the
     * server, which has the client's Finished and may have accepted the connection already ([closeInternal]).
     */
    private suspend fun commitTrustThenComplete(
        session: io.kuicksilver.tls.QuicTlsSession,
        left: kotlin.time.Duration,
    ) {
        var timedOut = false
        val failure =
            try {
                // completedWithin, not withTimeoutOrNull: a store that finished as the deadline fired is a commit (the key is
                // stored), and the connection completes; withTimeoutOrNull dropped that result and failed a connection whose
                // pin it had just written. Not covered (TofuStore.put says so): a put that ends in a scope builder such as
                // withContext, which throws the cancellation instead of returning when the deadline fires as it completes
                @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                val committed =
                    io.kuicksilver.tls.completedWithin(left.coerceAtLeast(kotlin.time.Duration.ZERO)) { session.commitTrust() }
                if (committed == null) timedOut = true
                null
            } catch (t: Throwable) {
                if (t is CancellationException) kotlinx.coroutines.currentCoroutineContext().ensureActive()
                t
            }
        withContext(loop.dispatcher) {
            if (finished || core.state == ConnectionState.Closing || core.state == ConnectionState.Draining ||
                core.state == ConnectionState.Closed
            ) {
                return@withContext
            }
            when {
                timedOut -> {
                    core.closeInternal(core.handshakeTimeout(), loop.now())
                    loop.flush(core)
                }

                // the server's key is not the one another connection's first contact stored meanwhile: refused as a chain is
                failure is TlsException.Verify -> {
                    val alert = core.tlsConfig.refusalAlert(failure.reason)
                    core.failAt(loop.now(), TransportError.crypto(alert), failure.message ?: "TLS failure", failure)
                    loop.flush(core)
                }

                failure != null -> {
                    core.failInternal(failure, loop.now())
                    loop.flush(core)
                }

                else -> {
                    completeHandshake()
                }
            }
        }
    }

    /**
     * Runs the (possibly application-supplied) verifier off the loop. A verifier that throws rejects the peer; a result that
     * arrives after the connection ended (handshake timeout, close) is dropped: the TLS session is already freed.
     */
    private suspend fun verify(e: ConnectionEvent.VerifyRequested) {
        val r =
            try {
                e.session.verifyPeer(e.chain)
            } catch (
                t: Throwable,
            ) {
                // our cancellation goes on; a CancellationException out of an application verifier rejects like any failure
                if (t is CancellationException) kotlinx.coroutines.currentCoroutineContext().ensureActive()
                VerifyResult.Rejected(VerifyReason.Custom("verifier failed: ${t.message ?: t::class.simpleName}"))
            }
        withContext(loop.dispatcher) {
            if (finished || core.state == ConnectionState.Closing || core.state == ConnectionState.Draining ||
                core.state == ConnectionState.Closed
            ) {
                return@withContext
            }
            try {
                core.resumeVerify(r, loop.now())
            } catch (t: Throwable) {
                // the core does not suspend: a CancellationException is a callback's too (a keylog sink's), the connection's failure
                core.failInternal(t, loop.now())
            }
            loop.flush(core)
        }
    }

    /** The server's `sniSelector` running for this connection's handshake, cancelled when the connection ends first. */
    @Volatile private var sniJob: Job? = null

    /**
     * The peer's certificate chain being verified for this connection's handshake ([verify]: the trust configuration's
     * verifier, which may suspend for a network call), cancelled when the connection ends first: a handshake that timed
     * out, was closed by the peer or whose `connect` was cancelled leaves no verifier running for a verdict nobody takes.
     */
    @Volatile private var verifyJob: Job? = null

    /** Test hook: the verification coroutine of this connection's handshake, if one was started. */
    internal val verifyJobForTest: Job? get() = verifyJob

    @Volatile private var sniChosenFor: String? = null

    /**
     * Runs the server's `sniSelector` off the loop (it may suspend, as over TCP) and applies its choice on the loop. A selection
     * that arrives after the connection ended (handshake or idle timeout, close) is closed, which frees the context built for
     * the chosen identity; a selector still running then is cancelled ([failed]).
     */
    private suspend fun selectSni(e: ConnectionEvent.SniRequested) {
        val selection = e.session.selectSni(e.clientHello)
        try {
            withContext(loop.dispatcher) {
                if (finished || core.state == ConnectionState.Closing || core.state == ConnectionState.Draining ||
                    core.state == ConnectionState.Closed
                ) {
                    return@withContext
                }
                try {
                    core.resumeSni(selection, loop.now())
                    // the chosen identity's chain: a connection accepted with 0-RTT is served before HandshakeCompleted
                    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                    sniChosenFor = core.sniSelectedFor
                    ownCertificates = core.localCertificates
                } catch (t: Throwable) {
                    // the core does not suspend: a CancellationException is a callback's too (a keylog sink's), the connection's failure
                    core.failInternal(t, loop.now())
                }
                loop.flush(core)
            }
        } finally {
            selection.close() // nothing once resumeSni took it over
        }
    }

    internal fun tick() {
        for (i in 0 until tickers.size) tickers[i].trySend(Unit) // by index: no iterator per flush
    }

    /** The connection reached Closed and leaves the loop: everything, its path sockets included, is released. */
    internal fun finish() {
        // normally the Closed event already ended the application side (failed): then no reason is built, a Throwable per connection
        if (finished) releasePaths() else retire(QuicException.ConnectionLost.Internal("connection finished", null))
    }

    /** [failed], and the path sockets are closed even when the core is still closing (the loop or the endpoint goes away). */
    internal fun retire(reason: QuicException.ConnectionLost) {
        failed(reason)
        releasePaths()
    }

    /**
     * The application side ends with [reason]. A connection still closing or draining keeps its path sockets and receivers until
     * [finish]: its CONNECTION_CLOSE goes out on the active path's socket, which after a migration is not the endpoint's, and is
     * repeated there for the peer's late packets (RFC 9000 section 10.2.1).
     */
    internal fun failed(reason: QuicException.ConnectionLost) {
        if (finished) return
        finished = true
        sniJob?.cancel()
        verifyJob?.cancel()
        val handshakeDone = handshake.isCompleted && !handshake.isCancelled
        // the observer (application callbacks) runs last, once every waiter can see the end: whatever it does, `closed`,
        // the handshake and the streams are complete. Each step on its own ([ending]; [settling] where the application's
        // completion handlers run): none keeps the others from learning of the end
        // before `closed` completes: whoever learns of the end from it sees which streams arrived whole
        for (s in streams.values) ending { s.updateReceivedAll() }
        settling { closedDeferred.complete(reason) }
        ending { handshake.completeExceptionally(reason) }
        ending { accepted.close(reason) }
        for (s in streams.values) s.connectionLost(reason)
        for (d in awaitingResetAck.values) ending { d.complete(Unit) }
        resetAckWaits = null
        for (p in pathList) ending { p.validation.completeExceptionally(reason) } // nothing if it completed
        if (core.state == ConnectionState.Closed) releasePaths()
        datagramDrainer.load()?.cancel()
        ending { sendQueue.close() } // a sender that waits for room wakes and finds [finished] set
        core.datagramsDroppedSend = sendQueue.dropped
        datagramSignal.close()
        // every other waiter (open, flush, keyUpdate, addPath, sendDatagram) wakes with the connection's own reason
        for (t in tickers) t.close(reason)
        loop.observer.closed(this, reason, handshakeDone)
    }

    /** Runs [step] of this connection's end; what it throws is reported as the loop's own failure, and the next step runs. */
    private inline fun ending(step: () -> Unit) {
        try {
            step()
        } catch (e: Throwable) {
            loop.uncaught(e)
        }
    }

    /**
     * Completes a Deferred the application sees ([step]): it may have attached a completion handler, which runs inside that
     * call. What the handler throws is reported ([EndpointLoop.handlerFailed]) and goes no further: the Deferred is complete, and what the loop does next (the
     * stream's other half, the other streams, the connection itself) does not depend on it.
     */
    internal inline fun settling(step: () -> Unit) {
        try {
            step()
        } catch (e: Throwable) {
            loop.handlerFailed(e)
        }
    }

    private fun releasePaths() {
        for (p in pathList) {
            p.receiver?.cancel()
            p.closeIo()
        }
    }

    /** The wrapper of the core's stream [id], unless the one in the map names a stream a rejected 0-RTT dropped. Loop only. */
    private fun wrapper(id: Long): StreamRuntime? = streams[id]?.takeIf { it.current }

    /** [s] names a stream a rejected 0-RTT dropped: it fails with EarlyDataRejected and leaves the map, if it is still there. Loop only. */
    internal fun dropRejected(s: StreamRuntime) {
        if (streams[s.id] === s) {
            streams.remove(s.id)
            datagramsEnd(s.id)
        }
        endResetAckWait(s.id)
        s.earlyDataRejected()
    }

    /**
     * The wrapper of the core's stream [id], made on first use. One in the map that names a stream a rejected 0-RTT dropped
     * (the runtime has not drained that event yet, and the core gave the freed ID to a new stream) is failed and replaced,
     * never handed out for the new stream.
     */
    private fun stream(
        id: Long,
        priority: StreamPriority = StreamPriority.Default,
    ): StreamRuntime {
        streams[id]?.let { if (it.live()) return it }
        val local = isLocal(id)
        return StreamRuntime(
            this,
            loop,
            id,
            recv = (id and 2L == 0L) || !local,
            send = (id and 2L == 0L) || local,
            initialPriority = priority,
            epoch = if (local) core.streams.zeroRttResets else -1,
        ).also { streams[id] = it }
    }

    internal fun newTicker(): Channel<Unit> = Channel<Unit>(Channel.CONFLATED).also { tickers += it }

    internal fun removeTicker(t: Channel<Unit>) {
        tickers.remove(t)
        t.close()
    }

    /** [QuicStreamLimits.setReceiveWindowFloor] on the loop. */
    internal suspend fun setReceiveWindowFloor(bytes: Long) {
        withContext(loop.dispatcher) {
            if (finished) return@withContext
            core.streams.setConnectionWindowFloor(bytes)
            loop.flush(core)
        }
    }

    /** The connection-level limit we last advertised, read on the loop. */
    internal suspend fun receiveLimit(): Long = withContext(loop.dispatcher) { core.streams.connectionLimit }

    /**
     * How many more unidirectional streams we may open now, read on the loop, once the peer's limits are known: from this
     * handshake's transport parameters, or in 0-RTT from the remembered ones (RFC 9000 section 7.4.1); null before either.
     */
    internal suspend fun uniStreamsOpenable(): Long? =
        withContext(loop.dispatcher) {
            if (core.peerTp == null && core.remembered == null) null else core.streams.localStreamsOpenable(bidi = false)
        }

    /** The peer's limit on our unidirectional streams in total (its last MAX_STREAMS or transport parameter), read on the loop. */
    internal suspend fun uniStreamLimit(): Long = withContext(loop.dispatcher) { core.streams.localMaxStreamsAllowed(bidi = false) }

    /** Test hook: [EndpointLoop.sleepForTest] of this connection's loop. */
    internal suspend fun sleepForTest(time: kotlin.time.Duration): Unit = loop.sleepForTest(time)

    /** Whether nothing is under way: no acknowledgment, probe or other timer of the connection is due before its idle deadline (tests). */
    internal suspend fun quietForTest(): Boolean =
        withContext(loop.dispatcher) { core.nextTimeoutOrNever() >= core.idleDeadline() && core.sendsSettled() }

    /** Openers waiting in [open] (tests, on the loop). */
    internal val openWaitersForTest: Int get() = openWaiters.size

    /** Test hook: runs on the loop right after [open] made its stream, before it is handed to the caller. */
    internal var openedForTest: ((QuicStream) -> Unit)? = null

    /**
     * A stream of ours, once the peer's limit allows it. A caller cancelled while the stream is handed back (the
     * cancellation lands as withContext returns) never gets it: it is given up here as an application would (RESET_STREAM,
     * and STOP_SENDING on a bidirectional one, with the default code), so the peer, which counts it opened as soon as a
     * later stream of ours arrives, sees it end and returns its credit, as [abandonUndelivered] does for accepted streams.
     */
    private suspend fun open(
        bidi: Boolean,
        priority: StreamPriority,
    ): QuicStream {
        var made: StreamRuntime? = null
        try {
            return withContext(loop.dispatcher) {
                val ticker = newTicker()
                openWaiters += ticker
                try {
                    while (true) {
                        if (finished) throw closedDeferred.await()
                        // the idle deadline passed and nothing closed the connection yet (the device slept, and the timer
                        // coroutine sleeps on): the loop decides first, after it read what its sockets hold. A stream of
                        // ours would never leave (RFC 9000 section 10.1), and its opener would take it for one that did
                        val now = loop.timeAwake() // first: it moves the deadline by a sleep nobody noticed yet
                        if (core.idleDeadline() <= now) {
                            loop.wake.trySend(Unit)
                            ticker.receive()
                            continue
                        }
                        val reports = core.streams.blockedOpenReports
                        val id = core.streams.open(bidi, priority)
                        if (id >= 0) {
                            val s = stream(id, priority)
                            made = s
                            loop.flush(core)
                            openedForTest?.invoke(s)
                            return@withContext s
                        }
                        // the STREAMS_BLOCKED this attempt queued leaves now (RFC 9000 section 4.6: the peer may give credit on it):
                        // a quiet connection has no other packet to carry it. Only the attempt that queued one flushes, once per
                        // limit: every flush wakes all the waiters ([tick])
                        if (core.streams.blockedOpenReports != reports) loop.flush(core)
                        ticker.receive()
                    }
                    @Suppress("UNREACHABLE_CODE")
                    throw IllegalStateException()
                } finally {
                    tickers.remove(ticker)
                    openWaiters.remove(ticker)
                }
            }
        } catch (e: CancellationException) {
            made?.let {
                it.reset(defaultCode())
                if (bidi) it.stopSending(defaultCode())
            }
            throw e
        }
    }

    override suspend fun openBidi(priority: StreamPriority): QuicStream = open(true, priority)

    override suspend fun openUni(priority: StreamPriority): QuicStream = open(false, priority)

    override suspend fun acceptStream(): QuicStream {
        val s = accepted.receive()
        // the application now holds the stream and its reset: the reset is consumed on the loop so the core counts the stream closed
        // (MAX_STREAMS credit). No suspension point follows the receive: a caller cancelled here would drop a stream already taken
        if (s.handOut.exchange(StreamRuntime.HANDED_OUT) == StreamRuntime.RESET_UNREAD) {
            loop.scope.launch {
                core.takeStreamBytes(s.id, NO_BYTES, 0, 0)
                loop.flush(core)
            }
        }
        return s
    }

    /**
     * [s] left the accept queue but not for the application (its acceptStream caller was cancelled while being resumed) and the
     * closed queue cannot take it back: nothing will read or write it, so on the loop its reset, if one waits, is consumed and both halves are given up as an application would
     * (STOP_SENDING, RESET_STREAM with the default code), and the stream closes and returns its credit.
     */
    private fun abandonUndelivered(s: StreamRuntime) {
        loop.scope.launch {
            if (s.handOut.exchange(StreamRuntime.HANDED_OUT) == StreamRuntime.RESET_UNREAD) core.takeStreamBytes(s.id, NO_BYTES, 0, 0)
            core.stopSending(s.id, defaultCode())
            core.resetStream(s.id, defaultCode())
            loop.flush(core)
        }
    }

    override val stats: ConnectionStats get() = core.stats
    override val peerCertificates: List<Certificate> get() = certificates
    override val localCertificates: List<Certificate> get() = ownCertificates

    /** See `QuicConnection.sniSelectedFor`. */
    internal val sniSelectedName: String? get() = sniChosenFor

    // written on the loop once the handshake settled it (a server's accepted 0-RTT earlier), as the certificates: the TLS
    // session belongs to the loop, which drives and frees it, and no other thread asks it
    @Volatile private var alpn: String? = null
    override val negotiatedAlpn: String? get() = alpn

    @Volatile private var group: String? = null // read on the loop when the handshake completes, as the certificates
    override val keyExchangeGroup: String? get() = group

    @Volatile private var negotiatedVersion: io.kuicksilver.quic.VersionProfile? = null // written on the loop, as the group
    override val version: io.kuicksilver.quic.VersionProfile? get() = negotiatedVersion

    @ExperimentalKuicksilverApi
    override suspend fun ping(): Boolean =
        withContext(loop.dispatcher) {
            if (finished || !core.requestPing()) return@withContext false
            loop.flush(core)
            true
        }

    /**
     * `QuicConnection.awaitSendsSettled`: checked on the loop after every poll, which every acknowledgment, loss and timer
     * is followed by. True once settled, false when the connection ended first, when the peer acknowledged no data for
     * [stall] (at least [DRAIN_STALL_PTOS] probe timeouts), or after [limit].
     */
    internal suspend fun awaitSendsSettled(
        stall: kotlin.time.Duration = kotlin.time.Duration.INFINITE,
        limit: kotlin.time.Duration = kotlin.time.Duration.INFINITE,
    ): Boolean =
        withContext(loop.dispatcher) {
            val ticker = newTicker()
            val from = loop.now()
            try {
                while (!core.sendsSettled()) {
                    if (finished) return@withContext false
                    val now = loop.now()
                    val moved = core.streams.connMovedAt
                    val left = minOf(stallBound(stall) - (now - (if (moved > from) moved else from)), limit - (now - from))
                    if (left <= kotlin.time.Duration.ZERO) return@withContext false
                    try {
                        // an infinite time is no timeout
                        withTimeoutOrNull(left.coerceAtLeast(1.milliseconds)) { ticker.receive() }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Throwable) {
                        return@withContext false // the connection ended: its tickers close with its reason
                    }
                }
                // settled, unless it is because the connection is closing or gone (it then sends nothing more)
                !finished && core.state != ConnectionState.Closing && core.state != ConnectionState.Draining &&
                    core.state != ConnectionState.Closed
            } finally {
                removeTicker(ticker)
            }
        }

    /** On the loop: [stall], but no less than [DRAIN_STALL_PTOS] probe timeouts (what a healthy path may take to answer). */
    internal fun stallBound(stall: kotlin.time.Duration): kotlin.time.Duration = maxOf(stall, core.pto() * DRAIN_STALL_PTOS)

    /** `QuicConnection.sendsUnsettled`: [ConnectionCore.sendsUnsettled] read on the loop; "connection ended" once it did. */
    internal suspend fun sendsUnsettled(): String? =
        withContext(loop.dispatcher) { if (finished) "connection ended" else core.sendsUnsettled() }

    /** `QuicConnection.probeUnsettled`: [ConnectionCore.probeUnsettledNow], then a flush. */
    internal suspend fun probeUnsettled() {
        withContext(loop.dispatcher) {
            if (finished) return@withContext
            core.probeUnsettledNow()
            loop.flush(core)
        }
    }

    /** `QuicConnection.repeatClose`: [ConnectionCore.repeatCloseNow], then a flush; false when nothing was sent again. */
    internal suspend fun repeatClose(): Boolean =
        withContext(loop.dispatcher) {
            if (!core.repeatCloseNow()) return@withContext false
            loop.flush(core)
            true
        }

    /** The connection's current probe timeout (RFC 9002 section 6.2.1, without the backoff), read on the loop. */
    internal suspend fun currentPto(): kotlin.time.Duration = withContext(loop.dispatcher) { core.pto() }

    override suspend fun exportKeyingMaterial(
        label: String,
        context: ByteArray?,
        length: Int,
    ): ByteArray =
        withContext(loop.dispatcher) {
            if (finished) throw closedDeferred.await()
            core.exportKeyingMaterial(label, context, length)
        }

    override suspend fun keyUpdate() {
        withContext(loop.dispatcher) {
            val ticker = newTicker()
            try {
                while (!core.initiateKeyUpdate(loop.now())) {
                    if (finished) throw closedDeferred.await()
                    ticker.receive()
                }
                loop.flush(core)
            } finally {
                removeTicker(ticker)
            } // every poll ticks: ACKs arrive, confirmation happens
        }
    }

    override suspend fun close(
        code: Long,
        reason: String,
    ) {
        withContext(loop.dispatcher) {
            // a fresh clock reading, taken on the loop: enterClosing logs it as the qlog connection_closed time, which
            // tools/interop/closing-challenge.py relies on; do not pass a cached `core.now`
            closeCore(code, reason, loop.now())
            loop.flush(core)
        }
    }

    /** What the protocol above says as the connection closes ([ClosingFrame]). */
    @Volatile
    internal var closingFrame: ClosingFrame? = null

    /**
     * Closes [core] with the application [code], the [closingFrame] in the packet of the CONNECTION_CLOSE; the caller flushes.
     * A closing connection stays as it is. Loop only.
     */
    internal fun closeCore(
        code: Long,
        reason: String,
        now: io.kuicksilver.quic.TimeMark,
    ) {
        val open =
            core.state != ConnectionState.Closing && core.state != ConnectionState.Draining && core.state != ConnectionState.Closed
        if (open) {
            try {
                closingFrame?.onClosing(code, core.streams.firstUnseenPeerBidi()) { st, frame ->
                    val written = (st as? StreamRuntime)?.writeWhole(this, frame) == true
                    if (written) core.closeWithCritical = true
                    written
                }
            } catch (_: Throwable) {
                // the frame is the peer's convenience, the close is owed
            }
        }
        core.close(code, reason, now)
    }

    override fun close() {
        loop.scope.launch { close(0, "") }
    }

    internal fun defaultCode(): Long = core.config.defaultStreamErrorCode

    private companion object {
        /**
         * The least bound on a peer that stands still, in probe timeouts: a third probe goes out after seven (1, 2 and 4, RFC
         * 9002 section 6.2.1), and has one more to be answered in.
         */
        const val DRAIN_STALL_PTOS = 8

        val NO_BYTES = ByteArray(0)

        /** The datagram flow's "the connection is gone" from the loop (a zero-length datagram is a new array, never this one). */
        val CLOSED = ByteArray(0)

        /** [datagramLimit] while the peer takes no DATAGRAM frames. */
        const val NO_DATAGRAMS = Int.MIN_VALUE

        /** The paths [refreshPathInfos] compares without rebuilding: the core's limit (`Paths.maxPaths`). */
        const val SHOWN_PATHS = 4
    }
}
