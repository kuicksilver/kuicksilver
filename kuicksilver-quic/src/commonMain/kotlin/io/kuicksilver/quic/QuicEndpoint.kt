// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.quic.runtime.EndpointLoop
import io.kuicksilver.quic.runtime.LoopGroup
import io.kuicksilver.quic.runtime.UnownedFailures
import kotlin.time.Duration

/**
 * A bound UDP endpoint hosting QUIC connections: one endpoint loop, or `QuicEndpointConfig.loops` of them on one port (docs/architecture.md, `kuicksilver-quic`).
 *
 * `close()` closes every connection with CONNECTION_CLOSE (code 0) and then the socket. It is asynchronous: it returns at
 * once and the loop finishes the work, so a port reused right after may still be bound for a moment; `connect` and
 * `accept` throw [QuicException.EndpointClosing] from then on. [closeAndJoin] waits for that work.
 *
 * @sample io.kuicksilver.quic.samples.connectAndEcho
 */
@SubclassOptInRequired(ExperimentalKuicksilverApi::class)
public interface QuicEndpoint : AutoCloseable {
    /**
     * Opens a connection; returns once the handshake completed. Failures are [QuicException.ConnectionLost]; cancellation is never
     * wrapped, and a cancelled call closes the connection it started. [QuicException.ConnectionLost.Internal] when 16 draws of a
     * connection ID all hit one the endpoint loop already routes (RFC 9000 section 10.3.2: an ID belongs to one connection; only
     * likely with a short `connectionIdLength` and many connections). A [remote] given as a host name is looked up here with the
     * system resolver, whatever the endpoint's `DatagramIo` (a custom one or a CONNECT-UDP tunnel's included); one that could not
     * be resolved fails at once with [QuicException.ConnectionLost.NoViablePath], its cause a `kotlinx.io.IOException` naming it
     * (the resolver's failure as that one's cause), on every platform. The lookup does not hold the caller's thread: a cancelled
     * call and the endpoint's close end the wait, and `handshakeTimeout` starts once the name is resolved (on the JVM and
     * Android the name is looked up earlier, by the `InetSocketAddress` constructor, on the thread that builds the address). A tunnel's endpoint therefore connects to an IP literal or
     * to the placeholder its `UdpTunnel.remoteAddress` documents (192.0.2.0/24), never to the target's name.
     * The unspecified address (`0.0.0.0`, `::`) fails at once the same way: it is what a server binds, not where a client
     * connects (RFC 1122 section 3.2.1.3, RFC 4291 section 2.5.2); for a server on this host use `127.0.0.1` or `::1`.
     * An IPv6 link-local [remote] (fe80::/10) fails at once the same way on the accelerated socket, whose addresses carry no zone.
     * [QuicException.EndpointClosing] once the endpoint is closing, whatever [remote] is.
     */
    public suspend fun connect(
        remote: InetSocketAddress,
        config: QuicClientConfig,
    ): QuicConnection

    /**
     * As [connect] for a client with `QuicClientConfig.earlyData`: returns as soon as 0-RTT keys exist, so what the application
     * writes before the handshake completes travels in 0-RTT (RFC 9001 section 4.6). Without a usable ticket it returns at
     * handshake completion, and under `EarlyDataState.Required` it then throws [QuicException.ConnectionLost.ZeroRttRejected].
     * Early data can be replayed by an attacker: write early only what is safe to execute twice, and use
     * [QuicConnection.awaitHandshake] before the rest. When the server rejects 0-RTT, every stream opened before the handshake
     * completed is reset (RFC 9001 section 4.6.2: the client "MUST reset the state of all streams") and fails with
     * [QuicException.StreamError.EarlyDataRejected]; nothing of it reached the server, and the application sends again on
     * new streams what it still wants. Datagrams travel in 0-RTT too, within the size the ticket remembers; of a rejected 0-RTT
     * those sent are lost, and those still queued go once the handshake completed if the server's new limit lets them.
     */
    @ExperimentalKuicksilverApi
    public suspend fun connectEarly(
        remote: InetSocketAddress,
        config: QuicClientConfig,
    ): QuicConnection = connect(remote, config)

    /**
     * The next accepted server connection (its handshake is complete, or with `QuicServerConfig.earlyData` its 0-RTT accepted). Throws [QuicException.EndpointClosing] once closed, also while handshaken connections were still queued (they close with the endpoint).
     *
     * @sample io.kuicksilver.quic.samples.acceptAndEcho
     */
    public suspend fun accept(): QuicConnection

    /** The address the endpoint's socket is bound to, with the port the system picked when `bind` asked for port 0. */
    public val localAddress: InetSocketAddress

    /**
     * The address family this endpoint does not serve because its socket cannot set Don't Fragment for it (no DF, no QUIC: RFC
     * 9000 section 14); null when it has DF for every family it can reach (an endpoint without DF at all does not exist:
     * `bind` throws [QuicException.DontFragmentUnavailable]): a dual-stack portable socket whose IPv4 or IPv6 half has no DF, or an
     * AF_INET socket (IPv6). Its client Initials are dropped, its sends refused ([QuicException.DontFragmentUnavailable]).
     */
    @ExperimentalKuicksilverApi
    public val noDontFragmentFamily: IpFamily? get() = null

    /** [close] and then waits until every connection is closed and the socket released: a port can be rebound right after. */
    public suspend fun closeAndJoin()

    /**
     * The endpoint's counters summed over all its loops (docs/guide/quic.md, "Observability"): admission outcomes,
     * handshakes, 0-RTT, datagrams and their drops, internal failures. A cheap snapshot that any thread may take. Stable,
     * so that the stable counters (`initialsDropped` to `connectionsCreated`) can be read without an opt-in; the other
     * counters are experimental properties of [EndpointStats].
     */
    public val stats: EndpointStats

    /**
     * Graceful shutdown (docs/guide/quic.md, "Graceful shutdown"): stops taking new connections, lets the existing ones
     * finish within [grace], then closes what is left and the endpoint itself; returns once the socket is released, like
     * [closeAndJoin].
     *
     * From the call on, a new client's Initial is refused at once with a stateless CONNECTION_CLOSE carrying
     * CONNECTION_REFUSED (under the stateless rate limits), as when the accept queue is full, and `connect` throws
     * [QuicException.EndpointClosing]. Handshakes already in flight go on, and `accept()` still hands out the connections
     * that complete. Nothing is sent to the existing connections: an application protocol tells its peers to go away on
     * its own (HTTP/3 sends GOAWAY, which the Kuicksilver Ktor server does when it stops). Once every connection has
     * closed, or at the deadline, the remaining ones are closed with an application CONNECTION_CLOSE carrying [code] and
     * [reason]. A second call, or [close] meanwhile, ends the grace period at once.
     */
    @ExperimentalKuicksilverApi
    public suspend fun shutdown(
        grace: Duration,
        code: Long = 0,
        reason: String = "shutdown",
    ) {
        closeAndJoin()
    }

    /**
     * Switches the server's connection IDs to another QUIC-LB configuration (draft-ietf-quic-load-balancers-21 section 3.1,
     * experimental; docs/guide/quic.md, "Behind a load balancer"); the endpoint must have been built with
     * `QuicEndpointConfig.loadBalancer`. New IDs use [config] from the return on; every live server connection gets one
     * NEW_CONNECTION_ID of it that retires its earlier IDs, which keep routing (and may be answered with a Stateless Reset)
     * until the next change. With null the endpoint issues unroutable IDs (codepoint 0b111, section 3.2): new connections
     * get one ID and `disable_active_migration`, live ones keep theirs. Deliver the configuration to the load balancers
     * first (section 3.1). The configuration is built on `Dispatchers.IO` (a nonce reservation's first store may fsync) and
     * switched to on the endpoint's loops, one update at a time; once switched, cancelling the caller does not undo it.
     * The call waits for the configuration's nonce reservation (its first `advance`) and for the loop it switches on, and
     * cannot be cancelled while it does: a `QuicLbNonceReservation` that hangs, or a wedged loop, holds it and every later
     * update. In a group the switch happens on loop 0, and the other loops move their connections after the call returns
     * (in the background, without the caller waiting on any of them); a loop that does not do so within 5 s is logged at
     * `Warn` and moves them once it runs again.
     *
     * IllegalArgumentException for a configuration of another connection ID length, a plaintext one while a
     * `preferredAddress` is offered, or one that uses a server ID in clear that an encrypted configuration used, or the
     * other way round (section 9.7); IllegalStateException for an endpoint without `loadBalancer`; the default
     * implementation throws UnsupportedOperationException.
     */
    @ExperimentalKuicksilverApi
    public suspend fun updateLoadBalancer(config: QuicLbConfig?): Unit =
        throw UnsupportedOperationException("this QuicEndpoint has no QUIC-LB configuration")

    /** Holds [bind], the way to create an endpoint. */
    public companion object {
        /**
         * Binds [local] (port 0 picks a free port) and starts the endpoint loop. Throws
         * [QuicException.DontFragmentUnavailable] when the socket cannot set Don't Fragment on any of its traffic (RFC
         * 9000 section 14), and `UnsupportedOperationException` for a server on Kotlin/Native without the accelerated
         * `ksl` socket (and no [QuicEndpointConfig.Builder.Runtime.io]): the portable socket there serves clients only, and is not
         * tried. A [local] given as a host name is looked up off the caller's thread; one that does not resolve is a
         * `kotlinx.io.IOException`.
         */
        public suspend fun bind(
            local: InetSocketAddress,
            config: QuicEndpointConfig = QuicEndpointConfig.Default,
        ): QuicEndpoint =
            if (config.loops >
                1
            ) {
                LoopGroup.bind(local, config)
            } else {
                EndpointLoop.bind(local, config)
            }
    }
}

/**
 * [QuicEndpoint.close] with the application [code] and [reason] of the CONNECTION_CLOSE every live connection gets: an
 * application protocol closes with its own "no error" code (HTTP/3: H3_NO_ERROR, RFC 9114 section 5.2), where `close()`
 * sends 0. Asynchronous like `close()`.
 */
@InternalKuicksilverApi
public fun QuicEndpoint.closeWith(
    code: Long,
    reason: String,
) {
    when (this) {
        is EndpointLoop -> closeWith(code, reason)
        is LoopGroup -> closeWith(code, reason)
        else -> close()
    }
}

/**
 * Throws what [QuicEndpoint.updateLoadBalancer] would throw for [config], changing nothing (the Ktor engine checks every
 * listener before it changes any); UnsupportedOperationException for an endpoint of another implementation.
 */
@InternalKuicksilverApi
@ExperimentalKuicksilverApi
public suspend fun QuicEndpoint.checkLoadBalancer(config: QuicLbConfig?) {
    when (this) {
        is EndpointLoop -> if (group != null) group.checkLoadBalancer(config) else runOnLoop { core.checkLoadBalancerUpdate(config) }
        is LoopGroup -> checkLoadBalancer(config)
        else -> throw UnsupportedOperationException("this QuicEndpoint has no QUIC-LB configuration")
    }
}

/**
 * Suspends until [this] stream is over at the transport level: everything we sent acknowledged (or our reset), everything the
 * peer sent consumed, or the connection ended. HTTP/3's graceful close waits for it, so a response handed to QUIC is not
 * cut by the CONNECTION_CLOSE while it is still on its way (RFC 9114 section 5.2). Returns at once for streams of other
 * implementations.
 */
@InternalKuicksilverApi
public suspend fun QuicStream.awaitFinished() {
    when (this) {
        is io.kuicksilver.quic.runtime.StreamRuntime -> {
            done.await()
        }

        is StreamTransportHooks -> {
            awaitFinishedHook()
        }

        else -> {}
    }
}

/**
 * Puts [this] stream into scheduling group [group] (a WebTransport session: its CONNECT stream's id). The groups of one
 * urgency take turns frame by frame, so one session's streams cannot hold another's data back on the wire, while RFC 9218's
 * order (by id, or in turn for incremental streams) holds within each group (draft-ietf-webtrans-http3-16 sections 3.4 and
 * 8, unchanged in -17 per the project's notes). Between groups this deviates on purpose from RFC 9218 section 10's
 * stream-id order for non-incremental streams (docs/spec/rfc/9218.md). A tunnel never joins a group. Takes effect asynchronously, like [QuicStream.priority]; ignored for streams of other implementations.
 */
@InternalKuicksilverApi
public fun QuicStream.setSchedulingGroup(group: Long) {
    (this as? io.kuicksilver.quic.runtime.StreamRuntime)?.setSchedulingGroup(group)
}

/**
 * [QuicConnection.trySendDatagram] of a datagram of flow [group] (an HTTP request stream's id, so a WebTransport session):
 * the flows of one urgency take turns in the send queue, one datagram each, and when the queue is full a datagram evicts
 * its own flow's oldest first, so one flow's burst does not push another's datagrams out (draft-ietf-webtrans-http3-16
 * sections 3.4 and 8, unchanged in -17 per the project's notes). [group] is the id of a stream of this connection, and its
 * datagrams leave only while that stream's send side is open (RFC 9297 section 2.1): what waits when its reset is queued or
 * its FIN went out is dropped, and counted. For connections of other implementations: the plain call.
 */
@InternalKuicksilverApi
@ExperimentalKuicksilverApi
public fun QuicConnection.trySendDatagram(
    data: ByteArray,
    policy: DatagramPolicy,
    priority: StreamPriority,
    group: Long,
): DatagramSendResult =
    (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.trySendGrouped(data, policy, priority, group)
        ?: trySendDatagram(data, policy, priority)

/** Flow [group] starts (its HTTP request stream opened): its datagrams get an admission of their own in the send queue. */
@InternalKuicksilverApi
public fun QuicConnection.startDatagramGroup(group: Long) {
    (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.startDatagramGroup(group)
}

/**
 * Flow [group] ended (its HTTP exchange is over): the send queue drops what it still has of it and its state. The end of the
 * stream's send side does the same by itself.
 */
@InternalKuicksilverApi
public fun QuicConnection.endDatagramGroup(group: Long) {
    (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.endDatagramGroup(group)
}

/**
 * Suspends until no datagram of flow [group] waits on this side any more: each left, was dropped, or the connection ended.
 * After [bound] those that still wait are dropped, and counted: more urgent streams may keep them here for ever.
 */
@InternalKuicksilverApi
public suspend fun QuicConnection.awaitDatagramsLeft(
    group: Long,
    bound: Duration,
) {
    (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.awaitDatagramsLeft(group, bound)
}

/** Flow [group]'s senders that wait for room ask their `admissible` again now: what it answers has changed. Any thread. */
@InternalKuicksilverApi
public fun QuicConnection.wakeDatagramSenders(group: Long) {
    (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.wakeDatagramSenders(group)
}

/** `datagrams { receiveQueue }` of [this] connection, which the layer above queues its own by; the default for other implementations. */
@InternalKuicksilverApi
public val QuicConnection.datagramReceiveQueue: Int
    get() = (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.datagramReceiveQueue ?: QuicConfig.Default.datagramReceiveQueue

/** The layer above dropped [n] datagrams it took from [QuicConnection.datagrams]: [ConnectionStats.datagramsDropped] counts them. Any thread. */
@InternalKuicksilverApi
public fun QuicConnection.countDatagramsDropped(n: Int) {
    (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.countDatagramsDropped(n)
}

/** The datagrams [this] connection accepted and has neither sent nor dropped, from any thread; 0 for other implementations (tests). */
@InternalKuicksilverApi
public val QuicConnection.queuedDatagrams: Int
    get() = (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.datagramsQueuedForTest ?: 0

/**
 * [QuicConnection.sendDatagram] of a datagram of flow [group]; see the [trySendDatagram] with a group. While it waits for
 * room under [DatagramPolicy.Reject], [admissible] is asked before each look at the room, also when the flow ends: it throws
 * once the flow takes no more datagrams, and nothing is sent then.
 */
@InternalKuicksilverApi
@ExperimentalKuicksilverApi
public suspend fun QuicConnection.sendDatagram(
    data: ByteArray,
    policy: DatagramPolicy,
    priority: StreamPriority,
    group: Long,
    admissible: () -> Unit,
) {
    val rt = this as? io.kuicksilver.quic.runtime.ConnectionRuntime
    if (rt != null) rt.sendGrouped(data, policy, priority, group, admissible) else sendDatagram(data, policy, priority)
}

/**
 * Marks [this] stream as carrying a tunnel (an HTTP CONNECT): the transport sends at least a small share of its data even
 * while more urgent streams have data (RFC 9218 section 10.1: "servers SHOULD allocate some amount of bandwidths to
 * streams acting as tunnels"). Takes effect asynchronously, like [QuicStream.priority]; ignored for streams of other
 * implementations.
 */
@InternalKuicksilverApi
public fun QuicStream.markTunnel() {
    (this as? io.kuicksilver.quic.runtime.StreamRuntime)?.markTunnel()
}

/**
 * The sent-packet records each packet number space (Initial, Handshake, Application) of [this] connection keeps for reuse,
 * -1 for a space with packets in flight or records still to give back once idle (RFC 9002 section 6.2.1 sets the period's
 * PTO): the memory benchmark waits until none is -1 before it measures, and prints the counts. Read on the connection's
 * loop, so a poll sees the core between two of its steps; for connections of other implementations, the core read as is.
 */
@InternalKuicksilverApi
@ExperimentalKuicksilverApi
public suspend fun QuicConnection.idleSentRecords(): IntArray {
    val runtime = this as? io.kuicksilver.quic.runtime.ConnectionRuntime ?: return core.idleSentRecords()
    return kotlinx.coroutines.withContext(runtime.loopDispatcher) { core.idleSentRecords() }
}

/**
 * From now on a bidirectional stream the peer opens on [this] connection keeps counting toward the limit we grant it
 * (MAX_STREAMS, RFC 9000 section 4.6) after both its halves are done, until [releaseStreamCredit] is called for it; the
 * peer's streams still counted now are held too. An HTTP/3 server releases a request stream when the request's handler
 * ended, so a client that resets its requests at once cannot run more handlers than it may open streams (Rapid Reset,
 * CVE-2023-44487). Every held stream must be released once. Takes effect asynchronously, before any release made after
 * it; ignored for connections of other implementations.
 */
@InternalKuicksilverApi
public fun QuicConnection.holdPeerStreamCredit() {
    (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.holdPeerBidiCredit()
        ?: (this as? ConnectionTransportHooks)?.holdPeerStreamCreditHook()
}

/**
 * The application is done with peer stream [this] (see [holdPeerStreamCredit]): once the stream is done in both
 * directions, now or later, its credit returns to the peer. Idempotent; ignored for streams that are not held and for
 * streams of other implementations.
 */
@InternalKuicksilverApi
public fun QuicStream.releaseStreamCredit() {
    (this as? io.kuicksilver.quic.runtime.StreamRuntime)?.releaseCredit() ?: (this as? StreamTransportHooks)?.releaseStreamCreditHook()
}

/**
 * Suspends until the peer sends STOP_SENDING for [this] stream (RFC 9000 section 19.5) and returns its error code; it does
 * not wait for a write to meet the stop. Returns null once both halves of the stream are done without one, and throws the
 * connection's [QuicException.ConnectionLost] when the connection ended first, or [QuicException.StreamError.EarlyDataRejected]
 * when a rejected 0-RTT dropped the stream (RFC 9001 section 4.6.2). Never returns for streams of other implementations. HTTP/3 watches its critical streams with it (RFC 9114
 * section 6.2.1: closed "at any point").
 */
@InternalKuicksilverApi
public suspend fun QuicStream.awaitSendStopped(): Long? {
    // not `?: awaitCancellation()` after the call: its null (the stream ended without a stop) is an answer
    val s = this as? io.kuicksilver.quic.runtime.StreamRuntime ?: kotlinx.coroutines.awaitCancellation()
    return s.awaitSendStopped()
}

/**
 * Client: what the application kept with the session ticket this connection resumed for 0-RTT
 * ([rememberWithTickets] on the connection that received it), or null: no 0-RTT attempted, no ticket, nothing kept, or
 * a connection of another implementation. HTTP/3 keeps the server's SETTINGS there (RFC 9114 section 7.2.4.2).
 */
@InternalKuicksilverApi
public val QuicConnection.rememberedApplicationData: ByteArray?
    get() = (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.core?.rememberedApplication

/**
 * Client: keeps [data] with every session ticket this connection received or receives (its latest few), for a later
 * 0-RTT connection to read as [rememberedApplicationData]. Ignored for connections of other implementations.
 */
@InternalKuicksilverApi
public suspend fun QuicConnection.rememberWithTickets(data: ByteArray) {
    val c = this as? io.kuicksilver.quic.runtime.ConnectionRuntime ?: return
    kotlinx.coroutines.withContext(c.loopDispatcher) { c.core.setApplicationRemembered(data.copyOf()) }
}

/**
 * How far beyond what its reader consumed so far [QuicStream.input] may take bytes from the transport (at least 1;
 * Long.MAX_VALUE, the default, for no limit beyond the input's 64 KiB buffer). Setting it fixes a stream offset: later
 * reads never take bytes past it unless they ask for them. Bytes taken leave the stream's flow-control window; a reader
 * that must leave data in the window until it can use it (RFC 9204 section 2.2.1: a blocked QPACK field section) sets it
 * to the end of what it is about to read. Set it from the reader, between its reads. Ignored for streams of other
 * implementations.
 */
@InternalKuicksilverApi
public var QuicStream.readAhead: Long
    get() = (this as? io.kuicksilver.quic.runtime.StreamRuntime)?.readAhead ?: Long.MAX_VALUE
    set(v) {
        require(v >= 1) { "readAhead must be at least 1, got $v" }
        (this as? io.kuicksilver.quic.runtime.StreamRuntime)?.readAhead = v
    }

/**
 * Completes with the cause once the peer aborted its half of this stream: its RESET_STREAM or RESET_STREAM_AT, or a
 * rejected 0-RTT that dropped the stream. A FIN never completes it, nor does the connection's end (watch
 * [QuicConnection.closed] for that). Null for streams of other implementations and for our own unidirectional streams.
 */
@InternalKuicksilverApi
public val QuicStream.receiveAborted: kotlinx.coroutines.Deferred<Throwable>?
    get() = (this as? io.kuicksilver.quic.runtime.StreamRuntime)?.takeIf { it.receives }?.receiveAborted

/** Test hook: the bytes [QuicStream.input] took from the transport so far (the stream offset its buffer ends at); 0 for other implementations. */
@InternalKuicksilverApi
public val QuicStream.inputTakenForTest: Long
    get() = (this as? io.kuicksilver.quic.runtime.StreamRuntime)?.inputTakenForTest ?: 0

/**
 * Bytes [this] stream could still send now without waiting for the peer's MAX_STREAM_DATA or MAX_DATA (RFC 9000 section
 * 4.1): its own and the connection's credit, less what it already holds unsent (bytes still buffered in
 * [QuicStream.output] are not counted). HTTP/3 sizes its QPACK encoder instructions by it (RFC 9204 section 2.1.3).
 * [Long.MAX_VALUE] for streams of other implementations.
 */
@InternalKuicksilverApi
public suspend fun QuicStream.sendCredit(): Long = (this as? io.kuicksilver.quic.runtime.StreamRuntime)?.sendCredit() ?: Long.MAX_VALUE

/**
 * When the data written to [this] stream last moved, on the clock of [sinceSendMoved]: the peer acknowledged some of it, or
 * acknowledged other data of the connection while this stream's waited for its turn (RFC 9218 section 10: streams of one
 * urgency go in stream order), for room in the send buffer, or for the connection's credit in use by other streams; or the
 * peer raised the spent credit a write waited for (MAX_STREAM_DATA, MAX_DATA). The wait of a stream the peer gives no
 * credit, or on a connection whose peer acknowledges nothing, does not count. A mark
 * at 0 before any did, once the stream is gone, and for streams of other implementations.
 */
@InternalKuicksilverApi
public suspend fun QuicStream.sendMovedAt(): TimeMark = (this as? io.kuicksilver.quic.runtime.StreamRuntime)?.sendMovedAt() ?: TimeMark(0)

/** The time from [mark], a [sendMovedAt] of [this] stream, to now. */
@InternalKuicksilverApi
public fun QuicStream.sinceSendMoved(mark: TimeMark): kotlin.time.Duration =
    (this as? io.kuicksilver.quic.runtime.StreamRuntime)?.let { it.loop.now() - mark } ?: kotlin.time.Duration.INFINITE

/**
 * [e] came out of the application's own code, called by a protocol on [this] connection where no caller takes it (a completion
 * handler attached to a Deferred, the cancel of a request body): counted in
 * [EndpointStats.uncaughtFailures] and logged by the endpoint as the application's failure. Any thread; never throws. A
 * connection of another implementation has no endpoint that counts: its failures are logged to [KuicksilverLogger.Default].
 */
@InternalKuicksilverApi
public fun QuicConnection.reportHandlerFailure(e: Throwable) {
    (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.reportHandlerFailure(e) ?: UnownedFailures.shared.handlerFailed(e)
}

/**
 * The close of [socket], one a protocol on [this] connection opened, threw [e]: a warning in the endpoint's log, as for a
 * socket of its own, at most one line a minute; for null and connections of other implementations in
 * [KuicksilverLogger.Default]. Any thread; never throws.
 */
@InternalKuicksilverApi
public fun QuicConnection?.reportFailedClose(
    socket: DatagramIo,
    e: Throwable,
) {
    (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.reportFailedClose(socket, e) ?: UnownedFailures.shared.closeFailed(socket, e)
}

/**
 * The last resort of a protocol's own coroutines on [this] connection: a failure no caller takes is counted in
 * [EndpointStats.uncaughtFailures] and logged by the endpoint, as one of its own coroutines. One object for every connection of
 * an endpoint's loop. For connections of other implementations it logs the failure to [KuicksilverLogger.Default].
 */
@InternalKuicksilverApi
public val QuicConnection.lastResort: kotlinx.coroutines.CoroutineExceptionHandler
    get() = (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.lastResort ?: UnownedFailures.shared.lastResort

/**
 * The dispatcher and the clock a test gave [this] connection's endpoint ([io.kuicksilver.tls.RuntimeSeams]), for a protocol on
 * it: its coroutines and timers then follow the same time. Null in production, and for an object of a test's own that wraps a
 * connection: a session on such a wrapper runs on real threads and real time, also in a test that has a time of its own.
 */
@InternalKuicksilverApi
public val QuicConnection.seams: io.kuicksilver.tls.RuntimeSeams?
    get() = (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.seams

/**
 * Waits until a write to [this] stream takes at least one byte without waiting ([sendCredit] above 0) and returns that
 * room: the peer's credit for the stream and the connection (RFC 9000 section 4.1) and the send buffer's room. 0 once the
 * stream takes no more writes (reset, stopped, or its connection ended): the next write fails with the reason. While it
 * waits the stream counts as blocked by flow control (STREAM_DATA_BLOCKED / DATA_BLOCKED go out). [Long.MAX_VALUE] for
 * streams of other implementations.
 */
@InternalKuicksilverApi
public suspend fun QuicStream.awaitSendCredit(): Long =
    (this as? io.kuicksilver.quic.runtime.StreamRuntime)?.awaitSendCredit() ?: Long.MAX_VALUE

/**
 * Bounds how long a write to [this] stream waits for the peer: once the write takes no more bytes and the stream has not
 * moved for [timeout] ([sendMovedAt]), both directions are abandoned with application error [code], as
 * [io.kuicksilver.quic.runtime.stopSendingAndReset] does, and the write fails with an IOException. A stream moves when the peer
 * acknowledges its data or raises the credit it waits for, and, while it waits for its turn behind other streams (RFC 9218
 * section 10), for the send buffer or for the connection's credit they use, when the peer acknowledges theirs. A stream with
 * nothing to write is never timed. A null [timeout], the default, waits as long as the connection lives. Counts for waits that begin after the
 * call; ignored for streams of other implementations.
 */
@InternalKuicksilverApi
public fun QuicStream.boundSendStall(
    timeout: kotlin.time.Duration?,
    code: Long,
) {
    require(timeout == null || timeout.isPositive()) { "timeout must be positive, or null, got $timeout" }
    (this as? io.kuicksilver.quic.runtime.StreamRuntime)?.sendStall =
        timeout?.let {
            io.kuicksilver.quic.runtime.StreamRuntime
                .SendStall(it, code)
        }
}

/**
 * True once the peer's FIN and every byte before it have arrived on [this] stream (RFC 9000 section 3.2, the receiving
 * part's "Data Recvd" state, or "Data Read" once the application read them): reading [QuicStream.input] needs nothing more
 * from the network, so it ends whole even after the connection is lost. It turns true once the endpoint's loop processed
 * the packet that completed the stream and is final when [QuicConnection.closed] completes. False for a stream without a
 * receiving part, one the peer reset before its FIN, and streams of other implementations.
 */
@InternalKuicksilverApi
public val QuicStream.receivedAll: Boolean
    get() = (this as? io.kuicksilver.quic.runtime.StreamRuntime)?.receivedAll ?: (this as? StreamTransportHooks)?.receivedAllHook ?: false

/**
 * Test hook: suspends until [receivedAll] is true for [this] stream, without polling. Fails for a stream of another
 * implementation, whose [receivedAll] never turns true: a test never passes on a stream it cannot watch.
 */
@InternalKuicksilverApi
public suspend fun QuicStream.awaitReceivedAllForTest() {
    val s = this as? io.kuicksilver.quic.runtime.StreamRuntime ?: error("not a runtime stream: ${this::class}")
    s.awaitReceivedAll()
}

/**
 * Test hook: the device of [this] connection's endpoint sleeps for [time]: the clock that counts sleep goes on by as
 * much, and nothing else does, no wait of the endpoint ends. It falls asleep once neither end, [peer] being the other one, has anything under
 * way on the connection, so no packet of before the sleep arrives after it. Fails for connections of another implementation.
 */
@InternalKuicksilverApi
public suspend fun QuicConnection.sleepForTest(
    time: kotlin.time.Duration,
    peer: QuicConnection,
) {
    val ends =
        listOf(this, peer).map { it as? io.kuicksilver.quic.runtime.ConnectionRuntime ?: error("not a runtime connection: ${it::class}") }
    // twice in turn: an end found with nothing in flight and nothing owed, before and after the other one was, sends no more
    while (!(ends + ends).all { it.quietForTest() }) kotlinx.coroutines.yield()
    ends[0].sleepForTest(time)
}

/**
 * Suspends until [receivedAll] is true for [this] stream (RFC 9000 section 3.2, "Data Recvd"), without polling. A stream
 * that never gets there (the peer reset it, the connection ended first) never returns: the caller bounds or cancels the
 * wait. On a stream of another implementation it returns once [StreamTransportHooks.receivedAllHook] is true when called,
 * and otherwise never.
 */
@InternalKuicksilverApi
public suspend fun QuicStream.awaitReceivedAll() {
    val s = this as? io.kuicksilver.quic.runtime.StreamRuntime
    if (s != null) return s.awaitReceivedAll()
    if (receivedAll) return
    kotlinx.coroutines.awaitCancellation()
}

/**
 * For [QuicConnection] implementations outside this module, such as the in-memory transport of the HTTP/3 fuzzer: the
 * transport operations HTTP/3 asks for through [holdPeerStreamCredit] and the stream limits of
 * `io.kuicksilver.quic.runtime.QuicStreamLimits`. A connection that does not implement it gets the defaults (nothing held, limits unknown).
 */
@InternalKuicksilverApi
public interface ConnectionTransportHooks {
    /** See [holdPeerStreamCredit]. */
    public fun holdPeerStreamCreditHook()

    /** How many bidirectional streams the peer may open in total (our last MAX_STREAMS). */
    public val peerBidiStreamsGrantedHook: Long?

    /** How many bidirectional streams we may open in total (the peer's last MAX_STREAMS). */
    public val localBidiStreamsAllowedHook: Long?
}

/** The stream side of [ConnectionTransportHooks]: [releaseStreamCredit], [awaitFinished] and [receivedAll]. */
@InternalKuicksilverApi
public interface StreamTransportHooks {
    /** See [releaseStreamCredit]. */
    public fun releaseStreamCreditHook()

    /** See [awaitFinished]. */
    public suspend fun awaitFinishedHook()

    /** See [receivedAll]. */
    public val receivedAllHook: Boolean
}
