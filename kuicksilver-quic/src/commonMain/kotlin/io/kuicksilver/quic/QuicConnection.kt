// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.CertificateCompression
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow

/** One QUIC connection as the application sees it (docs/guide/quic.md). */
@SubclassOptInRequired(ExperimentalKuicksilverApi::class)
public interface QuicConnection : AutoCloseable {
    /**
     * Opens a bidirectional stream with [priority]; suspends while the peer's stream limit is reached (RFC 9000 section 4.6) and throws
     * the connection's [QuicException.ConnectionLost] once it is gone. The peer learns of the stream with its first data.
     */
    public suspend fun openBidi(priority: StreamPriority = StreamPriority.Default): QuicStream

    /** Opens a unidirectional stream (only its `output` exists), with the same waiting and failure rules as [openBidi]. */
    public suspend fun openUni(priority: StreamPriority = StreamPriority.Default): QuicStream

    /**
     * The next stream the peer opened, in id order. A peer stream counts against the limits we grant (`QuicConfig.maxBidiStreams`,
     * `maxUniStreams`) until it was handed out here and is done: read to its end or its reset surfaced, and our half finished.
     * A client that sent 0-RTT gets a peer stream here only after [earlyDataAccepted] is settled (RFC 9001 section 4.6.2:
     * the server's answer, and with a rejection the reset of every stream we opened, come before anything of the server's
     * 1-RTT packets).
     */
    public suspend fun acceptStream(): QuicStream

    /** A snapshot of the connection's counters, readable from any thread; fields are read without a lock, so they need not all come from one instant. */
    public val stats: ConnectionStats

    /** The certificate chain the peer presented in the handshake; empty when it sent none (a client without client authentication). */
    public val peerCertificates: List<Certificate>

    /**
     * The certificate chain this side presented in the handshake, leaf first (a server's identity snapshot taken for this
     * connection, or the identity its `sniSelector` chose); empty without one. A server checks the requests it serves against it (RFC 9110 section 7.4).
     */
    @ExperimentalKuicksilverApi
    public val localCertificates: List<Certificate> get() = emptyList()

    /**
     * The application protocol both sides agreed on through ALPN (RFC 9001 section 8.1); QUIC requires one, so null only until
     * the handshake settled it: before it completed (on a server that accepted 0-RTT, before that), and for a connection
     * that ended earlier. Any thread may read it.
     */
    public val negotiatedAlpn: String?

    /**
     * The key-exchange group of the handshake, a `KeyExchangeGroups` name such as `X25519MLKEM768` (RFC 9846 section 4.3.7);
     * null until the handshake completed.
     */
    @ExperimentalKuicksilverApi
    public val keyExchangeGroup: String? get() = null

    /**
     * The QUIC version the connection speaks, [VersionProfile.V1] or [VersionProfile.V2] (RFC 9369); null until the handshake
     * settled it. With more than one version in `QuicConfig.versions` it can differ from the one the client's first flight
     * offered: a server that prefers another version both support switches to it (compatible version negotiation, RFC 9368
     * section 2.3), and a Version Negotiation packet makes the client start over in another one (RFC 9000 section 6). Set
     * on the endpoint loop when the handshake completed (a server's 0-RTT connection: when it accepted the early data, the
     * version being chosen by then), before [awaitHandshake] returns and before `ConnectionListener.onHandshakeCompleted`;
     * it never changes afterwards and stays readable after the connection closed. Readable from any thread.
     * Implementations outside this library need not override it: the default is null.
     */
    @ExperimentalKuicksilverApi
    public val version: VersionProfile? get() = null

    /** The connection's paths; the first is the one it was established on (RFC 9000 section 9). */
    public val paths: List<QuicPath>

    /**
     * This connection's diagnostics handle: the [ConnectionInfo] its endpoint's [ConnectionListener] hears, with the paths and
     * the connection IDs on them ([ConnectionInfo.paths]). Null for an implementation outside this library.
     */
    @ExperimentalKuicksilverApi
    public val info: ConnectionInfo? get() = null

    /** Validation results and path changes, ours and the peer's (RFC 9000 section 9). A hot flow without replay: collect it before calling [migrate] or [QuicPath.probe] to see their events. */
    public val pathEvents: Flow<PathEvent>

    /**
     * Client only: a new path to the server through [io] (a second socket), unvalidated. Before the handshake is confirmed it
     * waits for the confirmation (it follows completion within a round trip) and throws the connection's
     * [QuicException.ConnectionLost] if it ends first; [MigrationRefusedException] (an IllegalStateException) when the server
     * advertised `disable_active_migration` or uses zero-length connection IDs (a new path would be linkable to the old one,
     * RFC 9000 section 9.5), IllegalStateException beyond four paths. The socket is closed then, as on any other failure; a
     * cancelled call leaves neither the path nor the socket behind.
     */
    public suspend fun addPath(io: DatagramIo): QuicPath

    /**
     * Client only: [addPath] + [QuicPath.probe] + [QuicPath.switchTo]. A failed validation throws [PathValidationException] (an
     * IllegalStateException, "path validation failed"), leaves the connection where it was and closes [newIo]; its reason is
     * [PathFailureReason.NoSpareConnectionId] when the server gave no spare connection ID in time (right after the handshake the probe
     * waits for one, see [QuicPath.probe]). When the path validated but the switch finds no unused connection ID left for it
     * ([QuicPath.switchTo]), the IllegalStateException of the switch is thrown and the path and [newIo] are closed the same way.
     * A server may refuse moves made in quick succession (RFC 9000 section 9.3, "If the recipient permits the migration"; a
     * Kuicksilver server permits three new client addresses at once while the old path carries traffic, a fourth once it has been
     * quiet for a PTO, then one per second): the validation then times out ([PathFailureReason.ValidationTimeout]), the connection
     * stays where it was, and the move retried succeeds within one to two seconds.
     * A connection that ends meanwhile throws its [QuicException.ConnectionLost]. A call cancelled before the switch (a
     * `withTimeout` shorter than the validation) closes the path and [newIo] too; once the connection switched, the call returns.
     */
    public suspend fun migrate(newIo: DatagramIo): PathEvent.Changed

    /**
     * Queues a datagram (RFC 9221). Under DropOldest / LatestWins it never suspends, and what is buffered for the loop is
     * bounded too (at most twice `quicConfig { datagrams { sendQueue } }`): a burst that outruns the loop loses its oldest
     * datagrams even on an idle network ([ConnectionStats.datagramsDroppedSend] counts them), so send a burst you cannot
     * lose under Reject. Throws [QuicException.DatagramTooLarge] above [maxDatagramSize] and
     * [QuicException.DatagramUnsupported] when either side has datagrams off.
     *
     * Under [DatagramPolicy.Reject] it suspends while `sendQueue` such datagrams wait to leave, and what it queued is never
     * dropped for room, whatever is sent under the other policies. Callers that wait are served in the order they came. The
     * wait ends with an exception when the connection ends (its [QuicException.ConnectionLost]), when the datagram no longer
     * fits ([QuicException.DatagramTooLarge]: the path MTU shrank meanwhile; noticed once the callers before it are through),
     * or when the caller is cancelled. A call that threw has queued nothing: the datagram is not sent. A silent peer ends the
     * wait through the idle timeout only; without one put the call into `withTimeout`.
     */
    public suspend fun sendDatagram(
        data: ByteArray,
        policy: DatagramPolicy = DatagramPolicy.DropOldest,
    )

    /** [sendDatagram] without suspending: the queue is the loop's, this call only hands the copy over and never blocks. Once the connection is gone it answers [DatagramSendResult.Closed] (not [DatagramSendResult.QueueFull]: a caller retrying on that would spin). */
    public fun trySendDatagram(
        data: ByteArray,
        policy: DatagramPolicy = DatagramPolicy.DropOldest,
    ): DatagramSendResult

    /**
     * [sendDatagram] scheduled by RFC 9218 urgency: the datagram does not go ahead of stream data of strictly more urgent
     * streams ([priority]'s urgency is higher than theirs, or they are the HTTP/3 control and QPACK streams), while stream
     * data of the same or a lower urgency waits behind it. Datagrams still leave in the order they were queued. Without a
     * priority (the overloads above) a datagram goes ahead of every stream, except stream data a PTO probe resends (RFC 9002
     * section 6.2.4). Implementations outside this library need not
     * override it: the default ignores [priority].
     */
    @ExperimentalKuicksilverApi
    public suspend fun sendDatagram(
        data: ByteArray,
        policy: DatagramPolicy,
        priority: StreamPriority,
    ): Unit = sendDatagram(data, policy)

    /** [trySendDatagram] scheduled by [priority] as the [sendDatagram] overload with a priority describes. */
    @ExperimentalKuicksilverApi
    public fun trySendDatagram(
        data: ByteArray,
        policy: DatagramPolicy,
        priority: StreamPriority,
    ): DatagramSendResult = trySendDatagram(data, policy)

    /**
     * Received datagrams, the newest `datagrams { receiveQueue }` (128) of them: what nobody collected in time is dropped (counted in `stats.datagramsDropped`
     * beside the UDP datagrams the connection discarded unprocessed).
     * Pull-based over one queue, so two collectors split the datagrams between them. When the connection ends the flow
     * throws its [QuicException.ConnectionLost], a local `close` included ([QuicException.ConnectionLost.ApplicationClosed]).
     */
    public val datagrams: Flow<Datagram>

    /**
     * Largest payload [sendDatagram] accepts right now; 0 while unknown or unsupported, and also when the peer's
     * `max_datagram_frame_size` (2) leaves room for an empty datagram only, which is then accepted ([peerSupportsDatagrams]
     * tells the two apart). Follows the path MTU and the peer's limit (RFC 9221 section 3).
     */
    public val maxDatagramSize: StateFlow<Int>

    /**
     * True once the peer's transport parameters are known and advertise `max_datagram_frame_size` above 0: the peer
     * supports DATAGRAM frames (RFC 9221 section 3), however small its limit. [sendDatagram] answers
     * [DatagramUnsupportedReason.PeerDoesNotSupport] exactly when this is false; with a small limit it answers
     * [DatagramSendResult.TooLarge] for what does not fit. [maxDatagramSize] cannot tell these apart: it is 0 without
     * support, with a limit of 2 (room for an empty datagram only) and with a limit of 1 (room for none: an empty datagram
     * too is `TooLarge(max = 0)`; `peerSupportsDatagrams && maxDatagramSize.value == 0` tells it). False before the handshake has delivered the parameters (or, for 0-RTT, the
     * remembered ones).
     */
    @ExperimentalKuicksilverApi
    public val peerSupportsDatagrams: Boolean

    /**
     * True once both sides advertised the `reset_stream_at` transport parameter (draft-ietf-quic-reliable-stream-reset
     * section 3): ours with `QuicConfig.resetStreamAt` and the peer's. [QuicStream.resetAt] then sends RESET_STREAM_AT;
     * otherwise it is a RESET_STREAM. False before the handshake has delivered the peer's parameters (or, for 0-RTT, the
     * remembered ones). Implementations outside this library need not override it: the default is false.
     */
    @ExperimentalKuicksilverApi
    public val resetStreamAtEnabled: Boolean get() = false

    /**
     * Starts a key update (RFC 9001 section 6); suspends until one is allowed: handshake confirmed, the current phase
     * acknowledged (section 6.1) and, after an earlier update, three PTOs since that acknowledgment (section 6.5).
     */
    public suspend fun keyUpdate()

    /**
     * Sends one PING (RFC 9000 section 19.2) to test the path for liveness (section 10.1.2): the peer acknowledges it on a
     * live path, and on a path that carries nothing any more it leads to probe timeouts (RFC 9002 section 6.2,
     * [ConnectionStats.ptoCount]) where a quiet connection would show none. True when the PING was queued; false before
     * the handshake completed (its own probes test the path then), once the connection is closing or closed, and for
     * implementations outside this library (the default).
     */
    @ExperimentalKuicksilverApi
    public suspend fun ping(): Boolean = false

    /** RFC 5705 exporter over the connection's TLS session; runs on the endpoint loop (the TLS object is not shared across threads). */
    public suspend fun exportKeyingMaterial(
        label: String,
        context: ByteArray?,
        length: Int,
    ): ByteArray

    /** Closes with an application error code; returns once the CONNECTION_CLOSE left. `close()` without arguments (from [AutoCloseable]) does the same with code 0 without waiting. */
    public suspend fun close(
        code: Long = 0,
        reason: String = "",
    )

    /** Completes when the connection is gone, with the reason every stream also sees. */
    public val closed: Deferred<QuicException.ConnectionLost>

    /** The sans-IO core behind this connection; touch it only from the endpoint loop. */
    @ExperimentalKuicksilverApi public val core: ConnectionCore

    /**
     * Whether 0-RTT was accepted (RFC 9001 section 4.6.2): null until known or when none was attempted. Client: what we sent
     * early was rejected (false; every stream opened before the handshake completed then failed with
     * [QuicException.StreamError.EarlyDataRejected]), or accepted (true). Server: this connection's early data was accepted;
     * it may be a replay (RFC 9846 section 8).
     */
    @ExperimentalKuicksilverApi
    public val earlyDataAccepted: Boolean? get() = null

    /**
     * The algorithm the peer's certificate chain came compressed with (RFC 8879, `TlsConfig.Builder.certificateCompression`),
     * null when it came uncompressed or the peer sent none; set once the handshake completed.
     */
    @ExperimentalKuicksilverApi
    public val peerCertificateCompression: CertificateCompression? get() = null

    /**
     * Returns once the handshake completed (RFC 9001 section 4.1.1); throws the connection's [QuicException.ConnectionLost]
     * when it failed. A server connection accepted before completion (0-RTT) is authenticated only from here on: act on
     * input that is not safe to repeat only after this returns. Immediate for a connection from `connect`/`accept` without 0-RTT.
     */
    @ExperimentalKuicksilverApi
    public suspend fun awaitHandshake() {}

    /** True once the handshake completed (see [awaitHandshake]); false for a 0-RTT connection still handshaking. */
    @ExperimentalKuicksilverApi
    public val isHandshakeComplete: Boolean get() = true
}

/** Client: the Encrypted Client Hello outcome of the handshake once it completed ([io.kuicksilver.tls.EchStatus.None] before). */
@io.kuicksilver.annotations.InternalKuicksilverApi
public val QuicConnection.handshakeEchStatus: io.kuicksilver.tls.EchStatus
    get() = (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.handshakeEchStatus ?: io.kuicksilver.tls.EchStatus.None

/**
 * Client: until when the OCSP response the server stapled in the handshake is fresh (epoch seconds), 0 when none was checked
 * or the handshake has not completed; a resumed connection keeps its full handshake's. Coalescing holds another origin to it
 * (`verifyForReuse`).
 */
@io.kuicksilver.annotations.InternalKuicksilverApi
public val QuicConnection.handshakeStapleUntil: Long
    get() = (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.handshakeStapleUntil ?: 0L

/**
 * Server: the server_name of the ClientHello the configuration's `sniSelector` chose this connection's identity and settings
 * for (RFC 6066 section 3; unverified input), null when it carried none, no selector ran, or [this] is not an endpoint's
 * connection. The server engine holds requests on the connection to that name (RFC 9110 section 7.4).
 */
@io.kuicksilver.annotations.InternalKuicksilverApi
public val QuicConnection.sniSelectedFor: String?
    get() = (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.sniSelectedName

/**
 * Suspends until everything this side sent on [this] connection was acknowledged and nothing waits to be sent again (a
 * lost frame's content goes out once more, RFC 9002 section 6), and returns true; returns false when the connection
 * closed or ended first. For a close that should not take the last frames with it: CONNECTION_CLOSE goes out once and the
 * socket may close right after it (RFC 9000 section 10.2), so a RESET_STREAM or STOP_SENDING still in flight then is
 * never repeated and the peer learns of neither until its idle timeout. Not bounded: the caller bounds the wait (a peer
 * that does not acknowledge holds it forever). Stream data blocked on the peer's credit does not hold it; see
 * [sendsUnsettled] for what does. Returns true at once for a connection that is not an endpoint's.
 */
@io.kuicksilver.annotations.InternalKuicksilverApi
public suspend fun QuicConnection.awaitSendsSettled(): Boolean =
    (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.awaitSendsSettled() ?: true

/**
 * [awaitSendsSettled] for as long as the peer takes what it is sent: returns false also once it has acknowledged no stream
 * data for [stall], or for eight probe timeouts when that is longer (three probes and their answers, RFC 9002 section
 * 6.2.1), and after [limit] whatever it acknowledged. For a close that nobody waits for.
 */
@io.kuicksilver.annotations.InternalKuicksilverApi
public suspend fun QuicConnection.awaitSendsSettled(
    stall: kotlin.time.Duration,
    limit: kotlin.time.Duration,
): Boolean = (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.awaitSendsSettled(stall, limit) ?: true

/** Test hook: stretches the second a draining stream waits for the peer's end, so that a late one does not race the clock. */
@io.kuicksilver.annotations.InternalKuicksilverApi
public fun QuicConnection.peerEndWaitForTest(wait: kotlin.time.Duration) {
    (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.peerEndWait = wait
}

/** What [awaitSendsSettled] still waits for on [this] connection, null when nothing (or not an endpoint's connection). */
@io.kuicksilver.annotations.InternalKuicksilverApi
public suspend fun QuicConnection.sendsUnsettled(): String? = (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.sendsUnsettled()

/**
 * Queues every unacknowledged frame of [this] connection again and sends what the congestion window has room for now
 * (RFC 9002 section 7: nothing above the window without a probe timer expiry; the probe timeout and its backoff are left
 * as they are, and with the window full the next probe timeout sends). Before a close whose last frames may have been
 * lost: the next probe timeout can be seconds away after a backoff. No-op once the connection is closing or gone.
 */
@io.kuicksilver.annotations.InternalKuicksilverApi
public suspend fun QuicConnection.probeUnsettled() {
    (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.probeUnsettled()
}

/**
 * A connection closed by this side ([QuicConnection.close]) and still in its closing state sends its CONNECTION_CLOSE once
 * more (RFC 9000 section 10.2.1 lets the closing packet be sent again; the rate is the caller's to limit): true when it
 * went out, false when the connection is not closing (draining after the peer's close, or gone).
 */
@io.kuicksilver.annotations.InternalKuicksilverApi
public suspend fun QuicConnection.repeatClose(): Boolean = (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.repeatClose() ?: false

/**
 * Whether this side's handshake on [this] connection was ever confirmed (RFC 9001 section 4.1.2: HANDSHAKE_DONE on a
 * client), also once it ended; null when not an endpoint's connection. Read after the connection ended (its `closed`
 * completed) it is final.
 */
@io.kuicksilver.annotations.InternalKuicksilverApi
public fun QuicConnection.wasHandshakeConfirmed(): Boolean? =
    (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.wasHandshakeConfirmed

/**
 * [QuicConnection.earlyDataAccepted] of an endpoint's connection, read as a function (an engine's loop that must not call
 * through the interface); null when no 0-RTT was offered, not settled yet, or not an endpoint's connection.
 */
@io.kuicksilver.annotations.InternalKuicksilverApi
public fun QuicConnection.wasEarlyDataAccepted(): Boolean? = (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.earlyAcceptedNow

/** The current probe timeout of [this] connection (RFC 9002 section 6.2.1, without the backoff); null when not an endpoint's. */
@io.kuicksilver.annotations.InternalKuicksilverApi
public suspend fun QuicConnection.currentPto(): kotlin.time.Duration? =
    (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.currentPto()

/**
 * Whether the socket under the active path of [this] connection is gone ([PathEvent.SocketLost], which is reported right
 * after this turns true): nothing leaves or arrives until the connection moves to another socket. Keeps its answer once the
 * connection ended; false when not an endpoint's connection.
 */
@io.kuicksilver.annotations.InternalKuicksilverApi
public fun QuicConnection.activeSocketLost(): Boolean = (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.activeSocketLost ?: false

/**
 * Ends [this] connection at once with [QuicException.ConnectionLost.NoViablePath] when the socket under its active path is
 * gone ([activeSocketLost]) and returns true; false, and nothing changes, when the path has its socket or the connection
 * is over. For an owner that knows of no other socket the connection could move to: nothing else ends it before its idle
 * timeout.
 */
@io.kuicksilver.annotations.InternalKuicksilverApi
public suspend fun QuicConnection.endIfSocketLost(): Boolean =
    (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.endIfSocketLost() ?: false
