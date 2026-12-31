// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, kotlin.concurrent.atomics.ExperimentalAtomicApi::class)

package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.quic.core.AmplificationLimit
import io.kuicksilver.quic.core.CidRegistrar
import io.kuicksilver.quic.core.ConnectionHandshakeSink
import io.kuicksilver.quic.core.ConnectionIdManager
import io.kuicksilver.quic.core.ConnectionLossListener
import io.kuicksilver.quic.core.CryptoStreams
import io.kuicksilver.quic.core.DatagramQueue
import io.kuicksilver.quic.core.DatagramWriter
import io.kuicksilver.quic.core.GlitchBucket
import io.kuicksilver.quic.core.HandshakeDriver
import io.kuicksilver.quic.core.KeyPhase
import io.kuicksilver.quic.core.NoopRegistrar
import io.kuicksilver.quic.core.PacketBuilder
import io.kuicksilver.quic.core.PacketReceiver
import io.kuicksilver.quic.core.Path
import io.kuicksilver.quic.core.PathGate
import io.kuicksilver.quic.core.Paths
import io.kuicksilver.quic.core.Timers
import io.kuicksilver.quic.core.TlsFacts
import io.kuicksilver.quic.core.abandonPreferredProbe
import io.kuicksilver.quic.core.afterInput
import io.kuicksilver.quic.core.amplificationLeavesNoProbe
import io.kuicksilver.quic.core.armBlockedRepeat
import io.kuicksilver.quic.core.buildLocalTp
import io.kuicksilver.quic.core.checkTlsInput
import io.kuicksilver.quic.core.configuredStartSize
import io.kuicksilver.quic.core.dcidFor
import io.kuicksilver.quic.core.discardSpace
import io.kuicksilver.quic.core.drainStreamEvents
import io.kuicksilver.quic.core.driveTls
import io.kuicksilver.quic.core.dropHandshakeCandidate
import io.kuicksilver.quic.core.earliestDeadline
import io.kuicksilver.quic.core.ecnCeReceived
import io.kuicksilver.quic.core.enableServerEarlyData
import io.kuicksilver.quic.core.enterClosing
import io.kuicksilver.quic.core.fail
import io.kuicksilver.quic.core.failAt
import io.kuicksilver.quic.core.failInternal
import io.kuicksilver.quic.core.finishPathResponses
import io.kuicksilver.quic.core.glitch
import io.kuicksilver.quic.core.idleDeadline
import io.kuicksilver.quic.core.installInitialKeys
import io.kuicksilver.quic.core.largestDatagramPayload
import io.kuicksilver.quic.core.localTpForTls
import io.kuicksilver.quic.core.markClosed
import io.kuicksilver.quic.core.memoryCeiling
import io.kuicksilver.quic.core.newPmtud
import io.kuicksilver.quic.core.noteUnservedAcks
import io.kuicksilver.quic.core.probePreferredFrom
import io.kuicksilver.quic.core.pto
import io.kuicksilver.quic.core.refreshLocalTp
import io.kuicksilver.quic.core.releaseCryptoIfDraining
import io.kuicksilver.quic.core.releaseNative
import io.kuicksilver.quic.core.releasePathCid
import io.kuicksilver.quic.core.revertHandshakeMove
import io.kuicksilver.quic.core.runDueTimers
import io.kuicksilver.quic.core.runsPmtud
import io.kuicksilver.quic.core.serverWithKeys
import io.kuicksilver.quic.core.setMtu
import io.kuicksilver.quic.core.settleRetired
import io.kuicksilver.quic.core.startValidation
import io.kuicksilver.quic.core.switchPath
import io.kuicksilver.quic.core.validationTimeout
import io.kuicksilver.quic.flow.RecvFlowController
import io.kuicksilver.quic.flow.SendFlowController
import io.kuicksilver.quic.flow.StreamLimits
import io.kuicksilver.quic.qlog.QlogWriter
import io.kuicksilver.quic.recovery.LossDetection
import io.kuicksilver.quic.recovery.Pacer
import io.kuicksilver.quic.recovery.RttEstimator
import io.kuicksilver.quic.recovery.SentPacket
import io.kuicksilver.quic.recovery.SpaceId
import io.kuicksilver.quic.runtime.KslRandom
import io.kuicksilver.quic.stream.StreamManager
import io.kuicksilver.quic.wire.ConnectionId
import io.kuicksilver.quic.wire.QuicWireException
import io.kuicksilver.quic.wire.TransportParameters
import io.kuicksilver.quic.wire.TransportParametersCodec
import io.kuicksilver.quic.wire.VarInt
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.CertificateCompression
import io.kuicksilver.tls.PacketProtector
import io.kuicksilver.tls.QuicCrypto
import io.kuicksilver.tls.ResetKey
import io.kuicksilver.tls.TlsConfig
import io.kuicksilver.tls.TlsException
import io.kuicksilver.tls.TlsRole
import io.kuicksilver.tls.VerifyResult
import io.kuicksilver.tls.refusalAlert
import io.kuicksilver.tls.sniSelectedFor
import kotlin.random.Random

/**
 * The sans-IO state machine of one QUIC connection (ADR-0004): datagrams in through [handleDatagram],
 * datagrams out through [poll], time through [nextTimeout]/[onTimeout], everything else through [nextEvent].
 * Never touches a socket, a clock or a coroutine.
 *
 * One thread at a time: no call here is thread-safe, and none may come from inside a callback of the connection (its
 * [CongestionController], qlog sink, key log or [DatagramSender]). Work that takes long (`verifyPeer`, `selectSni`, `commitTrust` of an
 * event's session) runs elsewhere and hands its result back to the thread of the loop.
 *
 * An exception a callback throws leaves through the call that ran it, and the connection may then have done half of that call:
 * [close] and [poll] it once, or [release] it, and go on with nothing else.
 *
 * This class owns the state and the public API; the internal transitions are extension functions in `core/`:
 * `ConnectionCore.handshake.kt`, `ConnectionCore.paths.kt`, `ConnectionCore.close.kt` and `ConnectionCore.timers.kt`.
 */
@ExperimentalKuicksilverApi
public class ConnectionCore internal constructor(
    /** Whether this core is the client or the server side of the connection. */
    public val role: TlsRole,
    internal val config: QuicConfig,
    internal val tlsConfig: TlsConfig,
    internal val crypto: QuicCrypto,
    remote: InetSocketAddress,
    internal val random: Random,
    now: TimeMark,
    internal val odcid: ConnectionId,
    internal var localCid: ConnectionId,
    internal var remoteCid: ConnectionId,
    startVersion: VersionProfile,
    resetKey: ResetKey?,
    /** Client: whether to resume and send 0-RTT (ADR-0015). */
    internal val earlyMode: io.kuicksilver.tls.EarlyDataState,
    /** Server: the 0-RTT setup, or null when this server does not accept early data. */
    internal val serverEarly: io.kuicksilver.quic.core.ServerEarlyData?,
    // no default arguments: they would add a public synthetic constructor exposing these internal types to the ABI dumps
) {
    /** Where the connection is in its life (RFC 9000 section 10); [ConnectionState.Closed] once its TLS session and keys are freed. */
    public var state: ConnectionState = ConnectionState.Handshaking
        internal set(v) {
            val old = field
            field = v
            // qlog connectivity:connection_state_updated (quic-events-04 section 4.6) for every change. The first state is not
            // logged: a server connection is created for an Initial before it is known to decrypt, and a forged one opens no trace
            if (old != v) qlog?.connectionStateUpdated(old, v, now)
        }

    /** The QUIC version in use; may change once during a compatible upgrade (RFC 9368). */
    public var version: VersionProfile = startVersion
        internal set
    internal val originalVersion: VersionProfile = startVersion

    /**
     * Client: the version of this attempt's first flight (the original version, or the one a Version Negotiation restart chose),
     * and whether the negotiated version is known (RFC 9369 section 4.1: the first authenticated server packet of another
     * version, or a CRYPTO frame from the server in this one); from then on server Initials of any other version are dropped.
     */
    internal var flightVersion: VersionProfile = startVersion
    internal var clientVersionFixed: Boolean = false

    /** The DCID the Initial keys are derived from: the original DCID until a Retry replaces it with the server's Retry SCID (RFC 9001 section 5.2). */
    internal var initialKeyCid: ConnectionId = odcid

    /** Client: the SCID of the Retry we accepted; server: our SCID in the Retry we sent. The transport parameters must agree (RFC 9000 section 7.3). */
    internal var retryScid: ConnectionId? = null

    /** Client: the Retry token to put in every Initial; it replaces [initialToken] (RFC 9000 section 17.2.5.3). */
    internal var retryToken: ByteArray? = null

    /** Client: a NEW_TOKEN token from an earlier connection, sent in every Initial until a Retry brings another (RFC 9000 section 8.1.3). */
    internal var initialToken: ByteArray? = null

    /** Server: mints a NEW_TOKEN token bound to an address (RFC 9000 section 8.1.3); null when the endpoint issues none. */
    internal var newTokenMinter: ((InetSocketAddress) -> ByteArray?)? = null

    /** Server: the NEW_TOKEN token to send or resend, and its number (`SentFrames.ID_NEW_TOKEN`); null once acknowledged. */
    internal var newToken: ByteArray? = null
    internal var newTokenSeq = 0L
    internal var sendNewToken = false

    /** Server: the IP addresses tokens were issued for on this connection, at most [MAX_NEW_TOKENS]. */
    internal val newTokenIps = ArrayList<ByteArray>(2)

    /** Client: NEW_TOKEN frames received on this connection; past [NEW_TOKENS_KEPT] each one spends a glitch token. */
    internal var newTokensReceived = 0

    /** Client: tokens received and not yet handed to the endpoint's token store (`takeReceivedTokens`); at most [NEW_TOKENS_KEPT]. */
    internal var receivedTokens: ArrayList<ByteArray>? = null

    /** Server: HANDSHAKE_DONE went out at least once (tests check that NEW_TOKEN never precedes it). */
    internal var handshakeDoneSent = false
    internal val newTokenSendsForTest = ArrayList<ByteArray>()
    internal var newTokenAfterHandshakeDoneForTest = true
    internal val retryReceivedForTest: Boolean get() = retryScid != null && role == TlsRole.Client
    internal var validatedByToken = false
    internal val addressValidatedByHandshakeForTest: Boolean get() = amplification.validated && !validatedByToken
    internal var testForgeRetryScid = false

    /** The paths of this connection (RFC 9000 section 9); the first one is the handshake path on the endpoint's one socket. */
    internal val paths =
        Paths(
            Path(PathId.Initial, remote, PathId.Initial, config.congestionController(), config.initialRtt).also {
                if (role ==
                    TlsRole.Client
                ) {
                    it.amplification.validated = true
                }
            },
        )

    /** The active path: where packets go and whose congestion state, RTT and pacer are in use. */
    internal val path: Path get() = paths.active
    internal val rtt: RttEstimator get() = paths.active.rtt
    internal val cc: CongestionController get() = paths.active.cc
    internal val pacer: Pacer get() = paths.active.pacer
    internal var loss = LossDetection(paths.active.rtt, config, role, ConnectionLossListener(this))

    /** The highest packet number of a non-probing 1-RTT packet; only a higher one moves the connection to its source address (RFC 9000 section 9.3). */
    internal var largestNonProbingPn = -1L

    /** The sequence number of our ID that the 1-RTT packet being processed carries (-1: none of them, or not known yet). */
    internal var rxDcidSeq = -1L

    /**
     * Whether that packet is the highest-numbered of its space so far: only such a one shows which ID the client uses now (an older one
     * the network delivered late may carry an ID it used before, as only the highest-numbered packet moves the path, RFC 9000 section
     * 9.3).
     */
    internal var rxDcidNewest = true

    /**
     * Our ID the peer's packets on the active path carry, by sequence number (-1 until known: a 1-RTT packet there sets it, and the
     * client's Handshake packets there do until then).
     */
    internal var activeDcidSeq = -1L
    internal var oneRttSinceRotation = 0
    internal var testInjectPathChallenges = 0

    /** Test hook: ACK frames go out only while an ack-eliciting packet waits for one (a peer such as quic-go, RFC 9000 section 13.2.1). */
    internal var testAckOnlyAfterAckEliciting = false

    /** Packets sealed with the 0-RTT key (RFC 9001 section 6.6 counts them toward its confidentiality limit). */
    internal var zeroRttPacketsSealed = 0L

    /** Client: the packet numbers of the first and last 0-RTT packet sent (-1 before one); every 1-RTT packet numbers above them. */
    internal var zeroRttFirstPn = -1L
    internal var zeroRttLastPn = -1L

    /** The packet number of the first 1-RTT packet sealed (-1 before one): RFC 9000 section 17.2.3 puts every 0-RTT packet before it. */
    internal var oneRttFirstPn = -1L

    /** [zeroRttPacketsSealed] when the 1-RTT write key arrived (-1 before): no 0-RTT packet is sealed after it (section 17.2.3). */
    internal var zeroRttSealedAtOneRttKey = -1L

    /**
     * Fuzzing probe: when the 1-RTT read key arrived during 0-RTT, the first limit we held above the remembered transport
     * parameters (RFC 9000 section 7.4.1), or null. Recorded there (`recordLimitsAtOneRtt`), since a round of the fuzzer can
     * take the server's parameters, its 1-RTT frames and the answer together.
     */
    internal var limitAboveRememberedAtOneRtt: String? = null

    /** Test hook (negative control): applies the server's limits when its parameters arrive, not with 1-RTT. */
    internal var testApplyPeerLimitsOnReceipt = false

    /** A lower AEAD confidentiality limit for the 0-RTT key only, for tests; null uses `QuicLimits.confidentialityLimitAesGcm`. */
    internal var testZeroRttConfidentialityLimit: Long? = null
    internal var testInjectPathResponse: Long? = null

    /** Test hook: called on every switch of the active path with the path switched to, as it is at the switch, and the reason. */
    internal var pathChangedForTest: ((Path, PathChangeReason) -> Unit)? = null

    /** Times a failed validation fell back to another validated path, and went back to the last validated peer address (RFC 9000 section 9.3.2). */
    internal var pathFallbacksForTest = 0
    internal var pathRevertsForTest = 0

    /** Times a reverted path waiting for a peer connection ID could send again. */
    internal val pathWaitReleasesForTest: IntArray // by io.kuicksilver.quic.core.WaitRelease; made by the first count
        get() = waitReleases ?: IntArray(3).also { waitReleases = it }
    private var waitReleases: IntArray? = null

    /** Test hook: runs at the start of the public [switchPath], after the path was found validated (to take its IDs away there). */
    internal var testBeforeSwitch: ((PathId) -> Unit)? = null
    internal var pathResponsesSentForTest = 0
    internal val challengedAddressesForTest = ArrayList<InetSocketAddress>()
    internal var pathChallengesSentForTest = 0

    /** The data of every PATH_CHALLENGE sent, in order (bounded). */
    internal val challengeDataSentForTest = ArrayList<Long>()
    internal val pathCountForTest: Int get() = paths.all.size

    // ---- DPLPMTUD (RFC 8899) ----
    internal var datagramsDroppedSend = 0L

    /** Datagrams of this connection the socket refused (counted by the runtime that sends them). */
    internal var datagramsDroppedSocket = 0L
    internal val ccMtuUpdatesForTest = ArrayList<Int>()
    internal var pmtudProbesSentForTest = 0
    internal val pmtudSearchDoneForTest: Boolean get() = path.pmtud?.searchDone == true

    // ---- ECN (RFC 9000 section 13.4; ADR-0006) ----
    internal var ecnCeEvents = 0L

    /** The runtime's hook: ECN validation failed on [PathId]; a per-socket marker clears its IP_TOS. */
    internal var onEcnFailed: ((PathId) -> Unit)? = null

    /** The peer addresses of [paths] under which the endpoint lists this connection (`EndpointCore.byRemote`); the endpoint's to keep. */
    internal val registeredRemotes = ArrayList<io.kuicksilver.quic.core.AddressClass.AddrKey>(2)

    /**
     * Tells the path what its socket can do; `ecnSend` starts ECN validation (the first ten packets go out ECT(0)). A client's probe of
     * the server's preferred address from that path's socket (RFC 9000 section 9.6.3) gets the same, and so does every path made on
     * that socket before it was first described: a server's endpoint describes a new connection once the datagrams queued for it
     * were processed, and a path one of them made (a handshake-time candidate) took the capabilities the path had then, the portable
     * ones (RFC 9000 section 13.4.2 validates ECN on every new path; section 14.2, DPLPMTUD).
     */
    public fun setPathCapabilities(
        path: PathId,
        caps: IoCapabilities,
    ) {
        val p =
            paths.byId(path) ?: return
        val key = socketKey(p.socket, p.remote)
        val map = socketCapsToWrite()
        val first = key !in map
        map[key] = caps
        applyCapabilities(p, caps)
        for (i in 0 until paths.all.size) {
            val q = paths.all[i]
            if (q === p) continue
            if (q.carrier === p || (first && q.socket == p.socket && socketKey(q.socket, q.remote) == key)) applyCapabilities(q, caps)
        }
    }

    private fun applyCapabilities(
        p: io.kuicksilver.quic.core.Path,
        caps: IoCapabilities,
    ) {
        p.caps = caps
        if (caps.ecnSend) p.ecn.enable() else p.ecn.disable()
        // the connection's first path starts at the configured size the first time it gets DF (RFC 9000 section 14: Initial
        // datagrams "MAY exceed 1200 bytes"); any other path, or a later description of the same one, keeps its size
        val start =
            if (caps.df && runsPmtud && !startSizeApplied && p.id == PathId.Initial) {
                startSizeApplied = true
                maxOf(p.mtu, configuredStartSize())
            } else {
                p.mtu
            }
        p.pmtud =
            if (caps.df && runsPmtud) newPmtud(start) else null
        // RFC 9000 section 14: "UDP datagrams MUST NOT be fragmented at the IP layer"; without DF (or without DPLPMTUD to watch the
        // size) only the 1200 bytes every QUIC path carries are safe
        val m = p.pmtud
        if (m == null) {
            setMtu(p, 1200)
        } else if (m.current != p.mtu) {
            setMtu(p, m.current)
        }
    }

    /** Whether the first path already got `initialUdpPayloadSize` ([applyCapabilities]). */
    private var startSizeApplied = false

    internal fun pathCapabilitiesForTest(id: PathId): IoCapabilities? = paths.byId(id)?.caps

    /** [l], the local address a datagram arrived at, where it names a path's end: on a server; a client's source is the kernel's choice. */
    internal fun serverLocal(l: InetSocketAddress?): InetSocketAddress? = if (role == TlsRole.Server) l else null

    /**
     * The socket [socket] (a path id: the endpoint's socket is [PathId.Initial]) now reports [caps]; for the server's preferred-address
     * sockets, one per address family, [v6] names which ([PREFERRED_SOCKET] is both). Only losses apply to the paths already on it: no
     * ECN marking stops ECN on them, no DF ends PMTUD and drops back to 1200 bytes, fewer GSO segments or a smaller batch shrink theirs.
     * A gain waits for the next path (validation would have to start over).
     */
    internal fun updateSocketCapabilities(
        socket: PathId,
        caps: IoCapabilities,
        v6: Boolean? = null,
    ) {
        for (i in 0 until paths.all.size) {
            val p = paths.all[i]
            if (p.socket != socket) continue
            if (v6 != null && socket == PREFERRED_SOCKET && isV6(p.remote) != v6) continue
            val had = p.caps
            if (had.ecnSend && !caps.ecnSend) p.ecn.socketStoppedMarking()
            if (had.df && !caps.df) {
                p.pmtud = null
                if (p.mtu > 1200) setMtu(p, 1200)
            }
            p.caps = narrowedCaps(had, caps)
        }
        val map = socketCapsMap ?: return
        for (k in socketKeys(socket, v6)) map[k]?.let { map[k] = narrowedCaps(it, caps) }
    }

    private fun isV6(a: InetSocketAddress): Boolean =
        io.kuicksilver.quic.core.AddressClass
            .ipBytes(a)
            .size == 16

    /** The keys of [socketCaps] for [socket]: its own, or for [PREFERRED_SOCKET] the one of the family [v6] names (both when null). */
    private fun socketKeys(
        socket: PathId,
        v6: Boolean?,
    ): List<Long> {
        val base = socket.value.toLong() * 2
        return if (socket != PREFERRED_SOCKET) {
            listOf(base)
        } else if (v6 == null) {
            listOf(base, base + 1)
        } else {
            listOf(base + if (v6) 1 else 0)
        }
    }

    /** The [socketCaps] key of a path to [remote] on [socket]: the server's preferred-address sockets are one per address family. */
    internal fun socketKey(
        socket: PathId,
        remote: InetSocketAddress,
    ): Long = socket.value.toLong() * 2 + if (socket == PREFERRED_SOCKET && isV6(remote)) 1 else 0

    /**
     * What each socket of this connection can do (the endpoint's is [PathId.Initial], the server's preferred-address sockets
     * [PREFERRED_SOCKET] (one per address family), a client's extra socket its path id), by [socketKey]: a path made later on a socket
     * takes that socket's capabilities, not those of the path it came from. A client's entry goes when its socket's last path does.
     * The map is made by the first socket described: a connection whose sockets nobody describes holds none.
     */
    internal val socketCaps: Map<Long, IoCapabilities> get() = socketCapsMap ?: emptyMap()

    private var socketCapsMap: HashMap<Long, IoCapabilities>? = null

    private fun socketCapsToWrite(): HashMap<Long, IoCapabilities> =
        socketCapsMap ?: HashMap<Long, IoCapabilities>(2).also { socketCapsMap = it }

    /** The socket [socket] can do [caps] (the runtime's preferred-address sockets, of the family [v6] names or both, before any path is on them). */
    internal fun setSocketCapabilities(
        socket: PathId,
        caps: IoCapabilities,
        v6: Boolean? = null,
    ) {
        val map = socketCapsToWrite()
        for (k in socketKeys(socket, v6)) map[k] = caps
    }

    /** A client's socket [socket] has no path left: what it could do is forgotten (each migration brings a new socket). */
    internal fun forgetSocketIfUnused(socket: PathId) {
        if (socket == PathId.Initial || socket == PREFERRED_SOCKET) return
        if (paths.all.none { it.socket == socket }) for (k in socketKeys(socket, null)) socketCapsMap?.remove(k)
    }

    /**
     * Validation state of path [id] (RFC 9000 section 8.2); [PathState.Closed] for a path the connection closed or evicted,
     * [PathState.Unknown] for an id it never issued.
     */
    public fun pathState(id: PathId): PathState =
        paths.byId(id)?.state ?: if (id.value in 0 until paths.issuedIds) PathState.Closed else PathState.Unknown

    internal fun ecnReceivedForTest(): LongArray = loss.space(SpaceId.Application).ack.ecnCounts ?: LongArray(3)

    internal fun ecnPeerCountsForTest(): LongArray = loss.space(SpaceId.Application).peerEcn

    // ---- DATAGRAM (RFC 9221) ----

    /** Asked for DATAGRAM frames on every 0-RTT and 1-RTT packet with room while the window is open; null sends none. */
    public var datagramSender: DatagramSender? = null
    internal val datagramWriter = DatagramWriter()
    internal val datagramQueue = DatagramQueue(config.datagramReceiveQueue)

    /**
     * Bytes kept free in a packet next to a full-size datagram, enough for an ACK of a few ranges; a larger ACK that is owed goes in a
     * packet of its own, and one that only repeats what was reported is cut to the room (PacketBuilder's ackRoom).
     */
    private val datagramAckReserve = 32

    /**
     * Largest DATAGRAM payload the peer accepts in one of our packets (RFC 9221 section 3), the smaller of two bounds: the
     * payload whose whole frame (type, Length, payload) fits the peer's `max_datagram_frame_size`, and the payload of a frame
     * filling a packet (MTU minus short header and tag) less 32 bytes kept for a short ACK beside it. The reserve only shrinks
     * the packet's bound: a small peer limit is support for small datagrams, not none. While 0-RTT is pending the peer's limit is the
     * one the ticket remembers (RFC 9000 section 7.4.1). 0 when the peer did not advertise support, and when its limit leaves room for an empty datagram only (2) or for no frame with a Length field at all (1).
     */
    public val maxDatagramPayload: Int get() = maxOf(datagramPayloadLimit, 0)

    /**
     * The peer advertised `max_datagram_frame_size` above 0: it supports DATAGRAM frames (RFC 9221 section 3: "A value
     * greater than 0 indicates that the endpoint supports the DATAGRAM frame types"), however small its limit.
     */
    internal val peerAcceptsDatagrams: Boolean get() = peerDatagramFrameSize > 0L

    /**
     * The peer's `max_datagram_frame_size` that counts now, 0 without one: until the server's answer to our 0-RTT only the one the
     * ticket remembers (RFC 9000 section 7.4.1: "a client MUST only use remembered transport parameters").
     */
    private val peerDatagramFrameSize: Long get() = (remembered ?: peerTp)?.maxDatagramFrameSize ?: 0L

    /** The peer's transport parameters arrived and leave no room for a DATAGRAM frame: what is queued can never be sent. */
    internal val datagramsNeverSent: Boolean get() = remembered == null && peerTp != null && datagramPayloadLimit < 0

    /**
     * [maxDatagramPayload], or -1 when no DATAGRAM frame can be sent: the peer did not advertise `max_datagram_frame_size`, or
     * advertised 1, which leaves no room for the type and Length of the only frame this sender writes (type 0x31; a 1-byte
     * limit admits only an empty type-0x30 frame ending its packet). The peer still supports datagrams then
     * ([peerAcceptsDatagrams]); none fits.
     */
    internal val datagramPayloadLimit: Int get() {
        val peer = peerDatagramFrameSize
        if (peer < 2L) return -1
        val room = path.mtu - (1 + remoteCid.length + 4 + 16)
        // a datagram of this size still fits a packet that carries a short ACK; a 0-RTT packet carries none, and its long header is
        // longer by at most those bytes (8 and our connection ID of up to 20)
        val byPacket = room - 1 - VarInt.size(room.toLong()) - datagramAckReserve
        return if (peer >= room) byPacket else minOf(largestDatagramPayload(peer.toInt()), byPacket)
    }

    /**
     * Copies the oldest received datagram into [into] at [offset]; -1 when the queue is empty. The next datagram to arrive
     * raises [ConnectionEvent.DatagramsReadable] again once the queue has been read empty.
     */
    public fun readDatagram(
        into: ByteArray,
        offset: Int,
    ): Int = datagramQueue.poll(into, offset)

    internal fun onDatagramFrame(
        data: PacketBuffer,
        off: Int,
        len: Int,
    ) {
        val first = datagramQueue.size == 0
        if (datagramQueue.push(data, off, len)) datagramsDropped++
        if (first) events += ConnectionEvent.DatagramsReadable
    }

    internal val connFlow = RecvFlowController(config.initialConnectionWindow, config.maxConnectionWindow)
    internal val connSend = SendFlowController(0)
    internal val streams = StreamManager(role, config, connFlow, connSend, StreamLimits(role, config.maxBidiStreams, config.maxUniStreams))
    internal var cryptoStreams = CryptoStreams(config.limits)

    /** The active path's anti-amplification budget (RFC 9000 sections 8.1 and 9.3.1). */
    internal val amplification: AmplificationLimit get() = paths.active.amplification

    /** The glitch token bucket (docs/guide/quic.md, "Glitch protection"); null when `QuicConfig.glitchProtection` is off. */
    internal val glitch: GlitchBucket? =
        if (config.glitchProtection) {
            GlitchBucket(
                config.limits.glitchTokens,
                config.limits.glitchRefillPerSecond,
            )
        } else {
            null
        }
    internal val readKeys = arrayOfNulls<PacketProtector>(4)
    internal val writeKeys = arrayOfNulls<PacketProtector>(4)

    /** 1-RTT key phases (RFC 9001 section 6); readKeys[3]/writeKeys[3] mirror its current generation. */
    internal var keyPhase: KeyPhase? = null
    internal val keyPhaseForTest: KeyPhase? get() = keyPhase

    /** Packets that failed authentication, under any key (RFC 9001 section 6.6: the integrity limit counts "across all keys"). */
    internal var authenticationFailures = 0L

    /** Initial read keys of the client's Original Version on a server that negotiated another one. */
    internal var initialReadOriginal: PacketProtector? = null
    internal val spaceDiscarded = BooleanArray(3)
    internal val events = ArrayDeque<ConnectionEvent>()
    internal var handshake: HandshakeDriver =
        HandshakeDriver(
            crypto.newSession(tlsConfig, earlyMode != io.kuicksilver.tls.EarlyDataState.Disabled || serverEarly != null),
            ConnectionHandshakeSink(this),
        )

    // ---- 0-RTT (ADR-0015) ----

    /** Client: the ClientHello offers a session ticket (a pre-shared key, RFC 9846 section 4.3.11), with or without 0-RTT. */
    internal var resumptionOffered: Boolean = false

    /** Client: the server's remembered transport parameters while 0-RTT is pending; null once settled or when none is used. */
    internal var remembered: TransportParameters? = null
    internal var rememberedAlpn: String? = null

    /**
     * Client: what the application kept with the ticket this connection resumed for 0-RTT ([setApplicationRemembered] on
     * the connection that received it); set before the first poll and never changed, null without one.
     */
    @kotlin.concurrent.Volatile
    internal var rememberedApplication: ByteArray? = null

    /** Client: what the application keeps with tickets this connection receives, and the tickets received so far. */
    private var applicationRemembered: ByteArray? = null
    private val ticketsReceived = ArrayDeque<io.kuicksilver.tls.QuicSessionTicket>()

    /** Client, on the loop: a ticket arrived; it keeps [applicationRemembered] too, now or once it is set. */
    internal fun ticketReceived(ticket: io.kuicksilver.tls.QuicSessionTicket) {
        applicationRemembered?.let { app ->
            ticket.remembered?.let { blob ->
                io.kuicksilver.quic.core
                    .withApplication(blob, app)
                    ?.let { ticket.remembered = it }
            }
        }
        ticketsReceived.addLast(ticket)
        if (ticketsReceived.size > MAX_TICKETS_UPDATED) ticketsReceived.removeFirst()
    }

    /**
     * Client, on the loop: [data] is kept with every ticket this connection received or receives (HTTP/3: the server's
     * SETTINGS, RFC 9114 section 7.2.4.2). Tickets another connection consumed meanwhile are left alone.
     */
    internal fun setApplicationRemembered(data: ByteArray) {
        applicationRemembered = data
        for (t in ticketsReceived) {
            if (!t.closed) {
                // a blob that is not ours (the application set it) stays as it is
                t.remembered?.let { blob ->
                    io.kuicksilver.quic.core
                        .withApplication(blob, data)
                        ?.let { t.remembered = it }
                }
            }
        }
    }

    /**
     * Application data (STREAM or DATAGRAM frames in 1-RTT) went out after the handshake was confirmed, on any path: a DPLPMTUD search
     * for a new address of this connection need not wait for it (Pmtud.waitsForData, RFC 8899 section 4.3).
     */
    internal var applicationDataSinceConfirmed: Boolean = false

    /** The peer's transport parameters as they arrived, stored with tickets (client). */
    internal var peerTpEncoded: ByteArray? = null
    internal var earlyAccepted: Boolean? = null

    /** Server: when the 0-RTT read key goes (3 PTO after the first 1-RTT packet, RFC 9001 section 4.9.3). */
    internal var zeroRttReadDiscardAt: TimeMark = TimeMark.NEVER

    /**
     * Whether 0-RTT was accepted (RFC 9001 section 4.6.2): client, known with the server's EncryptedExtensions; server,
     * as soon as it decided. Null when none was attempted or not known yet.
     */
    @ExperimentalKuicksilverApi
    public val earlyDataAccepted: Boolean? get() = earlyAccepted ?: tls().earlyDataAccepted

    /** Server: true when any STREAM frame of stream [id] arrived in a 0-RTT packet (it may be a replay, RFC 9846 section 8). */
    @ExperimentalKuicksilverApi
    public fun streamReceivedEarly(id: Long): Boolean = streams.receivedEarly(id)

    /** The peer's FIN and every byte before it arrived on stream [id] (RFC 9000 section 3.2, "Data Recvd" or "Data Read"). */
    internal fun streamReceivedAll(id: Long): Boolean = streams.receivedAll(id)

    /** [StreamManager.sentAll] of [id]. */
    internal fun streamSentAll(id: Long): Boolean = streams.sentAll(id)

    /** [StreamManager.sendAcknowledged] of [id]. */
    internal fun streamSendAcknowledged(id: Long): Boolean = streams.sendAcknowledged(id)

    /** [StreamManager.finHandedOver] of [id]. */
    internal fun streamFinHandedOver(id: Long): Boolean = streams.finHandedOver(id)

    /** [StreamManager.highestReceived] of [id]. */
    internal fun streamHighestReceived(id: Long): Long = streams.highestReceived(id)

    /** [StreamManager.watchSend] of [id]. */
    internal fun watchStreamSend(id: Long) = streams.watchSend(id)

    /** [StreamManager.sendReleased] of [id]. */
    internal fun streamSendReleased(id: Long): Long = streams.sendReleased(id)

    /**
     * The connection's send buffer (`QuicConfig.maxSendBuffer`): the bytes of all its streams written and not yet
     * acknowledged, together, beyond which writes wait.
     */
    @ExperimentalKuicksilverApi
    public val maxSendBuffer: Long get() = config.maxSendBuffer

    /** [StreamManager.sendCredit] of [id]. */
    internal fun streamSendCredit(id: Long): Long = streams.sendCredit(id)

    /** [StreamManager.sendMovedAt] of [id]. */
    internal fun streamSendMovedAt(id: Long): TimeMark = streams.sendMovedAt(id)

    /**
     * The code of the peer's STOP_SENDING for stream [id] whose [ConnectionEvent.StopSendingReceived] is raised and not yet
     * taken with [nextEvent], or -1: the stream already refuses writes then, and whoever follows the events has not been
     * told why yet. Loop dispatcher only.
     */
    internal fun pendingStopSending(id: Long): Long {
        for (e in events) if (e is ConnectionEvent.StopSendingReceived && e.id == id) return e.code
        for (e in streams.events) if (e is ConnectionEvent.StopSendingReceived && e.id == id) return e.code
        return -1
    }

    /** [StreamManager.writerGone] of [id]. */
    internal fun streamWriterGone(id: Long) = streams.writerGone(id)

    /** [StreamManager.writeRoom] of [id]: with [register], a stream without room learns of it by StreamWritable. */
    internal fun streamWriteRoom(
        id: Long,
        register: Boolean,
    ): Long = streams.writeRoom(id, register)

    /** Set by the endpoint so issued connection IDs route back to this core. */
    internal var registrar: CidRegistrar = NoopRegistrar

    /** Endpoint bookkeeping (several loops, ADR-0004): on the endpoint's dirty list; position and key in the loop's timer heap (-1 = not queued). */
    internal var dirty: Boolean = false
    internal var heapIndex: Int = -1
    internal var heapDeadline: TimeMark = TimeMark.NEVER

    /**
     * Endpoint bookkeeping: the idle deadline passed and the loop holds every timer of this connection until its sockets were
     * drained (RFC 9000 section 10.1; `runtime/EndpointLoop.idle.kt`). The core itself never reads it.
     */
    internal var idleHeld: Boolean = false

    /**
     * Endpoint bookkeeping: the loop ran this connection's timers and has not polled it since; and how many times in a row
     * that poll then sent nothing while a deadline stayed due (`runtime/EndpointLoop.send.kt`, the stuck-deadline net). The
     * core itself never reads them.
     */
    internal var timersRan: Boolean = false
    internal var dueRoundsUnsent: Int = 0
    internal val cids =
        ConnectionIdManager(
            config.activeConnectionIdLimit,
            // RFC 9000 section 5.1.2: retirements of up to 2 x active_connection_id_limit outstanding before CONNECTION_ID_LIMIT_ERROR
            maxOf(config.limits.retiredConnectionIds, 2 * config.activeConnectionIdLimit),
            config.connectionIdLength,
            random,
            resetKey = resetKey,
            registrar =
                object : CidRegistrar {
                    override fun add(
                        cid: ConnectionId,
                        core: ConnectionCore,
                    ) = registrar.add(cid, core)

                    override fun remove(cid: ConnectionId) = registrar.remove(cid)

                    override fun contains(cid: ConnectionId): Boolean = registrar.contains(cid)
                },
        )
    internal val timers = Timers()
    internal var peerIdleMs: Long = 0
    internal var receivedVnVersions: IntArray? = null
    internal var anyPeerPacket = false

    /**
     * The time of the current call into the core. The stream manager reads the same clock: receive-window auto-tuning compares
     * the interval between window updates with the RTT, and it used to see a clock stuck at zero, so every update doubled the
     * window up to its maximum (RFC 9000 section 4.2; `core.WindowAutoTuneTest`).
     */
    internal var now: TimeMark = now
        set(v) {
            field = v
            streams.now = v
            streams.smoothedRtt = rtt.smoothed
        }

    init {
        streams.now = now
    }

    internal val qlog: QlogWriter? =
        config.qlog?.let {
            // HTTP/3 needs ALPN "h3" (RFC 9114 section 3.1): a connection that may carry it names HTTP3 in its trace
            val http3 = tlsConfig.alpn.any { a -> a == "h3" || a.startsWith("h3-") }
            QlogWriter(it, config.limits.qlogBytes, now, role, odcid.toString(), http3)
        } // opens its trace at the first event, closed in release()
    internal val receiver = PacketReceiver(this)
    internal val builder = PacketBuilder(this)
    internal var peerTp: TransportParameters? = null

    internal var peerGreaseQuicBit = false
    internal var tlsDirty = false
    internal var handshakeDoneReceived = false
    internal var sendHandshakeDone = false
    internal val probePending = IntArray(3)
    internal var discardHandshakeKeysAfterPacket = false
    internal var discardInitialPending = false

    /** A handshake-time address change seen before the server had 1-RTT keys: decided once TLS ran on its datagram (`afterInput`). */
    internal var pendingHandshakeMove: InetSocketAddress? = null

    /** Bytes received from a client address the handshake may move the active path to (`onHandshakeAddressChange`). */
    internal var handshakeCredit: io.kuicksilver.quic.core.HandshakeCredit? = null

    /** The address an Initial moved the active path away from during the handshake, until the new one is validated (`revertHandshakeMove`). */
    internal var handshakeFallback: io.kuicksilver.quic.core.HandshakeFallback? = null

    /** A handshake-time move failed its validation: the active path keeps its address until the handshake completes. */
    internal var handshakeMovesFrozen = false

    /** Handshake-time moves undone so far (`restoreHandshakeAddress`): only the first resends at once. */
    internal var handshakeRestores = 0
    internal var handshakeResendsAtOnceForTest = 0

    /** Server: where the first CRYPTO data of our handshake flight went (`onHandshakeFlightSent`). */
    internal var handshakeFlightTo: InetSocketAddress? = null

    /** Server: some of that flight went to another address too, so a client Handshake packet no longer shows which one reached it. */
    internal var handshakeFlightElsewhere = false

    /**
     * Server: the client address of a handshake-time rebind that the active path does not have now, validated as a path of its own
     * (`ConnectionCore.openHandshakeCandidate`); null when there is none.
     */
    internal var handshakeCandidate: io.kuicksilver.quic.core.Path? = null

    /** Server: the two client addresses of the first handshake-time rebind (the one left, the one moved to); no other becomes a candidate. */
    internal var handshakeRebindFrom: InetSocketAddress? = null
    internal var handshakeRebindTo: InetSocketAddress? = null

    /**
     * Server: the candidate is an address the client's Initials come from while it has shown no handshake keys yet, and the
     * handshake flight is retransmitted there too at each Initial or Handshake PTO (`ConnectionCore.openHandshakeMirror`).
     */
    internal var handshakeMirror = false

    /** Server: a Handshake packet from the client was decrypted (it holds handshake keys). */
    internal var clientHandshakeKeysSeen = false

    /** Server: some of the flight went to the mirrored address. */
    internal var handshakeMirrorSent = false

    /** Server: a PTO of the Initial or Handshake space fired: the next poll retransmits the flight to the mirrored address too. */
    internal var handshakeMirrorDue = false

    /** Server: the handshake candidate answered its own PATH_CHALLENGE in the packet being processed (`finishPathResponses`). */
    internal var candidateAnswered = false
    internal var closeFrame: CloseFrame? = null

    /**
     * Client: the TLS failure is the ech_required of a rejected ECH (RFC 9849 section 6.1.6), which comes after the client's
     * own flight (an empty Certificate when asked, section 6.1.7, and its Finished): that CRYPTO goes out in the packets of
     * the CONNECTION_CLOSE, ahead of the frame, instead of being dropped with the connection.
     */
    internal var closeAfterFlight = false

    /**
     * What waits on the critical streams (HTTP/3's GOAWAY, `runtime.ClosingFrame`) goes out in the 1-RTT packet of the
     * CONNECTION_CLOSE, ahead of the frame, as far as the packet has room beside it.
     */
    internal var closeWithCritical = false

    /** CONNECTION_CLOSE already carried by a packet of this space since the last (re)send trigger. */
    internal val closeSentIn = BooleanArray(3)
    internal var closeSent: Boolean
        get() =
            (0 until 3).all {
                closeSentIn[it] || spaceDiscarded[it] || writeKeys[
                    if (it == 0) {
                        0
                    } else if (it == 1) {
                        2
                    } else {
                        3
                    },
                ] == null
            }
        set(v) {
            for (i in 0 until 3) closeSentIn[i] = v
        }
    internal var closedReason: QuicException.ConnectionLost? = null
    internal var handshakeConfirmedAt: TimeMark? = null
    internal val createdAt: TimeMark = now

    /** `QuicEndpointConfig.maxConnectionLifetime`: the endpoint sets it at creation; the connection closes with NO_ERROR when it passes. */
    internal var lifetimeDeadline: TimeMark = TimeMark.NEVER

    /** The per-IP counting key the endpoint registered this connection under (null for client connections). */
    internal var admissionIpKey: io.kuicksilver.quic.core.AddressClass.IpKey? = null

    /** Whether this connection holds a slot of its endpoint's connection limits (EndpointCore.slots), from creation to removal. */
    internal var holdsSlot: Boolean = false

    /** The IDs the endpoint's registry routes to this connection, kept by the registry so a removal visits only these (ConnectionIdRegistry.removeAll). */
    internal val registeredCids = ArrayList<io.kuicksilver.quic.wire.ConnectionId>(2)

    /** Bytes this unfinished handshake holds: undecryptable packets waiting for keys, out-of-order CRYPTO data and CRYPTO data TLS has not read (`ConnectionAttempt.handshakeBufferBytes` for admission). */
    internal val handshakeBufferBytes: Long get() = receiver.bufferedBytes + cryptoStreams.bufferedBytes + tlsPendingBytes

    /** CRYPTO bytes TLS held unread after it last ran, while the handshake keys are live (`checkTlsInput`). */
    internal var tlsPendingBytes = 0L
    internal val createdAtForTest: TimeMark get() = createdAt
    internal val remoteAddressForTest: InetSocketAddress get() = path.remote

    // ---- stats ----
    internal var lostPackets = 0L

    /** Packets declared lost and acknowledged after all (RFC 9002 section 6.1). */
    internal var spuriousLosses = 0L
    internal var datagramsDropped = 0L

    /** Datagrams the layer above took from the receive queue and dropped (from any thread). */
    internal val datagramsDroppedAbove = kotlin.concurrent.atomics.AtomicLong(0)
    internal var packetsReceived = 0L
    internal var packetsSent = 0L
    internal var bytesReceived = 0L
    internal var bytesSent = 0L
    internal var duplicatesDropped = 0L

    // ---- test hooks (internal, used by the module's tests only) ----
    internal var testForgeInitialSourceCid = false
        set(v) {
            field = v
            refreshLocalTp()
        }
    internal var testForgeChosenVersion = false
        set(v) {
            field = v
            refreshLocalTp()
        }
    internal var testInjectHandshakeDone = false
    internal var testInjectDatagramFrame = false
    internal var testInjectDatagramInHandshake = false
    internal var testInjectDatagramBytes = 0

    /**
     * (level, frames): raw frame bytes written verbatim into the next packet of that level (0 Initial, 1 0-RTT, 2 Handshake,
     * 3 1-RTT), so the stateful fuzzer can make a peer seal arbitrary frames under real keys.
     */
    internal val testInjectFrames = ArrayDeque<Pair<Int, ByteArray>>()

    /** (level, offset, length): inject one CRYPTO frame of zeros into the next packet of that level. */
    internal var testInjectCrypto: Triple<Int, Long, Int>? = null
    internal var testAdvertisePreferredAddress = false

    /** Client: the preferred-address probe was considered (it runs once per connection), and the move to it happened. */
    internal var preferredProbeStarted = false
    internal var movedToPreferred = false

    /** Client: the validated preferred-address path whose move waits for an unused peer connection ID (RFC 9000 section 9.5). */
    internal var preferredMoveWaiting: Path? = null

    /**
     * Server: the connection moved to the preferred-address socket (RFC 9000 section 9.6.2). Its packets on the original address are
     * dropped from then on ([leftAddressDropped]), and its IDs get no Stateless Reset there once they stop routing (EndpointCore).
     */
    internal var leftOriginalAddress = false

    /**
     * Server: the IDs of ours that routed to this connection in short headers when it moved ([leftOriginalAddress]), live or
     * retired and still routing: the ones the client could use on the original address. At most the live target (8) plus the
     * retirement backlog ([io.kuicksilver.quic.QuicLimits.retiredConnectionIds]). Only IDs we issued (the Retry SCID when it became our
     * sequence-0 ID); the original DCID is not one of them. The endpoint keeps those of its ID length (EndpointCore).
     */
    internal var leftAddressCids: Set<io.kuicksilver.quic.wire.ConnectionId> = emptySet()

    /** Server: of [leftAddressCids], the one the client used on the original path at the move (most likely to arrive there late). */
    internal var leftAddressPrimary: io.kuicksilver.quic.wire.ConnectionId? = null

    /** Server: the opaque token the endpoint names this connection by among the IDs it left behind (0 until it is given one). */
    internal var leftAddressToken: Long = 0L

    /** Server: authenticated packets dropped because they reached the original address after [leftOriginalAddress]. */
    internal var leftAddressDropped = 0L

    /** Server: authenticated packets from a new client address dropped unprocessed because no path was made for it (`admitsPacketFrom`). */
    internal val newPathsRefused: Long get() = pathGate?.refused ?: 0L

    /** Packets whose controller was retired past `QuicLimits.retiredControllers`: out of flight, their frames queued again. */
    internal var packetsAbandoned = 0L

    /**
     * Server: the packet `admitsPacketFrom` admitted last (its number) and the path it found or made for it (its socket and source): a
     * frame of it that finds that path removed (`pathOfPacket`) makes it again without asking the gate twice, with the removed path's
     * accounting of the address (RFC 9000 section 8.1).
     */
    internal var admittedPn = -1L
    internal var admittedPath: io.kuicksilver.quic.core.Path? = null

    /**
     * Server: the gate's state for packets from new client addresses (`admitsPacketFrom`), made by the first packet from one, so a
     * connection that never sees one holds a single reference for it.
     */
    internal var pathGate: io.kuicksilver.quic.core.PathGate? = null

    /** Why `admitsPacketFrom` refused last, the qlog `packet_dropped` reason: `path_limit` (no slot may be freed). */
    internal val lastRefusal: String get() = pathGate?.lastRefusal ?: io.kuicksilver.quic.core.REFUSED_PATH_LIMIT

    /** Server: the path `admitsPacketFrom` made beside four others for the packet being processed ([io.kuicksilver.quic.core.PathGate.overflow]). */
    internal val pathOverflow: io.kuicksilver.quic.core.Path? get() = pathGate?.overflow

    /** Server: the budget of paths for new client addresses (`admitsPacketFrom`), made on the first packet from one. */
    internal var pathBudget: io.kuicksilver.quic.core.PathBudget?
        get() = pathGate?.budget
        set(v) {
            val gate = pathGate ?: PathGate()
            pathGate = gate
            gate.budget = v
        }

    /** The path `admitsPacketFrom` made for the packet being processed, until `settleAdmitted`. */
    internal val gatePath: io.kuicksilver.quic.core.Path? get() = pathGate?.path

    /** The test hooks below, made by the first one set: production sets none. */
    internal var testHooks: CoreTestHooks? = null

    private fun testHooksFor(hook: Any?): CoreTestHooks? = testHooks ?: hook?.let { CoreTestHooks().also { testHooks = it } }

    /** Test hook: `admitsPacketFrom` made a path for a new client address. */
    internal var pathAdmittedForTest: ((io.kuicksilver.quic.core.Path) -> Unit)?
        get() = testHooks?.pathAdmitted
        set(v) {
            testHooksFor(v)?.pathAdmitted = v
        }

    /** Test hook: a packet of this space and number was refused by `admitsPacketFrom`. */
    internal var pathRefusedForTest: ((io.kuicksilver.quic.recovery.SpaceId, Long) -> Unit)?
        get() = testHooks?.pathRefused
        set(v) {
            testHooksFor(v)?.pathRefused = v
        }

    /**
     * Test hooks: the receiver starts a packet (before `processPacket`) and is done with it (after its `settleAdmitted` and
     * `settleRetired`), in a datagram as it arrives and in a held packet fed again. The pairs may nest, should a packet's keys ever
     * feed held ones while it is processed; today the server feeds them outside its receive loop (`afterInput`, `resumeVerify`,
     * `resumeSni`), so they do not.
     */
    internal var packetStartedForTest: (() -> Unit)?
        get() = testHooks?.packetStarted
        set(v) {
            testHooksFor(v)?.packetStarted = v
        }
    internal var packetDoneForTest: (() -> Unit)?
        get() = testHooks?.packetDone
        set(v) {
            testHooksFor(v)?.packetDone = v
        }

    /** Server: the endpoint's preferred address, advertised in the transport parameters (RFC 9000 section 9.6); null: none. */
    internal var preferredAddress: PreferredAddress? = null

    /**
     * Server: the handshake ID is an unroutable QUIC-LB ID, so the transport parameters carry `disable_active_migration`
     * (draft-ietf-quic-load-balancers-21 section 3.2: servers with no active configuration "SHOULD send" it).
     */
    internal var unroutableCid = false
        set(v) {
            field = v
            refreshLocalTp()
        }
    internal var testInjectCloseReasonBytes: ByteArray? = null
        set(v) {
            field = v
            if (v !=
                null
            ) {
                closeFrame = CloseFrame(false, TransportError.INTERNAL_ERROR, 0, v.copyOf(minOf(v.size, 1024)))
                enterClosing(QuicException.ConnectionLost.TransportClosed(TransportError.INTERNAL_ERROR, 0, "", v, Initiator.Local, null))
            }
        }
    internal var testInjectNewCids = 0

    /** Test hook: this many MAX_DATA frames that do not raise the limit (glitches). */
    internal var testInjectMaxData = 0

    /** Test hook: this many DATA_BLOCKED frames, each with a different stale limit (the remaining count). */
    internal var testInjectDataBlocked = 0

    /** Test hook: this many repeats of our NEW_CONNECTION_ID with sequence 1 (duplicates). */
    internal var testInjectRepeatNewCid = 0
    internal var testRetirePriorTo = false
        set(v) {
            field = v
            if (v) cids.issueRetiringOlder()
        }
    internal val peerCidCount: Int get() = cids.peerCount
    internal val retiredByPeer: Int get() = cids.retiredByPeer

    internal fun testCidForBuffering(
        bytes: ByteArray,
        off: Int,
    ) {
        localCid = ConnectionId(bytes.copyOfRange(off, off + 8))
    }

    internal val hasInitialKeys: Boolean get() = readKeys[0] != null && !spaceDiscarded[0]
    internal val hasHandshakeKeys: Boolean get() = readKeys[2] != null && !spaceDiscarded[1]

    /** Server: the client's address was validated by a Handshake packet (RFC 9000 section 8.1). */
    public val addressValidated: Boolean get() = role == TlsRole.Client || amplification.validated

    internal class CloseFrame(
        val application: Boolean,
        val code: Long,
        val frameType: Long,
        val reason: ByteArray,
    )

    init {
        paths.onEvicted = {
            if (it === handshakeCandidate) dropHandshakeCandidate() // already out of the paths: the rest of the drop still applies
            releasePathCid(it)
        }
        if (role == TlsRole.Server) {
            loss.amplificationBlocked = { amplificationLeavesNoProbe() }
        }
        cids.core = this
        try {
            // the reset tokens are computed with the endpoint's native key: a failure there is a constructor's failure too
            cids.adoptInitialLocalCid(localCid)
            // before the transport parameters: the server's stateless_reset_token is the token of its handshake ID
            if (role == TlsRole.Server) cids.adoptInitialPeerCid(remoteCid)
            val tp = localTpForTls()
            handshake.session.setTransportParameters(TransportParametersCodec.encode(tp, role, 27))
            handshake.session.setQuicVersion(startVersion.version)
            serverEarly?.let { enableServerEarlyData(it) }
            if (role == TlsRole.Client) {
                installInitialKeys(startVersion)
                tlsDirty = true
            } // the first poll drives TLS to produce the ClientHello
        } catch (t: Throwable) {
            // the constructor fails, so nobody can close this core: its TLS session (made above) and keys go now
            releaseNative()
            throw t
        }
        timers.handshakeDeadline = now + config.handshakeTimeout
        timers.lastActivity = now
    }

    // ---- public API ----

    // The getters below read the TLS session while it exists and, once it was freed (a draining connection's at once, RFC
    // 9000 section 10.2.2; every connection's when closed), what it said then ([TlsFacts]): the values stay as they were.

    /** The certificate chain the peer presented; empty before the handshake got that far or when the peer sent none. */
    public val peerCertificates: List<Certificate> get() = tls().peerCertificates

    /** The certificate chain this side presents (a server's identity snapshot for this handshake); empty without one. */
    @ExperimentalKuicksilverApi
    public val localCertificates: List<Certificate> get() = tls().localCertificates

    /** The ALPN protocol agreed in the handshake (RFC 9001 section 8.1); null until the handshake settled it. */
    public val negotiatedAlpn: String? get() = tls().negotiatedAlpn

    /** The key-exchange group of the handshake (a `KeyExchangeGroups` name); null until it completed. */
    @ExperimentalKuicksilverApi
    public val keyExchangeGroup: String? get() = tls().keyExchangeGroup

    /** The algorithm the peer's certificate chain came compressed with (RFC 8879); null when uncompressed or not (yet) known. */
    @ExperimentalKuicksilverApi
    public val peerCertificateCompression: CertificateCompression? get() = tls().peerCertificateCompression

    /**
     * Keying material from the TLS exporter (RFC 5705, RFC 9846 section 7.5) for [label] and [context], [length] bytes; usable once the
     * handshake completed and until the connection's keys are freed (when it is closed, or drains): IllegalStateException before and after.
     */
    public fun exportKeyingMaterial(
        label: String,
        context: ByteArray?,
        length: Int,
    ): ByteArray = handshake.session.exportKeyingMaterial(label, context, length)

    /** A new [ConnectionStats] snapshot of the connection and its active path; it allocates, so read it per report, not per packet. */
    public val stats: ConnectionStats get() =
        ConnectionStats(
            rtt.min,
            rtt.smoothed,
            rtt.rttVar,
            cc.cwnd,
            cc.bytesInFlight,
            lostPackets,
            loss.ptoCount,
            path.mtu,
            path.id,
            datagramsDropped + datagramsDroppedAbove.load(),
            memoryCeiling(),
            packetsReceived,
            packetsSent,
            bytesReceived,
            bytesSent,
            duplicatesDropped,
            receiver.bufferedCount,
            SpaceId.entries.maxOf {
                loss.space(it).ack.rangeCount
            },
            streams.reassemblyRanges,
            keyPhase?.updates ?: keyUpdatesAtRelease,
            authenticationFailures,
            invalidResets,
            glitch?.spent ?: 0L,
            path.amplification.sent,
            path.amplification.received,
            path.ecn.state,
            ecnCeReceived(),
            ecnCeEvents,
            datagramsDroppedSend,
            datagramsDroppedSocket,
            timers.effectiveIdle(config.maxIdleTimeout, peerIdleMs, pto()),
            newPathsRefused,
            packetsAbandoned,
        )

    /**
     * Test hook: thrown out of the next [handleDatagram] to exercise the endpoint's per-connection isolation. Written on the
     * connection's loop (a runtime test: `ConnectionRuntime.loopDispatcherForTest`) or from the one thread of a sans-IO test.
     */
    internal var testInjectFailure: Throwable? = null

    /** Server: how often the flight was retransmitted ahead of its PTO for a client's Initial probe (RFC 9002 section 6.2.3). */
    internal val earlyFlights: Int get() = earlyFlightCount.toInt()

    /** [earlyFlights], a byte: every connection holds it for good (`IdleFootprintTest`). */
    internal var earlyFlightCount: Byte = 0

    /** Test hook: a deadline in the past that neither the timers nor a poll serve (the loop's stuck-deadline net). */
    internal var testStuckDeadline: Boolean = false

    /** Feeds one received datagram; the buffer is only read during the call. */
    public fun handleDatagram(
        data: PacketBuffer,
        length: Int,
        from: InetSocketAddress,
        ecn: Ecn,
        now: TimeMark,
    ): Unit = handleDatagram(data, length, from, ecn, now, PathId.Initial)

    /** [handleDatagram] for an endpoint with several sockets: [socket] names the one the datagram arrived on. */
    public fun handleDatagram(
        data: PacketBuffer,
        length: Int,
        from: InetSocketAddress,
        ecn: Ecn,
        now: TimeMark,
        socket: PathId,
    ): Unit = handleDatagram(data, length, from, ecn, now, socket, null)

    /**
     * [handleDatagram] with [local], the address of ours the datagram was sent to ([PacketBatch.localAddress]; null when the socket
     * cannot tell): on a server it is part of the path (RFC 9000 section 9), and the path's datagrams leave from it.
     */
    @ExperimentalKuicksilverApi
    public fun handleDatagram(
        data: PacketBuffer,
        length: Int,
        from: InetSocketAddress,
        ecn: Ecn,
        now: TimeMark,
        socket: PathId,
        local: InetSocketAddress?,
    ): Unit = handleDatagram(data, length, from, ecn, now, socket, local, arrivedAt = now)

    /** [handleDatagram] for a datagram the endpoint kept since [arrivedAt], until the connection it belongs to existed. */
    internal fun handleDatagram(
        data: PacketBuffer,
        length: Int,
        from: InetSocketAddress,
        ecn: Ecn,
        now: TimeMark,
        socket: PathId,
        local: InetSocketAddress?,
        arrivedAt: TimeMark,
    ) {
        if (state == ConnectionState.Closed) return
        testInjectFailure?.let {
            testInjectFailure = null
            throw it
        }
        this.now = now
        if (state == ConnectionState.Draining) return
        // RFC 9001 section 6.6: past the integrity limit "not process any more packets"; the bytes still count (amplification), and
        // the close is repeated as in any closing state
        if (state == ConnectionState.Closing &&
            closeFrame?.let { !it.application && it.code == TransportError.AEAD_LIMIT_REACHED } == true
        ) {
            receiver.countOnly(length, from, socket)
        } else {
            receiver.onDatagram(data, length, from, socket, ecn, now, local, arrivedAt)
        }
        if (state ==
            ConnectionState.Closing
        ) {
            val last = timers.lastCloseSent
            if (last == null || now - last >= pto()) closeSent = false
            return
        } // answer with CONNECTION_CLOSE at most once per PTO
        afterInput(now)
    }

    /**
     * Fills [out] with datagrams to send now; returns their number: at most its capacity, and of data at most what the congestion
     * controller and the pacer let go at once ([CongestionController.sendQuantum]). A poll that filled every slot may have more to
     * send, of any kind (data, acknowledgments, probes), so [nextTimeout] is [now] after it, as long as the connection is open: send
     * the batch and poll again, at the same time or a later one, until a poll returns less than the capacity (or 0). After that
     * [nextTimeout] says when the pacer lets the next datagram go. A capacity of 1 therefore works, with more calls. Once the idle
     * deadline has passed it sends nothing, queued data included, until [onTimeout] runs and closes the connection: a packet sent
     * then would restart the idle timer (RFC 9000 section 10.1). IllegalArgumentException for a batch whose slots hold less than
     * 1200 bytes, the size a datagram with an Initial packet must have (section 14.1).
     */
    public fun poll(
        out: PacketBatch,
        now: TimeMark,
    ): Int {
        requireSlots(out)
        releaseCryptoIfDraining() // RFC 9000 section 10.2.2: a draining connection needs no keys
        if (state == ConnectionState.Closed || state == ConnectionState.Draining) return 0
        val n = pollOpen(out, now)
        if (state != ConnectionState.Closed) noteUnservedAcks(n, now)
        return n
    }

    /** [poll] of a connection that is not draining or closed. */
    internal fun pollOpen(
        out: PacketBatch,
        now: TimeMark,
    ): Int {
        // past the idle deadline the connection is idle whatever is queued (RFC 9000 section 10.1): a packet sent now would
        // restart the timer ("when sending an ack-eliciting packet if no other ack-eliciting packets have been sent since
        // last receiving and processing a packet") and keep it; onTimeout closes it. NEVER while closing: the close goes out
        if (idleDeadline() <= now) return 0
        this.now = now
        settleRetired()
        // a reverted path with no connection ID of the peer it may use: nothing can go out on it (RFC 9000 sections 9.3, 9.5), but
        // the PATH_RESPONSEs owed on other paths that hold an ID of their own still leave (section 8.2.2: "MUST respond")
        val activeBlocked = paths.active.waitsForPeerCid
        if (tlsDirty && !activeBlocked) {
            tlsDirty = false
            driveTls(now)
            // keys TLS installed just now replay the packets held for them, and one may carry the peer's CONNECTION_CLOSE:
            // "an endpoint in the draining state MUST NOT send any packets" (RFC 9000 section 10.2.2). The next poll frees the
            // keys, after the application side read the events of this one
            if (state == ConnectionState.Draining || state == ConnectionState.Closed) return 0
        }
        val n = builder.poll(out, now, activeBlocked)
        settleRetired()
        armBlockedRepeat(now)
        if (discardInitialPending) {
            discardInitialPending = false
            discardSpace(SpaceId.Initial)
        }
        if (discardHandshakeKeysAfterPacket) {
            discardHandshakeKeysAfterPacket = false
            discardSpace(SpaceId.Handshake)
        }
        return n
    }

    /** The earliest deadline at which [onTimeout] must run, or null when no timer is armed; ask again after every call into the core. */
    public fun nextTimeout(): TimeMark? {
        val t = nextTimeoutOrNever()
        return if (t == TimeMark.NEVER) null else t
    }

    /** [nextTimeout] without the nullable box: [TimeMark.NEVER] when no timer is armed. */
    public fun nextTimeoutOrNever(): TimeMark = earliestDeadline()

    /**
     * Runs every timer due at [now]: loss detection and PTO, idle, handshake and lifetime limits, path validation, PMTUD, key discard. Call
     * it once [nextTimeout] passed, then [poll]; an early call does nothing harmful. Look at [nextTimeout] after every datagram too, not
     * only when a wait for one timed out: a socket that always has a datagram ready would hold back loss detection, and the handshake and
     * idle limits with it, for as long as a peer or an attacker keeps sending.
     */
    public fun onTimeout(now: TimeMark) {
        runDueTimers(now)
        settleRetired()
    }

    /**
     * Starts a key update (RFC 9001 section 6.1); false while one is not allowed yet: handshake not confirmed, no packet of the
     * current phase acknowledged, or less than 3 x PTO since that acknowledgment (section 6.5; the next [nextTimeout] wakes the caller then).
     */
    public fun initiateKeyUpdate(now: TimeMark): Boolean {
        if (state != ConnectionState.Confirmed) return false
        val kp = keyPhase ?: return false
        this.now = now
        if (kp.initiate(now, pto())) {
            keyUpdateRetryAt = TimeMark.NEVER
            return true
        }
        keyUpdateRetryAt = kp.initiateAllowedAt(pto())
        return false
    }

    /**
     * Queues one PING (RFC 9000 section 19.2) for the next 1-RTT packet, as keep-alive does: an ack-eliciting packet that
     * tests the path for liveness (section 10.1.2), which loss recovery then probes like any other (RFC 9002 section 6.2).
     * False before the handshake completed (the handshake's own retransmissions and probes test the path then) and once
     * the connection is closing.
     */
    internal fun requestPing(): Boolean {
        if (state != ConnectionState.Established && state != ConnectionState.Confirmed) return false
        timers.keepAlivePending = true
        return true
    }

    /** When a refused [initiateKeyUpdate] may succeed (3 x PTO after the confirming ACK): a timer, so a retrying caller is woken. */
    internal var keyUpdateRetryAt = TimeMark.NEVER

    internal val probeScratch = ArrayList<SentPacket>()

    internal var released = false

    /** The TLS session and the packet protectors were freed: at `markClosed`, or once draining ([releaseCryptoIfDraining]). */
    internal var cryptoReleased = false

    /** What the TLS session said when it was freed ([cryptoReleased]); null while it exists. */
    internal var tlsFacts: TlsFacts? = null

    /** The current TLS session's answers, made at the first [tls] call (a getter may run before an initializer here would). */
    private var liveTls: TlsFacts? = null

    /** The TLS session's answers: the session's own while it exists, what it said when freed after. */
    private fun tls(): TlsFacts = tlsFacts ?: liveTls ?: TlsFacts.Live(this).also { liveTls = it }

    /** Test hook: runs once, right before the TLS session and the packet protectors are freed (the session is still usable). */
    internal var beforeCryptoReleaseForTest: (() -> Unit)? = null

    /** [keyPhase]'s key update count when it was freed: the stats keep reporting it. */
    internal var keyUpdatesAtRelease = 0L

    /** True once the TLS session and every packet protector were freed (test hook). */
    internal val cryptoReleasedForTest: Boolean get() = cryptoReleased

    /** True once the connection released everything at its end, its qlog trace included (test hook). */
    internal val releasedForTest: Boolean get() = released

    internal fun isStreamOpenForTest(id: Long): Boolean = streams.isOpen(id)

    /**
     * The next application-visible event, null when there is none; stream events raised by the application's own reads/writes (no datagram
     * involved) are collected here too. Take them all after every call: a kept event holds memory, and one that asks for an answer
     * ([ConnectionEvent.VerifyRequested], [ConnectionEvent.SniRequested], [ConnectionEvent.TrustCommitRequested]) holds the handshake.
     */
    public fun nextEvent(): ConnectionEvent? {
        if (events.isEmpty()) drainStreamEvents()
        val e = events.removeFirstOrNull()
        if (e is ConnectionEvent.Closed) endTold = true
        return e
    }

    /**
     * Frees what the connection holds outside the heap, in any state: its TLS session, its packet keys and the session tickets of
     * [ConnectionEvent.SessionTicket]s nobody took. The state is [ConnectionState.Closed] afterwards; a second call does nothing.
     *
     * A connection that reached [ConnectionState.Closed] freed its session and keys itself, so a loop that serves it to the end needs this
     * only for untaken tickets; one that drops it earlier (a cancelled handshake, a loop that stops) must call it, or that memory stays
     * allocated until the process ends. It says nothing to the peer and raises no [ConnectionEvent.Closed]: call [close] and [poll] first
     * for that. Events queued before stay readable, and so do the certificates and the ALPN. For a connection
     * of an [EndpointCore] call [EndpointCore.remove] instead, which forgets its IDs too and calls this; so does [EndpointCore.close].
     * Never call it from inside a callback of the connection, nor for a [QuicEndpoint]'s connection.
     */
    public fun release() {
        endTold = true
        try {
            for (e in events) if (e is ConnectionEvent.SessionTicket) e.ticket.close()
            events.removeAll { it is ConnectionEvent.SessionTicket }
        } finally {
            markClosed()
        }
    }

    /** The connection carries no application data any more: it is closing, draining or closed. */
    internal val ended: Boolean
        get() = state == ConnectionState.Closing || state == ConnectionState.Draining || state == ConnectionState.Closed

    /**
     * The caller took [ConnectionEvent.Closed]. Until then a call on an [ended] connection does nothing and does not throw: a handler works
     * through the events queued before that one, and the datagram that ended the connection may have brought them. After it, a call that
     * cannot do what it is asked throws.
     */
    private var endTold = false

    /** IllegalStateException once the caller knows that the connection ended ([endTold]). */
    private fun checkEndUntold() = check(!endTold) { "the connection ended${closedReason?.message?.let { ": $it" } ?: ""}" }

    /**
     * IllegalStateException while [ConnectionEvent.TrustCommitRequested] waits for its answer: the application's data does not go to a
     * server whose key may yet be refused. For the public calls only: the coroutine API writes through [streams], after its own commit.
     */
    private fun checkTrustCommitted() =
        check(!trustCommitAwaited) {
            "ConnectionEvent.TrustCommitRequested is not answered: open and write streams after resumeTrustCommit (HandshakeCompleted tells)"
        }

    /**
     * Resumes a handshake paused by [ConnectionEvent.VerifyRequested] with the verdict of `session.verifyPeer`; a rejected chain closes the
     * connection with the TLS alert (CRYPTO_ERROR). [now] is the time of the call, as for every other entry point: the verdict may
     * come long after the last datagram, and the closing period (RFC 9000 section 10.2) runs from it. A verdict that comes after the
     * connection ended (a timeout, a close), or that nobody waits for, is ignored. Call [poll] next: the handshake goes on.
     */
    public fun resumeVerify(
        result: VerifyResult,
        now: TimeMark,
    ) {
        if (ended) return
        this.now = now
        try {
            handshake.resumeVerify(result)
            checkTlsInput()
        } catch (e: QuicWireException) {
            fail(e.code, e.frameType, e.message ?: "", null)
            return
        }
        if (handshake.failed) return
        drainStreamEvents()
    }

    /**
     * [ConnectionEvent.TrustCommitRequested] was raised and not answered: [ConnectionEvent.HandshakeCompleted] is held back and the
     * handshake deadline still runs.
     */
    internal var trustCommitAwaited = false

    /**
     * Answers [ConnectionEvent.TrustCommitRequested] with what `session.commitTrust()` threw, null when it returned. Null raises
     * [ConnectionEvent.HandshakeCompleted]; [TlsException.Verify] (the store has another key for the name by now) closes the connection
     * with the alert of a refused certificate, any other failure with INTERNAL_ERROR. IllegalStateException for null while no
     * commit succeeded (not run, still running, failed, cancelled): the request then stays open, for a repeated commit or the
     * failure. An answer after the connection ended, or that nobody waits for, is ignored. [now] is the time of the call.
     */
    @ExperimentalKuicksilverApi
    public fun resumeTrustCommit(
        failure: Throwable?,
        now: TimeMark,
    ) {
        if (!trustCommitAwaited || ended) return
        if (failure == null) {
            check(!handshake.session.trustCommitPending) { "the key is not stored: session.commitTrust() of the event has to return first" }
        }
        trustCommitAwaited = false
        this.now = now
        when (failure) {
            null -> {
                events += ConnectionEvent.HandshakeCompleted
            }

            is TlsException.Verify -> {
                failAt(
                    now,
                    TransportError.crypto(tlsConfig.refusalAlert(failure.reason)),
                    failure.message ?: "TLS failure",
                    failure,
                )
            }

            else -> {
                failInternal(failure, now)
            }
        }
    }

    /**
     * Resumes a handshake paused by [ConnectionEvent.SniRequested] with the result of `session.selectSni`: the chosen identity
     * answers the ClientHello, or the handshake ends with the selection's TLS alert (CRYPTO_ERROR). Takes [selection] over:
     * one that arrives after the handshake ended, or that nobody waits for, is closed. [now] is the time of the call, as in
     * [resumeVerify].
     */
    public fun resumeSni(
        selection: io.kuicksilver.tls.SniSelection,
        now: TimeMark,
    ) {
        if (released || ended) {
            selection.close()
            return
        }
        this.now = now
        try {
            handshake.resumeSni(selection)
            checkTlsInput()
        } catch (e: QuicWireException) {
            fail(e.code, e.frameType, e.message ?: "", null)
            return
        }
        if (handshake.failed) return
        drainStreamEvents()
    }

    /**
     * Server: the server_name of the ClientHello the configuration's `sniSelector` chose this connection's identity for, null
     * when it carried none or no selector ran (see `QuicTlsSession.sniSelectedFor`).
     */
    @io.kuicksilver.annotations.InternalKuicksilverApi
    public val sniSelectedFor: String? get() = tls().sniSelectedFor

    /** See [io.kuicksilver.quic.idleSentRecords]: the core's side, on the thread that runs the core. */
    internal fun idleSentRecords(): IntArray =
        IntArray(3) { i ->
            val sp = loss.space(SpaceId.entries[i])
            if (!sp.sent.isEmpty() || sp.emptySince != TimeMark.NEVER) -1 else sp.pooledForTest
        }

    /**
     * Opens a local stream and returns its id, or -1 while the peer's stream limit is reached (a STREAMS_BLOCKED goes out, RFC 9000 section
     * 4.6): [ConnectionEvent.StreamsAvailable] tells when to retry. -1 also once the connection ended ([ConnectionEvent.Closed] tells).
     * IllegalStateException while [ConnectionEvent.TrustCommitRequested] is not answered: open streams from
     * [ConnectionEvent.HandshakeCompleted] on.
     */
    public fun openStream(
        bidi: Boolean,
        priority: StreamPriority = StreamPriority.Default,
    ): Long {
        if (ended) return -1
        checkTrustCommitted()
        return streams.open(bidi, priority)
    }

    /**
     * Queues up to [length] bytes of [data] from [offset] on stream [id] and returns how many were taken: fewer (even 0) while the peer's
     * flow-control credit for the stream or the connection is used up (RFC 9000 section 4.1) or `QuicConfig.maxSendBuffer` is full, then
     * [ConnectionEvent.StreamWritable] tells when to retry. [fin] ends the stream once all of them were taken. Call [poll] next: the bytes
     * wait for it. IllegalStateException for a stream we cannot write or one we reset, and for every
     * stream while [ConnectionEvent.TrustCommitRequested] is not answered. Once the connection ended nothing is taken, and after
     * [ConnectionEvent.Closed] was taken from [nextEvent] the call throws IllegalStateException.
     */
    public fun writeStream(
        id: Long,
        data: ByteArray,
        offset: Int,
        length: Int,
        fin: Boolean,
    ): Int {
        checkEndUntold()
        if (ended) return 0
        checkTrustCommitted()
        return streams.write(id, data, offset, length, fin)
    }

    /**
     * Copies up to [length] received bytes of stream [id] into [into] at [offset]: the count, 0 when nothing is readable now (also for a
     * stream this connection does not have, not yet or no longer), -1 at the end (FIN reached or the stream reset). Reading returns
     * flow-control credit to the peer, which the next [poll] sends; IllegalStateException for a send-only stream. What arrived before the
     * connection ended stays readable. A stream the end cut off never gives -1, which would pass for its FIN: 0 until
     * [ConnectionEvent.Closed] was taken from [nextEvent], IllegalStateException after.
     */
    public fun readStream(
        id: Long,
        into: ByteArray,
        offset: Int,
        length: Int,
    ): Int {
        val n = takeStreamBytes(id, into, offset, length)
        if (n == 0) checkEndUntold()
        return n
    }

    /** [readStream] for the coroutine API, which reports a connection's end itself: 0 whenever nothing is readable. */
    internal fun takeStreamBytes(
        id: Long,
        into: ByteArray,
        offset: Int,
        length: Int,
    ): Int {
        streams.smoothedRtt = rtt.smoothed
        return streams.read(id, into, offset, length)
    }

    /**
     * Abandons sending on stream [id] with RESET_STREAM carrying application error [code] (RFC 9000 section 3.1); unsent data is dropped.
     * Nothing happens for an unknown or already reset stream.
     */
    public fun resetStream(
        id: Long,
        code: Long,
    ) {
        streams.reset(id, code)
    }

    /**
     * Abandons sending on stream [id] with RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset): the first [reliableSize]
     * bytes (at most what was written) are still delivered, the rest is dropped. Without `reset_stream_at` from both sides
     * ([QuicConfig.Builder.Expert.resetStreamAt] and the peer's) it is [resetStream]. Nothing happens for an unknown or reset stream.
     */
    @ExperimentalKuicksilverApi
    public fun resetStreamAt(
        id: Long,
        code: Long,
        reliableSize: Long,
    ) {
        streams.resetAt(id, code, reliableSize)
    }

    /**
     * Asks the peer to stop sending on stream [id] with STOP_SENDING carrying [code] (RFC 9000 section 3.5); buffered data is discarded and
     * its credit returned. Nothing happens for an unknown or already stopped stream.
     */
    public fun stopSending(
        id: Long,
        code: Long,
    ) {
        streams.stopSending(id, code)
    }

    /** Changes the send priority of stream [id] for the next packets; ignored for a stream without a sending half. */
    public fun setPriority(
        id: Long,
        priority: StreamPriority,
    ) {
        streams.setPriority(id, priority)
    }

    /** The priority the scheduler sends stream [id] with (a test hook). */
    internal fun priorityForTest(id: Long): StreamPriority? = streams.priorityForTest(id)

    /** See [StreamManager.holdPeerBidiCredit]: peer bidirectional streams keep their credit until [releasePeerStreamCredit]. */
    internal fun holdPeerBidiStreamCredit() {
        streams.holdPeerBidiCredit()
    }

    /** See [StreamManager.releasePeerCredit]. */
    internal fun releasePeerStreamCredit(id: Long) {
        streams.releasePeerCredit(id)
    }

    /** [StreamManager.setGroup]. */
    internal fun setStreamGroup(
        id: Long,
        group: Long,
    ) = streams.setGroup(id, group)

    /** Stream [id] carries a tunnel: it gets a share of the frames whatever its priority (RFC 9218 section 10.1). */
    internal fun markTunnel(id: Long) {
        streams.markTunnel(id)
    }

    /** Closes with an application error (RFC 9000 section 10.2); Initial/Handshake copies carry APPLICATION_ERROR (0x0c) without the reason, the 1-RTT copy the application's code. */
    public fun close(
        code: Long,
        reason: String,
        now: TimeMark,
    ) {
        require(code in 0..((1L shl 62) - 1)) { "error code must be 0..2^62-1" }
        if (state == ConnectionState.Closing || state == ConnectionState.Draining || state == ConnectionState.Closed) return
        this.now = now
        val bytes =
            reason.encodeToByteArray().let {
                it.copyOf(
                    io.kuicksilver.quic.core
                        .utf8Prefix(it, io.kuicksilver.quic.core.MAX_REASON_BYTES),
                )
            }
        // the builder sends 0x1c APPLICATION_ERROR without the reason in Initial/Handshake copies (RFC 9000 section 10.2.3)
        closeFrame = CloseFrame(true, code, 0, bytes)
        enterClosing(QuicException.ConnectionLost.ApplicationClosed(code, reason, Initiator.Local))
    }

    /** Where the peer is (the address datagrams go to). */
    internal val remoteAddress: InetSocketAddress get() = path.remote
    internal var invalidResets = 0L

    internal fun peerResetTokenForTest(seq: Long): ByteArray? = cids.peerTokensForTest().getOrNull(seq.toInt())?.second

    internal fun peerCidsForTest(): List<Pair<ConnectionId, ByteArray?>> = cids.peerTokensForTest()

    // ---- paths (RFC 9000 sections 8.2 and 9) ----

    /** When a packet from the active path's address and socket was last processed (the handshake-time rebind follows an Initial only after a PTO of silence there). */
    internal var lastReceivedOnActivePath: TimeMark = now

    // ---- active migration, client only (RFC 9000 section 9.2) ----

    /**
     * A new, unvalidated path to the server through the socket [socket] (defaults to the path's own id); the runtime binds a DatagramIo to it.
     * Throws [MigrationRefusedException] while the connection may not migrate, IllegalStateException when it ended or has four paths.
     */
    public fun addPath(
        remote: InetSocketAddress,
        now: TimeMark,
        socket: PathId? = null,
    ): PathId {
        check(role == TlsRole.Client) { "only a client migrates (RFC 9000 section 9)" }
        checkEndUntold()
        if (state != ConnectionState.Confirmed) throw MigrationRefusedException(MigrationRefusal.NotConfirmed) // RFC 9000 section 9
        // RFC 9000 section 18.2: disable_active_migration does not cover the preferred address, and once there the client may move on
        if (peerTp?.disableActiveMigration == true && !movedToPreferred) throw MigrationRefusedException(MigrationRefusal.DisabledByPeer)
        // RFC 9000 section 9.5: traffic on a new path to a peer without connection IDs is trivially linkable to the old one
        if (remoteCid.length == 0) throw MigrationRefusedException(MigrationRefusal.ZeroLengthConnectionId)
        this.now = now
        // a preferred address still under validation is probed again from the new path's socket, concurrently with the application's
        // validation of the original address there (RFC 9000 section 9.6.3); from the same socket the application's path replaces it
        val preferredTarget = abandonPreferredProbe()
        val p =
            paths.add(socket, remote, config.congestionController(), config.newPathInitialRtt, evict = false)
                ?: throw IllegalStateException("at most 4 paths")
        p.amplification.validated = true // our own address: nothing to amplify against
        if (preferredTarget != null && p.socket != paths.active.socket &&
            !p.isRemote(preferredTarget)
        ) {
            probePreferredFrom(p, preferredTarget)
        }
        return p.id
    }

    /**
     * Sends a PATH_CHALLENGE on [id]; the outcome arrives as [ConnectionEvent.PathValidated] or [ConnectionEvent.PathFailed]. On a
     * server's path that waits for a connection ID of the client's (its active path after a revert, RFC 9000 section 9.5) nothing
     * can leave: the validation starts once the client gives one, and if none comes within the validation timeout a
     * [ConnectionEvent.PathFailed] with [PathFailureReason.NoSpareConnectionId] reports that the probe gave up, the path keeping
     * its state (validated, and active). The PATH_CHALLENGE leaves no sooner than a PTO after the path's latest one (section
     * 8.2.1, `spaceFirstChallenge`): a probe of a path whose section 9.3.3 validation is deferred honours that deferral, its
     * challenge going at the time the deferred one would have. Once the connection ended no probe starts and no outcome comes; after
     * [ConnectionEvent.Closed] was taken from [nextEvent] the call throws IllegalStateException.
     */
    public fun probePath(
        id: PathId,
        now: TimeMark,
    ) {
        checkEndUntold()
        val p =
            paths.byId(id) ?: throw IllegalStateException("unknown path $id")
        check(p.state != PathState.Closed) { "path $id is closed" }
        if (ended) return
        this.now = now
        if (p.state == PathState.Validating) return
        // a path that waits for a peer connection ID can send no PATH_CHALLENGE (RFC 9000 section 9.5): its validation period starts
        // once it can, as a revert's re-validation does, never while nothing can leave; the probe waits for that up to the
        // validation timeout, as a client's probe waits for an ID (awaitPeerCid), apart from the revert's own re-validation
        if (!p.waitsForPeerCid) {
            startValidation(p)
        } else if (p.probeWaitsUntil == TimeMark.NEVER) {
            p.probeWaitsUntil = now + validationTimeout()
        }
    }

    /**
     * Moves the connection to the validated path [id]; the previous path stays as a fallback. Throws IllegalStateException while no
     * unused peer connection ID is left for it: RFC 9000 section 9.5, "An endpoint MUST NOT reuse a connection ID when sending from
     * more than one local address" (the peer replaces a retired ID within a round trip).
     */
    public fun switchPath(
        id: PathId,
        now: TimeMark,
    ) {
        val p =
            paths.byId(id) ?: throw IllegalStateException("unknown path $id")
        check(p.state == PathState.Validated) { "path $id is ${p.state}, not Validated" }
        this.now = now
        testBeforeSwitch?.invoke(id)
        check(p === paths.active || dcidFor(p) != null) { "no unused connection ID of the peer for path $id yet (RFC 9000 section 9.5)" }
        switchPath(p, PathChangeReason.ActiveMigration, challengeOld = false)
        if (p.preferred) movedToPreferred = true // it took the server's preferred address (RFC 9000 section 9.6.3)
    }

    /** Forgets path [id] (never the active one), and a preferred-address probe sent from its socket. */
    public fun closePath(id: PathId) {
        val p = paths.byId(id) ?: return
        check(p !== paths.active) { "path $id is active" }
        paths.remove(p)
        releasePathCid(p)
        paths.all.firstOrNull { it.carrier === p }?.let {
            paths.remove(it)
            releasePathCid(it)
        }
        forgetSocketIfUnused(p.socket)
        settleRetired()
    }

    /** Glitch tokens spent per frame type (index 31 for anything above; 0 for an undecryptable packet, 1 for a PING flood), for diagnostics. */
    internal val glitchCounts = LongArray(32)

    /**
     * Glitch tokens the peer spent per frame type (index 31 for anything above; 0 for an undecryptable packet, 1 for a PING flood): the
     * live array, for diagnostics only.
     */
    @DelicateKuicksilverApi public val glitchByFrameType: LongArray get() = glitchCounts

    /** Holds [client]; the server-side factory is the `ConnectionCore.Companion.server` extension. */
    public companion object {
        /** The most entries a test-only record of this connection keeps (the latest ones): a peer must not grow it. */
        internal const val TEST_RECORD_LIMIT = 64

        /** NEW_TOKEN tokens a server issues per connection: one at confirmation, one per new client IP after that (as ngtcp2). */
        internal const val MAX_NEW_TOKENS = 4

        /** NEW_TOKEN frames a client keeps per connection; each further one spends a glitch token (RFC 9000 section 21.9). */
        internal const val NEW_TOKENS_KEPT = 8

        /** The longest NEW_TOKEN token a client keeps: the bound it applies to Retry tokens (threat-model 3.3). */
        internal const val MAX_KEPT_TOKEN = 1024

        /** Tickets of a connection that [setApplicationRemembered] still updates (the latest ones). */
        internal const val MAX_TICKETS_UPDATED = 8

        /**
         * A client connection to [remote]; the first [poll] produces the Initial datagrams. [random] supplies its connection IDs,
         * PATH_CHALLENGE data and skipped packet numbers, which nobody may predict (an off-path attacker could forge packets with them):
         * leave the default, a CSPRNG stream of the connection's own (OpenSSL's `RAND_bytes`). Pass another one only in a test, to repeat a run.
         */
        public fun client(
            config: QuicConfig,
            tls: TlsConfig,
            crypto: QuicCrypto,
            remote: InetSocketAddress,
            random: Random = KslRandom.newSource(),
            now: TimeMark,
        ): ConnectionCore = client(config, tls, crypto, remote, random, now, null)

        internal fun client(
            config: QuicConfig,
            tls: TlsConfig,
            crypto: QuicCrypto,
            remote: InetSocketAddress,
            random: Random,
            now: TimeMark,
            resetKey: ResetKey?,
            earlyMode: io.kuicksilver.tls.EarlyDataState = io.kuicksilver.tls.EarlyDataState.Disabled,
            localCid: ConnectionId? = null,
        ): ConnectionCore {
            // the crypto provider validates the rest (TLS version, ALPN, suites)
            require(tls.role == TlsRole.Client) { "client core needs a client TlsConfig" }
            val odcid = ConnectionId(ByteArray(8).also { random.nextBytes(it) })
            // [localCid]: a loop group's client connection carries its loop's routing byte (EndpointCore.connect)
            val scid = localCid ?: ConnectionId(ByteArray(config.connectionIdLength).also { random.nextBytes(it) })
            return ConnectionCore(
                TlsRole.Client,
                config,
                tls,
                crypto,
                remote,
                random,
                now,
                odcid,
                scid,
                odcid,
                config.firstVersion,
                resetKey,
                earlyMode,
                serverEarly = null,
            )
        }
    }
}

/**
 * A server connection from the client's first Initial datagram, or null when the datagram cannot start one (too short,
 * not an Initial, unsupported version). The datagram itself is then fed with [ConnectionCore.handleDatagram]; an
 * endpoint ([EndpointCore]) passes the connection ID it registered in [localCidBytes]. [random] is as in [ConnectionCore.Companion.client].
 *
 * Delicate: a server needs more than this gives. Nothing here tells which connection IDs route to the connection (they change while it
 * lives), limits clients, sends a Retry or a Stateless Reset, or tells a datagram that proves nothing from a client's. [EndpointCore]
 * does all of it: use this only for a single connection between known ends, as a benchmark or a test does.
 */
@DelicateKuicksilverApi
@ExperimentalKuicksilverApi
public fun ConnectionCore.Companion.server(
    config: QuicConfig,
    tls: TlsConfig,
    crypto: QuicCrypto,
    remote: InetSocketAddress,
    random: Random = KslRandom.newSource(),
    now: TimeMark,
    data: PacketBuffer,
    length: Int,
    localCidBytes: ByteArray? = null,
): ConnectionCore? = serverWithKeys(config, tls, crypto, remote, random, now, data, length, localCidBytes, null)

/** A datagram that carries an Initial packet has at least 1200 bytes (RFC 9000 section 14.1), and a slot must hold it. */
internal fun requireSlots(out: PacketBatch) =
    require(out.segmentSize >= MIN_SLOT) { "a PacketBatch to send from needs slots of at least $MIN_SLOT bytes, not ${out.segmentSize}" }

private const val MIN_SLOT = 1200

/** Appends to a test-only record of a connection, dropping the oldest entry beyond [ConnectionCore.TEST_RECORD_LIMIT]. */
internal fun <T> MutableList<T>.recordForTest(value: T) {
    if (size >= ConnectionCore.TEST_RECORD_LIMIT) removeAt(0)
    add(value)
}

/** What both [had] and [caps] allow: a socket that lost a feature, or the features two sockets share. */
@OptIn(ExperimentalKuicksilverApi::class)
internal fun narrowedCaps(
    had: IoCapabilities,
    caps: IoCapabilities,
): IoCapabilities =
    IoCapabilities(
        ecnSend = had.ecnSend && caps.ecnSend,
        ecnReceive = had.ecnReceive && caps.ecnReceive,
        gsoMaxSegments = minOf(had.gsoMaxSegments, caps.gsoMaxSegments),
        gro = had.gro && caps.gro,
        df = had.df && caps.df,
        batch = minOf(had.batch, caps.batch),
    )

/**
 * [ConnectionCore]'s test hooks ([ConnectionCore.pathAdmittedForTest] and the others), one object made by the first hook set. That
 * set makes the object without a lock, so the first sets of two hooks must not race from different threads (one of them could be
 * lost): a test sets its hooks from one thread before the connection runs them, or after the first.
 */
internal class CoreTestHooks {
    var pathAdmitted: ((io.kuicksilver.quic.core.Path) -> Unit)? = null
    var pathRefused: ((io.kuicksilver.quic.recovery.SpaceId, Long) -> Unit)? = null
    var packetStarted: (() -> Unit)? = null
    var packetDone: (() -> Unit)? = null
}
