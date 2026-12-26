// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.quic.VersionProfile
import io.kuicksilver.quic.core.AddressClass
import io.kuicksilver.quic.core.CidRegistrar
import io.kuicksilver.quic.core.acceptPacketTooBig
import io.kuicksilver.quic.core.checkStatelessReset
import io.kuicksilver.quic.core.failInternal
import io.kuicksilver.quic.core.pto
import io.kuicksilver.quic.core.refreshLocalTp
import io.kuicksilver.quic.core.useTicket
import io.kuicksilver.quic.endpoint.AddressTokens
import io.kuicksilver.quic.endpoint.AdmissionQueue
import io.kuicksilver.quic.endpoint.ByteRoute
import io.kuicksilver.quic.endpoint.CidIssuance
import io.kuicksilver.quic.endpoint.CidRoute
import io.kuicksilver.quic.endpoint.ConnectionIdRegistry
import io.kuicksilver.quic.endpoint.LeftAddressIds
import io.kuicksilver.quic.endpoint.QuicLbRoute
import io.kuicksilver.quic.endpoint.QuicLbState
import io.kuicksilver.quic.endpoint.ResetGate
import io.kuicksilver.quic.endpoint.StatelessClose
import io.kuicksilver.quic.endpoint.StatelessRateLimiter
import io.kuicksilver.quic.endpoint.StatelessReset
import io.kuicksilver.quic.endpoint.TokenCheck
import io.kuicksilver.quic.runtime.KslRandom
import io.kuicksilver.quic.wire.ConnectionId
import io.kuicksilver.quic.wire.PacketHeaderCodec
import io.kuicksilver.quic.wire.PacketHeaderView
import io.kuicksilver.quic.wire.PacketType
import io.kuicksilver.quic.wire.RetryPacket
import io.kuicksilver.quic.wire.VersionNegotiationPacket
import io.kuicksilver.tls.ResetKey
import io.kuicksilver.tls.TlsRole
import kotlin.concurrent.Volatile
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * The sans-IO endpoint (ADR-0004): routes datagrams to connections by keyed connection ID, queues client Initials for
 * [ConnectionAdmission], creates server connections in [processPending], and answers unknown versions, forged tokens and
 * unknown short-header CIDs statelessly under a rate limit. One endpoint loop drives it; nothing here is thread-safe.
 *
 * A new client Initial takes two steps: [handleDatagram] runs only the cheap checks (1200 bytes, version, DCID length,
 * reflective source port) and copies the datagram into a bounded queue; the runtime then calls [processPending] once per
 * receive batch, which checks the Retry token, the hard limits and the admission policy, and creates the connection.
 *
 * @property config The endpoint's settings; its `server` decides whether client Initials are admitted at all.
 * @property loopIndex This endpoint's loop in a group (0 for a single loop): the routing byte of every server connection ID it issues
 * (with a QUIC-LB configuration, the loop its IDs hash to).
 */
@ExperimentalKuicksilverApi
public class EndpointCore internal constructor(
    public val config: QuicEndpointConfig,
    internal val random: Random,
    public val loopIndex: Int,
    /** The address tokens of a loop group, shared by its loops (this endpoint is one owner); null makes this endpoint's own. */
    sharedTokens: AddressTokens?,
    /** A group's QUIC-LB state, shared by its loops (this endpoint is one owner); null makes this endpoint's own when it has a `loadBalancer`. */
    sharedLb: QuicLbState? = null,
    /** A group's connection slots, shared by its loops so the limits bound the whole endpoint; null makes this endpoint's own. */
    sharedSlots: io.kuicksilver.quic.endpoint.ConnectionSlots? = null,
) {
    /**
     * An endpoint with its own Retry, NEW_TOKEN and reset keys; [loopIndex][EndpointCore.loopIndex] is its routing byte in a group (0 alone).
     * [random] supplies what nobody may predict, the connection IDs of every connection among it: leave the default, a CSPRNG stream of the
     * endpoint's own (OpenSSL's `RAND_bytes`). Pass another one only in a test, to repeat a run.
     */
    public constructor(
        config: QuicEndpointConfig,
        random: Random = KslRandom.newSource(),
        loopIndex: Int = 0,
    ) : this(config, random, loopIndex, null)

    // [random] is a CSPRNG in production (the runtime passes a per-loop `RAND_bytes` stream): every connection of this endpoint draws its
    // connection IDs, PATH_CHALLENGE data and skipped packet numbers from it directly; tests pass a seeded Random to stay deterministic
    internal val registry = ConnectionIdRegistry(random.nextLong(), random.nextLong())
    internal val connections = ArrayList<ConnectionCore>()
    internal val accepted = ArrayDeque<ConnectionCore>()
    internal val hv = PacketHeaderView()

    internal class Stateless(
        val bytes: ByteArray,
        val to: InetSocketAddress,
        /** Our address the answered datagram was sent to: the answer leaves from it (RFC 9000 section 9); null for the socket's choice. */
        val from: InetSocketAddress?,
    )

    /**
     * Our address the datagram being handled was sent to ([handleDatagram]'s `local`, or that of a queued Initial or early datagram
     * being replayed): connections created from it and the stateless answers to it use it as their local end. Loop thread only.
     */
    internal var rxLocal: InetSocketAddress? = null

    internal val stateless = ArrayDeque<Stateless>()
    internal val vnBuffer: PacketBuffer

    /** One reset key per endpoint (loop), random for the life of the process (RFC 9000 section 10.3; ADR-0003). */
    internal val resetKey: ResetKey

    /** Retry, Version Negotiation and refusals, per address and in total, a second. */
    internal val limiter: StatelessRateLimiter

    /**
     * Stateless Resets, under the same limits but counted apart: after a restart the packets of every connection of the process
     * before draw a reset (RFC 9000 section 10.3), and these must not leave new clients without their Retry.
     */
    internal val resetLimiter: StatelessRateLimiter

    /** QUIC-LB decryptions of unknown IDs for the Stateless Reset gate, per address and in total, a second (the reset limits). */
    private val decryptLimiter: StatelessRateLimiter

    /** Retry and NEW_TOKEN tokens (RFC 9000 section 8.1): a group's, or this endpoint's own; null without a server. */
    internal val addressTokens: AddressTokens?
    internal val queue: AdmissionQueue?

    /** The server's 0-RTT setup (configuration digest and the replay register shared by every loop), or null without 0-RTT. */
    internal val serverEarly: io.kuicksilver.quic.core.ServerEarlyData?

    /** The QUIC-LB configurations (a group's, or this endpoint's own), or null without `loadBalancer`. */
    internal val lb: QuicLbState?

    /** The layout of our connection IDs: making them, the loop that owns one, the reset gate. */
    internal val route: CidRoute

    /** [lb] is this endpoint's own, not a group's: [updateLoadBalancer] may change it. */
    private val ownsLb: Boolean

    /** Times a QUIC-LB configuration's nonces ran out on this loop (`EndpointStats.loadBalancerNoncesExhausted`). */
    internal var lbNoncesExhausted = 0L

    /** Failed tries to reserve QUIC-LB nonces on this loop (`EndpointStats.loadBalancerReservationFailures`). */
    internal var lbReservationFailures = 0L

    init {
        // native memory (the buffers, the keys) is freed only by close(): a constructor that fails part-way frees what it made
        var vn: PacketBuffer? = null
        var rk: ResetKey? = null
        var tokens: AddressTokens? = null
        var q: AdmissionQueue? = null
        var ownLb: QuicLbState? = null
        try {
            vn = PacketBuffer.allocate(1500)
            vnBuffer = vn
            rk = config.crypto.newResetKey()
            resetKey = rk
            limiter = StatelessRateLimiter(config.statelessPerAddressPerSecond, config.statelessTotalPerSecond)
            resetLimiter = StatelessRateLimiter(config.statelessPerAddressPerSecond, config.statelessTotalPerSecond)
            decryptLimiter = StatelessRateLimiter(config.statelessPerAddressPerSecond, config.statelessTotalPerSecond)
            tokens =
                if (config.server == null) {
                    null
                } else {
                    sharedTokens?.also { check(it.retain()) { "the group's address tokens are closed" } }
                        ?: AddressTokens(
                            config.crypto,
                            random,
                            newTokenLifetime = config.server.newTokenLifetime,
                            replayCapacity = config.server.newTokenReplayCapacity,
                        )
                }
            addressTokens = tokens
            q = if (config.server != null) AdmissionQueue(config.initialQueueCap) else null
            queue = q
            serverEarly = config.server?.earlySetup(random)
            // the loops of a group must share one state: one SipHash key names the owner, one view of the configuration
            require(config.loadBalancer == null || config.loops == 1 || sharedLb != null) {
                "a loop group's endpoint cores share one QUIC-LB state: bind the endpoint (QuicEndpoint.bind) rather than building its cores"
            }
            ownLb =
                if (config.loadBalancer == null) {
                    null
                } else {
                    sharedLb?.also { check(it.retain()) { "the group's QUIC-LB state is closed" } }
                        ?: QuicLbState(config.crypto, random, config.loadBalancer, config.loops, config.connectionIdLength)
                }
            lb = ownLb
            ownsLb = sharedLb == null
            route =
                if (ownLb != null) {
                    QuicLbRoute(
                        ownLb,
                        loopIndex,
                        onExhausted = {
                            lbNoncesExhausted++
                            config.logger.emit(LogLevel.Warn) {
                                "QUIC-LB: the nonces of configuration ${lb.routes.current?.config} are spent; " +
                                    "issuing unroutable connection IDs until updateLoadBalancer gives a new configuration"
                            }
                        },
                        onStoreFailed = { e ->
                            lbReservationFailures++
                            config.logger.emit(LogLevel.Warn, e) {
                                "QUIC-LB: the nonce reservation could not be stored; retried after a back-off, and connection IDs " +
                                    "are unroutable once the reserved nonces are used"
                            }
                        },
                    )
                } else {
                    ByteRoute(loopIndex, config.connectionIdLength)
                }
        } catch (e: Throwable) {
            val r = Releaser(e) // what a release throws is suppressed into e
            r.release { ownLb?.close() }
            r.release { q?.close() }
            r.release { tokens?.close() } // this endpoint's own, or its reference to the group's
            r.release { rk?.close() }
            r.release { vn?.close() }
            throw e
        }
    }

    /** 0-RTT datagrams that arrived before the Initial that creates their connection, by DCID (as quic-go: 100 ms, 32 IDs, 31 each). */
    private class EarlyDatagram(
        val bytes: ByteArray,
        val from: InetSocketAddress,
        val local: InetSocketAddress?,
        val ecn: Ecn,
        val at: TimeMark,
    )

    private val earlyPending = LinkedHashMap<String, ArrayList<EarlyDatagram>>()

    private fun dcidKey(
        data: PacketBuffer,
        off: Int,
        len: Int,
    ): String {
        val sb = StringBuilder(len * 2)
        for (i in 0 until len) sb.append((data[off + i].toInt() and 0xff).toString(16).padStart(2, '0'))
        return sb.toString()
    }

    private fun expireEarly(now: TimeMark) {
        val it = earlyPending.entries.iterator()
        while (it.hasNext()) if (now - it.next().value[0].at > EARLY_PENDING_TTL) it.remove()
    }

    private fun bufferEarly(
        data: PacketBuffer,
        length: Int,
        from: InetSocketAddress,
        ecn: Ecn,
        now: TimeMark,
    ) {
        expireEarly(now)
        val key = dcidKey(data, hv.dcidOff, hv.dcidLen)
        val l =
            earlyPending[key]
                ?: if (earlyPending.size >= EARLY_PENDING_IDS) return else ArrayList<EarlyDatagram>().also { earlyPending[key] = it }
        if (l.size >= EARLY_PENDING_PER_ID) return
        l += EarlyDatagram(ByteArray(length).also { data.copyTo(it, 0, 0, length) }, from, rxLocal, ecn, now)
    }

    /** Feeds [core] the 0-RTT datagrams that waited for it under [dcid] (the DCID of the client's first Initial). */
    internal fun replayEarly(
        core: ConnectionCore,
        dcid: ConnectionId,
        now: TimeMark,
    ) {
        if (earlyPending.isEmpty()) return
        val b = dcid.toByteArray()
        val l = earlyPending.remove(b.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }) ?: return
        for (e in l) {
            if (now - e.at > EARLY_PENDING_TTL) continue
            val buf = PacketBuffer.of(e.bytes)
            try {
                deliver(core, buf, e.bytes.size, e.from, e.ecn, now, local = e.local, arrivedAt = e.at)
            } finally {
                buf.close()
            }
        }
    }

    internal val earlyPendingForTest: Int get() = earlyPending.values.sumOf { it.size }

    /** The slots of `maxConnections` and `maxConnectionsPerIp` (client IP, ports ignored); a group's loops share them. */
    internal val slots: io.kuicksilver.quic.endpoint.ConnectionSlots =
        sharedSlots ?: io.kuicksilver.quic.endpoint.ConnectionSlots
            .Local()

    /** The address of the slot [acquire][io.kuicksilver.quic.endpoint.ConnectionSlots.acquire]d for the Initial being admitted, until a connection takes it. */
    internal var pendingSlot: AddressClass.IpKey? = null

    /** When the logger was last told that a connection could not be set up ([setupFailed]). */
    internal var setupFailureWarned: TimeMark = TimeMark.NEVER
    internal var statelessResets = 0L
    internal var statelessRateLimited = 0L
    internal var retriesSent = 0L
    internal var invalidTokens = 0L
    internal var newTokensIssued = 0L
    internal var newTokensAccepted = 0L
    internal var newTokensRejected = 0L
    internal var initialsDropped = 0L

    /** Client Initials answered with CONNECTION_REFUSED because the accept queue was full (RFC 9000 section 5.2.2). */
    @Volatile internal var acceptQueueRefusals = 0L
    internal var versionNegotiations = 0L
    internal var admissionContractViolations = 0L
    internal var connectionsCreated = 0L

    // ---- observability (EndpointStats): plain counters, the loop's thread only ----
    internal var refusedAdmission = 0L
    internal var refusedLimits = 0L
    internal var refusedShutdown = 0L
    internal var droppedQueue = 0L
    internal var droppedUndecryptable = 0L
    internal var droppedStateless = 0L

    /** The refusals waiting for `ConnectionListener.onRefused`; null without a listener, so nothing is recorded then. */
    internal val refusals: io.kuicksilver.quic.endpoint.RefusalReports? =
        if (config.listener != null && config.server != null) {
            io.kuicksilver.quic.endpoint
                .RefusalReports()
        } else {
            null
        }

    /** [refusals] at [now]: reporting only, what the client is sent does not depend on it. */
    @OptIn(ExperimentalKuicksilverApi::class)
    internal fun refused(
        remote: InetSocketAddress,
        reason: RefusalReason,
        now: TimeMark,
    ) {
        refusals?.record(remote, reason, now.nanos)
    }

    /**
     * The address family the endpoint's socket cannot set DF for ([DatagramIo.noDontFragmentFamily]): a client Initial from it is dropped
     * before any state (no Retry, no Version Negotiation), as nothing could answer it without DF (RFC 9000 section 14).
     */
    internal var noDfFamily: IpFamily? = null

    /** Set by `QuicEndpoint.shutdown`: every new client Initial is refused with CONNECTION_REFUSED, statelessly (RFC 9000 section 10.2.3). */
    @Volatile internal var shuttingDown = false
    internal var testForgeRetryScidInTp = false

    /** Test hook: connections examined as Stateless Reset candidates by the last unknown short header. */
    internal var resetCandidatesExaminedForTest = 0

    /** Test hook: after a Retry, answer with a fresh SCID instead of reusing the Retry SCID (what ngtcp2 and quinn do), the Retry SCID staying an alias for the client's Initials. */
    internal var testFreshCidAfterRetry = false
    internal val cidLength: Int get() = config.connectionIdLength

    /**
     * Server connections the application has not taken yet, which `acceptQueue` bounds: those made and not returned by [nextAccepted]; the
     * endpoint loop puts its own count here, of connections that completed their handshake and wait for `accept()`.
     */
    internal var acceptBacklog: () -> Int = { accepted.size }
    private val registrar =
        object : CidRegistrar {
            override fun add(
                cid: ConnectionId,
                core: ConnectionCore,
            ) = registry.add(cid, core)

            override fun remove(cid: ConnectionId) {
                val owner = registry.owner(cid)
                registry.remove(cid)
                route.release(cid)
                if (owner != null && owner.leftOriginalAddress) rememberLeftAddress(cid, owner)
            }

            override fun contains(cid: ConnectionId): Boolean = registry.contains(cid)
        }

    /** Connections this endpoint holds, in any state, until they are closed and removed. */
    public val connectionCount: Int get() = connections.size

    /** Client Initials copied in by [handleDatagram] and not yet decided by [processPending]. */
    public val pendingInitials: Int get() = queue?.size ?: 0

    /** Counters since the endpoint started. */
    public val stats: EndpointStats get() =
        EndpointStats(
            initialsDropped = initialsDropped,
            retriesSent = retriesSent,
            invalidTokens = invalidTokens,
            versionNegotiations = versionNegotiations,
            statelessResets = statelessResets,
            statelessRateLimited = statelessRateLimited,
            admissionContractViolations = admissionContractViolations,
            connectionsCreated = connectionsCreated,
            connectionsActive = connections.size.toLong(),
            connectionsRefusedAcceptQueue = acceptQueueRefusals,
            connectionsRefusedAdmission = refusedAdmission,
            connectionsRefusedLimits = refusedLimits,
            connectionsRefusedShutdown = refusedShutdown,
            datagramsDroppedQueue = droppedQueue,
            datagramsDroppedUndecryptable = droppedUndecryptable,
            datagramsDroppedStateless = droppedStateless + droppedPreferredDown,
            newTokensIssued = newTokensIssued,
            newTokensAccepted = newTokensAccepted,
            newTokensRejected = newTokensRejected,
            ptbAccepted = ptbAccepted,
            ptbIgnored = ptbIgnored,
            preferredAddressFailures = preferredAddressFailures,
            loadBalancerNoncesExhausted = lbNoncesExhausted,
            loadBalancerReservationFailures = lbReservationFailures,
            loadBalancerNoncesWasted = (route as? QuicLbRoute)?.wasted ?: 0L,
            connectionsRefusedUnreported = refusals?.unreported ?: 0L,
        )

    /**
     * A new client connection to [remote]; its first [ConnectionCore.poll] produces the Initial datagrams. Throws
     * [QuicException.ConnectionLost.Internal] when 16 draws of its connection ID all hit one this endpoint already routes (RFC 9000
     * section 10.3.2; only likely with a short `connectionIdLength` and many connections), IllegalStateException after [close].
     *
     * No session ticket and no address-validation token goes into it: [client]'s `tokenStore` is not used, and with `earlyData` the
     * connection reports tickets ([ConnectionEvent.SessionTicket]) and sends no 0-RTT. [EarlyDataState.Required][io.kuicksilver.tls.EarlyDataState.Required]
     * could therefore never be met and is refused with IllegalArgumentException. [QuicEndpoint] does all three.
     */
    public fun connect(
        client: QuicClientConfig,
        remote: InetSocketAddress,
        now: TimeMark,
    ): ConnectionCore {
        require(client.earlyData != io.kuicksilver.tls.EarlyDataState.Required) {
            "EarlyDataState.Required needs a session ticket, which EndpointCore.connect cannot take: use QuicEndpoint for 0-RTT"
        }
        return open(client, remote, now)
    }

    private fun open(
        client: QuicClientConfig,
        remote: InetSocketAddress,
        now: TimeMark,
    ): ConnectionCore {
        check(!closed) { "the endpoint is closed" }
        // the endpoint is the one place for the connection ID length and the qlog sink
        val own = client.quic.withEndpoint(cidLength, config.qlog)
        // RFC 9002 section 6.2.2: a connection to a server this endpoint already measured starts from that RTT, so a lost first flight
        // is probed at about 3 x that RTT instead of 1 s, 2 s, 4 s ... (a peer like quic-go drops a half-open connection after 5 s of silence)
        val quic = rttMemory[AddressClass.addrKey(remote)]?.let { own.withInitialRtt(it) } ?: own
        // the endpoint's CSPRNG itself: a child Random(seed) would let an observer recover the 64-bit seed from two cleartext CIDs
        // in a group the server's answers may land on another loop's socket: the routing byte in our CIDs brings them back
        // an ID no connection of this loop routes now (RFC 9000 section 10.3.2); a collision, rare, costs a second core
        var draws = 0
        var core: ConnectionCore
        while (true) {
            val scid = if (grouped) route.newCid(random, client = true) else null
            core = ConnectionCore.client(quic, client.tls, config.crypto, remote, random, now, resetKey, client.earlyData, scid)
            if (!registry.contains(core.localCid)) break
            core.release()
            if (++draws == io.kuicksilver.quic.core.ConnectionIdManager.UNIQUE_DRAWS) {
                throw QuicException.ConnectionLost.Internal("no connection ID of length $cidLength left unused on this endpoint loop")
            }
        }
        attach(core)
        connectionsCreated++
        return core
    }

    /** [connect] resuming [ticket] (consumed) for 0-RTT when [client] allows early data. */
    internal fun connect(
        client: QuicClientConfig,
        remote: InetSocketAddress,
        now: TimeMark,
        ticket: io.kuicksilver.tls.QuicSessionTicket?,
    ): ConnectionCore {
        val core = open(client, remote, now)
        if (ticket != null) {
            if (client.earlyData == io.kuicksilver.tls.EarlyDataState.Disabled) ticket.close() else core.useTicket(ticket)
        }
        return core
    }

    /** Test hook: server connections hold their NEW_CONNECTION_ID frames (ConnectionIdManager.holdNewCidsForTest). */
    internal var testHoldNewConnectionIds = false

    /**
     * A loop group: the peers' reset tokens of every loop's connections, each with its loop, so a Stateless Reset reaches the
     * loop whose connection it ends (RFC 9000 section 10.3.1), whichever loop's socket it arrived on ([ownerLoop]) or
     * through the receiver of the socket they share. Set before the core takes its first connection; null otherwise.
     */
    internal var peerResetTokens: io.kuicksilver.quic.endpoint.ResetTokenIndex? = null

    private val tokenSink: io.kuicksilver.quic.core.PeerTokenSink? by lazy {
        val index = peerResetTokens ?: return@lazy null
        object : io.kuicksilver.quic.core.PeerTokenSink {
            override fun added(token: ByteArray) = index.add(token, loopIndex)

            override fun removed(token: ByteArray) = index.remove(token, loopIndex)
        }
    }

    internal fun attach(
        core: ConnectionCore,
        issuance: CidIssuance = CidIssuance.Full,
        /** Admission reserved the connection's slot ([pendingSlot]): it takes that one instead of a new one. */
        slotReserved: Boolean = false,
    ) {
        core.registrar = registrar
        tokenSink?.let { sink ->
            core.cids.forEachPeerToken(sink::added)
            core.cids.peerTokens = sink
        }
        if (testHoldNewConnectionIds && core.role == TlsRole.Server) core.cids.holdNewCidsForTest = true
        registry.add(core.localCid, core)
        if (!slotReserved) slots.acquireUnchecked() // a client connection: counted, past the limits
        connections += core
        // the slot is the connection's from the moment remove() can find it: a failure before this point leaves a reserved
        // slot to admission, which gives it back
        core.holdsSlot = true
        if (slotReserved) pendingSlot = null
        markDirty(core)
        // rotated IDs route and reset like the first one
        if (core.role == TlsRole.Client && grouped) core.cids.generator = { r -> route.newCid(r, client = true) }
        if (core.role == TlsRole.Server) {
            val cids = core.cids
            // an unroutable ID never goes out in a NEW_CONNECTION_ID (draft-ietf-quic-load-balancers-21 section 3.2: one ID
            // over the life of the connection): once the nonces are spent the connection stops handing out IDs
            // plaintext IDs only one per configuration change (section 9): the change's own NEW_CONNECTION_ID brings it
            // ([reissueSource]), so the replacements of a connection that had the full set stop here
            cids.generator = { r ->
                val i = route.issue(r, client = false)
                when {
                    i.issuance == CidIssuance.SingleNoMigration && cids.localCount > 0 -> {
                        if (i.temporary) {
                            // a reservation not stored: the missing IDs go out once nonces are reserved again
                            cids.keepFillPending()
                            issueRetry += core
                        } else {
                            cids.stopIssuing() // spent
                        }
                        null
                    }

                    i.issuance == CidIssuance.Single && cids.localCount > 0 -> {
                        cids.limitToSingle()
                        null
                    }

                    else -> {
                        i.cid
                    }
                }
            }
            // a configuration change: the mode follows the ID it actually makes (section 9: plaintext, one per change)
            cids.reissueSource = { r ->
                val i = route.issue(r, client = false)
                when (i.issuance) {
                    CidIssuance.Full -> {
                        cids.allowMultiple()
                        i.cid
                    }

                    CidIssuance.Single -> {
                        cids.limitToSingle()
                        i.cid
                    }

                    CidIssuance.SingleNoMigration -> {
                        if (i.temporary) {
                            cids.keepReissuePending()
                            issueRetry += core
                        } else {
                            cids.stopIssuing()
                        }
                        null
                    }
                }
            }
            when (issuance) {
                CidIssuance.Full -> {}

                CidIssuance.Single -> {
                    cids.limitToSingle()
                }

                CidIssuance.SingleNoMigration -> {
                    cids.limitToSingle()
                    core.unroutableCid = true
                }
            }
        }
        syncRemotes(core)
        core.paths.onRemotesChanged = { syncRemotes(core) }
    }

    /**
     * Connections by every peer address one of their paths sends to: the Stateless Reset candidates for a datagram that no connection
     * takes are those at its source (RFC 9000 section 10.3.1: "all stateless reset tokens associated with the remote address on which
     * the datagram was received", for "remote addresses for datagrams it has recently sent": a path under validation, the preferred
     * address being probed and the old address being revalidated included), and a Packet Too Big is matched among them.
     */
    internal val byRemote = HashMap<AddressClass.AddrKey, ArrayList<ConnectionCore>>()

    /** Lists [core] in [byRemote] under the peer address of each of its paths, and nowhere else. Runs only when its paths change. */
    private fun syncRemotes(core: ConnectionCore) {
        val keys = core.registeredRemotes
        val all = core.paths.all
        var i = 0
        while (i < keys.size) {
            val k = keys[i]
            if (all.none { AddressClass.addrKey(it.remote) == k }) {
                unlist(core, k)
                keys.removeAt(i)
            } else {
                i++
            }
        }
        for (p in all) {
            val k = AddressClass.addrKey(p.remote)
            if (k !in keys) {
                keys += k
                byRemote.getOrPut(k) { ArrayList(1) } += core
            }
        }
    }

    private fun unlist(
        core: ConnectionCore,
        k: AddressClass.AddrKey,
    ) {
        byRemote[k]?.let { l ->
            l.remove(core)
            if (l.isEmpty()) byRemote.remove(k)
        }
    }

    // ---- dirty connections: the loop polls only connections something happened to since its last flush ----
    internal val dirty = ArrayList<ConnectionCore>()

    /**
     * The connections to poll: those a datagram reached, that were made or that [markDirty] named since [clearDirty]. The list is a copy,
     * so connections can be [remove]d while it is walked. Take it, call [clearDirty], then serve each: a connection marked meanwhile
     * is then in the next list, while a [clearDirty] after the round would forget it.
     */
    public val dirtyConnections: List<ConnectionCore> get() = dirty.toList()

    /**
     * Puts [core] on [dirtyConnections] so the next round polls it; call it after touching a connection from outside [handleDatagram]
     * (a write, [ConnectionCore.onTimeout], a verdict).
     */
    public fun markDirty(core: ConnectionCore) {
        if (!core.dirty) {
            core.dirty = true
            dirty += core
        }
    }

    /** Empties [dirtyConnections]; call it after taking the list and before serving the connections on it. */
    public fun clearDirty() {
        for (i in 0 until dirty.size) dirty[i].dirty = false
        dirty.clear()
    }

    /** The preferred-address sockets failed ([io.kuicksilver.quic.runtime.EndpointLoop]): new connections no longer get the offer. */
    internal var preferredDown = false
    internal var preferredAddressFailures = 0L

    /** Datagrams that arrived for the preferred address after it went down (forwarded by another loop before it knew): dropped. */
    internal var droppedPreferredDown = 0L

    internal var ptbAccepted = 0L
    internal var ptbIgnored = 0L
    private var ptbWindowStart = TimeMark.NEVER
    private var ptbInWindow = 0

    /**
     * An ICMP Packet Too Big the socket [socket] reported (RFC 8899 section 4.6, RFC 9000 section 14.2.1; threat-model 3.16): [quote]
     * holds the first [len] bytes of the datagram the message says was too large, [to] where it went, [mtu] the IP packet size the
     * message reports. ICMP is spoofable, so it is a hint only: at most [PTB_PER_SECOND] a second are looked at, the UDP payload left
     * by [mtu] must be at least 1200 bytes, and the connection to [to] must recognise the quote as one of its packets on its active
     * path ([acceptPacketTooBig]). Counted in `EndpointStats.ptbAccepted` / `ptbIgnored`.
     */
    internal fun handlePacketTooBig(
        quote: ByteArray,
        len: Int,
        to: InetSocketAddress,
        mtu: Int,
        now: TimeMark,
        socket: PathId,
    ) {
        if (ptbWindowStart == TimeMark.NEVER || now - ptbWindowStart >= 1.seconds) {
            ptbWindowStart = now
            ptbInWindow = 0
        }
        if (++ptbInWindow > PTB_PER_SECOND) {
            ptbIgnored++
            return
        }
        val payload = mtu - if (AddressClass.ipBytes(to).size == 4) 28 else 48 // IPv4 + UDP headers, IPv6 + UDP headers
        if (payload < 1200 || len <= 0 || len > quote.size) { // below QUIC's minimum: "MUST ignore" (RFC 9000 section 14.2.1)
            ptbIgnored++
            return
        }
        val l = byRemote[AddressClass.addrKey(to)]
        if (l != null) {
            for (i in l.indices) {
                val c = l[i]
                if (c.acceptPacketTooBig(quote, len, to, payload, socket)) {
                    ptbAccepted++
                    markDirty(c)
                    return
                }
            }
        }
        ptbIgnored++
    }

    /** The connection to [from] whose peer token ends the datagram (a Stateless Reset, RFC 9000 section 10.3.1), or null. */
    private fun statelessResetFor(
        data: PacketBuffer,
        length: Int,
        from: InetSocketAddress,
        now: TimeMark,
    ): ConnectionCore? {
        resetCandidatesExaminedForTest = 0
        if (length < StatelessReset.MIN_SIZE) return null
        val l =
            byRemote[AddressClass.addrKey(from)] ?: return null
        for (i in l.indices) {
            val c = l[i]
            resetCandidatesExaminedForTest++
            if (c.checkStatelessReset(data, length, from, now)) {
                markDirty(c)
                return c
            }
        }
        return null
    }

    /**
     * The loop that owns the connection a datagram belongs to: another loop with a connection whose peer's reset token ends the
     * datagram (a Stateless Reset, RFC 9000 section 10.3: its connection ID is random), else from its DCID in our format ([CidRoute.ownerLoop]: the routing
     * byte, or with a QUIC-LB configuration the loop the ID hashes to), or -1: a client endpoint, a DCID
     * not in our format, or a long header naming this loop or no loop of the group (an Initial is then admitted where it lands). The endpoint runtime forwards a datagram whose owner is another
     * loop: a flow the kernel hashed onto this socket after a rebind, or the answer to a group's client connection ([connect]),
     * which the kernel hashes onto any loop's socket from the first Initial on, a Version Negotiation packet included.
     */
    public fun ownerLoop(
        data: PacketBuffer,
        length: Int,
    ): Int {
        if (config.server == null) return -1
        val reset = resetOwner(data, length)
        if (reset >= 0) return reset
        if (!PacketHeaderCodec.parse(data, 0, length, cidLength, hv)) return -1
        val owner = route.ownerLoop(data, hv.dcidOff, hv.dcidLen)
        if (hv.type != PacketType.OneRtt) return if (routedElsewhere(owner)) owner else -1
        return owner
    }

    /** The other loop of the group with a connection whose peer's reset token ends the datagram, or -1 ([peerResetTokens]). */
    private fun resetOwner(
        data: PacketBuffer,
        length: Int,
    ): Int = peerResetTokens?.loopOf(data, length, except = loopIndex) ?: -1

    /** In a group, connection IDs of client connections carry the routing byte too ([connect]), not only those of server connections. */
    private val grouped: Boolean get() = config.loops > 1

    /**
     * The parsed long-header DCID is in our format and names another existing loop of the group: one of its client
     * connections (the server's Initial, Handshake or Retry hashed onto this socket), or a new client whose DCID names it
     * (its retransmits name it too, so it is admitted there consistently). One naming no loop is admitted where it lands.
     */
    private fun routedElsewhere(owner: Int): Boolean = grouped && owner >= 0 && owner != loopIndex && owner < config.loops

    /**
     * Routes one datagram; returns the connection that took it, or null when it was dropped, answered statelessly ([pollStateless]) or
     * queued as a new client Initial (those become connections in [processPending]). After [close] every datagram is dropped.
     */
    public fun handleDatagram(
        data: PacketBuffer,
        length: Int,
        from: InetSocketAddress,
        ecn: Ecn,
        now: TimeMark,
    ): ConnectionCore? = handleDatagram(data, length, from, ecn, now, PathId.Initial)

    /** [handleDatagram] for a datagram that arrived on the client socket [socket] of a migrating connection (RFC 9000 section 9). */
    public fun handleDatagram(
        data: PacketBuffer,
        length: Int,
        from: InetSocketAddress,
        ecn: Ecn,
        now: TimeMark,
        socket: PathId,
    ): ConnectionCore? = handleDatagram(data, length, from, ecn, now, socket, null)

    /**
     * [handleDatagram] with [local], the address of ours the datagram was sent to ([PacketBatch.localAddress]; null when the socket
     * cannot tell). A server keeps it as the local end of the path the datagram opens or belongs to (RFC 9000 section 9: a path is
     * the 4-tuple) and sends that path's datagrams, and any stateless answer to this one, from it: on a wildcard bind of a
     * multi-address host, a VIP or behind IPVS-DR the client hears back from the address it sent to.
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
    ): ConnectionCore? {
        if (closed) return null
        rxLocal = local
        noteClock(now)
        if (!PacketHeaderCodec.parse(data, 0, length, cidLength, hv)) {
            // RFC 9000 section 10.3: a reset may come in another version's long header that v1 cannot parse
            statelessResetFor(data, length, from, now)?.let { return it }
            if (resetOwner(data, length) >= 0) return null // the group forwards it (ownerLoop)
            droppedUndecryptable++
            return null
        }
        // a Version Negotiation packet goes to the connection its DCID names, like any packet: a client connection acts on it
        // (RFC 9000 section 6.2), also on an endpoint that has a server configuration; a server connection ignores it
        registry.lookup(data, hv.dcidOff, hv.dcidLen)?.let {
            deliver(it, data, length, from, ecn, now, socket)
            return it
        }
        // no DF towards that family (RFC 9000 section 14): nothing could answer it, so no state and no stateless answer of any
        // kind (Stateless Reset, Retry, Version Negotiation, a refusal) is queued or spends a limiter's budget
        if (noDfFamily != null && ipFamilyOf(from) == noDfFamily) {
            droppedStateless++
            return null
        }
        // the preferred socket serves connections only: no new connection, no stateless answer (RFC 9000 section 9.6); but a Stateless
        // Reset for a connection there is compared first, as anywhere ("the comparison MUST be performed when the first packet in an
        // incoming datagram either cannot be associated with a connection or cannot be decrypted", section 10.3.1)
        if (socket == PREFERRED_SOCKET) {
            statelessResetFor(data, length, from, now)?.let { return it }
            if (resetOwner(data, length) >= 0) return null // the group forwards it (ownerLoop)
            droppedStateless++
            return null
        }
        if (hv.isVersionNegotiation) {
            // for no connection here: nothing acts on it (section 6.2 has a client take one only for its own connection
            // IDs, and no server answers one). In a group it may be another loop's client connection's: the group forwards
            // it by its DCID (ownerLoop), and that loop counts it if it is nobody's
            if (!(grouped && routedElsewhere(route.ownerLoop(data, hv.dcidOff, hv.dcidLen)))) droppedStateless++
            return null
        }
        // RFC 9000 section 10.3: an unknown DCID is either a Stateless Reset for one of our connections to that peer (any header
        // form: "endpoints MUST treat any packet ending in a valid stateless reset token as a Stateless Reset"), or, in a short
        // header, a reason to send one. In a group it may be for another loop's connection: the group forwards it by the token
        // (ownerLoop), whatever the random bytes in its place of a DCID look like here
        statelessResetFor(data, length, from, now)?.let { return it }
        if (resetOwner(data, length) >= 0) return null
        if (hv.type != PacketType.OneRtt && grouped && routedElsewhere(route.ownerLoop(data, hv.dcidOff, hv.dcidLen))) {
            return null
        } // another loop's: the group forwards it (ownerLoop)
        if (hv.type == PacketType.OneRtt && hv.dcidLen == cidLength && leftAddressIds.contains(data, hv.dcidOff, hv.dcidLen, now)) {
            resetsWithheldLeftAddress++
            return null
        }
        if (hv.type == PacketType.OneRtt) {
            // only for an ID this loop issued (threat-model 3.4); with QUIC-LB also our server ID under the current or previous
            // configuration, which decrypts: only while the reset limit would let the answer out, and within a budget of
            // decryptions of its own (per address and in total, a second)
            if (config.server != null && length > StatelessReset.MIN_SIZE && route.resetCandidate(data, hv.dcidOff, hv.dcidLen)) {
                val gate =
                    if (resetLimiter.wouldAllow(from, now)) {
                        route.mayReset(data, hv.dcidOff, hv.dcidLen) { decryptLimiter.allow(from, now) }
                    } else {
                        ResetGate.RateLimited
                    }
                if (gate == ResetGate.RateLimited || (gate == ResetGate.Yes && !resetLimiter.allow(from, now))) {
                    statelessRateLimited++
                    droppedStateless++
                    return null
                }
                if (gate == ResetGate.Yes) {
                    val token = ByteArray(16)
                    resetKey.token(data, hv.dcidOff, hv.dcidLen, token, 0)
                    val n = StatelessReset.write(vnBuffer, token, length, random)
                    if (n > 0) {
                        val bytes = ByteArray(n)
                        vnBuffer.copyTo(bytes, 0, 0, n)
                        stateless += Stateless(bytes, from, rxLocal)
                        statelessResets++
                        return null
                    }
                }
            }
            if (!foreignCid(data)) droppedStateless++
            return null
        }
        val server =
            config.server ?: run {
                droppedStateless++
                return null
            }
        if (hv.type == PacketType.ZeroRtt && serverEarly != null && !hv.unsupportedVersion) {
            bufferEarly(data, length, from, ecn, now)
            return null
        } // its Initial may still wait in the admission queue, or be reordered behind it (RFC 9000 section 17.2.3)
        // ---- cheap checks before anything is remembered about this datagram (threat-model 3.2) ----
        if (length < 1200) {
            droppedStateless++
            return null
        }
        if (hv.unsupportedVersion || VersionProfile.of(hv.version)?.let { it !in server.quic.versions } != false) {
            if (hv.type == PacketType.Initial ||
                hv.unsupportedVersion
            ) {
                queueVersionNegotiation(data, length, from, server.quic, now)
            } else {
                droppedStateless++
            }
            return null
        }
        if (hv.type != PacketType.Initial || hv.dcidLen < 8) {
            if (!foreignCid(data)) droppedStateless++
            return null
        }
        if (from.port == 0) {
            initialsDropped++
            droppedStateless++
            return null
        } // no socket answers port 0 and the kernel refuses the reply (EINVAL): a spoofed Initial must not cost a send
        if (config.rejectInitialFromReflectivePorts && AddressClass.isReflectivePort(from.port)) {
            initialsDropped++
            droppedStateless++
            return null
        } // threat-model 3.1: silence to a reflection source
        if (!queue!!.offer(data, length, from, ecn, now, rxLocal)) {
            initialsDropped++
            droppedQueue++
        } // the queue is bounded; overflow is a drop
        return null
    }

    /**
     * Decides up to [max] queued client Initials: a duplicate of a connection created meanwhile is routed to it;
     * a forged or expired Retry token is refused with INVALID_TOKEN; a full accept queue, `maxConnections` and
     * `maxConnectionsPerIp` refuse with CONNECTION_REFUSED; then [QuicEndpointConfig.Builder.admission] decides, and a client it
     * allows gets a Retry for one of the last places of the two limits unless a token proved its address. Returns the number of connections created.
     * A connection that cannot be set up (its TLS session, its keys) costs its own Initial, refused with CONNECTION_REFUSED:
     * the call goes on with the next one and never throws for it.
     * The runtime calls it after every receive batch; what it leaves waits for the next one.
     */
    public fun processPending(
        now: TimeMark,
        max: Int = 64,
    ): Int {
        if (closed) return 0
        noteClock(now)
        retryPendingIssues()
        val q = queue ?: return 0
        if (q.size == 0) return 0
        // one scan per batch, not per attempt: handshakes in flight and the bytes they hold
        var inflight = 0
        var handshakeBuffer = 0L
        for (i in connections.indices) {
            val c = connections[i]
            if (c.role == TlsRole.Server &&
                (c.state == ConnectionState.Handshaking || c.state == ConnectionState.Established)
            ) {
                inflight++
                handshakeBuffer +=
                    c.handshakeBufferBytes
            }
        }
        var created = 0
        var n = 0
        val saved = rxLocal // the datagram being handled, if any, keeps its own local address after the drain
        try {
            while (n < max) {
                val e = q.poll() ?: break
                n++
                try {
                    rxLocal = e.local
                    if (admitOne(e, now, inflight, handshakeBuffer)) {
                        created++
                        inflight++
                    }
                } catch (t: Throwable) {
                    // sans-IO and not suspending: a CancellationException here came out of code the attempt calls, as in [deliver]
                    setupFailed(e, t, now)
                } finally {
                    q.recycle(e)
                }
            }
        } finally {
            rxLocal = saved
        }
        return created
    }

    /** The parsed DCID is in our server format and owned by another loop: a group forwards it there, it is not dropped. */
    private fun foreignCid(data: PacketBuffer): Boolean =
        config.server != null && route.ownerLoop(data, hv.dcidOff, hv.dcidLen).let { it >= 0 && it != loopIndex }

    /** One connection's failure stays its own: an exception out of the core closes that connection, never the endpoint. */
    internal fun deliver(
        core: ConnectionCore,
        data: PacketBuffer,
        length: Int,
        from: InetSocketAddress,
        ecn: Ecn,
        now: TimeMark,
        socket: PathId = PathId.Initial,
        local: InetSocketAddress? = rxLocal,
        arrivedAt: TimeMark = now,
    ) {
        markDirty(core)
        try {
            core.handleDatagram(data, length, from, ecn, now, socket, local, arrivedAt)
        } catch (
            e: Throwable,
        ) {
            // sans-IO and not suspending: a CancellationException here came out of code the connection calls (a crypto provider)
            core.failInternal(e, now)
        }
    }

    private companion object {
        val EARLY_PENDING_TTL = kotlin.time.Duration.parse("100ms")
        const val EARLY_PENDING_IDS = 32
        const val EARLY_PENDING_PER_ID = 31

        /** Server addresses whose last RTT a client endpoint remembers. */
        const val RTT_MEMORY = 256

        /** IDs of moved connections an endpoint keeps from Stateless Resets on the original address ([leftAddressIds]). */
        const val LEFT_ADDRESS_IDS = 1024

        /**
         * How long [leftAddressIds] keeps an ID of a connection with no idle timeout on either side (at least 3 x PTO): such a
         * connection may last for ever, the memory may not. QuicConfig's default idle timeout, far past any reordering the
         * connection's loss recovery tolerates (RFC 9002 section 6.1: packets are declared lost within about an RTT), so a datagram
         * delayed longer is not one the client still waits for.
         */
        val LEFT_ADDRESS_FALLBACK_TTL = 30.seconds

        /** ICMP Packet Too Big messages an endpoint looks at per second; the rest are only counted. */
        const val PTB_PER_SECOND = 64
    }

    private var tokensReleased = false
    private var lbReleased = false

    /** The QUIC-LB configuration change ([QuicLbState.generation]) this loop's connections were last moved to. */
    private var lbGeneration = 0L

    /**
     * Server connections that wait for a nonce reservation that could not be stored: with a QUIC-LB configuration change to
     * send, or with fewer IDs than the peer takes ([io.kuicksilver.quic.core.ConnectionIdManager.retryPendingIssue]).
     */
    private val issueRetry = LinkedHashSet<ConnectionCore>()

    /**
     * Once per receive batch: the route's reservation may try a failed store again (at most one a batch), and the waiting
     * configuration changes and missing IDs go out once nonces are reserved; while none are, nothing is drawn for them.
     */
    private fun retryPendingIssues() {
        route.tick() // every loop: the back-off is scaled by the group's size, so a quiet loop 0 cannot stall the retries
        // a change this loop has not moved its connections to (the group's fan-out missed it): now (section 3.1)
        lb?.let { if (it.generation != lbGeneration) reissueForLoadBalancer() }
        if (issueRetry.isEmpty()) return
        val it = issueRetry.iterator()
        while (it.hasNext() && route.canIssueRoutable()) { // asked for each: the ones before may have drawn the last nonce
            val c = it.next()
            if (c.state == ConnectionState.Closing || c.state == ConnectionState.Draining || c.state == ConnectionState.Closed) {
                it.remove() // it needs no more IDs
                continue
            }
            val before = c.cids.localCount
            val waits = c.cids.retryPendingIssue() // still refused, it adds itself to the set again: it is in it, no change
            if (!waits) it.remove()
            if (!waits || c.cids.localCount != before) markDirty(c)
        }
    }

    /**
     * The endpoint's QUIC-LB configuration changed ([QuicLbState.update] already ran): every server connection gets one ID of
     * the new configuration that retires all earlier ones (draft-ietf-quic-load-balancers-21 section 3.1), and hands out
     * replacements under it; plaintext configurations hand out no more than that one (section 9). With no configuration
     * (unroutable IDs) the connections keep the IDs they have and hand out no new ones (section 3.2). Loop thread only.
     */
    internal fun reissueForLoadBalancer() {
        val state = lb ?: return
        // once per committed change on this loop: the fan-out and the batch check may both come
        val generation = state.generation
        if (generation == lbGeneration) return
        lbGeneration = generation
        val current = state.routes.current
        for (i in connections.indices) {
            val c = connections[i]
            if (c.role != TlsRole.Server || c.state == ConnectionState.Closing || c.state == ConnectionState.Draining ||
                c.state == ConnectionState.Closed
            ) {
                continue
            }
            if (current == null) c.cids.stopIssuing() else c.cids.requestReissue()
            markDirty(c)
        }
    }

    /** [QuicLbState.commit] of a configuration prepared off the loop, then the connections move to it. Loop thread only. */
    internal fun commitLoadBalancer(p: QuicLbState.Prepared) {
        val state = lb ?: throw IllegalStateException("updateLoadBalancer needs an endpoint built with a loadBalancer")
        try {
            checkLoadBalancerUpdate(p.config)
        } catch (e: Throwable) {
            state.discard(p)
            throw e
        }
        if (state.commit(p)) reissueForLoadBalancer()
    }

    /** Test hook: runs between the admission's two looks at the nonce reservation (an unroutable Retry SCID). */
    internal var testBetweenRetryChecks: (() -> Unit)? = null

    /**
     * Sans IO, for an endpoint that is not one loop of a group (whose loops change together through
     * [QuicEndpoint.updateLoadBalancer]): new IDs use [config] at once, and every live server connection gets an ID of it that
     * retires the earlier ones ([QuicEndpoint.updateLoadBalancer] has the rules and the exceptions). Call it on the thread
     * that drives this endpoint, then flush ([dirtyConnections]).
     */
    @ExperimentalKuicksilverApi
    public fun updateLoadBalancer(config: QuicLbConfig?) {
        val state = lb ?: throw IllegalStateException("updateLoadBalancer needs an endpoint built with a loadBalancer")
        check(ownsLb) { "a loop group's endpoint cores change together: QuicEndpoint.updateLoadBalancer" }
        checkLoadBalancerUpdate(config)
        if (state.update(config)) reissueForLoadBalancer()
    }

    /** What every loop must agree on before a configuration change: the preferred address needs encrypted IDs (section 9). */
    internal fun checkLoadBalancerUpdate(config: QuicLbConfig?) {
        val state = lb ?: throw IllegalStateException("updateLoadBalancer needs an endpoint built with a loadBalancer")
        require(config == null || config.encrypted || this.config.server?.preferredAddress == null) {
            "a preferredAddress needs an encrypted loadBalancer configuration (draft-ietf-quic-load-balancers-21 section 9)"
        }
        state.validate(config)
    }

    /** [close] ran: the native buffers and keys are gone, and nothing makes new ones. */
    private var closed = false

    /**
     * Frees the queue, the stateless buffer and every connection's native resources, without a word to the peers: [ConnectionCore.close]
     * the connections and send what they give first. Afterwards datagrams are dropped and [connect] throws; a second call does nothing.
     */
    public fun close() {
        if (closed) return
        closed = true
        // every release runs even when one before it threw; the first failure is rethrown at the end
        val r = Releaser()
        try {
            // a group's slots outlive this loop: what its connections held goes back first (a loop that failed included)
            for (c in connections) releaseSlot(c)
            for (c in connections) r.release { c.release() }
        } finally {
            // the endpoint's own buffers and keys even when a connection's release failed
            connections.clear()
            accepted.clear()
            byRemote.clear() // with the lists above: nothing keeps a released connection reachable through a closed endpoint
            dirty.clear()
            stateless.clear()
            earlyPending.clear()
            registry.clear()
            r.release { vnBuffer.close() }
            r.release { resetKey.close() }
            r.release {
                val release = !tokensReleased
                tokensReleased = true
                if (release) addressTokens?.close() // one release per owner: a group's other loops may still use the keys
            }
            r.release { queue?.close() }
            r.release {
                val release = !lbReleased
                lbReleased = true
                if (release) lb?.close() // one release per owner, like the address tokens
            }
            r.finish()
        }
    }

    /**
     * The next server connection the application has not taken yet, null when there is none. It was made from the client's first Initial
     * and is still in its handshake: wait for [ConnectionEvent.HandshakeCompleted]. Until it is taken it counts towards `acceptQueue`,
     * and needs polls and timers like any other ([dirtyConnections], [connections]).
     */
    public fun nextAccepted(): ConnectionCore? = accepted.removeFirstOrNull()

    /** True while stateless answers wait in [pollStateless]. */
    public val hasStateless: Boolean get() = stateless.isNotEmpty()

    /**
     * Fills [out] with stateless answers (Version Negotiation, Retry, Stateless Reset, Initial CONNECTION_CLOSE) to send, from slot 0;
     * returns their number. With a full batch, call it again ([hasStateless]). The slots need at least 1200 bytes, as in [ConnectionCore.poll].
     */
    public fun pollStateless(out: PacketBatch): Int {
        requireSlots(out)
        var i = 0
        while (i <
            out.capacity
        ) {
            val s =
                stateless.removeFirstOrNull() ?: break
            out.buffer(i).copyFrom(s.bytes, 0, 0, s.bytes.size)
            out.setLength(i, s.bytes.size)
            out.setAddress(i, s.to)
            out.setLocalAddress(i, s.from)
            // the slot may hold the mark and the socket of an earlier datagram
            out.setEcn(i, Ecn.NotEct)
            out.setPath(i, PathId.Initial)
            i++
        }
        return i
    }

    /**
     * IDs of server connections that moved to the preferred-address socket (RFC 9000 section 9.6.2) and were in use before the move,
     * kept after they stopped routing (retired by the client, or the connection gone): a client packet delayed on the original
     * address past its ID's routing gets no Stateless Reset from there. A reset is only a MAY (section 10.3), and the moved
     * connection leaves nothing on the address it left, nor anything that links it to its new one (section 9.5). Each is kept for
     * the connection's effective idle timeout (section 10.1: the client has given the connection up by then), at most
     * [LEFT_ADDRESS_IDS] in all and, of one connection, the IDs it held when it moved ([ConnectionCore.leftAddressCids]).
     */
    private val leftAddressIds = LeftAddressIds(LEFT_ADDRESS_IDS)

    /** The opaque token [leftAddressIds] names the next connection by (never the connection: it would stay reachable). */
    private var leftAddressSerial = 0L

    /** The latest time the endpoint was given (a datagram, admission, a flush): a connection's own clock may lag it when it is removed. */
    private var clock: TimeMark? = null

    /** Moves [clock] on to [now]. */
    internal fun noteClock(now: TimeMark) {
        val c = clock
        if (c == null || now > c) clock = now
    }

    /** Unknown short headers on the original address with an ID of a moved connection, left without a Stateless Reset ([leftAddressIds]). */
    internal var resetsWithheldLeftAddress = 0L

    private fun rememberLeftAddress(
        cid: ConnectionId,
        core: ConnectionCore,
    ) {
        if (cid !in core.leftAddressCids) return // issued after the move: never used on the original address
        if (cid.length != cidLength) return // not one a short header here can carry (the lookup's length, one setting for both)
        if (core.leftAddressToken == 0L) core.leftAddressToken = ++leftAddressSerial
        val c = clock
        val now = if (c != null && c > core.now) c else core.now
        // the connection's effective idle timeout (the smaller of both sides', never below 3 x PTO, RFC 9000 section 10.1)
        val idle = core.timers.effectiveIdle(core.config.maxIdleTimeout, core.peerIdleMs, core.pto())
        val ttl =
            if (idle.isFinite()) {
                idle
            } else {
                val floor = core.pto() * 3
                if (floor > LEFT_ADDRESS_FALLBACK_TTL) floor else LEFT_ADDRESS_FALLBACK_TTL
            }
        leftAddressIds.add(
            cid,
            core.leftAddressToken,
            ownerCap = core.leftAddressCids.size,
            primary = cid == core.leftAddressPrimary,
            until = now + ttl,
            now = now,
        )
    }

    /**
     * The final smoothed RTT of the last client connection to each server address that ended on this endpoint's socket (RFC 9002
     * section 6.2.2: a connection over the same network MAY start from the previous connection's smoothed RTT), used by [connect] as
     * the next connection's initial RTT; at most [RTT_MEMORY] addresses, the least recently stored dropped first.
     */
    private val rttMemory = LinkedHashMap<AddressClass.AddrKey, Duration>()

    private fun rememberRtt(core: ConnectionCore) {
        if (core.role != TlsRole.Client) return
        val p = core.paths.active
        // a migrated connection measured another network (a socket of its own): its RTT says nothing about this endpoint's path
        if (!p.rtt.hasSample || p.socket != PathId.Initial) return
        val key = AddressClass.addrKey(p.remote)
        rttMemory.remove(key)
        rttMemory[key] = p.rtt.smoothed.coerceIn(1.milliseconds, 10.seconds)
        if (rttMemory.size > RTT_MEMORY) rttMemory.remove(rttMemory.keys.first())
    }

    /**
     * Forgets [core], every ID that routed to it and its per-IP slot, and [releases][ConnectionCore.release] it: nothing it holds outside
     * the heap is left. For a connection whose state is [ConnectionState.Closed]; one removed earlier ends without a word to its peer, whose
     * later packets this endpoint answers as those of a connection it does not know.
     */
    public fun remove(core: ConnectionCore) {
        try {
            forget(core)
        } finally {
            core.release()
        }
    }

    private fun forget(core: ConnectionCore) {
        rememberRtt(core)
        core.cids.forEachLocal { route.release(it) }
        core.cids.peerTokens?.let { sink ->
            core.cids.peerTokens = null
            core.cids.forEachPeerToken(sink::removed)
        }
        issueRetry.remove(core)
        if (core.leftOriginalAddress) for (cid in core.registeredCids) rememberLeftAddress(cid, core)
        registry.removeAll(core)
        connections.remove(core)
        accepted.remove(core)
        if (core.dirty) {
            dirty.remove(core)
            core.dirty = false
        }
        for (k in core.registeredRemotes) unlist(core, k)
        core.registeredRemotes.clear()
        core.paths.onRemotesChanged = null
        releaseSlot(core)
    }

    /** Gives back [core]'s slot of the connection limits (and of its client's address), once. */
    private fun releaseSlot(core: ConnectionCore) {
        if (!core.holdsSlot) return
        core.holdsSlot = false
        slots.release(core.admissionIpKey)
        core.admissionIpKey = null
    }

    /** Every connection this endpoint holds, in creation order; a copy, so connections can be [remove]d while it is walked. */
    public fun connections(): List<ConnectionCore> = connections.toList()
}
