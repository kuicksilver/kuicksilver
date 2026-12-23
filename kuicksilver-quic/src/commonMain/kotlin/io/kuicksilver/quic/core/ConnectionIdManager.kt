// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.wire.ConnectionId
import io.kuicksilver.quic.wire.QuicWireException
import io.kuicksilver.tls.ResetKey
import kotlin.random.Random

/** Where an endpoint routes incoming datagrams by connection ID (EndpointCore implements it). */
@OptIn(ExperimentalKuicksilverApi::class)
internal interface CidRegistrar {
    fun add(
        cid: ConnectionId,
        core: ConnectionCore,
    )

    fun remove(cid: ConnectionId)

    /** True when [cid] already routes to a connection of this endpoint loop (this one included): a new ID must differ from it. */
    fun contains(cid: ConnectionId): Boolean = false
}

/** Hears the peer's stateless reset tokens come and go (a loop group sharing one socket routes resets by them). */
internal interface PeerTokenSink {
    fun added(token: ByteArray)

    fun removed(token: ByteArray)
}

@OptIn(ExperimentalKuicksilverApi::class)
internal object NoopRegistrar : CidRegistrar {
    override fun add(
        cid: ConnectionId,
        core: ConnectionCore,
    ) {}

    override fun remove(cid: ConnectionId) {}
}

/**
 * Connection IDs in both directions (RFC 9000 section 5.1): the IDs we issued to the peer (up to min(peer limit, 8))
 * and the IDs the peer gave us (at most our `active_connection_id_limit`). Our stateless reset tokens come from the
 * endpoint's [ResetKey] (random when there is none); the peer's tokens are kept per ID and checked only for IDs we used
 * and did not retire (section 10.3.1).
 */
@OptIn(ExperimentalKuicksilverApi::class)
internal class ConnectionIdManager(
    private val localLimit: Int,
    private val retiredCap: Int,
    private val cidLength: Int,
    private val random: Random,
    private val registrar: CidRegistrar,
    private val resetKey: ResetKey? = null,
) {
    class Local(
        val seq: Long,
        val cid: ConnectionId,
        val token: ByteArray,
    ) {
        /** The NEW_CONNECTION_ID frame is out (false again while a lost one waits to be resent). */
        var sent = false
            set(value) {
                field = value
                if (value) everSent = true
            }

        /** The peer may know this ID: a RETIRE_CONNECTION_ID for one never sent is a PROTOCOL_VIOLATION (RFC 9000 section 19.16). */
        var everSent = false
            private set
        var retirePriorTo = 0L
    }

    class Peer(
        val seq: Long,
        val cid: ConnectionId,
        var token: ByteArray?,
    ) {
        var used = false

        /** Reserved by a path other than the active one (RFC 9000 section 9.5). */
        var heldByPath = false

        /**
         * Server: the ID of ours (its sequence number) the client used where this ID, as the current one, went to a further client
         * address (RFC 9000 section 9.5's MAY, `linkCurrentId`); from then on it follows the client only to addresses whose packets
         * carry that one. -1 while it went to one address only, -2 when linked to none the client can show (it follows nowhere more).
         * An Int fits the object's padding.
         */
        var linkedDcidSeq = -1

        /**
         * The remote addresses (IP and port) our packets carrying this ID went to, the latest [SENT_TOWARDS] of them: its reset token
         * counts only for a datagram from one of them (RFC 9000 section 10.3.1, "associated with the remote address on which the
         * datagram was received"). The first address is kept in [firstIp] and [firstPort]; the [ring] is made only when a
         * second one comes (a migration), so an ID that only ever went to one address holds no arrays.
         */
        private var firstIp: AddressClass.IpKey? = null
        private var firstPort = 0
        private var ring: TowardsRing? = null

        fun noteSentTowards(
            ip: AddressClass.IpKey,
            port: Int,
        ) {
            val r = ring
            if (r != null) {
                r.note(ip, port)
                return
            }
            val first = firstIp
            if (first == null) {
                firstIp = ip
                firstPort = port
                return
            }
            if (firstPort == port && first == ip) return
            ring =
                TowardsRing().also {
                    it.note(first, firstPort)
                    it.note(ip, port)
                }
            firstIp = null
        }

        /** No packet of ours carried this ID to an address other than [ip] and [port]. */
        fun sentOnlyTowards(
            ip: AddressClass.IpKey,
            port: Int,
        ): Boolean {
            ring?.let { return it.only(ip, port) }
            return firstIp.let { it == null || (firstPort == port && it == ip) }
        }

        fun sentTowards(
            ip: AddressClass.IpKey,
            port: Int,
        ): Boolean {
            ring?.let { return it.has(ip, port) }
            return firstIp.let { it != null && firstPort == port && it == ip }
        }
    }

    /** The latest [SENT_TOWARDS] remote addresses a peer connection ID went to, once it went to more than one. */
    private class TowardsRing {
        private val ips = arrayOfNulls<AddressClass.IpKey>(SENT_TOWARDS)
        private val ports = IntArray(SENT_TOWARDS)
        private var next = 0

        fun note(
            ip: AddressClass.IpKey,
            port: Int,
        ) {
            if (has(ip, port)) return
            ips[next] = ip
            ports[next] = port
            next = (next + 1) % SENT_TOWARDS
        }

        fun only(
            ip: AddressClass.IpKey,
            port: Int,
        ): Boolean {
            for (i in 0 until SENT_TOWARDS) if (ips[i] != null && (ports[i] != port || ips[i] != ip)) return false
            return true
        }

        fun has(
            ip: AddressClass.IpKey,
            port: Int,
        ): Boolean {
            for (i in 0 until SENT_TOWARDS) if (ports[i] == port && ips[i] == ip) return true
            return false
        }
    }

    /** Our packet with the peer's ID [cid] goes to `remote` (whose IP key is [ip]): that ID's token now counts for datagrams from there. */
    fun noteSentTowards(
        cid: ConnectionId,
        ip: AddressClass.IpKey,
        port: Int,
    ) {
        for (i in peer.indices) {
            val p = peer[i]
            if (p.cid === cid || p.cid == cid) {
                p.noteSentTowards(ip, port)
                return
            }
        }
    }

    private fun tokenFor(cid: ConnectionId): ByteArray {
        val out = ByteArray(16)
        val key = resetKey ?: return out.also { random.nextBytes(it) }
        val b = PacketBuffer.allocate(cid.length)
        try {
            cid.copyTo(b, 0)
            key.token(b, 0, cid.length, out, 0)
        } finally {
            b.close()
        }
        return out
    }

    /** The reset token of our handshake ID (the server's `stateless_reset_token`). */
    fun localToken(seq: Long): ByteArray? = local.firstOrNull { it.seq == seq }?.token

    /** The peer's `stateless_reset_token` transport parameter belongs to its sequence-0 ID. */
    fun setPeerResetToken(
        seq: Long,
        token: ByteArray,
    ) {
        val p = peer.firstOrNull { it.seq == seq } ?: return
        p.token?.let { peerTokens?.removed(it) }
        p.token = token.copyOf().also { peerTokens?.added(it) }
    }

    /**
     * Told of every peer token kept from now on and of every one dropped; set by the endpoint, which hands it the tokens
     * kept already ([forEachPeerToken]) and drops them all when the connection goes.
     */
    var peerTokens: PeerTokenSink? = null

    /** Every peer token kept now. */
    fun forEachPeerToken(f: (ByteArray) -> Unit) {
        for (i in peer.indices) peer[i].token?.let(f)
    }

    private fun dropPeer(p: Peer) {
        peer.remove(p)
        p.token?.let { peerTokens?.removed(it) }
    }

    /**
     * True when the datagram `[0, end)` from [from] ends with the token of a peer ID we used towards [from] and did not retire (RFC
     * 9000 section 10.3.1).
     */
    fun matchesPeerToken(
        buf: PacketBuffer,
        end: Int,
        from: InetSocketAddress,
    ): Boolean {
        var hit = false
        val ip = AddressClass.ipKey(from)
        for (i in peer.indices) {
            val p = peer[i]
            val t =
                p.token ?: continue
            if (p.used && p.sentTowards(ip, from.port) &&
                io.kuicksilver.quic.endpoint.StatelessReset
                    .matches(buf, end, t)
            ) {
                hit = true
            }
        }
        return hit
    }

    /**
     * A long header packet went out with [cid] as its Destination Connection ID: the peer ID it names is used, so its reset token
     * counts from now on (RFC 9000 section 10.3.1: the tokens "associated with the connection IDs and remote addresses for
     * datagrams it has recently sent"). During the handshake the client sends to the server's sequence 0 without asking
     * [activePeerCid]; without this the server's reset token was never checked before the first short header packet. The
     * address it went to is recorded by [noteSentTowards], called for every packet.
     */
    fun noteLongHeaderSent(cid: ConnectionId) {
        for (i in peer.indices) {
            val p = peer[i]
            if (p.cid === cid || p.cid == cid) {
                p.used = true
                return
            }
        }
    }

    /** Test hook: our packets carried the peer's ID [seq], to [towards] when given. */
    internal fun markUsedForTest(
        seq: Long,
        towards: InetSocketAddress? = null,
    ) {
        val p = peer.firstOrNull { it.seq == seq } ?: return
        p.used = true
        towards?.let { p.noteSentTowards(AddressClass.ipKey(it), it.port) }
    }

    internal fun peerTokensForTest(): List<kotlin.Pair<ConnectionId, ByteArray?>> = peer.map { it.cid to it.token }

    private val local = ArrayList<Local>()
    private val peer = ArrayList<Peer>()

    /** The peer ID our packets carry; null falls back to the lowest sequence. */
    private var current: Peer? = null

    /** Our IDs the peer retired, still routed until their deadline (RFC 9000 section 5.1.2: packets in flight may carry them). */
    private val retiredLocal = ArrayList<Local>()
    private val retiredUntil = ArrayList<TimeMark>()
    private var nextLocalSeq = 0L
    private var target = 1
    private var retirePriorTo = 0L
    private var largestPeerSeq = -1L
    private val pendingRetire = ArrayList<Long>()

    /**
     * Peer sequence numbers we retired, at most [retiredCap]: a retransmitted NEW_CONNECTION_ID for one of them is ignored instead
     * of bringing the ID back (RFC 9000 section 19.15; quic-go retires anything below its highest retired number at once). When the
     * memory is full the lowest number is forgotten and [retiredPeerFloor] rises above it: an unknown ID below the floor is retired
     * again on arrival, never added.
     */
    private val retiredPeerSeqs = ArrayList<Long>()
    private var retiredPeerFloor = 0L
    private val unackedRetire = ArrayList<Long>()
    var core: ConnectionCore? = null
    var retiredByPeer: Int = 0
        private set

    val localCount: Int get() = local.size
    val peerCount: Int get() = peer.size

    /** Fuzzing probe: (local, peer, retired local, retired-until marks, pending RETIRE, unacked RETIRE) list sizes. */
    internal fun sizesForTest(): IntArray =
        intArrayOf(local.size, peer.size, retiredLocal.size, retiredUntil.size, pendingRetire.size, unackedRetire.size)

    /** The ID we used in the handshake (sequence 0), registered by whoever created the connection. */
    fun adoptInitialLocalCid(cid: ConnectionId) {
        if (local.isEmpty()) {
            local +=
                Local(0, cid, tokenFor(cid)).also {
                    it.sent = true
                    nextLocalSeq = 1
                }
        }
    }

    /**
     * Sequence 0 of the peer: adopted from its first Initial and never replaced by a later one (RFC 9000 section 7.2: the client
     * changes its DCID "in response to only the first received Initial or Retry packet"; until 0.3.0 it was, while it was the only
     * one and had no reset token, for msquic's provisional SCID).
     */
    fun adoptInitialPeerCid(cid: ConnectionId) {
        if (peer.isEmpty()) {
            val p = Peer(0, cid, null)
            // used from now on, as the DCID of our packets: the reset token the server's transport parameters give it counts (RFC 9000
            // section 10.3.1) whether or not a NEW_CONNECTION_ID ever comes
            p.used = true
            peer += p
            current = p
            largestPeerSeq =
                0
        }
    }

    /**
     * The peer's `preferred_address` carries its sequence-1 ID (RFC 9000 section 5.1.1): it is kept like one from NEW_CONNECTION_ID,
     * so it can serve a migration and is retired, not forgotten, when the peer asks (section 5.1.2).
     */
    fun adoptPreferredAddressCid(
        cid: ConnectionId,
        token: ByteArray,
    ) {
        if (peer.any { it.seq == 1L } || peer.size + 1 > localLimit) return
        peer += Peer(1, cid, token.copyOf().also { peerTokens?.added(it) })
        if (largestPeerSeq < 1) largestPeerSeq = 1
    }

    /**
     * A server that advertises `preferred_address`: its sequence-1 ID (RFC 9000 section 5.1.1), issued and sent with the transport
     * parameters; null when the generator has none to give (the endpoint's QUIC-LB nonces are spent).
     */
    fun preferredAddressLocal(): Local? {
        local.firstOrNull { it.seq == 1L }?.let { return it }
        check(nextLocalSeq == 1L) { "preferred_address needs sequence 1" }
        val cid = newLocalCid() ?: return null
        val l = Local(nextLocalSeq++, cid, tokenFor(cid))
        l.sent = true
        local += l
        core?.let { registrar.add(cid, it) }
        return l
    }

    /**
     * How new local IDs are made; the endpoint sets its route (the routing byte, or QUIC-LB), clients keep random bytes. A
     * generator that returns null has no more to give: nothing is issued (the endpoint went unroutable, [stopIssuing]), or
     * nothing until later ([keepFillPending]).
     */
    var generator: ((Random) -> ConnectionId?)? = null

    /**
     * A new ID of ours, different from every ID the endpoint loop routes (live or retired and still routing, of any connection,
     * this one included): the same ID on two connections would route one's packets to the other and share its stateless reset
     * token (RFC 9000 section 10.3.2), and the same ID under a new sequence number is a PROTOCOL_VIOLATION a peer may raise
     * (section 19.15). Redrawn at most [UNIQUE_DRAWS] times; null when every draw collided (nothing issued now, [fill] tries
     * again later).
     */
    private fun newLocalCid(): ConnectionId? {
        repeat(UNIQUE_DRAWS) {
            val g = generator
            val cid = if (g == null) ConnectionId(ByteArray(cidLength).also { random.nextBytes(it) }) else g(random) ?: return null
            if (!registrar.contains(cid) && !ownsLocal(cid)) return cid
        }
        return null
    }

    private fun ownsLocal(cid: ConnectionId): Boolean {
        for (i in local.indices) if (local[i].cid == cid) return true
        for (i in retiredLocal.indices) if (retiredLocal[i].cid == cid) return true
        return false
    }

    /** min(the peer's `active_connection_id_limit`, 8); 1 until the peer's transport parameters arrive. */
    private var peerTarget = 1

    /**
     * Only the handshake ID is handed out (no NEW_CONNECTION_ID but the one a configuration change sends): a server whose
     * QUIC-LB IDs are plaintext or unroutable (draft-ietf-quic-load-balancers-21 sections 3.2 and 9).
     */
    var singleCid: Boolean = false
        private set

    /** The peer's `active_connection_id_limit`: issue IDs up to min(limit, 8) in total (1 with [singleCid]). */
    fun setPeerLimit(limit: Long) {
        peerTarget = minOf(limit, 8L).toInt()
        target = if (singleCid) 1 else peerTarget
        fill()
    }

    /** The connection hands out only its handshake ID, or one ID per configuration change ([singleCid]). */
    fun limitToSingle() {
        singleCid = true
        target = 1
    }

    /** The connection hands out IDs up to the peer's limit again (an encrypted configuration followed a plaintext one). */
    fun allowMultiple() {
        singleCid = false
        target = peerTarget
    }

    /**
     * Makes the ID of a configuration change: called by [requestReissue] when it fires; it may switch the issuance mode
     * ([limitToSingle], [allowMultiple], [stopIssuing]) and returns null when no ID is to be issued.
     */
    var reissueSource: ((Random) -> ConnectionId?)? = null
    private var reissuePending = false

    /** Some of our IDs below the last Retire Prior To are not retired by the peer yet. */
    private fun retiringOutstanding(): Boolean {
        for (i in local.indices) if (local[i].seq < issuedRetirePriorTo) return true
        return false
    }

    /**
     * The endpoint's QUIC-LB configuration changed: one new ID from [reissueSource] (the new configuration) that retires every
     * earlier one (draft-ietf-quic-load-balancers-21 section 3.1: servers "MUST use that QUIC version's methods to update the
     * client with CIDs (e.g., NEW_CONNECTION_ID frames) using the new configuration and retire CIDs using the old
     * configuration"); the replacements the peer's retirements call for come from the generator, so from the new configuration
     * too. While the peer has not yet retired the IDs an earlier change asked it to, the new one waits (one at most) and goes
     * out once it has: Retire Prior To rises only after the earlier retirements arrived (RFC 9000 section 5.1.2).
     */
    fun requestReissue() {
        if (retiringOutstanding()) reissuePending = true else fireReissue()
    }

    private fun fireReissue() {
        reissuePending = false
        val cid = reissueSource?.invoke(random) ?: return
        issueRetiringOlderWith(cid)
        reissuedForTest?.invoke()
    }

    /** Test hook: a configuration change's ID went out. */
    var reissuedForTest: (() -> Unit)? = null

    /** Called by [reissueSource] that could not make the ID just now (a nonce reservation not stored): the change waits ([retryPendingIssue]). */
    fun keepReissuePending() {
        reissuePending = true
    }

    /** The [generator] refused [fill] an ID for now (a nonce reservation not stored): the missing ones wait ([retryPendingIssue]). */
    private var fillPending = false

    /** Called by a [generator] that cannot make an ID just now but will again: [fill] goes on at [retryPendingIssue]. */
    fun keepFillPending() {
        fillPending = true
    }

    /**
     * Tries again what waits for the endpoint to have IDs to give: a configuration change, then the IDs still missing up to
     * [target] (RFC 9000 section 5.1.1: "An endpoint SHOULD ensure that its peer has a sufficient number of available and
     * unused connection IDs"). The endpoint calls it once per receive batch; true while something still waits.
     */
    fun retryPendingIssue(): Boolean {
        if (reissuePending && !retiringOutstanding()) fireReissue()
        if (fillPending && !reissuePending) {
            fillPending = false // the generator sets it again when it has none left
            fill()
        }
        return reissuePending || fillPending
    }

    /** Every ID of ours this connection holds, live or still routing after retirement. */
    fun forEachLocal(block: (ConnectionId) -> Unit) {
        for (i in local.indices) block(local[i].cid)
        for (i in retiredLocal.indices) block(retiredLocal[i].cid)
    }

    /** A configuration change waits for the peer's retirements ([requestReissue]); tests. */
    internal val reissuePendingForTest: Boolean get() = reissuePending

    /** Stops handing out new IDs past the one in use (the endpoint went unroutable: section 3.2); the live ones stay. */
    fun stopIssuing() {
        singleCid = true
        target = 1
    }

    /**
     * Issues IDs up to [target]. A replacement waits while more than 2 x [target] of our IDs retired in the last 3 x PTO still route
     * ([retiredLocal]): a peer that retires every ID it gets would otherwise make us draw IDs (QUIC-LB nonces, of a space the
     * process shares) as fast as it sends 2-byte frames. The waiting replacement is issued when one of those leaves
     * ([expireRetired]): RFC 9000 section 5.1.1 sets no time for it, and the peer keeps the IDs it did not retire. True when
     * that budget held one back.
     */
    private fun fill(): Boolean {
        while (local.size < target) {
            if (retiredLocal.size > REPLACEMENT_WINDOW * target) return true
            val cid = newLocalCid() ?: break
            local += Local(nextLocalSeq++, cid, tokenFor(cid))
            core?.let { registrar.add(cid, it) }
        }
        return false
    }

    /** True when [buf] holds one of our active IDs at [off]. */
    fun localMatches(
        buf: PacketBuffer,
        off: Int,
        len: Int,
    ): Boolean {
        for (i in 0 until local.size) if (local[i].cid.contentEquals(buf, off, len)) return true
        for (i in 0 until
            retiredLocal.size) {
            if (retiredLocal[i].cid.contentEquals(buf, off, len)) return true
        }
        return false
    } // indexed: no iterator per packet (allocation gate)

    /** The sequence number of our ID at [off] in [buf] (live or still routing after retirement), or -1. */
    fun localSeqOf(
        buf: PacketBuffer,
        off: Int,
        len: Int,
    ): Long {
        for (i in 0 until local.size) if (local[i].cid.contentEquals(buf, off, len)) return local[i].seq
        for (i in 0 until retiredLocal.size) if (retiredLocal[i].cid.contentEquals(buf, off, len)) return retiredLocal[i].seq
        return -1
    } // indexed: no iterator per packet (allocation gate)

    /** Our ID with sequence number [seq] (live or still routing after retirement), or null. */
    fun localCidOf(seq: Long): ConnectionId? {
        for (i in 0 until local.size) if (local[i].seq == seq) return local[i].cid
        for (i in 0 until retiredLocal.size) if (retiredLocal[i].seq == seq) return retiredLocal[i].cid
        return null
    }

    /** The highest retire_prior_to we sent: a lost NEW_CONNECTION_ID below it is not retransmitted (RFC 9000 section 19.15). */
    private var issuedRetirePriorTo = 0L

    /** Issues one more ID that asks the peer to retire every earlier one (test hook for retire_prior_to). */
    fun issueRetiringOlder() {
        issueRetiringOlderWith(newLocalCid() ?: return)
    }

    private fun issueRetiringOlderWith(cid: ConnectionId) {
        val l = Local(nextLocalSeq++, cid, tokenFor(cid))
        l.retirePriorTo = l.seq
        if (l.seq > issuedRetirePriorTo) issuedRetirePriorTo = l.seq
        local +=
            l
        core?.let { registrar.add(cid, it) }
    }

    /** Test hook: NEW_CONNECTION_ID frames wait while set (a peer that issues its IDs late, or whose frames are delayed). */
    var holdNewCidsForTest = false

    /** NEW_CONNECTION_ID frames not yet sent. */
    fun nextNewCidToSend(): Local? {
        if (holdNewCidsForTest) return null
        for (i in local.indices) if (!local[i].sent) return local[i]
        return null
    }

    /**
     * NEW_CONNECTION_ID for [seq] was lost: it is sent again unless we have since asked the peer to retire it (RFC 9000 section 5.1.2).
     * Such an ID may never reach the peer, which then never retires it: it keeps routing until [dropAt] (3 x PTO, in case the frame
     * arrived after all) and then leaves the registry like an ID the peer retired.
     */
    fun onNewCidLost(
        seq: Long,
        dropAt: TimeMark,
    ) {
        val i = local.indexOfFirst { it.seq == seq }
        if (i < 0) return
        if (seq >= issuedRetirePriorTo) {
            local[i].sent = false
            return
        }
        retireLocal(local.removeAt(i), dropAt)
        if (reissuePending && !retiringOutstanding()) fireReissue()
        fill()
    }

    fun hasPendingFrames(): Boolean {
        if (pendingRetire.isNotEmpty()) return true
        if (holdNewCidsForTest) return false
        for (i in local.indices) if (!local[i].sent) return true
        return false
    }

    /**
     * The peer retired our ID [seq]: it keeps routing until [until] (3 x PTO), then leaves the registry; a replacement is issued at
     * once, or when an earlier retired ID leaves while the peer retires faster than [fill] replaces. False (a glitch) for an ID
     * already gone and for a retirement whose replacement has to wait.
     */
    fun onPeerRetired(
        seq: Long,
        until: TimeMark,
    ): Boolean {
        if (seq >=
            nextLocalSeq
        ) {
            throw QuicWireException(TransportError.PROTOCOL_VIOLATION, 0x19, "RETIRE_CONNECTION_ID for an unissued sequence")
        }
        val i = local.indexOfFirst { it.seq == seq }
        if (i >= 0 && !local[i].everSent) {
            throw QuicWireException(TransportError.PROTOCOL_VIOLATION, 0x19, "RETIRE_CONNECTION_ID for an unsent sequence")
        }
        if (i < 0) {
            // still in its grace period: a retransmission, or an ID we dropped after its NEW_CONNECTION_ID was declared lost
            for (k in 0 until retiredLocal.size) if (retiredLocal[k].seq == seq) return true
            return false // already gone: nothing to do (a glitch)
        }
        retireLocal(local.removeAt(i), until)
        retiredByPeer++
        if (reissuePending && !retiringOutstanding()) fireReissue()
        return !fill()
    }

    /**
     * Keeps a retired ID routing until [until]. Each one is replaced at once, so a peer that retires every new ID could grow this
     * set for 3 x PTO: at most [retiredCap] keep routing, and the oldest leaves the registry early (a stateless reset for a retired
     * ID is ignored by the peer, RFC 9000 section 10.3.1).
     */
    private fun retireLocal(
        l: Local,
        until: TimeMark,
    ) {
        if (retiredLocal.size >= retiredCap) {
            registrar.remove(retiredLocal.removeAt(0).cid)
            retiredUntil.removeAt(0)
        }
        retiredLocal += l
        retiredUntil += until
    }

    /** Earliest deadline of a retired ID, or NEVER. */
    fun nextRetiredExpiry(): TimeMark {
        var t = TimeMark.NEVER
        for (i in retiredUntil.indices) {
            if (retiredUntil[i] <
                t
            ) {
                t = retiredUntil[i]
            }
        }
        return t
    }

    /** Drops retired IDs whose grace period passed, and issues the replacements that waited for them ([fill]). */
    fun expireRetired(now: TimeMark) {
        val before = retiredLocal.size
        var i = 0
        while (i <
            retiredLocal.size
        ) {
            if (retiredUntil[i] <=
                now
            ) {
                registrar.remove(retiredLocal[i].cid)
                retiredLocal.removeAt(i)
                retiredUntil.removeAt(i)
            } else {
                i++
            }
        }
        if (retiredLocal.size < before) fill()
    }

    /**
     * Moves our packets to an unused peer ID (RFC 9000 section 9.5); the one in use is retired, or with [retireOld] false left to the
     * caller (a path that keeps probing with it). False when the peer gave us no spare, or when the retirement backlog is full (the
     * peer has not acknowledged our earlier RETIRE_CONNECTION_IDs): the rotation is optional and waits, never fails the connection.
     */
    fun rotatePeerCid(retireOld: Boolean = true): Boolean {
        val old = current ?: return false
        val next = unusedPeer() ?: return false
        if (retireOld && !pendingRetire.contains(old.seq) && !unackedRetire.contains(old.seq) &&
            pendingRetire.size + unackedRetire.size + 1 > retiredCap
        ) {
            return false
        }
        if (retireOld) {
            dropPeer(old)
            queueRetire(old.seq)
        }
        current = next
        next.used = true
        return true
    }

    private fun unusedPeer(): Peer? {
        var next: Peer? = null
        for (i in peer.indices) {
            val p = peer[i]
            if (p !== current && !p.used &&
                (next == null || p.seq < next.seq)
            ) {
                next = p
            }
        }
        return next
    }

    /** True when the peer gave us an ID no path used yet: a new path can be probed without linking it to another (RFC 9000 section 9.5). */
    fun hasSparePeer(): Boolean = unusedPeer() != null

    /** The peer ID our packets on the active path carry. */
    val currentPeer: Peer? get() = current

    /** The sequence number of the peer's ID [cid] among its active ones, -1 when it is not one (diagnostics, not per packet). */
    fun peerSeqOf(cid: ConnectionId): Long {
        for (i in peer.indices) if (peer[i].cid === cid || peer[i].cid == cid) return peer[i].seq
        return -1L
    }

    /** Test hook: the peer has given us an ID no path uses yet (a migration can start). */
    val hasSparePeerForTest: Boolean get() = unusedPeer() != null

    /** An unused peer ID reserved for a path other than the active one (RFC 9000 section 9.5); null when the peer gave us no spare. */
    fun takePathPeer(): Peer? {
        val p = unusedPeer() ?: return null
        p.used = true
        p.heldByPath = true
        return p
    }

    /** [p], taken by [takePathPeer], went out in no packet: it is unused again, a spare for the next path. */
    fun returnUnusedPathPeer(p: Peer) {
        p.heldByPath = false
        if (p !== current) p.used = false
    }

    /** True while [p] is one of the peer's active IDs (a retire_prior_to may have removed it). */
    fun isActive(p: Peer): Boolean {
        for (i in peer.indices) if (peer[i] === p) return true
        return false
    }

    /** The path that held [p] became the active one: our packets carry it from now on. */
    fun makeCurrent(p: Peer) {
        p.heldByPath = false
        p.used = true
        current = p
    }

    /** A path no longer needs [p]: it is retired (never the current one). Never throws: with the retirement backlog full the ID just stays unused (it is marked used). */
    fun releasePathPeer(p: Peer) {
        p.heldByPath = false
        if (p === current || !isActive(p) || pendingRetire.size + unackedRetire.size + 1 > retiredCap) return
        dropPeer(p)
        pendingRetire += p.seq
        rememberRetired(p.seq)
    }

    /**
     * One more RETIRE_CONNECTION_ID fits the backlog of unacknowledged retirements: a peer ID taken for one datagram only can be
     * given back ([releasePathPeer] would otherwise leave it used and never retired, a spare lost for good).
     */
    fun canRetireOneMore(): Boolean = !testRetireBacklogFull && pendingRetire.size + unackedRetire.size + 1 <= retiredCap

    /** Test hook: the retirement backlog counts as full (a peer that leaves our RETIRE_CONNECTION_ID frames unacknowledged). */
    var testRetireBacklogFull = false

    private fun sameToken(
        buf: PacketBuffer,
        off: Int,
        token: ByteArray,
    ): Boolean {
        for (i in token.indices) if (buf[off + i] != token[i]) return false
        return true
    }

    /**
     * True when the frame repeated a known sequence number and changed nothing (a glitch when it is not a retransmission); one that raised
     * Retire Prior To retired our IDs below it, so it is no repeat.
     */
    fun onNewConnectionId(
        seq: Long,
        retire: Long,
        buf: PacketBuffer,
        off: Int,
        len: Int,
        tokenOff: Int,
    ): Boolean {
        if (current?.cid?.length == 0) {
            // RFC 9000 section 19.15: a peer that asked for zero-length connection IDs cannot issue more
            throw QuicWireException(TransportError.PROTOCOL_VIOLATION, 0x18, "NEW_CONNECTION_ID from a zero-length-ID peer")
        }
        // RFC 9000 section 19.15: "If an endpoint receives a NEW_CONNECTION_ID frame that repeats a previously issued connection ID
        // with a different Stateless Reset Token field value or a different Sequence Number field value, or if a sequence number is
        // used for different connection IDs, the endpoint MAY treat that receipt as a connection error of type PROTOCOL_VIOLATION"
        // (quic-go, picoquic). Checked against the active IDs, the handshake's included, before Retire Prior To removes any; only
        // the same ID again ("MUST NOT be treated as a connection error") is a repeat
        var existing: Peer? = null
        for (i in peer.indices) {
            val p = peer[i]
            val sameCid = p.cid.contentEquals(buf, off, len)
            if (p.seq == seq) {
                if (!sameCid) throw QuicWireException(TransportError.PROTOCOL_VIOLATION, 0x18, "NEW_CONNECTION_ID reuses a sequence number")
                val t = p.token
                if (t != null && !sameToken(buf, tokenOff, t)) {
                    throw QuicWireException(
                        TransportError.PROTOCOL_VIOLATION,
                        0x18,
                        "NEW_CONNECTION_ID repeats a sequence with another token",
                    )
                }
                existing = p
            } else if (sameCid) {
                throw QuicWireException(
                    TransportError.PROTOCOL_VIOLATION,
                    0x18,
                    "NEW_CONNECTION_ID repeats a connection ID under another sequence",
                )
            }
        }
        // section 5.1.2: "Upon receipt of an increased Retire Prior To field, the peer MUST stop using the corresponding connection IDs
        // and retire them", also when it comes with an ID we know: a peer that sends a lost frame again fills in its current value
        // (quinn, picoquic). [seq] itself is never below [retire] (FrameDecoder refuses that, section 19.15)
        val raised = retire > retirePriorTo
        if (raised) {
            retirePriorTo = retire
            val it = peer.iterator()
            while (it.hasNext()) {
                val p = it.next()
                if (p.seq < retire) {
                    it.remove()
                    p.token?.let { t -> peerTokens?.removed(t) }
                    queueRetire(p.seq)
                }
            }
        }
        if (existing != null) return !raised
        if (retiredPeerSeqs.contains(seq)) return !raised // we retired it already: a retransmission that crossed our RETIRE
        if (seq < retirePriorTo || seq < retiredPeerFloor) {
            queueRetire(seq)
            return false
        }
        if (peer.size + 1 >
            localLimit
        ) {
            throw QuicWireException(TransportError.CONNECTION_ID_LIMIT_ERROR, 0x18, "more than $localLimit active connection IDs")
        }
        peer +=
            Peer(
                seq,
                ConnectionId(ByteArray(len).also { buf.copyTo(it, off, 0, len) }),
                ByteArray(16).also {
                    buf.copyTo(it, tokenOff, 0, 16)
                    peerTokens?.added(it)
                },
            )
        if (seq >
            largestPeerSeq
        ) {
            largestPeerSeq = seq
        }
        return false
    }

    /** Queues RETIRE_CONNECTION_ID for [seq] once: copies of a frame below retire_prior_to share the one already waiting or in flight. */
    private fun queueRetire(seq: Long) {
        if (pendingRetire.contains(seq) || unackedRetire.contains(seq)) return
        if (pendingRetire.size + unackedRetire.size + 1 >
            retiredCap
        ) {
            throw QuicWireException(TransportError.CONNECTION_ID_LIMIT_ERROR, 0x18, "more than $retiredCap retirements outstanding")
        }
        pendingRetire += seq
        rememberRetired(seq)
    }

    private fun rememberRetired(seq: Long) {
        if (retiredPeerSeqs.contains(seq)) return
        if (retiredPeerSeqs.size >= retiredCap) {
            var low = 0
            for (i in 1 until retiredPeerSeqs.size) if (retiredPeerSeqs[i] < retiredPeerSeqs[low]) low = i
            val forgotten = retiredPeerSeqs.removeAt(low)
            if (forgotten + 1 > retiredPeerFloor) retiredPeerFloor = forgotten + 1
        }
        retiredPeerSeqs += seq
    }

    /** RETIRE_CONNECTION_ID frames to send now (they move to the unacknowledged set). */
    fun takeRetireFrames(): List<Long> {
        val l = pendingRetire.toList()
        unackedRetire += l
        pendingRetire.clear()
        return l
    }

    fun onRetireAcked(seq: Long) {
        unackedRetire.remove(seq)
    }

    fun onRetireLost(seq: Long) {
        if (unackedRetire.remove(seq)) pendingRetire += seq
    }

    internal fun localForTest(seq: Long) = local.firstOrNull { it.seq == seq }

    internal fun peerSeqsForTest(): List<Long> = peer.map { it.seq }

    /** Test hook: every peer ID as `seq:cid:flags` (u used, h held by a path, c current), for failure messages. */
    internal fun peerStateForTest(): List<String> =
        peer.map { p ->
            "${p.seq}:${p.cid}:" +
                (if (p.used) "u" else "") + (if (p.heldByPath) "h" else "") + (if (p === current) "c" else "")
        }

    internal fun retiredSeqMemoryForTest(): Int = retiredPeerSeqs.size

    /** The peer ID to put in our packets: the lowest active one. */
    fun activePeerCid(): ConnectionId {
        current?.let {
            if (isActive(it)) {
                it.used = true
                return it.cid
            }
        }
        var best: Peer? = null
        for (i in peer.indices) {
            val p = peer[i]
            if (best == null || (best.heldByPath && !p.heldByPath) ||
                (best.heldByPath == p.heldByPath && p.seq < best.seq)
            ) {
                best = p
            }
        } // not one a probing path holds, when there is a choice
        best?.let {
            it.used = true
            it.heldByPath = false
        }
        current = best
        return best?.cid ?: ConnectionId.EMPTY
    }

    internal companion object {
        /** [fill]: our IDs retired within 3 x PTO that are replaced at once, in multiples of the number we keep issued. */
        const val REPLACEMENT_WINDOW = 2

        /** Draws of a new local ID before [newLocalCid] gives up for now (each collides with probability ~ IDs in use / 2^(8 x random bytes)). */
        const val UNIQUE_DRAWS = 16
    }
}

/** Remote addresses remembered per peer connection ID for its reset token: as many as the paths a connection keeps (4). */
private const val SENT_TOWARDS = 4
