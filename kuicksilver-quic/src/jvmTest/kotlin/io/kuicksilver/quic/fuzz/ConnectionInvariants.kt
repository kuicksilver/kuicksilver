// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.fuzz

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.quic.CollectingHandler
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.EcnState
import io.kuicksilver.quic.PREFERRED_SOCKET
import io.kuicksilver.quic.PathChangeReason
import io.kuicksilver.quic.PathId
import io.kuicksilver.quic.PathState
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.VersionProfile
import io.kuicksilver.quic.core.Path
import io.kuicksilver.quic.core.hasDcidForTest
import io.kuicksilver.quic.core.holdsPathFrames
import io.kuicksilver.quic.core.idleDeadline
import io.kuicksilver.quic.recovery.SpaceId
import io.kuicksilver.quic.wire.FrameDecoder
import io.kuicksilver.quic.wire.PacketHeaderCodec
import io.kuicksilver.quic.wire.PacketHeaderView
import io.kuicksilver.quic.wire.PacketType
import io.kuicksilver.quic.wire.WireReader
import io.kuicksilver.tls.TlsRole
import java.util.IdentityHashMap
import java.util.WeakHashMap

/**
 * The path, ECN, address, version and Stateless Reset invariants of the connection fuzzer, checked on every datagram an
 * [EndpointNet] carries and after every round ([round]). Each names the rule it enforces:
 *
 * - PMTU (RFC 8899 section 3, RFC 9000 section 14): no datagram but a PMTU probe is larger than its path's MTU when it was built (the
 *   `poll` of its batch), so datagrams above it never outnumber the probes sent; no datagram exceeds the peer's `max_udp_payload_size`; every path's MTU stays within 1200 and
 *   the configured and peer limits, and never above the largest datagram the network delivered from that side ("PMTU never above
 *   what the path delivers": an ICMP message must not raise it, section 14.2.1) unless the receiving side's program injected ACK
 *   frames (a peer acknowledging what never arrived); a client datagram carrying an Initial is at least 1200 bytes (section 14.1).
 *   The window check of section 3 is in [MtuCheckedCc].
 * - ECN (RFC 9000 section 13.4): no datagram is ECT-marked from a socket that does not mark or on a path whose validation failed
 *   or was disabled ("If validation fails, then the endpoint MUST disable ECN"); the counts a receiver reports never decrease and
 *   never exceed what the network delivered with each codepoint; no path is validated as capable when no marked datagram of its
 *   side arrived marked (a bleaching, remarking or ECT-dropping path), barring injected ACK frames.
 * - Stateless Reset (RFC 9000 section 10.3): a connection is reset only after a datagram ending in the token of a connection ID
 *   it used, not retired, towards the address the datagram came from; such a datagram of at least 21 bytes to an open connection
 *   always ends it (draining); a draining connection sends nothing; an endpoint never answers a reset of one of its connections
 *   with a reset, and every reset it sends is smaller than its trigger, one byte smaller for a trigger of 43 bytes or less
 *   (sections 10.3 and 10.3.3).
 * - Addresses (RFC 9000 sections 8.1, 9.3, 9.5, 9.6): the server sends at most three times the bytes it received to an address
 *   it has not validated; no connection ID goes out from two local sockets, and a client's to two server addresses; the client
 *   talks to the preferred address only once the handshake is confirmed, sends it non-probing packets only after validating it,
 *   moves there only validated and never to an address it was not offered; the server sends non-probing packets from its
 *   preferred address only once it moved there, on a validated path.
 * - Retry and Version Negotiation (RFC 9000 sections 6.2, 17.2.5; RFC 9368 section 4): the client acts on at most one Retry and
 *   one Version Negotiation, on neither after any other server packet, carries the Retry token in every later Initial, and never
 *   completes a handshake after acting on a forged Version Negotiation when the server supports its original version.
 */
@OptIn(ExperimentalKuicksilverApi::class)
internal class ConnectionInvariants(
    /** The packets are NullCryptoProvider's (plaintext): frames can be read. */
    private val plaintext: Boolean,
    private val serverVersions: List<VersionProfile>,
) : EndpointNet.Observer {
    lateinit var net: EndpointNet

    private companion object {
        /** Gate-made paths whose times F4 compares. */
        const val ADMITTED_KEPT = 32

        /** `KUICKSILVER_FUZZ_TRACE=1`: every datagram on standard output (debugging one input). */
        val TRACE = System.getenv("KUICKSILVER_FUZZ_TRACE") == "1"
    }

    /** HandshakeCompleted seen per side. */
    val completed = BooleanArray(2)

    /** The program injected frames sealed by this side that may acknowledge anything (ACK frames, raw bytes). */
    val fakeFrames = BooleanArray(2)

    private val confirmed = BooleanArray(2)
    private val maxDelivered = IntArray(2)
    private val markedArrived = BooleanArray(2)
    private val ecnDelivered = Array(2) { LongArray(4) }
    private val lastEcnCounts = Array(2) { LongArray(3) }
    private val over = IdentityHashMap<ConnectionCore, Int>()

    /**
     * The MTU of every path of the connection whose batch [sent] sees now, as it was when that batch was built ([polled]): a Packet
     * Too Big for an earlier datagram of the batch (EndpointNet's router answers while it carries the batch) may have lowered a path's
     * MTU since. The rest of the batch was built, and so sent by the connection, under the PLPMTU before it, which is what RFC 8899
     * section 3 constrains ("A PL MUST NOT send a datagram (other than a probe packet) with a size at the PL that is larger than
     * the current PLPMTU"). The endpoint loop drains Packet Too Big messages only between flushes (after a receive batch, in the path
     * sockets' receive loops); a flush that suspends inside a batch on a path socket that is not the accelerated one
     * (`flushSuspending`, `sendOutWith`, `SerializedSender.send`) can see one land meanwhile, and the datagrams already built still
     * go unchanged, as quic-go and ngtcp2 send theirs.
     */
    private val batchMtu = IdentityHashMap<Path, Int>()
    private var batchOf: ConnectionCore? = null

    /** Per side: connection ID (hex) -> local sockets it went out from; the client's -> server addresses it went to. */
    private val dcidSockets = Array(2) { HashMap<String, HashSet<Int>>() }
    private val dcidDestinations = HashMap<String, HashSet<InetSocketAddress>>()

    /** Per side: (connection ID hex, remote address, local address) of every datagram sent. */
    private val used = Array(2) { LinkedHashSet<Triple<String, InetSocketAddress, InetSocketAddress>>() }

    /** Per side: every reset token of the peer it ever held, by the hex of its connection ID. */
    private val seenTokens = Array(2) { LinkedHashMap<String, ByteArray>() }

    /** A valid reset reached the side in the current round ([beginRound] clears it): only then may the side close for one. */
    private val validResetSeen = BooleanArray(2)

    /** A reset with a token the side used, but from an address it never sent that ID to, reached it in the current datagram. */
    private var pendingStranger = -1
    private var pendingValidReset = -1
    private var stateBefore: ConnectionState? = null

    private val sentTo = HashMap<InetSocketAddress, Long>()
    private val receivedFrom = HashMap<InetSocketAddress, Long>()
    private val trusted = HashSet<InetSocketAddress>()

    private var serverMoved = false
    private var retryLocked = false
    private var lockedRetryScid: String? = null
    private var vnLocked = false
    private var lockedVn: List<Int>? = null
    private var firstVn: List<Int>? = null
    private val forgedVnLists = ArrayList<List<Int>>()
    private var forgedRetries = 0

    private val hv = PacketHeaderView()

    private fun fail(msg: String): Nothing = throw IllegalStateException(msg)

    private fun name(side: Int) = if (side == 0) "client" else "server"

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    private fun pathFor(
        c: ConnectionCore,
        socket: PathId,
        remote: InetSocketAddress,
    ): Path? = c.paths.all.firstOrNull { it.socket == socket && it.isRemote(remote) }

    /** The local address of [side] on [socket]. */
    private fun local(
        side: Int,
        socket: PathId,
    ): InetSocketAddress =
        if (side == 0) {
            net.clientAddress(socket)
        } else if (socket == PREFERRED_SOCKET) {
            EndpointNet.PREFERRED
        } else {
            EndpointNet.SERVER
        }

    // ---- datagrams ----

    override fun polled(
        side: Int,
        c: ConnectionCore,
    ) {
        batchMtu.clear()
        batchOf = c
        for (p in c.paths.all) batchMtu[p] = p.mtu
    }

    override fun sent(
        side: Int,
        c: ConnectionCore,
        f: Flight,
        socket: PathId,
    ) {
        val size = f.bytes.size
        if (side == 0) clientDatagrams[f.bytes] = clientSent++
        if (c.state == ConnectionState.Draining) fail("${name(side)} sent a $size-byte datagram while draining (RFC 9000 section 10.2.2)")
        if (c.state == ConnectionState.Confirmed) confirmed[side] = true
        val path = pathFor(c, socket, f.to)
        // ECN marks only from a marking socket, on a path still testing or capable (RFC 9000 section 13.4.2.2)
        if (f.ecn != Ecn.NotEct) {
            if (!net.capsOf(side, socket).ecnSend) fail("${name(side)} marked a datagram ${f.ecn} on a socket that does not mark")
            if (path != null && (path.ecn.state == EcnState.Failed || path.ecn.state == EcnState.Disabled)) {
                fail(
                    "${name(
                        side,
                    )} marked a datagram ${f.ecn} on path ${path.id.value} whose ECN is ${path.ecn.state} (RFC 9000 section 13.4.2.2)",
                )
            }
        }
        // RFC 8899 section 3: "A PL MUST NOT send a datagram (other than a probe packet) with a size at the PL that is larger than the
        // current PLPMTU"
        val sentMtu = path?.let { if (batchOf === c) batchMtu[it] else null } ?: path?.mtu
        if (path != null && sentMtu != null && size > sentMtu) {
            val n = (over[c] ?: 0) + 1
            over[c] = n
            if (n > c.pmtudProbesSentForTest) {
                fail(
                    "${name(
                        side,
                    )} sent $n datagrams above their path's MTU (this one $size > $sentMtu) but only ${c.pmtudProbesSentForTest} probes",
                )
            }
        }
        c.peerTp?.let {
            if (size >
                it.maxUdpPayloadSize
            ) {
                fail("${name(side)} sent $size bytes, above the peer's max_udp_payload_size ${it.maxUdpPayloadSize}")
            }
        }
        val b = PacketBuffer.of(f.bytes)
        try {
            if (!PacketHeaderCodec.parse(b, 0, size, c.remoteCid.length, hv)) return
            val dcid = ByteArray(hv.dcidLen) { b[hv.dcidOff + it] }
            if (side == 0 && hv.type == PacketType.Initial) {
                if (size < 1200) fail("client Initial datagram of $size bytes (RFC 9000 section 14.1: at least 1200)")
                if (c.retryReceivedForTest && hv.tokenLen == 0) fail("client Initial without the Retry token (RFC 9000 section 8.1.2)")
            }
            val key = hex(dcid)
            if (TRACE) {
                println(
                    "t=${net.now} ${name(
                        side,
                    )} sends ${hv.type} ${f.from}->${f.to} sock ${socket.value} ${size}B ${f.ecn} dcid $key${frames(b, size)}" +
                        " paths ${c.paths.all.map {
                            "${it.id.value}:${it.socket.value}:${it.remote}:${it.state}:${it.mtu}"
                        }} active ${c.path.id.value}" +
                        " peers ${c.cids.peerStateForTest()}",
                )
            }
            used[side] += Triple(key, f.to, f.from)
            noteTowards(side, key, f.to)
            if (hv.type == PacketType.OneRtt) {
                try {
                    cidReuse(side, key, socket, f.to, f.from)
                } catch (e: IllegalStateException) {
                    fail(
                        "${e.message}; this one to ${f.to}${frames(
                            b,
                            size,
                        )}, paths ${c.paths.all.map { "${it.id.value}:${it.socket.value}:${it.remote}:${it.state}" }}",
                    )
                }
            }
            if (side == 1) amplification(c, f)
            if (plaintext && hv.type == PacketType.OneRtt) preferredRules(side, c, f, socket, b)
        } finally {
            b.close()
        }
    }

    /** RFC 9000 section 9.5: "An endpoint MUST NOT reuse a connection ID when sending from more than one local address", nor a client to more than one destination. */
    private fun cidReuse(
        side: Int,
        dcid: String,
        socket: PathId,
        to: InetSocketAddress,
        local: InetSocketAddress,
    ) {
        val sockets = dcidSockets[side].getOrPut(dcid) { HashSet() }
        sockets += socket.value
        if (sockets.size > 1) fail("${name(side)} sent connection ID $dcid from sockets $sockets (RFC 9000 section 9.5)")
        if (side == 0) {
            val dests = dcidDestinations.getOrPut(dcid) { HashSet() }
            dests += to
            if (dests.size > 1) fail("client sent connection ID $dcid to $dests (RFC 9000 section 9.5)")
        } else {
            serverDestinations(dcid, local, to)
        }
    }

    /**
     * RFC 9000 section 9.5: "an endpoint MUST NOT reuse a connection ID when sending to more than one destination address", except that
     * one that receives "packets from a new source address with the same Destination Connection ID ... MAY continue to use the current
     * connection ID with the new remote address while still sending from the same local address". The server may send the client's ID
     * [dcid] from [local] to a second client address only when a client datagram from there to [local] carried an ID of ours the client
     * used from the first address while [dcid] was the server's latest ID there: the one of the latest datagram it sent from there that
     * arrived when the server first sent [dcid] there (not the latest to arrive: the packets of a new source address may carry an older
     * ID of ours, from a datagram the network delivered late), or one it changed to there before the server went on to another ID (the
     * "same Destination Connection ID" as on the path [dcid] went to, which the client's own packets already link to the new address).
     */
    private fun serverDestinations(
        dcid: String,
        local: InetSocketAddress,
        to: InetSocketAddress,
    ) {
        lastServerDcidTo[to to local] = dcid
        val firsts = serverDcidUses.getOrPut(dcid) { LinkedHashMap() }
        if (to in firsts) return
        val there = (oursFrom[to to local] ?: emptySet<String>()).map { handshakeId(it) }
        for ((a1, ours) in firsts) {
            if (ours.isEmpty() || ours.none { handshakeId(it) in there }) {
                fail(
                    "server sent the client's connection ID $dcid from $local to $to after $a1, " +
                        "but the client never used there the ID of ours it used from $a1 (${ours.joinToString()}) (RFC 9000 section 9.5)",
                )
            }
        }
        firsts[to] = LinkedHashSet<String>().also { set -> lastOursFrom[to to local]?.let { set += it.second } }
    }

    /**
     * The handshake's IDs are one: the client's first DCID and a Retry's SCID stand for our sequence-0 ID until the client has it (it
     * changes to it on our first Initial, not by choice).
     */
    private fun handshakeId(id: String): String {
        val c = net.client
        if (id == hex(c.odcid.toByteArray()) || id == c.retryScid?.let { hex(it.toByteArray()) }) {
            return net.serverCore
                ?.cids
                ?.localCidOf(0)
                ?.let { hex(it.toByteArray()) } ?: id
        }
        return id
    }

    /**
     * Server: the client's IDs it sent with, by destination: the IDs of ours the client used from that address while the ID was the
     * server's latest there (the one it last used there when the server first sent the ID there, and every one its datagrams to that
     * server address carried after, until the server sent there with another ID).
     */
    private val serverDcidUses = HashMap<String, LinkedHashMap<InetSocketAddress, LinkedHashSet<String>>>()

    /** Server: the client's ID its latest 1-RTT datagram to (client address, server address) carried. */
    private val lastServerDcidTo = HashMap<Pair<InetSocketAddress, InetSocketAddress>, String>()

    /**
     * The datagrams the client sent (arrays compare by identity), as forged ones a fuzz program injects from the client's address (a
     * Stateless Reset, say) carry IDs the client never used.
     */
    private val clientDatagrams = WeakHashMap<ByteArray, Long>()
    private var clientSent = 0L

    /**
     * The IDs of ours in client datagrams by (client address, server address), and the one of the latest the client sent among them:
     * a datagram the network delivers late (reordered, or from another of the client's addresses that a NAT rebinding merged with this
     * one) does not show which ID the client uses there now.
     */
    private val oursFrom = HashMap<Pair<InetSocketAddress, InetSocketAddress>, HashSet<String>>()
    private val lastOursFrom = HashMap<Pair<InetSocketAddress, InetSocketAddress>, Pair<Long, String>>()

    /** RFC 9000 sections 8.1 and 9.3: three times what an unvalidated address sent, at most. */
    private fun amplification(
        c: ConnectionCore,
        f: Flight,
    ) {
        val a = f.to
        if (a in trusted) return
        if (c.paths.all.any { it.isRemote(a) && it.amplification.validated }) {
            trusted += a
            return
        }
        val sent = (sentTo[a] ?: 0L) + f.bytes.size
        sentTo[a] = sent
        val received = receivedFrom[a] ?: 0L
        if (sent > 3 * received) fail("server sent $sent bytes to unvalidated $a, which sent $received (RFC 9000 section 8.1)")
    }

    /** RFC 9000 section 9.6: probing only towards an unvalidated preferred address, non-probing from it only after the move. */
    private fun preferredRules(
        side: Int,
        c: ConnectionCore,
        f: Flight,
        socket: PathId,
        b: PacketBuffer,
    ) {
        val toPreferred = side == 0 && f.to == EndpointNet.PREFERRED
        val fromPreferred = side == 1 && socket == PREFERRED_SOCKET
        if (!toPreferred && !fromPreferred) return
        if (toPreferred &&
            !confirmed[0]
        ) {
            fail("client sent to the preferred address before the handshake was confirmed (RFC 9000 section 9.6.1)")
        }
        val pnLen = (f.bytes[0].toInt() and 3) + 1
        val start = hv.pnOffset + pnLen
        val end = f.bytes.size - 16
        if (end <= start) return
        val r = WireReader(b, start, end)
        val h = CollectingHandler()
        try {
            FrameDecoder.decode(r, PacketType.OneRtt, h)
        } catch (_: Exception) {
            return // frames the receiver would refuse (an injection): no verdict on them
        }
        if (r.probingOnly) return
        if (toPreferred) {
            val p = pathFor(c, socket, f.to)
            if (p == null || p.state != PathState.Validated) {
                fail(
                    "client sent a non-probing packet ${frameNames(
                        h,
                    )} to the preferred address before validating it (RFC 9000 section 9.6.2)",
                )
            }
        } else if (!c.leftOriginalAddress) {
            fail(
                "server sent a non-probing packet ${frameNames(
                    h,
                )} from its preferred address to ${f.to} before moving there (active path " +
                    "${c.path.id.value} on socket ${c.path.socket.value}, ${c.path.state}; RFC 9000 section 9.6.2)",
            )
        }
    }

    /** The frames of the 1-RTT packet in [b] (header in [hv]) when the packets are plaintext, for failure messages. */
    private fun frames(
        b: PacketBuffer,
        size: Int,
    ): String {
        if (!plaintext || hv.type != PacketType.OneRtt) return ""
        val start = hv.pnOffset + (b[0].toInt() and 3) + 1
        val h = CollectingHandler()
        try {
            FrameDecoder.decode(WireReader(b, start, size - 16), PacketType.OneRtt, h)
        } catch (_: Exception) {
            return " (undecodable)"
        }
        return " " + h.frames.joinToString(",", "[", "]") { it.toString().take(60) }
    }

    /** The ID of ours (hex) the first packet of a client datagram [f] carries, when it parses. */
    private fun serverCid(f: Flight): String? {
        val b = PacketBuffer.of(f.bytes)
        try {
            if (!PacketHeaderCodec.parse(b, 0, f.bytes.size, 8, hv)) return null
            if (hv.type == null || hv.dcidLen == 0) return null
            return hex(ByteArray(hv.dcidLen) { b[hv.dcidOff + it] })
        } finally {
            b.close()
        }
    }

    private fun frameNames(h: CollectingHandler): String = h.frames.joinToString(",", "[", "]") { it::class.simpleName ?: "?" }

    override fun delivered(
        side: Int,
        f: Flight,
    ) {
        val size = f.bytes.size
        if (TRACE) println("t=${net.now} ${name(side)} gets ${f.from}->${f.to} ${size}B ${f.ecn}")
        if (side == 1) {
            receivedFrom[f.from] = (receivedFrom[f.from] ?: 0L) + size
            serverCid(f)?.takeIf { f.bytes in clientDatagrams }?.let { ours ->
                oursFrom.getOrPut(f.from to f.to) { HashSet() } += ours
                val sent = clientDatagrams[f.bytes] ?: Long.MAX_VALUE // one not seen sent counts as the latest
                if (sent >= (lastOursFrom[f.from to f.to]?.first ?: -1L)) lastOursFrom[f.from to f.to] = sent to ours
                // the client changed to another ID of ours where the server's latest ID goes: one more that may show there
                lastServerDcidTo[f.from to f.to]?.let { d -> serverDcidUses[d]?.get(f.from)?.add(ours) }
            }
        }
        if (size > maxDelivered[1 - side]) maxDelivered[1 - side] = size
        ecnDelivered[side][f.ecn.ordinal]++
        if (f.ecn == Ecn.Ect0 || f.ecn == Ecn.Ce) markedArrived[1 - side] = true
        val c = net.core(side)
        pendingValidReset = -1
        stateBefore = c?.state
        pendingStranger = if (c != null && strangerReset(side, c, f)) side else -1
        if (c != null && validReset(side, c, f)) {
            validResetSeen[side] = true
            pendingValidReset = side
        } else if (c != null && size >= 21 && resetShaped(side, c, f)) {
            QuicReach.hit("reset.invalidIgnored")
        }
        if (side == 1) serverHandling = true
    }

    override fun handled(
        side: Int,
        f: Flight,
    ) {
        if (side == 1) {
            serverHandling = false
            packetViolation?.let { fail(it) }
            packetsBalanced()
        }
        if (side == 1 && refusedInDatagram) {
            refusedInDatagram = false
            hooked?.let { c ->
                val spent = c.glitch?.spent ?: 0L
                if (spent != glitchAtRefusal) fail("server spent ${spent - glitchAtRefusal} glitch token(s) on a datagram it refused")
                val st = c.state
                // a Stateless Reset found after the receive loop is the datagram's own (RFC 9000 section 10.3.1: the comparison
                // "MUST be performed" when its first packet failed, and a refused 1-RTT packet may end in a valid token)
                val reset = c.closedReason is QuicException.ConnectionLost.StatelessReset
                if (!reset && (st == ConnectionState.Closing || st == ConnectionState.Draining || st == ConnectionState.Closed)) {
                    fail("server closed while handling a datagram it refused a packet of")
                }
            }
        }
        if (pendingStranger == side) {
            pendingStranger = -1
            val c = net.core(side)
            if (c != null && c.state != ConnectionState.Draining &&
                c.state != ConnectionState.Closed
            ) {
                QuicReach.hit("reset.strangerIgnored")
            }
        }
        if (pendingValidReset != side) return
        pendingValidReset = -1
        val c = net.core(side) ?: return
        val registered = c in net.endpoint(side).connections() || c.state == ConnectionState.Closed
        val open =
            stateBefore == ConnectionState.Handshaking || stateBefore == ConnectionState.Established ||
                stateBefore == ConnectionState.Confirmed || stateBefore == ConnectionState.Closing
        // the tokens of an address the connection still has a path to: an address it left is no longer one it "recently sent" to
        // (section 10.3.1), and the endpoint routes a reset by the paths' addresses
        val onPath = c.paths.all.any { it.isRemote(f.from) }
        if (!registered || !open || !onPath || f.bytes.size < 21) return
        if (c.state != ConnectionState.Draining && c.state != ConnectionState.Closed) {
            fail(
                "${name(
                    side,
                )} in $stateBefore did not take a valid ${f.bytes.size}-byte Stateless Reset from ${f.from} (RFC 9000 section 10.3.1)" +
                    " [examined ${net.endpoint(
                        side,
                    ).resetCandidatesExaminedForTest}, invalid ${c.invalidResets}, remotes ${c.registeredRemotes}]",
            )
        }
    }

    override fun stateless(
        side: Int,
        trigger: Flight,
        answer: ByteArray,
    ) {
        if (answer[0].toInt() and 0x80 != 0) return // Retry, Version Negotiation, an Initial close
        QuicReach.hit("reset.sent")
        val n = trigger.bytes.size
        if (answer.size >=
            n
        ) {
            fail("${name(side)} answered a $n-byte datagram with a ${answer.size}-byte Stateless Reset (RFC 9000 section 10.3.3)")
        }
        if (n <= 43 && answer.size != n - 1) {
            fail(
                "${name(
                    side,
                )} answered a $n-byte datagram with a ${answer.size}-byte Stateless Reset (RFC 9000 section 10.3: one byte shorter)",
            )
        }
        val c = net.core(side)
        if (c != null &&
            validReset(side, c, trigger)
        ) {
            fail("${name(side)} answered a Stateless Reset of its own connection with one (RFC 9000 section 10.3)")
        }
    }

    /** The datagram ends with the token of a connection ID [side] holds, used towards the address the datagram came from. */
    private fun validReset(
        side: Int,
        c: ConnectionCore,
        f: Flight,
    ): Boolean {
        if (f.bytes.size < 17) return false
        val tail = f.bytes.copyOfRange(f.bytes.size - 16, f.bytes.size)
        for ((cid, token) in c.cids.peerTokensForTest()) {
            if (token == null || !token.contentEquals(tail)) continue
            if (f.from in towards(side, hex(cid.toByteArray()))) return true
        }
        return false
    }

    /**
     * The remote addresses [side] sent the peer's ID [key] to, as the engine remembers them for its token (RFC 9000 section 10.3.1,
     * "recently sent"; ConnectionIdManager's ring of SENT_TOWARDS addresses: a known one stays, a new one evicts the oldest).
     */
    private fun towards(
        side: Int,
        key: String,
    ): List<InetSocketAddress> = rings[side][key] ?: emptyList()

    private val rings = Array(2) { HashMap<String, ArrayDeque<InetSocketAddress>>() }

    private fun noteTowards(
        side: Int,
        key: String,
        to: InetSocketAddress,
    ) {
        val r = rings[side].getOrPut(key) { ArrayDeque() }
        if (to in r) return
        r.addLast(to)
        if (r.size > 4) r.removeFirst()
    }

    /** The datagram ends with the token of an ID [side] used, but towards other addresses than its source. */
    private fun strangerReset(
        side: Int,
        c: ConnectionCore,
        f: Flight,
    ): Boolean {
        if (f.bytes.size < 21) return false
        val tail = f.bytes.copyOfRange(f.bytes.size - 16, f.bytes.size)
        for ((cid, token) in c.cids.peerTokensForTest()) {
            if (token == null || !token.contentEquals(tail)) continue
            val t = towards(side, hex(cid.toByteArray()))
            if (t.isNotEmpty() && f.from !in t) return true
        }
        return false
    }

    /** The datagram ends with any token [side] holds or held. */
    private fun resetShaped(
        side: Int,
        c: ConnectionCore,
        f: Flight,
    ): Boolean {
        val tail = f.bytes.copyOfRange(f.bytes.size - 16, f.bytes.size)
        return seenTokens[side].values.any { it.contentEquals(tail) } ||
            c.cids.peerTokensForTest().any { it.second?.contentEquals(tail) == true }
    }

    /** A forged reset's token and its source and destination: [variant] as [ConnProgram.E_RESET] lists them. */
    fun resetToken(
        side: Int,
        c: ConnectionCore,
        variant: Int,
    ): Triple<ByteArray, InetSocketAddress, InetSocketAddress>? {
        val held = c.cids.peerTokensForTest().mapNotNull { (cid, t) -> t?.let { hex(cid.toByteArray()) to it } }
        val activeRemote = c.path.remote
        val activeLocal = local(side, c.path.socket)
        return when (variant) {
            1 -> {
                val heldKeys = held.map { it.first }.toSet()
                seenTokens[side].entries.firstOrNull { it.key !in heldKeys }?.let { Triple(it.value, activeRemote, activeLocal) }
            }

            2 -> {
                held.firstOrNull { (k, _) -> used[side].none { it.first == k } }?.let { Triple(it.second, activeRemote, activeLocal) }
            }

            3 -> {
                Triple(ByteArray(16) { (it * 7 + 1).toByte() }, activeRemote, activeLocal)
            }

            else -> {
                for ((k, t) in held) {
                    val u = used[side].lastOrNull { it.first == k } ?: continue
                    return Triple(t, u.second, u.third)
                }
                null
            }
        }
    }

    /** An address that [side] never talked to, on the peer's side of the network. */
    fun stranger(side: Int): InetSocketAddress = if (side == 0) EndpointNet.STRANGER else InetSocketAddress("10.0.9.9", 50000)

    fun forgedRetry(bytes: ByteArray) {
        forgedRetries++
        bytes.size
    }

    fun forgedVn(
        bytes: ByteArray,
        variant: Int,
    ) {
        if (variant == 0) return // the server's own, again
        val list = ArrayList<Int>()
        var i = 1 + 4 + 1 + (bytes[5].toInt() and 0xff)
        i += 1 + (bytes[i].toInt() and 0xff)
        while (i + 4 <= bytes.size) {
            list += ((bytes[i].toInt() and 0xff) shl 24) or ((bytes[i + 1].toInt() and 0xff) shl 16) or
                ((bytes[i + 2].toInt() and 0xff) shl 8) or (bytes[i + 3].toInt() and 0xff)
            i += 4
        }
        forgedVnLists += list
    }

    // ---- events and rounds ----

    fun event(
        side: Int,
        c: ConnectionCore,
        e: ConnectionEvent,
    ) {
        if (TRACE) {
            val what =
                when (e) {
                    is ConnectionEvent.PathChanged -> "PathChanged(${e.old.value}->${e.new.value} ${e.reason})"
                    is ConnectionEvent.PathFailed -> "PathFailed(${e.path.value} ${e.reason})"
                    is ConnectionEvent.PathValidated -> "PathValidated(${e.path.value})"
                    else -> e::class.simpleName
                }
            println("t=${net.now} ${name(side)} event $what active ${c.path.id.value} peers ${c.cids.peerStateForTest()}")
        }
        when (e) {
            is ConnectionEvent.HandshakeCompleted -> {
                completed[side] = true
                if (side == 0) {
                    val acted = c.receivedVnVersions?.toList()
                    if (acted != null && acted in forgedVnLists && c.config.firstVersion in serverVersions) {
                        fail("client completed the handshake after acting on a forged Version Negotiation $acted (RFC 9368 section 4)")
                    }
                }
            }

            is ConnectionEvent.Closed -> {
                if (e.reason is QuicException.ConnectionLost.NoViablePath) QuicReach.hit("migration.noViablePath")
                if (e.reason is QuicException.ConnectionLost.StatelessReset) {
                    if (!validResetSeen[side]) {
                        fail(
                            "${name(side)} was reset without a valid Stateless Reset in that round (RFC 9000 section 10.3.1)",
                        )
                    }
                    QuicReach.hit("reset.recognised")
                }
                val r = e.reason
                if (side == 0 && r is QuicException.ConnectionLost.TransportClosed && r.code == TransportError.VERSION_NEGOTIATION_ERROR) {
                    QuicReach.hit("vn.downgradeRefused")
                }
            }

            is ConnectionEvent.PathFailed -> {
                if (side == 0 && c.peerTp?.preferredAddressPresent == true) QuicReach.hit("preferred.failed")
            }

            is ConnectionEvent.PathValidated -> {
                if (side == 0) QuicReach.hit("migration.validated")
            }

            is ConnectionEvent.PathChanged -> {
                if (side == 1 && e.reason == PathChangeReason.PreferredAddress && !serverMoved) {
                    serverMoved = true
                    // the move itself needs a validated path at the preferred address (section 9.6.2), as the path was at the switch
                    // (EndpointNet records it then): events are read at the end of the round, and by then the path may be validated
                    // again (a client migrating from it in the same round, section 9.3.3), have failed that, or be gone. Later paths
                    // there (a NAT rebinding of the client) may be unvalidated, as any migration's (section 9.3)
                    val m = net.serverPreferredMoves.lastOrNull { it.path == e.new }
                    if (m == null || m.socket != PREFERRED_SOCKET || m.state != PathState.Validated) {
                        fail(
                            "server moved to its preferred address without a validated path there (RFC 9000 section 9.6.2): " +
                                "${e.new} ${m?.socket} ${m?.state}",
                        )
                    }
                }
            }

            else -> {}
        }
    }

    /** Before every round. */
    fun beginRound() {
        validResetSeen.fill(false)
    }

    /** After every round. */
    fun round() {
        for (side in 0..1) {
            val c = net.core(side) ?: continue
            if (c.state == ConnectionState.Confirmed) confirmed[side] = true
            for ((cid, t) in c.cids.peerTokensForTest()) if (t != null) seenTokens[side].getOrPut(hex(cid.toByteArray())) { t }
            pathRules(side, c)
            boundRules(side, c)
            responseRules(side, c)
            ecnCounts(side, c)
        }
        clientRules(net.client)
        net.serverCore?.let { s -> if (!net.serverLostState) waitRules(s) }
        net.serverCore?.let { s ->
            // the move is reported (PathChanged, checked in event); one that was not is a move nothing checked
            if (!serverMoved &&
                s.leftOriginalAddress
            ) {
                fail("server left its original address without reporting a move to its preferred address")
            }
        }
        val ptb = net.server.ptbAccepted + net.clientEp.ptbAccepted
        if (ptb > 0) QuicReach.hit("pmtud.ptbAccepted")
        if (net.server.ptbIgnored + net.clientEp.ptbIgnored > 0) QuicReach.hit("pmtud.ptbIgnored")
        if (forgedRetries > 0 && net.client.retryReceivedForTest.not() && net.client.anyPeerPacket) QuicReach.hit("retry.forgedIgnored")
    }

    /** The server's gate-made paths: when each was made (F4), newest last, at most [ADMITTED_KEPT]. */
    private val admittedAt = ArrayDeque<Long>()
    private var hooked: ConnectionCore? = null

    /** F6 beyond the refusal: a 1-RTT packet of the datagram being handled was refused, and the glitch tokens spent then. */
    private var refusedInDatagram = false
    private var glitchAtRefusal = 0L

    /**
     * F6 per packet: what the server held when each packet being processed started, innermost last (held ones fed again may nest;
     * today they are fed outside the receive loop).
     */
    private class PacketStart(
        val glitch: Long,
        val state: ConnectionState,
    ) {
        var refused = false
    }

    private val packetStarts = ArrayList<PacketStart>()

    /**
     * The first F6 violation of a packet, found inside the core (whose isolation would turn an exception into an internal close and
     * hide it behind the close), thrown once the endpoint handled the datagram ([handled]) or at the round's end.
     */
    private var packetViolation: String? = null

    /** Fails when a packet's start has no done (a frame left unjudged): the hooks' placement in the receiver checks itself. */
    private fun packetsBalanced() {
        if (packetStarts.isNotEmpty()) fail("server packet start/done unbalanced: ${packetStarts.size} start(s) without a done")
    }

    /** Between [delivered] and [handled] of a datagram to the server: only a refusal then may arm the datagram's check. */
    private var serverHandling = false

    /**
     * The bound on per-path state (docs/architecture.md, A1 and B1): F1 at most four paths; F2 every controller a stored packet or a
     * lost-packet record refers to is a live path's or a retired one, at most eight; F3 at most `retiredControllers` retired, none a
     * live path's; F4 the server's paths for new addresses within the budget (`newPathBurst` + one per second, the preferred socket's
     * own token aside); F5 a refused packet is not recorded for acknowledgement; F6 a refusal leaves the connection open and spends no
     * glitch token, checked for the packet from its start to its end (`packetStartedForTest` .. `packetDoneForTest`: the gate, the
     * refusal and the settling after it, in a datagram or fed again), and again once the endpoint handled the datagram of a 1-RTT
     * packet refused in the receive loop ([handled]: nothing follows a short header in its datagram, so the rest of the handling is
     * that of the packet; timers run after; a Stateless Reset the receiver finds after the loop is the datagram's own, RFC 9000
     * section 10.3.1; a held packet fed again is judged per packet only, the handling around it being that of other packets). Blind
     * spot: the receiver's own code between one packet's done and the next one's start in `replayBuffered` is no packet's, so a token
     * spent or a close made there because of a refused held packet is attributed to none (docs/spec/threat-model.md); F8 every
     * path made by the gate had its first sight (`Path.opened`) by the end of the round; F9 no two paths hold one peer address on one
     * socket (packets find their path by both). F7 is `recoveryViolationForTest`, checked every round by the harness; F10, that owed
     * PATH_RESPONSEs leave once they can, is [responseRules].
     */
    private fun boundRules(
        side: Int,
        c: ConnectionCore,
    ) {
        pathBoundViolation(c)?.let { fail("${name(side)}: $it") }
        if (side != 1) return
        packetViolation?.let { fail(it) }
        packetsBalanced()
        // RFC 9000 section 8.1: a held long-header packet fed again would count its datagram toward a move's accounting twice
        if (c.receiver.replayedHandshakeCounted != 0L) fail("server counted a held Initial or Handshake packet toward an address again")
        if (hooked !== c) {
            hooked = c
            admittedAt.clear()
            refusedInDatagram = false
            packetStarts.clear()
            packetViolation = null
            c.packetStartedForTest = { packetStarts += PacketStart(c.glitch?.spent ?: 0L, c.state) }
            c.packetDoneForTest = {
                val start = packetStarts.removeLastOrNull()
                if (start != null && start.refused && packetViolation == null) {
                    val spent = (c.glitch?.spent ?: 0L) - start.glitch
                    packetViolation =
                        if (spent != 0L) {
                            "server spent $spent glitch token(s) on a packet it refused"
                        } else if (c.state != start.state) {
                            "server closed while handling a packet it refused (${start.state} -> ${c.state})"
                        } else {
                            null
                        }
                }
            }
            c.pathAdmittedForTest = { p ->
                if (p.socket != io.kuicksilver.quic.PREFERRED_SOCKET) {
                    admittedAt.addLast(c.now.nanos)
                    if (admittedAt.size > ADMITTED_KEPT) admittedAt.removeFirst()
                    val burst = c.config.limits.newPathBurst
                    val perSecond = c.config.limits.newPathsPerSecond
                    val j = admittedAt.size - 1
                    for (i in 0 until j) {
                        val seconds = (admittedAt[j] - admittedAt[i]) / 1_000_000_000L
                        // + 1: a token refills continuously, so a second may hold one more than its whole seconds
                        if (j - i + 1 > burst + seconds * perSecond + 1) {
                            fail("server made ${j - i + 1} paths for new addresses in ${seconds}s (budget $burst + $perSecond/s)")
                        }
                    }
                }
            }
            c.pathRefusedForTest = { space, pn ->
                if (c.loss
                        .space(space)
                        .ack
                        .isDuplicate(pn)
                ) {
                    fail("server refused packet $pn of $space but recorded it for acknowledgement")
                }
                val st = c.state
                if (st == ConnectionState.Closing || st == ConnectionState.Draining || st == ConnectionState.Closed) {
                    fail("server closed on refusing packet $pn")
                }
                packetStarts.lastOrNull()?.refused = true // judged when the packet is done (packetDoneForTest)
                // only a packet of the receive loop arms the datagram's check: a held packet fed again, even one of the datagram
                // being handled, is refused inside the handling of the packet that brought its keys, among other packets (RFC 9001
                // section 5.7), so the rest of that handling is theirs and the held packet's own is judged when it is done; so is a
                // refusal outside the handling of any datagram (a handshake that completes in `resumeVerify` or `resumeSni` feeds
                // held packets there): no datagram is its doing
                if (serverHandling && !c.receiver.inZeroRtt && !c.receiver.replayingForTest) {
                    refusedInDatagram = true
                    glitchAtRefusal = c.glitch?.spent ?: 0L
                }
            }
        }
    }

    private fun pathRules(
        side: Int,
        c: ConnectionCore,
    ) {
        val peerMax = c.peerTp?.maxUdpPayloadSize
        // one path per local socket and peer address (the handshake-time candidate aside, which holds an address the active path left)
        val pairs = HashSet<List<Any?>>()
        for (p in c.paths.all) {
            if (p.handshakeCandidate) continue
            // packets find their path by socket and peer address (Paths.byRemote; a path keeps the local address it was made with)
            if (!pairs.add(listOf(p.socket.value, p.remoteKey, p.remote.port))) {
                fail(
                    "${name(
                        side,
                    )} has two paths from socket ${p.socket.value} to ${p.remote}: ${c.paths.all.map {
                        "${it.id.value}:${it.socket.value}:${it.remote}:${it.state}"
                    }}",
                )
            }
        }
        for (p in c.paths.all) {
            if (p.mtu < 1200) fail("${name(side)} path ${p.id.value} has MTU ${p.mtu} < 1200 (RFC 9000 section 14)")
            if (p.mtu > c.config.maxUdpPayloadSize) fail("${name(side)} path ${p.id.value} MTU ${p.mtu} above our own limit")
            if (peerMax != null &&
                p.mtu > peerMax
            ) {
                fail("${name(side)} path ${p.id.value} MTU ${p.mtu} above the peer's max_udp_payload_size $peerMax")
            }
            if (!fakeFrames[1 - side] && p.mtu > maxOf(1200, maxDelivered[side])) {
                fail(
                    "${name(
                        side,
                    )} path ${p.id.value} MTU ${p.mtu} above the largest datagram the network delivered from it (${maxDelivered[side]})",
                )
            }
            // every path of a socket that sets DF runs DPLPMTUD (RFC 9000 section 14.2: "An endpoint SHOULD use DPLPMTUD"; section
            // 14.3: an MPS "for each combination of local and remote IP addresses"), and every path of a marking socket validates ECN
            // (section 13.4.2: "for each new connection, when switching to a server's preferred address, and on active connection
            // migration to a new path")
            val caps = net.capsOf(side, p.socket)
            if (caps.df && c.config.pmtud && p.pmtud == null && p.state != PathState.Closed) {
                fail("${name(side)} path ${p.id.value} (socket ${p.socket.value}, to ${p.remote}) runs no DPLPMTUD on a socket with DF")
            }
            if (caps.ecnSend && p.ecn.state == EcnState.Disabled && p.state != PathState.Closed) {
                fail("${name(side)} path ${p.id.value} (socket ${p.socket.value}, to ${p.remote}) does not use ECN on a marking socket")
            }
            if (p.ecn.state == EcnState.Capable && !markedArrived[side] && !fakeFrames[1 - side]) {
                fail(
                    "${name(
                        side,
                    )} path ${p.id.value} validated ECN though no marked datagram of it arrived marked (RFC 9000 section 13.4.2.1)",
                )
            }
        }
    }

    /**
     * F10: after the round's poll, a PATH_RESPONSE stays queued only while it cannot be sent (RFC 9000 section 8.2.2: "MUST respond",
     * "MUST NOT delay transmission ... unless constrained by congestion control"): one owed from the path's own address waits for a
     * peer connection ID it may use there (section 9.5; `hasDcidForTest`: `dcidFor` taking none), one owed from another address of
     * ours for a spare ID and room to retire it, and either for anti-amplification budget (section 8.1: under 64 bytes left) or, with
     * the path's window full, for an acknowledgement once `QuicLimits.pathFramePackets` packets of such frames are out (`holdsPathFrames`).
     * Judged when the connection sends 1-RTT, is not closing and is not past its idle deadline, and for other paths than the active
     * one when the poll left room in its batch. The active path's own responses ride its regular datagrams: they may stay only when
     * that poll sent a whole send quantum and the datagrams it built on the path were full of them (none when the quantum went to
     * other paths), the path waits for a peer ID, or its budget is under 64 bytes; a full congestion window holds none of them below
     * that bound.
     */
    private fun responseRules(
        side: Int,
        c: ConnectionCore,
    ) {
        countRules(side, c)
        val n = net.lastPollCount[c] ?: return
        if (c.writeKeys[3] == null || c.closeFrame != null) return
        val st = c.state
        if (st == ConnectionState.Closing || st == ConnectionState.Draining || st == ConnectionState.Closed) return
        // past the idle deadline nothing is sent (section 10.1): the connection is idle whatever is queued
        if (c.idleDeadline() <= net.now) return
        val a = c.paths.active
        // the active path's own responses go in its regular datagrams, ahead of everything else and of the window check: they may
        // stay only past one send quantum (the one limit congestion control puts on those datagrams), and then only as many as the
        // datagrams that poll built on the path had no room for; never because the window is full, nor because a batch filled
        // with datagrams that together stayed below the quantum and so had room for them
        if (a.ownResponses > 0 && (a.amplification.validated || a.amplification.budget() >= 64) && !a.waitsForPeerCid &&
            !c.holdsPathFrames(a)
        ) {
            val bytes = net.lastPollBytes[c] ?: 0
            if (bytes < c.cc.sendQuantum) {
                fail(
                    "${name(side)} kept ${a.ownResponses} PATH_RESPONSEs on its active path after a poll of $n datagrams, $bytes bytes, " +
                        "below its send quantum of ${c.cc.sendQuantum} (RFC 9000 section 8.2.2)",
                )
            }
            // a poll whose quantum went to other paths' datagrams built none on this one, and its responses wait for the next; each
            // regular datagram it did build there took what fitted of them: about 127 in 1200 bytes, here counted from the
            // datagram's size less the most a header (20-byte ID, 4-byte packet number, tag), an ACK frame and a PATH_CHALLENGE
            // take, once the connection is confirmed and no packet of another space can share the datagram
            val (path, before) = net.lastPollActiveOwed[c] ?: (null to 0)
            val sizes = net.lastPollToActive[c].orEmpty()
            if (path === a && st == ConnectionState.Confirmed && sizes.isNotEmpty()) {
                val ack =
                    c.loss
                        .space(SpaceId.Application)
                        .ack
                        .ackOverhead(net.now, c.config.ackDelayExponent)
                val room = sizes.sumOf { maxOf(0, (it - 1 - 20 - 4 - 16 - ack - 9) / 9) }
                if (a.ownResponses > before - room) {
                    fail(
                        "${name(side)} kept ${a.ownResponses} PATH_RESPONSEs on its active path after a poll of its whole send " +
                            "quantum whose ${sizes.size} datagrams there had room for $room of the $before owed (RFC 9000 section 8.2.2)",
                    )
                }
            }
        }
        if (n >= EndpointNet.BATCH) return
        for (p in c.paths.all) {
            if (!p.amplification.validated && p.amplification.budget() < 64) continue
            if (c.holdsPathFrames(p)) continue
            if (p.strayResponses > 0 && c.cids.canRetireOneMore() && c.cids.hasSparePeer()) {
                fail(
                    "${name(side)} kept ${p.strayResponses} PATH_RESPONSEs to ${p.remote} from another address of ours after its poll, " +
                        "with a spare ID and room to retire it (RFC 9000 section 8.2.2)",
                )
            }
            if (p !== c.paths.active && p.ownResponses > 0 && c.hasDcidForTest(p)) {
                fail(
                    "${name(side)} kept ${p.ownResponses} PATH_RESPONSEs to ${p.remote} after its poll, with an ID to send them " +
                        "(RFC 9000 section 8.2.2)",
                )
            }
        }
    }

    /**
     * F10 judges by the paths' counts of owed responses (`Path.ownResponses`, `Path.strayResponses`), which the poll reads instead of
     * the queue: every round they are recounted from the queue, every entry of which belongs to a live path.
     */
    private fun countRules(
        side: Int,
        c: ConnectionCore,
    ) {
        val q = c.paths
        val own = IdentityHashMap<Path, Int>()
        val stray = IdentityHashMap<Path, Int>()
        for (i in 0 until q.responses) {
            val p = q.responsePath[i] ?: fail("${name(side)}'s owed PATH_RESPONSE $i has no path")
            if (q.all.none { it === p }) fail("${name(side)} owes a PATH_RESPONSE on path ${p.id.value}, which is gone")
            val m = if (q.responseFrom[i] == null) own else stray
            m[p] = (m[p] ?: 0) + 1
        }
        for (p in q.all) {
            if (p.ownResponses != (own[p] ?: 0) || p.strayResponses != (stray[p] ?: 0)) {
                fail(
                    "${name(side)} path ${p.id.value} counts ${p.ownResponses} own and ${p.strayResponses} stray PATH_RESPONSEs, the " +
                        "queue holds ${own[p] ?: 0} and ${stray[p] ?: 0}",
                )
            }
        }
    }

    /**
     * A reverted server path that waits for a peer connection ID (RFC 9000 sections 9.3, 9.5) waits only while it must: no spare ID of
     * the client's is left and the current one is still the ID kept from the path it left (a NEW_CONNECTION_ID, or a Retire Prior To
     * that replaced it, ends the wait). The third way out, the client's packets with the same ID of ours, is checked by its unit test.
     */
    private fun waitRules(s: ConnectionCore) {
        val a = s.path
        if (!a.waitsForPeerCid) return
        if (s.cids.hasSparePeer()) fail("server path ${a.id.value} waits for a connection ID while a spare one is there")
        if (s.cids.currentPeer !== a.keptPeer) fail("server path ${a.id.value} waits although the ID it kept is no longer current")
    }

    private fun ecnCounts(
        side: Int,
        c: ConnectionCore,
    ) {
        val counts = c.ecnReceivedForTest()
        val last = lastEcnCounts[side]
        val delivered = ecnDelivered[side]
        val codepoints = arrayOf(Ecn.Ect0, Ecn.Ect1, Ecn.Ce)
        for (i in 0 until 3) {
            if (counts[i] < last[i]) fail("${name(side)}'s ECN count $i went down from ${last[i]} to ${counts[i]}")
            if (counts[i] > 2 * delivered[codepoints[i].ordinal]) {
                fail(
                    "${name(
                        side,
                    )} counts ${counts[i]} ${codepoints[i]} packets, more than the network delivered (${delivered[codepoints[i].ordinal]} datagrams)",
                )
            }
            last[i] = counts[i]
        }
    }

    private fun clientRules(c: ConnectionCore) {
        if (c.role != TlsRole.Client) return
        for (p in c.paths.all) {
            if (p.remote != EndpointNet.SERVER && p.remote != EndpointNet.PREFERRED) {
                fail("client has a path to ${p.remote}, an address it neither dialled nor was offered (RFC 9000 section 9.6)")
            }
        }
        if (c.path.remote == EndpointNet.PREFERRED && c.path.state != PathState.Validated) {
            fail("client moved to the preferred address before validating it (RFC 9000 section 9.6.2)")
        }
        // section 17.2.5.2: at most one Retry, none after another server packet; section 6.2: likewise for Version Negotiation
        val retry = c.retryScid?.toByteArray()?.let { hex(it) }
        if (retryLocked && retry != lockedRetryScid) fail("client acted on a Retry after it had processed one or another server packet")
        if (!retryLocked && (c.anyPeerPacket || retry != null)) {
            retryLocked = true
            lockedRetryScid = retry
        }
        val vn = c.receivedVnVersions?.toList()
        if (firstVn != null && vn != firstVn) fail("client acted on a second Version Negotiation: $firstVn, then $vn")
        if (firstVn == null) firstVn = vn
        if (vnLocked && vn != lockedVn) fail("client acted on a Version Negotiation after another server packet")
        if (!vnLocked && (c.anyPeerPacket || c.retryScid != null)) {
            vnLocked = true
            lockedVn = vn
        }
    }

    /** At the end of the run. */
    fun finish() {
        round()
    }
}

/**
 * F1, F2, F3, F8 and F9 of `ConnectionInvariants.boundRules` on one connection, for every fuzzer that drives one (the 0-RTT one too):
 * the violation, or null.
 */
internal fun pathBoundViolation(c: ConnectionCore): String? {
    val all = c.paths.all
    if (all.size > 4) return "${all.size} paths (at most 4)"
    val retired = c.paths.retired.orEmpty()
    val limit = c.config.limits.retiredControllers
    if (retired.size > limit) return "${retired.size} retired controllers (at most $limit)"
    for (cc in retired) if (all.any { it.cc === cc }) return "a retired controller is a live path's"
    val referenced = c.loss.controllersForTest()
    for (cc in referenced) {
        if (all.none { it.cc === cc } && retired.none { it === cc }) {
            return "a controller neither live nor retired is referenced by its packets or lost records"
        }
    }
    if (referenced.size > 4 + limit) return "${referenced.size} controllers referenced (at most ${4 + limit})"
    for (p in all) if (!p.opened) return "path ${p.id} to ${p.remote} was made for a packet but never opened"
    // F9: packets find their path by socket and peer address, so one network path is one path
    for (i in all.indices) {
        for (j in i + 1 until all.size) {
            if (all[i].socket == all[j].socket && all[i].isRemote(all[j].remote)) {
                return "paths ${all[i].id} and ${all[j].id} both hold ${all[j].remote} on socket ${all[j].socket}"
            }
        }
    }
    return null
}
