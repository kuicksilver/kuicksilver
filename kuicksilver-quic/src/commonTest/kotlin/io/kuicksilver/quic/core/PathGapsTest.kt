// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.native.toByteArray
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.NewReno
import io.kuicksilver.quic.PathId
import io.kuicksilver.quic.PathState
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.endpoint.EndpointPair
import io.kuicksilver.quic.ipLiteral
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** [Paths] bookkeeping and path selection edges (RFC 9000 sections 8.2, 9) the connection-level tests leave open. */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class PathGapsTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun paths(): Paths = Paths(Path(PathId.Initial, InetSocketAddress("10.0.0.1", 1), PathId.Initial, NewReno(), 333.milliseconds))

    private fun Paths.addAt(i: Int): Path = add(PathId.Initial, InetSocketAddress("10.0.1.$i", 1), NewReno(), 333.milliseconds)!!

    /**
     * A fifth address evicts neither the active path nor the last validated one (the fallback of RFC 9000 section 9.3.2), and the
     * eviction is reported (the connection gives the path's peer ID back, section 9.5).
     */
    @Test fun negative_evictionSparesTheActiveAndTheLastValidatedPath() {
        val ps = paths()
        val first = ps.active
        val a = ps.addAt(1)
        val b = ps.addAt(2)
        ps.addAt(3)
        ps.lastValidated = a
        val evicted = ArrayList<Path>()
        ps.onEvicted = { evicted += it }
        assertNotNull(ps.add(PathId.Initial, InetSocketAddress("10.0.2.1", 1), NewReno(), 333.milliseconds))
        assertEquals(listOf(b), evicted, "the oldest path that is neither active nor the last validated one")
        assertTrue(first in ps.all && a in ps.all)
    }

    /**
     * RFC 9000 section 8.2.4 (abandoning validation): a probe may evict a path under validation only when that path has been silent
     * since the given time; validations still heard from stay, and the new address is ignored.
     */
    @Test fun negative_aProbeDoesNotEvictAValidationStillHeardFrom() {
        val ps = paths()
        val others = (1..3).map { ps.addAt(it) }
        for (p in others) {
            p.state = PathState.Validating
            p.lastReceivedAt = TimeMark(2_000)
        }
        val added =
            ps.add(
                PathId.Initial,
                InetSocketAddress("10.0.2.1", 1),
                NewReno(),
                333.milliseconds,
                abandonValidatingHeardBefore = TimeMark(1_000),
            )
        assertNull(added, "every validation was heard from after the cut-off")
        assertEquals(4, ps.all.size)
        val atCut =
            ps.add(
                PathId.Initial,
                InetSocketAddress("10.0.2.2", 1),
                NewReno(),
                333.milliseconds,
                abandonValidatingHeardBefore = TimeMark(2_000),
            )
        assertNull(atCut, "heard from at the cut-off itself: not silent since")
        others[1].lastReceivedAt = TimeMark(1_500)
        val evicting =
            ps.add(
                PathId.Initial,
                InetSocketAddress("10.0.2.3", 1),
                NewReno(),
                333.milliseconds,
                abandonValidatingHeardBefore = TimeMark(2_000),
            )
        assertNotNull(evicting)
        assertFalse(others[1] in ps.all, "the validation silent since before the cut-off gave its slot")
    }

    /** RFC 9000 section 9.3.2: a failed active path falls back only to a validated path, never to itself or to an unvalidated one. */
    @Test fun negative_fallbackIsOnlyAnotherValidatedPath() {
        val ps = paths()
        val except = ps.active
        except.state = PathState.Validated
        ps.addAt(1).state = PathState.Validating
        ps.addAt(2)
        assertNull(ps.fallback(except))
    }

    /** Removing a path updates the remote addresses the endpoint routes stateless resets by (RFC 9000 section 10.3.1). */
    @Test fun negative_removingAPathReportsTheRemotesChanged() {
        val ps = paths()
        val p = ps.addAt(1)
        var changes = 0
        ps.onRemotesChanged = { changes++ }
        ps.remove(p)
        assertEquals(1, changes)
    }

    /**
     * RFC 9000 section 8.2.2: "An endpoint MUST NOT send more than one PATH_RESPONSE frame in response to one PATH_CHALLENGE frame"
     * and sends it on the path the challenge arrived on: a queued response is taken by its own path only, and the responses owed from
     * another local address are taken from that address only, once each.
     */
    @Test fun negative_pathResponsesStayWithTheirPath() {
        val ps = paths()
        val a = ps.addAt(1)
        val b = ps.addAt(2)
        ps.queueResponse(1, a)
        ps.queueResponse(2, b)
        assertEquals(2L, ps.takeResponseFor(b))
        assertEquals(1L, ps.takeResponseFor(a))
        val from = InetSocketAddress("10.0.9.9", 1)
        ps.queueResponse(3, a, from)
        ps.queueResponse(4, a, from)
        assertNull(ps.takeResponseFor(a), "not from the path's own address")
        assertNull(ps.takeResponseFrom(b, from), "nor by another path")
        assertSame(a, ps.nextStrayPath())
        assertEquals(3L, ps.takeResponseFrom(a, from))
        assertEquals(4L, ps.takeResponseFrom(a, from))
        assertNull(ps.takeResponseFrom(a, from))
        assertNull(ps.nextStrayPath(), "both responses owed from $from are gone")
        assertEquals(0, a.strayResponses)
        assertEquals(0, ps.responses)
    }

    private val df =
        io.kuicksilver.quic.IoCapabilities(ecnSend = false, ecnReceive = false, gsoMaxSegments = 1, gro = false, df = true, batch = 1)

    private fun connected(
        caps: io.kuicksilver.quic.IoCapabilities? = null,
        clientQuic: io.kuicksilver.quic.QuicConfig = io.kuicksilver.quic.QuicConfig.Default,
    ): Pair<EndpointPair, ConnectionCore> {
        val p = EndpointPair()
        val c = p.connect(clientQuic)
        if (caps != null) c.setPathCapabilities(PathId.Initial, caps)
        assertTrue(p.confirmed(c))
        repeat(30) { p.step() }
        return p to c
    }

    /**
     * RFC 9000 section 14.2.1: "Endpoints SHOULD ignore all ICMP messages that fail validation"; the quote must be the start of one of
     * our packets on the active path (RFC 8899 section 4.6.1). Every field of the check, at its edges: short headers need the whole
     * peer ID plus one byte, long headers the peer's ID as destination and ours as source, complete; the destination must be the
     * path's and the reported size below one we sent there. Short or malformed quotes are refused without reading past their end.
     */
    @Test fun negative_packetTooBigQuoteValidation() {
        val (p, c) = connected(caps = df)
        p.use { _ ->
            val to = p.serverAddr
            val payload = c.path.largestSent - 1
            val d = c.remoteCid.toByteArray()

            fun accept(
                q: ByteArray,
                len: Int = q.size,
                dest: InetSocketAddress = to,
                size: Int = payload,
            ) = c.acceptPacketTooBig(q, len, dest, size, PathId.Initial)
            val short = byteArrayOf(0x43) + d + byteArrayOf(0x11)
            assertTrue(accept(short), "the peer ID and one more byte")
            assertFalse(accept(byteArrayOf(0x43) + d), "the peer ID alone")
            assertFalse(accept(short, dest = InetSocketAddress("10.9.9.9", 443)), "another destination")
            assertFalse(accept(short, size = c.path.largestSent), "a size no larger than anything we sent")
            val l = c.localCid.toByteArray()
            val long = byteArrayOf(0xc3.toByte(), 0, 0, 0, 1, d.size.toByte()) + d + byteArrayOf(l.size.toByte()) + l
            assertTrue(accept(long), "a long header from us to the peer, exactly complete")
            assertFalse(accept(long, len = long.size - 3), "cut inside our ID")
            val wrongDcid = long.copyOf().also { it[6] = (it[6] + 1).toByte() }
            assertFalse(accept(wrongDcid), "another destination ID")
            val wrongScid = long.copyOf().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() }
            assertFalse(accept(wrongScid), "another source ID")
            val shortScid =
                byteArrayOf(0xc3.toByte(), 0, 0, 0, 1, d.size.toByte()) + d + byteArrayOf((l.size - 1).toByte()) + l.copyOf(l.size - 1)
            assertFalse(accept(shortScid), "a source ID of another length")
            assertFalse(accept(byteArrayOf(0xc3.toByte(), 0, 0, 0, 1)), "no room for the ID lengths")
            assertFalse(accept(byteArrayOf(0xc3.toByte(), 0, 0, 0, 1, d.size.toByte(), 0)), "the destination ID length points past the end")
        }
        val (q, plain) = connected()
        q.use { _ ->
            assertNull(plain.path.pmtud)
            val quote = byteArrayOf(0x43) + plain.remoteCid.toByteArray() + byteArrayOf(0x11)
            val payload = plain.path.largestSent - 1
            assertFalse(plain.acceptPacketTooBig(quote, quote.size, q.serverAddr, payload, PathId.Initial), "no DPLPMTUD")
        }
    }

    /** Only packets above the 1200-byte base can vanish in an MTU black hole: full 1200-byte packets in flight say nothing about it. */
    @Test fun negative_fullBasePacketsAreNotLargePackets() {
        val (p, c) = connected()
        p.use { _ ->
            p.filterToServer = { _, _ -> false }
            val id = c.openStream(true)
            c.writeStream(id, ByteArray(6000) { 1 }, 0, 6000, false)
            repeat(3) { p.step() }
            assertTrue(p.clientDatagramSizes.any { it == 1200 }, "full-size packets went out")
            assertFalse(c.largePacketUnanswered(c.path))
        }
    }

    /** A RETIRE_CONNECTION_ID for one of our live IDs is no glitch: only repeats or retirements faster than we replace cost a token. */
    @Test fun negative_validRetirementCostsNoGlitchToken() {
        val (p, c) = connected()
        p.use { _ ->
            val before = c.stats.glitchTokensSpent
            c.onRetireConnectionId(1)
            assertEquals(before, c.stats.glitchTokensSpent)
        }
    }

    /** `allowMigrationToLoopback` lets a peer move to a loopback address (the configuration's exception to the loopback rule). */
    @Test fun negative_loopbackMigrationAllowedWhenConfigured() {
        val (p, c) = connected(clientQuic = io.kuicksilver.quic.quicConfig { migration { allowToLoopback = true } })
        p.use { _ ->
            assertTrue(c.migrationAllowedFrom(InetSocketAddress("127.0.0.1", 4433)))
        }
    }

    /**
     * RFC 9000 section 8.2.4: a path validation keeps its timeout and its challenges while it runs. A NEW_CONNECTION_ID (here a
     * repeat) resumes only paths that waited for an ID; a validating path that has one is not started over.
     */
    @Test fun negative_newConnectionIdDoesNotRestartARunningValidation() {
        val (p, c) = connected()
        p.use { _ ->
            val id = c.addPath(p.serverAddr, p.now)
            p.clientSocketSources[id] = InetSocketAddress("10.0.0.7", 40000)
            p.filterToServer = { _, _ -> false } // the probes never arrive: the validation runs on
            c.probePath(id, p.now)
            repeat(3) { p.step() }
            val path = c.paths.byId(id)!!
            assertEquals(PathState.Validating, path.state)
            val deadline = path.challengeDeadline
            val retries = path.challengeRetries
            p.now += 50.milliseconds
            val seqs = c.cids.peerSeqsForTest()
            val (cid, token) = c.cids.peerTokensForTest()[seqs.indexOf(seqs.first { it > 0 })]
            val b =
                io.kuicksilver.native.PacketBuffer
                    .of(cid.toByteArray() + token!!)
            try {
                c.onNewConnectionId(seqs.first { it > 0 }, 0, b, 0, cid.length, cid.length)
            } finally {
                b.close()
            }
            assertEquals(deadline, path.challengeDeadline, "the validation was not started over")
            assertEquals(retries, path.challengeRetries)
        }
    }

    /** A client path to [addr] probed now; answered only when [heard] (the client then listens there). */
    private fun probed(
        p: EndpointPair,
        c: ConnectionCore,
        heard: Boolean,
        addr: InetSocketAddress = InetSocketAddress("10.0.0.7", 40000),
    ): Path {
        val id = c.addPath(p.serverAddr, p.now)
        p.clientSocketSources[id] = addr
        if (heard) p.clientListens += addr else p.filterToServer = { _, _ -> false }
        c.probePath(id, p.now)
        repeat(if (heard) 10 else 3) { p.step() }
        return c.paths.byId(id)!!
    }

    /**
     * RFC 9000 section 8.2.3: "Path validation succeeds when a PATH_RESPONSE frame is received that contains the data that was sent
     * in a previous PATH_CHALLENGE frame." The RFC does not say whether a challenge of a validation that was started over still counts;
     * we take the stricter reading, a choice the RFC does not require: only the current validation's challenges are answered, so the
     * answer to one sent before the restart (a new address, a revalidation) does not complete it.
     */
    @Test fun negative_aRestartedValidationIgnoresTheEarlierChallengesAnswer() {
        val (p, c) = connected()
        p.use { _ ->
            val path = probed(p, c, heard = false)
            assertEquals(PathState.Validating, path.state)
            val earlier = path.challenge
            assertTrue(earlier != 0L, "a PATH_CHALLENGE went out")
            c.startValidation(path)
            assertFalse(path.awaitingCid, "the path holds a peer ID: nothing to wait for")
            c.onPathResponse(earlier)
            assertEquals(PathState.Validating, path.state, "the answer belongs to the earlier validation")
        }
    }

    /**
     * RFC 9000 section 9.5: a client with no spare peer ID does not probe a new path with the active path's ID: the path waits for a
     * NEW_CONNECTION_ID instead of sending a PATH_CHALLENGE.
     */
    @Test fun negative_clientWithoutSpareIdWaitsInsteadOfProbing() {
        val (p, c) = connected()
        p.use { _ ->
            for (seq in c.cids.peerSeqsForTest()) c.cids.markUsedForTest(seq)
            val id = c.addPath(p.serverAddr, p.now)
            p.clientSocketSources[id] = InetSocketAddress("10.0.0.7", 40000)
            c.probePath(id, p.now)
            val path = c.paths.byId(id)!!
            assertTrue(path.awaitingCid)
            assertFalse(path.challengePending)
        }
    }

    /**
     * RFC 9000 section 9.3.3: "endpoints MUST validate the previously active path using a PATH_CHALLENGE frame"; section 8.2.1 keeps
     * that challenge one PTO after the last one there. The deferred revalidation is due a PTO after that challenge, and when it is
     * due a validated path is validated again, while a path that is neither validated nor validating gives its peer ID back.
     */
    @Test fun negative_previousPathRevalidation() {
        val (p, c) = connected()
        p.use { _ ->
            val target = probed(p, c, heard = true)
            assertEquals(PathState.Validated, target.state)
            val old = c.paths.active
            assertEquals(PathState.Validated, old.state)
            old.lastChallengeAt = c.now
            c.switchPath(target, io.kuicksilver.quic.PathChangeReason.ActiveMigration, challengeOld = true)
            assertEquals(c.now + c.pto(), old.revalidateAt, "deferred one PTO after the last challenge there")
            val held = assertNotNull(old.peerCid, "the old path keeps its peer ID for the revalidation (RFC 9000 section 9.5)")
            assertTrue(held.heldByPath, "held by that path: never picked for the active path")
            assertTrue(held !== c.cids.currentPeer)
            assertTrue(c.cids.isActive(held), "not retired while the revalidation needs it")
            assertEquals(PathState.Validated, old.state)
            c.onTimeout(old.revalidateAt)
            assertEquals(PathState.Validating, old.state, "validated again when due")
            assertTrue(old.challengePending)
        }
        val (r, e) = connected()
        r.use { _ ->
            val target = probed(r, e, heard = true)
            val old = e.paths.active
            e.switchPath(target.id, r.now) // no revalidation of the old path: its peer ID is retired at once
            assertNull(old.peerCid)
            assertTrue(e.cids.takeRetireFrames().isNotEmpty(), "the old path's ID is retired")
        }
        val (q, d) = connected()
        q.use { _ ->
            val stale = probed(q, d, heard = false)
            assertNotNull(stale.peerCid)
            stale.state = PathState.Failed
            d.onRevalidateDue(stale)
            assertNull(stale.peerCid, "a failed path gives its peer ID back")
        }
    }

    /** The server of a confirmed pair, a few steps on. */
    private fun serverOf(p: EndpointPair): ConnectionCore {
        val c = p.connect()
        assertTrue(p.confirmed(c))
        repeat(5) { p.step() }
        return p.server.connections().single()
    }

    private fun addValidated(
        s: ConnectionCore,
        socket: PathId,
        a: InetSocketAddress,
    ): Path {
        val q = s.paths.add(socket, a, s.config.congestionController(), s.config.newPathInitialRtt, evict = false)!!
        q.state = PathState.Validated
        q.validatedAt = s.now
        q.lastReceivedAt = s.now
        s.paths.lastValidated = q
        return q
    }

    /** Retires spare peer IDs of [s] until [keep] are left. */
    private fun leaveSpares(
        s: ConnectionCore,
        keep: Int,
    ) {
        fun spares() = s.cids.peerStateForTest().count { it.substringAfterLast(':').isEmpty() }
        while (spares() > keep) s.cids.releasePathPeer(s.cids.takePathPeer()!!)
    }

    /**
     * The decision the fuzzer judges by (`hasDcidForTest`, from `dcidChoiceFor`) is the one `dcidFor` acts on, in every state a path's
     * peer ID can be in: the active path; a path that reserved one; a path that takes a spare; a path whose reservation was retired
     * meanwhile; with no spare left, a path from another local address of ours (none) and one from the same (the current ID, kept).
     */
    @Test fun theDcidDecisionTheFuzzerJudgesIsTheOneSendingTakes() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)

            fun path(
                a: InetSocketAddress,
                local: InetSocketAddress? = s.paths.active.local,
            ): Path {
                val q = s.paths.add(s.paths.active.socket, a, s.config.congestionController(), s.config.newPathInitialRtt, evict = false)!!
                q.local = local
                return q
            }

            fun agree(
                q: Path,
                expected: DcidChoice,
            ) {
                val choice = s.dcidChoiceFor(q)
                assertEquals(expected, choice, "path ${q.id}")
                val predicted = s.hasDcidForTest(q)
                assertEquals(predicted, s.dcidFor(q) != null, "path ${q.id}: $choice")
            }
            agree(s.paths.active, DcidChoice.Current)
            val held = path(InetSocketAddress("10.0.4.1", 4001))
            agree(held, DcidChoice.Spare)
            agree(held, DcidChoice.Held)
            val stale = path(InetSocketAddress("10.0.4.2", 4002))
            agree(stale, DcidChoice.Spare)
            s.cids.releasePathPeer(stale.peerCid!!) // retired meanwhile
            leaveSpares(s, 0)
            s.paths.remove(held)
            val elsewhere = path(InetSocketAddress("10.0.4.3", 4003), InetSocketAddress("192.0.2.99", 443))
            agree(elsewhere, DcidChoice.None)
            stale.peerDcidKnown = true // the client's packets there carry the ID of ours it uses on the active path
            agree(stale, DcidChoice.Kept)
            assertNull(stale.peerCid, "a retired reservation is let go")
        }
    }

    /**
     * While the path a revert went back to waits for a peer ID, nothing may go out on it (RFC 9000 section 9.5), but another path
     * holding an ID of its own may send: a PATH_RESPONSE owed there leaves (section 8.2.2: "MUST respond", "MUST NOT delay"), with
     * that path's ID and never the kept one. Here a client address under validation reserved its ID with its first packet; the
     * revert passed it over (it is Validating), so a client that moves there to recover gets its challenge answered.
     */
    @Test fun negative_aResponseOnAPathWithItsOwnIdLeavesWhileTheRevertWaits() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val failed = s.paths.active
            val b = InetSocketAddress("10.0.0.9", 40009)
            val q = s.paths.add(failed.socket, b, s.config.congestionController(), s.config.newPathInitialRtt, evict = false)!!
            q.local = failed.local
            q.state = PathState.Validating
            q.lastReceivedAt = s.now
            q.amplification.restore(1200, 0, false)
            val qCid = assertNotNull(s.dcidFor(q), "q reserves a peer ID of its own")
            val a = InetSocketAddress("10.0.0.8", 40008)
            addValidated(s, io.kuicksilver.quic.PREFERRED_SOCKET, a)
            val k = s.paths.add(failed.socket, a, s.config.congestionController(), s.config.newPathInitialRtt, evict = false)!!
            k.local = failed.local
            s.startValidation(k)
            k.validatedAt = s.now - 1.seconds
            k.lastReceivedAt = s.now
            leaveSpares(s, 0)
            s.onPathFailed(failed)
            assertSame(k, s.paths.active)
            assertTrue(k.waitsForPeerCid)
            val kept = assertNotNull(k.keptPeer).cid
            s.paths.queueResponse(0x1234L, q)
            val out = io.kuicksilver.quic.PacketBatch(16)
            try {
                val n = s.poll(out, s.now)
                val toQ = (0 until n).filter { out.address(it) == b }
                assertEquals(1, toQ.size, "the response owed on q leaves")
                assertTrue((0 until n).all { out.address(it) == b }, "nothing goes to the address that waits")
                val d = out.buffer(toQ[0]).toByteArray(out.length(toQ[0]))
                assertEquals(qCid.toByteArray().toList(), d.copyOfRange(1, 1 + qCid.length).toList(), "with q's own ID")
                assertTrue(kept != qCid)
                assertEquals(0, q.ownResponses)
                assertTrue(k.waitsForPeerCid, "the revert still waits")
            } finally {
                out.close()
            }
        }
    }

    /**
     * A re-validation under way on the path a revert goes back to, which has no ID it may send with: it cannot run while nothing can
     * leave, so it is postponed and starts once the client gives a new ID (RFC 9000 sections 9.3.3 and 9.5).
     */
    @Test fun negative_aRevalidationOnARevertWaitingForAnIdStartsWithTheId() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val failed = s.paths.active
            val a = InetSocketAddress("10.0.0.8", 40008)
            addValidated(s, io.kuicksilver.quic.PREFERRED_SOCKET, a)
            val k = s.paths.add(failed.socket, a, s.config.congestionController(), s.config.newPathInitialRtt, evict = false)!!
            k.local = failed.local
            s.startValidation(k)
            k.validatedAt = s.now - 1.seconds
            k.lastReceivedAt = s.now
            leaveSpares(s, 0)
            s.onPathFailed(failed)
            assertSame(k, s.paths.active)
            assertTrue(k.waitsForPeerCid)
            assertEquals(PathState.Validated, k.state, "postponed: nothing can be sent")
            assertFalse(k.challengePending)
            val frame =
                io.kuicksilver.native.PacketBuffer
                    .of(ByteArray(8) { 0x66 } + ByteArray(16) { 0x44 })
            try {
                s.onNewConnectionId(40, 0, frame, 0, 8, 8)
            } finally {
                frame.close()
            }
            assertFalse(k.waitsForPeerCid)
            assertEquals(PathState.Validating, k.state, "the postponed validation starts with the ID")
            assertTrue(k.challengePending)
            assertFalse(k.revalidateOnceSending, "started once: not again at the next switch there")
        }
    }

    /** The revert of [negative_aRevalidationOnARevertWaitingForAnIdStartsWithTheId]: the server's active path k waits for an ID. */
    private fun waitingRevert(
        s: ConnectionCore,
        revalidating: Boolean = true,
    ): Path {
        val failed = s.paths.active
        val a = InetSocketAddress("10.0.0.8", 40008)
        addValidated(s, io.kuicksilver.quic.PREFERRED_SOCKET, a)
        val k = s.paths.add(failed.socket, a, s.config.congestionController(), s.config.newPathInitialRtt, evict = false)!!
        k.local = failed.local
        // revalidating: k's re-validation is under way, and the revert starts it again once k can send; else k is plainly validated
        if (revalidating) s.startValidation(k) else k.state = PathState.Validated
        k.validatedAt = s.now - 1.seconds
        k.lastReceivedAt = s.now
        leaveSpares(s, 0)
        s.onPathFailed(failed)
        assertSame(k, s.paths.active)
        assertTrue(k.waitsForPeerCid)
        return k
    }

    /**
     * The application probes the server's active path while it waits for a peer ID (`QuicPath.probe`): no challenge can leave, so its
     * validation period does not start (it would end in a failure of an address we never asked, then a close, RFC 9000 section
     * 9.3.2). The probe is postponed as a revert's re-validation is, and starts once the client gives an ID within the validation
     * timeout.
     */
    @Test fun negative_aProbeOfARevertWaitingForAnIdWaitsForTheId() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val k = waitingRevert(s, revalidating = false)
            assertFalse(k.revalidateOnceSending, "the revert postponed no re-validation of its own")
            while (s.nextEvent() != null) { /* the revert's own events */ }
            s.probePath(k.id, s.now)
            assertFalse(k.challengePending, "nothing can be sent")
            assertEquals(PathState.Validated, k.state, "postponed")
            val start = s.now
            while (s.now - start < 2.seconds) {
                s.onTimeout(s.now + 100.milliseconds)
                val out = io.kuicksilver.quic.PacketBatch(16)
                try {
                    val n = s.poll(out, s.now)
                    assertEquals(0, (0 until n).count { out.address(it) == k.remote }, "nothing to the address that waits")
                } finally {
                    out.close()
                }
            }
            assertSame(k, s.paths.active)
            val events = generateSequence { s.nextEvent() }.toList()
            assertTrue(events.none { it is io.kuicksilver.quic.ConnectionEvent.PathFailed }, "no path failed: $events")
            assertEquals(io.kuicksilver.quic.ConnectionState.Confirmed, s.state, "the connection waits, it does not close")
            val frame =
                io.kuicksilver.native.PacketBuffer
                    .of(ByteArray(8) { 0x66 } + ByteArray(16) { 0x44 })
            try {
                s.onNewConnectionId(40, 0, frame, 0, 8, 8)
            } finally {
                frame.close()
            }
            assertFalse(k.waitsForPeerCid)
            assertEquals(PathState.Validating, k.state, "the probe starts with the ID")
            assertTrue(k.challengePending)
        }
    }

    /**
     * A probe of the server's active path that waits for a peer ID gives up when none comes within the validation timeout, as a
     * client's probe does (`awaitPeerCid`): PathFailed with NoSpareConnectionId, once, for the probe only. The path is not
     * failed, so the connection neither reverts nor closes (RFC 9000 section 9.3.2), and a re-validation the revert itself
     * postponed still starts when the client gives an ID; without one the ID starts nothing.
     */
    @Test fun negative_aProbeOfARevertThatGetsNoIdGivesUpAfterTheValidationTimeout() {
        for (revalidating in listOf(true, false)) probeGivesUp(revalidating)
    }

    private fun probeGivesUp(revalidating: Boolean) {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val k = waitingRevert(s, revalidating)
            assertEquals(revalidating, k.revalidateOnceSending, "the revert's own re-validation waits for an ID")
            while (s.nextEvent() != null) { /* the revert's own events */ }
            s.probePath(k.id, s.now)
            val start = s.now
            val timeout = s.validationTimeout()
            val events = ArrayList<io.kuicksilver.quic.ConnectionEvent>()
            var gaveUpAt = TimeMark.NEVER
            while (s.now - start < 10.seconds) {
                s.onTimeout(s.now + 100.milliseconds)
                generateSequence { s.nextEvent() }.forEach {
                    if (it is io.kuicksilver.quic.ConnectionEvent.PathFailed && gaveUpAt == TimeMark.NEVER) gaveUpAt = s.now
                    events += it
                }
            }
            val failed = events.filterIsInstance<io.kuicksilver.quic.ConnectionEvent.PathFailed>()
            assertEquals(1, failed.size, "the probe gives up once: $events")
            assertEquals(k.id, failed.single().path)
            assertEquals(io.kuicksilver.quic.PathFailureReason.NoSpareConnectionId, failed.single().reason)
            assertTrue(gaveUpAt - start >= timeout && gaveUpAt - start <= timeout + 200.milliseconds, "after ${gaveUpAt - start}")
            assertSame(k, s.paths.active)
            assertEquals(PathState.Validated, k.state, "the path is not failed")
            assertEquals(io.kuicksilver.quic.ConnectionState.Confirmed, s.state)
            assertEquals(revalidating, k.revalidateOnceSending, "the revert's re-validation still waits")
            val frame =
                io.kuicksilver.native.PacketBuffer
                    .of(ByteArray(8) { 0x66 } + ByteArray(16) { 0x44 })
            try {
                s.onNewConnectionId(40, 0, frame, 0, 8, 8)
            } finally {
                frame.close()
            }
            assertFalse(k.waitsForPeerCid)
            if (revalidating) {
                assertEquals(PathState.Validating, k.state, "the revert's re-validation starts with the ID")
            } else {
                assertEquals(PathState.Validated, k.state, "the probe that gave up starts nothing")
            }
        }
    }

    /** As below, with no section 9.3.3 validation of k (a revert): the probe goes out at once, as k can send now. */
    @Test fun negative_aProbeOfAPathLeftWhileItWaitedGoesOutWithTheMove() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val k = waitingRevert(s, revalidating = false)
            while (s.nextEvent() != null) { /* the revert's own events */ }
            s.probePath(k.id, s.now)
            val x = addValidated(s, k.socket, InetSocketAddress("10.0.0.9", 40009))
            x.local = k.local
            s.switchPath(x, io.kuicksilver.quic.PathChangeReason.ValidationFailed, challengeOld = false)
            assertEquals(PathState.Validating, k.state, "the probe's validation started with the move")
            assertEquals(TimeMark.NEVER, k.probeWaitsUntil)
            giveId(s, 40) // an ID of k's own: its challenge can leave
            val first = firstDatagramTo(s, k, s.now + 100.milliseconds, ArrayList())
            assertTrue(first != TimeMark.NEVER, "the probe's challenge reaches k's address")
        }
    }

    /**
     * As above, with no ID for k: its probe's validation cannot send a PATH_CHALLENGE (RFC 9000 section 9.5, no ID reuse
     * across addresses), so nothing goes to k's address, and the validation fails with NoSpareConnectionId, not with a
     * ValidationTimeout for a challenge that never left (section 8.2.4), as a client's probe does (awaitPeerCid).
     */
    @Test fun negative_aServerValidationWithNoIdToSendWithFailsForLackOfAnId() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val k = waitingRevert(s, revalidating = false)
            while (s.nextEvent() != null) { /* the revert's own events */ }
            s.probePath(k.id, s.now)
            val x = addValidated(s, k.socket, InetSocketAddress("10.0.0.9", 40009))
            x.local = k.local
            s.switchPath(x, io.kuicksilver.quic.PathChangeReason.ValidationFailed, challengeOld = false)
            assertEquals(PathState.Validating, k.state)
            assertNull(s.dcidFor(k), "no ID of k's own")
            val events = ArrayList<io.kuicksilver.quic.ConnectionEvent>()
            val first = firstDatagramTo(s, k, s.now + s.validationTimeout() + 1.seconds, events)
            assertEquals(TimeMark.NEVER, first, "nothing to k's address")
            val failed = events.filterIsInstance<io.kuicksilver.quic.ConnectionEvent.PathFailed>().filter { it.path == k.id }
            assertEquals(listOf(io.kuicksilver.quic.PathFailureReason.NoSpareConnectionId), failed.map { it.reason }, "events: $events")
            assertEquals(PathState.Failed, k.state)
        }
    }

    /**
     * As above, and the client then moves back to k while k's validation waits for an ID, with no spare one: k sends with the
     * current ID as the active path, so its validation starts afresh and its challenge leaves, instead of waiting out the period for an ID it no longer
     * needs and failing the active path.
     */
    @Test fun negative_aServerValidationWaitingForAnIdStartsAfreshWhenItsPathBecomesActive() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val k = waitingRevert(s, revalidating = false)
            while (s.nextEvent() != null) { /* the revert's own events */ }
            s.probePath(k.id, s.now)
            val x = addValidated(s, k.socket, InetSocketAddress("10.0.0.9", 40009))
            x.local = k.local
            s.switchPath(x, io.kuicksilver.quic.PathChangeReason.ValidationFailed, challengeOld = false)
            val events = ArrayList<io.kuicksilver.quic.ConnectionEvent>()
            assertEquals(TimeMark.NEVER, firstDatagramTo(s, k, s.now + 500.milliseconds, events))
            assertTrue(k.awaitingCid, "k's validation waits for an ID")
            s.switchPath(k, io.kuicksilver.quic.PathChangeReason.PeerMigration, challengeOld = false)
            assertFalse(k.awaitingCid)
            assertEquals(PathState.Validating, k.state)
            assertTrue(firstDatagramTo(s, k, s.now + 100.milliseconds, events) != TimeMark.NEVER, "k's challenge leaves")
            assertTrue(events.none { it is io.kuicksilver.quic.ConnectionEvent.PathFailed }, "events: $events")
        }
    }

    /**
     * RFC 9000 section 8.2.4: a first PATH_CHALLENGE that a late poll sends after the validation's deadline (pending since before,
     * the timer not run yet) does not give the validation a new period: the deadline stays past, and the next timer fails it.
     */
    @Test fun negative_aFirstChallengeSentPastTheDeadlineLeavesTheDeadlinePast() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val a = s.paths.active
            val cc = s.config.congestionController()
            val k = s.paths.add(a.socket, InetSocketAddress("10.0.0.7", 40007), cc, s.config.newPathInitialRtt, evict = false)!!
            k.local = a.local
            k.amplification.validated = true
            s.startValidation(k)
            val past = s.now - 1.milliseconds
            k.challengeDeadline = past
            s.newChallengeData(k) // the first challenge, a late poll sends
            assertEquals(past, k.challengeDeadline)
        }
    }

    /**
     * RFC 9000 section 8.2.4: a repeat that a late poll sends after the validation's deadline (its challenge pending since before,
     * the timer not run yet) does not move that past deadline, even with a larger PTO: the validation has ended, and the next timer
     * fails it.
     */
    @Test fun negative_aRepeatSentPastTheDeadlineLeavesTheDeadlinePast() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val a = s.paths.active
            val cc = s.config.congestionController()
            val k = s.paths.add(a.socket, InetSocketAddress("10.0.0.7", 40007), cc, s.config.newPathInitialRtt, evict = false)!!
            k.local = a.local
            k.amplification.validated = true
            s.startValidation(k)
            s.newChallengeData(k) // the first challenge
            s.onTimeout(s.now + 100.milliseconds)
            val past = s.now - 1.milliseconds
            k.challengeDeadline = past
            a.rtt.onSample(2.seconds, kotlin.time.Duration.ZERO, true, 25.milliseconds) // a larger PTO, and timeout, than at the first
            s.newChallengeData(k) // a repeat a late poll sends
            assertEquals(past, k.challengeDeadline)
        }
    }

    /**
     * A validation's first PATH_CHALLENGE leaves later than the validation started (no poll came sooner): its repeat waits a PTO
     * from that challenge, not from the start (RFC 9000 section 8.2.1, "SHOULD NOT probe a new path with packets containing a
     * PATH_CHALLENGE frame more frequently than it would send an Initial packet").
     */
    @Test fun negative_aChallengeRepeatWaitsAPtoFromTheChallengeSentNotFromTheStart() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val a = s.paths.active
            val cc = s.config.congestionController()
            val k = s.paths.add(a.socket, InetSocketAddress("10.0.0.7", 40007), cc, s.config.newPathInitialRtt, evict = false)!!
            k.local = a.local
            k.amplification.validated = true
            s.startValidation(k)
            s.onTimeout(s.now + s.pto() / 2) // no poll meanwhile
            val sent = ArrayList<TimeMark>()
            var last = k.lastChallengeAt
            val end = s.now + 3.seconds
            while (s.now < end) {
                val out = io.kuicksilver.quic.PacketBatch(16)
                try {
                    s.poll(out, s.now)
                } finally {
                    out.close()
                }
                if (k.lastChallengeAt != last) {
                    last = k.lastChallengeAt
                    sent += last
                }
                s.onTimeout(s.now + 10.milliseconds)
            }
            assertTrue(sent.size >= 2, "challenges at $sent")
            val pto = s.pto()
            for (i in 1 until sent.size) assertTrue(sent[i] - sent[i - 1] >= pto, "challenges at $sent, PTO $pto")
        }
    }

    /** The client gives [s] a spare connection ID with sequence number [seq]. */
    private fun giveId(
        s: ConnectionCore,
        seq: Long,
    ) {
        val frame =
            io.kuicksilver.native.PacketBuffer
                .of(ByteArray(8) { (0x60 + seq).toByte() } + ByteArray(16) { 0x44 })
        try {
            s.onNewConnectionId(seq, 0, frame, 0, 8, 8)
        } finally {
            frame.close()
        }
    }

    /**
     * Runs [s]'s timers and polls in 10 ms steps until [until], its events into [events]: the time of the first datagram to
     * [k]'s address, or NEVER.
     */
    private fun firstDatagramTo(
        s: ConnectionCore,
        k: Path,
        until: TimeMark,
        events: MutableList<io.kuicksilver.quic.ConnectionEvent>,
    ): TimeMark {
        var first = TimeMark.NEVER
        while (s.now < until) {
            s.onTimeout(s.now + 10.milliseconds)
            val out = io.kuicksilver.quic.PacketBatch(16)
            try {
                val n = s.poll(out, s.now)
                if (first == TimeMark.NEVER && (0 until n).any { out.address(it) == k.remote }) first = s.now
            } finally {
                out.close()
            }
            events += generateSequence { s.nextEvent() }
        }
        return first
    }

    /**
     * The client moves away from the server's waiting active path k shortly before the wait of a probe of k would give up, and the
     * section 9.3.3 re-validation of k is deferred to a PTO after k's last challenge (section 8.2.1, "SHOULD NOT probe a new path
     * with packets containing a PATH_CHALLENGE frame more frequently than it would send an Initial packet"), past the probe's
     * deadline. k now sends with an ID of its own, so the deferred re-validation carries the probe: no NoSpareConnectionId, and no
     * PATH_CHALLENGE to k before that PTO is over.
     */
    @Test fun negative_aProbeOfAPathLeftWhileItWaitedFollowsItsDeferredRevalidation() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val k = waitingRevert(s, revalidating = false)
            while (s.nextEvent() != null) { /* the revert's own events */ }
            s.probePath(k.id, s.now)
            val deadline = k.probeWaitsUntil
            assertTrue(deadline != TimeMark.NEVER, "the probe waits")
            val pto = s.pto()
            while (s.now < deadline - pto / 2) s.onTimeout(minOf(s.now + 20.milliseconds, deadline - pto / 2))
            assertTrue(s.now - (deadline - s.validationTimeout()) > pto * 2, "the move comes more than 2 PTO after the probe")
            val x = addValidated(s, k.socket, InetSocketAddress("10.0.0.9", 40009))
            x.local = k.local
            k.lastChallengeAt = s.now // a challenge of k less than a PTO ago: the re-validation is deferred
            val last = s.now
            s.switchPath(x, io.kuicksilver.quic.PathChangeReason.PeerMigration, challengeOld = true)
            assertFalse(k.waitsForPeerCid)
            assertTrue(k.revalidateAt > deadline, "deferred past the probe's deadline")
            giveId(s, 40) // an ID of k's own: its challenge can leave
            val events = ArrayList<io.kuicksilver.quic.ConnectionEvent>()
            val first = firstDatagramTo(s, k, s.now + 2.seconds, events)
            val gaveUp =
                events.filterIsInstance<io.kuicksilver.quic.ConnectionEvent.PathFailed>().filter {
                    it.reason == io.kuicksilver.quic.PathFailureReason.NoSpareConnectionId
                }
            assertEquals(emptyList(), gaveUp, "events: $events")
            assertTrue(first != TimeMark.NEVER, "the re-validation carries the probe to k's address")
            assertTrue(first - last >= pto, "the first challenge to k left ${first - last} after the last one, PTO $pto")
        }
    }

    /**
     * The connection leaves the server's waiting active path k with its section 9.3.3 validation deferred, and comes back to k
     * before that validation is due (a NAT flapping back): k has its ID again and can send, so the probe's validation starts with
     * the switch back, not at the probe's deadline, and the probe does not give up. Its first PATH_CHALLENGE still leaves no
     * sooner than a PTO after k's last one (RFC 9000 section 8.2.1).
     */
    @Test fun negative_aProbeOfAPathActiveAgainBeforeItsDeferredRevalidationGoesOutWithTheSwitch() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val k = waitingRevert(s, revalidating = false)
            while (s.nextEvent() != null) { /* the revert's own events */ }
            s.probePath(k.id, s.now)
            val x = addValidated(s, k.socket, InetSocketAddress("10.0.0.9", 40009))
            x.local = k.local
            k.lastChallengeAt = s.now // the re-validation is deferred
            val last = s.now
            s.switchPath(x, io.kuicksilver.quic.PathChangeReason.PeerMigration, challengeOld = true)
            assertTrue(k.revalidateAt != TimeMark.NEVER, "deferred")
            s.onTimeout(s.now + 100.milliseconds)
            s.switchPath(k, io.kuicksilver.quic.PathChangeReason.PeerMigration, challengeOld = false)
            assertSame(k, s.paths.active)
            assertFalse(k.waitsForPeerCid)
            assertEquals(PathState.Validating, k.state, "the probe's validation starts with the switch back")
            assertEquals(TimeMark.NEVER, k.probeWaitsUntil)
            val events = ArrayList<io.kuicksilver.quic.ConnectionEvent>()
            var first = TimeMark.NEVER
            val end = s.now + 1500.milliseconds
            while (s.now < end && first == TimeMark.NEVER) {
                firstDatagramTo(s, k, s.now + 10.milliseconds, events)
                if (k.lastChallengeAt != last) first = k.lastChallengeAt
            }
            val pto = s.pto()
            assertTrue(first != TimeMark.NEVER, "k's PATH_CHALLENGE left")
            assertTrue(first - last >= pto, "k's first challenge left ${first - last} after its last one, PTO $pto")
            val failed = events.filterIsInstance<io.kuicksilver.quic.ConnectionEvent.PathFailed>()
            assertTrue(failed.none { it.reason == io.kuicksilver.quic.PathFailureReason.NoSpareConnectionId }, "events: $events")
        }
    }

    /**
     * Nothing goes to an address that waits for a peer ID, a PATH_CHALLENGE pending there included: it would carry the ID kept from
     * the path the connection left, linking the two (RFC 9000 section 9.5). The poll passes over the waiting active path in its probe
     * loop as everywhere else. No code starts a validation there today (probePath and the revert postpone it until an ID comes), so
     * the guard (`skipActive` of `Paths.nextProbe`) is defensive: the validation started here is what a probePath that regressed
     * to starting one at once would leave.
     */
    @Test fun negative_aChallengePendingOnAWaitingActivePathStaysIn() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val k = waitingRevert(s)
            s.startValidation(k)
            assertTrue(k.waitsForPeerCid)
            val out = io.kuicksilver.quic.PacketBatch(16)
            try {
                val n = s.poll(out, s.now)
                assertEquals(0, (0 until n).count { out.address(it) == k.remote }, "nothing to the address that waits")
                assertTrue(k.challengePending, "the challenge waits for an ID")
            } finally {
                out.close()
            }
        }
    }

    /**
     * A failed active path on the server reverts to the last validated peer address (RFC 9000 section 9.3.2) through the path already
     * there for that pair; a re-validation of it under way goes on when it can send (a spare ID is left).
     */
    @Test fun negative_aRevalidationUnderWayGoesOnAfterARevert() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val failed = s.paths.active
            val a = InetSocketAddress("10.0.0.8", 40008)
            addValidated(s, io.kuicksilver.quic.PREFERRED_SOCKET, a)
            val k = s.paths.add(failed.socket, a, s.config.congestionController(), s.config.newPathInitialRtt, evict = false)!!
            k.local = failed.local
            s.startValidation(k)
            k.lastReceivedAt = s.now
            k.validatedAt = s.now - 1.seconds
            leaveSpares(s, 1)
            s.onPathFailed(failed)
            assertSame(k, s.paths.active)
            assertFalse(k.waitsForPeerCid, "a spare ID was left")
            assertEquals(PathState.Validating, k.state, "the re-validation under way goes on")
        }
    }

    /**
     * RFC 9000 section 9.5: "An endpoint MUST NOT reuse a connection ID when sending from more than one local address." The only
     * validated path left after the active one failed is on another local address of the server, the client changed nothing there, and
     * no spare ID is left: it may become the active path only once it has an ID of its own, so it waits for the client's next one
     * rather than sending with the current ID.
     */
    @Test fun negative_aFallbackOnAnotherLocalAddressNeverTakesTheCurrentId() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val failed = s.paths.active
            val q = addValidated(s, failed.socket, InetSocketAddress("10.0.0.8", 40008))
            q.local = InetSocketAddress("10.0.0.99", 443)
            leaveSpares(s, 0)
            val id = s.remoteCid
            s.onPathFailed(failed)
            assertSame(q, s.paths.active)
            assertTrue(q.waitsForPeerCid, "no ID it may send with from that local address")
            val sid = s.openStream(true)
            s.writeStream(sid, ByteArray(500), 0, 500, false)
            p.batch.clear()
            assertEquals(0, s.poll(p.batch, p.now), "nothing leaves with $id from another local address")
        }
    }

    /**
     * RFC 9000 section 9.3: "An endpoint only changes the address to which it sends packets in response to the highest-numbered
     * non-probing packet." A probing packet on the active path, however high its number, does not hold back a migration by a
     * non-probing packet numbered below it.
     */
    @Test fun negative_aProbingPacketDoesNotRaiseTheMigrationThreshold() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val a = s.paths.active
            val moved = InetSocketAddress(a.remote.ipLiteral(), a.remote.port + 7)
            s.largestNonProbingPn = 100
            s.pathPacket(a.socket, a.remote, 3000, nonProbing = false, datagramBytes = 1200)
            assertEquals(100, s.largestNonProbingPn, "a probing packet")
            s.rxDcidSeq = 0
            s.activeDcidSeq = 3
            s.pathPacket(a.socket, moved, 2000, nonProbing = true, datagramBytes = 1200)
            assertTrue(s.paths.active.isRemote(moved), "the highest-numbered non-probing packet moves the connection")
            assertEquals(0, s.activeDcidSeq, "the ID of ours that packet carried (sequence 0) is the one in use on the new path")
        }
    }

    /**
     * A failed path is retried once its standby period ended and a packet arrives there; a path validated since (or never failed) is
     * not validated again on every packet (RFC 9000 section 8.2: validation is for a new or failed address).
     */
    @Test fun negative_onlyAFailedPathIsValidatedAgainAfterItsStandby() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val a = s.paths.active
            val b = InetSocketAddress("10.0.0.8", 40008)
            s.pathPacket(a.socket, b, 10, nonProbing = false, datagramBytes = 1200) // a probe: path under validation
            val q = assertNotNull(s.paths.byRemote(a.socket, b))
            s.onPathFailed(q)
            assertEquals(PathState.Failed, q.state)
            s.now = q.standbyUntil + 1.seconds
            q.state = PathState.Validated // validated again meanwhile
            q.validatedAt = s.now
            s.pathPacket(a.socket, b, 11, nonProbing = false, datagramBytes = 1200)
            assertEquals(PathState.Validated, q.state, "a validated path is not validated again on its next packet")
            q.state = PathState.Failed
            s.pathPacket(a.socket, b, 12, nonProbing = false, datagramBytes = 1200)
            assertEquals(PathState.Validating, q.state, "a failed one after its standby is")
        }
    }

    /**
     * Server: the client's packets on a new path carried the ID of ours it uses on the active path: noted as known and unchanged, the
     * condition under which the current ID may follow the client there (RFC 9000 section 9.5: "it MAY continue to use the current
     * connection ID").
     */
    @Test fun negative_theIdTheClientUsedOnANewPathIsNoted() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val a = s.paths.active
            val b = InetSocketAddress("10.0.0.8", 40008)
            s.activeDcidSeq = 0
            s.rxDcidSeq = 0
            s.pathPacket(a.socket, b, 10, nonProbing = false, datagramBytes = 1200)
            val q = assertNotNull(s.paths.byRemote(a.socket, b))
            assertTrue(q.peerDcidKnown)
            assertFalse(q.peerChangedDcid)
            s.rxDcidSeq = 1
            s.pathPacket(a.socket, b, 11, nonProbing = false, datagramBytes = 1200)
            assertTrue(q.peerChangedDcid, "another ID of ours this time")
            val c2 = InetSocketAddress("10.0.0.8", 40010)
            s.rxDcidSeq = -1 // a packet whose ID of ours is not known
            s.pathPacket(a.socket, c2, 12, nonProbing = false, datagramBytes = 1200)
            val q2 = assertNotNull(s.paths.byRemote(a.socket, c2))
            assertFalse(q2.peerDcidKnown, "nothing shown")
        }
    }

    /**
     * Server: the preferred-address socket went down. With the active path there the connection closes (nothing can leave the
     * address); otherwise the paths there are given up and their peer IDs retired (RFC 9000 section 9.5), the connection staying where
     * it is.
     */
    @Test fun negative_preferredSocketDown() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val q = addValidated(s, io.kuicksilver.quic.PREFERRED_SOCKET, InetSocketAddress("10.0.0.8", 40008))
            val held = assertNotNull(s.cids.takePathPeer())
            q.peerCid = held
            s.cids.takeRetireFrames()
            assertTrue(s.preferredSocketDown(p.now))
            assertFalse(q in s.paths.all)
            assertNull(q.peerCid)
            assertEquals(listOf(held.seq), s.cids.takeRetireFrames(), "the path's peer ID is retired")
            p.drain(s)
            assertTrue(
                p.events[s]!!.any { it is io.kuicksilver.quic.ConnectionEvent.PathFailed && it.path == q.id },
                "the path given up is reported",
            )
            assertEquals(io.kuicksilver.quic.ConnectionState.Confirmed, s.state)
        }
        val r = EndpointPair()
        r.use { _ ->
            val s = serverOf(r)
            val q = addValidated(s, io.kuicksilver.quic.PREFERRED_SOCKET, InetSocketAddress("10.0.0.8", 40008))
            s.paths.active = q
            assertTrue(s.preferredSocketDown(r.now))
            assertTrue(
                s.state == io.kuicksilver.quic.ConnectionState.Closing || s.state == io.kuicksilver.quic.ConnectionState.Closed,
                "the active path's socket is gone: ${s.state}",
            )
        }
    }

    /**
     * The failed active path is a new one (never validated for amplification), and its peer address was validated just now on the
     * preferred-address socket: the connection stays there with the address validated, the anti-amplification limit lifted with it
     * (RFC 9000 section 8: a validated address is no longer limited).
     */
    @Test fun negative_keepingAnAddressValidatedElsewhereLiftsTheAmplificationLimit() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val b = InetSocketAddress("10.0.0.8", 40008)
            s.pathPacket(s.paths.active.socket, b, 10, nonProbing = false, datagramBytes = 1200)
            val n = assertNotNull(s.paths.byRemote(s.paths.active.socket, b))
            s.paths.active = n
            assertFalse(n.amplification.validated)
            addValidated(s, io.kuicksilver.quic.PREFERRED_SOCKET, b).peerProbed = true
            s.onPathFailed(n)
            assertSame(n, s.paths.active)
            assertEquals(PathState.Validated, n.state)
            assertTrue(n.amplification.validated)
        }
    }

    /**
     * RFC 9000 section 8.2.1: when the PATH_CHALLENGE went in a datagram smaller than 1200 bytes, its answer validates the address but
     * "the endpoint MUST perform a second path validation by sending a PATH_CHALLENGE frame in a datagram of at least 1200 bytes".
     */
    @Test fun negative_anUndersizedChallengesAnswerStartsASecondValidation() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val b = InetSocketAddress("10.0.0.8", 40008)
            s.pathPacket(s.paths.active.socket, b, 10, nonProbing = false, datagramBytes = 1200)
            val q = assertNotNull(s.paths.byRemote(s.paths.active.socket, b))
            assertEquals(PathState.Validating, q.state)
            val d = s.newChallengeData(q)
            q.markLastChallengeUndersized()
            q.challengePending = false
            s.onPathResponse(d)
            assertTrue(q.amplification.validated, "the address is validated")
            assertEquals(PathState.Validating, q.state, "the path MTU is not")
            assertTrue(q.challengePending, "a second, full-size PATH_CHALLENGE")
            assertFalse(q.answers(d), "a new validation: the answered data is spent")
        }
    }

    /** RFC 8899 section 3 item 7 and RFC 9002 section 7.2: a new path MTU reaches the congestion controller (its initial window and burst follow the datagram size) and is reported. */
    @Test fun negative_anMtuChangeReachesTheCongestionController() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val a = s.paths.active
            val cc = NewReno()
            a.cc = cc
            a.mtu = 1200
            assertEquals(12_000, cc.sendQuantum)
            s.setMtu(a, 1452)
            assertEquals(1452, a.mtu)
            assertEquals(14_520, cc.sendQuantum, "the initial window of 1452-byte datagrams")
            p.drain(s)
            assertTrue(p.events[s]!!.any { it is io.kuicksilver.quic.ConnectionEvent.MtuUpdated && it.path == a.id })
        }
    }

    /**
     * RFC 9000 section 8.2.4 lets a migration abandon an older validation; a probe from a fifth address may take only the slot of a
     * validation silent for the idle period. With three validations heard from just now, a probe with the highest packet number yet is
     * ignored.
     */
    @Test fun negative_aProbeWithAHighPacketNumberDoesNotAbandonLiveValidations() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val a = s.paths.active
            s.largestNonProbingPn = 100
            for (i in 1..3) {
                s.pathPacket(
                    a.socket,
                    InetSocketAddress("10.0.1.$i", 5000),
                    50L + i,
                    nonProbing = false,
                    datagramBytes = 1200,
                )
            }
            assertEquals(4, s.paths.all.size)
            assertTrue(s.paths.all.count { it.state == PathState.Validating } == 3)
            val fifth = InetSocketAddress("10.0.2.1", 5000)
            s.pathPacket(a.socket, fifth, 200, nonProbing = false, datagramBytes = 1200)
            assertEquals(4, s.paths.all.size)
            assertNull(s.paths.byRemote(a.socket, fifth), "a probe: the live validations keep their slots")
        }
    }

    /**
     * A switch of the active path (RFC 9000 section 9.3): a handshake-time candidate still open is dropped; the new path no longer
     * waits to validate a stale address once it starts that validation; and whether the client's packets carried another ID of ours on
     * the path left than on this one is known only when both showed one (section 9.5).
     */
    @Test fun negative_switchPathBookkeeping() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)

            fun fresh(i: Int): Path {
                val q = s.paths.add(s.paths.active.socket, InetSocketAddress("10.0.3.$i", 6000), NewReno(), 333.milliseconds, now = s.now)!!
                q.state = PathState.Validated
                q.validatedAt = s.now
                return q
            }
            val k = fresh(9)
            k.handshakeCandidate = true
            s.handshakeCandidate = k
            for ((oldSeq, newSeq, known, changed) in listOf(
                listOf(0L, 0L, 1L, 0L),
                listOf(0L, 1L, 1L, 1L),
                listOf(-1L, 0L, 0L, 0L),
                listOf(0L, -1L, 0L, 0L),
            )) {
                val old = s.paths.active
                val q = fresh(oldSeq.toInt() + 3 * newSeq.toInt() + 5)
                old.lastRxDcidSeq = oldSeq
                old.peerDcidKnown = !(known == 1L)
                q.lastRxDcidSeq = newSeq
                q.revalidateOnceSending = true
                s.switchPath(q, io.kuicksilver.quic.PathChangeReason.PeerMigration, challengeOld = false)
                assertSame(q, s.paths.active)
                assertEquals(known == 1L, old.peerDcidKnown, "known for ($oldSeq, $newSeq)")
                if (known == 1L) assertEquals(changed == 1L, old.peerChangedDcid, "changed for ($oldSeq, $newSeq)")
                assertFalse(q.revalidateOnceSending, "the postponed validation started")
                assertEquals(PathState.Validating, q.state)
                s.paths.remove(old)
            }
            assertNull(s.handshakeCandidate, "the first switch dropped the handshake-time candidate")
            assertFalse(k in s.paths.all)
        }
    }

    /**
     * RFC 9000 section 9.3.3: the previously active path is validated again after a migration; its first challenge waits a PTO after
     * the last one there (section 8.2.1), and meanwhile the path keeps its peer ID for it (section 9.5), not retired, the new path taking
     * a spare one.
     */
    @Test fun negative_theOldPathKeepsItsIdForADeferredRevalidation() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val old = s.paths.active
            old.lastChallengeAt = s.now
            val oldPeer = assertNotNull(s.cids.currentPeer)
            val q = s.paths.add(old.socket, InetSocketAddress("10.0.0.1", 40009), NewReno(), 333.milliseconds, now = s.now)!!
            s.switchPath(q, io.kuicksilver.quic.PathChangeReason.PeerMigration, challengeOld = true)
            assertTrue(old.revalidateAt != TimeMark.NEVER, "deferred")
            assertSame(oldPeer, old.peerCid)
            assertTrue(s.cids.isActive(oldPeer), "not retired while the revalidation needs it")
            assertTrue(s.cids.currentPeer !== oldPeer)
        }
    }

    /** A path that failed its validation (not the active one) sends no further PATH_CHALLENGE (RFC 9000 section 8.2.4). */
    @Test fun negative_aFailedPathHasNoChallengePending() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val b = InetSocketAddress("10.0.0.8", 40008)
            s.pathPacket(s.paths.active.socket, b, 10, nonProbing = false, datagramBytes = 1200)
            val q = assertNotNull(s.paths.byRemote(s.paths.active.socket, b))
            assertTrue(q.challengePending)
            s.onPathFailed(q)
            assertEquals(PathState.Failed, q.state)
            assertFalse(q.challengePending)
            assertTrue(s.paths.nextProbe() !== q)
        }
    }

    /**
     * A revert with every path slot taken gives way a path that is neither the failed one, the last validated one nor validated, and
     * retires its peer ID (RFC 9000 section 9.5); when all are validated, one other than those two.
     */
    @Test fun negative_aRevertWithEverySlotTakenEvictsTheRightPath() {
        for (allValidated in listOf(false, true)) {
            val p = EndpointPair()
            p.use { _ ->
                val s = serverOf(p)
                val failed = s.paths.active
                val last = addValidated(s, io.kuicksilver.quic.PREFERRED_SOCKET, InetSocketAddress("10.0.0.8", 40008))
                val x1 = addValidated(s, failed.socket, InetSocketAddress("10.0.1.1", 50000))
                x1.local = InetSocketAddress("10.0.0.99", 443)
                val x2 = s.paths.add(failed.socket, InetSocketAddress("10.0.1.2", 50000), NewReno(), 333.milliseconds, evict = false)!!
                x2.local = InetSocketAddress("10.0.0.99", 443)
                if (allValidated) {
                    x2.state = PathState.Validated
                    x2.validatedAt = s.now - 1.seconds
                    x1.validatedAt = s.now - 2.seconds
                } else {
                    s.startValidation(x2)
                }
                s.paths.lastValidated = last
                val victim = if (allValidated) x1 else x2
                // a validated path with an ID of its own could take over as it is; only the validating victim holds one
                val id = if (allValidated) null else assertNotNull(s.cids.takePathPeer())
                if (id != null) victim.peerCid = id
                s.cids.takeRetireFrames()
                leaveSpares(s, 0)
                s.cids.takeRetireFrames()
                s.onPathFailed(failed)
                assertEquals(io.kuicksilver.quic.ConnectionState.Confirmed, s.state)
                assertFalse(victim in s.paths.all, "evicted (all validated: $allValidated)")
                assertTrue(last in s.paths.all, "the last validated path stays")
                assertTrue((if (allValidated) x2 else x1) in s.paths.all)
                if (id != null) assertTrue(id.seq in s.cids.takeRetireFrames(), "the evicted path's peer ID is retired")
            }
        }
    }

    /**
     * Server, RFC 9000 section 9.3: the failed active path's address is validated on another path but was not seen within a validation
     * period: the path validates it again (a fresh validation), once; when the address is seen recently again, a later staleness earns
     * its own re-validation, and keeping the path is reported.
     */
    @Test fun negative_aStaleAddressIsValidatedAfreshOncePerStaleness() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val failed = s.paths.active
            val q = addValidated(s, io.kuicksilver.quic.PREFERRED_SOCKET, failed.remote)
            q.peerProbed = true
            q.validatedAt = s.now - 60.seconds
            q.lastReceivedAt = s.now - 60.seconds
            failed.state = PathState.Validating
            failed.challengePending = false
            failed.challengeDeadline = s.now
            s.onPathFailed(failed)
            assertSame(failed, s.paths.active)
            assertEquals(PathState.Validating, failed.state)
            assertTrue(failed.challengePending, "a fresh validation")
            assertTrue(failed.challengeDeadline > s.now)
            q.lastReceivedAt = s.now // seen again
            p.drain(s)
            p.events[s]!!.clear()
            s.onPathFailed(failed)
            assertEquals(PathState.Validated, failed.state)
            p.drain(s)
            assertTrue(p.events[s]!!.any { it is io.kuicksilver.quic.ConnectionEvent.PathValidated && it.path == failed.id })
            q.lastReceivedAt = s.now - 60.seconds // stale again
            q.validatedAt = s.now - 60.seconds
            s.startValidation(failed)
            s.onPathFailed(failed)
            assertSame(failed, s.paths.active)
            assertEquals(PathState.Validating, failed.state, "a new staleness: validated again once more")
        }
    }

    /**
     * PATH_CHALLENGE from a new address (RFC 9000 section 8.2.2): the path made for it counts the datagram toward its
     * anti-amplification budget (section 8.1) and notes the ID of ours the client used there (section 9.5); a queue of owed responses
     * at its hard bound closes the connection rather than leaving a challenge unanswered. With every slot taken by validations heard
     * from recently, a packet that could migrate (above the largest non-probing number) abandons the oldest (section 8.2.4) and its
     * challenge is answered; a probe is refused whole, before its frames, so no challenge is processed and left unanswered (until
     * 0.3.0 it was, for a glitch token).
     */
    @Test fun negative_aPathChallengeFromANewAddress() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val b = InetSocketAddress("10.0.0.8", 40008)
            s.activeDcidSeq = 0
            s.rxDcidSeq = 0
            s.pathChallenge(7, s.paths.active.socket, b, 1200)
            val q = assertNotNull(s.paths.byRemote(s.paths.active.socket, b))
            assertEquals(1200L, q.amplification.received)
            assertTrue(q.peerDcidKnown)
            assertFalse(q.peerChangedDcid)
            assertTrue(q.peerProbed)
        }
        val r = EndpointPair()
        r.use { _ ->
            val s = serverOf(r)
            while (s.paths.responses < Paths.MAX_RESPONSES) s.paths.queueResponse(1, s.paths.active)
            val e =
                kotlin.test.assertFailsWith<io.kuicksilver.quic.wire.QuicWireException> {
                    s.pathChallenge(8, s.paths.active.socket, s.paths.active.remote, 100)
                }
            assertEquals(io.kuicksilver.quic.TransportError.PROTOCOL_VIOLATION, e.code)
        }
        // the slots alone decide here: a budget of new paths (MigrationBudgetTest) that never runs out
        val f = EndpointPair(serverQuic = io.kuicksilver.quic.quicConfig { limits = io.kuicksilver.quic.QuicLimits(newPathBurst = 1000) })
        f.use { _ ->
            val s = serverOf(f)
            for (i in 1..3) {
                s.pathPacket(
                    s.paths.active.socket,
                    InetSocketAddress("10.0.1.$i", 5000),
                    10L + i,
                    nonProbing = false,
                    datagramBytes = 1200,
                )
            }
            assertEquals(4, s.paths.all.size)
            val before = s.stats.glitchTokensSpent
            val probe = InetSocketAddress("10.0.2.1", 5000)
            assertFalse(s.pathChallenge(9, s.paths.active.socket, probe, 1200), "a probe frees no slot: refused")
            assertNull(s.paths.byRemote(s.paths.active.socket, probe), "no slot: no path")
            assertEquals(0, s.paths.responses, "nothing processed, nothing owed")
            assertEquals(1L, s.newPathsRefused)
            assertEquals(before, s.stats.glitchTokensSpent, "a refused address costs no glitch token")
            val mover = InetSocketAddress("10.0.2.2", 5000)
            assertTrue(s.pathChallenge(10, s.paths.active.socket, mover, 1200, pn = s.largestNonProbingPn + 1))
            val q =
                assertNotNull(
                    s.paths.byRemote(s.paths.active.socket, mover),
                    "a packet that could migrate takes the oldest validation's slot",
                )
            assertTrue(s.paths.hasResponseFor(q), "its challenge is answered")
            assertEquals(4, s.paths.all.size)
            assertEquals(before, s.stats.glitchTokensSpent)
        }
    }

    /**
     * The fallback after a failed validation (RFC 9000 section 9.3.2) takes a validated path as it is when it can send there without an
     * ID used from another local address (section 9.5): one that holds an ID of its own, or one on the failed path's own local address
     * where the client showed no other ID (the current one may follow, "MAY continue to use the current connection ID").
     */
    @Test fun negative_aFallbackTakesAValidatedPathThatCanSendThere() {
        for (ownId in listOf(true, false)) {
            val p = EndpointPair()
            p.use { _ ->
                val s = serverOf(p)
                val failed = s.paths.active
                val q = addValidated(s, failed.socket, InetSocketAddress("10.0.0.8", 40008))
                val id = s.remoteCid
                if (ownId) {
                    q.local = InetSocketAddress("10.0.0.99", 443)
                    q.peerCid = assertNotNull(s.cids.takePathPeer())
                } else {
                    q.local = failed.local
                    q.peerDcidKnown = true // the client's packets there carried the ID of ours it uses on the active path
                }
                leaveSpares(s, 0)
                s.onPathFailed(failed)
                assertSame(q, s.paths.active, "switched to (own ID: $ownId)")
                assertFalse(q.waitsForPeerCid, "it can send at once")
                if (!ownId) assertEquals(id, s.remoteCid, "the current ID follows to the same local address")
            }
        }
    }

    /**
     * RFC 9000 section 9.5: "Due to network changes outside the control of its peer, an endpoint might receive packets from a new
     * source address with the same Destination Connection ID field value, in which case it MAY continue to use the current connection
     * ID with the new remote address while still sending from the same local address." The permission rests on having seen the
     * client use that ID from the new address: a validated path on the failed path's local address whose packets showed no ID of ours
     * (unknown, not "unchanged") does not take the current ID; with no spare one it waits for the client's next ID.
     */
    @Test fun negative_aFallbackNeverTakesTheCurrentIdWithoutSeeingTheClientUseIt() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val failed = s.paths.active
            val q = addValidated(s, failed.socket, InetSocketAddress("10.0.0.8", 40008))
            q.local = failed.local
            assertFalse(q.peerDcidKnown)
            assertFalse(q.peerChangedDcid)
            leaveSpares(s, 0)
            val id = s.remoteCid
            s.onPathFailed(failed)
            assertSame(q, s.paths.active)
            assertTrue(q.waitsForPeerCid, "no ID it may use there: the client never showed $id from that address")
            val sid = s.openStream(true)
            s.writeStream(sid, ByteArray(500), 0, 500, false)
            p.batch.clear()
            assertEquals(0, s.poll(p.batch, p.now), "nothing leaves with $id toward that address")
        }
    }

    /**
     * RFC 9000 section 9.5, after a fallback (section 9.3.2): the current ID is the one the fallback path holds, sent so far only to the
     * address where the client's packets carried another ID of ours (sequence 1) than on the failed path (sequence 0). A new client
     * address whose packets carry the failed path's ID is no NAT rebinding of the path now active: sending it the fallback path's ID
     * would link the two ("an endpoint MUST NOT reuse a connection ID when sending to more than one destination address"), so with no
     * spare ID the connection stays. The client's ID on the active path is the fallback path's from the switch on, so packets from a
     * new address with that one (a rebinding of the fallback path) may take the current ID.
     */
    @Test fun negative_aMigrationAfterAFallbackComparesTheClientsIdWithThePathNowActive() {
        for (rebindOfFallback in listOf(false, true)) {
            val p = EndpointPair()
            p.use { _ ->
                val s = serverOf(p)
                val failed = s.paths.active
                s.activeDcidSeq = 0
                failed.lastRxDcidSeq = 0
                val q = addValidated(s, failed.socket, InetSocketAddress("10.0.0.8", 40008))
                q.local = failed.local
                q.peerCid = assertNotNull(s.cids.takePathPeer()) // the client probed it: it keeps the ID it was probed with
                q.lastRxDcidSeq = 1
                q.peerDcidKnown = true
                q.peerChangedDcid = true
                leaveSpares(s, 0)
                s.onPathFailed(failed)
                assertSame(q, s.paths.active, "the fallback")
                val qId = s.remoteCid
                val n = InetSocketAddress("10.0.0.9", 40009)
                s.rxDcidSeq = if (rebindOfFallback) 1 else 0
                s.pathPacket(q.socket, n, s.largestNonProbingPn + 1, nonProbing = true, datagramBytes = 1200)
                val np = assertNotNull(s.paths.byRemote(q.socket, n))
                if (rebindOfFallback) {
                    assertSame(np, s.paths.active, "a rebinding of the active path: the current ID may follow")
                    assertEquals(qId, s.remoteCid)
                } else {
                    assertSame(q, s.paths.active, "no ID for $n that the client did not use toward the fallback path's address")
                    assertNull(s.dcidFor(np), "$qId went only where the client used sequence 1")
                }
            }
        }
    }

    /**
     * RFC 9000 section 9.5: whether a path's client showed the same ID of ours is relative to the active path, so it is decided again
     * on every switch. A path compared with the failed path (same ID, sequence 0) is not compared with the fallback path, whose client
     * ID the server never saw: a migration there with no spare ID does not take the fallback path's ID.
     */
    @Test fun negative_aSwitchForgetsComparisonsWithThePathItLeft() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val failed = s.paths.active
            s.activeDcidSeq = 0
            failed.lastRxDcidSeq = 0
            val x = addValidated(s, failed.socket, InetSocketAddress("10.0.0.7", 40007))
            x.local = failed.local
            x.validatedAt = s.now - 1.seconds // q is the last validated peer address: the fallback
            val q = addValidated(s, failed.socket, InetSocketAddress("10.0.0.8", 40008))
            q.local = failed.local
            q.peerCid = assertNotNull(s.cids.takePathPeer())
            s.rxDcidSeq = 0
            s.pathChallenge(7, x.socket, x.remote, 1200) // the client's probe from x: the failed path's ID
            assertTrue(x.peerDcidKnown && !x.peerChangedDcid, "same ID as the failed path")
            leaveSpares(s, 0)
            s.onPathFailed(failed)
            assertSame(q, s.paths.active)
            s.rxDcidSeq = 0
            s.pathPacket(x.socket, x.remote, s.largestNonProbingPn + 1, nonProbing = true, datagramBytes = 1200)
            assertSame(q, s.paths.active, "no move to x with the fallback path's ID")
            assertNull(s.dcidFor(x))
        }
    }

    /**
     * RFC 9000 sections 9.3.2 and 9.5, the revert: the connection goes back to the last validated peer address from the failed path's
     * local address, on a path whose client used the failed path's ID of ours there (sequence 0), so the current ID follows it. From
     * then on the active path's client ID is that path's: a further rebinding with sequence 0 may take the current ID (it went only
     * where the client used sequence 0); one with sequence 1 may not, and with no spare ID the connection stays. Regression coverage
     * of the revert (it holds without the fix of the fallback's comparison too), not a guard of that fix.
     */
    @Test fun negative_aRevertThatKeptTheIdComparesWithTheRevertedPath() {
        for (sameId in listOf(true, false)) {
            val p = EndpointPair()
            p.use { _ ->
                val s = serverOf(p)
                val failed = s.paths.active
                s.activeDcidSeq = 0
                failed.lastRxDcidSeq = 0
                val a = InetSocketAddress("10.0.0.8", 40008)
                addValidated(s, io.kuicksilver.quic.PREFERRED_SOCKET, a) // not a fallback before the move (section 9.6.2): a revert
                val k = s.paths.add(failed.socket, a, s.config.congestionController(), s.config.newPathInitialRtt, evict = false)!!
                k.local = failed.local
                k.state = PathState.Failed
                s.rxDcidSeq = 0
                s.pathChallenge(3, k.socket, a, 1200) // the client's probe from there, with sequence 0
                assertTrue(k.peerDcidKnown && !k.peerChangedDcid)
                leaveSpares(s, 0)
                val id = s.remoteCid
                s.onPathFailed(failed)
                assertSame(k, s.paths.active, "the revert")
                assertFalse(k.waitsForPeerCid, "the current ID follows: the client used sequence 0 there too")
                assertEquals(id, s.remoteCid)
                val n = InetSocketAddress("10.0.0.9", 40009)
                s.rxDcidSeq = if (sameId) 0 else 1
                s.pathPacket(k.socket, n, s.largestNonProbingPn + 1, nonProbing = true, datagramBytes = 1200)
                val np = assertNotNull(s.paths.byRemote(k.socket, n))
                if (sameId) {
                    assertSame(np, s.paths.active, "a rebinding with the ID the client used wherever $id went")
                    assertEquals(id, s.remoteCid)
                } else {
                    assertSame(k, s.paths.active, "$id never went where the client used sequence 1")
                    assertNull(s.dcidFor(np))
                }
            }
        }
    }

    /**
     * RFC 9000 section 9.5: the client changes to another ID of ours on the active path (sequence 0 to 1). Whether another path's client
     * showed "the same Destination Connection ID" is from then on relative to sequence 1: a validated path whose packets carried
     * sequence 0 no longer takes the current ID when the active path fails (with no spare ID the connection waits there for one), and
     * one whose packets carried sequence 1 does.
     */
    @Test fun negative_aClientChangingItsIdOnTheActivePathIsWhatOtherPathsCompareWith() {
        for (xSeq in listOf(0L, 1L)) {
            val p = EndpointPair()
            p.use { _ ->
                val s = serverOf(p)
                val failed = s.paths.active
                s.activeDcidSeq = 0
                failed.lastRxDcidSeq = 0
                val x = addValidated(s, failed.socket, InetSocketAddress("10.0.0.7", 40007))
                x.local = failed.local
                s.rxDcidSeq = xSeq
                s.pathChallenge(7, x.socket, x.remote, 1200) // the client's probe from x
                assertEquals(xSeq != 0L, x.peerChangedDcid)
                leaveSpares(s, 0)
                s.rxDcidSeq = 1
                s.pathPacket(failed.socket, failed.remote, s.largestNonProbingPn + 1, nonProbing = true, datagramBytes = 1200)
                assertEquals(1, s.activeDcidSeq)
                val id = s.remoteCid
                s.onPathFailed(failed)
                assertSame(x, s.paths.active)
                if (xSeq == 0L) {
                    assertTrue(x.waitsForPeerCid, "$id went where the client uses sequence 1 now; x showed sequence 0")
                    p.batch.clear()
                    assertEquals(0, s.poll(p.batch, p.now), "nothing leaves with $id toward x")
                } else {
                    assertFalse(x.waitsForPeerCid, "x showed the sequence the client uses where $id goes")
                    assertEquals(id, s.remoteCid)
                }
            }
        }
    }

    /**
     * RFC 9000 section 9.5: the current ID followed a NAT rebinding to a second client address because the client's packets there
     * carried the ID of ours it used at the first (sequence 0). A packet there with another ID of ours (sequence 1: the client changed
     * to it, or an older packet from another of its addresses arrived late) makes sequence 1 the active path's, but the current ID
     * also went to the first address, where the client never used sequence 1: a third address with sequence 1 is no rebinding of every
     * address the ID went to, and sending it there would link the first and the third. With no spare ID the connection stays. Before
     * the ID went to a second address the client's change to sequence 1 is followed as before.
     */
    @Test fun negative_anIdThatWentToTwoAddressesFollowsOnlyTheClientIdTheyShare() {
        for (case in listOf("linked-changed", "linked-late", "single-changed")) {
            val p = EndpointPair()
            p.use { _ ->
                val s = serverOf(p)
                val f = s.paths.active
                s.activeDcidSeq = 0
                f.lastRxDcidSeq = 0
                leaveSpares(s, 0)
                val id = s.remoteCid
                var pn = s.largestNonProbingPn + 10
                var on = f
                if (case != "single-changed") {
                    val b = InetSocketAddress("10.0.0.8", 40008)
                    s.rxDcidSeq = 0
                    s.pathPacket(f.socket, b, pn, nonProbing = true, datagramBytes = 1200)
                    on = assertNotNull(s.paths.byRemote(f.socket, b))
                    assertSame(on, s.paths.active, "a NAT rebinding: the current ID follows (section 9.5's MAY)")
                    assertEquals(id, s.remoteCid)
                }
                s.rxDcidSeq = 1
                val second = if (case == "linked-late") pn - 1 else pn + 1
                s.pathPacket(on.socket, on.remote, second, nonProbing = false, datagramBytes = 1200)
                assertEquals(1, s.activeDcidSeq)
                pn += 2
                val n = InetSocketAddress("10.0.0.9", 40009)
                s.rxDcidSeq = 1
                s.pathPacket(on.socket, n, pn, nonProbing = true, datagramBytes = 1200)
                val np = assertNotNull(s.paths.byRemote(on.socket, n))
                if (case == "single-changed") {
                    assertSame(np, s.paths.active, "the ID went to one address only, where the client changed to sequence 1")
                    assertEquals(id, s.remoteCid)
                } else {
                    assertSame(on, s.paths.active, "$id also went to ${f.remote}, where the client used sequence 0 only")
                    assertNull(s.dcidFor(np))
                }
            }
        }
    }

    /**
     * RFC 9000 section 9.5's MAY stays usable once the current ID is linked to the client's ID: a NAT rebinding back and forth between
     * two addresses with that ID is followed every time, with the same current ID and no spare ID needed.
     */
    @Test fun negative_aLinkedIdFollowsRebindingsBackAndForthWithTheSameClientId() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val f = s.paths.active
            s.activeDcidSeq = 0
            f.lastRxDcidSeq = 0
            leaveSpares(s, 0)
            val id = s.remoteCid
            val b = InetSocketAddress("10.0.0.8", 40008)
            var pn = s.largestNonProbingPn + 10
            for (to in listOf(b, f.remote, b, f.remote)) {
                s.rxDcidSeq = 0
                s.pathPacket(f.socket, to, pn++, nonProbing = true, datagramBytes = 1200)
                assertTrue(s.paths.active.isRemote(to), "the rebinding to $to is followed")
                assertEquals(id, s.remoteCid)
            }
            assertEquals(0, s.cids.currentPeer?.linkedDcidSeq)
        }
    }

    /**
     * The link belongs to the ID it was made for: once the client's NEW_CONNECTION_ID retires the linked ID (Retire Prior To), the new
     * current ID went only to the active path's address, so a rebinding with the ID the client now uses there may take it (RFC 9000
     * section 9.5's MAY, relative to the active path again).
     */
    @Test fun negative_aRetiredLinkedIdLeavesNoLinkOnTheNextId() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val f = s.paths.active
            s.activeDcidSeq = 0
            f.lastRxDcidSeq = 0
            leaveSpares(s, 0)
            val b = InetSocketAddress("10.0.0.8", 40008)
            var pn = s.largestNonProbingPn + 10
            s.rxDcidSeq = 0
            s.pathPacket(f.socket, b, pn++, nonProbing = true, datagramBytes = 1200)
            val pb = assertNotNull(s.paths.byRemote(f.socket, b))
            assertSame(pb, s.paths.active)
            s.rxDcidSeq = 1
            s.pathPacket(pb.socket, b, pn++, nonProbing = true, datagramBytes = 1200)
            val frame = PacketBuffer.of(ByteArray(8) { 0x66 } + ByteArray(16) { 0x44 })
            try {
                s.onNewConnectionId(40, 40, frame, 0, 8, 8)
            } finally {
                frame.close()
            }
            val fresh = s.remoteCid
            assertTrue(fresh.toByteArray().all { it == 0x66.toByte() }, "the retired ID was replaced")
            val n = InetSocketAddress("10.0.0.9", 40009)
            s.rxDcidSeq = 1
            s.pathPacket(pb.socket, n, pn, nonProbing = true, datagramBytes = 1200)
            val np = assertNotNull(s.paths.byRemote(pb.socket, n))
            assertSame(np, s.paths.active, "$fresh went to $b only, where the client uses sequence 1")
            assertEquals(fresh, s.remoteCid)
        }
    }

    /**
     * RFC 9000 sections 9.3.2 and 9.5: a revert waits for an ID on a path whose client used another ID of ours (sequence 1) than on
     * the failed path (sequence 0); the current ID went only to the failed path's address and nothing left with it toward the reverted
     * path. When the connection moves on from there, that ID goes nowhere new: the path left does not take it for its revalidation
     * (section 9.3.3), and a client address whose packets carry the reverted path's ID (sequence 1) does not take it either.
     */
    @Test fun negative_aSwitchAwayFromARevertWaitingForAnIdTakesThatIdNowhere() {
        for (ownId in listOf(true, false)) {
            val p = EndpointPair()
            p.use { _ ->
                val s = serverOf(p)
                val failed = s.paths.active
                s.activeDcidSeq = 0
                failed.lastRxDcidSeq = 0
                val a = InetSocketAddress("10.0.0.8", 40008)
                addValidated(s, io.kuicksilver.quic.PREFERRED_SOCKET, a) // not a fallback before the move (section 9.6.2): a revert
                val k = s.paths.add(failed.socket, a, s.config.congestionController(), s.config.newPathInitialRtt, evict = false)!!
                k.local = failed.local
                k.state = PathState.Failed
                s.rxDcidSeq = 1
                s.pathChallenge(3, k.socket, a, 1200) // the client's probe from there, with sequence 1
                assertTrue(k.peerDcidKnown && k.peerChangedDcid)
                val n = InetSocketAddress("10.0.0.9", 40009)
                val q = s.paths.add(failed.socket, n, s.config.congestionController(), s.config.newPathInitialRtt, evict = false)!!
                q.local = failed.local
                if (ownId) q.peerCid = assertNotNull(s.cids.takePathPeer()) // the client probed it: it keeps the ID it was probed with
                leaveSpares(s, 0)
                val id = s.remoteCid
                s.onPathFailed(failed)
                assertSame(k, s.paths.active, "the revert")
                assertTrue(k.waitsForPeerCid, "$id went where the client used sequence 0")
                s.rxDcidSeq = 1
                s.pathPacket(q.socket, n, s.largestNonProbingPn + 1, nonProbing = true, datagramBytes = 1200)
                if (ownId) {
                    assertSame(q, s.paths.active, "a migration to a path with an ID of its own")
                    assertTrue(s.remoteCid != id)
                    val kId = s.dcidFor(k)
                    assertTrue(kId != id, "$id never went to $a: the revalidation there does not take it")
                } else {
                    assertSame(k, s.paths.active, "$id never went where the client used sequence 1")
                    assertNull(s.dcidFor(q))
                }
                p.batch.clear()
                val sent = s.poll(p.batch, p.now)
                for (i in 0 until sent) {
                    val b = p.batch.buffer(i)
                    val idBytes = id.toByteArray()
                    assertFalse((idBytes.indices).all { b[1 + it] == idBytes[it] }, "nothing leaves with $id any more")
                }
            }
        }
    }

    /**
     * RFC 9000 sections 9.3.2 and 9.5: a revert to a path whose client used the failed path's ID of ours (sequence 0), validated
     * before and being validated again, keeps the current ID (the MAY), so that ID went to both addresses. When the client then changes to sequence 1 on the path reverted to, a rebinding
     * whose packets carry sequence 1 does not take it: the client never used sequence 1 at the failed path's address.
     */
    @Test fun negative_aRevertThatKeptTheCurrentIdFollowsOnlyTheIdBothAddressesShowed() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val failed = s.paths.active
            s.activeDcidSeq = 0
            failed.lastRxDcidSeq = 0
            val x = addValidated(s, failed.socket, InetSocketAddress("10.0.0.7", 40007))
            x.local = failed.local
            var pn = s.largestNonProbingPn + 10
            s.rxDcidSeq = 0
            s.pathPacket(x.socket, x.remote, pn++, nonProbing = false, datagramBytes = 1200) // a probing packet from x, sequence 0
            assertTrue(x.peerDcidKnown && !x.peerChangedDcid)
            // validated before, its revalidation (section 9.3.3) not sent yet: no fallback as it is, the revert's last validated address
            x.state = PathState.Validating
            leaveSpares(s, 0)
            val id = s.remoteCid
            assertEquals(-1, s.cids.currentPeer?.linkedDcidSeq, "nothing went to x with $id yet")
            val reverts = s.pathRevertsForTest
            s.onPathFailed(failed)
            assertSame(x, s.paths.active, "the revert")
            assertEquals(reverts + 1, s.pathRevertsForTest)
            assertFalse(x.waitsForPeerCid, "the client used sequence 0 at both: $id is kept (section 9.5's MAY)")
            assertEquals(id, s.remoteCid)
            s.rxDcidSeq = 1
            s.pathPacket(x.socket, x.remote, pn++, nonProbing = false, datagramBytes = 1200)
            assertEquals(1, s.activeDcidSeq)
            val n = InetSocketAddress("10.0.0.9", 40009)
            s.rxDcidSeq = 1
            s.pathPacket(x.socket, n, pn, nonProbing = true, datagramBytes = 1200)
            val np = assertNotNull(s.paths.byRemote(x.socket, n))
            assertSame(x, s.paths.active, "$id also went to ${failed.remote}, where the client used sequence 0 only")
            assertNull(s.dcidFor(np))
        }
    }

    /**
     * RFC 9000 sections 9.3.2 and 9.5: the current ID followed a NAT rebinding with the client's sequence 0, the client then changed to
     * sequence 1 there, and that path failed. The revert to a path whose client showed sequence 1 waits for an ID: what ends the wait
     * is a packet there with the ID the client used at every address the current ID went to (sequence 0), not the active path's latest
     * (sequence 1, never used at the first address).
     */
    @Test fun negative_aRevertWaitingAfterALinkEndsOnlyWithTheLinkedClientId() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val f = s.paths.active
            s.activeDcidSeq = 0
            f.lastRxDcidSeq = 0
            leaveSpares(s, 0)
            val id = s.remoteCid
            var pn = s.largestNonProbingPn + 10
            val b = InetSocketAddress("10.0.0.8", 40008)
            s.rxDcidSeq = 0
            s.pathPacket(f.socket, b, pn++, nonProbing = true, datagramBytes = 1200)
            val pb = assertNotNull(s.paths.byRemote(f.socket, b))
            assertSame(pb, s.paths.active)
            assertEquals(id, s.remoteCid)
            s.rxDcidSeq = 1
            s.pathPacket(pb.socket, b, pn++, nonProbing = false, datagramBytes = 1200)
            assertEquals(1, s.activeDcidSeq)
            s.paths.remove(f) // given up: the revert below goes to k
            val a = InetSocketAddress("10.0.0.7", 40007)
            val k = addValidated(s, pb.socket, a)
            k.local = pb.local
            s.rxDcidSeq = 1
            s.pathChallenge(7, k.socket, a, 1200) // the client's probe from there, with sequence 1
            s.onPathFailed(pb)
            assertSame(k, s.paths.active, "the revert")
            assertTrue(k.waitsForPeerCid, "$id went to ${f.remote}, where the client used sequence 0 only")
            s.rxDcidSeq = 1
            s.pathPacket(k.socket, a, pn++, nonProbing = false, datagramBytes = 1200)
            assertTrue(k.waitsForPeerCid, "sequence 1 never showed at ${f.remote}: the wait goes on")
            p.batch.clear()
            assertEquals(0, s.poll(p.batch, p.now), "nothing leaves toward $a")
            s.rxDcidSeq = 0
            s.pathPacket(k.socket, a, pn, nonProbing = false, datagramBytes = 1200)
            assertFalse(k.waitsForPeerCid, "sequence 0, as at every address $id went to: a rebinding (section 9.5's MAY)")
            assertEquals(id, s.remoteCid)
        }
    }

    /**
     * RFC 9000 sections 9.3 and 9.5: which ID of ours the client uses on a path is what its highest-numbered packet there carried. An
     * older packet the network delivered late with another ID (sequence 1, from before it changed to sequence 0) does not make
     * sequence 1 the active path's, on the active path or another one: a new address whose packets carry sequence 1 does not take
     * the current ID, and a path whose newest packet carried sequence 0 still may.
     */
    @Test fun negative_aLatePacketWithAnotherIdLeavesTheClientsIdAsItsNewestShowed() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val a = s.paths.active
            s.activeDcidSeq = 0
            a.lastRxDcidSeq = 0
            leaveSpares(s, 0)
            val id = s.remoteCid
            val pn = s.largestNonProbingPn + 10
            s.rxDcidSeq = 1
            s.rxDcidNewest = false
            s.pathPacket(a.socket, a.remote, pn - 5, nonProbing = false, datagramBytes = 1200)
            assertEquals(0, s.activeDcidSeq, "an older packet: the client uses sequence 0 here")
            val n = InetSocketAddress("10.0.0.9", 40009)
            s.rxDcidSeq = 1
            s.rxDcidNewest = true
            s.pathChallenge(9, a.socket, n, 1200)
            val np = assertNotNull(s.paths.byRemote(a.socket, n))
            assertNull(s.dcidFor(np), "the client never used sequence 1 where $id went")
            val b = InetSocketAddress("10.0.0.8", 40008)
            s.rxDcidSeq = 0
            s.pathChallenge(8, a.socket, b, 1200)
            val pb = assertNotNull(s.paths.byRemote(a.socket, b))
            s.rxDcidSeq = 1
            s.rxDcidNewest = false
            s.pathPacket(a.socket, b, pn - 8, nonProbing = false, datagramBytes = 1200) // an older one from there, sequence 1
            assertEquals(0, pb.lastRxDcidSeq, "b's newest packet carried sequence 0")
            assertFalse(pb.peerChangedDcid)
            s.rxDcidNewest = true
        }
    }

    /**
     * RFC 9000 section 9.5, "MUST NOT reuse a connection ID when sending from more than one local address": a revert to a path on
     * another local address of ours waits for an ID, and the current ID, used only from the failed path's local address, is linked to
     * no ID the client can show. A NAT rebinding on the reverted path's local address whose packets carry the ID its client used
     * there does not take it, and nothing leaves toward the new address with it.
     */
    @Test fun negative_aRevertWaitingOnAnotherLocalAddressLinksTheIdToNone() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val failed = s.paths.active
            s.activeDcidSeq = 0
            failed.lastRxDcidSeq = 0
            val k = addValidated(s, failed.socket, InetSocketAddress("10.0.0.7", 40007))
            k.local = InetSocketAddress("10.0.0.3", 443) // another address of ours on the same socket
            var pn = s.largestNonProbingPn + 10
            s.rxDcidSeq = 0
            s.pathPacket(k.socket, k.remote, pn++, nonProbing = false, datagramBytes = 1200) // a probing packet, sequence 0
            assertEquals(0, k.lastRxDcidSeq)
            leaveSpares(s, 0)
            val id = s.remoteCid
            val peer = assertNotNull(s.cids.currentPeer)
            s.onPathFailed(failed)
            assertSame(k, s.paths.active, "the revert")
            assertTrue(k.waitsForPeerCid, "$id went from ${failed.local} only")
            assertEquals(-2, peer.linkedDcidSeq, "linked to no ID the client can show")
            val n = InetSocketAddress("10.0.0.9", 40009)
            s.rxDcidSeq = k.lastRxDcidSeq
            s.pathPacket(k.socket, n, pn, nonProbing = true, datagramBytes = 1200)
            val np = assertNotNull(s.paths.byRemote(k.socket, n))
            assertEquals(k.local, np.local)
            assertNull(s.dcidFor(np), "$id never left ${k.local}")
            p.batch.clear()
            s.poll(p.batch, p.now)
            assertFalse(peer.sentTowards(AddressClass.ipKey(n), n.port), "nothing left with $id toward $n")
        }
    }

    /**
     * RFC 9000 sections 9.3 and 9.5 on a migration: a probing packet from a new address with a higher number came first (sequence 1),
     * then the non-probing packet that moves the connection there, older, with another ID (sequence 0). The active path's ID is what
     * the newest packet from there carried, the same on the path and for the connection.
     */
    @Test fun negative_aMigrationTakesTheClientIdOfTheNewestPacketFromThere() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val a = s.paths.active
            s.activeDcidSeq = 0
            a.lastRxDcidSeq = 0
            val n = InetSocketAddress("10.0.0.9", 40009)
            val pn = s.largestNonProbingPn + 20
            s.rxDcidSeq = 1
            s.rxDcidNewest = true
            s.pathPacket(a.socket, n, pn, nonProbing = false, datagramBytes = 1200) // the probe, sequence 1
            val np = assertNotNull(s.paths.byRemote(a.socket, n))
            assertEquals(1, np.lastRxDcidSeq)
            s.rxDcidSeq = 0
            s.rxDcidNewest = false
            s.pathPacket(a.socket, n, pn - 5, nonProbing = true, datagramBytes = 1200)
            s.rxDcidNewest = true
            assertSame(np, s.paths.active, "the newest non-probing packet moves the connection")
            assertEquals(1, s.activeDcidSeq, "the newest packet from there carried sequence 1")
            assertEquals(s.activeDcidSeq, np.lastRxDcidSeq)
        }
    }

    /**
     * The client's 1-RTT packets themselves (RFC 9000 sections 9.3 and 9.5): the client moves from our first ID to the next one, and
     * which one it uses is what its highest-numbered packet carried, however the network orders them. The newer packet first and the
     * older one late leaves the newer one's ID, on the active path and on another path the older one comes from; in order, the newer
     * one's ID too.
     */
    @Test fun negative_theClientsIdIsWhatItsHighestNumberedPacketCarried() {
        for (case in listOf("late", "in-order", "late-elsewhere")) {
            val p = EndpointPair()
            p.use { _ ->
                val c = p.connect()
                assertTrue(p.confirmed(c))
                repeat(5) { p.step() }
                val s = p.server.connections().single()

                fun ping(): ByteArray {
                    assertTrue(c.requestPing())
                    p.batch.clear()
                    val sent = c.poll(p.batch, p.now)
                    assertTrue(sent >= 1)
                    return p.batch.buffer(sent - 1).toByteArray(p.batch.length(sent - 1))
                }
                val dA = ping()
                val aSeq = assertNotNull(c.cids.currentPeer).seq
                assertTrue(c.cids.rotatePeerCid(retireOld = false), "the server gave the client a spare ID")
                c.remoteCid = c.cids.activePeerCid()
                val dB = ping()
                val bSeq = assertNotNull(c.cids.currentPeer).seq
                assertTrue(bSeq != aSeq)
                val o = InetSocketAddress("10.0.0.9", 40009)
                when (case) {
                    "late" -> {
                        p.feedNoAdmit(p.server, dB, p.clientAddr)
                        p.feedNoAdmit(p.server, dA, p.clientAddr)
                    }

                    "in-order" -> {
                        p.feedNoAdmit(p.server, dA, p.clientAddr)
                        p.feedNoAdmit(p.server, dB, p.clientAddr)
                    }

                    else -> {
                        p.feedNoAdmit(p.server, dB, p.clientAddr)
                        p.feedNoAdmit(p.server, dA, o)
                    }
                }
                assertTrue(s.paths.active.isRemote(p.clientAddr))
                assertEquals(bSeq, s.activeDcidSeq, case)
                assertEquals(bSeq, s.paths.active.lastRxDcidSeq, case)
                if (case == "late-elsewhere") {
                    val q = assertNotNull(s.paths.byRemote(s.paths.active.socket, o))
                    assertEquals(-1L, q.lastRxDcidSeq, "the older packet from $o shows no ID the client uses there")
                }
            }
        }
    }

    /**
     * RFC 9000 section 9.5 for a path that is not the active one: with no spare ID, the server answers a new client address from the
     * same local address with the current ID only when the client's packets from there carried the ID of ours it uses on the active
     * path; a path whose packets showed no ID gets none.
     */
    @Test fun negative_theCurrentIdGoesToANewAddressOnlyWhenTheClientUsedItThere() {
        val p = EndpointPair()
        p.use { _ ->
            val s = serverOf(p)
            val a = s.paths.active
            leaveSpares(s, 0)
            s.activeDcidSeq = 0
            s.rxDcidSeq = -1
            val unknown = InetSocketAddress("10.0.0.8", 40008)
            s.pathChallenge(1, a.socket, unknown, 1200)
            val q = assertNotNull(s.paths.byRemote(a.socket, unknown))
            assertNull(s.dcidFor(q), "nothing shown from there: no ID to send with")
            s.rxDcidSeq = 0
            val same = InetSocketAddress("10.0.0.8", 40010)
            s.pathChallenge(2, a.socket, same, 1200)
            val r = assertNotNull(s.paths.byRemote(a.socket, same))
            assertEquals(s.remoteCid, s.dcidFor(r), "the client used the current ID from there: it may follow")
        }
    }

    /**
     * RFC 9000 section 9.3.2: the fallback is "the last validated peer address": a validated path whose validation time is unknown
     * ([TimeMark.NEVER]) is not the most recent one.
     */
    @Test fun negative_aValidationOfUnknownTimeIsNotTheMostRecent() {
        val ps = paths()
        val except = ps.active
        val timed = ps.addAt(1)
        timed.state = PathState.Validated
        timed.validatedAt = TimeMark(1_000)
        val unknown = ps.addAt(2)
        unknown.state = PathState.Validated
        assertEquals(TimeMark.NEVER, unknown.validatedAt)
        assertSame(timed, ps.fallback(except))
        timed.state = PathState.Failed
        assertSame(unknown, ps.fallback(except), "still validated: taken when no other is")
    }

    /** The long-header packets at the start of datagram [d] (Initial, Handshake), without any 1-RTT packet coalesced after them. */
    private fun longHeaderPrefix(d: ByteArray): ByteArray {
        val hv =
            io.kuicksilver.quic.wire
                .PacketHeaderView()
        val b =
            io.kuicksilver.native.PacketBuffer
                .of(d)
        try {
            var off = 0
            while (off < d.size && d[off].toInt() and 0x80 != 0 &&
                io.kuicksilver.quic.wire.PacketHeaderCodec
                    .parse(b, off, d.size, 8, hv)
            ) {
                off = hv.packetEnd
            }
            return d.copyOf(off)
        } finally {
            b.close()
        }
    }

    /**
     * RFC 9000 section 9.5 MAY ("it MAY continue to use the current connection ID with the new remote address while still sending from
     * the same local address") rests on knowing which of our IDs the client uses on the active path. A client whose Finished came in a
     * datagram without a 1-RTT packet, and whose first 1-RTT packets come from a new port (a NAT rebinding), with no spare ID of its
     * own given yet: its Handshake packets showed the ID it uses, so the server follows the rebinding with the current ID.
     */
    @Test fun negative_aRebindBeforeAnyOneRttPacketOnTheActivePathStillSwitches() {
        val p = EndpointPair()
        p.use { _ ->
            val c = p.connect()
            c.cids.holdNewCidsForTest = true // no spare ID of the client's reaches the server
            var s: ConnectionCore? = null
            val end = p.now + 10.seconds
            while (p.now < end && s?.state != io.kuicksilver.quic.ConnectionState.Confirmed) {
                p.batch.clear()
                val n = c.poll(p.batch, p.now)
                val out = List(n) { p.batch.buffer(it).toByteArray(p.batch.length(it)) }
                for (d in out) {
                    val longOnly = longHeaderPrefix(d) // every 1-RTT packet of the handshake is lost
                    if (longOnly.isEmpty()) continue
                    if (s == null) s = p.feed(p.server, longOnly, p.clientAddr) else p.feedNoAdmit(p.server, longOnly, p.clientAddr)
                }
                val srv = s ?: continue
                while (true) {
                    p.batch.clear()
                    val m = srv.poll(p.batch, p.now)
                    if (m == 0) break
                    for (i in 0 until m) p.feedNoAdmit(p.client, p.batch.buffer(i).toByteArray(p.batch.length(i)), p.serverAddr)
                }
                p.drain(c)
                p.drain(srv)
                if (n == 0) {
                    p.now = maxOf(p.now + 1.milliseconds, minOf(c.nextTimeoutOrNever(), srv.nextTimeoutOrNever()))
                    if (c.nextTimeoutOrNever() <= p.now) c.onTimeout(p.now)
                    if (srv.nextTimeoutOrNever() <= p.now) srv.onTimeout(p.now)
                }
            }
            val srv = assertNotNull(s)
            assertEquals(io.kuicksilver.quic.ConnectionState.Confirmed, srv.state)
            assertFalse(srv.cids.hasSparePeerForTest, "no spare ID of the client's")
            val id = srv.remoteCid
            val moved = InetSocketAddress(p.clientAddr.ipLiteral(), p.clientAddr.port + 2)
            val sid = c.openStream(true)
            c.writeStream(sid, ByteArray(100), 0, 100, false)
            p.batch.clear()
            val n = c.poll(p.batch, p.now)
            assertTrue(n > 0)
            for (i in 0 until n) p.feedNoAdmit(p.server, p.batch.buffer(i).toByteArray(p.batch.length(i)), moved)
            assertTrue(srv.paths.active.isRemote(moved), "the server follows the rebinding")
            assertEquals(id, srv.remoteCid, "with the current ID: the client used it from there")
        }
    }
}
