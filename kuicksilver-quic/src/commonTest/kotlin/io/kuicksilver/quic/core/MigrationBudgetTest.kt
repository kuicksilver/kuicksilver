// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.PathState
import io.kuicksilver.quic.endpoint.EndpointPair
import io.kuicksilver.quic.recovery.SpaceId
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The server's gate for packets from new client addresses (`ConnectionCore.admitsPacketFrom`, RFC 9000 sections 8.2.2, 9, 9.3 and
 * 21.9): the path is made before the packet's frames are processed, or the whole packet is refused unprocessed and unacknowledged.
 */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class MigrationBudgetTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val fifth = InetSocketAddress("10.0.3.5", 45000)

    private fun connected(): Pair<EndpointPair, ConnectionCore> {
        val p = EndpointPair()
        val c = p.connect()
        assertTrue(p.confirmed(c))
        repeat(30) { p.step() }
        return p to c
    }

    /** Three more paths on [s], validating and heard from just now: no slot can be freed for a probe. */
    private fun fillWithValidations(s: ConnectionCore) {
        for (k in 1..3) {
            val x =
                s.paths.add(
                    s.paths.active.socket,
                    InetSocketAddress("10.0.1.$k", 50000),
                    s.config.congestionController(),
                    s.config.newPathInitialRtt,
                    evict = false,
                    now = s.now,
                )!!
            s.startValidation(x)
        }
        assertEquals(4, s.paths.all.size)
        assertTrue(
            s.paths.all
                .filter { it !== s.paths.active }
                .all { it.state == PathState.Validating },
        )
    }

    private fun send(
        c: ConnectionCore,
        bytes: Int = 100,
    ) {
        val id = c.openStream(true)
        c.writeStream(id, ByteArray(bytes) { 0x41 }, 0, bytes, true)
    }

    /**
     * T11, RFC 9000 section 8.2.2: "On receiving a PATH_CHALLENGE frame, an endpoint MUST respond", and "on the network path where the
     * PATH_CHALLENGE frame was received". Four paths, the three besides the active one validating and heard from recently; a client
     * probe with a PATH_CHALLENGE from a fifth address. In order (a number above the largest non-probing one: it could migrate), the
     * oldest validation gives way (section 8.2.4) and the challenge is answered from there. Reordered (an older number: a probe), no
     * slot may be freed, and the packet is refused whole: not processed, not acknowledged, no glitch token. Until 0.3.0 the packet was
     * processed and acknowledged and its challenge left unanswered.
     */
    @Test fun aChallengeFromANewAddressIsAnsweredOrTheWholePacketIsDropped() {
        val (p, c) = connected()
        p.use { _ ->
            val s = p.server.connections().single()
            fillWithValidations(s)
            p.clientListensOnSource = false
            c.testInjectPathChallenges = 1
            p.clientSource = fifth
            p.step()
            p.clientSource = p.clientAddr
            val q = assertNotNull(s.paths.byRemote(s.paths.active.socket, fifth), "in order: a path for the challenge")
            assertEquals(4, s.paths.all.size)
            repeat(3) { p.step() }
            assertTrue(p.sentElsewhere.any { it.first == fifth && it.second.size >= 1200 }, "the challenge is answered there")
            assertEquals(0L, s.newPathsRefused)
            assertTrue(q.state != PathState.Closed)
        }
        val (r, d) = connected()
        r.use { _ ->
            val s = r.server.connections().single()
            fillWithValidations(s)
            r.clientListensOnSource = false
            d.testInjectPathChallenges = 1
            val held = ArrayList<ByteArray>()
            r.filterToServer = { _, bytes ->
                held += bytes
                false
            }
            r.step() // the probe leaves the client and is held back by the network
            r.filterToServer = { _, _ -> true }
            assertTrue(held.isNotEmpty())
            send(d)
            r.step() // a later, non-probing packet from the active address arrives first
            val refused = ArrayList<Long>()
            s.pathRefusedForTest = { space, pn ->
                assertEquals(SpaceId.Application, space)
                refused += pn
            }
            val glitches = s.stats.glitchTokensSpent
            val responses = s.pathResponsesSentForTest
            val received = s.stats.packetsReceived
            for (b in held) r.feed(r.server, b, fifth)
            assertEquals(received, s.stats.packetsReceived, "nothing of it was processed")
            assertTrue(refused.isNotEmpty(), "the reordered probe is refused")
            assertEquals(refused.size.toLong(), s.newPathsRefused)
            assertNull(s.paths.byRemote(s.paths.active.socket, fifth), "no path for it")
            for (pn in refused) {
                assertFalse(
                    s.loss
                        .space(SpaceId.Application)
                        .ack
                        .isDuplicate(pn),
                    "packet $pn is not recorded",
                )
            }
            repeat(3) { r.step() }
            assertFalse(r.sentElsewhere.any { it.first == fifth }, "nothing goes to the refused address")
            assertEquals(responses, s.pathResponsesSentForTest, "no challenge was processed")
            assertEquals(glitches, s.stats.glitchTokensSpent, "a refusal costs no glitch token")
            assertNull(r.closed(s))
        }
    }

    /**
     * The gate makes the path before the frames, but which path gives way is decided after them, as before 0.3.0: a client whose NAT
     * rebinds while it answers a validation sends the PATH_RESPONSE from its new address, and the path that response validates stays
     * although it was the validation heard from longest ago when the packet arrived (RFC 9000 section 8.2.3: "A PATH_RESPONSE frame
     * received on any network path validates the path on which the PATH_CHALLENGE was sent"); the next oldest validation gives way
     * (section 8.2.4).
     */
    @Test fun aValidationTheSamePacketCompletesKeepsItsSlot() {
        val (p, _) = connected()
        p.use { _ ->
            val s = p.server.connections().single()
            val a = s.paths.active
            val v =
                (1..3).map { k ->
                    s.paths
                        .add(
                            a.socket,
                            InetSocketAddress("10.0.1.$k", 50000),
                            s.config.congestionController(),
                            s.config.newPathInitialRtt,
                            evict = false,
                            now = s.now,
                        )!!
                        .also {
                            s.startValidation(it)
                            it.lastReceivedAt = s.now - kotlin.time.Duration.parse("${10 - k}s")
                        }
                }
            val oldest = v.first()
            val data = s.newChallengeData(oldest)
            val pn = s.largestNonProbingPn + 1
            assertTrue(s.admitsPacketFrom(a.socket, fifth, pn, 1200), "a packet that could migrate: admitted beside the four")
            assertEquals(5, s.paths.all.size, "one more only while its frames are read")
            s.onPathResponse(data) // the packet's frames: it answers the oldest validation
            assertEquals(PathState.Validated, oldest.state)
            s.onPathPacket(a.socket, fifth, pn, nonProbing = true)
            assertEquals(4, s.paths.all.size)
            assertTrue(oldest in s.paths.all, "the validation the packet completed keeps its slot")
            assertFalse(v[1] in s.paths.all, "the next oldest validation gave way")
            assertNotNull(s.paths.byRemote(a.socket, fifth))
            assertNull(s.pathOverflow)
        }
    }

    /**
     * A packet the gate admitted whose path an earlier frame of it removed (an acknowledgement that settles a handshake-time candidate
     * drops the candidate's path, which held the address): its PATH_CHALLENGE still gets its path back and its answer there (RFC 9000
     * section 8.2.2), with the budget spent and nothing more taken from it, and the packet is not counted as refused.
     */
    @Test fun aChallengeAfterAFrameRemovedItsPathIsAnsweredWithoutTheGateAgain() {
        val (p, _) = connected()
        p.use { _ ->
            val s = p.server.connections().single()
            val socket = s.paths.active.socket
            assertTrue(s.pathChallenge(1L, socket, fifth, 1200), "a path for the address")
            s.paths.takeResponseFor(assertNotNull(s.paths.byRemote(socket, fifth)))
            val pn = s.largestNonProbingPn
            assertTrue(s.admitsPacketFrom(socket, fifth, pn, 1200), "the next packet from there: its path exists")
            s.receiver.packetNumber = pn
            s.paths.remove(assertNotNull(s.paths.byRemote(socket, fifth))) // a frame before the challenge removed it
            val budget = assertNotNull(s.pathBudget)
            while (budget.take(s.now, activeQuiet = true)) {}
            val refused = s.newPathsRefused
            s.onPathChallenge(77L, socket, fifth)
            if (s.gatePath != null) s.settleAdmitted()
            val q = assertNotNull(s.paths.byRemote(socket, fifth), "its path is made again")
            assertEquals(77L, s.paths.takeResponseFor(q), "the challenge is answered on it")
            assertEquals(0, budget.tokens, "nothing more taken from the budget")
            assertEquals(refused, s.newPathsRefused, "not counted as refused")
        }
    }

    /**
     * A probe from a fifth address that carries no PATH_CHALLENGE (nothing owed on its path) while every validation was heard from
     * recently is processed, and its address is ignored as before 0.3.0: the path the gate made for it goes again, the validations
     * keep their slots.
     */
    @Test fun aProbeWithNothingToAnswerLeavesTheValidationsAlone() {
        val (p, _) = connected()
        p.use { _ ->
            val s = p.server.connections().single()
            fillWithValidations(s)
            val before = s.paths.all.toList()
            val pn = s.largestNonProbingPn + 1
            assertTrue(s.admitsPacketFrom(s.paths.active.socket, fifth, pn, 1200))
            s.onPathPacket(s.paths.active.socket, fifth, pn, nonProbing = false)
            assertEquals(before, s.paths.all, "the validations stay")
            assertNull(s.paths.byRemote(s.paths.active.socket, fifth))
            assertNull(s.pathOverflow)
        }
    }

    private fun spoofed(k: Int) = InetSocketAddress("10.7.${k / 200}.${k % 200 + 1}", 41000 + k)

    /** [n] of the client's 1-RTT datagrams, each carrying stream data, held back by the network before they reach the server. */
    private fun heldDatagrams(
        p: EndpointPair,
        c: ConnectionCore,
        n: Int,
    ): List<ByteArray> {
        val held = ArrayList<ByteArray>()
        p.filterToServer = { _, bytes ->
            held += bytes
            false
        }
        val id = c.openStream(true)
        while (held.size < n) {
            c.writeStream(id, ByteArray(30) { 0x43 }, 0, 30, false)
            p.step()
        }
        p.filterToServer = { _, _ -> true }
        return held.take(n)
    }

    /**
     * T5, B2: copies of the client's packets raced from ten new addresses within 100 ms (an observer that sees them, RFC 9000 section
     * 21.1.3.2): the first ones open paths while the budget lasts (four tokens, the last a reserve the active path's recent traffic
     * withholds), the rest are refused whole: not acknowledged, no glitch token, no close, qlog's reason "migration_rate".
     */
    @Test fun negative_newAddressesBeyondTheBudgetAreDroppedUnacknowledged() {
        val (p, c) = connected()
        p.use { _ ->
            val s = p.server.connections().single()
            val held = heldDatagrams(p, c, 10)
            val refused = ArrayList<Long>()
            s.pathRefusedForTest = { _, pn -> refused += pn }
            val admitted = ArrayList<io.kuicksilver.quic.core.Path>()
            s.pathAdmittedForTest = { admitted += it }
            val glitches = s.stats.glitchTokensSpent
            for ((k, b) in held.withIndex()) {
                p.feed(p.server, b, spoofed(k))
                p.now += kotlin.time.Duration.parse("10ms")
            }
            assertEquals(3, admitted.size, "three tokens, the reserve withheld")
            assertEquals(7, refused.size)
            assertEquals(7L, s.newPathsRefused)
            assertEquals(7L, s.stats.newPathsRefused, "in the stats")
            assertEquals(REFUSED_MIGRATION_RATE, s.lastRefusal)
            for (pn in refused) {
                assertFalse(
                    s.loss
                        .space(SpaceId.Application)
                        .ack
                        .isDuplicate(pn),
                    "packet $pn is not recorded",
                )
            }
            assertEquals(glitches, s.stats.glitchTokensSpent, "no glitch token")
            assertNull(p.closed(s))
            assertTrue(s.paths.all.size <= 4)
        }
    }

    /**
     * A refused packet changes nothing, its key phase included: a copy of the client's first packet after its key update, refused from
     * a new address, does not complete the update on the server (RFC 9001 section 6.2 takes the update from a packet "successfully
     * processed"); the genuine one from the client's own address does.
     */
    @Test fun negative_aRefusedPacketDoesNotCommitAKeyUpdate() {
        val (p, c) = connected()
        p.use { _ ->
            val s = p.server.connections().single()
            for ((k, b) in heldDatagrams(p, c, 1).withIndex()) p.feed(p.server, b, spoofed(k)) // the budget made
            repeat(20) { p.step() }
            assertTrue(c.initiateKeyUpdate(p.now), "the client starts a key update")
            val first = heldDatagrams(p, c, 1).single()
            val budget = assertNotNull(s.pathBudget)
            while (budget.take(s.now, activeQuiet = true)) {} // spent: the next new address is refused
            val refused = ArrayList<Long>()
            s.pathRefusedForTest = { _, pn -> refused += pn }
            val generation = s.keyPhase!!.generation
            p.feed(p.server, first, spoofed(50))
            assertEquals(1, refused.size, "refused")
            assertEquals(generation, s.keyPhase!!.generation, "the refused packet did not complete the key update")
            p.feed(p.server, first, p.clientAddr)
            assertEquals(generation + 1, s.keyPhase!!.generation, "the client's own packet did")
            assertNull(p.closed(s))
        }
    }

    /**
     * T7, B2: the genuine packets whose copies were refused arrive from the client's own address afterwards and are processed and
     * acknowledged as if no copy had come (a recorded copy would have made each of them a duplicate, lost for good).
     */
    @Test fun aGenuineCopyAfterARefusedSpoofedCopyIsProcessed() {
        val (p, c) = connected()
        p.use { _ ->
            val s = p.server.connections().single()
            val held = heldDatagrams(p, c, 8)
            val refused = ArrayList<Long>()
            s.pathRefusedForTest = { _, pn -> refused += pn }
            for ((k, b) in held.withIndex()) p.feed(p.server, b, spoofed(k))
            assertTrue(refused.isNotEmpty())
            val received = s.stats.packetsReceived
            for (b in held) p.feed(p.server, b, p.clientAddr)
            assertTrue(s.stats.packetsReceived >= received + refused.size, "the genuine packets were processed")
            for (pn in refused) {
                assertTrue(
                    s.loss
                        .space(SpaceId.Application)
                        .ack
                        .isDuplicate(pn),
                    "packet $pn is recorded now",
                )
            }
            repeat(50) { p.step() }
            assertNull(p.closed(s))
            assertNull(p.closed(c))
        }
    }

    /** T6 and the reserve, at the bucket's level: four at once, one per second after, never two; the last one only when the active path is quiet. */
    @Test fun theBudgetRefillsOnePathPerSecond() {
        val t0 = io.kuicksilver.quic.TimeMark(5_000_000_000L)
        val b = PathBudget(4, 1, t0)
        repeat(3) { assertTrue(b.take(t0, activeQuiet = false)) }
        assertFalse(b.take(t0, activeQuiet = false), "the reserve is withheld while the active path talks")
        assertTrue(b.take(t0, activeQuiet = true), "and taken once it is quiet")
        assertFalse(b.take(t0, activeQuiet = true))
        val ms = kotlin.time.Duration.parse("1ms")
        assertFalse(b.take(t0 + ms * 999, activeQuiet = true), "nothing before a second")
        assertTrue(b.take(t0 + ms * 1000, activeQuiet = true), "one after a second")
        assertFalse(b.take(t0 + ms * 1500, activeQuiet = true), "not two")
        assertTrue(b.take(t0 + ms * 2000, activeQuiet = true))
        assertTrue(b.take(t0 + ms * 60_000, activeQuiet = false), "full again after a long pause")
        assertEquals(3, b.tokens)
        assertEquals(2L + 1L, b.reserveTaken)
    }

    /** A full bucket keeps no time in reserve: the first token taken after a long pause comes back a full second later, not sooner. */
    @Test fun aFullBucketStartsTheSecondOverWhenATokenIsTaken() {
        val t0 = io.kuicksilver.quic.TimeMark(5_000_000_000L)
        val b = PathBudget(4, 1, t0)
        val ms = kotlin.time.Duration.parse("1ms")
        val later = t0 + ms * 10_500 // ten and a half seconds with the bucket full
        repeat(3) { assertTrue(b.take(later, activeQuiet = false)) }
        assertFalse(b.take(later + ms * 500, activeQuiet = false), "half a second after: no token back")
        assertTrue(b.take(later + ms * 1000, activeQuiet = false), "a second after: one")
    }

    /**
     * T9, RFC 9000 section 21.1.3.2(3) ("cannot cause a connection to close"): a copy of every datagram of the client's, from a fresh
     * address and ahead of the genuine one, over 20 s: the connection stays open, refusals spend no glitch token, the paths made stay within the budget (four at
     * once and one per second), so do the PATH_CHALLENGEs sent for them.
     */
    @Test fun negative_aMigrationStormNeverClosesTheConnection() {
        val (p, c) = connected()
        p.use { _ ->
            val s = p.server.connections().single()
            val admitted = ArrayList<io.kuicksilver.quic.core.Path>()
            s.pathAdmittedForTest = { admitted += it }
            val glitches = s.stats.glitchTokensSpent
            val id = c.openStream(true)
            val copies = ArrayList<ByteArray>()
            p.filterToServer = { _, bytes ->
                copies += bytes
                false
            }
            val start = p.now
            var k = 0
            repeat(2000) {
                if (it % 20 == 0) c.writeStream(id, ByteArray(20) { 0x44 }, 0, 20, false)
                p.step()
                // the observer's copy of each datagram wins the race (from a fresh address), the genuine one follows
                for (b in copies) p.feed(p.server, b, spoofed(k++))
                for (b in copies) p.feed(p.server, b, p.clientAddr)
                copies.clear()
                assertNull(p.closed(s), "open after $k copies")
            }
            val seconds = ((p.now - start).inWholeMilliseconds / 1000).toInt()
            assertTrue(admitted.size <= 4 + seconds, "${admitted.size} paths in $seconds s")
            assertEquals(glitches, s.stats.glitchTokensSpent, "no glitch token spent")
            assertTrue(s.newPathsRefused > 0)
            assertTrue(s.paths.all.size <= 4)
            assertNull(p.closed(c))
        }
    }

    /**
     * T8, RFC 9000 section 21.1.3.2(4): with the budget down to its reserve (an observer replayed the client's packets), the client
     * really rebinds and its old address is dead: its first packets from the new address may be refused while the active path still
     * counts as talking, but once that path was quiet for a PTO a retransmission takes the reserve, the path validates and the data
     * arrives; nothing closes.
     */
    @Test fun aRealRebindingUnderACopyRaceStillMoves() {
        val (p, c) = connected()
        p.use { _ ->
            val s = p.server.connections().single()
            val b = PathBudget(s.config.limits.newPathBurst, s.config.limits.newPathsPerSecond, s.now)
            repeat(s.config.limits.newPathBurst - 1) { assertTrue(b.take(s.now, activeQuiet = false)) }
            s.pathBudget = b
            // the order the race resolves in is forced through the gate's hook: the reserve goes only to a packet that arrives once
            // the active path was quiet for a PTO
            val quietAtAdmission = ArrayList<Boolean>()
            s.pathAdmittedForTest = { quietAtAdmission += s.now - s.lastReceivedOnActivePath >= s.pto() }
            val moved = InetSocketAddress("10.0.9.1", 40100)
            p.clientSource = moved
            p.clientListens.remove(p.clientAddr)
            p.clientListens += moved
            val id = c.openStream(true)
            val body = ByteArray(3000) { (it % 7).toByte() }
            c.writeStream(id, body, 0, body.size, true)
            assertTrue(p.runUntil(kotlin.time.Duration.parse("10s")) { s.paths.active.isRemote(moved) }, "the server moved")
            assertEquals(0, b.tokens, "by the reserve")
            assertEquals(listOf(true), quietAtAdmission, "taken once the active path was quiet for a PTO")
            val got = ByteArray(body.size)
            var have = 0
            assertTrue(
                p.runUntil(kotlin.time.Duration.parse("10s")) {
                    while (have < body.size) {
                        val n = s.readStream(id, got, have, body.size - have)
                        if (n <= 0) break
                        have += n
                    }
                    have == body.size
                },
                "the data arrived: $have bytes",
            )
            assertNull(p.closed(s))
            assertNull(p.closed(c))
        }
    }

    /**
     * T14: legitimate moves with the default budget refuse nothing: a NAT that rebinds the client every 5 s for a minute (port, then
     * address, alternating), with data flowing.
     */
    @Test fun legitimateMovesAreUnaffected() {
        val (p, c) = connected()
        p.use { _ ->
            val s = p.server.connections().single()
            val id = c.openStream(true)
            for (k in 1..12) {
                val a = if (k % 2 == 0) InetSocketAddress("10.0.0.1", 40000 + k) else InetSocketAddress("10.0.$k.1", 40000)
                p.clientSource = a
                p.clientListens += a
                repeat(500) {
                    if (it % 50 == 0) c.writeStream(id, ByteArray(200) { 0x45 }, 0, 200, false)
                    p.step()
                }
                assertTrue(s.paths.active.isRemote(a), "the server followed rebinding $k")
            }
            assertEquals(0L, s.newPathsRefused)
            assertNull(p.closed(s))
        }
    }
}
