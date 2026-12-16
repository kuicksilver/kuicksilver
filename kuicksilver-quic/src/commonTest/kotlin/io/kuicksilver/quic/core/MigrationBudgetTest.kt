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
     * section 8.2.2), with the budget spent and nothing more taken from it, and the packet is not counted as refused. The datagram was
     * credited to the removed path, so the path made again takes that path's accounting (section 8.1 is per address: what was received
     * and sent there still counts), and the PATH_RESPONSE leaves within it.
     */
    @Test fun aChallengeAfterAFrameRemovedItsPathIsAnsweredWithoutTheGateAgain() {
        val (p, _) = connected()
        p.use { _ ->
            val s = p.server.connections().single()
            val socket = s.paths.active.socket
            assertTrue(s.pathChallenge(1L, socket, fifth, 1200), "a path for the address")
            s.paths.takeResponseFor(assertNotNull(s.paths.byRemote(socket, fifth)))
            val pn = s.largestNonProbingPn
            val first = assertNotNull(s.paths.byRemote(socket, fifth))
            first.amplification.onReceived(1200) // the next datagram from there, credited to its path on arrival (countOnly)
            s.receiver.datagramCredited = true
            assertTrue(s.admitsPacketFrom(socket, fifth, pn, s.receiver.datagramCredit), "the next packet from there: its path exists")
            s.receiver.packetNumber = pn
            val received = first.amplification.received
            val sent = first.amplification.sent
            s.paths.remove(first) // a frame before the challenge removed it
            val budget = assertNotNull(s.pathBudget)
            while (budget.take(s.now, activeQuiet = true)) {}
            val refused = s.newPathsRefused
            s.onPathChallenge(77L, socket, fifth)
            if (s.gatePath != null) s.settleAdmitted()
            val q = assertNotNull(s.paths.byRemote(socket, fifth), "its path is made again")
            assertEquals(0, budget.tokens, "nothing more taken from the budget")
            assertEquals(refused, s.newPathsRefused, "not counted as refused")
            assertEquals(received, q.amplification.received, "the address's bytes received, as on the removed path")
            assertEquals(sent, q.amplification.sent, "and its bytes sent")
            p.batch.clear()
            val n = s.poll(p.batch, p.now)
            assertTrue((0 until n).any { p.batch.address(it) == fifth }, "the PATH_RESPONSE leaves (budget ${q.amplification.budget()})")
            assertNull(s.paths.takeResponseFor(q), "nothing left owed there")
        }
    }

    /**
     * The path made again for a packet the gate admitted takes all of the removed path's accounting of the address (RFC 9000 section
     * 8.1): what was sent there still counts against the budget, and an address validated there stays validated. It is no new path
     * of the budget either: the gate's hook for one (`pathAdmittedForTest`, the fuzz invariant F4's count) does not see it.
     */
    @Test fun aPathMadeAgainKeepsWhatWasSentThereAndTheValidation() {
        for (validated in listOf(false, true)) {
            val (p, _) = connected()
            p.use { _ ->
                val s = p.server.connections().single()
                val socket = s.paths.active.socket
                assertTrue(s.pathChallenge(1L, socket, fifth, 1200))
                val first = assertNotNull(s.paths.byRemote(socket, fifth))
                s.paths.takeResponseFor(first)
                first.amplification.onReceived(1200)
                first.amplification.onSent(3000)
                if (validated) first.amplification.validated = true
                val pn = s.largestNonProbingPn
                s.receiver.datagramCredited = true
                assertTrue(s.admitsPacketFrom(socket, fifth, pn, s.receiver.datagramCredit))
                s.receiver.packetNumber = pn
                val received = first.amplification.received
                s.paths.remove(first)
                val admitted = ArrayList<Path>()
                s.pathAdmittedForTest = { admitted += it }
                s.onPathChallenge(77L, socket, fifth)
                s.settleAdmitted()
                val q = assertNotNull(s.paths.byRemote(socket, fifth))
                assertEquals(received, q.amplification.received)
                assertEquals(3000L, q.amplification.sent, "sent there still counts (validated $validated)")
                assertEquals(validated, q.amplification.validated, "the validation stays")
                assertTrue(admitted.isEmpty(), "no new path of the budget: $admitted")
                assertNull(s.admittedPath, "the packet's end lets the removed path go")
            }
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
     * T10: a download from the server while every datagram of the client's (its acknowledgements) is raced by a copy from a fresh
     * address: the paths the copies get are within the budget, and the 4 MiB download is not starved: it completes within 1.2 times the rounds
     * it takes with no copies at all (RFC 9000 section 21.1.3.2: an off-path observer cannot make the connection unusable).
     */
    @Test fun negative_aDownloadUnderAMigrationStormIsNotStarved() {
        fun download(storm: Boolean): Int {
            val (p, c) = connected()
            p.use { _ ->
                val s = p.server.connections().single()
                val id = s.openStream(true)
                val body = ByteArray(4 shl 20) { (it % 251).toByte() }
                var sent = 0
                val copies = ArrayList<ByteArray>()
                if (storm) {
                    p.filterToServer = { _, bytes ->
                        copies += bytes
                        false
                    }
                }
                var k = 0
                val got = ByteArray(body.size)
                var have = 0
                var rounds = 0
                while (have < body.size && rounds < 200_000) {
                    if (sent < body.size) sent += s.writeStream(id, body, sent, body.size - sent, true)
                    p.step()
                    for (b in copies) p.feed(p.server, b, spoofed(k++))
                    for (b in copies) p.feed(p.server, b, p.clientAddr)
                    copies.clear()
                    while (have < body.size) {
                        val n = c.readStream(id, got, have, body.size - have)
                        if (n <= 0) break
                        have += n
                    }
                    rounds++
                }
                assertEquals(body.size, have, "storm=$storm: the body arrived")
                assertTrue(got.contentEquals(body))
                assertTrue(s.paths.active.isRemote(p.clientAddr), "storm=$storm: the server stayed with the client")
                assertNull(p.closed(s))
                if (storm) assertTrue(s.newPathsRefused > 0, "copies were refused")
                return rounds
            }
        }
        val quiet = download(storm = false)
        val stormy = download(storm = true)
        assertTrue(stormy * 5 <= quiet * 6, "$stormy rounds under the storm, $quiet without (at most 1.2 times)")
    }

    /**
     * T14: the client's move to the server's preferred address (RFC 9000 section 9.6, the server's own offer) takes the preferred
     * socket's own token: it happens with the budget of new paths spent.
     */
    @Test fun theMoveToThePreferredAddressTakesItsOwnToken() {
        val v4 = InetSocketAddress("10.0.0.3", 4433)
        val p = EndpointPair(serverPreferred = io.kuicksilver.quic.PreferredAddress(v4, null))
        p.use { _ ->
            var budget: PathBudget? = null
            p.onServerCreated = { s ->
                val b = PathBudget(s.config.limits.newPathBurst, s.config.limits.newPathsPerSecond, s.now)
                while (b.take(s.now, activeQuiet = true)) {}
                s.pathBudget = b
                budget = b
            }
            val c = p.connect()
            assertTrue(
                p.runUntil(kotlin.time.Duration.parse("10s")) {
                    p.events[c].orEmpty().any {
                        it is io.kuicksilver.quic.ConnectionEvent.PathChanged &&
                            it.reason == io.kuicksilver.quic.PathChangeReason.PreferredAddress
                    }
                },
                "the client moved to the preferred address",
            )
            val s = p.server.connections().single()
            assertTrue(
                p.runUntil(kotlin.time.Duration.parse("5s")) { s.paths.active.socket == io.kuicksilver.quic.PREFERRED_SOCKET },
                "and the server with it",
            )
            assertTrue(assertNotNull(budget).preferredSpent, "by the preferred socket's own token")
            assertEquals(0, budget.tokens)
            assertNull(p.closed(s))
        }
    }

    /**
     * T14: with migration off a packet from another client address is dropped before the gate, as before 0.3.0: no budget is spent,
     * nothing counts as refused by it, no path is made.
     */
    @Test fun withMigrationOffAnotherAddressNeverReachesTheGate() {
        val p = EndpointPair(serverQuic = io.kuicksilver.quic.quicConfig { migration { allow = false } })
        val c = p.connect()
        assertTrue(p.confirmed(c))
        p.use { _ ->
            repeat(30) { p.step() }
            val s = p.server.connections().single()
            p.clientSource = InetSocketAddress("10.0.9.7", 40200)
            val id = c.openStream(true)
            repeat(100) {
                c.writeStream(id, ByteArray(40) { 0x45 }, 0, 40, false)
                p.step()
            }
            assertNull(s.pathBudget, "no budget was ever needed")
            assertEquals(0L, s.newPathsRefused)
            assertTrue(s.paths.all.none { it.isRemote(p.clientSource) }, "no path at the other address")
            assertTrue(s.paths.active.isRemote(p.clientAddr))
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
     * One client move from socket 20 + [k] at 10.0.1.[k], probed first (`QuicConnection.migrate`): true when its path validated (the
     * connection then moved there, the server followed, and the server's probe of the address left is over, answered by that address,
     * which stays open until then), false when the validation timed out. [challenges] gets the client's PATH_CHALLENGEs on the path.
     */
    private fun clientMove(
        p: EndpointPair,
        c: ConnectionCore,
        s: ConnectionCore,
        k: Int,
        challenges: MutableList<Int> = ArrayList(),
    ): Boolean {
        val socket = io.kuicksilver.quic.PathId(20 + k)
        val source = InetSocketAddress("10.0.1.$k", 1000 + k)
        p.clientSocketSources[socket] = source
        p.clientListens += source
        val left = c.path.id
        val sentBefore = c.pathChallengesSentForTest
        val id = c.addPath(p.serverAddr, p.now, socket)
        c.probePath(id, p.now)

        fun outcome() =
            p.events[c]!!.lastOrNull {
                (it is io.kuicksilver.quic.ConnectionEvent.PathValidated && it.path == id) ||
                    (it is io.kuicksilver.quic.ConnectionEvent.PathFailed && it.path == id)
            }
        assertTrue(p.runUntil(kotlin.time.Duration.parse("10s")) { outcome() != null }, "move $k ended")
        challenges += c.pathChallengesSentForTest - sentBefore
        val failed = outcome() as? io.kuicksilver.quic.ConnectionEvent.PathFailed
        if (failed != null) {
            assertEquals(io.kuicksilver.quic.PathFailureReason.ValidationTimeout, failed.reason, "move $k")
            c.closePath(id)
            return false
        }
        c.switchPath(id, p.now)
        send(c)
        assertTrue(p.runUntil(kotlin.time.Duration.parse("5s")) { s.paths.active.isRemote(source) }, "the server followed move $k")
        // the server probes the address left (RFC 9000 section 9.3.3); it still answers, so the probe ends at once
        assertTrue(p.runUntil(kotlin.time.Duration.parse("10s")) { s.paths.all.none { it.state == PathState.Validating } })
        c.closePath(left)
        return true
    }

    /**
     * RFC 9000 section 8.2.2: "On receiving a PATH_CHALLENGE frame, an endpoint MUST respond"; section 9.5: "MUST NOT reuse a connection
     * ID when sending to more than one destination address"; section 9.3: "If the recipient has no unused connection IDs from the peer,
     * it will not be able to send anything on the new path until the peer provides one". Client moves back to back, each address left
     * answering the server's probe of it, so the server keeps four validated paths, each with a peer ID of its own, and has none unused
     * when the next move's PATH_CHALLENGE arrives (the path that gives way for it retires its ID, and the client sends a new one a round
     * trip later). The PATH_RESPONSE waits for that ID and goes out with it: every move validates on its first PATH_CHALLENGE. Until
     * 0.3.0 the response was dropped, and the move validated only if the client challenged again before its validation timeout: on CI
     * runners MigrationApiTest's move, whose earlier challenges the budget of new paths had refused, timed out.
     */
    @Test fun aChallengeWithNoUnusedPeerIdIsAnsweredOnceThePeerGivesOne() {
        val p = EndpointPair(serverQuic = io.kuicksilver.quic.quicConfig { limits = io.kuicksilver.quic.QuicLimits(newPathBurst = 16) })
        val c = p.connect()
        assertTrue(p.confirmed(c))
        repeat(30) { p.step() }
        p.use { _ ->
            val s = p.server.connections().single()
            val noSpareAtAdmission = ArrayList<Boolean>()
            s.pathAdmittedForTest = { noSpareAtAdmission += !s.cids.hasSparePeer() }
            val challenges = ArrayList<Int>()
            for (k in 1..6) assertTrue(clientMove(p, c, s, k, challenges), "move $k")
            assertTrue(true in noSpareAtAdmission, "a challenge came with no unused peer ID on the server: $noSpareAtAdmission")
            assertEquals(List(6) { 1 }, challenges, "every move validated on its first PATH_CHALLENGE")
            assertEquals(0L, s.newPathsRefused)
            assertTrue(s.paths.all.size <= 4)
            assertNull(p.closed(s))
            assertNull(p.closed(c))
        }
    }

    /**
     * The same, the client's NEW_CONNECTION_ID held back for a second: the owed PATH_RESPONSEs wait the whole time (every poll ends,
     * nothing goes out with an ID used elsewhere, nothing closes), and go out once the ID arrives, in time for the client's validation.
     * Then the path that waited goes away (closed by the client, the server's slot taken by later moves): nothing is left owed.
     */
    @Test fun negative_responsesWaitingForAPeerIdLeaveWhenItComesAndGoWithTheirPath() {
        val p = EndpointPair(serverQuic = io.kuicksilver.quic.quicConfig { limits = io.kuicksilver.quic.QuicLimits(newPathBurst = 16) })
        val c = p.connect()
        assertTrue(p.confirmed(c))
        repeat(30) { p.step() }
        p.use { _ ->
            val s = p.server.connections().single()
            for (k in 1..4) assertTrue(clientMove(p, c, s, k), "move $k")
            c.cids.holdNewCidsForTest = true
            val socket = io.kuicksilver.quic.PathId(30)
            val source = InetSocketAddress("10.0.2.1", 2001)
            p.clientSocketSources[socket] = source
            p.clientListens += source
            val id = c.addPath(p.serverAddr, p.now, socket)
            c.probePath(id, p.now)
            val sentBefore = s.pathResponsesSentForTest
            assertTrue(p.runUntil(kotlin.time.Duration.parse("1s")) { false } == false)
            assertTrue(s.paths.byRemote(s.paths.active.socket, source) != null, "the server made the path")
            assertFalse(s.cids.hasSparePeer(), "and has no unused ID of the client's for it")
            assertTrue(s.paths.responses > 0, "the responses owed there wait")
            assertEquals(sentBefore, s.pathResponsesSentForTest, "none went out")
            assertEquals(PathState.Validating, c.paths.byId(id)!!.state)
            c.cids.holdNewCidsForTest = false
            assertTrue(
                p.runUntil(kotlin.time.Duration.parse("2s")) {
                    p.events[c]!!.any { it is io.kuicksilver.quic.ConnectionEvent.PathValidated && it.path == id }
                },
                "validated once the ID came",
            )
            assertTrue(s.pathResponsesSentForTest > sentBefore)
            assertNull(p.closed(s))
            assertNull(p.closed(c))
            c.closePath(id)
            for (k in 5..9) assertTrue(clientMove(p, c, s, k), "move $k")
            assertNull(s.paths.byRemote(s.paths.active.socket, source), "the waiting path is gone")
            repeat(50) { p.step() }
            assertEquals(0, s.paths.responses, "nothing owed")
            assertNull(p.closed(s))
        }
    }

    /**
     * What waiting costs the peer: a validation whose every PATH_CHALLENGE finds no unused peer ID on the server (the client's
     * NEW_CONNECTION_ID held back for its whole validation period). The challenges wait together; past [Paths.FREE_RESPONSES] waiting
     * each further one costs a glitch token: the client's whole series (eight challenges in its validation period, the backoff of
     * `PathTest.pathChallengeRepeatsBackOff`) costs five of the bucket's 1000 tokens, which refill at 33 per second, and nothing
     * closes. The validation times out on the client; once the ID arrives the waiting responses leave, and later answers are ignored.
     */
    @Test fun negative_aValidationWaitingForAPeerIdCostsFiveGlitchTokens() {
        val p = EndpointPair(serverQuic = io.kuicksilver.quic.quicConfig { limits = io.kuicksilver.quic.QuicLimits(newPathBurst = 16) })
        val c = p.connect()
        assertTrue(p.confirmed(c))
        repeat(30) { p.step() }
        p.use { _ ->
            val s = p.server.connections().single()
            for (k in 1..4) assertTrue(clientMove(p, c, s, k), "move $k")
            c.cids.holdNewCidsForTest = true
            val socket = io.kuicksilver.quic.PathId(30)
            val source = InetSocketAddress("10.0.2.1", 2001)
            p.clientSocketSources[socket] = source
            p.clientListens += source
            val glitches = s.stats.glitchTokensSpent
            val challenges = c.pathChallengesSentForTest
            val id = c.addPath(p.serverAddr, p.now, socket)
            c.probePath(id, p.now)
            assertTrue(
                p.runUntil(kotlin.time.Duration.parse("10s")) {
                    p.events[c]!!.any { it is io.kuicksilver.quic.ConnectionEvent.PathFailed && it.path == id }
                },
                "the validation timed out",
            )
            val sent = c.pathChallengesSentForTest - challenges
            val spent = s.stats.glitchTokensSpent - glitches
            assertEquals(8, sent, "the client's challenges")
            assertEquals((sent - Paths.FREE_RESPONSES).toLong(), spent, "one token for each beyond the free ones")
            assertNull(p.closed(s))
            assertNull(p.closed(c))
            c.cids.holdNewCidsForTest = false
            repeat(50) { p.step() }
            assertEquals(0, s.paths.responses, "the waiting responses left once the ID came")
            assertNull(p.closed(s))
            assertNull(p.closed(c))
        }
    }

    /**
     * The order of MigrationApiTest's six moves on loaded CI runners, with the default budget: about 50 ms of virtual time per move,
     * far above the budget (three paths at once while the old path carries traffic, a fourth after a quiet PTO, one per second
     * after; RFC 9000 section 9.5: "addresses SHOULD only be changed infrequently"). The moves beyond it are refused whole while
     * the budget is spent (section 9.3: "If the recipient permits the migration"; section 21.9): their challenges are not
     * processed, and the move waits for the refill. Nothing closes, and with the owed PATH_RESPONSE no longer dropped, each move
     * that gets a token validates.
     */
    @Test fun backToBackMovesBeyondTheBudgetWaitForTheRefill() {
        val (p, c) = connected()
        p.use { _ ->
            val s = p.server.connections().single()
            val start = p.now
            val outcomes = (1..6).map { clientMove(p, c, s, it) }
            assertTrue(p.now - start < kotlin.time.Duration.parse("10s"), "back to back: ${p.now - start}")
            assertEquals(List(6) { true }, outcomes)
            assertTrue(s.newPathsRefused > 0, "the budget refused some of the challenges")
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
