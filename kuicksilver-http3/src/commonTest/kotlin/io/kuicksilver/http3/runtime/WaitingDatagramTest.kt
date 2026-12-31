// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.discard
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Capsule
import io.kuicksilver.http3.H3Fixtures
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Stream
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.WebTransportException
import io.kuicksilver.http3.WebTransportSession
import io.kuicksilver.http3.acceptWebTransport
import io.kuicksilver.http3.frame.SettingsId
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.useScoped
import io.kuicksilver.http3.webTransport
import io.kuicksilver.http3.webtransport.WtTokens
import io.kuicksilver.http3.webtransport.readHeaders
import io.kuicksilver.http3.webtransport.sessions
import io.kuicksilver.http3.webtransport.wtConnect
import io.kuicksilver.http3.webtransport.wtOn
import io.kuicksilver.http3.webtransport.wtReq
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.DatagramSendResult
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.queuedDatagrams
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** sendDatagram of an HTTP/3 stream and of a WebTransport session waits for room and loses nothing on this side. */
class WaitingDatagramTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** The server's end of the stream in [httpEnds]. */
    private var accepted: Http3Stream? = null

    /** Our end of an extended CONNECT whose peer is a raw QUIC connection, [peer]. */
    private class End(
        val connection: Http3Connection,
        val peer: QuicConnection,
        val trySend: (ByteArray) -> DatagramSendResult,
        val send: suspend (ByteArray) -> Unit,
    )

    /** [test] with our end as client and as server, of an HTTP/3 stream and of a WebTransport session. */
    private suspend fun everyEnd(test: suspend CoroutineScope.(String, End) -> Unit) {
        for (webTransport in listOf(false, true)) {
            for (client in listOf(false, true)) {
                QuicPair.open(H3Fixtures.quic).useScoped { q ->
                    val (c, s) = q.connect(H3Fixtures.quic)
                    val end = if (client) clientEnd(c, s, webTransport) else serverEnd(c, s, webTransport)
                    test("webTransport=$webTransport, client=$client", end)
                }
            }
        }
    }

    private val peerSettings =
        listOf(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L, SettingsId.H3_DATAGRAM to 1L, SettingsId.WT_ENABLED_DRAFT17 to 1L)

    private fun end(
        connection: Http3Connection,
        peer: QuicConnection,
        over: Any,
    ) = when (over) {
        is WebTransportSession -> End(connection, peer, over::trySendDatagram, over::sendDatagram)
        else -> (over as Http3Stream).let { End(connection, peer, it::trySendDatagram, it::sendDatagram) }
    }

    private suspend fun CoroutineScope.clientEnd(
        c: QuicConnection,
        s: QuicConnection,
        webTransport: Boolean,
    ): End {
        val raw = RawPeer(s)
        raw.openControl(peerSettings)
        val h3 = Http3Connection.client(c, wtOn)
        val opening = async { if (webTransport) h3.webTransport(wtReq()) else h3.connect(wtReq(), "echo") }
        val st = s.acceptBidi()
        readHeaders(st)
        st.output.writeFully(raw.headers(st.id, listOf(":status" to "200")))
        st.output.flush()
        return end(h3, s, opening.await())
    }

    private suspend fun CoroutineScope.serverEnd(
        c: QuicConnection,
        s: QuicConnection,
        webTransport: Boolean,
    ): End {
        val h3 = Http3Connection.server(s, wtOn)
        val raw = RawPeer(c)
        raw.openControl(peerSettings)
        val accepted = async { h3.acceptRequest().let { if (webTransport) it.acceptWebTransport() else it.acceptConnect() } }
        val st = c.openBidi()
        st.output.writeFully(raw.wtConnect(st, if (webTransport) WtTokens.H3 else "echo"))
        st.output.flush()
        readHeaders(st)
        return end(h3, c, accepted.await())
    }

    /** The DATAGRAM frames [peer] received: those its application takes and those its own receive queue let go. */
    private suspend fun CoroutineScope.arrivals(
        peer: QuicConnection,
        expected: Int,
    ) {
        var taken = 0
        val taking = launch(start = CoroutineStart.UNDISPATCHED) { peer.datagrams.collect { taken++ } }
        awaitCondition("$expected datagrams at the peer") { taken + peer.stats.datagramsDropped >= expected }
        assertEquals(expected.toLong(), taken + peer.stats.datagramsDropped)
        taking.cancel()
    }

    /** The caller shares the loop's thread, which takes nothing until the caller waits: the queue is full after 32 of the 200. */
    @Test fun aBurstOfSendDatagramArrivesWhole() =
        virtualTest {
            everyEnd { what, end ->
                repeat(200) { end.send(ByteArray(1000)) }
                arrivals(end.peer, 200)
                assertEquals(0, end.connection.quic.stats.datagramsDroppedSend, what)
            }
        }

    /** 200 callers at once on several threads. */
    @Test fun concurrentSendDatagramsArriveWhole() =
        h3Test {
            everyEnd { what, end ->
                List(200) { async(Dispatchers.Default) { end.send(ByteArray(1000)) } }.awaitAll()
                arrivals(end.peer, 200)
                assertEquals(0, end.connection.quic.stats.datagramsDroppedSend, what)
            }
        }

    /** trySendDatagram never waits: the same burst is answered Sent, its oldest are dropped, and each of those is counted. */
    @Test fun aBurstOfTrySendDatagramDropsAndCounts() =
        virtualTest {
            everyEnd { what, end ->
                repeat(200) { assertEquals(DatagramSendResult.Sent, end.trySend(ByteArray(1000)), what) }
                arrivals(end.peer, 32)
                assertEquals(200L - 32, end.connection.quic.stats.datagramsDroppedSend, what)
            }
        }

    /**
     * The client of [p] with its window shut: the server's packets are lost, so nothing is acknowledged, and a sender that
     * goes on waits for room.
     */
    private suspend fun CoroutineScope.stuck(
        p: H3Pair,
        send: suspend (ByteArray) -> Unit,
    ): Deferred<Throwable?> {
        p.quic.net.drop = { from, _, _ -> from == p.quic.server.localAddress }
        var accepted = 0
        val sender =
            async {
                runCatching {
                    while (accepted < 1000) { // far more than the window and the queue take
                        send(ByteArray(1000))
                        accepted++
                    }
                }.exceptionOrNull()
            }
        awaitCondition("the window is full") {
            p.client.quic.stats
                .let { it.cwnd - it.bytesInFlight < 1200 } && accepted > 32
        }
        assertFalse(sender.isCompleted)
        return sender
    }

    /**
     * [end] ends the wait. [atOnce]: no virtual time passes meanwhile, as a wake-up that got lost would be made up for by
     * the next PTO probe, which takes a datagram out of the queue some milliseconds later.
     */
    private fun httpEnds(
        atOnce: Boolean = true,
        end: suspend (H3Pair, Http3Stream) -> Unit,
    ) = virtualTest {
        H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
            p.client.peerSettings
                .filterNotNull()
                .first()
            val accepting = async { p.server.acceptRequest().acceptConnect() }
            val s = p.client.connect(wtReq(), "echo")
            accepted = accepting.await()
            val sender = stuck(p, s::sendDatagram)
            val from = elapsed
            end(p, s)
            val e = sender.await()
            if (atOnce) assertEquals(from, elapsed)
            if (p.client.closed.isCompleted) assertIs<QuicException.ConnectionLost>(e) else assertIs<IllegalStateException>(e)
            p.quic.net.drop = null
        }
    }

    @Test fun aWaitingSenderEndsWithOurReset() = httpEnds { _, s -> s.reset(Http3ErrorCode.REQUEST_CANCELLED) }

    /** The peer stops our direction only (STOP_SENDING): its own stays open, and so does the stream. */
    @Test fun aWaitingSenderEndsWithThePeersStop() =
        httpEnds(atOnce = false) { p, _ ->
            p.quic.net.drop = null
            accepted!!.stopSending(Http3ErrorCode.REQUEST_CANCELLED)
        }

    @Test fun aWaitingSenderEndsWithOurFin() = httpEnds { _, s -> s.output.flushAndClose() }

    /**
     * It ends at the close itself, not when a datagram ahead of it leaves, which takes a PTO or more at a silent peer, nor
     * when the output closes, which is behind the capsules: more of them wait here than the stream's buffers take.
     */
    @Test fun aWaitingSenderEndsWithTheCapsuleStreamsClose() =
        virtualTest {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val accepting = async { p.server.acceptRequest().acceptConnect() }
                val s = p.client.connect(wtReq(), "echo")
                val capsules = s.useCapsuleProtocol()
                accepting.await()
                val sender = stuck(p, capsules::sendDatagram)
                // until one waits: the stream's buffers and the queue before them are full
                do {
                    val sent = withTimeoutOrNull(1.milliseconds) { capsules.send(Capsule(0x1234, ByteArray(60_000))) }
                } while (sent != null)
                assertFalse(sender.isCompleted)
                val from = elapsed
                val closing = launch(start = CoroutineStart.UNDISPATCHED) { runCatching { capsules.close() } }
                assertIs<IllegalStateException>(sender.await())
                assertEquals(from, elapsed)
                p.quic.net.drop = null
                s.reset(Http3ErrorCode.REQUEST_CANCELLED)
                closing.join()
            }
        }

    @Test fun aWaitingSenderEndsWithTheConnection() =
        httpEnds { p, _ ->
            p.client.quic.close()
            p.client.closed.await()
        }

    private fun sessionEnds(
        atOnce: Boolean = true,
        end: suspend CoroutineScope.(H3Pair, WebTransportSession, WebTransportSession) -> Unit,
    ) = virtualTest {
        H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
            val (client, server) = sessions(p)
            val sender = stuck(p, client::sendDatagram)
            val from = elapsed
            end(p, client, server)
            assertIs<WebTransportException.SessionClosed>(sender.await())
            if (atOnce) assertEquals(from, elapsed)
            p.quic.net.drop = null
        }
    }

    @Test fun aWaitingSenderEndsWithOurClose() = sessionEnds { _, client, _ -> launch { client.close(0, "") } }

    @Test fun aWaitingSenderEndsWithThePeersClose() =
        sessionEnds(atOnce = false) { p, _, server ->
            p.quic.net.drop = null
            launch { server.close(7, "enough") }
        }

    /** One session that cannot send holds up neither another session's datagrams nor a stream's. */
    @Test fun negative_aSessionsWaitIsItsOwn() =
        virtualTest {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val (a, _) = sessions(p)
                val b = async { p.server.acceptRequest().acceptConnect() }
                val stream = p.client.connect(wtReq(), "echo")
                b.await()
                // the loop runs on this thread, so it takes nothing meanwhile
                val blocked = async(start = CoroutineStart.UNDISPATCHED) { repeat(33) { a.sendDatagram(ByteArray(1000)) } }
                assertFalse(blocked.isCompleted, "its 33rd waits")
                val other = async(start = CoroutineStart.UNDISPATCHED) { repeat(32) { stream.sendDatagram(ByteArray(1000)) } }
                assertTrue(other.isCompleted, "the other stream has room of its own")
                blocked.await()
            }
        }

    private val Http3Connection.queued: Int get() = quic.queuedDatagrams

    /** [send]s datagrams on [connection] whose window is shut, so some wait; returns how many. */
    private suspend fun CoroutineScope.congested(
        p: H3Pair,
        connection: Http3Connection,
        send: suspend (ByteArray) -> Unit,
    ): Int {
        // the peer's packets are lost, so nothing is acknowledged
        p.quic.net.drop = { from, _, _ -> (from == p.quic.server.localAddress) == (connection === p.client) }
        val sending = launch { runCatching { repeat(1000) { send(ByteArray(1000)) } } }
        awaitCondition("the window full and datagrams waiting", 5.seconds) {
            connection.quic.stats
                .let { it.cwnd - it.bytesInFlight < 1200 } && connection.queued >= 16
        }
        sending.cancelAndJoin()
        return connection.queued
    }

    /**
     * RFC 9297 section 2.1, "HTTP Datagrams MUST NOT be sent unless the corresponding stream's send side is open": our reset
     * drops the datagrams that wait, those of sendDatagram and of trySendDatagram, and counts them.
     */
    @Test fun negative_ourResetTakesTheQueuedDatagramsWithIt() {
        for (waits in listOf(true, false)) {
            for (client in listOf(true, false)) {
                virtualTest {
                    H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                        val accepting = async { p.server.acceptRequest().acceptConnect() }
                        val ours = p.client.connect(wtReq(), "echo")
                        val s = if (client) ours else accepting.await()
                        accepting.await()
                        val h3 = if (client) p.client else p.server
                        val queued =
                            congested(p, h3) { d -> if (waits) s.sendDatagram(d) else s.trySendDatagram(d) }
                        val before = h3.quic.stats.datagramsDroppedSend
                        val from = elapsed
                        s.reset(Http3ErrorCode.REQUEST_CANCELLED)
                        awaitCondition("the reset ran") { h3.queued == 0 }
                        assertTrue(elapsed - from <= 2.milliseconds, "waits=$waits, client=$client: they left one by one, after the reset")
                        assertEquals(before + queued, h3.quic.stats.datagramsDroppedSend)
                        p.quic.net.drop = null
                    }
                }
            }
        }
    }

    /** A session's close is a FIN at once, for no datagram of its own to follow: those that wait are dropped, not waited for. */
    @Test fun negative_aSessionsCloseWaitsForNoDatagram() =
        virtualTest {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val (session, _) = sessions(p)
                val queued = congested(p, p.client, session::sendDatagram)
                val from = elapsed
                launch { session.close(0, "") }
                awaitCondition("the close ran") { p.client.queued == 0 }
                assertTrue(elapsed - from <= 2.milliseconds, "they left one by one")
                assertEquals(queued.toLong(), p.client.quic.stats.datagramsDroppedSend)
                p.quic.net.drop = null
            }
        }

    /** The FIN goes behind the datagrams accepted before it, also when the congestion window takes few at a time. */
    @Test fun datagramsQueuedBeforeTheFinLeaveAheadOfIt() =
        virtualTest {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val accepting = async { p.server.acceptRequest().acceptConnect() }
                val s = p.client.connect(wtReq(), "echo")
                val peer = accepting.await()
                val got = async { peer.datagrams.toList().size }
                repeat(32) { s.sendDatagram(ByteArray(1000)) }
                s.output.flushAndClose()
                assertEquals(32, got.await())
                assertEquals(0, p.client.quic.stats.datagramsDroppedSend)
            }
        }

    /**
     * A peer that opens streams, takes nothing and lets them go, against a server that answers each with a burst and resets
     * it: what the server holds for them stays within the total of the streams that are open.
     */
    @Test fun negative_streamsThatEndLeaveNoDatagramsBehind() =
        virtualTest {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                p.client.peerSettings
                    .filterNotNull()
                    .first()
                p.server.peerSettings
                    .filterNotNull()
                    .first()
                // half of the server's full packets are lost: its window stays small
                var large = 0
                p.quic.net.drop = { from, _, d -> from == p.quic.server.localAddress && d.size > 600 && ++large % 2 == 0 }
                p.quic.net.delay = 20.milliseconds
                var most = 0
                var answered = 0
                val server =
                    launch {
                        while (true) {
                            val r = p.server.acceptRequest()
                            launch {
                                val s = r.acceptConnect()
                                runCatching { repeat(32) { s.sendDatagram(ByteArray(1000)) } }
                                most = maxOf(most, p.server.queued)
                                answered++
                                s.reset(Http3ErrorCode.NO_ERROR)
                            }
                        }
                    }
                val from = elapsed
                List(50) {
                    launch {
                        while (elapsed - from < 2.seconds) {
                            val s = runCatching { withTimeoutOrNull(100.milliseconds) { p.client.connect(wtReq(), "echo") } }.getOrNull()
                            s?.reset(Http3ErrorCode.NO_ERROR)
                        }
                    }
                }.joinAll()
                assertTrue(answered > 100, "$answered streams had their burst")
                assertTrue(most in 33..4 * 32 + 100, "held $most datagrams at once")
                server.cancel()
                p.quic.net.drop = null
            }
        }

    /** The peer's FIN ends what we receive, not what we send: the stream keeps the room it had, and gets no second one. */
    @Test fun negative_thePeersFinGivesNoSecondRoom() =
        virtualTest {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val accepting = async { p.server.acceptRequest().acceptConnect() }
                val ours = p.client.connect(wtReq(), "echo")
                val s = accepting.await()
                val queued = congested(p, p.server, s::sendDatagram)
                p.quic.net.drop = { from, _, d -> from == p.quic.server.localAddress && d.size > 600 }
                ours.output.flushAndClose()
                s.input.discard()
                s.datagrams.collect {} // it ends with the receive side
                val more = async(start = CoroutineStart.UNDISPATCHED) { repeat(queued + 1) { s.sendDatagram(ByteArray(1000)) } }
                assertFalse(more.isCompleted, "its room is still taken")
                assertTrue(p.server.queued <= 32, "${p.server.queued}")
                p.quic.net.drop = null
                more.await()
                awaitCondition("all of them left", 5.seconds) { p.server.queued == 0 }
                assertEquals(0, p.server.quic.stats.datagramsDroppedSend, "the peer's end drops nothing of ours")
            }
        }

    /** Datagrams that cannot leave hold the FIN back for [DATAGRAMS_BEFORE_FIN] and no longer: then they are dropped, and counted. */
    @Test fun negative_theFinWaitsForDatagramsForTwoSecondsOnly() {
        for (viaCapsules in listOf(false, true)) {
            for (client in listOf(true, false)) {
                virtualTest {
                    H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                        val what = "viaCapsules=$viaCapsules, client=$client"
                        val accepting = async { p.server.acceptRequest().acceptConnect() }
                        val ours = p.client.connect(wtReq(), "echo")
                        val theirs = accepting.await()
                        val (s, peer) = if (client) ours to theirs else theirs to ours
                        val h3 = if (client) p.client else p.server
                        val capsules = if (viaCapsules) s.useCapsuleProtocol() else null
                        congested(p, h3) { d -> capsules?.sendDatagram(d) ?: s.sendDatagram(d) }
                        val from = elapsed
                        val closing = launch { capsules?.close() ?: s.output.flushAndClose() }
                        awaitCondition("they are dropped", 5.seconds) { h3.queued == 0 }
                        assertTrue(
                            elapsed - from in DATAGRAMS_BEFORE_FIN..DATAGRAMS_BEFORE_FIN + 10.milliseconds,
                            "$what: ${elapsed - from}",
                        )
                        assertTrue(h3.quic.stats.datagramsDroppedSend > 0, what)
                        p.quic.net.drop = null
                        peer.input.discard() // the FIN came
                        closing.join()
                    }
                }
            }
        }
    }

    /**
     * A tunnel of the least urgency beside an endless upload of the most: its datagrams get no turn (they have no share, as
     * RFC 9218 section 10.1 gives the tunnel's stream), and it ends all the same.
     */
    @Test fun negative_aStarvedTunnelStillEnds() =
        virtualTest {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val tunnel = CompletableDeferred<Http3Stream>()
                val server =
                    launch {
                        while (true) {
                            val r = p.server.acceptRequest()
                            launch { if (r.method == "CONNECT") tunnel.complete(r.acceptConnect()) else runCatching { r.body.discard() } }
                        }
                    }
                val s = p.client.connect(http3Request("CONNECT", "server.test", "/t") { priority = StreamPriority(7) }, "echo")
                val peer = tunnel.await()
                p.quic.net.delay = 10.milliseconds
                var large = 0 // its losses keep the window small
                p.quic.net.drop = { from, _, d -> from != p.quic.server.localAddress && d.size > 600 && ++large % 40 == 0 }
                val content = ByteChannel()
                val writer = launch { runCatching { while (true) content.writeFully(ByteArray(65_536)) } }
                val upload =
                    launch {
                        runCatching {
                            p.client.request(
                                http3Request("POST", "server.test", "/") {
                                    priority = StreamPriority(0)
                                    body = content
                                },
                            )
                        }
                    }
                awaitCondition("the upload fills the window", 5.seconds) {
                    p.client.quic.stats
                        .let { it.lostPackets > 2 && it.cwnd - it.bytesInFlight < 1200 }
                }
                repeat(8) { s.sendDatagram(ByteArray(1000)) }
                val from = elapsed
                s.output.flushAndClose()
                peer.input.discard()
                assertTrue(elapsed - from < 4.seconds, "its FIN took ${elapsed - from}")
                writer.cancelAndJoin()
                upload.cancelAndJoin()
                server.cancelAndJoin()
                p.quic.net.drop = null
            }
        }
}
