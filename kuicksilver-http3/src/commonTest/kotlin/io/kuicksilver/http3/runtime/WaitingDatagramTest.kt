// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.http3.runtime

import io.ktor.utils.io.writeFully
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
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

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

    @Test fun aWaitingSenderEndsWithOurFin() =
        httpEnds(atOnce = false) { p, s ->
            p.quic.net.drop = null // the FIN needs the window
            s.output.flushAndClose()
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
}
