// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.http3.runtime

import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3Stream
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.UdpProxyTemplate
import io.kuicksilver.http3.WebTransportException
import io.kuicksilver.http3.acceptWebTransport
import io.kuicksilver.http3.connectUdp
import io.kuicksilver.http3.connectudp.udpDatagram
import io.kuicksilver.http3.frame.SettingsId
import io.kuicksilver.http3.frame.VarInt
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.useScoped
import io.kuicksilver.http3.webTransport
import io.kuicksilver.http3.webtransport.sessions
import io.kuicksilver.http3.webtransport.wtConnect
import io.kuicksilver.http3.webtransport.wtOn
import io.kuicksilver.http3.webtransport.wtReq
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** What an application gets of the HTTP datagrams it is slow to take, and what the connection holds of them meanwhile. */
class ReceivedDatagramTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** One exchange: [send] at one end, [take] at the other, whose connection is [receiver]. */
    private class Way(
        val receiver: Http3Connection,
        val send: suspend (ByteArray) -> Unit,
        val take: suspend () -> ByteArray,
    )

    private enum class Kind { Stream, Capsules, Session, Tunnel }

    private fun quic(receiveQueue: Int?): QuicConfig =
        quicConfig {
            expert { resetStreamAt = true }
            if (receiveQueue != null) datagrams { this.receiveQueue = receiveQueue }
        }

    /** An exchange of [kind] on [p], the client receiving. */
    private suspend fun CoroutineScope.way(
        p: H3Pair,
        kind: Kind,
    ): Way {
        val accepting =
            async {
                p.server.acceptRequest().let {
                    if (kind ==
                        Kind.Session
                    ) {
                        null to it.acceptWebTransport()
                    } else {
                        it.acceptConnect() to null
                    }
                }
            }
        return when (kind) {
            Kind.Stream -> {
                val s = p.client.connect(wtReq(), "echo")
                Way(p.client, accepting.await().first!!::sendDatagram) { s.datagrams.first() }
            }

            Kind.Capsules -> {
                val c = p.client.connect(wtReq(), "echo").useCapsuleProtocol()
                val far = accepting.await().first!!.useCapsuleProtocol()
                Way(p.client, far::sendDatagram) { c.datagrams.first() }
            }

            Kind.Session -> {
                val s = p.client.webTransport(wtReq())
                Way(p.client, accepting.await().second!!::sendDatagram, s::receiveDatagram)
            }

            Kind.Tunnel -> {
                val t =
                    p.client.connectUdp(
                        UdpProxyTemplate.parse("https://server.test/udp/{target_host}/{target_port}/"),
                        "192.0.2.50",
                        5000,
                    )
                val far = accepting.await().first!!
                Way(p.client, { far.sendDatagram(udpDatagram(it)) }) { t.payloads.first() }
            }
        }
    }

    private suspend fun Http3Connection.awaitDatagrams(n: Int) =
        awaitCondition("$n HTTP datagrams") { withContext(session.dispatcher) { session.datagrams.receivedCount } >= n }

    /** The runner's 200 requests in one burst, before the application reads: `datagrams { receiveQueue }` is what holds them. */
    @Test fun aBurstWaitsWholeForALateReader() =
        virtualTest {
            for (kind in Kind.entries) {
                H3Pair.open(wtOn, wtOn, serverQuic = quic(256), clientQuic = quic(256)).useScoped { p ->
                    val w = way(p, kind)
                    repeat(200) { w.send("d$it".encodeToByteArray()) }
                    w.receiver.awaitDatagrams(200)
                    assertEquals(0, w.receiver.quic.stats.datagramsDropped, "$kind")
                    assertEquals(List(200) { "d$it" }, List(200) { w.take().decodeToString() }, "$kind")
                }
            }
        }

    /** What a late reader finds are the newest, as many as the queue takes, and every other one is counted, once. */
    @Test fun theOldestGoAndEachIsCounted() =
        virtualTest {
            for (kind in Kind.entries) {
                H3Pair.open(wtOn, wtOn, serverQuic = quic(null), clientQuic = quic(null)).useScoped { p ->
                    val w = way(p, kind)
                    repeat(200) { w.send("d$it".encodeToByteArray()) }
                    w.receiver.awaitDatagrams(200)
                    pass(PROMPT)
                    assertEquals(200L - 128, w.receiver.quic.stats.datagramsDropped, "$kind")
                    assertEquals(List(128) { "d${72 + it}" }, List(128) { w.take().decodeToString() }, "$kind")
                }
            }
        }

    /** With HTTP/3 datagrams off they come as DATAGRAM capsules: the same queue, the same count. */
    @Test fun capsulesAreCutAndCountedAlike() =
        virtualTest {
            val off =
                http3Settings {
                    enableConnectProtocol = true
                    h3Datagram = false
                }
            H3Pair.open(off, off, serverQuic = quic(16), clientQuic = quic(16)).useScoped { p ->
                val w = way(p, Kind.Capsules)
                repeat(50) { w.send("d$it".encodeToByteArray()) }
                pass(PROMPT)
                assertEquals(34, w.receiver.quic.stats.datagramsDropped)
                assertEquals(List(16) { "d${34 + it}" }, List(16) { w.take().decodeToString() })
            }
        }

    /** [n] exchanges on [p] with their server's ends, which receive. */
    private suspend fun CoroutineScope.exchanges(
        p: H3Pair,
        n: Int,
    ): List<Pair<Http3Stream, Http3Stream>> =
        List(n) {
            val accepting = async { p.server.acceptRequest().acceptConnect() }
            p.client.connect(wtReq(), "echo") to accepting.await()
        }

    /** What the connection's total counts: datagrams besides the newest of each stream. */
    private fun spare(c: Http3Connection) = c.session.datagrams.spareForTest.first

    /**
     * A client that opens many streams and sends to each, while the server's application reads none: the connection holds four
     * times the queue besides the newest datagram of each stream.
     */
    @Test fun negative_manyStreamsDoNotMultiplyWhatIsHeld() =
        virtualTest {
            H3Pair.open(wtOn, wtOn, serverQuic = quic(8), clientQuic = quic(8)).useScoped { p ->
                val all = exchanges(p, 40)
                var sent = 0
                for ((i, e) in all.withIndex()) {
                    repeat(8) { e.first.sendDatagram("$i.$it".encodeToByteArray()) }
                    sent += 8
                    p.server.awaitDatagrams(sent)
                    assertTrue(spare(p.server) <= 32, "${spare(p.server)} for ${i + 1} streams")
                }
                assertEquals(32, spare(p.server))
                assertEquals(320L - 40 - 32, p.server.quic.stats.datagramsDropped)
                var read = 0
                for ((i, e) in all.withIndex()) {
                    do {
                        read++
                    } while (e.second.datagrams
                            .first()
                            .decodeToString() != "$i.7"
                    )
                }
                assertEquals(40 + 32, read)
                assertEquals(0L to 0L, p.server.session.datagrams.spareForTest)
            }
        }

    /** What goes above the total is of the streams that hold most: the few datagrams of another stream stay. */
    @Test fun aFloodOnSomeStreamsTakesNothingFromAnother() =
        virtualTest {
            H3Pair.open(wtOn, wtOn, serverQuic = quic(8), clientQuic = quic(8)).useScoped { p ->
                val all = exchanges(p, 8)
                val quiet = all.first()
                repeat(3) { quiet.first.sendDatagram("q$it".encodeToByteArray()) }
                for ((n, e) in all.drop(1).withIndex()) {
                    p.server.awaitDatagrams(3 + n * 8) // the connection's own queue is of eight too
                    repeat(8) { e.first.sendDatagram(ByteArray(100)) }
                }
                p.server.awaitDatagrams(3 + 7 * 8)
                assertEquals(32, spare(p.server))
                assertEquals(3 + 7 * 8 - 8 - 32L, p.server.quic.stats.datagramsDropped)
                assertEquals(
                    listOf("q0", "q1", "q2"),
                    quiet.second.datagrams
                        .take(3)
                        .toList()
                        .map { it.decodeToString() },
                )
            }
        }

    /**
     * A FIN right behind its datagrams takes a stream out of nothing: while the exchange goes on they count for the connection, and
     * once it is over they are the reader's alone. They are read whenever it comes.
     */
    @Test fun negative_streamsThePeerFinishedStillCount() =
        virtualTest {
            H3Pair.open(wtOn, wtOn, serverQuic = quic(8), clientQuic = quic(8)).useScoped { p ->
                val all = exchanges(p, 10)
                for ((n, e) in all.withIndex()) {
                    repeat(8) { e.first.sendDatagram("$it".encodeToByteArray()) }
                    p.server.awaitDatagrams((n + 1) * 8)
                    e.first.output.flushAndClose()
                    e.second.input.readAllBytes()
                    awaitCondition("stream $n received") {
                        withContext(p.server.session.dispatcher) {
                            p.server.session.datagrams.registeredCount
                        } == 9 - n
                    }
                }
                assertEquals(32, spare(p.server))
                assertEquals(80L - 10 - 32, p.server.quic.stats.datagramsDropped)
                for (e in all) e.second.output.flushAndClose()
                awaitCondition("the exchanges are over") { spare(p.server) == 0L }
                assertEquals(
                    10 + 32,
                    all.sumOf { e ->
                        e.second.datagrams
                            .toList()
                            .size
                    },
                )
            }
        }

    /** What a session got before its close is read after it, then its end, at once: a peer that no longer answers delays neither. */
    @Test fun aClosedSessionGivesWhatItHas() =
        virtualTest {
            H3Pair.open(wtOn, wtOn, serverQuic = quic(256), clientQuic = quic(256)).useScoped { p ->
                val (client, server) = sessions(p)
                repeat(100) { server.sendDatagram("d$it".encodeToByteArray()) }
                p.client.awaitDatagrams(100)
                p.quic.net.drop = { from, _, _ -> from == p.quic.server.localAddress }
                val closing = launch(start = CoroutineStart.UNDISPATCHED) { client.close(0, "") }
                client.closed.await()
                val from = elapsed
                assertEquals(List(100) { "d$it" }, List(100) { client.receiveDatagram().decodeToString() })
                assertFailsWith<WebTransportException.SessionClosed> { client.receiveDatagram() }
                assertEquals(from, elapsed)
                assertEquals(0, p.client.quic.stats.datagramsDropped)
                p.quic.net.drop = null
                closing.join()
            }
        }

    /**
     * Datagrams ahead of their session's CONNECT: 16 wait, whatever the queue is, and each that does not, or waited in vain, is
     * counted; so is one behind the stream's end.
     */
    @Test fun negative_datagramsWithoutTheirStreamAreCounted() =
        virtualTest {
            QuicPair.open(quic(4)).useScoped { q ->
                val (c, s) = q.connect(quic(null))
                val server = Http3Connection.server(s, wtOn)
                val raw = RawPeer(c)
                raw.openControl(listOf(SettingsId.H3_DATAGRAM to 1L))
                server.peerSettings.first { it != null }

                suspend fun send(text: String) = c.sendDatagram(VarInt.encode(0) + text.encodeToByteArray())
                repeat(20) {
                    send("a$it")
                    server.awaitDatagrams(it + 1)
                }
                assertEquals(4, s.stats.datagramsDropped)
                pass(DatagramDemux.MAX_HOLD) // none of the 16 found its stream
                repeat(6) {
                    send("b$it")
                    server.awaitDatagrams(21 + it)
                }
                assertEquals(20, s.stats.datagramsDropped)

                val st = c.openBidi()
                st.output.writeFully(raw.wtConnect(st, "echo"))
                st.output.flush()
                val stream = server.acceptRequest().acceptConnect()
                assertEquals(22, s.stats.datagramsDropped) // the queue takes four
                assertEquals(
                    List(4) { "b${2 + it}" },
                    stream.datagrams
                        .take(4)
                        .toList()
                        .map { it.decodeToString() },
                )
                st.output.flushAndClose()
                assertEquals(0, stream.datagrams.toList().size)
                send("late")
                server.awaitDatagrams(27)
                assertEquals(23, s.stats.datagramsDropped)
            }
        }
}
