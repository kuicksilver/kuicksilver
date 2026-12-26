// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.toByteArray
import io.kuicksilver.quic.EcnState
import io.kuicksilver.quic.api.readExactly
import io.kuicksilver.quic.runtime.ConnectionRuntime
import io.kuicksilver.tls.KslQuicCrypto
import io.kuicksilver.tls.KslUdpSocket
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import org.junit.jupiter.api.Assumptions.assumeTrue
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The accelerated transport (ADR-0006) on real Linux, macOS and Windows loopback (GSO/GRO on Linux; USO/URO and ECN on Windows
 * only where the Windows version grants them, so those assertions follow the granted capabilities there); elsewhere `open`
 * answers null and the tests report skipped (JUnit assumptions).
 */
class KslDatagramIoTest {
    private val lo = InetSocketAddress("127.0.0.1", 0)

    /**
     * [open] on the wildcard address at a port no socket holds on 127.0.0.1, so that what these tests send to 127.0.0.1
     * reaches the wildcard socket: on macOS a wildcard bind shares its port with a socket another process holds on
     * 127.0.0.1 (the kernel even hands a wildcard `port = 0` bind such a port), and datagrams to 127.0.0.1 then go to that
     * socket (tools/check/wildcard-binds.py). The port is taken free on 127.0.0.1 first; a wildcard bind that fails because
     * the port was taken in between is tried again on a new one. What this cannot rule out: another process binding
     * 127.0.0.1 at exactly this port by number afterwards (macOS allows that next to a wildcard socket); an ephemeral
     * (`port = 0`) bind of another process on 127.0.0.1 does not get it.
     */
    private inline fun <T> onUnshadowedWildcard(open: (InetSocketAddress) -> T): T {
        var last: java.io.IOException? = null
        repeat(16) {
            val port = java.net.DatagramSocket(java.net.InetSocketAddress("127.0.0.1", 0)).use { it.localPort }
            try {
                return open(InetSocketAddress("0.0.0.0", port))
            } catch (e: java.io.IOException) {
                last = e
            }
        }
        throw AssertionError("no wildcard port free on 127.0.0.1 after 16 tries", last)
    }

    private val linux = System.getProperty("os.name").lowercase().contains("linux")
    private val windows = System.getProperty("os.name").lowercase().contains("windows")

    /** ECN on [io]: always on Linux and macOS, on Windows only when IP_ECN was granted (10 2004+ / Server 2022). */
    private fun ecnExpected(io: KslDatagramIo): Boolean = !windows || io.capabilities.value.let { it.ecnSend && it.ecnReceive }

    /** Whether this host's accelerated socket marks and reads ECN (a throwaway socket's grant). */
    private fun hostEcn(): Boolean = assertNotNull(KslDatagramIo.open(lo)).let { io -> ecnExpected(io).also { io.close() } }

    /**
     * An ICMP unreachable is taken on its watcher's thread while another receives, so it leaves the receiver's caches alone:
     * however many reports are taken, the peers seen on receive keep their instances, and each report names its own
     * destination.
     */
    @Test fun takingUnreachableReportsLeavesTheReceiversPeersAlone() =
        runBlocking {
            assumeTrue(ready())
            val io = assertNotNull(KslDatagramIo.open(lo))
            val peer = assertNotNull(KslDatagramIo.open(lo))
            PacketBatch(1, 64).use { out ->
                PacketBatch(1, 64).use { batch ->
                    suspend fun received(): InetSocketAddress? {
                        out.count = 0
                        out.setLength(0, 1)
                        out.setAddress(0, io.localAddress)
                        out.setEcn(0, Ecn.NotEct)
                        assertEquals(1, peer.trySend(out))
                        batch.count = 0
                        withTimeout(10.seconds) { io.receive(batch) }
                        return batch.address(0)
                    }
                    try {
                        val first = received()
                        assertEquals(peer.localAddress, first)
                        var n = 0
                        io.unreachableForTest = { dst, quote, info ->
                            KslUdpSocket.encodeAddress(byteArrayOf(192.toByte(), 0, 2, (n % 250).toByte()), 1000 + n).copyInto(dst)
                            quote[0] = n.toByte()
                            info[0] = 1
                            info[1] = KslUdpSocket.UNREACH_PORT
                            n++ < 200
                        }
                        val reports = generateSequence { io.takeUnreachable() }.toList()
                        assertEquals(200, reports.size)
                        for ((i, r) in reports.withIndex()) {
                            assertEquals(InetSocketAddress("192.0.2.${i % 250}", 1000 + i), r.destination)
                            assertContentEquals(byteArrayOf(i.toByte()), r.quote)
                        }
                        assertSame(first, received(), "the receiver's peer was replaced by a report's destination")
                    } finally {
                        io.close()
                        peer.close()
                    }
                }
            }
        }

    private fun ready(): Boolean {
        KslLoader.ensureLoaded()
        return KslUdpSocket.supported
    }

    /** Datagrams from fe80::1 of the loopback (Darwin gives it one) cannot be answered: dropped, and counted once in the stats, after close too. */
    @Test fun datagramsOfLinkLocalPeersAreCounted() {
        assumeTrue(ready())
        val from =
            java.net.NetworkInterface
                .getNetworkInterfaces()
                .asSequence()
                .filter { it.isLoopback }
                .flatMap { it.inetAddresses.asSequence() }
                .firstOrNull { it.isLinkLocalAddress }
        assumeTrue(from != null, "needs a link-local address on the loopback interface (macOS)")
        for (loops in 1..2) {
            val config =
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        this.server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                        this.loops = loops
                        runtime { crypto = KslQuicCrypto }
                    }.build()
            runBlocking {
                val server =
                    onUnshadowedWildcard {
                        runBlocking { QuicEndpoint.bind(InetSocketAddress("::", it.port), config) }
                    }
                try {
                    java.net.DatagramSocket(java.net.InetSocketAddress(from, 0)).use { s ->
                        repeat(3) { s.send(java.net.DatagramPacket(ByteArray(1200), 1200, from, server.localAddress.port)) }
                    }
                    withTimeout(10.seconds) { while (server.stats.datagramsDroppedStateless < 3) yield() }
                } finally {
                    server.close()
                }
                assertEquals(3, server.stats.datagramsDroppedStateless, "loops=$loops")
                assertEquals(0, server.stats.datagramsReceived, "none reached a loop")
            }
        }
    }

    @Test fun negative_icmpPortUnreachableDoesNotKillTheSocket() =
        runBlocking {
            // a datagram to a closed port draws an ICMP port unreachable; on Linux the error queue (IP_RECVERR with DF) sets sk_err, which
            // recvmsg reports once: without the drain in ksl_udp_recv that would end the endpoint's receive loop. It is a timeout, and the
            // next datagram arrives. macOS and Windows deliver no such error to an unconnected socket: the test passes there trivially
            assumeTrue(ready(), "needs the accelerated socket (Linux, macOS, Windows)")
            val closed = assertNotNull(KslDatagramIo.open(lo)).let { it.localAddress.also { _ -> it.close() } }
            val a = assertNotNull(KslDatagramIo.open(lo))
            val b = assertNotNull(KslDatagramIo.open(lo))
            val out = PacketBatch(1)
            val inb = PacketBatch(4)
            try {
                repeat(3) {
                    out.clear()
                    out.buffer(0).copyFrom(ByteArray(100) { 7 }, 0, 0, 100)
                    out.setLength(0, 100)
                    out.setAddress(0, closed)
                    assertEquals(1, a.send(out), "a send to the closed port is not an error")
                    inb.clear()
                    assertEquals(0, a.receiveNow(inb, 100), "the ICMP error is a timeout, not a socket error")
                }
                var ptb = 0
                a.drainPacketTooBig { _, _, _, _ -> ptb++ }
                assertEquals(0, ptb, "port unreachable is no Packet Too Big")
                out.clear()
                out.buffer(0).copyFrom(ByteArray(50) { 9 }, 0, 0, 50)
                out.setLength(0, 50)
                out.setAddress(0, a.localAddress)
                assertEquals(1, b.send(out))
                inb.clear()
                withTimeout(5.seconds) { while (inb.count == 0) a.receive(inb) }
                assertEquals(50, inb.length(0), "the socket still receives")
            } finally {
                out.close()
                inb.close()
                a.close()
                b.close()
            }
        }

    @Test fun loopbackBatchSendReceive() =
        runBlocking {
            assumeTrue(ready(), "needs the accelerated socket (Linux, macOS, Windows)")
            val a = assertNotNull(KslDatagramIo.open(lo))
            val b = assertNotNull(KslDatagramIo.open(lo))
            try {
                val out = PacketBatch(32)
                for (i in 0 until 32) {
                    val n =
                        100 + i * 37
                    out.buffer(i).copyFrom(ByteArray(n) { (it + i).toByte() }, 0, 0, n)
                    out.setLength(i, n)
                    out.setAddress(i, b.localAddress)
                }
                assertEquals(32, a.send(out))
                val inb = PacketBatch(32)
                withTimeout(5.seconds) { while (inb.count < 32) b.receive(inb) }
                for (i in 0 until 32) {
                    val n =
                        100 + i * 37
                    assertEquals(n, inb.length(i))
                    assertContentEquals(ByteArray(n) { (it + i).toByte() }, inb.buffer(i).toByteArray(n))
                    assertEquals(a.localAddress.port, inb.address(i)!!.port)
                }
                out.close()
                inb.close()
            } finally {
                a.close()
                b.close()
            }
        }

    /**
     * A 0.0.0.0 socket that `ksl` opened as AF_INET for want of DF on the dual-stack socket's IPv4 half ([KslUdpSocket.V4_ONLY],
     * RFC 9000 section 14) reports IPv6 as the family without DF, as the JVM's AF_INET channel does (NioDatagramIo): a send to
     * IPv6 is reported as refused for want of DF, the IPv4 slots of the batch arrive. The socket is a real AF_INET one, read as
     * granted [KslUdpSocket.V4_ONLY] (no host here refuses that DF; the C tests force the refusal and check the grant).
     */
    @Test fun anAfInetSocketOpenedForDfReportsIpv6WithoutDf() =
        runBlocking {
            assumeTrue(ready(), "needs the accelerated socket (Linux, macOS, Windows)")
            assertEquals(IpFamily.V6, KslDatagramIo.noDfFamilyOf(KslUdpSocket.DF or KslUdpSocket.V4_ONLY))
            assertEquals(IpFamily.V6, KslDatagramIo.noDfFamilyOf(KslUdpSocket.DF or KslUdpSocket.DF_DO or KslUdpSocket.V4_ONLY))
            assertNull(KslDatagramIo.noDfFamilyOf(KslUdpSocket.DF))
            assertNull(KslDatagramIo.noDfFamilyOf(KslUdpSocket.DF or KslUdpSocket.DF_DO or KslUdpSocket.ECN or KslUdpSocket.PKTINFO))
            assertNull(KslDatagramIo.noDfFamilyOf(0))
            assertEquals(IpFamily.V4, KslDatagramIo.noDfFamilyOf(KslUdpSocket.DF or KslUdpSocket.V6_ONLY))
            assertNull(KslDatagramIo.noDfFamilyOf(KslUdpSocket.DF or KslUdpSocket.SPLIT), "a split socket has DF on both families")
            val raw = KslUdpSocket.open(KslUdpSocket.encodeAddress(byteArrayOf(127, 0, 0, 1), 0), KslUdpSocket.DF)
            val io = KslDatagramIo.wrapForTest(raw, raw.grantedFlags or KslUdpSocket.V4_ONLY)
            val peer = assertNotNull(KslDatagramIo.open(lo))
            try {
                assertTrue(io.capabilities.value.df, "DF granted")
                assertEquals(IpFamily.V6, io.noDontFragmentFamily)
                assertEquals(IpFamily.V6, io.noDfFamily)
                val v6 = InetSocketAddress("::1", 9)
                val out = PacketBatch(3)
                for ((i, to) in listOf(v6, peer.localAddress, v6).withIndex()) {
                    out.buffer(i).copyFrom(ByteArray(100) { i.toByte() }, 0, 0, 100)
                    out.setLength(i, 100)
                    out.setAddress(i, to)
                }
                assertEquals(3, io.send(out), "the whole batch is taken: the IPv6 slots are lost, not left for later")
                assertEquals(listOf(v6, v6), io.takeDfRefusals(), "both IPv6 slots reported as refused for want of DF")
                assertEquals(emptyList(), io.takeDfRefusals(), "taken once")
                assertEquals(2, raw.refused(IntArray(1)), "the system refused both, so they are among the socket's refusals")
                assertEquals(0, io.takeRefused(), "and are not reported a second time as refused datagrams")
                val inb = PacketBatch(1)
                withTimeout(5.seconds) { while (inb.count < 1) peer.receive(inb) }
                assertEquals(1.toByte(), inb.buffer(0).toByteArray(100)[0], "the IPv4 slot arrives")
                out.close()
                inb.close()
            } finally {
                io.close()
                peer.close()
            }
        }

    /**
     * A wildcard whose dual-stack socket gets no DF on its IPv4 half (RFC 9000 section 14; [KslDatagramIo.splitForTest] takes
     * that path, the C tests force the refusal itself) is two sockets on one port in `ksl` ([KslUdpSocket.SPLIT]): one socket
     * here, DF and no family without DF, one Info line, and IPv4 and IPv6 peers both reached, each answered from the port.
     * Linux, macOS and Windows.
     */
    @Test fun aSplitWildcardReachesBothFamiliesWithDf() =
        runBlocking {
            assumeTrue(ready() && !windows, "needs the accelerated socket of Linux or macOS")
            val lines = mutableListOf<Pair<LogLevel, String>>()
            val logger =
                object : KuicksilverLogger {
                    override fun isEnabled(level: LogLevel): Boolean = true

                    override fun log(
                        level: LogLevel,
                        message: String,
                        cause: Throwable?,
                    ) {
                        synchronized(lines) { lines += level to message }
                    }
                }
            val v6 = runCatching { KslDatagramIo.open(InetSocketAddress("::1", 0)) }.getOrNull()
            val v4 = assertNotNull(KslDatagramIo.open(lo))
            datagramIoSplitForTest = true
            val w =
                try {
                    assertNotNull(onUnshadowedWildcard { KslDatagramIo.open(it, logger = logger) })
                } finally {
                    datagramIoSplitForTest = false
                }
            try {
                assertTrue(w.capabilities.value.df, "DF on both families")
                assertNull(w.noDontFragmentFamily)
                assertTrue(w.fdForTest >= 0)
                assertEquals(
                    listOf(
                        LogLevel.Info to "UDP on 0.0.0.0:${w.localAddress.port} uses two sockets (IPv6-only and IPv4) on one port: " +
                            "the IPv4 half of a dual-stack socket has no Don't Fragment here (RFC 9000 section 14)",
                    ),
                    lines,
                )
                for (peer in listOfNotNull(v4, v6)) {
                    val ip = if (peer === v4) "127.0.0.1" else "::1"
                    val out = PacketBatch(1)
                    out.buffer(0).copyFrom(ByteArray(100) { 7 }, 0, 0, 100)
                    out.setLength(0, 100)
                    out.setAddress(0, InetSocketAddress(ip, w.localAddress.port))
                    assertEquals(1, peer.send(out))
                    val inb = PacketBatch(1)
                    withTimeout(5.seconds) { while (inb.count < 1) w.receive(inb) }
                    val from = assertNotNull(inb.address(0))
                    val reply = PacketBatch(1)
                    reply.buffer(0).copyFrom(ByteArray(50) { 9 }, 0, 0, 50)
                    reply.setLength(0, 50)
                    reply.setAddress(0, from)
                    assertEquals(1, w.send(reply))
                    assertEquals(emptyList(), w.takeDfRefusals(), ip)
                    val back = PacketBatch(1)
                    withTimeout(5.seconds) { while (back.count < 1) peer.receive(back) }
                    assertEquals(w.localAddress.port, back.address(0)!!.port, "answered from the port over $ip")
                    for (b in listOf(out, inb, reply, back)) b.close()
                }
            } finally {
                w.close()
                v4.close()
                v6?.close()
            }
        }

    /** negative: a dual-stack 0.0.0.0 socket with DF on both halves (any host here) reports no family without DF and refuses nothing. */
    @Test fun negative_aDualStackSocketWithDfReportsNoFamilyWithoutDf() =
        runBlocking {
            assumeTrue(ready(), "needs the accelerated socket (Linux, macOS, Windows)")
            val w = assertNotNull(onUnshadowedWildcard { KslDatagramIo.open(it) })
            try {
                assertTrue(w.capabilities.value.df)
                assertNull(w.noDontFragmentFamily)
                assertNull(w.noDfFamily)
                val out = PacketBatch(1)
                out.buffer(0).copyFrom(ByteArray(10), 0, 0, 10)
                out.setLength(0, 10)
                out.setAddress(0, InetSocketAddress("127.0.0.1", 9))
                assertEquals(1, w.send(out))
                assertEquals(emptyList(), w.takeDfRefusals())
                out.close()
            } finally {
                w.close()
            }
        }

    /** A wildcard bind is dual-stack, as NIO: a client on 0.0.0.0:0 reaches an IPv6 server and an IPv4 one, and IPv4 peers come back as IPv4 (macOS server review). */
    @Test fun wildcardBindReachesBothFamilies() =
        runBlocking {
            assumeTrue(ready(), "needs the accelerated socket (Linux, macOS)")
            val v6 = runCatching { KslDatagramIo.open(InetSocketAddress("::1", 0)) }.getOrNull()
            assumeTrue(v6 != null, "needs an IPv6 loopback")
            val w = assertNotNull(onUnshadowedWildcard { KslDatagramIo.open(it) })
            val v4 = assertNotNull(KslDatagramIo.open(lo))
            try {
                assertContentEquals(ByteArray(4), w.localAddress.resolveAddress(), "0.0.0.0 asked, 0.0.0.0 reported")
                for ((peer, to) in listOf(
                    v4 to InetSocketAddress("127.0.0.1", v4.localAddress.port),
                    v6!! to InetSocketAddress("::1", v6.localAddress.port),
                )) {
                    val out = PacketBatch(1)
                    out.buffer(0).copyFrom(ByteArray(40) { 7 }, 0, 0, 40)
                    out.setLength(0, 40)
                    out.setAddress(0, to)
                    assertEquals(1, w.send(out), "send to $to")
                    val inb = PacketBatch(1)
                    withTimeout(5.seconds) { while (inb.count < 1) peer.receive(inb) }
                    assertEquals(40, inb.length(0), "received from 0.0.0.0 at $to")
                    val back = inb.address(0)!!
                    assertEquals(w.localAddress.port, back.port)
                    out.setAddress(0, InetSocketAddress(if (peer === v4) "127.0.0.1" else "::1", w.localAddress.port))
                    assertEquals(1, peer.send(out))
                    val reply = PacketBatch(1)
                    withTimeout(5.seconds) { while (reply.count < 1) w.receive(reply) }
                    val from = reply.address(0)!!
                    assertEquals(peer.localAddress.port, from.port)
                    assertContentEquals(
                        if (peer ===
                            v4
                        ) {
                            byteArrayOf(127, 0, 0, 1)
                        } else {
                            ByteArray(16) {
                                if (it ==
                                    15
                                ) {
                                    1
                                } else {
                                    0
                                }
                            }
                        },
                        from.resolveAddress(),
                        "an IPv4 peer is IPv4, not v4-mapped",
                    )
                    out.close()
                    inb.close()
                    reply.close()
                }
            } finally {
                w.close()
                v4.close()
                v6!!.close()
            }
        }

    /**
     * A second IPv4 address of this host besides 127.0.0.1 that a client on 127.0.0.1 reaches and a reply can leave from: 127.0.0.2
     * where the whole 127/8 is local (Linux), else the first up, non-loopback interface address a socket can bind (macOS has 127.0.0.1
     * alone on lo0 unless an alias was added); null when there is none. Never on Windows: it answers all of 127/8 but assigns 127.0.0.1
     * alone, so WSASendMsg refuses 127.0.0.2 as a source, and as a strong-host system it does not let a loopback client reach an
     * interface address (verified in the Windows 11 VM; test_udp_win.c covers its destinations and named sources).
     */
    private fun secondAddress(): String? {
        if (windows) return null

        fun bindable(ip: String) = runCatching { java.net.DatagramSocket(java.net.InetSocketAddress(ip, 0)).close() }.isSuccess

        // an address the host owns is not always one a loopback client reaches: a VPN's tunnel address (macOS utun) is bound
        // locally but routed into the tunnel, and a send from 127.0.0.1 to it fails ("Can't assign requested address")
        fun reachedFromLoopback(ip: String): Boolean =
            runCatching {
                java.net.DatagramSocket(java.net.InetSocketAddress("0.0.0.0", 0)).use { w ->
                    java.net.DatagramSocket(java.net.InetSocketAddress("127.0.0.1", 0)).use { c ->
                        w.soTimeout = 1000
                        c.send(java.net.DatagramPacket(byteArrayOf(1), 1, java.net.InetAddress.getByName(ip), w.localPort))
                        w.receive(java.net.DatagramPacket(ByteArray(1), 1))
                    }
                }
            }.isSuccess
        if (bindable("127.0.0.2")) return "127.0.0.2"
        return java.net.NetworkInterface
            .getNetworkInterfaces()
            .toList()
            .filter { runCatching { it.isUp && !it.isLoopback }.getOrDefault(false) }
            .flatMap { it.inetAddresses.toList() }
            .filterIsInstance<java.net.Inet4Address>()
            .map { it.hostAddress }
            .firstOrNull { bindable(it) && reachedFromLoopback(it) }
    }

    /**
     * RFC 9000 section 9: a path is the 4-tuple. A socket bound to 0.0.0.0 reports the address each datagram was sent to, and a
     * datagram whose slot names that local address leaves from it: the reply to a client that used the host's second address comes
     * from that address, not from 127.0.0.1, the address the route back to the client picks.
     */
    @Test fun wildcardSocketReportsTheDestinationAndRepliesFromIt() =
        runBlocking {
            assumeTrue(ready(), "needs the accelerated socket (Linux, macOS, Windows)")
            // without a second address (Windows, or none here) the 127.0.0.1 and ::1 cases still run
            val second = secondAddress()
            if (second == null) {
                println("wildcardSocketReportsTheDestinationAndRepliesFromIt: SKIP second-address case (none usable on this host)")
            }
            val w = assertNotNull(onUnshadowedWildcard { KslDatagramIo.open(it) })
            val c4 = assertNotNull(KslDatagramIo.open(lo))
            val c6 = runCatching { KslDatagramIo.open(InetSocketAddress("::1", 0)) }.getOrNull()
            if (c6 == null) println("wildcardSocketReportsTheDestinationAndRepliesFromIt: SKIP ::1 case (no IPv6 loopback)")
            val out = PacketBatch(1)
            val inb = PacketBatch(1)
            try {
                for (to in listOfNotNull("127.0.0.1", second, if (c6 != null) "::1" else null)) {
                    val c = if (to == "::1") c6!! else c4
                    out.clear()
                    out.buffer(0).copyFrom(ByteArray(60) { 3 }, 0, 0, 60)
                    out.setLength(0, 60)
                    out.setAddress(0, InetSocketAddress(to, w.localAddress.port))
                    assertEquals(1, c.send(out))
                    inb.clear()
                    withTimeout(5.seconds) { while (inb.count < 1) w.receive(inb) }
                    val local = assertNotNull(inb.localAddress(0), "the destination of a datagram to $to is reported")
                    val ip =
                        java.net.InetAddress
                            .getByName(to)
                            .address
                    assertContentEquals(ip, local.resolveAddress(), "the destination is $to")
                    assertEquals(w.localAddress.port, local.port)
                    out.clear()
                    out.buffer(0).copyFrom(ByteArray(70) { 4 }, 0, 0, 70)
                    out.setLength(0, 70)
                    out.setAddress(0, inb.address(0)!!)
                    out.setLocalAddress(0, local)
                    assertEquals(1, w.send(out))
                    inb.clear()
                    withTimeout(5.seconds) { while (inb.count < 1) c.receive(inb) }
                    assertContentEquals(ip, inb.address(0)!!.resolveAddress(), "the reply leaves from $to, the address the client sent to")
                    assertEquals(null, inb.localAddress(0), "a socket on a specific address reports no destination")
                }
            } finally {
                out.close()
                inb.close()
                w.close()
                c4.close()
                c6?.close()
            }
        }

    /**
     * End to end: a server bound to 0.0.0.0 completes a handshake with a client that connected to the host's second address. A client
     * drops packets from an address it did not send to (RFC 9000 section 9), so without the local address on the server's path the
     * replies left from 127.0.0.1 and the handshake timed out.
     */
    @Test fun wildcardServerHandshakesOnTheSecondAddress() =
        runBlocking {
            assumeTrue(ready(), "needs the accelerated socket (Linux, macOS, Windows)")
            val second = secondAddress()
            assumeTrue(second != null, "needs a second local IPv4 address a loopback client reaches (none on Windows: see secondAddress)")
            val server =
                onUnshadowedWildcard { wildcard ->
                    QuicEndpoint.bind(
                        wildcard,
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                this.server =
                                    QuicServerConfig.Builder(CoreFixtures.server()).build()
                                ; runtime { crypto = KslQuicCrypto }
                            }.build(),
                    )
                }
            val client = QuicEndpoint.bind(lo, QuicEndpointConfig.Builder().apply { runtime { crypto = KslQuicCrypto } }.build())
            try {
                withTimeout(30.seconds) {
                    val accepted = async { server.accept() }
                    val c =
                        client.connect(
                            InetSocketAddress(second!!, server.localAddress.port),
                            QuicClientConfig.Builder(CoreFixtures.client()).build(),
                        )
                    val s = accepted.await()
                    val sink = async { s.acceptStream().input.readExactly(3) }
                    val st = c.openBidi()
                    st.output.writeFully(byteArrayOf(1, 2, 3), 0, 3)
                    st.output.flushAndClose()
                    assertContentEquals(byteArrayOf(1, 2, 3), sink.await())
                    c.close()
                    s.close()
                }
            } finally {
                client.close()
                server.close()
            }
        }

    /** A refused accelerated socket (a sandbox, limits) falls back to the portable one instead of failing the bind (macOS server review). */
    @Test fun refusedSocketFallsBackToPortable() =
        runBlocking {
            assumeTrue(ready(), "needs the accelerated socket (Linux, macOS)")
            val real = KslDatagramIo.socketOpener
            val unassigned = KslUdpSocket.encodeAddress(byteArrayOf(192.toByte(), 0, 2, 1), 0)
            var refused = 0
            KslDatagramIo.socketOpener = { _, f, failed ->
                refused++
                KslUdpSocket.openOrNull(unassigned, f, failed)
            } // EADDRNOTAVAIL from the kernel, as an EPERM from a sandbox would be
            val log = CapturingLogger()
            KslDatagramIo.resetFallbackWarningForTest() // the warning is once per process: this test is the one that checks it
            try {
                val io = openDatagramIo(lo, IoPreference.Accelerated, log)
                try {
                    assertEquals(1, refused)
                    assertTrue(io !is KslDatagramIo, "portable socket expected, got $io")
                    assertTrue(io.localAddress.port != 0)
                    log.assertLogged(LogLevel.Warn, "accelerated UDP socket refused", "using the portable socket")
                } finally {
                    io.close()
                }
            } finally {
                KslDatagramIo.socketOpener = real
                KslDatagramIo.resetFallbackWarningForTest()
            }
        }

    /**
     * A failed loopback probe ([KslUdpSocket.supported] false: a sandbox that refuses every bind) falls back to the portable
     * socket with one warning, as a refused bind does; it was silent (docs review before 0.2.0).
     */
    @Test fun failedProbeIsReportedOnce() =
        runBlocking {
            val real = KslDatagramIo.unsupportedReason
            val lines = mutableListOf<Pair<LogLevel, String>>()
            val logger =
                object : KuicksilverLogger {
                    override fun isEnabled(level: LogLevel): Boolean = true

                    override fun log(
                        level: LogLevel,
                        message: String,
                        cause: Throwable?,
                    ) {
                        synchronized(lines) { lines += level to message }
                    }
                }
            KslDatagramIo.unsupportedReason = { "ksl: udp bind: Operation not permitted" }
            KslDatagramIo.resetFallbackWarningForTest()
            try {
                repeat(2) {
                    val io = openDatagramIo(lo, IoPreference.Accelerated, logger)
                    try {
                        assertTrue(io !is KslDatagramIo, "portable socket expected, got $io")
                    } finally {
                        io.close()
                    }
                }
                assertEquals(1, lines.size, "$lines")
                assertEquals(LogLevel.Warn, lines[0].first)
                assertEquals(
                    "accelerated UDP socket unavailable (ksl: udp bind: Operation not permitted); using the portable socket",
                    lines[0].second,
                )
            } finally {
                KslDatagramIo.unsupportedReason = real
                KslDatagramIo.resetFallbackWarningForTest()
            }
        }

    @Test fun capabilitiesReportAccelerated() =
        runBlocking {
            assumeTrue(ready(), "needs the accelerated socket (Linux, macOS, Windows)")
            val a = assertNotNull(KslDatagramIo.open(lo))
            try {
                val c = a.capabilities.value
                if (windows) {
                    assertEquals(c.ecnSend, c.ecnReceive, "ecn both ways or not at all")
                } else {
                    assertTrue(c.ecnSend && c.ecnReceive, "ecn")
                    assertEquals(linux, c.gsoMaxSegments >= 2, "gso on Linux only")
                    assertEquals(linux, c.gro, "gro on Linux only")
                }
                assertTrue(c.df, "df")
                assertTrue(c.batch >= 16, "batch")
            } finally {
                a.close()
            }
        }

    @Test fun gsoCoalescesSameDestination() =
        runBlocking {
            assumeTrue(ready(), "needs the accelerated socket (Linux, macOS, Windows)")
            val a = assertNotNull(KslDatagramIo.open(lo))
            val b = assertNotNull(KslDatagramIo.open(lo))
            try {
                if (linux) assertTrue(a.capabilities.value.gsoMaxSegments >= 16, "loopback grants GSO")
                val gso = a.capabilities.value.gsoMaxSegments >= 16
                val ecn = ecnExpected(a) && ecnExpected(b)
                val out = PacketBatch(16)
                for (i in 0 until 16) {
                    out.buffer(i).copyFrom(ByteArray(1200) { i.toByte() }, 0, 0, 1200)
                    out.setLength(i, 1200)
                    out.setAddress(i, b.localAddress)
                    out.setEcn(i, Ecn.Ect0)
                }
                assertEquals(16, a.send(out))
                val inb = PacketBatch(16)
                withTimeout(5.seconds) { while (inb.count < 16) b.receive(inb) }
                for (i in 0 until 16) {
                    assertEquals(1200, inb.length(i))
                    assertEquals(i.toByte(), inb.buffer(i)[0])
                    if (ecn) assertEquals(Ecn.Ect0, inb.ecn(i))
                }
                assertEquals(
                    if (gso) 1L else 16L,
                    a.statsForTest().sendSyscalls,
                    "one sendmsg for the run (Linux GSO, Windows USO), one per datagram on Darwin",
                )
                out.close()
                inb.close()
            } finally {
                a.close()
                b.close()
            }
        }

    @Test fun ecnSurvivesLoopback() =
        runBlocking {
            assumeTrue(ready(), "needs the accelerated socket (Linux, macOS, Windows)")
            val a = assertNotNull(KslDatagramIo.open(lo))
            val b = assertNotNull(KslDatagramIo.open(lo))
            try {
                assumeTrue(ecnExpected(a) && ecnExpected(b), "Windows without IP_ECN (before 10 2004 / Server 2022)")
                val out = PacketBatch(3)
                val marks = listOf(Ecn.Ect0, Ecn.Ce, Ecn.NotEct)
                for (i in 0 until 3) {
                    out.buffer(i).copyFrom(byteArrayOf(1, 2, 3), 0, 0, 3)
                    out.setLength(i, 3)
                    out.setAddress(i, b.localAddress)
                    out.setEcn(i, marks[i])
                }
                assertEquals(3, a.send(out))
                val inb = PacketBatch(3)
                withTimeout(5.seconds) { while (inb.count < 3) b.receive(inb) }
                val got = (0 until 3).map { inb.ecn(it) }
                if (windows) {
                    // Windows 11 refuses CE in the IP_ECN cmsg (WSAEINVAL) and ksl sends that datagram unmarked; a QUIC sender never
                    // sets CE (RFC 9000 section 13.4.1), routers do, so the granted capability is ECT(0) written and read back
                    assertEquals(listOf(Ecn.Ect0, Ecn.NotEct), listOf(got[0], got[2]))
                    assertTrue(got[1] == Ecn.Ce || got[1] == Ecn.NotEct, "CE sent over Windows loopback arrived as ${got[1]}")
                } else {
                    assertEquals(marks, got)
                }
                a.disableEcnMarking()
                out.clear()
                out.buffer(0).copyFrom(byteArrayOf(9), 0, 0, 1)
                out.setLength(0, 1)
                out.setAddress(0, b.localAddress)
                out.setEcn(0, Ecn.Ect0)
                assertEquals(1, a.send(out))
                inb.clear()
                withTimeout(5.seconds) { while (inb.count < 1) b.receive(inb) }
                assertEquals(
                    Ecn.Ect0,
                    inb.ecn(0),
                    "marks are per datagram: one failed path does not stop the socket marking (runtime review I7)",
                )
                assertTrue(a.capabilities.value.ecnSend)
                out.close()
                inb.close()
            } finally {
                a.close()
                b.close()
            }
        }

    @Test fun peerAddressInstanceReused() =
        runBlocking {
            assumeTrue(ready(), "needs the accelerated socket (Linux, macOS, Windows)")
            val a = assertNotNull(KslDatagramIo.open(lo))
            val b = assertNotNull(KslDatagramIo.open(lo))
            try {
                val out = PacketBatch(1)
                out.buffer(0).copyFrom(byteArrayOf(1), 0, 0, 1)
                out.setLength(0, 1)
                out.setAddress(0, b.localAddress)
                val inb = PacketBatch(4)
                assertEquals(1, a.send(out))
                withTimeout(5.seconds) { while (inb.count < 1) b.receive(inb) }
                val first = inb.address(0)!!
                inb.clear()
                assertEquals(1, a.send(out))
                withTimeout(5.seconds) { while (inb.count < 1) b.receive(inb) }
                assertSame(first, inb.address(0), "the same InetSocketAddress instance for the same peer")
                out.close()
                inb.close()
            } finally {
                a.close()
                b.close()
            }
        }

    /** The loop's direct path (`BatchReceiver`): datagrams taken on the calling thread, never through `Dispatchers.IO`. */
    @Test fun receiveNowTakesDatagramsOnTheCallingThread() =
        runBlocking {
            assumeTrue(ready(), "needs the accelerated socket (Linux, macOS, Windows)")
            val a = assertNotNull(KslDatagramIo.open(lo))
            val b = assertNotNull(KslDatagramIo.open(lo))
            val out = PacketBatch(3)
            val inb = PacketBatch(16)
            try {
                for (i in 0 until 3) {
                    out.buffer(i).copyFrom(ByteArray(100 + i) { i.toByte() }, 0, 0, 100 + i)
                    out.setLength(i, 100 + i)
                    out.setAddress(i, b.localAddress)
                }
                assertEquals(0, b.receiveNow(inb, 0), "nothing queued: answers at once")
                assertEquals(3, a.send(out))
                // each call returns as soon as one datagram is there, with what else is queued behind it, without suspending
                while (inb.count < 3) assertTrue(b.receiveNow(inb, 5000) > 0, "a datagram within 5 s")
                for (i in 0 until 3) {
                    assertEquals(100 + i, inb.length(i))
                    assertContentEquals(ByteArray(100 + i) { i.toByte() }, inb.buffer(i).toByteArray(100 + i))
                    assertEquals(a.localAddress.port, inb.address(i)!!.port)
                }
                assertEquals(0, b.receiveNow(inb, 0))
                b.close()
                inb.clear()
                assertEquals(0, b.receiveNow(inb, 0), "a closed socket answers 0 (the blocking receive then throws)")
            } finally {
                out.close()
                inb.close()
                a.close()
                b.close()
            }
        }

    @Test fun closeUnblocksReceive() =
        runBlocking {
            assumeTrue(ready(), "needs the accelerated socket (Linux, macOS, Windows)")
            val a = assertNotNull(KslDatagramIo.open(lo))
            val inb = PacketBatch(4)
            val r = async { runCatching { a.receive(inb) } }
            delay(100)
            a.close()
            val outcome = withTimeoutOrNull(3.seconds) { r.await() }
            assertNotNull(outcome, "receive returned after close")
            assertTrue(outcome.isFailure, "a closed transport throws from receive")
            inb.close()
        }

    /** Focus 5: the lossless GSO fallback itself is driven by a C test hook (`udp_gso_eio_falls_back_and_resends`); here a socket that never lost GSO reports no fallback and keeps its capability. */
    @Test fun gsoFallbackCounterStartsAtZero() =
        runBlocking {
            assumeTrue(ready(), "needs the accelerated socket (Linux, macOS, Windows)")
            val a = assertNotNull(KslDatagramIo.open(lo))
            val b = assertNotNull(KslDatagramIo.open(lo))
            try {
                val out = PacketBatch(8)
                for (i in 0 until 8) {
                    out.buffer(i).copyFrom(ByteArray(1200) { i.toByte() }, 0, 0, 1200)
                    out.setLength(i, 1200)
                    out.setAddress(i, b.localAddress)
                }
                repeat(300) { assertEquals(8, a.send(out)) } // past the capability refresh interval
                assertEquals(0L, a.statsForTest().gsoFallbacks)
                if (linux) assertTrue(a.capabilities.value.gsoMaxSegments >= 2, "capabilities refreshed and GSO still on")
                out.close()
            } finally {
                a.close()
                b.close()
            }
        }

    /**
     * The largest size [c]'s search confirmed, once it reached 1452 or ended below. The transfer can be over before: a probe lost in
     * the socket's receive buffer is repeated no earlier than 1 s after it was sent (RFC 8899 section 5.1.1). The sizes the path
     * had, not the one it has now: a host that stalls for a few PTOs while that buffer overflows looks like a black hole, and the
     * size goes back to 1200 for a while (section 4.3). When it does before 1452 was reached the search pauses, and this returns what
     * it had. That a healthy path is not taken for a black hole is PmtudTest's subject, not this one's.
     */
    private suspend fun largestSearched(c: QuicConnection): Int {
        val rt = c as ConnectionRuntime
        while (true) {
            withContext(rt.loopDispatcherForTest) {
                val largest = rt.core.ccMtuUpdatesForTest.maxOrNull() ?: 1200
                val search = rt.core.path.pmtud
                val over = search == null || search.searchDone || search.pausedForTest
                largest.takeIf { it >= 1452 || over || rt.core.state != ConnectionState.Established }
            }?.let { return it }
            yield()
        }
    }

    @Test fun realUdpServerClient50MiBAccelerated() =
        runBlocking {
            assumeTrue(ready(), "needs the accelerated socket (Linux, macOS, Windows)")
            val ecnOnHost = hostEcn()
            val server =
                QuicEndpoint.bind(
                    lo,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            this.server =
                                QuicServerConfig.Builder(CoreFixtures.server()).build()
                            ; runtime { crypto = KslQuicCrypto }
                        }.build(),
                )
            val client = QuicEndpoint.bind(lo, QuicEndpointConfig.Builder().apply { runtime { crypto = KslQuicCrypto } }.build())
            try {
                withTimeout(180.seconds) {
                    val accepted = async { server.accept() }
                    val c = client.connect(server.localAddress, QuicClientConfig.Builder(CoreFixtures.client()).build())
                    val s = accepted.await()
                    val data = ByteArray(50 shl 20) { (it * 7).toByte() }
                    val sink =
                        async {
                            val st = s.acceptStream()
                            st.input.readExactly(data.size)
                        }
                    val st = c.openBidi()
                    val writer =
                        launch {
                            st.output.writeFully(data, 0, data.size)
                            st.output.flushAndClose()
                        }
                    assertContentEquals(data, sink.await())
                    // the peer can read the last byte before the writer is back from writeFully: closing the connections first
                    // fails its flushAndClose with the connection's close (RFC 9000 section 10.2), not a fault of the transfer
                    writer.join()
                    if (ecnOnHost) {
                        assertEquals(EcnState.Capable, c.stats.ecnState, "ECN validated over the accelerated socket")
                        assertEquals(EcnState.Capable, s.stats.ecnState)
                    }
                    val sizes = (c as ConnectionRuntime).core.ccMtuUpdatesForTest
                    assertEquals(1452, largestSearched(c), "PMTUD reached the loopback ceiling: $sizes")
                    // the server only acknowledged: its search waits for application data of its own (RFC 8899 section 4.3)
                    assertEquals(1200, s.stats.pathMtu, "a receiver that only acknowledges sends no probe")
                    c.close()
                    s.close()
                }
            } finally {
                client.close()
                server.close()
            }
        }

    /**
     * `initialUdpPayloadSize` over the accelerated socket (DF set): both sides start at the endpoint's largest datagram, 1500 bytes,
     * Initial padding included, and keep it with PMTUD off; the 1500-byte datagram slots of `QuicEndpoint` take it whole.
     */
    @Test fun realUdpStartsAtTheConfiguredSizeAccelerated() =
        runBlocking {
            assumeTrue(ready(), "needs the accelerated socket (Linux, macOS, Windows)")
            @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
            val quic =
                quicConfig {
                    pathMtu { maxReceive = 1500 }
                    pathMtu { initial = 1500 }
                    pathMtu { discovery = false }
                }
            val server =
                QuicEndpoint.bind(
                    lo,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            this.server = QuicServerConfig.Builder(CoreFixtures.server()).apply { this.quic = quic }.build()
                            runtime { crypto = KslQuicCrypto }
                        }.build(),
                )
            val client = QuicEndpoint.bind(lo, QuicEndpointConfig.Builder().apply { runtime { crypto = KslQuicCrypto } }.build())
            try {
                withTimeout(60.seconds) {
                    val accepted = async { server.accept() }
                    val c =
                        client.connect(
                            server.localAddress,
                            QuicClientConfig.Builder(CoreFixtures.client()).apply { this.quic = quic }.build(),
                        )
                    val s = accepted.await()
                    assertEquals(1500, c.stats.pathMtu, "the client started at 1500 and the handshake got through")
                    assertEquals(1500, s.stats.pathMtu)
                    val data = ByteArray(1 shl 20) { it.toByte() }
                    val sink = async { s.acceptStream().input.readExactly(data.size) }
                    val st = c.openBidi()
                    val writer =
                        launch {
                            st.output.writeFully(data, 0, data.size)
                            st.output.flushAndClose()
                        }
                    assertContentEquals(data, sink.await())
                    // the peer can read the last byte before the writer is back from writeFully: closing the connections first
                    // fails its flushAndClose with the connection's close (RFC 9000 section 10.2), not a fault of the transfer
                    writer.join()
                    assertEquals(1500, c.stats.pathMtu, "no black hole on loopback")
                    c.close()
                    s.close()
                }
            } finally {
                client.close()
                server.close()
            }
        }

    @Test fun oneClientBleachingEcnLeavesOthersCapable() =
        runBlocking {
            // client A's path bleaches ECN, so the server's validation for A fails; B, on the same accelerated server socket, still validates
            assumeTrue(ready(), "needs the accelerated socket (Linux, macOS, Windows)")
            assumeTrue(hostEcn(), "Windows without IP_ECN (before 10 2004 / Server 2022)")
            val server =
                QuicEndpoint.bind(
                    lo,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            this.server =
                                QuicServerConfig.Builder(CoreFixtures.server()).build()
                            ; runtime { crypto = KslQuicCrypto }
                        }.build(),
                )
            val bleaching =
                QuicEndpoint.bind(
                    lo,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            runtime { crypto = KslQuicCrypto }
                            runtime {
                                io = { local ->
                                    val inner = KslDatagramIo.open(local)!!
                                    object : DatagramIo by inner {
                                        override suspend fun receive(into: PacketBatch): Int {
                                            val from = into.count
                                            val n = inner.receive(into)
                                            for (i in from until
                                                from + n) {
                                                into.setEcn(i, Ecn.NotEct)
                                            }
                                            return n
                                        }
                                    }
                                }
                            }
                        }.build(),
                )
            val clean = QuicEndpoint.bind(lo, QuicEndpointConfig.Builder().apply { runtime { crypto = KslQuicCrypto } }.build())
            try {
                withTimeout(120.seconds) {
                    suspend fun transfer(client: QuicEndpoint): Pair<QuicConnection, QuicConnection> {
                        val accepted = async { server.accept() }
                        val c = client.connect(server.localAddress, QuicClientConfig.Builder(CoreFixtures.client()).build())
                        val s = accepted.await()
                        val data = ByteArray(2 shl 20) { it.toByte() }
                        val sink = async { s.acceptStream().input.readExactly(data.size) }
                        val st = c.openBidi()
                        st.output.writeFully(data, 0, data.size)
                        st.output.flushAndClose()
                        sink.await()
                        return c to s
                    }
                    val (ca, sa) = transfer(bleaching)
                    assertTrue(
                        sa.stats.ecnState == EcnState.Failed,
                        "the server's validation for the bleaching client failed: ${sa.stats.ecnState}",
                    )
                    val (cb, sb) = transfer(clean)
                    assertEquals(EcnState.Capable, cb.stats.ecnState)
                    assertEquals(EcnState.Capable, sb.stats.ecnState, "the server still marks for the other client")
                    ca.close()
                    sa.close()
                    cb.close()
                    sb.close()
                }
            } finally {
                bleaching.close()
                clean.close()
                server.close()
            }
        }

    @Test fun eightyIdleEndpointsDoNotStarveTheEightyFirst() =
        runBlocking {
            // an idle accelerated socket must not pin a Dispatchers.IO thread (64 by default) for its lifetime
            assumeTrue(ready(), "needs the accelerated socket (Linux, macOS, Windows)")
            val server =
                QuicEndpoint.bind(
                    lo,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            this.server =
                                QuicServerConfig.Builder(CoreFixtures.server()).build()
                            ; runtime { crypto = KslQuicCrypto }
                        }.build(),
                )
            val clients =
                List(80) { QuicEndpoint.bind(lo, QuicEndpointConfig.Builder().apply { runtime { crypto = KslQuicCrypto } }.build()) }
            try {
                withTimeout(30.seconds) {
                    val accepted = async { server.accept() }
                    val c = clients.last().connect(server.localAddress, QuicClientConfig.Builder(CoreFixtures.client()).build())
                    val s = accepted.await()
                    c.close()
                    s.close()
                }
            } finally {
                clients.forEach { it.close() }
                server.close()
            }
        }

    @Test fun openPrefersAcceleratedWhereItExists() =
        runBlocking {
            assumeTrue(ready(), "needs the accelerated socket (Linux, macOS, Windows)")
            val io = DatagramIo.open(lo)
            try {
                assertTrue(io is KslDatagramIo, "accelerated by default")
            } finally {
                io.close()
            }
            val p = DatagramIo.open(lo, IoPreference.Portable)
            try {
                assertTrue(p !is KslDatagramIo)
            } finally {
                p.close()
            }
        }
}
