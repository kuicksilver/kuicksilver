// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testing

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.EcnState
import io.kuicksilver.quic.IoCapabilities
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.PathChangeReason
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.ipLiteral
import io.kuicksilver.quic.quicClientConfig
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.quicEndpointConfig
import io.kuicksilver.quic.quicServerConfig
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.TlsIdentity
import io.kuicksilver.tls.TlsRole
import io.kuicksilver.tls.TrustConfig
import io.kuicksilver.tls.tlsConfig
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** MemoryNetwork carries real QUIC connections (OpenSSL TLS) between endpoints without sockets, on every platform. */
@OptIn(ExperimentalKuicksilverApi::class)
class MemoryNetworkTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val serverAddr = InetSocketAddress("10.0.0.2", 443)
    private val clientAddr = InetSocketAddress("10.0.0.1", 50000)
    private val clientTls =
        tlsConfig(TlsRole.Client) {
            alpn = listOf("sample")
            serverName = "server.test"
            trust =
                TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.testCa)))
        }
    private val serverTls =
        tlsConfig(TlsRole.Server) {
            alpn = listOf("sample")
            identity =
                TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())
        }

    private suspend fun endpoints(net: MemoryNetwork): Pair<QuicEndpoint, QuicEndpoint> {
        val server =
            QuicEndpoint.bind(
                serverAddr,
                quicEndpointConfig {
                    this.server = quicServerConfig(serverTls)
                    runtime { io = { net.open(it) } }
                },
            )
        val client = QuicEndpoint.bind(clientAddr, quicEndpointConfig { runtime { io = { net.open(it) } } })
        return server to client
    }

    private suspend fun echo(
        c: QuicConnection,
        s: QuicConnection,
        size: Int,
    ) = coroutineScope {
        launch {
            val st = s.acceptStream()
            val buf = ByteArray(8192)
            while (true) {
                val n = st.input.readAvailable(buf, 0, buf.size)
                if (n <=
                    0
                ) {
                    break
                }
                st.output.writeFully(buf, 0, n)
                st.output.flush()
            }
            st.output.flushAndClose()
        }
        val data = ByteArray(size) { (it * 31).toByte() }
        val st = c.openBidi()
        launch {
            st.output.writeFully(data, 0, size)
            st.output.flushAndClose()
        }
        val got = ByteArray(size)
        var off = 0
        while (off < size) {
            val n = st.input.readAvailable(got, off, size - off)
            if (n <= 0) break
            off += n
        }
        assertContentEquals(data, got)
    }

    @Test fun echoOverMemoryNetworkWithRealTls() =
        runBlocking {
            val net = MemoryNetwork()
            val (server, client) = endpoints(net)
            try {
                withTimeout(30.seconds) {
                    val c = client.connect(serverAddr, quicClientConfig(clientTls))
                    val s = server.accept()
                    echo(c, s, 64 * 1024)
                    c.close()
                    s.close()
                }
            } finally {
                client.close()
                server.close()
            }
        }

    @Test fun migrationOverMemoryNetworkWithRealTls() =
        runBlocking {
            val net = MemoryNetwork()
            val (server, client) = endpoints(net)
            try {
                withTimeout(30.seconds) {
                    val c = client.connect(serverAddr, quicClientConfig(clientTls))
                    val s = server.accept()
                    echo(c, s, 16 * 1024)
                    val newAddr = InetSocketAddress("10.0.0.3", 3333)
                    val change = c.migrate(net.open(newAddr))
                    assertEquals(PathChangeReason.ActiveMigration, change.reason)
                    assertEquals(newAddr, change.new.localAddress)
                    echo(c, s, 64 * 1024)
                    c.close()
                    s.close()
                }
            } finally {
                client.close()
                server.close()
            }
        }

    @Test fun cutAddressDropsTraffic() =
        runBlocking {
            val net = MemoryNetwork()
            val (server, client) = endpoints(net)
            try {
                withTimeout(30.seconds) {
                    net.cut(serverAddr)
                    val config = quicClientConfig(clientTls) { quic = quicConfig { handshakeTimeout = 1.seconds } }
                    val e = assertFailsWith<QuicException.ConnectionLost> { client.connect(serverAddr, config) }
                    assertTrue(e is QuicException.ConnectionLost.Timeout, "got $e")
                    assertTrue(net.dropped > 0)
                    net.restore(serverAddr)
                    val c = client.connect(serverAddr, quicClientConfig(clientTls))
                    val s = server.accept()
                    echo(c, s, 1024)
                    c.close()
                    s.close()
                }
            } finally {
                client.close()
                server.close()
            }
        }

    /** The block `guide:quic:memory-network` of docs/guide/quic.md. */
    @Test fun guideSample() =
        runBlocking {
            withTimeout(30.seconds) {
                val serverConfig = quicServerConfig(serverTls)
                val tlsClientConfig = clientTls
                // guide:quic:memory-network
                val network = MemoryNetwork()
                val wifi = InetSocketAddress("10.0.0.1", 50000)
                val server =
                    QuicEndpoint.bind(
                        InetSocketAddress("10.0.0.2", 443),
                        quicEndpointConfig {
                            this.server = serverConfig
                            runtime { io = { network.open(it) } }
                        },
                    )
                val client = QuicEndpoint.bind(wifi, quicEndpointConfig { runtime { io = { network.open(it) } } })
                val connection = client.connect(server.localAddress, quicClientConfig(tlsClientConfig))
                val accepted = server.accept()
                echo(connection, accepted, 1024) // ... the application talks
                network.cut(wifi) // the Wi-Fi goes dark
                connection.migrate(network.open(InetSocketAddress("10.0.0.3", 50000))) // and the client moves to LTE
                echo(connection, accepted, 1024)
                connection.close()
                client.close()
                server.close()
            }
        }

    @Test fun fullReceiveBufferDropsAndCounts() {
        // like a socket's receive buffer: what arrives while 256 datagrams wait unread is dropped and counted
        val net = MemoryNetwork(receiveBuffer = 256)
        val rx = net.open(serverAddr)
        val tx = net.open(clientAddr)
        val batch = PacketBatch(1)
        try {
            batch.buffer(0).copyFrom(ByteArray(100) { 7 }, 0, 0, 100)
            batch.setLength(0, 100)
            batch.setAddress(0, serverAddr)
            repeat(300) { assertEquals(1, tx.trySend(batch)) }
            assertEquals(44L, net.dropped)
        } finally {
            batch.close()
            rx.close()
            tx.close()
        }
    }

    @Test fun ephemeralPortIsAssigned() {
        val net = MemoryNetwork()
        val a = net.open(InetSocketAddress("10.0.0.5", 0))
        val b = net.open(InetSocketAddress("10.0.0.5", 0))
        try {
            assertTrue(a.localAddress.port != 0, "port 0 binds an ephemeral port: ${a.localAddress}")
            assertTrue(a.localAddress.port != b.localAddress.port, "two sockets, two ports")
            // the bytes: `hostname` is a reverse lookup on the JVM and Android
            assertEquals("10.0.0.5", a.localAddress.ipLiteral())
        } finally {
            a.close()
            b.close()
        }
    }

    /**
     * The ephemeral address keeps the literal the socket was opened with: built from `hostname`, it took the name of a
     * reverse DNS lookup on the JVM and Android (127.0.0.1 became "localhost/127.0.0.1", and a CI host named 10.0.0.5
     * `ip-10-0-0-5.<region>.compute.internal`), a lookup per bind. The loopback has a name on every usual host, so the old
     * code fails here; the fixed one passes whatever the host's resolver says.
     */
    @Test fun ephemeralPortKeepsTheLiteral() {
        val net = MemoryNetwork()
        val a = net.open(InetSocketAddress("127.0.0.1", 0))
        try {
            assertTrue(a.localAddress.port in 49152..65535, "an ephemeral port: ${a.localAddress}")
            assertEquals("127.0.0.1", a.localAddress.ipLiteral())
            assertEquals(InetSocketAddress("127.0.0.1", a.localAddress.port).toString(), a.localAddress.toString())
        } finally {
            a.close()
        }
    }

    /**
     * An address is its bytes, however its text is written: `::1` and `0:0:0:0:0:0:0:1` are one socket on every platform
     * (Kotlin/Native's InetSocketAddress compares the text it was made with), for binding, delivery and [MemoryNetwork.cut].
     */
    @Test fun ipv6SpellingsAreOneAddress() {
        val net = MemoryNetwork()
        val rx = net.open(InetSocketAddress("2001:db8::1", 443))
        val tx = net.open(InetSocketAddress("2001:db8::2", 0))
        val batch = PacketBatch(1)
        try {
            assertEquals("2001:db8::2", tx.localAddress.ipLiteral())
            assertFailsWith<IllegalStateException> { net.open(InetSocketAddress("2001:DB8:0:0:0:0:0:1", 443)) }
            batch.buffer(0).copyFrom(ByteArray(10) { 7 }, 0, 0, 10)
            batch.setLength(0, 10)
            batch.setAddress(0, InetSocketAddress("2001:db8:0:0:0:0:0:1", 443))
            assertEquals(1, tx.trySend(batch))
            assertEquals(0L, net.dropped, "delivered to the socket at 2001:db8::1")
            net.cut(InetSocketAddress("2001:0db8::1", 443))
            assertEquals(1, tx.trySend(batch))
            assertEquals(1L, net.dropped, "the cut address, in another spelling")
        } finally {
            batch.close()
            rx.close()
            tx.close()
        }
    }

    /**
     * `fe80::1%1` and `fe80::1%2` are two addresses (RFC 4007 section 6: one per zone), though java.net's equality leaves
     * the zone out: each binds its own socket, a datagram reaches the one of its zone, and cut and restore act on one zone.
     */
    @Test fun ipv6ZonesAreDistinctAddresses() {
        val z1 = InetSocketAddress("fe80::1%1", 443)
        val z2 = InetSocketAddress("fe80::1%2", 443)
        if ('%' !in z1.ipLiteral() || '%' !in z2.ipLiteral()) {
            println("ipv6ZonesAreDistinctAddresses skipped: scoped addresses cannot be built here (${z1.ipLiteral()})")
            return
        }
        val net = MemoryNetwork()
        val a = net.open(z1)
        val b = net.open(z2)
        val tx = net.open(InetSocketAddress("fe80::9%1", 5000))
        val batch = PacketBatch(1)

        fun send(to: InetSocketAddress) {
            batch.buffer(0).copyFrom(ByteArray(10) { 7 }, 0, 0, 10)
            batch.setLength(0, 10)
            batch.setAddress(0, to)
            assertEquals(1, tx.trySend(batch))
        }
        try {
            assertFailsWith<IllegalStateException> { net.open(InetSocketAddress("fe80:0:0:0:0:0:0:1%2", 443)) }
            send(z2)
            send(z1)
            assertEquals(0L, net.dropped, "each zone has its socket")
            net.cut(z1)
            send(z2)
            assertEquals(0L, net.dropped, "the other zone is not cut")
            send(z1)
            assertEquals(1L, net.dropped, "the cut zone")
            net.restore(z1)
            send(z1)
            assertEquals(1L, net.dropped, "restored")
            b.close()
            send(z2)
            assertEquals(2L, net.dropped, "no socket in zone 2 now, though zone 1 has one")
            send(z1)
            assertEquals(2L, net.dropped)
        } finally {
            batch.close()
            a.close()
            tx.close()
        }
    }

    private fun at(
        host: String,
        port: Int,
    ) = InetSocketAddress(host, port)

    /** Sends one datagram of [size] bytes through [this] from [source] to [to]. */
    private fun DatagramIo.sendOne(
        to: InetSocketAddress,
        source: InetSocketAddress? = null,
        size: Int = 10,
        ecn: Ecn = Ecn.NotEct,
    ) {
        PacketBatch(1, 2000).use { b ->
            b.buffer(0).copyFrom(ByteArray(size) { 7 }, 0, 0, size)
            b.setLength(0, size)
            b.setAddress(0, to)
            b.setLocalAddress(0, source)
            b.setEcn(0, ecn)
            assertEquals(1, trySend(b))
        }
    }

    /** What one receive gives: source, address reached (null: not told) and mark of each datagram. */
    private fun DatagramIo.receiveSome(): List<Triple<String, String?, Ecn>> =
        PacketBatch(8).use { b ->
            val n = runBlocking { withTimeout(5.seconds) { receive(b) } }
            List(n) { Triple(text(b.address(it)!!), b.localAddress(it)?.let(::text), b.ecn(it)) }
        }

    private fun text(a: InetSocketAddress) = "${a.ipLiteral()} ${a.port}"

    /** As a real socket on `0.0.0.0` or `::`: any address of the port reaches it, it learns which, and it answers from there. */
    @Test fun aWildcardSocketTakesEveryAddressAndAnswersFromTheOneReached() {
        for (any in listOf("0.0.0.0", "::", "0:0:0:0:0:0:0:0", "::ffff:0.0.0.0")) {
            val net = MemoryNetwork()
            val server = net.open(at(any, 443))
            val own = net.open(at("10.0.0.9", 443))
            val client = net.open(at("10.0.0.1", 5000))
            try {
                for (host in listOf("10.0.0.2", "10.0.0.3", "2001:db8::2")) {
                    client.sendOne(at(host, 443))
                    assertEquals(listOf(Triple("10.0.0.1 5000", "$host 443", Ecn.NotEct)), server.receiveSome(), any)
                    server.sendOne(client.localAddress, source = at(host, 443))
                    assertEquals(listOf(Triple("$host 443", null, Ecn.NotEct)), client.receiveSome(), any)
                }
                client.sendOne(at("10.0.0.9", 443))
                assertEquals(
                    listOf(Triple("10.0.0.1 5000", null, Ecn.NotEct)),
                    own.receiveSome(),
                    "$any: a socket of the address itself is first",
                )
                client.sendOne(at("10.0.0.2", 444))
                assertEquals(1L, net.dropped, "$any: another port")
                server.sendOne(client.localAddress)
                assertEquals("10.0.0.1 443", client.receiveSome().single().first, "$any: no source named, the destination's own host")
            } finally {
                for (s in listOf(server, own, client)) s.close()
            }
        }
    }

    /** `0.0.0.0` as a destination is this host's loopback, never an address of the network. */
    @Test fun whatIsSentToTheUnspecifiedAddressGoesToTheLoopback() {
        val net = MemoryNetwork()
        val client = net.open(at("10.0.0.1", 5000))
        val other = net.open(at("10.0.0.2", 443))
        val loopback = net.open(at("127.0.0.1", 443))
        val wildcard = net.open(at("::", 443))
        try {
            client.sendOne(at("0.0.0.0", 443))
            assertEquals(1, loopback.receiveSome().size)
            client.sendOne(at("::", 443))
            assertEquals("::1 443", wildcard.receiveSome().single().second)
            loopback.close()
            client.sendOne(at("::ffff:0.0.0.0", 443))
            assertEquals("127.0.0.1 443", wildcard.receiveSome().single().second)
            wildcard.close()
            client.sendOne(at("0.0.0.0", 443))
            assertEquals(1L, net.dropped, "nobody on the loopback: the socket at 10.0.0.2 does not get it")
        } finally {
            for (s in listOf(client, other, loopback, wildcard)) s.close()
        }
    }

    @Test fun wildcardPortsAndCuts() {
        val net = MemoryNetwork()
        val any = net.open(at("0.0.0.0", 0))
        val port = any.localAddress.port
        val client = net.open(at("10.0.0.1", 5000))
        try {
            assertFailsWith<IllegalStateException> { net.open(at("::", port)) }
            repeat(3) {
                net.open(at("10.0.0.2", 0)).use { assertTrue(it.localAddress.port != port, "an ephemeral port nobody shadows") }
            }
            net.open(at("10.0.0.2", port)).close() // asked for by number it is there to have
            client.sendOne(at("10.0.0.2", port))
            assertEquals(1, any.receiveSome().size, "and the wildcard socket's again once closed")

            net.cut(at("10.0.0.2", port))
            client.sendOne(at("10.0.0.2", port))
            assertEquals(1L, net.dropped, "one address of the socket went dark")
            any.sendOne(client.localAddress, source = at("10.0.0.2", port))
            assertEquals(2L, net.dropped, "in both directions")
            client.sendOne(at("10.0.0.3", port))
            assertEquals(1, any.receiveSome().size, "the others did not")
            net.cut(any.localAddress)
            client.sendOne(at("10.0.0.3", port))
            assertEquals(3L, net.dropped, "the socket's own address: all of them")
            any.sendOne(client.localAddress)
            assertEquals(4L, net.dropped)
        } finally {
            any.close()
            client.close()
        }
    }

    /** A server on a wildcard address, as most are bound, and a client on one or on its own: each connection keeps the address it was made to. */
    @Test fun quicOverWildcardSockets() =
        runBlocking {
            for ((any, from) in listOf("0.0.0.0" to "0.0.0.0", "::" to "::", "0.0.0.0" to "10.0.0.1")) {
                val net = MemoryNetwork()
                val server =
                    QuicEndpoint.bind(
                        at(any, 443),
                        quicEndpointConfig {
                            this.server = quicServerConfig(serverTls)
                            runtime { io = { net.open(it) } }
                        },
                    )
                val client = QuicEndpoint.bind(at(from, 0), quicEndpointConfig { runtime { io = { net.open(it) } } })
                try {
                    withTimeout(30.seconds) {
                        for (host in listOf("10.0.0.2", "10.0.0.3", "127.0.0.1", "2001:db8::2")) {
                            val c = client.connect(at(host, 443), quicClientConfig(clientTls))
                            val s = server.accept()
                            echo(c, s, 16 * 1024)
                            val path = s.info!!.paths.first()
                            assertEquals("$host 443", text(path.localAddress), "bound to $any")
                            c.close()
                            s.close()
                        }
                    }
                    assertEquals(0L, net.dropped)
                } finally {
                    client.close()
                    server.close()
                }
            }
        }

    private fun caps(
        send: Boolean,
        receive: Boolean,
        batch: Int = 1,
    ) = IoCapabilities(ecnSend = send, ecnReceive = receive, gsoMaxSegments = 1, gro = false, df = false, batch = batch)

    /** A mark crosses only from a socket that marks to one that reads marks, and a receive takes as many datagrams as the socket says. */
    @Test fun capabilitiesCarryMarksAndBatches() {
        for (send in listOf(true, false)) {
            for (receive in listOf(true, false)) {
                val net = MemoryNetwork()
                val tx = net.open(clientAddr, caps(send, receive = false))
                val rx = net.open(serverAddr, caps(send = false, receive, batch = 3))
                try {
                    assertEquals(3, rx.capabilities.value.batch)
                    val marks = listOf(Ecn.Ect0, Ecn.Ce, Ecn.NotEct, Ecn.Ect1)
                    for (m in marks) tx.sendOne(serverAddr, ecn = m)
                    val got = listOf(rx.receiveSome(), rx.receiveSome())
                    assertEquals(listOf(3, 1), got.map { it.size })
                    val seen = if (send && receive) marks else marks.map { Ecn.NotEct }
                    assertEquals(seen, got.flatten().map { it.third }, "sends marks $send, reads them $receive")
                } finally {
                    tx.close()
                    rx.close()
                }
            }
        }
        assertFailsWith<IllegalArgumentException> { MemoryNetwork().open(clientAddr, caps(send = true, receive = true, batch = 0)) }
    }

    /** A datagram too large for the slot costs itself only, first in the batch or later. */
    @Test fun negative_aTooLargeDatagramDoesNotEndTheBatch() {
        val net = MemoryNetwork()
        val tx = net.open(clientAddr)
        val rx = net.open(serverAddr, caps(send = false, receive = false, batch = 8))
        try {
            for (size in listOf(1501, 1, 1501, 2, 1500)) tx.sendOne(serverAddr, size = size)
            assertEquals(3, rx.receiveSome().size)
            assertEquals(2L, net.dropped)
        } finally {
            tx.close()
            rx.close()
        }
    }

    /** ECN validation (RFC 9000 section 13.4.2) succeeds over the network when both sockets carry marks, and fails when one does not. */
    @Test fun ecnIsValidatedOverTheNetwork() =
        runBlocking {
            for (serverReads in listOf(true, false)) {
                val net = MemoryNetwork()
                val server =
                    QuicEndpoint.bind(
                        serverAddr,
                        quicEndpointConfig {
                            this.server = quicServerConfig(serverTls)
                            runtime { io = { net.open(it, caps(send = true, receive = serverReads, batch = 16)) } }
                        },
                    )
                val client =
                    QuicEndpoint.bind(
                        clientAddr,
                        quicEndpointConfig {
                            runtime {
                                io =
                                    { net.open(it, caps(send = true, receive = true, batch = 16)) }
                            }
                        },
                    )
                try {
                    withTimeout(30.seconds) {
                        val c = client.connect(serverAddr, quicClientConfig(clientTls))
                        val s = server.accept()
                        echo(c, s, 256 * 1024)
                        assertEquals(
                            if (serverReads) EcnState.Capable else EcnState.Failed,
                            c.stats.ecnState,
                            "the server reads marks: $serverReads",
                        )
                        c.close()
                        s.close()
                    }
                } finally {
                    client.close()
                    server.close()
                }
            }
        }

    @Test fun openTwiceOnSameAddressFails() {
        val net = MemoryNetwork()
        val io = net.open(clientAddr)
        assertFailsWith<IllegalStateException> { net.open(clientAddr) }
        io.close()
        net.open(clientAddr).close() // the address is free again
    }
}
