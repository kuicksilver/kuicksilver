// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.runtime

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readByte
import io.ktor.utils.io.readFully
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.quic.CapturingLogger
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.KslDatagramIo
import io.kuicksilver.quic.KuicksilverLogger
import io.kuicksilver.quic.LogLevel
import io.kuicksilver.quic.MemoryDatagramIo
import io.kuicksilver.quic.MemoryNetwork
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicLbConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.api.awaitSettled
import io.kuicksilver.quic.api.quietQuic
import io.kuicksilver.quic.api.twoLoopsWithAnAddressEach
import io.kuicksilver.quic.endpoint.LbNullCrypto
import io.kuicksilver.quic.endpoint.QuicLbFixtures
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.sleepForTest
import io.kuicksilver.tls.EarlyDataState
import io.kuicksilver.tls.KslQuicCrypto
import io.kuicksilver.tls.KslUdpSocket
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import kotlinx.io.IOException
import kotlinx.io.readByteArray
import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** A [LoopGroup] over in-memory sockets (all platforms): it comes up whole and goes down whole. */
@OptIn(
    ExperimentalKuicksilverApi::class,
    DelicateKuicksilverApi::class,
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
    kotlin.concurrent.atomics.ExperimentalAtomicApi::class,
    kotlinx.coroutines.ExperimentalCoroutinesApi::class,
)
class LoopGroupTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Each test starts with no nonce space of an earlier one (and frees their plaintext keys). */
    @kotlin.test.AfterTest fun forgetNonceSpaces() =
        io.kuicksilver.quic.endpoint.QuicLbNonceSpaces
            .forgetForTest()

    private class FailingIo(
        val inner: MemoryDatagramIo,
    ) : DatagramIo by inner {
        @Volatile var fail = false

        override suspend fun receive(into: PacketBatch): Int {
            val n = inner.receive(into)
            if (fail) throw IOException("recvmsg: EBADF")
            return n
        }
    }

    private val serverAddr = InetSocketAddress("10.0.0.2", 2222)
    private val otherAddr = InetSocketAddress("10.0.0.3", 2222)
    private val clientAddr = InetSocketAddress("10.0.0.1", 1111)

    private fun configWith(log: KuicksilverLogger? = null) =
        QuicEndpointConfig
            .Builder()
            .apply {
                server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                runtime { crypto = NullCryptoProvider }
                twoLoopsWithAnAddressEach()
                log?.let { observability { logger = it } }
            }.build()

    private val config = configWith()

    private fun client(io: DatagramIo) =
        QuicEndpointConfig
            .Builder()
            .apply {
                runtime { crypto = NullCryptoProvider }
                runtime { this.io = { io } }
            }.build()

    private val clientConfig = QuicClientConfig.Builder(CoreFixtures.client()).build()

    /**
     * RFC 9000 section 8.1.3 across loops: the loops of a group count time from one origin, so the address tokens they
     * share (one instance, LoopGroup.create) age a token minted on one loop by the same clock on the loop it comes back
     * to. Before, each loop counted from its own construction: a loop built later saw a token of an earlier one as
     * issued in the future (refused beyond the slack) and one of a later loop as younger than it was.
     */
    @Test fun negative_theLoopsOfAGroupShareOneClockOrigin() =
        runBlocking {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                val built = ArrayList<EndpointLoop>()
                val group = LoopGroup.create(config, listOf(net.open(serverAddr), net.open(otherAddr)), eachBuilt = { built += it })
                try {
                    assertEquals(2, built.size)
                    for (loop in built) assertEquals(group.clockOrigin, loop.clockOrigin, "loop ${loop.index}")
                    // one address-token state, fed marks of one origin
                    val tokens = built.map { it.core.addressTokens }
                    assertNotNull(tokens[0])
                    assertTrue(tokens.all { it === tokens[0] })
                } finally {
                    group.close()
                }
            }
        }

    /**
     * The other half of [negative_theLoopsOfAGroupShareOneClockOrigin]: a Retry token minted on one loop at that loop's
     * clock opens on the other at its clock, and ages to the same edge there (RFC 9000 section 8.1.3; 10 s, the
     * default): valid at the lifetime, expired one nanosecond after it. The marks are taken from the loops' own clocks,
     * then moved by fixed amounts, so no test timing decides the edge.
     */
    @Test fun negative_aTokenOfOneLoopExpiresAtTheSameEdgeOnAnother() =
        runBlocking {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                val built = ArrayList<EndpointLoop>()
                val group = LoopGroup.create(config, listOf(net.open(serverAddr), net.open(otherAddr)), eachBuilt = { built += it })
                try {
                    val tokens = assertNotNull(built[0].core.addressTokens)
                    val client = InetSocketAddress("10.0.0.7", 4000)
                    val odcid =
                        io.kuicksilver.quic.wire
                            .ConnectionId(ByteArray(8) { 1 })
                    val scid =
                        io.kuicksilver.quic.wire
                            .ConnectionId(ByteArray(8) { 2 })
                    val minted = built[0].now()
                    val token = assertNotNull(tokens.mint(odcid, scid, client, 1, minted))
                    val other = assertNotNull(built[1].core.addressTokens)

                    fun checkAt(at: io.kuicksilver.quic.TimeMark): io.kuicksilver.quic.endpoint.TokenCheck {
                        val b =
                            io.kuicksilver.native.PacketBuffer
                                .of(token)
                        try {
                            return other.check(b, 0, token.size, client, 1, at)
                        } finally {
                            b.close()
                        }
                    }
                    val later = built[1].now()
                    assertTrue(later.nanos >= minted.nanos, "the other loop's clock is behind the first's: $later < $minted")
                    assertIs<io.kuicksilver.quic.endpoint.TokenCheck.Valid>(checkAt(later), "on the other loop, at its clock")
                    val edge = io.kuicksilver.quic.TimeMark(minted.nanos + 10.seconds.inWholeNanoseconds)
                    assertIs<io.kuicksilver.quic.endpoint.TokenCheck.Valid>(checkAt(edge), "at the lifetime")
                    assertEquals(
                        io.kuicksilver.quic.endpoint.TokenCheck.Expired,
                        checkAt(io.kuicksilver.quic.TimeMark(edge.nanos + 1)),
                        "one nanosecond after it",
                    )
                } finally {
                    group.close()
                }
            }
        }

    /**
     * A caller's socket with no DF for IPv4 under loops > 1: the dispatcher's wrappers forward [io.kuicksilver.quic.DfFamilyRestricted],
     * so each loop drops IPv4 Initials before any state, as a single loop does.
     */
    @Test fun loopsAboveOneForwardTheFamilyWithoutDf() =
        runBlocking {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                val server =
                    QuicEndpoint.bind(
                        serverAddr,
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                                runtime { crypto = NullCryptoProvider }
                                loops = 2
                                runtime { io = { at -> NoDfV4(net.open(at)) } }
                            }.build(),
                    )
                val client = QuicEndpoint.bind(clientAddr, client(net.open(clientAddr)))
                try {
                    assertEquals(io.kuicksilver.quic.IpFamily.V4, server.noDontFragmentFamily)
                    kotlin.test.assertFails {
                        client.connect(
                            serverAddr,
                            QuicClientConfig
                                .Builder(CoreFixtures.client())
                                .apply { quic = io.kuicksilver.quic.quicConfig { handshakeTimeout = 1.seconds } }
                                .build(),
                        )
                    }
                    assertEquals(0, server.stats.connectionsCreated, "no state for an IPv4 Initial")
                    assertTrue(server.stats.datagramsDroppedStateless > 0)
                } finally {
                    client.close()
                    server.close()
                }
            }
        }

    /** A shared socket that skipped a slot for want of DF and then threw: the loop's sender still takes that refusal. */
    @Test fun aSerializedSenderTakesTheRefusalsOfASendThatThrew() =
        runBlocking {
            val net = MemoryNetwork()
            val io = net.open(serverAddr)
            val sender = SerializedSender(io, kotlinx.coroutines.sync.Mutex())
            val batch = PacketBatch(1)
            try {
                batch.buffer(0).copyFrom(ByteArray(10), 0, 0, 10)
                batch.setLength(0, 10)
                batch.setAddress(0, clientAddr)
                io.refuseThenThrow = true
                kotlin.test.assertFails { sender.trySend(batch) }
                assertEquals(listOf(clientAddr), sender.takeDfRefusals(), "taken although the send threw")
                io.refuseThenThrow = true
                kotlin.test.assertFails { sender.send(batch) }
                assertEquals(listOf(clientAddr), sender.takeDfRefusals(), "the suspending send too")
            } finally {
                batch.close()
                io.close()
            }
        }

    /** Binds the group of [config] on [local] with accelerated sockets that are not granted [withheld]; what it fails with. */
    private suspend fun bindFailure(
        local: InetSocketAddress,
        withheld: Int = 0,
        configure: QuicEndpointConfig.Builder.() -> Unit = {},
    ): Pair<Throwable, List<String>> {
        val log = CapturingLogger()
        val real = KslDatagramIo.socketOpener
        KslDatagramIo.socketOpener = { a, f, failed -> real(a, f and withheld.inv(), failed) }
        KslDatagramIo.resetFallbackWarningForTest() // once per process: a line of this bind must not go unseen
        try {
            val used = configWith(log).toBuilder().apply(configure).build()
            val e = assertFails { QuicEndpoint.bind(local, used).closeAndJoin() }
            return e to log.lines.map { it.message }
        } finally {
            KslDatagramIo.socketOpener = real
            KslDatagramIo.resetFallbackWarningForTest()
        }
    }

    /** A group without a socket fails with the reason it got none, and logs no fallback, for it has none. */
    @Test fun loopsAboveOneWithoutTheAcceleratedSocketNamesTheReason() =
        runBlocking {
            val loopback = InetSocketAddress("127.0.0.1", 0)
            val wildcard = InetSocketAddress("0.0.0.0", 0)
            val prefix = "loops > 1 needs the accelerated transport, which cannot serve "

            val reasons = ArrayList<String>()
            val realReason = KslDatagramIo.unsupportedReason
            KslDatagramIo.unsupportedReason = { "probe refused" }
            try {
                val (e, lines) = bindFailure(loopback)
                assertTrue(assertIs<UnsupportedOperationException>(e).message!!.startsWith(prefix), e.message)
                assertEquals(emptyList(), lines)
                reasons += e.message!!.substringAfter(": ")
            } finally {
                KslDatagramIo.unsupportedReason = realReason
            }
            if (KslUdpSocket.supported) {
                val noDf = bindFailure(loopback, withheld = KslUdpSocket.DF)
                val noInet = bindFailure(wildcard, withheld = KslUdpSocket.INET) { wildcardIpv4Only = true }
                for ((e, lines) in listOf(noDf, noInet)) {
                    assertTrue(assertIs<UnsupportedOperationException>(e).message!!.startsWith(prefix), e.message)
                    assertEquals(emptyList(), lines)
                    reasons += e.message!!.substringAfter(": ")
                }
                assertEquals("the system granted the accelerated UDP socket no Don't Fragment", reasons[1])
                assertEquals("the loaded libksl cannot open 0.0.0.0 for IPv4 alone", reasons[2])
            }
            assertEquals("the accelerated UDP socket is unavailable in this process (probe refused)", reasons[0])
        }

    /** An address that does not resolve and a refused bind are an IOException, not a missing transport. */
    @Test fun negative_aGroupOnAnAddressItCannotBindFailsWithTheBindsError() =
        runBlocking<Unit> {
            if (!KslUdpSocket.supported) return@runBlocking
            val real = KslDatagramIo.addressResolver
            KslDatagramIo.addressResolver = { null }
            try {
                val (e, lines) = bindFailure(InetSocketAddress("127.0.0.1", 0))
                assertTrue("could not be resolved" in assertIs<IOException>(e).message!!, e.message)
                assertEquals(emptyList(), lines)
            } finally {
                KslDatagramIo.addressResolver = real
            }
            val held = KslDatagramIo.open(InetSocketAddress("127.0.0.1", 0))!!
            try {
                val (e, lines) = bindFailure(InetSocketAddress("127.0.0.1", held.localAddress.port))
                assertIs<IOException>(e)
                assertEquals(emptyList(), lines)
            } finally {
                held.close()
            }
        }

    /**
     * Without the SO_REUSEPORT grant (Darwin, Windows, a seccomp filter) no second socket is bound on the port: the first one is
     * shared by the loops in process, and the group serves.
     */
    @Test fun loopsAboveOneWithoutReusePortGrantShareOneSocket() =
        runBlocking {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                val first = net.open(serverAddr)
                var opened = 0
                val group =
                    LoopGroup.bindWith(serverAddr, config) { at ->
                        opened++
                        LoopGroup.SharedPortSocket(if (opened == 1) first else net.open(at), reusePort = false)
                    } as LoopGroup
                val client = QuicEndpoint.bind(clientAddr, client(net.open(clientAddr)))
                try {
                    assertEquals(1, opened, "no second bind without the grant")
                    assertTrue(group.dispatcherForTest()?.io === first, "the loops share the first socket")
                    val accepted = async { group.accept() }
                    client.connect(serverAddr, clientConfig)
                    withTimeout(5.seconds) { accepted.await() }
                } finally {
                    client.close()
                    group.closeAndJoin()
                }
                assertTrue(first.closed, "the socket closed with the group")
            }
        }

    @Test fun aDatagramForAnotherLoopBeforeStartupDoesNotKillTheGroup() =
        runBlocking {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                val io0 = net.open(serverAddr)
                val io1 = net.open(otherAddr)
                // a short-header datagram whose connection ID names loop 1 is already waiting on loop 0's socket
                val dgram = ByteArray(100)
                dgram[0] = 0x40
                dgram[1] = 0x01
                dgram[2] = 0x01
                io0.inbox.trySend(dgram to InetSocketAddress("10.0.0.9", 9999))
                val group =
                    LoopGroup.create(config, listOf(io0, io1)) {
                        withTimeoutOrNull(500.milliseconds) { while (!io0.inbox.isEmpty) delay(5) }
                        delay(100)
                    } // give a loop that runs too early the time to take it
                val client = QuicEndpoint.bind(clientAddr, client(net.open(clientAddr)))
                try {
                    val accepted = async { group.accept() }
                    client.connect(serverAddr, clientConfig)
                    withTimeout(5.seconds) { accepted.await() }
                    Unit
                } finally {
                    client.close()
                    group.close()
                }
            }
        }

    /** The second socket on a port shared with SO_REUSEPORT: it sends with [real]'s address and receives nothing (the kernel hashed the flow onto [real]). */
    private class SharedPortTwin(
        val real: MemoryDatagramIo,
    ) : DatagramIo by real {
        private val failure = kotlinx.coroutines.CompletableDeferred<Throwable>()

        override suspend fun receive(into: PacketBatch): Int = throw failure.await()

        /** The twin's receive fails with [e], as a socket error would. */
        fun failWith(e: Throwable) {
            failure.complete(e)
        }

        override fun close() {}
    }

    /** A loops=2 group of [net] whose preferred address [pref] is [real] on loop [owner] and a [SharedPortTwin] of it on the other loop. */
    private suspend fun groupWithPreferred(
        net: MemoryNetwork,
        pref: InetSocketAddress,
        real: MemoryDatagramIo,
        twin: SharedPortTwin,
        owner: Int,
        log: KuicksilverLogger? = null,
    ): LoopGroup {
        val withPreferred =
            QuicEndpointConfig
                .Builder()
                .apply {
                    server =
                        QuicServerConfig
                            .Builder(CoreFixtures.server())
                            .apply { preferredAddress = io.kuicksilver.quic.PreferredAddress(pref, null) }
                            .build()
                    runtime { crypto = NullCryptoProvider }
                    twoLoopsWithAnAddressEach()
                    log?.let { observability { logger = it } }
                }.build()
        val preferred = if (owner == 0) listOf(listOf<DatagramIo>(real), listOf(twin)) else listOf(listOf(twin), listOf(real))
        return LoopGroup.create(withPreferred, listOf(net.open(serverAddr), net.open(otherAddr)), preferred = preferred)
    }

    @Test fun preferredFailureOnOneLoopTakesThePreferredAddressDownGroupWide() =
        runBlocking {
            withTimeout(30.seconds) {
                // the connection is loop 0's; its client's probe toward the preferred address is held back. Loop 0's preferred socket fails:
                // the whole group stops serving the address, so loop 1's preferred socket (where the kernel hashes the probes) no longer
                // forwards them for loop 0 to answer from its main socket (a validation the client could never use, RFC 9000 section 9.6.1).
                // The probe fails and the connection stays on the original address
                val net = MemoryNetwork()
                val pref = InetSocketAddress("10.0.0.4", 4433)
                val real = net.open(pref)
                val twin = SharedPortTwin(real)
                val log = CapturingLogger()
                val group = groupWithPreferred(net, pref, real, twin, owner = 1, log = log)

                val released = kotlinx.coroutines.CompletableDeferred<Unit>()
                val probed = kotlinx.coroutines.CompletableDeferred<Unit>()
                net.lose = { _, to, _ ->
                    val held = !released.isCompleted && to == pref
                    if (held) probed.complete(Unit)
                    held
                }
                val client = QuicEndpoint.bind(clientAddr, client(net.open(clientAddr)))
                try {
                    val accepted = async { group.accept() }
                    val c = client.connect(serverAddr, clientConfig) // loop 0's socket: the connection is loop 0's
                    val events =
                        kotlinx.coroutines.channels.Channel<io.kuicksilver.quic.PathEvent>(
                            kotlinx.coroutines.channels.Channel.UNLIMITED,
                        )
                    val collector =
                        launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) { c.pathEvents.collect { events.send(it) } }
                    val s = accepted.await()
                    probed.await() // the client probes the preferred address; held back
                    twin.failWith(io.kuicksilver.quic.SocketDefunctException("gone", 9))
                    while (group.stats.preferredAddressFailures < 1 || !real.closed) delay(5)
                    assertEquals(1L, group.stats.preferredAddressFailures, "one failure for the group")
                    log.assertLogged(LogLevel.Warn, "the preferred-address socket", "no longer offering the preferred address")
                    released.complete(Unit)
                    val failed =
                        withTimeout(20.seconds) {
                            var e: io.kuicksilver.quic.PathEvent
                            do e = events.receive() while (e !is io.kuicksilver.quic.PathEvent.Failed)
                            e
                        }
                    assertEquals(pref, failed.path.remoteAddress, "the preferred probe failed, not the original path")
                    val st = c.openBidi()
                    st.output.writeFully(ByteArray(20_000) { 7 })
                    st.output.flushAndClose()
                    val got =
                        s
                            .acceptStream()
                            .input
                            .readBuffer()
                            .readByteArray()
                    assertEquals(20_000, got.size, "data over the original path")
                    assertEquals(serverAddr, (c as ConnectionRuntime).core.path.remote, "still on the original address")
                    collector.cancel()
                    c.close()
                } finally {
                    client.close()
                    group.close()
                }
            }
        }

    @Test fun preferredFailureOnOneLoopClosesConnectionsMovedThereOnTheOtherLoop() =
        runBlocking {
            withTimeout(30.seconds) {
                // the connection is loop 1's and moved to the preferred address, which the kernel hashes onto loop 0's socket; that
                // socket fails: the group-wide degrade closes the moved connection on the healthy loop 1 as well
                val net = MemoryNetwork()
                val pref = InetSocketAddress("10.0.0.4", 4433)
                val real = net.open(pref)
                val twin = SharedPortTwin(real)
                val log = CapturingLogger()
                val group = groupWithPreferred(net, pref, real, twin, owner = 0, log = log)
                val client = QuicEndpoint.bind(clientAddr, client(net.open(clientAddr)))
                try {
                    val accepted = async { group.accept() }
                    val c = client.connect(otherAddr, clientConfig) // loop 1's socket: the connection is loop 1's
                    val s = accepted.await()
                    val loop1 = group.loopForTest(1).core
                    while (loop1
                            .connections()
                            .single()
                            .path.socket != io.kuicksilver.quic.PREFERRED_SOCKET
                    ) {
                        delay(5)
                    }
                    real.failWith(io.kuicksilver.quic.SocketDefunctException("gone", 9))
                    withTimeout(10.seconds) { s.closed.await() }
                    assertEquals(1L, group.stats.preferredAddressFailures)
                    log.assertLogged(LogLevel.Warn, "the preferred-address socket", "no longer offering the preferred address")
                    c.close()
                } finally {
                    client.close()
                    group.close()
                }
            }
        }

    @Test fun movedConnectionOnAnotherLoopsPreferredSocketIsForwardedAsPreferred() =
        runBlocking {
            withTimeout(30.seconds) {
                // the connection lives on loop 1; its client moves to the preferred address, which the kernel hashes onto loop 0's
                // preferred socket: loop 0 forwards the datagrams with their socket kind, loop 1 handles them as the preferred path
                val net = MemoryNetwork()
                val pref = InetSocketAddress("10.0.0.4", 4433)
                val pref0 = net.open(pref)
                val withPreferred =
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            server =
                                QuicServerConfig
                                    .Builder(CoreFixtures.server())
                                    .apply { preferredAddress = io.kuicksilver.quic.PreferredAddress(pref, null) }
                                    .build()
                            runtime { crypto = NullCryptoProvider }
                            twoLoopsWithAnAddressEach()
                        }.build()
                val group =
                    LoopGroup.create(
                        withPreferred,
                        listOf(net.open(serverAddr), net.open(otherAddr)),
                        preferred = listOf(listOf(pref0), listOf(SharedPortTwin(pref0))),
                    )
                val client = QuicEndpoint.bind(clientAddr, client(net.open(clientAddr)))
                try {
                    val accepted = async { group.accept() }
                    val c = client.connect(otherAddr, clientConfig) // loop 1's socket: the connection is loop 1's
                    val s = accepted.await()
                    while (c.paths.singleOrNull()?.let {
                            it.remoteAddress == pref &&
                                it.state.value == io.kuicksilver.quic.PathState.Validated
                        } !=
                        true
                    ) {
                        kotlinx.coroutines.yield()
                    }
                    val st = c.openBidi()
                    st.output.writeFully(ByteArray(20_000) { 7 })
                    st.output.flushAndClose()
                    val got =
                        s
                            .acceptStream()
                            .input
                            .readBuffer()
                            .readByteArray()
                    assertEquals(20_000, got.size, "data over the forwarded preferred path")
                    assertTrue(group.forwardedForTest(1) > 0, "loop 0 forwarded the preferred-socket datagrams to loop 1")
                    // the server's device sleeps past the idle timeout, and the first thing loop 1 does then is to take a
                    // forwarded packet the client sent meanwhile: it keeps the connection
                    val after = c.openUni()
                    s.sleepForTest(1.hours, c)
                    after.output.writeFully(ByteArray(1) { 7 })
                    after.output.flush()
                    assertEquals(7, s.acceptStream().input.readByte())
                    s.openUni()
                    assertEquals(1, group.connectionsPerLoopForTest()[1])
                    assertEquals(
                        io.kuicksilver.quic.PREFERRED_SOCKET,
                        group
                            .loopForTest(1)
                            .core
                            .connections()
                            .single()
                            .path.socket,
                        "handled as the preferred path",
                    )
                    c.close()
                } finally {
                    client.close()
                    group.close()
                }
            }
        }

    /** A client connection of a group with a socket per loop: it lives on loop 1, whose socket is [otherAddr]. */
    private suspend fun withGroupClient(
        cfg: QuicEndpointConfig = config,
        preferred: (MemoryNetwork) -> List<List<DatagramIo>> = { emptyList() },
        block: suspend (net: MemoryNetwork, group: LoopGroup, c: io.kuicksilver.quic.QuicConnection, token: ByteArray) -> Unit,
    ) = withTimeout(30.seconds) {
        val net = MemoryNetwork()
        val group = LoopGroup.create(cfg, listOf(net.open(serverAddr), net.open(otherAddr)), preferred = preferred(net))
        val server =
            QuicEndpoint.bind(
                resetFrom,
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                        runtime { crypto = NullCryptoProvider }
                        runtime { io = { net.open(it) } }
                    }.build(),
            )
        try {
            coroutineScope {
                val accepted = async { server.accept() }
                val c = group.connect(resetFrom, clientConfig) // round-robin from loop 1
                val s = accepted.await()
                assertEquals(listOf(0, 1), group.connectionsPerLoopForTest().toList(), "the connection lives on loop 1")
                block(net, group, c, assertNotNull((s as ConnectionRuntime).core.cids.localToken(0), "the server's reset token"))
            }
        } finally {
            server.close()
            group.close()
        }
    }

    private val resetFrom = InetSocketAddress("10.0.7.7", 443)

    /** A Stateless Reset shaped as a short header to [dcid] (RFC 9000 section 10.3), or as another version's long header. */
    private fun resetTo(
        dcid: ByteArray,
        token: ByteArray,
        long: Boolean = false,
    ): ByteArray {
        val b = ByteArray(48) { (it * 37 + 11).toByte() }
        if (long) {
            byteArrayOf(0xc0.toByte(), 0x7a, 0x7a, 0x7a, 0x7a, 0xff.toByte()).copyInto(b)
        } else {
            b[0] = 0x4b
            dcid.copyInto(b, 1)
        }
        token.copyInto(b, b.size - 16)
        return b
    }

    private suspend fun idOf(
        group: LoopGroup,
        loop: Int,
    ): ByteArray =
        withContext(group.loopForTest(loop).dispatcher) {
            group
                .loopForTest(loop)
                .core.route
                .newCid(kotlin.random.Random(1), client = false)
                .toByteArray()
        }

    /**
     * RFC 9000 section 10.3.1 with a socket per loop: a Stateless Reset names no connection ID of ours, so the kernel may hand it
     * to any loop's socket. Whatever its random ID looks like there, it reaches the connection whose peer's token it ends with.
     */
    @Test fun aStatelessResetOnAnotherLoopsSocketEndsItsConnection() =
        runBlocking {
            for (shape in listOf("an ID of the loop it arrives on", "an ID of the connection's loop", "no loop's ID", "a long header")) {
                withGroupClient { net, group, c, token ->
                    val dcid =
                        when (shape) {
                            "an ID of the loop it arrives on" -> idOf(group, 0)
                            "an ID of the connection's loop" -> idOf(group, 1)
                            else -> ByteArray(8) { 0xee.toByte() }
                        }
                    net.deliver(resetFrom, serverAddr, resetTo(dcid, token, long = shape == "a long header"))
                    val why = withTimeoutOrNull(5.seconds) { c.closed.await() }
                    assertIs<QuicException.ConnectionLost.StatelessReset>(why, shape)
                    assertEquals(0L, group.stats.statelessResets, "$shape: no reset in answer")
                    val st = group.statsForTest()[0]
                    assertEquals(0L, st.datagramsDroppedStateless + st.datagramsDroppedUndecryptable, "$shape: handed over, not dropped")
                }
            }
        }

    /** The preferred address has a socket per loop too. */
    @Test fun aStatelessResetOnAnotherLoopsPreferredSocketEndsItsConnection() =
        runBlocking {
            val pref = InetSocketAddress("10.0.0.4", 4433)
            val withPreferred =
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        server =
                            QuicServerConfig
                                .Builder(CoreFixtures.server())
                                .apply { preferredAddress = io.kuicksilver.quic.PreferredAddress(pref, null) }
                                .build()
                        runtime { crypto = NullCryptoProvider }
                        loops = 2
                    }.build()
            withGroupClient(
                withPreferred,
                { net -> net.open(pref).let { listOf(listOf(it), listOf(SharedPortTwin(it))) } },
            ) { net, _, c, token ->
                net.deliver(resetFrom, pref, resetTo(ByteArray(8) { 0xee.toByte() }, token))
                assertIs<QuicException.ConnectionLost.StatelessReset>(withTimeoutOrNull(5.seconds) { c.closed.await() })
            }
        }

    /**
     * RFC 9000 section 10.3.1: the token counts only from an address the connection sends to. The loop that has the token
     * checks that, so a copy from elsewhere ends nothing; and once the connection is gone its token names no loop.
     */
    @Test fun negative_aTokenFromAnotherAddressEndsNoConnectionOfAnotherLoop() =
        runBlocking {
            withGroupClient { net, group, c, token ->
                val dcid = idOf(group, 1)
                net.deliver(InetSocketAddress("10.0.7.8", 443), serverAddr, resetTo(ByteArray(8) { 0xee.toByte() }, token))
                while (group.forwardedForTest(1) < 1L) kotlinx.coroutines.yield()
                val st = c.openBidi() // the connection's loop took the copy, then this
                assertTrue(!c.closed.isCompleted)
                st.reset(0)
                net.deliver(resetFrom, serverAddr, resetTo(dcid, token))
                assertIs<QuicException.ConnectionLost.StatelessReset>(withTimeoutOrNull(5.seconds) { c.closed.await() })
                while (group.connectionsPerLoopForTest()[1] != 0) kotlinx.coroutines.yield()
                val before = group.forwardedForTest(1)
                net.deliver(resetFrom, serverAddr, resetTo(ByteArray(8) { 0xee.toByte() }, token))
                while (group.statsForTest()[0].datagramsDroppedStateless < 1L) kotlinx.coroutines.yield()
                assertEquals(before, group.forwardedForTest(1), "nobody's token: dropped where it arrived")
            }
        }

    @Test fun forwardedPreferredDatagramIsDroppedOnceThePreferredAddressIsDown() =
        runBlocking {
            withTimeout(30.seconds) {
                // a datagram another loop forwarded from its preferred socket before the address went down: no preferred socket is left
                // to answer from, and the main one must not (the client would validate a path it can never use); dropped and counted
                val net = MemoryNetwork()
                val group = LoopGroup.create(config, listOf(net.open(serverAddr), net.open(otherAddr)))
                try {
                    val loop = group.loopForTest(0)
                    loop.forward(
                        EndpointLoop.Forwarded(
                            ByteArray(30) { 0x40 },
                            clientAddr,
                            io.kuicksilver.quic.Ecn.NotEct,
                            asReceived = false,
                            socket = io.kuicksilver.quic.PREFERRED_SOCKET,
                        ),
                    )
                    withTimeout(10.seconds) { while (loop.forwardedCount.load() < 1) delay(10) }
                    val dropped = kotlinx.coroutines.withContext(loop.dispatcher) { loop.core.droppedPreferredDown }
                    assertEquals(1L, dropped)
                } finally {
                    group.close()
                }
            }
        }

    @Test fun forwardedBurstDoesNotMonopoliseTheLoop() =
        runBlocking {
            withTimeout(30.seconds) {
                // forwarded datagrams are processed in batches with admission, flush and a yield between them
                val net = MemoryNetwork()
                val group = LoopGroup.create(config, listOf(net.open(serverAddr), net.open(otherAddr)))
                try {
                    val loop = group.loopForTest(0)
                    val before = loop.afterReceiveCount
                    var handledFirst = -1L
                    kotlinx.coroutines.withContext(loop.dispatcher) {
                        repeat(1000) {
                            loop.forward(
                                EndpointLoop.Forwarded(
                                    ByteArray(30) {
                                        0x40
                                    },
                                    clientAddr,
                                    io.kuicksilver.quic.Ecn.NotEct,
                                    asReceived = false,
                                ),
                            )
                        }
                        // behind them in the loop's queue: other work, as a timer or an application's call
                        launch { handledFirst = loop.forwardedCount.load() }
                    } // queued while the loop is busy: all 1000 wait at once
                    assertTrue(
                        handledFirst in 0..2L * EndpointLoop.FORWARD_BATCH,
                        "the loop's other work ran after $handledFirst of 1000 forwarded datagrams",
                    )
                    withTimeout(10.seconds) { while (loop.forwardedCount.load() < 1000) delay(10) }
                    val rounds = loop.afterReceiveCount - before
                    assertTrue(
                        rounds >= 1000 / EndpointLoop.FORWARD_BATCH,
                        "admission + flush ran after every batch of forwarded datagrams: $rounds rounds for 1000",
                    )
                } finally {
                    group.close()
                }
            }
        }

    /**
     * The forwarded queue takes part in the drain before an idle close (RFC 9000 section 10.1): a datagram handed to the
     * forward loop while it waits in its receive leaves the channel at once, before it is processed, so the channel looks
     * empty; the round still waits for it, counted until processed.
     */
    @Test fun aForwardedDatagramNotYetProcessedHoldsTheDrainRound(): Unit =
        runBlocking {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                val group = LoopGroup.create(config, listOf(net.open(serverAddr), net.open(otherAddr)))
                try {
                    val loop = group.loopForTest(0)

                    fun junk() =
                        EndpointLoop.Forwarded(ByteArray(30) { 0x40 }, clientAddr, io.kuicksilver.quic.Ecn.NotEct, asReceived = false)
                    assertTrue(loop.forward(junk()))
                    // processed: the forward loop waits in its receive again
                    withTimeout(10.seconds) { while (loop.forwardedCount.load() < 1) kotlinx.coroutines.yield() }
                    val round =
                        kotlinx.coroutines.withContext(loop.dispatcher) {
                            assertTrue(loop.forward(junk())) // handed over; the forward loop runs only after this block
                            loop.drainRoundWanted = true
                            loop.startDrainRound()
                            assertTrue(loop.forwardDrainServed < loop.drainRound, "the round waits for the forwarded datagram")
                            loop.drainRound
                        }
                    withTimeout(10.seconds) {
                        while (kotlinx.coroutines.withContext(loop.dispatcher) { loop.forwardDrainServed } < round) {
                            kotlinx.coroutines.yield()
                        }
                    }
                } finally {
                    group.close()
                }
            }
        }

    /** A datagram for another loop whose queue does not take it (full, or closed under a closing loop) counts as a queue drop. */
    @Test fun aForwardedDatagramTheOwnerCannotTakeCountsAsAQueueDrop() =
        runBlocking {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                val io1 = net.open(otherAddr)
                val group = LoopGroup.create(config, listOf(net.open(serverAddr), io1))
                try {
                    group.loopForTest(0).forwarded.close()
                    group.misrouteForTest(from = 1, to = 0) // every datagram of loop 1's socket goes to loop 0's queue
                    repeat(10) { io1.inbox.trySend(ByteArray(100) { 0x40 } to clientAddr) }
                    withTimeout(5.seconds) { while (group.stats.datagramsDroppedQueue < 10L) delay(10) }
                    assertEquals(10L, group.stats.datagramsDroppedQueue, "${group.stats}")
                } finally {
                    group.close()
                }
            }
        }

    @Test fun oneFailedLoopClosesTheWholeGroup() =
        runBlocking {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                val io0 = net.open(serverAddr)
                val io1 = FailingIo(net.open(otherAddr))
                val log = CapturingLogger()
                val group = LoopGroup.create(configWith(log), listOf(io0, io1))
                try {
                    io1.fail = true
                    io1.inner.inbox.trySend(ByteArray(10) to clientAddr) // loop 1's socket dies
                    assertFailsWith<QuicException.EndpointClosing> { withTimeout(5.seconds) { group.accept() } }
                    repeat(2) {
                        assertFailsWith<QuicException.EndpointClosing>("connect $it (round-robin over both loops)") {
                            withTimeout(2.seconds) { group.connect(clientAddr, clientConfig) }
                        }
                    }
                    log.assertLogged(LogLevel.Error, "loop 1: transport failed; closing the endpoint", "recvmsg: EBADF")
                } finally {
                    group.close()
                }
            }
        }

    /** Holds a loop's first datagrams until [held] have arrived, then hands them over in one receive round: every Initial is admitted before any handshake completes. */
    private class HoldIo(
        private val inner: MemoryDatagramIo,
        private val held: Int,
        /** Also held until this is true: the other loop's Initials arrived too (both loops admit theirs at once). */
        private val alsoUntil: () -> Boolean = { true },
    ) : DatagramIo by inner {
        private var released = false

        override suspend fun receive(into: PacketBatch): Int {
            if (released) return inner.receive(into)
            while (inner.received < held || !alsoUntil()) delay(5)
            released = true
            var n = 0
            repeat(held) { n += inner.receive(into) }
            return n
        }
    }

    /** Each receive waits [by] first: a client that reads what the server sent later than the server's own state shows it. */
    private class SlowIo(
        private val inner: DatagramIo,
        private val by: kotlin.time.Duration,
    ) : DatagramIo by inner {
        override suspend fun receive(into: PacketBatch): Int {
            delay(by)
            return inner.receive(into)
        }
    }

    /**
     * [perLoop] clients on each of the group's two sockets handshake at once while nobody calls accept() (as a busy
     * application's accept loop lags behind a burst): returns the clients' outcomes (a connection still open, or the
     * error that closed it) and the group-wide count of connections waiting for accept(), read once every handshake was
     * decided on the server's side and every refused client has learnt it.
     */
    private suspend fun burst(
        acceptQueue: Int,
        perLoop: Int,
        clientReceiveDelay: kotlin.time.Duration = kotlin.time.Duration.ZERO,
        releaseTogether: Boolean = false,
        afterBurst: suspend (LoopGroup, MemoryNetwork) -> Unit = { _, _ -> },
    ): Pair<List<Any?>, Int> =
        kotlinx.coroutines.coroutineScope {
            val net = MemoryNetwork()
            val cfg =
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                        runtime { crypto = NullCryptoProvider }
                        twoLoopsWithAnAddressEach()
                        this.acceptQueue = acceptQueue
                    }.build()
            val sockets = listOf(net.open(serverAddr), net.open(otherAddr))
            val together = { !releaseTogether || sockets.all { it.received >= perLoop } }
            val group = LoopGroup.create(cfg, sockets.map { HoldIo(it, perLoop, together) })
            val clients =
                (1..2 * perLoop).map { i ->
                    val io = net.open(InetSocketAddress("10.0.1.$i", 1000 + i))
                    val read = if (clientReceiveDelay > kotlin.time.Duration.ZERO) SlowIo(io, clientReceiveDelay) else io
                    QuicEndpoint.bind(io.localAddress, client(read))
                }
            try {
                val connects =
                    clients
                        .mapIndexed { i, ep ->
                            async {
                                try {
                                    ep.connect(if (i % 2 == 0) serverAddr else otherAddr, clientConfig)
                                } catch (e: QuicException.ConnectionLost) {
                                    e
                                }
                            }
                        }.awaitAll()
                // states that stay, never an instant, counted once per client: a client is decided when it ended on its own
                // side (its connect failed, or its connection closed: refused at its Initial or at its handshake's completion)
                // or when a server connection from its address was handed to the accept queue and lives there (handedOff is
                // also set on one refused at completion because the queue was full: that one closes, and its client is
                // decided once it learnt the refusal). Refusals are not counted on the server's side: a client refused at
                // its Initial may retransmit it and be refused again. A slow host only takes longer to get there
                val loops = (0..1).map { group.loopForTest(it) }

                suspend fun handedOffFrom(): Set<InetSocketAddress> =
                    loops.flatMapTo(HashSet()) { l ->
                        kotlinx.coroutines.withContext(l.dispatcher) {
                            l.runtimes.values
                                .filter {
                                    it.handedOff &&
                                        (it.core.state == ConnectionState.Established || it.core.state == ConnectionState.Confirmed)
                                }.map { it.core.remoteAddress }
                        }
                    }

                suspend fun undecided(): Int {
                    val handed = handedOffFrom()
                    return clients.indices.count { i ->
                        val c = connects[i]
                        val ended = c !is QuicConnection || c.closed.isCompleted
                        !ended && clients[i].localAddress !in handed
                    }
                }
                withTimeout(20.seconds) { while (undecided() > 0) delay(5) }
                @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
                val outcomes = connects.map { if (it is QuicConnection) it.closed.takeIf { d -> d.isCompleted }?.getCompleted() else it }
                val waiting = group.loopForTest(0).pendingAcceptForTest
                afterBurst(group, net)
                outcomes to waiting
            } finally {
                clients.forEach { it.close() }
                group.close()
            }
        }

    @Test fun burstAboveTheSharedAcceptQueueIsRefusedGroupWide() =
        runBlocking {
            withTimeout(30.seconds) {
                // run 38297127699 (MultiLoopTest.fourLoopsShareOnePort): 100 concurrent clients against the default acceptQueue
                // of 32 got CONNECTION_REFUSED "accept queue full"; the bound is the group's, not each loop's. When one loop's
                // handshakes fill the queue before the other loop admits its held Initials, those clients are refused at the
                // Initial (once a silent drop that left them to the 10 s handshake timeout); otherwise at completion: either
                // way every excess client learns CONNECTION_REFUSED promptly
                val (outcomes, waiting) = burst(acceptQueue = 4, perLoop = 4)
                val refused = outcomes.filterIsInstance<QuicException.ConnectionLost.TransportClosed>()
                assertEquals(4, waiting, "connections waiting for accept() across both loops")
                assertEquals(4, refused.size, "outcomes: $outcomes")
                assertTrue(refused.all { it.code == TransportError.CONNECTION_REFUSED }, "refusals: $refused")
            }
        }

    /**
     * The same burst with clients that read 100 ms late: a connection refused at its handshake's completion was marked
     * handed off on the server (the accept queue was full) before its client learnt the refusal, and the burst read the
     * outcomes then, with that client still open (an iosSimulatorArm64 run on the hosted macOS runner: 3 of 4 refused).
     * Both loops admit all their Initials before any handshake can complete (the clients answer 100 ms late), so the excess
     * is refused at completion, the path in question, never only statelessly at the Initial.
     */
    @Test fun burstWithLateReadingClientsCountsEveryRefusal() =
        runBlocking {
            withTimeout(30.seconds) {
                var overflows = -1L
                val (outcomes, waiting) =
                    burst(acceptQueue = 4, perLoop = 4, clientReceiveDelay = 100.milliseconds, releaseTogether = true) { g, _ ->
                        overflows = (0..1).sumOf { i -> g.loopForTest(i).let { l -> withContext(l.dispatcher) { l.acceptOverflows } } }
                    }
                val refused = outcomes.filterIsInstance<QuicException.ConnectionLost.TransportClosed>()
                assertEquals(4, waiting, "connections waiting for accept() across both loops")
                assertEquals(4, refused.size, "outcomes: $outcomes")
                assertTrue(refused.all { it.code == TransportError.CONNECTION_REFUSED }, "refusals: $refused")
                // the path this test is about: refusals at the handshake's completion, not only stateless ones at the Initial
                assertTrue(overflows > 0, "refusals at completion, both loops: $overflows")
            }
        }

    @Test fun initialWhileTheSharedAcceptQueueIsFullIsRefusedStatelessly() =
        runBlocking {
            withTimeout(30.seconds) {
                // the group's queue is full (one connection waits on each loop): a new client of loop 1 is refused at its
                // first Initial with CONNECTION_REFUSED, before any connection state or TLS handshake, and its connect fails
                // within a round trip rather than at the handshake timeout
                var lost: Any? = null
                var created = -1L
                var refusals = -1L
                var overflows = -1L
                val (outcomes, waiting) =
                    burst(acceptQueue = 2, perLoop = 1) { g, net ->
                        val before =
                            g
                                .loopForTest(1)
                                .core.stats.connectionsCreated
                        val io = net.open(InetSocketAddress("10.0.2.1", 2001))
                        val ep = QuicEndpoint.bind(io.localAddress, client(io))
                        try {
                            lost =
                                try {
                                    withTimeout(2.seconds) { ep.connect(otherAddr, clientConfig) }
                                } catch (e: QuicException.ConnectionLost) {
                                    e
                                }
                        } finally {
                            ep.close()
                        }
                        created = g
                            .loopForTest(1)
                            .core.stats.connectionsCreated - before
                        refusals = g.loopForTest(0).core.acceptQueueRefusals + g.loopForTest(1).core.acceptQueueRefusals
                        overflows = g.loopForTest(0).acceptOverflows + g.loopForTest(1).acceptOverflows
                    }
                assertEquals(2, waiting)
                assertTrue(outcomes.none { it is QuicException }, "outcomes: $outcomes")
                val refused = assertIs<QuicException.ConnectionLost.TransportClosed>(lost, "connect: $lost")
                assertEquals(TransportError.CONNECTION_REFUSED, refused.code)
                assertEquals(0L, created, "no connection state for the refused client")
                assertEquals(1L, refusals)
                assertEquals(0L, overflows, "refused at the Initial, not at handshake completion")
            }
        }

    @Test fun burstWithinTheSharedAcceptQueueIsAcceptedWhole() =
        runBlocking {
            withTimeout(30.seconds) {
                // the same burst with acceptQueue covering it (what MultiLoopTest needs): nothing is refused, every
                // connection reaches accept() and each accept() returns its slot
                var after = -1
                val (outcomes, waiting) =
                    burst(acceptQueue = 8, perLoop = 4) { g, _ ->
                        repeat(8) { withTimeout(5.seconds) { g.accept() } }
                        after = g.loopForTest(0).pendingAcceptForTest
                    }
                assertEquals(8, waiting)
                assertTrue(outcomes.none { it is QuicException }, "outcomes: $outcomes")
                assertEquals(0, after, "every accept() released its slot")
            }
        }

    @Test fun ticketsAreSharedByTheGroupsLoops() =
        runBlocking {
            withTimeout(30.seconds) {
                // connect picks loops round-robin: a ticket one loop received must serve a 0-RTT connect on another
                val net = MemoryNetwork()
                val server =
                    QuicEndpoint.bind(
                        serverAddr,
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                this.server = QuicServerConfig.Builder(CoreFixtures.server()).apply { acceptEarlyData = true }.build()
                                runtime { crypto = KslQuicCrypto }
                                runtime { io = { net.open(serverAddr) } }
                            }.build(),
                    )
                val clients =
                    LoopGroup.create(
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                this.server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                                runtime { crypto = KslQuicCrypto }
                                loops = 2
                            }.build(),
                        listOf(net.open(clientAddr), net.open(InetSocketAddress("10.0.0.1", 1112))),
                    )
                val early = QuicClientConfig.Builder(CoreFixtures.client()).apply { earlyData = EarlyDataState.Allowed }.build()
                try {
                    val accepted = async { repeat(2) { server.accept() } }
                    val first = clients.connect(serverAddr, early)
                    while (clients.loopForTest(0).sessions.size() + clients.loopForTest(1).sessions.size() == 0) kotlinx.coroutines.yield()
                    first.close()
                    val second = clients.connectEarly(serverAddr, early)
                    second.awaitHandshake()
                    kotlin.test.assertEquals(true, second.earlyDataAccepted, "the other loop found the ticket")
                    accepted.await()
                } finally {
                    clients.close()
                    server.close()
                }
            }
        }

    /**
     * QUIC-LB IDs name no loop in clear: the owner is the loop they hash to. A live connection's datagrams that the kernel
     * hands to another loop (every datagram of loop 0's socket goes to loop 1 first) still reach the connection on loop 0.
     */
    @Test fun quicLbForwardedToOwner() =
        runBlocking {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                // 9-byte IDs: the client's 8-byte Initial DCID is never taken for one of ours, so the connection stays where its
                // Initial lands (loop 0, whose address the client dialled), whatever the client's random bytes
                val lbConfig =
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            server =
                                QuicServerConfig
                                    .Builder(CoreFixtures.server())
                                    .apply { quic = quicConfig { connectionIdLength = 9 } }
                                    .build()
                            connectionIdLength = 9
                            runtime { crypto = LbNullCrypto }
                            loops = 4
                            loadBalancer = QuicLbConfig(2, byteArrayOf(1, 2, 3, 4), 4, QuicLbFixtures.key(), QuicLbFixtures.reservation())
                        }.build()
                val ios = List(4) { net.open(if (it == 0) serverAddr else InetSocketAddress("10.0.0.${10 + it}", 2222)) }
                val group = LoopGroup.create(lbConfig, ios)
                val client = QuicEndpoint.bind(clientAddr, client(net.open(clientAddr)))
                try {
                    val accepted = async { group.accept() }
                    val c = client.connect(serverAddr, clientConfig) // loop 0's socket: the connection is loop 0's
                    val s = accepted.await()
                    group.misrouteForTest(from = 0, to = 1)
                    val st = c.openBidi()
                    st.output.writeFully(ByteArray(20_000) { 7 })
                    st.output.flushAndClose()
                    val got =
                        s
                            .acceptStream()
                            .input
                            .readBuffer()
                            .readByteArray()
                    assertEquals(20_000, got.size, "every datagram reached the owner")
                    assertTrue(group.forwardedForTest(0) > 0, "loop 1 forwarded them to loop 0")
                    assertEquals(0L, group.stats.statelessResets, "no loop answered a stranger's ID")
                    c.close()
                } finally {
                    client.close()
                    group.close()
                }
            }
        }

    private fun lbEndpointConfig(net: MemoryNetwork) =
        QuicEndpointConfig
            .Builder()
            .apply {
                server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                runtime { crypto = LbNullCrypto }
                loadBalancer = QuicLbFixtures.config(configId = 1)
                runtime { io = { net.open(serverAddr) } }
            }.build()

    /** A caller cancelled right after its configuration was committed does not undo it: the endpoint still issues routable IDs. */
    @Test fun quicLbCancelledUpdateKeepsTheCommittedConfiguration() =
        runBlocking {
            withTimeout(30.seconds) {
                val ep = QuicEndpoint.bind(serverAddr, lbEndpointConfig(MemoryNetwork())) as EndpointLoop
                try {
                    val caller = kotlinx.coroutines.CompletableDeferred<kotlinx.coroutines.Job>()
                    ep.afterLbCommitForTest = { caller.getCompleted().cancel() }
                    val job = launch { ep.updateLoadBalancer(QuicLbFixtures.config(configId = 3)) }
                    caller.complete(job)
                    job.join()
                    assertTrue(job.isCancelled)
                    ep.afterLbCommitForTest = null
                    val cid = ep.runOnLoop { ep.core.route.newCid(kotlin.random.Random(1), client = false) }
                    assertEquals(3, (cid[0].toInt() and 0xff) ushr 5, "the committed configuration is in force")
                } finally {
                    ep.closeAndJoin()
                }
            }
        }

    /** Concurrent changes on one endpoint are serialised: whatever wins, the configuration in force is a live one. */
    @Test fun quicLbConcurrentUpdatesNeverInstallARetiredConfiguration() =
        runBlocking {
            withTimeout(30.seconds) {
                val ep = QuicEndpoint.bind(serverAddr, lbEndpointConfig(MemoryNetwork())) as EndpointLoop
                try {
                    val configs = List(4) { QuicLbFixtures.config(configId = it + 2) }
                    repeat(10) { round ->
                        (0 until 4)
                            .map { i -> async(Dispatchers.Default) { ep.updateLoadBalancer(configs[(i + round) % 4]) } }
                            .awaitAll()
                        val cid = ep.runOnLoop { ep.core.route.newCid(kotlin.random.Random(round), client = false) }
                        val cr = (cid[0].toInt() and 0xff) ushr 5
                        assertTrue(cr in 2..5, "round $round: a routable ID of one of the configurations, not $cr")
                        assertTrue(
                            ep.core.lb!!
                                .routes.current
                                ?.retired == false,
                        )
                    }
                } finally {
                    ep.closeAndJoin()
                }
            }
        }

    private class FlakyReservation : io.kuicksilver.quic.QuicLbNonceReservation {
        @Volatile var mark = 0L

        @Volatile var fail = false

        override fun load(): Long = mark

        override fun advance(
            from: Long,
            to: Long,
        ): Boolean {
            if (fail) throw IOException("disk full")
            return (mark == from).also { if (it) mark = to }
        }

        override fun secret(): ByteArray = ByteArray(16) { (it + 1).toByte() }
    }

    /** Two loops, 9-byte QUIC-LB IDs (an 8-byte client DCID is never one of ours: a connection stays where its Initial lands). */
    private suspend fun lbGroup(
        net: MemoryNetwork,
        lb: QuicLbConfig,
        serverQuic: io.kuicksilver.quic.QuicConfig? = null,
    ): LoopGroup =
        LoopGroup.create(
            QuicEndpointConfig
                .Builder()
                .apply {
                    server =
                        QuicServerConfig
                            .Builder(CoreFixtures.server())
                            .apply { quic = serverQuic ?: quicConfig { connectionIdLength = 9 } }
                            .build()
                    connectionIdLength = 9
                    runtime { crypto = LbNullCrypto }
                    loops = 2
                    loadBalancer = lb
                }.build(),
            listOf(net.open(serverAddr), net.open(otherAddr)),
        )

    private suspend fun serverConnectionOf(loop: EndpointLoop): io.kuicksilver.quic.ConnectionCore =
        loop.runOnLoop { loop.core.connections().single { it.role == io.kuicksilver.tls.TlsRole.Server } }

    /** A group caller cancelled right after loop 0 committed still moves the other loops' connections to the new configuration. */
    @Test fun quicLbCancelledGroupUpdateStillMovesEveryLoop() =
        runBlocking {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                val group = lbGroup(net, QuicLbConfig(2, byteArrayOf(1, 2, 3, 4), 4, QuicLbFixtures.key(), QuicLbFixtures.reservation()))
                val client = QuicEndpoint.bind(clientAddr, client(net.open(clientAddr)))
                try {
                    val accepted = async { group.accept() }
                    val c = client.connect(otherAddr, clientConfig) // loop 1's socket: the connection is loop 1's
                    accepted.await()
                    val loop0 = group.loopForTest(0)
                    val caller = kotlinx.coroutines.CompletableDeferred<kotlinx.coroutines.Job>()
                    loop0.afterLbCommitForTest = { caller.getCompleted().cancel() }
                    val job =
                        launch {
                            group.updateLoadBalancer(
                                QuicLbConfig(3, byteArrayOf(1, 2, 3, 4), 4, QuicLbFixtures.key(), QuicLbFixtures.reservation()),
                            )
                        }
                    caller.complete(job)
                    job.join()
                    group.fanOutForTest?.join()
                    assertTrue(job.isCancelled)
                    loop0.afterLbCommitForTest = null
                    val s = serverConnectionOf(group.loopForTest(1))
                    val moved = group.loopForTest(1).runOnLoop { (0L..10L).mapNotNull { s.cids.localForTest(it)?.cid } }
                    assertTrue(moved.any { (it[0].toInt() and 0xff) ushr 5 == 3 }, "loop 1's connection got an ID of the new configuration")
                    c.close()
                } finally {
                    client.close()
                    group.close()
                }
            }
        }

    /**
     * After a failed reservation store, a group whose loop 0 gets no traffic still retries it (every loop ticks): the
     * change waiting on loop 1 goes out once the store works again.
     */
    @Test fun quicLbStoreRetriedWithoutTrafficOnLoopZero() =
        runBlocking {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                val reservation = FlakyReservation()
                val key = QuicLbFixtures.key("0f0e0d0c0b0a0908070605040302010c")
                val group = lbGroup(net, QuicLbConfig(2, byteArrayOf(1, 2, 3, 4), 4, key, reservation))
                val client = QuicEndpoint.bind(clientAddr, client(net.open(clientAddr)))
                try {
                    val accepted = async { group.accept() }
                    val c = client.connect(otherAddr, clientConfig)
                    val sc = accepted.await()
                    val loop1 = group.loopForTest(1)
                    reservation.fail = true
                    loop1.core.lb!!
                        .routes.current!!
                        .space
                        .useUpReservationForTest()
                    group.updateLoadBalancer(QuicLbConfig(3, byteArrayOf(1, 2, 3, 4), 4, key, reservation))
                    group.fanOutForTest?.join()
                    reservation.fail = false // right away: the back-off stays at its first step
                    val s = serverConnectionOf(loop1)
                    val reissued = kotlinx.coroutines.CompletableDeferred<Unit>()
                    val pending =
                        loop1.runOnLoop {
                            s.cids.reissuedForTest = { reissued.complete(Unit) }
                            s.cids.reissuePendingForTest
                        }
                    assertTrue(pending, "the change waits for a nonce")
                    val st = c.openBidi()
                    val input = sc.acceptStreamAfter(st)
                    var rounds = 0
                    while (!reissued.isCompleted) {
                        // one round trip to loop 1 only: its receive batches tick the reservation
                        st.output.writeFully(ByteArray(100) { 1 })
                        st.output.flush()
                        input.readFully(ByteArray(100))
                        rounds++
                    }
                    assertTrue(rounds < 100, "$rounds round trips")
                    assertEquals(0L, group.loopForTest(0).stats.datagramsReceived, "loop 0 saw no traffic")
                    c.close()
                } finally {
                    client.close()
                    group.close()
                }
            }
        }

    /**
     * Section 3.1: a loop that misses the group's fan-out (blocked past its timeout) moves its connections at its next
     * receive batch, by the configuration's generation.
     */
    @Test fun quicLbLoopMissingTheFanOutMovesAtItsNextBatch() =
        runBlocking {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                val group = lbGroup(net, QuicLbConfig(2, byteArrayOf(1, 2, 3, 4), 4, QuicLbFixtures.key(), QuicLbFixtures.reservation()))
                val client = QuicEndpoint.bind(clientAddr, client(net.open(clientAddr)))
                val release = kotlinx.coroutines.CompletableDeferred<Unit>()
                try {
                    val accepted = async { group.accept() }
                    val c = client.connect(otherAddr, clientConfig) // loop 1's connection
                    val sc = accepted.await()
                    val st = c.openBidi()
                    val input = sc.acceptStreamAfter(st)
                    val loop1 = group.loopForTest(1)
                    val s = serverConnectionOf(loop1)
                    val moved = kotlinx.coroutines.CompletableDeferred<Unit>()
                    val reissues = kotlin.concurrent.atomics.AtomicInt(0)
                    loop1.runOnLoop {
                        s.cids.reissuedForTest = {
                            reissues.incrementAndFetch()
                            moved.complete(Unit)
                        }
                    }
                    group.fanOutTimeout = kotlin.time.Duration.parse("50ms")
                    val blocked = kotlinx.coroutines.CompletableDeferred<Unit>()
                    // loop 1's thread busy past the fan-out's timeout
                    loop1.scope.launch {
                        blocked.complete(Unit)
                        while (!release.isCompleted) { /* busy */ }
                    }
                    blocked.await()
                    // returns while loop 1 is stuck: the fan-out runs in the group's scope, not in the caller
                    group.updateLoadBalancer(
                        QuicLbConfig(3, byteArrayOf(1, 2, 3, 4), 4, QuicLbFixtures.key(), QuicLbFixtures.reservation()),
                    )
                    // the fan-out gives loop 1 up after its timeout, though loop 1 is still stuck (it waits off the loop)
                    assertNotNull(group.fanOutForTest).join()
                    assertTrue(!moved.isCompleted, "loop 1 has not moved yet")
                    release.complete(Unit)
                    var rounds = 0
                    while (!moved.isCompleted) {
                        // round trips to loop 1: its next receive batch sees the new generation
                        st.output.writeFully(ByteArray(100) { 1 })
                        st.output.flush()
                        input.readFully(ByteArray(100))
                        rounds++
                    }
                    val ids = loop1.runOnLoop { (0L..10L).mapNotNull { s.cids.localForTest(it)?.cid } }
                    assertTrue(ids.any { (it[0].toInt() and 0xff) ushr 5 == 3 }, "loop 1's connection got an ID of the new configuration")
                    assertTrue(rounds <= 3, "at its next batch: $rounds round trips")
                    assertEquals(1, reissues.load(), "moved once: the generation keeps the fan-out and the batch from both moving it")
                    c.close()
                } finally {
                    release.complete(Unit) // a failed assertion must not leave loop 1 spinning, or close would hang
                    client.close()
                    group.close()
                }
            }
        }

    /** The server side of [st]: its first bytes make the stream known to the server. */
    private suspend fun QuicConnection.acceptStreamAfter(st: io.kuicksilver.quic.QuicStream): io.ktor.utils.io.ByteReadChannel {
        st.output.writeFully(ByteArray(1))
        st.output.flush()
        val input = acceptStream().input
        input.readFully(ByteArray(1))
        return input
    }

    /** What a client connection was told by its server: a connection ID of the configuration with codepoint [configId]. */
    private suspend fun awaitIdOf(
        client: QuicEndpoint,
        configId: Int,
    ) {
        val loop = client as EndpointLoop
        while (loop.runOnLoop {
                loop.core
                    .connections()
                    .single()
                    .peerCidsForTest()
                    .none { (it.first[0].toInt() and 0xff) ushr 5 == configId }
            }
        ) {
            yield()
        }
    }

    /**
     * draft-ietf-quic-load-balancers-21 section 3.1: "Servers MUST use that QUIC version's methods to update the client with CIDs
     * (e.g., NEW_CONNECTION_ID frames) using the new configuration". The frames leave with the change itself: a connection that
     * neither sends nor receives gets its ID too.
     */
    @Test fun quicLbUpdateReachesAQuietConnection() =
        runBlocking {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                val config =
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            server = QuicServerConfig.Builder(CoreFixtures.server()).apply { quic = quietQuic }.build()
                            runtime { crypto = LbNullCrypto }
                            loadBalancer = QuicLbFixtures.config(configId = 1)
                            runtime { io = { net.open(serverAddr) } }
                        }.build()
                val ep = QuicEndpoint.bind(serverAddr, config) as EndpointLoop
                val client = QuicEndpoint.bind(clientAddr, client(net.open(clientAddr)))
                try {
                    val accepted = async { ep.accept() }
                    client.connect(serverAddr, QuicClientConfig.Builder(CoreFixtures.client()).apply { quic = quietQuic }.build())
                    accepted.await()
                    awaitSettled(ep)
                    awaitSettled(client as EndpointLoop)
                    ep.updateLoadBalancer(QuicLbFixtures.config(configId = 3))
                    // whatever the change left to do on the loop is queued ahead of this task
                    assertTrue(ep.runOnLoop { ep.core.dirtyConnections.isEmpty() }, "the change was flushed")
                    awaitIdOf(client, 3)
                } finally {
                    client.close()
                    ep.closeAndJoin()
                }
            }
        }

    /** The same for a caller cancelled as the change was committed: the frames go out all the same. */
    @Test fun quicLbCancelledUpdateStillReachesAQuietConnection() =
        runBlocking {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                val group = quietLbGroup(net)
                val client = QuicEndpoint.bind(clientAddr, client(net.open(clientAddr)))
                try {
                    val accepted = async { group.accept() }
                    client.connect(serverAddr, QuicClientConfig.Builder(CoreFixtures.client()).apply { quic = quietQuic }.build())
                    accepted.await()
                    val loop0 = group.loopForTest(0)
                    awaitSettled(loop0)
                    awaitSettled(client as EndpointLoop)
                    val caller = kotlinx.coroutines.CompletableDeferred<kotlinx.coroutines.Job>()
                    loop0.afterLbCommitForTest = { caller.getCompleted().cancel() }
                    val job = launch { group.updateLoadBalancer(lbConfig(3)) }
                    caller.complete(job)
                    job.join()
                    assertTrue(job.isCancelled)
                    assertTrue(loop0.runOnLoop { loop0.core.dirtyConnections.isEmpty() }, "the change was flushed")
                    awaitIdOf(client, 3)
                } finally {
                    client.close()
                    group.close()
                }
            }
        }

    private fun lbConfig(configId: Int) =
        QuicLbConfig(configId, byteArrayOf(1, 2, 3, 4), 4, QuicLbFixtures.key(), QuicLbFixtures.reservation())

    /** [lbGroup] with [quietQuic] connections. */
    private suspend fun quietLbGroup(net: MemoryNetwork): LoopGroup = lbGroup(net, lbConfig(2), quietQuic)

    /** A group's fan-out sends too: the quiet connection of loop 1 gets its ID without a datagram reaching that loop. */
    @Test fun quicLbGroupUpdateReachesAQuietConnectionOfAnotherLoop() =
        runBlocking {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                val group = quietLbGroup(net)
                val client = QuicEndpoint.bind(clientAddr, client(net.open(clientAddr)))
                try {
                    val accepted = async { group.accept() }
                    client.connect(otherAddr, QuicClientConfig.Builder(CoreFixtures.client()).apply { quic = quietQuic }.build())
                    accepted.await()
                    val loop1 = group.loopForTest(1)
                    awaitSettled(loop1)
                    awaitSettled(client as EndpointLoop)
                    group.updateLoadBalancer(lbConfig(3))
                    assertNotNull(group.fanOutForTest).join()
                    assertTrue(loop1.runOnLoop { loop1.core.dirtyConnections.isEmpty() }, "the change was flushed")
                    awaitIdOf(client, 3)
                } finally {
                    client.close()
                    group.close()
                }
            }
        }

    /** A loop too busy for the fan-out moves its connections as soon as it runs again, also when no datagram reaches it. */
    @Test fun quicLbLoopBusyDuringTheFanOutMovesItsQuietConnectionAfterwards() =
        runBlocking {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                val group = quietLbGroup(net)
                val client = QuicEndpoint.bind(clientAddr, client(net.open(clientAddr)))
                val release = kotlinx.coroutines.CompletableDeferred<Unit>()
                try {
                    val accepted = async { group.accept() }
                    client.connect(otherAddr, QuicClientConfig.Builder(CoreFixtures.client()).apply { quic = quietQuic }.build())
                    accepted.await()
                    val loop1 = group.loopForTest(1)
                    awaitSettled(loop1)
                    awaitSettled(client as EndpointLoop)
                    group.fanOutTimeout = 50.milliseconds
                    val blocked = kotlinx.coroutines.CompletableDeferred<Unit>()
                    loop1.scope.launch {
                        blocked.complete(Unit)
                        while (!release.isCompleted) { /* busy */ }
                    }
                    blocked.await()
                    group.updateLoadBalancer(lbConfig(3))
                    assertNotNull(group.fanOutForTest).join() // gave loop 1 up
                    release.complete(Unit)
                    awaitIdOf(client, 3)
                } finally {
                    release.complete(Unit)
                    client.close()
                    group.close()
                }
            }
        }
}

/** A caller's socket without DF for IPv4 ([io.kuicksilver.quic.DfFamilyRestricted]); it sends nothing anyway in these tests. */
private class NoDfV4(
    private val inner: DatagramIo,
) : DatagramIo by inner,
    io.kuicksilver.quic.DfFamilyRestricted {
    override val noDfFamily: io.kuicksilver.quic.IpFamily? = io.kuicksilver.quic.IpFamily.V4
    override val noDontFragmentFamily: io.kuicksilver.quic.IpFamily? get() = noDfFamily

    override fun takeDfRefusals(): List<InetSocketAddress> = emptyList()
}
