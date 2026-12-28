// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readByte
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.KuicksilverLogger
import io.kuicksilver.quic.LogLevel
import io.kuicksilver.quic.MemoryDatagramIo
import io.kuicksilver.quic.MemoryNetwork
import io.kuicksilver.quic.PathChangeReason
import io.kuicksilver.quic.PathEvent
import io.kuicksilver.quic.PathState
import io.kuicksilver.quic.PreferredAddress
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.SocketDefunctException
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.runtime.ConnectionRuntime
import io.kuicksilver.quic.sleepForTest
import io.kuicksilver.testkit.VirtualTestScope
import io.kuicksilver.testkit.virtualTest
import io.kuicksilver.tls.KslQuicCrypto
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** RFC 9000 section 9: client-initiated migration through the coroutine API, over the in-memory network (all platforms). */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class, InternalKuicksilverApi::class)
class MigrationApiTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val newAddr = InetSocketAddress("10.0.0.3", 3333)

    /** Echo [size] bytes through [c]/[s]; [midway] runs after [at] bytes were echoed back. */
    private suspend fun echo(
        c: QuicConnection,
        s: QuicConnection,
        size: Int,
        at: Int = -1,
        midway: suspend () -> Unit = {},
    ): Boolean =
        kotlinx.coroutines.coroutineScope {
            val data = ByteArray(size) { (it * 7).toByte() }
            val server =
                launch {
                    val st = s.acceptStream()
                    val buf = ByteArray(16384)
                    var total = 0
                    while (total <
                        size
                    ) {
                        val n = st.input.readAvailable(buf, 0, buf.size)
                        if (n <=
                            0
                        ) {
                            break
                        }
                        st.output.writeFully(buf, 0, n)
                        st.output.flush()
                        total += n
                    }
                    st.output.flushAndClose()
                }
            val st = c.openBidi()
            val writer =
                launch {
                    st.output.writeFully(data, 0, size)
                    st.output.flushAndClose()
                }
            val got = ByteArray(size)
            var off = 0
            var fired = at < 0
            while (off <
                size
            ) {
                val n = st.input.readAvailable(got, off, size - off)
                if (n <=
                    0
                ) {
                    break
                }
                off += n
                if (!fired && off >= at) {
                    fired = true
                    midway()
                }
            }
            writer.join()
            server.join()
            off == size && got.contentEquals(data)
        }

    /** The move closes the original path: only the validated preferred one is left. */
    private suspend fun VirtualTestScope.awaitMovedToPreferred(c: QuicConnection) =
        awaitUntil("the client moved to the preferred address", 10.seconds) {
            c.paths.singleOrNull()?.let { it.remoteAddress.port == 4433 && it.state.value == PathState.Validated } == true
        }

    @Test fun clientFollowsServerPreferredAddress() =
        virtualTest {
            // the runtime end to end: the server endpoint listens on its preferred address, the client moves there after the handshake
            // (RFC 9000 section 9.6) and the data then flows through that socket
            val net = MemoryNetwork()
            val a = net.open(InetSocketAddress("10.0.0.1", 1111))
            val b = net.open(InetSocketAddress("10.0.0.2", 2222))
            val pref = InetSocketAddress("10.0.0.3", 4433)
            var prefIo: MemoryDatagramIo? = null
            val server =
                QuicEndpoint.bind(
                    b.localAddress,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            this.server =
                                QuicServerConfig
                                    .Builder(CoreFixtures.server())
                                    .apply { preferredAddress = PreferredAddress(pref, null) }
                                    .build()
                            runtime { crypto = KslQuicCrypto }
                            runtime { io = { at -> if (at == pref) net.open(pref).also { prefIo = it } else b } }
                        }.build(),
                )
            val client =
                QuicEndpoint.bind(
                    a.localAddress,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            runtime { crypto = KslQuicCrypto }
                            runtime { io = { a } }
                        }.build(),
                )
            try {
                withTimeout(30.seconds) {
                    val accepted = async { server.accept() }
                    val c =
                        client.connect(
                            server.localAddress,
                            QuicClientConfig.Builder(CoreFixtures.client()).build(),
                        )
                    val s = accepted.await()
                    awaitMovedToPreferred(c)
                    val before = assertNotNull(prefIo).received
                    assertTrue(echo(c, s, 1 shl 20), "1 MiB echoed after the move")
                    assertTrue(prefIo.received - before > 500, "through the preferred socket: ${prefIo.received - before} datagrams")
                    c.close()
                    s.close()
                }
            } finally {
                client.close()
                server.close()
            }
        }

    /**
     * A device that slept past the idle timeout first reads a packet the peer sent meanwhile, on a preferred-address socket
     * (the server's) or on a migration path's (the client's): the packet keeps the connection there as on the endpoint's own.
     */
    @Test fun aPacketReadAfterASleepKeepsTheConnectionOnEverySocket() =
        virtualTest {
            val net = MemoryNetwork()
            val a = net.open(InetSocketAddress("10.0.0.1", 1111))
            val b = net.open(InetSocketAddress("10.0.0.2", 2222))
            val pref = InetSocketAddress("10.0.0.4", 4433)
            val prefIo = net.open(pref)
            val server =
                QuicEndpoint.bind(
                    b.localAddress,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            this.server =
                                QuicServerConfig
                                    .Builder(CoreFixtures.server())
                                    .apply { preferredAddress = PreferredAddress(pref, null) }
                                    .build()
                            runtime { io = { at -> if (at == pref) prefIo else b } }
                        }.build(),
                )
            val client = QuicEndpoint.bind(a.localAddress, QuicEndpointConfig.Builder().apply { runtime { io = { a } } }.build())
            try {
                withTimeout(30.seconds) {
                    val accepted = async { server.accept() }
                    val c = client.connect(server.localAddress, QuicClientConfig.Builder(CoreFixtures.client()).build())
                    val s = accepted.await()
                    awaitMovedToPreferred(c)
                    val moved = net.open(newAddr)
                    c.migrate(moved)
                    val before = prefIo.received to moved.received
                    for ((slept, peer) in listOf(s to c, c to s)) {
                        val toSlept = peer.openUni()
                        val ends = listOf(slept as ConnectionRuntime, peer as ConnectionRuntime)
                        awaitUntil("both ends quiet") { (ends + ends).all { it.quietForTest() } }
                        slept.sleepForTest(1.hours, peer)
                        toSlept.output.writeFully(ByteArray(1) { 7 })
                        toSlept.output.flush()
                        assertEquals(7, slept.acceptStream().input.readByte())
                        val back = slept.openUni()
                        back.output.writeFully(ByteArray(1) { 8 })
                        back.output.flush()
                        assertEquals(8, peer.acceptStream().input.readByte())
                    }
                    assertTrue(prefIo.received > before.first && moved.received > before.second, "through the two sockets")
                    c.close()
                    s.close()
                }
            } finally {
                client.close()
                server.close()
            }
        }

    @Test fun negative_preferredAddressThatIsTheEndpointsOwnIsRefused() =
        virtualTest {
            // with SO_REUSEPORT the kernel would hash part of the new clients' Initials onto a preferred socket on the endpoint's own
            // address, where no connection ever starts: refused at bind, the main socket closed again
            val pa4 = PreferredAddress(InetSocketAddress("10.0.0.2", 2222), null)
            for (case in listOf("10.0.0.2" to pa4, "0.0.0.0" to pa4, "::" to PreferredAddress(InetSocketAddress("10.0.0.3", 2222), null))) {
                val net = MemoryNetwork()
                val main = net.open(InetSocketAddress(case.first, 2222))
                val e =
                    assertFailsWith<IllegalArgumentException>(case.first) {
                        QuicEndpoint.bind(
                            main.localAddress,
                            QuicEndpointConfig
                                .Builder()
                                .apply {
                                    server =
                                        QuicServerConfig.Builder(CoreFixtures.server()).apply { preferredAddress = case.second }.build()
                                    runtime { io = { at -> if (at == main.localAddress) main else net.open(at) } }
                                }.build(),
                        )
                    }
                assertTrue("the endpoint's own address" in (e.message ?: ""), "${e.message}")
                assertTrue(main.closed, "${case.first}: the main socket is closed again")
            }
            // another port on the same IP is fine
            io.kuicksilver.quic.runtime.EndpointLoop.checkNotOwnAddress(
                PreferredAddress(InetSocketAddress("10.0.0.2", 2223), null),
                InetSocketAddress("10.0.0.2", 2222),
            )
            // and so is an IPv6 address on the port of a socket bound to 0.0.0.0, which takes no IPv6
            io.kuicksilver.quic.runtime.EndpointLoop.checkNotOwnAddress(
                PreferredAddress(null, InetSocketAddress("2001:db8::1", 2222)),
                InetSocketAddress("0.0.0.0", 2222),
            )
        }

    @Test fun preferredSocketFailureDegradesTheEndpoint() =
        virtualTest {
            // owner decision: a failed preferred-address socket does not end the endpoint. The connections that moved there close,
            // new ones are no longer offered the address, the rest go on
            val net = MemoryNetwork()
            val a = net.open(InetSocketAddress("10.0.0.1", 1111))
            val b = net.open(InetSocketAddress("10.0.0.2", 2222))
            val pref = InetSocketAddress("10.0.0.3", 4433)
            var prefIo: MemoryDatagramIo? = null
            val warnings = kotlinx.coroutines.channels.Channel<String>(kotlinx.coroutines.channels.Channel.UNLIMITED)
            val server =
                QuicEndpoint.bind(
                    b.localAddress,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            this.server =
                                QuicServerConfig
                                    .Builder(CoreFixtures.server())
                                    .apply { preferredAddress = PreferredAddress(pref, null) }
                                    .build()
                            runtime { crypto = KslQuicCrypto }
                            runtime { io = { at -> if (at == pref) net.open(pref).also { prefIo = it } else b } }
                            observability {
                                logger =
                                    object : KuicksilverLogger {
                                        override fun isEnabled(level: LogLevel) = level >= LogLevel.Warn

                                        override fun log(
                                            level: LogLevel,
                                            message: String,
                                            cause: Throwable?,
                                        ) {
                                            warnings.trySend(message)
                                        }
                                    }
                            }
                        }.build(),
                )
            val client =
                QuicEndpoint.bind(
                    a.localAddress,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            runtime { crypto = KslQuicCrypto }
                            runtime { io = { a } }
                        }.build(),
                )
            try {
                withTimeout(30.seconds) {
                    val accepted = async { server.accept() }
                    val c = client.connect(server.localAddress, QuicClientConfig.Builder(CoreFixtures.client()).build())
                    val s = accepted.await()
                    awaitMovedToPreferred(c)
                    // the server moves its end once it validated the client there: only then is the connection on the preferred socket
                    awaitUntil("the server's end moved", 10.seconds) {
                        (s as ConnectionRuntime).core.path.socket == io.kuicksilver.quic.PREFERRED_SOCKET
                    }
                    val mainSent = b.sent
                    assertNotNull(prefIo).failWith(SocketDefunctException("gone", 9))
                    withTimeout(10.seconds) { s.closed.await() }
                    assertEquals(1L, server.stats.preferredAddressFailures)
                    pass(300.milliseconds)
                    // its close has no socket left on the preferred address: lost, never sent from the main one, where the client would
                    // see a stranger
                    assertEquals(mainSent, b.sent, "nothing of the moved connection leaves the main socket")
                    val warned = generateSequence { warnings.tryReceive().getOrNull() }.toList()
                    assertTrue(warned.any { "preferred-address socket" in it }, "$warned")
                    // a new connection: no preferred address offered, it works on the main socket
                    val accepted2 = async { server.accept() }
                    val c2 = client.connect(server.localAddress, QuicClientConfig.Builder(CoreFixtures.client()).build())
                    val s2 = accepted2.await()
                    assertTrue(echo(c2, s2, 64 shl 10), "the endpoint goes on")
                    assertEquals(false, (c2 as ConnectionRuntime).core.peerTp?.preferredAddressPresent, "no longer offered")
                    c.close()
                    c2.close()
                }
            } finally {
                client.close()
                server.close()
            }
        }

    @Test fun migrateMovesTrafficToNewIo() =
        virtualTest {
            ApiPair.open().use { p ->
                withTimeout(60.seconds) {
                    val (c, s) = p.connect()
                    val io2 = p.net.open(newAddr)
                    var change: PathEvent.Changed? = null
                    assertTrue(echo(c, s, 10 shl 20, at = 3 shl 20) { change = c.migrate(io2) }, "10 MiB echoed across the migration")
                    val ch = change!!
                    assertEquals(PathChangeReason.ActiveMigration, ch.reason)
                    assertEquals(newAddr, ch.new.localAddress)
                    assertEquals(PathState.Validated, ch.new.state.value)
                    assertTrue(
                        io2.sent > 1000 && io2.received > 1000, // more than the probe's few
                        "traffic moved to the new socket: sent ${io2.sent} received ${io2.received}",
                    )
                    // the server probes the client's previous address once it moves (RFC 9000 section 9.3.3); that probe and its
                    // retries are path validation, not traffic, so the count starts once the server has no path left to validate
                    awaitUntil("the server validates no path", 10.seconds) { s.paths.none { it.state.value == PathState.Validating } }
                    val oldIo = p.clientIo
                    val oldAfter = oldIo.received
                    pass(1.seconds)
                    assertEquals(oldAfter, oldIo.received, "the old socket receives nothing once the server moved")
                    assertEquals(2, c.paths.size)
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun closeAfterMigrationReachesThePeer() =
        virtualTest {
            ApiPair.open().use { p ->
                withTimeout(30.seconds) {
                    // the CONNECTION_CLOSE goes out on the new path; without it the server keeps the connection until its idle timeout
                    val (c, s) = p.connect()
                    assertTrue(echo(c, s, 4 shl 10))
                    c.migrate(p.net.open(newAddr))
                    assertTrue(echo(c, s, 4 shl 10))
                    c.close(7, "moved")
                    val sr = withTimeout(5.seconds) { s.closed.await() }
                    assertIs<QuicException.ConnectionLost.ApplicationClosed>(sr)
                    assertEquals(7L, sr.code)
                }
            }
        }

    @Test fun serverPathListStaysBoundedAcrossMigrations() =
        virtualTest {
            // the server's budget of new paths (three at once while the old path carries traffic, a fourth after a quiet PTO, one per
            // second after) is not what this test is about: six moves may come within a few hundred milliseconds (below), faster than
            // it permits (RFC 9000 section 9.3, "If the recipient permits the migration"), so the server here permits sixteen at once
            // and refuses none of them, however fast the moves run
            ApiPair.open(serverQuic = quicConfig { limits = io.kuicksilver.quic.QuicLimits(newPathBurst = 16) }).use { p ->
                withTimeout(60.seconds) {
                    // the core keeps at most four paths and evicts the oldest; the server's runtime must drop the evicted ones too (six moves: seven addresses)
                    val (c, s) = p.connect()
                    for (i in 1..6) {
                        val change = c.migrate(p.net.open(InetSocketAddress("10.0.1.$i", 1000 + i)))
                        change.old.close()
                        assertTrue(echo(c, s, 4 shl 10), "echo after migration $i")
                        // the server probes each previous address (RFC 9000 section 9.3.3); the next move waits until that probe ended:
                        // failed, after the validation timeout, when the close came first, or answered at once when the server's probe
                        // reached the address before the close did (then the moves follow each other within milliseconds)
                        awaitUntil("the server validates no path", 10.seconds) { s.paths.none { it.state.value == PathState.Validating } }
                    }
                    assertEquals(0L, s.stats.newPathsRefused, "no move was refused")
                    val rt = s as ConnectionRuntime
                    assertTrue(s.paths.size <= 4, "server paths: ${s.paths}")
                    assertTrue(rt.pathCountForTest <= 4, "server path runtimes: ${rt.pathCountForTest}")
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun closingTheActivePathIsRefused() =
        virtualTest {
            ApiPair.open().use { p ->
                withTimeout(30.seconds) {
                    // the active path cannot be closed; the attempt neither closes its socket nor cuts the connection
                    val (c, s) = p.connect()
                    val io2 = p.net.open(newAddr)
                    val change = c.migrate(io2)
                    assertFailsWith<IllegalStateException> { change.new.close() }
                    assertFalse(io2.closed, "the active path's socket stays open")
                    assertEquals(PathState.Validated, change.new.state.value)
                    assertTrue(echo(c, s, 64 shl 10), "the connection still works on its active path")
                    change.old.close()
                    // a fallback path closes normally
                    awaitUntil("the path left closed", 5.seconds) { change.old.state.value == PathState.Closed }
                    assertTrue(echo(c, s, 64 shl 10))
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun addPathThatFailsClosesTheCallersSocket() =
        virtualTest {
            ApiPair.open().use { p ->
                withTimeout(30.seconds) {
                    // a socket handed to addPath is either adopted by a path or closed, never leaked
                    val (c, s) = p.connect()
                    // cancelled before the loop took the socket, and once the path has it, on the way back to the caller
                    for ((i, adopted) in listOf(false, true).withIndex()) {
                        val io = p.net.open(InetSocketAddress("10.0.0.3", 3010 + i))
                        lateinit var job: Job
                        val cancelling =
                            object : DatagramIo by io {
                                override val capabilities get() = io.capabilities.also { if (adopted) job.cancel() }
                            }
                        // unconfined: the loop is on another dispatcher for it, as for an application
                        job = launch(Dispatchers.Unconfined, CoroutineStart.LAZY) { c.addPath(cancelling) }
                        job.start()
                        if (!adopted) job.cancel()
                        job.join()
                        assertTrue(job.isCancelled, "adopted=$adopted: addPath was cancelled")
                        assertTrue(io.closed, "adopted=$adopted: the socket is closed")
                        assertEquals(1, c.paths.size, "adopted=$adopted: no path is left of it")
                    }
                    c.close(0, "done")
                    withTimeout(5.seconds) { c.closed.await() }
                    val late = p.net.open(InetSocketAddress("10.0.0.3", 3002))
                    assertFailsWith<QuicException.ConnectionLost> { c.addPath(late) }
                    assertTrue(late.closed, "addPath on a closed connection closes the socket")
                    s.close()
                }
            }
        }

    @Test fun probeWithoutSwitchKeepsCurrentPath() =
        virtualTest {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val path = c.addPath(p.net.open(newAddr))
                    assertTrue(path.probe())
                    assertEquals(PathState.Validated, path.state.value)
                    assertTrue(echo(c, s, 64 shl 10))
                    assertEquals(c.paths[0].id, c.core.path.id, "still on the first path")
                    assertTrue(p.clientIo.received > 0)
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun probeFailsOnDeadPath() =
        virtualTest {
            ApiPair.open().use { p ->
                withTimeout(30.seconds) {
                    val (c, s) = p.connect()
                    // subscribed before the probe: pathEvents is a hot flow without replay
                    val events = async(start = CoroutineStart.UNDISPATCHED) { c.pathEvents.first() }
                    val dead = p.net.open(newAddr, deaf = true)
                    val path = c.addPath(dead)
                    val timeout = newPathValidationTimeout
                    val probed = async { path.probe() }
                    pass(timeout - 1.milliseconds)
                    assertFalse(probed.isCompleted, "not before the validation timeout of $timeout (RFC 9000 section 8.2.4)")
                    pass(1.milliseconds)
                    assertTrue(probed.isCompleted, "at the validation timeout")
                    assertFalse(probed.await(), "a socket whose datagrams vanish never validates")
                    assertEquals(PathState.Failed, path.state.value)
                    assertIs<PathEvent.Failed>(events.await())
                    assertTrue(echo(c, s, 64 shl 10), "traffic stays on the old path")
                    c.close()
                    s.close()
                }
            }
        }

    /**
     * The path a connection opens on reads Validated once the handshake completed (RFC 9000 section 8.1: completing it validates
     * the client's address, and the client's view of the server's), before anything probed it: the core settles it without a
     * path event, and `QuicPath.state` follows the core on both ends.
     */
    @Test fun theFirstPathReadsValidatedOnceTheHandshakeCompleted() =
        virtualTest {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    assertTrue(echo(c, s, 1024), "the handshake completed on both ends")
                    for ((side, conn) in listOf("client" to c, "server" to s)) {
                        val path = conn.paths.single()
                        val rt = conn as ConnectionRuntime
                        val core = withContext(rt.loopDispatcherForTest) { rt.core.pathState(path.id) }
                        assertEquals(PathState.Validated, core, "$side core")
                        assertEquals(PathState.Validated, path.state.value, "$side QuicPath.state")
                    }
                    c.close()
                    s.close()
                }
            }
        }

    /** The server's budget of new paths is not what the two tests below are about: it refuses none of their addresses. */
    private val noBudget = quicConfig { limits = io.kuicksilver.quic.QuicLimits(newPathBurst = 16) }

    /** Every path event of [s] from now on, none missed (unconfined: the collector subscribes before this returns). */
    private fun kotlinx.coroutines.CoroutineScope.eventsOf(s: QuicConnection): Pair<Channel<PathEvent>, kotlinx.coroutines.Job> {
        val events = Channel<PathEvent>(Channel.UNLIMITED)
        return events to launch(kotlinx.coroutines.Dispatchers.Unconfined) { s.pathEvents.collect { events.trySend(it) } }
    }

    /** The next event of [events] that [match]es, the others skipped. */
    private suspend fun next(
        events: Channel<PathEvent>,
        match: (PathEvent) -> Boolean,
    ): PathEvent =
        withTimeout(10.seconds) {
            var e = events.receive()
            while (!match(e)) e = events.receive()
            e
        }

    /**
     * A client move as the server sees it: its PathChanged, then the end of its section 9.3.3 validation of the path left
     * (answered, as the client keeps that path open). Returns the server's path left and the one moved to.
     */
    private suspend fun move(
        c: QuicConnection,
        events: Channel<PathEvent>,
        to: InetSocketAddress,
        net: io.kuicksilver.quic.MemoryNetwork,
    ): Pair<io.kuicksilver.quic.QuicPath, io.kuicksilver.quic.QuicPath> {
        c.migrate(net.open(to))
        val changed = next(events) { it is PathEvent.Changed } as PathEvent.Changed
        next(events) { (it is PathEvent.Validated && it.path === changed.old) || (it is PathEvent.Failed && it.path === changed.old) }
        return changed.old to changed.new
    }

    /**
     * A peer migration right after the previous one: the server re-validates the path the client left (RFC 9000 section 9.3.3),
     * its challenge deferred to a PTO after the one that validated it (section 8.2.1), so the core starts it with no path event.
     * The server's `QuicPath.state` of that path goes Validated, Validating, Validated, as the core's does.
     */
    @Test fun aServersPreviousPathShowsItsRevalidationAfterAPeerMigration() =
        virtualTest {
            ApiPair.open(serverQuic = noBudget).use { p ->
                withTimeout(30.seconds) {
                    val (c, s) = p.connect()
                    val (events, watchEvents) = eventsOf(s)
                    val (_, a) = move(c, events, InetSocketAddress("10.0.2.1", 2001), p.net)
                    withTimeout(10.seconds) { a.state.first { it == PathState.Validated } }
                    val states = Channel<PathState>(Channel.UNLIMITED)
                    // unconfined: every value the loop sets reaches the channel, none conflated away
                    val watch = launch(kotlinx.coroutines.Dispatchers.Unconfined) { a.state.collect { states.trySend(it) } }
                    // the seam: whether the core deferred a's re-validation at the switch, the case this test is about (one
                    // started at once comes with the PathChanged handler's state, and would pass without the sync)
                    val rt = s as ConnectionRuntime
                    val deferred = kotlinx.coroutines.CompletableDeferred<Boolean>()
                    withContext(rt.loopDispatcherForTest) {
                        rt.core.pathChangedForTest = { _, _ ->
                            val left = rt.core.paths.byId(a.id)
                            deferred.complete(left != null && left.revalidateAt != io.kuicksilver.quic.TimeMark.NEVER)
                        }
                    }
                    val (left, _) = move(c, events, InetSocketAddress("10.0.2.2", 2002), p.net)
                    assertTrue(left === a)
                    assertTrue(deferred.await(), "the server deferred the re-validation of the path left")
                    watch.cancel()
                    watchEvents.cancel()
                    val seen = generateSequence { states.tryReceive().getOrNull() }.toList()
                    assertEquals(PathState.Validated, a.state.value, "states: $seen")
                    val i = seen.indexOf(PathState.Validating)
                    assertTrue(i > 0 && seen[i - 1] == PathState.Validated && seen.drop(i).contains(PathState.Validated), "states: $seen")
                    assertTrue(echo(c, s, 4 shl 10))
                    c.close()
                    s.close()
                }
            }
        }

    /**
     * A client probe from a fifth address (no move) makes the server's core drop the oldest of its four paths to make room, with no
     * path event. The server's runtime of that path is closed in the same drain: when the next path event comes (the server's
     * validation of the fifth address), it is closed already, and the runtimes number four, not five.
     */
    @Test fun aServerPathDroppedForAFifthAddressClosesItsRuntimeBeforeTheNextEvent() =
        virtualTest {
            ApiPair.open(serverQuic = noBudget).use { p ->
                withTimeout(40.seconds) {
                    val (c, s) = p.connect()
                    val rt = s as ConnectionRuntime
                    val first = s.paths.single()
                    val (events, watchEvents) = eventsOf(s)
                    for (i in 1..3) move(c, events, InetSocketAddress("10.0.3.$i", 3000 + i), p.net)
                    watchEvents.cancel()
                    // no validation of the server's is left to end with an event the watcher below would take for the next one
                    for (q in s.paths) withTimeout(10.seconds) { q.state.first { it != PathState.Validating } }
                    assertEquals(4, rt.pathCountForTest, "a runtime for each of the server's four paths")
                    val initial = c.paths.first { it.id == io.kuicksilver.quic.PathId.Initial }
                    initial.close() // room for a fifth path on the client
                    withTimeout(5.seconds) { initial.state.first { it == PathState.Closed } }
                    val atEvent = kotlinx.coroutines.CompletableDeferred<Pair<PathState, Int>>()
                    // unconfined: the collector runs as the loop emits the event, so it sees the runtimes as they were then
                    val watch =
                        launch(kotlinx.coroutines.Dispatchers.Unconfined) {
                            s.pathEvents.collect { atEvent.complete(first.state.value to rt.pathCountForTest) }
                        }
                    assertTrue(c.addPath(p.net.open(InetSocketAddress("10.0.3.9", 3009))).probe(), "the server answers the fifth address")
                    val (state, count) = withTimeout(10.seconds) { atEvent.await() }
                    watch.cancel()
                    assertEquals(PathState.Closed, state, "the dropped path's runtime is closed before the next path event")
                    assertEquals(4, count, "the runtimes at that event")
                    assertTrue(echo(c, s, 4 shl 10))
                    c.close()
                    s.close()
                }
            }
        }

    /**
     * `QuicPath.probe` on a server's active path that waits for a connection ID of the client's (as after a revert whose address
     * has no unused ID, RFC 9000 section 9.5; set directly here) can send no PATH_CHALLENGE. It waits up to the validation timeout
     * for an ID, as a client's probe does, then returns false with [io.kuicksilver.quic.PathFailureReason.NoSpareConnectionId]:
     * the path stays validated and active, its state never showing Validating or Failed, and the connection carries data once the
     * path may send again.
     */
    @Test fun negative_aServerProbeOfAnActivePathWaitingForAnIdGivesUpAfterTheValidationTimeout() =
        virtualTest {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    assertTrue(echo(c, s, 4 shl 10))
                    val rt = s as ConnectionRuntime
                    val path = s.paths.single()
                    withContext(rt.loopDispatcherForTest) { rt.core.paths.active.waitsForPeerCid = true }
                    val states = ArrayList<PathState>()
                    val watch = launch(start = CoroutineStart.UNDISPATCHED) { path.state.collect { states += it } }
                    val events = async(start = CoroutineStart.UNDISPATCHED) { s.pathEvents.first() }
                    val timeout = newPathValidationTimeout
                    val probed = async { path.probe() }
                    pass(timeout - 1.milliseconds)
                    assertFalse(probed.isCompleted, "it waits for an ID for the validation timeout of $timeout")
                    pass(1.milliseconds)
                    assertTrue(probed.isCompleted, "and no longer")
                    assertFalse(probed.await(), "no ID came")
                    val failed = assertIs<PathEvent.Failed>(events.await())
                    assertEquals(io.kuicksilver.quic.PathFailureReason.NoSpareConnectionId, failed.reason)
                    assertEquals(PathState.Validated, path.state.value)
                    watch.cancel()
                    assertTrue(states.none { it == PathState.Validating || it == PathState.Failed }, "the states shown: $states")
                    val core =
                        withContext(rt.loopDispatcherForTest) {
                            val a = rt.core.paths.active
                            assertEquals(path.id, a.id)
                            assertEquals(PathState.Validated, a.state)
                            a.waitsForPeerCid = false
                            rt.core
                        }
                    assertEquals(io.kuicksilver.quic.ConnectionState.Confirmed, core.state)
                    assertTrue(echo(c, s, 64 shl 10), "the connection goes on")
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun migrateWhenPeerDisabledMigrationThrows() =
        virtualTest {
            ApiPair.open(serverQuic = quicConfig { migration { allow = false } }).use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val e = assertFailsWith<IllegalStateException> { c.migrate(p.net.open(newAddr)) }
                    assertTrue(e.message!!.contains("disable_active_migration"), e.message)
                    assertTrue(echo(c, s, 1024))
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun addPathBeyondFourThrows() =
        virtualTest {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    for (i in 1..3) c.addPath(p.net.open(InetSocketAddress("10.0.0.3", 3000 + i)))
                    assertFailsWith<IllegalStateException> { c.addPath(p.net.open(InetSocketAddress("10.0.0.3", 3999))) }
                    assertEquals(4, c.paths.size)
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun eachPathReportsItsOwnRemoteAddress() =
        virtualTest {
            ApiPair.open().use { p ->
                withTimeout(30.seconds) {
                    // the client moves to another socket: on the server the old path is the client's old address and the new one its
                    // new address, in the path events and in QuicConnection.paths alike
                    val (c, s) = p.connect()
                    val clientOld = p.clientIo.localAddress
                    val serverEvents = kotlinx.coroutines.channels.Channel<PathEvent>(kotlinx.coroutines.channels.Channel.UNLIMITED)
                    val collector =
                        launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) { s.pathEvents.collect { serverEvents.send(it) } }
                    c.migrate(p.net.open(newAddr))
                    assertTrue(echo(c, s, 4 shl 10))
                    val changed =
                        withTimeout(10.seconds) {
                            var e: PathEvent
                            do e = serverEvents.receive() while (e !is PathEvent.Changed)
                            e
                        }
                    assertEquals(clientOld, changed.old.remoteAddress, "the path the client left")
                    assertEquals(newAddr, changed.new.remoteAddress, "the path the client moved to")
                    val remotes = s.paths.map { it.remoteAddress }
                    assertTrue(newAddr in remotes, "$remotes")
                    for (path in s.paths) {
                        assertEquals(if (path.id == changed.old.id) clientOld else newAddr, path.remoteAddress, "$path")
                    }
                    collector.cancel()
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun pathEventsOrdered() =
        virtualTest {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val events = async(start = CoroutineStart.UNDISPATCHED) { c.pathEvents.take(2).toList() } // subscribed before migrate
                    c.migrate(p.net.open(newAddr))
                    val l = events.await()
                    assertIs<PathEvent.Validated>(l[0])
                    assertIs<PathEvent.Changed>(l[1])
                    assertEquals(l[0].let { (it as PathEvent.Validated).path.id }, (l[1] as PathEvent.Changed).new.id)
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun allPathsFailedClosesNoViablePath() =
        virtualTest {
            ApiPair.open().use { p ->
                withTimeout(30.seconds) {
                    val (c, s) = p.connect()
                    val io2 = p.net.open(newAddr)
                    val change = c.migrate(io2)
                    change.old.close() // the first path is gone: no fallback
                    p.net.cut(newAddr) // and the only remaining address goes dark
                    assertFalse(change.new.probe(), "the active path cannot be validated any more")
                    assertIs<QuicException.ConnectionLost.NoViablePath>(c.closed.await())
                    s.close()
                }
            }
        }

    @Test fun pathChangedIsAPathEventMember() =
        virtualTest {
            ApiPair.open().use { p ->
                withTimeout(30.seconds) {
                    // early user feedback: migrate() returns the same event type the pathEvents flow emits, declared beside Validated and Failed
                    val (c, s) = p.connect()
                    val io2 = p.net.open(newAddr)
                    val change: PathEvent = c.migrate(io2)
                    val typed = assertIs<PathEvent.Changed>(change)
                    assertEquals(PathChangeReason.ActiveMigration, typed.reason)
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun closedPathIoReleased() =
        virtualTest {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val io2 = p.net.open(newAddr)
                    val path = c.addPath(io2)
                    assertTrue(path.probe())
                    path.close()
                    // the loop closes the socket and then marks the path: wait for both
                    awaitUntil("the path closed", 5.seconds) { io2.closed && path.state.value == PathState.Closed }
                    assertTrue(io2.closed, "closing the path closes its socket")
                    assertEquals(PathState.Closed, path.state.value)
                    assertEquals(1, c.paths.size)
                    assertTrue(echo(c, s, 1024))
                    c.close()
                    s.close()
                }
            }
        }
}
