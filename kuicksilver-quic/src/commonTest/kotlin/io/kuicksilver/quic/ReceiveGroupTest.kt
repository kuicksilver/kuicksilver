// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, InternalKuicksilverApi::class, ExperimentalCoroutinesApi::class)

package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.SpinLock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration.Companion.seconds

/** [ReceiveGroup]: many sockets wait for datagrams on one thread; simulated sockets, then the platform's own on loopback. */
@OptIn(ExperimentalAtomicApi::class)
class ReceiveGroupTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val loopback = InetSocketAddress("127.0.0.1", 0)

    private fun groupTest(block: suspend CoroutineScope.() -> Unit) = runBlocking { withTimeout(60.seconds) { block() } }

    /** Every wait of the group closed and given up. */
    private suspend fun ReceiveGroup.awaitEmpty() {
        while (lanesForTest != 0) yield()
    }

    // ---- simulated sockets: what the kernel reports is the test's to say ----

    /** The wait of [FakeSocket]s, blocking as the real ones; [refused]: the system refuses the next wait. */
    private class FakeWait : GroupWait {
        private val wakes = Channel<Unit>(Channel.CONFLATED)
        val closed = CompletableDeferred<Unit>()
        val awaits = AtomicInt(0)

        /** Completed by the first wait that has this many sockets. */
        val full = CompletableDeferred<Unit>()

        @kotlin.concurrent.Volatile var fullAt = Int.MAX_VALUE

        @kotlin.concurrent.Volatile var refused = false

        override fun await(
            sockets: List<GroupReceive>,
            n: Int,
            ready: ByteArray,
        ) {
            check(!closed.isCompleted) { "a wait after the close" }
            check(!refused) { "refused" }
            awaits.incrementAndFetch()
            if (n >= fullAt) full.complete(Unit)
            var some = false
            for (i in 0 until n) {
                val s = sockets[i] as FakeSocket
                ready[i] = if (s.readable || s.receiveEnded) 1 else 0
                some = some || ready[i] != 0.toByte()
            }
            if (!some) runBlocking { wakes.receive() }
        }

        override fun wake() {
            wakes.trySend(Unit)
        }

        override fun close() {
            check(closed.complete(Unit)) { "closed twice" }
        }
    }

    /** A socket holding [queued] datagrams; [report] makes it ready without one. */
    private open class FakeSocket(
        private val open: () -> FakeWait?,
    ) : DatagramIo,
        GroupReceive {
        private val lock = SpinLock()
        private var queued = 0
        private var reports = 0

        @kotlin.concurrent.Volatile var wait: FakeWait? = null

        /** Receives through the socket itself, not the group. */
        val own = AtomicInt(0)

        /** Looks that took a report in. */
        protected val taken = AtomicInt(0)

        val readable: Boolean get() = lock.withLock { queued > 0 || reports > 0 }

        @kotlin.concurrent.Volatile final override var receiveEnded = false
            private set

        fun datagram() {
            lock.withLock { queued++ }
            wait?.wake()
        }

        fun report(n: Int = 1) {
            lock.withLock { reports += n }
            wait?.wake()
        }

        override fun openGroupWait(): GroupWait? = open()

        override fun receiveQueued(into: PacketBatch): Int =
            lock.withLock {
                if (queued > 0) {
                    queued--
                    into.setLength(into.count, 1)
                    1
                } else {
                    if (reports > 0) {
                        reports--
                        taken.incrementAndFetch()
                    }
                    0
                }
            }

        override suspend fun receive(into: PacketBatch): Int {
            own.incrementAndFetch()
            return 1
        }

        override fun interruptReceive() = Unit

        override val localAddress = InetSocketAddress("192.0.2.1", 1)
        override val capabilities: StateFlow<IoCapabilities> = MutableStateFlow(IoCapabilities.Portable)

        override suspend fun send(batch: PacketBatch) = 0

        override fun trySend(batch: PacketBatch) = 0

        override fun close() {
            receiveEnded = true
            wait?.wake()
        }
    }

    /** A socket that hands out its reports: the look that finds no datagram takes them in, and it is ready no more. */
    private class ReportingSocket(
        open: () -> FakeWait?,
    ) : FakeSocket(open),
        UnreachableReports {
        override fun takeUnreachable(): Unreachable? {
            if (taken.load() == 0) return null
            taken.store(0)
            return Unreachable(InetSocketAddress("192.0.2.2", 2), true, ByteArray(0))
        }
    }

    private suspend fun ReceiveGroup.Member.one(): Int = PacketBatch(1, 100).use { receive(it) }

    @Test fun oneThreadWaitsForManySocketsAndWakesTheOnesWithDatagrams() =
        groupTest {
            val wait = FakeWait().apply { fullAt = 20 }
            val group = ReceiveGroup()
            val sockets = List(20) { FakeSocket { wait }.also { it.wait = wait } }
            val members = sockets.map { group.join(it) }
            val received = Channel<Int>(Channel.UNLIMITED)
            val receivers = members.mapIndexed { i, m -> launch { if (m.one() == 1) received.send(i) } }
            wait.full.await()
            assertEquals(1, group.lanesForTest)
            sockets[7].datagram()
            assertEquals(7, received.receive())
            sockets[3].datagram()
            assertEquals(3, received.receive())
            sockets.forEachIndexed { i, s -> if (i != 7 && i != 3) s.datagram() }
            receivers.forEach { it.join() }
            members.forEach { it.close() }
            wait.closed.await()
            assertEquals(0, group.lanesForTest)
            assertEquals(0, sockets.sumOf { it.own.load() }, "no socket was received on by itself")
        }

    /** A report without a datagram ends the receive with 0, so the caller can look at it. */
    @Test fun aReportEndsTheReceiveWithoutADatagram() =
        groupTest {
            val wait = FakeWait()
            val group = ReceiveGroup()
            val socket = FakeSocket { wait }.also { it.wait = wait }
            val member = group.join(socket)
            val got = async { member.one() }
            // whether the wait has begun or not
            socket.report(2) // the receive itself looks twice at most
            assertEquals(0, got.await())
            member.close()
            wait.closed.await()
        }

    /** A report the receive's first look takes in is the caller's before the receive waits, which nothing would end. */
    @Test fun negative_aReportTakenBeforeTheWaitIsNotHeldBack() =
        groupTest {
            val wait = FakeWait().apply { fullAt = 1 }
            val socket = ReportingSocket { wait }.also { it.wait = wait }
            val member = ReceiveGroup().join(socket)

            // the caller's loop, as a tunnel's: reports are asked for after every receive
            suspend fun report(): Unreachable {
                while (true) {
                    member.one()
                    socket.takeUnreachable()?.let { return it }
                }
            }
            socket.report()
            val first = async { report() }
            select {
                first.onAwait { }
                wait.full.onAwait { fail("the receive waits with a report taken in") }
            }
            // and one that comes while it waits
            val second = async { report() }
            wait.full.await()
            socket.report()
            second.await()
            socket.datagram()
            assertEquals(1, member.one())
            member.close()
            wait.closed.await()
        }

    /** A socket that stays ready without a datagram is looked at every 10 ms once 16 looks found nothing: no thread spins on it. */
    @Test fun negative_aSocketThatIsReadyWithoutADatagramDoesNotSpin() =
        runTest {
            val wait = FakeWait()
            val member =
                ReceiveGroup().join(
                    FakeSocket { wait }.also {
                        it.wait = wait
                        it.report(Int.MAX_VALUE)
                    },
                )
            repeat(16) { assertEquals(0, member.one()) }
            assertEquals(0, currentTime)
            repeat(5) { assertEquals(0, member.one()) }
            assertEquals(50, currentTime)
            member.close()
            wait.closed.await()
        }

    @Test fun aSocketClosedWhileItWaitsEndsItsReceive() =
        groupTest {
            val wait = FakeWait().apply { fullAt = 2 }
            val group = ReceiveGroup()
            val sockets = List(2) { FakeSocket { wait }.also { it.wait = wait } }
            val members = sockets.map { group.join(it) }
            val closed = async { runCatching { members[0].one() } }
            val other = async { members[1].one() }
            wait.full.await()
            sockets[0].close()
            assertTrue(closed.await().exceptionOrNull() is IllegalStateException)
            assertFailsWith<IllegalStateException> { members[0].one() }
            sockets[1].datagram()
            assertEquals(1, other.await())
            members.forEach { it.close() }
            members.forEach { it.close() } // idempotent
            wait.closed.await()
        }

    /** A receive cancelled while it waits takes no datagram with it: the next one gets it. */
    @Test fun aCancelledReceiveLosesNothing() =
        groupTest {
            val wait = FakeWait().apply { fullAt = 1 }
            val group = ReceiveGroup()
            val socket = FakeSocket { wait }.also { it.wait = wait }
            val member = group.join(socket)
            val cancelled = launch { member.one() }
            wait.full.await()
            cancelled.cancelAndJoin()
            socket.datagram()
            assertEquals(1, member.one())
            repeat(200) {
                val r = launch(Dispatchers.Default) { member.one() }
                r.cancel()
                r.join()
            }
            // a cancelled receive may have taken datagrams, none was sent: the next is this one's
            val got = async { member.one() }
            socket.datagram()
            assertEquals(1, got.await())
            member.close()
            wait.closed.await()
        }

    /** The system refuses the wait: the receivers in it and the later ones receive on their own sockets; a new socket waits anew. */
    @Test fun negative_aRefusedWaitLeavesNoReceiverBehind() =
        groupTest {
            val first = FakeWait().apply { fullAt = 3 }
            val waits = ArrayDeque(listOf(first, FakeWait()))
            val second = waits.last()
            val group = ReceiveGroup()
            val sockets = List(3) { FakeSocket { waits.removeFirst() }.also { it.wait = first } }
            val members = sockets.map { group.join(it) }
            val receivers = members.map { async { it.one() } }
            first.full.await()
            first.refused = true
            first.wake()
            assertEquals(listOf(1, 1, 1), receivers.awaitAll())
            assertEquals(listOf(1, 1, 1), sockets.map { it.own.load() })
            first.closed.await()
            assertEquals(1, members[0].one())
            assertEquals(2, sockets[0].own.load())
            val later = FakeSocket { waits.removeFirst() }.also { it.wait = second }
            val m = group.join(later)
            later.datagram()
            assertEquals(1, m.one())
            assertEquals(0, later.own.load())
            (members + m).forEach { it.close() }
            second.closed.await()
        }

    /** No descriptors for a wait, or a socket of another kind: received on as before. */
    @Test fun socketsWithoutAWaitReceiveThemselves() =
        groupTest {
            val group = ReceiveGroup()
            val without = FakeSocket { null }
            val member = group.join(without)
            assertEquals(1, member.one())
            assertEquals(1, without.own.load())
            val wrapped = FakeSocket { error("not asked") }
            val other = group.join(object : DatagramIo by wrapped {})
            assertEquals(1, other.one())
            assertEquals(1, wrapped.own.load())
            assertEquals(0, group.lanesForTest)
            member.close()
            other.close()
        }

    @Test fun aThreadWaitsForABoundedNumberOfSockets() =
        groupTest {
            val waits = ArrayList<FakeWait>()
            val group = ReceiveGroup()
            val members = List(2 * ReceiveGroup.PER_WAIT + 1) { group.join(FakeSocket { FakeWait().also { waits += it } }) }
            assertEquals(3, group.lanesForTest)
            members.forEach { it.close() }
            waits.forEach { it.closed.await() }
            assertEquals(0, group.lanesForTest)
        }

    /** Members come and go from many threads while others wait: no datagram is missed, every wait is given up at the end. */
    @Test fun joiningAndLeavingWhileOthersWait() =
        groupTest {
            val lock = SpinLock()
            val waits = ArrayList<FakeWait>()
            val group = ReceiveGroup()

            suspend fun visit() {
                // the socket's datagrams wake the wait it is in, which only the group knows: every wait there is
                val socket = FakeSocket { FakeWait().also { w -> lock.withLock { waits += w } } }
                val member = group.join(socket)
                repeat(20) {
                    coroutineScope {
                        val got = async(start = CoroutineStart.UNDISPATCHED) { member.one() }
                        socket.datagram()
                        lock.withLock { waits.toList() }.forEach { it.wake() }
                        assertEquals(1, got.await())
                    }
                }
                socket.close()
                member.close()
            }
            coroutineScope { repeat(8) { launch(Dispatchers.Default) { repeat(25) { visit() } } } }
            group.awaitEmpty()
            waits.forEach { it.closed.await() }
        }

    // ---- the platform's sockets ----

    private suspend fun DatagramIo.sendOne(
        to: InetSocketAddress,
        value: Int,
    ) = PacketBatch(1, 16).use { b ->
        b.buffer(0)[0] = value.toByte()
        b.setLength(0, 1)
        b.setAddress(0, to)
        b.count = 1
        assertEquals(1, send(b))
    }

    /** The first byte of the next datagram. */
    private suspend fun ReceiveGroup.Member.value(): Int =
        PacketBatch(4, 100).use { b ->
            do {
                val n = receive(b)
            } while (n == 0)
            b.buffer(0)[0].toInt()
        }

    private suspend fun realSockets(prefer: IoPreference) {
        val group = ReceiveGroup()
        val from = DatagramIo.open(loopback, prefer)
        // few: a test process of Kotlin/Native on macOS may have 256 descriptors
        val sockets = List(30) { DatagramIo.open(loopback, prefer) }
        val members = sockets.map { group.join(it) }
        try {
            // one thread for the receivers too, the one that sends: none of them blocks it
            withContext(Dispatchers.Default.limitedParallelism(1)) {
                repeat(3) { round ->
                    val got = members.map { async { it.value() } }
                    for (i in sockets.indices.reversed()) from.sendOne(sockets[i].localAddress, i + round)
                    assertEquals(sockets.indices.map { it + round }, got.awaitAll())
                }
                // cancelled receives, then the datagrams
                members.map { launch(start = CoroutineStart.UNDISPATCHED) { it.value() } }.forEach { it.cancelAndJoin() }
                for (i in sockets.indices) from.sendOne(sockets[i].localAddress, 100)
                assertEquals(List(30) { 100 }, members.map { it.value() })
                // closed while they wait, half of them; the others go on
                val ended = members.map { m -> async(start = CoroutineStart.UNDISPATCHED) { runCatching { m.value() } } }
                for (i in 0 until 15) sockets[i].close()
                for (i in 0 until 15) assertTrue(ended[i].await().exceptionOrNull().let { it != null && it !is CancellationException })
                for (i in 15 until 30) from.sendOne(sockets[i].localAddress, i)
                assertEquals((15 until 30).toList(), (15 until 30).map { ended[it].await().getOrThrow() })
            }
        } finally {
            sockets.forEach { it.close() }
            members.forEach { it.close() }
            from.close()
        }
        group.awaitEmpty()
    }

    @Test fun acceleratedSocketsOnLoopback() = groupTest { realSockets(IoPreference.Accelerated) }

    /** Kotlin/Native's portable socket has no DF, so it does not open there: the JVM's. */
    @Test fun portableSocketsOnLoopback() =
        groupTest {
            try {
                DatagramIo.open(loopback, IoPreference.Portable).close()
            } catch (_: QuicException.DontFragmentUnavailable) {
                return@groupTest
            }
            realSockets(IoPreference.Portable)
        }

    /** Sockets opened, waited on and closed on many threads at once, the close at any moment of the wait. */
    @Test fun acceleratedSocketsClosedWhileTheyWait() =
        groupTest {
            val group = ReceiveGroup()
            val from = DatagramIo.open(loopback)
            val stays = DatagramIo.open(loopback)
            val staying = group.join(stays)
            coroutineScope {
                repeat(6) { k ->
                    launch(Dispatchers.Default) {
                        repeat(100) { n ->
                            val io = DatagramIo.open(loopback)
                            val m = group.join(io)
                            val r = launch(Dispatchers.Default) { runCatching { m.value() } }
                            if ((n + k) % 3 == 0) from(from, io)
                            if ((n + k) % 3 == 1) yield()
                            io.close()
                            r.join()
                            m.close()
                        }
                    }
                }
                repeat(500) {
                    val got = async { staying.value() }
                    from.trySendOne(stays.localAddress)
                    assertEquals(1, got.await())
                }
            }
            stays.close()
            staying.close()
            from.close()
            group.awaitEmpty()
        }

    private fun from(
        from: DatagramIo,
        to: DatagramIo,
    ) = from.trySendOne(to.localAddress)

    private val sending = SpinLock()

    /** A socket has one sender at a time. */
    private fun DatagramIo.trySendOne(to: InetSocketAddress) =
        PacketBatch(1, 16).use { b ->
            b.buffer(0)[0] = 1
            b.setLength(0, 1)
            b.setAddress(0, to)
            b.count = 1
            sending.withLock { trySend(b) }
        }
}
