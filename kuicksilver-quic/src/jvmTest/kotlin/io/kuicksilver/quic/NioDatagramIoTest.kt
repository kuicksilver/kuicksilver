// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.toByteArray
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

@OptIn(ExperimentalKuicksilverApi::class)
class NioDatagramIoTest {
    private fun batchOf(
        vararg payloads: ByteArray,
        to: InetSocketAddress,
    ): PacketBatch {
        val b = PacketBatch(payloads.size)
        payloads.forEachIndexed {
            i,
            p,
            ->
            b.buffer(i).copyFrom(p, 0, 0, p.size)
            b.setLength(i, p.size)
            b.setAddress(i, to)
        }
        return b
    }

    // the portable transport on purpose: on Linux the default is the accelerated one (KslDatagramIoTest)
    private suspend fun pair(): Pair<DatagramIo, DatagramIo> = one() to one()

    private suspend fun one(): DatagramIo = DatagramIo.open(InetSocketAddress("127.0.0.1", 0), IoPreference.Portable)

    @Test fun loopbackSendReceive() =
        runBlocking {
            val (a, b) = pair()
            try {
                val out = batchOf(byteArrayOf(1, 2, 3), ByteArray(1200) { 7 }, byteArrayOf(9), to = b.localAddress)
                assertEquals(3, a.send(out))
                val inb = PacketBatch(8)
                var got = 0
                withTimeout(5.seconds) {
                    while (got < 3) {
                        inb.clear()
                        got += b.receive(inb)
                    }
                }
                assertEquals(3, got)
                assertEquals(a.localAddress.port, inb.address(0)!!.port)
                out.close()
                inb.close()
            } finally {
                a.close()
                b.close()
            }
        }

    /**
     * A receive waiting in the selector ends when its call is cancelled. runInterruptible interrupts the thread, which makes
     * select return at once without throwing; the loop then selected again with the flag still set, spinning forever, and
     * the cancelled call never ended (a CONNECT-UDP tunnel on the portable socket kept its socket open after its proxy's
     * scope was cancelled, which the leak sentinel reported).
     */
    @Test fun negative_aCancelledReceiveEnds() =
        runBlocking {
            val a = one()
            val into = PacketBatch(1, 2048)
            try {
                val waiting = launch(kotlinx.coroutines.Dispatchers.Default) { a.receive(into) }
                // nothing is sent: after this the receive waits in the selector
                kotlin.test.assertNull(kotlinx.coroutines.withTimeoutOrNull(300.milliseconds) { waiting.join() }, "a receive returned")
                withTimeout(5.seconds) { waiting.cancelAndJoin() }
                assertTrue(waiting.isCancelled)
            } finally {
                into.close()
                a.close()
            }
        }

    /**
     * A receive cancelled as it takes datagrams off the socket: the cancellation does not interrupt the thread that reads
     * the channel (NIO as JDK 8 and Android 7 have it closes a channel whose reader is interrupted, also a non-blocking
     * one), so the socket stays open for the next receive.
     */
    @Test fun negative_aReceiveCancelledWhileItReadsLeavesTheSocketOpen() =
        runBlocking {
            val (a, b) = pair()
            b as NioDatagramIo
            val out = batchOf(byteArrayOf(1), to = b.localAddress)
            val into = PacketBatch(1, 2048)
            try {
                val reads = AtomicInteger()
                val waits = CompletableDeferred<Unit>()
                val interrupted = CompletableDeferred<Boolean>()
                lateinit var receiving: Job
                b.calls.insideForTest = {
                    // the first read finds nothing and the receive waits; the second follows the wait
                    if (reads.incrementAndGet() == 1) {
                        waits.complete(Unit)
                    } else {
                        receiving.cancel()
                        interrupted.complete(Thread.currentThread().isInterrupted)
                    }
                }
                receiving = launch(Dispatchers.Default, CoroutineStart.LAZY) { b.receive(into) }
                receiving.start()
                withTimeout(5.seconds) { waits.await() }
                assertEquals(1, a.send(out))
                withTimeout(5.seconds) { receiving.join() }
                assertEquals(2, reads.get())
                assertFalse(interrupted.await(), "the cancellation interrupted the thread that reads the channel")
                b.calls.insideForTest = null
                assertFalse(b.receiveEnded, "the cancelled receive closed the socket")
                assertEquals(1, a.send(out))
                into.clear()
                assertEquals(1, withTimeout(5.seconds) { b.receive(into) })
            } finally {
                out.close()
                a.close()
                b.close()
                into.close()
            }
        }

    /** The socket closed while another thread is inside a receive or a send: closed after it, and a waiting receive then ends. */
    @Test fun negative_theChannelIsNotClosedUnderACall() =
        runBlocking {
            for (sends in listOf(false, true)) {
                val (a, b) = pair()
                b as NioDatagramIo
                val batch = if (sends) batchOf(byteArrayOf(1), to = a.localAddress) else PacketBatch(1, 2048)
                val into = PacketBatch(1, 2048)
                val go = CountDownLatch(1)
                try {
                    // the receive's own read is the first call, and finds nothing: it waits from then on. The next call is held
                    val waits = CompletableDeferred<Unit>()
                    val inside = CompletableDeferred<Unit>()
                    b.calls.insideForTest = {
                        if (!waits.complete(Unit)) {
                            inside.complete(Unit)
                            check(go.await(30, TimeUnit.SECONDS)) { "the call was never released" }
                        }
                    }
                    val waiting = async(Dispatchers.Default) { runCatching { b.receive(into) } }
                    withTimeout(5.seconds) { waits.await() }
                    val call = async(Dispatchers.IO) { if (sends) b.trySend(batch) else b.receiveQueued(batch) }
                    withTimeout(5.seconds) { inside.await() }
                    b.close()
                    b.close()
                    assertFalse(b.receiveEnded, "closed under a call (sends=$sends)")
                    go.countDown()
                    assertEquals(if (sends) 1 else 0, withTimeout(5.seconds) { call.await() })
                    assertTrue(b.receiveEnded, "the call that ended left the socket open (sends=$sends)")
                    assertTrue(withTimeout(5.seconds) { waiting.await() }.isFailure, "a receive outlived its socket (sends=$sends)")
                    if (sends) assertFails { b.trySend(batch) } else assertEquals(0, b.receiveQueued(batch))
                } finally {
                    go.countDown()
                    a.close()
                    b.close()
                    batch.close()
                    into.close()
                }
            }
        }

    @Test fun trySendDoesNotSuspend() =
        runBlocking {
            val (a, b) = pair()
            try {
                val out = batchOf(byteArrayOf(4), to = b.localAddress)
                assertEquals(1, a.trySend(out))
                out.close()
            } finally {
                a.close()
                b.close()
            }
        }

    @Test fun portableCapabilities() =
        runBlocking {
            val a = one()
            try {
                val c = a.capabilities.value
                // ECT(0) through IP_TOS where the JDK can set it. Windows 11 refuses IP_TOS on a DatagramChannel (SocketException) and
                // the socket then reports no ECN; Windows Server 2025 (the GitHub runner) accepts it. Either way ecnSend matches what
                // IP_TOS holds (nioSetsIpTosEct0); elsewhere it is always on
                if (!onWindows) assertTrue(c.ecnSend, "ecnSend on ${System.getProperty("os.name")}")
                assertFalse(c.ecnReceive)
                assertEquals(1, c.gsoMaxSegments)
                assertFalse(c.gro)
                assertFalse(c.df)
                assertEquals(1, c.batch)
            } finally {
                a.close()
            }
        }

    @Test fun nioSetsIpTosEct0() =
        runBlocking {
            // ADR-0006: the portable socket marks everything it sends ECT(0) through IP_TOS where the platform lets it set the option;
            // it cannot read marks, so ecnReceive stays false. Capability-consistent: ecnSend is reported exactly when IP_TOS holds ECT(0)
            val a = one()
            try {
                val c = a.capabilities.value
                assertFalse(c.ecnReceive)
                if (c.ecnSend) {
                    assertEquals(2, (a as io.kuicksilver.quic.NioDatagramIo).ipTosForTest())
                } else {
                    assertTrue(onWindows, "only Windows (11, not Server 2025) refuses IP_TOS on a DatagramChannel")
                    val tos = runCatching { (a as io.kuicksilver.quic.NioDatagramIo).ipTosForTest() }.getOrDefault(0)
                    assertEquals(0, tos and 3, "no ECN codepoint when ecnSend is off")
                }
            } finally {
                a.close()
            }
        }

    /**
     * RFC 9000 section 14 ("UDP datagrams MUST NOT be fragmented at the IP layer. In IPv4, the Don't Fragment (DF) bit MUST be
     * set if possible") and section 14.2.1 (an endpoint "MUST ignore an ICMP message that claims the PMTU has decreased below
     * QUIC's smallest allowed maximum datagram size"): DF on all traffic, or no QUIC. On Linux every half of the portable socket
     * is in probe mode (`IP_PMTUDISC_PROBE`, and `IPV6_PMTUDISC_PROBE` on a dual-stack socket), set through `ksl`, and the
     * JDK's `IP_DONTFRAGMENT` (DO mode there) is not added; on Windows probe mode where the system takes it, else DO; Apple has
     * no modes: `IPV6_DONTFRAG` through `ksl`, which covers v4-mapped traffic. Datagrams stay within 1200 bytes, so PMTUD stays off (`df` capability
     * false). The forged-ICMP attack itself is `test_udp.c` `udp_fd_df_probe_forged_ptb` (Linux: a raw socket in a user and
     * network namespace of its own); on Windows it cannot be reproduced over loopback, which ignores the cached path MTU
     * (checked on a Windows 11 VM against a real peer instead).
     */
    @Test fun nioSetsDontFragmentWherePossible() =
        runBlocking {
            val (a, b) = pair()
            try {
                a as NioDatagramIo
                val os = (System.getProperty("os.name") ?: "").lowercase()
                val bits = a.dfProbeGranted
                val jdk19 = Runtime.version().feature() >= 19
                when {
                    os.startsWith("linux") -> {
                        assertTrue(
                            io.kuicksilver.native.KslLoader
                                .isAvailable(),
                            "the Linux test needs ksl",
                        )
                        assertTrue(probeComplete(bits), "probe mode on every half: $bits")
                        assertEquals(3, a.dfModeForTest(4), "IP_MTU_DISCOVER = IP_PMTUDISC_PROBE, not DO")
                        if (bits and DF_INET6 != 0) assertEquals(3, a.dfModeForTest(6), "IPV6_MTU_DISCOVER = IPV6_PMTUDISC_PROBE")
                        assertEquals(if (jdk19) false else null, a.dontFragmentForTest(), "the JDK's DO mode not added")
                    }

                    onDarwin -> {
                        assertEquals(DF_INET6 or DF_V4_DO or DF_V6_DO, bits, "Darwin: IPV6_DONTFRAG through ksl, no modes")
                        // the JDK reads Darwin's IPV6_DONTFRAG back, which ksl set
                        assertEquals(if (jdk19) true else null, a.dontFragmentForTest())
                    }

                    os.startsWith("windows") -> {
                        // -1 here was ksl refusing the unbound SOCKET (getsockname: WSAEINVAL), DF left to the JDK's DO option
                        assertTrue(dfComplete(bits), "DF on every half from ksl, probe or DO: $bits")
                        if (bits and DF_V4 != 0) assertEquals(3, a.dfModeForTest(4), "IP_MTU_DISCOVER = IP_PMTUDISC_PROBE")
                        if (bits and DF_V6 != 0) assertEquals(3, a.dfModeForTest(6), "IPV6_MTU_DISCOVER = PROBE")
                        // the JDK's option on Windows is IPV6_MTU_DISCOVER = DO on an AF_INET6 channel (WindowsSocketOptions.c),
                        // true only in DO mode: probe mode reads false, so the JDK's DO mode was not added
                        if (bits and DF_V6 != 0) assertEquals(if (jdk19) false else null, a.dontFragmentForTest(), "the JDK's DO not added")
                        // an AF_INET channel (no IPv6 here): the JDK's option is IP_MTU_DISCOVER, PROBE reads false the same way
                        if (bits and DF_INET6 == 0 && bits and DF_V4 != 0) {
                            assertEquals(if (jdk19) false else null, a.dontFragmentForTest(), "AF_INET: the JDK's DO not added")
                        }
                    }
                }
                assertFalse(a.capabilities.value.df)
                // a 1200-byte datagram still goes out and arrives whole
                val out = batchOf(ByteArray(1200) { 9 }, to = b.localAddress)
                assertEquals(1, a.send(out))
                val inb = PacketBatch(1)
                withTimeout(5.seconds) { while (b.receive(inb) == 0) continue }
                assertEquals(1200, inb.length(0))
                out.close()
                inb.close()
            } finally {
                a.close()
                b.close()
            }
        }

    /**
     * [dfProbe] answers on the channel as [NioDatagramIo.open] hands it over: open and not bound yet, of either family. Windows'
     * getsockname refuses an unbound socket (WSAEINVAL), which made ksl answer -1 there, so the JVM socket had DF only through
     * the JDK's DO-mode option (JDK 19 and later) and none at all below.
     */
    @Test fun dfProbeAnswersOnAnUnboundChannel() {
        assertTrue(
            io.kuicksilver.native.KslLoader
                .isAvailable(),
            "the test hosts ship ksl",
        )
        for (family in listOf(java.net.StandardProtocolFamily.INET, java.net.StandardProtocolFamily.INET6)) {
            val ch =
                try {
                    java.nio.channels.DatagramChannel
                        .open(family)
                } catch (_: UnsupportedOperationException) {
                    continue // no IPv6 here
                }
            try {
                assertEquals(null, ch.localAddress, "not bound")
                val bits = dfProbe(ch)
                assertTrue(dfComplete(bits), "$family: DF on every half of the unbound channel: $bits")
                assertEquals(family == java.net.StandardProtocolFamily.INET6, bits and DF_INET6 != 0, "$family: $bits")
            } finally {
                ch.close()
            }
        }
    }

    /**
     * The DF choice from the [dfProbe] bits: the JDK's `IP_DONTFRAGMENT` (DO on Linux and Windows, IP_DONTFRAG on Apple) only
     * where nothing put DF on the half it covers (an AF_INET socket's only half; an AF_INET6 socket's IPv6 half), so DF is
     * always on; probe mode on every half is what meets section 14.2.1.
     */
    @Test fun dfChoicePerProbeOutcome() {
        val jdk = NioDatagramIo.Companion::usesJdkDontFragment
        assertTrue(jdk(-1), "no ksl (or no descriptor): the JDK's option")
        assertTrue(jdk(0), "Apple, or every mode refused: the JDK's option")
        assertFalse(jdk(DF_V4), "AF_INET in probe mode")
        assertFalse(jdk(DF_V4_DO), "AF_INET in DO mode through ksl")
        assertFalse(jdk(DF_INET6 or DF_V4 or DF_V6), "dual-stack, both halves in probe mode")
        assertTrue(jdk(DF_INET6 or DF_V4), "dual-stack, the IPv6 half without DF: the JDK's option covers it")
        assertFalse(jdk(DF_INET6 or DF_V4 or DF_V6_DO), "dual-stack, the IPv6 half in DO mode")
        assertFalse(jdk(DF_INET6 or DF_V6), "the JDK's option would not reach the IPv4 half anyway (it sets IPV6_MTU_DISCOVER)")
        assertTrue(probeComplete(DF_V4) && probeComplete(DF_INET6 or DF_V4 or DF_V6))
        assertFalse(probeComplete(DF_INET6 or DF_V4), "dual-stack with only the V4 bit: not complete")
        assertFalse(probeComplete(DF_V4_DO) || probeComplete(0) || probeComplete(-1))
        assertTrue(dfComplete(DF_V4_DO) && dfComplete(DF_INET6 or DF_V4 or DF_V6_DO))
        assertFalse(dfComplete(DF_INET6 or DF_V4))
    }

    /**
     * EMSGSIZE as the JDK reports it on Linux (strerror under the process's locale: also a localized text, which `ksl` gives),
     * Android and Windows; anything else is not a path MTU refusal.
     */
    @Test fun messageTooLongPerPlatform() {
        fun tooLong(
            m: String?,
            localized: String? = null,
        ) = NioDatagramIo.isMessageTooLong(java.net.SocketException(m), localized)
        assertTrue(tooLong("Message too long"), "Linux, C locale")
        assertTrue(tooLong("sendto failed: EMSGSIZE (Message too long)"), "Android")
        assertTrue(
            tooLong("sendto: The message is larger than the maximum supported by the underlying transport"),
            "Windows (net_util_md.c)",
        )
        assertTrue(tooLong("Nachricht zu lang", localized = "Nachricht zu lang"), "Linux, de_DE: strerror(EMSGSIZE) through ksl")
        assertFalse(tooLong("Nachricht zu lang"), "a localized text without ksl's strerror is not recognized")
        assertFalse(tooLong("Network is unreachable", localized = "Nachricht zu lang"))
        assertFalse(tooLong(null))
        assertFalse(tooLong("", localized = ""), "an empty localized text matches nothing")
        // the system's own text in this process, where ksl is loaded
        val own = localizedEmsgsizeText()
        if (own != null) assertTrue(tooLong(own, localized = own))
    }

    /**
     * A refusal as too large fails the path only when the retry is refused too: a connected socket's one-shot ICMP error (Linux
     * `sk_err`, even in probe mode) passes the retry; DO mode refuses both. Larger datagrams and other errors propagate as they are.
     */
    @Test fun aRefusalFailsThePathOnlyWhenTheRetryIsRefusedToo() {
        val to = InetSocketAddress("127.0.0.1", 9)
        val tooLong = java.net.SocketException("Message too long")
        var calls = 0
        assertEquals(1200, NioDatagramIo.sendRefusalAware(1200, to, null) { if (calls++ == 0) throw tooLong else 1200 })
        assertEquals(2, calls, "one retry after a one-shot refusal")
        calls = 0
        val e =
            assertFails {
                NioDatagramIo.sendRefusalAware(1200, to, null) {
                    calls++
                    throw tooLong
                }
            }
        assertTrue(e is PathMtuRefusedException && e.size == 1200 && e.destination == to, "refused twice: $e")
        // the system's refusal stays the cause, and the text names it: a CONNECT-UDP proxy recognises it as too large
        assertSame(tooLong, e.cause, "the SocketException is kept as the cause")
        assertTrue("Message too long" in e.message!! && "EMSGSIZE" in e.message!!, e.message)
        assertEquals(2, calls)
        calls = 0
        assertSame(
            tooLong,
            assertFails {
                NioDatagramIo.sendRefusalAware(1201, to, null) {
                    calls++
                    throw tooLong
                }
            },
        )
        assertEquals(1, calls, "above QUIC's floor: no retry, a lost datagram")
        val other = java.net.SocketException("Network is unreachable")
        assertSame(other, assertFails { NioDatagramIo.sendRefusalAware(100, to, null) { throw other } })
    }

    /**
     * Which traffic goes without DF (no DF, no QUIC): none, one half of a dual-stack socket (its sends are refused), or all
     * of it (open fails). The JDK's option covers an AF_INET socket, the IPv6 half of a dual-stack one on Linux and Windows,
     * and both halves on Apple (IPV6_DONTFRAG covers v4-mapped traffic there).
     */
    @Test fun noDfFamilyPerCase() {
        val f = NioDatagramIo.Companion::noDfFamily
        // (bits, the JDK's option took, AF_INET, Apple)
        assertEquals(NioDatagramIo.DF_ALL, f(DF_V4, false, true, false), "AF_INET in probe mode")
        assertEquals(NioDatagramIo.DF_ALL, f(DF_INET6 or DF_V4 or DF_V6, false, false, false), "dual-stack, both in probe mode")
        assertEquals(NioDatagramIo.DF_ALL, f(DF_INET6 or DF_V4_DO or DF_V6_DO, false, false, true), "Apple through ksl")
        assertEquals(NioDatagramIo.DF_ALL, f(-1, true, true, false), "no ksl, AF_INET: the JDK's option")
        assertEquals(NioDatagramIo.DF_ALL, f(-1, true, false, true), "no ksl, Apple: IPV6_DONTFRAG covers v4-mapped traffic")
        assertEquals(NioDatagramIo.DF_ALL, f(DF_INET6 or DF_V4, true, false, false), "the JDK's option covers the IPv6 half ksl left")
        assertEquals(4, f(-1, true, false, false), "no ksl, dual-stack on Linux or Windows: the IPv4 half has none")
        assertEquals(4, f(DF_INET6 or DF_V6, false, false, false), "the IPv4 half refused both modes")
        assertEquals(6, f(DF_INET6 or DF_V4, false, false, false), "the IPv6 half refused both modes, no JDK option")
        assertEquals(NioDatagramIo.DF_NONE, f(-1, false, false, false), "no ksl below JDK 19")
        assertEquals(NioDatagramIo.DF_NONE, f(-1, false, true, false))
        assertEquals(NioDatagramIo.DF_NONE, f(DF_INET6, false, false, false), "both halves refused both modes")
        assertTrue(NioDatagramIo.dfUnavailableDetail(-1, false).contains("below 19"))
        assertTrue(NioDatagramIo.dfUnavailableDetail(DF_INET6, false).contains("refused both"))
    }

    /**
     * A failed probe (Android: the descriptor could not be duplicated, out of file descriptors) is no lasting lack of DF: the
     * socket does not open, with `permanent = false`, so a CONNECT-UDP proxy does not remember the family; no means at all
     * (no ksl below JDK 19) is permanent.
     */
    @Test fun aFailedProbeIsNotAPermanentLackOfDf() =
        runBlocking {
            assertFalse(NioDatagramIo.dfLackPermanent(DF_PROBE_FAILED))
            assertTrue(NioDatagramIo.dfLackPermanent(-1) && NioDatagramIo.dfLackPermanent(0) && NioDatagramIo.dfLackPermanent(DF_INET6))
            assertTrue("file descriptors" in NioDatagramIo.dfUnavailableDetail(DF_PROBE_FAILED, false))
            for ((bits, permanent) in listOf(DF_PROBE_FAILED to false, -1 to true)) {
                NioDatagramIo.dfForTest = { bits to false }
                try {
                    val e =
                        assertFailsWith<QuicException.DontFragmentUnavailable> {
                            DatagramIo.open(InetSocketAddress("127.0.0.1", 0), IoPreference.Portable).close()
                        }
                    assertEquals(permanent, e.permanent, "bits $bits")
                } finally {
                    NioDatagramIo.dfForTest = null
                }
            }
        }

    /**
     * A runtime that does not give the channel's descriptor (Android without the hidden accessor) is a lasting lack of DF
     * with its own reason, not the JDK text of a JVM without `ksl`.
     */
    @Test fun negative_aRuntimeWithoutTheDescriptorSaysSoAndIsPermanent() =
        runBlocking {
            NioDatagramIo.dfForTest = { DF_NO_DESCRIPTOR to false }
            try {
                val e =
                    assertFailsWith<QuicException.DontFragmentUnavailable> {
                        DatagramIo.open(InetSocketAddress("127.0.0.1", 0), IoPreference.Portable).close()
                    }
                assertTrue(e.permanent)
                assertTrue("does not give the socket's descriptor" in e.detail, e.detail)
                assertFalse("below 19" in e.detail || "ksl" in e.detail, e.detail)
            } finally {
                NioDatagramIo.dfForTest = null
            }
        }

    /** No DF on any traffic: the socket does not open, with the typed error. */
    @Test fun negative_aSocketWithoutDfDoesNotOpen() =
        runBlocking {
            NioDatagramIo.dfForTest = { -1 to false } // no ksl, no IP_DONTFRAGMENT (below JDK 19)
            try {
                val e =
                    assertFailsWith<QuicException.DontFragmentUnavailable> {
                        DatagramIo.open(InetSocketAddress("127.0.0.1", 0), IoPreference.Portable).close()
                    }
                assertEquals(null, e.family)
                assertTrue("Don't Fragment" in e.message!!, e.message)
            } finally {
                NioDatagramIo.dfForTest = null
            }
        }

    /**
     * A dual-stack socket whose IPv4 half has no DF skips the slots to IPv4 destinations (reported to the endpoint loop, which
     * fails their path) and still carries the rest of the batch to IPv6.
     */
    @Test fun negative_aDualStackSocketWithoutDfOnItsIpv4HalfRefusesIpv4Sends() =
        runBlocking {
            NioDatagramIo.dfForTest = { inet -> if (inet) 0 to false else (DF_INET6 or DF_V6) to false }
            val a: DatagramIo
            val b: DatagramIo
            try {
                a = DatagramIo.open(InetSocketAddress("::1", 0), IoPreference.Portable)
                b = DatagramIo.open(InetSocketAddress("::1", 0), IoPreference.Portable)
            } finally {
                NioDatagramIo.dfForTest = null
            }
            try {
                assertEquals(4, (a as NioDatagramIo).noDf)
                assertEquals(IpFamily.V4, a.noDfFamily)
                val v4 = InetSocketAddress("127.0.0.1", b.localAddress.port)
                val mapped = InetSocketAddress("::ffff:127.0.0.1", b.localAddress.port)
                // IPv4, IPv6, IPv4-mapped in one batch: the IPv4 slots are skipped, the IPv6 one in between still goes
                val out = PacketBatch(3)
                for ((i, to) in listOf(v4, b.localAddress, mapped).withIndex()) {
                    out.buffer(i).copyFrom(ByteArray(100 + i), 0, 0, 100 + i)
                    out.setLength(i, 100 + i)
                    out.setAddress(i, to)
                }
                assertEquals(3, a.send(out), "the batch is done: the IPv4 slots are skipped, not left for a retry")
                assertEquals(listOf(v4, mapped), a.takeDfRefusals())
                assertEquals(emptyList(), a.takeDfRefusals(), "taken once")
                val inb = PacketBatch(1)
                withTimeout(5.seconds) { while (b.receive(inb) == 0) continue }
                assertEquals(101, inb.length(0), "the IPv6 datagram arrived")
                inb.close()
                out.close()
            } finally {
                a.close()
                b.close()
            }
        }

    /** [n] datagrams of 100 + i bytes, slot i to [nowhere] when in [refused], else to [to]. The JDK refuses port 0 on every system. */
    private fun batchWithRefused(
        n: Int,
        to: InetSocketAddress,
        refused: Set<Int>,
        nowhere: InetSocketAddress = InetSocketAddress("127.0.0.1", 0),
    ): PacketBatch {
        val out = PacketBatch(n)
        for (i in 0 until n) {
            out.buffer(i).copyFrom(ByteArray(100 + i), 0, 0, 100 + i)
            out.setLength(i, 100 + i)
            out.setAddress(i, if (i in refused) nowhere else to)
        }
        return out
    }

    /**
     * A datagram the system refuses costs its own slot only, wherever it stands in the batch: the others, which in a stateless
     * batch answer other clients, still leave. The accelerated and the portable socket alike, `send` and `trySend`.
     */
    @Test fun aRefusedSlotLeavesTheRestOfTheBatch() =
        runBlocking {
            for (prefer in IoPreference.entries) {
                val a = DatagramIo.open(InetSocketAddress("127.0.0.1", 0), prefer)
                val b = one()
                // macOS takes port 0 from the accelerated socket; IPv6 from an IPv4 socket is refused everywhere
                val nowhere = InetSocketAddress(if (a is NioDatagramIo) "127.0.0.1" else "::1", if (a is NioDatagramIo) 0 else 9)
                val inb = PacketBatch(8)
                try {
                    for (refused in listOf(emptySet(), setOf(0), setOf(1), setOf(3), setOf(0, 2, 3))) {
                        for (suspending in listOf(true, false)) {
                            val name = "$prefer, refused $refused, suspending $suspending"
                            val out = batchWithRefused(4, b.localAddress, refused, nowhere)
                            assertEquals(4, if (suspending) a.send(out) else a.trySend(out), name)
                            assertEquals(refused.size, (a as RefusedSlots).takeRefused(), name)
                            assertEquals(0, a.takeRefused(), "$name: taken once")
                            val got = ArrayList<Int>()
                            withTimeout(5.seconds) {
                                while (got.size < 4 - refused.size) {
                                    inb.clear()
                                    val n = b.receive(inb)
                                    for (i in 0 until n) got += inb.length(i) - 100
                                }
                            }
                            assertEquals((0..3).filter { it !in refused }, got, name)
                            out.close()
                        }
                    }
                } finally {
                    inb.close()
                    a.close()
                    b.close()
                }
            }
        }

    /** A socket nothing leaves from says so: a batch refused whole fails the call, and so does any batch on a closed socket. */
    @Test fun negative_aBatchRefusedWholeOrAClosedSocketFailsTheSend() =
        runBlocking<Unit> {
            val a = one()
            val b = one()
            val whole = batchWithRefused(3, b.localAddress, setOf(0, 1, 2))
            val mixed = batchWithRefused(3, b.localAddress, setOf(1))
            try {
                assertFailsWith<java.net.SocketException> { a.send(whole) }
                assertFailsWith<java.net.SocketException> { a.trySend(whole) }
                assertEquals(0, (a as RefusedSlots).takeRefused(), "the loop counts a failed call's whole batch")
                assertEquals(3, a.send(mixed), "the socket still works")
                a.close()
                assertFailsWith<java.io.IOException> { a.trySend(mixed) }
            } finally {
                a.close()
                b.close()
                whole.close()
                mixed.close()
            }
        }

    /**
     * An IPv4 bind keeps the AF_INET channel when DF took on it, else the dual-stack one, whose IPv4 sends are refused. The
     * JDK's option exists from JDK 19 only (`jdk.net.ExtendedSocketOptions.IP_DONTFRAGMENT`): below, a stub saying it took
     * on the dual-stack channel cannot make the AF_INET channel be tried, which the runtime's own gate decides. [dfProbe]'s
     * means (`ksl` here) are tried on the AF_INET channel on any JDK and on Apple too. Off Apple on JDK 19 and later the
     * `ksl` cases passed before that, so their end-to-end guard is jdk-compat (17) on Linux and Windows, and for Apple the
     * macOS runs (the pure gate is [inetChannelOnlyWhereItGetsDf]).
     */
    @Test fun anIpv4BindTakesAfInetOnlyWithDf(): Unit =
        runBlocking {
            val v4 = InetSocketAddress("127.0.0.1", 0)
            val jdk19 = Runtime.version().feature() >= 19
            assertEquals(jdk19, NioDatagramIo.hasJdkDontFragmentForTest(), "IP_DONTFRAGMENT exists from JDK 19 on")
            NioDatagramIo.dfForTest = { -1 to true } // no ksl, the JDK's option takes
            try {
                DatagramIo.open(v4, IoPreference.Portable).use {
                    when {
                        // Apple: the JDK's option covers both halves of the dual-stack channel, which stays
                        onDarwin -> {
                            assertEquals(null, (it as NioDatagramIo).noDfFamily)
                        }

                        // below JDK 19 the runtime has no option to put on AF_INET: the dual-stack channel stays
                        !jdk19 -> {
                            assertEquals(IpFamily.V4, (it as NioDatagramIo).noDfFamily)
                        }

                        else -> {
                            // AF_INET: DF on all it can send; IPv6 is refused as without DF (it cannot reach IPv6 at all)
                            assertEquals(IpFamily.V6, (it as NioDatagramIo).noDfFamily)
                            val six = batchOf(ByteArray(10), to = InetSocketAddress("::1", 9))
                            assertEquals(1, it.send(six))
                            assertEquals(listOf(InetSocketAddress("::1", 9)), it.takeDfRefusals())
                        }
                    }
                }
            } finally {
                NioDatagramIo.dfForTest = null
            }
            // ksl whose dual-stack IPv4 half refused both modes, DF on AF_INET (Apple: IPV6_DONTFRAG refused, IP_DONTFRAG taken)
            for ((dual, inet) in listOf((DF_INET6 or DF_V6) to DF_V4, DF_INET6 to DF_V4, DF_INET6 to DF_V4_DO)) {
                NioDatagramIo.dfForTest = { isInet -> (if (isInet) inet else dual) to false }
                try {
                    DatagramIo.open(v4, IoPreference.Portable).use {
                        assertEquals(IpFamily.V6, (it as NioDatagramIo).noDfFamily, "AF_INET kept: dual-stack $dual, AF_INET $inet")
                    }
                } finally {
                    NioDatagramIo.dfForTest = null
                }
            }
            NioDatagramIo.dfForTest = { inet -> if (inet) 0 to false else (DF_INET6 or DF_V6) to false } // AF_INET took nothing
            try {
                DatagramIo
                    .open(
                        v4,
                        IoPreference.Portable,
                    ).use { assertEquals(4, (it as NioDatagramIo).noDf, "the dual-stack channel stayed") }
            } finally {
                NioDatagramIo.dfForTest = null
            }
            // both halves refused and AF_INET refused too: no DF on any traffic, the socket does not open and leaves none open
            val opened = java.util.Collections.synchronizedList(mutableListOf<java.nio.channels.DatagramChannel>())
            var firstInet: Boolean? = null
            NioDatagramIo.channelOpenedForTest = { opened += it }
            NioDatagramIo.dfForTest = { inet ->
                if (firstInet == null) firstInet = inet
                (if (inet) 0 else DF_INET6) to false
            }
            try {
                assertFailsWith<QuicException.DontFragmentUnavailable> { DatagramIo.open(v4, IoPreference.Portable).close() }
            } finally {
                NioDatagramIo.dfForTest = null
                NioDatagramIo.channelOpenedForTest = null
            }
            assertEquals(if (firstInet == true) 1 else 2, opened.size, "the dual-stack channel, then the AF_INET one")
            assertTrue(opened.none { it.isOpen }, "no channel left open")
        }

    /**
     * A wildcard whose dual-stack channel has DF on its IPv6 half only (the dual-stack seam; the IPV6_V6ONLY channel and the
     * AF_INET one get theirs, through `ksl` here) is two channels on one port, IPV6_V6ONLY and AF_INET, for 0.0.0.0 and `::`
     * alike (owner decision: every interface of both families; two sockets where one dual-stack socket cannot be had): no
     * family without DF, the wildcard asked for reported, and an IPv4 and an IPv6 peer both reached and answered from the port.
     */
    @Test fun aWildcardWithoutDfOnTheDualStackIpv4HalfIsTwoChannels() =
        runBlocking {
            val peer4 = one()
            val peer6 = runCatching { DatagramIo.open(InetSocketAddress("::1", 0), IoPreference.Portable) }.getOrNull()
            try {
                for (host in listOf("0.0.0.0", "::")) {
                    val w = openSplit(host, 0)
                    try {
                        assertTrue(w.splitForTest, host)
                        assertEquals(null, w.noDfFamily, host)
                        assertEquals(NioDatagramIo.DF_ALL, w.noDf, host)
                        assertContentEquals(ByteArray(if (host == "::") 16 else 4), w.localAddress.ipBytesNoDns(), "$host reported")
                        for (p in listOfNotNull(peer4, peer6)) {
                            val ip = if (p === peer4) "127.0.0.1" else "::1"
                            assertEquals(1, p.send(batchOf(ByteArray(100) { 5 }, to = InetSocketAddress(ip, w.localAddress.port))))
                            val inb = PacketBatch(1)
                            withTimeout(5.seconds) { while (w.receive(inb) == 0) continue }
                            assertEquals(100, inb.length(0), "$host from $ip")
                            assertEquals(1, w.send(batchOf(ByteArray(60), to = inb.address(0)!!)))
                            assertEquals(emptyList(), w.takeDfRefusals())
                            val back = PacketBatch(1)
                            withTimeout(5.seconds) { while (p.receive(back) == 0) continue }
                            assertEquals(w.localAddress.port, back.address(0)!!.port, "$host answered $ip from the port")
                            inb.close()
                            back.close()
                        }
                    } finally {
                        w.close()
                    }
                }
            } finally {
                peer4.close()
                peer6?.close()
            }
        }

    /** A split socket on an explicit port binds both channels to it; port 0 gets a port free on both sides beside held IPv4 ports. */
    @Test fun aSplitSocketTakesOnePortForBothChannels() =
        runBlocking {
            // an explicit port free on both families when taken; another process may bind it before the split does: another port
            var explicit: NioDatagramIo? = null
            var free = 0
            for (attempt in 0 until 8) {
                free = java.net.DatagramSocket(java.net.InetSocketAddress("0.0.0.0", 0)).use { it.localPort }
                explicit =
                    try {
                        openSplit("::", free)
                    } catch (_: java.net.BindException) {
                        null
                    }
                if (explicit != null) break
            }
            checkNotNull(explicit) { "no explicit port could be had in 8 tries" }.use { assertEquals(free, it.localAddress.port) }
            val held = mutableListOf<java.net.DatagramSocket>()
            try {
                repeat(2000) { held += java.net.DatagramSocket(java.net.InetSocketAddress("127.0.0.1", 0)) }
                repeat(16) { openSplit("0.0.0.0", 0).use { w -> assertTrue(w.splitForTest) } }
            } finally {
                held.forEach { it.close() }
            }
        }

    /**
     * negative: no split where it cannot be had: IPV6_V6ONLY not set (the JVM without `ksl`), or the IPv6-only channel or the
     * AF_INET one without DF. 0.0.0.0 then takes the AF_INET channel (IPv6 without DF), `::` keeps the dual-stack one (IPv4
     * without DF), as before; a specific address never splits.
     */
    @Test fun negative_noSplitWhereItCannotBeHad() =
        runBlocking {
            NioDatagramIo.v6OnlyForTest = { false } // IPV6_V6ONLY not set: the JVM without ksl
            try {
                assertNoSplit("no IPV6_V6ONLY")
            } finally {
                NioDatagramIo.v6OnlyForTest = null
            }
            NioDatagramIo.dfV6OnlyForTest = { DF_INET6 to false }
            try {
                assertNoSplit("IPv6-only channel without DF")
            } finally {
                NioDatagramIo.dfV6OnlyForTest = null
            }
            // the AF_INET channel of the split without DF: no split either, and no channel left open
            val opened = java.util.Collections.synchronizedList(mutableListOf<java.nio.channels.DatagramChannel>())
            NioDatagramIo.channelOpenedForTest = { opened += it }
            NioDatagramIo.dfV6OnlyForTest = { (DF_INET6 or DF_V6) to false }
            NioDatagramIo.dfForTest = { inet -> if (inet) 0 to false else (DF_INET6 or DF_V6) to false }
            try {
                DatagramIo.open(InetSocketAddress("::", 0), IoPreference.Portable).use {
                    assertFalse((it as NioDatagramIo).splitForTest)
                    assertEquals(IpFamily.V4, it.noDfFamily)
                }
            } finally {
                NioDatagramIo.dfForTest = null
                NioDatagramIo.dfV6OnlyForTest = null
                NioDatagramIo.channelOpenedForTest = null
            }
            assertTrue(opened.none { it.isOpen }, "no channel left open")
            openDualWithoutV4Df("::1").use { assertFalse(it.splitForTest, "::1 is one channel") }
        }

    /**
     * Apple: the JDK's `IPV6_DONTFRAG` covers a dual-stack channel's v4-mapped traffic from macOS 15 (Darwin 24) on only
     * (quic-go `sys_conn_df_darwin.go`; `ksl_udp.c`'s check). Without `ksl` (the seam) an IPv4 bind keeps the dual-stack
     * channel where it does and takes the AF_INET one where it does not; the rule's edges; the loopback check agrees with the
     * release rule on this host.
     */
    @Test fun appleJdkOptionCoversV4MappedTrafficFromMacOs15Only() =
        runBlocking {
            assertTrue(NioDatagramIo.macOsMapsDf("15.0") && NioDatagramIo.macOsMapsDf("26.7.3"))
            assertFalse(NioDatagramIo.macOsMapsDf("14.6.1") || NioDatagramIo.macOsMapsDf("12.0") || NioDatagramIo.macOsMapsDf("10.16"))
            assertFalse(NioDatagramIo.macOsMapsDf("") || NioDatagramIo.macOsMapsDf("x"))
            if (!onDarwin || !NioDatagramIo.hasJdkDontFragmentForTest()) return@runBlocking
            val check = NioDatagramIo.appleMapsDfCheck()
            assertEquals(if (NioDatagramIo.macOsMapsDf(System.getProperty("os.version"))) 1 else 0, check, "the loopback check")
            for (maps in listOf(true, false)) {
                NioDatagramIo.appleMapsDfForTest = maps
                NioDatagramIo.dfForTest = { -1 to true } // no ksl, the JDK's option takes
                try {
                    DatagramIo.open(InetSocketAddress("127.0.0.1", 0), IoPreference.Portable).use {
                        assertEquals(if (maps) null else IpFamily.V6, (it as NioDatagramIo).noDfFamily, "maps $maps")
                    }
                    assertEquals(
                        maps,
                        NioDatagramIo.noDfFamily(-1, true, inet = false, onApple = NioDatagramIo.appleJdkMapsDf()) == NioDatagramIo.DF_ALL,
                    )
                } finally {
                    NioDatagramIo.dfForTest = null
                    NioDatagramIo.appleMapsDfForTest = null
                }
            }
        }

    /** A NIO socket on [host] whose dual-stack channel has DF on its IPv6 half only (seam), the rest as the system sets it. */
    private suspend fun openDualWithoutV4Df(host: String): NioDatagramIo {
        NioDatagramIo.dfForTest = { inet -> (if (inet) DF_V4 else DF_INET6 or DF_V6) to false }
        try {
            return DatagramIo.open(InetSocketAddress(host, 0), IoPreference.Portable) as NioDatagramIo
        } finally {
            NioDatagramIo.dfForTest = null
        }
    }

    /** [negative_noSplitWhereItCannotBeHad]: 0.0.0.0 takes the AF_INET channel, `::` keeps the dual-stack one, neither splits. */
    private suspend fun assertNoSplit(name: String) {
        openDualWithoutV4Df("0.0.0.0").use {
            assertFalse(it.splitForTest, name)
            assertEquals(IpFamily.V6, it.noDfFamily, "$name: 0.0.0.0 on AF_INET")
        }
        openDualWithoutV4Df("::").use {
            assertFalse(it.splitForTest, name)
            assertEquals(IpFamily.V4, it.noDfFamily, "$name: :: on the dual-stack channel")
        }
    }

    /** [openDualWithoutV4Df] where the split's channels get DF (the IPv6-only one through the seam): a split socket on [port]. */
    private suspend fun openSplit(
        host: String,
        port: Int,
    ): NioDatagramIo {
        NioDatagramIo.dfV6OnlyForTest = { (DF_INET6 or DF_V6) to false }
        NioDatagramIo.dfForTest = { inet -> (if (inet) DF_V4 else DF_INET6 or DF_V6) to false }
        try {
            return DatagramIo.open(InetSocketAddress(host, port), IoPreference.Portable) as NioDatagramIo
        } finally {
            NioDatagramIo.dfForTest = null
            NioDatagramIo.dfV6OnlyForTest = null
        }
    }

    /**
     * A failure to open the AF_INET channel closes the dual-stack one too, and both are closed when it fails after opening.
     * Where the runtime has no IPv6 the first channel is already AF_INET and fails alone.
     */
    @Test fun negative_aFailedInetChannelClosesTheDualStackOne() {
        val opened = java.util.Collections.synchronizedList(mutableListOf<java.nio.channels.DatagramChannel>())
        var firstInet: Boolean? = null
        NioDatagramIo.channelOpenedForTest = { opened += it }
        NioDatagramIo.dfForTest = { inet ->
            if (firstInet == null) firstInet = inet
            if (inet) throw java.io.IOException("Too many open files") else (DF_INET6 or DF_V6) to false
        }
        try {
            val e = assertFailsWith<java.io.IOException> { NioDatagramIo.open(InetSocketAddress("127.0.0.1", 0)) }
            assertEquals("Too many open files", e.message)
        } finally {
            NioDatagramIo.dfForTest = null
            NioDatagramIo.channelOpenedForTest = null
        }
        assertEquals(if (firstInet == true) 1 else 2, opened.size, "the dual-stack channel, then the AF_INET one")
        assertTrue(opened.none { it.isOpen }, "no channel left open")
    }

    /**
     * When closing the channel [NioDatagramIo.open] drops fails, the one it kept is closed too and the failure propagates.
     * Where the runtime has no IPv6 the first channel is already AF_INET: nothing is dropped and the socket opens.
     */
    @Test fun negative_aFailedCloseOfTheDroppedChannelClosesTheKeptOne() {
        val opened = java.util.Collections.synchronizedList(mutableListOf<java.nio.channels.DatagramChannel>())
        var firstInet: Boolean? = null
        NioDatagramIo.channelOpenedForTest = { opened += it }
        NioDatagramIo.dfForTest = { inet ->
            if (firstInet == null) firstInet = inet
            (if (inet) DF_V4 else DF_INET6 or DF_V6) to false
        }
        NioDatagramIo.closingDroppedForTest = { throw java.io.IOException("close failed") }
        try {
            val io = runCatching { NioDatagramIo.open(InetSocketAddress("127.0.0.1", 0)) }
            if (firstInet == true) {
                io.getOrThrow().close()
                assertEquals(1, opened.size, "no IPv6: one AF_INET channel, nothing dropped")
            } else {
                val e = assertFailsWith<java.io.IOException> { io.getOrThrow() }
                assertEquals("close failed", e.message)
                assertEquals(2, opened.size, "the dual-stack channel, then the AF_INET one")
                assertFalse(opened[1].isOpen, "the kept channel is closed")
            }
        } finally {
            NioDatagramIo.dfForTest = null
            NioDatagramIo.channelOpenedForTest = null
            NioDatagramIo.closingDroppedForTest = null
            opened.forEach { runCatching { it.close() } } // the dropped one, whose close the hook stopped
        }
    }

    /** A failure once the channel is registered closes the channel and its selector. */
    @Test fun negative_aFailureAfterRegisteringClosesChannelAndSelector() {
        var channel: java.nio.channels.DatagramChannel? = null
        var selector: java.nio.channels.Selector? = null
        NioDatagramIo.dfForTest = { inet -> (if (inet) DF_V4 else DF_INET6 or DF_V4 or DF_V6) to false }
        NioDatagramIo.registeredForTest = { ch, sel ->
            channel = ch
            selector = sel
            throw java.io.IOException("register failed")
        }
        try {
            val e = assertFailsWith<java.io.IOException> { NioDatagramIo.open(InetSocketAddress("127.0.0.1", 0)) }
            assertEquals("register failed", e.message)
        } finally {
            NioDatagramIo.dfForTest = null
            NioDatagramIo.registeredForTest = null
        }
        assertFalse(checkNotNull(channel).isOpen, "the channel is closed")
        assertFalse(checkNotNull(selector).isOpen, "its selector is closed")
    }

    /** A failure in the socket's construction (its write selector's setup) closes the write selector, the selector and the channel. */
    @Test fun negative_aFailedConstructionClosesBothSelectorsAndTheChannel() {
        var channel: java.nio.channels.DatagramChannel? = null
        var selector: java.nio.channels.Selector? = null
        var writeSelector: java.nio.channels.Selector? = null
        NioDatagramIo.dfForTest = { inet -> (if (inet) DF_V4 else DF_INET6 or DF_V4 or DF_V6) to false }
        NioDatagramIo.registeredForTest = { ch, sel ->
            channel = ch
            selector = sel
        }
        NioDatagramIo.writeSelectorOpenedForTest = {
            writeSelector = it
            throw java.io.IOException("write selector failed")
        }
        try {
            val e = assertFailsWith<java.io.IOException> { NioDatagramIo.open(InetSocketAddress("127.0.0.1", 0)) }
            assertEquals("write selector failed", e.message)
        } finally {
            NioDatagramIo.dfForTest = null
            NioDatagramIo.registeredForTest = null
            NioDatagramIo.writeSelectorOpenedForTest = null
        }
        assertFalse(checkNotNull(writeSelector).isOpen, "the write selector is closed")
        assertFalse(checkNotNull(selector).isOpen, "the read selector is closed")
        assertFalse(checkNotNull(channel).isOpen, "the channel is closed")
    }

    /**
     * The channel family: an AF_INET channel is tried for an IPv4 bind whose dual-stack channel has no DF on its IPv4 traffic
     * (the JDK's option sets only the IPv6 half on Linux and Windows; [dfProbe]'s IPv4 half refused, Apple included), and
     * kept only when DF took on it.
     */
    @Test fun inetChannelOnlyWhereItGetsDf() {
        val tries = NioDatagramIo.Companion::triesInet
        // (bits of the dual-stack channel, the JDK's option took on it, local is IPv6, Apple, the JDK has the option)
        assertTrue(tries(-1, true, false, false, true), "no ksl, IPv4 bind: the JDK's option reaches IPv4 only on AF_INET")
        assertTrue(tries(-1, false, false, false, true), "no ksl, the JDK's option did not take on the dual-stack channel")
        assertTrue(tries(DF_INET6 or DF_V6, false, false, false, true), "ksl, IPv4 half refused both modes")
        assertTrue(tries(DF_INET6 or DF_V6_DO, false, false, false, true))
        assertFalse(tries(DF_INET6 or DF_V4 or DF_V6, false, false, false, true), "probe mode on both halves")
        assertFalse(tries(DF_INET6 or DF_V4 or DF_V6_DO, false, false, false, true), "DF on both halves")
        assertFalse(tries(DF_INET6 or DF_V4, true, false, false, true), "the IPv4 half has DF; the JDK's option covers the IPv6 half")
        assertFalse(tries(DF_INET6 or DF_V4, false, false, false, true), "only the IPv6 half lacks DF: AF_INET would lose IPv6")
        assertFalse(tries(-1, true, true, false, true), "an IPv6 bind stays dual-stack")
        assertFalse(tries(DF_INET6, false, true, false, false), "an IPv6 bind stays dual-stack, ksl refused or not")
        assertFalse(tries(-1, true, false, true, true), "Apple: the JDK's option covers v4-mapped traffic")
        assertFalse(tries(DF_INET6 or DF_V4_DO or DF_V6_DO, false, false, true, false), "Apple: IPV6_DONTFRAG took")
        assertTrue(tries(DF_INET6, false, false, true, false), "Apple, IPV6_DONTFRAG refused: ksl's IP_DONTFRAG on AF_INET")
        assertTrue(tries(-1, false, false, true, true), "Apple, the JDK's option did not take: tried on AF_INET")
        assertFalse(tries(-1, false, false, false, false), "no JDK option (below JDK 19, Android): AF_INET gains nothing")
        assertFalse(tries(0, false, false, false, false), "ksl set nothing and no JDK option: nothing could take on AF_INET")
        assertTrue(tries(DF_INET6 or DF_V6, false, false, false, false), "IPv4 half refused (ksl, or android.system.Os): on AF_INET")
        assertTrue(tries(DF_INET6, false, false, false, false), "both halves refused (open threw before): ksl on AF_INET")
        assertFalse(tries(DF_PROBE_FAILED, false, false, false, false), "Android, the probe failed: nothing to set on AF_INET")
        assertFalse(tries(DF_NO_DESCRIPTOR, false, false, false, false), "Android without the descriptor: neither")
        assertFalse(tries(DF_V4, false, false, false, true), "already AF_INET with DF")
        val keeps = NioDatagramIo.Companion::keepsInet
        assertTrue(keeps(-1, true), "no ksl: the JDK's option took")
        assertTrue(keeps(DF_V4, false), "ksl: probe mode on AF_INET")
        assertTrue(keeps(DF_V4_DO, false), "ksl: DO mode on AF_INET (Apple: IP_DONTFRAG)")
        assertFalse(keeps(0, false), "both modes refused and no JDK option: the dual-stack channel stays")
        assertFalse(keeps(-1, false), "the JDK's option did not take")
    }

    @Test fun nioClearsTosAfterValidationFailure() =
        runBlocking {
            val a = one()
            try {
                a.disableEcnMarking()
                assertEquals(0, (a as io.kuicksilver.quic.NioDatagramIo).ipTosForTest())
                assertFalse(a.capabilities.value.ecnSend)
            } finally {
                a.close()
            }
        }

    @Test fun closeUnblocksReceive() =
        runBlocking {
            var selector: java.nio.channels.Selector? = null
            NioDatagramIo.registeredForTest = { _, s -> selector = s }
            val a =
                try {
                    one()
                } finally {
                    NioDatagramIo.registeredForTest = null
                }
            val inb = PacketBatch(4)
            val job =
                async(start = CoroutineStart.UNDISPATCHED) {
                    try {
                        a.receive(inb)
                        "returned"
                    } catch (
                        e: Exception,
                    ) {
                        "failed"
                    }
                }
            withTimeout(10.seconds) { while (!isWaitedOn(checkNotNull(selector))) yield() }
            assertFalse(job.isCompleted, "the receive waits")
            a.close()
            assertEquals("failed", withTimeout(10.seconds) { job.await() }, "the close woke the waiting receive")
            inb.close()
        }

    /** Whether a thread is inside [selector]'s select: it holds the selector's monitor for as long as it waits. */
    private fun isWaitedOn(selector: java.nio.channels.Selector): Boolean {
        val id = System.identityHashCode(selector)
        return java.lang.management.ManagementFactory
            .getThreadMXBean()
            .dumpAllThreads(true, false)
            .any { t -> t.lockedMonitors.any { it.identityHashCode == id && it.className == selector.javaClass.name } }
    }

    @Test fun emptyDatagramDoesNotStopReceive() =
        runBlocking {
            val (a, b) = pair()
            try {
                val out = batchOf(ByteArray(0), ByteArray(10) { 3 }, to = b.localAddress)
                assertEquals(2, a.send(out))
                val inb = PacketBatch(4)
                var got = ByteArray(0)
                withTimeout(5.seconds) {
                    while (got.size !=
                        10
                    ) {
                        inb.clear()
                        val n = b.receive(inb)
                        for (i in 0 until n) {
                            if (inb.length(i) ==
                                10
                            ) {
                                got = inb.buffer(i).toByteArray(10)
                            }
                        }
                    }
                }
                assertContentEquals(ByteArray(10) { 3 }, got)
                out.close()
                inb.close()
            } finally {
                a.close()
                b.close()
            }
        }

    @Test fun stableAddressReusesInstance() =
        runBlocking {
            val (a, b) = pair()
            try {
                val out = batchOf(byteArrayOf(1), byteArrayOf(2), to = b.localAddress)
                a.send(out)
                val inb = PacketBatch(1)
                val seen = ArrayList<InetSocketAddress>()
                withTimeout(5.seconds) {
                    while (seen.size < 2) {
                        inb.clear()
                        if (b.receive(inb) == 1) seen += inb.address(0)!!
                    }
                }
                assertSame(seen[0], seen[1])
                out.close()
                inb.close()
            } finally {
                a.close()
                b.close()
            }
        }
}

private val onWindows: Boolean = System.getProperty("os.name").orEmpty().startsWith("Windows")
