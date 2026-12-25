// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class, ExperimentalAtomicApi::class, InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectInterest
import io.ktor.network.selector.Selectable
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.close
import io.ktor.utils.io.errors.PosixException
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readByte
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.LeakRegistry
import kotlinx.cinterop.toKString
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException
import kotlinx.io.readByteArray
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Runs [use] with a loopback port that no socket listens on and that is held while it runs, so a connect to it is refused
 * (on Apple a socket with SO_REUSEADDR could still bind it; nothing in these tests does). A port that was only freed (a listener closed before the connect) can be taken in between: by another process's
 * listener, or as the connect's own port (a TCP self-connect); that connect then really succeeds.
 */
internal expect suspend fun <T> withRefusedLoopbackPort(
    selector: SelectorManager,
    use: suspend (port: Int) -> T,
): T

/** The addresses the native sockets report are the ones the system bound and connected (the JVM reports names instead). */
class TcpSocketsNativeTest {
    @Test fun ipv6AddressesAreTheBoundOnes() =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            try {
                withTimeout(30.seconds) {
                    val server =
                        runCatching { bindTcp(selector, "::1", 0) }.getOrElse {
                            println("skipped: needs an IPv6 loopback ($it)")
                            return@withTimeout
                        }
                    server.use {
                        val local = server.localAddress as InetSocketAddress
                        assertEquals("::1", local.hostname)
                        val accepted = async { server.accept() }
                        connectTcp(selector, InetSocketAddress("::1", local.port)).use { client ->
                            assertEquals(InetSocketAddress("::1", local.port), client.remoteAddress)
                            assertEquals("::1", (client.localAddress as InetSocketAddress).hostname)
                            accepted.await().use { peer ->
                                assertEquals(InetSocketAddress("::1", local.port), peer.localAddress)
                                assertEquals(client.localAddress, peer.remoteAddress)
                                val out = client.openWriteChannel()
                                out.writeFully(byteArrayOf(7, 8, 9))
                                out.flushAndClose()
                                assertContentEquals(byteArrayOf(7, 8, 9), peer.openReadChannel().readBuffer().readByteArray())
                            }
                        }
                    }
                }
            } finally {
                selector.close()
            }
        }

    @Test fun ipv4AddressesAreTheBoundOnes() =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            try {
                withTimeout(30.seconds) {
                    bindTcp(selector, "127.0.0.1", 0).use { server ->
                        val local = server.localAddress as InetSocketAddress
                        assertEquals("127.0.0.1", local.hostname)
                        val accepted = async { server.accept() }
                        connectTcp(selector, InetSocketAddress("::ffff:127.0.0.1", local.port)).use { client ->
                            // an IPv4-mapped literal is connected over IPv4
                            assertEquals(InetSocketAddress("127.0.0.1", local.port), client.remoteAddress)
                            accepted.await().use { peer -> assertEquals(client.localAddress, peer.remoteAddress) }
                        }
                    }
                }
            } finally {
                selector.close()
            }
        }

    /**
     * The application's stream fails mid-response (a handler that threw): the write loop ends the connection with a reset,
     * so a peer reading to the end gets an error. Before, the loop shut the output down and the peer saw a clean end of a
     * cut stream, which for a close-delimited body is indistinguishable from the whole one.
     */
    @Test fun negative_aFailedStreamResetsTheConnection() =
        resetTest { sock ->
            val out = sock.openWriteChannel()
            out.writeFully(ByteArray(64 shl 10))
            out.flush()
            out.close(IOException("the handler failed"))
        }

    /**
     * [abort] resets the connection (`SO_LINGER` 0, no shutdown), as on the JVM. Before, it shut both directions down and
     * the peer saw a clean end; the kernel kept the unsent bytes until TCP gave up on the peer.
     */
    @Test fun negative_abortResetsTheConnection() =
        resetTest { sock ->
            val out = sock.openWriteChannel()
            out.writeFully(ByteArray(64 shl 10))
            out.flush()
            sock.abort()
            assertNull((sock as NativeTcpSocket).resetFailure, "SO_LINGER 0 could not be set")
        }

    /**
     * A wait for data whose select fails (here a selector that throws, as one closed under its sockets does) fails the
     * read channel with that failure. Before, the read loop broke out on it and closed the channel cleanly: the reader
     * saw a clean end of a stream nobody had ended.
     */
    @Test fun negative_aFailedSelectFailsTheReadChannel() =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            val failing = FailingReadSelector(selector)
            try {
                withTimeout(30.seconds) {
                    val server = bindTcp(selector, "127.0.0.1", 0)
                    val port = (server.localAddress as InetSocketAddress).port
                    val client = connectTcp(failing, InetSocketAddress("127.0.0.1", port))
                    val accepted = server.accept() // sends nothing: the client's read loop waits in select
                    val input = client.openReadChannel()
                    val seen =
                        runCatching {
                            val n = input.readAvailable(ByteArray(1), 0, 1)
                            if (n < 0) input.closedCause?.let { throw it }
                            n
                        }
                    client.close()
                    accepted.close()
                    server.close()
                    assertTrue(seen.isFailure, "a failed select read as ${seen.getOrNull()}, not an error")
                }
            } finally {
                selector.close()
            }
        }

    /**
     * A connection the peer resets fails the read channel. Before, the read loop's close of the channel ran ahead of the
     * failure, so the reader saw a clean end: a close-delimited body cut by a reset passed for the whole, over plain
     * HTTP/1.1 on Kotlin/Native.
     */
    @Test fun negative_aResetFailsTheReadChannel() =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            try {
                withTimeout(30.seconds) {
                    val server = bindTcp(selector, "127.0.0.1", 0)
                    val port = (server.localAddress as InetSocketAddress).port
                    val client = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                    val input = client.openReadChannel()
                    server.accept().abort() // nothing sent: the reset carries the sequence number the client expects
                    val seen =
                        runCatching {
                            val n = input.readAvailable(ByteArray(1), 0, 1)
                            if (n < 0) input.closedCause?.let { throw it }
                            n
                        }
                    client.close()
                    server.close()
                    assertTrue(seen.isFailure, "a reset connection read as ${seen.getOrNull()}, not an error")
                }
            } finally {
                selector.close()
            }
        }

    /**
     * A writer waiting for room on a connection the peer resets fails once the read loop sees the reset, even when the
     * selector never reports the socket writable: so ktor-network's selector on Windows, which waits for `FD_WRITE` while
     * a reset comes as `FD_CLOSE`. Before, the writer waited for ever (an HTTP/1.1 server test timed out on Windows).
     */
    @Test fun negative_aResetTheReadLoopSeesFailsAWriterWaitingForRoom() =
        writerResetTest(SelectorKind.NoWriteWakeUp, recheck = Duration.INFINITE, finFirst = false)

    /**
     * The peer ends its stream, then resets the connection (its close over unread data): the read loop has already ended
     * at the end of the stream, and on Windows no wake-up comes for the writer; it tries the send again after its bounded
     * wait and fails then. Before, it waited for ever.
     */
    @Test fun negative_aResetAfterThePeersEndFailsAWriterWaitingForRoom() =
        writerResetTest(SelectorKind.NoWriteWakeUp, recheck = 200.milliseconds, finFirst = true)

    /** The same with the platform's own selector (on Windows, the case the bounded wait is for). */
    @Test fun negative_aResetAfterThePeersEndFailsAWriterWithThePlatformSelector() =
        writerResetTest(SelectorKind.Platform, recheck = null, finFirst = true)

    /**
     * A wait for room whose select failed (not cancelled) rethrows that failure once and starts a select of its own next time.
     * Before, the failed select was kept and every later wait rethrew it without selecting again.
     */
    @Test fun aFailedSelectIsNotKeptForTheNextWaitForRoom() =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            val failing = FailOnceWriteSelector(selector)
            try {
                withTimeout(30.seconds) {
                    val server = bindTcp(selector, "127.0.0.1", 0)
                    val port = (server.localAddress as InetSocketAddress).port
                    val client = connectTcp(failing, InetSocketAddress("127.0.0.1", port)) as NativeTcpSocket
                    val accepted = server.accept()
                    client.roomRecheck = 100.milliseconds
                    coroutineScope {
                        val room = client.RoomWait(this)
                        assertFailsWith<IOException> { room.await() }
                        room.await() // a select of its own, given up after the recheck
                        assertEquals(2, failing.writeSelects, "the second wait selected again")
                        room.cancel()
                    }
                    client.close()
                    accepted.close()
                    server.close()
                }
            } finally {
                selector.close()
            }
        }

    /**
     * A server stops reading a request (its application cancelled the read channel), closes the connection gracefully while
     * its response is still being sent, and the client goes on sending. The connection stands: the read loop drops the
     * client's bytes and meets its end, and the client reads the whole response. A receiving direction shut down at the stop
     * instead makes Winsock and Apple's kernel reset the connection for such bytes, destroying the response.
     *
     * The proof is what the kernel took from the server once the client reads: the connection was full, and the window that
     * makes room again leaves the client behind its bytes, so a connection they reset takes nothing more.
     */
    @Test fun aClientSendingAfterTheServersCloseStillReadsTheResponse() =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            try {
                withTimeout(30.seconds) {
                    val server = bindTcp(selector, "127.0.0.1", 0)
                    val port = (server.localAddress as InetSocketAddress).port
                    val client = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                    val accepted = server.accept() as NativeTcpSocket
                    val clientOut = ByteChannel()
                    val sending = client.attachForWriting(clientOut)
                    val serverOut = accepted.openWriteChannel()
                    val request = ByteChannel()
                    val reading = accepted.attachForReading(request)
                    // until the response is stuck on a full connection: every buffer on the way is full
                    val response = fillUntilStuck(serverOut, fill = 7) { kernelBufferBytes(accepted, client) }
                    response.cancelAndJoin()
                    request.cancel(IOException("the application stopped reading the request"))
                    clientOut.writeFully(ByteArray(1024))
                    clientOut.flush()
                    accepted.inputDropped.first { it == 1024L } // the read loop met the cancelled channel with these bytes
                    accepted.close() // the write loop still sends what the channel holds
                    clientOut.writeFully(ByteArray(1024))
                    clientOut.flushAndClose()
                    sending.job.join() // the kernel has all the client sends
                    reading.job.join() // and the read loop its end: a selector that misses the event on Windows delays that
                    assertFalse(accepted.writeLoopEnded, "the response is still being sent when the client's last bytes arrive")
                    val sentBefore = accepted.bytesWritten.load()

                    val clientIn = client.openDeliveringReadChannel()
                    val got = ByteArray(64 shl 10)
                    var read = 0L
                    while (true) {
                        val n = clientIn.readAvailable(got, 0, got.size)
                        if (n < 0) break
                        for (i in 0 until n) if (got[i] != 7.toByte()) fail("byte ${read + i} of the response is ${got[i]}")
                        read += n
                    }
                    accepted.socketContext.join()
                    // the channel held about 1 MiB when its writer had to wait; the kernel may have taken some of it since
                    val sentAfter = accepted.bytesWritten.load() - sentBefore
                    assertTrue(sentAfter >= 512 shl 10, "the server sent $sentAfter bytes more: ${accepted.stateForTest()}")
                    assertEquals(accepted.bytesWritten.load(), read, "the client read all of it")
                    client.abort()
                    server.close()
                }
            } finally {
                selector.close()
            }
        }

    /**
     * The peer's data and end of stream arrive while the selector never reports the socket readable: on Windows
     * ktor-network's selector can lose `FD_CLOSE` (and, in some interleavings, `FD_READ`), which Winsock records once, so
     * the wait for data that follows never ends (see `tcpReadRecheck`). The read loop tries the receive again after its
     * bounded wait and reads both. Before, it waited for
     * ever (`ServerH1HeadLimitTest.negative_headerSectionSizeIsBounded` timed out on Windows: the client never saw the end
     * of the 431 the server had sent and half-closed).
     */
    @Test fun negative_dataAndEndTheSelectorMissesStillReachTheReader() =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            val deaf = NoReadWakeUpSelector(selector)
            try {
                withTimeout(30.seconds) {
                    val server = bindTcp(selector, "127.0.0.1", 0)
                    val port = (server.localAddress as InetSocketAddress).port
                    val client = connectTcp(deaf, InetSocketAddress("127.0.0.1", port)) as NativeTcpSocket
                    client.readRecheck = 200.milliseconds
                    val accepted = server.accept()
                    val input = client.openReadChannel()
                    // the read loop's first receive found nothing: it waits in a select that never ends
                    delay(300.milliseconds)
                    val out = accepted.openWriteChannel()
                    out.writeFully("HTTP/1.1 431 \r\n\r\n".encodeToByteArray())
                    out.flushAndClose() // the peer's end of stream
                    val got =
                        withTimeoutOrNull(5.seconds) { input.readBuffer().readByteArray().decodeToString() }
                    assertEquals("HTTP/1.1 431 \r\n\r\n", got, "the reader still waits after 5 s, or read something else")
                    client.close()
                    accepted.close()
                    server.close()
                }
            } finally {
                selector.close()
            }
        }

    /** The idle backoff on its own (review R3): 1, 2, 4, 8, 8 s, and 1 s again after data. No socket, no time. */
    @Test fun readBackoffDoublesToEightTimesAndStartsOverAfterData() {
        val b = ReadBackoff(1.seconds)
        val seen = ArrayList<Long>()
        repeat(5) {
            seen += b.next.inWholeSeconds
            b.gaveUp()
        }
        assertEquals(listOf(1L, 2L, 4L, 8L, 8L), seen)
        b.dataRead()
        assertEquals(1.seconds, b.next)
    }

    /**
     * The bounded wait for data keeps one select however often it gives up (review 2026-10-28 readwait.md N1): after three
     * rechecks with nothing readable there is still one READ select. How long the rechecks take is
     * [readBackoffDoublesToEightTimesAndStartsOverAfterData]'s concern; nothing here asserts on time.
     */
    @Test fun idleReadRechecksKeepOneSelect() =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            val deaf = NoReadWakeUpSelector(selector)
            try {
                withTimeout(30.seconds) {
                    val server = bindTcp(selector, "127.0.0.1", 0)
                    val port = (server.localAddress as InetSocketAddress).port
                    val client = connectTcp(deaf, InetSocketAddress("127.0.0.1", port)) as NativeTcpSocket
                    client.readRecheck = 10.milliseconds
                    val accepted = server.accept()
                    val input = client.openReadChannel()
                    client.readRechecksForTest.first { it.size >= 3 }
                    assertEquals(1, deaf.readSelects, "a select per recheck")
                    val out = accepted.openWriteChannel()
                    out.writeFully("x".encodeToByteArray())
                    out.flush()
                    assertEquals('x'.code.toByte(), input.readByte())
                    client.close()
                    accepted.close()
                    server.close()
                }
            } finally {
                selector.close()
            }
        }

    /**
     * A pending connect whose completion the selector never reports (Windows posts FD_CONNECT once, and its selector can
     * lose it) still completes: the wait gives up after the recheck and finds the socket connected (review 2026-10-28
     * readwait.md R2). A host that connects to loopback synchronously never reaches the wait: the test says so and proves
     * nothing there (it does on macOS, where the old unbounded wait hung).
     */
    @Test fun aConnectTheSelectorNeverReportsStillCompletes() =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            val deaf = NoConnectWakeUpSelector(selector)
            try {
                withTimeout(30.seconds) {
                    val server = bindTcp(selector, "127.0.0.1", 0)
                    val port = (server.localAddress as InetSocketAddress).port
                    var rechecks = 0
                    val client = connectTcpAddressWith(deaf, TcpAddress(byteArrayOf(127, 0, 0, 1), port), 50.milliseconds) { rechecks++ }
                    val accepted = server.accept()
                    if (deaf.connectSelects == 0) {
                        println(
                            "aConnectTheSelectorNeverReportsStillCompletes: the loopback connect completed at once, nothing to prove here",
                        )
                    } else {
                        assertTrue(rechecks > 0, "the pending connect ended without a recheck")
                    }
                    client.close()
                    accepted.close()
                    server.close()
                }
            } finally {
                selector.close()
            }
        }

    /** A refused connect whose event the selector never reports fails (it neither hangs nor passes for connected). */
    @Test fun negative_aRefusedConnectTheSelectorNeverReportsFails() =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            val deaf = NoConnectWakeUpSelector(selector)
            try {
                withRefusedLoopbackPort(selector) { port ->
                    val failure =
                        withTimeoutOrNull(10.seconds) {
                            runCatching { connectTcpAddressWith(deaf, TcpAddress(byteArrayOf(127, 0, 0, 1), port), 50.milliseconds) }
                        } ?: error("a refused connect was still waiting after 10 s")
                    assertTrue(failure.isFailure, "a connect to a port nobody listens on succeeded")
                }
            } finally {
                selector.close()
            }
        }

    // TEST-NET-1 (RFC 5737): no host answers there
    private val testNet1Discard = TcpAddress(byteArrayOf(192.toByte(), 0, 2, 1), 9)

    /**
     * A connect that stays undecided (no error, no peer: what is left when the event that carried the error was lost) fails
     * once its rechecks add up to the limit, instead of waiting for ever. A SYN to an address that never answers stays
     * undecided; a network that answers or refuses a connect to it within 500 ms (a VPN in TUN mode, no route) leaves
     * nothing undecided, and the test skips itself there.
     */
    @Test fun negative_anUndecidedConnectEndsAtItsLimit() =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            val deaf = NoConnectWakeUpSelector(selector)
            try {
                // a VPN in TUN mode (and Docker Desktop behind it) completes any TCP handshake itself: then nothing stays undecided
                val faked = withTimeoutOrNull(500.milliseconds) { runCatching { connectTcpAddressWith(selector, testNet1Discard, null) } }
                // a TUN that refuses the connect at once ("Failed to connect") answers it too: nothing stays undecided there.
                // Where the network is known to leave it undecided (the hosted CI's Linux containers set
                // KSL_REQUIRE_UNDECIDED_CONNECT=1), such an answer fails the test instead of skipping it
                if (faked != null) {
                    faked.getOrNull()?.close()
                    val why =
                        faked.exceptionOrNull()?.let { "refuses TCP connects to TEST-NET-1 at once: $it" }
                            ?: "answers TCP connects to TEST-NET-1 (a VPN or proxy in TUN mode)"
                    if (platform.posix.getenv("KSL_REQUIRE_UNDECIDED_CONNECT")?.toKString() == "1") {
                        fail("this network $why, and KSL_REQUIRE_UNDECIDED_CONNECT=1 requires the undecided path")
                    }
                    println("SKIPPED negative_anUndecidedConnectEndsAtItsLimit: this network $why")
                    return@runBlocking
                }
                val failure =
                    withTimeoutOrNull(10.seconds) {
                        runCatching {
                            connectTcpAddressWith(
                                deaf,
                                testNet1Discard,
                                20.milliseconds,
                                undecidedLimit = 100.milliseconds,
                            )
                        }
                    } ?: error("an undecided connect was still waiting after 10 s")
                assertTrue(failure.isFailure, "a connect to an address that never answers succeeded")
                if (deaf.connectSelects > 0) {
                    assertTrue(
                        "neither completed nor failed" in failure.exceptionOrNull().toString(),
                        "the undecided connect ended otherwise: ${failure.exceptionOrNull()}",
                    )
                }
            } finally {
                selector.close()
            }
        }

    /**
     * A connect whose SYN is still unanswered is not connected. On Windows `getpeername` already answers then, and the
     * connect rechecks took it for a connection: connects to a refused port or to an address that never answers
     * "succeeded" at their first recheck.
     */
    @Test fun negative_aPendingConnectIsNotConnected() =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            try {
                // a VPN in TUN mode (and Docker Desktop behind it) completes any TCP handshake itself: then nothing stays pending
                val faked = withTimeoutOrNull(500.milliseconds) { runCatching { connectTcpAddressWith(selector, testNet1Discard, null) } }
                if (faked?.isSuccess == true) {
                    faked.getOrThrow().close()
                    println("skipped: this network answers TCP connects to TEST-NET-1 (a VPN or proxy in TUN mode)")
                    return@runBlocking
                }
            } finally {
                selector.close()
            }
            tcpStartup()
            val to = Sockaddr.of(testNet1Discard)
            val fd = tcpOpen(to.family)
            try {
                val started = runCatching { tcpConnect(fd, to) }
                if (started.isFailure) {
                    println("skipped: this system refuses a connect to TEST-NET-1 at once (${started.exceptionOrNull()})")
                    return@runBlocking
                }
                assertFalse(started.getOrThrow(), "a connect to an address that never answers completed at once")
                assertFalse(tcpConnectedNow(fd), "a connect still waiting for its SYN's answer counts as connected")
            } finally {
                tcpClose(fd)
            }
        }

    /**
     * A connect whose SYN is never answered, cancelled while it waits (a connect timeout, a Happy Eyeballs loser): the
     * cancellation goes out as such, not as an IOException, and the socket is closed with it. The stall is made here, not
     * found on the network: the connect is left pending without a SYN and the selector never reports it, so no route, VPN
     * or firewall decides the outcome (an address assumed to drop SYNs answers where a VPN routes it).
     */
    @Test fun negative_aStalledConnectIsCancelledAndItsSocketClosed() =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            val deaf = NoConnectWakeUpSelector(selector)
            try {
                withTimeout(30.seconds) {
                    assertFailsWith<TimeoutCancellationException> {
                        withTimeout(200.milliseconds) {
                            connectTcpAddressWith(deaf, TcpAddress(byteArrayOf(127, 0, 0, 1), 9), recheck = null, start = { _, _ -> false })
                        }
                    }
                    val socket = assertIs<NativeTcpSocket>(deaf.connecting, "the connect did not wait for its completion")
                    // closed: its job completes once the descriptor is handed back (event, no polling)
                    socket.socketContext.join()
                }
            } finally {
                selector.close()
            }
        }

    /**
     * A socket whose connect never completed is closed through a duplicate: the selector closes one descriptor, and the
     * last reference, whose close can wait in the kernel (on macOS with a network content filter, 1 s for a pending
     * connect), is closed off the selector's thread. While that close is held here, the socket's close completes and the
     * same selector still accepts and connects; the last close is that socket's, after the selector closed its own.
     */
    @Test fun negative_aNeverConnectedSocketsLastCloseDoesNotHoldTheSelector() =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            val deaf = NoConnectWakeUpSelector(selector)
            tcpStartup()
            val dupAvailable = tcpOpen(afInet).let { fd -> (tcpDupForClose(fd)?.also(::tcpClose) != null).also { tcpClose(fd) } }
            val held = CompletableDeferred<Int>()
            val release = CompletableDeferred<Unit>()
            lastReferenceCloseForTest = { fd ->
                // the selector closed its own descriptor first: the socket's CLOSE select had ended
                held.complete(if (deaf.closeSelectsEnded > 0) fd else -1)
                // a close that waits, as the kernel's does under a content filter; this blocks the closing thread only
                runBlocking { release.await() }
                tcpClose(fd)
            }
            val server = bindTcp(selector, "127.0.0.1", 0)
            try {
                withTimeout(30.seconds) {
                    assertFailsWith<TimeoutCancellationException> {
                        withTimeout(200.milliseconds) {
                            connectTcpAddressWith(deaf, TcpAddress(byteArrayOf(127, 0, 0, 1), 9), recheck = null, start = { _, _ -> false })
                        }
                    }
                    val socket = assertIs<NativeTcpSocket>(deaf.connecting, "the connect did not wait for its completion")
                    if (!dupAvailable) {
                        // no duplicate here (Windows): the selector closes the descriptor itself, as before
                        socket.socketContext.join()
                        println("SKIPPED negative_aNeverConnectedSocketsLastCloseDoesNotHoldTheSelector: no dup on this platform")
                        return@withTimeout
                    }
                    val fd = withTimeoutOrNull(5.seconds) { held.await() }
                    assertTrue(
                        fd != null && fd != socket.descriptor,
                        "the last reference of a socket that never connected was not closed apart: $fd",
                    )
                    assertTrue(fd != -1, "the last reference was closed before the selector closed the socket's own descriptor")
                    // the selector closed its descriptor, and serves the next sockets, while the last close still waits
                    withTimeout(2.seconds) { socket.socketContext.join() }
                    withTimeout(2.seconds) {
                        val port = (server.localAddress as InetSocketAddress).port
                        val accepted = async { server.accept() }
                        val client = connectTcpAddressWith(selector, TcpAddress(byteArrayOf(127, 0, 0, 1), port), recheck = null)
                        accepted.await().close()
                        client.close()
                    }
                    assertFalse(release.isCompleted)
                }
            } finally {
                release.complete(Unit)
                server.close()
                selector.close()
                lastReferenceCloseForTest = null
            }
        }

    /**
     * The last closes of sockets that never connected wait on threads of their own. More of them than [Dispatchers.IO] has
     * threads are held here at once (the connects of a client's parallel requests, given up together under a content
     * filter): on [Dispatchers.IO] itself they took every thread the read and write loops of all sockets run on, and a
     * connection of the same process read nothing until the kernel let the closes go.
     */
    @Test fun negative_heldLastClosesLeaveTheSocketLoopsTheirThreads() =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            val deaf = NoConnectWakeUpSelector(selector)
            tcpStartup()
            val dupAvailable = tcpOpen(afInet).let { fd -> (tcpDupForClose(fd)?.also(::tcpClose) != null).also { tcpClose(fd) } }
            if (!dupAvailable) {
                selector.close()
                println("SKIPPED negative_heldLastClosesLeaveTheSocketLoopsTheirThreads: no dup on this platform")
                return@runBlocking
            }
            val entered = AtomicInt(0)
            val full = CompletableDeferred<Unit>()
            val release = CompletableDeferred<Unit>()
            lastReferenceCloseForTest = { fd ->
                if (entered.incrementAndFetch() == LAST_CLOSE_THREADS) full.complete(Unit)
                runBlocking { release.await() }
                tcpClose(fd)
            }
            val server = bindTcp(selector, "127.0.0.1", 0)
            try {
                withTimeout(60.seconds) {
                    // this thread runs every connect up to its wait, one after another: the selector's counter needs no lock
                    val connects =
                        List(LAST_CLOSE_THREADS + 16) {
                            launch(start = CoroutineStart.UNDISPATCHED) {
                                runCatching {
                                    connectTcpAddressWith(
                                        deaf,
                                        TcpAddress(byteArrayOf(127, 0, 0, 1), 9),
                                        recheck = null,
                                        start = { _, _ -> false },
                                    )
                                }
                            }
                        }
                    assertEquals(connects.size, deaf.connectSelects, "not every connect waited for its completion")
                    connects.forEach { it.cancel() }
                    connects.joinAll()
                    // as many last closes as have threads are inside the held close, the rest wait for one
                    withTimeoutOrNull(20.seconds) { full.await() }
                        ?: fail("only ${entered.load()} of $LAST_CLOSE_THREADS last closes started")
                    val echoed =
                        withTimeoutOrNull(5.seconds) {
                            val port = (server.localAddress as InetSocketAddress).port
                            val accepted = async { server.accept() }
                            val client = connectTcpAddressWith(selector, TcpAddress(byteArrayOf(127, 0, 0, 1), port), recheck = null)
                            val peer = accepted.await()
                            try {
                                client.openWriteChannel(autoFlush = true).writeFully(byteArrayOf(1, 2, 3))
                                val read = ByteArray(3)
                                val from = peer.openReadChannel()
                                var n = 0
                                while (n < read.size) n += from.readAvailable(read, n, read.size - n).also { check(it > 0) }
                                read
                            } finally {
                                peer.close()
                                client.close()
                            }
                        }
                    assertFalse(release.isCompleted)
                    assertContentEquals(
                        byteArrayOf(1, 2, 3),
                        echoed,
                        "a connection read nothing in 5 s while ${entered.load()} last closes were held: they hold the socket loops' threads",
                    )
                }
            } finally {
                release.complete(Unit)
                server.close()
                selector.close()
                lastReferenceCloseForTest = null
            }
        }

    /**
     * The descriptor a never-connected socket's close leaves to be closed off the selector is on the leak sentinel's
     * record (`tcp.last-close`) from before the socket's own record ends until the system's close has returned: a
     * descriptor still open, whose close may wait in the kernel, is not hidden behind a socket that counts as closed.
     */
    @Test fun aNeverConnectedSocketsLastCloseIsOnTheLeakRecordUntilItReturns() =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            val deaf = NoConnectWakeUpSelector(selector)
            tcpStartup()
            val dupAvailable = tcpOpen(afInet).let { fd -> (tcpDupForClose(fd)?.also(::tcpClose) != null).also { tcpClose(fd) } }
            if (!dupAvailable) {
                selector.close()
                println("SKIPPED aNeverConnectedSocketsLastCloseIsOnTheLeakRecordUntilItReturns: no dup on this platform")
                return@runBlocking
            }
            assertTrue(LeakRegistry.enabled, "the leak sentinel's registry is off in this test run")
            val held = CompletableDeferred<Unit>()
            val release = CompletableDeferred<Unit>()
            lastReferenceCloseForTest = { fd ->
                held.complete(Unit)
                runBlocking { release.await() }
                tcpClose(fd)
            }
            val mark = LeakRegistry.mark()
            try {
                withTimeout(30.seconds) {
                    assertFailsWith<TimeoutCancellationException> {
                        withTimeout(200.milliseconds) {
                            connectTcpAddressWith(deaf, TcpAddress(byteArrayOf(127, 0, 0, 1), 9), recheck = null, start = { _, _ -> false })
                        }
                    }
                    val socket = assertIs<NativeTcpSocket>(deaf.connecting, "the connect did not wait for its completion")
                    held.await()
                    socket.socketContext.join()
                    // the socket's own record ended with its context; the descriptor still open has its own
                    assertEquals(listOf("tcp.last-close"), LeakRegistry.openSince(mark).map { it.kind })
                    release.complete(Unit)
                    assertNotNull(socket.lastCloseForTest, "the socket has no last close").join()
                    assertEquals(emptyList(), LeakRegistry.openSince(mark).map { it.kind })
                }
            } finally {
                release.complete(Unit)
                selector.close()
                lastReferenceCloseForTest = null
            }
        }

    /** [delegate], whose waits for a connect never end (as on Windows for an FD_CONNECT it lost). */
    private class NoConnectWakeUpSelector(
        private val delegate: SelectorManager,
    ) : SelectorManager by delegate {
        @kotlin.concurrent.Volatile var connectSelects = 0

        /** The socket of the last connect that waited here. */
        @kotlin.concurrent.Volatile var connecting: Selectable? = null

        /** The CLOSE selects that have ended (the selector closed the descriptor, or was closed). */
        @kotlin.concurrent.Volatile var closeSelectsEnded = 0

        override suspend fun select(
            selectable: Selectable,
            interest: SelectInterest,
        ) {
            if (interest == SelectInterest.CONNECT) {
                connectSelects++
                connecting = selectable
                awaitCancellation()
            }
            if (interest != SelectInterest.CLOSE) return delegate.select(selectable, interest)
            try {
                delegate.select(selectable, interest)
            } finally {
                closeSelectsEnded++
            }
        }
    }

    private enum class SelectorKind { Platform, NoWriteWakeUp }

    /**
     * The client writes to an accepted peer that reads nothing until its writer waits for room; the peer then (after
     * ending its own stream, with [finFirst]) resets the connection. The client's write must fail with an IOException
     * within 5 s. [recheck] overrides the client's bound on a wait for room.
     */
    private fun writerResetTest(
        kind: SelectorKind,
        recheck: Duration?,
        finFirst: Boolean,
    ) = runBlocking {
        val selector = SelectorManager(Dispatchers.IO)
        val clientSelector = if (kind == SelectorKind.NoWriteWakeUp) NoWriteWakeUpSelector(selector) else selector
        try {
            withTimeout(30.seconds) {
                val server = bindTcp(selector, "127.0.0.1", 0)
                val port = (server.localAddress as InetSocketAddress).port
                val client = connectTcp(clientSelector, InetSocketAddress("127.0.0.1", port)) as NativeTcpSocket
                if (recheck != null) client.roomRecheck = recheck
                val accepted = server.accept() as NativeTcpSocket // reads nothing
                val input = client.openReadChannel()
                val out = client.openWriteChannel()
                // until the writer is stuck on a full connection: the peer's buffers are full
                val writer = fillUntilStuck(out) { kernelBufferBytes(client, accepted) }
                if (finFirst) {
                    tcpShutdown(accepted.descriptor, TCP_SHUT_WR)
                    assertEquals(-1, input.readAvailable(ByteArray(1), 0, 1), "the client's read loop saw the peer's end")
                }
                accepted.abort()
                assertNull(accepted.resetFailure, "SO_LINGER 0 could not be set")
                val failure = withTimeoutOrNull(5.seconds) { writer.await() }
                assertIs<IOException>(
                    failure,
                    "a writer on a reset connection still waits after 5 s, or did not fail with an IOException",
                )
                client.abort()
                server.close()
            }
        } finally {
            selector.close()
        }
    }

    /** [delegate], whose waits for room never end (as on Windows for a reset connection); the job's cancellation ends them. */
    private class NoWriteWakeUpSelector(
        private val delegate: SelectorManager,
    ) : SelectorManager by delegate {
        override suspend fun select(
            selectable: Selectable,
            interest: SelectInterest,
        ) {
            if (interest == SelectInterest.WRITE) awaitCancellation()
            delegate.select(selectable, interest)
        }
    }

    /** [delegate], whose waits for data never end (as on Windows for an event it lost); the job's cancellation ends them. */
    private class NoReadWakeUpSelector(
        private val delegate: SelectorManager,
    ) : SelectorManager by delegate {
        /** READ selects made so far. */
        @kotlin.concurrent.Volatile var readSelects = 0

        override suspend fun select(
            selectable: Selectable,
            interest: SelectInterest,
        ) {
            if (interest == SelectInterest.READ) {
                readSelects++
                awaitCancellation()
            }
            delegate.select(selectable, interest)
        }
    }

    /** [delegate], whose first wait for room fails with an IOException; the later ones never end (the job's cancellation ends them). */
    private class FailOnceWriteSelector(
        private val delegate: SelectorManager,
    ) : SelectorManager by delegate {
        var writeSelects = 0

        override suspend fun select(
            selectable: Selectable,
            interest: SelectInterest,
        ) {
            if (interest == SelectInterest.WRITE) {
                if (++writeSelects == 1) throw IOException("the selector failed")
                awaitCancellation()
            }
            delegate.select(selectable, interest)
        }
    }

    /** [delegate], whose waits for reading fail with an IOException. */
    private class FailingReadSelector(
        private val delegate: SelectorManager,
    ) : SelectorManager by delegate {
        override suspend fun select(
            selectable: Selectable,
            interest: SelectInterest,
        ) {
            if (interest == SelectInterest.READ) throw IOException("the selector failed")
            delegate.select(selectable, interest)
        }
    }

    /**
     * Accepts one connection, runs [cut] on it and asserts that the peer, reading to the end with the raw system calls (the
     * kernel's verdict, not a channel's), saw the connection reset rather than end.
     */
    private fun resetTest(cut: suspend (Socket) -> Unit) =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            try {
                withTimeout(30.seconds) {
                    val server = bindTcp(selector, "127.0.0.1", 0)
                    val port = (server.localAddress as InetSocketAddress).port
                    // the peer reads to the end; null when the connection was reset
                    val connected = CompletableDeferred<Unit>()
                    val peer =
                        async(Dispatchers.Default) {
                            tcpStartup()
                            val to = tcpResolve("127.0.0.1", port).first()
                            val fd = tcpOpen(afInet)
                            try {
                                if (!tcpConnect(fd, to)) {
                                    while (runCatching { tcpAddressOf(fd, peer = true) }.isFailure) delay(5.milliseconds)
                                }
                                // the server cuts the connection only now: reset before the connect completed, the peer
                                // would not see it as a connection's end
                                connected.complete(Unit)
                                val buf = ByteArray(8192)
                                var got = 0L
                                try {
                                    while (true) {
                                        val n = tcpRecv(fd, buf)
                                        when {
                                            n > 0 -> got += n
                                            n == 0 -> return@async "a clean end after $got bytes"
                                            else -> delay(5.milliseconds)
                                        }
                                    }
                                    @Suppress("UNREACHABLE_CODE")
                                    null
                                } catch (_: PosixException) {
                                    null
                                }
                            } finally {
                                tcpClose(fd)
                            }
                        }
                    val sock = server.accept()
                    connected.await()
                    cut(sock)
                    val seen = peer.await()
                    assertNull(seen, "the peer of a cut connection saw $seen, not a reset")
                    sock.close()
                    server.close()
                }
            } finally {
                selector.close()
            }
        }
}
