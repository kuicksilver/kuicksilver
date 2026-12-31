// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.timeout
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.get
import io.ktor.client.request.url
import io.ktor.client.statement.bodyAsText
import io.ktor.http.Url
import io.ktor.network.selector.SelectorManager
import io.kuicksilver.http3.http3Request
import io.kuicksilver.ktor.client.h3.H3Target
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.ktor.network.bindTcp
import io.kuicksilver.native.KslLoader
import io.kuicksilver.testkit.steppedTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.flow.updateAndGet
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.microseconds
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TestTimeSource
import kotlin.time.TimeSource

/**
 * [ConnectBudget] at the pools: a budget is the call's own, also where calls share a connection setup. The clock is moved over
 * several deadlines throughout: beside the one a test means, the head starts of the engine's races (10 and 250 ms) may be armed.
 */
@OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class) // FaultyIos
class ClientConnectBudgetTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * rv-plat12 m-D: an endpoint's attempt after another that spent a full ct gets ct less a few ms of overhead; that is
     * not a capped budget (its timeout says something about the endpoint, which may be marked). Only one at least 50 ms
     * short of ct is capped.
     */
    @Test fun negative_aFewMillisecondsShortOfCtIsNotCapped() {
        assertTrue(!ConnectBudget.attempt(TimeSource.Monotonic, 1.seconds, 990.milliseconds).capped, "10 ms short of ct")
        assertTrue(!ConnectBudget.attempt(TimeSource.Monotonic, 1.seconds, 1.seconds).capped, "a full ct")
        assertTrue(ConnectBudget.attempt(TimeSource.Monotonic, 1.seconds, 900.milliseconds).capped, "100 ms short of ct")
    }

    /**
     * Hosted CI 2026-12-18 (ConnectionPlanTest T2, reliant, three dead endpoints): a records phase with a fraction of a
     * millisecond left is not spent, so its last endpoint is still tried, and a timeout of that attempt is the phase
     * running out (the session's or request's connect timeout, not "could not be reached"). An attempt ends with the
     * phase when what is left is no more than ct; a fresh records phase (2 x ct) and the origin's attempt (no deadline)
     * do not.
     */
    @Test fun negative_anAttemptWithWhatThePhaseHasLeftEndsWithThePhase() {
        // the judgment reads the remainder it is given, the one reading the attempt is made of too: the records phase
        // stands for any point of it
        val phase = ConnectBudget.recordsPhase(TimeSource.Monotonic, 1.seconds)
        assertTrue(phase.endsWithPhase(1.milliseconds), "the dregs of a phase end with it")
        assertTrue(phase.endsWithPhase(1.seconds), "exactly ct left: the attempt gets all of it")
        assertTrue(!phase.endsWithPhase(1.seconds + 1.milliseconds), "more than ct left: the attempt's own ct ends first")
        assertTrue(!phase.endsWithPhase(2.seconds), "a fresh records phase: ct of its 2 x ct")
        assertTrue(
            !ConnectBudget.origin(TimeSource.Monotonic, 1.seconds).endsWithPhase(1.milliseconds),
            "the origin's attempt has no deadline",
        )
        assertEquals(1.milliseconds, phase.attempt(1.milliseconds).named, "the attempt is made of the same reading")
    }

    /**
     * A budget becomes the whole milliseconds of a timer rounded up, so the timer never fires before the budget's deadline
     * (rv-t2 MINOR-1): truncated, an attempt's timeout fired up to 1 ms early, and the next endpoint started with more than
     * ct of the phase left.
     */
    @Test fun negative_aBudgetInWholeMillisecondsIsNeverShorterThanTheBudget() {
        assertEquals(1500L, 1500.milliseconds.ceilMillis())
        assertEquals(1500L, (1499.milliseconds + 1.nanoseconds).ceilMillis())
        assertEquals(1L, 1.nanoseconds.ceilMillis())
        assertEquals(0L, Duration.ZERO.ceilMillis())
    }

    /**
     * The one conversion every setup timer of an endpoint's attempt reads (connectTimeoutMillis: the pool's setups and
     * a WebTransport session's deadline): never shorter than what the attempt has left when it is read. An attempt with
     * 1499.9 ms left (on a clock that stands still) reads 1500 ms; truncated it read 1499 ms, 0.9 ms short.
     */
    @Test fun negative_anAttemptsTimerIsNeverShorterThanWhatItHasLeft() {
        val config = KuicksilverEngineConfig().apply { connectTimeout = 2.seconds }
        val data = HttpRequestBuilder().apply { url("https://server.test/") }.build()
        val attempt = ConnectBudget.attempt(TestTimeSource(), 2.seconds, 1499.milliseconds + 900.microseconds)
        data.attributes.put(ConnectBudgetKey, attempt)
        val millis = data.connectTimeoutMillis(config)
        val left = attempt.forWait()
        assertEquals(1499.milliseconds + 900.microseconds, left)
        assertTrue(millis.milliseconds >= left, "a timer of $millis ms with $left of the attempt left")
        assertEquals(1500L, millis)
    }

    /**
     * The joiner rule (owner decision 2026-12-17), H3 pool: call A (ct 1 s) opens a setup to an address that never answers;
     * call B, with the same ct, joins it 300 ms later. B starts no setup of its own while A's is alive: the address gets
     * one setup, A's timeout is B's answer, within B's own deadline, and it names the ct B was given.
     */
    @Test fun negative_aLateJoinerWithTheSameCtSetsUpNothing() {
        if (!quicServerExpected) return skipTest("no QUIC server is declared for this platform (quicServerExpected)")
        steppedTest {
            val (server, port) = echServer(null, Names())
            val ios = FaultyIos().apply { cut() }
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    seamsForTest = seams
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    connectTimeout = 1.seconds
                    http3 { endpointIoForTest = { local -> ios.open(local) } }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val t = H3Target("server.test", "server.test", port)

                    fun request() = HttpRequestBuilder().apply { url("https://server.test:$port/") }.build()
                    val setups = MutableStateFlow(0)
                    engine.h3.beforeSetupForTest = { setups.updateAndGet { it + 1 } }
                    val first = async(seams.dispatcher) { runCatching { engine.h3.connection(t, request()) } }
                    clock.awaitTimer(1.seconds)
                    clock.advanceOverSeveral(300.milliseconds)
                    val waiters = engine.h3.setupWaitersForTest.value
                    val second = async(seams.dispatcher) { runCatching { engine.h3.connection(t, request()) } }
                    engine.h3.setupWaitersForTest.reaches { it > waiters }
                    clock.awaitTimer(1.seconds) // B waits, its deadline is set
                    clock.advanceOverSeveral(700.milliseconds) // A's ct is over, B's has 300 ms left, and the clock stands still from here
                    first.await()
                    val rb = second.await()
                    val x = rb.exceptionOrNull()
                    assertTrue(x?.isSetupTimeout() == true, "B failed as the joined setup's timeout: $rb")
                    assertTrue("connect_timeout=1000 ms" in x.message.orEmpty(), "B's failure names its ct: ${x.message}")
                    assertEquals(1, setups.value, "B set up a connection of its own while A's setup was alive")
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }
    }

    /**
     * The joiner rule: call A opens a setup under a budget capped at 300 ms (an endpoint's attempt late in its records
     * phase), and call B, with its own 3 s, joins it. A's setup starts only once B waits for it, and its handshake never
     * completes (every datagram dropped from then on), so A's setup times out whatever the scheduler does (a 200 ms
     * receive delay once stood for a slow handshake, but it is paid once per receive window: each receive takes every
     * datagram queued, on every OS, so a receiver that woke after the server's whole flight paid it once and the
     * handshake fit in 300 ms). That failure is B's too: B does not set up one of its own. It is B's as B's own timeout
     * (rv-plat14 MINOR-1): it names B's 3 s, never A's 300 ms, with A's in its cause, and it still ran under A's cap, so
     * it marks nothing broken (timedOutUnderCap, which h3Alone and the race's settlement read).
     */
    @Test fun negative_aCallThatJoinsACappedSetupGetsItsFailure() {
        if (!quicServerExpected) return skipTest("no QUIC server is declared for this platform (quicServerExpected)")
        steppedTest {
            val (server, port) = echServer(null, Names())
            val ios = FaultyIos()
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    seamsForTest = seams
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    connectTimeout = 3.seconds
                    http3 { endpointIoForTest = { local -> ios.open(local) } }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val t = H3Target("server.test", "server.test", port)

                    fun request() = HttpRequestBuilder().apply { url("https://server.test:$port/") }.build()
                    val a = request()
                    a.attributes.put(ConnectBudgetKey, ConnectBudget.attempt(seams.time, 3.seconds, 300.milliseconds))
                    val setups = MutableStateFlow(0)
                    val started = CompletableDeferred<Unit>()
                    val bJoined = MutableStateFlow(0)
                    engine.h3.beforeSetupForTest = {
                        if (setups.updateAndGet { it + 1 } == 1) {
                            val waiters = engine.h3.setupWaitersForTest.value
                            started.complete(Unit)
                            // before A's timer starts: B has joined, then A's handshake never completes
                            engine.h3.setupWaitersForTest.reaches { it > waiters }
                            bJoined.value = 1
                            ios.cut()
                        }
                    }
                    coroutineScope {
                        val first = async(seams.dispatcher) { runCatching { engine.h3.connection(t, a) } }
                        withTimeout(10.seconds) { started.await() }
                        val b = request()
                        val second = async(seams.dispatcher) { runCatching { engine.h3.connection(t, b) } }
                        bJoined.reaches { it == 1 }
                        clock.awaitTimer(300.milliseconds)
                        clock.advanceOverSeveral(300.milliseconds)
                        val ra = first.await() // and B at once: the clock stands still
                        val rb = second.await()
                        assertTrue(ra.exceptionOrNull()?.isSetupTimeout() == true, "A's capped setup timed out: $ra")
                        val xb = rb.exceptionOrNull()
                        assertTrue(xb?.isSetupTimeout() == true, "B got A's failure: $rb")
                        assertTrue("connect_timeout=3000 ms" in xb.message.orEmpty(), "B's timeout names B's ct: ${xb.message}")
                        assertTrue(xb.cause === ra.exceptionOrNull(), "A's timeout is in B's cause")
                        assertEquals(1, bJoined.value, "B waited for A's setup before it started")
                        assertTrue(b.timedOutUnderCap(xb), "B's timeout ran under A's cap: no broken mark")
                        assertTrue(
                            !request().timedOutUnderCap(
                                io.ktor.client.network.sockets
                                    .ConnectTimeoutException("x", null),
                            ),
                            "an uncapped timeout",
                        )
                    }
                    assertEquals(1, setups.value, "B set up a connection of its own")
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }
    }

    /**
     * The joiner rule: call A opens a setup to an address that never answers, call B (ct 3 s) joins it, and A is cancelled
     * 0.5 s later (rv-plat13 MAJOR-2). The setup is abandoned, so B starts one of its own, with what its own budget has
     * left: its setup gets the 2.5 s that are (read as it starts), B fails at its own deadline, 3 s after it joined (not
     * 0.5 s plus a fresh 3 s), and names its ct. With A's own ct the first to end, its timeout is B's answer and no second
     * setup starts (negative_aJoinerOfASetupThatTimesOutTakesItsTimeout).
     */
    @Test fun negative_aJoinerOfAnAbandonedSetupSetsUpWithinItsOwnBudget() {
        if (!quicServerExpected) return skipTest("no QUIC server is declared for this platform (quicServerExpected)")
        steppedTest {
            val (server, port) = echServer(null, Names())
            val ios = FaultyIos().apply { cut() }
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    seamsForTest = seams
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    connectTimeout = 3.seconds
                    http3 { endpointIoForTest = { local -> ios.open(local) } }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val t = H3Target("server.test", "server.test", port)
                    val bRequest = HttpRequestBuilder().apply { url("https://server.test:$port/") }.build()
                    val bBudget = ConnectBudget.attempt(seams.time, 3.seconds, 3.seconds)
                    bRequest.attributes.put(ConnectBudgetKey, bBudget)
                    val setups = MutableStateFlow(0)
                    // what B's budget gives its own setup, as that starts
                    val ownSetup = CompletableDeferred<Duration>()
                    engine.h3.beforeSetupForTest = {
                        if (setups.updateAndGet { it + 1 } == 2) {
                            ownSetup.complete(bRequest.attributes.getOrNull(ConnectBudgetKey)?.forWait() ?: Duration.INFINITE)
                        }
                    }
                    coroutineScope {
                        val first =
                            launch(seams.dispatcher) {
                                runCatching {
                                    engine.h3.connection(
                                        t,
                                        HttpRequestBuilder()
                                            .apply {
                                                url("https://server.test:$port/")
                                                timeout { connectTimeoutMillis = 10_000 }
                                            }.build(),
                                    )
                                }
                            }
                        setups.reaches { it == 1 }
                        val waiters = engine.h3.setupWaitersForTest.value
                        val second = async(seams.dispatcher) { runCatching { engine.h3.connection(t, bRequest) } }
                        engine.h3.setupWaitersForTest.reaches { it > waiters }
                        clock.awaitTimer(3.seconds) // B waits, its deadline is set
                        // late in B's budget: B's own setup then has to keep to what is left, not a fresh ct
                        clock.advanceOverSeveral(500.milliseconds)
                        first.cancel()
                        assertEquals(2500.milliseconds, ownSetup.await(), "what B's own setup was given")
                        clock.awaitTimer(2500.milliseconds)
                        clock.advanceOverSeveral(2500.milliseconds)
                        val rb = second.await() // at B's deadline: the clock stands still
                        assertTrue(bRequest.attributes.getOrNull(ConnectBudgetKey) === bBudget, "B's attempt budget was not put back")
                        val x = rb.exceptionOrNull()
                        assertTrue(x?.isSetupTimeout() == true, "B's own setup timed out: $rb")
                        assertTrue("connect_timeout=3000 ms" in x.message.orEmpty(), "B's failure names its ct: ${x.message}")
                    }
                    assertEquals(2, setups.value, "A's abandoned setup, then B's own")
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }
    }

    /** The other order of the same calls: A's setup times out (its ct, 1 s) while B waits on it, so it is B's answer. */
    @Test fun negative_aJoinerOfASetupThatTimesOutTakesItsTimeout() {
        if (!quicServerExpected) return skipTest("no QUIC server is declared for this platform (quicServerExpected)")
        steppedTest {
            val (server, port) = echServer(null, Names())
            val ios = FaultyIos().apply { cut() }
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    seamsForTest = seams
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    connectTimeout = 3.seconds
                    http3 { endpointIoForTest = { local -> ios.open(local) } }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val t = H3Target("server.test", "server.test", port)
                    val setups = MutableStateFlow(0)
                    engine.h3.beforeSetupForTest = { setups.updateAndGet { it + 1 } }
                    coroutineScope {
                        val first =
                            launch(seams.dispatcher) {
                                runCatching {
                                    engine.h3.connection(
                                        t,
                                        HttpRequestBuilder()
                                            .apply {
                                                url("https://server.test:$port/")
                                                timeout { connectTimeoutMillis = 1_000 }
                                            }.build(),
                                    )
                                }
                            }
                        setups.reaches { it == 1 }
                        val waiters = engine.h3.setupWaitersForTest.value
                        val bRequest = HttpRequestBuilder().apply { url("https://server.test:$port/") }.build()
                        val second = async(seams.dispatcher) { runCatching { engine.h3.connection(t, bRequest) } }
                        engine.h3.setupWaitersForTest.reaches { it > waiters }
                        clock.awaitTimer(3.seconds) // B waits, its deadline is set
                        clock.awaitTimer(1.seconds)
                        clock.advanceOverSeveral(1.seconds) // A's ct, with 2 s of B's left
                        val rb = second.await()
                        first.cancel()
                        val x = rb.exceptionOrNull()
                        assertTrue(x?.isSetupTimeout() == true, "A's timeout is B's answer: $rb")
                        assertTrue("connect_timeout=3000 ms" in x.message.orEmpty(), "B's failure names its own ct: ${x.message}")
                    }
                    assertEquals(1, setups.value, "no second setup after a setup that failed")
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }
    }

    /**
     * The same abandoned setup, with B under a capped attempt (2.1 s left of its records phase, ct 3 s): its own setup
     * gets what that budget has left, and its timeout names the 2.1 s the call was given, not ct (ConnectBudget.remainder
     * carries the name over, rv-plat13 m-3). The order is forced as above: A's ct is 10 s, and A is cancelled once B has
     * joined.
     */
    @Test fun negative_aCappedJoinerOfAnAbandonedSetupNamesTheBudgetItWasGiven() {
        if (!quicServerExpected) return skipTest("no QUIC server is declared for this platform (quicServerExpected)")
        steppedTest {
            val (server, port) = echServer(null, Names())
            val ios = FaultyIos().apply { cut() }
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    seamsForTest = seams
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    connectTimeout = 3.seconds
                    http3 { endpointIoForTest = { local -> ios.open(local) } }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val t = H3Target("server.test", "server.test", port)
                    val setups = MutableStateFlow(0)
                    engine.h3.beforeSetupForTest = { setups.updateAndGet { it + 1 } }
                    coroutineScope {
                        val first =
                            launch(seams.dispatcher) {
                                runCatching {
                                    engine.h3.connection(
                                        t,
                                        HttpRequestBuilder()
                                            .apply {
                                                url("https://server.test:$port/")
                                                timeout { connectTimeoutMillis = 10_000 }
                                            }.build(),
                                    )
                                }
                            }
                        setups.reaches { it == 1 }
                        val waiters = engine.h3.setupWaitersForTest.value
                        val bRequest = HttpRequestBuilder().apply { url("https://server.test:$port/") }.build()
                        bRequest.attributes.put(ConnectBudgetKey, ConnectBudget.attempt(seams.time, 3.seconds, 2100.milliseconds))
                        val second = async(seams.dispatcher) { runCatching { engine.h3.connection(t, bRequest) } }
                        engine.h3.setupWaitersForTest.reaches { it > waiters }
                        clock.awaitTimer(2100.milliseconds) // B waits, its deadline is set
                        clock.advanceOverSeveral(400.milliseconds)
                        first.cancel()
                        setups.reaches { it == 2 }
                        clock.awaitTimer(1700.milliseconds)
                        clock.advanceOverSeveral(1700.milliseconds)
                        val x = second.await().exceptionOrNull()
                        assertTrue(x?.isSetupTimeout() == true, "B's own setup timed out: $x")
                        assertTrue("connect_timeout=2100 ms" in x.message.orEmpty(), "B's failure names its budget: ${x.message}")
                    }
                    assertEquals(2, setups.value, "A's abandoned setup, then B's own")
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }
    }

    /** Waits for a step the next one needs done, 30 s of real time at most: also from the engine's coroutines, whose clock stands still. */
    private suspend fun <T> StateFlow<T>.reaches(condition: (T) -> Boolean) =
        withContext(Dispatchers.Default) { withTimeout(30.seconds) { first { condition(it) } } }

    /**
     * A server that takes TCP and never answers TLS, with HTTP/2 to offer: one dial per route (RFC 9113 section 9.1), and
     * the joiner rule over TCP as over HTTP/3 (owner decision 2026-12-17, rv-plat14 MAJOR-2). The calls at 0.3 and 0.6 s
     * wait for the first call's dial and get its failure when it times out, as their own timeout; none dials again: one
     * connection in all.
     */
    @Test fun negative_callsWaitingForAFailedHttp2DialTakeItsFailure() =
        steppedTest {
            silentTlsServer { port, accepts ->
                testClient(null, engine = {
                    seamsForTest = seams
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    connectTimeout = 1.seconds
                }).use { c ->
                    val refusals = MutableStateFlow(0)
                    (c.engine as KuicksilverEngine).h1.afterDialRefusedForTest = { refusals.update { it + 1 } }

                    fun call() = async { runCatching { c.get("https://server.test:$port/").bodyAsText() }.exceptionOrNull() }
                    val calls = mutableListOf(call())
                    accepts.reaches { it == 1 }
                    for (waiting in 1..2) {
                        clock.advanceOverSeveral(300.milliseconds)
                        calls += call()
                        refusals.first { it == waiting }
                    }
                    // the first call's ct ends. The joiners get the failure when it comes, not at their own later deadline
                    // (decision 1): the clock stands still from here, with 300 and 600 ms of theirs left
                    clock.advanceOverSeveral(400.milliseconds)
                    val outcomes = calls.awaitAll()
                    assertEquals(1, accepts.value, "connections the server took: $outcomes")
                    for (x in outcomes) {
                        assertTrue(x?.isSetupTimeout() == true, "every call fails as a connect timeout: $x")
                        assertTrue("connect_timeout=1000 ms" in x.message.orEmpty(), "each names its own ct: ${x.message}")
                    }
                }
            }
        }

    /**
     * The other side of the TCP joiner rule: the first call, the dialer, is cancelled while a second one waits for its
     * dial. The second then dials its own, within what its own budget has left (it ends 1 s after it started, not
     * 1 s after it dialled).
     */
    @Test fun negative_aCallWaitingForAnAbandonedHttp2DialDialsWithinItsOwnBudget() =
        steppedTest {
            silentTlsServer { port, accepts ->
                testClient(null, engine = {
                    seamsForTest = seams
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    connectTimeout = 1.seconds
                }).use { c ->
                    val refused = CompletableDeferred<Unit>()
                    (c.engine as KuicksilverEngine).h1.afterDialRefusedForTest = { refused.complete(Unit) }
                    coroutineScope {
                        val first = launch { runCatching { c.get("https://server.test:$port/") } }
                        accepts.reaches { it == 1 }
                        clock.advanceOverSeveral(300.milliseconds)
                        val second = async { runCatching { c.get("https://server.test:$port/").bodyAsText() }.exceptionOrNull() }
                        refused.await()
                        clock.advanceOverSeveral(300.milliseconds)
                        first.cancel()
                        accepts.reaches { it == 2 }
                        clock.awaitTimer(700.milliseconds)
                        clock.advanceOverSeveral(700.milliseconds)
                        val x = second.await() // at its own deadline: the clock stands still
                        assertTrue(x?.isSetupTimeout() == true, "the second call's own dial timed out: $x")
                        assertEquals(2, accepts.value, "the abandoned dial, then the second call's own")
                    }
                }
            }
        }

    /**
     * rv-plat15 MAJOR-1: the dialer's own call ends from outside the pool, while a second call waits for its dial: by the
     * application's withTimeout (whose TimeoutCancellationException reaches the dialer as it is), by HttpTimeout's request
     * timeout, or by cancel(). Each abandons the dial: the second call dials its own and fails at its own connect timeout,
     * 1 s after it started, not as the dial's failure 200 ms in.
     */
    @Test fun negative_aCallWaitingForAnHttp2DialItsCallerAbandonedDialsItsOwn() =
        steppedTest {
            for (variant in listOf("withTimeout", "requestTimeout", "cancel")) {
                silentTlsServer { port, accepts ->
                    testClient(null, engine = {
                        seamsForTest = seams
                        resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                        connectTimeout = 1.seconds
                    }) { install(HttpTimeout) }.use { c ->
                        val refused = CompletableDeferred<Unit>()
                        (c.engine as KuicksilverEngine).h1.afterDialRefusedForTest = { refused.complete(Unit) }
                        coroutineScope {
                            val url = "https://server.test:$port/"
                            val first =
                                async(seams.dispatcher) {
                                    runCatching {
                                        when (variant) {
                                            "withTimeout" -> {
                                                withTimeout(300.milliseconds) { c.get(url).bodyAsText() }
                                            }

                                            "requestTimeout" -> {
                                                c
                                                    .get(url) {
                                                        timeout { requestTimeoutMillis = 300 }
                                                    }.bodyAsText()
                                            }

                                            else -> {
                                                c.get(url).bodyAsText()
                                            }
                                        }
                                    }
                                }
                            accepts.reaches { it == 1 }
                            if (variant != "cancel") clock.awaitTimer(300.milliseconds)
                            clock.advanceOverSeveral(100.milliseconds)
                            val second = async { runCatching { c.get(url).bodyAsText() }.exceptionOrNull() }
                            refused.await()
                            clock.advanceOverSeveral(200.milliseconds) // the first call's 300 ms are over
                            if (variant == "cancel") first.cancel()
                            first.join()
                            accepts.reaches { it == 2 }
                            clock.awaitTimer(800.milliseconds)
                            clock.advanceOverSeveral(800.milliseconds)
                            val x = second.await() // at its own deadline: the clock stands still
                            assertTrue(x?.isSetupTimeout() == true, "[$variant] the second call's own dial timed out: $x")
                            assertTrue("connect_timeout=1000 ms" in x.message.orEmpty(), "[$variant] its own ct: ${x.message}")
                            assertEquals(2, accepts.value, "[$variant] the abandoned dial, then the second call's own")
                        }
                    }
                }
            }
        }

    /**
     * rv-plat15 MINOR-1: a call refused as its route's dialer because of the dial in flight waits for that dial, even when
     * the dial fails between the refusal and the wait. The hook holds the second call there until the first call's dial
     * (its own ct 300 ms) has failed and the call ended; the second then takes that failure as its own connect timeout,
     * naming its own 3 s, and never dials the dead address itself. Before, the wait read the dial in flight in a later
     * lock section, found none, and the call dialled again.
     */
    @Test fun negative_aDialThatFailsBetweenTheRefusalAndTheWaitIsStillTheWaitersFailure() =
        steppedTest {
            silentTlsServer { port, accepts ->
                testClient(null, engine = {
                    seamsForTest = seams
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    connectTimeout = 3.seconds
                }) { install(HttpTimeout) }.use { c ->
                    val url = "https://server.test:$port/"
                    val firstDone = CompletableDeferred<Unit>()
                    val refusals = MutableStateFlow(0)
                    (c.engine as KuicksilverEngine).h1.afterDialRefusedForTest = {
                        if (refusals.updateAndGet { it + 1 } == 1) firstDone.await()
                    }
                    coroutineScope {
                        val first =
                            async {
                                try {
                                    runCatching { c.get(url) { timeout { connectTimeoutMillis = 300 } } }.exceptionOrNull()
                                } finally {
                                    firstDone.complete(Unit)
                                }
                            }
                        accepts.reaches { it == 1 }
                        val second = async { runCatching { c.get(url).bodyAsText() }.exceptionOrNull() }
                        refusals.reaches { it == 1 }
                        clock.advanceOverSeveral(300.milliseconds)
                        val x = second.await() // with 2.7 s of its own left: the clock stands still
                        val y = first.await()
                        assertTrue(y?.isSetupTimeout() == true, "the first call's dial timed out: $y")
                        assertEquals(1, refusals.value, "the second call was refused once, for the first call's dial")
                        assertTrue(x?.isSetupTimeout() == true, "the second call took the dial's failure: $x")
                        assertTrue("connect_timeout=3000 ms" in x.message.orEmpty(), "naming its own ct: ${x.message}")
                        assertEquals(1, accepts.value, "the second call dialled nothing of its own")
                    }
                }
            }
        }

    /**
     * rv-plat16 NIT-1: a dial that fails with no timeout (the server ends the TCP connection mid-handshake) is a failure
     * the waiting call takes, not an abandoned dial: the second call, refused as its route's dialer, gets that failure
     * and dials nothing of its own. The server ends the first connection only once the second call has been refused.
     */
    @Test fun negative_aCallWaitingForAnHttp2DialThatFailsWithoutATimeoutTakesItsFailure() =
        steppedTest {
            val accepted = CompletableDeferred<Unit>()
            val release = CompletableDeferred<Unit>()
            silentTlsServer(hold = {
                accepted.complete(Unit)
                release.await()
            }) { port, accepts ->
                testClient(null, engine = {
                    seamsForTest = seams
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    connectTimeout = 3.seconds
                }).use { c ->
                    val url = "https://server.test:$port/"
                    (c.engine as KuicksilverEngine).h1.afterDialRefusedForTest = { release.complete(Unit) }
                    coroutineScope {
                        val first = async { runCatching { c.get(url).bodyAsText() }.exceptionOrNull() }
                        accepted.await()
                        val x = runCatching { c.get(url).bodyAsText() }.exceptionOrNull()
                        val y = first.await()
                        assertTrue(y != null && !y.isSetupTimeout(), "the first call's dial failed, not timed out: $y")
                        assertTrue(x != null && !x.isSetupTimeout(), "the second call took the dial's failure: $x")
                        assertEquals(1, accepts.value, "the second call dialled nothing of its own")
                    }
                }
            }
        }

    /**
     * A TLS server that takes every TCP connection and never answers; [block] gets its port and its accept count. Each
     * connection is held for as long as [hold] runs (by default until the server stops), then closed.
     */
    private suspend fun silentTlsServer(
        hold: suspend () -> Unit = { awaitCancellation() },
        block: suspend (port: Int, accepts: StateFlow<Int>) -> Unit,
    ) {
        val selector = SelectorManager(Dispatchers.IO)
        val listener = bindTcp(selector, "127.0.0.1", 0)
        val accepts = MutableStateFlow(0)
        val serving = CoroutineScope(Dispatchers.IO + SupervisorJob())
        serving.launch {
            while (true) {
                val s = listener.accept()
                accepts.updateAndGet { it + 1 }
                launch { runCatching { hold() }.also { s.close() } }.invokeOnCompletion { s.close() } // also one cancelled before it began
            }
        }
        try {
            block((listener.localAddress as io.ktor.network.sockets.InetSocketAddress).port, accepts)
        } finally {
            serving.coroutineContext[Job]?.cancel()
            listener.close()
            selector.close()
        }
    }

    /**
     * rv-plat13 n-4: a connection that keeps ending before the request is counted on it (here each one closes right after
     * its setup) is looked up again a bounded number of times, then the request fails, unsent, instead of setting up
     * connections without end.
     */
    @Test fun negative_aConnectionThatKeepsEndingBeforeTheRequestIsLookedUpABoundedNumberOfTimes() {
        if (!quicServerExpected) return skipTest("no QUIC server is declared for this platform (quicServerExpected)")
        steppedTest {
            val (server, port) = echServer(null, Names())
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    seamsForTest = seams
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val looks = MutableStateFlow(0)
                    engine.h3.beforeCountForTest = { conn ->
                        looks.updateAndGet { it + 1 }
                        conn.close(io.kuicksilver.http3.Http3ErrorCode.NO_ERROR, "")
                    }
                    val x = withTimeout(20.seconds) { runCatching { c.get("https://server.test:$port/") }.exceptionOrNull() }
                    assertTrue("ended before the request could use it" in x?.message.orEmpty(), "$x")
                    // the bound's value, not only its name (rv-plat14 n-4)
                    assertEquals(4, io.kuicksilver.ktor.client.h3.H3Pool.MAX_ACQUIRE_LOOKS)
                    assertEquals(4, looks.value, "the looks before the request gave up")
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }
    }

    /**
     * rv-plat14 MINOR-3: the looks of one request are one setup of its call. Each of the first two takes 400 ms of the
     * call's ct (1 s), and its connection ends before the request is counted on it; the third setup is never answered. It
     * gets the 200 ms that are left and times out: the call's connect timeout, naming its 1000 ms. Before, each look got a
     * ct of its own: four looks and the "ended" failure, and a server that ended each connection just under ct made the
     * call take 4 x ct.
     */
    @Test fun negative_theLooksForAConnectionShareTheFirstLooksConnectTimeout() {
        if (!quicServerExpected) return skipTest("no QUIC server is declared for this platform (quicServerExpected)")
        steppedTest {
            val (server, port) = echServer(null, Names())
            val ios = FaultyIos()
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    seamsForTest = seams
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    connectTimeout = 1.seconds
                    http3 { endpointIoForTest = { local -> ios.open(local) } }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val looks = MutableStateFlow(0)
                    val setups = MutableStateFlow(0)
                    engine.h3.beforeSetupForTest = { setups.updateAndGet { it + 1 } }
                    engine.h3.beforeCountForTest = { conn ->
                        if (looks.updateAndGet { it + 1 } == 2) ios.cut()
                        clock.advanceOverSeveral(400.milliseconds)
                        conn.close(io.kuicksilver.http3.Http3ErrorCode.NO_ERROR, "")
                    }
                    val call = async { runCatching { c.get("https://server.test:$port/") }.exceptionOrNull() }
                    setups.reaches { it == 3 }
                    clock.awaitTimer(200.milliseconds)
                    clock.advanceOverSeveral(200.milliseconds)
                    val x = call.await() // 1 s after the call began: the clock stands still
                    assertIs<io.ktor.client.network.sockets.ConnectTimeoutException>(x, "the call's connect timeout: $x")
                    assertTrue("connect_timeout=1000 ms" in x.message.orEmpty(), "names the call's ct: ${x.message}")
                    assertEquals(2, looks.value, "the looks that found a connection")
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }
    }

    /**
     * rv-plat15 MINOR-3: no look starts once the looks' shared connect timeout is spent. The first look's connection is
     * set up at once, then held before the request is counted on it until the call's 1 s ct is over, and closed: with
     * nothing left, the request fails as its connect timeout, naming its 1000 ms, and no second setup starts (setups 1).
     * Before, a second look started a setup with nothing left, whose late timer could let it
     * connect.
     */
    @Test fun negative_noLookStartsOnceTheLooksConnectTimeoutIsSpent() {
        if (!quicServerExpected) return skipTest("no QUIC server is declared for this platform (quicServerExpected)")
        steppedTest {
            val (server, port) = echServer(null, Names())
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    seamsForTest = seams
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    connectTimeout = 1.seconds
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val setups = MutableStateFlow(0)
                    val looks = MutableStateFlow(0)
                    engine.h3.beforeSetupForTest = { setups.updateAndGet { it + 1 } }
                    engine.h3.beforeCountForTest = { conn ->
                        looks.updateAndGet { it + 1 }
                        clock.advanceOverSeveral(1.seconds)
                        conn.close(io.kuicksilver.http3.Http3ErrorCode.NO_ERROR, "")
                    }
                    val x = withTimeout(20.seconds) { runCatching { c.get("https://server.test:$port/") }.exceptionOrNull() }
                    assertIs<io.ktor.client.network.sockets.ConnectTimeoutException>(x, "the call's connect timeout: $x")
                    assertTrue("connect_timeout=1000 ms" in x.message.orEmpty(), "names the call's ct: ${x.message}")
                    assertEquals(1, looks.value, "one look")
                    assertEquals(1, setups.value, "no setup started with nothing left")
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }
    }

    /**
     * The joiner rule: a call whose attempt is capped at 300 ms joins a setup another call opened with its full 3 s, to an
     * address whose handshake never completes. The joiner waits for that setup no longer than its own budget: it fails at
     * 300 ms, names the 300 ms it was given, and sets up nothing of its own.
     */
    @Test fun negative_aCappedJoinerWaitsOnlyItsOwnBudget() {
        if (!quicServerExpected) return skipTest("no QUIC server is declared for this platform (quicServerExpected)")
        steppedTest {
            val (server, port) = echServer(null, Names())
            val ios = FaultyIos().apply { cut() }
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    seamsForTest = seams
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    connectTimeout = 3.seconds
                    http3 { endpointIoForTest = { local -> ios.open(local) } }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val t = H3Target("server.test", "server.test", port)

                    fun request() = HttpRequestBuilder().apply { url("https://server.test:$port/") }.build()
                    val a = request()
                    val b = request()
                    b.attributes.put(ConnectBudgetKey, ConnectBudget.attempt(seams.time, 3.seconds, 300.milliseconds))
                    val setups = MutableStateFlow(0)
                    val started = CompletableDeferred<Unit>()
                    engine.h3.beforeSetupForTest = {
                        setups.updateAndGet { it + 1 }
                        started.complete(Unit)
                    }
                    coroutineScope {
                        val first = async(seams.dispatcher) { runCatching { engine.h3.connection(t, a) } }
                        withTimeout(10.seconds) { started.await() }
                        val waiters = engine.h3.setupWaitersForTest.value
                        val second = async(seams.dispatcher) { runCatching { engine.h3.connection(t, b) } }
                        engine.h3.setupWaitersForTest.reaches { it > waiters }
                        clock.awaitTimer(3.seconds) // A's
                        clock.awaitTimer(300.milliseconds)
                        clock.advanceOverSeveral(300.milliseconds)
                        val rb = second.await() // at its own 300 ms: the clock stands still
                        val x = rb.exceptionOrNull()
                        assertTrue(x?.isSetupTimeout() == true, "B's wait ended as a setup timeout: $rb")
                        assertTrue("connect_timeout=300 ms" in x.message.orEmpty(), "B names the budget it was given: ${x.message}")
                        clock.advanceOverSeveral(2700.milliseconds)
                        first.await()
                    }
                    assertEquals(1, setups.value, "B set up a connection of its own")
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }
    }

    /**
     * The joiner rule for WebTransport's extra connections: the pooled connection is full (two sessions, two per
     * connection), session A starts an extra connection under 300 ms (an endpoint's capped attempt), and session B, with
     * its own 3 s, waits for that setup. A's setup stalls until B waits for it (not cancellable, so A's timer may pass
     * meanwhile) and never completes, so A's setup times out whatever the scheduler does (a 200 ms receive delay once
     * stood for a slow handshake, but it is paid once per receive window: a receiver that woke after the server's whole
     * flight paid it once, on any OS, and the handshake fit in 300 ms); that failure is B's too, and the extra connection
     * was set up once.
     */
    @Test fun negative_aSessionThatWaitsForACappedExtraSetupGetsItsFailure() {
        if (!quicServerExpected) return skipTest("no QUIC server is declared for this platform (quicServerExpected)")
        steppedTest {
            val (server, port) = echServer(null, Names(), webTransport = true)
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    seamsForTest = seams
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    connectTimeout = 3.seconds
                    http3 { webTransport { maxSessionsPerConnection = 2 } }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val held = listOf(c.webTransport("https://server.test:$port/wt"), c.webTransport("https://server.test:$port/wt"))
                    val url = Url("https://server.test:$port/wt")

                    fun request() = http3Request("CONNECT", "server.test:$port", "/wt")
                    val extras = MutableStateFlow(0)
                    val started = CompletableDeferred<Unit>()
                    val waiters = engine.h3.extraWaitersForTest.value
                    val bJoined = MutableStateFlow(0)
                    // inside A's timer: B joins first whatever the timers, then A's handshake never completes
                    engine.h3.extraConnectForTest = {
                        if (extras.updateAndGet { it + 1 } == 1) {
                            started.complete(Unit)
                            withContext(NonCancellable) {
                                engine.h3.extraWaitersForTest.reaches { it > waiters }
                                bJoined.value = 1
                            }
                            awaitCancellation()
                        }
                    }
                    coroutineScope {
                        val first = async(seams.dispatcher) { runCatching { engine.h3.webTransport(url, request(), emptyList(), 300) } }
                        withTimeout(10.seconds) { started.await() }
                        val second = async(seams.dispatcher) { runCatching { engine.h3.webTransport(url, request(), emptyList(), 3_000) } }
                        bJoined.reaches { it == 1 }
                        clock.advanceOverSeveral(300.milliseconds)
                        val ra = first.await() // and B at once: the clock stands still
                        val rb = second.await()
                        rb.getOrNull()?.close(0, "")
                        ra.getOrNull()?.close(0, "")
                        assertTrue(ra.exceptionOrNull()?.isSetupTimeout() == true, "A's capped extra setup timed out: $ra")
                        assertTrue(rb.exceptionOrNull()?.isSetupTimeout() == true, "B got A's failure: $rb")
                        assertEquals(1, bJoined.value, "B waited for A's extra setup while it was alive")
                    }
                    assertEquals(1, extras.value, "B set up an extra connection of its own")
                    held.forEach { it.close(0, "") }
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }
    }

    /**
     * rv-plat12 n4: a WebTransport session's main connection is under the session's deadline. The first connection's
     * handshake takes part of the 1.5 s connect timeout (a 250 ms round trip), then ends as the session joins it; the
     * session tries a new main connection, whose handshake never completes (every datagram dropped). It gets what the
     * deadline left, so the session fails at about 1.5 s, not at the first part plus another 1.5 s.
     */

    /**
     * rv-plat14 MINOR-4 (p6): a WebTransport session that waits for the extra connection another session is setting up,
     * when that session is cancelled, sets up one of its own within its own deadline. The pooled connection is full; A
     * (ct 3 s) starts an extra connection that never answers, B (ct 1 s) waits for it, and A is cancelled 400 ms later. B
     * starts its own extra connection (two in all) and fails at its 1 s deadline, naming its own 1000 ms (rv-plat14 n-3:
     * the ct a pool-level session is given is the one its timeouts name).
     */
    @Test fun negative_aSessionWaitingForAnAbandonedExtraSetupSetsUpItsOwnWithinItsDeadline() {
        if (!quicServerExpected) return skipTest("no QUIC server is declared for this platform (quicServerExpected)")
        steppedTest {
            val (server, port) = echServer(null, Names(), webTransport = true)
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    seamsForTest = seams
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    connectTimeout = 3.seconds
                    http3 { webTransport { maxSessionsPerConnection = 2 } }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val held = listOf(c.webTransport("https://server.test:$port/wt"), c.webTransport("https://server.test:$port/wt"))
                    val url = Url("https://server.test:$port/wt")

                    fun request() = http3Request("CONNECT", "server.test:$port", "/wt")
                    val extras = MutableStateFlow(0)
                    val started = CompletableDeferred<Unit>()
                    // every extra setup stalls: A's is cancelled with A, B's own must end by B's deadline
                    engine.h3.extraConnectForTest = {
                        extras.updateAndGet { it + 1 }
                        started.complete(Unit)
                        awaitCancellation()
                    }
                    coroutineScope {
                        val first = async(seams.dispatcher) { runCatching { engine.h3.webTransport(url, request(), emptyList(), 3_000) } }
                        withTimeout(10.seconds) { started.await() }
                        val waiters = engine.h3.extraWaitersForTest.value
                        val second = async(seams.dispatcher) { runCatching { engine.h3.webTransport(url, request(), emptyList(), 1_000) } }
                        engine.h3.extraWaitersForTest.reaches { it > waiters }
                        clock.advanceOverSeveral(400.milliseconds)
                        first.cancel()
                        extras.reaches { it == 2 }
                        clock.awaitTimer(600.milliseconds)
                        clock.advanceOverSeveral(600.milliseconds)
                        val rb = second.await() // at its own deadline: the clock stands still
                        rb.getOrNull()?.close(0, "")
                        val x = rb.exceptionOrNull()
                        assertTrue(x?.isSetupTimeout() == true, "B's own setup timed out: $rb")
                        assertTrue("connect_timeout=1000 ms" in x.message.orEmpty(), "B names its own ct: ${x.message}")
                    }
                    assertEquals(2, extras.value, "A's extra connection, then B's own")
                    held.forEach { it.close(0, "") }
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }
    }

    /**
     * The application's own `withTimeoutOrNull` around a session that sets up an extra connection cancels that session: it
     * returns null, as around any call, and is no connect timeout of the setup's. A session that waited for the setup
     * loses only its opener and sets up a connection of its own, which opens. The application's timeout passes once the
     * second session waits.
     */
    @Test fun negative_anEnclosingTimeoutOfTheOpenerIsNoConnectTimeout() {
        if (!quicServerExpected) return skipTest("no QUIC server is declared for this platform (quicServerExpected)")
        steppedTest {
            val (server, port) = echServer(null, Names(), webTransport = true)
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    seamsForTest = seams
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    connectTimeout = 10.seconds
                    http3 { webTransport { maxSessionsPerConnection = 2 } }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val held = listOf(c.webTransport("https://server.test:$port/wt"), c.webTransport("https://server.test:$port/wt"))
                    val url = Url("https://server.test:$port/wt")

                    fun request() = http3Request("CONNECT", "server.test:$port", "/wt")
                    val extras = MutableStateFlow(0)
                    val started = CompletableDeferred<Unit>()
                    engine.h3.extraConnectForTest = {
                        if (extras.updateAndGet { it + 1 } == 1) {
                            started.complete(Unit)
                            awaitCancellation()
                        }
                    }
                    coroutineScope {
                        val first =
                            async(seams.dispatcher) {
                                runCatching {
                                    kotlinx.coroutines.withTimeoutOrNull(1.seconds) {
                                        engine.h3.webTransport(url, request(), emptyList(), 5_000)
                                    }
                                }
                            }
                        withTimeout(10.seconds) { started.await() }
                        val waiters = engine.h3.extraWaitersForTest.value
                        val second = async(seams.dispatcher) { runCatching { engine.h3.webTransport(url, request(), emptyList(), 10_000) } }
                        engine.h3.extraWaitersForTest.reaches { it > waiters }
                        clock.advanceOverSeveral(1.seconds)
                        val ra = first.await()
                        val rb = second.await()
                        rb.getOrNull()?.close(0, "")
                        assertTrue(rb.isSuccess, "B opened on a connection of its own: $rb")
                        assertTrue(ra.isSuccess && ra.getOrNull() == null, "the application's timeout, as null: $ra")
                    }
                    assertEquals(2, extras.value, "A's extra connection, then B's own")
                    held.forEach { it.close(0, "") }
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }
    }

    /**
     * rv-plat14 MINOR-4 (p7): a WebTransport session that joins another session's extra connection waits no longer than
     * its own deadline. A (ct 3 s) starts an extra connection that never answers; B (ct 300 ms), 300 ms later, waits for
     * it and fails 300 ms later, naming its 300 ms, without a setup of its own.
     */
    @Test fun negative_aSessionJoiningAnExtraSetupWaitsOnlyItsOwnDeadline() {
        if (!quicServerExpected) return skipTest("no QUIC server is declared for this platform (quicServerExpected)")
        steppedTest {
            val (server, port) = echServer(null, Names(), webTransport = true)
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    seamsForTest = seams
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    connectTimeout = 3.seconds
                    http3 { webTransport { maxSessionsPerConnection = 2 } }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val held = listOf(c.webTransport("https://server.test:$port/wt"), c.webTransport("https://server.test:$port/wt"))
                    val url = Url("https://server.test:$port/wt")

                    fun request() = http3Request("CONNECT", "server.test:$port", "/wt")
                    val extras = MutableStateFlow(0)
                    val started = CompletableDeferred<Unit>()
                    engine.h3.extraConnectForTest = {
                        extras.updateAndGet { it + 1 }
                        started.complete(Unit)
                        awaitCancellation()
                    }
                    coroutineScope {
                        val first = async(seams.dispatcher) { runCatching { engine.h3.webTransport(url, request(), emptyList(), 3_000) } }
                        withTimeout(10.seconds) { started.await() }
                        clock.advanceOverSeveral(300.milliseconds)
                        val waiters = engine.h3.extraWaitersForTest.value
                        val second = async(seams.dispatcher) { runCatching { engine.h3.webTransport(url, request(), emptyList(), 300) } }
                        engine.h3.extraWaitersForTest.reaches { it > waiters }
                        clock.awaitTimer(300.milliseconds)
                        clock.advanceOverSeveral(300.milliseconds)
                        val rb = second.await() // at its own deadline: the clock stands still
                        rb.getOrNull()?.close(0, "")
                        val x = rb.exceptionOrNull()
                        assertTrue(x?.isSetupTimeout() == true, "B's wait ended as a setup timeout: $rb")
                        assertTrue("connect_timeout=300 ms" in x.message.orEmpty(), "B names its own ct: ${x.message}")
                        first.cancel()
                    }
                    assertEquals(1, extras.value, "B set up no extra connection of its own")
                    held.forEach { it.close(0, "") }
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }
    }

    /**
     * A session whose main connection ended before its CONNECT sets up a new one with what its deadline (3 s) has left, not
     * with a whole connect timeout. 1 s of it is gone when the first connection ends, and the path carries nothing from then
     * on: the second setup is given the other 2 s, and the session fails at its own deadline.
     */
    @Test fun negative_aSessionsNewMainConnectionGetsWhatItsDeadlineLeft() {
        if (!quicServerExpected) return skipTest("no QUIC server is declared for this platform (quicServerExpected)")
        steppedTest {
            val (server, port) = echServer(null, Names(), webTransport = true)
            val ios = FaultyIos()
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    seamsForTest = seams
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    connectTimeout = 3.seconds
                    http3 { endpointIoForTest = { local -> ios.open(local) } }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val url = Url("https://server.test:$port/wt")
                    // the session's call as webTransport makes it, here to read the budget of its setups
                    val call =
                        HttpRequestBuilder()
                            .apply {
                                url("https://server.test:$port/wt")
                                method = io.ktor.http.HttpMethod("CONNECT")
                                timeout { connectTimeoutMillis = 3_000 }
                            }.build()
                    val budgets = MutableStateFlow(emptyList<Duration>())
                    engine.h3.beforeSetupForTest = { budgets.update { it + call.attributes[ConnectBudgetKey].left() } }
                    val connections = MutableStateFlow(0)
                    engine.h3.webTransportStepForTest = { step ->
                        if (step == "connection" && connections.updateAndGet { it + 1 } == 1) {
                            clock.advanceOverSeveral(1.seconds)
                            ios.cut()
                            for (x in engine.h3.connectionsForTest()) x.close()
                        }
                    }
                    val connect = http3Request("CONNECT", "server.test:$port", "/wt")
                    val session =
                        async(seams.dispatcher) {
                            runCatching { engine.h3.webTransport(url, connect, emptyList(), 3_000, callData = call) }
                        }
                    budgets.reaches { it.size == 2 }
                    clock.awaitTimer(2.seconds)
                    clock.advanceOverSeveral(2.seconds)
                    val r = session.await() // at its own deadline: the clock stands still
                    r.getOrNull()?.close(0, "")
                    assertEquals(1, connections.value, "the first connection came up, and no other")
                    assertEquals(listOf(3.seconds, 2.seconds), budgets.value, "what the two setups were given")
                    val x = r.exceptionOrNull()
                    assertTrue(x?.isSetupTimeout() == true, "the session ended as a setup timeout: $r")
                    assertTrue("connect_timeout=3000 ms" in x.message.orEmpty(), "it names the session's ct: ${x.message}")
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }
    }
}
