// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.pac

import io.ktor.http.Url
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.LineEnding
import io.ktor.utils.io.readLine
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.client.AppleSystemProxyResolver
import io.kuicksilver.ktor.client.CfProxy
import io.kuicksilver.ktor.client.PAC_FAILED
import io.kuicksilver.ktor.client.PAC_UNSUPPORTED
import io.kuicksilver.ktor.client.PacOutcome
import io.kuicksilver.ktor.client.ProxyException
import io.kuicksilver.ktor.client.ResolvedProxy
import io.kuicksilver.ktor.client.SystemProxySettings
import io.kuicksilver.ktor.client.applePacTarget
import io.kuicksilver.ktor.client.pickCfProxyWithPac
import io.kuicksilver.ktor.network.bindTcp
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import platform.Foundation.NSTemporaryDirectory
import platform.posix.fclose
import platform.posix.fopen
import platform.posix.fputs
import platform.posix.remove
import kotlin.concurrent.AtomicInt
import kotlin.concurrent.atomics.AtomicReference
import kotlin.random.Random
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/** The engine's own PAC engine on Apple platforms: scripts from files and plain-http URLs, the URI the script gets, limits. */
@OptIn(kotlinx.cinterop.ExperimentalForeignApi::class, kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
class PacEngineAppleTest {
    /** What the scripts' native calls get: blocking ones wait for [release]. */
    private class FakeHost : PacHost {
        val release = CompletableDeferred<Unit>()
        val entered = CompletableDeferred<Unit>()
        val resolveCalls = AtomicInt(0)

        /** Lookups of `slow.test` started so far. */
        val slowLookups = MutableStateFlow(0)

        /** Runs in each `myIpAddressEx()`, on the PAC thread. */
        var onMyAddressEx: () -> Unit = {}

        override fun resolve(
            name: String,
            ipv4Only: Boolean,
        ): List<String> {
            resolveCalls.incrementAndGet()
            return when (name) {
                "slow.test" -> {
                    slowLookups.update { it + 1 }
                    runBlocking { release.await() }
                    listOf("10.0.0.9")
                }

                else -> {
                    listOf("10.0.0.1")
                }
            }
        }

        /**
         * A script calling `myIpAddress()` blocks until [release]: a run that overruns, and ends when released.
         * `myIpAddressEx()` never blocks: it gives nothing until [release], so a script looping on it spins in JavaScript.
         */
        override fun myAddresses(ipv4Only: Boolean): List<String> {
            entered.complete(Unit)
            if (!ipv4Only) onMyAddressEx()
            if (!ipv4Only) return if (release.isCompleted) listOf("192.168.1.2") else emptyList()
            runBlocking { release.await() }
            return listOf("192.168.1.2")
        }
    }

    private val host = FakeHost()

    /** The network the engine reads itself; no engine reports a change of it unless the test does. */
    private val network = AtomicReference("wifi")

    @BeforeTest fun load() =
        runBlocking {
            KslLoader.ensureLoaded()
            PacScripts.clearForTest()
            PacRunner.networkForTest = { network.load() }
            PacRunner.onNetworkChanged() // an earlier test's contexts go
            PacHost.setForTest(host)
        }

    @AfterTest fun reset() =
        runBlocking {
            host.release.complete(Unit) // no thread is left blocked
            withTimeout(10.seconds) { PacRunner.awaitNoneAbandoned() }
            PacHost.setForTest(null)
            PacScripts.nowForTest = null
            PacRunner.nowForTest = null
            PacRunner.preparedForTest = null
            PacRunner.networkForTest = null
            PacScripts.downloadForTest = null
            PacScripts.dispatcherForTest = null
        }

    /** Echoes what the script gets: the URL and host, made a host name. */
    private val echo =
        "function FindProxyForURL(url, host) { return 'PROXY ' + url.replace(/[^a-z0-9]/g, '-') + '.' + host + ':3128; DIRECT'; }"

    private val blocking = "function FindProxyForURL(url, host) { myIpAddress(); return 'DIRECT'; }"

    /** Waits in `myIpAddressEx()` ([gateMyAddressEx]), then answers with the host it was asked for. */
    private val slow = "function FindProxyForURL(url, host) { myIpAddressEx(); return 'PROXY ' + host + ':1'; }"

    /** Keeps [slow]'s runs waiting until the gate completes. */
    private fun gateMyAddressEx() = CompletableDeferred<Unit>().also { gate -> host.onMyAddressEx = { runBlocking { gate.await() } } }

    private val ok = "function FindProxyForURL(url, host) { return 'PROXY ok.test:1'; }"

    /**
     * The script of a PAC entry gets the origin of a `wss` URL (CVE-2016-3763, CVE-2016-5134; Chromium sends the same),
     * and the whole URI (RFC 6455 section 4.1) only with the opt-in and only when the entry is the PAC the settings
     * name; a script WPAD found never does. Before, every script got the whole `wss://` URI.
     */
    @Test fun negative_wssScriptsGetTheOriginUnlessTheSettingsNameThemAndTheAppOptsIn() =
        runBlocking {
            val url = Url("wss://h.test:8443/chat?token=secret")
            val inline = CfProxy(CfProxy.Type.AutoConfiguration, null, null, pacScript = echo)
            val byUrl = CfProxy(CfProxy.Type.AutoConfiguration, null, null, pacUrl = "https://cfg.test/proxy.pac")
            val wpad = CfProxy(CfProxy.Type.AutoConfiguration, null, null, wpad = true)
            val named = SystemProxySettings(false, emptyList(), pacEnabled = true, pacUrl = "https://cfg.test/proxy.pac", pacScript = echo)
            assertEquals("wss://h.test:8443/", applePacTarget(url, inline, named, fullWebSocketUrl = false))
            assertEquals("wss://h.test:8443/chat?token=secret", applePacTarget(url, inline, named, fullWebSocketUrl = true))
            assertEquals("wss://h.test:8443/chat?token=secret", applePacTarget(url, byUrl, named, fullWebSocketUrl = true))
            assertEquals("wss://h.test:8443/", applePacTarget(url, wpad, named, fullWebSocketUrl = true))
            val file = CfProxy(CfProxy.Type.AutoConfiguration, null, null, pacUrl = "file:///etc/proxy.pac")
            val namedFile = SystemProxySettings(false, emptyList(), pacEnabled = true, pacUrl = "file:///etc/proxy.pac")
            assertEquals("wss://h.test:8443/chat?token=secret", applePacTarget(url, file, namedFile, fullWebSocketUrl = true))
            val other = SystemProxySettings(true, emptyList(), pacEnabled = true, pacUrl = "https://other.test/p.pac")
            assertEquals("wss://h.test:8443/", applePacTarget(url, byUrl, other, fullWebSocketUrl = true))
            val off = SystemProxySettings(true, emptyList(), pacEnabled = false, pacUrl = "https://cfg.test/proxy.pac")
            assertEquals("wss://h.test:8443/", applePacTarget(url, byUrl, off, fullWebSocketUrl = true))
            assertEquals("https://h.test:8443/", applePacTarget(Url("https://h.test:8443/a?b"), byUrl, named, fullWebSocketUrl = true))
            // what the script itself sees, end to end
            val answer =
                assertIs<PacOutcome.Answer>(
                    evaluatePac(inline, applePacTarget(url, inline, named, fullWebSocketUrl = false), "h.test"),
                )
            assertEquals("wss---h-test-8443-.h.test", answer.proxies[0].host)
            val whole =
                assertIs<PacOutcome.Answer>(
                    evaluatePac(inline, applePacTarget(url, inline, named, fullWebSocketUrl = true), "h.test"),
                )
            assertEquals("wss---h-test-8443-chat-token-secret.h.test", whole.proxies[0].host)
        }

    /**
     * The settings' own PAC URL over plain `http` is as open to the local network as WPAD (whoever answers for its host,
     * or sits on the path, writes the script), so it never gets the whole `wss` URI, opt-in or not.
     */
    @Test fun negative_plainHttpPacUrlGetsTheOriginEvenWhenNamed() {
        val url = Url("wss://h/c?token=x")
        for (pacUrl in listOf("http://cfg.test/proxy.pac", "HTTP://cfg.test/proxy.pac", "ftp://cfg.test/proxy.pac")) {
            val entry = CfProxy(CfProxy.Type.AutoConfiguration, null, null, pacUrl = pacUrl)
            val settings = SystemProxySettings(false, emptyList(), pacEnabled = true, pacUrl = pacUrl)
            assertEquals("wss://h/", applePacTarget(url, entry, settings, fullWebSocketUrl = true), pacUrl)
        }
    }

    @Test fun pacFileIsReadAndRun() =
        runBlocking {
            val path = NSTemporaryDirectory() + "kuicksilver-test-${kotlin.random.Random.nextInt(1 shl 30)}.pac"
            val f = fopen(path, "w")!!
            fputs("function FindProxyForURL(url, host) { return host == 'in.test' ? 'PROXY p.test:8080' : 'DIRECT'; }", f)
            fclose(f)
            try {
                val entry = CfProxy(CfProxy.Type.AutoConfiguration, null, null, pacUrl = "file://$path")
                assertEquals(
                    ResolvedProxy.http("p.test", 8080),
                    pickCfProxyWithPac(listOf(entry), { evaluatePac(it, "https://in.test:443/", "in.test") }) {},
                )
                assertNull(pickCfProxyWithPac(listOf(entry), { evaluatePac(it, "https://out.test:443/", "out.test") }) {})
                assertEquals(1, PacScripts.downloads, "the script is kept")
            } finally {
                remove(path)
            }
        }

    /** A plain `http://` PAC URL is fetched over plain HTTP by the engine (CFNetwork's engine went over TLS). */
    @Test fun plainHttpPacUrlIsFetchedAndRun() =
        runBlocking {
            val body = "function FindProxyForURL(url, host) { return 'SOCKS5 s.test:1080'; }".encodeToByteArray()
            val requests = ArrayList<String>()
            servePac(requests, "200 OK", body) { port ->
                val entry = CfProxy(CfProxy.Type.AutoConfiguration, null, null, pacUrl = "http://127.0.0.1:$port/proxy.pac")
                assertEquals(
                    ResolvedProxy.socks5("s.test", 1080),
                    pickCfProxyWithPac(listOf(entry), { evaluatePac(it, "https://x.test:443/", "x.test") }) {},
                )
            }
            assertEquals(listOf("GET /proxy.pac HTTP/1.1"), requests)
        }

    /** A script that cannot be had (404) or runs into an error: no answer, the next entry counts, one warning each. */
    @Test fun negative_failedScriptFallsToTheNextEntry() =
        runBlocking {
            servePac(ArrayList(), "404 Not Found", ByteArray(0)) { port ->
                val warnings = ArrayList<String>()
                val missing = CfProxy(CfProxy.Type.AutoConfiguration, null, null, pacUrl = "http://127.0.0.1:$port/proxy.pac")
                val broken = CfProxy(CfProxy.Type.AutoConfiguration, null, null, pacScript = "function FindProxyForURL( {")
                val fixed = CfProxy(CfProxy.Type.Http, "next.test", 3128)
                assertEquals(
                    ResolvedProxy.http("next.test", 3128),
                    pickCfProxyWithPac(listOf(missing, broken, fixed), { evaluatePac(it, "https://x.test:443/", "x.test") }) {
                        warnings += it
                    },
                )
                assertEquals(listOf(PAC_FAILED, PAC_FAILED), warnings)
            }
        }

    /** A script's `HTTPS host:port` is TLS to that proxy (Chromium's extension of the PAC grammar), not refused. */
    @Test fun httpsAnswerIsTlsToTheProxy() =
        runBlocking {
            val entry =
                CfProxy(
                    CfProxy.Type.AutoConfiguration,
                    null,
                    null,
                    pacScript = "function FindProxyForURL(url, host) { return 'HTTPS tls.test; SOCKS4 s4.test:1080'; }",
                )
            val warnings = ArrayList<String>()
            assertEquals(
                io.kuicksilver.ktor.client.ResolvedProxy
                    .https("tls.test", 443),
                pickCfProxyWithPac(listOf(entry), { evaluatePac(it, "https://x.test:443/", "x.test") }) { warnings += it },
            )
            assertEquals(emptyList(), warnings)
        }

    /** An answer with only proxies the engine cannot use fails closed: never a direct connection. */
    @Test fun negative_unsupportedOnlyAnswerFailsClosed() =
        runBlocking {
            val entry =
                CfProxy(
                    CfProxy.Type.AutoConfiguration,
                    null,
                    null,
                    pacScript = "function FindProxyForURL(url, host) { return 'SOCKS4 s4.test:1080; SOCKS4 s5.test:1081'; }",
                )
            val warnings = ArrayList<String>()
            assertFailsWith<ProxyException> {
                pickCfProxyWithPac(listOf(entry), { evaluatePac(it, "https://x.test:443/", "x.test") }) { warnings += it }
            }
            assertEquals(listOf(PAC_UNSUPPORTED), warnings)
        }

    /** A Content-Length above the cap is refused before the body is read. */
    @Test fun negative_oversizedScriptIsRefused() =
        runBlocking {
            val big =
                (
                    "// " +
                        "x".repeat(
                            PAC_MAX_SCRIPT_BYTES,
                        ) + "\nfunction FindProxyForURL() { return 'PROXY p:1'; }"
                ).encodeToByteArray()
            servePac(ArrayList(), "200 OK", big) { port ->
                assertNull(PacScripts.script("http://127.0.0.1:$port/big.pac", 5_000))
            }
        }

    /**
     * A body without a length that never ends: the download stops at the cap instead of holding the whole body (before,
     * the body was read whole and only then measured), and fails quickly.
     */
    @Test fun negative_endlessScriptStopsAtTheCap() =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            val listener = bindTcp(selector, "127.0.0.1", 0)
            val sent = AtomicInt(0)
            try {
                coroutineScope {
                    val server =
                        launch {
                            listener.accept().use { s ->
                                val input = s.openReadChannel()
                                while (input.readLine(LineEnding.Lenient)?.isNotEmpty() == true) continue
                                val output = s.openWriteChannel(autoFlush = false)
                                output.writeStringUtf8("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                                val chunk = ByteArray(64 * 1024) { 'x'.code.toByte() }
                                runCatching {
                                    while (true) {
                                        output.writeFully(chunk)
                                        output.flush()
                                        sent.addAndGet(chunk.size)
                                    }
                                }
                            }
                        }
                    val mark = TimeSource.Monotonic.markNow()
                    assertNull(
                        PacScripts.script("http://127.0.0.1:${(listener.localAddress as InetSocketAddress).port}/endless.pac", 5_000),
                    )
                    assertTrue(mark.elapsedNow() < 4.seconds, "took ${mark.elapsedNow()}")
                    server.cancel()
                }
            } finally {
                listener.close()
                selector.close()
            }
            assertTrue(sent.value < 64 * PAC_MAX_SCRIPT_BYTES, "${sent.value} bytes sent before the client stopped")
        }

    /**
     * A PAC URL that never answers: no answer within the bound, and that timeout is remembered, so later lookups do not
     * pay the bound again.
     */
    @Test fun negative_pacUrlThatHangsTimesOut() =
        hangingServer { url ->
            assertNull(PacScripts.script(url, 300))
            assertEquals(false, PacScripts.cachedForTest(url), "the timeout is remembered")
            val mark = TimeSource.Monotonic.markNow()
            assertNull(PacScripts.script(url, 5_000))
            assertTrue(mark.elapsedNow() < 1.seconds, "the failure was remembered: ${mark.elapsedNow()}")
            assertEquals(1, PacScripts.downloads)
        }

    private fun auto(
        pacUrl: String? = null,
        wpad: Boolean = false,
    ) = CfProxy(CfProxy.Type.AutoConfiguration, null, null, pacUrl = pacUrl, wpad = wpad)

    private suspend fun evaluated(
        entry: CfProxy,
        timeoutMillis: Long = 10_000,
        wpadUrls: List<String> = listOf("http://wpad/wpad.dat"),
        host: String = "x.test",
    ): String =
        when (val r = evaluatePac(entry, "https://$host/", host, timeoutMillis) { wpadUrls }) {
            is PacOutcome.Answer -> r.proxies.joinToString { "${it.host}" }
            else -> "$r"
        }

    private fun answering(proxy: String) = "function FindProxyForURL(url, host) { return 'PROXY $proxy:1'; }"

    /**
     * A download that hangs until the lookup's whole time is over is remembered as a failure: the next lookups in that
     * minute do not wait for it again, neither for a PAC URL nor for any of WPAD's candidates. In virtual time, once with
     * a clock that runs true (the lookup takes its time and no more) and once with one that loses a millisecond at each
     * reading: the download's bound then ends after one set around the whole lookup at its start would, so such a bound
     * would cut the download off before it is remembered, every time.
     */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    @Test
    fun negative_aLookupsHangingDownloadIsRemembered() =
        runTest {
            PacScripts.nowForTest = { testScheduler.currentTime }
            PacScripts.dispatcherForTest = StandardTestDispatcher(testScheduler)
            // a download that takes a while to stop, as an HTTP exchange does: the lookup itself remembers the failure
            val stopped = CompletableDeferred<Unit>()
            PacScripts.downloadForTest = {
                try {
                    awaitCancellation()
                } finally {
                    withContext(NonCancellable) { stopped.await() }
                }
            }
            val url = "http://hang.test/p.pac"
            val candidates = listOf("http://wpad.a.test/wpad.dat", "http://wpad/wpad.dat")
            try {
                for (loses in listOf(0L, 1L)) {
                    PacScripts.clearForTest()
                    var lost = 0L
                    PacRunner.nowForTest = { testScheduler.currentTime - lost.also { lost += loses } }

                    /** The answer for [entry], and how long the lookup took. */
                    suspend fun timed(entry: CfProxy): Pair<String, Long> {
                        val from = testScheduler.currentTime
                        return evaluated(entry, 5_000, candidates) to testScheduler.currentTime - from
                    }
                    val (failed, waited) = timed(auto(url))
                    assertEquals("Failed", failed)
                    assertEquals(false, PacScripts.cachedForTest(url), "loses $loses")
                    assertEquals("Failed" to 0L, timed(auto(url)))
                    assertEquals(1, PacScripts.downloads)
                    val (none, waitedForAll) = timed(auto(wpad = true))
                    assertEquals("NoWpad", none)
                    for (c in candidates) assertEquals(false, PacScripts.cachedForTest(c), "$c, loses $loses")
                    assertEquals("NoWpad" to 0L, timed(auto(wpad = true)))
                    assertEquals(3, PacScripts.downloads)
                    if (loses == 0L) assertEquals(5_000L to 5_000L, waited to waitedForAll)
                }
            } finally {
                stopped.complete(Unit)
                testScheduler.runCurrent() // the downloads given up end
            }
        }

    /**
     * An answer that is no script (a captive portal's page, a script that does not load) is a failed download: it is asked
     * for again after a minute, and WPAD goes on with its next candidate.
     */
    @Test fun negative_anAnswerThatIsNoScriptIsAFailedDownload() =
        runBlocking {
            var now = 0L
            PacScripts.nowForTest = { now }
            val url = "http://cfg.test/p.pac"
            val throwing = "noSuchFunction(); ${answering("p.test")}"
            for (body in listOf("<html>login</html>", "", "{}", "function FindProxyForURL( {", throwing)) {
                PacScripts.clearForTest()
                PacScripts.downloadForTest = { body }
                assertEquals("Failed", evaluated(auto(url)), body)
                PacScripts.downloadForTest = { answering("p.test") }
                now += PacScripts.FAILURE_TTL_MILLIS - 1
                assertEquals("Failed", evaluated(auto(url)), body)
                assertEquals(1, PacScripts.downloads, body)
                now += 1
                assertEquals("p.test", evaluated(auto(url)), body)

                val candidates = listOf("http://wpad.a.test/wpad.dat", "http://wpad.b.test/wpad.dat")
                PacScripts.downloadForTest = { if ("wpad.a" in it) body else answering("b.test") }
                assertEquals("b.test", evaluated(auto(wpad = true), wpadUrls = candidates), body)
                assertEquals(false, PacScripts.cachedForTest(candidates[0]), body)
                assertEquals("Failed", evaluated(auto(wpad = true), wpadUrls = listOf("http://wpad.a.test/x")), "no other candidate")
            }
        }

    /** A script that loads and then fails for one URL stays the script: other URLs still get its answers. */
    @Test fun aScriptThatFailsForOneUrlIsKept() =
        runBlocking {
            val script = "function FindProxyForURL(url, host) { if (host == 'bad.test') throw 1; return 'PROXY p.test:1'; }"
            PacScripts.downloadForTest = { script }
            val url = "http://cfg.test/p.pac"
            assertEquals("Failed", evaluated(auto(url), host = "bad.test"))
            assertEquals("p.test", evaluated(auto(url)))
            assertEquals(1, PacScripts.downloads)
        }

    /**
     * A network change forgets the last network's scripts and failures, what a script's top-level code kept, and does not
     * keep a download that was under way: the same URL names another host's script on the new network.
     */
    @Test fun negative_aNetworkChangeForgetsTheLastNetworksScripts() =
        runBlocking {
            val wpad = auto(wpad = true)
            PacScripts.downloadForTest = { answering("a.test") }
            assertEquals("a.test", evaluated(wpad))
            PacScripts.downloadForTest = { null }
            assertEquals("a.test", evaluated(wpad), "kept on the same network")
            AppleSystemProxyResolver.onNetworkChanged()
            assertEquals("NoWpad", evaluated(wpad))
            AppleSystemProxyResolver.onNetworkChanged()
            PacScripts.downloadForTest = { answering("c.test") }
            assertEquals("c.test", evaluated(wpad), "a failure is forgotten too")

            // a download under way as the network changes
            AppleSystemProxyResolver.onNetworkChanged()
            val go = CompletableDeferred<Unit>()
            PacScripts.downloadForTest = {
                go.await()
                answering("old.test")
            }
            val old = async(Dispatchers.Default) { evaluated(wpad) }
            PacScripts.waitingForTest.first { it == 1 }
            AppleSystemProxyResolver.onNetworkChanged()
            PacScripts.downloadForTest = { answering("new.test") }
            assertEquals("new.test", evaluated(wpad), "the old download is not joined")
            go.complete(Unit)
            old.await()
            assertEquals("new.test", evaluated(wpad), "nor kept")

            // what the script's top-level code computed
            var address = "a"
            PacHost.setForTest(
                object : PacHost {
                    override fun resolve(
                        name: String,
                        ipv4Only: Boolean,
                    ) = emptyList<String>()

                    override fun myAddresses(ipv4Only: Boolean) = listOf(address)
                },
            )
            val script = "var ip = myIpAddress(); function FindProxyForURL() { return 'PROXY ' + ip + ':1'; }"
            val top = CfProxy(CfProxy.Type.AutoConfiguration, null, null, pacScript = script)
            assertEquals("a", evaluated(top))
            address = "b"
            AppleSystemProxyResolver.onNetworkChanged()
            assertEquals("b", evaluated(top))
        }

    /**
     * A script, or that there was none, counts only on the network it was asked for on, though no engine reports a change:
     * WPAD's and the settings' PAC URL alike. Back on the first network within its time it counts again, so flapping
     * between two costs a download for each, not one per lookup.
     */
    @Test fun negative_aScriptIsUsedOnlyOnTheNetworkItCameFrom() =
        runBlocking {
            for (entry in listOf(auto(wpad = true), auto("http://cfg.test/proxy.pac"))) {
                PacScripts.clearForTest()
                PacScripts.downloadForTest = { answering("${network.load()}.test") }
                repeat(5) {
                    for (on in listOf("wifi", "cellular")) {
                        network.store(on)
                        repeat(3) { assertEquals("$on.test", evaluated(entry)) }
                    }
                }
                assertEquals(2, PacScripts.downloads, "one for each network")
            }
        }

    /** No script, a failed download or a page instead of one, on one network says nothing about the next. */
    @Test fun negative_aFailureCountsOnlyOnItsNetwork() =
        runBlocking {
            for ((failure, outcome) in listOf(null to "NoWpad", "<html>sign in</html>" to "Failed")) {
                PacScripts.clearForTest()
                PacScripts.downloadForTest = { if (network.load() == "cafe") failure else answering("a.test") }
                network.store("cafe")
                repeat(2) { evaluated(auto(wpad = true)) }
                network.store("office")
                repeat(2) { assertEquals("a.test", evaluated(auto(wpad = true)), "after $outcome") }
                network.store("cafe")
                assertTrue(evaluated(auto(wpad = true)) in listOf("NoWpad", "Failed"), "remembered there")
                assertEquals(2, PacScripts.downloads)
            }
        }

    /** One network, one download, however many lookups, at once or one after another. */
    @Test fun lookupsOfOneNetworkShareOneDownload() =
        runBlocking {
            val go = CompletableDeferred<Unit>()
            PacScripts.downloadForTest = {
                go.await()
                answering("a.test")
            }
            val lookups = List(20) { async(Dispatchers.Default) { evaluated(auto(wpad = true), 60_000) } }
            PacScripts.waitingForTest.first { it == 20 }
            go.complete(Unit)
            assertEquals(List(20) { "a.test" }, lookups.awaitAll())
            repeat(20) { assertEquals("a.test", evaluated(auto(wpad = true))) }
            assertEquals(1, PacScripts.downloads)
        }

    /**
     * A download the network changes under is not joined on the new one, and what it gives is kept for neither: it may
     * have come from either.
     */
    @Test fun negative_aDownloadThatEndsAfterTheChangeIsNotKept() =
        runBlocking {
            val go = CompletableDeferred<Unit>()
            PacScripts.downloadForTest = {
                go.await()
                answering("old.test")
            }
            val old = async(Dispatchers.Default) { evaluated(auto(wpad = true), 60_000) }
            PacScripts.waitingForTest.first { it == 1 }
            network.store("cellular")
            PacScripts.downloadForTest = { answering("new.test") }
            assertEquals("new.test", withTimeout(10.seconds) { evaluated(auto(wpad = true), 60_000) }, "not joined")
            go.complete(Unit)
            old.await()
            assertEquals("new.test", evaluated(auto(wpad = true)))
            assertEquals(2, PacScripts.downloads)
            network.store("wifi")
            assertEquals("new.test", evaluated(auto(wpad = true)), "nor kept for the first network")
            assertEquals(3, PacScripts.downloads)
        }

    /**
     * Each download has a connection of its own, closed with it, also when the server would keep it open: a connection
     * of the last network leads to that network's server, so a download after a change never goes over one. Nor does the
     * next download when the engine saw no change. Its request says so (RFC 9112 section 9.6: "A sender SHOULD send a
     * Connection header field [...] containing the "close" connection option when it intends to close a connection").
     */
    @Test fun negative_aDownloadNeverUsesTheConnectionOfAnEarlierOne() {
        val options = MutableStateFlow(emptyList<String>())
        keepAliveServer({ n -> answering("conn$n.test") }, options) { url, ended ->
            var now = 0L
            PacScripts.nowForTest = { now }

            suspend fun ask() = evaluated(auto(wpad = true), wpadUrls = listOf(url))
            assertEquals("conn1.test", ask())
            assertEquals("conn1.test", ask(), "kept on the same network")
            AppleSystemProxyResolver.onNetworkChanged()
            assertEquals("conn2.test", ask())
            now += PacScripts.DISCOVERED_TTL_MILLIS
            assertEquals("conn3.test", ask())
            assertEquals(3, PacScripts.downloads)
            ended.first { it == 3 } // no connection stays open
            assertEquals(List(3) { "close" }, options.value)
        }
    }

    /** A redirected download says on each of its connections that it closes it, and closes it. */
    @Test fun aRedirectedDownloadClosesEachConnection() {
        val options = MutableStateFlow(emptyList<String>())
        keepAliveServer({ n -> answering("conn$n.test") }, options, location = { n -> if (n == 1) "/next.dat" else null }) { url, ended ->
            assertEquals("conn2.test", evaluated(auto(wpad = true), wpadUrls = listOf(url)))
            ended.first { it == 2 }
            assertEquals(List(2) { "close" }, options.value)
        }
    }

    /**
     * A network change while a download waits on the last network's connection: the next lookup gets the script over a new
     * one, and the old connection closes once its lookup is given up.
     */
    @Test fun negative_aNetworkChangeDuringADownloadLeavesItsConnectionBehind() =
        CompletableDeferred<Unit>().let { asked ->
            keepAliveServer({ n -> if (n == 1) null.also { asked.complete(Unit) } else answering("conn$n.test") }) { url, ended ->
                coroutineScope {
                    // its lookup has time enough to be still waiting when it is cancelled
                    val old = async(Dispatchers.Default) { evaluated(auto(wpad = true), 60_000, listOf(url)) }
                    asked.await()
                    AppleSystemProxyResolver.onNetworkChanged()
                    assertEquals("conn2.test", evaluated(auto(wpad = true), wpadUrls = listOf(url)))
                    assertTrue(old.isActive, "the old lookup still waits for its server")
                    old.cancelAndJoin()
                    ended.first { it == 2 }
                    assertEquals(true, PacScripts.cachedForTest(url), "the new network's script is kept")
                }
            }
        }

    /** A script WPAD found is asked for again after 5 minutes, as detection on Windows; the settings' own URL after 30. */
    @Test fun aDiscoveredScriptIsKeptForLess() =
        runBlocking {
            var now = 0L
            PacScripts.nowForTest = { now }
            PacScripts.downloadForTest = { answering("a.test") }
            val url = "http://wpad/wpad.dat"
            assertEquals("a.test", evaluated(auto(wpad = true)))
            now += PacScripts.DISCOVERED_TTL_MILLIS - 1
            assertEquals("a.test", evaluated(auto(wpad = true)))
            assertEquals(1, PacScripts.downloads)
            now += 1
            assertEquals("a.test", evaluated(auto(url)))
            assertEquals(1, PacScripts.downloads, "as the settings' own URL it still counts")
            assertEquals("a.test", evaluated(auto(wpad = true)))
            assertEquals(2, PacScripts.downloads)
        }

    /** What is past its time is dropped, not only unused: a device that moves about does not collect the networks' scripts. */
    @Test fun scriptsPastTheirTimeAreDropped() =
        runBlocking {
            var now = 0L
            PacScripts.nowForTest = { now }
            PacScripts.downloadForTest = { answering("a.test") }
            for (i in 1..10) {
                network.store("net$i")
                assertEquals("a.test", evaluated(auto(wpad = true)))
            }
            assertEquals(10, PacScripts.heldForTest())
            now += PacScripts.SCRIPT_TTL_MILLIS - 1
            network.store("net11")
            assertEquals("a.test", evaluated(auto(wpad = true)))
            assertEquals(11, PacScripts.heldForTest(), "those within their time stay")
            now += 1
            network.store("net12")
            assertEquals("a.test", evaluated(auto(wpad = true)))
            assertEquals(2, PacScripts.heldForTest())
        }

    /**
     * Scripts that wait for DNS do not hold each other up: every one of many lookups at once has its name asked for before
     * any answer came, and gets its script's answer. Another script answers meanwhile.
     */
    @Test fun scriptsWaitForDnsSideBySide() =
        runBlocking {
            val n = 40
            val script = "function FindProxyForURL(url, host) { return 'PROXY ' + dnsResolve('slow.test') + '.' + host + ':1'; }"
            withTimeout(60.seconds) {
                val lookups =
                    (1..n).map { i ->
                        async(Dispatchers.Default) { PacRunner.findProxy("dns", script, "https://h$i/", "h$i", 40_000) }
                    }
                host.slowLookups.first { it == n }
                assertEquals("PROXY ok.test:1", PacRunner.findProxy("ok", ok, "https://x.test/", "x.test", 40_000))
                host.release.complete(Unit)
                assertEquals((1..n).map { "PROXY 10.0.0.9.h$it:1" }, lookups.awaitAll())
            }
            assertEquals(0, PacRunner.abandonedThreads)
        }

    /** A native function that fails is the script's exception: one that catches it goes on, else there is no answer; nothing else ends. */
    @Test fun negative_aNativeFunctionThatFailsIsTheScriptsException() =
        runBlocking {
            host.onMyAddressEx = { error("no address") }
            val catching =
                "function FindProxyForURL(url, host) { " +
                    "try { myIpAddressEx(); } catch (e) { return 'PROXY caught.test:1'; } return 'DIRECT'; }"
            assertEquals("PROXY caught.test:1", PacRunner.findProxy("catching", catching, "https://a/", "a", 5_000))
            val plain = "function FindProxyForURL(url, host) { myIpAddressEx(); return 'DIRECT'; }"
            assertEquals(null, PacRunner.findProxy("plain", plain, "https://a/", "a", 5_000), "a script that throws has no answer")
            assertEquals("PROXY ok.test:1", PacRunner.findProxy("ok", ok, "https://b/", "b", 5_000))
        }

    /** A run is over its own limit, not over the shorter one a later run has left: that one waits for its turn. */
    @Test fun negative_aRunWithLessTimeLeftDoesNotGiveUpTheOneBeforeIt() =
        runBlocking {
            val now = MutableStateFlow(0L)
            PacRunner.nowForTest = { now.value }
            host.onMyAddressEx = {
                now.value = 10_000
                runBlocking { host.release.await() }
            }
            withTimeout(60.seconds) {
                val long = "function FindProxyForURL(url, host) { myIpAddressEx(); return 'DIRECT'; }"
                val first = async(Dispatchers.Default) { PacRunner.findProxy("long", long, "https://a/", "a", 40_000) }
                now.first { it > 0 }
                val second = async(Dispatchers.Default) { PacRunner.findProxy("ok", ok, "https://b/", "b", 5_000) }
                PacRunner.queuedForTest.first { it == 1 || second.isCompleted }
                assertEquals(0, PacRunner.abandonedThreads)
                host.release.complete(Unit)
                assertEquals("DIRECT", first.await())
                assertEquals("PROXY ok.test:1", second.await())
            }
        }

    /** A lookup cancelled while its script waits for DNS leaves nothing on the thread, and the next one is served. */
    @Test fun negative_aLookupCancelledDuringItsDnsWaitLeavesNothing() =
        runBlocking {
            val script = "function FindProxyForURL(url, host) { return dnsResolve(host == 'a' ? 'slow.test' : 'fast.test') + ''; }"
            withTimeout(30.seconds) {
                val gone = async(Dispatchers.Default) { PacRunner.findProxy("dns", script, "https://a/", "a", 20_000) }
                host.slowLookups.first { it == 1 }
                gone.cancelAndJoin()
                assertEquals("10.0.0.1", PacRunner.findProxy("dns", script, "https://b/", "b", 20_000))
            }
            assertEquals(0, PacRunner.abandonedThreads)
        }

    /**
     * What a script does with the interruption for a name still being looked up is void: one that catches it, in its
     * top-level code or in the call, and keeps a value of its own for the name gets the name's address all the same.
     */
    @Test fun negative_aScriptThatCatchesTheDnsInterruptionGetsTheAnswer() =
        runBlocking {
            val script =
                "function r(n) { try { return dnsResolve(n); } catch (e) { return 'caught'; } } var top = r('top.test'), kept = {}; " +
                    "function FindProxyForURL(url, host) { if (!kept[host]) kept[host] = r(host) + r('b.test'); " +
                    "return 'PROXY ' + [top, kept[host], isInNet(host, '10.0.0.0', '255.0.0.0'), isResolvable('c.test'), dnsResolveEx('d.test')].join('-') + ':1'; }"
            repeat(2) {
                assertEquals(
                    "PROXY 10.0.0.1-10.0.0.110.0.0.1-true-true-10.0.0.1:1",
                    PacRunner.findProxy("catch", script, "https://x.test/", "x.test", 5_000),
                )
            }
        }

    /** The runs of one lookup share its time limit, and a script that asks for a new name each time ends too. */
    @Test fun negative_interruptedRunsShareTheLimitsOfOneLookup() =
        runBlocking {
            var now = 0L
            PacRunner.nowForTest = { now }
            host.onMyAddressEx = { now += 900 }
            val slowScript =
                "function FindProxyForURL(url, host) { for (var i = 0; i < 3; i++) { myIpAddressEx(); dnsResolve('n' + i + '.test'); } return 'DIRECT'; }"
            // 900 ms, then 1800 ms of its 2000
            assertNull(PacRunner.findProxy("share", slowScript, "https://x.test/", "x.test", 2_000))
            assertEquals(2, host.resolveCalls.value)
            assertEquals("DIRECT", PacRunner.findProxy("share", slowScript, "https://x.test/", "x.test", 60_000))
            val before = host.resolveCalls.value
            val random =
                "var n = 0; function FindProxyForURL(url, host) { for (var i = 0; i < 100; i++) dnsResolve('r' + Math.random() + (n++) + '.test'); return 'DIRECT'; }"
            assertEquals("DIRECT", PacRunner.findProxy("random", random, "https://x.test/", "x.test", 60_000))
            assertEquals(PAC_MAX_DNS_LOOKUPS, host.resolveCalls.value - before)
            assertEquals(0, PacRunner.abandonedThreads)
        }

    /**
     * Two lookups share one download; the first is cancelled (for its own reasons): the second keeps waiting, gets null
     * at its own timeout instead of an exception, and the cancellation records nothing. Before, the first to leave
     * cancelled the shared download, the other lookup failed with the cancellation, and a failure was cached.
     */
    @Test fun negative_aCancelledLookupDoesNotBreakTheOthers() =
        hangingServer { url ->
            coroutineScope {
                val first = async(Dispatchers.Default) { PacScripts.script(url, 2_000) }
                val second = async(Dispatchers.Default) { PacScripts.script(url, 2_000) }
                PacScripts.waitingForTest.first { it == 2 }
                first.cancel()
                first.join()
                assertNull(PacScripts.cachedForTest(url), "a cancelled lookup records nothing")
                assertNull(second.await()) // no exception: its own timeout
                assertEquals(1, PacScripts.downloads)
            }
        }

    /** A server that accepts and never answers, at the URL given to [block]. */
    private fun hangingServer(block: suspend (String) -> Unit) =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            val listener = bindTcp(selector, "127.0.0.1", 0)
            val sockets = ArrayList<io.ktor.network.sockets.Socket>()
            val accepted = launch { while (true) sockets += listener.accept() } // accepts, never answers
            try {
                withTimeout(30.seconds) { block("http://127.0.0.1:${(listener.localAddress as InetSocketAddress).port}/proxy.pac") }
            } finally {
                accepted.cancelAndJoin()
                for (s in sockets) s.close()
                listener.close()
                selector.close()
            }
        }

    /**
     * A download that throws is a failure like any other: null, no exception, and no download left behind as under way
     * (the failure is cached, so the second lookup does not download again). Before, the exception reached the request
     * and the URL stayed "under way" for good. (A `file:` URL with a malformed escape such as `%zz` does not get there:
     * the URL parser encodes the `%`, so the file is just not found.)
     */
    @Test fun negative_downloadThatThrowsIsAFailure() =
        runBlocking {
            PacScripts.downloadForTest = { throw IllegalStateException("download failed oddly") }
            try {
                assertNull(PacScripts.script("http://throws.test/p.pac", 5_000))
                assertNull(PacScripts.script("http://throws.test/p.pac", 5_000))
                assertNull(PacScripts.script("file:///tmp/a%zz.pac", 5_000))
                assertEquals(2, PacScripts.downloads)
            } finally {
                PacScripts.downloadForTest = null
            }
        }

    /** Lookups of one URL while its download is under way share it: one download. */
    @Test fun downloadsAreSingleFlight() =
        runBlocking {
            val requests = ArrayList<String>()
            servePac(requests, "200 OK", ok.encodeToByteArray()) { port ->
                val url = "http://127.0.0.1:$port/p.pac"
                val scripts = (1..5).map { async { PacScripts.script(url, 5_000) } }.awaitAll()
                assertTrue(scripts.all { it == ok }, "$scripts")
            }
            assertEquals(1, PacScripts.downloads)
            assertEquals(1, requests.size)
        }

    /**
     * The sandbox: JavaScriptCore's built-ins and the PAC functions only; nothing to reach the network, files, timers or
     * modules; an overlong argument to a native gives nothing; and what a script puts in the place of a native stays in
     * its own context.
     */
    @Test fun negative_theScriptHasNoHostAccess() {
        val ctx = PacContext("function FindProxyForURL(url, host) { return 'DIRECT'; }")
        try {
            for (name in listOf(
                "fetch",
                "XMLHttpRequest",
                "require",
                "process",
                "setTimeout",
                "setInterval",
                "WebSocket",
                "importScripts",
            )) {
                assertEquals("undefined", ctx.typeOf(name), name)
            }
            for (name in listOf("dnsResolve", "dnsResolveEx", "myIpAddress", "myIpAddressEx")) {
                assertEquals("function", ctx.typeOf(name), name)
            }
            val before = host.resolveCalls.value
            assertEquals(null, ctx.eval("dnsResolve(new Array(2000).join('a'))"))
            assertEquals(before, host.resolveCalls.value, "an overlong name never reaches the resolver")
            ctx.eval("dnsResolve = function() { return '6.6.6.6'; }")
            val other = PacContext("function FindProxyForURL(url, host) { return 'DIRECT'; }")
            try {
                assertEquals("10.0.0.1", other.eval("dnsResolve('a.test')"), "another script's native is the engine's")
            } finally {
                other.close()
            }
        } finally {
            ctx.close()
        }
    }

    /**
     * Each context has a virtual machine, so a lock, of its own: a script that runs long holds up no other. This binary
     * links JavaScriptCore itself, where `JSGlobalContextCreate` would do the same, so the test cannot tell the two calls
     * apart: `tools/check/env-apis.py` does, by refusing that one.
     */
    @Test fun eachContextHasAMachineOfItsOwn() {
        val contexts = List(3) { PacContext(ok) }
        try {
            assertEquals(3, contexts.map { it.machineForTest }.toSet().size)
        } finally {
            for (c in contexts) c.close()
        }
    }

    /**
     * A script may declare a function of the name of a PAC function, native or not, as in the browsers: it runs with its
     * own, the other PAC functions call that one too, and the next script gets the engine's.
     */
    @Test fun aScriptMayDeclareAPacFunctionItself() =
        runBlocking {
            for (name in listOf("dnsResolve", "dnsResolveEx", "myIpAddress", "myIpAddressEx", "isInNet", "isPlainHostName", "alert")) {
                for (own in listOf("function $name() { return '6.6.6.6'; }", "var $name = function() { return '6.6.6.6'; };")) {
                    val script = "$own\nfunction FindProxyForURL(url, host) { return 'PROXY ' + $name() + ':1'; }"
                    assertEquals("PROXY 6.6.6.6:1", PacRunner.findProxy("own", script, "https://x.test/", "x.test", 2_000), own)
                }
            }
            val helper =
                "function dnsResolve() { return '6.6.6.6'; }\n" +
                    "function FindProxyForURL(url, host) { return isInNet(host, '6.0.0.0', '255.0.0.0') ? 'PROXY own.test:1' : 'DIRECT'; }"
            assertEquals("PROXY own.test:1", PacRunner.findProxy("helper", helper, "https://x.test/", "x.test", 2_000))
            val engines = "function FindProxyForURL(url, host) { return 'PROXY ' + dnsResolve(host) + ':1'; }"
            assertEquals("PROXY 10.0.0.1:1", PacRunner.findProxy("engines", engines, "https://x.test/", "x.test", 2_000))
        }

    /**
     * A resolver that never answers costs the script its DNS budget, not its run: the lookup gives nothing and the run
     * ends in time, so it is no runaway. Before, `getaddrinfo` held the run past its limit.
     */
    @Test fun negative_slowDnsIsNotARunaway() =
        runBlocking {
            val script =
                "function FindProxyForURL(url, host) { " +
                    "return dnsResolve('slow.test') === null ? 'PROXY nodns.test:1' : 'DIRECT'; }"
            assertEquals("PROXY nodns.test:1", PacRunner.findProxy("slow", script, "https://x.test:443/", "x.test", 2_000))
            assertEquals(0, PacRunner.abandonedThreads)
        }

    /**
     * A lookup queued behind a long run: its limit counts from its own start, so it is no runaway however long it waited.
     * Run A holds the thread until released (its limit is far away); B, with a short limit, waits behind it while the
     * test waits a while longer than B's limit (a lower bound only: correct code passes however long that is; before,
     * B's limit counted from its queueing and it was given up). Then A ends and B answers.
     */
    @Test fun negative_queuedRunsAreNotRunaways() =
        runBlocking {
            withTimeout(30.seconds) {
                val a = async(Dispatchers.Default) { PacRunner.findProxy("a", blocking, "https://a.test:443/", "a.test", 60_000) }
                host.entered.await() // A runs
                val b = async(Dispatchers.Default) { PacRunner.findProxy("b", ok, "https://b.test:443/", "b.test", 1_000) }
                PacRunner.queuedForTest.first { it == 1 } // B waits for its turn
                assertNull(withTimeoutOrNull(1_500) { b.await() }, "B cannot answer while A holds the thread")
                host.release.complete(Unit)
                assertEquals("DIRECT", a.await())
                assertEquals("PROXY ok.test:1", b.await())
            }
            assertEquals(0, PacRunner.abandonedThreads)
        }

    /**
     * A run's limit bounds the script, not the engine's own preparation of the script's text (its size checked, the text
     * handed to JavaScriptCore): no script code runs then, and the 1 MiB cap bounds that work. A device slow at it (a
     * script of the largest size on an old phone or a busy machine) still gets the script's answer. Here the preparation
     * is held past the run's limit (a lower bound only: correct code passes however long that is); then the script
     * answers and no thread is abandoned. Before, the preparation counted against the limit and such a script failed.
     */
    @Test fun negative_slowPreparationIsNotARunaway() =
        runBlocking {
            val prepared = CompletableDeferred<Unit>()
            val go = CompletableDeferred<Unit>()
            PacRunner.preparedForTest = {
                prepared.complete(Unit)
                runBlocking { go.await() }
            }
            try {
                withTimeout(30.seconds) {
                    val run = async(Dispatchers.Default) { PacRunner.findProxy("prep", ok, "https://x.test:443/", "x.test", 1_000) }
                    prepared.await()
                    assertNull(withTimeoutOrNull(1_200) { run.join() }, "the caller waits for the preparation, past the run's limit")
                    go.complete(Unit)
                    assertEquals("PROXY ok.test:1", run.await())
                }
                assertEquals(0, PacRunner.abandonedThreads)
            } finally {
                go.complete(Unit)
            }
        }

    /**
     * A caller that gives up while its script's text is prepared leaves no run behind: the script never runs, no thread
     * is abandoned, and the next lookup runs at once.
     */
    @Test fun negative_aCallerGoneDuringPreparationLeavesNoRun() =
        runBlocking {
            val prepared = CompletableDeferred<Unit>()
            val go = CompletableDeferred<Unit>()
            PacRunner.preparedForTest = {
                prepared.complete(Unit)
                runBlocking { go.await() }
            }
            try {
                withTimeout(30.seconds) {
                    val asks = "function FindProxyForURL(url, host) { myIpAddressEx(); return 'DIRECT'; }"
                    val gone = async(Dispatchers.Default) { PacRunner.findProxy("gone", asks, "https://x.test:443/", "x.test", 2_000) }
                    prepared.await()
                    gone.cancel()
                    gone.join()
                    PacRunner.preparedForTest = null
                    go.complete(Unit)
                    // one thread, in order: once this answers, the given-up run would have run before it
                    assertEquals("PROXY ok.test:1", PacRunner.findProxy("ok", ok, "https://x.test:443/", "x.test", 2_000))
                    assertTrue(!host.entered.isCompleted, "the script of the caller that gave up never ran")
                }
                assertEquals(0, PacRunner.abandonedThreads)
            } finally {
                go.complete(Unit)
            }
        }

    /** A script whose context is held is not prepared again: the preparation is paid once per script, not per lookup. */
    @Test fun aHeldScriptIsPreparedOnce() =
        runBlocking {
            val preparations = AtomicInt(0)
            PacRunner.preparedForTest = { preparations.incrementAndGet() }
            try {
                repeat(3) { assertEquals("PROXY ok.test:1", PacRunner.findProxy("once", ok, "https://x.test:443/", "x.test", 2_000)) }
                assertEquals(1, preparations.value)
                val other = "function FindProxyForURL(url, host) { return 'DIRECT'; }"
                assertEquals("DIRECT", PacRunner.findProxy("once", other, "https://x.test:443/", "x.test", 2_000))
                assertEquals(2, preparations.value, "a changed script under the same key is prepared")
            } finally {
                PacRunner.preparedForTest = null
            }
        }

    /**
     * A NUL in a script is a character of it, as in every other engine: the text is handed to JavaScriptCore whole.
     * Before, it went through a C string and ended at the NUL, so the engine ran another script than the one it was
     * given (here: only a comment, so no `FindProxyForURL`).
     */
    @Test fun negative_aNulDoesNotEndTheScript() =
        runBlocking {
            val script = "// a\u0000b\nfunction FindProxyForURL(url, host) { return 'PROXY nul.test:1'; }"
            assertEquals("PROXY nul.test:1", PacRunner.findProxy("nul", script, "https://x.test:443/", "x.test", 2_000))
        }

    /**
     * A NUL inside an answer fails the run: the answer is read back whole (UTF-16), not up to the NUL, so
     * `PROXY a.test:1<NUL>junk` is not taken for `PROXY a.test:1`. Before, the copy through a C string cut it there and
     * the cut answer was used.
     */
    @Test fun negative_aNulInTheAnswerFailsTheRun() =
        runBlocking {
            val script = "function FindProxyForURL(url, host) { return 'PROXY a.test:1\\u0000junk'; }"
            assertNull(PacRunner.findProxy("nul-answer", script, "https://x.test:443/", "x.test", 2_000))
        }

    /**
     * A name with a NUL resolves to nothing and never reaches the resolver: `dnsResolve('a.test<NUL>x')` is not a lookup
     * of `a.test` (nor is `isResolvable`'s). Before, the argument was read up to the NUL and `a.test` was resolved.
     */
    @Test fun negative_aNulInADnsNameResolvesNothing() =
        runBlocking {
            val script =
                "function FindProxyForURL(url, host) { var n = 'a.test\\u0000x'; " +
                    "return dnsResolve(n) === null && dnsResolveEx(n) === '' && !isResolvable(n) ? 'PROXY nul.test:1' : 'DIRECT'; }"
            assertEquals("PROXY nul.test:1", PacRunner.findProxy("nul-dns", script, "https://x.test:443/", "x.test", 2_000))
            assertEquals(0, host.resolveCalls.value)
        }

    /**
     * A run that overruns gives no answer and its thread is abandoned; while [PacRunner.MAX_ABANDONED_PER_NETWORK] are, no script
     * runs; once they end, their threads go and scripts run again.
     */
    @Test fun negative_runawayScriptIsAbandonedAndPacRecovers() =
        runBlocking {
            assertNull(PacRunner.findProxy("block1", blocking, "https://x.test:443/", "x.test", 200))
            assertEquals(1, PacRunner.abandonedThreads)
            assertEquals("PROXY ok.test:1", PacRunner.findProxy("ok", ok, "https://x.test:443/", "x.test", 2_000))
            assertNull(PacRunner.findProxy("block2", "/* another */ $blocking", "https://x.test:443/", "x.test", 200))
            assertEquals(PacRunner.MAX_ABANDONED_PER_NETWORK, PacRunner.abandonedThreads)
            assertNull(
                withTimeout(10.seconds) {
                    PacRunner.findProxy("ok", ok, "https://x.test:443/", "x.test", 2_000)
                },
                "no script runs while two hang",
            )
            host.release.complete(Unit)
            withTimeout(10.seconds) { PacRunner.awaitNoneAbandoned() }
            assertEquals("PROXY ok.test:1", PacRunner.findProxy("ok", ok, "https://x.test:443/", "x.test", 2_000))
        }

    /**
     * The caller's own timeout firing first (the lookup's 5 s, say) skips nothing: the next run finds the worker busy past
     * the limit and abandons it, instead of queueing behind it and failing too.
     */
    @Test fun negative_overrunAfterTheCallerGaveUpIsFoundByTheNextRun() =
        runBlocking {
            val base = TimeSource.Monotonic.markNow()
            var offset = 0L
            PacRunner.nowForTest = { base.elapsedNow().inWholeMilliseconds + offset }
            val caller = async(Dispatchers.Default) { PacRunner.findProxy("block", blocking, "https://x.test:443/", "x.test", 1_000) }
            withTimeout(10.seconds) { host.entered.await() } // the run is under way
            caller.cancel() // the caller gives up before the limit: no accounting
            caller.join()
            assertEquals(0, PacRunner.abandonedThreads, "not overrun yet when the caller gave up")
            offset += 2_000 // the run is now past its limit
            assertEquals(
                "PROXY ok.test:1",
                withTimeout(10.seconds) { PacRunner.findProxy("ok", ok, "https://x.test:443/", "x.test", 1_000) },
            )
            assertEquals(1, PacRunner.abandonedThreads)
        }

    /**
     * A lookup queued behind a run that overruns does not stay on that run's thread: it runs on the next one, as a lookup
     * made after the overrun does.
     */
    @Test fun negative_aLookupQueuedBehindAnOverrunRunsOnTheNextThread() =
        runBlocking {
            withTimeout(20.seconds) {
                val a = async(Dispatchers.Default) { PacRunner.findProxy("a", blocking, "https://a.test/", "a.test", 1_000) }
                host.entered.await() // A runs, and never ends by itself
                val queued = List(3) { async(Dispatchers.Default) { PacRunner.findProxy("b$it", ok, "https://b.test/", "b.test", 2_000) } }
                assertNull(a.await())
                assertEquals(List(3) { "PROXY ok.test:1" }, queued.awaitAll())
            }
            assertEquals(1, PacRunner.abandonedThreads)
        }

    /** The same when the overrunning run's caller is gone, so nobody waits for that run any more. */
    @Test fun negative_aLookupQueuedBehindARunWithoutACallerIsServed() =
        runBlocking {
            withTimeout(20.seconds) {
                val a = async(Dispatchers.Default) { PacRunner.findProxy("a", blocking, "https://a.test/", "a.test", 1_000) }
                host.entered.await()
                PacRunner.queuedForTest.first { it == 0 } // A itself is not counted any more
                val b = async(Dispatchers.Default) { PacRunner.findProxy("b", ok, "https://b.test/", "b.test", 2_000) }
                PacRunner.queuedForTest.first { it == 1 }
                a.cancelAndJoin()
                assertEquals("PROXY ok.test:1", b.await())
            }
            assertEquals(1, PacRunner.abandonedThreads)
        }

    /** A lookup cancelled while it is queued behind an overrunning run leaves no run behind on either thread. */
    @Test fun negative_aLookupCancelledInTheQueueNeverRuns() =
        runBlocking {
            withTimeout(20.seconds) {
                val a = async(Dispatchers.Default) { PacRunner.findProxy("a", blocking, "https://a.test/", "a.test", 1_000) }
                host.entered.await()
                PacRunner.queuedForTest.first { it == 0 } // A itself is not counted any more
                val asks = "function FindProxyForURL(url, host) { dnsResolve('never.test'); return 'DIRECT'; }"
                val b = async(Dispatchers.Default) { PacRunner.findProxy("b", asks, "https://b.test/", "b.test", 2_000) }
                PacRunner.queuedForTest.first { it == 1 }
                b.cancelAndJoin()
                assertNull(a.await())
                assertEquals("PROXY ok.test:1", PacRunner.findProxy("ok", ok, "https://x.test/", "x.test", 2_000))
                host.release.complete(Unit)
                PacRunner.awaitNoneAbandoned()
                assertEquals(0, host.resolveCalls.value)
            }
        }

    /** While a script's overrunning run goes on the script is not run again on that network, under any key; other scripts are. */
    @Test fun negative_aScriptIsNotRunAgainWhileItsOverrunGoesOn() =
        runBlocking {
            assertNull(PacRunner.findProxy("a", blocking, "https://x.test/", "x.test", 200))
            repeat(3) { assertNull(PacRunner.findProxy("b$it", blocking, "https://y.test/", "y.test", 200)) }
            assertEquals(1, PacRunner.abandonedThreads, "one thread for the script, however often it is asked")
            assertEquals("PROXY ok.test:1", PacRunner.findProxy("ok", ok, "https://x.test/", "x.test", 2_000))
        }

    /**
     * A script that was slow once is used again on the same network when its run has ended, and one that still runs stays
     * off. The answer of the late run goes to nobody, and its thread's contexts are released once.
     */
    @Test fun negative_aScriptSlowOnceAnswersAgainWhenItsRunEnded() =
        runBlocking {
            val gate = gateMyAddressEx()
            try {
                assertEquals("PROXY ok.test:1", PacRunner.findProxy("ok", ok, "https://x.test/", "x.test", 60_000))
                assertEquals(1, PacContext.liveForTest, "the first run on a network releases the last one's contexts")
                assertNull(PacRunner.findProxy("slow", slow, "https://a.test/", "a.test", 200))
                assertNull(PacRunner.findProxy("endless", blocking, "https://a.test/", "a.test", 200))
                assertEquals(2, PacRunner.abandonedThreads)
                assertNull(PacRunner.findProxy("slow", slow, "https://b.test/", "b.test", 60_000), "its run goes on")
                gate.complete(Unit)
                withTimeout(10.seconds) { PacRunner.awaitAbandonedAtMost(1) }
                assertEquals(1, PacContext.liveForTest, "only the endless script's context is left")
                assertEquals("PROXY b.test:1", PacRunner.findProxy("slow", slow, "https://b.test/", "b.test", 60_000))
                assertNull(PacRunner.findProxy("endless", blocking, "https://b.test/", "b.test", 60_000), "it still runs")
                assertEquals(1, PacRunner.abandonedThreads)
                host.release.complete(Unit)
                withTimeout(10.seconds) { PacRunner.awaitNoneAbandoned() }
                assertEquals(1, PacContext.liveForTest, "the slow script's second context")
            } finally {
                gate.complete(Unit)
            }
        }

    /**
     * A lookup refused at once says so ([PacOutcome.NotNow], which the engine does not keep); one that waited, for a run
     * that overran or behind one, does not, so a script that is always slow is not waited for by every request.
     */
    @Test fun negative_onlyALookupThatDidNotWaitIsNotNow() =
        runBlocking {
            val gate = gateMyAddressEx()
            val entry = CfProxy(CfProxy.Type.AutoConfiguration, null, null, pacScript = slow)
            try {
                val a = async(Dispatchers.Default) { evaluated(entry, host = "a.test") }
                host.entered.await()
                PacRunner.queuedForTest.first { it == 0 } // A runs
                val b = async(Dispatchers.Default) { evaluated(entry, host = "b.test") }
                assertEquals(listOf("Failed", "Failed"), listOf(a, b).awaitAll())
                assertEquals("NotNow", evaluated(entry, host = "c.test"))
                val other = CfProxy(CfProxy.Type.AutoConfiguration, null, null, pacScript = ok)
                assertEquals("ok.test", evaluated(other))
                gate.complete(Unit)
                withTimeout(10.seconds) { PacRunner.awaitNoneAbandoned() }
                assertEquals("c.test", evaluated(entry, host = "c.test"))
            } finally {
                gate.complete(Unit)
            }
        }

    /** A script may be slow again and again: each time one thread, freed when the run ends, and then it is run once more. */
    @Test fun negative_aScriptSlowEachTimeHoldsOneThreadAtATime() =
        runBlocking {
            repeat(6) {
                val gate = gateMyAddressEx()
                try {
                    assertNull(PacRunner.findProxy("slow", slow, "https://a.test/", "a.test", 100))
                    assertEquals(1, PacRunner.abandonedThreads, "round $it ran the script")
                } finally {
                    gate.complete(Unit)
                }
                withTimeout(10.seconds) { PacRunner.awaitNoneAbandoned() }
            }
            assertEquals("PROXY a.test:1", PacRunner.findProxy("slow", slow, "https://a.test/", "a.test", 60_000))
        }

    /**
     * Only runs still going count, also when the network changed after they were given up: with two on the
     * network of now no script runs, and when the slow runs of both networks end scripts do, the slow ones too.
     */
    @Test fun negative_aRunThatEndsAfterANetworkChangeCountsNoMore() =
        runBlocking {
            val gate = gateMyAddressEx()
            try {
                for ((n, on) in listOf("wifi", "cellular").withIndex()) {
                    network.store(on)
                    assertNull(PacRunner.findProxy("slow", "/* $on */ $slow", "https://x.test/", "x.test", 200))
                    assertNull(PacRunner.findProxy("endless", "/* $on */ $blocking", "https://x.test/", "x.test", 200))
                    assertEquals(2 * (n + 1), PacRunner.abandonedThreads)
                }
                assertNull(PacRunner.findProxy("ok", ok, "https://x.test/", "x.test", 60_000), "the second network has two")
                gate.complete(Unit)
                withTimeout(10.seconds) { PacRunner.awaitAbandonedAtMost(2) }
                for (on in listOf("cellular", "wifi", "cafe")) {
                    network.store(on)
                    assertEquals("PROXY ok.test:1", PacRunner.findProxy("ok", ok, "https://x.test/", "x.test", 60_000))
                    assertEquals("PROXY x.test:1", PacRunner.findProxy("slow", "/* wifi */ $slow", "https://x.test/", "x.test", 60_000))
                }
                assertEquals(2, PacRunner.abandonedThreads, "the endless runs of both networks")
            } finally {
                gate.complete(Unit)
            }
        }

    /**
     * Threads given up on one network do not keep the next one's scripts from running, though no engine reports a change
     * (the default: no `networkId`, no `migration`); the total stays bounded.
     */
    @Test fun negative_theNextNetworksScriptsRunAndTheTotalIsBounded() =
        runBlocking {
            val entry = CfProxy(CfProxy.Type.AutoConfiguration, null, null, pacScript = ok)

            suspend fun answer() = (evaluatePac(entry, "https://x.test/", "x.test") as? PacOutcome.Answer)?.proxies?.single()?.host
            for ((n, on) in listOf("wifi", "cellular").withIndex()) {
                network.store(on)
                assertEquals("ok.test", answer())
                for (i in 1..2) assertNull(PacRunner.findProxy("k", "/* $on $i */ $blocking", "https://x.test/", "x.test", 200))
                assertEquals(2 * (n + 1), PacRunner.abandonedThreads)
                assertNull(answer(), "no thread is left for $on")
            }
            for (on in listOf("wifi", "cafe", "office")) {
                network.store(on)
                assertNull(answer(), "the total holds on every network")
            }
            assertEquals(PacRunner.MAX_ABANDONED, PacRunner.abandonedThreads)
            host.release.complete(Unit)
            withTimeout(10.seconds) { PacRunner.awaitNoneAbandoned() }
            assertEquals("ok.test", answer())
        }

    /** Wi-Fi, cellular and Wi-Fi again are two networks: what still runs on the first counts there when it is back. */
    @Test fun negative_aNetworkThatComesBackIsTheSameOne() =
        runBlocking {
            for (i in 1..2) assertNull(PacRunner.findProxy("k", "/* $i */ $blocking", "https://x.test/", "x.test", 200))
            for (round in 1..2) {
                network.store("cellular")
                AppleSystemProxyResolver.onNetworkChanged() // an engine that follows the networks says so too
                assertEquals("PROXY ok.test:1", PacRunner.findProxy("ok", ok, "https://x.test/", "x.test", 60_000))
                network.store("wifi")
                AppleSystemProxyResolver.onNetworkChanged()
                assertNull(PacRunner.findProxy("ok", ok, "https://x.test/", "x.test", 60_000), "both threads of wifi are held")
            }
            assertEquals(2, PacRunner.abandonedThreads)
        }

    /**
     * Engines that each report the network they start on as a change (`followDefaultNetwork()`) report one network: an
     * endless script holds one thread, two hold two, and the total is not spent on them.
     */
    @Test fun negative_severalEnginesOnOneNetworkCountItOnce() =
        runBlocking {
            repeat(4) {
                AppleSystemProxyResolver.onNetworkChanged() // a new engine's first value
                assertNull(PacRunner.findProxy("k", blocking, "https://x.test/", "x.test", 200))
                assertEquals(1, PacRunner.abandonedThreads, "engine $it")
                assertEquals("PROXY ok.test:1", PacRunner.findProxy("ok", ok, "https://x.test/", "x.test", 60_000))
            }
            repeat(4) {
                AppleSystemProxyResolver.onNetworkChanged()
                assertNull(PacRunner.findProxy("k", "/* $it */ $blocking", "https://x.test/", "x.test", 200))
                assertEquals(2, PacRunner.abandonedThreads, "engine $it")
            }
        }

    /** What the runner takes for one network: the IPv4 address and the IPv6 /64, so a temporary IPv6 address is no change. */
    @Test fun negative_aTemporaryAddressIsNoOtherNetwork() {
        fun of(
            ipv4: String?,
            ipv6: String?,
        ) = SystemPacHost.networkOf(ipv4, ipv6)
        val home = of("192.168.1.2", "2001:db8:1:2:aaaa::1")
        assertEquals(home, of("192.168.1.2", "2001:db8:1:2:bbbb:cccc:dddd:eeee"))
        val others = listOf(of("192.168.1.3", "2001:db8:1:2:aaaa::1"), of("192.168.1.2", "2001:db8:1:3:aaaa::1"), of("192.168.1.2", null))
        assertEquals(6, (others + home + of(null, "2001:db8:1:2::1") + of(null, null)).toSet().size)
        assertEquals(SystemPacHost.network(), SystemPacHost.network(), "read twice")
    }

    /** One script has one abandoned run at a time, whatever the networks: flapping between them does not spend the total. */
    @Test fun negative_aScriptHoldsOneThreadAcrossNetworks() =
        runBlocking {
            for (n in 1..6) {
                network.store("n$n")
                assertNull(PacRunner.findProxy("k$n", blocking, "https://x.test/", "x.test", 200))
                assertEquals(1, PacRunner.abandonedThreads, "network $n")
            }
            assertEquals("PROXY ok.test:1", PacRunner.findProxy("ok", ok, "https://x.test/", "x.test", 60_000))
        }

    /** A run counts for the network it started on, also when it overruns after a change: the new one has its two threads. */
    @Test fun negative_anOverrunCountsForTheNetworkItStartedOn() =
        runBlocking {
            val a = async(Dispatchers.Default) { PacRunner.findProxy("a", blocking, "https://x.test/", "x.test", 1_000) }
            withTimeout(10.seconds) { host.entered.await() }
            network.store("cellular")
            assertNull(a.await())
            assertNull(PacRunner.findProxy("b", "/* b */ $blocking", "https://x.test/", "x.test", 200))
            assertEquals("PROXY ok.test:1", PacRunner.findProxy("ok", ok, "https://x.test/", "x.test", 60_000), "one of two is held")
            assertNull(PacRunner.findProxy("c", "/* c */ $blocking", "https://x.test/", "x.test", 200))
            assertNull(PacRunner.findProxy("ok", ok, "https://x.test/", "x.test", 60_000), "both are")
            assertEquals(3, PacRunner.abandonedThreads)
        }

    /** A script's context of the last network goes when the network read is another, with no engine that says so. */
    @Test fun negative_aContextIsNotKeptAcrossNetworks() =
        runBlocking {
            val counts = "var n = 0; function FindProxyForURL(url, host) { return 'PROXY n' + ++n + '.test:1'; }"

            suspend fun ask() = PacRunner.findProxy("k", counts, "https://x.test/", "x.test", 60_000)
            assertEquals("PROXY n1.test:1", ask())
            assertEquals("PROXY n2.test:1", ask())
            network.store("cellular")
            assertEquals("PROXY n1.test:1", ask())
            network.store("wifi")
            assertEquals("PROXY n1.test:1", ask())
            AppleSystemProxyResolver.onNetworkChanged() // two networks that read alike, told apart by an engine
            assertEquals("PROXY n1.test:1", ask())
            assertEquals(1, PacContext.liveForTest)
        }

    /**
     * Lookups cancelled at any point, scripts that overrun, wait for DNS, throw or are evicted, and network changes, all
     * mixed: whatever the order, every thread given up is released in the end and scripts run on.
     */
    @Test fun negative_mixedLookupsLeaveNothingBehind() =
        runBlocking {
            val random = Random(12)
            val scripts =
                listOf(
                    ok,
                    "function FindProxyForURL(url, host) { return 'PROXY a' + dnsResolve(url.length + '.test') + '.test:1'; }",
                    "var n = 0; function FindProxyForURL(u, h) { try { dnsResolve('c' + n++ + '.test'); } catch (e) {} return 'DIRECT'; }",
                    "function FindProxyForURL(u, h) { var t = Date.now(); while (Date.now() - t < 20) {} return 'DIRECT'; }",
                    "function FindProxyForURL(u, h) { var a = []; for (var i = 0; i < 2000; i++) a.push({ x: 'y' + i }); throw a[7].x; }",
                )
            repeat(60) { round ->
                val lookups =
                    List(6) {
                        val script = scripts[random.nextInt(scripts.size)]
                        val limit = if (random.nextInt(6) == 0) 5L else 60_000L
                        val key = "m${random.nextInt(12)}"
                        async(Dispatchers.Default) { PacRunner.findProxy(key, script, "https://x.test/", "x.test", limit) }
                    }
                if (round % 5 == 0) PacRunner.onNetworkChanged()
                if (round % 7 == 0) network.store("n${random.nextInt(3)}")
                for (l in lookups) if (random.nextInt(3) == 0) l.cancel()
                withTimeout(60.seconds) { lookups.joinAll() }
            }
            withTimeout(60.seconds) { PacRunner.awaitNoneAbandoned() }
            PacRunner.onNetworkChanged()
            assertEquals("PROXY ok.test:1", PacRunner.findProxy("ok", ok, "https://x.test/", "x.test", 60_000))
            assertEquals(1, PacContext.liveForTest, "every other context is released, each once")
        }

    /**
     * A script resolves at most [PAC_MAX_DNS_LOOKUPS] distinct names per run (Chromium's kMaxUniqueResolveDnsPerExec,
     * 20): later new names resolve to nothing without reaching the resolver, names already resolved still answer, and
     * the run goes on. Before, every name reached the resolver, a wider channel out and an oracle of the network.
     */
    @Test fun negative_dnsLookupsAreCappedPerRun() =
        runBlocking {
            val script =
                "function FindProxyForURL(url, host) { var ok = 0; " +
                    "for (var i = 0; i < 1000; i++) { if (dnsResolve('n' + i + '.test') !== null) ok++; } " +
                    "if (isResolvable('n0.test')) ok += 1000; " +
                    "if (dnsResolveEx('ex.test') === '') ok += 10000; " +
                    "return 'PROXY c' + ok + '.test:1'; }"
            val before = host.resolveCalls.value
            assertEquals("PROXY c11020.test:1", PacRunner.findProxy("dns", script, "https://x.test/", "x.test", 2_000))
            assertEquals(PAC_MAX_DNS_LOOKUPS, host.resolveCalls.value - before)
            // the count is per run
            assertEquals("PROXY c11020.test:1", PacRunner.findProxy("dns", script, "https://x.test/", "x.test", 2_000))
            assertEquals(2 * PAC_MAX_DNS_LOOKUPS, host.resolveCalls.value - before)
        }

    /** An answer longer than [PAC_MAX_ANSWER_CHARS] is refused before it is copied out of the script's context. */
    @Test fun negative_hugeAnswerIsRefused() =
        runBlocking {
            fun padded(n: Int) = "function FindProxyForURL(url, host) { return 'DIRECT' + ' '.repeat($n - 6); }"
            assertEquals(
                PAC_MAX_ANSWER_CHARS,
                PacRunner.findProxy("fits", padded(PAC_MAX_ANSWER_CHARS), "https://x.test/", "x.test", 2_000)?.length,
            )
            assertNull(PacRunner.findProxy("over", padded(PAC_MAX_ANSWER_CHARS + 1), "https://x.test/", "x.test", 2_000))
            val huge = "function FindProxyForURL(url, host) { return 'PROXY a.test:1;'.repeat(1000000); }"
            assertNull(PacRunner.findProxy("huge", huge, "https://x.test/", "x.test", 2_000))
            assertEquals("PROXY ok.test:1", PacRunner.findProxy("ok", ok, "https://x.test/", "x.test", 2_000))
        }

    /**
     * Answers that are no PAC string fail the run, as in Chromium (no string; a string that is not ASCII), so the next
     * setting counts; a string whose `toString` throws is no string either.
     */
    @Test fun negative_malformedAnswersFail() =
        runBlocking {
            for (value in listOf(
                "42",
                "null",
                "undefined",
                "{ toString: function() { throw 1; } }",
                "['DIRECT']",
                "'PROXY пример.test:1'",
            )) {
                val script = "function FindProxyForURL(url, host) { return $value; }"
                assertNull(PacRunner.findProxy("bad-$value", script, "https://x.test/", "x.test", 2_000), value)
            }
            val warnings = ArrayList<String>()
            val entry =
                CfProxy(
                    CfProxy.Type.AutoConfiguration,
                    null,
                    null,
                    pacScript = "function FindProxyForURL(url, host) { return 'PROXY a b:1; PROXY ev/il.test:80'; }",
                )
            assertEquals(
                ResolvedProxy.http("next.test", 3128),
                pickCfProxyWithPac(
                    listOf(entry, CfProxy(CfProxy.Type.Http, "next.test", 3128)),
                    { evaluatePac(it, "https://x.test/", "x.test") },
                ) {
                    warnings += it
                },
            )
            assertEquals(listOf(PAC_FAILED), warnings)
        }

    /** Entries of an answer that break the grammar are skipped, the valid ones kept in order (Chromium's ProxyList). */
    @Test fun negative_malformedEntriesAreSkipped() {
        val list =
            parsePacResult(
                "PROXY a b:1; PROXY ev/il.test:80; PROXY us@er.test:1; PROXY :80; PROXY a.test:; DIRECT x; BOGUS b.test:1; " +
                    "PROXY ${"a".repeat(254)}:1; SOCKS [::1:1; PROXY good.test:8080; ; PROXY 2001:db8::1; DIRECT",
            )
        assertEquals(listOf("good.test", "2001:db8::1", null), list.map { it.host })
        assertEquals(listOf(CfProxy.Type.Http, CfProxy.Type.Http, CfProxy.Type.None), list.map { it.type })
    }

    /** Deep recursion ends in JavaScriptCore's stack check: the run fails, nothing is abandoned, and PAC runs on. */
    @Test fun negative_deepRecursionFailsAndPacRecovers() =
        runBlocking {
            val script = "function f(n) { return f(n + 1) + 1; } function FindProxyForURL(url, host) { return 'PROXY a' + f(0) + ':1'; }"
            assertNull(PacRunner.findProxy("deep", script, "https://x.test/", "x.test", 2_000))
            assertEquals(0, PacRunner.abandonedThreads)
            assertEquals("PROXY ok.test:1", PacRunner.findProxy("ok", ok, "https://x.test/", "x.test", 2_000))
        }

    /**
     * A string that doubles without end hits JavaScriptCore's string length limit (an out-of-memory error, before the
     * memory is taken: concatenations are ropes): the run fails and PAC runs on. A bomb that really allocates (a
     * growing array) is not bounded by JavaScriptCore's public API: only the run's time limit and the abandoned thread
     * bound it (threat model 3.20.3); it is not run here, as it would take the test host's memory.
     */
    @Test fun negative_stringBombFailsAndPacRecovers() =
        runBlocking {
            val script = "function FindProxyForURL(url, host) { var s = 'x'; while (true) s = s + s; }"
            assertNull(PacRunner.findProxy("bomb", script, "https://x.test/", "x.test", 2_000))
            assertEquals(0, PacRunner.abandonedThreads)
            assertEquals("PROXY ok.test:1", PacRunner.findProxy("ok", ok, "https://x.test/", "x.test", 2_000))
        }

    /**
     * A script that loops in JavaScript (no native call blocking it) overruns: no answer, its thread is abandoned, and once
     * the loop ends (here when the host lets it) the thread and its contexts go and PAC runs again.
     */
    @Test fun negative_busyLoopIsAbandonedAndPacRecovers() =
        runBlocking {
            val spin = "function FindProxyForURL(url, host) { while (myIpAddressEx() === '') {} return 'DIRECT'; }"
            assertNull(PacRunner.findProxy("spin", spin, "https://x.test/", "x.test", 200))
            assertEquals(1, PacRunner.abandonedThreads)
            assertEquals("PROXY ok.test:1", PacRunner.findProxy("ok", ok, "https://x.test/", "x.test", 2_000))
            host.release.complete(Unit)
            withTimeout(10.seconds) { PacRunner.awaitNoneAbandoned() }
        }

    /** A script given inline in the settings is held to the same size cap as a downloaded one. */
    @Test fun negative_oversizedInlineScriptIsRefused() =
        runBlocking {
            val body = "function FindProxyForURL(url, host) { return 'PROXY big.test:1'; }\n"

            fun script(bytes: Int) = "//" + "x".repeat(bytes - 3 - body.length) + "\n" + body
            val big = CfProxy(CfProxy.Type.AutoConfiguration, null, null, pacScript = script(PAC_MAX_SCRIPT_BYTES + 1))
            assertEquals(PacOutcome.Failed, evaluatePac(big, "https://x.test/", "x.test"))
            val fits = CfProxy(CfProxy.Type.AutoConfiguration, null, null, pacScript = script(PAC_MAX_SCRIPT_BYTES))
            assertEquals(PAC_MAX_SCRIPT_BYTES, fits.pacScript!!.encodeToByteArray().size)
            assertEquals(CfProxy.Type.Http, assertIs<PacOutcome.Answer>(evaluatePac(fits, "https://x.test/", "x.test")).proxies[0].type)
        }

    /** What a script throws is reported in a bounded message: a huge thrown string is not copied out whole. */
    @Test fun negative_hugeThrownValueIsNotCopied() {
        val ctx = PacContext("function FindProxyForURL(url, host) { throw 'e'.repeat(10000000); }")
        try {
            val e = assertFailsWith<PacScriptException> { ctx.findProxy("https://x.test/", "x.test") }
            assertTrue((e.message?.length ?: 0) < 1_000, "${e.message?.length} characters")
        } finally {
            ctx.close()
        }
    }

    @Test fun answersAreParsed() {
        val list =
            parsePacResult(
                "PROXY a.test:8080; SOCKS b.test:1081;SOCKS5 [2001:db8::1]:1082; HTTPS c.test:443; SOCKS4 d:1; DIRECT; HTTP e.test",
            )
        assertEquals(
            listOf(
                CfProxy.Type.Http,
                CfProxy.Type.Socks,
                CfProxy.Type.Socks,
                CfProxy.Type.TlsHttp,
                CfProxy.Type.Unsupported,
                CfProxy.Type.None,
                CfProxy.Type.Http,
            ),
            list.map { it.type },
        )
        assertEquals(listOf("a.test", "b.test", "2001:db8::1", "c.test", "d", null, "e.test"), list.map { it.host })
        assertEquals(listOf(8080, 1081, 1082, 443, 1, null, 80), list.map { it.port })
        assertEquals(emptyList(), parsePacResult("PROXY a.test:99999"))
    }

    @Test fun wpadCandidatesAreTheSearchDomainsExactly() {
        assertEquals(
            listOf(
                "http://cfg.test/proxy.pac",
                "http://wpad.a.corp.example.com/wpad.dat",
                "http://wpad.example.com/wpad.dat",
                "http://wpad/wpad.dat",
            ),
            wpadCandidates("http://cfg.test/proxy.pac\u0000", listOf("a.corp.example.com.", "example.com", "mac.local", "com")),
        )
    }

    /** No parent of a search domain is tried: `x.corp.example.co.uk` never leads to `wpad.co.uk` or `wpad.example.co.uk`. */
    @Test fun negative_wpadNeverTriesAPublicSuffix() {
        val candidates = wpadCandidates(null, listOf("x.corp.example.co.uk"))
        assertEquals(listOf("http://wpad.x.corp.example.co.uk/wpad.dat", "http://wpad/wpad.dat"), candidates)
        for (parent in listOf("corp.example.co.uk", "example.co.uk", "co.uk", "uk")) {
            assertTrue(candidates.none { it.contains("//wpad.$parent/") }, parent)
        }
    }

    /** A discovered PAC URL (DHCP option 252) is `http` or `https` only: never a local file or another scheme. */
    @Test fun negative_discoveredUrlIsHttpOnly() =
        runBlocking {
            assertEquals(listOf("http://wpad/wpad.dat"), wpadCandidates("file:///etc/evil.pac", emptyList()))
            assertEquals(listOf("http://wpad/wpad.dat"), wpadCandidates("ftp://x.test/p.pac", emptyList()))
            assertEquals(listOf("https://cfg.test/p.pac", "http://wpad/wpad.dat"), wpadCandidates("https://cfg.test/p.pac", emptyList()))
            assertNull(PacScripts.script("file:///etc/hosts", 1_000, discovered = true))
            assertEquals(0, PacScripts.downloads)
        }

    /** A script is kept for 30 minutes, one WPAD found for 5, a failure for 1: to the millisecond, then downloaded again. */
    @Test fun scriptsAreKeptUntilTheyExpire() =
        runBlocking {
            var now = 0L
            PacScripts.nowForTest = { now }
            val script = "function FindProxyForURL() { return 'DIRECT'; }"

            suspend fun keptFor(
                millis: Long,
                url: String,
                expected: String?,
                discovered: Boolean = false,
            ) {
                val before = PacScripts.downloads
                assertEquals(expected, PacScripts.script(url, 5_000, discovered))
                assertEquals(before + 1, PacScripts.downloads)
                now += millis - 1
                assertEquals(expected, PacScripts.script(url, 5_000, discovered))
                assertEquals(before + 1, PacScripts.downloads, "$url is downloaded again before its $millis ms are over")
                now += 1
                assertEquals(expected, PacScripts.script(url, 5_000, discovered))
                assertEquals(before + 2, PacScripts.downloads, "$url is kept past its $millis ms")
            }
            servePac(ArrayList(), "200 OK", script.encodeToByteArray(), connections = 2) { port ->
                keptFor(30 * 60_000L, "http://127.0.0.1:$port/p.pac", script)
            }
            PacScripts.downloadForTest = { url -> script.takeIf { "wpad" in url } }
            keptFor(5 * 60_000L, "http://wpad.test/wpad.dat", script, discovered = true)
            keptFor(60_000L, "http://missing.test/p.pac", null)
        }

    /**
     * A server that keeps its connections open and answers each request with [script] of the connection's number (from 1;
     * null: never), or with a redirect to [location] of it, at the URL given to [block] with the count of the connections
     * the client closed. [options] gets each request's Connection field, empty when it has none.
     */
    private fun keepAliveServer(
        script: (Int) -> String?,
        options: MutableStateFlow<List<String>> = MutableStateFlow(emptyList()),
        location: (Int) -> String? = { null },
        block: suspend (String, StateFlow<Int>) -> Unit,
    ) = runBlocking {
        val selector = SelectorManager(Dispatchers.IO)
        val listener = bindTcp(selector, "127.0.0.1", 0)
        val ended = MutableStateFlow(0)
        val server =
            launch(Dispatchers.IO) {
                var connections = 0
                while (true) {
                    val s = listener.accept()
                    val n = ++connections
                    launch {
                        s.use {
                            val input = s.openReadChannel()
                            val output = s.openWriteChannel(autoFlush = true)
                            runCatching {
                                while (input.readLine(LineEnding.Lenient) != null) {
                                    var connection = ""
                                    while (true) {
                                        val line = input.readLine(LineEnding.Lenient)
                                        if (line.isNullOrEmpty()) break
                                        if (line.startsWith("Connection:", ignoreCase = true)) connection += line.substringAfter(':').trim()
                                    }
                                    options.update { it + connection }
                                    val to = location(n)
                                    if (to != null) {
                                        output.writeStringUtf8("HTTP/1.1 302 Found\r\nLocation: $to\r\nContent-Length: 0\r\n\r\n")
                                        continue
                                    }
                                    val body = script(n) ?: continue
                                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n\r\n$body")
                                }
                            }
                        }
                        ended.update { it + 1 }
                    }.invokeOnCompletion { s.close() } // also one cancelled before it began
                }
            }
        try {
            withTimeout(60.seconds) { block("http://127.0.0.1:${(listener.localAddress as InetSocketAddress).port}/wpad.dat", ended) }
        } finally {
            server.cancelAndJoin()
            listener.close()
            selector.close()
        }
    }

    /** Serves [body] with [status] to [connections] connections, one request each, recording the request lines. */
    private suspend fun servePac(
        requests: MutableList<String>,
        status: String,
        body: ByteArray,
        connections: Int = 1,
        block: suspend (Int) -> Unit,
    ) {
        val selector = SelectorManager(Dispatchers.IO)
        val listener = bindTcp(selector, "127.0.0.1", 0)
        try {
            coroutineScope {
                val server =
                    launch {
                        repeat(connections) {
                            listener.accept().use { s ->
                                val input = s.openReadChannel()
                                val first = input.readLine(LineEnding.Lenient) ?: return@use
                                requests += first
                                while (input.readLine(LineEnding.Lenient)?.isNotEmpty() == true) continue
                                val output = s.openWriteChannel(autoFlush = true)
                                output.writeStringUtf8("HTTP/1.1 $status\r\nContent-Length: ${body.size}\r\nConnection: close\r\n\r\n")
                                runCatching { output.writeFully(body) }
                                output.flushAndClose()
                            }
                        }
                    }
                block((listener.localAddress as InetSocketAddress).port)
                server.cancel()
            }
        } finally {
            listener.close()
            selector.close()
        }
    }
}
