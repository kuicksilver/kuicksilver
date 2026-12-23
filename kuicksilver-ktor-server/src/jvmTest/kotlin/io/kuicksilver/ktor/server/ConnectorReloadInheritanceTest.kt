// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.ktor.network.tls
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.ClientAuth
import io.kuicksilver.tls.TlsException
import io.kuicksilver.tls.TlsIdentity
import io.kuicksilver.tls.TrustConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import java.io.File
import java.nio.file.Files
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotSame
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * `tlsConnector { tls { reloadInterval } }` watches every file that connector's TLS was read from: its block's own and, where
 * the engine's `tls { }` has no interval (so nothing else watches them), the ones it inherits.
 */
class ConnectorReloadInheritanceTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val dir: File = Files.createTempDirectory("kuicksilver-inherited-files").toFile().also { it.deleteOnExit() }
    private val chain = File(dir, "chain.pem").apply { writeText(TestCerts.toPem("CERTIFICATE", TestCerts.server)) }
    private val key = File(dir, "key.pem").apply { writeText(TestCerts.toPem("PRIVATE KEY", TestCerts.serverKey)) }
    private val ca = File(dir, "ca.pem").apply { writeText(TestCerts.toPem("CERTIFICATE", TestCerts.testCa)) }
    private val ocsp = File(dir, "ocsp.der").apply { writeBytes(byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x00)) }

    private val renewedLeaf = Certificate(TestCerts.serverViaIntermediate)
    private val renewedOcsp = byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x01)

    /** Another certificate, client CA and OCSP response in the same files, as a renewal writes them. */
    private fun renew() {
        chain.writeText(
            TestCerts.toPem("CERTIFICATE", TestCerts.serverViaIntermediate) + TestCerts.toPem("CERTIFICATE", TestCerts.intermediate),
        )
        key.writeText(TestCerts.toPem("PRIVATE KEY", TestCerts.serverViaIntermediateKey))
        ca.writeText(TestCerts.toPem("CERTIFICATE", TestCerts.otherCa))
        ocsp.writeBytes(renewedOcsp)
    }

    private fun ServerTlsConfig.identityFiles() = pemFiles(chain.path, key.path)

    private fun ServerTlsConfig.clientCaAndStaple() {
        clientCaFile(ca.path)
        clientAuth = ClientAuth.Optional
        ocspStaplingFile(ocsp.path)
    }

    private fun ServerTlsConfig.watch(interval: Duration = 1.hours) {
        reloadInterval = interval
        settleForTest = Duration.ZERO
    }

    private suspend fun leafOn(port: Int): Certificate {
        val selector = SelectorManager(Dispatchers.IO)
        try {
            val socket = connectTcp(selector, InetSocketAddress("127.0.0.1", port)).tls(ServerFixtures.clientTls())
            try {
                return socket.peerCertificates[0]
            } finally {
                socket.close()
            }
        } finally {
            selector.close()
        }
    }

    private suspend fun await(
        what: String,
        holds: () -> Boolean,
    ) {
        val seen =
            withTimeoutOrNull(20.seconds) {
                while (!holds()) yield()
                true
            }
        assertTrue(seen == true, "not within 20 s: $what")
    }

    /**
     * Starts a server with the [engine]'s block and one connector per block of [connectors] (null: a connector without one),
     * and hands [check] the connectors as they were resolved.
     */
    private fun served(
        engine: ServerTlsConfig.() -> Unit,
        vararg connectors: (ServerTlsConfig.() -> Unit)?,
        log: CapturedLog = CapturedLog(),
        check: suspend (List<KuicksilverTlsConnector>) -> Unit,
    ) = serverTest {
        val server =
            kuicksilverServer(log, configure = {
                tls(engine)
                for (block in connectors) {
                    tlsConnector {
                        host = "127.0.0.1"
                        port = 0
                        if (block != null) tls(block)
                    }
                }
                http3 { enabled = false }
            }) {}
        server.startSuspend(false)
        try {
            check(server.engine.resolvedConnectors().map { it as KuicksilverTlsConnector })
        } finally {
            server.stop(0, 500)
        }
    }

    /** The certificate, the client CA and the OCSP response of [c] all become the renewed ones, for TCP and QUIC alike. */
    private suspend fun assertRenewed(c: KuicksilverTlsConnector) {
        val identity = assertIs<TlsIdentity.Reloadable>(c.tls.identity)
        val trust = assertIs<TrustConfig.ReloadableCa>(c.tls.trust)
        val staple = checkNotNull(c.tls.ocspStapling)
        await("the renewed certificate") { identity.chain[0] == renewedLeaf }
        await("the renewed client CA") { trust.current.roots == listOf(Certificate(TestCerts.otherCa)) }
        await("the renewed OCSP response") { staple.current.contentEquals(renewedOcsp) }
        assertEquals(renewedLeaf, leafOn(c.port), "a new handshake")
        for (alpn in listOf(listOf("http/1.1"), listOf("h3"))) {
            val config = c.tlsConfig(alpn)
            assertSame<Any?>(identity, config.identity, "$alpn")
            assertSame<Any?>(trust, config.trust, "$alpn")
            assertSame(staple, config.ocspStapling, "$alpn")
        }
    }

    @Test fun aConnectorsIntervalWatchesTheEnginesFilesThatNothingElseWatches() =
        served(
            {
                identityFiles()
                clientCaAndStaple()
            },
            { watch(1.seconds) },
            null,
        ) { (watching, plain) ->
            renew()
            assertRenewed(watching)
            // the engine's block reads its files once: its other ports go on with what it read, on a key of their own
            assertIs<TlsIdentity.InMemory>(plain.tls.identity)
            assertEquals(Certificate(TestCerts.server), leafOn(plain.port))
            assertEquals(listOf(Certificate(TestCerts.testCa)), assertIs<TrustConfig.AnchoredCa>(plain.tls.trust).roots)
            assertContentEquals(byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x00), plain.tls.ocspStapling!!.current)
        }

    @Test fun aConnectorsIntervalWatchesTheEnginesClientCaAndStapleNextToItsOwnFiles() {
        // the engine's block has no identity: only the connector has a certificate the response could be for
        val log = CapturedLog()
        served(
            { clientCaAndStaple() },
            {
                identityFiles()
                watch(1.seconds)
            },
            log = log,
        ) { (c) ->
            renew()
            assertRenewed(c)
            assertTrue(log.lines.any { "the OCSP response in ${ocsp.path} is not stapled" in it.message }, "${log.lines}")
        }
    }

    /** Every connector that asks has a watcher of its own over the files, so one port's reload closes nothing of another's. */
    @Test fun twoConnectorsWatchTheSameInheritedFiles() =
        served(
            {
                identityFiles()
                clientCaAndStaple()
            },
            { watch(1.seconds) },
            { watch(1.seconds) },
        ) { (a, b) ->
            renew()
            assertNotSame(a.tls.identity, b.tls.identity)
            assertRenewed(b)
            assertRenewed(a)
        }

    /** Without an interval anywhere the response's state is still logged, against the certificate that is to staple it. */
    @Test fun theStateOfAnInheritedStapleIsLoggedWithoutAnInterval() {
        val log = CapturedLog()
        served({ clientCaAndStaple() }, { identityFiles() }, log = log) { (c) ->
            assertEquals(1, log.lines.count { "the OCSP response in ${ocsp.path} is not stapled" in it.message }, "${log.lines}")
            assertNull(c.tls.reloadInterval)
            assertIs<TlsIdentity.InMemory>(c.tls.identity)
        }
    }

    /** What each combination of blocks resolves to: who watches which file. */
    @Test fun whoWatchesWhichFile() {
        fun engine(block: ServerTlsConfig.() -> Unit) = ServerTlsConfig().apply(block).resolve("tls")

        fun connector(
            base: ResolvedServerTls,
            block: ServerTlsConfig.() -> Unit,
        ) = KuicksilverTlsConnector
            .Builder()
            .apply { tls(block) }
            .build()
            .resolved(base)
            .tls

        val files = chain.path to key.path
        val unwatched =
            engine {
                identityFiles()
                clientCaAndStaple()
            }
        // no interval of the connector's: nothing is watched, the engine's objects are shared
        connector(unwatched) { clientAuth = ClientAuth.Required }.let {
            assertSame(unwatched.identity, it.identity)
            assertSame(unwatched.trust, it.trust)
            assertSame(unwatched.ocspStapling, it.ocspStapling)
            assertEquals(listOf(null, null, null), listOf(it.identityFiles, it.clientCaFile, it.ocspFile))
            assertNull(it.closeOnStop, "the engine's to close")
        }
        connector(unwatched) { watch() }.let {
            assertEquals(files, it.identityFiles)
            assertEquals(ca.path, it.clientCaFile)
            assertEquals(ocsp.path, it.ocspFile)
            assertNotSame(unwatched.ocspStapling, it.ocspStapling)
            assertSame(it.reloadableIdentity, it.closeOnStop, "a key of its own, closed with the engine")
            it.closeOnStop!!.close()
            TlsIdentity.reloadable(unwatched.identity as TlsIdentity.InMemory) // throws for a closed one: the engine's is not
        }
        // what the block replaces or clears is not watched
        connector(unwatched) {
            clientTrust = null
            clientAuth = ClientAuth.None
            ocspStapling = null
            watch()
        }.let {
            assertEquals(files, it.identityFiles)
            assertEquals(listOf<String?>(null, null), listOf(it.clientCaFile, it.ocspFile))
            assertNull(it.trust)
            assertNull(it.ocspStapling)
            it.closeOnStop!!.close()
        }
        val watched =
            engine {
                identityFiles()
                clientCaAndStaple()
                watch()
            }
        // the engine's watcher has the files: shared, whatever interval the connector names
        for (interval in listOf(1.hours, 1.minutes)) {
            connector(watched) { watch(interval) }.let {
                assertSame(watched.identity, it.identity)
                assertSame(watched.trust, it.trust)
                assertSame(watched.ocspStapling, it.ocspStapling)
                assertEquals(listOf(null, null, null), listOf(it.identityFiles, it.clientCaFile, it.ocspFile))
                assertNull(it.closeOnStop)
            }
        }
        watched.closeOnStop!!.close()
        unwatched.closeOnStop!!.close()
    }

    /** The checks of a watched file at the start hold for the inherited ones: a chain file with the key in it is refused. */
    @Test fun negative_anInheritedChainFileWithTheKeyIsRefusedOnceWatched() =
        serverTest {
            chain.appendText(TestCerts.toPem("PRIVATE KEY", TestCerts.serverKey))
            val server =
                kuicksilverServer(null, configure = {
                    tls { identityFiles() } // accepted while nothing watches the file
                    tlsConnector {
                        host = "127.0.0.1"
                        port = 0
                        tls { watch() }
                    }
                }) {}
            val e = assertFailsWith<kotlinx.io.IOException> { server.startSuspend(false) }
            assertTrue("contains a private key" in e.message!!, e.message)
            runCatching { server.stopSuspend(0, 0) }
        }

    /** Whether [identity] is closed: the certificate itself is valid, so that is all `reloadable` can refuse it for. */
    private fun isClosed(identity: TlsIdentity?): Boolean =
        try {
            TlsIdentity.reloadable(identity as TlsIdentity.InMemory)
            false
        } catch (e: TlsException.Config) {
            assertTrue("closed" in e.message!!, e.message)
            true
        }

    /**
     * A block refused at the start closes the identity it read itself, whichever step refuses it: nothing will serve it. The
     * engine's, which its other ports serve, stays open.
     */
    @Test fun negative_aRefusedBlockClosesTheIdentityItRead() {
        val combined = File(dir, "combined.pem").apply { writeText(chain.readText() + key.readText()) }
        val base = ServerTlsConfig().apply { identityFiles() }.resolve("tls")
        val refused =
            listOf<ServerTlsConfig.() -> Unit>(
                {
                    identityFiles()
                    clientAuth = ClientAuth.Required // without a trust
                },
                {
                    pemFiles(combined.path, key.path)
                    watch() // a watched chain file holds no key
                },
            )
        for (block in refused) {
            for (connector in listOf(false, true)) {
                val config = ServerTlsConfig()
                if (connector) config.inherit(base)
                config.block()
                val read = config.ownedIdentity
                assertEquals(false, isClosed(read), "open until the block is resolved")
                assertFails { config.resolve("tls") }
                assertTrue(isClosed(read), "the identity the refused block read is closed")
                assertEquals(false, isClosed(base.identity), "the engine's is not")
            }
        }
        base.closeOnStop!!.close()
    }

    /** An interval with nothing left to watch is refused, not accepted without a word. */
    @Test fun negative_anIntervalOverAClearedIdentityIsRefused() {
        val base = ServerTlsConfig().apply { identityFiles() }.resolve("tls")
        val e =
            assertFailsWith<IllegalArgumentException> {
                KuicksilverTlsConnector
                    .Builder()
                    .apply {
                        tls {
                            identity = null
                            sniSelector = { null }
                            reloadInterval = 1.hours
                        }
                    }.build()
                    .resolved(base)
            }
        assertTrue(e.message!!.startsWith("tlsConnector { tls { reloadInterval } watches the files of"), e.message)
        base.closeOnStop!!.close()
    }
}
