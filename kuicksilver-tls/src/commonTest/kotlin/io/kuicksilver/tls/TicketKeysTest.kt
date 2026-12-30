// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import io.ktor.utils.io.writeFully
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * Session ticket keys live in `ksl` only (threat model 1, 3.7; security review 2026-10-14, finding 1): explicit keys are copied
 * there when the [SessionTicketConfig] is built and the caller's arrays are zeroed; generated keys never reach Kotlin.
 */
class TicketKeysTest {
    private val caches = TestCaches()

    /** The tickets of this test alone: another test's connection may still store one in [SessionCache.Default]. */
    private val cache = caches.new()

    @AfterTest fun closeCaches() = caches.close()

    @BeforeTest fun load() {
        KslLoader.ensureLoaded()
        runBlocking { SessionCache.Default.clear() }
    }

    private fun key(seed: Int): ByteArray = ByteArray(80) { (it * 31 + seed).toByte() }

    @Test fun explicitKeysAreZeroedOnConstruction() {
        val a = key(1)
        val b = key(2)
        SessionTicketConfig(keys = listOf(a, b))
        assertTrue(a.all { it == 0.toByte() } && b.all { it == 0.toByte() }, "the caller's key arrays are zeroed")
    }

    @Test fun negative_malformedKeysAreZeroedToo() {
        val good = key(3)
        val short = ByteArray(79) { 1 }
        assertFailsWith<TlsException.Config> { SessionTicketConfig(keys = listOf(good, short)) }
        assertTrue(good.all { it == 0.toByte() } && short.all { it == 0.toByte() }, "refused keys are zeroed as well")
        val bad = key(4)
        assertFailsWith<TlsException.Config> { SessionTicketConfig(keys = listOf(bad), rotateEvery = 8.seconds * 86400) }
        assertTrue(bad.all { it == 0.toByte() }, "keys of an otherwise invalid configuration are zeroed")
        assertFailsWith<TlsException.Config> { SessionTicketConfig(keys = emptyList()) }
    }

    /** An array is wiped by its first configuration: a second one from it would seal tickets under a key of zeros. */
    @Test fun negative_anArrayUsedTwiceIsRefused() {
        val key = key(21)
        TcpFixtures.server { sessionTickets = SessionTicketConfig(keys = listOf(key)) }
        val tcp =
            assertFailsWith<TlsException.Config> { TcpFixtures.server { sessionTickets = SessionTicketConfig(keys = listOf(key)) } }
        assertContains(tcp.message!!, "already given to a SessionTicketConfig")
        assertFailsWith<TlsException.Config>("a QUIC server") {
            Fixtures.server { sessionTickets = SessionTicketConfig(keys = listOf(key)) }
        }
        // a rotation: the new key first, the used array of the old one after it
        val rotated = assertFailsWith<TlsException.Config> { SessionTicketConfig(keys = listOf(key(22), key)) }
        assertContains(rotated.message!!, "ticket key 2 of 2")
    }

    /** An array filled in part (a short read of the secret store): each 16-byte block of the name and the two keys counts. */
    @Test fun negative_aPartlyFilledKeyIsRefused() {
        for (block in 0 until 5) {
            val partly = key(30 + block).also { it.fill(0, block * 16, block * 16 + 16) }
            assertFailsWith<TlsException.Config>("block $block of zeros") { SessionTicketConfig(keys = listOf(partly)) }
            assertTrue(partly.all { it == 0.toByte() }, "a refused key is wiped as well")
        }
        // zeros across a block border are no zero block: a random key holds single zero bytes
        val fine = key(36).also { it.fill(0, 17, 47) }
        SessionTicketConfig(keys = listOf(fine))
    }

    /** A ticket names its key: of two keys with one name only the first would ever be tried. */
    @Test fun negative_twoKeysWithOneNameAreRefused() {
        val old = key(26)
        val sameName = key(27).also { old.copyInto(it, 0, 0, 16) }
        val e = assertFailsWith<TlsException.Config> { SessionTicketConfig(keys = listOf(key(28), sameName, old)) }
        assertContains(e.message!!, "ticket keys 2 and 3 have the same name")
        assertTrue(old.all { it == 0.toByte() } && sameName.all { it == 0.toByte() }, "refused keys are wiped as well")
        assertFailsWith<TlsException.Config>("one key twice") { SessionTicketConfig(keys = listOf(key(29), key(29))) }
        // one name in two sets is fine: they are two fleets', or one key under two configurations
        SessionTicketConfig(keys = listOf(key(26).also { it[79] = 1 }))
        SessionTicketConfig(keys = listOf(key(26)))
    }

    /** docs/guide/deployment.md, "Session tickets": the new key last everywhere, then first, then alone; each step resumes both ways. */
    @Test fun aKeyRotationOverSeveralServersResumesAtEachStep() {
        val steps = listOf(listOf(40), listOf(40, 41), listOf(41, 40), listOf(41))
        val servers = steps.map { s -> TcpFixtures.server { sessionTickets = SessionTicketConfig(keys = s.map { key(it) }) } }

        fun resumes(
            issuer: TlsConfig,
            other: TlsConfig,
        ): Boolean {
            runBlocking { cache.clear() }
            val client = TcpFixtures.client()
            once(client, issuer)
            return once(client, other)
        }
        for (i in 0 until 2) {
            assertTrue(resumes(servers[i], servers[i + 1]), "not yet updated -> updated, step ${i + 1}")
            assertTrue(resumes(servers[i + 1], servers[i]), "updated -> not yet updated, step ${i + 1}")
        }
        assertTrue(resumes(servers[2], servers[3]), "the old key was not the issuing one any more")
        assertFalse(resumes(servers[2], servers[0]), "in one step the updated servers' tickets open nowhere else")
    }

    /** One configuration object serves any number of servers, and a fresh copy of the bytes is the same registered key. */
    @Test fun aSharedConfigurationAndAFreshCopyServeSeveralServers() {
        val client = TcpFixtures.client()
        val shared = SessionTicketConfig(keys = listOf(key(24)))
        assertFalse(once(client, TcpFixtures.server { sessionTickets = shared }))
        assertTrue(once(client, TcpFixtures.server { sessionTickets = shared }), "the same object in two servers")
        assertTrue(
            once(client, TcpFixtures.server { sessionTickets = SessionTicketConfig(keys = listOf(key(25), key(24))) }),
            "the new key first and a fresh copy of the old one after",
        )
    }

    @Test fun negative_aLoadBalancerKeyArrayUsedTwiceIsRefused() {
        val key = ByteArray(16) { (it + 1).toByte() }
        KslQuicCrypto.newLoadBalancerKey(key).close()
        val e = assertFailsWith<IllegalArgumentException> { KslQuicCrypto.newLoadBalancerKey(key) }
        assertContains(e.message!!, "wiped")
    }

    /** Two processes (here: two configurations) with the same explicit keys resume each other's tickets. */
    @Test fun explicitKeysResumeAcrossConfigurations() {
        val client = TcpFixtures.client()
        val first = TcpFixtures.server { sessionTickets = SessionTicketConfig(keys = listOf(key(5), key(6))) }
        val second = TcpFixtures.server { sessionTickets = SessionTicketConfig(keys = listOf(key(5))) }
        assertFalse(once(client, first), "first connection is a full handshake")
        assertTrue(once(client, second), "a ticket under the same current key resumes on the other configuration")
    }

    @Test fun negative_otherExplicitKeysDoNotResume() {
        val client = TcpFixtures.client()
        assertFalse(once(client, TcpFixtures.server { sessionTickets = SessionTicketConfig(keys = listOf(key(7))) }))
        assertFalse(
            once(client, TcpFixtures.server { sessionTickets = SessionTicketConfig(keys = listOf(key(8))) }),
            "a ticket under other keys is not resumed",
        )
    }

    @Test fun generatedKeysResumeAcrossConnections() {
        val client = TcpFixtures.client()
        assertFalse(once(client, TcpFixtures.server()))
        assertTrue(once(client, TcpFixtures.server()), "each connection has its own context; the process keys are shared")
    }

    /** One connection; true when it resumed. It leaves a fresh ticket behind, so the next call can resume. */
    private fun once(
        client: TlsConfig,
        server: TlsConfig,
    ): Boolean =
        runBlocking {
            val (cd, sd) = connect(client, server, clientCache = cache)
            val c = withTimeout(20.seconds) { cd.await() }
            val s = withTimeout(20.seconds) { sd.await() }
            c.output.writeFully(byteArrayOf(1), 0, 1)
            c.output.flush()
            s.input.readExactly(1)
            s.output.writeFully(byteArrayOf(2), 0, 1)
            s.output.flush()
            c.input.readExactly(1)
            val reused = c.sessionReused && s.sessionReused
            val key = SessionCache.key(client.serverName, "server.test", client.trust, client.identity)
            // the tickets travel before the byte just read, and each is stored before what follows it is handed on
            assertTrue(cache.peek(key), "a ticket is cached")
            c.close()
            s.close()
            reused
        }
}
