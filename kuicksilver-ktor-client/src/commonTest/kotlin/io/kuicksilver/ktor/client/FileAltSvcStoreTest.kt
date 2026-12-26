// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.http.Url
import kotlinx.io.buffered
import kotlinx.io.files.Path
import kotlinx.io.files.SystemFileSystem
import kotlinx.io.files.SystemTemporaryDirectory
import kotlinx.io.readString
import kotlinx.io.writeString
import kotlin.random.Random
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The persistent [AltSvcStore] (alternatives survive a restart so the first request after a cold start can use HTTP/3). */
class FileAltSvcStoreTest {
    private var now = 1_000_000L
    private val created = ArrayList<Path>()

    private fun tmp(): Path = Path(SystemTemporaryDirectory, "altsvc-${Random.nextLong()}.tsv").also { created += it }

    @AfterTest fun cleanup() {
        for (p in created) {
            SystemFileSystem.delete(p, mustExist = false)
            SystemFileSystem.delete(
                Path(p.parent ?: Path("."), p.name + ".tmp"),
                mustExist = false,
            )
        }
    }

    private fun entry(
        port: Int,
        host: String? = null,
        persist: Boolean = false,
        ttl: Long = 60_000,
    ) = AltSvcEntry(
        "h3",
        host,
        port,
        now + ttl,
        persist,
    )

    /**
     * The constructor does not touch the disk: the file is read at the store's first use, which in an engine is the first
     * request's, on the engine's dispatcher. An application builds its client where it starts (on Android often on the
     * main thread, `Application.onCreate` or dependency injection), and a store that read its file there cost a
     * StrictMode disk read and start-up time. Before, the file was read at construction.
     */
    @Test fun negative_theFileIsReadAtFirstUseNotAtConstruction() {
        val p = tmp()
        FileAltSvcStore(p) { now }.apply {
            networkId = "wifi"
            put("https://a:443", listOf(entry(8443, persist = true)))
        }
        // every way in reads the file first: the load asks the clock (to drop expired records), nothing before it does
        val uses: List<(FileAltSvcStore) -> Unit> =
            listOf(
                { assertEquals(listOf(8443), it.get("https://a:443").map { e -> e.port }) },
                { assertEquals("wifi", it.networkId) },
                {
                    it.networkId = "wifi" // the id the file has: no change, nothing written over the records
                    assertEquals(listOf(8443), FileAltSvcStore(p) { now }.get("https://a:443").map { e -> e.port })
                },
                {
                    it.put("https://b:443", listOf(entry(9443)))
                    assertEquals(
                        listOf(8443),
                        FileAltSvcStore(p) { now }.get("https://a:443").map { e ->
                            e.port
                        },
                        "a put keeps the file's",
                    )
                    it.remove("https://b:443")
                },
                {
                    it.remove("https://none:443")
                    assertEquals(listOf(8443), it.get("https://a:443").map { e -> e.port })
                },
                {
                    it.clearNonPersistent()
                    assertEquals(listOf(8443), it.get("https://a:443").map { e -> e.port })
                },
            )
        for ((i, use) in uses.withIndex()) {
            var asked = 0
            val s =
                FileAltSvcStore(p) {
                    asked++
                    now
                }
            assertEquals(0, asked, "use $i: the constructor read the file")
            use(s)
            assertTrue(asked > 0, "use $i: the file was never read")
        }
        // an engine built with the store reads nothing either: its first request does
        var asked = 0
        val store =
            FileAltSvcStore(p) {
                asked++
                now
            }
        testClient(Http3Discovery.Auto, engine = { http3 { altSvcStore = store } }).close()
        assertEquals(0, asked, "building (and closing) a client read the store's file")
        // clear() needs nothing of the file but still leaves it empty
        FileAltSvcStore(p) { now }.clear()
        assertTrue(FileAltSvcStore(p) { now }.get("https://a:443").isEmpty())
    }

    @Test fun missingFileIsEmptyAndCreatedOnFirstPut() {
        val p = tmp()
        val s = FileAltSvcStore(p) { now }
        assertTrue(s.get("https://a:443").isEmpty())
        assertTrue(!SystemFileSystem.exists(p))
        s.put("https://a:443", listOf(entry(8443)))
        assertTrue(SystemFileSystem.exists(p))
    }

    /**
     * A file an older version wrote keys origins as their URLs spelled them: read, they take the engine's canonical key (a
     * lowercase host, RFC 5952 IPv6), two spellings of one origin merge, and the next write stores the canonical form.
     */
    @Test fun originsOfAnOlderFileAreReadInTheCanonicalForm() {
        val p = tmp()
        val exp = now + 60_000
        val old =
            listOf(
                "https://Example.COM:443\th3\t\t443\t$exp\t0",
                "https://example.com:443\th3\talt.example\t444\t$exp\t0",
                "https://[2001:DB8:0:0:0:0:0:1]:443\th3\t\t445\t$exp\t1",
                // the same alternative under two spellings of the origin: kept once, with the later expiry
                "https://EXAMPLE.com:443\th3\talt.example\t444\t${exp + 1000}\t0",
            )
        SystemFileSystem.sink(p).buffered().use { it.writeString(old.joinToString("\n", postfix = "\n")) }
        val s = FileAltSvcStore(p) { now }
        assertEquals(listOf(443, 444), s.get("https://example.com:443").map { it.port }.sorted())
        assertEquals(exp + 1000, s.get("https://example.com:443").single { it.port == 444 }.expiresAtEpochMillis)
        assertTrue(s.get("https://Example.COM:443").isEmpty(), "no key in the old spelling")
        assertEquals(listOf(445), s.get("https://[2001:db8::1]:443").map { it.port })
        s.put("https://example.org:443", listOf(AltSvcEntry("h3", null, 443, exp, false))) // a change rewrites the file
        val written = SystemFileSystem.source(p).buffered().use { it.readString() }
        assertFalse("Example.COM" in written || "DB8" in written, written)
        assertTrue("https://[2001:db8::1]:443\t" in written, written)
    }

    @Test fun entriesSurviveANewInstance() {
        val p = tmp()
        FileAltSvcStore(p) { now }.put("https://a:443", listOf(entry(8443, host = "alt.example", persist = true), entry(9443)))
        val again = FileAltSvcStore(p) { now }.get("https://a:443")
        assertEquals(listOf("alt.example" to 8443, null to 9443), again.map { it.host to it.port })
        assertTrue(again[0].persist && !again[1].persist)
        assertEquals(now + 60_000, again[0].expiresAtEpochMillis)
    }

    @Test fun removeAndClearNonPersistentArePersisted() {
        val p = tmp()
        val s = FileAltSvcStore(p) { now }
        s.put("https://a:443", listOf(entry(1), entry(2, persist = true)))
        s.put("https://b:443", listOf(entry(3)))
        s.clearNonPersistent()
        s.remove("https://c:443")
        val again = FileAltSvcStore(p) { now }
        assertEquals(listOf(2), again.get("https://a:443").map { it.port })
        assertTrue(again.get("https://b:443").isEmpty())
        again.remove("https://a:443")
        assertTrue(FileAltSvcStore(p) { now }.get("https://a:443").isEmpty())
    }

    /** The same alternatives again (the usual case: every response repeats the origin's `Alt-Svc`) do not rewrite the file. */
    @Test fun identicalPutDoesNotRewrite() {
        val p = tmp()
        val s = FileAltSvcStore(p) { now }
        val entries = listOf(entry(8443), entry(9443, host = "alt.example", persist = true))
        s.put("https://a:443", entries)
        SystemFileSystem.delete(p)
        s.put("https://a:443", entries)
        assertTrue(!SystemFileSystem.exists(p), "an identical put is not written")
        s.put("https://a:443", listOf(entry(8443)))
        assertTrue(SystemFileSystem.exists(p), "a different list is written")
    }

    /** A repeated header only moves the expiry; the file is rewritten once the shift reaches half the new lifetime. */
    @Test fun refreshedExpiryRewrittenOnlyPastHalfLifetime() {
        val p = tmp()
        val s = FileAltSvcStore(p) { now }
        s.put("https://a:443", listOf(entry(8443)))
        SystemFileSystem.delete(p)
        now += 10_000
        s.put("https://a:443", listOf(entry(8443)))
        assertTrue(!SystemFileSystem.exists(p), "a 10 s shift of a 60 s lifetime is not written")
        now += 30_000
        s.put("https://a:443", listOf(entry(8443)))
        assertTrue(SystemFileSystem.exists(p), "a 40 s shift is written")
        assertEquals(now + 60_000, FileAltSvcStore(p) { now }.get("https://a:443").single().expiresAtEpochMillis)
    }

    /** A new header replaces the cached alternatives (RFC 7838 section 3): a shorter `ma` shortens the expiry, in memory and on disk. */
    @Test fun shorterMaxAgeReplacesCachedExpiry() {
        val p = tmp()
        val s = FileAltSvcStore(p) { now }
        s.put("https://a:443", listOf(entry(8443, ttl = 86_400_000)))
        s.put("https://a:443", listOf(entry(8443, ttl = 60_000)))
        assertEquals(now + 60_000, s.get("https://a:443").single().expiresAtEpochMillis)
        assertEquals(now + 60_000, FileAltSvcStore(p) { now }.get("https://a:443").single().expiresAtEpochMillis)
    }

    /** Behind an [AltSvcCache] the store only snapshots under the engine's lock; the write runs later, and an older snapshot never overwrites a newer one. */
    @Test fun writesBehindTheCacheAreDeferredAndOrdered() {
        val p = tmp()
        val s = FileAltSvcStore(p) { now }
        val cache = AltSvcCache(s) { now }
        cache.onResponse(Url("https://a/"), 200, listOf("h3=\":443\""), verifiedTls = true)
        assertTrue(!SystemFileSystem.exists(p), "nothing is written under the lock")
        val first = assertNotNull(cache.takePendingWrite())
        cache.onResponse(Url("https://b/"), 200, listOf("h3=\":443\""), verifiedTls = true)
        val second = assertNotNull(cache.takePendingWrite())
        assertNull(cache.takePendingWrite())
        second()
        first()
        assertEquals(1, FileAltSvcStore(p) { now }.get("https://b:443").size, "the older snapshot did not overwrite the newer one")
    }

    /** The file never grows past `AltSvcCache.MAX_ORIGINS` origins: the least recently used ones go (threat-model 3.18). */
    @Test fun negative_altSvcStoreBoundedOrigins() {
        val p = tmp()
        val s = FileAltSvcStore(p) { now }
        for (i in 0 until 1500) s.put("https://o$i:443", listOf(entry(8443)))
        assertTrue(s.get("https://o0:443").isEmpty(), "the oldest origin was evicted")
        assertEquals(1, s.get("https://o1499:443").size)
        val again = FileAltSvcStore(p) { now }
        val kept = (0 until 1500).count { again.get("https://o$it:443").isNotEmpty() }
        assertTrue(kept <= AltSvcCache.MAX_ORIGINS, "$kept origins reloaded")
        assertEquals(AltSvcCache.MAX_ORIGINS, kept)
    }

    @Test fun expiredAndMalformedLinesAreDroppedOnLoad() {
        val p = tmp()
        SystemFileSystem.sink(p).buffered().use {
            it.writeString(
                "https://a:443\th3\t\t8443\t${now - 1}\t0\nthis is not a record\nhttps://a:443\th3\talt\t9443\t${now + 5000}\t1\nhttps://b:443\th3\t\tnotaport\t1\t0\n",
            )
        }
        val s = FileAltSvcStore(p) { now }
        assertEquals(listOf("alt" to 9443), s.get("https://a:443").map { it.host to it.port })
        assertTrue(s.get("https://b:443").isEmpty())
        assertNull(s.get("https://a:443").firstOrNull { it.port == 8443 }, "the expired entry is gone")
    }

    /**
     * A store file is input like a header (threat-model 3.14, 3.18): written by an older version, edited by hand or by
     * another program, it must not inject what the parser refuses. Every field is checked again on load — the origin's
     * `https://host:port` form, the protocol token, the alternative's host (a connection target, no log-line text), the
     * port's digits and range, the expiry's digits, the persist flag — and a record failing any check is dropped.
     */
    @Test fun negative_altSvcStoreRecordsRevalidatedOnLoad() {
        val p = tmp()
        val exp = now + 60_000
        val bad =
            listOf(
                "http://a:443\th3\t\t443\t$exp\t0",
                "https://a\th3\t\t443\t$exp\t0",
                "https://a:0\th3\t\t443\t$exp\t0",
                "https://a:+443\th3\t\t443\t$exp\t0",
                "https://a b:443\th3\t\t443\t$exp\t0",
                "https://a:443/x\th3\t\t443\t$exp\t0",
                "https://a:443\th 3\t\t443\t$exp\t0",
                "https://a:443\th3\ta b\t443\t$exp\t0",
                "https://a:443\th3\tx\u0007y\t443\t$exp\t0",
                "https://a:443\th3\tx),fallback=Other\t443\t$exp\t0",
                "https://a:443\th3\t[::1]\t443\t$exp\t0",
                "https://a:443\th3\tzz::1\t443\t$exp\t0",
                "https://a:443\th3\t\t+443\t$exp\t0",
                "https://a:443\th3\t\t70000\t$exp\t0",
                "https://a:443\th3\t\t443\t+$exp\t0",
                "https://a:443\th3\t\t443\t$exp\t2",
                "https://a:443\th3\t\t443\t$exp\t",
            )
        val good = listOf("https://a:443\th3\talt.example\t444\t$exp\t1", "https://[2001:db8::1]:443\th3\t2001:db8::2\t445\t$exp\t0")
        SystemFileSystem.sink(p).buffered().use { it.writeString((bad + good).joinToString("\n", postfix = "\n")) }
        val s = FileAltSvcStore(p) { now }
        assertEquals(listOf("alt.example" to 444), s.get("https://a:443").map { it.host to it.port })
        assertEquals(listOf("2001:db8::2" to 445), s.get("https://[2001:db8::1]:443").map { it.host to it.port })
        for (origin in listOf("http://a:443", "https://a", "https://a:0", "https://a:+443", "https://a b:443", "https://a:443/x")) {
            assertTrue(s.get(origin).isEmpty(), origin)
        }
        assertEquals("https://[2001:db8::1]:443", originKeyOf(Url("https://[2001:db8::1]/")), "the form the engine writes")
    }

    /**
     * What the file would not read back as it stands is kept in memory only: an origin or an entry with a line end or a tab
     * in it would else be read as records of its own, of an origin it never was.
     */
    @Test fun negative_whatNoRecordCanHoldIsNotWritten() {
        val p = tmp()
        val s = FileAltSvcStore(p) { now }
        val forged = "https://other.test:443\th3\talt.test\t443\t9999999999999\t1"
        val odd =
            listOf(
                "https://[2001:db8::1%x\n$forged\n]:443",
                "https://a.test:443\th3\t\t443\t9999999999999\t0\n$forged\nhttps://a.test:443",
                "$forged\nhttps://a.test:443",
                "https://a.test\r:443",
                "https://[fe80::1%en0]:443",
                "http://a.test:80",
                "network\t6162",
            )
        for (o in odd) s.put(o, listOf(entry(8443)))
        s.put(
            "https://b.test:443",
            listOf(
                AltSvcEntry("h3\t\t1\t9999999999999\t1\n$forged\n", null, 1, now + 60_000, false),
                AltSvcEntry("h3", "alt.test\t443\t9999999999999\t1\n$forged", 1, now + 60_000, false),
                entry(9443),
            ),
        )
        for (o in odd) assertEquals(listOf(8443), s.get(o).map { it.port }, "in memory: $o")
        assertEquals("https://b.test:443\th3\t\t9443\t${now + 60_000}\t0\n", text(p))
        val again = FileAltSvcStore(p) { now }
        assertEquals(emptyList(), again.get("https://other.test:443"))
        assertEquals(listOf(9443), again.get("https://b.test:443").map { it.port })
    }

    /**
     * An older version wrote an origin's zone as the URL gave it, line ends decoded: from such an origin on nothing of the
     * file is taken, as what follows may be the zone's text and no record. The next change writes the file without it.
     */
    @Test fun negative_nothingIsReadBehindAnOriginWithAZone() {
        val good = "https://a.test:443\th3\t\t8443\t${now + 60_000}\t1\n"
        val forged = "https://other.test:443\th3\talt.test\t443\t9999999999999\t1\n"
        for (zoned in listOf(
            "https://[2001:db8::1%x\n$forged]:443\th3\t\t443\t${now + 60_000}\t0\n",
            // the zone's text completes the record itself, brackets included
            "https://[2001:db8::1%x]:443\th3\t\t443\t${now + 60_000}\t0\n$forged]:443\th3\t\t443\t${now + 60_000}\t0\n",
            "HTTPS://[2001:db8::1%x\r\n$forged",
        )) {
            val p = tmp()
            write(p, good + zoned)
            val s = FileAltSvcStore(p) { now }
            assertEquals(emptyList(), s.get("https://other.test:443"), zoned)
            assertEquals(listOf(8443), s.get("https://a.test:443").map { it.port }, "what stands before it: $zoned")
            s.remove("https://none.test:443") // changes nothing in memory; the file holds what the store does not
            assertEquals(good, text(p))
        }
    }

    /**
     * A store file is read up to 8 MiB, which a full store never reaches (8000 records of bounded fields): the records before
     * the limit are kept, the rest of a larger file, and the line the limit cuts, are not read. Before, a file over the limit
     * was dropped whole. Reading writes nothing: the file keeps its bytes until something changes.
     */
    @Test fun negative_oversizedAltSvcStoreFileIsReadUpToTheLimit() {
        val p = tmp()
        SystemFileSystem.sink(p).buffered().use { sink ->
            sink.writeString("network\t6e31\n")
            sink.writeString("https://a:443\th3\t\t443\t${now + 60_000}\t0\n")
            val junk = "x".repeat(1 shl 20)
            repeat(FileAltSvcStore.MAX_FILE_BYTES / (1 shl 20)) { sink.writeString(junk) }
            sink.writeString("\nhttps://b:443\th3\t\t443\t${now + 60_000}\t0\n")
        }
        val size = SystemFileSystem.metadataOrNull(p)!!.size
        val s = FileAltSvcStore(p) { now }
        assertEquals(1, s.get("https://a:443").size, "the records before the limit")
        assertTrue(s.get("https://b:443").isEmpty(), "past the limit")
        assertEquals("n1", s.networkId)
        assertEquals(size, SystemFileSystem.metadataOrNull(p)!!.size, "reading the file changed it")
        val deferred = FileAltSvcStore(p) { now }.apply { deferWrites = true }
        assertEquals("n1", deferred.networkId)
        assertNull(deferred.takePendingWrite(), "reading the file left a write")
        // what the load left out is still removed from the file by a clear (RFC 7838 section 9.4)
        s.clear()
        assertEquals("network\t6e31\n", SystemFileSystem.source(p).buffered().use { it.readString() })
    }

    /**
     * Fields are bounded (a DNS name has at most 253 characters, an ALPN id 255 bytes), so a full store of the engine's
     * records stays within the read limit; a longer host or protocol is no record, and a full store reloads whole.
     */
    @Test fun negative_altSvcStoreFieldsAreBoundedAndAFullStoreFits() {
        val p = tmp()
        val longHost = "a".repeat(256)
        SystemFileSystem.sink(p).buffered().use {
            it.writeString("https://a:443\th3\t$longHost\t443\t${now + 60_000}\t0\nhttps://$longHost:443\th3\t\t443\t${now + 60_000}\t0\n")
        }
        assertTrue(FileAltSvcStore(p) { now }.get("https://a:443").isEmpty())
        val full = tmp()
        val s = FileAltSvcStore(full) { now }
        val host = "h".repeat(63) + "." + "h".repeat(63) + "." + "h".repeat(63) + "." + "h".repeat(61) // 253 characters
        for (i in 0 until AltSvcCache.MAX_ORIGINS) {
            s.put("https://$i$host".take(8 + 253) + ":65535", (1..8).map { entry(443 + it, host = host, persist = true) })
        }
        assertTrue(SystemFileSystem.metadataOrNull(full)!!.size < FileAltSvcStore.MAX_FILE_BYTES)
        val again = FileAltSvcStore(full) { now }
        assertEquals(8, again.get("https://0$host".take(8 + 253) + ":65535").size)
        assertEquals(8, again.get("https://999$host".take(8 + 253) + ":65535").size)
    }

    /** `clear()` (RFC 7838 section 9.4: alternative service information removed with origin-specific data) reaches the disk. */
    @Test fun negative_clearRemovesEveryOriginOnDisk() {
        val p = tmp()
        val s = FileAltSvcStore(p) { now }
        s.put("https://a:443", listOf(entry(443, persist = true)))
        s.put("https://b:443", listOf(entry(444)))
        s.clear()
        assertTrue(s.get("https://a:443").isEmpty() && s.get("https://b:443").isEmpty())
        val again = FileAltSvcStore(p) { now }
        assertTrue(again.get("https://a:443").isEmpty() && again.get("https://b:443").isEmpty())
    }

    private fun text(p: Path): String = SystemFileSystem.source(p).buffered().use { it.readString() }

    private fun write(
        p: Path,
        vararg lines: String,
    ) = SystemFileSystem.sink(p).buffered().use { it.writeString(lines.joinToString("\n", postfix = "\n")) }

    /**
     * RFC 7838 section 9.4: "any alternative service information MUST be removed when origin-specific data is cleared". That
     * is what the file holds, not only the records the store took from it: an expired record, one that is not valid and one
     * past the 8 of an origin go too, although the store has nothing in memory to remove.
     */
    @Test fun negative_clearRemovesTheRecordsTheLoadLeftOut() {
        val dead = "https://a:443\th3\t\t443\t${now - 1}\t1"
        val invalid = "https://b:443\th3\t\t443\t${now + 60_000}\t2"
        for (lines in listOf(listOf(dead), listOf(invalid), listOf(dead, invalid, "https://c:443\th3\t\t443\t${now + 60_000}\t0"))) {
            val p = tmp()
            write(p, *lines.toTypedArray())
            FileAltSvcStore(p) { now }.clear()
            assertEquals("", text(p), "$lines")
        }
    }

    /** As [negative_clearRemovesTheRecordsTheLoadLeftOut], for one origin: its records go, the other origins' stay. */
    @Test fun negative_removeRemovesTheRecordsTheLoadLeftOut() {
        val p = tmp()
        val kept = "https://b:443\th3\t\t443\t${now + 60_000}\t0"
        write(p, "https://a:443\th3\t\t443\t${now - 1}\t1", kept)
        FileAltSvcStore(p) { now }.remove("https://a:443")
        assertEquals("$kept\n", text(p))
        // the ninth record of an origin and what follows it are not taken either
        val many = tmp()
        write(many, *Array(9) { "https://a:443\th3\t\t${443 + it}\t${now + 60_000}\t0" })
        FileAltSvcStore(many) { now }.remove("https://a:443")
        assertEquals("", text(many))
    }

    /** What a write that failed left on disk is not forgotten: the next `clear()` or `remove()` writes again. */
    @Test fun negative_aRemovalWhoseWriteFailedIsWrittenByTheNextOne() {
        val removals: List<(FileAltSvcStore) -> Unit> = listOf({ it.clear() }, { it.remove("https://a:443") })
        for (remove in removals) {
            val p = tmp()
            val s = FileAltSvcStore(p) { now }
            s.warn = {}
            s.put("https://a:443", listOf(entry(443, persist = true)))
            val move = s.atomicMove
            s.atomicMove = { _, _ -> throw kotlinx.io.IOException("no space") }
            remove(s)
            assertTrue(s.get("https://a:443").isEmpty())
            assertTrue("https://a:443" in text(p), "the write failed")
            s.atomicMove = move
            remove(s)
            assertEquals("", text(p), "the file still held it")
            SystemFileSystem.delete(p)
            remove(s)
            assertFalse(SystemFileSystem.exists(p), "nothing left to remove: nothing is written")
        }
    }

    /**
     * An alternative whose write failed is written when the origin repeats it, at most once a minute while the file cannot be
     * written: every response repeats the header, and none of them should wait for a disk that refuses.
     */
    @Test fun negative_anUnchangedPutIsWrittenAgainAfterAFailedWrite() {
        val p = tmp()
        val s = FileAltSvcStore(p) { now }
        s.warn = {}
        val move = s.atomicMove
        var tries = 0
        s.atomicMove = { _, _ ->
            tries++
            throw kotlinx.io.IOException("no space")
        }
        val e = listOf(entry(443, ttl = 86_400_000))
        repeat(5) { s.put("https://a:443", e) }
        assertEquals(1, tries)
        now += 60_000
        repeat(5) { s.put("https://a:443", e) }
        assertEquals(2, tries, "a minute later")
        now -= 3_600_000 // a wall clock stepped back does not hold the next try off for an hour
        s.atomicMove = move
        s.put("https://a:443", e)
        assertEquals(e, FileAltSvcStore(p) { now }.get("https://a:443"))
        SystemFileSystem.delete(p)
        now += 60_000
        s.put("https://a:443", e)
        assertFalse(SystemFileSystem.exists(p), "the file holds it: nothing is written")
    }

    /**
     * The network the alternatives were learned on is kept with them (RFC 7838 section 2.2), so an engine started later can
     * tell whether the network changed meanwhile; a file without it (an older version's) or with a damaged one has none.
     */
    @Test fun negative_networkIdSurvivesANewInstance() {
        val p = tmp()
        val s = FileAltSvcStore(p) { now }
        s.put("https://a:443", listOf(entry(443)))
        s.networkId = "wifi\t\"7\"\n"
        assertEquals("wifi\t\"7\"\n", FileAltSvcStore(p) { now }.networkId)
        assertEquals(1, FileAltSvcStore(p) { now }.get("https://a:443").size)
        s.networkId = null
        assertNull(FileAltSvcStore(p) { now }.networkId)
        val old = tmp()
        SystemFileSystem.sink(old).buffered().use { it.writeString("https://a:443\th3\t\t443\t${now + 5000}\t0\n") }
        assertNull(FileAltSvcStore(old) { now }.networkId)
        val damaged = tmp()
        SystemFileSystem.sink(damaged).buffered().use { it.writeString("network\tzz\nhttps://a:443\th3\t\t443\t${now + 5000}\t0\n") }
        assertNull(FileAltSvcStore(damaged) { now }.networkId)
        assertEquals(1, FileAltSvcStore(damaged) { now }.get("https://a:443").size)
    }

    /**
     * The network line is no record: a file of 8000 records behind it keeps all 8000 (before, the line took the place of the
     * last one). An id too long for its bound is not written, and the network is unknown after a restart.
     */
    @Test fun negative_networkLineDoesNotCostARecord() {
        val p = tmp()
        SystemFileSystem.sink(p).buffered().use { sink ->
            sink.writeString("network\t${"wifi".encodeToByteArray().toHexString()}\n")
            for (o in 0 until AltSvcCache.MAX_ORIGINS) {
                for (k in 0 until AltSvcCache.MAX_ENTRIES_PER_ORIGIN) {
                    sink.writeString(
                        "https://o$o:443\th3\t\t${443 + k}\t${now + 60_000}\t0\n",
                    )
                }
            }
        }
        val s = FileAltSvcStore(p) { now }
        assertEquals("wifi", s.networkId)
        assertEquals(AltSvcCache.MAX_ENTRIES_PER_ORIGIN, s.get("https://o${AltSvcCache.MAX_ORIGINS - 1}:443").size)
        s.networkId = "n".repeat(256)
        assertNull(FileAltSvcStore(p) { now }.networkId)
    }
}
