// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.util.date.getTimeMillis
import io.ktor.util.logging.KtorSimpleLogger
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import kotlinx.io.Buffer
import kotlinx.io.buffered
import kotlinx.io.files.Path
import kotlinx.io.files.SystemFileSystem
import kotlinx.io.readString
import kotlinx.io.writeString
import kotlin.random.Random

/**
 * An [AltSvcStore] kept in one text file (alternatives survive a restart, so the first request after a cold
 * start can already use HTTP/3). One record per line, tab-separated: origin, protocol, host (empty when the origin's),
 * port, expiry in epoch milliseconds, `1` when `persist=1`. The file is read once, at the store's first use and not by
 * the constructor: in an engine that is the first request's, on the engine's dispatcher, so a client built on an
 * application's main thread (Android: `Application.onCreate`, dependency injection) reads no disk there. It is input like a
 * header, so every field is checked again (the origin's `https://host:port` form, the protocol token, the host as the
 * `Alt-Svc` parser takes it, the ports, the expiry, the persist flag) and a record failing a check is dropped, as is an
 * expired one, and what follows an origin with an IPv6 zone is not read (an older version wrote those); what would not be
 * read back is not written either (an IPv6 address with a zone, a text with a line end) and is kept in memory only; at most 1000 origins of 8 alternatives are kept, and of a file over 8 MiB only the records in its first
 * 8 MiB are read (a full store takes less than that). The
 * engine also checks each entry it uses as it checks a header's. The file is rewritten after every change
 * through a uniquely named temporary file and an atomic move, so a crash leaves either the old or the new content
 * (on Android API 24-25, which lacks `java.nio.file`, the move is a `java.io.File.renameTo`, atomic on one filesystem).
 * A store that cannot be written keeps working in memory; the first failed write is logged as a warning. The next change
 * writes the whole content again, and so does a [remove] or [clear] of what is no longer in memory while the file may still
 * hold it: after a failed write, or when the file had records the store did not take (RFC 7838 section 9.4).
 * A repeated header always replaces the alternatives in memory (RFC 7838 section 3); it is not
 * written when it only moves the expiry later by less than half the new lifetime. The store keeps at
 * most 1000 origins, dropping the least recently used (threat-model 3.18). Used by the engine, the file is written
 * after the engine's lock is released. Calls are serialized by the engine's lock; two engines sharing one file would
 * overwrite each other's changes.
 *
 * @param path the store file; it need not exist yet, and an unreadable file starts an empty store.
 * @param clock the current time in epoch milliseconds, used to drop expired records on load.
 */
@OptIn(ExperimentalKuicksilverApi::class)
public class FileAltSvcStore(
    private val path: Path,
    private val clock: () -> Long = { getTimeMillis() },
) : AltSvcStore {
    private val map = LinkedHashMap<String, List<AltSvcEntry>>()

    /** Set by [AltSvcCache]: changes leave a [takePendingWrite] for the engine to run after its lock. */
    internal var deferWrites = false

    private var pending: (() -> Boolean)? = null

    /** The content of the last snapshot: what is (or is about to be) on disk. */
    private var persisted: Map<String, List<AltSvcEntry>> = emptyMap()

    /** The number of the last snapshot; 0 is what [load] took from the file. */
    private var snapshots = 0L

    /** The last snapshot [write] tried: an older one is not written after it. */
    private var written = 0L

    /**
     * The snapshot the file is known to hold, set once its write succeeded; -1 while it may hold what the store does not:
     * records [load] left out (expired, not valid, over a limit) or a file it could not read.
     */
    @kotlin.concurrent.Volatile
    private var onDisk = 0L

    /**
     * The file may hold other alternatives than the last snapshot: what was to be removed is still there (RFC 7838 section
     * 9.4), or a write failed or has not run yet. A removal is written then even when it changes nothing in memory.
     */
    private val behind: Boolean get() = onDisk != snapshots

    /** When the last snapshot was taken ([clock]), or null: see [triedLately]. */
    private var snapshotAt: Long? = null
    private var warned = false

    /** The atomic replace of the store file; a test seam for the platforms where kotlinx-io cannot do it. */
    internal var atomicMove: (Path, Path) -> Unit = { source, destination -> SystemFileSystem.atomicMove(source, destination) }

    /** Where the first failed write is reported. */
    internal var warn: (String) -> Unit = { LOG.warn(it) }

    /** Whether the file was read ([load]); as every other state of the store, under the caller's serialization. */
    private var loaded = false

    /** Reads the file before the store's first use: every member that reads or changes the content calls it first. */
    private fun ensureLoaded() {
        if (loaded) return
        loaded = true
        load()
    }

    override fun get(origin: String): List<AltSvcEntry> {
        ensureLoaded()
        return map.touch(origin).orEmpty()
    }

    override fun put(
        origin: String,
        entries: List<AltSvcEntry>,
    ) {
        if (entries.isEmpty()) return remove(origin)
        ensureLoaded()
        val kept = entries.take(AltSvcCache.MAX_ENTRIES_PER_ORIGIN)
        map.touch(origin)
        val disk = persisted[origin]
        // a new header replaces the cached alternatives (RFC 7838 section 3); only the disk write may be skipped
        map[origin] = kept
        val unchanged = disk != null && disk == kept && kept.indices.all { fresh(disk[it], kept[it]) }
        if (unchanged && (!behind || triedLately())) return
        map.evictEldest(AltSvcCache.MAX_ORIGINS)
        changed()
    }

    override fun remove(origin: String) {
        ensureLoaded()
        if (map.remove(origin) != null || behind) changed()
    }

    /**
     * [remove] for a response that withdrew the origin's alternatives. Every response may do so: one that changes nothing in
     * memory tries a file that is [behind] at most once a minute, as an unchanged [put] does.
     */
    internal fun withdraw(origin: String) {
        ensureLoaded()
        if (origin in map || !triedLately()) remove(origin)
    }

    /** A snapshot was taken within [RETRY_MILLIS]: its write is about to run, or failed on a file that will hardly take the next. */
    private fun triedLately(): Boolean = snapshotAt?.let { clock() - it in 0 until RETRY_MILLIS } ?: false

    /** The value of [networkId]; [load] sets it here, as reading the file is no change to write. */
    private var network: String? = null

    /**
     * Kept in the file as its first line (`network`, a tab, the id's UTF-8 bytes in hex), when the id has at most 255 bytes; a
     * file without that line, or with a damaged one, has none (and the network counts as unknown after a restart).
     */
    @ExperimentalKuicksilverApi
    override var networkId: String?
        get() {
            ensureLoaded()
            return network
        }
        set(value) {
            ensureLoaded()
            if (network == value) return
            network = value
            if (map.isNotEmpty() || persisted.isNotEmpty() || behind) changed()
        }

    @ExperimentalKuicksilverApi
    override fun clear() {
        ensureLoaded()
        if (map.isEmpty() && persisted.isEmpty() && !behind) return
        map.clear()
        changed()
    }

    override fun clearNonPersistent() {
        ensureLoaded()
        var changed = false
        for (k in map.keys.toList()) {
            val all = map[k]!!
            val kept = all.filter { it.persist }
            if (kept.size != all.size) {
                changed = true
                if (kept.isEmpty()) map.remove(k) else map[k] = kept
            }
        }
        if (changed) changed()
    }

    /**
     * The [old] entry on disk still stands for [new]: the expiry did not move earlier, and moved later by less than half of
     * [new]'s remaining lifetime.
     */
    private fun fresh(
        old: AltSvcEntry,
        new: AltSvcEntry,
    ): Boolean {
        val delta = new.expiresAtEpochMillis - old.expiresAtEpochMillis
        return delta >= 0 && delta < (new.expiresAtEpochMillis - clock()) / 2
    }

    /** The write the last change left ([deferWrites]); it returns whether the file holds that change, or a newer one. */
    internal fun takePendingWrite(): (() -> Boolean)? = pending.also { pending = null }

    /** Snapshots the content now (under the caller's lock); the write itself runs now or, behind the engine, later. */
    private fun changed() {
        val seq = ++snapshots
        snapshotAt = clock()
        persisted = LinkedHashMap(map)
        val text =
            buildString {
                // an id too long for its line's bound is not kept on disk: after a restart the network counts as unknown
                network?.encodeToByteArray()?.takeIf { it.size <= MAX_FIELD }?.let { append("$NETWORK_RECORD\t${it.toHexString()}\n") }
                for ((origin, entries) in map) {
                    for (e in entries) {
                        val persist = if (e.persist) 1 else 0
                        val line = "$origin\t${e.protocol}\t${e.host ?: ""}\t${e.port}\t${e.expiresAtEpochMillis}\t$persist"
                        // whoever put it (the store is public API): no field may end its record and begin another one
                        if (recordOf(line) != null) append(line).append('\n')
                    }
                }
            }
        val write = { write(seq, text) }
        if (deferWrites) pending = write else write()
    }

    private fun load() {
        if (!SystemFileSystem.exists(path)) return
        val now = clock()
        val maxLines = AltSvcCache.MAX_ORIGINS * AltSvcCache.MAX_ENTRIES_PER_ORIGIN
        val lines =
            try {
                SystemFileSystem.source(path).buffered().use { src ->
                    // at most MAX_FILE_BYTES, as much as the file holds (no buffer of the limit's size up front), which a
                    // full store never reaches: of a longer file the records up to the limit are read, not the line it cuts
                    val b = Buffer()
                    while (b.size < MAX_FILE_BYTES && src.readAtMostTo(b, MAX_FILE_BYTES - b.size) >= 0) {
                        // reading
                    }
                    val cut = b.size == MAX_FILE_BYTES.toLong() && !src.exhausted()
                    if (cut) onDisk = -1
                    val all = b.readString().split('\n').map { it.removeSuffix("\r") }
                    if (cut) all.dropLast(1) else all
                }
            } catch (_: Exception) {
                onDisk = -1
                return
            } // an unreadable file is an empty store
        val records =
            lines.firstOrNull()?.split('\t')?.takeIf { it.size == 2 && it[0] == NETWORK_RECORD }?.let { f ->
                network = networkOf(f[1])
                lines.drop(1) // the network line is no record: it does not cost the last one
            } ?: lines
        for (line in records.take(maxLines)) {
            // an older version wrote an origin's zone decoded, line ends included: what comes after one may be its text
            if ('%' in line.substringBefore('\t')) break
            val (origin, e) = recordOf(line) ?: continue
            if (e.expiresAtEpochMillis <= now) continue
            val had = map.remove(origin).orEmpty()
            // one alternative once (two spellings of an origin merged, or a file with a repeated record): the later expiry
            val same = had.indexOf(e)
            map[origin] =
                when {
                    same >= 0 -> {
                        if (had[same].expiresAtEpochMillis >=
                            e.expiresAtEpochMillis
                        ) {
                            had
                        } else {
                            had.toMutableList().also { it[same] = e }
                        }
                    }

                    had.size < AltSvcCache.MAX_ENTRIES_PER_ORIGIN -> {
                        had + e
                    }

                    else -> {
                        had
                    }
                }
        }
        map.evictEldest(AltSvcCache.MAX_ORIGINS)
        persisted = LinkedHashMap(map)
        // a record left out above is still in the file
        if (records.count { it.isNotEmpty() } != map.values.sumOf { it.size }) onDisk = -1
    }

    /**
     * Writes snapshot [seq] unless a newer one was tried already; the engine runs these one at a time. Returns whether the
     * file holds [seq] or a newer snapshot.
     */
    private fun write(
        seq: Long,
        text: String,
    ): Boolean {
        if (seq <= written) return onDisk >= seq
        written = seq
        val tmp = Path(path.parent ?: Path("."), "${path.name}.${Random.nextLong().toULong()}.tmp")
        try {
            SystemFileSystem.sink(tmp).buffered().use { it.writeString(text) }
            try {
                atomicMove(tmp, path)
            } catch (_: UnsupportedOperationException) {
                renameReplacing(tmp, path) // kotlinx-io's JVM atomicMove needs java.nio.file: Android API 26+
            }
            onDisk = seq
        } catch (e: Exception) {
            runCatching { SystemFileSystem.delete(tmp, mustExist = false) }
            // a store that cannot be written keeps working in memory, but says so once
            if (!warned) {
                warned = true
                warn("Alt-Svc store $path cannot be written, alternatives are kept in memory only: $e")
            }
        }
        return onDisk >= seq
    }

    internal companion object {
        private val LOG = KtorSimpleLogger("io.kuicksilver.ktor.client.FileAltSvcStore")

        /**
         * The origin and entry of one store record, or null when any field is not what the engine writes. The file is input
         * like a header (threat-model 3.14, 3.18): written by an older version, edited by hand or by another program, it
         * must not bring in what the `Alt-Svc` parser refuses. The origin is `https://host:port`, returned in the engine's key
         * form ([canonicalOrigin]); the protocol an RFC 9110 token; the alternative's host empty (the origin's) or a connection
         * target, an IPv6 address without its brackets; ports digits in 1..65535; the expiry digits; persist `0` or `1`.
         * Where the engine may use an entry (the privileged-port and destination rules) is checked when it does
         * ([AltSvcCache.h3For]), for every store.
         */
        internal fun recordOf(line: String): Pair<String, AltSvcEntry>? {
            val f = line.split('\t')
            if (f.size != 6) return null
            // bounded fields (a DNS name has at most 253 characters, an ALPN id 255 bytes) keep a full store within the cap
            if (f[0].length > 8 + MAX_FIELD + 6 || f[1].length > MAX_FIELD || f[2].length > MAX_FIELD) return null
            val origin = f[0]
            if (!origin.startsWith("https://")) return null
            val authority = origin.removePrefix("https://")
            val colon = authority.lastIndexOf(':')
            if (colon <= 0) return null
            val originPort = AltSvcParser.portOf(authority.substring(colon + 1)) ?: return null
            if (!AltSvcParser.isAltHost(authority.substring(0, colon), bracketed = true)) return null
            val protocol = f[1]
            if (protocol.isEmpty() || !protocol.all { it.isTchar() }) return null
            val host = f[2]
            if (host.isNotEmpty() && !AltSvcParser.isAltHost(host, bracketed = false)) return null
            val port = AltSvcParser.portOf(f[3]) ?: return null
            if (f[4].isEmpty() || f[4].length > 19 || f[4].any { it !in '0'..'9' }) return null
            val expires = f[4].toLongOrNull() ?: return null
            val persist =
                when (f[5]) {
                    "1" -> true
                    "0" -> false
                    else -> return null
                }
            // the engine's key of the origin: a file an older version wrote (an uppercase host, an IPv6 address in another
            // spelling) is read into it, records of one origin in two spellings merged, and the next write stores it so
            return canonicalOrigin("https", authority.substring(0, colon), originPort) to
                AltSvcEntry(protocol, host.ifEmpty { null }, port, expires, persist)
        }

        /** RFC 9110 section 5.6.2 `tchar`. */
        private fun Char.isTchar(): Boolean = this in 'a'..'z' || this in 'A'..'Z' || this in '0'..'9' || this in "!#$%&'*+-.^_`|~"

        /** The first field of the line that keeps [networkId]: no origin, so a version that does not know it skips it. */
        private const val NETWORK_RECORD = "network"

        /** The network id of its hex form, or null when [hex] is not one (lowercase digits, whole bytes, valid UTF-8). */
        private fun networkOf(hex: String): String? {
            if (hex.length % 2 != 0 || hex.any { it !in '0'..'9' && it !in 'a'..'f' }) return null
            return runCatching { hex.hexToByteArray().decodeToString(throwOnInvalidSequence = true) }.getOrNull()
        }

        /**
         * The longest protocol id and host a record may have: RFC 7301 section 3.1, `opaque ProtocolName<1..2^8-1>`; RFC 1035
         * section 2.3.4, "names 255 octets or less" (the dotted text form of such a name is shorter).
         */
        private const val MAX_FIELD = 255

        /**
         * The most of a store file that is read. A full store takes less: 8000 records of at most 810 bytes (an origin of 269,
         * a protocol and a host of 255 each, a port, an expiry of 19 digits, the flag, 5 tabs and the line end), 6 480 000
         * bytes, plus a network line of at most 519.
         */
        internal const val MAX_FILE_BYTES: Int = 8 shl 20

        /** How long a response that changes nothing in memory leaves a file that could not be written alone. */
        private const val RETRY_MILLIS = 60_000L
    }
}

/**
 * Renames [source] to [destination], replacing it, where `SystemFileSystem.atomicMove` is unsupported; throws when it
 * cannot.
 */
internal expect fun renameReplacing(
    source: Path,
    destination: Path,
)
