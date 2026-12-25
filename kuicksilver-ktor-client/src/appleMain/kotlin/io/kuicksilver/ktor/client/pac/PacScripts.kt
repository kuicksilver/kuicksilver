// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    kotlinx.cinterop.ExperimentalForeignApi::class,
    io.kuicksilver.annotations.ExperimentalKuicksilverApi::class,
    kotlin.concurrent.atomics.ExperimentalAtomicApi::class,
)

package io.kuicksilver.ktor.client.pac

import io.ktor.client.HttpClient
import io.ktor.client.request.prepareGet
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.HttpHeaders
import io.ktor.http.Url
import io.ktor.http.contentLength
import io.ktor.http.decodeURLPart
import io.ktor.utils.io.readBuffer
import io.kuicksilver.ktor.client.Http3Discovery
import io.kuicksilver.ktor.client.Kuicksilver
import io.kuicksilver.ktor.client.PAC_TIMEOUT_MILLIS
import io.kuicksilver.ktor.client.ProxyResolvers
import io.kuicksilver.ktor.client.WPAD_RETRY_MILLIS
import io.kuicksilver.ktor.client.h1.monotonicMillis
import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.allocArray
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.readBytes
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.IO
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.io.readByteArray
import platform.posix.fclose
import platform.posix.fopen
import platform.posix.fread
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** The most bytes a PAC script may have; a larger one is refused (Chromium's limit is 1 MiB too). */
internal const val PAC_MAX_SCRIPT_BYTES: Int = 1 shl 20

/**
 * PAC scripts by source, downloaded by the engine itself and kept: a script for [SCRIPT_TTL_MILLIS] (one WPAD's discovery
 * found for [DISCOVERED_TTL_MILLIS], as the same URL means another host on another network), a failed or timed-out
 * download, or an answer that is no script ([notAScript]), for [FAILURE_TTL_MILLIS] (so a missing or hanging script costs
 * one attempt a minute, not one per request). Each counts only on the network it was asked for on, as the runner reads it
 * ([PacRunner.currentNetwork]), with no engine that reports a change; back on that network within its time it counts again,
 * so flapping between networks costs a download per network and time, not one per lookup. A network change an engine
 * reports forgets them all, for networks that read alike. Lookups of a URL whose
 * download is under way wait for that download (one per URL at a time). `http:` and `https:` URLs are fetched directly, never through a proxy (as browsers fetch them), with the engine's TLS and the
 * platform's trust, each download over connections of its own ([client]), redirects followed, and the body read only up to [PAC_MAX_SCRIPT_BYTES] (a larger Content-Length is
 * refused before the body); `file:` URLs are read from the file system unless discovered; anything else, or a
 * larger script, is a failure.
 */
internal object PacScripts {
    const val SCRIPT_TTL_MILLIS: Long = 30 * 60 * 1000L
    const val DISCOVERED_TTL_MILLIS: Long = WPAD_RETRY_MILLIS
    const val FAILURE_TTL_MILLIS: Long = 60 * 1000L

    /** What is asked for: a URL, on a network. */
    private data class Key(
        val network: String,
        val url: String,
    )

    /** A download's outcome (null: a failure) and when it was [recorded]. */
    private class Entry(
        val script: String?,
        val recorded: Long,
    ) {
        fun fresh(discovered: Boolean): Boolean =
            now() - recorded <
                when {
                    script == null -> FAILURE_TTL_MILLIS
                    discovered -> DISCOVERED_TTL_MILLIS
                    else -> SCRIPT_TTL_MILLIS
                }
    }

    /** A download under way, the lookups waiting for it and the [generation] it started in. */
    private class Flight(
        val generation: Long,
    ) {
        lateinit var job: Deferred<String?>
        var waiters = 0
    }

    private val clock = monotonicMillis()
    private val lock = Mutex()
    private val cache = LinkedHashMap<Key, Entry>()
    private val inFlight = HashMap<Key, Flight>()

    /** Counts the network changes engines reported (under [lock]): a download of an earlier network is not kept. */
    private var generation = 0L
    private val downloadCount = AtomicInt(0)
    private val waiting = MutableStateFlow(0)

    /** Lookups waiting for a download (tests). */
    val waitingForTest: StateFlow<Int> get() = waiting

    /** Tests: whether a script (true) or a failure (false) is cached for [url], null when nothing is. */
    suspend fun cachedForTest(url: String): Boolean? {
        val entry = lock.withLock { cache[Key(PacRunner.currentNetwork(), url)] } ?: return null
        return if (entry.fresh(discovered = false)) entry.script != null else null
    }

    /** Entries held, in time or not (tests). */
    suspend fun heldForTest(): Int = lock.withLock { cache.size }

    /** Tests: replaces the clock reading; null for the real one. */
    var nowForTest: (() -> Long)? = null

    private fun now(): Long = nowForTest?.invoke() ?: clock()

    /** Downloads started (tests). */
    val downloads: Int get() = downloadCount.load()

    /**
     * The client of one download, closed with it: a connection kept open, HTTP/1.1 or HTTP/2, would lead the next download
     * to the server of the network it was made on, whatever the script's host is on the network of that download.
     */
    private fun client(): HttpClient =
        HttpClient(Kuicksilver) {
            expectSuccess = false
            followRedirects = true
            engine {
                proxies { resolver = ProxyResolvers.None } // a PAC script is fetched directly
                http3 { enabled = false }
                connectTimeout = (PAC_TIMEOUT_MILLIS / 1000).seconds
            }
        }

    /**
     * The script at [url] on [network] (the lookup's reading), from the cache or downloaded within [timeoutMillis]; null when it cannot be had. Lookups of a
     * URL whose download is under way wait for that one. The download records its own outcome: a script, or a failure
     * when it failed or ran out of the first lookup's time. A lookup that runs out of its own time stops waiting, and
     * when it was the last one waiting gives the download up and records a failure (a script that hangs costs one
     * attempt a minute). A lookup that is cancelled only stops waiting (the last one gives the download up) and records
     * nothing; a lookup whose shared download was given up gets null. A download the network changed under records nothing
     * either: its lookups get what it gave, the next ones ask again. A URL the network named ([discovered], WPAD) is `http`
     * or `https` only.
     */
    @OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class)
    suspend fun script(
        url: String,
        timeoutMillis: Long,
        discovered: Boolean = false,
        network: String = PacRunner.currentNetwork(),
    ): String? {
        if (discovered && !url.startsWith("http://", ignoreCase = true) && !url.startsWith("https://", ignoreCase = true)) return null
        val key = Key(network, url)
        val flight =
            lock.withLock {
                cache[key]?.takeIf { it.fresh(discovered) }?.let { return it.script }
                (
                    inFlight[key]?.takeUnless { it.job.isCompleted } ?: Flight(generation).also { f ->
                        f.job =
                            GlobalScope.async(dispatcherForTest ?: Dispatchers.IO) {
                                try {
                                    val script =
                                        try {
                                            // keptWithin: a download that ended as the bound fires is the script
                                            io.kuicksilver.ktor.client
                                                .keptWithin(timeoutMillis.milliseconds) { download(url) }
                                        } catch (e: CancellationException) {
                                            throw e
                                        } catch (e: Throwable) {
                                            null // a download that throws (a malformed URL, say) is a failure like any other
                                        }
                                    // a download given up (cancelled) records nothing; one that ended or timed out does
                                    withContext(NonCancellable) { lock.withLock { if (f.generation == generation) record(key, script) } }
                                    script
                                } finally {
                                    withContext(NonCancellable) { lock.withLock { if (inFlight[key] === f) inFlight.remove(key) } }
                                }
                            }
                        inFlight[key] = f
                        downloadCount.incrementAndFetch()
                    }
                ).also { it.waiters++ }
            }
        waiting.update { it + 1 }
        var timedOut = false
        try {
            // keptWithin: a shared download that ended as the bound fires gives its script
            val answer =
                io.kuicksilver.ktor.client
                    .keptWithin(timeoutMillis.milliseconds) { flight.job.await() }
            if (answer == null && !flight.job.isCompleted) timedOut = true
            return answer
        } catch (e: CancellationException) {
            currentCoroutineContext().ensureActive() // this lookup was cancelled: it stops
            return null // the shared download was given up: no script
        } finally {
            waiting.update { it - 1 }
            withContext(NonCancellable) {
                lock.withLock {
                    flight.waiters--
                    if (flight.waiters == 0 && !flight.job.isCompleted) {
                        flight.job.cancel()
                        // only while this download is still current: one that just recorded its script keeps it
                        if (inFlight[key] === flight) {
                            inFlight.remove(key)
                            if (timedOut) record(key, null)
                        }
                    }
                }
            }
        }
    }

    /**
     * Under [lock]: [script], or a failure when null, for [key], unless the network is another by now: whose is it then?
     * What is past its time goes, on whatever network it was recorded, so a device that moves about does not collect scripts.
     */
    private fun record(
        key: Key,
        script: String?,
    ) {
        if (PacRunner.currentNetwork() != key.network) return
        cache.remove(key) // the oldest goes first, below
        cache.entries.removeAll { !it.value.fresh(discovered = false) }
        cache[key] = Entry(script, now())
        if (cache.size > 64) cache.remove(cache.keys.first())
    }

    /** [body], what [url] answered on [network], does not load as a script: a failed download, asked for again as soon as any other. */
    suspend fun notAScript(
        url: String,
        body: String,
        network: String,
    ) = Key(network, url).let { key -> lock.withLock { if (cache[key]?.script == body) record(key, null) } }

    /** An engine reported a network change: the scripts and failures kept go, and downloads under way are neither joined nor kept. */
    suspend fun onNetworkChanged() =
        lock.withLock {
            cache.clear()
            inFlight.clear()
            generation++
        }

    /** Tests: forget every script. */
    suspend fun clearForTest() {
        onNetworkChanged()
        downloadCount.store(0)
    }

    /** Tests: replaces the download of a URL. */
    var downloadForTest: (suspend (String) -> String?)? = null

    /** Tests: where downloads run (virtual time for their bound); null for [Dispatchers.IO]. */
    var dispatcherForTest: CoroutineDispatcher? = null

    private suspend fun download(url: String): String? {
        downloadForTest?.let { return it(url) }
        val u = runCatching { Url(url) }.getOrNull() ?: return null
        return when (u.protocol.name) {
            "file" -> {
                readFile(u.encodedPath.decodeURLPart())
            }

            "http", "https" -> {
                try {
                    client().use { client ->
                        // its connection closes with it, and the request says so (RFC 9112 section 9.6; HTTP/2 drops the field)
                        client.prepareGet(u) { headers.append(HttpHeaders.Connection, "close") }.execute { r ->
                            if (r.status.value != 200) return@execute null
                            // a declared length above the cap is refused before the body is read
                            if ((r.contentLength() ?: 0L) > PAC_MAX_SCRIPT_BYTES) return@execute null
                            val bytes = r.bodyAsChannel().readBuffer(PAC_MAX_SCRIPT_BYTES + 1L).readByteArray()
                            if (bytes.size > PAC_MAX_SCRIPT_BYTES) null else bytes.decodeToString()
                        }
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    null
                }
            }

            else -> {
                null
            }
        }
    }

    private fun readFile(path: String): String? {
        val f = fopen(path, "rb") ?: return null
        try {
            memScoped {
                val buf = allocArray<ByteVar>(PAC_MAX_SCRIPT_BYTES + 1)
                val n = fread(buf, 1u, (PAC_MAX_SCRIPT_BYTES + 1).convert(), f).toInt()
                if (n > PAC_MAX_SCRIPT_BYTES) return null
                return buf.readBytes(n).decodeToString()
            }
        } finally {
            fclose(f)
        }
    }
}
