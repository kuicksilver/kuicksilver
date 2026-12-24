// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.SpinLock
import io.kuicksilver.tls.KslNet
import io.kuicksilver.tls.bootNanos
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.io.IOException
import kotlin.concurrent.Volatile

/**
 * The addresses of a name as they arrive, one family at a time: RFC 8305 section 3 has the client send "both AAAA and A
 * DNS queries" and "treat DNS resolution as asynchronous", so a race ([raceAddresses]) can start on one family's answer
 * while the other is still out.
 */
@InternalKuicksilverApi
public interface AddressResolution {
    /**
     * The addresses of one family, IPv6 ([ipv6]) or IPv4, with the port of the connection: empty when the name has none
     * of that family ("a negative AAAA response (no error, no data)"), an exception when the lookup failed. The race calls
     * it once per family, the two concurrently. On an IPv6-only network ([ipv6Only]) the IPv4 answer comes back as IPv6
     * addresses synthesized for the network's NAT64 (RFC 8305 section 7).
     */
    public suspend fun addresses(ipv6: Boolean): List<TcpAddress>

    /**
     * Whether this is an IPv6-only network with NAT64 and DNS64 (RFC 8305 section 7): then IPv4 is asked only when the IPv6
     * answer was negative or failed, or as the last resort when no IPv6 attempt connected (section 7.2), and its answer is
     * synthesized; otherwise both families are asked at once.
     */
    public val ipv6Only: Boolean get() = false
}

/**
 * The system's resolution of [host] for [port]: an address literal answers its own family at once without a lookup, a
 * name is resolved one family at a time ([resolveFamily]).
 */
@InternalKuicksilverApi
public class SystemResolution(
    host: String,
    private val port: Int,
) : AddressResolution {
    private val name: String = unbracket(host)
    private val v4Literal: ByteArray? = parseIpv4Literal(name)

    init {
        require(port in 0..0xffff) { "port out of range: $port" }
    }

    override suspend fun addresses(ipv6: Boolean): List<TcpAddress> {
        v4Literal?.let { return if (ipv6) emptyList() else listOf(TcpAddress(it, port)) }
        if (':' in name) {
            // an IPv6 literal: parsed, never looked up
            return if (ipv6) platformResolveTcp(name, port, numericHost = true).filter { it.isIpv6 } else emptyList()
        }
        return resolveFamily(name, ipv6).map { it.withPort(port) }
    }
}

private fun unbracket(host: String): String =
    if (host.length >= 2 && host.first() == '[' && host.last() == ']') host.substring(1, host.length - 1) else host

/**
 * The addresses [host] resolves to for [port], both families, sorted by RFC 6724 section 6 ([DestinationSort]).
 *
 * - An address literal (brackets allowed) never reaches the resolver: a dotted-decimal IPv4 address (four octets
 *   0..255) is parsed here, an IPv6 one (anything with a `:`) by `getaddrinfo` with `AI_NUMERICHOST` or the JVM's literal
 *   parser, which do not look anything up; an invalid one fails with an [IOException].
 * - A name is resolved one family at a time ([resolveFamily]), the two in parallel.
 *
 * Fails with an [IOException] when the name does not resolve or resolves to no address.
 */
@InternalKuicksilverApi
public suspend fun resolveTcp(
    host: String,
    port: Int,
): List<TcpAddress> {
    require(port in 0..0xffff) { "port out of range: $port" }
    val name = unbracket(host)
    parseIpv4Literal(name)?.let { return listOf(TcpAddress(it, port)) }
    if (':' in name) {
        val found = platformResolveTcp(name, port, numericHost = true)
        if (found.isEmpty()) throw IOException("$name resolved to no address")
        return found.distinct()
    }
    val found = resolveBoth(SystemResolution(name, port), name)
    return DestinationSort().sort(found)
}

/**
 * Both families of [resolution], AAAA first: the answers that came, or the failure when neither family has an address
 * (the other failure suppressed), or an [IOException] when both answered with none.
 */
@InternalKuicksilverApi
public suspend fun resolveBoth(
    resolution: AddressResolution,
    name: String,
): List<TcpAddress> =
    coroutineScope {
        val v6 = async(start = CoroutineStart.UNDISPATCHED) { runCatchingLookup { resolution.addresses(true) } }
        val v4 = async(start = CoroutineStart.UNDISPATCHED) { runCatchingLookup { resolution.addresses(false) } }
        val a6 = v6.await()
        val a4 = v4.await()
        val out = (a6.getOrNull().orEmpty() + a4.getOrNull().orEmpty()).distinct()
        if (out.isNotEmpty()) return@coroutineScope out
        val failures = listOfNotNull(a6.exceptionOrNull(), a4.exceptionOrNull()).distinct()
        if (failures.isEmpty()) throw IOException("$name resolved to no address")
        throw sharedFailures(name, failures) // the lookups' failures are shared by the request: never changed
    }

private suspend fun <T> runCatchingLookup(block: suspend () -> T): Result<T> =
    try {
        Result.success(block())
    } catch (e: CancellationException) {
        throw e
    } catch (e: Throwable) {
        Result.failure(e)
    }

/**
 * The addresses (port 0) of one family of [name], a host name (not a literal), from the system's resolver: `getaddrinfo`
 * with `AF_INET6` ([ipv6]) or `AF_INET`, through `ksl_resolve` on the JVM and Android, whose `InetAddress` asks for both
 * at once (RFC 8305 section 3: "this behavior can be simulated by making two separate synchronous queries on different
 * threads, one per address family"). On the JVM, a resolver the application installed (`InetAddressResolverProvider`,
 * `jdk.net.hosts.file`) is honoured instead: `InetAddress.getAllByName` then answers both families at once.
 *
 * A localhost name ([isLocalhostName]) is not looked up: its answer is the loopback address of the family (RFC 6761
 * section 6.3).
 *
 * Empty when the name has no address of that family; an [IOException] when the lookup failed. An answer is kept as long
 * as the platform's resolver cache would keep it ([platformLookupCacheTtl]). Lookups block a thread and cannot be
 * interrupted: they run on a view of [Dispatchers.IO] limited to [MAX_CONCURRENT_LOOKUPS] threads per family, so a
 * resolver that stalls holds at most that many and never the threads the socket loops run on (threat model 3.21.1); one
 * lookup of a name and family is in flight at a time, shared by every caller that asks for it meanwhile. A caller does not wait for a
 * lookup once it is cancelled: one that still waits for a thread when its last caller leaves never runs, so names nobody
 * waits for hold up no other; one that runs finishes on its thread (its answer still reaches the system's cache, as
 * RFC 8305 section 5 has it: "the DNS client resolver SHOULD still process DNS replies from the network for a short period
 * of time") and is then forgotten.
 */
@InternalKuicksilverApi
public suspend fun resolveFamily(
    name: String,
    ipv6: Boolean,
): List<TcpAddress> {
    if (isLocalhostName(name)) return localhostAnswer(ipv6)
    return sharedLookup(name, ipv6).filter { it.isIpv6 == ipv6 }.distinct()
}

/**
 * Whether [name] is a localhost name of RFC 6761 section 6.3: `localhost` or a name under it (`app.localhost`), with or
 * without the root's trailing dot, in any ASCII case (a letter outside ASCII that some case mapping turns into one of
 * these, the long s U+017F in place of the `s`, makes another name). `localhost.example.com` and `ip6-localhost` are
 * ordinary names, and so is a name with an empty label (`.localhost`, `a..localhost`): no domain name, so none falls
 * within `localhost.`; the system's resolver refuses it without a query.
 */
@InternalKuicksilverApi
public fun isLocalhostName(name: String): Boolean {
    val n = name.removeSuffix(".")
    val start = n.length - LOCALHOST.length
    if (start < 0) return false
    for (i in LOCALHOST.indices) {
        val c = n[start + i]
        if ((if (c in 'A'..'Z') c + ('a' - 'A') else c) != LOCALHOST[i]) return false
    }
    // the whole name, or a label of its own after at least one other, with no empty label (`..localhost`, `a..localhost`
    // and `.a.localhost` are no domain names, so none falls within `localhost.`)
    return start == 0 || (start >= 2 && n[start - 1] == '.' && n[0] != '.' && ".." !in n.substring(0, start))
}

private const val LOCALHOST = "localhost"

/**
 * The answer for a localhost name ([isLocalhostName]), made here and never asked from the resolver. RFC 6761 section 6.3:
 * "Name resolution APIs and libraries SHOULD recognize localhost names as special and SHOULD always return the IP loopback
 * address for address queries", and they "SHOULD NOT send queries for localhost names to their configured caching DNS
 * server(s)". The system's `getaddrinfo` does not hold that everywhere once each family is asked on its own: Android's
 * hosts file names `localhost` for 127.0.0.1 only (`::1` is `ip6-localhost`), so the IPv6 query left the device for the
 * network's DNS server. A connection to `localhost` then waited for that server (a refused connect to 127.0.0.1 is reported
 * once the IPv6 answer is in, RFC 8305 section 3), and went wherever its answer pointed. ::1 for IPv6 (none where the
 * platform's sockets take no IPv6 address, [platformOpensIpv6]), 127.0.0.1 for IPv4, port 0.
 */
private fun localhostAnswer(ipv6: Boolean): List<TcpAddress> =
    when {
        !ipv6 -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), 0))
        platformOpensIpv6() -> listOf(TcpAddress(ByteArray(15) + 1, 0))
        else -> emptyList()
    }

/** Whether this platform's sockets take IPv6 addresses at all: not the JDK's under `java.net.preferIPv4Stack`. */
internal expect fun platformOpensIpv6(): Boolean

/**
 * How many name lookups of one address family run at once, process-wide (so at most twice this in all). `getaddrinfo`
 * blocks its thread for as long as the system resolver takes (a stalled DNS server: tens of seconds). The lookups have
 * views of [Dispatchers.IO] with limits of their own, so they take none of its 64 threads from the application; 8 per
 * family bounds the threads a stalled resolver holds, while lookups of different names still proceed in parallel
 * (Chromium runs 6 system lookups at once). Each family has its own budget: on a network that drops AAAA queries, stalled
 * IPv6 lookups never hold up the IPv4 ones of other names.
 */
internal const val MAX_CONCURRENT_LOOKUPS: Int = 8

@OptIn(ExperimentalCoroutinesApi::class)
private val lookupDispatcherV6 = Dispatchers.IO.limitedParallelism(MAX_CONCURRENT_LOOKUPS)

@OptIn(ExperimentalCoroutinesApi::class)
private val lookupDispatcherV4 = Dispatchers.IO.limitedParallelism(MAX_CONCURRENT_LOOKUPS)

/** A lookup in flight. The fields are read and written under [lookupLock]. */
private class Lookup {
    lateinit var answer: Deferred<List<TcpAddress>>

    /** The callers waiting for it. */
    var callers = 0

    /** Whether it has its thread and goes on to the blocking call, which nothing interrupts. */
    var running = false
}

/**
 * Over the lookups in flight and the kept answers. It never suspends: a lookup that waited for it as a coroutine would be
 * handed it while the lookups that stall have every thread of its family, and could not give it back.
 */
private val lookupLock = SpinLock()

/** The lookups in flight, by name and family; each removes itself when it completes, or its last caller does before it runs. */
private val lookupsInFlight = HashMap<Pair<String, Boolean>, Lookup>()

/** Replaces the platform's blocking lookup of one family of a name (tests: a resolver that stalls); null in production. */
@Volatile
internal var blockingLookupForTest: ((String, Boolean) -> List<TcpAddress>)? = null

/**
 * Sets [blockingLookupForTest] from the tests of other modules (the Ktor client engine's: answers of the system path that
 * no real resolver gives on demand, such as 0.0.0.0); null puts it back. Answers are then not cached.
 */
@InternalKuicksilverApi
public fun setSystemLookupForTest(lookup: ((name: String, ipv6: Boolean) -> List<TcpAddress>)?) {
    blockingLookupForTest = lookup
}

/**
 * How long a lookup's answer is kept ([platformLookupCacheTtl]): on the JVM what `InetAddress` itself would keep it (its
 * cache is not in the path any more), so a host without a caching resolver does not pay two `getaddrinfo` per connection.
 */
internal class LookupTtl(
    /** Seconds an answer with addresses is kept; 0: not kept, negative: for ever. */
    val positiveSeconds: Long,
    /** Seconds a failed or empty answer is kept; 0: not kept, negative: for ever. */
    val negativeSeconds: Long,
)

/** The cache lifetimes of this platform: the JDK's `networkaddress.cache.ttl` and `.negative.ttl`; none elsewhere. */
internal expect fun platformLookupCacheTtl(): LookupTtl

private val lookupTtl: LookupTtl by lazy { platformLookupCacheTtl() }

/** Replaces [platformLookupCacheTtl] and keeps answers of [blockingLookupForTest] too (tests). */
@Volatile
internal var cacheTtlForTest: LookupTtl? = null

/**
 * The clocks a kept answer ages by, in milliseconds: the boot clock, never stepped, and the wall clock, which goes on where
 * the boot clock stops in sleep (the JVM, the one platform with a cache of any length). An answer ends once either has seen
 * its lifetime pass: a host that slept keeps none past it, and a wall clock stepped forward ends answers early, the safe side.
 */
internal class LookupClocks(
    val boot: () -> Long = { bootNanos() / 1_000_000L },
    val wall: () -> Long = {
        kotlin.time.Clock.System
            .now()
            .toEpochMilliseconds()
    },
)

/** Replaced by the tests of the expiry. */
@Volatile
internal var lookupClocks: LookupClocks = LookupClocks()

private class Cached(
    val answer: Result<List<TcpAddress>>,
    val ttlSeconds: Long,
) {
    private val clocks = lookupClocks
    private val boot = clocks.boot()
    private val wall = clocks.wall()

    fun fresh(): Boolean = ttlSeconds < 0 || maxOf(clocks.boot() - boot, clocks.wall() - wall) / 1000 < ttlSeconds
}

/** Answers kept for their TTL, by name and family, under [lookupLock]; at most [MAX_CACHED], the oldest dropped first. */
private val lookupCache = LinkedHashMap<Pair<String, Boolean>, Cached>()

internal const val MAX_CACHED: Int = 1000

/** Counts [clearLookupCache] calls (under [lookupLock]): a lookup that started before one is not kept. */
private var lookupGeneration = 0L

/**
 * Forgets the kept answers: a new network, whose resolver may answer otherwise. The lookups in flight are no longer joined,
 * and their answers, which may come later, are not kept.
 */
@InternalKuicksilverApi
public suspend fun clearLookupCache() {
    lookupLock.withLock {
        lookupCache.clear()
        lookupsInFlight.clear()
        lookupGeneration++
    }
}

/** Forgets the kept answers (tests). */
internal suspend fun clearLookupCacheForTest() = clearLookupCache()

/**
 * The addresses of one family of [name] (port 0): a kept answer, else the lookup in flight for it, else a new one on the
 * family's dispatcher. The lookup is not a child of the caller: a cancelled caller leaves it to the others waiting for it,
 * or, once it runs, to finish on its own (and be kept). The last caller to leave one that still waits for a thread cancels it.
 */
@OptIn(DelicateCoroutinesApi::class)
private suspend fun sharedLookup(
    name: String,
    ipv6: Boolean,
): List<TcpAddress> {
    val key = name to ipv6
    val test = blockingLookupForTest
    val caching = test == null || cacheTtlForTest != null
    var made: Lookup? = null
    val lookup =
        lookupLock.withLock {
            if (caching) {
                lookupCache[key]?.let { c -> if (c.fresh()) return c.answer.getOrThrow() else lookupCache.remove(key) }
            }
            val generation = lookupGeneration
            val joined = lookupsInFlight.getOrPut(key) { Lookup().also { made = it } }
            made?.let { new ->
                new.answer =
                    GlobalScope.async(if (ipv6) lookupDispatcherV6 else lookupDispatcherV4, CoroutineStart.LAZY) {
                        var answer: Result<List<TcpAddress>>? = null
                        try {
                            // from here on the last caller to leave does not end it: its answer may be kept, and it is joined
                            lookupLock.withLock {
                                if (new.callers == 0) throw CancellationException("nobody waits for the lookup")
                                new.running = true
                            }
                            (test?.invoke(name, ipv6) ?: platformResolveFamily(name, ipv6)).also { answer = Result.success(it) }
                        } catch (e: Throwable) {
                            if (e !is CancellationException) answer = Result.failure(e)
                            throw e
                        } finally {
                            lookupLock.withLock {
                                if (lookupsInFlight[key] === new) lookupsInFlight.remove(key)
                                answer?.takeIf { caching && lookupGeneration == generation }?.let { a -> keep(key, a) }
                            }
                        }
                    }
            }
            joined.callers++
            joined
        }
    made?.answer?.start()
    try {
        return lookup.answer.await()
    } catch (e: CancellationException) {
        val abandoned =
            lookupLock.withLock {
                (--lookup.callers == 0 && !lookup.running).also {
                    if (it && lookupsInFlight[key] === lookup) lookupsInFlight.remove(key)
                }
            }
        if (abandoned) lookup.answer.cancel()
        throw e
    }
}

/** Keeps [answer] for its TTL (under [lookupLock]). */
private fun keep(
    key: Pair<String, Boolean>,
    answer: Result<List<TcpAddress>>,
) {
    val positive = answer.getOrNull()?.isNotEmpty() == true
    val ttls = cacheTtlForTest ?: lookupTtl
    val ttl = if (positive) ttls.positiveSeconds else ttls.negativeSeconds
    if (ttl == 0L) return
    lookupCache.remove(key)
    while (lookupCache.size >= MAX_CACHED) lookupCache.remove(lookupCache.keys.first())
    lookupCache[key] = Cached(answer, ttl)
}

/** The lookups in flight (tests). */
internal suspend fun lookupsInFlightForTest(): Int = lookupLock.withLock { lookupsInFlight.size }

/**
 * The platform's blocking lookup of one family of [name] (port 0): `ksl_resolve` ([KslNet.resolve]); on the JVM the
 * JDK's resolver where the application replaced it. Empty for none of that family; an [IOException] when it failed.
 */
internal expect fun platformResolveFamily(
    name: String,
    ipv6: Boolean,
): List<TcpAddress>

/** [platformResolveFamily] through `ksl_resolve`, or null when the native library cannot be used. */
internal fun kslResolveFamily(
    name: String,
    ipv6: Boolean,
): List<TcpAddress>? {
    if (!KslNet.available()) return null
    val found = KslNet.resolve(name, ipv6) ?: throw IOException("Failed to resolve ${if (ipv6) "AAAA" else "A"} of $name")
    return found.map { TcpAddress(it.bytes, 0, it.scopeId) }
}

/**
 * The platform's blocking resolution of [name] for [port]: `getAllByName` or `getaddrinfo`. With [numericHost], [name]
 * is an address literal that must not be looked up (`AI_NUMERICHOST`; on the JVM a literal parse), and an invalid one
 * fails with an [IOException].
 */
internal expect fun platformResolveTcp(
    name: String,
    port: Int,
    numericHost: Boolean,
): List<TcpAddress>
