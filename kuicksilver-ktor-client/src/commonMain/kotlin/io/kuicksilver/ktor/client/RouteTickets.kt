// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.kuicksilver.tls.SessionCache
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * What tells one proxy route's tickets from another's: the [proxy] (its scheme, host and port, or its URI Template) and the
 * user and password sent to it, all by value, so a resolver that builds equal [ProxyCredentials] for every answer stays on
 * one route. The connection pools go by the credentials' instance instead (`ResolvedProxy.routeKey`). [toString] shows no
 * password.
 */
internal data class TicketRoute(
    val proxy: String,
    val credentials: ProxyCredentials?,
)

/**
 * The TLS session tickets that origins give the connections inside proxy tunnels: one [SessionCache] per proxy route
 * ([TicketRoute]), never the direct connections'. RFC 9846 appendix C.4: "Client applications SHOULD NOT offer tickets
 * across connections that are meant to be uncorrelated": a ticket that another route got would let the origin link the
 * proxied connection that resumes it to the client's own address, or to the connections through another proxy.
 *
 * The [MAX_ROUTES] routes used last are kept (a resolver may name a new proxy, or new credentials, for every request);
 * the tickets of a route that is dropped are released with it. A connection that still uses the cache of a dropped route,
 * or of a closed instance, resumes nothing and stores nothing.
 */
internal class RouteTickets {
    private val lock = Mutex()
    private val routes = LinkedHashMap<TicketRoute, SessionCache>() // least recently used first
    private var closed = false

    /** The cache of [route], made on its first use. */
    suspend fun of(route: TicketRoute): SessionCache {
        val dropped = ArrayList<SessionCache>()
        val cache =
            lock.withLock {
                val cache = routes.remove(route) ?: SessionCache()
                if (closed) {
                    dropped += cache
                } else {
                    routes[route] = cache
                    while (routes.size > MAX_ROUTES) dropped += checkNotNull(routes.remove(routes.keys.first()))
                }
                cache
            }
        release(dropped)
        return cache
    }

    /** The number of tickets kept, over every route. */
    suspend fun size(): Int = lock.withLock { routes.values.toList() }.sumOf { it.size() }

    /** Releases every ticket, those stored later too: the engine is gone. */
    suspend fun close() {
        val all =
            lock.withLock {
                closed = true
                routes.values.toList().also { routes.clear() }
            }
        release(all)
    }

    /** Not cancellable: nothing else knows these caches any more, and the tickets in them are native memory. */
    private suspend fun release(caches: List<SessionCache>) {
        if (caches.isEmpty()) return
        withContext(NonCancellable) {
            releasingForTest?.invoke()
            caches.forEach { it.close() }
        }
    }

    /** Test hook: runs before dropped caches are closed, in place of a wait for one that a connection is using. */
    internal var releasingForTest: (suspend () -> Unit)? = null

    /** Tests: the cache of [route], null when it has none. */
    internal suspend fun peekForTest(route: TicketRoute): SessionCache? = lock.withLock { routes[route] }

    companion object {
        /** Proxy routes whose tickets are kept, each up to [SessionCache.DEFAULT_MAX_ENTRIES] of them. */
        const val MAX_ROUTES: Int = 16
    }
}
