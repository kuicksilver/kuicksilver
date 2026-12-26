// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.tls.RuntimeSeams
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.selects.select
import kotlinx.io.IOException
import kotlin.coroutines.EmptyCoroutineContext

/**
 * The name lookups of `connect` and of the bind addresses, off the caller's thread. On Kotlin/Native a lookup is
 * `getaddrinfo`, which blocks its thread for as long as the resolver takes, and no deadline interrupts it (on the JVM and
 * Android the name was looked up when the `InetSocketAddress` was built). So it runs on [MAX_IN_FLIGHT] threads of
 * `Dispatchers.IO` at most, and the caller waits cancellably: whoever gives up returns at once, a lookup already running ends
 * on its own and its answer is dropped, and one still waiting for a thread never runs.
 *
 * With a test's [RuntimeSeams] a lookup runs on the test's dispatcher instead: its time must not pass while the lookup works.
 */
internal object AddressLookup {
    const val MAX_IN_FLIGHT = 16
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO.limitedParallelism(MAX_IN_FLIGHT))

    /**
     * What [lookup] gives for [address], or what it throws; [EndpointClosing][QuicException.EndpointClosing] as soon as
     * [closed] completes meanwhile. [seams]: a test's dispatcher, by default the one in the caller's context.
     */
    suspend fun find(
        address: InetSocketAddress,
        closed: CompletableDeferred<Unit>? = null,
        seams: RuntimeSeams? = null,
        lookup: (InetSocketAddress) -> ByteArray?,
    ): ByteArray? {
        // the failure as a value: the exception itself reaches the caller, not a copy made for its stack trace
        val test = seams ?: currentCoroutineContext()[RuntimeSeams]
        val answer = scope.async(test?.let { it + it.dispatcher } ?: EmptyCoroutineContext) { runCatching { lookup(address) } }
        try {
            val found: Result<ByteArray?>? =
                select {
                    closed?.onAwait { null }
                    answer.onAwait { it }
                }
            return (found ?: throw QuicException.EndpointClosing()).getOrThrow()
        } finally {
            answer.cancel()
        }
    }

    /**
     * The address a socket binds to, as an IP literal: [local] itself when it has its bytes, else its name looked up once. A
     * name that does not resolve is an `IOException` naming it, with the resolver's failure as its cause.
     */
    suspend fun bindAddress(local: InetSocketAddress): InetSocketAddress {
        if (local.ipBytesNoDns() != null) return local
        val bytes =
            try {
                find(local, lookup = KslDatagramIo.addressResolver)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                throw IOException("the bind address $local could not be resolved to an IP address", e)
            } ?: throw IOException("the bind address $local could not be resolved to an IP address")
        return InetSocketAddress(ipText(bytes), local.port)
    }
}
