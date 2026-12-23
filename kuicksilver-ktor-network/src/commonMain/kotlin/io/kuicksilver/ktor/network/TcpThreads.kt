// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO

/**
 * The threads of the TCP sockets. They are views of `Dispatchers.IO` with limits of their own (`limitedParallelism`), so they
 * take threads from its pool but are not counted among its 64. An application may block all of those (server handlers
 * over JDBC, a handler that reads its request's body with a blocking stream), and what it blocks them for may be the very
 * bytes, or the end of the connection, that only these loops deliver.
 */
internal object TcpThreads {
    /** The read and write loops of every socket: they never block (a socket that is not ready suspends in its selector). */
    val loops: CoroutineDispatcher = Dispatchers.IO.limitedParallelism(LOOPS, "ksl-tcp")

    /**
     * The threads of one selector: its selection loop blocks one of them for as long as it selects, and the other is for
     * whatever else runs in the selector's scope, which does not block.
     */
    fun ofOneSelector(): CoroutineDispatcher = Dispatchers.IO.limitedParallelism(2, "ksl-tcp-selector")

    /** As many as plain `Dispatchers.IO` has. */
    private const val LOOPS = 64
}
