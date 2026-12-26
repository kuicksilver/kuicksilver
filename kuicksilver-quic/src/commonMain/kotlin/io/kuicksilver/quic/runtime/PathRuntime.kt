// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.runtime

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.PathFailureReason
import io.kuicksilver.quic.PathId
import io.kuicksilver.quic.PathState
import io.kuicksilver.quic.QuicPath
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.concurrent.Volatile

/** A [QuicPath] of the coroutine runtime: a socket ([io], null for the endpoint's own) and the core path it feeds. */
@OptIn(ExperimentalKuicksilverApi::class)
internal class PathRuntime(
    private val conn: ConnectionRuntime,
    private val loop: EndpointLoop,
    override val id: PathId,
    override val localAddress: InetSocketAddress,
    internal val io: DatagramIo?,
    remote: InetSocketAddress,
) : QuicPath {
    init {
        if (io != null) loop.pathSocketAdded(io) // before the path can carry a datagram: the loop's flush may now suspend
    }

    internal val stateFlow = MutableStateFlow(conn.core.pathState(id))
    override val state: StateFlow<PathState> get() = stateFlow

    /** This path's own peer address, as the loop last saw it (a handshake-time rebinding moves it); kept once the path is gone. */
    @Volatile internal var remote: InetSocketAddress = remote
    override val remoteAddress: InetSocketAddress get() = remote

    /** Completed by the next PathValidated / PathFailed event for this path, or with the connection's reason once that ended. */
    internal var validation = CompletableDeferred<Boolean>()

    /** Why the last validation failed (set on the loop, before [validation] completes with false); null while none did. */
    @Volatile internal var failureReason: PathFailureReason? = null

    /** Set before [PathEvent.SocketLost][io.kuicksilver.quic.PathEvent.SocketLost] is reported for this path, once. Written on the loop, read anywhere. */
    @Volatile internal var socketLost = false

    /** [closeIo] ran. Loop dispatcher only. */
    private var ioClosed = false

    /** Closes [io], once, if this path has its own socket; a close that throws changes nothing ([EndpointLoop.closeSocket]). Loop dispatcher only. */
    internal fun closeIo() {
        val socket = io ?: return
        if (ioClosed) return
        ioClosed = true
        loop.closeSocket(socket)
        loop.forgetDefunct(socket) // a lost path socket is not remembered past its path
    }

    /** The receive coroutine of [io]; null for the endpoint's own socket. */
    internal var receiver: Job? = null

    override suspend fun probe(): Boolean {
        val d =
            withContext(loop.dispatcher) {
                conn.throwIfEnded() // no event would complete a validation started now
                if (validation.isCompleted) validation = CompletableDeferred()
                failureReason = null
                conn.core.probePath(id, loop.now())
                // the core's state: Validating, or Validated while a server's path waits for a peer ID before its challenge can leave
                stateFlow.value = conn.core.pathState(id)
                loop.flush(conn.core)
                validation
            } // a validated path is re-validated
        return d.await()
    }

    override suspend fun switchTo() {
        withContext(loop.dispatcher) {
            conn.throwIfEnded()
            conn.core.switchPath(id, loop.now())
            loop.flush(conn.core)
        }
    }

    /**
     * IllegalStateException on the active path. Otherwise the loop closes the path: it checks again there (a migration may
     * have made it active meanwhile, then nothing happens) before it touches the socket.
     */
    override fun close() {
        if (stateFlow.value == PathState.Closed) return
        check(id != conn.activePathId) { "the active path cannot be closed" }
        loop.scope.launch { if (conn.core.path.id != id) conn.closePath(this@PathRuntime) }
    }

    override fun toString(): String = "QuicPath(${id.value}, $localAddress -> $remoteAddress, ${stateFlow.value})"
}
