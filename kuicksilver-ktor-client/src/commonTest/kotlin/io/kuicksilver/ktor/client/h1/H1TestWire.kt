// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.h1

import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.http.HttpProtocolVersion
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.SocketAddress
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.ReaderJob
import io.ktor.utils.io.WriterJob
import io.kuicksilver.ktor.client.EngineEvents
import io.kuicksilver.ktor.client.KuicksilverEngineConfig
import io.kuicksilver.ktor.client.KuicksilverEventListener
import io.kuicksilver.quic.KuicksilverLogger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.io.Buffer
import kotlinx.io.IOException
import kotlinx.io.Sink
import kotlin.coroutines.CoroutineContext
import kotlin.test.assertNull

/** What an in-memory HTTP/1.1 connection sends ([toServer]) and receives ([fromServer]); the test plays the server. */
internal class Wire(
    val toServer: ByteChannel = ByteChannel(),
    val fromServer: ByteChannel = ByteChannel(),
)

/** The socket under a connection whose channels the test drives; closing it ends them, as a real socket's close does. */
internal class NoSocket(
    private val wire: Wire,
) : Socket {
    override val socketContext: Job = Job()
    override val coroutineContext: CoroutineContext get() = socketContext
    override val localAddress: SocketAddress = InetSocketAddress("127.0.0.1", 1)
    override val remoteAddress: SocketAddress = InetSocketAddress("127.0.0.1", 2)

    override fun attachForReading(channel: ByteChannel): WriterJob = error("not a real socket")

    override fun attachForWriting(channel: ByteChannel): ReaderJob = error("not a real socket")

    override fun close() {
        wire.toServer.cancel(null)
        wire.fromServer.cancel(null)
        socketContext.cancel()
    }
}

/**
 * What a connection writes to a server that takes [takes] bytes and then reads no more: a flush past them waits until the
 * connection ends ([socket]). In memory alone a server that read the head has taken what was written behind it as well.
 */
@OptIn(InternalAPI::class)
internal class StoppedReader(
    private val server: ByteChannel,
    private val takes: Long,
    socket: Job,
) : ByteWriteChannel {
    private val buffer = Buffer()
    private var taken = 0L
    private val ended = CompletableDeferred<Unit>()

    init {
        socket.invokeOnCompletion { cancel(null) }
    }

    override val isClosedForWrite: Boolean get() = ended.isCompleted
    override val closedCause: Throwable? get() = server.closedCause
    override val writeBuffer: Sink get() = if (ended.isCompleted) throw IOException("the connection is closed") else buffer

    override suspend fun flush() {
        taken += buffer.size
        if (taken > takes) ended.await()
        server.writeBuffer.transferFrom(buffer)
        server.flush()
    }

    override suspend fun flushAndClose() = cancel(null)

    override fun cancel(cause: Throwable?) {
        ended.completeExceptionally(cause ?: IOException("the connection is closed"))
        server.cancel(cause)
    }
}

/**
 * One exchange of [data] through [H1Pool.execute] on [wire] (cleartext allowed), as a pooled connection when [reused];
 * the call ends when it returns.
 */
internal suspend fun TestScope.exchange(
    wire: Wire,
    data: HttpRequestData,
    reused: Boolean = false,
): HttpResponseData = exchange(wire, data, reused) { it }

/** [exchange], with the call kept open while [block] uses the response (reads its body). */
internal suspend fun <T> TestScope.exchange(
    wire: Wire,
    data: HttpRequestData,
    reused: Boolean = false,
    events: EngineEvents = EngineEvents(null, KuicksilverLogger.None),
    block: suspend (HttpResponseData) -> T,
): T {
    val selector = SelectorManager(Dispatchers.IO)
    val pool = H1Pool(KuicksilverEngineConfig(), selector, events)
    pool.cleartextPermitted = { true }
    // the test plays an HTTP/1.1 server the client has met before: no first-contact probe (RFC 9112 section 6.1)
    pool.knowsHttp11ForTest(data)
    val call = Job()
    try {
        val conn = H1Connection(NoSocket(wire), null, wire.fromServer, wire.toServer, "test")
        return block(pool.execute(data, coroutineContext + call, H1Pool.Opened(conn, reused)))
    } finally {
        call.cancel()
        selector.close()
    }
}

/**
 * A pool with one connection on [wire], of [route], handed to [execute]; [released] lists connectionReleased's `kept`,
 * [retries] the causes of the repeats. A request to the URL [route] names ([routeKeyOf]) finds that connection in the
 * pool once it is released ([H1Pool.execute] without a connection).
 */
internal class Pooled(
    val wire: Wire,
    selector: SelectorManager,
    val route: String = "r",
    config: KuicksilverEngineConfig = KuicksilverEngineConfig(),
    /** The bytes the server takes before it stops reading; null: all. */
    takes: Long? = null,
) {
    val released = mutableListOf<Boolean>()
    val retries = mutableListOf<Throwable>()

    /** The first connectionReleased's `kept`. */
    val firstRelease = CompletableDeferred<Boolean>()

    /** Runs in connectionReleased, right after the connection went where it goes. */
    var onReleased: (kept: Boolean) -> Unit = {}
    val h1 =
        H1Pool(
            config,
            selector,
            EngineEvents(
                object : KuicksilverEventListener() {
                    override fun connectionReleased(
                        request: HttpRequestData,
                        protocol: HttpProtocolVersion,
                        kept: Boolean,
                    ) {
                        released += kept
                        firstRelease.complete(kept)
                        onReleased(kept)
                    }

                    override fun retry(
                        request: HttpRequestData,
                        attempt: Int,
                        cause: Throwable,
                    ) {
                        retries += cause
                    }
                },
                KuicksilverLogger.None,
            ),
        ).also { it.cleartextPermitted = { true } }
    private val socket = NoSocket(wire)
    val conn =
        H1Connection(
            socket,
            null,
            wire.fromServer,
            if (takes == null) wire.toServer else StoppedReader(wire.toServer, takes, socket.socketContext),
            route,
        )
    val call = Job()

    /** [conn] is open and counted, as if the caller had opened it. */
    suspend fun adopt() {
        assertNull(h1.pool.acquire(route))
        h1.pool.adopt(conn)
    }

    suspend fun execute(
        data: HttpRequestData,
        context: CoroutineContext,
        reused: Boolean = false,
    ): HttpResponseData {
        if (conn.pool == null) adopt()
        return h1.execute(data, context + call, H1Pool.Opened(conn, reused))
    }
}

internal fun TestScope.pooled(
    route: String = "r",
    config: KuicksilverEngineConfig = KuicksilverEngineConfig(),
    takes: Long? = null,
    block: suspend Pooled.() -> Unit,
): Job =
    launch {
        val selector = SelectorManager(Dispatchers.IO) // H1Pool wants one; nothing here selects on it
        val p = Pooled(Wire(), selector, route, config, takes)
        try {
            p.block()
        } finally {
            p.call.cancel()
            selector.close()
        }
    }
