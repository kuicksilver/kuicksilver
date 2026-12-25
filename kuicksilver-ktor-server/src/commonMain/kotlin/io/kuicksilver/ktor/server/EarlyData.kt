// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.request.ApplicationRequest
import io.ktor.util.AttributeKey
import io.ktor.utils.io.ByteReadChannel
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3ResponseWriter
import io.kuicksilver.http3.Http3ServerRequest
import io.kuicksilver.http3.Http3Stream
import io.kuicksilver.quic.StreamPriority
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

internal val ReceivedEarlyKey: AttributeKey<Boolean> = AttributeKey("io.kuicksilver.ktor.server.ReceivedEarly")

/**
 * The request field a gateway sets on a request it forwarded before its client's handshake completed (RFC 8470 section
 * 5.1); any instance or value counts as "1".
 */
internal const val EARLY_DATA_FIELD: String = "Early-Data"

/**
 * True when this request may be a replay of early data (RFC 9846 section 8): an HTTP/3 request that arrived in 0-RTT and
 * runs before the handshake completed (`http3 { earlyData { enabled } }`, ADR-0015), or a request over HTTP/1.1, HTTP/2
 * or HTTP/3 that a gateway marked with `Early-Data` because it received it in early data on a previous hop (RFC 8470
 * section 5.1). Only requests the `http3 { earlyData { policy } }` policy declares replayable (GET, HEAD and OPTIONS by
 * default) get here so marked, over every protocol: any other request with `Early-Data` is answered with `425 Too Early` without reaching the
 * application, since waiting for this hop's handshake cannot make it safe. The engine never adds `Early-Data` itself.
 */
@ExperimentalKuicksilverApi
public val ApplicationRequest.receivedEarly: Boolean get() = call.attributes.getOrNull(ReceivedEarlyKey) ?: false

/**
 * Whether the `http3 { earlyData { policy } }` policy declares a request over HTTP/1.1 or HTTP/2 replayable, as it is asked
 * for one over HTTP/3: a request a gateway forwarded from early data runs only then (RFC 8470 section 5.1). A policy that
 * throws has not declared it so. [fields] are the request's, in any case; [path] its path and query; [remote] the client's
 * address ([clientAddress]: behind a PROXY protocol header the one it names).
 */
@OptIn(ExperimentalKuicksilverApi::class)
internal fun KuicksilverApplicationEngine.declaredReplayable(
    method: String,
    scheme: String?,
    authority: String?,
    path: String?,
    fields: List<Pair<String, String>>,
    protocol: String? = null,
    remote: () -> InetSocketAddress?,
): Boolean =
    try {
        configuration.http3.earlyData.policy
            .replayable(TcpRequestForPolicy(method, scheme, authority, path, protocol, fields, remote))
    } catch (e: Exception) {
        log.debug("the early-data policy failed for a request marked Early-Data, which gets 425: $e")
        false
    }

/**
 * A request over TCP as the early-data policy sees one ([declaredReplayable]): its head. It has no stream of its own, no
 * content to read before it was decided, and is answered by nobody but the engine.
 */
@OptIn(ExperimentalKuicksilverApi::class)
private class TcpRequestForPolicy(
    override val method: String,
    override val scheme: String?,
    override val authority: String?,
    override val path: String?,
    override val protocol: String?,
    fields: List<Pair<String, String>>,
    private val remote: () -> InetSocketAddress?,
) : Http3ServerRequest {
    override val streamId: Long get() = 0

    override val receivedEarly: Boolean get() = true

    override val headers: Http3Headers = Http3Headers(fields.map { (name, value) -> name.lowercase() to value })

    override val body: ByteReadChannel get() = ByteReadChannel.Empty

    override val trailers: Deferred<Http3Headers?> get() = CompletableDeferred(value = null)

    override val priority: StateFlow<StreamPriority> = MutableStateFlow(StreamPriority())

    override val remoteAddress: InetSocketAddress get() = remote() ?: notHere()

    override suspend fun sendInformational(
        status: Int,
        headers: Http3Headers,
    ): Unit = notHere()

    override suspend fun respond(
        status: Int,
        headers: Http3Headers,
        priority: StreamPriority?,
    ): Http3ResponseWriter = notHere()

    override suspend fun acceptConnect(headers: Http3Headers): Http3Stream = notHere()

    override fun reset(code: Long): Unit = notHere()

    private fun notHere(): Nothing = throw UnsupportedOperationException("an early-data policy decides from the request's head")
}
