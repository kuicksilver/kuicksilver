// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.http.HttpProtocolVersion
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.application.ApplicationCall
import io.ktor.util.logging.Logger
import io.kuicksilver.annotations.ExperimentalKuicksilverApi

/**
 * Hears the server engine's connections and requests over HTTP/1.1, HTTP/2 and HTTP/3 (docs/guide/observability.md, "Observability");
 * set it with `configure { observability { eventListener = ... } }`. Every method has an empty default. A connection reports
 * [connectionOpened] once its TLS handshake (HTTP/1.1, HTTP/2) or QUIC handshake (HTTP/3) completed, and [connectionClosed] when
 * the engine is done with it; each request reports [requestStarted] before the application's pipeline and [requestEnded]
 * after it.
 *
 * The address of a connection's event is its transport peer's: on a connector with the PROXY protocol
 * ([ProxyProtocolConfig]) the proxy's, in [connectionOpened], [connectionClosed], [tlsHandshakeFailed] and [connectionRefused]
 * alike, so the events of one connection carry one address. The client the PROXY header names is in [requestStarted] and
 * [requestEnded]: `call.request.origin`, and the whole header as `call.request.proxyHeader`. For a handshake that failed it is in the
 * application log's debug line.
 *
 * Callbacks run on the engine's coroutines and must return quickly; an exception out of one (a CancellationException
 * included) is logged as a warning on the application's log and otherwise ignored.
 */
@ExperimentalKuicksilverApi
public abstract class KuicksilverServerEventListener {
    /**
     * A client connected over [protocol] (`HTTP_1_1`, `HTTP_1_0` for plain connectors alike, `HTTP_2_0`, or `HTTP_3_0`) from
     * [remote]: after the TLS handshake for HTTP/1.1 and HTTP/2 (ALPN `h2`), at `accept` for HTTP/3, which with `http3 { earlyData { enabled } }` is when 0-RTT was accepted,
     * before the handshake completes (the client is not authenticated yet). On a PROXY protocol connector [remote] is the TCP
     * peer, the proxy.
     */
    public open fun connectionOpened(
        protocol: HttpProtocolVersion,
        remote: InetSocketAddress?,
    ) {}

    /** The connection from [remote] (as in [connectionOpened]) over [protocol] is over. */
    public open fun connectionClosed(
        protocol: HttpProtocolVersion,
        remote: InetSocketAddress?,
    ) {}

    /**
     * A TCP client from [remote] (the TCP peer: the proxy on a PROXY protocol connector) failed its TLS handshake with [cause];
     * it never became a connection.
     */
    public open fun tlsHandshakeFailed(
        remote: InetSocketAddress?,
        cause: Throwable,
    ) {}

    /**
     * A client from [remote] was refused before it became a connection, for [reason]. For TCP the refusal comes right after
     * `accept`, before the TLS handshake, so whether the client would have spoken HTTP/1.1 or HTTP/2 is not known and
     * [protocol] is `HTTP_1_1`; the socket is closed at once. Reasons: `per-IP limit` (the address holds
     * `tcp { maxConnectionsPerIp }` connections already), `HTTP/2 repeat offender` (the address serves an
     * `http2 { repeatOffenderPenalty }`; on a PROXY protocol connector, the client its header names, while [remote] stays the TCP
     * peer, the proxy), `PROXY protocol untrusted
     * source` (a PROXY protocol connector's peer outside its `trustedSources`) and `PROXY protocol header` (no valid PROXY
     * protocol header within its limits; reported after the header was read, so [remote] is the TCP peer). A connector at `tcp { maxConnections }` refuses no one: it stops accepting and the OS
     * backlog holds new clients, so they are not reported here.
     *
     * For HTTP/3 [protocol] is `HTTP_3_0` and the QUIC endpoint reports its refusals before a connection exists
     * (`ConnectionListener.onRefused`, at most `ConnectionListener.MAX_REFUSALS_REPORTED_PER_SECOND` a second per endpoint
     * loop), on the loop's thread: `per-IP limit` (`http3 { endpoint { maxConnectionsPerIp } }`), `connection limit`
     * (`maxConnections`), `accept queue full` (`acceptQueue`), `shutting down`, `admission policy` (the
     * `http3 { endpoint { admission } }` policy dropped or refused the client, and every new client under
     * `Http3Advertising.Drain`) and `QUIC invalid token` (its Retry token did not validate). A Retry or a Version
     * Negotiation packet asks the client to come back and is no refusal. For HTTP/3 [remote] is the address the datagram
     * claims, not a validated one: it must not drive a block of that address on its own.
     */
    public open fun connectionRefused(
        protocol: HttpProtocolVersion,
        remote: InetSocketAddress?,
        reason: String,
    ) {}

    /** [call] arrived over [protocol] and enters the application's pipeline. */
    public open fun requestStarted(
        protocol: HttpProtocolVersion,
        call: ApplicationCall,
    ) {}

    /**
     * [call] left the pipeline: `call.response.status()` holds what was answered, or 499 for a call cancelled before a
     * response was written for it (nginx's "client closed request"; it is never sent) and 500 for one that failed so; [cause] is the
     * pipeline's failure, if any. A call that could not be completed has one: cancelled under its handler (the client reset the stream or went
     * away, the server stopped), or failed after its response was committed (since 0.3.0: a streamed response
     * the client cut or stopped taking, or whose content did not match its Content-Length). An exception the application threw before it answered, which Ktor answered with an error status, is not one,
     * nor is any cancellation of a WebTransport call whose handler returned and whose session ended cleanly (a
     * WT_CLOSE_SESSION or FIN from either side), whatever cancelled the engine's close (the client leaving during it, the
     * handler's own cancellation): such a call ends without a cause. One whose session ended abruptly (the connection
     * lost, the CONNECT stream reset or stopped) ends with a cancellation as the cause: the call's own, or one that
     * carries how the session ended.
     */
    public open fun requestEnded(
        protocol: HttpProtocolVersion,
        call: ApplicationCall,
        cause: Throwable?,
    ) {}
}

/** The engine's [KuicksilverServerEventListener], never failing a connection or a request (an exception is logged). */
@OptIn(ExperimentalKuicksilverApi::class)
internal class ServerEvents(
    val listener: KuicksilverServerEventListener?,
    val log: Logger,
) {
    inline fun emit(
        what: String,
        call: KuicksilverServerEventListener.() -> Unit,
    ) {
        val l = listener ?: return
        try {
            l.call()
        } catch (e: Throwable) {
            // a CancellationException too: the callbacks are not suspending, so it is the listener's bug, and rethrowing it
            // would end the HTTP/3 accept loop or a connection's handler as if they were cancelled
            runCatching { log.warn("Kuicksilver server event listener failed in $what", e) }
        }
    }
}
