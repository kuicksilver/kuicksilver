// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import io.kuicksilver.annotations.ExperimentalKuicksilverApi

/**
 * A snapshot of an endpoint's stateless work, admission outcomes and connection lifecycle; every counter counts since the
 * endpoint started. `QuicEndpoint.stats` sums it over every loop of the endpoint (docs/guide/quic.md, "Observability").
 * The loops keep plain counters, so taking a snapshot allocates this object only and costs nothing per packet; values are
 * read without a lock and may lag the loops by a few events.
 */
public class EndpointStats internal constructor(
    /** Initials discarded by the endpoint: queue overflow, reflective source ports, [AdmissionDecision.Drop] and connections that could not be set up. */
    public val initialsDropped: Long,
    /** Retry packets sent (RFC 9000 section 8.1.2). */
    public val retriesSent: Long,
    /** Initials whose Retry token was forged or expired, answered with INVALID_TOKEN (RFC 9000 section 8.1.3). */
    public val invalidTokens: Long,
    /** Version Negotiation packets sent (RFC 9000 section 6). */
    public val versionNegotiations: Long,
    /** Stateless Reset packets sent (RFC 9000 section 10.3). */
    public val statelessResets: Long,
    /** Stateless answers (Retry, Version Negotiation, Stateless Reset, INVALID_TOKEN or CONNECTION_REFUSED close) withheld by the per-address or total rate limit. */
    public val statelessRateLimited: Long,
    /** [AdmissionDecision.Retry] returned for an attempt whose Retry token validated the address, or an exception out of [ConnectionAdmission.admit]; each one was dropped. */
    public val admissionContractViolations: Long,
    /**
     * Connections this endpoint created so far: client connections opened, plus server connections admitted whose first
     * Initial decrypted (a forged or corrupted Initial creates none and counts in [datagramsDroppedUndecryptable][EndpointStats.datagramsDroppedUndecryptable]); closed
     * ones still count.
     */
    public val connectionsCreated: Long = 0,
    /** Connections the endpoint holds now, in any state until their closing period ends. */
    @property:ExperimentalKuicksilverApi
    public val connectionsActive: Long = 0,
    /** Server connections handed to `accept()` (at handshake completion, or at 0-RTT acceptance). */
    @property:ExperimentalKuicksilverApi
    public val connectionsAccepted: Long = 0,
    /**
     * Client attempts refused because the accept queue was full: at the Initial with a stateless CONNECTION_REFUSED, or at
     * handshake completion (`QuicEndpointConfig.acceptQueue`).
     */
    @property:ExperimentalKuicksilverApi
    public val connectionsRefusedAcceptQueue: Long = 0,
    /** Client attempts the [ConnectionAdmission] policy dropped or refused ([AdmissionDecision.Drop], [AdmissionDecision.Close]). */
    @property:ExperimentalKuicksilverApi
    public val connectionsRefusedAdmission: Long = 0,
    /** Client attempts refused by the hard limits `maxConnections` and `maxConnectionsPerIp`: with a stateless CONNECTION_REFUSED, under the stateless rate limits. */
    @property:ExperimentalKuicksilverApi
    public val connectionsRefusedLimits: Long = 0,
    /** Client attempts refused with CONNECTION_REFUSED because the endpoint is shutting down (`QuicEndpoint.shutdown`). */
    @property:ExperimentalKuicksilverApi
    public val connectionsRefusedShutdown: Long = 0,
    /** Handshakes completed, client and server connections alike. */
    @property:ExperimentalKuicksilverApi
    public val handshakesCompleted: Long = 0,
    /** Connections that ended before their handshake completed because `QuicConfig.handshakeTimeout` (or the idle timeout) ran out. */
    @property:ExperimentalKuicksilverApi
    public val handshakesFailedTimeout: Long = 0,
    /** Connections that ended before their handshake completed with a TLS alert, ours or the peer's (code `0x0100 + alert`): a certificate, ALPN or version problem. */
    @property:ExperimentalKuicksilverApi
    public val handshakesFailedTls: Long = 0,
    /** Connections that ended before their handshake completed for any other reason: a refusal, a transport error, a close by either side. */
    @property:ExperimentalKuicksilverApi
    public val handshakesFailedOther: Long = 0,
    /** Client connections that sent 0-RTT (a resumed ticket that allowed early data). */
    @property:ExperimentalKuicksilverApi
    public val zeroRttOffered: Long = 0,
    /** Connections whose 0-RTT was accepted: client connections the server accepted, server connections that accepted the client's. */
    @property:ExperimentalKuicksilverApi
    public val zeroRttAccepted: Long = 0,
    /** Client connections whose 0-RTT the server rejected. */
    @property:ExperimentalKuicksilverApi
    public val zeroRttRejected: Long = 0,
    /** UDP datagrams received on the endpoint's sockets (a migrating client's extra sockets included). */
    @property:ExperimentalKuicksilverApi
    public val datagramsReceived: Long = 0,
    /**
     * UDP datagrams the endpoint's sockets sent, stateless answers included; those the system refused are not among them but in
     * [datagramsDroppedSocket][EndpointStats.datagramsDroppedSocket].
     */
    @property:ExperimentalKuicksilverApi
    public val datagramsSent: Long = 0,
    /**
     * Datagrams the sockets did not take: a send that failed (see [sendFailures][EndpointStats.sendFailures]) or took only part of a
     * batch, and single datagrams the system refused (a filter, an unreachable route, a local address that left this host, a size
     * above the MTU the system knows); loss recovery repairs them.
     */
    @property:ExperimentalKuicksilverApi
    public val datagramsDroppedSocket: Long = 0,
    /** Datagrams dropped because a bounded queue was full: the Initial admission queue (`expert { initialAdmissionQueue }`) or a loop's queue of datagrams forwarded by another loop. */
    @property:ExperimentalKuicksilverApi
    public val datagramsDroppedQueue: Long = 0,
    /** Datagrams that did not parse as QUIC, and client Initials whose protection did not verify (no state is kept for them). */
    @property:ExperimentalKuicksilverApi
    public val datagramsDroppedUndecryptable: Long = 0,
    /**
     * Datagrams no connection took that got no answer: unknown connection IDs without a Stateless Reset, packets the cheap Initial checks
     * discard, answers withheld by the rate limit, datagrams for a preferred address that went down ([preferredAddressFailures][EndpointStats.preferredAddressFailures]),
     * and those the accelerated socket dropped because they came from an IPv6 link-local address, which it cannot answer.
     */
    @property:ExperimentalKuicksilverApi
    public val datagramsDroppedStateless: Long = 0,
    /** Paths that passed validation (RFC 9000 section 8.2): migrations, NAT rebindings and probes. */
    @property:ExperimentalKuicksilverApi
    public val pathValidations: Long = 0,
    /**
     * Path validations that failed (RFC 9000 section 8.2.4), and probes that gave up with no connection ID to send with
     * ([PathFailureReason.NoSpareConnectionId]), a server's waiting active path included, which stays validated.
     */
    @property:ExperimentalKuicksilverApi
    public val pathValidationFailures: Long = 0,
    /**
     * Exceptions nobody was there to take, counted and logged at [LogLevel.Error] (at most one line a minute per loop and
     * kind) instead of reaching the thread's uncaught-exception handler. Two kinds, and the log line says which: a task of
     * the endpoint's loop or of a protocol on it that failed (none is expected; please report it), and the application's
     * own code that threw where the library called it: a completion handler (`invokeOnCompletion`) on a `Deferred` of a
     * connection, a stream, a message or a session, or the `cancel` of a request body's channel.
     */
    @property:ExperimentalKuicksilverApi
    public val uncaughtFailures: Long = 0,
    /**
     * Socket sends that threw: a batch of which nothing left (a filter, an unreachable route), or a closed socket. Their datagrams
     * count in [datagramsDroppedSocket][EndpointStats.datagramsDroppedSocket], as do single datagrams refused in a batch whose
     * others left, which are not counted here.
     */
    @property:ExperimentalKuicksilverApi
    public val sendFailures: Long = 0,
    /** Exceptions out of a [ConnectionListener] callback or a [KuicksilverLogger]. */
    @property:ExperimentalKuicksilverApi
    public val listenerFailures: Long = 0,
    /** NEW_TOKEN tokens this server issued (RFC 9000 section 8.1.3; `QuicServerConfig.newTokenLifetime`). */
    @property:ExperimentalKuicksilverApi
    public val newTokensIssued: Long = 0,
    /** Client Initials whose NEW_TOKEN token validated the client's address. */
    @property:ExperimentalKuicksilverApi
    public val newTokensAccepted: Long = 0,
    /** Client Initials with a NEW_TOKEN-type token that did not validate (forged, expired, another IP, replayed): treated as no token. */
    @property:ExperimentalKuicksilverApi
    public val newTokensRejected: Long = 0,
    /** ICMP Packet Too Big messages taken as a DPLPMTUD hint (they quoted a packet of a connection's active path; RFC 8899 section 4.6). */
    @property:ExperimentalKuicksilverApi
    public val ptbAccepted: Long = 0,
    /**
     * ICMP Packet Too Big messages ignored: over the 64-a-second budget, below 1200 bytes of payload, or about no packet of
     * ours. With several loops on one shared socket each message is offered to every loop (each counts it, accepted or
     * ignored), and one a loop had no room for (16 waiting) counts here too.
     */
    @property:ExperimentalKuicksilverApi
    public val ptbIgnored: Long = 0,
    /**
     * Times the preferred-address sockets failed (`QuicServerConfig.preferredAddress`; at most once per endpoint): every loop then stops
     * offering the address and closes the connections that had moved there; the endpoint goes on.
     */
    @property:ExperimentalKuicksilverApi
    public val preferredAddressFailures: Long = 0,
    /**
     * Times a QUIC-LB configuration's nonces ran out (`QuicEndpointConfig.loadBalancer`; once per configuration): the endpoint
     * then issues unroutable connection IDs until [QuicEndpoint.updateLoadBalancer] gives it a new configuration (a new key).
     */
    @property:ExperimentalKuicksilverApi
    public val loadBalancerNoncesExhausted: Long = 0,
    /**
     * Tries to reserve the next QUIC-LB nonces that failed: `QuicLbNonceReservation.load` or `advance` threw, or other
     * processes moved the mark at each of a few calls in a row (one failure together). Retried after a back-off counted in
     * receive batches (one, doubling to 1,024, times the loops; about one try a round, nothing drawn meanwhile); once the
     * reserved nonces are used up, the requests in between get unroutable IDs. Not counted as exhaustion.
     */
    @property:ExperimentalKuicksilverApi
    public val loadBalancerReservationFailures: Long = 0,
    /**
     * QUIC-LB nonces drawn and spent unused: their ID hashed to another loop of the group whose pool (1,024 IDs) was full,
     * and it was for a Retry's SCID (which takes no owner exception) or the owner exceptions (65,536 live IDs) were full.
     * Stays near 0 unless the loops issue IDs very unevenly.
     */
    @property:ExperimentalKuicksilverApi
    public val loadBalancerNoncesWasted: Long = 0,
    /**
     * Datagrams the in-process dispatch of `loops > 1` dropped (one socket shared by the loops: Apple, Windows, a caller's
     * `DatagramIo`) because their loop's ring of 512 datagrams was full: it fell behind, and its datagrams are lost rather than holding up the
     * socket's receiver and the other loops. The peers retransmit. Always 0 with one loop or with SO_REUSEPORT (Linux, Android).
     */
    @property:ExperimentalKuicksilverApi
    public val datagramsDispatchDropped: Long = 0,
    /**
     * Datagrams not sent because the socket cannot set Don't Fragment for their destination's address family (no DF, no
     * QUIC: RFC 9000 section 14; [QuicEndpoint.noDontFragmentFamily]); not counted in
     * [datagramsSent][EndpointStats.datagramsSent]. Their path closes, or their connection ends, at once, so their
     * packets leave loss and congestion state with it.
     */
    @property:ExperimentalKuicksilverApi
    public val datagramsSkippedNoDf: Long = 0,
    /**
     * Refusals not reported to `ConnectionListener.onRefused` because the loop had reported
     * `ConnectionListener.MAX_REFUSALS_REPORTED_PER_SECOND` that second already (none without a listener).
     */
    @property:ExperimentalKuicksilverApi
    public val connectionsRefusedUnreported: Long = 0,
) {
    /** Field by field sum: a loop group's endpoint statistics. */
    internal operator fun plus(o: EndpointStats): EndpointStats =
        EndpointStats(
            initialsDropped + o.initialsDropped,
            retriesSent + o.retriesSent,
            invalidTokens + o.invalidTokens,
            versionNegotiations + o.versionNegotiations,
            statelessResets + o.statelessResets,
            statelessRateLimited + o.statelessRateLimited,
            admissionContractViolations + o.admissionContractViolations,
            connectionsCreated + o.connectionsCreated,
            connectionsActive + o.connectionsActive,
            connectionsAccepted + o.connectionsAccepted,
            connectionsRefusedAcceptQueue + o.connectionsRefusedAcceptQueue,
            connectionsRefusedAdmission + o.connectionsRefusedAdmission,
            connectionsRefusedLimits + o.connectionsRefusedLimits,
            connectionsRefusedShutdown + o.connectionsRefusedShutdown,
            handshakesCompleted + o.handshakesCompleted,
            handshakesFailedTimeout + o.handshakesFailedTimeout,
            handshakesFailedTls + o.handshakesFailedTls,
            handshakesFailedOther + o.handshakesFailedOther,
            zeroRttOffered + o.zeroRttOffered,
            zeroRttAccepted + o.zeroRttAccepted,
            zeroRttRejected + o.zeroRttRejected,
            datagramsReceived + o.datagramsReceived,
            datagramsSent + o.datagramsSent,
            datagramsDroppedSocket + o.datagramsDroppedSocket,
            datagramsDroppedQueue + o.datagramsDroppedQueue,
            datagramsDroppedUndecryptable + o.datagramsDroppedUndecryptable,
            datagramsDroppedStateless + o.datagramsDroppedStateless,
            pathValidations + o.pathValidations,
            pathValidationFailures + o.pathValidationFailures,
            uncaughtFailures + o.uncaughtFailures,
            sendFailures + o.sendFailures,
            listenerFailures + o.listenerFailures,
            newTokensIssued + o.newTokensIssued,
            newTokensAccepted + o.newTokensAccepted,
            newTokensRejected + o.newTokensRejected,
            ptbAccepted + o.ptbAccepted,
            ptbIgnored + o.ptbIgnored,
            preferredAddressFailures + o.preferredAddressFailures,
            loadBalancerNoncesExhausted + o.loadBalancerNoncesExhausted,
            loadBalancerReservationFailures + o.loadBalancerReservationFailures,
            loadBalancerNoncesWasted + o.loadBalancerNoncesWasted,
            datagramsDispatchDropped + o.datagramsDispatchDropped,
            datagramsSkippedNoDf + o.datagramsSkippedNoDf,
            connectionsRefusedUnreported + o.connectionsRefusedUnreported,
        )

    /** For logs. */
    @OptIn(ExperimentalKuicksilverApi::class)
    override fun toString(): String =
        "EndpointStats(initialsDropped=$initialsDropped, retriesSent=$retriesSent, invalidTokens=$invalidTokens, " +
            "versionNegotiations=$versionNegotiations, statelessResets=$statelessResets, statelessRateLimited=$statelessRateLimited, " +
            "admissionContractViolations=$admissionContractViolations, connectionsCreated=$connectionsCreated, " +
            "connectionsActive=$connectionsActive, connectionsAccepted=$connectionsAccepted, " +
            "connectionsRefusedAcceptQueue=$connectionsRefusedAcceptQueue, connectionsRefusedAdmission=$connectionsRefusedAdmission, " +
            "connectionsRefusedLimits=$connectionsRefusedLimits, connectionsRefusedShutdown=$connectionsRefusedShutdown, " +
            "handshakesCompleted=$handshakesCompleted, handshakesFailedTimeout=$handshakesFailedTimeout, " +
            "handshakesFailedTls=$handshakesFailedTls, handshakesFailedOther=$handshakesFailedOther, zeroRttOffered=$zeroRttOffered, " +
            "zeroRttAccepted=$zeroRttAccepted, zeroRttRejected=$zeroRttRejected, datagramsReceived=$datagramsReceived, " +
            "datagramsSent=$datagramsSent, datagramsDroppedSocket=$datagramsDroppedSocket, datagramsDroppedQueue=$datagramsDroppedQueue, " +
            "datagramsDroppedUndecryptable=$datagramsDroppedUndecryptable, datagramsDroppedStateless=$datagramsDroppedStateless, " +
            "pathValidations=$pathValidations, pathValidationFailures=$pathValidationFailures, uncaughtFailures=$uncaughtFailures, " +
            "sendFailures=$sendFailures, listenerFailures=$listenerFailures, newTokensIssued=$newTokensIssued, " +
            "newTokensAccepted=$newTokensAccepted, newTokensRejected=$newTokensRejected, ptbAccepted=$ptbAccepted, " +
            "ptbIgnored=$ptbIgnored, preferredAddressFailures=$preferredAddressFailures, " +
            "loadBalancerNoncesExhausted=$loadBalancerNoncesExhausted, loadBalancerReservationFailures=$loadBalancerReservationFailures, " +
            "loadBalancerNoncesWasted=$loadBalancerNoncesWasted, datagramsDispatchDropped=$datagramsDispatchDropped, " +
            "datagramsSkippedNoDf=$datagramsSkippedNoDf, connectionsRefusedUnreported=$connectionsRefusedUnreported)"
}
