// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.quic.EndpointCore.Stateless
import io.kuicksilver.quic.core.AddressClass
import io.kuicksilver.quic.core.refreshLocalTp
import io.kuicksilver.quic.core.release
import io.kuicksilver.quic.core.serverWithKeys
import io.kuicksilver.quic.endpoint.AdmissionQueue
import io.kuicksilver.quic.endpoint.CidIssuance
import io.kuicksilver.quic.endpoint.ConnectionSlots
import io.kuicksilver.quic.endpoint.IssuedCid
import io.kuicksilver.quic.endpoint.QuicLbRoute
import io.kuicksilver.quic.endpoint.StatelessClose
import io.kuicksilver.quic.endpoint.TokenCheck
import io.kuicksilver.quic.wire.ConnectionId
import io.kuicksilver.quic.wire.PacketHeaderCodec
import io.kuicksilver.quic.wire.PacketType
import io.kuicksilver.quic.wire.RetryPacket
import io.kuicksilver.quic.wire.VersionNegotiationPacket

// Admission of a queued client Initial by an [EndpointCore] (threat-model 3.1 and 3.2): Retry token check, hard limits, the
// admission policy, and the stateless answers it may produce instead of a connection (Retry, Initial CONNECTION_CLOSE, Version
// Negotiation; RFC 9000 sections 6, 8.1 and 10.2.3).

/** One queued Initial; true when a connection was created from it. */
internal fun EndpointCore.admitOne(
    e: AdmissionQueue.Entry,
    now: TimeMark,
    inflight: Int,
    handshakeBuffer: Long,
): Boolean {
    val data = e.buffer
    val length = e.length
    val from = e.from
    if (!PacketHeaderCodec.parse(data, 0, length, cidLength, hv) || hv.type != PacketType.Initial) return false
    registry.lookup(data, hv.dcidOff, hv.dcidLen)?.let {
        deliver(it, data, length, from, e.ecn, now)
        return false
    } // the second datagram of a flight whose first one just became a connection
    val profile = VersionProfile.of(hv.version) ?: return false
    val tokens = addressTokens!!
    var check = if (hv.tokenLen == 0) TokenCheck.Absent else tokens.check(data, hv.tokenOff, hv.tokenLen, from, hv.version, now)
    if (check == TokenCheck.NewTokenRejected) {
        // RFC 9000 section 8.1.3: a NEW_TOKEN token that does not validate is treated as no token, never refused (the client may
        // hold a stale one, or one for another server behind the same name)
        newTokensRejected++
        check = TokenCheck.Absent
    }
    // a Retry-type token that does not open: under a DCID in our format the Initial plausibly answers a Retry of ours whose key is
    // gone (a restart between the Retry and the Initial, another instance of the farm) or whose token was damaged, and a second Retry
    // would be ignored by the client (section 17.2.5.2): INVALID_TOKEN (section 8.1.2); under any other DCID it is another server's
    // token, treated as absent (section 8.1.3)
    if (check == TokenCheck.Unauthenticated) {
        check = if (route.ownerLoop(data, hv.dcidOff, hv.dcidLen) >= 0) TokenCheck.Invalid else TokenCheck.NotRetry
    }
    if (check == TokenCheck.Invalid || check == TokenCheck.Expired) { // RFC 9000 section 8.1.2: refuse with INVALID_TOKEN, statelessly
        invalidTokens++
        refused(from, RefusalReason.InvalidToken, now)
        statelessInitialClose(data, profile, from, TransportError.INVALID_TOKEN, now)
        return false
    }
    if (check is TokenCheck.Valid && !check.retryScid.contentEquals(data, hv.dcidOff, hv.dcidLen)) {
        // RFC 9000 sections 8.1.2-8.1.4 and 17.2.5.3: the token belongs to the Initial whose DCID is the Retry SCID; under another
        // DCID it is a replay (or a copy), refused the same way
        invalidTokens++
        refused(from, RefusalReason.InvalidToken, now)
        statelessInitialClose(data, profile, from, TransportError.INVALID_TOKEN, now)
        return false
    }
    if (shuttingDown) {
        // QuicEndpoint.shutdown: the refusal of a full accept queue (RFC 9000 section 5.2.2), for every new client
        refusedShutdown++
        refused(from, RefusalReason.ShuttingDown, now)
        statelessInitialClose(data, profile, from, TransportError.CONNECTION_REFUSED, now)
        return false
    }
    // ---- hard limits: no policy may lift them; a loop group's loops share them (EndpointCore.slots) ----
    if (slots.total >= config.maxConnections) {
        refusedLimits++
        refused(from, RefusalReason.ConnectionLimit, now)
        statelessInitialClose(data, profile, from, TransportError.CONNECTION_REFUSED, now) // as for a full accept queue below
        return false
    }
    if (acceptBacklog() >= config.acceptQueue) {
        // RFC 9000 section 5.2.2: refuse before any handshake state, statelessly and under the rate limit (quic-go
        // sendConnectionRefused); only connections waiting for accept() count, never handshakes in flight (threat-model 3.2)
        acceptQueueRefusals++
        refused(from, RefusalReason.AcceptQueueFull, now)
        statelessInitialClose(data, profile, from, TransportError.CONNECTION_REFUSED, now)
        return false
    }
    val ipKey = AddressClass.ipKey(from)
    // both limits at once, atomically across the group's loops; the slot goes back below unless a connection takes it
    val fromIp = slots.acquire(ipKey, config.maxConnections, config.maxConnectionsPerIp)
    if (fromIp < 0) {
        refusedLimits++
        val perIp = fromIp == ConnectionSlots.PER_IP_FULL
        refused(from, if (perIp) RefusalReason.PerIpLimit else RefusalReason.ConnectionLimit, now)
        statelessInitialClose(data, profile, from, TransportError.CONNECTION_REFUSED, now)
        // behind NAT or a proxy many clients share an address: say why they are refused, at most once per 5 minutes
        if (fromIp == ConnectionSlots.PER_IP_FULL && slots.perIpWarningDue(now.nanos)) {
            config.logger.emit(LogLevel.Warn) {
                "QUIC per-IP limit (${config.maxConnectionsPerIp}) reached for ${ipText(ipKey.bytes)}; behind NAT or kube-proxy set " +
                    "http3 { endpoint { maxConnectionsPerIp = null } }"
            }
        }
        return false
    }
    pendingSlot = ipKey
    var created = false
    var retryNonce: Long? = null
    return try {
        val retry = check as? TokenCheck.Valid
        if (retry != null) {
            if (!tokens.admitRetryToken(retry.nonce, now)) {
                // its connection was made and is gone: the Retry SCID, that one's ID, makes no other (RFC 9000 section 10.3.2),
                // and the token is as spent as an expired one (section 8.1.2)
                invalidTokens++
                refused(from, RefusalReason.InvalidToken, now)
                statelessInitialClose(data, profile, from, TransportError.INVALID_TOKEN, now)
                return false
            }
            retryNonce = retry.nonce
        }
        // the replay register last, after the hard limits: a token is spent only by an attempt the policy gets to see (RFC 9000
        // section 8.1.4)
        val newTokenNonce = (check as? TokenCheck.NewTokenValid)?.nonce
        if (newTokenNonce != null) {
            if (tokens.admitNewToken(newTokenNonce, now)) {
                newTokensAccepted++
            } else {
                newTokensRejected++ // a replay, or the register is full: fail closed, as a client without a token
                check = TokenCheck.Absent
            }
        }
        created = admitValidated(e, data, length, from, now, inflight, handshakeBuffer, profile, check, fromIp, ipKey)
        created
    } finally {
        // no connection took the slot (the policy refused, a Retry, a failure): it goes back
        pendingSlot?.let { slots.release(it) }
        pendingSlot = null
        if (!created) { // the client may show its token again
            (check as? TokenCheck.NewTokenValid)?.let { tokens.releaseNewToken(it.nonce) }
            retryNonce?.let { tokens.releaseRetryToken(it) }
        }
    }
}

/**
 * The connection of the queued Initial [e] could not be set up: [cause] came out of the TLS configuration (an identity closed
 * meanwhile), the crypto provider or an allocation. It ends this attempt only: the endpoint, its connections and the queued
 * Initials behind it go on. The client is told CONNECTION_REFUSED (RFC 9000 section 5.2.2), as far as that needs nothing that
 * fails too; what the attempt held is already back.
 */
internal fun EndpointCore.setupFailed(
    e: AdmissionQueue.Entry,
    cause: Throwable,
    now: TimeMark,
) {
    initialsDropped++
    val warned = setupFailureWarned
    if (warned == TimeMark.NEVER || now - warned >= ConnectionSlots.PER_IP_WARNING_INTERVAL) {
        setupFailureWarned = now
        config.logger.emit(LogLevel.Warn, cause) {
            "QUIC: a client's connection could not be set up and was refused; the endpoint goes on (said at most once per 5 minutes)"
        }
    }
    if (!PacketHeaderCodec.parse(e.buffer, 0, e.length, cidLength, hv) || hv.type != PacketType.Initial) return
    val profile = VersionProfile.of(hv.version) ?: return
    try {
        statelessInitialClose(e.buffer, profile, e.from, TransportError.CONNECTION_REFUSED, now)
    } catch (_: Throwable) {
        // the refusal is sealed by the same provider: the client learns of it by its handshake timeout
    }
}

/** The policy's decision and the connection for an attempt past the token check and the hard limits; true when a connection was created. */
private fun EndpointCore.admitValidated(
    e: AdmissionQueue.Entry,
    data: io.kuicksilver.native.PacketBuffer,
    length: Int,
    from: InetSocketAddress,
    now: TimeMark,
    inflight: Int,
    handshakeBuffer: Long,
    profile: VersionProfile,
    check: TokenCheck,
    fromIp: Int,
    ipKey: AddressClass.IpKey,
): Boolean {
    val server = config.server!!
    val tokens = addressTokens!!
    val validated = check is TokenCheck.Valid || check is TokenCheck.NewTokenValid
    val asked =
        try {
            config.admission.admit(ConnectionAttempt(from, inflight, slots.total - 1, fromIp, handshakeBuffer, validated))
        } catch (
            t: Throwable,
        ) {
            // a CancellationException too: admit() is not suspending, so it is the policy's failure, never the loop's cancellation
            admissionContractViolations++
            AdmissionDecision.Drop
        } // fail closed
    // the last places of both limits are for proven addresses, whatever policy let this one in
    val decision = if (asked == AdmissionDecision.Allow && !validated && lastPlaces(fromIp)) AdmissionDecision.Retry else asked
    when (decision) {
        AdmissionDecision.Allow -> {}

        AdmissionDecision.Drop -> {
            initialsDropped++
            refusedAdmission++
            refused(from, RefusalReason.AdmissionPolicy, now)
            return false
        }

        is AdmissionDecision.Close -> {
            refusedAdmission++
            refused(from, RefusalReason.AdmissionPolicy, now)
            statelessInitialClose(data, profile, from, decision.code, now)
            return false
        }

        AdmissionDecision.Retry -> {
            // RFC 9000 section 8.1.2: never a second Retry for a client that answered one (quinn CVE-2024-45311); a NEW_TOKEN
            // holder may get one
            if (check is TokenCheck.Valid) {
                admissionContractViolations++
                initialsDropped++
                refused(from, RefusalReason.AdmissionPolicy, now) // the policy's fault: dropped, never a second Retry
                return false
            }
            if (!limiter.allow(from, now)) {
                statelessRateLimited++
                droppedStateless++
                return false
            }
            val clientDcid = ConnectionId(ByteArray(hv.dcidLen).also { data.copyTo(it, hv.dcidOff, 0, hv.dcidLen) })
            val clientScid = ConnectionId(ByteArray(hv.scidLen).also { data.copyTo(it, hv.scidOff, 0, hv.scidLen) })
            // the ID this connection will use if the client comes back: a stateless one, which takes no owner exception (nothing
            // would release it if the client never returns)
            // and none a connection of this loop routes now: the client's next Initials carry it (RFC 9000 section 10.3.2)
            var ourScid = route.issueStateless(random)
            var draws = 1
            while (registry.contains(ourScid)) {
                if (draws++ == io.kuicksilver.quic.core.ConnectionIdManager.UNIQUE_DRAWS) {
                    initialsDropped++
                    return false
                }
                ourScid = route.issueStateless(random)
            }
            val token =
                tokens.mint(clientDcid, ourScid, from, hv.version, now) ?: run {
                    initialsDropped++ // this key's nonces are spent (2^55 tokens or more): no Retry rather than a repeated nonce
                    return false
                }
            val n = RetryPacket.write(vnBuffer, profile, clientScid, ourScid, token, clientDcid, config.crypto, random.nextInt(16))
            stateless +=
                Stateless(ByteArray(n).also { vnBuffer.copyTo(it, 0, 0, n) }, from, rxLocal)
            retriesSent++
            return false
        }
    }
    var originalDcid: ConnectionId? = null
    var retryScid: ConnectionId? = null
    val issued: IssuedCid =
        if (check is TokenCheck.Valid) {
            originalDcid = check.odcid
            val rs = ConnectionId(ByteArray(hv.dcidLen).also { data.copyTo(it, hv.dcidOff, 0, hv.dcidLen) })
            retryScid = rs
            // the Retry SCID is the connection's ID (one server ID for the client: draft-ietf-quic-load-balancers-21 sections
            // 3.2 and 9) when its first octet still tells what it allows: 0b111, or the current or previous codepoint. A
            // codepoint that went away since the Retry gets a fresh ID, the Retry SCID staying an alias for the client's Initials
            // an unroutable Retry SCID made while no nonce was reserved gets a routable one now if it can (a temporary state
            // must not become the connection's for good)
            val known = if (testFreshCidAfterRetry) null else route.knownIssuance(rs)
            if (known != null && !(known == CidIssuance.SingleNoMigration && route.canIssueRoutable())) {
                IssuedCid(rs, known)
            } else {
                testBetweenRetryChecks?.invoke()
                val fresh =
                    issueUnique() ?: run {
                        initialsDropped++
                        return false
                    }
                // the nonces ran out again in between: a second unroutable ID would be a second server ID for the client
                // (section 3.2: exactly one); keep the Retry SCID, which the change below moves to a routable one later
                if (known == CidIssuance.SingleNoMigration && fresh.issuance == CidIssuance.SingleNoMigration) {
                    IssuedCid(rs, CidIssuance.SingleNoMigration)
                } else {
                    fresh
                }
            }
        } // our Retry SCID is this connection's ID
        else {
            issueUnique() ?: run {
                initialsDropped++
                return false
            }
        }
    val cid = issued.cid
    val core =
        try {
            ConnectionCore.serverWithKeys(
                server.quic,
                server.tls,
                config.crypto,
                from,
                random,
                now,
                data,
                length,
                cid.toByteArray(),
                resetKey,
                originalDcid,
                retryScid,
                serverEarly,
                tokenValidated = check is TokenCheck.NewTokenValid,
            )
        } catch (e: Throwable) {
            route.release(cid) // an owner exception taken for it goes with it
            throw e
        } ?: run {
            route.release(cid)
            return false
        }
    try {
        adopt(core, issued, retryScid, ipKey, server, now)
        deliver(core, data, length, from, e.ecn, now)
        if (!core.anyPeerPacket) {
            remove(core)
            core.release()
            droppedUndecryptable++
            return false
        } // the Initial did not decrypt: no state for a datagram anyone can forge (threat-model 3.2)
        connectionsCreated++ // only now: a forged Initial creates nothing
        accepted += core
        if (serverEarly != null) replayEarly(core, core.initialKeyCid, now)
    } catch (t: Throwable) {
        // not set up whole: nothing of it stays, attached or not (its IDs, its slot, its TLS session and keys)
        remove(core)
        core.release()
        throw t
    }
    return true
}

/** Makes [core], new from an admitted Initial, one of this endpoint's connections: its IDs route here, its settings are the endpoint's. */
private fun EndpointCore.adopt(
    core: ConnectionCore,
    issued: IssuedCid,
    retryScid: ConnectionId?,
    ipKey: AddressClass.IpKey,
    server: QuicServerConfig,
    now: TimeMark,
) {
    val tokens = addressTokens!!
    val cid = issued.cid
    // the address the client's Initial reached: every reply leaves from it. Unknown (a socket that does not report destinations, or one
    // that is no address to answer from, such as a broadcast) leaves the connection on the route's choice of source, as before 0.3.0
    core.paths.active.local = core.serverLocal(rxLocal)
    if (tokens.newTokenLifetime != null) {
        core.newTokenMinter = { client ->
            newTokensIssued++
            tokens.mintNewToken(client, core.version.version, core.now) // the negotiated version (RFC 9369 section 5)
        }
    }
    config.maxConnectionLifetime?.let { core.lifetimeDeadline = now + it }
    // the connection takes the slot reserved for it as attach adds it to the endpoint: from then on its removal gives it back
    // (an Initial that does not decrypt too); a failure before that leaves the slot to the caller, which gives it back
    core.admissionIpKey = ipKey
    attach(core, issued.issuance, slotReserved = true)
    // after attach: the sequence-1 ID a preferred address issues must route here (the registrar is set) before the first packet;
    // one re-encoding of the transport parameters for both changes. A preferred socket that failed is no longer offered
    // ... nor to a connection whose QUIC-LB ID is plaintext or unroutable: it hands out no second ID (draft-ietf-quic-load-balancers-21
    // sections 3.2 and 9), and an unroutable one asks the client not to migrate
    val preferred = server.preferredAddress?.takeIf { !preferredDown && !core.cids.singleCid }
    if (preferred != null) core.preferredAddress = preferred
    if (testForgeRetryScidInTp && retryScid != null) core.testForgeRetryScid = true
    if (preferred != null || core.testForgeRetryScid || core.unroutableCid) core.refreshLocalTp()
    // a Retry SCID of the previous configuration (or an unroutable one) adopted after the last change moved the connections:
    // this one moves too (draft-ietf-quic-load-balancers-21 section 3.1: update the client with IDs of the new configuration
    // and retire the old ones)
    if (!route.isCurrent(cid)) core.cids.requestReissue()
    if (retryScid == null) {
        registry.add(core.odcid, core)
    } else if (retryScid != cid) {
        // the client keeps using the original DCID (or the Retry SCID) until it learns ours (RFC 9000 section 7.2)
        registry.add(retryScid, core)
    }
}

/**
 * The place an attempt from an address with [fromIp] other connections holds is one of those [ConnectionSlots.reserved] keeps,
 * of `maxConnections` or of `maxConnectionsPerIp`.
 */
private fun EndpointCore.lastPlaces(fromIp: Int): Boolean {
    val total = config.maxConnections
    val perIp = config.maxConnectionsPerIp
    return slots.total > total - ConnectionSlots.reserved(total) ||
        (perIp != null && fromIp >= perIp - ConnectionSlots.reserved(perIp))
}

/**
 * A stateless Initial CONNECTION_CLOSE to the client of the Initial in [data] (RFC 9000 section 10.2.3), under the rate limit:
 * well under a third of the at least 1200-byte Initial it answers (section 8.1).
 */
private fun EndpointCore.statelessInitialClose(
    data: PacketBuffer,
    profile: VersionProfile,
    from: InetSocketAddress,
    code: Long,
    now: TimeMark,
) {
    if (!limiter.allow(from, now)) {
        statelessRateLimited++
        droppedStateless++
        return
    }
    val clientDcid = ConnectionId(ByteArray(hv.dcidLen).also { data.copyTo(it, hv.dcidOff, 0, hv.dcidLen) })
    val clientScid = ConnectionId(ByteArray(hv.scidLen).also { data.copyTo(it, hv.scidOff, 0, hv.scidLen) })
    val n = StatelessClose.writeInitialClose(vnBuffer, profile, clientDcid, clientScid, code, config.crypto)
    stateless +=
        Stateless(ByteArray(n).also { vnBuffer.copyTo(it, 0, 0, n) }, from, rxLocal)
}

internal fun EndpointCore.queueVersionNegotiation(
    data: PacketBuffer,
    length: Int,
    from: InetSocketAddress,
    quic: QuicConfig,
    now: TimeMark,
) {
    if (!limiter.allow(from, now)) {
        statelessRateLimited++
        droppedStateless++
        return
    }
    val versions = IntArray(quic.versions.size) { quic.versions[it].version }
    val n =
        VersionNegotiationPacket.write(
            vnBuffer,
            data,
            hv.scidOff,
            hv.scidLen,
            data,
            hv.dcidOff,
            hv.dcidLen,
            versions,
            random.nextInt(256),
            length,
        )
    val bytes = ByteArray(n)
    vnBuffer.copyTo(bytes, 0, 0, n)
    stateless += Stateless(bytes, from, rxLocal)
    versionNegotiations++
}

/**
 * A new server connection ID that no connection of this loop routes now (RFC 9000 section 10.3.2: an ID, and the reset token
 * derived from it, belongs to one connection); null after `ConnectionIdManager.UNIQUE_DRAWS` draws that all collided. A colliding
 * draw is dropped, not released: the ID is another connection's.
 */
internal fun EndpointCore.issueUnique(): IssuedCid? {
    repeat(io.kuicksilver.quic.core.ConnectionIdManager.UNIQUE_DRAWS) {
        val i = route.issue(random, client = false)
        if (!registry.contains(i.cid)) return i
    }
    return null
}
