// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, DelicateKuicksilverApi::class, ExperimentalKuicksilverApi::class)

package io.kuicksilver.tls

import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.Ksl
import io.kuicksilver.native.KslConst
import io.kuicksilver.native.KslEvent
import io.kuicksilver.native.KslException
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlin.concurrent.Volatile

/** The OpenSSL-backed [QuicCrypto]. */
public object KslQuicCrypto : QuicCrypto {
    override fun newSession(config: TlsConfig): QuicTlsSession =
        KslQuicTlsSession(KslContext.acquire(config, quic = true), earlyDataSession = false)

    override fun newSession(
        config: TlsConfig,
        earlyData: Boolean,
    ): QuicTlsSession =
        KslQuicTlsSession(
            KslContext.acquire(config, quic = true, quicTickets = earlyData, earlyData = earlyData),
            earlyDataSession = earlyData,
        )

    /** Test hook: a server whose tickets do not allow early data (RFC 9846 section 4.3.10), to prove a client then sends no 0-RTT. */
    internal fun newSessionForTest(
        config: TlsConfig,
        ticketsWithoutEarlyData: Boolean,
    ): QuicTlsSession =
        KslQuicTlsSession(KslContext.acquire(config, quic = true, quicTickets = ticketsWithoutEarlyData), earlyDataSession = true)

    override fun initialProtectors(
        dcid: ByteArray,
        version: Int,
        role: TlsRole,
    ): Pair<PacketProtector, PacketProtector> {
        KslLoader.ensureLoaded()
        val server = role == TlsRole.Server
        val read = KslPacketProtector(Ksl.keyInitial(dcid, server, KslConst.DIR_READ, version), Aead.AES_128_GCM)
        val write =
            try {
                KslPacketProtector(Ksl.keyInitial(dcid, server, KslConst.DIR_WRITE, version), Aead.AES_128_GCM)
            } catch (
                t: Throwable,
            ) {
                read.close()
                throw t
            }
        return read to write
    }

    override fun retryIntegrityTag(
        version: Int,
        odcid: ByteArray,
        retryPseudoPacket: ByteArray,
    ): ByteArray {
        KslLoader.ensureLoaded()
        return Ksl.retryTag(version, odcid, retryPseudoPacket)
    }

    override fun newTokenKey(): TokenKey {
        KslLoader.ensureLoaded()
        return KslTokenKey(Ksl.keyRandom(KslConst.EKEY_TOKEN))
    }

    override fun newResetKey(): ResetKey {
        KslLoader.ensureLoaded()
        return KslResetKey(Ksl.keyRandom(KslConst.EKEY_RESET))
    }

    override fun newLoadBalancerKey(key: ByteArray?): LoadBalancerKey =
        if (key == null) {
            KslLoader.ensureLoaded()
            KslLbKey(Ksl.keyRandom(KslConst.EKEY_LB))
        } else {
            KslLbKey.of(key)
        }
}

internal class KslTokenKey(
    private var key: Long,
) : TokenKey {
    private fun k(): Long = key.also { if (it == 0L) throw IllegalStateException("TokenKey is closed") }

    override fun seal(
        nonce: Long,
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray {
        val h = PacketBuffer.of(if (aad.isEmpty()) ByteArray(1) else aad)
        val p = PacketBuffer.allocate(plaintext.size + 16)
        try {
            p.copyFrom(plaintext, 0, 0, plaintext.size)
            val n = Ksl.seal(k(), nonce, h, 0, aad.size, p, 0, plaintext.size)
            return ByteArray(n).also { p.copyTo(it, 0, 0, n) }
        } finally {
            h.close()
            p.close()
        }
    }

    override fun open(
        nonce: Long,
        aad: ByteArray,
        sealed: ByteArray,
    ): ByteArray? {
        if (sealed.size < 16) return null
        val h = PacketBuffer.of(if (aad.isEmpty()) ByteArray(1) else aad)
        val p = PacketBuffer.of(sealed)
        try {
            val n =
                try {
                    Ksl.open(k(), nonce, h, 0, aad.size, p, 0, sealed.size)
                } catch (
                    _: KslException.Internal,
                ) {
                    return null
                }
            return ByteArray(n).also { p.copyTo(it, 0, 0, n) }
        } finally {
            h.close()
            p.close()
        }
    }

    override fun close() {
        if (key != 0L) {
            Ksl.keyFree(key)
            key = 0L
        }
    }
}

internal class KslResetKey(
    private var key: Long,
) : ResetKey {
    override fun token(
        cid: PacketBuffer,
        offset: Int,
        length: Int,
        out: ByteArray,
        outOffset: Int,
    ) {
        val k = key
        if (k ==
            0L
        ) {
            throw IllegalStateException("ResetKey is closed")
        }
        Ksl.keyMac16(k, cid, offset, length, out, outOffset)
    }

    override fun close() {
        if (key != 0L) {
            Ksl.keyFree(key)
            key = 0L
        }
    }
}

internal class KslPacketProtector(
    private var key: Long,
    override val aead: Aead,
) : PacketProtector {
    private fun k(): Long = key.also { if (it == 0L) throw IllegalStateException("PacketProtector is closed") }

    override fun seal(
        packetNumber: Long,
        header: PacketBuffer,
        headerOffset: Int,
        headerLength: Int,
        payload: PacketBuffer,
        payloadOffset: Int,
        payloadLength: Int,
    ): Int = mapped { Ksl.seal(k(), packetNumber, header, headerOffset, headerLength, payload, payloadOffset, payloadLength) }

    override fun open(
        packetNumber: Long,
        header: PacketBuffer,
        headerOffset: Int,
        headerLength: Int,
        payload: PacketBuffer,
        payloadOffset: Int,
        payloadLength: Int,
    ): Int =
        try {
            Ksl.open(k(), packetNumber, header, headerOffset, headerLength, payload, payloadOffset, payloadLength)
        } catch (
            e: KslException.Internal,
        ) {
            throw PacketProtectionException("packet protection removal failed: ${e.message}")
        }

    override fun headerMask(
        sample: PacketBuffer,
        sampleOffset: Int,
        mask: ByteArray,
    ): Unit = mapped { Ksl.headerMask(k(), sample, sampleOffset, mask) }

    override fun next(): PacketProtector = KslPacketProtector(mapped { Ksl.keyNext(k()) }, aead)

    override fun close() {
        if (key != 0L) {
            Ksl.keyFree(key)
            key = 0L
        }
    }
}

internal class KslQuicTlsSession(
    // the session's reference to its context (often shared with the configuration's other sessions), given back by close
    private val lease: KslContext.Lease,
    private val earlyDataSession: Boolean = false,
) : QuicTlsSession {
    private val ctx = lease.ctx
    private var ssl: Long =
        try {
            // a server's ECH keys go into its context first: a session copies them when it is made (TlsConfig.echKeys, rotation)
            ctx.ensureEchKeys()
            Ksl.sslNew(ctx.handle, KslConst.MODE_QUIC)
        } catch (t: Throwable) {
            lease.close() // nobody can close a session that was never built
            throw t
        }
    private val event = KslEvent()
    private var presented: List<Certificate> = emptyList()

    // the name the last verification pause is for, read on the loop (the public_name after an ECH rejection): verifyPeer runs
    // off the loop, which may free the native session meanwhile, so it reads nothing native
    @Volatile private var pausedName: EchVerifyName? = null
    private var alpn: String? = null
    private var group: String? = null
    private var ech: EchStatus = EchStatus.None
    private var echOffered = false // client: an ECH configuration was set ([TlsConfig.echConfigList])
    private var failure: DriveResult.Failed? = null
    private var done = false
    private val verification = Verification(ctx.config)
    private lateinit var reference: HostName
    private var rejection: VerifyReason? = null // the Kotlin-side verdict, kept so the failure carries the real reason

    // ---- SNI selection (server, TlsConfig.sniSelector) ----
    private var sniPending = false // paused at the ClientHello until resumeSni
    private var overrideLease: KslContext.Lease? = null // the chosen identity's context, owned until close
    private var selectedFor: String? = null
    private var sniFailure: Pair<TlsException, Int>? = null // the selection that ended the handshake, and the alert it sent

    /** The context whose settings this handshake runs under: the [TlsConfig.sniSelector] override once applied, else the base. */
    private val active: KslContext get() = overrideLease?.ctx ?: ctx

    init {
        val config = ctx.config
        if (config.role == TlsRole.Client) {
            try {
                val reference = referenceOf(config)
                val host = HostName.normalize(reference)
                this.reference = host
                sniOf(config)?.let { Ksl.sslSet(ssl, KslConst.SET_SNI, it.encodeToByteArray()) }
                Ksl.sslSet(ssl, KslConst.SET_VERIFY_NAME, host.value.encodeToByteArray())
                echOffered = offerEch(ssl, config)
            } catch (t: Throwable) {
                // a session that failed to build is nobody's to close: its SSL and context go now (close() would read fields not set yet)
                Ksl.sslFree(ssl)
                ssl = 0L
                lease.close()
                throw t
            }
        } else {
            try {
                stapleFor(ssl, config)
            } catch (t: Throwable) {
                // as for a client above: a session that failed to build is nobody's to close
                Ksl.sslFree(ssl)
                ssl = 0L
                lease.close()
                throw t
            }
        }
    }

    private fun s(): Long = ssl.also { if (it == 0L) throw IllegalStateException("session closed") }

    /** The context of the identity an sniSelector chose, null before or without one (tests). */
    internal val overrideContextForTest: KslContext? get() = overrideLease?.ctx

    /** The context this session was built from (tests). */
    internal val context: KslContext get() = ctx

    override fun setTransportParameters(encoded: ByteArray): Unit = mapped { Ksl.quicSetTransportParams(s(), encoded) }

    override fun setQuicVersion(version: Int) {
        try {
            Ksl.sslSet(
                s(),
                KslConst.SET_QUIC_VERSION,
                byteArrayOf((version ushr 24).toByte(), (version ushr 16).toByte(), (version ushr 8).toByte(), version.toByte()),
            )
        } catch (
            e: KslException.Internal,
        ) {
            if (e.packed ==
                KslConst.E_TOO_LATE
            ) {
                throw IllegalStateException(e.message, e)
            } else {
                throw IllegalArgumentException(e.message, e)
            }
        }
    }

    private fun quicVersion(): Int {
        val b = Ksl.sslGet(s(), KslConst.GET_QUIC_VERSION)
        return ((b[0].toInt() and 0xff) shl 24) or
            ((b[1].toInt() and 0xff) shl 16) or
            ((b[2].toInt() and 0xff) shl 8) or
            (b[3].toInt() and 0xff)
    }

    override fun provide(
        level: EncryptionLevel,
        data: ByteArray,
        offset: Int,
        length: Int,
    ) {
        mapped { Ksl.quicProvide(s(), level.ksl, data, offset, length) }
        val sc = scan ?: return
        if (level != EncryptionLevel.Initial) return
        val r = sc.feed(data, offset, length) ?: return
        scan = null
        val id = r.ticketId
        if (r.earlyData && id != null && admission?.admit(id) == true) {
            admitted = id
            mapped { Ksl.sslSet(s(), KslConst.SET_EARLY_DATA, byteArrayOf(1)) }
        }
    }

    // ---- 0-RTT (ADR-0015) ----
    private var scan: ClientHelloScan? = null
    private var admission: EarlyDataAdmission? = null
    private var admitted: ByteArray? = null // the ticket identity the register admitted, until TLS confirmed or refused the early data
    private var resumed: QuicSessionTicket? = null

    /**
     * The entry of [resumed] when the server actually resumed it (completed(), `GET_SESSION_REUSED`), else null: a declined
     * resumption ran a full handshake, whose chain, validated path and staple are this session's own.
     */
    private var resumedEntry: SessionCache.Entry? = null
    private var lastSession = 0L // our reference to the newest session seen, so a new ticket is told apart from it
    private val pendingTickets = ArrayDeque<QuicSessionTicket>()

    override fun resume(ticket: QuicSessionTicket): Boolean {
        check(ctx.config.role == TlsRole.Client) { "only a client resumes" }
        if (ticket.closed) return false
        // the holder may have kept it for days since the cache gave it out
        if (ticket.entry.expired()) {
            ticket.close()
            return false
        }
        // ADR-0011: the OpenSSL verifier's verdict is not taken from the cache: an expired leaf or a withdrawn anchor runs a full handshake
        if (ctx.verifyMode == KslConst.VERIFY_OPENSSL && !ctx.cachedChainStillTrusted(ticket.entry, reference)) {
            ticket.close()
            return false
        }
        if (!ctx.cachedStapleStillFresh(ticket.entry)) {
            ticket.close()
            return false
        }
        // a client identity reloaded since the ticket was issued: that session speaks for the old certificate
        if (ticket.entry.identityTag != ctx.identityTag) {
            ticket.close()
            return false
        }
        return try {
            Ksl.sslSetSession(s(), ticket.entry.session)
            resumed?.close()
            resumed = ticket // kept until close: its chain stands in for the certificates a resumed handshake does not carry
            true
        } catch (_: KslException.Internal) {
            ticket.close()
            false
        }
    }

    override fun enableEarlyData(
        context: ByteArray?,
        admission: EarlyDataAdmission?,
    ): Boolean {
        if (ctx.config.role == TlsRole.Client) {
            if (resumed == null) return false
            return try {
                Ksl.sslSet(s(), KslConst.SET_EARLY_DATA, byteArrayOf(1))
                true
            } catch (_: KslException.Internal) {
                false
            }
        }
        check(earlyDataSession) { "a server session needs newSession(config, earlyData = true)" }
        require(context != null && context.size in 1..64) { "the early-data context is 1..64 bytes" }
        mapped { Ksl.sslSet(s(), KslConst.SET_EARLY_CONTEXT, context) }
        if (admission != null) {
            this.admission = admission
            scan = ClientHelloScan()
        }
        return true
    }

    override fun pendingCryptoBytes(level: EncryptionLevel): Int {
        if (ssl == 0L || failure != null) return 0
        val b = Ksl.sslGet(ssl, KslConst.GET_QUIC_PENDING)
        val i = 4 * level.ksl
        return (b[i].toInt() and 0xff shl 24) or (b[i + 1].toInt() and 0xff shl 16) or (b[i + 2].toInt() and 0xff shl 8) or
            (b[i + 3].toInt() and 0xff)
    }

    private var earlySeen = 0 // the last early-data status read, kept for a session that failed since (ksl refuses queries then)

    private fun earlyStatus(): Int {
        if (ssl == 0L || failure != null) return earlySeen
        return Ksl.sslGet(ssl, KslConst.GET_EARLY_DATA)[0].toInt().also { earlySeen = it }
    }

    override val peerCertificateCompression: CertificateCompression? get() =
        if (ssl == 0L || failure != null) null else CertificateCompression.of(Ksl.sslGet(ssl, KslConst.GET_CERT_COMPRESSION))

    override val earlyDataAccepted: Boolean? get() {
        // the client counts early data as rejected until EncryptedExtensions says otherwise
        if (ctx.config.role == TlsRole.Client && !done) return null
        return when (earlyStatus()) {
            2 -> true
            1 -> false
            else -> null
        }
    }

    /**
     * Server: a hello the register admitted keeps its reservation only if TLS accepted its early data. OpenSSL 3.5 decides in
     * `final_early_data` after the ClientHello is processed: it calls the allow-early-data callback (our verdict) only when the
     * ticket decrypted, the binder verified (`hit`) and the age is fresh (`early_data_ok`), and the status records the result,
     * so a forged or stale identity is released in the same `ksl` call that saw it.
     */
    private fun settleAdmission(failed: Boolean) {
        val id = admitted ?: return
        val st = if (failed) 1 else earlyStatus()
        if (st == 0) return
        admitted = null
        if (st != 2) admission?.release(id)
    }

    /** Client: a NewSessionTicket replaced the session; queue it as a [TlsEvent.SessionTicket]. */
    private fun collectTicket() {
        if (!earlyDataSession || ctx.config.role != TlsRole.Client || !done || failure != null) return
        val h = Ksl.sslGet1Session(s())
        if (h == 0L) return
        if (h == lastSession || h == resumed?.entry?.session) {
            Ksl.sessionFree(h)
            return
        }
        val prev = lastSession
        lastSession = h
        if (prev != 0L) Ksl.sessionFree(prev)
        val chain = resumedEntry?.chain ?: presented
        val validated =
            resumedEntry?.validated ?: if (ctx.verifyMode == KslConst.VERIFY_OPENSSL) validatedChain() else presented
        Ksl.sslGet1Session(s()).let {
            pendingTickets +=
                QuicSessionTicket(
                    SessionCache.Entry(
                        it,
                        chain,
                        validated,
                        identityTag = ctx.identityTag,
                        stapleUntil = resumedEntry?.stapleUntil ?: stapleUntilOf(s()),
                    ),
                )
        }
    }

    // the interface's promise, "the native layer's exceptions never escape", for everything a drive or an event reads from
    // ksl around the handshake's own failure (the peer's chain, the ClientHello, the negotiated values): [mapped]
    override fun drive(): DriveResult = mapped { driveNative() }

    private fun driveNative(): DriveResult {
        failure?.let { return it }
        val rc =
            try {
                Ksl.drive(s()).also { deliverKeylog() }
            } catch (e: KslException.Internal) {
                deliverKeylog()
                presented = Ksl.sslPeerChain(s(), KslConst.CHAIN_PRESENTED).map(::Certificate)
                val r = rejection
                val (ex, alert) =
                    if (r !=
                        null
                    ) {
                        TlsException.Verify(r, presented) to ctx.config.refusalAlert(r)
                    } else {
                        sniFailure ?: (if (echOffered) echRejection(s(), e)?.let { it to ECH_REQUIRED_ALERT } else null)
                            ?: e.pinRefusal(s(), active.config, presented) ?: e.toTlsFailure(presented)
                    }
                ech = echStatusOf(s())
                settleAdmission(failed = true)
                return DriveResult.Failed(ex, alert).also { failure = it }
            }
        settleAdmission(failed = false)
        return when (rc) {
            KslConst.WANT_READ -> {
                DriveResult.WantRead
            }

            KslConst.WANT_VERIFY -> {
                presented = Ksl.sslPeerChain(s(), KslConst.CHAIN_PRESENTED).map(::Certificate)
                if (ctx.config.role == TlsRole.Client) pausedName = verifyNameOf(s(), reference, echOffered)
                DriveResult.WantVerify(presented)
            }

            KslConst.WANT_SNI -> {
                sniPending = true
                val ch = Ksl.sslClientHello(s())
                DriveResult.WantSni(
                    ClientHelloInfo(
                        ch.serverName,
                        TlsConnection.parseAlpn(ch.alpnWire),
                        TlsConnection.parseU16List(ch.signatureAlgorithmsWire),
                    ),
                )
            }

            else -> {
                if (!done) completed()
                collectTicket()
                failure ?: DriveResult.Progress
            }
        }.also { if (rc == KslConst.WANT_READ) collectTicket() }
    }

    /**
     * Handshake finished on the OpenSSL side: when ksl verified the chain itself (AnchoredCa), it judged the pins with the
     * certificate, and they are checked here again against its validated chain, the last line. A server checks client
     * certificates under the settings of the identity its handshake ran under (an SNI override's own clientAuth and trust).
     */
    private fun completed() {
        done = true
        alpn = Ksl.sslGet(s(), KslConst.GET_ALPN).takeIf { it.isNotEmpty() }?.decodeToString()
        group = groupOf(s())
        ech = echStatusOf(s())
        val active = active
        val config = active.config
        val pinsApply =
            (config.role == TlsRole.Client && ctx.verifyMode == KslConst.VERIFY_OPENSSL) ||
                (config.role == TlsRole.Server && config.clientAuth != ClientAuth.None && config.trust is TrustConfig.Pinned)
        val cached =
            resumed?.entry?.takeIf {
                config.role == TlsRole.Client && Ksl
                    .sslGet(
                        s(),
                        KslConst.GET_SESSION_REUSED,
                    )[0]
                    .toInt() == 1
            }
        // a resumed handshake carries no Certificate; the cached chain was verified again before resuming
        if (cached != null) presented = cached.chain
        resumedEntry = cached
        if (pinsApply) {
            if (cached == null) presented = Ksl.sslPeerChain(s(), KslConst.CHAIN_PRESENTED).map(::Certificate)
            // ClientAuth.Optional: a client without a certificate is accepted; one that presents a certificate must pass the pins
            if (config.role == TlsRole.Server && config.clientAuth == ClientAuth.Optional && presented.isEmpty()) return
            val r = (if (active === ctx) verification else Verification(config)).pinCheck(cached?.validated ?: validatedChain())
            if (r is VerifyResult.Rejected) {
                failure =
                    DriveResult.Failed(TlsException.Verify(r.reason, presented), config.refusalAlert(r.reason))
                return
            }
        }
        // a ReloadableCa reloaded since the ClientHello: the client's certificate must pass the bundle current now
        if (config.role == TlsRole.Server && active.trustSnapshot != null) {
            val chain = presented.ifEmpty { Ksl.sslPeerChain(s(), KslConst.CHAIN_PRESENTED).map(::Certificate) }
            active.recheckClientChain(chain)?.let { reason ->
                presented = chain
                failure = DriveResult.Failed(TlsException.Verify(reason, chain), config.refusalAlert(reason))
            }
        }
    }

    // after an ECH rejection the certificate is the public_name's (RFC 9849 section 6.1.7)
    override suspend fun verifyPeer(chain: List<Certificate>): VerifyResult {
        val v = pausedName ?: EchVerifyName(reference, hidden = false, publicName = false)
        return verification.verify(chain, v.name, echPublicName = v.publicName, hiddenName = v.hidden)
    }

    override val trustCommitPending: Boolean get() = done && failure == null && verification.trustPending

    override suspend fun commitTrust() {
        if (done && failure == null) verification.commitTrust()
    }

    /**
     * Reads only immutable state ([ctx]'s configuration and kind) and builds a context of its own, so it runs off the loop while
     * the loop keeps providing CRYPTO data to this session. The override's context is of the session's kind: tickets and 0-RTT
     * as the base context, except for an override with client certificates, which gets neither (0-RTT with client
     * certificates is not supported, and a QUIC ticket is issued during the handshake, before any pin verdict).
     */
    override suspend fun selectSni(clientHello: ClientHelloInfo): SniSelection {
        val config = ctx.config
        if (config.sniSelector == null) throw IllegalStateException("no sniSelector in this configuration")
        return try {
            when (val verdict = config.askSniSelector(clientHello)) {
                is SniVerdict.Failed -> {
                    throw verdict.cause
                }

                is SniVerdict.Override -> {
                    val o = config.overrideConfigs.of(config, verdict.override)
                    val plain = o.clientAuth == ClientAuth.None
                    val lease = KslContext.acquire(o, quic = true, ctx.quicTickets && plain, ctx.earlyData && plain)
                    SniSelection(this, clientHello.serverName, lease, verdict.override, 0, null)
                }

                is SniVerdict.Refuse -> {
                    SniSelection(
                        this,
                        clientHello.serverName,
                        null,
                        null,
                        verdict.alert,
                        TlsException.Protocol(null, verdict.reason, null),
                    )
                }

                SniVerdict.Default -> {
                    SniSelection(this, clientHello.serverName, null, null, 0, null)
                }
            }
        } catch (t: Throwable) {
            // our cancellation goes on; a CancellationException out of the application's selector fails the handshake like any
            // other ([askSniSelector]), as does a failure to build the context of its answer
            if (t is kotlin.coroutines.cancellation.CancellationException) currentCoroutineContext().ensureActive()
            // the message is the CONNECTION_CLOSE reason phrase the client reads: the application's text stays in the cause
            SniSelection(
                this,
                clientHello.serverName,
                null,
                null,
                ALERT_INTERNAL_ERROR,
                TlsException.Protocol(null, "sniSelector failed", t),
            )
        }
    }

    override fun resumeSni(selection: SniSelection) {
        val lease = selection.take()
        try {
            require(selection.session === this) { "an SNI selection of another session" }
            check(sniPending && ssl != 0L) { "no SNI selection pending" }
            val override = selection.override
            // a selection closed (or resumed) before: its identity is gone, and the default one must not stand in for it
            check(override == null || lease != null) { "the SNI selection was closed or already used" }
            if (lease != null && override != null) {
                // the override's identity staples its own response, never the default identity's
                if (ctx.config.ocspStapling != null || override.ocspStapling != null) {
                    mapped { Ksl.sslSet(s(), KslConst.SET_OCSP_RESPONSE, override.ocspStapling?.currentForSession ?: ByteArray(0)) }
                }
                mapped { Ksl.sslSniResume(s(), lease.ctx.handle, 0) }
                overrideLease = lease
            } else {
                mapped { Ksl.sslSniResume(s(), 0L, selection.alert) }
                selection.failure?.let { sniFailure = it to selection.alert }
            }
            sniPending = false
            selectedFor = selection.serverName
        } catch (t: Throwable) {
            if (overrideLease !== lease) lease?.close()
            throw t
        }
    }

    /** See [QuicTlsSession.sniSelectedFor]. */
    internal val sniSelectedName: String? get() = selectedFor

    override fun resumeVerify(result: VerifyResult) {
        when (result) {
            is VerifyResult.Accepted -> {
                result.issuerCandidate()?.let { mapped { Ksl.sslSet(s(), KslConst.SET_ISSUER_CANDIDATE, it) } }
                mapped { Ksl.sslVerifyResume(s(), true, 0) }
            }

            is VerifyResult.Rejected -> {
                mapped { Ksl.sslVerifyResume(s(), false, ctx.config.refusalAlert(result.reason)) }
                rejection = result.reason
            }
        }
    }

    override fun nextEvent(): TlsEvent? = mapped { nextNativeEvent() }

    private fun nextNativeEvent(): TlsEvent? {
        failure?.let { f ->
            // a failed session hands out nothing, not even keys; except the flight a client whose ECH was rejected wrote
            // before its ech_required (RFC 9849 sections 6.1.6 and 6.1.7: an empty Certificate when asked, the Finished),
            // which the transport sends with its CONNECTION_CLOSE
            val flight = f.exception is TlsException.EchRejected
            while (Ksl.quicNextEvent(s(), event)) {
                if (event.type == KslConst.EV_KEY) {
                    Ksl.keyFree(event.key)
                } else if (flight && event.type == KslConst.EV_CRYPTO_SEND) {
                    return TlsEvent.CryptoData(EncryptionLevel.of(event.level), event.payload)
                }
            }
            return null
        }
        if (!Ksl.quicNextEvent(s(), event)) return pendingTickets.removeFirstOrNull()?.let { TlsEvent.SessionTicket(it) }
        return when (event.type) {
            KslConst.EV_CRYPTO_SEND -> {
                TlsEvent.CryptoData(EncryptionLevel.of(event.level), event.payload)
            }

            KslConst.EV_KEY -> {
                TlsEvent.Keys(
                    EncryptionLevel.of(event.level),
                    if (event.direction ==
                        KslConst.DIR_READ
                    ) {
                        Direction.Read
                    } else {
                        Direction.Write
                    },
                    KslPacketProtector(event.key, Aead.of(event.aead)),
                )
            }

            KslConst.EV_TRANSPORT_PARAMS -> {
                TlsEvent.PeerTransportParameters(event.payload, quicVersion())
            }

            KslConst.EV_HANDSHAKE_DONE -> {
                if (!done) completed()
                if (failure != null) null else TlsEvent.HandshakeDone
            }

            else -> {
                throw IllegalStateException("unknown ksl event ${event.type}")
            }
        }
    }

    @ExperimentalKuicksilverApi
    override val localCertificates: List<Certificate> get() = active.localChain

    override val peerCertificates: List<Certificate> get() =
        if (ssl != 0L &&
            presented.isEmpty()
        ) {
            mapped { Ksl.sslPeerChain(s(), KslConst.CHAIN_PRESENTED) }.map(::Certificate).also { presented = it }
        } else {
            presented
        }

    override val keyExchangeGroup: String? get() = group

    @ExperimentalKuicksilverApi
    override val echStatus: EchStatus get() = ech

    /** See [QuicTlsSession.stapleUntil]. */
    val stapleUntilValue: Long get() =
        resumedEntry?.stapleUntil ?: if (ssl != 0L && ctx.config.role == TlsRole.Client) stapleUntilOf(s()) else 0L

    // a server that accepted 0-RTT knows the protocol from the ClientHello, before the handshake completes
    override val negotiatedAlpn: String? get() =
        alpn ?: if (ssl != 0L && failure == null && ctx.config.role == TlsRole.Server) {
            mapped { Ksl.sslGet(ssl, KslConst.GET_ALPN) }.takeIf { it.isNotEmpty() }?.decodeToString()
        } else {
            null
        }

    override fun exportKeyingMaterial(
        label: String,
        context: ByteArray?,
        length: Int,
    ): ByteArray = mapped { Ksl.sslExportKeyingMaterial(s(), label, context, length) }

    internal fun drainKeylog(): String = if (ctx.config.keylog == null) "" else Ksl.sslGet(s(), KslConst.GET_KEYLOG).decodeToString()

    private fun deliverKeylog() {
        val sink = ctx.config.keylog ?: return
        sink.deliver(drainKeylog())
    }

    /** The validated chain when `ksl` verified (AnchoredCa); used by the trust pipeline for pins. */
    internal fun validatedChain(): List<Certificate> = Ksl.sslPeerChain(s(), KslConst.CHAIN_VALIDATED).map(::Certificate)

    internal fun newSessionTicket(): Unit = Ksl.sslNewSessionTicket(s())

    /** Whether the handshake resumed a session (tests). */
    internal val sessionReusedForTest: Boolean get() = Ksl.sslGet(s(), KslConst.GET_SESSION_REUSED)[0].toInt() == 1

    override fun close() {
        // a hello closed before TLS decided on its early data never got it: its reservation goes too
        admitted?.let { admission?.release(it) }
        admitted = null
        if (ssl != 0L) {
            Ksl.sslFree(ssl)
            ssl = 0L
        }
        resumed?.close()
        resumed = null
        pendingTickets.forEach { it.close() }
        pendingTickets.clear()
        if (lastSession != 0L) Ksl.sessionFree(lastSession)
        lastSession = 0L
        overrideLease?.close() // after the SSL that refers to its SSL_CTX
        overrideLease = null
        lease.close()
    }
}

/** A client's reference identifier (RFC 9525): the ExpectedName, else the server name; Config error when there is none. */
internal fun referenceOf(config: TlsConfig): String =
    when (val t = config.trust) {
        is TrustConfig.ExpectedName -> t.name
        is TrustConfig.Pinned -> (t.base as? TrustConfig.ExpectedName)?.name ?: config.serverName
        else -> config.serverName
    } ?: throw TlsException.Config("a client needs serverName (or ExpectedName) as the reference identifier")

/**
 * Keeps the native layer's [KslException.Internal] behind the public TLS surface, in one place for TLS over TCP and over
 * QUIC: a call in the wrong state (no verification pending, exporter before the handshake, something this session cannot
 * do) is an [IllegalStateException], anything else a [TlsException.Protocol] with the native failure as its cause. The
 * state codes are ksl's own (`KSL_E_NOT_PAUSED`, `KSL_E_NOT_SUPPORTED`); a failure the Kotlin facade reports itself, an
 * allocation that failed and input that does not parse have codes of their own and are never taken for a state error.
 */
internal inline fun <T> mapped(block: () -> T): T =
    try {
        block()
    } catch (e: KslException.Internal) {
        when (e.packed) {
            KslConst.E_NOT_PAUSED, KslConst.E_NOT_SUPPORTED -> throw IllegalStateException(e.message, e)
            else -> throw TlsException.Protocol(e.packed, e.message ?: "ksl error", e)
        }
    }
