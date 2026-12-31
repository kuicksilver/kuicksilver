// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    InternalKuicksilverApi::class,
    DelicateKuicksilverApi::class,
    ExperimentalAtomicApi::class,
    io.kuicksilver.annotations.ExperimentalKuicksilverApi::class,
)

package io.kuicksilver.tls

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.availableForRead
import io.ktor.utils.io.cancel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.io.keptCancellation
import io.kuicksilver.io.keptCause
import io.kuicksilver.native.Ksl
import io.kuicksilver.native.KslConst
import io.kuicksilver.native.KslException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/**
 * TLS over any byte transport (docs/guide/tls.md, TLS over any channel): ciphertext moves through `transportIn`/`transportOut`, plaintext through
 * [input]/[output]. Two pump coroutines and one mutex guard the single `ksl_ssl`. The transport is the caller's: sockets,
 * a QUIC stream, anything that offers channels.
 */
public class TlsConnection private constructor(
    private val lease: KslContext.Lease,
    private val transportIn: ByteReadChannel,
    private val transportOut: ByteWriteChannel,
    context: CoroutineContext,
    private val sessionCache: SessionCache,
) : AutoCloseable {
    private val ctx = lease.ctx
    private val config = ctx.config

    // a server's ECH keys go into its context first: a session copies them when it is made (TlsConfig.echKeys, rotation)
    private var ssl: Long = ctx.ensureEchKeys().let { Ksl.sslNew(ctx.handle, KslConst.MODE_TCP) }
    private val lock = Mutex()

    /** The transport this connection reads (tests tell their connection's hooks apart by it). */
    internal val transportInForTest: ByteReadChannel get() = transportIn

    /** The context this connection was built from (tests). */
    internal val contextForTest: KslContext get() = ctx

    /** Runs [block] with the session's ksl handle under the session lock (the native test hooks). */
    @InternalKuicksilverApi
    public suspend fun <T> withSslForTest(block: (Long) -> T): T = lock.withLock { block(s()) }

    private val callerJob: Job? = context[Job]

    /** A test's dispatcher and clock, from the context the connection was given: its pumps and its end run there. Null in production. */
    private val seams = context[RuntimeSeams]
    private val scope = CoroutineScope(context + SupervisorJob(callerJob) + (seams?.dispatcher ?: Dispatchers.Default))

    /** The record framing of everything fed to ksl, the handshake included (the reader pump counts records with it). */
    private val framing = RecordFraming()

    /** Tests: asked before each of the reader pump's feeds; true makes it as if ksl refused the ciphertext. */
    @Volatile internal var refuseFeedForTest: (() -> Boolean)? = null

    /** Tests: the writer pump's tries of a write so far. */
    @Volatile internal var writesTriedForTest: Int = 0

    /** Tests: the writer pump waits for the peer to send more of a handshake message ([writeAwaitsPeer]). */
    internal val writeAwaitsPeerForTest: Boolean get() = writeAwaitsPeer

    /** Whether the record framing was lost (tests). */
    internal val framingLostForTest: Boolean get() = framing.lost

    private val inputChannel = ByteChannel(autoFlush = true)
    private val inputView = DeliverThenFail(inputChannel)

    /** Set by [cancelInput]: the application reads no more, and the reader pump reads on and drops what it decrypts. */
    @Volatile private var droppingInput = false

    /** The plaintext the reader pump dropped since [cancelInput] (a client's up to [INPUT_DROP_LIMIT]); the reader pump's alone. */
    private var droppedInput = 0L

    /** The plaintext dropped since [cancelInput] (tests). */
    internal val droppedInputForTest: Long get() = droppedInput

    /** A client's drop after [cancelInput] is bounded by [INPUT_DROP_LIMIT]; a server's is not ([cancelInput]). */
    private val dropBounded = config.role == TlsRole.Client
    private val outputChannel = ByteChannel(autoFlush = true)
    private val verification = Verification(config)
    private var presented: List<Certificate> = emptyList()
    private var reference: HostName? = null
    private var overrideCtx: KslContext.Lease? = null
    private var cacheKey: String? = null
    private var reused = false

    /** Set once by [close] or when the pumps' job ends; read by every thread (the pumps, the owner's close, a timeout). */
    private val closedFlag = AtomicBoolean(false)
    private val closed: Boolean get() = closedFlag.load()

    /**
     * [HANDSHAKING] until [start] is done with the handshake, then [ESTABLISHED]; [ENDED_IN_HANDSHAKE] when the pumps' job
     * ended before that. The handshake calls into ksl outside the lock (the peer's chain, the negotiated parameters, the SNI
     * ClientHello) and assigns [cached] and [overrideCtx]: the native session is never freed under it, so a job that ends
     * meanwhile only marks it here and [start] frees it once the handshake has returned or failed.
     */
    private val phase = AtomicInt(HANDSHAKING)
    private var readerJob: Job? = null

    /** Set once the handshake is over and the reader, writer and drainer pumps start (the handshake loop drains alone before). */
    @Volatile private var pumpsStarted = false
    private var writerJob: Job? = null

    /** The most plaintext one ksl_tcp_write takes (a record), learnt from a write that took less than offered; the writer's alone. */
    private var recordBytes = Int.MAX_VALUE

    /**
     * Plaintext from the peer. Closed cleanly after `close_notify`; closed with a [TlsException] on any other end, with a
     * [CancellationException] when the connection's job was cancelled (also before its reader pump first ran). When this
     * side's writes failed (the transport's, or [output] cancelled with a cause), it ends with that failure. What the peer
     * sent before is read first all the same, unless this side ended the session with an alert (see [output]): then only
     * what was decrypted by that time is, since a fatal alert ends both directions (RFC 9846 section 6.2). A cancel of it
     * without a cause ends it with an IOException, never cleanly: only `close_notify` is a clean end.
     */
    public val input: ByteReadChannel get() = inputView

    /**
     * Plaintext to the peer. Closing it sends `close_notify`; cancelling it with a cause fails the connection instead. The
     * peer then gets the fatal alert `internal_error` where OpenSSL can send one (a TLS 1.3 server, a TLS 1.2 client). A TLS
     * 1.3 client and a TLS 1.2 server have none, and end with `close_notify` (RFC 9846 section 6.1), as a stream closed in
     * order does: such a peer cannot see from TLS that the stream was cut, so a protocol whose messages end with the connection
     * alone needs an end mark of its own. What was cancelled before it was encrypted is dropped either way.
     *
     * On Android and a JVM without -ea a job's own cancellation (a `JobCancellationException`, as Ktor's `writer {}` or
     * `use` hand it on under a cancelled job) is not kept as a cause by this ktor-io channel: cancelled with one, the
     * output ends as if closed, with `close_notify` for every role. Cancel it with a plain `CancellationException` that
     * carries the job's (`CancellationException(e.message, e)`), or another failure, to fail the stream. While data already
     * written waits for the rest of a handshake message the peer has sent only in part, the connection does not see that
     * cancel until the rest comes or the transport ends; [close] ends it at once.
     */
    public val output: ByteWriteChannel get() = outputChannel

    /**
     * The chain the peer presented, leaf first, already verified by [TlsConfig.trust]; after a resumption, the chain cached
     * from the original handshake. Empty when the peer sent none (a client without a certificate under [ClientAuth.Optional]).
     */
    public val peerCertificates: List<Certificate> get() = presented

    @Volatile private var selectedFor: String? = null

    /**
     * A server whose [TlsConfig.sniSelector] chose this connection's identity and settings: the server_name of the
     * ClientHello it chose them for ([ClientHelloInfo.serverName]; unverified input), null when the ClientHello carried none or no
     * selector ran. The server engine holds requests on the connection to that name (RFC 9110 section 7.4).
     */
    @InternalKuicksilverApi
    public val sniSelectedFor: String? get() = selectedFor

    @Volatile private var selectedAlpn: List<String>? = null

    /**
     * A server whose [TlsConfig.sniSelector] chose this connection's settings: the ALPN list its answer set
     * ([ServerTlsOverride.alpn]) as it set it, `h3` included (the handshake went without it), null when it set none or no
     * selector ran. The server engine advertises HTTP/3 on the
     * connection only when this is null or names `h3` (RFC 7838: an alternative must serve the origin).
     */
    @InternalKuicksilverApi
    public val sniSelectedAlpn: List<String>? get() = selectedAlpn

    /**
     * The chain this side presents on this connection, leaf first: a server's identity as chosen for its ClientHello (the
     * [TlsConfig.sniSelector] override, or the snapshot of [TlsConfig.identity] current then), a client's certificate. After a
     * resumption, the identity chosen for the resumed handshake. Empty without one, or before the handshake chose it.
     */
    @ExperimentalKuicksilverApi
    public val localCertificates: List<Certificate> get() = (overrideCtx?.ctx ?: ctx).localChain

    /** The application protocol both sides agreed on (RFC 7301), or null when ALPN was not negotiated. */
    public var negotiatedAlpn: String? = null
        private set

    /**
     * The algorithm the peer's certificate chain came compressed with (RFC 8879, [TlsConfig.Builder.certificateCompression]), null
     * when it came uncompressed or the peer sent none (a resumption, a client without a certificate); set once the handshake
     * completed.
     */
    @ExperimentalKuicksilverApi
    public var peerCertificateCompression: CertificateCompression? = null
        private set

    /**
     * Whether the peer attempted a TLS 1.2 renegotiation on this connection: a server's HelloRequest, a client's ClientHello
     * after the handshake. Every renegotiation is refused (a no_renegotiation warning) and the connection goes on, except on a
     * connection that negotiated `h2`: RFC 9113 section 9.2.1, "An endpoint MUST treat a TLS renegotiation as a connection error
     * (Section 5.4.1) of type PROTOCOL_ERROR", so there [input] fails with [TlsException.Protocol] once the plaintext that came
     * before the attempt was read, and [output] stays open for the HTTP/2 layer's GOAWAY. True from before that failure on.
     */
    @InternalKuicksilverApi
    public val renegotiationAttempted: Boolean get() = renegotiation

    private val nearRecordLimit = Job()

    /**
     * Completes when this side's sending keys come near the records they may protect and nothing replaces them: TLS 1.2 with
     * AES-GCM, with an eighth of its 2^24.5 records left (`ksl` tells the same of AES-CCM and its 2^23 records, which the
     * fixed TLS 1.2 suites here do not include). RFC 9325 section 4.4: "When a sender is approaching CL, the
     * implementation SHOULD initiate a new handshake (in TLS 1.3, this can be achieved by sending a KeyUpdate message on the
     * established session) to rotate the session key." Renegotiation is off, so the new handshake is a new connection's: the
     * protocol above takes no new work on this one and lets what runs on it finish (HTTP/2's GOAWAY, HTTP/1.1's `close`).
     * [output] ends at the limit itself. Never completes on a TLS 1.3 connection, which sends a KeyUpdate, nor with
     * ChaCha20-Poly1305, and is not completed by the connection's end.
     */
    @InternalKuicksilverApi
    public val recordLimitNear: Job get() = nearRecordLimit

    /** Once per filled write buffer: an eighth of the limit is some 3 million records, a buffer a few. */
    private suspend fun checkRecordLimit() {
        if (protocolVersion != TlsVersion.Tls12 || nearRecordLimit.isCompleted) return
        // outside the lock: what waits runs on this coroutine (invokeOnCompletion)
        if (lock.withLock { Ksl.sslGet(s(), KslConst.GET_RECORD_LIMIT_NEAR)[0].toInt() } == 1) nearRecordLimit.complete()
    }

    @Volatile private var renegotiation = false

    /**
     * The session ended [input] itself and reads the transport no more, while the peer is still there and may send: a
     * renegotiation attempt on `h2` ([renegotiationAttempted]), where [output] stays open for the HTTP/2 layer's GOAWAY and
     * this side's close_notify. What the peer sent after the attempt (the rest of its handshake, an alert of its own) stays
     * unread in the transport, and a close over unread input makes the kernel reset the connection, which can erase the
     * GOAWAY before the peer read it (RFC 9112 section 9.6). The owner of the transport therefore reads and drops its input
     * after the write side's end, until the peer closes, before it closes the transport. False when the input ended any
     * other way: the peer's close_notify or alert, the transport's end, [cancelInput] (the pump then reads on and drops).
     */
    @InternalKuicksilverApi
    @Volatile
    public var inputEndedUnread: Boolean = false
        private set

    /**
     * Whether this TLS 1.3 connection failed because the peer sent a handshake message TLS 1.3 does not allow after the
     * handshake here and OpenSSL refused it with unexpected_message: a server's CertificateRequest, since ksl never offers
     * post_handshake_auth (RFC 9846 section 4.7.2), and any other. RFC 9113 section 9.2.3: "HTTP/2 clients MUST treat a TLS
     * post-handshake CertificateRequest message as a connection error (Section 5.4.1) of type PROTOCOL_ERROR"; OpenSSL fails
     * on the message before anyone sees its type, so the HTTP/2 layer takes every such refusal on `h2` for one. True from
     * before [input] fails with it.
     */
    @InternalKuicksilverApi
    public val postHandshakeMessageRefused: Boolean get() = refusedAfterHandshake

    @Volatile private var refusedAfterHandshake = false

    /** The TLS version in use; [TlsVersion.Tls12] only when [TlsConfig.versions] allowed it. */
    public var protocolVersion: TlsVersion = TlsVersion.Tls13
        private set

    /**
     * The key-exchange group of the handshake ([KeyExchangeGroups] names, e.g. [KeyExchangeGroups.X25519MLKEM768]; in TLS 1.2
     * the ECDHE curve); null until the handshake completed, and for a TLS 1.2 abbreviated handshake (a resumption, [sessionReused]),
     * which runs no key exchange.
     */
    @ExperimentalKuicksilverApi
    public var keyExchangeGroup: String? = null
        private set

    /** The Encrypted Client Hello outcome ([EchStatus]); [EchStatus.None] until the handshake completed. */
    @ExperimentalKuicksilverApi
    public var echStatus: EchStatus = EchStatus.None
        private set

    /** Client: an ECH configuration was set on this connection ([TlsConfig.echConfigList]). */
    private var echOffered = false

    /**
     * Client: until when the OCSP response the server stapled in the handshake is fresh (its nextUpdate, epoch seconds), 0
     * when none was checked; a resumed session keeps its full handshake's (`verifyForReuse` holds a coalesced origin to it).
     */
    @InternalKuicksilverApi
    public var stapleUntil: Long = 0L
        private set

    private fun s(): Long {
        if (closed || ssl == 0L) throw IllegalStateException("connection closed")
        return ssl
    }

    init {
        try {
            setUpClient()
        } catch (t: Throwable) {
            // the constructor fails, so nobody can close() this object: free what it holds (the context is the caller's)
            Ksl.sslFree(ssl)
            ssl = 0L
            scope.coroutineContext[Job]?.cancel()
            throw t
        }
        // the native state goes when the pumps' job ends, however it ends: close(), or the caller's job cancelled (the
        // documented "cancelling it ends the connection"), also when the owner never calls close()
        scope.coroutineContext[Job]!!.invokeOnCompletion { cause -> ended(cause) }
    }

    private fun setUpClient() {
        if (config.role == TlsRole.Client) {
            val name =
                when (val t = config.trust) {
                    is TrustConfig.ExpectedName -> {
                        t.name
                    }

                    is TrustConfig.Pinned -> {
                        (t.base as? TrustConfig.ExpectedName)?.name
                            ?: config.serverName
                    }

                    else -> {
                        config.serverName
                    }
                }
                    ?: throw TlsException.Config("a client needs serverName (or ExpectedName) as the reference identifier")
            val host = HostName.normalize(name)
            reference = host
            sniOf(config)?.let { Ksl.sslSet(ssl, KslConst.SET_SNI, it.encodeToByteArray()) }
            Ksl.sslSet(ssl, KslConst.SET_VERIFY_NAME, host.value.encodeToByteArray())
            echOffered = offerEch(ssl, config)
            cacheKey =
                SessionCache.key(
                    config.serverName,
                    host.value,
                    config.trust,
                    config.identity,
                    ech = echOffered,
                    revocation = config.revocation,
                )
        } else {
            stapleFor(ssl, config)
        }
    }

    // ---- handshake ----
    private var cached: SessionCache.Entry? = null // the entry consumed for this connection (single-use ticket)

    /** Server: the client CA as reloads replace it during the handshake; used under [lock]. */
    private val clientCa = ClientCaFollower()

    /** Server: the client CA bundle the client's certificate was judged under, once the handshake completed. */
    private var clientCaJudged: TrustConfig.AnchoredCa? = null

    /** Client: takes a cached session out of the cache and offers it, if its server would still be trusted ([stillTrusted]). */
    private suspend fun offerSession() {
        val entry = cacheKey?.let { sessionCache.take(it) } ?: return
        try {
            if (stillTrusted(entry)) {
                lock.withLock { Ksl.sslSetSession(s(), entry.session) }
                cached = entry
            }
        } catch (_: KslException.Internal) {
            // not a session this one can resume: a full handshake
        } finally {
            if (cached !== entry) entry.close()
        }
    }

    /**
     * ADR-0011: resumption never bypasses verification. A resumed handshake carries no certificate, so the chain kept with
     * the session is verified again, by whoever decides trust and pins included, before the session is offered: a server no
     * longer trusted then gets a full handshake, whose refusal is an alert, and not one that could only be cut off once it
     * completed (RFC 9846 section 6.2).
     */
    private suspend fun stillTrusted(entry: SessionCache.Entry): Boolean {
        if (!ctx.cachedStapleStillFresh(entry)) return false
        // a client identity reloaded since the ticket was issued: that session speaks for the old certificate
        if (entry.identityTag != ctx.identityTag) return false
        val name = reference!!
        if (ctx.verifyMode == KslConst.VERIFY_OPENSSL) return ctx.cachedChainStillTrusted(entry, name)
        // a ticket of the ECH partition resumes only under ECH: its name is hidden
        return verification.verify(entry.chain, name, hiddenName = echOffered) is VerifyResult.Accepted
    }

    private suspend fun handshake(timeout: Duration) {
        // our own deadline becomes a TlsException, an outer cancellation stays a CancellationException; completedWithin: a
        // handshake that completed as the deadline fired is a connection, not a timeout
        // What precedes the first flight and follows the last one is under the same deadline: the verification of a cached
        // session's chain and a Tofu first contact's store run the platform's or the application's code, which may wait on
        // the network, and a server's tickets wait for room on the transport. A refusal stays the failure when the
        // deadline passes while its alert is being written ([refusal]).
        completedWithin(timeout) {
            offerSession()
            handshakeLoop()
            clientCaJudged = lock.withLock { clientCa.finish(s()) }
            handshakeLoopEndedForTest?.invoke(this)
            handshakeCompletedForTest?.invoke(this)
            afterHandshake()
            // a Tofu first contact is remembered only now: CertificateVerify, Finished and the checks above passed
            try {
                verification.commitTrust()
            } catch (e: TlsException.Verify) {
                refuse(e) // another connection's first contact stored another key meanwhile
            }
            true
        } ?: throw (refusal ?: handshakeTimedOut(config, silentPeer = !handshakeDone && !awaitsVerdict && !asksSelector))
        pumpsStarted = true
        readerJob =
            scope.launch {
                readerPumpStartForTest?.invoke(this@TlsConnection)
                readerPump()
            }
        writerJob = scope.launch { writerPump() }
        scope.launch { drainerPump() }
    }

    private suspend fun handshakeLoop() {
        val buf = ByteArray(16 * 1024)
        while (true) {
            val rc =
                try {
                    lock.withLock {
                        clientCa.follow(s(), overrideCtx?.ctx ?: ctx)
                        Ksl.drive(s()).also { deliverKeylog() }
                    }
                } catch (e: KslException.Internal) {
                    presented =
                        chain()
                    // a fatal alert of the peer ends the session with nothing owed to it, also when the drain below is cut short
                    if (e.alert and 0xff != 0 && e.alert and 0x100 != 0) peerAlerted = true
                    val failure = handshakeFailure(e)
                    val alerts = e.alert and 0xff != 0 && e.alert and 0x100 == 0
                    if (alerts) refusal = failure
                    drainToTransport() // the alert leaves before we give up
                    if (alerts) alertSent = true
                    throw failure
                }
            // before the drain, which may wait for room past the deadline: a server's tickets go out with this last drive
            if (rc == KslConst.OK) handshakeDone = true
            val sent = drainToTransport()
            when (rc) {
                KslConst.OK -> {
                    return
                }

                // ksl answers WANT_READ when OpenSSL wants to write too: a flight larger than the BIO pair holds (about 17 KiB:
                // a long chain, a large stapled OCSP response) stops there. What it wrote went out just now; drive again for
                // the rest before waiting for the peer, which waits for that rest. `sent` counts every byte of this flight
                // only because nothing else drains during the handshake: the pumps (the drainer among them) start after
                // handshakeLoop returns; a drainer running here could take the bytes and leave `sent` 0, a wait that never ends
                KslConst.WANT_READ if sent > 0 -> {
                    check(!pumpsStarted) { "a drainer runs during the handshake" }
                    continue
                }

                KslConst.WANT_READ -> {
                    val n = transportIn.readAvailable(buf, 0, buf.size)
                    if (n <
                        0
                    ) {
                        peerEnded = true
                        // a failed transport (a reset) answers -1 too: its failure stays the cause
                        throw TlsException.Protocol(null, "transport closed during the TLS handshake", transportIn.closedCause)
                    }
                    feed(buf, n)
                }

                KslConst.WANT_VERIFY -> {
                    presented = chain()
                    // after an ECH rejection the certificate is the public_name's (RFC 9849 section 6.1.7)
                    val v = verifyNameOf(s(), reference!!, echOffered)
                    awaitsVerdict = true // what ends the wait for the verdict ends the pause too ([giveUp])
                    val r = verification.verify(presented, v.name, echPublicName = v.publicName, hiddenName = v.hidden)
                    lock.withLock { resume(r) }
                    awaitsVerdict = false
                }

                KslConst.WANT_SNI -> {
                    asksSelector = true
                    selectIdentity()
                    asksSelector = false
                }

                KslConst.EOF -> {
                    peerEnded = true
                    throw TlsException.Protocol(null, "the peer ended the TLS handshake with close_notify", null)
                }

                else -> {
                    throw TlsException.Protocol(null, "unexpected ksl state $rc", null)
                }
            }
        }
    }

    @OptIn(ExperimentalKuicksilverApi::class)
    private fun handshakeFailure(e: KslException.Internal): TlsException {
        rejection?.let { return TlsException.Verify(it, presented) }
        // the message is all a log shows of it: the application's text stays in the cause
        sniFailure?.let { return TlsException.Protocol(null, "sniSelector failed", it) }
        if (echOffered) echRejection(s(), e)?.let { return it }
        return (e.pinRefusal(s(), overrideCtx?.ctx?.config ?: config, presented) ?: e.toTlsFailure(presented)).first
    }

    private fun resume(r: VerifyResult) {
        when (r) {
            is VerifyResult.Accepted -> {
                r.issuerCandidate()?.let { Ksl.sslSet(s(), KslConst.SET_ISSUER_CANDIDATE, it) }
                Ksl.sslVerifyResume(s(), true, 0)
            }

            is VerifyResult.Rejected -> {
                Ksl.sslVerifyResume(s(), false, config.refusalAlert(r.reason))
                rejection =
                    r.reason
            }
        }
    }

    private var rejection: VerifyReason? = null

    /** The peer ended its side during the handshake, with close_notify or without. */
    private var peerEnded = false

    /** The handshake stands at ksl's pause for the certificate's verdict. */
    private var awaitsVerdict = false

    /** The handshake stands at ksl's pause for the application's [TlsConfig.sniSelector]. */
    private var asksSelector = false

    /**
     * The application's selector failed, or the context of its answer could not be built: the handshake ends with
     * `internal_error` and a [TlsException.Protocol] that has this as its cause ([handshakeFailure]).
     */
    private var sniFailure: Throwable? = null

    private suspend fun selectIdentity() {
        if (config.sniSelector == null) throw TlsException.Config("ksl paused for SNI without a selector")
        val ch = Ksl.sslClientHello(s())
        val info = clientHelloInfo(ch)
        selectedFor = info.serverName
        // decided first, resumed once: what the selector or the override's context throws is an alert to the client (RFC
        // 9846 section 6.2), never an exception that leaves the handshake paused and the client waiting
        var override: ServerTlsOverride? = null
        val alert =
            try {
                when (val verdict = config.askSniSelector(info)) {
                    is SniVerdict.Override -> {
                        // its TCP context selects from the list without h3, and refuses every client when h3 was all of it
                        // (tcpAlpnPolicy)
                        overrideCtx = KslContext.acquire(config.overrideConfigs.of(config, verdict.override), quic = false)
                        override = verdict.override
                        0
                    }

                    // unrecognized_name, or missing_extension without a default identity
                    is SniVerdict.Refuse -> {
                        verdict.alert
                    }

                    is SniVerdict.Failed -> {
                        throw verdict.cause
                    }

                    SniVerdict.Default -> {
                        0
                    }
                }
            } catch (t: Throwable) {
                if (t is CancellationException) currentCoroutineContext().ensureActive()
                sniFailure = t
                ALERT_INTERNAL_ERROR
            }
        val chosen = override
        val o = overrideCtx
        if (alert == 0 && chosen != null && o != null) {
            selectedAlpn = chosen.alpn?.toList()
            lock.withLock {
                // the override's identity staples its own response, never the default identity's
                if (config.ocspStapling != null || chosen.ocspStapling != null) {
                    Ksl.sslSet(s(), KslConst.SET_OCSP_RESPONSE, chosen.ocspStapling?.currentForSession ?: ByteArray(0))
                }
                Ksl.sslSniResume(s(), o.ctx.handle, 0)
            }
        } else {
            lock.withLock { Ksl.sslSniResume(s(), 0L, alert) }
        }
    }

    private suspend fun afterHandshake() {
        negotiatedAlpn = Ksl.sslGet(s(), KslConst.GET_ALPN).takeIf { it.isNotEmpty() }?.decodeToString()
        protocolVersion = if (Ksl.sslGet(s(), KslConst.GET_VERSION)[1].toInt() == 0x03) TlsVersion.Tls12 else TlsVersion.Tls13
        reused = Ksl.sslGet(s(), KslConst.GET_SESSION_REUSED)[0].toInt() == 1
        keyExchangeGroup = groupOf(s())
        echStatus = echStatusOf(s())
        if (config.role == TlsRole.Client) stapleUntil = if (reused) cached?.stapleUntil ?: 0L else stapleUntilOf(s())
        peerCertificateCompression = CertificateCompression.of(Ksl.sslGet(s(), KslConst.GET_CERT_COMPRESSION))
        presented = chain()
        val effective = overrideCtx?.ctx?.config ?: config
        if (effective.role == TlsRole.Client) {
            if (reused) {
                // no Certificate on a resumed handshake: the cached chain, which passed before the session was offered ([stillTrusted])
                presented = (cached ?: throw TlsException.Protocol(null, "resumed session without a cached chain", null)).chain
            } else if (ctx.verifyMode == KslConst.VERIFY_OPENSSL) {
                // the last line: ksl judged the pins with the certificate ([handshakeFailure])
                val r = verification.pinCheck(validated())
                if (r is VerifyResult.Rejected) refuse(r.reason)
            }
        } else {
            val pinnedClients = effective.clientAuth != ClientAuth.None && effective.trust is TrustConfig.Pinned
            // ClientAuth.Optional: a client without a certificate is accepted (its session can never gain one); a presented one must pass the pins
            val anonymous = effective.clientAuth == ClientAuth.Optional && presented.isEmpty()
            // a resumed session carries only the client's leaf, so a CA pin cannot be re-checked; it resumed under this trust configuration's
            // session context, and with pinned clients ksl encrypts a ticket only on the explicit request below and resumes only tickets
            // stamped that way (ksl_ctx.c ticket callbacks): the verdict travels with it
            if (pinnedClients &&
                !reused &&
                !anonymous
            ) {
                val r = Verification(effective).pinCheck(validated())
                if (r is VerifyResult.Rejected) refuse(r.reason)
            }
            // a ReloadableCa reloaded since the certificate was judged: it must pass the bundle current now. Tickets OpenSSL
            // already sent in the handshake (not with pinned clients) are bound to the old bundle's session context, so they
            // resume nothing once it is replaced
            if (!anonymous) (overrideCtx?.ctx ?: ctx).recheckClientChain(presented, clientCaJudged)?.let { refuse(it) }
            // explicit tickets: after the pin verdict (never before), six after a full handshake as KslContext's count for the other
            // servers (RFC 9846 appendix C.4), and one after a resumption (client tickets are single-use): the only one with
            // pinned clients, whose contexts let OpenSSL send none, and otherwise one more than the single ticket OpenSSL
            // itself sends on a resumption, so such a client gets two. TLS 1.3 only: OpenSSL refuses the request on TLS 1.2,
            // whose ticket travels in the handshake (renewed there on a resumption)
            if ((pinnedClients || reused) && protocolVersion == TlsVersion.Tls13) {
                lock.withLock { repeat(if (reused) 1 else TCP_TICKETS) { Ksl.sslNewSessionTicket(s()) } }
                drainToTransport()
            }
        }
    }

    /**
     * The handshake completed for OpenSSL, its last flight perhaps still waiting for room: the peer's may have too, whatever
     * this side still decides or waits for.
     */
    private var handshakeDone = false

    /**
     * What this side failed the handshake with, or [refuse]d the completed one: kept for a deadline that passes while its
     * alert leaves.
     */
    private var refusal: TlsException? = null

    /**
     * Refuses a peer whose handshake completed for OpenSSL, on both sides perhaps: RFC 9846 section 6.2, "it SHOULD send an
     * appropriate fatal alert", the alert of [reason] as a refusal during the handshake sends it ([resume]), where OpenSSL
     * can send one ([canSendFailureAlert]), else close_notify ([sendLastWord]).
     */
    private suspend fun refuse(reason: VerifyReason): Nothing = refuse(TlsException.Verify(reason, presented))

    private suspend fun refuse(e: TlsException.Verify): Nothing {
        refusal = e
        sendLastWord(config.refusalAlert(e.reason))
        close()
        throw e
    }

    /**
     * Ends the session of a completed handshake that is given up, with [alert] where OpenSSL can send one, else with the
     * close_notify RFC 9846 section 6.1 asks for unless an error alert was sent. Neither while part of a handshake message of
     * the peer is still to come: the transport fails then ([mayEndTransport]). The native session is used directly: that of a
     * cancelled context counts as closed, and [start] alone frees it.
     */
    private suspend fun sendLastWord(alert: Int) {
        drainToTransport() // room in ksl's pair for what follows
        var notified = false
        val alerted =
            lock.withLock {
                if (ssl == 0L) return
                Ksl.tcpAbort(ssl, alert).also { if (!it) notified = queueCloseNotify(ssl) }
            }
        drainToTransport()
        if (alerted) alertSent = true
        if (notified) closeNotifySent = true
    }

    /** Whether [ssl] took this side's close_notify, under [lock]: sent by the next drain. */
    private fun queueCloseNotify(ssl: Long): Boolean {
        val answer = runCatching { Ksl.tcpShutdown(ssl) }.getOrNull()
        return answer == KslConst.OK || answer == KslConst.WANT_READ
    }

    /**
     * The last this side says when [start] gives the connection up for [failure] (null: its context was cancelled).
     * RFC 9846 section 6.1: "Each party MUST send a "close_notify" alert before closing its write side of the connection,
     * unless it has already sent some error alert"; for a handshake cancelled "for some reason unrelated to a protocol
     * failure", user_canceled before it. OpenSSL has no call for either during a handshake, so what is sent depends on where
     * it stopped:
     * - the certificate's verdict is awaited: the verdict becomes a refusal with internal_error, OpenSSL's to send;
     * - what this side writes is still plaintext: the records are written here ([closureRecords]);
     * - the handshake keys are in use, or a record is half written: nothing can be sent;
     * - the handshake completed: internal_error where OpenSSL can send one (`ksl_tcp_abort`), else, from a TLS 1.3 client and
     *   a TLS 1.2 server, close_notify ([sendLastWord]).
     * Where nothing is sent the transport fails instead of ending ([mayEndTransport]).
     * What ksl still holds goes out first: it needs the room, and the peer the bytes before the alert. A refusal whose own
     * alert was cut short ([refuse]) is not tried again.
     */
    private suspend fun giveUp(failure: Throwable?) {
        if (mayEndTransport || refusal != null) return
        if (handshakeDone) return sendLastWord(ALERT_INTERNAL_ERROR)
        drainToTransport()
        val queued =
            lock.withLock {
                when {
                    ssl == 0L -> {
                        return
                    }

                    awaitsVerdict -> {
                        Ksl.sslVerifyResume(ssl, false, ALERT_INTERNAL_ERROR)
                        try {
                            Ksl.drive(ssl)
                            false
                        } catch (e: KslException.Internal) {
                            e.alert and 0x100 == 0 && e.alert and 0xff != 0
                        }
                    }

                    Ksl.sslGet(ssl, KslConst.GET_HANDSHAKE_PLAINTEXT)[0].toInt() != 1 -> {
                        return
                    }

                    else -> {
                        false
                    }
                }
            }
        if (queued) {
            drainToTransport()
            alertSent = true
        } else if (!awaitsVerdict) {
            val records = closureRecords(failure, peerEnded)
            drainLock.withLock {
                transportOut.writeFully(records)
                transportOut.flush()
            }
            if (records === FATAL_INTERNAL_ERROR) alertSent = true else closeNotifySent = true
        }
    }

    // ---- pumps ----

    /**
     * Whether a pump that caught [e] is cancelled itself, by [close] or with the caller's job (whose cancellation may reach
     * the transport, a job beside this one under the same parent, before it reaches the pumps). Any other
     * [CancellationException] is what a channel failed with, the transport's owner cancelled or the application's stream cut:
     * it ends this connection as every other failure does, or its channels would stay open with no pump behind them.
     */
    private suspend fun cancelledItself(e: Throwable): Boolean =
        e is CancellationException && (!currentCoroutineContext().isActive || callerJob?.isCancelled == true)

    /** What ended this side's writes ([writesFailed]); the reader pump ends [input] with it. */
    @Volatile private var writeFailure: TlsException? = null

    /**
     * This side ended the session itself, because the application's output failed ([sendFailureAlert]): ksl decrypts no more.
     * Set under [lock], after [writeFailure], which the reader pump then ends [input] with.
     */
    private var sessionAborted = false

    /** The job the reader pump waits for the transport's input under: [writesFailed] cancels it, which ends that wait alone. */
    private val transportWait = Job(scope.coroutineContext[Job])

    /**
     * The writer or the drainer pump failed: the connection is over. The application's writer gets the failure at once: with
     * nobody draining the output any more, a writer of a long body would wait on a full buffer for good, holding its
     * connection. [input] is the reader pump's to end, as at any other failure: what the peer sent before it (an early
     * answer to that body) is the application's first, then the failure.
     */
    private fun writesFailed(e: Throwable) {
        val failure = failureOf(e)
        if (writeFailure == null) writeFailure = failure
        outputChannel.cancel(failure)
        transportWait.cancel()
    }

    /** The ciphertext the transport holds now; none of a failed one's, whose cause ktor's readBuffer throws. */
    private fun transportHolds(): Int = runCatching { transportIn.availableForRead }.getOrDefault(0)

    private suspend fun feed(
        buf: ByteArray,
        n: Int,
    ) {
        var off = 0
        while (off <
            n
        ) {
            val used = lock.withLock { Ksl.tcpFeed(s(), buf, off, n - off) }
            if (used <=
                0
            ) {
                throw TlsException.Protocol(null, "ksl refused ciphertext", null)
            }
            framing.complete(buf, off, used) // the handshake's reads can end inside the first record after it
            off += used
        }
    }

    /**
     * Ciphertext goes out under [drainLock]: the writer pump and the [drainerPump] both drain, and two drains interleaving
     * between `tcpDrain` and the write would reorder records on the wire (the peer fails with bad_record_mac) or write the
     * transport concurrently. Order: [drainLock], then [lock]. The reader pump never drains itself: a drain also takes the
     * application data the writer pump encrypted and waits for room on the transport, and a reader pump waiting there stops
     * reading, so two peers writing at once over full transports would each wait for the other to read. It asks the
     * [drainerPump] instead ([drainRequests]).
     */

    /** Returns the bytes it wrote to the transport. */
    private suspend fun drainToTransport(): Int {
        var sent = 0
        drainLock.withLock {
            // set after ksl queued the alert (noteReadAlert): this drain takes it out
            val alertQueued = alertPending
            while (true) {
                val n = lock.withLock { if (ssl == 0L) 0 else Ksl.tcpDrain(ssl, drainBuffer, 0, drainBuffer.size) }
                if (n <= 0) break
                // counted before the transport has them (under drainLock: one drain at a time): once they are flushed,
                // whoever reads the transport takes them on another thread, and a count made after the flush was for a
                // moment behind the transport's own ([ciphertextSent])
                cipherSent += n
                transportOut.writeFully(drainBuffer, 0, n)
                sent += n
            }
            transportOut.flush()
            if (alertQueued) alertSent = true
        }
        drained.trySend(Unit)
        return sent
    }

    @Volatile private var cipherSent = 0L

    @Volatile private var plainSent = 0L

    /**
     * The ciphertext bytes this session has given to `transportOut` so far: records of [output], alerts, handshake and
     * post-handshake messages. With [plaintextSent], it tells an engine what must still reach the kernel before the
     * plaintext written up to some point has left it: the transport's own count against this one. Bytes are counted
     * before `transportOut` gets them, so at any moment the transport has taken no more than this count says, and a
     * count of what the transport took, read before this one, is never ahead of it. An engine that compares the growth of
     * the two from a moment on relies on that: with the transport's count ahead at that moment, its growth from then on
     * stays short of this one's by that much, however long the engine waits. A piece is counted even if its write then
     * fails: the count may run ahead of a transport that failed, never behind one that took the bytes.
     */
    @InternalKuicksilverApi
    public val ciphertextSent: Long get() = cipherSent

    /**
     * The bytes of [output] whose records this session has written to `transportOut` so far. A flush of [output] does not
     * say so: it returns once the channel holds less than its capacity, and the writer pump may still hold a piece it has
     * read but not yet encrypted, or encrypted but not yet written. It only grows; [ciphertextSent] has grown by those
     * records first.
     */
    @InternalKuicksilverApi
    public val plaintextSent: Long get() = plainSent

    private val drainLock = Mutex()
    private val drainBuffer = ByteArray(16 * 1024)

    /** Times the reader pump woke the drainer after a pass of records (tests: not after passes of application data). */
    @Volatile internal var drainWakeupsForTest: Int = 0

    /** Numbered by the reader pump, which alone asks, when what it fed may have produced ciphertext (handshake messages, alerts, key updates). */
    private val drainRequests = Channel<Int>(Channel.CONFLATED)

    /** The number of the last drain asked for ([askDrain]); the drainer has done it once [drainsDone] says the same. */
    @Volatile private var drainsAsked = 0

    @Volatile private var drainsDone = 0

    /** The drainer has done all the reader pump asked for so far (tests: once a byte was read, the passes before it have asked). */
    internal val drainerIdleForTest: Boolean get() = drainsDone == drainsAsked

    /** Asks the [drainerPump] for a drain; the reader pump's alone. */
    private fun askDrain() {
        val n = drainsAsked + 1
        drainsAsked = n
        drainRequests.trySend(n)
    }

    /**
     * The writer pump's write, or its close_notify, waits for the peer: part of a post-handshake message arrived (RFC 9846 section 5.1 lets it be
     * "fragmented across several records"), and OpenSSL writes nothing before its rest. Set and cleared under [lock], so the
     * read that takes the rest always finds it set; [inputProgress] then wakes the writer.
     */
    @Volatile private var writeAwaitsPeer = false

    /** Signalled by the reader pump after a read when the writer pump waits for one ([writeAwaitsPeer]); closed once it reads no more. */
    private val inputProgress = Channel<Unit>(Channel.CONFLATED)

    /** Signalled after each drain: a reader pump whose read must write first waits for room here, not for transport input. */
    private val drained = Channel<Unit>(Channel.CONFLATED)

    /** Drains for the reader pump, so that the reader pump never waits on the transport. */
    private suspend fun drainerPump() {
        try {
            for (n in drainRequests) {
                drainToTransport()
                drainsDone = n
            }
        } catch (e: Throwable) {
            if (cancelledItself(e)) throw e
            writesFailed(e) // before the reader pump sees [drained] closed: it ends the input with that failure
            drained.close()
        }
    }

    /**
     * Decrypts the peer's records into [input]. Per pass it takes all the ciphertext the transport holds (up to
     * [READ_CHUNK]), feeds it a record's worth at a time and gathers the plaintext of every record decrypted meanwhile,
     * handing it to [input] in one write. Each hand-over to another coroutine can cost a thread wake-up, which cost more
     * than the decryption: the drainer is asked to send what reading produced only when it can have produced something
     * (a pass of records that carried no application data: a KeyUpdate, a NewSessionTicket, an alert; a renegotiation
     * refused; the peer's close_notify; ksl waiting to write), not after every pass of application data.
     */
    private suspend fun readerPump() {
        val cipher = ByteArray(READ_CHUNK)
        val plain = ByteArray(READ_CHUNK)
        var have = 0 // plaintext gathered in [plain], not handed to the application yet
        // the records of a pass: those whose last byte was fed, and the reads that gave application data (one per record,
        // SSL_read takes one record at a time); more of the first means a record without application data
        var recordsInPass = 0
        var dataReadsInPass = 0
        var firstPass = true
        var readsLeft = READ_AFTER_WRITE_FAILURE

        /**
         * Waits until the transport has input, ended or failed. Once this side's writes failed it waits no more: what the
         * transport already holds is read, up to a bound (the peer may never stop sending), then the write's failure ends
         * the input.
         */
        suspend fun awaitTransport() {
            if (writeFailure == null && transportHolds() == 0) {
                try {
                    withContext(transportWait) { transportIn.awaitContent() }
                } catch (e: Throwable) {
                    if (cancelledItself(e)) throw e
                    // else the writes failed (below), or the transport did: the read that follows reports it
                }
            }
            writeFailure?.let { if (readsLeft <= 0 || transportHolds() == 0) throw it }
        }

        // a ticket that preceded these bytes is cached before the application sees them: a client that reads one response
        // and closes would otherwise cancel this pump first
        suspend fun deliver() {
            rememberSession()
            if (have == 0) return
            var dropped = droppingInput
            if (!dropped) {
                try {
                    inputChannel.writeFully(plain, 0, have)
                } catch (e: Throwable) {
                    // [cancelInput] woke this write: what the application will not read is dropped from now on
                    if (!droppingInput) throw e
                    currentCoroutineContext().ensureActive()
                    dropped = true
                }
            }
            if (dropped) {
                droppedInput += have
                // more than the bound: the rest is not read at all, and the owner's close comes under it ([cancelInput])
                if (dropBounded && droppedInput > INPUT_DROP_LIMIT) throw InputDropLimitReached()
            }
            have = 0
        }

        /** Reads every record ksl can decrypt now; false when the input ended (close_notify). */
        suspend fun decryptAvailable(): Boolean {
            while (true) {
                if (plain.size - have < MAX_PLAINTEXT_RECORD) deliver()
                val r =
                    try {
                        // at most one record per call (SSL_read): offering more only makes the JNI layer copy and wipe more
                        // a read may have taken the peer's KeyUpdate and written ours in answer: their secrets go to the sink now
                        lock.withLock {
                            try {
                                if (sessionAborted) {
                                    SESSION_ABORTED
                                } else {
                                    Ksl.tcpRead(s(), plain, have, MAX_PLAINTEXT_RECORD).also { deliverKeylog() }
                                }
                            } finally {
                                // here, not once the plaintext is handed over: that may wait for the application
                                if (writeAwaitsPeer) {
                                    writeAwaitsPeer = false
                                    inputProgress.trySend(Unit)
                                }
                            }
                        }
                    } catch (
                        e: KslException.Internal,
                    ) {
                        // the plaintext before the failure stays the application's; a drop that passes its bound there
                        // does not replace the failure, which stays the cause
                        val pastBound =
                            try {
                                deliver()
                                null
                            } catch (b: InputDropLimitReached) {
                                b
                            }
                        if (refusedPostHandshakeMessage(protocolVersion, e)) refusedAfterHandshake = true
                        noteReadAlert(e)
                        throw e.toTlsFailure(presented).first.also { f -> pastBound?.let { f.addSuppressed(it) } }
                    }
                when {
                    r > 0 -> {
                        have += r
                        dataReadsInPass++
                    }

                    r == 0 -> {
                        // a read that refused the peer's renegotiation answers nothing read (ksl_tcp_read): the plaintext
                        // before it goes first, and what came after it is read only once this looked
                        deliver()
                        checkRenegotiation()
                        // ksl must write first (a handshake message under way) and its pair is full: the records already
                        // fed are read once the drainer made room, not when the transport brings more input
                        drained.tryReceive()
                        askDrain()
                        // closed when the drainer failed: no room comes any more, and nothing more can be read
                        if (drained.receiveCatching().isClosed) throw checkNotNull(writeFailure)
                    }

                    r == SESSION_ABORTED -> {
                        deliver()
                        throw checkNotNull(writeFailure)
                    }

                    r == -KslConst.EOF -> {
                        inputProgress.close() // before anything that may wait for the application
                        deliver()
                        askDrain()
                        try {
                            inputChannel.flushAndClose()
                        } catch (e: Throwable) {
                            if (!droppingInput) throw e // cancelled by [cancelInput]: nothing more to end
                            currentCoroutineContext().ensureActive()
                        }
                        return false
                    }

                    else -> {
                        return true
                    } // WANT_READ
                }
            }
        }
        try {
            if (!decryptAvailable()) return
            while (true) {
                // nothing more to decrypt: what was gathered goes to the application before the pump waits for the transport.
                // A record without application data may have produced ciphertext (an alert; an answer to the peer's
                // KeyUpdate, which RFC 9846 section 4.7.3 wants "prior to sending its next Application Data record", and the
                // writer pump drains before that anyway): the drainer sends it now. The pass before the first transport read
                // always asks (records that came with the handshake's last flight), and so does every pass once the record
                // framing could not be followed
                if (firstPass || framing.lost || recordsInPass > dataReadsInPass) {
                    drainWakeupsForTest++
                    askDrain()
                }
                firstPass = false
                recordsInPass = 0
                dataReadsInPass = 0
                deliver()
                awaitTransport()
                var n = transportIn.readAvailable(cipher, 0, cipher.size)
                if (n < 0) {
                    // a failed transport (a reset) answers -1 too: its failure stays the cause
                    val cause = transportIn.closedCause
                    if (cause != null && cancelledItself(cause)) throw cause // the transport went with the caller's job, as this does
                    throw TlsException.Protocol(null, "transport closed without close_notify (truncation)", cause)
                }
                // one read gives at most one buffer segment (8 KiB): what else is there already joins this pass. A transport
                // that failed meanwhile throws its cause here even with bytes buffered (ktor's readBuffer): the bytes read so
                // far are fed first, and the next pass's read reports the failure
                try {
                    while (n < cipher.size && transportIn.availableForRead > 0) {
                        val more = transportIn.readAvailable(cipher, n, cipher.size - n)
                        if (more <= 0) break
                        n += more
                    }
                } catch (e: Throwable) {
                    if (cancelledItself(e)) throw e
                    // else reported by the next pass's first read
                }
                if (writeFailure != null) readsLeft -= n
                var off = 0
                while (off < n) {
                    // a record's worth at a time: ksl's pair takes some 17 KiB, and the JNI layer copies all it is offered
                    val len = minOf(n - off, FEED_CHUNK)
                    val used = if (refuseFeedForTest?.invoke() == true) 0 else lock.withLock { Ksl.tcpFeed(s(), cipher, off, len) }
                    if (used <= 0) {
                        deliver() // the plaintext of this pass before the refusal stays the application's
                        throw TlsException.Protocol(null, "ksl refused ciphertext", null)
                    }
                    recordsInPass += framing.complete(cipher, off, used)
                    off += used
                    if (!decryptAvailable()) return
                }
            }
        } catch (
            _: InputDropLimitReached,
        ) {
            // the application's input is already cancelled ([cancelInput]); the pump just ends, and with it [shutdown]'s wait
        } catch (
            e: Throwable,
        ) {
            if (e is CancellationException && cancelledItself(e)) {
                inputChannel.cancel(keptCancellation(e))
                throw e
            }
            inputProgress.close() // a write that waits for the peer fails now, whether or not the application reads
            // the plaintext decrypted before the failure (a truncation: the transport ended without close_notify) is still
            // the application's; it gets the failure once it has read that, never a clean end
            inputView.failAfterBuffered(failureOf(e))
        } finally {
            inputProgress.close()
        }
    }

    /**
     * Notes a renegotiation the peer attempted (TLS 1.2 only; ksl refused it) and lets its no_renegotiation warning leave. On a
     * connection that negotiated `h2` it ends the input (RFC 9113 section 9.2.1: a connection error of type PROTOCOL_ERROR,
     * which the HTTP/2 layer sends); elsewhere the connection goes on.
     */
    private suspend fun checkRenegotiation() {
        if (renegotiation || protocolVersion != TlsVersion.Tls12) return
        if (lock.withLock { Ksl.sslGet(s(), KslConst.GET_RENEGOTIATION)[0].toInt() } == 0) return
        renegotiation = true
        askDrain()
        if (negotiatedAlpn == HTTP2_ALPN) {
            inputEndedUnread = true // before the failure reaches the application, whose close reads it
            throw TlsException.Protocol(
                null,
                "the peer attempted a TLS renegotiation, which HTTP/2 forbids (RFC 9113 section 9.2.1: a connection error of type PROTOCOL_ERROR)",
                null,
            )
        }
    }

    private suspend fun writerPump() {
        val buf = ByteArray(16 * 1024)
        try {
            while (true) {
                val n =
                    try {
                        outputChannel.readAvailable(buf, 0, buf.size)
                    } catch (e: Throwable) {
                        // a reader suspended when the output fails gets the cause thrown, one that comes later gets -1
                        if (outputChannel.closedCause == null) throw e
                        -1
                    }
                if (n < 0) {
                    // ktor answers -1 for an output failed with a cause as for one closed: a failed one (the application's
                    // stream failed) gets an error alert where OpenSSL can send one, and close_notify elsewhere (RFC 9846
                    // section 6.1)
                    outputChannel.closedCause?.let {
                        sendFailureAlert(it)
                        throw it
                    }
                    shutdownSend()
                    return
                }
                var off = 0
                while (off < n) {
                    // ksl takes one record per call: offering more only makes the JNI layer copy bytes it does not take (32
                    // times what it takes with a 512-byte max_fragment_length)
                    val ask = minOf(n - off, recordBytes)
                    writesTriedForTest++
                    val w =
                        try {
                            // a write carries a pending KeyUpdate (ours, or the one due at the record limit)
                            lock.withLock {
                                Ksl.tcpWrite(s(), buf, off, ask).also {
                                    deliverKeylog()
                                    if (it == -KslConst.WANT_READ) writeAwaitsPeer = true
                                }
                            }
                        } catch (
                            e: KslException.Internal,
                        ) {
                            alertAfterFailedWrite(e)
                            throw e.toTlsFailure(presented).first
                        }
                    if (w > 0) {
                        if (w < ask) recordBytes = w // a whole record was less than offered: that is the session's record size
                        off += w
                    } else if (w != -KslConst.WANT_WRITE && w != -KslConst.WANT_READ) {
                        // nothing makes this write go through: the peer ended the session, or an answer ksl does not document
                        throw TlsException.Protocol(null, "the TLS session takes no more data", null)
                    }
                    drainToTransport() // WANT_WRITE: the room the next try needs
                    // the records of these bytes are in the transport now (the drain above wrote and flushed them)
                    if (w > 0) plainSent += w
                    // tried again after each read of the peer's records, never meanwhile; none comes once the reader pump ended
                    if (w == -KslConst.WANT_READ && inputProgress.receiveCatching().isClosed) {
                        throw TlsException.Protocol(null, "the peer's handshake message ended incomplete, and no data can follow it", null)
                    }
                }
                checkRecordLimit()
            }
        } catch (
            e: Throwable,
        ) {
            if (cancelledItself(e)) throw e
            writesFailed(e)
        }
    }

    /**
     * RFC 9846 section 6.1: "Each party MUST send a 'close_notify' alert before closing its write side of the connection,
     * unless it has already sent some error alert". The application's stream failed: internal_error (80) follows what was
     * already sent, where OpenSSL can send one ([canSendFailureAlert]). That session takes no more data and gives none, so
     * [input] ends with [cause] too. Elsewhere close_notify follows it: the session still reads what the transport holds, then
     * [input] ends with [cause], without waiting for the peer. Nothing is sent once the writes had failed ([writesFailed]
     * cancelled the output): neither would reach the peer, and the reader pump still needs the session for what the transport
     * holds.
     */
    private suspend fun sendFailureAlert(cause: Throwable) {
        val alerts = canSendFailureAlert()
        val sent =
            lock.withLock {
                if (ssl == 0L || closed || writeFailure != null) return
                writeFailure = failureOf(cause)
                sessionAborted = alerts
                alerts && Ksl.tcpAbort(ssl)
            }
        if (sent) {
            drainToTransport()
            alertSent = true
        } else {
            transportWait.cancel() // the input ends now, not once the peer made room for what is sent here
            withTimeoutOrNull(SHUTDOWN_TIMEOUT) { shutdownSend(awaitPeer = false) }
        }
    }

    /**
     * Whether OpenSSL can send an error alert on this established connection. It has no public call for that (4.1): it sends
     * one only when building a handshake message fails, and only two of those run a callback of ksl first (`ksl_tcp_abort`): a
     * TLS 1.3 server's NewSessionTicket and a TLS 1.2 client's renegotiation ClientHello. A TLS 1.3 client and a TLS 1.2
     * server have none.
     */
    private fun canSendFailureAlert(): Boolean = (protocolVersion == TlsVersion.Tls13) == (config.role == TlsRole.Server)

    /**
     * A fatal alert of this side was written and flushed to the transport: the one that failed the application's stream
     * (internal_error), one ksl raised at a refused write, or one it raised reading the peer's records (bad_record_mac,
     * decode_error, unexpected_message). Its owner may end the transport with a FIN, the peer fails on the alert (RFC 9846
     * section 6.1: no close_notify is owed after an error alert); a reset could erase the alert before the peer read it.
     */
    @InternalKuicksilverApi
    @Volatile
    public var alertSent: Boolean = false
        private set

    /** ksl raised a fatal alert reading the peer's records and queued it: the next drain sends it ([alertSent]). */
    @Volatile private var alertPending = false

    /** ksl raised a fatal alert reading the peer's records that has not left yet: [sendPendingAlert] sends it. */
    @InternalKuicksilverApi
    public val alertUnsent: Boolean get() = alertPending && !alertSent

    /**
     * The peer ended the connection with a fatal alert (RFC 9846 section 6.2): the connection is over, no close_notify is
     * owed to it, and its owner may end the transport with a FIN.
     */
    @InternalKuicksilverApi
    @Volatile
    public var peerAlerted: Boolean = false
        private set

    /**
     * Whether the owner may end the transport's write side with a FIN: this side's close_notify ([closeNotifySent]) or a
     * fatal alert of either side ([alertSent], [peerAlerted]) ended the session. That a FIN is allowed does not say that the
     * application's stream was complete: a failed [output] ends with close_notify where OpenSSL can send no alert. False: the
     * session said nothing to its peer (its transport failed or takes nothing, it was closed or its job cancelled first, part
     * of a handshake message of the peer is still to come), RFC 9846 section 6.1 allows no FIN, and the owner resets the
     * transport.
     */
    @InternalKuicksilverApi
    public val mayEndTransport: Boolean get() = closeNotifySent || alertSent || peerAlerted

    /**
     * Sends an alert ksl raised reading the peer's records and has not sent yet ([alertPending]), within [timeout]: true once
     * [alertSent]. For an owner about to end the transport while the drainer pump may not have run yet.
     */
    @InternalKuicksilverApi
    public suspend fun sendPendingAlert(timeout: Duration): Boolean {
        if (alertPending && !alertSent) runCatching { withTimeoutOrNull(timeout) { drainToTransport() } }
        return alertSent
    }

    /** A read failed with [e]: a fatal alert ksl raised goes out with the next drain, one the peer sent is noted. */
    private fun noteReadAlert(e: KslException.Internal) {
        if (e.alert and 0xff == 0) return
        if (e.alert and 0x100 != 0) {
            peerAlerted = true
        } else {
            alertPending = true
            askDrain()
        }
    }

    /**
     * This side's `close_notify` was queued by ksl and written and flushed to the transport (the writer pump's end of a
     * closed [output], or of a failed one where no alert can be sent). Only then may the owner end the transport's write
     * side with a FIN (RFC 9846 section 6.1: "Each party MUST send a "close_notify" alert before closing its write side of
     * the connection, unless it has already sent some error alert"): with neither this nor [alertSent] the owner resets the
     * transport instead. Not set by [shutdown]'s `afterSent`, which runs after the writer pump ended however it ended.
     */
    @InternalKuicksilverApi
    @Volatile
    public var closeNotifySent: Boolean = false
        private set

    /**
     * A write ksl refused may have ended the session with a fatal alert it queued: at the sending keys' record limit (RFC 9846
     * section 5.5) internal_error where one can be sent, or an alert OpenSSL raised. It leaves on the transport now, after
     * everything sent before, as [sendFailureAlert]'s does. Where the session ended there without an alert, close_notify leaves
     * instead: ksl queues it for a session it ended itself, and for no other failed one. The transport may end in order after
     * either ([abortOutput] true); a failure with neither leaves it reset. Bounded by [SHUTDOWN_TIMEOUT], as
     * [sendFailureAlert]: the application's writer gets the failure after it, also over a transport that takes nothing.
     */
    private suspend fun alertAfterFailedWrite(e: KslException.Internal) {
        val sent = e.alert and 0x100 == 0 && e.alert and 0xff != 0
        try {
            withTimeoutOrNull(SHUTDOWN_TIMEOUT) {
                if (sent) {
                    drainToTransport()
                    alertSent = true
                } else {
                    shutdownSend(awaitPeer = false)
                }
            }
        } catch (c: Throwable) {
            if (cancelledItself(c)) throw c // the writer's cancellation stays its cause
            // the transport failed: no alert reached it, and the ksl failure stays the writer's cause
        }
    }

    /**
     * Fails [output] with [cause] (the application's stream failed) and waits, at most [timeout], until what ends the
     * connection is written and flushed to the transport after everything sent before it: internal_error where OpenSSL can
     * send one (a TLS 1.3 server, a TLS 1.2 client), close_notify elsewhere (RFC 9846 section 6.1). True when it was, also by
     * an end before this call: the caller may end the transport gracefully. False when the transport did not take it in time,
     * when part of a handshake message of the peer is still to come (OpenSSL sends nothing before the rest), or when the
     * connection had ended already without either: the caller resets the transport.
     */
    @InternalKuicksilverApi
    public suspend fun abortOutput(
        cause: Throwable,
        timeout: Duration = SHUTDOWN_TIMEOUT,
    ): Boolean {
        outputChannel.cancel(keptCause(cause))
        if (!closed) withTimeoutOrNull(timeout) { writerJob?.join() }
        return alertSent || closeNotifySent
    }

    /**
     * The handle of the newest session stored, compared only: once ksl has handed out every new ticket it returns the session's
     * current one, which is that one (the session holds it, so the address is not reused while they compare equal).
     */
    private var lastStored = 0L

    /**
     * After a NewSessionTicket the session changes; every new one is stored (a server sends several, RFC 9846 appendix C.4, so
     * that parallel connections each resume; each ticket is used once). ksl hands out the tickets in the order they came, then
     * the current session, which is the last one stored.
     */
    private suspend fun rememberSession() {
        while (rememberOneSession()) continue
    }

    /** Stores the next ticket ksl hands out; false when there is none. */
    private suspend fun rememberOneSession(): Boolean {
        val key = cacheKey ?: return false
        val entry =
            try {
                lock.withLock {
                    if (ssl == 0L) return false
                    val session = Ksl.sslGet1Session(ssl) // a native handle: the ticket and its secret never reach the heap
                    if (session == 0L) return false
                    if (session == cached?.session || session == lastStored) {
                        Ksl.sessionFree(session)
                        return false
                    } // the consumed ticket itself (single-use), or one stored already
                    lastStored = session
                    try {
                        val validated =
                            if (ctx.verifyMode == KslConst.VERIFY_OPENSSL &&
                                !reused
                            ) {
                                validated()
                            } else {
                                (cached?.validated ?: presented)
                            }
                        val until = if (reused) cached?.stapleUntil ?: 0L else stapleUntilOf(ssl)
                        SessionCache.Entry(session, presented, validated, identityTag = ctx.identityTag, stapleUntil = until)
                    } catch (t: Throwable) {
                        Ksl.sessionFree(session)
                        throw t
                    }
                }
            } catch (_: KslException.Internal) {
                return false
            }
        sessionCache.put(key, entry)
        return true
    }

    /**
     * Queues close_notify and hands it to the transport. OK: both alerts exchanged; WANT_READ: ours queued, the peer's
     * still to come; WANT_WRITE: ksl's pair had no room, so the pair is drained and the call made again (bounded);
     * WANT_PEER: part of a handshake message of the peer arrived and OpenSSL sends nothing before its rest, so the call is
     * made again after the reader pump's next read, as for a write ([writeAwaitsPeer]); none comes once that pump ended.
     * Without [awaitPeer] (a stream that failed) that call is not made: none is queued. Any other answer (a session that
     * failed) queued none.
     */
    private suspend fun shutdownSend(awaitPeer: Boolean = true) {
        var retries = 0
        while (true) {
            val answer =
                lock.withLock {
                    runCatching {
                        Ksl.tcpShutdown(s()).also {
                            if (it == KslConst.WANT_PEER && awaitPeer) writeAwaitsPeer = true
                            deliverKeylog() // a queued KeyUpdate goes out ahead of the alert
                        }
                    }.getOrNull()
                }
            drainToTransport()
            when (answer) {
                KslConst.WANT_WRITE -> {
                    if (retries++ == SHUTDOWN_WANT_WRITE_RETRIES) return
                }

                KslConst.WANT_PEER -> {
                    if (!awaitPeer || inputProgress.receiveCatching().isClosed) return
                }

                else -> {
                    if (answer == KslConst.OK || answer == KslConst.WANT_READ) closeNotifySent = true
                    return
                }
            }
        }
    }

    // ---- public operations ----

    /** RFC 5705 / RFC 9846 section 7.5 exporter; only after the handshake. Throws [IllegalStateException] when the exporter is unavailable, [TlsException.Protocol] for other TLS errors. */
    public suspend fun exportKeyingMaterial(
        label: String,
        context: ByteArray?,
        length: Int,
    ): ByteArray = lock.withLock { mapped { Ksl.sslExportKeyingMaterial(s(), label, context, length) } }

    /**
     * RFC 9266 `tls-exporter` channel binding (32 bytes). Throws [TlsException.Protocol] on TLS 1.2 without the extended
     * master secret, [IllegalStateException] when the binding is unavailable in this state.
     */
    public suspend fun channelBinding(): ByteArray = lock.withLock { mapped { Ksl.sslGet(s(), KslConst.GET_CHANNEL_BINDING) } }

    /**
     * RFC 9846 section 4.7.3 key update; takes effect with the next write. Throws [TlsException.Protocol] where TLS has
     * no KeyUpdate (TLS 1.2), [IllegalStateException] when none can be made in this state (the connection is closed, the
     * key epoch reached its bound).
     */
    public suspend fun keyUpdate(requestPeer: Boolean = false) {
        lock.withLock { mapped { Ksl.sslKeyUpdate(s(), requestPeer) } }
    }

    /**
     * Sends what the application wrote and `close_notify`, waits for the peer's, then releases the native session. The wait is
     * bounded: after 3 s in all, also when the peer stopped reading and the transport is full, the connection is closed
     * ([close]) with whatever was not sent. It is closed as well when the caller is cancelled meanwhile, or was already.
     */
    public suspend fun shutdown(): Unit = shutdown(SHUTDOWN_TIMEOUT)

    /**
     * [shutdown] with the bound owned by the caller: [drainTimeout] bounds the whole shutdown, or, when null, sending what is
     * queued is not bounded (a slow reader gets the last response whole; the caller bounds the connection) and only the wait
     * for the peer's close_notify after it is (3 s). [stopAwaitingPeer] ends that wait early when it completes (a server
     * that stops does not wait for idle clients that never answer): RFC 9846 section 6.1, "Both parties need not wait to
     * receive a "close_notify" alert before closing their read side of the connection". [afterSent] runs once close_notify
     * was handed to the transport, before that wait: a server ends its transport's write side there (its TCP FIN), as RFC
     * 6455 section 5.5.1 wants of a WebSocket server ("The server MUST close the underlying TCP connection immediately")
     * and RFC 9112 section 9.6 of a closing HTTP server (the write side first, then reading until the client closes).
     * However it ends, the connection is closed: a cancelled caller and a failed [afterSent] release the session too.
     */
    @InternalKuicksilverApi
    public suspend fun shutdown(
        drainTimeout: Duration?,
        stopAwaitingPeer: Job? = null,
        afterSent: (suspend () -> Unit)? = null,
    ) {
        if (closed) return
        val drain: suspend () -> Unit = {
            outputChannel.flushAndClose()
            writerJob?.join() // the writer pump sends close_notify after draining the output channel; a peer that stops reading stops it
            afterSent?.invoke()
        }
        // the reader pump ends on the peer's close_notify; never read the input channel here (its consumer may be mid-read)
        val awaitPeer: suspend () -> Unit = {
            val reader = readerJob
            // after a failed write no close_notify went out, and the peer owes none: the reader pump may only wait for the
            // application now
            if (reader != null && writeFailure == null && stopAwaitingPeer?.isCompleted != true) {
                if (stopAwaitingPeer == null) {
                    reader.join()
                } else {
                    select {
                        reader.onJoin {}
                        stopAwaitingPeer.onJoin {}
                    }
                }
            }
        }
        try {
            if (drainTimeout != null) {
                withTimeoutOrNull(drainTimeout) {
                    drain()
                    awaitPeer()
                }
            } else {
                drain()
                withTimeoutOrNull(SHUTDOWN_TIMEOUT) { awaitPeer() }
            }
        } finally {
            close()
        }
    }

    /**
     * The application reads no more: [input] is cancelled with [cause] (a read waiting on it wakes with it, and every later
     * read fails), while the session goes on reading the transport and drops what it decrypts. The peer's `close_notify` (or
     * the end of the transport) still reaches [shutdown]'s wait, and a session ticket is still taken, instead of the session
     * ending its reads at once: closing under the peer's unread input would make the kernel reset the connection, which can
     * erase our `close_notify` before the peer reads it.
     *
     * On a client the drop is bounded: once more than [INPUT_DROP_LIMIT] bytes of plaintext were dropped the reader pump
     * stops reading the transport at all, which ends [shutdown]'s wait, and the owner's close comes under what is still
     * unread (the kernel then resets the connection, and the server's writes fail). A response nobody reads is thus not
     * downloaded for as long as the close's wait lasts, while a short rest still gets to the server's `close_notify` (RFC
     * 9846 section 6.1: "Both parties need not wait to receive a "close_notify" alert before closing their read side of the
     * connection"). On a server it is not: what a client still sends (a request body or pipelined requests nobody will
     * answer) is dropped until the client's `close_notify`, the transport's end or [close], since a reset there could erase
     * the last response before the client read it (RFC 9112 section 9.6 stages a server's close for that reason); whoever
     * accepted the connection bounds the close.
     *
     * The owner must end the session after this, with [shutdown] or [close]: the reader pump keeps reading the transport,
     * decrypting and dropping, until the peer's `close_notify`, the transport's end, [close] or, on a client, the drop
     * bound.
     */
    @InternalKuicksilverApi
    public fun cancelInput(cause: Throwable?) {
        droppingInput = true
        inputView.cancel(cause)
    }

    /** The session's pumps have all ended: none reads the transport's input or writes its output any more. */
    @InternalKuicksilverApi
    public val pumpsEnded: Boolean get() = scope.coroutineContext[Job]!!.isCompleted

    /**
     * [close], then waits until the pumps have stopped: from then on nothing of this session reads the transport's input,
     * and its owner may read and drop what the peer still sends before it closes the transport (after a fatal alert, so
     * that a reset does not erase the alert before the peer read it). The caller bounds the wait.
     */
    @InternalKuicksilverApi
    public suspend fun closeAndAwaitPumps() {
        close()
        scope.coroutineContext[Job]!!.join()
    }

    /**
     * Ends the transport's write side in order: `flushAndClose` of `transportOut` (what this session wrote reaches the
     * transport's reader, then its end: a socket's FIN), under the drain lock, so that no drain of a pump writes
     * `transportOut` meanwhile; a drain after it fails as on a closed transport. The owner of the transport calls this
     * instead of closing `transportOut` itself: [close] and [shutdown] do not wait for the drainer pump, which drains for the
     * reader pump (a KeyUpdate answered, a ticket's acknowledgement) up to its cancellation, and ktor-io's close of a
     * channel, or its flush, moves the channel's write buffer unsynchronized against a write running at that moment: the
     * two change one kotlinx-io Buffer at once, and a segment of kotlinx-io's pool (the process's, on the JVM and Android)
     * can be recycled while the drain still fills it. A drain waiting for room on the transport holds the lock until it
     * gets room, is cancelled ([close]) or its transport fails (the owner's abort). Every caller bounds this call (a
     * timeout, or an abort of the transport that fails the drain): a peer that stops reading holds it for as long as the
     * transport has no room.
     */
    @InternalKuicksilverApi
    public suspend fun closeTransportOutput() {
        drainLock.withLock {
            transportOut.flushAndClose()
            transportOutputClosed = true
        }
    }

    /**
     * [closeTransportOutput] completed: the transport's output is ended (by this close, after what was written, or by an
     * earlier abort that cancelled it). Set as the close returns, so an owner that bounded the call reads what happened,
     * also when its bound fired just after the close was done.
     */
    @InternalKuicksilverApi
    @Volatile
    public var transportOutputClosed: Boolean = false
        private set

    /** Cancels the pumps and frees the native session once they have stopped and nobody holds the lock (never while any caller is inside ksl). */
    override fun close() {
        if (!closedFlag.compareAndSet(false, true)) return
        inputChannel.cancel(TlsException.Protocol(null, "connection closed", null))
        outputChannel.cancel(TlsException.Protocol(null, "connection closed", null))
        scope.coroutineContext[Job]!!.cancel() // its completion frees the native session ([ended])
    }

    /**
     * The pumps' job ended: through [close], or because the caller's job was cancelled, which ends the connection as a close
     * does: the channels fail (after [close] they have already). The native session is freed once nobody holds the lock.
     * Here first, the job was cancelled ([cause]): the channels fail with that cancellation, as [input] promises, kept as a
     * cause ktor keeps on every runtime. A pump cancelled before it first ran never reaches its own catch, which fails the
     * channels with the cancellation otherwise: a TlsException here read as the peer's or the transport's end, depending on
     * how the pumps happened to be scheduled (a slow Android 7 emulator).
     */
    private fun ended(cause: Throwable?) {
        if (closedFlag.compareAndSet(false, true)) {
            val end = keptCancellation(CancellationException("the TLS connection's job was cancelled", cause))
            inputChannel.cancel(end)
            outputChannel.cancel(end)
        }
        if (phase.compareAndSet(HANDSHAKING, ENDED_IN_HANDSHAKE)) return // [start] frees it
        launchFree()
    }

    private fun launchFree() {
        @OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class)
        kotlinx.coroutines.GlobalScope.launch(seams?.dispatcher ?: Dispatchers.Default) { lock.withLock { freeNative() } }
    }

    /**
     * [start]'s handshake has returned or failed: from now on the end of the pumps' job frees the native session. False when
     * it ended during the handshake (a close, the caller's job cancelled): [start] then frees it, once it needs it no more.
     */
    private fun handshakeOver(): Boolean = phase.compareAndSet(HANDSHAKING, ESTABLISHED)

    /** Whether the native session was freed (tests). */
    internal val nativeFreedForTest: Boolean get() = ssl == 0L

    private fun freeNative() {
        if (ssl != 0L) {
            Ksl.sslFree(ssl)
            ssl = 0L
        }
        clientCa.close() // after the session that refers to it
        cached?.close()
        cached = null
        overrideCtx?.close()
        lease.close()
    }

    /** True when this connection resumed a previous session (no Certificate was exchanged). */
    public val sessionReused: Boolean get() = reused

    /**
     * Hands the lines ksl collected since the last call to the sink; called under [lock] after every native call that can
     * make a secret: the handshake's drives, and after it each read and write (a KeyUpdate of either side, RFC 9846
     * section 4.7.3, changes the traffic secrets for the life of the connection). What stayed in the native session
     * until the connection's end never reached the sink, and grew with every update.
     */
    private fun deliverKeylog() {
        val sink = config.keylog ?: return
        sink.deliver(Ksl.sslGet(s(), KslConst.GET_KEYLOG).decodeToString())
    }

    private fun chain(): List<Certificate> = Ksl.sslPeerChain(s(), KslConst.CHAIN_PRESENTED).map(::Certificate)

    private fun validated(): List<Certificate> = Ksl.sslPeerChain(s(), KslConst.CHAIN_VALIDATED).map(::Certificate)

    /** Factories that run the handshake: [client] and [server]. */
    public companion object {
        /** How long [shutdown] waits for the pumps in all: the writer's last ciphertext and close_notify, then the peer's close_notify. */
        internal val SHUTDOWN_TIMEOUT: Duration = 3.seconds

        /**
         * Tickets a TCP server issues after a full handshake: RFC 9846 appendix C.4, "Servers that issue tickets SHOULD offer at least
         * as many tickets as the number of connections that a client might use; for example, a web browser using HTTP/1.1 `RFC9112`
         * might open six connections to a server". Six, the RFC's example; every resumption then brings at least one more, so
         * a client keeps as many as it uses at once. A server cannot see the client's parallelism before the connections arrive.
         */
        internal const val TCP_TICKETS: Int = 6

        /** What the reader pump's read answers once the session was aborted here; no answer of ksl's. */
        private const val SESSION_ABORTED = Int.MIN_VALUE

        private const val HANDSHAKING = 0
        private const val ESTABLISHED = 1
        private const val ENDED_IN_HANDSHAKE = 2

        /** How often [shutdownSend] drains and asks again when close_notify found no room (KslConst.WANT_WRITE). */
        private const val SHUTDOWN_WANT_WRITE_RETRIES = 4

        /** Tests: runs on the handshake's coroutine after the last flight, before the negotiated parameters are read. */
        @InternalKuicksilverApi
        @Volatile
        public var handshakeCompletedForTest: (suspend (TlsConnection) -> Unit)? = null

        /** Tests: runs on the handshake's coroutine once its loop ended, still inside the handshake deadline. */
        @Volatile internal var handshakeLoopEndedForTest: (suspend (TlsConnection) -> Unit)? = null

        /** Tests: runs first in the reader pump's coroutine, before the pump (and its handling of a cancellation) runs. */
        @Volatile internal var readerPumpStartForTest: (suspend (TlsConnection) -> Unit)? = null

        /**
         * The most plaintext a client's reader pump drops after [cancelInput] before it stops reading: 256 KiB, as much as a
         * TLS socket reads out after a fatal alert and as the Ktor server reads of a request body its handler left unread.
         */
        internal const val INPUT_DROP_LIMIT: Long = 256 * 1024

        /**
         * The most ciphertext the reader pump still takes from the transport once this side's writes failed: 2 MiB, more
         * than a ktor channel holds when its writer flushes (1 MiB).
         */
        internal const val READ_AFTER_WRITE_FAILURE: Int = 2 * 1024 * 1024

        /** Ciphertext the reader pump takes from the transport, and plaintext it gathers, per pass. */
        internal const val READ_CHUNK: Int = 64 * 1024

        /** The most plaintext one TLS record carries (RFC 9846 section 5.1: 2^14 bytes). */
        internal const val MAX_PLAINTEXT_RECORD: Int = 16 * 1024

        /** Ciphertext fed to ksl per call: a whole record (2^14 + 256 bytes and its header) fits ksl's pair of some 17 KiB. */
        internal const val FEED_CHUNK: Int = 16 * 1024 + 256 + 5

        /** The ALPN identifier of HTTP/2 over TLS (RFC 9113 section 3.2), whose connections a renegotiation ends (section 9.2.1). */
        private const val HTTP2_ALPN = "h2"

        /**
         * Whether [e], a read's failure on an established connection of [version], is OpenSSL refusing a post-handshake
         * message: TLS 1.3, unexpected_message (10) sent by us, OpenSSL's SSL_R_UNEXPECTED_MESSAGE (ERR_LIB_SSL 20, reason 244).
         * Tied to the pinned OpenSSL (4.1.1, gradle/openssl.toml; checked again on each move): in `ssl/statem/statem_clnt.c`,
         * `ossl_statem_client13_read_transition` accepts in TLS_ST_OK only NewSessionTicket, KeyUpdate and a CertificateRequest
         * after post_handshake_auth was sent (`s->post_handshake_auth == SSL_PHA_EXT_SENT`, which ksl never sends), and
         * `ossl_statem_client_read_transition` ends any other message with `SSLfatal(s, SSL3_AD_UNEXPECTED_MESSAGE,
         * SSL_R_UNEXPECTED_MESSAGE)` before its body is read, so no message callback sees it; ksl packs that error
         * (`ksl_pack_openssl_error`) and the alert sent (`info_cb`). Check both again when the OpenSSL pin moves to another
         * minor or major version. No peer can be driven to send the message (an OpenSSL server refuses
         * SSL_verify_client_post_handshake without the client's extension), so tests build the failure ksl reports.
         */
        internal fun refusedPostHandshakeMessage(
            version: TlsVersion,
            e: KslException.Internal,
        ): Boolean =
            version == TlsVersion.Tls13 && e.alert and 0x1ff == UNEXPECTED_MESSAGE_ALERT && e.lib == ERR_LIB_SSL &&
                e.reason == SSL_R_UNEXPECTED_MESSAGE

        private const val UNEXPECTED_MESSAGE_ALERT = 10
        private const val ERR_LIB_SSL = 20
        private const val SSL_R_UNEXPECTED_MESSAGE = 244

        /**
         * Runs a client handshake over `transportIn`/`transportOut` and returns once it completed and the server passed
         * [TlsConfig.trust] and the host name check. A cached session for the same name and trust is resumed automatically
         * and re-checked. The pumps run in [context] (their parent job, if any); cancelling it ends the connection as
         * [close] does (the channels fail, the native session is freed). Throws [TlsException]: [TlsException.Config] for a
         * server configuration or a client without a reference identifier, [TlsException.Verify],
         * [TlsException.AlertReceived], or [TlsException.Protocol] (also after [TlsConfig.handshakeTimeout]). Cancelling
         * [context] ends a handshake as cancelling the call does, whatever it waits for, with a [TlsException.Protocol]. On
         * failure `transportOut` ends behind what RFC 9846 section 6.1 asks for: the alert, this side's or the server's, or
         * for a call or a [context] that is cancelled, or a deadline that passes, while the handshake is in plaintext,
         * user_canceled and close_notify. Elsewhere `transportOut` is cancelled with a [TlsException] instead: reset the
         * transport then, so that the server does not take the end for a complete stream. That is so where OpenSSL can send
         * neither: under TLS 1.3 from the ServerHello to the end of the handshake, a certificate under verification
         * excepted, and under TLS 1.2 from this side's ChangeCipherSpec to there. Once the handshake had completed (a
         * [TofuStore] that fails, or that got another key for the name meanwhile) `transportOut` ends behind an alert under
         * TLS 1.2 and behind close_notify under TLS 1.3, where OpenSSL can send no alert. The wait for room on
         * `transportOut` is bounded: a server that reads nothing gets the failed transport. A configuration for the other
         * role is refused before the transport is touched.
         */
        public suspend fun client(
            transportIn: ByteReadChannel,
            transportOut: ByteWriteChannel,
            config: TlsConfig,
            context: CoroutineContext = EmptyCoroutineContext,
        ): TlsConnection = client(transportIn, transportOut, config, context, SessionCache.Default)

        /** [client] with the session cache of the engine that owns the connection instead of [SessionCache.Default]. */
        @InternalKuicksilverApi
        public suspend fun client(
            transportIn: ByteReadChannel,
            transportOut: ByteWriteChannel,
            config: TlsConfig,
            context: CoroutineContext,
            sessionCache: SessionCache,
        ): TlsConnection {
            if (config.role != TlsRole.Client) throw TlsException.Config("client() needs a client configuration")
            return start(transportIn, transportOut, config, context, sessionCache)
        }

        /**
         * Runs a server handshake over `transportIn`/`transportOut` and returns once it completed: the identity is chosen
         * (through [TlsConfig.sniSelector] when set) and a client certificate, when requested, passed [TlsConfig.trust] and
         * the pins. Same [context], errors and failure handling as [client], from the call on: a server that still waits
         * for the ClientHello ends `transportOut` behind user_canceled and close_notify too. Here a completed handshake (a
         * client CA reloaded once the certificate was judged) is given up with an alert under TLS 1.3 and with close_notify
         * under TLS 1.2; under TLS 1.3 `transportOut` is cancelled between the ServerHello and the client's Finished.
         */
        public suspend fun server(
            transportIn: ByteReadChannel,
            transportOut: ByteWriteChannel,
            config: TlsConfig,
            context: CoroutineContext = EmptyCoroutineContext,
        ): TlsConnection {
            if (config.role != TlsRole.Server) throw TlsException.Config("server() needs a server configuration")
            return start(transportIn, transportOut, config, context, SessionCache.Default)
        }

        private suspend fun start(
            transportIn: ByteReadChannel,
            transportOut: ByteWriteChannel,
            config: TlsConfig,
            context: CoroutineContext,
            sessionCache: SessionCache,
        ): TlsConnection {
            val started = (context[RuntimeSeams]?.time ?: TimeSource.Monotonic).markNow()
            var made: TlsConnection? = null
            val failure =
                failureUnder(context) {
                    if (config.role == TlsRole.Server) awaitClientHello(transportIn, config)
                    // a server takes its identity and client CA bundle now, when the ClientHello is there, not at accept: a
                    // connection accepted before a reload whose ClientHello arrives after it gets the reloaded ones
                    val ctx = KslContext.acquire(config, quic = false)
                    val c =
                        try {
                            TlsConnection(ctx, transportIn, transportOut, context, sessionCache)
                        } catch (t: Throwable) {
                            ctx.close() // a connection that could not be built never owned it
                            throw t
                        }
                    made = c
                    c.handshake(config.handshakeTimeout - started.elapsedNow()) // one deadline for the wait and the handshake
                }
            val c = made
            if (failure == null && c != null && c.handshakeOver()) return c
            // the job of [context] ended under the handshake; a CancellationException is an IllegalStateException, and so is
            // ksl's "connection closed" of a session that its job's end closed
            val stopped = failure == null || failure is IllegalStateException
            val contextEnded = failure == null || (stopped && context[Job]?.isActive == false)
            val reported =
                when {
                    failure == null || contextEnded -> {
                        TlsException.Protocol(null, "connection closed during the TLS handshake (its context was cancelled)", failure)
                    }

                    failure is CancellationException && currentCoroutineContext().isActive -> {
                        TlsException.Protocol(null, "the transport was cancelled during the TLS handshake", failure)
                    }

                    else -> {
                        failureOf(failure)
                    }
                }
            // RFC 9846 section 6.1: the transport ends in order only behind an alert or close_notify ([giveUp]; the alert of a
            // refusal has left already): a peer that got neither may take the end for the end of a complete stream, so the
            // transport fails instead and its owner resets it. Never with a cancellation: a socket's writer takes one for its
            // own end, which is a FIN. The end is written under the drain lock, as every end of the transport's output; no pump
            // holds it after a failed handshake. Room on the transport is waited for at most [GIVE_UP_TIMEOUT], and not at all
            // once the caller or [context] is cancelled: a peer that reads nothing does not hold the end
            var ended = false
            failureUnder(context) {
                withTimeoutOrNull(GIVE_UP_TIMEOUT) {
                    val why = failure.takeUnless { contextEnded }
                    if (c != null) {
                        c.giveUp(why)
                        if (c.mayEndTransport) c.closeTransportOutput()
                    } else {
                        // no session yet: this side has said nothing, and says why it ends in plaintext
                        transportOut.writeFully(closureRecords(why, peerEnded = false))
                        transportOut.flush()
                        transportOut.flushAndClose()
                        ended = true
                    }
                }
            }
            if (!(c?.transportOutputClosed ?: ended)) transportOut.cancel(c?.refusal ?: reported)
            c?.close()
            if (c != null && !c.handshakeOver()) c.launchFree() // it ended during the handshake: nothing else frees it
            if (failure != null && !stopped) throw failure
            currentCoroutineContext().ensureActive() // the caller's own cancellation stays one
            throw reported
        }

        /**
         * Runs [block], cancelled with the caller and, whatever it waits for, as soon as the job of [context] is. Returns what
         * [block] failed with, or null when it returned, also when a cancellation came just then: a handshake that completed is
         * a connection.
         */
        private suspend fun failureUnder(
            context: CoroutineContext,
            block: suspend () -> Unit,
        ): Throwable? {
            val contextEnds = Job(context[Job]) // ends as that one is cancelled, which itself may still wait for its children
            var failure: Throwable? = null
            try {
                coroutineScope {
                    val stop =
                        launch(start = CoroutineStart.UNDISPATCHED) {
                            contextEnds.join()
                            this@coroutineScope.cancel()
                        }
                    try {
                        block()
                    } catch (t: Throwable) {
                        failure = t
                    } finally {
                        stop.cancel()
                    }
                }
            } catch (_: CancellationException) {
                // the scope's own end: the block's is in failure
            } finally {
                contextEnds.cancel()
            }
            return failure
        }

        private fun failureOf(e: Throwable): TlsException =
            e as? TlsException ?: TlsException.Protocol(null, e.message ?: "transport failure", e)

        /**
         * Waits, within the handshake deadline, for the first bytes of the client's flight (its ClientHello). A transport that
         * ends or fails first is left to the handshake, which reports it as before; the deadline passing fails here.
         */
        private suspend fun awaitClientHello(
            transportIn: ByteReadChannel,
            config: TlsConfig,
        ) {
            val waited =
                withTimeoutOrNull(config.handshakeTimeout) {
                    try {
                        transportIn.awaitContent(1)
                    } catch (_: Throwable) {
                        currentCoroutineContext().ensureActive() // a cancellation, or the deadline
                        // a failed transport: the handshake reads it and fails the way it always did
                    }
                    true
                }
            if (waited == null) throw handshakeTimedOut(config, silentPeer = true)
        }

        /** How long a connection given up waits for room on its transport: a peer that reads nothing is not waited for longer. */
        internal val GIVE_UP_TIMEOUT: Duration = 1.seconds

        /** Plaintext alert records (RFC 9846 sections 5.1 and 6): the level, then the description. */
        private val CLOSE_NOTIFY = byteArrayOf(21, 3, 3, 0, 2, 1, 0)
        private val USER_CANCELED_CLOSE_NOTIFY = byteArrayOf(21, 3, 3, 0, 2, 1, 90) + CLOSE_NOTIFY
        private val FATAL_INTERNAL_ERROR = byteArrayOf(21, 3, 3, 0, 2, 2, ALERT_INTERNAL_ERROR.toByte())

        /**
         * What a side whose handshake is still in plaintext writes when it gives it up for [failure] (null: its context
         * was cancelled): user_canceled and the close_notify that MUST follow it (RFC 9846 section 6.1) for a cancellation or
         * the deadline, close_notify alone to a peer that ended its own side, internal_error (section 6.2) otherwise.
         */
        private fun closureRecords(
            failure: Throwable?,
            peerEnded: Boolean,
        ): ByteArray =
            when {
                failure == null || failure is CancellationException || failure.isHandshakeTimeout -> USER_CANCELED_CLOSE_NOTIFY
                peerEnded -> CLOSE_NOTIFY
                else -> FATAL_INTERNAL_ERROR
            }

        private fun handshakeTimedOut(
            config: TlsConfig,
            silentPeer: Boolean,
        ) = TlsException.Protocol(null, "TLS handshake timed out after ${config.handshakeTimeout}", HandshakeTimedOut(silentPeer))

        internal fun parseAlpn(wire: ByteArray): List<String> {
            val out = ArrayList<String>()
            var i = 0
            while (i <
                wire.size
            ) {
                val n =
                    wire[i].toInt() and 0xff
                if (i + 1 + n >
                    wire.size
                ) {
                    break
                }
                out += wire.decodeToString(i + 1, i + 1 + n)
                i += 1 + n
            }
            return out
        }

        internal fun parseU16List(wire: ByteArray): List<Int> =
            (0 until wire.size / 2).map {
                (wire[it * 2].toInt() and 0xff) shl 8 or
                    (wire[it * 2 + 1].toInt() and 0xff)
            }
    }
}

/** The TLS version a [TlsConnection] negotiated. */
public enum class TlsVersion {
    /** TLS 1.2 (RFC 5246) under the RFC 9325 profile, with Extended Master Secret; only with [TlsVersions.Tls12And13]. */
    Tls12,

    /** TLS 1.3 (RFC 9846). */
    Tls13,
}

/**
 * Client session cache: keyed by SNI, reference identifier, trust configuration, client identity and whether a staple was
 * asked for; tickets are single-use; entries expire after 7 days, whatever the wall clock does meanwhile, and the cache
 * holds at most [maxEntries] sessions (the least recently stored one goes first).
 * A session is a native `ksl_session` handle: the ticket and its resumption secret stay in native memory and are cleansed
 * when the entry is used, replaced, evicted, expired or [clear]ed (threat model 3.7). Each engine owns an instance and clears
 * it when it closes; [TlsConnection.client] without an explicit cache uses [Default]. A cache the caller creates is the
 * caller's to [close]: nothing else frees its sessions, and closing it also releases the tickets a connection's reader
 * stores in it later.
 */
@InternalKuicksilverApi
public class SessionCache(
    private val maxEntries: Int = DEFAULT_MAX_ENTRIES,
) {
    init {
        require(maxEntries > 0) { "maxEntries must be positive" }
    }

    /** Owns one reference to the native session [session] until [close]. */
    internal class Entry(
        session: Long,
        val chain: List<Certificate>,
        val validated: List<Certificate>,
        private val created: Long = nowSeconds(),
        /** The client identity the session was authenticated with (`KslContext.identityTag`); resumed only under the same one. */
        val identityTag: String? = null,
        /** Until when the stapled OCSP response of the full handshake is fresh (epoch seconds), 0 without one. */
        val stapleUntil: Long = 0L,
        private val clock: TicketClock = TicketClock.System,
    ) {
        private val createdOnBootClock = clock.bootSeconds()

        /**
         * RFC 9846 section 4.7.1: "Clients MUST NOT use tickets for longer than 7 days after issuance, regardless of the
         * ticket_lifetime". The age is the larger of what the wall clock and the boot clock counted since the ticket came, so
         * no step of the wall clock keeps a ticket longer. A wall clock that fell behind the boot clock was set back, and on
         * the JVM the boot clock may have missed a sleep: the age is unknown then, and the ticket ends as well.
         */
        fun expired(): Boolean {
            val wall = clock.wallSeconds() - created
            val boot = clock.bootSeconds() - createdOnBootClock
            return maxOf(wall, boot) >= MAX_AGE_SECONDS || wall < boot - CLOCK_SLACK_SECONDS
        }

        var session: Long = session
            private set

        /**
         * What a QUIC transport stores with the ticket (the server's transport parameters, RFC 9000 section 7.4.1, and
         * what the application keeps with them); written on the receiving connection's loop, read on the resuming one's.
         */
        @kotlin.concurrent.Volatile
        var remembered: ByteArray? = null

        /** True once [close] ran: the native reference is released (tests observe eviction through it). */
        var closed: Boolean = false
            private set

        fun close() {
            closed = true
            val h = session
            if (h != 0L) {
                session = 0L
                Ksl.sessionFree(h)
            }
        }
    }

    // per origin the tickets oldest first; insertion order of the origins: the head is the least recently stored one
    private val entries = LinkedHashMap<String, ArrayDeque<Entry>>()
    private var count = 0
    internal val mutex = Mutex() // internal for the tests

    /** The process-wide cache, key derivation and the default bound. */
    @InternalKuicksilverApi
    public companion object {
        /**
         * Sessions a cache keeps before the oldest is evicted: the [TICKETS_PER_ORIGIN] tickets of each of 64 TCP origins (or 384
         * QUIC origins, one ticket each).
         */
        public const val DEFAULT_MAX_ENTRIES: Int = 384

        /**
         * Tickets kept per TCP origin (RFC 9846 appendix C.4: one for each of the client's parallel connections; six, as a server's
         * [TlsConnection.TCP_TICKETS]); a QUIC origin keeps one.
         */
        internal const val TICKETS_PER_ORIGIN: Int = 6

        /** The start of every QUIC ticket's key ([putQuic]): "quic|<alpn>|<sni>|...". */
        private const val QUIC_PREFIX = "quic|"

        /** How far the wall clock may fall behind the boot clock (a clock kept by NTP) before a ticket's age counts as unknown. */
        private const val CLOCK_SLACK_SECONDS = 60L

        /** The 7 days of RFC 9846 section 4.7.1, less the set-back of the wall clock that [Entry.expired] lets pass. */
        internal const val MAX_AGE_SECONDS: Long = 7L * 24 * 3600 - CLOCK_SLACK_SECONDS

        /** The cache of connections opened without an engine (`TlsConnection.client`, `Socket.tls`). */
        public val Default: SessionCache = SessionCache()

        init {
            // the process's own cache: the leak sentinel empties it before it counts a test's native sessions (one registration
            // per process; nothing calls it in production)
            io.kuicksilver.native.LeakRegistry
                .processCache { Default.clear() }
        }

        /**
         * The cache key of a client's sessions. [ech]: the connection offers an ECH configuration. Sessions of connections
         * with ECH and without it are kept apart: a ticket from an ECH connection offered without ECH would put its PSK
         * identity in the clear ClientHello and link the two connections, the hidden name to the visible one (the linking
         * RFC 9849 section 10.7 describes; with ECH the identity rides only in the encrypted inner ClientHello). A GREASE
         * connection counts as one without ECH (section 6.2.1: it "MAY offer to resume sessions established without ECH").
         * Connections with different ECH configurations of the origin (a retry's, a rotated record's) share them: the
         * identity stays encrypted there.
         *
         * Sessions made under [RevocationPolicy.Off] are kept apart from the others': no staple was asked for, so nothing
         * says whether the server's would have ended the handshake, as every other policy lets it.
         */
        internal fun key(
            sni: String?,
            reference: String,
            trust: TrustConfig,
            identity: TlsIdentity?,
            ech: Boolean = false,
            revocation: RevocationPolicy = RevocationPolicy.StapledIfPresent,
        ): String =
            "${sni?.let(::nameKey)}|$reference|${trust.cacheKey()}|id:${identity?.chain?.firstOrNull()?.spkiSha256 ?: "none"}" +
                (if (ech) "|ech" else "") + if (revocation == RevocationPolicy.Off) "|no-status" else ""

        /** [serverName] as the keys have it: a host's sessions are its own however it was spelled. */
        private fun nameKey(serverName: String): String = runCatching { HostName.normalize(serverName).value }.getOrDefault(serverName)
    }

    /** Removes and returns the newest live ticket of [key]: a ticket is used at most once (RFC 9846 appendix C.4). */
    internal suspend fun take(key: String): Entry? =
        mutex.withLock {
            val list = entries[key] ?: return null
            var found: Entry? = null
            while (found == null && list.isNotEmpty()) {
                val e = list.removeLast()
                count--
                if (e.expired()) e.close() else found = e
            }
            if (list.isEmpty()) entries.remove(key)
            found
        }

    private var closed = false

    /**
     * Stores [entry] and drops every expired session, so the cache never keeps dead tickets (and their native secrets) until
     * their key is asked for. The cache owns [entry] from the call on: a closed cache releases it at once, and so does a
     * caller cancelled while it waited for the lock (a TLS reader whose connection closed), or nothing would free it.
     */
    internal suspend fun put(
        key: String,
        entry: Entry,
        keep: Int = TICKETS_PER_ORIGIN,
    ) {
        var taken = false
        try {
            mutex.withLock {
                taken = true
                if (closed) {
                    entry.close()
                    return
                }
                store(key, entry, keep)
            }
        } finally {
            if (!taken) entry.close()
        }
    }

    private fun store(
        key: String,
        entry: Entry,
        keep: Int,
    ) {
        val list = entries.remove(key) ?: ArrayDeque() // re-inserted at the tail: a fresh ticket makes its origin the most recent
        entries[key] = list
        list.addLast(entry)
        count++
        while (list.size > keep) {
            list.removeFirst().close()
            count--
        }
        val lists = entries.values.iterator()
        while (lists.hasNext()) {
            val l = lists.next()
            val expired = l.filter { e -> e.expired() }
            expired.forEach { e -> e.close() }
            l.removeAll(expired)
            count -= expired.size
            if (l.isEmpty()) lists.remove()
        }
        while (count > maxEntries) {
            val oldest = entries.entries.iterator().next()
            oldest.value.removeFirst().close()
            count--
            if (oldest.value.isEmpty()) entries.remove(oldest.key)
        }
    }

    /** Drops every cached session and releases whatever is stored later: the owner (an engine, an endpoint) is gone. */
    public suspend fun close() {
        mutex.withLock {
            closed = true
            entries.values.forEach { l -> l.forEach { it.close() } }
            entries.clear()
            count = 0
            // tests: a parked set never restored is the cache's to release too
            parked.forEach { p -> p.entries.forEach { (_, e) -> e.close() } }
            parked.clear()
        }
    }

    /**
     * Drops every cached session (tests, credential rotation). A connection's reader stores the tickets the server sends after
     * the handshake, also after [TlsConnection.close] returned (close does not wait for it): a ticket of a connection whose
     * pumps were not awaited (`closeAndAwaitPumps`) may still be stored after this call.
     */
    public suspend fun clear() {
        mutex.withLock {
            entries.values.forEach { l -> l.forEach { it.close() } }
            entries.clear()
            count = 0
        }
    }

    /** Number of cached sessions. */
    public suspend fun size(): Int = mutex.withLock { count }

    internal suspend fun peek(key: String): Boolean = mutex.withLock { entries[key]?.isNotEmpty() == true }

    /**
     * QUIC (ADR-0015): takes the ticket stored for [config] (single use) and checks its cached chain again against the
     * current trust (pins, platform or custom verdict), as a TCP resumption does; null when there is none or the chain no
     * longer passes (the ticket is then dropped).
     */
    @ExperimentalKuicksilverApi
    public suspend fun takeQuic(config: TlsConfig): QuicSessionTicket? {
        val e = take(quicKey(config)) ?: return null
        val verdict =
            try {
                val v = Verification(config)
                if (KslContext.verifyModeFor(config) == KslConst.VERIFY_OPENSSL) {
                    v.pinCheck(e.validated)
                } else {
                    v.verify(e.chain, HostName.normalize(referenceOf(config)), hiddenName = config.echConfigList?.isUsable == true)
                }
            } catch (t: Throwable) {
                e.close()
                throw t
            }
        if (verdict is VerifyResult.Rejected) {
            e.close()
            return null
        }
        return QuicSessionTicket(e)
    }

    /**
     * QUIC: drops every ticket stored for [serverName] (any ALPN, trust, client identity, with ECH or without) without checking
     * its chain, so neither a verifier that throws nor one that rejects can stop it; returns how many went. TCP sessions stay.
     * A client that must not resume to a server for a while (a Ktor engine after `ServerConnectionIdChanged` on a resumed
     * handshake) clears that server's tickets with it.
     */
    @ExperimentalKuicksilverApi
    public suspend fun dropQuic(serverName: String): Int =
        mutex.withLock {
            val name = nameKey(serverName)
            var n = 0
            val it = entries.entries.iterator()
            while (it.hasNext()) {
                val (k, l) = it.next()
                // "quic|<alpn>|<sni>|...": an ALPN list is joined with commas, never with "|"
                val parts = k.split('|', limit = 4)
                if (parts.size < 3 || parts[0] != "quic" || parts[2] != name) continue
                l.forEach { e -> e.close() }
                n += l.size
                count -= l.size
                it.remove()
            }
            n
        }

    /**
     * Tests: the tickets a QUIC origin keeps, 1 outside tests. A test that needs two resumed connections in a row (a retry
     * connection that also sends 0-RTT) keeps two with 2, gathered from two full handshakes with [parkForTest] and
     * [restoreForTest]: a QUIC client keeps one ticket per connection (KslQuicCrypto takes the session after a drive, and
     * a server's two tickets come in one). Written by a test before its connections, read on their readers' threads.
     */
    @kotlin.concurrent.Volatile
    public var quicTicketsKeptForTest: Int = 1

    /** Tests: what [parkForTest] took out, for [restoreForTest]; released with the cache when never restored. */
    public class ParkedForTest internal constructor(
        internal val entries: List<Pair<String, Entry>>,
    )

    // tests: the parked sets not restored yet, which [close] releases
    private val parked = ArrayList<ParkedForTest>()

    /** Tests: takes every ticket out, so that the next connection makes a full handshake; [restoreForTest] puts them back. */
    public suspend fun parkForTest(): ParkedForTest =
        mutex.withLock {
            val all = entries.flatMap { (k, l) -> l.map { k to it } }
            entries.clear()
            count = 0
            ParkedForTest(all).also { parked.add(it) }
        }

    /**
     * Tests: puts back what [parkForTest] took, each ticket under the count its kind keeps: [quicTicketsKeptForTest] a QUIC
     * origin, [TICKETS_PER_ORIGIN] a TCP one. A set is restored once; a second call puts nothing back.
     */
    public suspend fun restoreForTest(parked: ParkedForTest) {
        if (!mutex.withLock { this.parked.remove(parked) }) return
        parked.entries.forEach { (k, e) -> put(k, e, keep = if (k.startsWith(QUIC_PREFIX)) quicTicketsKeptForTest else TICKETS_PER_ORIGIN) }
    }

    /** QUIC: stores [ticket] for [config], replacing the previous one of that origin. */
    @ExperimentalKuicksilverApi
    public suspend fun putQuic(
        config: TlsConfig,
        ticket: QuicSessionTicket,
    ) {
        if (ticket.closed) return
        put(quicKey(config), ticket.entry, keep = quicTicketsKeptForTest)
    }

    private fun quicKey(config: TlsConfig): String =
        QUIC_PREFIX + config.alpn.joinToString(",") + "|" +
            key(
                config.serverName,
                HostName.normalize(referenceOf(config)).value,
                config.trust,
                config.identity,
                ech = config.echConfigList?.isUsable == true,
                revocation = config.revocation,
            )
}

internal expect fun nowSeconds(): Long

/**
 * Seconds since an arbitrary origin on a clock nobody steps, which goes on while the device sleeps (Android's
 * `elapsedRealtime`, Linux's `CLOCK_BOOTTIME`, Apple's `mach_continuous_time`, Windows' `GetTickCount64`). The JVM has only
 * `System.nanoTime`, which may stop while the host is suspended.
 */
internal expect fun bootSeconds(): Long

/** The clocks a ticket's age is counted on ([SessionCache.Entry.expired]); tests move them. */
internal class TicketClock(
    val wallSeconds: () -> Long,
    val bootSeconds: () -> Long,
) {
    companion object {
        val System = TicketClock(::nowSeconds, ::bootSeconds)
    }
}

/** Blocks the calling thread for about [millis] ms (a wait that has nothing to suspend on). */
internal expect fun sleepMillis(millis: Int)

/** Test hook: seconds added to the clock of a resumption's re-verification, to age a cached chain without waiting. */
@kotlin.concurrent.Volatile
internal var resumptionClockSkewForTest: Long = 0L

/**
 * Verifies the chain kept with a session from a full handshake again, before the session is offered, with this context's OpenSSL
 * verifier (AnchoredCa, Platform on Linux, Pinned or ExpectedName over them): validity at the current time, the anchors, the name
 * and the purpose, as the handshake did, and the pins on the path it validated (ADR-0011: resumption never bypasses
 * verification). The platform and custom verifiers re-run through [Verification.verify] instead.
 */
internal fun KslContext.cachedChainStillTrusted(
    entry: SessionCache.Entry,
    reference: HostName,
): Boolean =
    entry.chain.isNotEmpty() &&
        Ksl.ctxVerifyChain(handle, entry.chain.map { it.encoded }, reference.value, nowSeconds() + resumptionClockSkewForTest) == 0 &&
        Verification(config).pinCheck(entry.validated) is VerifyResult.Accepted

/**
 * A session whose full handshake checked a stapled OCSP response resumes only while that response is fresh (its nextUpdate,
 * RFC 6960 section 4.2.2.1): a resumed handshake carries no Certificate and no staple, so after it the next handshake is a
 * full one that gets a fresh response (RFC 9846 section 4.7.1: the limits on a session "should take into account ... the
 * likelihood of intervening revocation"). That holds whoever decides trust: `ksl` checks the staple before the pause for the
 * platform's and the application's verifiers as well. A session without one resumes under
 * [RevocationPolicy.StapledIfPresent] (none was required), never under [RevocationPolicy.RequireStapled] nor for a
 * must-staple leaf (RFC 7633 section 4.3.3). One rule with [verifyForReuse] ([stapleStillFresh]).
 */
internal fun KslContext.cachedStapleStillFresh(entry: SessionCache.Entry): Boolean =
    config.stapleStillFresh(entry.chain.firstOrNull(), entry.stapleUntil)

/** Until when the stapled response this client handshake accepted is fresh (epoch seconds), 0 for none (`KSL_GET_OCSP_STATUS`). */
internal fun stapleUntilOf(ssl: Long): Long {
    val b = Ksl.sslGet(ssl, KslConst.GET_OCSP_STATUS)
    if (b.size < 9 || b[0] == 0xff.toByte()) return 0L
    var v = 0L
    for (i in 1..8) v = (v shl 8) or (b[i].toLong() and 0xff)
    return v
}

/** A server session staples the [TlsConfig.ocspStapling] response current now, when the client asks and it fits (ksl decides). */
internal fun stapleFor(
    ssl: Long,
    config: TlsConfig,
) {
    val r = config.ocspStapling?.currentForSession ?: return
    Ksl.sslSet(ssl, KslConst.SET_OCSP_RESPONSE, r)
}

internal fun TrustConfig.cacheKey(): String =
    when (this) {
        is TrustConfig.Platform -> "platform"

        is TrustConfig.AnchoredCa -> "ca:$derKey"

        // the certificates, not only their keys: a CA re-issued on its key is another trust
        is TrustConfig.ReloadableCa -> "reloadable"

        // stable across reloads; a context that verifies with it uses its snapshot
        is TrustConfig.ExpectedName -> "name:$name/" + base.cacheKey()

        is TrustConfig.Pinned -> "pin:$scope:" + pins.map { it.toString() }.sorted().joinToString(",") + "/" + base.cacheKey()

        is TrustConfig.Tofu -> "tofu:${store.hashCode()}"

        is TrustConfig.Custom -> "custom:${verifier.hashCode()}"
    }

/**
 * [TlsConnection.input]: [inner] as the reader pump fills it, failing with a recorded failure only once what [inner]
 * already holds was read. ktor-io's own channel drops its buffered bytes when it is cancelled (`readBuffer` throws as soon
 * as a cause is set), so bytes the peer sent right before an abortive close were lost. A failure is never a clean end:
 * `isClosedForRead` stays false and every read past the delivered bytes throws it, as `cancel` made it before
 * (ClosedByteChannelException with the TLS failure as its cause).
 */
@OptIn(io.ktor.utils.io.InternalAPI::class)
private class DeliverThenFail(
    private val inner: ByteChannel,
) : ByteReadChannel {
    @Volatile private var failure: Throwable? = null

    /** Records [cause] and closes [inner] cleanly: its bytes stay readable, then reads fail with [cause]. */
    suspend fun failAfterBuffered(cause: Throwable) {
        if (inner.closedCause != null) return // cancelled by the reader: its cause stays the one reported
        if (failure == null) {
            failure =
                io.ktor.utils.io
                    .ClosedByteChannelException(cause)
        }
        runCatching { inner.flushAndClose() }
    }

    // an inner the reader cancelled keeps the reader's own cause, whatever failure came after
    override val closedCause: Throwable? get() = inner.closedCause ?: failure

    // in this order: the failure is recorded before inner closes, so a failure between the two reads is never a clean end
    override val isClosedForRead: Boolean get() = inner.isClosedForRead && (failure == null || inner.closedCause != null)

    override val readBuffer: kotlinx.io.Source get() {
        val f = failure
        if (f != null && inner.isClosedForRead && inner.closedCause == null) throw f
        return inner.readBuffer
    }

    override suspend fun awaitContent(min: Int): Boolean {
        val enough = inner.awaitContent(min)
        if (!enough) failure?.let { throw it }
        return enough
    }

    override fun cancel(cause: Throwable?) {
        // the application's or cancelInput's cause, a job's own cancellation too. Never none: ktor-io takes a cancel without
        // a cause for a clean close, and a clean end of this input is the peer's close_notify alone (RFC 9846 section 6.1)
        inner.cancel(keptCause(cause) ?: kotlinx.io.IOException("the session's input was cancelled"))
    }
}

/**
 * Follows the TLS record framing of the ciphertext fed to ksl (RFC 9846 section 5.1: a 5-byte header whose last two bytes
 * are the length) to count the records whose last byte went in; it follows a connection from its first byte, the
 * handshake's included. A header that cannot be one (anything unexpected) makes it [lost] for good: the reader pump then wakes the drainer after every pass, as
 * it always did.
 */
internal class RecordFraming {
    private val header = ByteArray(5)
    private var headerHave = 0
    private var bodyLeft = 0

    var lost: Boolean = false
        private set

    /** Accounts for [len] bytes of [buf] from [off]; returns how many records they completed. */
    fun complete(
        buf: ByteArray,
        off: Int,
        len: Int,
    ): Int {
        var p = off
        val end = off + len
        var done = 0
        while (p < end && !lost) {
            if (bodyLeft > 0) {
                val k = minOf(bodyLeft, end - p)
                bodyLeft -= k
                p += k
                if (bodyLeft == 0) done++
                continue
            }
            header[headerHave++] = buf[p++]
            if (headerHave < header.size) continue
            headerHave = 0
            val type = header[0].toInt() and 0xff
            val length = ((header[3].toInt() and 0xff) shl 8) or (header[4].toInt() and 0xff)
            // content types 20..24 (RFC 9846 section 5.1, RFC 6520), legacy version 3.x, at most 2^14 + 2048 bytes (TLS 1.2)
            if (type !in 20..24 || header[1].toInt() != 3 || length > (1 shl 14) + 2048) {
                lost = true
            } else if (length == 0) {
                done++
            } else {
                bodyLeft = length
            }
        }
        return done
    }
}

/**
 * The cause of the [TlsException.Protocol] a handshake fails with at its own deadline ([TlsConfig.handshakeTimeout]);
 * [silentPeer]: it was the peer's turn, or the peer had been asked nothing yet; not a verdict's on what it sent, a
 * selector's or, once the handshake had completed, a store's.
 */
private class HandshakeTimedOut(
    val silentPeer: Boolean,
) : kotlinx.io.IOException("no handshake within its deadline")

/** Whether this failure is a handshake that ran out its own deadline ([TlsConfig.handshakeTimeout]). */
@InternalKuicksilverApi
public val Throwable.isHandshakeTimeout: Boolean get() = this is TlsException.Protocol && cause is HandshakeTimedOut

/**
 * Whether this failure is a handshake that ran out its own deadline waiting for the peer: silent, it has nothing on its way
 * that a close would answer with a reset, so the transport's owner need not wait for it before closing. Not so when the
 * deadline passed over this side's own work, a certificate's verdict, a server's [TlsConfig.sniSelector] or what follows a
 * completed handshake: the peer had sent its flight, and perhaps application data behind it.
 */
@InternalKuicksilverApi
public val Throwable.isSilentPeerTimeout: Boolean
    get() = this is TlsException.Protocol && (cause as? HandshakeTimedOut)?.silentPeer == true

/** Ends a client's reader pump once it dropped more than [TlsConnection.INPUT_DROP_LIMIT] after [TlsConnection.cancelInput]. */
private class InputDropLimitReached : Exception("the dropped input passed its bound")
