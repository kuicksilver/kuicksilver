// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.native

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi

/**
 * The code of a failure this facade reports itself, where `ksl` answered without an error of its own (a call that returned
 * no result: a seal without room, a key that could not be derived): not one of `ksl.h`'s `KSL_E_*`, which stay below
 * `0xff8000`. Callers that classify by code (`E_NOT_PAUSED` and `E_NOT_SUPPORTED` are a call in the wrong state) take it for
 * what it is, a failure of the native layer, and not for a state error, which it was reported as (`E_NOT_SUPPORTED`) before.
 * An allocation that failed is [KslConst.E_NO_MEMORY] and input that does not parse [KslConst.E_BAD_ARG].
 */
internal const val KSL_FACADE_FAILURE: Int = 0xff8001

/**
 * Thin, platform-neutral bindings over `ksl.h`. Handles are `Long` on every platform (JNI `jlong`, cinterop pointer value).
 *
 * Every call that `ksl` answers with `KSL_ERROR` throws [KslException.Internal] built from the object's error buffer in the
 * same call; `WANT_*`/`EOF` outcomes are returned as [KslConst] codes. Callers own handles and must free them exactly once.
 */
@InternalKuicksilverApi
public expect object Ksl {
    public fun abiVersion(): Int

    public fun version(): String

    // context
    public fun ctxNew(role: Int): Long

    public fun ctxFree(ctx: Long)

    public fun ctxSetAlpn(
        ctx: Long,
        wire: ByteArray,
    )

    public fun ctxSetIdentity(
        ctx: Long,
        chainDer: List<ByteArray>,
        keyDer: ByteArray,
    )

    /**
     * Sets the identity from a key parsed by [pkeyNew]; the context takes its own reference, so [pkey] may be freed right
     * after. The key bytes never come back to Kotlin.
     */
    public fun ctxSetIdentityKey(
        ctx: Long,
        chainDer: List<ByteArray>,
        pkey: Long,
    )

    /**
     * Parses a PKCS#8 DER private key into a native `ksl_pkey` handle (freed with [pkeyFree]); throws
     * [KslException.Internal] if [der] is not exactly one key. The caller wipes [der]; the JNI copy is wiped here.
     */
    public fun pkeyNew(der: ByteArray): Long

    /** Drops one reference to a `ksl_pkey`; the last one frees and cleanses the key. `0` is ignored. */
    public fun pkeyFree(pkey: Long)

    public fun ctxSetRoots(
        ctx: Long,
        rootsDer: List<ByteArray>,
    )

    public fun ctxSetCiphers(
        ctx: Long,
        tls13: String?,
        tls12: String?,
    )

    /**
     * The key-exchange groups of `ksl_ctx_set_groups` (ABI 7, additive): names separated by `:`, most preferred first, a client's
     * key shares marked `*`. Throws [KslException.Internal] with `KSL_E_BAD_ARG` for a list `ksl` refuses and `KSL_E_NOT_SUPPORTED`
     * for a group this OpenSSL does not provide.
     */
    public fun ctxSetGroups(
        ctx: Long,
        groups: String,
    )

    /**
     * Server: session tickets with the process-wide keys generated and rotated inside `ksl` (the current key encrypts, the
     * previous one still decrypts; they rotate when the current one is [rotateSeconds] old). The keys never reach Kotlin.
     */
    public fun ctxUseDefaultTicketKeys(
        ctx: Long,
        rotateSeconds: Int,
    )

    /**
     * Copies explicit ticket keys (80-byte entries, 1..64, first encrypts) into `ksl` for the life of the process and returns
     * their id for [ctxUseTicketKeys]; the same keys give the same id. Every array in [keys] and every temporary copy is
     * zeroed before this returns, on failure too. Throws [KslException.Internal] when the keys are invalid or too many
     * distinct sets exist.
     */
    public fun ticketKeysRegister(keys: List<ByteArray>): Int

    /** Server: session tickets with the explicit keys registered under [id] by [ticketKeysRegister]. */
    public fun ctxUseTicketKeys(
        ctx: Long,
        id: Int,
    )

    /** Server: 1..32 bytes; a session resumes only under a context with the same bytes (otherwise a full handshake). */
    public fun ctxSetSessionContext(
        ctx: Long,
        sidCtx: ByteArray,
    )

    public fun ctxSetOption(
        ctx: Long,
        option: Int,
        value: Int,
    )

    public fun ctxFreeze(ctx: Long)

    /**
     * Verifies [chainDer] (leaf first), kept from an earlier handshake, again as that handshake did: the context's trust store and
     * verify parameters, the purpose of the peer's role and, on a client, [name] (DNS-ID or IP literal). [atEpochSeconds] 0 means
     * now. Returns 0 when it passes, the X509_V_ERR_* code when it fails, -1 when the input is unusable (`ksl_ctx_verify_chain`).
     */
    public fun ctxVerifyChain(
        ctx: Long,
        chainDer: List<ByteArray>,
        name: String?,
        atEpochSeconds: Long,
    ): Int

    /**
     * [ctxVerifyChain] that, when the chain passes, puts the path the verifier built into [path] (leaf first, its trust anchor
     * last; `ksl_ctx_verify_chain_path`), so pins can be checked against it. Same return values.
     */
    public fun ctxVerifyChainPath(
        ctx: Long,
        chainDer: List<ByteArray>,
        name: String?,
        atEpochSeconds: Long,
        path: MutableList<ByteArray>,
    ): Int

    public fun ctxLastError(ctx: Long): KslError

    /**
     * OpenSSL's default security level (2, 112 bits) on [chainDer], leaf first (`ksl_chain_level`): with [builtPath] the path a
     * verifier built, its trust anchor last (every key, every signature but the anchor's, as OpenSSL checks its own path);
     * without, the chain as the peer sent it (the walk run before the pause). Returns 0 when it passes, the X509_V_ERR_* of the
     * first weak key or signature when it does not, -1 when the input holds no certificate or does not parse.
     */
    public fun chainLevel(
        chainDer: List<ByteArray>,
        builtPath: Boolean,
    ): Int

    /**
     * Adds CRLs ([crlsDer], each one DER CertificateList) to the context's own trust store (after [ctxSetRoots] with
     * certificates): every certificate on a verified path is then checked against its issuer's CRL, when one is configured
     * (`ksl_ctx_set_crls`, ABI 7 additive). Throws [KslException.Internal] when a CRL does not parse or the context uses the
     * system store.
     */
    public fun ctxSetCrls(
        ctx: Long,
        crlsDer: List<ByteArray>,
    )

    /**
     * The pins of the peer's certificate, before [ctxFreeze] (`ksl_ctx_set_pins`, ABI 7 additive): [pins] is one or more
     * SHA-256 digests of a SubjectPublicKeyInfo ([spkiSha256]) end to end, [scope] a [KslConst.PINS_LEAF] or
     * [KslConst.PINS_CHAIN]. Judged where OpenSSL verifies the certificate, so that the peer gets the alert; [drive] then
     * fails with [KslConst.E_PIN_MISMATCH]. Never under [KslConst.VERIFY_PAUSE], nor on a resumption.
     */
    public fun ctxSetPins(
        ctx: Long,
        pins: ByteArray,
        scope: Int,
    )

    /**
     * Checks the DER OCSP response [response] for `chainDer[0]` issued by `chainDer[1]` at [atEpochSeconds] (0 = now) by RFC
     * 6960 section 3.2 (`ksl_ocsp_check`): [KslOcspVerdict.status] is a `KslConst.OCSP_*`, or -1 when the chain is unusable or
     * the library has no OCSP support.
     */
    public fun ocspCheck(
        response: ByteArray,
        chainDer: List<ByteArray>,
        atEpochSeconds: Long,
    ): KslOcspVerdict

    /**
     * The usable ECHConfigs of the ECHConfigList [list] (`ksl_ech_config_list_check`, ABI 7 additive), as an ECHConfigList:
     * empty when it parses but holds none this OpenSSL can use (or ECH is not in this build), null when it does not parse.
     *
     * @throws KslException.Internal when memory runs out before the list is read (never reported as a list that does not parse).
     */
    public fun echConfigListCheck(list: ByteArray): ByteArray?

    /**
     * A server's ECH keys parsed into a native `ksl_ech_keys` handle (`ksl_ech_keys_new`, ABI 7 additive): [framed] is
     * (uint32 length || flags || PEM)*, flags bit 0 for retry_configs. The private keys stay native; the caller wipes [framed]
     * (the JNI copy is wiped here). Throws [KslException.Internal] with `KSL_E_BAD_ARG` when the set does not read. Freed with
     * [echKeysFree].
     */
    public fun echKeysNew(framed: ByteArray): Long

    /** Drops one reference to a `ksl_ech_keys`; `0` is ignored. */
    public fun echKeysFree(keys: Long)

    /**
     * Server: the keys sessions made from now on decrypt with (`ksl_ctx_set_ech_keys`); the context takes its own reference,
     * `0` removes them. Allowed on a frozen context (rotation).
     */
    public fun ctxSetEchKeys(
        ctx: Long,
        keys: Long,
    )

    // session
    public fun sslNew(
        ctx: Long,
        mode: Int,
    ): Long

    public fun sslFree(ssl: Long)

    /** [KslConst.SET_SNI], [KslConst.SET_VERIFY_NAME] (ASCII name bytes) or [KslConst.SET_QUIC_VERSION] (4-byte big-endian). */
    public fun sslSet(
        ssl: Long,
        what: Int,
        data: ByteArray,
    )

    public fun sslGet(
        ssl: Long,
        what: Int,
    ): ByteArray

    public fun sslPeerChain(
        ssl: Long,
        which: Int,
    ): List<ByteArray>

    public fun sslVerifyResume(
        ssl: Long,
        accept: Boolean,
        alert: Int,
    )

    public fun sslClientHello(ssl: Long): KslClientHello

    public fun sslSniResume(
        ssl: Long,
        overrideCtx: Long,
        alert: Int,
    )

    /**
     * Server, between two calls of [drive] during the handshake: its client CA was replaced, and the client's certificate must
     * pass under the context [now] as well (`ksl_ssl_set_client_ca`, ABI 7 additive). [now] must outlive the handshake, or be
     * taken away with 0 first.
     */
    public fun sslSetClientCa(
        ssl: Long,
        now: Long,
    )

    public fun sslExportKeyingMaterial(
        ssl: Long,
        label: String,
        context: ByteArray?,
        length: Int,
    ): ByteArray

    /** A client's resumable session as a native handle (0 if none yet): a new reference, freed with [sessionFree]; the same handle while the session does not change. The ticket and its secret never leave native memory. */
    public fun sslGet1Session(ssl: Long): Long

    /** Offers [session] for resumption (client, before the handshake); the caller keeps its reference. */
    public fun sslSetSession(
        ssl: Long,
        session: Long,
    )

    public fun sessionFree(session: Long)

    public fun sslNewSessionTicket(ssl: Long)

    public fun sslKeyUpdate(
        ssl: Long,
        requestPeer: Boolean,
    )

    public fun sslLastError(ssl: Long): KslError

    public fun drive(ssl: Long): Int

    // QUIC
    public fun quicSetTransportParams(
        ssl: Long,
        tp: ByteArray,
    )

    public fun quicProvide(
        ssl: Long,
        level: Int,
        data: ByteArray,
        offset: Int,
        length: Int,
    )

    /** Fills [out] and returns true, or returns false when the queue is empty. An event never fits? It is still delivered: the binding grows its buffer. */
    public fun quicNextEvent(
        ssl: Long,
        out: KslEvent,
    ): Boolean

    // TCP
    public fun tcpFeed(
        ssl: Long,
        data: ByteArray,
        offset: Int,
        length: Int,
    ): Int

    public fun tcpDrain(
        ssl: Long,
        into: ByteArray,
        offset: Int,
        capacity: Int,
    ): Int

    /**
     * `ksl_tcp_write`: the plaintext bytes taken (one record's worth at most), or a negated [KslConst] code with none taken:
     * `-WANT_WRITE`, the session's pair is full (drain with [tcpDrain], then retry); `-WANT_READ`, a handshake message of the
     * peer has arrived only in part (retry once more ciphertext was fed and read; nothing drained changes that). A retry has
     * the same bytes and length.
     */
    public fun tcpWrite(
        ssl: Long,
        data: ByteArray,
        offset: Int,
        length: Int,
    ): Int

    public fun tcpRead(
        ssl: Long,
        into: ByteArray,
        offset: Int,
        capacity: Int,
    ): Int

    /**
     * `ksl_tcp_shutdown`: OK or WANT_READ once close_notify is queued (a queued KeyUpdate or ticket goes out before it),
     * WANT_WRITE when it found no room (drain, then again), WANT_PEER when a handshake message of the peer has arrived only
     * in part (again once more ciphertext was fed and read). Also for a session that [tcpAbort] or its keys' record limit ended
     * without an alert; any other failed session sends none.
     */
    public fun tcpShutdown(ssl: Long): Int

    /**
     * `ksl_tcp_abort_with`: fails the session with the fatal [alert] (internal_error unless told otherwise) instead of
     * close_notify. True when the alert is queued (drain it with [tcpDrain]); false when OpenSSL can send none for this role and
     * version (a TLS 1.3 client, a TLS 1.2 server: [tcpShutdown] then sends close_notify) or the session is not established.
     * The session takes no more data either way.
     */
    public fun tcpAbort(
        ssl: Long,
        alert: Int = 80,
    ): Boolean

    // keys
    public fun keyInitial(
        dcid: ByteArray,
        isServer: Boolean,
        direction: Int,
        version: Int,
    ): Long

    public fun keyNext(key: Long): Long

    public fun keyFree(key: Long)

    /** An endpoint key made inside ksl: [KslConst.EKEY_TOKEN] (AES-256-GCM for Retry tokens, used with [seal]/[open]), [KslConst.EKEY_RESET] (HMAC-SHA256 for stateless reset tokens) or [KslConst.EKEY_LB] (AES-128 for [keyEcb16]). */
    public fun keyRandom(kind: Int): Long

    /** A QUIC-LB block key ([KslConst.EKEY_LB]) from the 16 bytes of [key], copied into native memory; the caller wipes its array. */
    public fun keyLb(key: ByteArray): Long

    /** An independent copy of a QUIC-LB key (its own handle and lifetime). */
    public fun keyLbDup(key: Long): Long

    /** A new QUIC-LB key whose bytes are [key]'s encryption of the 16-byte [label]; the bytes never leave ksl. */
    public fun keyLbDerive(
        key: Long,
        label: ByteArray,
    ): Long

    /**
     * One AES-128-ECB block with a QUIC-LB key ([KslConst.EKEY_LB]): `input[inOffset, +16)` encrypted (or with [decrypt]
     * decrypted) into `out[outOffset, +16)`; the two ranges may be the same. Safe to call concurrently on one key.
     */
    public fun keyEcb16(
        key: Long,
        decrypt: Boolean,
        input: ByteArray,
        inOffset: Int,
        out: ByteArray,
        outOffset: Int,
    )

    /** First 16 bytes of HMAC-SHA256 over `input[offset, +length)` with a reset key, written at `out[outOffset]`. */
    public fun keyMac16(
        key: Long,
        input: PacketBuffer,
        offset: Int,
        length: Int,
        out: ByteArray,
        outOffset: Int,
    )

    /** AEAD over `payload[payloadOffset, +payloadLength)` with `header[headerOffset, +headerLength)` as AAD; the tag is written after the payload. */
    public fun seal(
        key: Long,
        packetNumber: Long,
        header: PacketBuffer,
        headerOffset: Int,
        headerLength: Int,
        payload: PacketBuffer,
        payloadOffset: Int,
        payloadLength: Int,
    ): Int

    public fun open(
        key: Long,
        packetNumber: Long,
        header: PacketBuffer,
        headerOffset: Int,
        headerLength: Int,
        payload: PacketBuffer,
        payloadOffset: Int,
        payloadLength: Int,
    ): Int

    public fun headerMask(
        key: Long,
        sample: PacketBuffer,
        sampleOffset: Int,
        mask: ByteArray,
    )

    public fun retryTag(
        version: Int,
        odcid: ByteArray,
        pseudoPacket: ByteArray,
    ): ByteArray

    // crypto
    public fun rand(n: Int): ByteArray

    public fun sha2(
        bits: Int,
        data: ByteArray,
    ): ByteArray

    public fun hkdfExpandLabel(
        hash: Int,
        secret: ByteArray,
        label: String,
        context: ByteArray,
        length: Int,
    ): ByteArray

    public fun sign(
        alg: Int,
        keyDer: ByteArray,
        message: ByteArray,
    ): ByteArray

    public fun verify(
        alg: Int,
        publicKeyDer: ByteArray,
        message: ByteArray,
        signature: ByteArray,
    ): Boolean

    public fun spkiSha256(certDer: ByteArray): ByteArray

    // accelerated UDP (Linux; ADR-0006). Slots are [PacketBuffer]s read and written in place; at most [KslConst.UDP_MAX_BATCH] per call.

    /** Opens and binds; throws [KslException.Internal] with [KslConst.E_NOT_SUPPORTED] where `ksl_udp` is not available (a target that is neither Linux, Android, Apple nor Windows). */
    public fun udpOpen(
        addr: ByteArray,
        flags: Int,
    ): Long

    /**
     * Datagrams sent (slots skipped for EMSGSIZE or a bad destination count); `lens[i] <= bufs[i].capacity`; throws on a socket error.
     * [srcs] (`ksl_udp_send_src`, ABI 7): null, or `n * UDP_ADDR_LEN` bytes naming each slot's source address (family 0: the kernel's
     * choice), acted on only with [KslConst.UDP_PKTINFO] granted.
     */
    public fun udpSend(
        udp: Long,
        bufs: Array<PacketBuffer>,
        lens: IntArray,
        addrs: ByteArray,
        srcs: ByteArray?,
        ecn: ByteArray,
        n: Int,
    ): Int

    /**
     * Datagrams received into the first slots, 0 on timeout; -1 once the socket was shut down. [dsts] (`ksl_udp_recv_dst`, ABI 7):
     * null, or `n * UDP_ADDR_LEN` bytes that receive the address each datagram was sent to (family 0 when unknown).
     */
    public fun udpRecv(
        udp: Long,
        bufs: Array<PacketBuffer>,
        lens: IntArray,
        addrs: ByteArray,
        dsts: ByteArray?,
        ecn: ByteArray,
        n: Int,
        timeoutMs: Int,
    ): Int

    public fun udpGet(
        udp: Long,
        what: Int,
    ): ByteArray

    /**
     * `ksl_udp_sender` (additive in ABI 7): a send-only clone of [udp] with its own send scratch, so another thread sends on the same
     * port; it shares the descriptor, which closes with the last [udpClose] of the group. Throws [KslException.Internal] with
     * [KslConst.E_BAD_ARG] when [udp] is shut down. A receive on the clone fails with [KslConst.E_NOT_SUPPORTED] in its error.
     */
    public fun udpSender(udp: Long): Long

    public fun udpShutdown(udp: Long)

    public fun udpClose(udp: Long)

    /**
     * `ksl_udp_waiter_new` (additive in ABI 7): what one thread waits on for many sockets ([udpWait]); 0 when the process is out
     * of descriptors or memory, or [udpOpen] does not work on this platform.
     */
    public fun udpWaiterNew(): Long

    /**
     * `ksl_udp_wait`: blocks the calling thread until one of the sockets `udps[0, n)` has something for its receiver, for at most
     * [timeoutMs] (0 polls, negative waits without limit), or until [udpWaiterWake]. `ready[i]` is 1 for each socket to look at,
     * a 0 entry of [udps] and a socket shut down among them. The number of those; -1 when the wait failed (or for more than
     * [KslConst.UDP_WAIT_MAX] sockets). One thread at a time per waiter; no socket is closed or read meanwhile.
     */
    public fun udpWait(
        waiter: Long,
        udps: LongArray,
        n: Int,
        ready: ByteArray,
        timeoutMs: Int,
    ): Int

    /** `ksl_udp_waiter_wake`: ends the [udpWait] in progress, or the next one. Any thread. */
    public fun udpWaiterWake(waiter: Long)

    /** `ksl_udp_waiter_free`: never while a thread is in [udpWait] or [udpWaiterWake]. */
    public fun udpWaiterFree(waiter: Long)

    /**
     * `ksl_udp_take_unreachable`: true when an ICMP port or host unreachable for a datagram this socket sent was queued (the
     * oldest of a ring of 8; Linux and Android with DF only; ABI 7, additive). Then [dst] (`UDP_ADDR_LEN` bytes) holds that
     * datagram's destination, [quote] (at least [KslConst.UDP_PTB_QUOTE] bytes) the start of its payload as quoted, `info[0]`
     * its length (0: the headers only) and `info[1]` the kind ([KslConst.UNREACH_PORT] or [KslConst.UNREACH_HOST]).
     */
    public fun udpTakeUnreachable(
        udp: Long,
        dst: ByteArray,
        quote: ByteArray,
        info: IntArray,
    ): Boolean

    /**
     * `ksl_icmp_ptb_build`: the ICMP (IPv4 type 3 code 4) or ICMPv6 (type 2) Packet Too Big for a UDP datagram of
     * `payload[0, len)` received from [target] at [local] (`UDP_ADDR_LEN` bytes each, one family) that cannot go on within
     * [mtu], written into [out] (at least [KslConst.ICMP_PTB_MAX] bytes); its length, 0 for bad arguments (RFC 9298 section 6.1;
     * ABI 7, additive).
     */
    public fun icmpPtbBuild(
        out: ByteArray,
        target: ByteArray,
        local: ByteArray,
        payload: ByteArray,
        len: Int,
        mtu: Int,
    ): Int

    /**
     * `ksl_icmp_open`: a send-only raw ICMP ([family] 4) or ICMPv6 (6) socket, or -1 with `err[0]` set (Linux and Android
     * without CAP_NET_RAW: the errno; elsewhere `E_NOT_SUPPORTED`).
     */
    public fun icmpOpen(
        family: Int,
        err: IntArray,
    ): Int

    /** `ksl_icmp_send`: [msg]'s first [len] bytes to [target] from [local]; true when the kernel took them whole. */
    public fun icmpSend(
        fd: Int,
        msg: ByteArray,
        len: Int,
        target: ByteArray,
        local: ByteArray,
    ): Boolean

    /** `ksl_icmp_close`. */
    public fun icmpClose(fd: Int)

    /**
     * `ksl_udp_take_ptb`: the oldest queued ICMP Packet Too Big (Linux and Android only; ABI 7). True when one was taken: [quote]
     * (at least [KslConst.UDP_PTB_QUOTE] bytes) holds the start of our datagram the message quoted, `meta[0]` its length, `meta[1]`
     * the MTU the message reports, [dst] (`UDP_ADDR_LEN` bytes) where that datagram went. A spoofable hint the caller validates.
     */
    public fun udpTakePtb(
        udp: Long,
        quote: ByteArray,
        meta: IntArray,
        dst: ByteArray,
    ): Boolean

    /**
     * `ksl_udp_refused`: the datagrams sends lost because the system refused them so far (EMSGSIZE included, a full send buffer
     * not), the latest one's errno in `lastErrno[0]`, 0 when that was EMSGSIZE (ABI 7).
     */
    public fun udpRefused(
        udp: Long,
        lastErrno: IntArray,
    ): Long

    /** `ksl_udp_emsgsize`: the datagrams sends lost to EMSGSIZE so far, the latest one's length in `lastSize[0]` (ABI 7). */
    public fun udpEmsgsize(
        udp: Long,
        lastSize: IntArray,
    ): Long

    /**
     * `ksl_live_objects`: the process-wide counts of native objects alive now, indexed by `KslConst.LIVE_*` (contexts,
     * sessions, keys, key and session handles, UDP sockets, wake descriptors). For soak and leak tests; a snapshot, never
     * a synchronisation point.
     */
    public fun liveObjects(): LongArray

    /**
     * `ksl_dns_query` (additive under ABI 7): the records of type [type] of [name] from the operating system's resolver,
     * blocking for at most about [timeoutMs] (not on Windows, which takes no timeout). The answer starts with its kind,
     * `KSL_DNS_MESSAGE` (1: a whole DNS message follows) or `KSL_DNS_RECORDS` (2: `ttl:4 | owner length:1 | owner |
     * rdata length:2 | rdata` records follow); empty when the name has none (NXDOMAIN, NODATA); null when the lookup failed
     * or the platform cannot make it (Android, a [name] with a NUL, or [server] where it cannot be set). [server]: `KSL_UDP_ADDR_LEN` bytes, a
     * resolver to ask instead of the system's (tests).
     */
    public fun dnsQuery(
        name: String,
        type: Int,
        server: ByteArray?,
        timeoutMs: Int,
    ): ByteArray?

    /**
     * `ksl_resolve` (additive under ABI 7): the addresses of [family] (`KslConst.ADDR_V4` or `ADDR_V6`) of [name] from
     * `getaddrinfo`, in its order, as `KslConst.RESOLVE_ENTRY_LEN`-byte entries (`family:1 | address:16 | scope id:4`);
     * empty when the name has none of that family, null when the lookup failed or [name] has a NUL, which no resolver takes.
     * Blocks for as long as the resolver takes.
     */
    public fun resolve(
        name: String,
        family: Int,
    ): ByteArray?

    /**
     * `ksl_addr_info` (additive under ABI 7): the on-link prefix length (-1 unknown) and `KslConst.ADDR_*` flags of [addr]
     * (4 or 16 bytes; [scope]: the zone of a link-local IPv6 address, 0 for any), one of this host's own addresses; empty
     * when no interface has it, null when the interfaces could not be read.
     */
    public fun addrInfo(
        addr: ByteArray,
        scope: Int,
    ): IntArray?

    /**
     * `ksl_nat64_synthesize` (additive under ABI 7): the IPv6 addresses (16 bytes each, concatenated) the platform
     * synthesizes for the IPv4 address [v4] with its own NAT64 prefixes (Apple); empty when it synthesizes none or failed,
     * null where the platform has no such call.
     */
    public fun nat64Synthesize(v4: ByteArray): ByteArray?
}

/**
 * The ABI the Kotlin side was written against (`KSL_ABI_VERSION` in `ksl.h`); checked against [Ksl.abiVersion] on load.
 * Internal: an application sees it as [KslException.AbiMismatch.kotlin] when the check fails.
 */
internal const val KSL_ABI_VERSION: Int = 7

/**
 * Loads the native library once per process and checks the ABI. [availability] answers without throwing whether the
 * library can be used; [ensureLoaded] throws [KslException] when it cannot.
 */
public expect object KslLoader {
    /**
     * Loads and initializes `libksl` unless this process already tried, then checks its `ksl` ABI version. The TLS layer calls it
     * before its first native call; an application may call it at startup to fail fast on a missing or tampered library
     * (threat model, supply chain). Thread-safe and cheap after the first attempt. A failure throws [KslException]
     * ([KslException.NativeLoad], [KslException.AbiMismatch], or on system-OpenSSL builds [KslException.Version] and
     * [KslException.MissingSymbol]). The outcome of the first attempt is kept for the life of the process, shared with
     * [availability]: after a failure every later call throws the same exception instance without loading again (a fixed
     * installation needs a restart). The library is never unloaded.
     */
    public fun ensureLoaded()

    /**
     * Whether `libksl` can be used in this process; never throws (except for fatal VM errors such as
     * `OutOfMemoryError`). Performs the same single load attempt as [ensureLoaded] (whichever is
     * called first loads, the other reuses the outcome) and keeps the outcome for the life of the process, both
     * [NativeAvailability.Available] and [NativeAvailability.Unavailable]: a later call never retries. Thread-safe: every
     * caller sees the same outcome (on the JVM and Android concurrent first calls wait for the one attempt).
     *
     * Use it at startup when the application must also run where Kuicksilver ships no native build (another OS or CPU
     * architecture), to choose a fallback transport instead of catching [KslException]:
     * `if (!KslLoader.isAvailable()) fallBackToTcp()`. On Kotlin/Native the library is linked statically, so the answer is
     * [NativeAvailability.Available] unless initialization or the ABI check fails.
     */
    @ExperimentalKuicksilverApi
    public fun availability(): NativeAvailability

    /** `availability() is NativeAvailability.Available`: the same cached, non-throwing check as [availability]. */
    @ExperimentalKuicksilverApi
    public fun isAvailable(): Boolean
}

/** Length-prefixed framing shared by the bindings: `(uint32 BE length || DER)*`. */
@InternalKuicksilverApi
public fun frameDerList(items: List<ByteArray>): ByteArray {
    val out = ByteArray(items.sumOf { it.size + 4 })
    var off = 0
    for (d in items) {
        out[off] = (d.size ushr 24).toByte()
        out[off + 1] = (d.size ushr 16).toByte()
        out[off + 2] = (d.size ushr 8).toByte()
        out[off + 3] =
            d.size.toByte()
        d.copyInto(out, off + 4)
        off += 4 + d.size
    }
    return out
}

/** The items of a [frameDerList] framing; throws [IllegalArgumentException] for a framing that does not add up. */
@InternalKuicksilverApi
public fun unframeDerList(framed: ByteArray): List<ByteArray> {
    val out = ArrayList<ByteArray>()
    var off = 0
    while (off < framed.size) {
        require(framed.size - off >= 4) { "truncated framing" }
        val n =
            ((framed[off].toInt() and 0xff) shl 24) or ((framed[off + 1].toInt() and 0xff) shl 16) or
                ((framed[off + 2].toInt() and 0xff) shl 8) or (framed[off + 3].toInt() and 0xff)
        off += 4
        require(n >= 0 && n <= framed.size - off) { "truncated framing" }
        out += framed.copyOfRange(off, off + n)
        off += n
    }
    return out
}

/**
 * Runs [block] with [keys] (80-byte ticket key entries) concatenated into one temporary array, then zeroes that array and
 * every entry of [keys], also when [block] throws or the keys are malformed: the ticket keys must not stay on the heap
 * (threat model 3.7).
 */
@OptIn(InternalKuicksilverApi::class)
internal inline fun <T> withTicketKeys(
    keys: List<ByteArray>,
    block: (ByteArray) -> T,
): T {
    val flat = ByteArray(keys.sumOf { it.size })
    try {
        if (keys.isEmpty() || keys.any { it.size != 80 }) {
            throw KslException.Internal(KslConst.E_BAD_ARG, 0, "ticket keys are 1..64 entries of 80 bytes")
        }
        var off = 0
        for (k in keys) {
            k.copyInto(flat, off)
            off += k.size
        }
        return block(flat)
    } finally {
        flat.fill(0)
        keys.forEach { it.fill(0) }
    }
}

/** What [Ksl.ocspCheck] found: a `KslConst.OCSP_*` (or -1), and until when (epoch seconds) a passing response is fresh, else 0. */
@InternalKuicksilverApi
public class KslOcspVerdict(
    public val status: Int,
    public val validUntil: Long,
)
