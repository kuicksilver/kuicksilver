// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.native

import java.nio.ByteBuffer

/** JNI entry points registered by `JNI_OnLoad` (RegisterNatives). Return conventions: negative = `KSL_ERROR` unless documented. */
internal object KslNative {
    @JvmStatic external fun abiVersion(): Int

    /** ksl_init: 0, or KSL_INIT_* (-2 version, -3 missing symbol, -4 keylog environment) */
    @JvmStatic external fun init(): Int

    @JvmStatic external fun version(): String

    /** ksl_boot_nanos: nanoseconds on the boot clock, or -1 when the host has none */
    @JvmStatic external fun bootNanos(): Long

    @JvmStatic external fun ctxNew(role: Int): Long

    @JvmStatic external fun ctxFree(ctx: Long)

    @JvmStatic external fun ctxSetAlpn(
        ctx: Long,
        wire: ByteArray,
    ): Int

    @JvmStatic external fun ctxSetIdentity(
        ctx: Long,
        chain: ByteArray,
        key: ByteArray,
    ): Int

    @JvmStatic external fun ctxSetIdentityPkey(
        ctx: Long,
        chain: ByteArray,
        pkey: Long,
    ): Int

    @JvmStatic external fun pkeyNew(der: ByteArray): Long

    @JvmStatic external fun pkeyFree(pkey: Long)

    @JvmStatic external fun ctxSetRoots(
        ctx: Long,
        roots: ByteArray,
    ): Int

    @JvmStatic external fun ctxSetCiphers(
        ctx: Long,
        tls13: String?,
        tls12: String?,
    ): Int

    @JvmStatic external fun ctxSetGroups(
        ctx: Long,
        groups: String,
    ): Int

    @JvmStatic external fun ctxUseDefaultTicketKeys(
        ctx: Long,
        rotateSeconds: Int,
    ): Int

    @JvmStatic external fun ticketKeysRegister(keys: ByteArray): Int

    @JvmStatic external fun ctxUseTicketKeys(
        ctx: Long,
        id: Int,
    ): Int

    @JvmStatic external fun ctxSetSessionContext(
        ctx: Long,
        sidCtx: ByteArray,
    ): Int

    @JvmStatic external fun ctxSetOption(
        ctx: Long,
        option: Int,
        value: Int,
    ): Int

    @JvmStatic external fun ctxFreeze(ctx: Long): Int

    /** 0 = passes, X509_V_ERR_* = fails, -1 = unusable input */
    @JvmStatic external fun ctxVerifyChain(
        ctx: Long,
        chain: ByteArray,
        name: String?,
        at: Long,
    ): Int

    /** The framed path when the chain passes (else null); out[0] = 0 / X509_V_ERR_* / -1 as [ctxVerifyChain]. */
    @JvmStatic external fun ctxVerifyChainPath(
        ctx: Long,
        chain: ByteArray,
        name: String?,
        at: Long,
        out: IntArray,
    ): ByteArray?

    /**
     * The usable ECHConfigs of [list] (null when none is kept); out[0] is a status: 0 the list parses, -1 it does not parse, -2
     * memory ran out before it was read.
     */
    @JvmStatic external fun echConfigListCheck(
        list: ByteArray,
        out: IntArray,
    ): ByteArray?

    /** the handle, or 0 with msg[0] = why */
    @JvmStatic external fun echKeysNew(
        framed: ByteArray,
        msg: Array<String?>,
    ): Long

    @JvmStatic external fun echKeysFree(keys: Long)

    @JvmStatic external fun ctxSetEchKeys(
        ctx: Long,
        keys: Long,
    ): Int

    @JvmStatic external fun ctxSetCrls(
        ctx: Long,
        crls: ByteArray,
    ): Int

    @JvmStatic external fun ctxSetPins(
        ctx: Long,
        pins: ByteArray,
        scope: Int,
    ): Int

    /** KSL_OCSP_* or -1; until[0] = the epoch second the response is fresh until (0 unless it passed) */
    @JvmStatic external fun ocspCheck(
        response: ByteArray,
        chain: ByteArray,
        at: Long,
        until: LongArray,
    ): Int

    /** 0 = passes, X509_V_ERR_* = a weak key or signature, -1 = unusable input */
    @JvmStatic external fun chainLevel(
        chain: ByteArray,
        builtPath: Boolean,
    ): Int

    /** out[0] = packed code */
    @JvmStatic external fun ctxLastError(
        ctx: Long,
        out: IntArray,
    ): String

    @JvmStatic external fun sslNew(
        ctx: Long,
        mode: Int,
    ): Long

    @JvmStatic external fun sslFree(ssl: Long)

    @JvmStatic external fun sslSet(
        ssl: Long,
        what: Int,
        data: ByteArray,
    ): Int

    /** null on error */
    @JvmStatic external fun sslGet(
        ssl: Long,
        what: Int,
    ): ByteArray?

    @JvmStatic external fun sslPeerChainCount(
        ssl: Long,
        which: Int,
    ): Int

    @JvmStatic external fun sslPeerChainItem(
        ssl: Long,
        which: Int,
        idx: Int,
    ): ByteArray?

    @JvmStatic external fun sslVerifyResume(
        ssl: Long,
        accept: Int,
        alert: Int,
    ): Int

    /** framing: u16 sniLen | sni | u16 alpnLen | alpn | u16 sigLen | sig; sniLen 0xffff = absent. null on error */
    @JvmStatic external fun sslClientHello(ssl: Long): ByteArray?

    @JvmStatic external fun sslSniResume(
        ssl: Long,
        overrideCtx: Long,
        alert: Int,
    ): Int

    @JvmStatic external fun sslSetClientCa(
        ssl: Long,
        now: Long,
    ): Int

    @JvmStatic external fun sslExportKeyingMaterial(
        ssl: Long,
        label: String,
        context: ByteArray?,
        length: Int,
    ): ByteArray?

    /** 0 when there is no resumable session */
    @JvmStatic external fun sslGet1Session(ssl: Long): Long

    @JvmStatic external fun sslSetSession(
        ssl: Long,
        session: Long,
    ): Int

    @JvmStatic external fun sessionFree(session: Long)

    @JvmStatic external fun sslNewSessionTicket(ssl: Long): Int

    @JvmStatic external fun sslKeyUpdate(
        ssl: Long,
        requestPeer: Int,
    ): Int

    /** out[0] = packed code, out[1] = alert */
    @JvmStatic external fun sslLastError(
        ssl: Long,
        out: IntArray,
    ): String

    @JvmStatic external fun drive(ssl: Long): Int

    @JvmStatic external fun quicSetTransportParams(
        ssl: Long,
        tp: ByteArray,
    ): Int

    @JvmStatic external fun quicProvide(
        ssl: Long,
        level: Int,
        data: ByteArray,
        offset: Int,
        length: Int,
    ): Int

    /** 1 = event copied (header 24 bytes + payload), 0 = none, -(24+n) = buffer too small (event stays queued), -1 = error */
    @JvmStatic external fun quicNextEvent(
        ssl: Long,
        out: ByteBuffer,
        capacity: Int,
    ): Int

    /** feed/drain: bytes moved, -1 error. write/read: bytes, -2 WANT_READ, -3 EOF, -4 WANT_WRITE, -1 error. shutdown: KSL code. */
    @JvmStatic external fun tcpFeed(
        ssl: Long,
        data: ByteArray,
        offset: Int,
        length: Int,
    ): Int

    @JvmStatic external fun tcpDrain(
        ssl: Long,
        into: ByteArray,
        offset: Int,
        capacity: Int,
    ): Int

    @JvmStatic external fun tcpWrite(
        ssl: Long,
        data: ByteArray,
        offset: Int,
        length: Int,
    ): Int

    @JvmStatic external fun tcpRead(
        ssl: Long,
        into: ByteArray,
        offset: Int,
        capacity: Int,
    ): Int

    @JvmStatic external fun tcpShutdown(ssl: Long): Int

    @JvmStatic external fun tcpAbort(
        ssl: Long,
        alert: Int,
    ): Int

    @JvmStatic external fun keyInitial(
        dcid: ByteArray,
        isServer: Int,
        direction: Int,
        version: Int,
    ): Long

    @JvmStatic external fun keyNext(key: Long): Long

    @JvmStatic external fun keyFree(key: Long)

    @JvmStatic external fun keyRandom(kind: Int): Long

    @JvmStatic external fun keyLb(key: ByteArray): Long

    @JvmStatic external fun keyLbDup(key: Long): Long

    @JvmStatic external fun keyLbDerive(
        key: Long,
        label: ByteArray,
    ): Long

    @JvmStatic external fun keyEcb16(
        key: Long,
        decrypt: Boolean,
        input: ByteArray,
        inOffset: Int,
        out: ByteArray,
        outOffset: Int,
    ): Int

    @JvmStatic external fun keyMac16(
        key: Long,
        input: ByteBuffer,
        offset: Int,
        length: Int,
        out: ByteArray,
        outOffset: Int,
    ): Int

    @JvmStatic external fun seal(
        key: Long,
        pn: Long,
        header: ByteBuffer,
        headerOff: Int,
        headerLen: Int,
        payload: ByteBuffer,
        payloadOff: Int,
        payloadLen: Int,
        capacity: Int,
    ): Int

    @JvmStatic external fun open(
        key: Long,
        pn: Long,
        header: ByteBuffer,
        headerOff: Int,
        headerLen: Int,
        payload: ByteBuffer,
        payloadOff: Int,
        payloadLen: Int,
    ): Int

    @JvmStatic external fun headerMask(
        key: Long,
        sample: ByteBuffer,
        sampleOffset: Int,
        mask: ByteArray,
    ): Int

    @JvmStatic external fun retryTag(
        version: Int,
        odcid: ByteArray,
        pseudo: ByteArray,
    ): ByteArray?

    @JvmStatic external fun rand(n: Int): ByteArray?

    @JvmStatic external fun sha2(
        bits: Int,
        data: ByteArray,
    ): ByteArray?

    @JvmStatic external fun hkdfExpandLabel(
        hash: Int,
        secret: ByteArray,
        label: String,
        context: ByteArray,
        length: Int,
    ): ByteArray?

    @JvmStatic external fun sign(
        alg: Int,
        keyDer: ByteArray,
        message: ByteArray,
    ): ByteArray?

    @JvmStatic external fun verify(
        alg: Int,
        publicKeyDer: ByteArray,
        message: ByteArray,
        signature: ByteArray,
    ): Int

    @JvmStatic external fun spkiSha256(certDer: ByteArray): ByteArray?

    @JvmStatic external fun udpOpen(
        addr: ByteArray,
        flags: Int,
        err: IntArray,
        msg: Array<String?>,
    ): Long

    /** sent, or -1; srcs null or n * UDP_ADDR_LEN bytes (ksl_udp_send_src) */
    @JvmStatic external fun udpSend(
        udp: Long,
        bufs: Array<PacketBuffer>,
        lens: IntArray,
        addrs: ByteArray,
        srcs: ByteArray?,
        ecn: ByteArray,
        n: Int,
    ): Int

    /** received, -2 on timeout, -1 on error; dsts null or n * UDP_ADDR_LEN bytes (ksl_udp_recv_dst) */
    @JvmStatic external fun udpRecv(
        udp: Long,
        bufs: Array<PacketBuffer>,
        lens: IntArray,
        addrs: ByteArray,
        dsts: ByteArray?,
        ecn: ByteArray,
        n: Int,
        timeoutMs: Int,
    ): Int

    @JvmStatic external fun udpGet(
        udp: Long,
        what: Int,
    ): ByteArray?

    /** ksl_udp_sender: the clone's handle, or 0 with err[0] and msg[0] */
    @JvmStatic external fun udpSender(
        udp: Long,
        err: IntArray,
        msg: Array<String?>,
    ): Long

    @JvmStatic external fun udpShutdown(udp: Long)

    @JvmStatic external fun udpClose(udp: Long)

    @JvmStatic external fun udpWaiterNew(): Long

    @JvmStatic external fun udpWait(
        waiter: Long,
        udps: LongArray,
        n: Int,
        ready: ByteArray,
        timeoutMs: Int,
    ): Int

    @JvmStatic external fun udpWaiterWake(waiter: Long)

    @JvmStatic external fun udpWaiterFree(waiter: Long)

    /** true with dst filled when an unreachable is new (ksl_udp_take_unreachable) */
    @JvmStatic external fun udpTakeUnreachable(
        udp: Long,
        dst: ByteArray,
        quote: ByteArray,
        info: IntArray,
    ): Boolean

    /** message length, 0 for bad arguments (ksl_icmp_ptb_build); out has at least ICMP_PTB_MAX bytes */
    @JvmStatic external fun icmpPtbBuild(
        out: ByteArray,
        target: ByteArray,
        local: ByteArray,
        payload: ByteArray,
        len: Int,
        mtu: Int,
    ): Int

    @JvmStatic external fun icmpOpen(
        family: Int,
        err: IntArray,
    ): Int

    @JvmStatic external fun icmpSend(
        fd: Int,
        msg: ByteArray,
        len: Int,
        target: ByteArray,
        local: ByteArray,
    ): Boolean

    @JvmStatic external fun icmpClose(fd: Int)

    @JvmStatic external fun udpTakePtb(
        udp: Long,
        quote: ByteArray,
        meta: IntArray,
        dst: ByteArray,
    ): Boolean

    @JvmStatic external fun udpRefused(
        udp: Long,
        lastErrno: IntArray,
    ): Long

    @JvmStatic external fun udpEmsgsize(
        udp: Long,
        lastSize: IntArray,
    ): Long

    /** The int fdVal of a JDK channel (sun.nio.ch.DatagramChannelImpl), -1 when it has none */
    @JvmStatic external fun udpChannelFd(channel: Any): Int

    /** ksl_udp_fd_df_probe: the KSL_FD_DF_* bits granted, 0 none, KSL_ERROR (-1) for no IP socket */
    @JvmStatic external fun udpFdDfProbe(fd: Long): Int

    /** strerror(EMSGSIZE) in the process's locale; null on Windows */
    @JvmStatic external fun udpEmsgsizeText(): String?

    /** ksl_udp_fd_v6only: IPV6_V6ONLY on an AF_INET6 socket; 1 set, 0 refused, negative when it is none */
    @JvmStatic external fun udpFdV6Only(fd: Long): Int

    /** ksl_udp_fd_df_mode: IP_MTU_DISCOVER (family 4) or IPV6_MTU_DISCOVER (6), -1 unreadable */
    @JvmStatic external fun udpFdDfMode(
        fd: Long,
        family: Int,
    ): Int

    /** ksl_live_objects into [out]; returns KSL_LIVE_COUNT */
    @JvmStatic external fun liveObjects(out: LongArray): Int

    @JvmStatic external fun dnsQuery(
        name: String,
        type: Int,
        server: ByteArray?,
        timeoutMs: Int,
    ): ByteArray?

    @JvmStatic external fun resolve(
        name: String,
        family: Int,
    ): ByteArray?

    @JvmStatic external fun addrInfo(
        addr: ByteArray,
        scope: Int,
    ): IntArray?

    @JvmStatic external fun nat64Synthesize(v4: ByteArray): ByteArray?
}
