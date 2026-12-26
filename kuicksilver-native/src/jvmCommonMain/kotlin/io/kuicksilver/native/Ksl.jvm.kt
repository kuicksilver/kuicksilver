// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.native

import io.kuicksilver.annotations.InternalKuicksilverApi
import java.nio.ByteBuffer
import java.nio.ByteOrder

@InternalKuicksilverApi
public actual object Ksl {
    private fun ctxCheck(
        ctx: Long,
        rc: Int,
    ) {
        if (rc < 0) throw ctxError(ctx)
    }

    private fun sslCheck(
        ssl: Long,
        rc: Int,
    ): Int {
        if (rc < 0) throw sslError(ssl)
        return rc
    }

    private fun ctxError(ctx: Long): KslException.Internal {
        val o = IntArray(1)
        val m = KslNative.ctxLastError(ctx, o)
        return KslException.Internal(o[0], 0, m)
    }

    private fun sslError(ssl: Long): KslException.Internal {
        val o = IntArray(2)
        val m = KslNative.sslLastError(ssl, o)
        return KslException.Internal(o[0], o[1], m)
    }

    private fun <T : Any> notNull(
        v: T?,
        ssl: Long,
    ): T = v ?: throw sslError(ssl)

    // Failures this facade reports itself (ksl answered no error of its own), each under the code that says what it is:
    // callers classify by it (E_NOT_SUPPORTED reads as a call in the wrong state, which only [unsupported] is)
    private fun internal(msg: String): Nothing = throw KslException.Internal(KSL_FACADE_FAILURE, 0, msg)

    private fun noMemory(msg: String): Nothing = throw KslException.Internal(KslConst.E_NO_MEMORY, 0, msg)

    private fun badArg(msg: String): Nothing = throw KslException.Internal(KslConst.E_BAD_ARG, 0, msg)

    private fun unsupported(msg: String): Nothing = throw KslException.Internal(KslConst.E_NOT_SUPPORTED, 0, msg)

    public actual fun abiVersion(): Int = KslNative.abiVersion()

    public actual fun version(): String = KslNative.version()

    public actual fun ctxNew(role: Int): Long = KslNative.ctxNew(role).also { if (it == 0L) noMemory("ksl_ctx_new failed") }

    public actual fun ctxFree(ctx: Long): Unit = KslNative.ctxFree(ctx)

    public actual fun ctxSetAlpn(
        ctx: Long,
        wire: ByteArray,
    ): Unit = ctxCheck(ctx, KslNative.ctxSetAlpn(ctx, wire))

    public actual fun ctxSetIdentity(
        ctx: Long,
        chainDer: List<ByteArray>,
        keyDer: ByteArray,
    ): Unit = ctxCheck(ctx, KslNative.ctxSetIdentity(ctx, frameDerList(chainDer), keyDer))

    public actual fun ctxSetIdentityKey(
        ctx: Long,
        chainDer: List<ByteArray>,
        pkey: Long,
    ): Unit = ctxCheck(ctx, KslNative.ctxSetIdentityPkey(ctx, frameDerList(chainDer), pkey))

    public actual fun pkeyNew(der: ByteArray): Long = KslNative.pkeyNew(der).also { if (it == 0L) badArg("not a private key") }

    public actual fun pkeyFree(pkey: Long): Unit = KslNative.pkeyFree(pkey)

    public actual fun ctxSetRoots(
        ctx: Long,
        rootsDer: List<ByteArray>,
    ): Unit = ctxCheck(ctx, KslNative.ctxSetRoots(ctx, frameDerList(rootsDer)))

    public actual fun ctxSetCiphers(
        ctx: Long,
        tls13: String?,
        tls12: String?,
    ): Unit = ctxCheck(ctx, KslNative.ctxSetCiphers(ctx, tls13, tls12))

    public actual fun ctxSetGroups(
        ctx: Long,
        groups: String,
    ): Unit = ctxCheck(ctx, KslNative.ctxSetGroups(ctx, groups))

    public actual fun ctxUseDefaultTicketKeys(
        ctx: Long,
        rotateSeconds: Int,
    ): Unit = ctxCheck(ctx, KslNative.ctxUseDefaultTicketKeys(ctx, rotateSeconds))

    public actual fun ticketKeysRegister(keys: List<ByteArray>): Int =
        withTicketKeys(keys) { flat -> KslNative.ticketKeysRegister(flat) }.also { if (it <= 0) badArg("ticket keys refused") }

    public actual fun ctxUseTicketKeys(
        ctx: Long,
        id: Int,
    ): Unit = ctxCheck(ctx, KslNative.ctxUseTicketKeys(ctx, id))

    public actual fun ctxSetSessionContext(
        ctx: Long,
        sidCtx: ByteArray,
    ): Unit = ctxCheck(ctx, KslNative.ctxSetSessionContext(ctx, sidCtx))

    public actual fun ctxSetOption(
        ctx: Long,
        option: Int,
        value: Int,
    ): Unit = ctxCheck(ctx, KslNative.ctxSetOption(ctx, option, value))

    public actual fun ctxFreeze(ctx: Long): Unit = ctxCheck(ctx, KslNative.ctxFreeze(ctx))

    public actual fun ctxVerifyChain(
        ctx: Long,
        chainDer: List<ByteArray>,
        name: String?,
        atEpochSeconds: Long,
    ): Int = KslNative.ctxVerifyChain(ctx, frameDerList(chainDer), name, atEpochSeconds)

    public actual fun ctxVerifyChainPath(
        ctx: Long,
        chainDer: List<ByteArray>,
        name: String?,
        atEpochSeconds: Long,
        path: MutableList<ByteArray>,
    ): Int {
        val out = IntArray(1)
        val framed = KslNative.ctxVerifyChainPath(ctx, frameDerList(chainDer), name, atEpochSeconds, out)
        if (out[0] == 0) path += unframeDerList(framed ?: return -1)
        return out[0]
    }

    public actual fun echConfigListCheck(list: ByteArray): ByteArray? {
        val out = IntArray(2)
        val kept = KslNative.echConfigListCheck(list, out)
        if (out[0] == -2) throw KslException.Internal(KslConst.E_NO_MEMORY, 0, "ksl: out of memory checking an ECHConfigList")
        return if (out[0] != 0) null else kept ?: ByteArray(0)
    }

    public actual fun echKeysNew(framed: ByteArray): Long {
        val msg = arrayOfNulls<String>(1)
        val h = KslNative.echKeysNew(framed, msg)
        if (h == 0L) throw KslException.Internal(KslConst.E_BAD_ARG, 0, msg[0] ?: "ksl: ECH keys refused")
        return h
    }

    public actual fun echKeysFree(keys: Long): Unit = KslNative.echKeysFree(keys)

    public actual fun ctxSetEchKeys(
        ctx: Long,
        keys: Long,
    ): Unit = ctxCheck(ctx, KslNative.ctxSetEchKeys(ctx, keys))

    public actual fun ctxSetCrls(
        ctx: Long,
        crlsDer: List<ByteArray>,
    ): Unit = ctxCheck(ctx, KslNative.ctxSetCrls(ctx, frameDerList(crlsDer)))

    public actual fun ctxSetPins(
        ctx: Long,
        pins: ByteArray,
        scope: Int,
    ): Unit = ctxCheck(ctx, KslNative.ctxSetPins(ctx, pins, scope))

    public actual fun ocspCheck(
        response: ByteArray,
        chainDer: List<ByteArray>,
        atEpochSeconds: Long,
    ): KslOcspVerdict {
        val until = LongArray(1)
        val r = KslNative.ocspCheck(response, frameDerList(chainDer), atEpochSeconds, until)
        return KslOcspVerdict(if (r < 0) -1 else r, until[0])
    }

    public actual fun chainLevel(
        chainDer: List<ByteArray>,
        builtPath: Boolean,
    ): Int = KslNative.chainLevel(frameDerList(chainDer), builtPath)

    public actual fun ctxLastError(ctx: Long): KslError {
        val o = IntArray(1)
        val m = KslNative.ctxLastError(ctx, o)
        return KslError(o[0], 0, m)
    }

    public actual fun sslNew(
        ctx: Long,
        mode: Int,
    ): Long = KslNative.sslNew(ctx, mode).also { if (it == 0L) noMemory("ksl_ssl_new failed") }

    public actual fun sslFree(ssl: Long): Unit = KslNative.sslFree(ssl).also { LeakRegistry.nativeFreed() }

    public actual fun sslSet(
        ssl: Long,
        what: Int,
        data: ByteArray,
    ) {
        sslCheck(ssl, KslNative.sslSet(ssl, what, data))
    }

    public actual fun sslGet(
        ssl: Long,
        what: Int,
    ): ByteArray = notNull(KslNative.sslGet(ssl, what), ssl)

    public actual fun sslPeerChain(
        ssl: Long,
        which: Int,
    ): List<ByteArray> =
        List(sslCheck(ssl, KslNative.sslPeerChainCount(ssl, which))) {
            notNull(KslNative.sslPeerChainItem(ssl, which, it), ssl)
        }

    public actual fun sslVerifyResume(
        ssl: Long,
        accept: Boolean,
        alert: Int,
    ) {
        sslCheck(ssl, KslNative.sslVerifyResume(ssl, if (accept) 1 else 0, alert))
    }

    public actual fun sslClientHello(ssl: Long): KslClientHello {
        val b = notNull(KslNative.sslClientHello(ssl), ssl)
        var off = 0

        fun u16(): Int = ((b[off].toInt() and 0xff) shl 8 or (b[off + 1].toInt() and 0xff)).also { off += 2 }

        fun bytes(n: Int): ByteArray = b.copyOfRange(off, off + n).also { off += n }
        val sniLen = u16()
        val sni = if (sniLen == 0xffff) null else bytes(sniLen).decodeToString()
        val alpn = bytes(u16())
        val sig = bytes(u16())
        return KslClientHello(sni, alpn, sig)
    }

    public actual fun sslSniResume(
        ssl: Long,
        overrideCtx: Long,
        alert: Int,
    ) {
        sslCheck(ssl, KslNative.sslSniResume(ssl, overrideCtx, alert))
    }

    public actual fun sslSetClientCa(
        ssl: Long,
        now: Long,
    ) {
        sslCheck(ssl, KslNative.sslSetClientCa(ssl, now))
    }

    public actual fun sslExportKeyingMaterial(
        ssl: Long,
        label: String,
        context: ByteArray?,
        length: Int,
    ): ByteArray = notNull(KslNative.sslExportKeyingMaterial(ssl, label, context, length), ssl)

    public actual fun sslGet1Session(ssl: Long): Long = KslNative.sslGet1Session(ssl)

    public actual fun sslSetSession(
        ssl: Long,
        session: Long,
    ) {
        sslCheck(ssl, KslNative.sslSetSession(ssl, session))
    }

    public actual fun sessionFree(session: Long): Unit = KslNative.sessionFree(session).also { LeakRegistry.nativeFreed() }

    public actual fun sslNewSessionTicket(ssl: Long) {
        sslCheck(ssl, KslNative.sslNewSessionTicket(ssl))
    }

    public actual fun sslKeyUpdate(
        ssl: Long,
        requestPeer: Boolean,
    ) {
        sslCheck(ssl, KslNative.sslKeyUpdate(ssl, if (requestPeer) 1 else 0))
    }

    public actual fun sslLastError(ssl: Long): KslError {
        val o = IntArray(2)
        val m = KslNative.sslLastError(ssl, o)
        return KslError(o[0], o[1], m)
    }

    public actual fun drive(ssl: Long): Int = sslCheck(ssl, KslNative.drive(ssl))

    public actual fun quicSetTransportParams(
        ssl: Long,
        tp: ByteArray,
    ) {
        sslCheck(ssl, KslNative.quicSetTransportParams(ssl, tp))
    }

    public actual fun quicProvide(
        ssl: Long,
        level: Int,
        data: ByteArray,
        offset: Int,
        length: Int,
    ) {
        checkRange(data.size, offset, length, "quicProvide")
        sslCheck(ssl, KslNative.quicProvide(ssl, level, data, offset, length))
    }

    public actual fun quicNextEvent(
        ssl: Long,
        out: KslEvent,
    ): Boolean {
        // the direct buffer belongs to the caller's KslEvent: sessions on different threads never share it
        var buffer = out.scratch as? ByteBuffer ?: ByteBuffer.allocateDirect(8192).order(ByteOrder.nativeOrder()).also { out.scratch = it }
        var r = KslNative.quicNextEvent(ssl, buffer, buffer.capacity())
        if (r <
            -1
        ) {
            buffer = ByteBuffer.allocateDirect(-r).order(ByteOrder.nativeOrder()).also { out.scratch = it }
            r =
                KslNative.quicNextEvent(ssl, buffer, buffer.capacity())
        }
        if (r == -1) throw sslError(ssl)
        if (r == 0) return false
        val b = buffer
        out.type = b.getInt(0)
        out.level = b.getInt(4)
        out.direction = b.getInt(8)
        out.aead = b.getInt(12)
        val n = b.getInt(16)
        out.key = b.getLong(24)
        out.payload =
            ByteArray(n).also {
                b.position(32)
                b.get(it)
                b.position(0)
            }
        return true
    }

    // the JNI side checks too (answering -1); checking here gives every platform the same IndexOutOfBoundsException
    public actual fun tcpFeed(
        ssl: Long,
        data: ByteArray,
        offset: Int,
        length: Int,
    ): Int {
        checkRange(data.size, offset, length, "tcpFeed")
        return sslCheck(ssl, KslNative.tcpFeed(ssl, data, offset, length))
    }

    public actual fun tcpDrain(
        ssl: Long,
        into: ByteArray,
        offset: Int,
        capacity: Int,
    ): Int {
        checkRange(into.size, offset, capacity, "tcpDrain")
        return sslCheck(ssl, KslNative.tcpDrain(ssl, into, offset, capacity))
    }

    public actual fun tcpWrite(
        ssl: Long,
        data: ByteArray,
        offset: Int,
        length: Int,
    ): Int {
        checkRange(data.size, offset, length, "tcpWrite")
        return tcpCode(ssl, KslNative.tcpWrite(ssl, data, offset, length))
    }

    public actual fun tcpRead(
        ssl: Long,
        into: ByteArray,
        offset: Int,
        capacity: Int,
    ): Int {
        checkRange(into.size, offset, capacity, "tcpRead")
        return tcpCode(ssl, KslNative.tcpRead(ssl, into, offset, capacity))
    }

    public actual fun tcpShutdown(ssl: Long): Int = sslCheck(ssl, KslNative.tcpShutdown(ssl))

    public actual fun tcpAbort(
        ssl: Long,
        alert: Int,
    ): Boolean = KslNative.tcpAbort(ssl, alert) == KslConst.OK

    /** write/read: bytes >= 0, or the negated KslConst code (-WANT_READ, -WANT_WRITE, -EOF) for the caller to act on. */
    private fun tcpCode(
        ssl: Long,
        r: Int,
    ): Int =
        when (r) {
            -1 -> throw sslError(ssl)
            -2 -> -KslConst.WANT_READ
            -3 -> -KslConst.EOF
            -4 -> -KslConst.WANT_WRITE
            else -> r
        }

    public actual fun keyInitial(
        dcid: ByteArray,
        isServer: Boolean,
        direction: Int,
        version: Int,
    ): Long =
        KslNative.keyInitial(dcid, if (isServer) 1 else 0, direction, version).also {
            if (it ==
                0L
            ) {
                unsupported("ksl_key_initial failed (unsupported version?)")
            }
        }

    public actual fun keyNext(key: Long): Long = KslNative.keyNext(key).also { if (it == 0L) internal("ksl_key_next failed") }

    public actual fun keyFree(key: Long): Unit = KslNative.keyFree(key).also { LeakRegistry.nativeFreed() }

    public actual fun keyRandom(kind: Int): Long =
        KslNative.keyRandom(kind).also {
            if (it ==
                0L
            ) {
                throw KslException.Internal(KslConst.E_BAD_ARG, 0, "ksl_key_random failed (kind $kind)")
            }
        }

    public actual fun keyLb(key: ByteArray): Long {
        require(key.size == 16) { "a QUIC-LB key is 16 bytes, not ${key.size}" }
        return KslNative.keyLb(key).also { if (it == 0L) throw KslException.Internal(KslConst.E_BAD_ARG, 0, "ksl_key_lb failed") }
    }

    public actual fun keyLbDup(key: Long): Long =
        KslNative.keyLbDup(key).also { if (it == 0L) throw KslException.Internal(KslConst.E_BAD_ARG, 0, "ksl_key_lb_dup failed") }

    public actual fun keyLbDerive(
        key: Long,
        label: ByteArray,
    ): Long {
        require(label.size == 16) { "a derivation label is 16 bytes, not ${label.size}" }
        return KslNative.keyLbDerive(key, label).also {
            if (it == 0L) throw KslException.Internal(KslConst.E_BAD_ARG, 0, "ksl_key_lb_derive failed: not a QUIC-LB key?")
        }
    }

    public actual fun keyEcb16(
        key: Long,
        decrypt: Boolean,
        input: ByteArray,
        inOffset: Int,
        out: ByteArray,
        outOffset: Int,
    ) {
        checkRange(input.size, inOffset, 16, "ecb16 input")
        checkRange(out.size, outOffset, 16, "ecb16 output")
        if (KslNative.keyEcb16(key, decrypt, input, inOffset, out, outOffset) != KslConst.OK) {
            throw KslException.Internal(KslConst.E_BAD_ARG, 0, "ksl_key_ecb16 failed: not a QUIC-LB key?")
        }
    }

    public actual fun keyMac16(
        key: Long,
        input: PacketBuffer,
        offset: Int,
        length: Int,
        out: ByteArray,
        outOffset: Int,
    ) {
        // checkRange: offset + length could wrap past Int.MAX_VALUE, and the native side adds the offset to the address unchecked
        checkRange(input.capacity, offset, length, "mac16 input")
        checkRange(out.size, outOffset, 16, "mac16 output")
        if (KslNative.keyMac16(key, input.direct(), offset, length, out, outOffset) !=
            KslConst.OK
        ) {
            throw KslException.Internal(KslConst.E_BAD_ARG, 0, "ksl_key_mac16 failed: not a reset key?")
        }
    }

    private fun bounds(
        header: PacketBuffer,
        headerOffset: Int,
        headerLength: Int,
        payload: PacketBuffer,
        payloadOffset: Int,
        payloadLength: Int,
    ) {
        checkRange(header.capacity, headerOffset, headerLength, "header")
        checkRange(payload.capacity, payloadOffset, payloadLength, "payload")
    }

    public actual fun seal(
        key: Long,
        packetNumber: Long,
        header: PacketBuffer,
        headerOffset: Int,
        headerLength: Int,
        payload: PacketBuffer,
        payloadOffset: Int,
        payloadLength: Int,
    ): Int {
        bounds(header, headerOffset, headerLength, payload, payloadOffset, payloadLength)
        return KslNative
            .seal(
                key,
                packetNumber,
                header.direct(),
                headerOffset,
                headerLength,
                payload.direct(),
                payloadOffset,
                payloadLength,
                payload.capacity - payloadOffset,
            ).also { if (it < 0) internal("seal failed: no room for the tag?") }
    }

    public actual fun open(
        key: Long,
        packetNumber: Long,
        header: PacketBuffer,
        headerOffset: Int,
        headerLength: Int,
        payload: PacketBuffer,
        payloadOffset: Int,
        payloadLength: Int,
    ): Int {
        bounds(header, headerOffset, headerLength, payload, payloadOffset, payloadLength)
        return KslNative
            .open(
                key,
                packetNumber,
                header.direct(),
                headerOffset,
                headerLength,
                payload.direct(),
                payloadOffset,
                payloadLength,
            ).also {
                if (it <
                    0
                ) {
                    throw KslException.Internal(KslConst.E_BAD_ARG, 0, "open failed: authentication tag mismatch")
                }
            }
    }

    public actual fun headerMask(
        key: Long,
        sample: PacketBuffer,
        sampleOffset: Int,
        mask: ByteArray,
    ) {
        if (mask.size < 5) throw IndexOutOfBoundsException("mask ${mask.size} < 5")
        checkRange(sample.capacity, sampleOffset, 16, "sample")
        if (KslNative.headerMask(key, sample.direct(), sampleOffset, mask) < 0) internal("header mask failed")
    }

    public actual fun retryTag(
        version: Int,
        odcid: ByteArray,
        pseudoPacket: ByteArray,
    ): ByteArray = KslNative.retryTag(version, odcid, pseudoPacket) ?: internal("retry tag failed")

    public actual fun rand(n: Int): ByteArray = KslNative.rand(n) ?: internal("RAND_bytes failed")

    public actual fun sha2(
        bits: Int,
        data: ByteArray,
    ): ByteArray = KslNative.sha2(bits, data) ?: unsupported("unsupported hash")

    public actual fun hkdfExpandLabel(
        hash: Int,
        secret: ByteArray,
        label: String,
        context: ByteArray,
        length: Int,
    ): ByteArray = KslNative.hkdfExpandLabel(hash, secret, label, context, length) ?: internal("hkdf failed")

    public actual fun sign(
        alg: Int,
        keyDer: ByteArray,
        message: ByteArray,
    ): ByteArray = KslNative.sign(alg, keyDer, message) ?: badArg("sign failed: not exactly one DER key of the algorithm's type")

    public actual fun verify(
        alg: Int,
        publicKeyDer: ByteArray,
        message: ByteArray,
        signature: ByteArray,
    ): Boolean =
        when (val r = KslNative.verify(alg, publicKeyDer, message, signature)) {
            1 -> true
            0 -> false
            else -> badArg("verify failed: not exactly one DER SubjectPublicKeyInfo of the algorithm's type ($r)")
        }

    public actual fun spkiSha256(certDer: ByteArray): ByteArray = KslNative.spkiSha256(certDer) ?: badArg("not exactly one DER certificate")

    private fun udpError(udp: Long): KslException.Internal {
        val b =
            KslNative.udpGet(udp, KslConst.UDP_GET_ERROR) ?: return KslException.Internal(KslConst.E_BAD_ARG, 0, "ksl_udp: bad arguments")
        val errno =
            ((b[0].toInt() and 0xff) shl 24) or ((b[1].toInt() and 0xff) shl 16) or ((b[2].toInt() and 0xff) shl 8) or
                (b[3].toInt() and 0xff)
        return KslException.Internal(KslConst.E_BAD_ARG, errno, if (b.size > 4) b.decodeToString(4) else "ksl_udp: closed or bad arguments")
    }

    private fun udpArgs(
        bufs: Array<PacketBuffer>,
        lens: IntArray,
        addrs: ByteArray,
        ecn: ByteArray,
        n: Int,
        locals: ByteArray?,
    ) {
        if (n < 0 || n > KslConst.UDP_MAX_BATCH || bufs.size < n || lens.size < n || addrs.size < n * KslConst.UDP_ADDR_LEN ||
            ecn.size < n || (locals != null && locals.size < n * KslConst.UDP_ADDR_LEN)
        ) {
            throw IllegalArgumentException(
                "udp batch $n with ${bufs.size} slots, ${lens.size} lens, ${addrs.size} addr bytes, ${ecn.size} marks",
            )
        }
    }

    public actual fun udpOpen(
        addr: ByteArray,
        flags: Int,
    ): Long {
        require(addr.size == KslConst.UDP_ADDR_LEN) { "address is ${KslConst.UDP_ADDR_LEN} bytes" }
        val err = IntArray(1)
        val msg = arrayOfNulls<String>(1)
        val h = KslNative.udpOpen(addr, flags, err, msg)
        if (h == 0L) throw KslException.Internal(if (err[0] == 0) KslConst.E_BAD_ARG else err[0], 0, msg[0] ?: "ksl_udp_open failed")
        return h
    }

    public actual fun udpSend(
        udp: Long,
        bufs: Array<PacketBuffer>,
        lens: IntArray,
        addrs: ByteArray,
        srcs: ByteArray?,
        ecn: ByteArray,
        n: Int,
    ): Int {
        udpArgs(bufs, lens, addrs, ecn, n, srcs)
        if (n == 0) return 0
        val r = KslNative.udpSend(udp, bufs, lens, addrs, srcs, ecn, n)
        if (r < 0) throw udpError(udp)
        return r
    }

    public actual fun udpRecv(
        udp: Long,
        bufs: Array<PacketBuffer>,
        lens: IntArray,
        addrs: ByteArray,
        dsts: ByteArray?,
        ecn: ByteArray,
        n: Int,
        timeoutMs: Int,
    ): Int {
        udpArgs(bufs, lens, addrs, ecn, n, dsts)
        if (n == 0) return 0
        return when (val r = KslNative.udpRecv(udp, bufs, lens, addrs, dsts, ecn, n, timeoutMs)) {
            -2 -> 0
            -1 -> -1
            else -> r
        }
    }

    public actual fun udpGet(
        udp: Long,
        what: Int,
    ): ByteArray = KslNative.udpGet(udp, what) ?: throw KslException.Internal(KslConst.E_BAD_ARG, 0, "ksl_udp_get($what) failed")

    public actual fun udpSender(udp: Long): Long {
        val err = IntArray(1)
        val msg = arrayOfNulls<String>(1)
        val h = KslNative.udpSender(udp, err, msg)
        if (h == 0L) throw KslException.Internal(if (err[0] == 0) KslConst.E_BAD_ARG else err[0], 0, msg[0] ?: "ksl_udp_sender failed")
        return h
    }

    public actual fun udpShutdown(udp: Long): Unit = KslNative.udpShutdown(udp)

    public actual fun udpClose(udp: Long): Unit = KslNative.udpClose(udp).also { LeakRegistry.nativeFreed() }

    public actual fun udpWaiterNew(): Long = KslNative.udpWaiterNew()

    public actual fun udpWait(
        waiter: Long,
        udps: LongArray,
        n: Int,
        ready: ByteArray,
        timeoutMs: Int,
    ): Int {
        require(n in 0..minOf(udps.size, ready.size)) { "udpWait arrays too small" }
        return KslNative.udpWait(waiter, udps, n, ready, timeoutMs)
    }

    public actual fun udpWaiterWake(waiter: Long): Unit = KslNative.udpWaiterWake(waiter)

    public actual fun udpWaiterFree(waiter: Long): Unit = KslNative.udpWaiterFree(waiter).also { LeakRegistry.nativeFreed() }

    public actual fun udpTakeUnreachable(
        udp: Long,
        dst: ByteArray,
        quote: ByteArray,
        info: IntArray,
    ): Boolean {
        require(dst.size >= KslConst.UDP_ADDR_LEN && quote.size >= KslConst.UDP_PTB_QUOTE && info.size >= 2) {
            "udpTakeUnreachable buffer too small"
        }
        return KslNative.udpTakeUnreachable(udp, dst, quote, info)
    }

    public actual fun icmpPtbBuild(
        out: ByteArray,
        target: ByteArray,
        local: ByteArray,
        payload: ByteArray,
        len: Int,
        mtu: Int,
    ): Int = KslNative.icmpPtbBuild(out, target, local, payload, len, mtu)

    public actual fun icmpOpen(
        family: Int,
        err: IntArray,
    ): Int = KslNative.icmpOpen(family, err)

    public actual fun icmpSend(
        fd: Int,
        msg: ByteArray,
        len: Int,
        target: ByteArray,
        local: ByteArray,
    ): Boolean = KslNative.icmpSend(fd, msg, len, target, local)

    public actual fun icmpClose(fd: Int): Unit = KslNative.icmpClose(fd)

    public actual fun udpTakePtb(
        udp: Long,
        quote: ByteArray,
        meta: IntArray,
        dst: ByteArray,
    ): Boolean {
        require(
            quote.size >= KslConst.UDP_PTB_QUOTE && meta.size >= 2 && dst.size >= KslConst.UDP_ADDR_LEN,
        ) { "udpTakePtb buffers too small" }
        return KslNative.udpTakePtb(udp, quote, meta, dst)
    }

    public actual fun udpRefused(
        udp: Long,
        lastErrno: IntArray,
    ): Long = KslNative.udpRefused(udp, lastErrno)

    public actual fun udpEmsgsize(
        udp: Long,
        lastSize: IntArray,
    ): Long = KslNative.udpEmsgsize(udp, lastSize)

    public actual fun liveObjects(): LongArray = LongArray(KslConst.LIVE_COUNT).also { KslNative.liveObjects(it) }

    public actual fun dnsQuery(
        name: String,
        type: Int,
        server: ByteArray?,
        timeoutMs: Int,
    ): ByteArray? = KslNative.dnsQuery(name, type, server, timeoutMs)

    public actual fun resolve(
        name: String,
        family: Int,
    ): ByteArray? = KslNative.resolve(name, family)

    public actual fun addrInfo(
        addr: ByteArray,
        scope: Int,
    ): IntArray? = if (addr.size != 4 && addr.size != 16) null else KslNative.addrInfo(addr, scope)

    public actual fun nat64Synthesize(v4: ByteArray): ByteArray? = if (v4.size != 4) null else KslNative.nat64Synthesize(v4)
}
