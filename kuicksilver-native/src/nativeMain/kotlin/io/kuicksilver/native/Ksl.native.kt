// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalForeignApi::class)

package io.kuicksilver.native

import cnames.structs.ksl_ctx
import cnames.structs.ksl_ech_keys
import cnames.structs.ksl_key
import cnames.structs.ksl_pkey
import cnames.structs.ksl_session
import cnames.structs.ksl_ssl
import cnames.structs.ksl_udp
import cnames.structs.ksl_udp_waiter
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.cinterop.*
import kotlinx.cinterop.*

@InternalKuicksilverApi
public actual object Ksl {
    // opaque (forward-declared) structs cannot be reified: interpret the raw value directly
    private fun ctx(h: Long): CPointer<ksl_ctx>? = if (h == 0L) null else interpretCPointer(nativeNullPtr + h)

    private fun ssl(h: Long): CPointer<ksl_ssl>? = if (h == 0L) null else interpretCPointer(nativeNullPtr + h)

    private fun key(h: Long): CPointer<ksl_key>? = if (h == 0L) null else interpretCPointer(nativeNullPtr + h)

    private fun udp(h: Long): CPointer<ksl_udp>? = if (h == 0L) null else interpretCPointer(nativeNullPtr + h)

    private fun udpWaiter(h: Long): CPointer<ksl_udp_waiter>? = if (h == 0L) null else interpretCPointer(nativeNullPtr + h)

    private fun echKeys(h: Long): CPointer<ksl_ech_keys>? = if (h == 0L) null else interpretCPointer(nativeNullPtr + h)

    private fun CPointer<*>?.h(): Long = this?.rawValue?.toLong() ?: 0L

    private fun ctxError(c: Long): KslException.Internal =
        memScoped {
            val code = alloc<UIntVar>()
            val buf = allocArray<ByteVar>(512)
            ksl_ctx_last_error(ctx(c), code.ptr, buf, 512u)
            KslException.Internal(code.value.toInt(), 0, buf.toKString())
        }

    private fun sslError(s: Long): KslException.Internal =
        memScoped {
            val code = alloc<UIntVar>()
            val alert = alloc<IntVar>()
            val buf = allocArray<ByteVar>(512)
            ksl_ssl_last_error(ssl(s), code.ptr, alert.ptr, buf, 512u)
            KslException.Internal(code.value.toInt(), alert.value, buf.toKString())
        }

    private fun ctxCheck(
        c: Long,
        rc: Int,
    ) {
        if (rc < 0) throw ctxError(c)
    }

    private fun sslCheck(
        s: Long,
        rc: Int,
    ): Int {
        if (rc < 0) throw sslError(s)
        return rc
    }

    // Failures this facade reports itself (ksl answered no error of its own), each under the code that says what it is:
    // callers classify by it (E_NOT_SUPPORTED reads as a call in the wrong state, which only [unsupported] is)
    private fun internal(msg: String): Nothing = throw KslException.Internal(KSL_FACADE_FAILURE, 0, msg)

    private fun noMemory(msg: String): Nothing = throw KslException.Internal(KslConst.E_NO_MEMORY, 0, msg)

    private fun badArg(msg: String): Nothing = throw KslException.Internal(KslConst.E_BAD_ARG, 0, msg)

    private fun unsupported(msg: String): Nothing = throw KslException.Internal(KslConst.E_NOT_SUPPORTED, 0, msg)

    /**
     * C reads a string up to its first NUL. One with a NUL inside is refused here, never read as the part before it: that is
     * another name (or label, or list) than the caller's.
     */
    private fun String?.hasNul(): Boolean = this != null && '\u0000' in this

    /** What an empty array's pointer points at: no byte of it is read or written, its length is 0. */
    private val emptyArray = ByteArray(1)

    /**
     * An empty array gives a pointer too, with length 0, as the JNI side does: to C a null pointer says the argument is absent
     * (no exporter context, no HKDF key), and an empty value is not that. An absent argument is a Kotlin null at the call.
     */
    private inline fun <R> ByteArray.pin(block: (CPointer<UByteVar>, ULong) -> R): R =
        (if (isEmpty()) emptyArray else this).usePinned { block(it.addressOf(0).reinterpret(), size.toULong()) }

    public actual fun abiVersion(): Int = ksl_abi_version().toInt()

    public actual fun version(): String = ksl_version()?.toKString() ?: ""

    public actual fun ctxNew(role: Int): Long = ksl_ctx_new(role).h().also { if (it == 0L) noMemory("ksl_ctx_new failed") }

    public actual fun ctxFree(ctx: Long): Unit = ksl_ctx_free(ctx(ctx))

    public actual fun ctxSetAlpn(
        ctx: Long,
        wire: ByteArray,
    ): Unit = wire.pin { p, n -> ctxCheck(ctx, ksl_ctx_set_alpn(ctx(ctx), p, n)) }

    public actual fun ctxSetIdentity(
        ctx: Long,
        chainDer: List<ByteArray>,
        keyDer: ByteArray,
    ): Unit = frameDerList(chainDer).pin { c, cn -> keyDer.pin { k, kn -> ctxCheck(ctx, ksl_ctx_set_identity(ctx(ctx), c, cn, k, kn)) } }

    private fun pkey(h: Long): CPointer<ksl_pkey>? = if (h == 0L) null else interpretCPointer(nativeNullPtr + h)

    public actual fun ctxSetIdentityKey(
        ctx: Long,
        chainDer: List<ByteArray>,
        pkey: Long,
    ): Unit = frameDerList(chainDer).pin { c, cn -> ctxCheck(ctx, ksl_ctx_set_identity_pkey(ctx(ctx), c, cn, pkey(pkey))) }

    // pinned, not copied: the only key bytes are the caller's array, which the caller wipes
    public actual fun pkeyNew(der: ByteArray): Long =
        der.pin { p, n -> ksl_pkey_new(p, n) }.h().also {
            if (it ==
                0L
            ) {
                badArg("not a private key")
            }
        }

    public actual fun pkeyFree(pkey: Long): Unit = ksl_pkey_free(pkey(pkey))

    public actual fun ctxSetRoots(
        ctx: Long,
        rootsDer: List<ByteArray>,
    ): Unit = frameDerList(rootsDer).pin { p, n -> ctxCheck(ctx, ksl_ctx_set_roots(ctx(ctx), p, n)) }

    public actual fun ctxSetCiphers(
        ctx: Long,
        tls13: String?,
        tls12: String?,
    ) {
        if (tls13.hasNul() || tls12.hasNul()) badArg("a cipher list has a NUL")
        ctxCheck(ctx, ksl_ctx_set_ciphers(ctx(ctx), tls13, tls12))
    }

    public actual fun ctxSetGroups(
        ctx: Long,
        groups: String,
    ) {
        if (groups.hasNul()) badArg("a group list has a NUL")
        ctxCheck(ctx, ksl_ctx_set_groups(ctx(ctx), groups))
    }

    public actual fun ctxUseDefaultTicketKeys(
        ctx: Long,
        rotateSeconds: Int,
    ): Unit = ctxCheck(ctx, ksl_ctx_use_default_ticket_keys(ctx(ctx), rotateSeconds.toUInt()))

    public actual fun ticketKeysRegister(keys: List<ByteArray>): Int =
        withTicketKeys(keys) { flat -> flat.pin { p, n -> ksl_ticket_keys_register(p, n / 80u) } }
            .also { if (it <= 0) badArg("ticket keys refused") }

    public actual fun ctxUseTicketKeys(
        ctx: Long,
        id: Int,
    ): Unit = ctxCheck(ctx, ksl_ctx_use_ticket_keys(ctx(ctx), id))

    public actual fun ctxSetSessionContext(
        ctx: Long,
        sidCtx: ByteArray,
    ): Unit = sidCtx.pin { p, n -> ctxCheck(ctx, ksl_ctx_set_session_context(ctx(ctx), p, n)) }

    public actual fun ctxSetOption(
        ctx: Long,
        option: Int,
        value: Int,
    ): Unit = ctxCheck(ctx, ksl_ctx_set_option(ctx(ctx), option, value))

    public actual fun ctxFreeze(ctx: Long): Unit = ctxCheck(ctx, ksl_ctx_freeze(ctx(ctx)))

    public actual fun ctxVerifyChain(
        ctx: Long,
        chainDer: List<ByteArray>,
        name: String?,
        atEpochSeconds: Long,
    ): Int {
        if (name.hasNul()) return -1
        return memScoped {
            val err = alloc<IntVar>()
            err.value = 0
            val rc = frameDerList(chainDer).pin { p, n -> ksl_ctx_verify_chain(ctx(ctx), p, n, name, atEpochSeconds, err.ptr) }
            when {
                rc == KSL_OK -> 0
                err.value != 0 -> err.value
                else -> -1
            }
        }
    }

    public actual fun ctxVerifyChainPath(
        ctx: Long,
        chainDer: List<ByteArray>,
        name: String?,
        atEpochSeconds: Long,
        path: MutableList<ByteArray>,
    ): Int {
        if (name.hasNul()) return -1
        return memScoped {
            val err = alloc<IntVar>()
            val len = alloc<ULongVar>()
            val framed = frameDerList(chainDer)

            fun attempt(cap: Int): Pair<Int, ByteArray?> {
                err.value = 0
                val buf = allocArray<UByteVar>(cap)
                val rc =
                    framed.pin { p, n ->
                        ksl_ctx_verify_chain_path(ctx(ctx), p, n, name, atEpochSeconds, err.ptr, buf, cap.toULong(), len.ptr)
                    }
                if (rc != KSL_OK) return (if (err.value != 0) err.value else -1) to null
                val need = len.value.toInt()
                return 0 to (if (need <= cap) buf.readBytes(need) else null)
            }
            // the path is the presented certificates plus an anchor: this room is enough unless the anchor is huge
            var (rc, bytes) = attempt(framed.size + 65_536)
            if (rc == 0 && bytes == null) {
                val second = attempt(len.value.toInt())
                rc = second.first
                bytes = second.second
            }
            if (rc == 0) path += unframeDerList(bytes ?: return@memScoped -1)
            rc
        }
    }

    public actual fun echConfigListCheck(list: ByteArray): ByteArray? =
        memScoped {
            val len = alloc<ULongVar>()
            val out = allocArray<UByteVar>(list.size.coerceAtLeast(2))
            val r = list.pin { p, n -> ksl_ech_config_list_check(p, n, out, list.size.coerceAtLeast(2).toULong(), len.ptr) }
            if (r != KSL_OK) null else out.readBytes(len.value.toInt())
        }

    public actual fun echKeysNew(framed: ByteArray): Long =
        memScoped {
            val msg = allocArray<ByteVar>(256)
            msg[0] = 0
            val h = framed.pin { p, n -> ksl_ech_keys_new(p, n, msg, 256u) }.h()
            if (h == 0L) throw KslException.Internal(KslConst.E_BAD_ARG, 0, msg.toKString().ifEmpty { "ksl: ECH keys refused" })
            h
        }

    public actual fun echKeysFree(keys: Long): Unit = ksl_ech_keys_free(echKeys(keys))

    public actual fun ctxSetEchKeys(
        ctx: Long,
        keys: Long,
    ): Unit = ctxCheck(ctx, ksl_ctx_set_ech_keys(ctx(ctx), echKeys(keys)))

    public actual fun ctxSetCrls(
        ctx: Long,
        crlsDer: List<ByteArray>,
    ): Unit = frameDerList(crlsDer).pin { p, n -> ctxCheck(ctx, ksl_ctx_set_crls(ctx(ctx), p, n)) }

    public actual fun ctxSetPins(
        ctx: Long,
        pins: ByteArray,
        scope: Int,
    ): Unit = pins.pin { p, n -> ctxCheck(ctx, ksl_ctx_set_pins(ctx(ctx), p, n, scope)) }

    public actual fun ocspCheck(
        response: ByteArray,
        chainDer: List<ByteArray>,
        atEpochSeconds: Long,
    ): KslOcspVerdict =
        memScoped {
            val until = alloc<LongVar>()
            until.value = 0
            val r =
                response.pin { rp, rn -> frameDerList(chainDer).pin { p, n -> ksl_ocsp_check(rp, rn, p, n, atEpochSeconds, until.ptr) } }
            KslOcspVerdict(if (r < 0) -1 else r, until.value)
        }

    public actual fun chainLevel(
        chainDer: List<ByteArray>,
        builtPath: Boolean,
    ): Int = frameDerList(chainDer).pin { p, n -> ksl_chain_level(p, n, if (builtPath) 1 else 0) }

    public actual fun ctxLastError(ctx: Long): KslError = ctxError(ctx).let { KslError(it.packed, it.alert, it.message ?: "") }

    public actual fun sslNew(
        ctx: Long,
        mode: Int,
    ): Long =
        ksl_ssl_new(ctx(ctx), mode).h().also {
            if (it ==
                0L
            ) {
                noMemory("ksl_ssl_new failed")
            }
        }

    public actual fun sslFree(ssl: Long): Unit = ksl_ssl_free(ssl(ssl)).also { LeakRegistry.nativeFreed() }

    public actual fun sslSet(
        ssl: Long,
        what: Int,
        data: ByteArray,
    ) {
        data.pin { p, n -> sslCheck(ssl, ksl_ssl_set(ssl(ssl), what, p, n)) }
    }

    /** Zeroes native scratch that held secrets (keylog, exporter output) before the scope frees it. */
    private fun CPointer<UByteVar>.wipe(n: Int) {
        for (i in 0 until n) this[i] = 0u
    }

    public actual fun sslGet(
        ssl: Long,
        what: Int,
    ): ByteArray =
        memScoped {
            val len = alloc<ULongVar>()
            val small = allocArray<UByteVar>(512)
            try {
                if (ksl_ssl_get(ssl(ssl), what, small, 512u, len.ptr) ==
                    KSL_OK
                ) {
                    return small.readBytes(len.value.toInt())
                }
            } finally {
                small.wipe(512)
            }
            val need = len.value.toInt()
            if (need <= 512) throw sslError(ssl)
            val big = allocArray<UByteVar>(need)
            try {
                if (ksl_ssl_get(ssl(ssl), what, big, need.toULong(), len.ptr) !=
                    KSL_OK
                ) {
                    throw sslError(ssl)
                }
                big.readBytes(len.value.toInt())
            } finally {
                big.wipe(need)
            }
        }

    public actual fun sslPeerChain(
        ssl: Long,
        which: Int,
    ): List<ByteArray> =
        memScoped {
            val count = sslCheck(ssl, ksl_ssl_get_peer_chain(ssl(ssl), which, -1, null, 0u, null))
            List(count) { i ->
                val len = alloc<ULongVar>()
                ksl_ssl_get_peer_chain(ssl(ssl), which, i, null, 0u, len.ptr)
                val buf = allocArray<UByteVar>(len.value.toInt().coerceAtLeast(1))
                if (ksl_ssl_get_peer_chain(ssl(ssl), which, i, buf, len.value, len.ptr) !=
                    KSL_OK
                ) {
                    throw sslError(ssl)
                }
                buf.readBytes(len.value.toInt())
            }
        }

    public actual fun sslVerifyResume(
        ssl: Long,
        accept: Boolean,
        alert: Int,
    ) {
        sslCheck(ssl, ksl_ssl_verify_resume(ssl(ssl), if (accept) 1 else 0, alert))
    }

    public actual fun sslClientHello(ssl: Long): KslClientHello =
        memScoped {
            val ch = alloc<ksl_client_hello>()
            sslCheck(ssl, ksl_ssl_client_hello(ssl(ssl), ch.ptr))
            KslClientHello(
                ch.sni?.readBytes(ch.sni_len.toInt())?.decodeToString(),
                ch.alpn?.readBytes(ch.alpn_len.toInt()) ?: ByteArray(0),
                ch.sig_algs?.readBytes(ch.sig_algs_len.toInt()) ?: ByteArray(0),
            )
        }

    public actual fun sslSniResume(
        ssl: Long,
        overrideCtx: Long,
        alert: Int,
    ) {
        sslCheck(ssl, ksl_ssl_sni_resume(ssl(ssl), ctx(overrideCtx), alert))
    }

    public actual fun sslSetClientCa(
        ssl: Long,
        now: Long,
    ) {
        sslCheck(ssl, ksl_ssl_set_client_ca(ssl(ssl), ctx(now)))
    }

    public actual fun sslExportKeyingMaterial(
        ssl: Long,
        label: String,
        context: ByteArray?,
        length: Int,
    ): ByteArray =
        memScoped {
            val out = allocArray<UByteVar>(length)
            val lbl = label.encodeToByteArray()
            val rc =
                lbl.pin { lp, ln ->
                    if (context ==
                        null
                    ) {
                        ksl_ssl_export_keying_material(ssl(ssl), out, length.toULong(), lp.reinterpret(), ln, null, 0u)
                    } else {
                        context.pin {
                            cp,
                            cn,
                            ->
                            ksl_ssl_export_keying_material(ssl(ssl), out, length.toULong(), lp.reinterpret(), ln, cp, cn)
                        }
                    }
                }
            try {
                sslCheck(ssl, rc)
                out.readBytes(length)
            } finally {
                out.wipe(length)
            }
        }

    private fun session(h: Long): CPointer<ksl_session>? = if (h == 0L) null else interpretCPointer(nativeNullPtr + h)

    public actual fun sslGet1Session(ssl: Long): Long = ksl_ssl_get1_session(ssl(ssl)).h()

    public actual fun sslSetSession(
        ssl: Long,
        session: Long,
    ) {
        sslCheck(ssl, ksl_ssl_set_session(ssl(ssl), session(session)))
    }

    public actual fun sessionFree(session: Long): Unit = ksl_session_free(session(session)).also { LeakRegistry.nativeFreed() }

    public actual fun sslNewSessionTicket(ssl: Long) {
        sslCheck(ssl, ksl_ssl_new_session_ticket(ssl(ssl)))
    }

    public actual fun sslKeyUpdate(
        ssl: Long,
        requestPeer: Boolean,
    ) {
        sslCheck(ssl, ksl_ssl_key_update(ssl(ssl), if (requestPeer) 1 else 0))
    }

    public actual fun sslLastError(ssl: Long): KslError = sslError(ssl).let { KslError(it.packed, it.alert, it.message ?: "") }

    public actual fun drive(ssl: Long): Int = sslCheck(ssl, ksl_drive(ssl(ssl)))

    public actual fun quicSetTransportParams(
        ssl: Long,
        tp: ByteArray,
    ) {
        tp.pin { p, n -> sslCheck(ssl, ksl_quic_set_transport_params(ssl(ssl), p, n)) }
    }

    public actual fun quicProvide(
        ssl: Long,
        level: Int,
        data: ByteArray,
        offset: Int,
        length: Int,
    ) {
        checkRange(data.size, offset, length, "quicProvide")
        if (length == 0) {
            sslCheck(ssl, ksl_quic_provide(ssl(ssl), level, null, 0u))
            return
        }
        data.usePinned { sslCheck(ssl, ksl_quic_provide(ssl(ssl), level, it.addressOf(offset).reinterpret(), length.toULong())) }
    }

    public actual fun quicNextEvent(
        ssl: Long,
        out: KslEvent,
    ): Boolean =
        memScoped {
            val ev = alloc<ksl_event>()
            if (ksl_quic_next_event(ssl(ssl), ev.ptr) == 0) return false
            out.type = ev.type
            out.level = ev.level
            out.direction = ev.direction
            out.aead = ev.aead
            out.key = ev.key.h()
            out.payload = ev.buf?.readBytes(ev.len.toInt()) ?: ByteArray(0)
            true
        }

    private fun rw(
        ssl: Long,
        rc: Int,
        n: ULong,
    ): Int =
        when (rc) {
            KSL_OK -> n.toInt()
            KSL_WANT_READ -> -KslConst.WANT_READ
            KSL_WANT_WRITE -> -KslConst.WANT_WRITE
            KSL_EOF -> -KslConst.EOF
            else -> throw sslError(ssl)
        }

    public actual fun tcpFeed(
        ssl: Long,
        data: ByteArray,
        offset: Int,
        length: Int,
    ): Int =
        memScoped {
            checkRange(data.size, offset, length, "tcpFeed")
            val used = alloc<ULongVar>()
            if (length == 0) return 0
            data.usePinned { sslCheck(ssl, ksl_tcp_feed(ssl(ssl), it.addressOf(offset).reinterpret(), length.toULong(), used.ptr)) }
            used.value.toInt()
        }

    public actual fun tcpDrain(
        ssl: Long,
        into: ByteArray,
        offset: Int,
        capacity: Int,
    ): Int =
        memScoped {
            checkRange(into.size, offset, capacity, "tcpDrain")
            val n = alloc<ULongVar>()
            if (capacity == 0) return 0
            into.usePinned { sslCheck(ssl, ksl_tcp_drain(ssl(ssl), it.addressOf(offset).reinterpret(), capacity.toULong(), n.ptr)) }
            n.value.toInt()
        }

    public actual fun tcpWrite(
        ssl: Long,
        data: ByteArray,
        offset: Int,
        length: Int,
    ): Int =
        memScoped {
            checkRange(data.size, offset, length, "tcpWrite")
            val n = alloc<ULongVar>()
            if (length == 0) return 0
            val rc = data.usePinned { ksl_tcp_write(ssl(ssl), it.addressOf(offset).reinterpret(), length.toULong(), n.ptr) }
            rw(ssl, rc, n.value)
        }

    public actual fun tcpRead(
        ssl: Long,
        into: ByteArray,
        offset: Int,
        capacity: Int,
    ): Int =
        memScoped {
            checkRange(into.size, offset, capacity, "tcpRead")
            val n = alloc<ULongVar>()
            if (capacity == 0) return 0
            val rc = into.usePinned { ksl_tcp_read(ssl(ssl), it.addressOf(offset).reinterpret(), capacity.toULong(), n.ptr) }
            rw(ssl, rc, n.value)
        }

    public actual fun tcpShutdown(ssl: Long): Int = sslCheck(ssl, ksl_tcp_shutdown(ssl(ssl)))

    public actual fun tcpAbort(
        ssl: Long,
        alert: Int,
    ): Boolean = ksl_tcp_abort_with(ssl(ssl), alert) == KSL_OK

    public actual fun keyInitial(
        dcid: ByteArray,
        isServer: Boolean,
        direction: Int,
        version: Int,
    ): Long =
        dcid.pin { p, n -> ksl_key_initial(p, n, if (isServer) 1 else 0, direction, version.toUInt()).h() }.also {
            if (it ==
                0L
            ) {
                unsupported("ksl_key_initial failed (unsupported version?)")
            }
        }

    public actual fun keyNext(key: Long): Long = ksl_key_next(key(key)).h().also { if (it == 0L) internal("ksl_key_next failed") }

    public actual fun keyFree(key: Long): Unit = ksl_key_free(key(key)).also { LeakRegistry.nativeFreed() }

    public actual fun keyRandom(kind: Int): Long =
        ksl_key_random(kind).h().also {
            if (it ==
                0L
            ) {
                throw KslException.Internal(KslConst.E_BAD_ARG, 0, "ksl_key_random failed (kind $kind)")
            }
        }

    public actual fun keyLb(key: ByteArray): Long {
        require(key.size == 16) { "a QUIC-LB key is 16 bytes, not ${key.size}" }
        return key.pin { p, _ -> ksl_key_lb(p) }.h().also {
            if (it == 0L) throw KslException.Internal(KslConst.E_BAD_ARG, 0, "ksl_key_lb failed")
        }
    }

    public actual fun keyLbDup(key: Long): Long =
        ksl_key_lb_dup(key(key)).h().also { if (it == 0L) throw KslException.Internal(KslConst.E_BAD_ARG, 0, "ksl_key_lb_dup failed") }

    public actual fun keyLbDerive(
        key: Long,
        label: ByteArray,
    ): Long {
        require(label.size == 16) { "a derivation label is 16 bytes, not ${label.size}" }
        return label.pin { p, _ -> ksl_key_lb_derive(key(key), p) }.h().also {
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
        val rc =
            input.usePinned { i ->
                out.usePinned { o ->
                    ksl_key_ecb16(
                        key(key),
                        if (decrypt) 1 else 0,
                        i.addressOf(inOffset).reinterpret(),
                        o.addressOf(outOffset).reinterpret(),
                    )
                }
            }
        if (rc != KSL_OK) throw KslException.Internal(KslConst.E_BAD_ARG, 0, "ksl_key_ecb16 failed: not a QUIC-LB key?")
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
        val rc =
            out.usePinned {
                ksl_key_mac16(
                    key(key),
                    input.address() + offset,
                    length.toULong(),
                    it.addressOf(outOffset).reinterpret(),
                )
            }
        if (rc != KSL_OK) throw KslException.Internal(KslConst.E_BAD_ARG, 0, "ksl_key_mac16 failed: not a reset key?")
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
        return ksl_seal(
            key(key),
            packetNumber.toULong(),
            header.address() + headerOffset,
            headerLength.toULong(),
            payload.address() + payloadOffset,
            payloadLength.toULong(),
            (payload.capacity - payloadOffset).toULong(),
        ).also {
            if (it <
                0
            ) {
                internal("seal failed: no room for the tag?")
            }
        }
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
        return ksl_open(
            key(key),
            packetNumber.toULong(),
            header.address() + headerOffset,
            headerLength.toULong(),
            payload.address() + payloadOffset,
            payloadLength.toULong(),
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
        mask.usePinned {
            if (ksl_header_mask(key(key), sample.address() + sampleOffset, it.addressOf(0).reinterpret()) !=
                KSL_OK
            ) {
                internal("header mask failed")
            }
        }
    }

    public actual fun retryTag(
        version: Int,
        odcid: ByteArray,
        pseudoPacket: ByteArray,
    ): ByteArray =
        memScoped {
            val tag = allocArray<UByteVar>(16)
            val rc = odcid.pin { op, on -> pseudoPacket.pin { pp, pn -> ksl_retry_tag(version.toUInt(), op, on, pp, pn, tag) } }
            if (rc != KSL_OK) internal("retry tag failed")
            tag.readBytes(16)
        }

    public actual fun rand(n: Int): ByteArray =
        ByteArray(n).also { b ->
            b.pin { p, l ->
                if (ksl_rand(p, l) !=
                    KSL_OK
                ) {
                    internal("RAND_bytes failed")
                }
            }
        }

    public actual fun sha2(
        bits: Int,
        data: ByteArray,
    ): ByteArray =
        memScoped {
            if (bits != 256 && bits != 384) unsupported("unsupported hash")
            val out = allocArray<UByteVar>(48)
            data.pin { p, n -> if (ksl_sha2(bits, p, n, out) != KSL_OK) internal("hash failed") }
            out.readBytes(bits / 8)
        }

    public actual fun hkdfExpandLabel(
        hash: Int,
        secret: ByteArray,
        label: String,
        context: ByteArray,
        length: Int,
    ): ByteArray =
        memScoped {
            if (label.hasNul()) badArg("an HKDF label has a NUL")
            val out = allocArray<UByteVar>(length)
            val rc =
                secret.pin {
                    sp,
                    sn,
                    ->
                    context.pin { cp, cn -> ksl_hkdf_expand_label(hash, sp, sn, label, cp, cn, out, length.toULong()) }
                }
            try {
                if (rc != KSL_OK) internal("hkdf failed")
                out.readBytes(length)
            } finally {
                out.wipe(length)
            }
        }

    public actual fun sign(
        alg: Int,
        keyDer: ByteArray,
        message: ByteArray,
    ): ByteArray =
        memScoped {
            val sig = allocArray<UByteVar>(512)
            val sl = alloc<ULongVar>()
            sl.value = 512u
            val rc = keyDer.pin { kp, kn -> message.pin { mp, mn -> ksl_sign(alg, kp, kn, mp, mn, sig, sl.ptr) } }
            if (rc != KSL_OK) badArg("sign failed: not exactly one DER key of the algorithm's type")
            sig.readBytes(sl.value.toInt())
        }

    public actual fun verify(
        alg: Int,
        publicKeyDer: ByteArray,
        message: ByteArray,
        signature: ByteArray,
    ): Boolean {
        val r = publicKeyDer.pin { pp, pn -> message.pin { mp, mn -> signature.pin { sp, sn -> ksl_verify(alg, pp, pn, mp, mn, sp, sn) } } }
        return when (r) {
            1 -> true
            0 -> false
            else -> badArg("verify failed: not exactly one DER SubjectPublicKeyInfo of the algorithm's type")
        }
    }

    public actual fun spkiSha256(certDer: ByteArray): ByteArray =
        memScoped {
            val out = allocArray<UByteVar>(32)
            certDer.pin { p, n ->
                if (ksl_spki_sha256(p, n, out) !=
                    KSL_OK
                ) {
                    badArg("not exactly one DER certificate")
                }
            }
            out.readBytes(32)
        }

    private fun udpError(udp: Long): KslException.Internal {
        val b =
            runCatching { udpGet(udp, KslConst.UDP_GET_ERROR) }.getOrNull()
                ?: return KslException.Internal(KslConst.E_BAD_ARG, 0, "ksl_udp: bad arguments")
        val errno =
            ((b[0].toInt() and 0xff) shl 24) or ((b[1].toInt() and 0xff) shl 16) or ((b[2].toInt() and 0xff) shl 8) or
                (b[3].toInt() and 0xff)
        return KslException.Internal(KslConst.E_BAD_ARG, errno, if (b.size > 4) b.decodeToString(4) else "ksl_udp: closed or bad arguments")
    }

    /** Pinned in place of a null source or destination array (addressOf(0) needs an element); never passed to C. */
    private val noAddrs = ByteArray(1)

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
        return memScoped {
            val err = alloc<UIntVar>()
            val buf = allocArray<ByteVar>(512)
            val h = addr.usePinned { ksl_udp_open(it.addressOf(0).reinterpret(), flags, err.ptr, buf, 512u) }.h()
            if (h == 0L) throw KslException.Internal(if (err.value == 0u) KslConst.E_BAD_ARG else err.value.toInt(), 0, buf.toKString())
            h
        }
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
        return memScoped {
            val ptrs = allocArray<CPointerVar<UByteVar>>(n)
            val ul = allocArray<UIntVar>(n)
            val sent = alloc<UIntVar>()
            for (i in 0 until n) {
                if (lens[i] < 0 ||
                    lens[i] > bufs[i].capacity
                ) {
                    throw IndexOutOfBoundsException("slot $i: ${lens[i]} > ${bufs[i].capacity}")
                }
                ptrs[i] =
                    bufs[i].address()
                ul[i] = lens[i].toUInt()
            }
            val rc =
                addrs.usePinned { a ->
                    ecn.usePinned { e ->
                        (srcs ?: noAddrs).usePinned { s ->
                            ksl_udp_send_src(
                                udp(udp),
                                ptrs,
                                ul,
                                a.addressOf(0).reinterpret(),
                                if (srcs == null) null else s.addressOf(0).reinterpret(),
                                e.addressOf(0).reinterpret(),
                                n.toUInt(),
                                sent.ptr,
                            )
                        }
                    }
                }
            if (rc != KSL_OK) throw udpError(udp)
            sent.value.toInt()
        }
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
        return memScoped {
            val ptrs = allocArray<CPointerVar<UByteVar>>(n)
            val caps = allocArray<UIntVar>(n)
            val ul = allocArray<UIntVar>(n)
            val got = alloc<UIntVar>()
            for (i in 0 until n) {
                ptrs[i] = bufs[i].address()
                caps[i] = bufs[i].capacity.toUInt()
            }
            val rc =
                addrs.usePinned { a ->
                    ecn.usePinned { e ->
                        (dsts ?: noAddrs).usePinned { d ->
                            ksl_udp_recv_dst(
                                udp(udp),
                                ptrs,
                                caps,
                                ul,
                                a.addressOf(0).reinterpret(),
                                if (dsts == null) null else d.addressOf(0).reinterpret(),
                                e.addressOf(0).reinterpret(),
                                n.toUInt(),
                                got.ptr,
                                timeoutMs,
                            )
                        }
                    }
                }
            when (rc) {
                KSL_WANT_READ -> {
                    0
                }

                KSL_OK -> {
                    for (i in 0 until got.value.toInt()) lens[i] = ul[i].toInt()
                    got.value.toInt()
                }

                else -> {
                    -1
                }
            }
        }
    }

    public actual fun udpGet(
        udp: Long,
        what: Int,
    ): ByteArray =
        memScoped {
            val out = allocArray<UByteVar>(300)
            val n = alloc<ULongVar>()
            if (ksl_udp_get(udp(udp), what, out, 300u, n.ptr) !=
                KSL_OK
            ) {
                throw KslException.Internal(KslConst.E_BAD_ARG, 0, "ksl_udp_get($what) failed")
            }
            ByteArray(n.value.toInt()) { out[it].toByte() }
        }

    public actual fun udpSender(udp: Long): Long =
        memScoped {
            val err = alloc<UIntVar>()
            val buf = allocArray<ByteVar>(512)
            val h = ksl_udp_sender(udp(udp), err.ptr, buf, 512u).h()
            if (h == 0L) throw KslException.Internal(if (err.value == 0u) KslConst.E_BAD_ARG else err.value.toInt(), 0, buf.toKString())
            h
        }

    public actual fun udpShutdown(udp: Long): Unit = ksl_udp_shutdown(udp(udp))

    public actual fun udpClose(udp: Long): Unit = ksl_udp_close(udp(udp)).also { LeakRegistry.nativeFreed() }

    public actual fun udpWaiterNew(): Long = ksl_udp_waiter_new().h()

    public actual fun udpWait(
        waiter: Long,
        udps: LongArray,
        n: Int,
        ready: ByteArray,
        timeoutMs: Int,
    ): Int {
        require(n in 0..minOf(udps.size, ready.size)) { "udpWait arrays too small" }
        return memScoped {
            val us = allocArray<CPointerVar<ksl_udp>>(n + 1)
            for (i in 0 until n) us[i] = udp(udps[i])
            val r = allocArray<UByteVar>(n + 1)
            val k = ksl_udp_wait(udpWaiter(waiter), us, n.toUInt(), r, timeoutMs)
            if (k >= 0) for (i in 0 until n) ready[i] = r[i].toByte()
            k
        }
    }

    public actual fun udpWaiterWake(waiter: Long): Unit = ksl_udp_waiter_wake(udpWaiter(waiter))

    public actual fun udpWaiterFree(waiter: Long): Unit = ksl_udp_waiter_free(udpWaiter(waiter)).also { LeakRegistry.nativeFreed() }

    public actual fun udpTakeUnreachable(
        udp: Long,
        dst: ByteArray,
        quote: ByteArray,
        info: IntArray,
    ): Boolean {
        require(dst.size >= KslConst.UDP_ADDR_LEN && quote.size >= KslConst.UDP_PTB_QUOTE && info.size >= 2) {
            "udpTakeUnreachable buffer too small"
        }
        return memScoped {
            val ql = alloc<UIntVar>()
            val kind = alloc<UIntVar>()
            val taken =
                dst.usePinned { d ->
                    quote.usePinned { q ->
                        ksl_udp_take_unreachable(
                            udp(udp),
                            d.addressOf(0).reinterpret(),
                            q.addressOf(0).reinterpret(),
                            KslConst.UDP_PTB_QUOTE.toUInt(),
                            ql.ptr,
                            kind.ptr,
                        ) == 1
                    }
                }
            if (taken) {
                info[0] = ql.value.toInt()
                info[1] = kind.value.toInt()
            }
            taken
        }
    }

    public actual fun icmpPtbBuild(
        out: ByteArray,
        target: ByteArray,
        local: ByteArray,
        payload: ByteArray,
        len: Int,
        mtu: Int,
    ): Int {
        if (out.size < KslConst.ICMP_PTB_MAX || target.size < KslConst.UDP_ADDR_LEN || local.size < KslConst.UDP_ADDR_LEN) return 0
        if (len < 0 || len > payload.size || mtu < 0) return 0
        // an empty payload still needs an address to pin: one byte of room, none of it read
        val p = if (payload.isEmpty()) ByteArray(1) else payload
        return out.usePinned { o ->
            target.usePinned { t ->
                local.usePinned { l ->
                    p.usePinned { pl ->
                        ksl_icmp_ptb_build(
                            o.addressOf(0).reinterpret(),
                            KslConst.ICMP_PTB_MAX.toUInt(),
                            t.addressOf(0).reinterpret(),
                            l.addressOf(0).reinterpret(),
                            pl.addressOf(0).reinterpret(),
                            len.toUInt(),
                            mtu.toUInt(),
                        ).toInt()
                    }
                }
            }
        }
    }

    public actual fun icmpOpen(
        family: Int,
        err: IntArray,
    ): Int =
        memScoped {
            val e = alloc<IntVar>()
            val fd = ksl_icmp_open(family, e.ptr)
            if (err.isNotEmpty()) err[0] = e.value
            fd
        }

    public actual fun icmpSend(
        fd: Int,
        msg: ByteArray,
        len: Int,
        target: ByteArray,
        local: ByteArray,
    ): Boolean {
        if (len <= 0 || len > msg.size || len > KslConst.ICMP_PTB_MAX) return false
        if (target.size < KslConst.UDP_ADDR_LEN || local.size < KslConst.UDP_ADDR_LEN) return false
        return msg.usePinned { m ->
            target.usePinned { t ->
                local.usePinned { l ->
                    ksl_icmp_send(
                        fd,
                        m.addressOf(0).reinterpret(),
                        len.toUInt(),
                        t.addressOf(0).reinterpret(),
                        l.addressOf(0).reinterpret(),
                    ) ==
                        1
                }
            }
        }
    }

    public actual fun icmpClose(fd: Int): Unit = ksl_icmp_close(fd)

    public actual fun udpTakePtb(
        udp: Long,
        quote: ByteArray,
        meta: IntArray,
        dst: ByteArray,
    ): Boolean {
        require(
            quote.size >= KslConst.UDP_PTB_QUOTE && meta.size >= 2 && dst.size >= KslConst.UDP_ADDR_LEN,
        ) { "udpTakePtb buffers too small" }
        return memScoped {
            val q = allocArray<UByteVar>(KslConst.UDP_PTB_QUOTE)
            val d = allocArray<UByteVar>(KslConst.UDP_ADDR_LEN)
            val ql = alloc<UIntVar>()
            val mtu = alloc<UIntVar>()
            if (ksl_udp_take_ptb(udp(udp), q, KslConst.UDP_PTB_QUOTE.toUInt(), ql.ptr, d, mtu.ptr) != 1) return@memScoped false
            val n = ql.value.toInt()
            for (i in 0 until n) quote[i] = q[i].toByte()
            for (i in 0 until KslConst.UDP_ADDR_LEN) dst[i] = d[i].toByte()
            meta[0] = n
            meta[1] = mtu.value.toInt()
            true
        }
    }

    public actual fun udpRefused(
        udp: Long,
        lastErrno: IntArray,
    ): Long =
        memScoped {
            val last = alloc<UIntVar>()
            val n = ksl_udp_refused(udp(udp), last.ptr)
            if (lastErrno.isNotEmpty()) lastErrno[0] = last.value.toInt()
            n.toLong()
        }

    public actual fun udpEmsgsize(
        udp: Long,
        lastSize: IntArray,
    ): Long =
        memScoped {
            val last = alloc<UIntVar>()
            val n = ksl_udp_emsgsize(udp(udp), last.ptr)
            if (lastSize.isNotEmpty()) lastSize[0] = last.value.toInt()
            n.toLong()
        }

    public actual fun liveObjects(): LongArray =
        memScoped {
            val out = allocArray<LongVar>(KslConst.LIVE_COUNT)
            ksl_live_objects(out, KslConst.LIVE_COUNT.toULong())
            LongArray(KslConst.LIVE_COUNT) { out[it] }
        }

    public actual fun dnsQuery(
        name: String,
        type: Int,
        server: ByteArray?,
        timeoutMs: Int,
    ): ByteArray? {
        if (name.hasNul() || type !in 0..0xffff || (server != null && server.size != KslConst.UDP_ADDR_LEN)) return null
        val out = ByteArray(DNS_ANSWER_CAP)
        return memScoped {
            val len = alloc<ULongVar>()
            val r =
                out.pin { o, cap ->
                    if (server == null) {
                        ksl_dns_query(name, type.toUShort(), null, timeoutMs, o, cap, len.ptr)
                    } else {
                        server.pin { s, _ -> ksl_dns_query(name, type.toUShort(), s, timeoutMs, o, cap, len.ptr) }
                    }
                }
            when (r) {
                KSL_OK -> out.copyOf(len.value.toInt())
                KSL_DNS_NOT_FOUND -> ByteArray(0)
                else -> null
            }
        }
    }

    public actual fun resolve(
        name: String,
        family: Int,
    ): ByteArray? {
        if (name.hasNul()) return null
        val out = ByteArray(KslConst.RESOLVE_ENTRY_LEN * 256)
        return memScoped {
            val len = alloc<ULongVar>()
            when (out.pin { o, cap -> ksl_resolve(name, family, o, cap, len.ptr) }) {
                KSL_OK -> out.copyOf(len.value.toInt())
                KSL_DNS_NOT_FOUND -> ByteArray(0)
                else -> null
            }
        }
    }

    public actual fun addrInfo(
        addr: ByteArray,
        scope: Int,
    ): IntArray? {
        if (addr.size != 4 && addr.size != 16) return null
        return memScoped {
            val plen = alloc<IntVar>()
            val flags = alloc<IntVar>()
            when (addr.pin { a, n -> ksl_addr_info(a, n, scope.toUInt(), plen.ptr, flags.ptr) }) {
                KSL_OK -> intArrayOf(plen.value, flags.value)
                KSL_DNS_NOT_FOUND -> IntArray(0)
                else -> null
            }
        }
    }

    public actual fun nat64Synthesize(v4: ByteArray): ByteArray? {
        if (v4.size != 4) return null
        val out = ByteArray(16 * 16)
        return memScoped {
            val len = alloc<ULongVar>()
            when (v4.pin { a, _ -> out.pin { o, cap -> ksl_nat64_synthesize(a, o, cap, len.ptr) } }) {
                KSL_OK -> out.copyOf(len.value.toInt())
                KSL_DNS_NOT_SUPPORTED -> null
                else -> ByteArray(0)
            }
        }
    }

    /** A DNS message over TCP is at most 64 KiB; the record list of Apple and Windows adds a few bytes per record. */
    private const val DNS_ANSWER_CAP = 65536 + 1 + 4096
}
