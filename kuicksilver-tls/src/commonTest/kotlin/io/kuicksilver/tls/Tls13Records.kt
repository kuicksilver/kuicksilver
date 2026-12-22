// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.tls

import io.kuicksilver.native.Ksl

/**
 * Seals TLS 1.3 records of any content under one side's application traffic [secret] (RFC 9846 sections 5.2, 5.3 and 7.3,
 * TLS_AES_128_GCM_SHA256), from sequence number 0: what a peer may put on the wire and OpenSSL, as one, has no call for,
 * such as one handshake message in two records. The side whose secret it is must send nothing itself meanwhile. AES-128-GCM
 * (NIST SP 800-38D) is written out over ksl's single-block AES, the only raw cipher ksl exposes.
 */
internal class Tls13Records(
    secret: ByteArray,
) {
    private val key = KslCrypto.hkdfExpandLabel(Hash.Sha256, secret, "key", ByteArray(0), 16)
    private val iv = KslCrypto.hkdfExpandLabel(Hash.Sha256, secret, "iv", ByteArray(0), 12)
    private var sequence = 0L

    /** One record: [content] of the inner content type [type], without padding. */
    fun seal(
        type: Int,
        content: ByteArray,
    ): ByteArray {
        val nonce = iv.copyOf()
        for (i in 0 until 8) nonce[11 - i] = (nonce[11 - i].toInt() xor (sequence ushr (8 * i)).toInt()).toByte()
        sequence++
        val inner = content + type.toByte()
        val length = inner.size + 16
        val header = byteArrayOf(23, 3, 3, (length shr 8).toByte(), length.toByte())
        return header + gcm(nonce, header, inner)
    }

    private fun gcm(
        nonce: ByteArray,
        aad: ByteArray,
        plain: ByteArray,
    ): ByteArray {
        val aes = Ksl.keyLb(key)
        try {
            val block = ByteArray(16)

            fun counter(n: Int): ByteArray {
                val input = nonce + byteArrayOf((n shr 24).toByte(), (n shr 16).toByte(), (n shr 8).toByte(), n.toByte())
                Ksl.keyEcb16(aes, false, input, 0, block, 0)
                return block
            }
            val sealed = ByteArray(plain.size)
            for (i in plain.indices step 16) {
                val stream = counter(2 + i / 16)
                for (j in i until minOf(i + 16, plain.size)) sealed[j] = (plain[j].toInt() xor stream[j - i].toInt()).toByte()
            }
            val h = ByteArray(16)
            Ksl.keyEcb16(aes, false, ByteArray(16), 0, h, 0)
            val lengths = ByteArray(16)
            for (i in 0 until 8) {
                lengths[7 - i] = ((aad.size * 8L) ushr (8 * i)).toByte()
                lengths[15 - i] = ((sealed.size * 8L) ushr (8 * i)).toByte()
            }
            val hash = ghash(h, padded(aad) + padded(sealed) + lengths)
            val mask = counter(1)
            return sealed + ByteArray(16) { (hash[it].toInt() xor mask[it].toInt()).toByte() }
        } finally {
            Ksl.keyFree(aes)
        }
    }

    private fun padded(b: ByteArray) = b.copyOf((b.size + 15) / 16 * 16)

    /** SP 800-38D section 6.4, bit by bit. */
    private fun ghash(
        h: ByteArray,
        data: ByteArray,
    ): ByteArray {
        var y = ByteArray(16)
        for (at in data.indices step 16) {
            val x = ByteArray(16) { (y[it].toInt() xor data[at + it].toInt()).toByte() }
            val z = ByteArray(16)
            val v = h.copyOf()
            for (bit in 0 until 128) {
                if ((x[bit / 8].toInt() shr (7 - bit % 8)) and 1 == 1) for (i in 0 until 16) z[i] = (z[i].toInt() xor v[i].toInt()).toByte()
                val carry = v[15].toInt() and 1
                for (i in 15 downTo 1) v[i] = (((v[i].toInt() and 0xff) ushr 1) or ((v[i - 1].toInt() and 1) shl 7)).toByte()
                v[0] = ((v[0].toInt() and 0xff) ushr 1).toByte()
                if (carry == 1) v[0] = (v[0].toInt() xor 0xe1).toByte()
            }
            y = z
        }
        return y
    }

    companion object {
        const val ALERT = 21
        const val HANDSHAKE = 22
        const val APPLICATION_DATA = 23

        /** A side's first application traffic secret, by its [label] in the key log (RFC 9850). */
        @OptIn(io.kuicksilver.annotations.DelicateKuicksilverApi::class)
        fun of(
            log: InMemoryKeylog,
            label: String,
        ): Tls13Records {
            val hex = log.lines.single { it.startsWith("$label ") }.substringAfterLast(' ')
            return Tls13Records(ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() })
        }
    }
}
