// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.tls

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.Ksl

/**
 * An X.509 certificate in DER form with the few fields the TLS layer needs; parsing is lazy and failures surface as [TlsException.Config],
 * also for bytes after the certificate (one DER SEQUENCE, RFC 5280 section 4.1), which the native layer and the verification of a
 * presented chain refuse as well ([VerifyReason.BadEncoding], on every platform).
 * A validity time the minimal walker cannot read (OpenSSL also accepts a fractional GeneralizedTime or a UTCTime offset) fails only
 * the validity bounds, never the names.
 */
public class Certificate(
    der: ByteArray,
) {
    /** The DER bytes, copied on construction and never handed out: equality, the pins and the native layer use them. */
    internal val encoded: ByteArray = der.copyOf()

    /** The DER encoding (RFC 5280); a fresh copy on every read, so changing it changes nothing here. */
    public val der: ByteArray get() = encoded.copyOf()

    /** SHA-256 over the DER SubjectPublicKeyInfo: the value pins are compared against (RFC 7469). */
    public val spkiSha256: SpkiSha256 by lazy { SpkiSha256(Ksl.spkiSha256(encoded)) }

    private val parsed: Der.CertificateFields by lazy { Der.parseCertificate(encoded) }

    /** dNSName entries of the subjectAltName extension, as presented (case preserved). */
    public val dnsNames: List<String> get() = parsed.dnsNames

    /** iPAddress entries of the subjectAltName extension, as 4- or 16-byte arrays. */
    public val ipAddresses: List<ByteArray> get() = parsed.ipAddresses

    /** Validity bounds as Unix epoch seconds. */
    public val notBeforeEpochSeconds: Long get() = parsed.notBefore ?: Der.fail()

    /**
     * End of the validity period (notAfter, RFC 5280 section 4.1.2.5) as Unix epoch seconds; [TlsException.Config] when the
     * time is in a form the walker cannot read. Informational: the handshake checks validity in the verifier, not here.
     */
    public val notAfterEpochSeconds: Long get() = parsed.notAfter ?: Der.fail()

    /**
     * Whether the basicConstraints extension marks this a CA certificate (`cA` TRUE, RFC 5280 section 4.2.1.9). A trust
     * bundle uses it to warn about a leaf among its anchors.
     */
    @InternalKuicksilverApi
    public val isCa: Boolean get() = parsed.isCa

    /**
     * Whether the TLS feature extension (RFC 7633, id-pe-tlsfeature) lists `status_request` (5): the certificate is
     * must-staple, and a connection that presents it needs a stapled OCSP response. False when the walker cannot read it
     * (the handshake decides on OpenSSL's reading, `ksl_ocsp.c`).
     */
    internal val mustStaple: Boolean get() = runCatching { parsed.mustStaple }.getOrDefault(false)

    /** Equal when the encoded certificates are. */
    override fun equals(other: Any?): Boolean = other is Certificate && other.encoded.contentEquals(encoded)

    /** Consistent with [equals]. */
    override fun hashCode(): Int = encoded.contentHashCode()

    /** Never throws: diagnostics of a certificate the walker cannot read show no names. */
    override fun toString(): String =
        "Certificate(dns=${runCatching { dnsNames }.getOrDefault(
            emptyList(),
        )}, spki=${runCatching { spkiSha256.toString() }.getOrDefault("?")})"

    /** Holds [parsePem]. */
    public companion object {
        /**
         * Every `CERTIFICATE` block of [pem] in order (a CA bundle, a chain file); blocks of other types and text between
         * blocks are skipped. Each block is parsed now, so a damaged file fails here with [TlsException.Config] naming the block
         * (1-based) for bad base64, an unterminated block, DER the walker cannot read and bytes after the certificate (RFC 5280
         * section 4.1: one DER SEQUENCE); a text without any certificate fails too.
         */
        public fun parsePem(pem: String): List<Certificate> {
            val blocks =
                try {
                    Pem.blocks(pem, "CERTIFICATE")
                } catch (
                    e: IllegalArgumentException,
                ) {
                    throw TlsException.Config("malformed PEM: ${e.message}")
                }
            if (blocks.isEmpty()) throw TlsException.Config("no CERTIFICATE block in PEM")
            return blocks.mapIndexed { i, der ->
                // the minimal DER walker reports structural damage as Config, but truncated field lists surface as index errors
                try {
                    Certificate(der).also {
                        it.dnsNames
                        it.notBeforeEpochSeconds
                        it.notAfterEpochSeconds
                    }
                } catch (
                    e: TlsException.Config,
                ) {
                    throw TlsException.Config("${e.message} (CERTIFICATE block ${i + 1})")
                } catch (
                    e: TlsException,
                ) {
                    throw e
                } catch (e: RuntimeException) {
                    throw TlsException.Config("malformed certificate DER (CERTIFICATE block ${i + 1})")
                }
            }
        }
    }
}

/** Minimal DER walker: enough for validity and subjectAltName. Not a general-purpose parser. */
internal object Der {
    class CertificateFields(
        val notBefore: Long?,
        val notAfter: Long?,
        val dnsNames: List<String>,
        val ipAddresses: List<ByteArray>,
        val isCa: Boolean,
        val mustStaple: Boolean = false,
    ) // null: a time this walker cannot read

    private class Tlv(
        val tag: Int,
        val start: Int,
        val end: Int,
    ) // content bounds

    private fun tlv(
        b: ByteArray,
        at: Int,
        limit: Int,
    ): Tlv {
        if (at + 2 > limit) fail()
        val tag = b[at].toInt() and 0xff
        var i = at + 1
        var len = b[i++].toInt() and 0xff
        if (len and 0x80 !=
            0
        ) {
            val n =
                len and 0x7f
            if (n == 0 || n > 4 ||
                i + n > limit
            ) {
                fail()
            }
            len = 0
            repeat(n) { len = (len shl 8) or (b[i++].toInt() and 0xff) }
        }
        // a four-byte length can be negative as an Int or wrap i + len: compare against what is left instead
        if (len < 0 || len > limit - i) fail()
        return Tlv(tag, i, i + len)
    }

    private fun children(
        b: ByteArray,
        t: Tlv,
    ): List<Tlv> {
        val out = ArrayList<Tlv>()
        var at = t.start
        while (at <
            t.end
        ) {
            val c = tlv(b, at, t.end)
            out += c
            at = c.end
        }
        return out
    }

    fun fail(): Nothing = throw TlsException.Config("malformed certificate DER")

    /** The content octets of the OID 1.3.6.1.5.5.7.1.24 (id-pe-tlsfeature). */
    private val TLS_FEATURE_OID = byteArrayOf(0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18)

    /** "1 byte", "2 bytes". */
    fun bytes(n: Int): String = if (n == 1) "1 byte" else "$n bytes"

    /**
     * Whether [b] is a SEQUENCE that is not exactly one DER object: bytes after it (RFC 5280 section 4.1), or an outer length
     * longer than its shortest form (DER, X.690 section 10.1: `30 81 05`, `30 83 00 01 4a`). False when even that SEQUENCE
     * cannot be read: the platform verifiers decide about such input, as before.
     */
    fun notOneDerSequence(b: ByteArray): Boolean {
        val outer =
            try {
                tlv(b, 0, b.size).takeIf { it.tag == 0x30 } ?: return false
            } catch (_: TlsException.Config) {
                return false
            } catch (_: RuntimeException) {
                return false
            }
        // tlv read the header, so b[1] exists, and b[2] too when the long form (bit 0x80) is set
        val first = b[1].toInt() and 0xff
        val lengthOctets = first and 0x7f
        val longerThanMinimal =
            first and 0x80 != 0 &&
                ((b[2].toInt() and 0xff) == 0 || (lengthOctets == 1 && outer.end - outer.start < 0x80))
        return outer.end != b.size || longerThanMinimal
    }

    fun parseCertificate(b: ByteArray): CertificateFields {
        val cert = tlv(b, 0, b.size)
        if (cert.tag != 0x30) fail()
        // one Certificate SEQUENCE and nothing after it (RFC 5280 section 4.1), as the native layer takes it
        if (cert.end != b.size) throw TlsException.Config("malformed certificate DER: ${bytes(b.size - cert.end)} after the certificate")
        val tbs = tlv(b, cert.start, cert.end)
        if (tbs.tag != 0x30) fail()
        val fields = children(b, tbs)
        var i = 0
        if (fields[i].tag == 0xa0) i++ // version
        i++ // serial
        i++ // signature algorithm
        i++ // issuer
        val validity = children(b, fields[i++])
        if (validity.size != 2) fail()
        val notBefore = timeOrNull(b, validity[0])
        val notAfter = timeOrNull(b, validity[1])
        i++ // subject
        i++ // subjectPublicKeyInfo
        val dns = ArrayList<String>()
        val ips = ArrayList<ByteArray>()
        var isCa = false
        var mustStaple = false
        val ext = fields.drop(i).firstOrNull { it.tag == 0xa3 }
        if (ext != null) {
            for (e in children(b, tlv(b, ext.start, ext.end))) {
                val parts = children(b, e)
                val oid = parts[0]
                if (oid.tag == 0x06 && oid.end - oid.start == 3 && b[oid.start] == 0x55.toByte() && b[oid.start + 1] == 0x1d.toByte() &&
                    b[oid.start + 2] == 0x11.toByte()
                ) {
                    val value = parts.last()
                    if (value.tag != 0x04) fail()
                    for (name in children(b, tlv(b, value.start, value.end))) {
                        when (name.tag) {
                            0x82 -> dns += b.decodeToString(name.start, name.end)
                            0x87 -> ips += b.copyOfRange(name.start, name.end)
                        }
                    }
                }
                // TLS feature (1.3.6.1.5.5.7.1.24, RFC 7633 section 6): SEQUENCE OF INTEGER; 5 is status_request (must-staple)
                if (oid.tag == 0x06 && b.copyOfRange(oid.start, oid.end).contentEquals(TLS_FEATURE_OID)) {
                    mustStaple =
                        runCatching {
                            val value = parts.last()
                            value.tag == 0x04 &&
                                tlv(b, value.start, value.end).let { seq ->
                                    seq.tag == 0x30 &&
                                        children(b, seq).any { n ->
                                            n.tag == 0x02 && n.end - n.start == 1 && b[n.start] == 5.toByte()
                                        }
                                }
                        }.getOrDefault(false)
                }
                // basicConstraints (2.5.29.19): SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER OPTIONAL }
                if (oid.tag == 0x06 && oid.end - oid.start == 3 && b[oid.start] == 0x55.toByte() && b[oid.start + 1] == 0x1d.toByte() &&
                    b[oid.start + 2] == 0x13.toByte()
                ) {
                    // informational only: an extension this walker cannot read leaves the names and validity readable
                    isCa =
                        runCatching {
                            val value = parts.last()
                            val first = if (value.tag == 0x04) children(b, tlv(b, value.start, value.end)).firstOrNull() else null
                            first != null && first.tag == 0x01 && first.end - first.start == 1 && b[first.start] != 0.toByte()
                        }.getOrDefault(false)
                }
            }
        }
        return CertificateFields(notBefore, notAfter, dns, ips, isCa, mustStaple)
    }

    private fun timeOrNull(
        b: ByteArray,
        t: Tlv,
    ): Long? =
        try {
            time(b, t)
        } catch (_: TlsException.Config) {
            null
        } catch (_: RuntimeException) {
            null
        }

    private fun time(
        b: ByteArray,
        t: Tlv,
    ): Long {
        val s = b.decodeToString(t.start, t.end)
        if (!s.endsWith("Z")) fail()
        val digits = s.dropLast(1)
        if (digits.any { it !in '0'..'9' }) fail()
        val (y, rest) =
            when (t.tag) {
                0x17 -> {
                    val yy = digits.substring(0, 2).toInt()
                    (if (yy >= 50) 1900 + yy else 2000 + yy) to digits.substring(2)
                }

                // UTCTime, RFC 5280 4.1.2.5.1
                0x18 -> {
                    digits.substring(0, 4).toInt() to digits.substring(4)
                }

                else -> {
                    fail()
                }
            }
        if (rest.length < 10) fail()
        val mo = rest.substring(0, 2).toInt()
        val d = rest.substring(2, 4).toInt()
        val h = rest.substring(4, 6).toInt()
        val mi = rest.substring(6, 8).toInt()
        val sec = rest.substring(8, 10).toInt()
        return epochSeconds(y, mo, d, h, mi, sec)
    }

    /** Days-from-civil (Howard Hinnant), valid for the proleptic Gregorian calendar. */
    private fun epochSeconds(
        y0: Int,
        m: Int,
        d: Int,
        h: Int,
        mi: Int,
        s: Int,
    ): Long {
        val y = if (m <= 2) y0 - 1 else y0
        val era = (if (y >= 0) y else y - 399) / 400
        val yoe = y - era * 400
        val doy = (153 * (m + (if (m > 2) -3 else 9)) + 2) / 5 + d - 1
        val doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
        val days = era.toLong() * 146097 + doe - 719468
        return days * 86400 + h * 3600L + mi * 60 + s
    }
}
