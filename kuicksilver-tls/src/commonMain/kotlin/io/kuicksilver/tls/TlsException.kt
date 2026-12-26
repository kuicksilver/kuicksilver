// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import kotlinx.io.IOException

/** Base of all TLS failures. On the JVM this is an `SSLException`, so existing `catch (e: SSLException)` keeps working. */
public expect sealed class TlsException(
    message: String,
    cause: Throwable?,
) : IOException {
    /** A fatal alert arrived from the peer. */
    public class AlertReceived(
        code: Int,
        description: String,
    ) : TlsException {
        /** The alert description code (RFC 9846 section 6), e.g. 42 for `bad_certificate`, 48 for `unknown_ca`. */
        public val code: Int

        /** The RFC 9846 name of [code][TlsException.AlertReceived.code], e.g. `bad_certificate`, or `alert_<code>` for one without a known name. */
        public val description: String
    }

    /** Peer certificate verification failed; the alert sent is derived from [reason][TlsException.Verify.reason]. */
    public class Verify(
        reason: VerifyReason,
        chain: List<Certificate>,
    ) : TlsException {
        /** Why the peer was rejected; the real reason even when [TlsConfig.genericAlerts] hid it from the peer. */
        public val reason: VerifyReason

        /** The chain the peer presented, leaf first; empty when it sent none. */
        public val chain: List<Certificate>
    }

    /** A protocol error reported by OpenSSL or the shim; [openSslCode][TlsException.Protocol.openSslCode] is `(lib shl 16) or reason` when known. */
    public class Protocol(
        openSslCode: Int?,
        message: String,
        cause: Throwable?,
    ) : TlsException {
        /** OpenSSL's packed error code; null for the shim's own errors and failures outside OpenSSL (a timeout, a closed transport). */
        public val openSslCode: Int?
    }

    /** An invalid configuration, detected when the configuration object is built. */
    public class Config(
        message: String,
    ) : TlsException

    /**
     * The server rejected Encrypted Client Hello (RFC 9849 section 6.1.6): the outer handshake was authenticated for
     * the configuration's `public_name` and the client ended it with `ech_required` (121; over QUIC the transport error
     * 0x179), so nothing of the connection was used. [retryConfigs][TlsException.EchRejected.retryConfigs] are the
     * configurations the server sent: retry once, on a new connection, with them; null when it sent none (it does not
     * support ECH any more, "securely disabled").
     */
    @ExperimentalKuicksilverApi
    public class EchRejected(
        retryConfigs: EchConfigList?,
    ) : TlsException {
        /** The server's retry configurations, or null. */
        public val retryConfigs: EchConfigList?
    }
}

/**
 * The TLS alert code that [TlsException.Verify] produces (RFC 9846 section 6.2) when the reason comes from a verifier that
 * chooses the alert (a [CertificateVerifier], the platform, pins). It leaves before this side's handshake completes, whoever
 * decides, and the peer's handshake fails with it, except a TLS 1.3 client's: the server judges the client's certificate
 * after its own Finished (RFC 9846 section 2), so the client's handshake has succeeded by then, and it learns of the refusal
 * from a later read. What can be refused only once the handshake completed is a key another connection stored for the name meanwhile
 * ([TrustConfig.Tofu]) and a client CA reloaded after the certificate was judged ([TrustConfig.ReloadableCa]): over TCP a
 * TLS 1.3 server and a TLS 1.2 client send the alert then; a TLS 1.3 client and a TLS 1.2 server cannot, and fail the
 * transport instead. Where `ksl` decides, the alert sent follows OpenSSL: a failed
 * stapled OCSP check is always `bad_certificate_status_response` (113, RFC 6066 section 8), whatever the reason ([VerifyReason.Revoked],
 * [VerifyReason.InvalidStatusResponse], [VerifyReason.UnknownRevocationStatus]) and also with [TlsConfig.genericAlerts]; a
 * configured CRL gives the alert OpenSSL maps its error to (`ssl_x509err2alert`): `certificate_revoked` (44) for a revoked
 * certificate, `certificate_expired` (45) for an expired CRL, `bad_certificate` (42) for a CRL not valid yet, with a bad time
 * field or a signature that does not decrypt, `decrypt_error` (51) for a CRL signature that does not verify, `unknown_ca` (48)
 * when no usable CRL or CRL issuer is found, and `certificate_unknown` (46) for a CRL of another scope, an issuer without
 * cRLSign or an unknown critical CRL extension.
 */
@OptIn(ExperimentalKuicksilverApi::class)
public val VerifyReason.alertCode: Int
    get() =
        when (this) {
            is VerifyReason.HostnameMismatch,
            is VerifyReason.PinMismatch,
            is VerifyReason.BadSignature,
            is VerifyReason.BadEncoding,
            is VerifyReason.NoCertificate,
            is VerifyReason.WeakKey,
            is VerifyReason.WeakSignature,
            -> 42

            is VerifyReason.UnknownIssuer, is VerifyReason.UnknownRevocationStatus -> 48

            is VerifyReason.Expired, is VerifyReason.NotYetValid -> 45

            is VerifyReason.Revoked -> 44

            is VerifyReason.InvalidPurpose -> 43

            is VerifyReason.CertificateTransparency, is VerifyReason.Custom -> 46

            is VerifyReason.InvalidStatusResponse -> 113
        }

/**
 * The alert that ends the handshake with a peer refused for [reason]: the reason's own ([alertCode]), or `handshake_failure`
 * (40) with [TlsConfig.genericAlerts]. For TLS over TCP and for QUIC, whose CRYPTO_ERROR carries it (RFC 9001 section 4.8).
 */
@InternalKuicksilverApi
public fun TlsConfig.refusalAlert(reason: VerifyReason): Int = if (genericAlerts) HANDSHAKE_FAILURE_ALERT else reason.alertCode

private const val HANDSHAKE_FAILURE_ALERT = 40

/**
 * The message of [TlsException.Verify]: "certificate verification failed: <reason>", then, in parentheses, what the chain
 * shows (the leaf's names, its validity window for a date failure, how many certificates came) and the usual fix of the
 * reason. Applications decide on [TlsException.Verify.reason], never on this text. Peer text is cut and stripped of control
 * characters; a certificate the DER walker cannot read adds nothing.
 */
@OptIn(ExperimentalKuicksilverApi::class)
internal fun verifyFailureMessage(
    reason: VerifyReason,
    chain: List<Certificate>,
): String {
    val details = ArrayList<String>(4)
    val leaf = chain.firstOrNull()
    if (leaf != null) {
        val names = runCatching { leaf.dnsNames }.getOrDefault(emptyList())
        if (names.isNotEmpty()) {
            details += "leaf for " + names.take(3).joinToString(", ") { printable(it) } + if (names.size > 3) ", …" else ""
        }
        if (reason == VerifyReason.Expired || reason == VerifyReason.NotYetValid) {
            runCatching { "leaf valid ${utcText(leaf.notBeforeEpochSeconds)} to ${utcText(leaf.notAfterEpochSeconds)}" }
                .getOrNull()
                ?.let { details += it }
        }
        details += "${chain.size} certificate${if (chain.size == 1) "" else "s"} presented"
    }
    verifyHint(reason)?.let { details += it }
    val head = "certificate verification failed: $reason"
    return if (details.isEmpty()) head else "$head (${details.joinToString("; ")})"
}

@OptIn(ExperimentalKuicksilverApi::class)
private fun verifyHint(reason: VerifyReason): String? =
    when (reason) {
        VerifyReason.UnknownIssuer -> {
            "no chain to a trusted root: a private CA needs TrustConfig.AnchoredCa, the server must send its intermediates, " +
                "the JVM trusts its own cacerts rather than the system store, Android user-installed CAs need a network security config"
        }

        is VerifyReason.HostnameMismatch -> {
            "the certificate's names do not include the server name: an IP address must be in the certificate; " +
                "behind a proxy TrustConfig.ExpectedName names the host to check; when the server rejected Encrypted Client Hello, " +
                "the name is the public_name of the offered configuration, which may be out of date"
        }

        is VerifyReason.PinMismatch -> {
            "no configured pin matches the validated chain; under PinScope.Leaf only the leaf's key counts"
        }

        VerifyReason.Expired, VerifyReason.NotYetValid -> {
            "check the certificate's dates and this device's clock"
        }

        VerifyReason.NoCertificate -> {
            "the peer sent no certificate where one is required"
        }

        else -> {
            null
        }
    }

/** [s] for a log line: at most 64 characters, anything outside printable ASCII as `?`. */
internal fun printable(s: String): String = s.take(64).map { if (it in ' '..'~') it else '?' }.joinToString("")

/** Unix [epochSeconds] as `yyyy-MM-ddTHH:mm:ssZ` (UTC, the proleptic Gregorian calendar). */
internal fun utcText(epochSeconds: Long): String {
    val days = epochSeconds.floorDiv(86_400L)
    val secs = epochSeconds.mod(86_400L)
    // civil_from_days (H. Hinnant): days since 1970-01-01 to year, month, day
    val z = days + 719_468
    val era = z.floorDiv(146_097L)
    val doe = z - era * 146_097
    val yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365
    val doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
    val mp = (5 * doy + 2) / 153
    val d = doy - (153 * mp + 2) / 5 + 1
    val m = if (mp < 10) mp + 3 else mp - 9
    val y = yoe + era * 400 + if (m <= 2) 1 else 0

    fun two(v: Long) = v.toString().padStart(2, '0')
    return "${y.toString().padStart(4, '0')}-${two(m)}-${two(d)}T${two(secs / 3600)}:${two(secs / 60 % 60)}:${two(secs % 60)}Z"
}
