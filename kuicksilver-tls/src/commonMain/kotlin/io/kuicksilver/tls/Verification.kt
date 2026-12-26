// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(DelicateKuicksilverApi::class, InternalKuicksilverApi::class)

package io.kuicksilver.tls

import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.Ksl
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

/**
 * The platform's own verifier (ADR-0011, ADR-0012): JDK/Android TrustManager, Apple SecTrust, Windows CertVerify. Only trust and
 * (where the platform supports it) the name are decided here; `ksl` re-checks the reference identifier afterwards.
 */
internal expect object PlatformVerifier {
    /**
     * [offline]: the name is hidden by an accepted Encrypted Client Hello, so the verification must not reveal it through
     * the network (RFC 9849 section 10.7: "clients SHOULD take steps to minimize or protect such requests during
     * certificate validation"): no OCSP, CRL or AIA retrieval, only what the platform has cached (Windows: cache-only URL
     * retrieval and revocation; Apple: `SecTrustSetNetworkFetchAllowed(false)`). The JDK's default trust manager and
     * Android's make no such requests by default (see docs/guide/tls.md, "Encrypted Client Hello").
     */
    suspend fun evaluate(
        chain: List<Certificate>,
        host: HostName,
        role: TlsRole,
        offline: Boolean = false,
    ): PlatformVerdict
}

/**
 * The certificate above the leaf in the chain an accepted verification validated (the path the platform built, perhaps with an
 * issuer the peer did not send; an application verifier's answer), as `ksl`'s issuer candidate for the stapled OCSP response
 * (`KSL_SET_ISSUER_CANDIDATE`): `ksl` takes it only when it issued the leaf, as every presented certificate. Null for a chain of
 * the leaf alone.
 */
internal fun VerifyResult.Accepted.issuerCandidate(): ByteArray? = validatedChain.getOrNull(1)?.encoded

/** The platform's verdict alone, without the path it built. */
internal suspend fun PlatformVerifier.verify(
    chain: List<Certificate>,
    host: HostName,
    role: TlsRole,
    offline: Boolean = false,
): VerifyResult = evaluate(chain, host, role, offline).result

/**
 * What the platform verifier said. On a yes, [builtPath] is the path it built, leaf first and its trust anchor last (Android
 * `X509TrustManagerExtensions.checkServerTrusted`, Apple `SecTrustCopyCertificateChain`, Windows the first simple chain of
 * `CertGetCertificateChain`, the JDK the PKIX path rebuilt to the trust manager's issuers), or null when the platform did not say
 * which path it took; [result]'s validated chain is what pins are compared against.
 */
internal class PlatformVerdict(
    val result: VerifyResult,
    val builtPath: List<Certificate>?,
)

/**
 * RFC 9325 section 4.5 under [TrustConfig.Platform] (T.5b): after the platform's yes, OpenSSL security level 2 (112 bits)
 * holds on the path the platform built, as OpenSSL holds it on the path it builds itself (`x509_vfy.c` `check_auth_level`):
 * every key, the anchor's included, and every signature but the anchor's. A certificate the peer sent that the platform did not
 * use (an extra cross-certificate above its anchor) does not count. When the platform did not say which path it took, the
 * presented chain is held to the level as for `Custom` and `Tofu` (the walk `ksl` runs before the pause): stricter, never
 * weaker. The same reasons and alert (`bad_certificate`) as that walk.
 *
 * A platform's no for a chain below the level (the JDK's algorithm constraints, SecTrust and CryptoAPI refuse MD5, SHA-1 and
 * small keys themselves) carries no such reason, only "untrusted": RFC 9846 section 4.5.1.3 still wants `bad_certificate`
 * (MUST for MD5, RECOMMENDED for SHA-1), so such a refusal is reported as [VerifyReason.WeakKey] or
 * [VerifyReason.WeakSignature] when the presented chain is below the level. A refusal for the name or the pins keeps its
 * reason, as does a refusal of a chain that meets the level.
 */
internal fun platformLevel(
    verdict: PlatformVerdict,
    presented: List<Certificate>,
): VerifyResult {
    val accepted =
        verdict.result as? VerifyResult.Accepted ?: return weakRefusal(verdict.result as VerifyResult.Rejected, presented)
    val path = verdict.builtPath?.takeIf { it.isNotEmpty() }
    return when (Ksl.chainLevel((path ?: presented).map { it.encoded }, builtPath = path != null)) {
        0 -> accepted

        // EE_KEY_TOO_SMALL, CA_KEY_TOO_SMALL
        66, 67 -> VerifyResult.Rejected(VerifyReason.WeakKey)

        // CA_MD_TOO_WEAK
        68 -> VerifyResult.Rejected(VerifyReason.WeakSignature)

        // CERT_CHAIN_TOO_LONG: the walk's bounds, unknown_ca as on the pause path
        22 -> VerifyResult.Rejected(VerifyReason.UnknownIssuer)

        else -> VerifyResult.Rejected(VerifyReason.BadEncoding)
    }
}

private fun weakRefusal(
    refused: VerifyResult.Rejected,
    presented: List<Certificate>,
): VerifyResult.Rejected {
    if (refused.reason is VerifyReason.HostnameMismatch || refused.reason is VerifyReason.PinMismatch || presented.isEmpty()) return refused
    return when (Ksl.chainLevel(presented.map { it.encoded }, builtPath = false)) {
        66, 67 -> VerifyResult.Rejected(VerifyReason.WeakKey)
        68 -> VerifyResult.Rejected(VerifyReason.WeakSignature)
        else -> refused
    }
}

/**
 * Whether [trust] has the platform verifier decide (directly, or under [TrustConfig.Pinned] / [TrustConfig.ExpectedName], as
 * [Verification] dispatches it): then the level holds on the path the platform built ([platformLevel]), and `ksl` does not check
 * the presented chain before the pause (`KSL_OPT_LEVEL_AFTER_PAUSE`).
 */
internal fun platformDecides(trust: TrustConfig): Boolean {
    val base = (trust as? TrustConfig.Pinned)?.base ?: trust
    return base is TrustConfig.Platform || (base is TrustConfig.ExpectedName && base.base is TrustConfig.Platform)
}

/**
 * Test hook: answers for the platform verifier of every [Verification] made without one of its own (the sessions'), so a
 * test sees what a handshake asked of it, `offline` included.
 */
@kotlin.concurrent.Volatile
internal var platformForTest: (suspend (List<Certificate>, HostName, TlsRole, Boolean) -> PlatformVerdict)? = null

/** True where [TrustConfig.Platform] means "OpenSSL with the system certificate directory" (Linux), so no pause is needed. */
internal expect val platformTrustViaOpenSsl: Boolean

/**
 * Runs the Kotlin side of trust for a paused client handshake: base trust (platform, custom, TOFU), then pins against
 * the validated chain. Name and purpose are enforced by `ksl` when the handshake resumes (ADR-0011 rule 4).
 */
internal class Verification(
    private val config: TlsConfig,
    /**
     * The platform verifier ([PlatformVerifier.evaluate], the last argument its `offline`); tests put one in that says yes
     * with a path of their choosing. [detached]: it may block its thread on the network, for as long as a host the peer
     * named takes, and neither the handshake's deadline nor a cancellation waits for that.
     */
    private val platform: suspend (List<Certificate>, HostName, TlsRole, Boolean) -> PlatformVerdict = { chain, host, role, offline ->
        detached { platformForTest?.invoke(chain, host, role, offline) ?: PlatformVerifier.evaluate(chain, host, role, offline) }
    },
) {
    private val trust get() = config.trust

    /**
     * The verdict on [presented] for [reference]. This is the one boundary around the code that decides trust and is not
     * ours to vouch for: the platform's verifier, an application's [CertificateVerifier] and its [TofuStore]. Whatever
     * they throw is a refusal ([VerifyReason.Custom], "verifier failed"), so every caller sends its alert (RFC 9846
     * section 4.5.2.4: a handshake aborted over the certificate "MUST abort ... with an appropriate certificate-related
     * alert") and fails with a [TlsException.Verify], never with the foreign exception. A [CancellationException] they
     * throw (a timeout of their own) is such a failure too; only the caller's own cancellation goes on.
     */
    suspend fun verify(
        presented: List<Certificate>,
        reference: HostName,
        // the certificate of an ECH rejection, checked for the configuration's public_name (RFC 9849 section 6.1.7)
        echPublicName: Boolean = false,
        // [reference] is hidden by ECH (accepted, or a ticket that resumes only under ECH): the platform fetches nothing
        // over the network for it (RFC 9849 section 10.7, [PlatformVerifier.evaluate])
        hiddenName: Boolean = false,
    ): VerifyResult {
        pendingTofu = null // the verdict replaces an earlier one's: a cached chain's, which this handshake did not resume
        return try {
            decide(presented, reference, echPublicName, hiddenName)
        } catch (t: Throwable) {
            if (t is CancellationException) currentCoroutineContext().ensureActive()
            pendingTofu = null // nothing is remembered from a verification that did not end
            VerifyResult.Rejected(VerifyReason.Custom("verifier failed: ${t.message ?: t::class.simpleName}"))
        }
    }

    private suspend fun decide(
        presented: List<Certificate>,
        reference: HostName,
        echPublicName: Boolean,
        hiddenName: Boolean,
    ): VerifyResult {
        if (presented.isEmpty()) return VerifyResult.Rejected(VerifyReason.NoCertificate)
        // one DER certificate each (RFC 5280 section 4.1, X.690 section 10.1): no verifier is asked about bytes after one, which
        // a platform's parser may skip (the JDK's CertificateFactory reads the prefix), or a longer outer length than DER's,
        // which one platform refuses and another takes; every platform answers BadEncoding alike
        if (presented.any { Der.notOneDerSequence(it.encoded) }) return VerifyResult.Rejected(VerifyReason.BadEncoding)
        val base =
            when (val t = trust) {
                is TrustConfig.Pinned -> t.base
                else -> t
            }
        val baseResult =
            when (base) {
                is TrustConfig.Platform -> {
                    platformLevel(platform(presented, reference, config.role, hiddenName), presented)
                }

                is TrustConfig.ExpectedName -> {
                    when (val inner = base.base) {
                        is TrustConfig.Platform -> {
                            platformLevel(platform(presented, reference, config.role, hiddenName), presented)
                        }

                        is TrustConfig.Custom -> {
                            inner.verifier.verify(presented, reference.value, config.role, VerificationContext(hiddenName, echPublicName))
                        }

                        else -> {
                            return VerifyResult.Rejected(
                                VerifyReason.Custom("unsupported ExpectedName base ${inner::class.simpleName}"),
                            )
                        }
                    }
                }

                is TrustConfig.Custom -> {
                    base.verifier.verify(presented, reference.value, config.role, VerificationContext(hiddenName, echPublicName))
                }

                is TrustConfig.Tofu -> {
                    tofu(base.store, presented, reference, firstContact = !echPublicName)
                }

                is TrustConfig.AnchoredCa -> {
                    VerifyResult.Accepted(presented)
                }

                // servers only (TlsConfig refuses it on a client): never trusted on a path that should not exist
                is TrustConfig.ReloadableCa -> {
                    return VerifyResult.Rejected(VerifyReason.Custom("ReloadableCa verifies client certificates on servers only"))
                }

                // not reached: ksl verifies anchored chains itself
                is TrustConfig.Pinned -> {
                    error("nested Pinned")
                }
            }
        if (baseResult is VerifyResult.Rejected) return baseResult
        val validated = (baseResult as VerifyResult.Accepted).validatedChain.ifEmpty { presented }
        // pins are the origin's keys (RFC 7469 section 2.6): an ECH rejection presents the public_name's certificate, which the
        // base trust above authenticated for that name (RFC 9849 section 6.1.7). The connection only reports the rejection and
        // its retry configurations; the retry is held to the pins against the origin's certificate
        if (echPublicName) return VerifyResult.Accepted(validated)
        return pinCheck(validated)
    }

    /**
     * The key a `Tofu` first contact is to remember, held until the handshake completed ([commitTrust]): the store is never
     * written for a peer that has not proved it holds the key (CertificateVerify) and the handshake (Finished).
     */
    // set by verify() on the thread that runs the verifier (a QUIC connection: off its loop) and read and cleared by commitTrust()
    // on another, after the handshake's completion was seen on the loop: volatile, so the hand-over does not rest on the
    // dispatchers' ordering alone. One verification per handshake, never concurrent with a commit. Commits may repeat and
    // overlap (a transport of the application's own calls commitTrust()): it is cleared only once one of them succeeded.
    @kotlin.concurrent.Volatile
    private var pendingTofu: PendingTofu? = null

    /** A `Tofu` first contact waits for [commitTrust]: none was made, or none succeeded yet. */
    val trustPending: Boolean get() = pendingTofu != null

    private class PendingTofu(
        val store: TofuStore,
        val name: String,
        val pin: SpkiSha256,
        val presented: List<Certificate>,
        /** The store has [pin] for the host already, under an older spelling of its address ([olderEntry]). */
        val known: Boolean,
    ) {
        /** The store had another key: this connection is refused for good. Read and written in the name's turn ([TofuTurns]). */
        var refused = false
    }

    /**
     * The handshake completed: stores what [verify] decided to remember (a `Tofu` first contact), once. Another connection
     * may have made its first contact with the name since [verify] looked, so the store is asked again, one connection at a
     * time for a name ([TofuTurns]): the key it has now is the first one seen, and this connection must have the same, or it
     * fails with a [TlsException.Verify] ([VerifyReason.PinMismatch]) and the store keeps what it has. A store that fails,
     * also with a [CancellationException] of its own, fails with a [TlsException.Protocol] that has the store's failure as
     * its cause; only the caller's own cancellation goes on. A `put` that fails because another writer of the storage was
     * first ([putFirst]) is a mismatch like the other. After a failure or a cancellation nothing is remembered, so [trustPending]
     * stays true and another call asks the store again; after a mismatch it stays true and every call throws it again. A key the store
     * had under an older spelling of an address
     * is stored under its name the same way, but a store that does not take it fails nothing: the connection was trusted
     * on the entry it has, which stays.
     */
    suspend fun commitTrust() {
        val p = pendingTofu ?: return
        val refused =
            try {
                TofuTurns.inTurn(p.store, p.name) {
                    if (!p.refused) p.refused = (p.store.get(p.name) ?: putFirst(p)) != p.pin
                    p.refused
                }
            } catch (t: Throwable) {
                if (t is CancellationException) currentCoroutineContext().ensureActive()
                if (!p.known) throw TlsException.Protocol(null, "the TofuStore could not remember the key of ${p.name}", t)
                false
            }
        if (!refused) {
            pendingTofu = null
            return
        }
        throw TlsException.Verify(VerifyReason.PinMismatch(listOf(p.pin), p.name), p.presented)
    }

    /**
     * Stores [p]'s key; the key the name has now. A storage with several writers must refuse the `put` for a name that got another
     * pin since the look ([TofuStore]), so after a failure it is asked again: another pin is the answer, anything else leaves
     * the failure as it was.
     */
    private suspend fun putFirst(p: PendingTofu): SpkiSha256 {
        try {
            p.store.put(p.name, p.pin)
        } catch (t: Throwable) {
            currentCoroutineContext().ensureActive()
            val now =
                try {
                    p.store.get(p.name)
                } catch (_: Throwable) {
                    currentCoroutineContext().ensureActive()
                    null
                }
            if (now == null || now == p.pin) throw t
            return now
        }
        return p.pin
    }

    /**
     * The reference identifier the pins are checked for, as [verify] names it: an `ExpectedName`'s name when the pins sit
     * on one (the certificate is checked against it, not against the SNI), else the server name; normalized; null for a
     * server checking a client certificate.
     */
    internal fun pinnedHost(): String? {
        if (config.role != TlsRole.Client) return null
        val name = runCatching { referenceOf(config) }.getOrNull() ?: return null
        return runCatching { HostName.normalize(name).value }.getOrDefault(name)
    }

    /**
     * Pin check against a chain the verifier (or `ksl`) built, and against a cached one before its session is offered. Where
     * OpenSSL verifies, `ksl` judges the same pins with the certificate (`ksl_ctx_set_pins`); this one follows once the
     * handshake completed, the last line.
     */
    fun pinCheck(validated: List<Certificate>): VerifyResult {
        val pinned = trust as? TrustConfig.Pinned ?: return VerifyResult.Accepted(validated)
        val candidates = if (pinned.scope == PinScope.Leaf) validated.take(1) else validated
        return if (candidates.any {
                it.spkiSha256 in pinned.pins
            }
        ) {
            VerifyResult.Accepted(validated)
        } else {
            VerifyResult.Rejected(VerifyReason.PinMismatch(validated.map { it.spkiSha256 }, pinnedHost()))
        }
    }

    @OptIn(ExperimentalKuicksilverApi::class)
    private suspend fun tofu(
        store: TofuStore,
        presented: List<Certificate>,
        reference: HostName,
        // false for an ECH rejection's public_name: no first contact is taken from a connection that is only used to report
        // the rejection (RFC 9849 section 6.1.7), so an unknown public_name is not authenticated and nothing is stored
        firstContact: Boolean = true,
    ): VerifyResult {
        // the name first (the shared matcher in ksl checks it again after this verdict): a certificate that does not name the
        // host is no first contact with it, and its key is never stored for it (curl #23475 class: Tofu validates no chain, and
        // used to remember the key of a server presenting another name's certificate, refused by the name check afterwards, so
        // that the host's own key failed with PinMismatch from then on)
        if (!presented[0].matchesHost(reference)) {
            return VerifyResult.Rejected(
                VerifyReason.HostnameMismatch(reference.value, runCatching { presented[0].dnsNames }.getOrDefault(emptyList())),
            )
        }
        val leaf = presented[0].spkiSha256
        val own = store.get(reference.value)
        val known = own ?: olderEntry(store, reference)
        return when {
            known == null && !firstContact -> {
                VerifyResult.Rejected(VerifyReason.Custom("no pin known for the ECH public_name ${reference.value}"))
            }

            known == null -> {
                // stored once the handshake completed (commitTrust)
                pendingTofu = PendingTofu(store, reference.value, leaf, presented, known = false)
                VerifyResult.Accepted(presented)
            }

            known == leaf -> {
                if (own == null) pendingTofu = PendingTofu(store, reference.value, leaf, presented, known = true)
                VerifyResult.Accepted(presented)
            }

            else -> {
                VerifyResult.Rejected(VerifyReason.PinMismatch(listOf(leaf), reference.value))
            }
        }
    }

    /**
     * The key [store] has for an IPv6 address under another text than its name: up to 0.3.0-rc1 the store was given the address
     * as the caller spelled it. Asked before a first contact only: for the spelling of this connection, then for the usual
     * ones ([ipv6Spellings]).
     */
    private suspend fun olderEntry(
        store: TofuStore,
        reference: HostName,
    ): SpkiSha256? {
        val ip = if (reference.isIpLiteral) ipLiteralBytes(reference.value) else null
        if (ip?.size != 16) return null
        for (spelling in setOf(reference.given) + ipv6Spellings(ip)) {
            if (spelling != reference.value) store.get(spelling)?.let { return it }
        }
        return null
    }
}
