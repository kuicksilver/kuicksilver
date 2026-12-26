// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalAtomicApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.tls

import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.annotations.SecuritySensitive
import io.kuicksilver.native.Ksl
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.io.encoding.Base64

/**
 * How a peer is trusted (ADR-0011). Rules: the host name is always checked by the shared matcher and can be
 * replaced ([ExpectedName]) but never disabled; a pin is checked in addition to the base trust and against the
 * validated chain; session resumption never bypasses any of this.
 */
public sealed interface TrustConfig {
    /** The platform's trust store and verifier (JDK/Android TrustManager, Apple SecTrust, Windows CertVerify, OpenSSL system store on Linux). */
    public object Platform : TrustConfig {
        /** For logs. */
        override fun toString(): String = "Platform"
    }

    /** Only chains anchored at one of [roots][TrustConfig.AnchoredCa.roots] are trusted; verified by OpenSSL inside `ksl` (bypasses Android NSC on purpose). */
    public class AnchoredCa(
        roots: List<Certificate>,
    ) : TrustConfig {
        /**
         * The trust anchors, never empty (often from [Certificate.parsePem]); each is trusted as a root, also one that is not
         * self-signed (an intermediate CA: a chain that reaches it is accepted without its issuers); the OS store is not used.
         */
        public val roots: List<Certificate> = roots.toList()

        init {
            require(roots.isNotEmpty()) { "AnchoredCa needs at least one root" }
        }

        /**
         * The certificate revocation lists checked next to [roots][TrustConfig.AnchoredCa.roots] (RFC 9325 section 7.5),
         * empty unless given: each certificate on a verified path whose issuer has one of these CRLs is checked against it,
         * revoked fails with
         * [VerifyReason.Revoked], and a CRL that expired or does not verify fails with [VerifyReason.UnknownRevocationStatus];
         * a certificate whose issuer has none is not checked. Clients and servers (client certificates) alike; with
         * [TrustConfig.ReloadableCa], a reload to the same roots with new CRLs replaces them.
         */
        @ExperimentalKuicksilverApi
        public var crls: List<CertificateRevocationList> = emptyList()
            private set

        /**
         * [roots][TrustConfig.AnchoredCa.roots] with the CRLs [crls][TrustConfig.AnchoredCa.crls].
         *
         * @throws TlsException.Config when a CRL does not parse.
         */
        @ExperimentalKuicksilverApi
        public constructor(roots: List<Certificate>, crls: List<CertificateRevocationList>) : this(roots) {
            val list = crls.toList()
            checkCrls(this.roots, list)
            this.crls = list
        }

        /**
         * The SHA-256 of each root's DER, hex, sorted and without repeats (the roots are a set of anchors: order and duplicates
         * change nothing), then the same of each CRL: what session caches, server session contexts and the shared contexts key
         * this trust by, so new CRLs are another trust (a ReloadableCa reload to them builds new contexts and voids tickets).
         */
        @OptIn(ExperimentalKuicksilverApi::class)
        internal val derKey: String by lazy {
            fun hashes(ders: List<ByteArray>) =
                ders
                    .map { d -> Ksl.sha2(256, d).joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') } }
                    .distinct()
                    .sorted()
                    .joinToString(",")
            hashes(this.roots.map { it.encoded }) + if (crls.isEmpty()) "" else "|crl:" + hashes(crls.map { it.encoded })
        }
    }

    /**
     * Replaces the reference identifier: the certificate must match [name][TrustConfig.ExpectedName.name] (from configuration only) instead of the connection's host.
     * [base][TrustConfig.ExpectedName.base] is [Platform], [AnchoredCa] or [Custom]; to pin as well, wrap this one: `Pinned(pins, base = ExpectedName(name, base))`
     * (not with a [Custom] base: pins never sit on top of a Custom verifier).
     *
     * @property name the DNS name or IP literal the certificate must match (RFC 9525); never blank, validated when the
     *   [TlsConfig] is built. SNI still carries [TlsConfig.serverName].
     * @property base the trust that validates the chain; default [Platform]. Any other kind throws on construction.
     */
    @OptIn(DelicateKuicksilverApi::class)
    public class ExpectedName(
        public val name: String,
        public val base: TrustConfig = Platform,
    ) : TrustConfig {
        init {
            require(name.isNotBlank()) { "ExpectedName needs a name" }
            require(base !is ExpectedName) { "ExpectedName cannot wrap ExpectedName" }
            // any other base would build fine and then fail every handshake
            if (base !is Platform && base !is AnchoredCa &&
                base !is Custom
            ) {
                throw TlsException.Config(
                    "ExpectedName cannot wrap ${base::class.simpleName}: use Pinned(pins, base = ExpectedName(name, base))",
                )
            }
        }
    }

    /**
     * [base][TrustConfig.Pinned.base] trust AND one of [pins][TrustConfig.Pinned.pins] must match the validated chain within [scope][TrustConfig.Pinned.scope].
     * The pins are the origin's: when a server rejects Encrypted Client Hello, the certificate it presents is checked by
     * [base][TrustConfig.Pinned.base] for the configuration's `public_name` only (RFC 9849 section 6.1.7), since that
     * connection only reports the rejection ([TlsException.EchRejected]); the retry is held to the pins.
     *
     * @property scope which certificates of the validated chain may match; default [PinScope.Leaf], the strictest.
     * @property base the trust that must accept the chain as well (AND, never OR: ADR-0011); default [Platform]. [Tofu],
     *   [Custom] (also inside [ExpectedName]) and another [Pinned] throw [TlsException.Config]: a Custom verifier decides on
     *   its own, so pins on top of it would only look like a second check.
     */
    @OptIn(DelicateKuicksilverApi::class)
    public class Pinned(
        pins: Set<SpkiSha256>,
        public val scope: PinScope = PinScope.Leaf,
        public val base: TrustConfig = Platform,
    ) : TrustConfig {
        /**
         * The accepted SPKI hashes (RFC 7469), never empty; one match is enough, so list a backup key to survive a key
         * rotation. A miss fails with [VerifyReason.PinMismatch] even when [base][TrustConfig.Pinned.base] trusts the chain.
         */
        public val pins: Set<SpkiSha256> = pins.toSet()

        init {
            require(pins.isNotEmpty()) { "Pinned needs at least one pin" }
            if (base is Tofu || base is Custom) throw TlsException.Config("Pinned cannot be combined with ${base::class.simpleName}")
            if (base is ExpectedName &&
                base.base is Custom
            ) {
                throw TlsException.Config("Pinned cannot be combined with Custom, even through ExpectedName")
            }
            if (base is Pinned) throw TlsException.Config("Pinned cannot wrap Pinned")
        }
    }

    /**
     * Trust on first use: the first key seen for a name is stored and later connections must present it.
     *
     * The chain is not validated against any CA: the first connection to a name trusts whatever key it meets, so an attacker
     * present at that moment is trusted from then on. The host name is still checked; a later key change fails with
     * [VerifyReason.PinMismatch], also when two connections make their first contact at once: the first to complete stores its
     * key, and the other must have the same. Clients only in v1. An Encrypted Client Hello rejection is no first contact: its
     * `public_name` must have a stored key (from a direct connection to it), or the rejection fails ([TlsException.Verify]).
     *
     * @property store where the leaf SPKI hash of each name is kept.
     */
    public class Tofu(
        public val store: TofuStore,
    ) : TrustConfig

    /**
     * A caller-provided verifier; it must check the name itself and is still followed by the shared matcher.
     *
     * @property verifier decides trust for each presented chain; clients only in v1.
     */
    @DelicateKuicksilverApi
    public class Custom(
        public val verifier: CertificateVerifier,
    ) : TrustConfig

    /**
     * A server's client-certificate CA bundle that can be replaced at run time (made by [TrustConfig.reloadable]): the
     * client CA rotates without a restart, as [TlsIdentity.Reloadable] rotates the server certificate. Servers only: wherever
     * an [AnchoredCa] verifies client certificates (`clientAuth` Optional or Required), alone or as the base of [Pinned];
     * a client configuration with one throws [TlsException.Config].
     *
     * **The rule.** After [reload] returns, no handshake accepts a client certificate that only a removed CA vouches for, over
     * TCP and QUIC alike and however the client times its flights; connections established before are not affected. A
     * handshake takes the [current] bundle when the client's ClientHello arrives (over TCP when its first bytes are there,
     * not at the accept; over QUIC with its first Initial) and OpenSSL verifies the client's certificate against it; when a
     * [reload] has replaced that bundle with other certificates meanwhile, before the certificate came or before the
     * handshake completed, the certificate is verified against the bundle current then too, as a handshake would (OpenSSL's
     * security level included), the pins of a [Pinned] around this trust are checked on the path built under it, and the
     * handshake fails unless both pass. A reload
     * to the same certificates changes nothing. The one case this refuses that a fresh handshake would accept: a session
     * resumed across a reload that changed the certificates carries only the client's leaf, so it passes only if that leaf
     * chains to the new bundle without intermediates. Close connections of a compromised CA yourself. The handshakes of one server
     * configuration share one OpenSSL context per identity and bundle; the first handshake after a [reload] builds one with
     * the new bundle and drops the old one from the shared contexts, which is freed once that has happened and its last
     * connection is gone (a handshake that read the old bundle while the new one's context was built gets a context of its
     * own, freed with it). With `clientAuth` None the bundle plays no part: a reload changes nothing then. The server's
     * CertificateRequest carries no `certificate_authorities` extension (RFC 9846 section 4.3.4: "The server MAY send it"), so
     * no CA list is announced that a reload would have to change.
     *
     * **Resumption.** A session resumes only under the bundle it was authenticated with: after a [reload] a ticket issued
     * before it resumes nothing (RFC 9846 section 4.7.1: "A server MAY treat a ticket as valid for a shorter period"); the
     * client runs a full handshake, and its certificate is verified against the new bundle. A client whose CA was dropped
     * cannot get back in with a ticket.
     *
     * **Checks.** [reload] refuses a bundle in which no certificate is valid now (each expired, or not valid yet beyond 5
     * minutes of clock skew): it could accept no client. A bundle with some expired certificates is accepted (they anchor
     * nothing). The pins of a [Pinned] around this trust do not change with a reload.
     */
    @ExperimentalKuicksilverApi
    public class ReloadableCa internal constructor(
        initial: AnchoredCa,
        private val now: () -> Long = ::nowSeconds,
    ) : TrustConfig {
        init {
            validate(initial)
        }

        private val ref = AtomicReference(initial)

        /** The bundle handshakes whose ClientHello arrives now verify client certificates against; a snapshot a later [reload] does not change. */
        public val current: AnchoredCa get() = ref.load()

        /**
         * Makes [next] the bundle client certificates are verified against: once this returns, no handshake completes with a
         * certificate that only a CA missing from [next] vouches for; established connections are not affected.
         *
         * @throws TlsException.Config when no certificate of [next] is valid now; [current] stays.
         */
        public fun reload(next: AnchoredCa) {
            validate(next)
            ref.store(next)
        }

        private fun validate(bundle: AnchoredCa) {
            val t = now() // read once; the message carries no time, so a watcher's repeated failure reads the same
            if (bundle.roots.none { it.notAfterEpochSeconds >= t && it.notBeforeEpochSeconds <= t + NOT_BEFORE_SKEW_SECONDS }) {
                throw TlsException.Config("no certificate of the CA bundle is valid now (each expired or not valid yet)")
            }
        }

        /** For logs. */
        override fun toString(): String = "ReloadableCa"

        private companion object {
            /** How far a certificate's notBefore may lie ahead of our clock, as for [TlsIdentity.Reloadable]: 5 minutes. */
            const val NOT_BEFORE_SKEW_SECONDS: Long = 300
        }
    }

    /**
     * Anchor for platform extensions such as `TrustConfig.fromTrustManager` on the JVM, [fromPem] and [fromPemFile] for your
     * own CA, and [reloadable] for a client CA bundle that rotates.
     */
    public companion object {
        /**
         * Trusts the CA certificates of [pem] and nothing else: an [AnchoredCa] whose roots are its `CERTIFICATE` blocks
         * (RFC 7468), for a private CA or a server's self-signed certificate. `engine { tls { trust = TrustConfig.fromPem(pem) } }`;
         * on Android `TrustConfig.fromPem(resources.openRawResource(R.raw.ca).reader().readText())`.
         *
         * The CA **replaces** the platform's roots, it does not add to them: a server whose chain does not reach one of these
         * certificates fails, public ones included, and on Android the app's network security config is bypassed (OpenSSL
         * verifies inside `ksl`). Keep the platform's roots next to your CA with the network security config's
         * `<trust-anchors>` under [Platform] instead. Every certificate of [pem] is an anchor, a server certificate too (a
         * server presenting exactly it is trusted), and blocks of other kinds (an `X509 CRL`) are ignored. Pins go on top:
         * `Pinned(pins, base = TrustConfig.fromPem(pem))`.
         *
         * @throws TlsException.Config when [pem] holds no certificate (the message names the blocks it found instead), holds
         *   a private key or an encrypted block (a key is never a trust anchor; the text is refused whole, also next to
         *   certificates), or a certificate does not parse.
         */
        @SecuritySensitive
        public fun fromPem(pem: String): AnchoredCa = AnchoredCa(pemTrustAnchors(pem, "the PEM text"))

        /**
         * [fromPem] with the PEM file at [path], read now (at most 1 MiB; later changes to the file are not seen). The file
         * is read as the server reads its PEM files: a file that holds a private key is refused before any `String` of it is
         * made. One way to trust a CA from a file: there is no `caFile()` option on the client.
         *
         * @throws kotlinx.io.IOException when the file cannot be read, is larger than 1 MiB or holds a private key (an
         *   unencrypted or encrypted PKCS#8 key; the message names the file, never its content).
         * @throws TlsException.Config for what [fromPem] refuses, the file's path in the message.
         */
        @SecuritySensitive
        public fun fromPemFile(path: String): AnchoredCa =
            AnchoredCa(pemTrustAnchors(readPemText(path, refusePrivateKey = true, holds = "CA certificates", requirePemBlock = true), path))

        /**
         * A [ReloadableCa] that starts with [initial] (see [ReloadableCa] for what a reload changes and the checks).
         *
         * @throws TlsException.Config when no certificate of [initial] is valid now.
         */
        @ExperimentalKuicksilverApi
        public fun reloadable(initial: AnchoredCa): ReloadableCa = ReloadableCa(initial)
    }
}

/** Which link of the validated chain a pin may match (RFC 7469 section 2.6). */
public enum class PinScope {
    /** Only the peer's own certificate: survives a CA change, breaks when the peer rotates its key. */
    Leaf,

    /** Any certificate of the chain the verifier built, intermediates and anchor included, never one only presented. */
    AnyInValidatedChain,
}

/** SHA-256 of a SubjectPublicKeyInfo; equality by content; text form is OkHttp's `sha256/<base64>`. */
public class SpkiSha256(
    bytes: ByteArray,
) {
    /** The digest, copied on construction and never handed out: pin checks compare it. */
    internal val digest: ByteArray = bytes.copyOf()

    /** The 32-byte digest; a fresh copy on every read, so changing it never changes a pin. */
    public val bytes: ByteArray get() = digest.copyOf()

    init {
        require(digest.size == 32) { "SpkiSha256 is 32 bytes" }
    }

    /** Equal when the digests are. */
    override fun equals(other: Any?): Boolean = other is SpkiSha256 && other.digest.contentEquals(digest)

    /** Consistent with [equals]. */
    override fun hashCode(): Int = digest.contentHashCode()

    /** OkHttp's text form, `sha256/<base64>`. */
    override fun toString(): String = "sha256/" + Base64.encode(digest)

    /** Holds [parse]. */
    public companion object {
        /** Parses `sha256/<base64>`. */
        public fun parse(text: String): SpkiSha256 {
            require(text.startsWith("sha256/")) { "expected sha256/<base64>" }
            return SpkiSha256(Base64.decode(text.removePrefix("sha256/")))
        }
    }
}

/** Asynchronous verifier used by [TrustConfig.Custom]. Contract: return [VerifyResult.Accepted] only after checking the name yourself. */
public fun interface CertificateVerifier {
    /**
     * Decides whether [chain] (as presented, leaf first) is trusted. [serverName] is the normalized reference identifier the
     * leaf must match (never null for a client), [role] is the local side. Return [VerifyResult.Accepted] with the chain you
     * validated (pins are compared against it) or [VerifyResult.Rejected]. Runs while the handshake is paused (ADR-0012),
     * so it may suspend for OCSP or network calls; the handshake deadline still applies. A cached session is offered only
     * after this accepted the chain kept with it: it is asked before the first flight then, under the same deadline, and a
     * refusal means a full handshake, in which it is asked about what the server presents.
     */
    public suspend fun verify(
        chain: List<Certificate>,
        serverName: String?,
        role: TlsRole,
    ): VerifyResult

    /**
     * [verify] with what the connection knows about [serverName] ([VerificationContext]): the one Kuicksilver calls.
     * Override it to tell a name an accepted Encrypted Client Hello hid, about which RFC 9849 section 10.7 asks for no
     * network request (OCSP, CRL, a fetched intermediate), from the ECH `public_name` of a rejection; by default it is
     * [verify] without the context.
     */
    @ExperimentalKuicksilverApi
    public suspend fun verify(
        chain: List<Certificate>,
        serverName: String?,
        role: TlsRole,
        context: VerificationContext,
    ): VerifyResult = verify(chain, serverName, role)
}

/**
 * What a connection knows about the name a [CertificateVerifier] checks.
 *
 * @property hiddenName [CertificateVerifier.verify]'s `serverName` is a name an accepted Encrypted Client Hello hid from the
 *   path (RFC 9849): a verifier SHOULD make no network request about it during the validation (section 10.7: OCSP, CRL,
 *   AIA fetches name the server to whoever sees them); answer from what is at hand or cached, as the platform verifiers do.
 * @property echPublicName the server rejected the connection's ECH and `serverName` is the ECH configuration's
 *   `public_name`, not the origin (section 6.1.7): accepting authenticates the rejection only, the connection carries no
 *   data and is retried with the server's new configuration; the origin's pins do not apply here.
 */
@ExperimentalKuicksilverApi
public class VerificationContext internal constructor(
    public val hiddenName: Boolean,
    public val echPublicName: Boolean,
) {
    /** For logs. */
    override fun toString(): String = "VerificationContext(hiddenName=$hiddenName, echPublicName=$echPublicName)"
}

/**
 * Storage for [TrustConfig.Tofu].
 *
 * Within a process, connections that share an instance take turns for a name: one [get] and, when it answers null, the [put],
 * with no other in between. A storage with several writers (processes, or several instances over one file) must keep the first
 * key itself: a [put] for a name that has another pin by then must throw and change nothing.
 * After a [put] that throws, [get] is asked once more: another pin fails the connection with [VerifyReason.PinMismatch].
 *
 * A name is a [HostName.value]: a DNS name in lower case without a final dot, or an address, an IPv6 one in the text RFC 5952
 * recommends (`2001:db8::1`), without brackets. Up to 0.3.0-rc1 an IPv6 address came as the caller spelled it. For an address
 * the store does not know, [get] is therefore asked for its other usual spellings too (at most 134, before a
 * first contact only), a key found so decides as the address's own, and it is [put] under the address's name once a
 * handshake with it completed. A spelling that pads otherwise than the usual ones (every group, or the non-zero groups of a
 * prefix as in `2001:0db8::1`) is found only for a connection that spells it so: a store that may hold one should rename it to `HostName.normalize(name).value`.
 * The engine deletes nothing, so the older entry stays beside the new one and decides again should that go: to rename an entry
 * or to forget a host, delete the older spelling too. These lookups run one after another within the handshake, so their time
 * counts in its timeout and in the Ktor client's connect timeout: a store that asks a disk or a network for each may keep
 * its IPv6 names in memory.
 *
 * The name has no port: every service of a host shares its key, whatever port it is reached on, as the
 * pins the Ktor client has per host do. Hosts whose services have different keys on different ports need a store for each.
 */
public interface TofuStore {
    /**
     * The pin stored for [name], or null on first contact; may be called concurrently. A first contact
     * asks twice: when it verifies the server's key and again right before [put].
     */
    public suspend fun get(name: String): SpkiSha256?

    /**
     * Stores [pin] for [name] after a first contact; must persist across restarts, or every restart is a new first contact.
     *
     * Called once the handshake completed, within what is left of the handshake timeout; a call still running then is
     * cancelled and the connection fails, which the server is told. One that returns as the timeout fires counts as stored. The exception: a `put`
     * that ends in a scope builder (`withContext(Dispatchers.IO) { ... }`, `coroutineScope`) can finish its write just as
     * the timeout fires and still end with the cancellation (the builder throws instead of returning), so the pin is
     * stored while the connection fails with the timeout. The pin is the key the completed handshake authenticated, and the
     * next connection to [name] finds it.
     */
    public suspend fun put(
        name: String,
        pin: SpkiSha256,
    )
}

/** Outcome of a verification step. */
public sealed interface VerifyResult {
    /** Trusted; [validatedChain][VerifyResult.Accepted.validatedChain] is the chain the verifier built (leaf first, anchor last), the one pins are compared against. */
    public class Accepted(
        validatedChain: List<Certificate>,
    ) : VerifyResult {
        /** The chain the verifier built, leaf first, anchor last. */
        public val validatedChain: List<Certificate> = validatedChain.toList()
    }

    /**
     * Not trusted: the handshake ends with [TlsException.Verify] and the alert of [reason][VerifyResult.Rejected.reason] ([alertCode]).
     *
     * @property reason why the peer was rejected.
     */
    public class Rejected(
        public val reason: VerifyReason,
    ) : VerifyResult
}

/** Why a peer was rejected; mapped to alerts by [alertCode]. */
public sealed interface VerifyReason {
    /**
     * The certificate does not match the reference identifier (RFC 9525); alert `bad_certificate` (42).
     *
     * @property expected the reference identifier ([TlsConfig.serverName] or [TrustConfig.ExpectedName.name]); empty when the
     *   OpenSSL-side matcher reported the mismatch.
     * @property presented the dNSName and iPAddress entries of the leaf, for diagnostics.
     */
    public class HostnameMismatch(
        public val expected: String,
        public val presented: List<String>,
    ) : VerifyReason {
        /** For logs. */
        override fun toString(): String = "HostnameMismatch(expected=$expected, presented=$presented)"
    }

    /**
     * No configured pin matched, or a [TrustConfig.Tofu] key changed; alert `bad_certificate` (42).
     *
     * @property chainPins the SPKI hashes of the checked chain, leaf first, to compare with the configuration; empty when
     *   the platform (Android network security config) reported the mismatch.
     * @property host the host the pins were checked for, as the reference identifier ([HostName.normalize]: lower case,
     *   no trailing dot), so a message says which host's pins failed; null where no name applies (a server checking a client
     *   certificate) or the platform reported the mismatch.
     */
    public class PinMismatch(
        public val chainPins: List<SpkiSha256>,
        public val host: String?,
    ) : VerifyReason {
        /** Without a host (0.2's constructor, kept for binary compatibility): a custom verifier's or the platform's verdict. */
        public constructor(chainPins: List<SpkiSha256>) : this(chainPins, null)

        /** For logs: the host, when known, and the chain's pins in OkHttp's text form, to compare with the configuration. */
        override fun toString(): String = if (host == null) "PinMismatch(chain=$chainPins)" else "PinMismatch(host=$host, chain=$chainPins)"
    }

    /** No chain to a trusted anchor could be built; alert `unknown_ca` (48). Also the fallback for unclassified platform failures. */
    public data object UnknownIssuer : VerifyReason

    /** A certificate of the chain is past its notAfter; alert `certificate_expired` (45). */
    public data object Expired : VerifyReason

    /** A certificate of the chain is before its notBefore; alert `certificate_expired` (45). */
    public data object NotYetValid : VerifyReason

    /**
     * A certificate of the chain is revoked; alert `certificate_revoked` (44), or `bad_certificate_status_response` (113) when a
     * stapled OCSP response said so (RFC 6066 section 8).
     */
    public data object Revoked : VerifyReason

    /**
     * The revocation status could not be determined and the verifier requires it; alert `unknown_ca` (48). Reported by the
     * platform verifier when it says so (JVM PKIX `UNDETERMINED_REVOCATION_STATUS`, Apple
     * `errSecIncompleteCertRevocationCheck`), by a [CertificateVerifier], and by `ksl`'s own verifier for a configured CRL that
     * expired, is not valid yet or does not verify, and when [RevocationPolicy.RequireStapled] or a must-staple certificate
     * (RFC 7633) found no stapled response or one that says "unknown" (then the alert sent is `bad_certificate_status_response`
     * (113), RFC 6066 section 8).
     */
    public data object UnknownRevocationStatus : VerifyReason

    /**
     * The OCSP response the server stapled is not satisfactory (RFC 6066 section 8): it does not verify, its signer may not
     * speak for the certificate's issuer, it names another certificate, or it is outside its validity interval (RFC 6960
     * section 3.2); alert `bad_certificate_status_response` (113). See [RevocationPolicy].
     */
    @ExperimentalKuicksilverApi
    public data object InvalidStatusResponse : VerifyReason

    /** A signature in the chain does not verify; alert `bad_certificate` (42). */
    public data object BadSignature : VerifyReason

    /** The key usage or extended key usage forbids this use (RFC 5280 section 4.2.1.12); alert `unsupported_certificate` (43). */
    public data object InvalidPurpose : VerifyReason

    /** A certificate could not be parsed; alert `bad_certificate` (42). */
    public data object BadEncoding : VerifyReason

    /** The peer sent no certificate where one is required; alert `bad_certificate` (42). */
    public data object NoCertificate : VerifyReason

    /**
     * A key in the peer's chain is below OpenSSL security level 2, 112 bits (RSA under 2048 bits, an elliptic curve under
     * 224 bits); alert `bad_certificate` (42). Checked under every [TrustConfig] (the JDK, Android and Windows verifiers
     * accept 1024-bit RSA): on OpenSSL's own path ([TrustConfig.AnchoredCa], `Platform` on Linux) by OpenSSL on the path
     * it built; under [TrustConfig.Platform] elsewhere by `ksl` after the platform's yes, on the path the platform built
     * (a certificate the peer sent that the platform did not use does not count), or on the presented chain when the
     * platform does not say its path; under [TrustConfig.Custom] and [TrustConfig.Tofu] by `ksl` before the verifier or
     * the store is asked, on every certificate the peer sent that is reachable from the leaf through issuers whose key
     * verifies the signature (stricter than OpenSSL for a certificate sent above the anchor the application trusts). The
     * trust anchor's key counts everywhere.
     */
    @ExperimentalKuicksilverApi
    public data object WeakKey : VerifyReason

    /**
     * A certificate in the peer's chain is signed with a digest below OpenSSL security level 2, 112 bits: SHA-1 or MD5
     * (RFC 9846 section 4.5.1.3: MD5 MUST and SHA-1 SHOULD be refused); alert `bad_certificate` (42). The trust anchor's
     * signature is not checked on a path OpenSSL or the platform built, nor, on a presented chain, the own signature of a
     * self-signed certificate (one that verifies under its own key): they begin the path. Checked where [WeakKey] is.
     */
    @ExperimentalKuicksilverApi
    public data object WeakSignature : VerifyReason

    /**
     * A Certificate Transparency policy (RFC 6962) rejected the chain; alert `certificate_unknown` (46). Reported by the
     * platform verifier when it says so (Android, whose CT policy names it in its error) and by a [CertificateVerifier].
     */
    public data object CertificateTransparency : VerifyReason

    /**
     * A reason a [CertificateVerifier] or the platform gave that fits no other case; alert `certificate_unknown` (46).
     *
     * @property text a human-readable explanation, for logs.
     */
    public class Custom(
        public val text: String,
    ) : VerifyReason {
        /** For logs. */
        override fun toString(): String = "Custom($text)"
    }
}
