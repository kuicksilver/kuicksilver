// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalForeignApi::class, InternalKuicksilverApi::class)

package io.kuicksilver.native

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.cinterop.KSL_ADDR_DEPRECATED
import io.kuicksilver.native.cinterop.KSL_ADDR_TUNNEL
import io.kuicksilver.native.cinterop.KSL_ADDR_V4
import io.kuicksilver.native.cinterop.KSL_ADDR_V6
import io.kuicksilver.native.cinterop.KSL_AEAD_AES_128_GCM
import io.kuicksilver.native.cinterop.KSL_AEAD_AES_256_GCM
import io.kuicksilver.native.cinterop.KSL_AEAD_CHACHA20_POLY1305
import io.kuicksilver.native.cinterop.KSL_ALPN_POLICY_OPEN
import io.kuicksilver.native.cinterop.KSL_ALPN_POLICY_REFUSE
import io.kuicksilver.native.cinterop.KSL_ALPN_POLICY_REQUIRED
import io.kuicksilver.native.cinterop.KSL_CHAIN_PRESENTED
import io.kuicksilver.native.cinterop.KSL_CHAIN_VALIDATED
import io.kuicksilver.native.cinterop.KSL_CLIENT
import io.kuicksilver.native.cinterop.KSL_CLIENT_CERT_NONE
import io.kuicksilver.native.cinterop.KSL_CLIENT_CERT_OPTIONAL
import io.kuicksilver.native.cinterop.KSL_CLIENT_CERT_REQUIRED
import io.kuicksilver.native.cinterop.KSL_DIR_READ
import io.kuicksilver.native.cinterop.KSL_DIR_WRITE
import io.kuicksilver.native.cinterop.KSL_DNS_MESSAGE
import io.kuicksilver.native.cinterop.KSL_DNS_RECORDS
import io.kuicksilver.native.cinterop.KSL_ECH_ACCEPTED
import io.kuicksilver.native.cinterop.KSL_ECH_GREASE
import io.kuicksilver.native.cinterop.KSL_ECH_NONE
import io.kuicksilver.native.cinterop.KSL_ECH_OFFERED
import io.kuicksilver.native.cinterop.KSL_ECH_REJECTED
import io.kuicksilver.native.cinterop.KSL_EKEY_LB
import io.kuicksilver.native.cinterop.KSL_EKEY_RESET
import io.kuicksilver.native.cinterop.KSL_EKEY_TOKEN
import io.kuicksilver.native.cinterop.KSL_EOF
import io.kuicksilver.native.cinterop.KSL_ERROR
import io.kuicksilver.native.cinterop.KSL_EV_CRYPTO_SEND
import io.kuicksilver.native.cinterop.KSL_EV_HANDSHAKE_DONE
import io.kuicksilver.native.cinterop.KSL_EV_KEY
import io.kuicksilver.native.cinterop.KSL_EV_TRANSPORT_PARAMS
import io.kuicksilver.native.cinterop.KSL_E_BAD_ARG
import io.kuicksilver.native.cinterop.KSL_E_BIND
import io.kuicksilver.native.cinterop.KSL_E_CRYPTO_LEVEL
import io.kuicksilver.native.cinterop.KSL_E_CTX_FROZEN
import io.kuicksilver.native.cinterop.KSL_E_EMS_REQUIRED
import io.kuicksilver.native.cinterop.KSL_E_HOSTNAME_MISMATCH
import io.kuicksilver.native.cinterop.KSL_E_NOT_PAUSED
import io.kuicksilver.native.cinterop.KSL_E_NOT_SUPPORTED
import io.kuicksilver.native.cinterop.KSL_E_NO_MEMORY
import io.kuicksilver.native.cinterop.KSL_E_NO_VERIFY_NAME
import io.kuicksilver.native.cinterop.KSL_E_PIN_MISMATCH
import io.kuicksilver.native.cinterop.KSL_E_SERVER_PAUSE_FORBIDDEN
import io.kuicksilver.native.cinterop.KSL_E_TOO_LATE
import io.kuicksilver.native.cinterop.KSL_E_TRUNCATED
import io.kuicksilver.native.cinterop.KSL_GET_ALPN
import io.kuicksilver.native.cinterop.KSL_GET_CERT_COMPRESSION
import io.kuicksilver.native.cinterop.KSL_GET_CERT_COMPRESSORS
import io.kuicksilver.native.cinterop.KSL_GET_CHANNEL_BINDING
import io.kuicksilver.native.cinterop.KSL_GET_EARLY_DATA
import io.kuicksilver.native.cinterop.KSL_GET_ECH_RETRY_CONFIGS
import io.kuicksilver.native.cinterop.KSL_GET_ECH_STATUS
import io.kuicksilver.native.cinterop.KSL_GET_EMS
import io.kuicksilver.native.cinterop.KSL_GET_GROUP
import io.kuicksilver.native.cinterop.KSL_GET_HANDSHAKE_PLAINTEXT
import io.kuicksilver.native.cinterop.KSL_GET_KEYLOG
import io.kuicksilver.native.cinterop.KSL_GET_OCSP_STATUS
import io.kuicksilver.native.cinterop.KSL_GET_QUIC_PENDING
import io.kuicksilver.native.cinterop.KSL_GET_QUIC_VERSION
import io.kuicksilver.native.cinterop.KSL_GET_RECORD_LIMIT_NEAR
import io.kuicksilver.native.cinterop.KSL_GET_RENEGOTIATION
import io.kuicksilver.native.cinterop.KSL_GET_SESSION_REUSED
import io.kuicksilver.native.cinterop.KSL_GET_VERIFY_NAME
import io.kuicksilver.native.cinterop.KSL_GET_VERSION
import io.kuicksilver.native.cinterop.KSL_HASH_SHA256
import io.kuicksilver.native.cinterop.KSL_HASH_SHA384
import io.kuicksilver.native.cinterop.KSL_ICMP_PTB_MAX
import io.kuicksilver.native.cinterop.KSL_LEVEL_APPLICATION
import io.kuicksilver.native.cinterop.KSL_LEVEL_EARLY
import io.kuicksilver.native.cinterop.KSL_LEVEL_HANDSHAKE
import io.kuicksilver.native.cinterop.KSL_LEVEL_INITIAL
import io.kuicksilver.native.cinterop.KSL_LIVE_COUNT
import io.kuicksilver.native.cinterop.KSL_LIVE_CTX
import io.kuicksilver.native.cinterop.KSL_LIVE_ECH_KEYS
import io.kuicksilver.native.cinterop.KSL_LIVE_KEY
import io.kuicksilver.native.cinterop.KSL_LIVE_PKEY
import io.kuicksilver.native.cinterop.KSL_LIVE_SESSION
import io.kuicksilver.native.cinterop.KSL_LIVE_SSL
import io.kuicksilver.native.cinterop.KSL_LIVE_UDP
import io.kuicksilver.native.cinterop.KSL_LIVE_WAKE
import io.kuicksilver.native.cinterop.KSL_MODE_QUIC
import io.kuicksilver.native.cinterop.KSL_MODE_TCP
import io.kuicksilver.native.cinterop.KSL_OCSP_GOOD
import io.kuicksilver.native.cinterop.KSL_OCSP_INVALID
import io.kuicksilver.native.cinterop.KSL_OCSP_MISMATCH
import io.kuicksilver.native.cinterop.KSL_OCSP_REVOKED
import io.kuicksilver.native.cinterop.KSL_OCSP_STALE
import io.kuicksilver.native.cinterop.KSL_OCSP_UNKNOWN
import io.kuicksilver.native.cinterop.KSL_OK
import io.kuicksilver.native.cinterop.KSL_OPT_ALPN_POLICY
import io.kuicksilver.native.cinterop.KSL_OPT_CERT_COMPRESSION
import io.kuicksilver.native.cinterop.KSL_OPT_CLIENT_CERT
import io.kuicksilver.native.cinterop.KSL_OPT_EARLY_DATA
import io.kuicksilver.native.cinterop.KSL_OPT_ECH_ALPN_PAD
import io.kuicksilver.native.cinterop.KSL_OPT_ECH_GREASE
import io.kuicksilver.native.cinterop.KSL_OPT_GENERIC_ALERTS
import io.kuicksilver.native.cinterop.KSL_OPT_KEYLOG
import io.kuicksilver.native.cinterop.KSL_OPT_LEVEL_AFTER_PAUSE
import io.kuicksilver.native.cinterop.KSL_OPT_MAX_VERSION
import io.kuicksilver.native.cinterop.KSL_OPT_MIN_VERSION
import io.kuicksilver.native.cinterop.KSL_OPT_NUM_TICKETS
import io.kuicksilver.native.cinterop.KSL_OPT_REVOCATION
import io.kuicksilver.native.cinterop.KSL_OPT_SNI_PAUSE
import io.kuicksilver.native.cinterop.KSL_OPT_TICKET_LIFETIME
import io.kuicksilver.native.cinterop.KSL_OPT_VERIFY_MODE
import io.kuicksilver.native.cinterop.KSL_PINS_CHAIN
import io.kuicksilver.native.cinterop.KSL_PINS_LEAF
import io.kuicksilver.native.cinterop.KSL_RESOLVE_ENTRY_LEN
import io.kuicksilver.native.cinterop.KSL_REVOCATION_OFF
import io.kuicksilver.native.cinterop.KSL_REVOCATION_REQUIRE_STAPLED
import io.kuicksilver.native.cinterop.KSL_REVOCATION_STAPLED_IF_PRESENT
import io.kuicksilver.native.cinterop.KSL_SERVER
import io.kuicksilver.native.cinterop.KSL_SET_EARLY_CONTEXT
import io.kuicksilver.native.cinterop.KSL_SET_EARLY_DATA
import io.kuicksilver.native.cinterop.KSL_SET_ECH_CONFIG_LIST
import io.kuicksilver.native.cinterop.KSL_SET_ISSUER_CANDIDATE
import io.kuicksilver.native.cinterop.KSL_SET_OCSP_RESPONSE
import io.kuicksilver.native.cinterop.KSL_SET_QUIC_VERSION
import io.kuicksilver.native.cinterop.KSL_SET_SNI
import io.kuicksilver.native.cinterop.KSL_SET_VERIFY_NAME
import io.kuicksilver.native.cinterop.KSL_SIG_ECDSA_P256
import io.kuicksilver.native.cinterop.KSL_SIG_ED25519
import io.kuicksilver.native.cinterop.KSL_TLS1_2
import io.kuicksilver.native.cinterop.KSL_TLS1_3
import io.kuicksilver.native.cinterop.KSL_UDP_ADDR_LEN
import io.kuicksilver.native.cinterop.KSL_UDP_DF
import io.kuicksilver.native.cinterop.KSL_UDP_DF_DO
import io.kuicksilver.native.cinterop.KSL_UDP_ECN
import io.kuicksilver.native.cinterop.KSL_UDP_GET_CAPS
import io.kuicksilver.native.cinterop.KSL_UDP_GET_ERROR
import io.kuicksilver.native.cinterop.KSL_UDP_GET_FD
import io.kuicksilver.native.cinterop.KSL_UDP_GET_FD2
import io.kuicksilver.native.cinterop.KSL_UDP_GET_LINK_LOCAL
import io.kuicksilver.native.cinterop.KSL_UDP_GET_LOCAL
import io.kuicksilver.native.cinterop.KSL_UDP_GET_STATS
import io.kuicksilver.native.cinterop.KSL_UDP_GET_WAITS
import io.kuicksilver.native.cinterop.KSL_UDP_GRO
import io.kuicksilver.native.cinterop.KSL_UDP_GSO
import io.kuicksilver.native.cinterop.KSL_UDP_INET
import io.kuicksilver.native.cinterop.KSL_UDP_MAX_BATCH
import io.kuicksilver.native.cinterop.KSL_UDP_PKTINFO
import io.kuicksilver.native.cinterop.KSL_UDP_PTB_QUOTE
import io.kuicksilver.native.cinterop.KSL_UDP_REUSEPORT
import io.kuicksilver.native.cinterop.KSL_UDP_SPLIT
import io.kuicksilver.native.cinterop.KSL_UDP_V4_ONLY
import io.kuicksilver.native.cinterop.KSL_UDP_V6_ONLY
import io.kuicksilver.native.cinterop.KSL_UDP_WAIT_MAX
import io.kuicksilver.native.cinterop.KSL_UNREACH_HOST
import io.kuicksilver.native.cinterop.KSL_UNREACH_PORT
import io.kuicksilver.native.cinterop.KSL_VERIFY_NONE
import io.kuicksilver.native.cinterop.KSL_VERIFY_OPENSSL
import io.kuicksilver.native.cinterop.KSL_VERIFY_PAUSE
import io.kuicksilver.native.cinterop.KSL_WANT_PEER
import io.kuicksilver.native.cinterop.KSL_WANT_READ
import io.kuicksilver.native.cinterop.KSL_WANT_SNI
import io.kuicksilver.native.cinterop.KSL_WANT_VERIFY
import io.kuicksilver.native.cinterop.KSL_WANT_WRITE
import kotlinx.cinterop.ExperimentalForeignApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * [KslConst] against `ksl.h` itself: every mirrored constant equals the `KSL_*` macro the cinterop compiled from the header (not
 * a copy of its text), so a value changed on one side fails here. The JVM test `KslConstHeaderTest` checks that this list names
 * every constant of [KslConst] (a new one without a line here fails there) and compares the same values with the header's text.
 */
class KslConstNativeTest {
    private val mismatches = mutableListOf<String>()

    private fun pin(
        name: String,
        kotlin: Int,
        header: Int,
    ) {
        if (kotlin != header) mismatches += "$name: KslConst $kotlin, ksl.h $header"
    }

    private fun pin(
        name: String,
        kotlin: Int,
        header: UInt,
    ) = pin(name, kotlin, header.toInt())

    @Test fun everyMirroredConstantEqualsTheHeader() {
        pin("OK", KslConst.OK, KSL_OK)
        pin("WANT_READ", KslConst.WANT_READ, KSL_WANT_READ)
        pin("WANT_VERIFY", KslConst.WANT_VERIFY, KSL_WANT_VERIFY)
        pin("WANT_SNI", KslConst.WANT_SNI, KSL_WANT_SNI)
        pin("EOF", KslConst.EOF, KSL_EOF)
        pin("WANT_WRITE", KslConst.WANT_WRITE, KSL_WANT_WRITE)
        pin("WANT_PEER", KslConst.WANT_PEER, KSL_WANT_PEER)
        pin("ERROR", KslConst.ERROR, KSL_ERROR)
        pin("CLIENT", KslConst.CLIENT, KSL_CLIENT)
        pin("SERVER", KslConst.SERVER, KSL_SERVER)
        pin("MODE_QUIC", KslConst.MODE_QUIC, KSL_MODE_QUIC)
        pin("EKEY_TOKEN", KslConst.EKEY_TOKEN, KSL_EKEY_TOKEN)
        pin("EKEY_RESET", KslConst.EKEY_RESET, KSL_EKEY_RESET)
        pin("EKEY_LB", KslConst.EKEY_LB, KSL_EKEY_LB)
        pin("MODE_TCP", KslConst.MODE_TCP, KSL_MODE_TCP)
        pin("VERIFY_NONE", KslConst.VERIFY_NONE, KSL_VERIFY_NONE)
        pin("VERIFY_PAUSE", KslConst.VERIFY_PAUSE, KSL_VERIFY_PAUSE)
        pin("VERIFY_OPENSSL", KslConst.VERIFY_OPENSSL, KSL_VERIFY_OPENSSL)
        pin("CLIENT_CERT_NONE", KslConst.CLIENT_CERT_NONE, KSL_CLIENT_CERT_NONE)
        pin("CLIENT_CERT_OPTIONAL", KslConst.CLIENT_CERT_OPTIONAL, KSL_CLIENT_CERT_OPTIONAL)
        pin("CLIENT_CERT_REQUIRED", KslConst.CLIENT_CERT_REQUIRED, KSL_CLIENT_CERT_REQUIRED)
        pin("TLS1_2", KslConst.TLS1_2, KSL_TLS1_2)
        pin("TLS1_3", KslConst.TLS1_3, KSL_TLS1_3)
        pin("OPT_VERIFY_MODE", KslConst.OPT_VERIFY_MODE, KSL_OPT_VERIFY_MODE)
        pin("OPT_CLIENT_CERT", KslConst.OPT_CLIENT_CERT, KSL_OPT_CLIENT_CERT)
        pin("OPT_MIN_VERSION", KslConst.OPT_MIN_VERSION, KSL_OPT_MIN_VERSION)
        pin("OPT_MAX_VERSION", KslConst.OPT_MAX_VERSION, KSL_OPT_MAX_VERSION)
        pin("OPT_NUM_TICKETS", KslConst.OPT_NUM_TICKETS, KSL_OPT_NUM_TICKETS)
        pin("OPT_KEYLOG", KslConst.OPT_KEYLOG, KSL_OPT_KEYLOG)
        pin("OPT_SNI_PAUSE", KslConst.OPT_SNI_PAUSE, KSL_OPT_SNI_PAUSE)
        pin("OPT_GENERIC_ALERTS", KslConst.OPT_GENERIC_ALERTS, KSL_OPT_GENERIC_ALERTS)
        pin("OPT_TICKET_LIFETIME", KslConst.OPT_TICKET_LIFETIME, KSL_OPT_TICKET_LIFETIME)
        pin("OPT_EARLY_DATA", KslConst.OPT_EARLY_DATA, KSL_OPT_EARLY_DATA)
        pin("OPT_LEVEL_AFTER_PAUSE", KslConst.OPT_LEVEL_AFTER_PAUSE, KSL_OPT_LEVEL_AFTER_PAUSE)
        pin("OPT_REVOCATION", KslConst.OPT_REVOCATION, KSL_OPT_REVOCATION)
        pin("REVOCATION_OFF", KslConst.REVOCATION_OFF, KSL_REVOCATION_OFF)
        pin("REVOCATION_STAPLED_IF_PRESENT", KslConst.REVOCATION_STAPLED_IF_PRESENT, KSL_REVOCATION_STAPLED_IF_PRESENT)
        pin("REVOCATION_REQUIRE_STAPLED", KslConst.REVOCATION_REQUIRE_STAPLED, KSL_REVOCATION_REQUIRE_STAPLED)
        pin("OPT_ALPN_POLICY", KslConst.OPT_ALPN_POLICY, KSL_OPT_ALPN_POLICY)
        pin("OPT_CERT_COMPRESSION", KslConst.OPT_CERT_COMPRESSION, KSL_OPT_CERT_COMPRESSION)
        pin("ALPN_POLICY_OPEN", KslConst.ALPN_POLICY_OPEN, KSL_ALPN_POLICY_OPEN)
        pin("ALPN_POLICY_REQUIRED", KslConst.ALPN_POLICY_REQUIRED, KSL_ALPN_POLICY_REQUIRED)
        pin("ALPN_POLICY_REFUSE", KslConst.ALPN_POLICY_REFUSE, KSL_ALPN_POLICY_REFUSE)
        pin("OPT_ECH_GREASE", KslConst.OPT_ECH_GREASE, KSL_OPT_ECH_GREASE)
        pin("OPT_ECH_ALPN_PAD", KslConst.OPT_ECH_ALPN_PAD, KSL_OPT_ECH_ALPN_PAD)
        pin("GET_ECH_STATUS", KslConst.GET_ECH_STATUS, KSL_GET_ECH_STATUS)
        pin("GET_ECH_RETRY_CONFIGS", KslConst.GET_ECH_RETRY_CONFIGS, KSL_GET_ECH_RETRY_CONFIGS)
        pin("GET_VERIFY_NAME", KslConst.GET_VERIFY_NAME, KSL_GET_VERIFY_NAME)
        pin("SET_ECH_CONFIG_LIST", KslConst.SET_ECH_CONFIG_LIST, KSL_SET_ECH_CONFIG_LIST)
        pin("ECH_NONE", KslConst.ECH_NONE, KSL_ECH_NONE)
        pin("ECH_ACCEPTED", KslConst.ECH_ACCEPTED, KSL_ECH_ACCEPTED)
        pin("ECH_GREASE", KslConst.ECH_GREASE, KSL_ECH_GREASE)
        pin("ECH_REJECTED", KslConst.ECH_REJECTED, KSL_ECH_REJECTED)
        pin("ECH_OFFERED", KslConst.ECH_OFFERED, KSL_ECH_OFFERED)
        pin("OCSP_GOOD", KslConst.OCSP_GOOD, KSL_OCSP_GOOD)
        pin("OCSP_REVOKED", KslConst.OCSP_REVOKED, KSL_OCSP_REVOKED)
        pin("OCSP_UNKNOWN", KslConst.OCSP_UNKNOWN, KSL_OCSP_UNKNOWN)
        pin("OCSP_INVALID", KslConst.OCSP_INVALID, KSL_OCSP_INVALID)
        pin("OCSP_MISMATCH", KslConst.OCSP_MISMATCH, KSL_OCSP_MISMATCH)
        pin("OCSP_STALE", KslConst.OCSP_STALE, KSL_OCSP_STALE)
        pin("GET_ALPN", KslConst.GET_ALPN, KSL_GET_ALPN)
        pin("GET_VERSION", KslConst.GET_VERSION, KSL_GET_VERSION)
        pin("GET_CHANNEL_BINDING", KslConst.GET_CHANNEL_BINDING, KSL_GET_CHANNEL_BINDING)
        pin("GET_KEYLOG", KslConst.GET_KEYLOG, KSL_GET_KEYLOG)
        pin("GET_SESSION_REUSED", KslConst.GET_SESSION_REUSED, KSL_GET_SESSION_REUSED)
        pin("GET_EMS", KslConst.GET_EMS, KSL_GET_EMS)
        pin("GET_QUIC_VERSION", KslConst.GET_QUIC_VERSION, KSL_GET_QUIC_VERSION)
        pin("GET_EARLY_DATA", KslConst.GET_EARLY_DATA, KSL_GET_EARLY_DATA)
        pin("GET_QUIC_PENDING", KslConst.GET_QUIC_PENDING, KSL_GET_QUIC_PENDING)
        pin("GET_RENEGOTIATION", KslConst.GET_RENEGOTIATION, KSL_GET_RENEGOTIATION)
        pin("GET_RECORD_LIMIT_NEAR", KslConst.GET_RECORD_LIMIT_NEAR, KSL_GET_RECORD_LIMIT_NEAR)
        pin("GET_OCSP_STATUS", KslConst.GET_OCSP_STATUS, KSL_GET_OCSP_STATUS)
        pin("GET_GROUP", KslConst.GET_GROUP, KSL_GET_GROUP)
        pin("GET_CERT_COMPRESSION", KslConst.GET_CERT_COMPRESSION, KSL_GET_CERT_COMPRESSION)
        pin("GET_CERT_COMPRESSORS", KslConst.GET_CERT_COMPRESSORS, KSL_GET_CERT_COMPRESSORS)
        pin("GET_HANDSHAKE_PLAINTEXT", KslConst.GET_HANDSHAKE_PLAINTEXT, KSL_GET_HANDSHAKE_PLAINTEXT)
        pin("SET_SNI", KslConst.SET_SNI, KSL_SET_SNI)
        pin("SET_VERIFY_NAME", KslConst.SET_VERIFY_NAME, KSL_SET_VERIFY_NAME)
        pin("SET_QUIC_VERSION", KslConst.SET_QUIC_VERSION, KSL_SET_QUIC_VERSION)
        pin("SET_EARLY_CONTEXT", KslConst.SET_EARLY_CONTEXT, KSL_SET_EARLY_CONTEXT)
        pin("SET_EARLY_DATA", KslConst.SET_EARLY_DATA, KSL_SET_EARLY_DATA)
        pin("SET_OCSP_RESPONSE", KslConst.SET_OCSP_RESPONSE, KSL_SET_OCSP_RESPONSE)
        pin("SET_ISSUER_CANDIDATE", KslConst.SET_ISSUER_CANDIDATE, KSL_SET_ISSUER_CANDIDATE)
        pin("CHAIN_PRESENTED", KslConst.CHAIN_PRESENTED, KSL_CHAIN_PRESENTED)
        pin("CHAIN_VALIDATED", KslConst.CHAIN_VALIDATED, KSL_CHAIN_VALIDATED)
        pin("AEAD_AES_128_GCM", KslConst.AEAD_AES_128_GCM, KSL_AEAD_AES_128_GCM)
        pin("AEAD_AES_256_GCM", KslConst.AEAD_AES_256_GCM, KSL_AEAD_AES_256_GCM)
        pin("AEAD_CHACHA20_POLY1305", KslConst.AEAD_CHACHA20_POLY1305, KSL_AEAD_CHACHA20_POLY1305)
        pin("HASH_SHA256", KslConst.HASH_SHA256, KSL_HASH_SHA256)
        pin("HASH_SHA384", KslConst.HASH_SHA384, KSL_HASH_SHA384)
        pin("SIG_ECDSA_P256", KslConst.SIG_ECDSA_P256, KSL_SIG_ECDSA_P256)
        pin("SIG_ED25519", KslConst.SIG_ED25519, KSL_SIG_ED25519)
        pin("DIR_READ", KslConst.DIR_READ, KSL_DIR_READ)
        pin("DIR_WRITE", KslConst.DIR_WRITE, KSL_DIR_WRITE)
        pin("LEVEL_INITIAL", KslConst.LEVEL_INITIAL, KSL_LEVEL_INITIAL)
        pin("LEVEL_EARLY", KslConst.LEVEL_EARLY, KSL_LEVEL_EARLY)
        pin("LEVEL_HANDSHAKE", KslConst.LEVEL_HANDSHAKE, KSL_LEVEL_HANDSHAKE)
        pin("LEVEL_APPLICATION", KslConst.LEVEL_APPLICATION, KSL_LEVEL_APPLICATION)
        pin("EV_CRYPTO_SEND", KslConst.EV_CRYPTO_SEND, KSL_EV_CRYPTO_SEND)
        pin("EV_KEY", KslConst.EV_KEY, KSL_EV_KEY)
        pin("EV_TRANSPORT_PARAMS", KslConst.EV_TRANSPORT_PARAMS, KSL_EV_TRANSPORT_PARAMS)
        pin("EV_HANDSHAKE_DONE", KslConst.EV_HANDSHAKE_DONE, KSL_EV_HANDSHAKE_DONE)
        pin("E_NO_VERIFY_NAME", KslConst.E_NO_VERIFY_NAME, KSL_E_NO_VERIFY_NAME)
        pin("E_SERVER_PAUSE_FORBIDDEN", KslConst.E_SERVER_PAUSE_FORBIDDEN, KSL_E_SERVER_PAUSE_FORBIDDEN)
        pin("E_NOT_PAUSED", KslConst.E_NOT_PAUSED, KSL_E_NOT_PAUSED)
        pin("E_CTX_FROZEN", KslConst.E_CTX_FROZEN, KSL_E_CTX_FROZEN)
        pin("E_BAD_ARG", KslConst.E_BAD_ARG, KSL_E_BAD_ARG)
        pin("E_HOSTNAME_MISMATCH", KslConst.E_HOSTNAME_MISMATCH, KSL_E_HOSTNAME_MISMATCH)
        pin("E_EMS_REQUIRED", KslConst.E_EMS_REQUIRED, KSL_E_EMS_REQUIRED)
        pin("E_NOT_SUPPORTED", KslConst.E_NOT_SUPPORTED, KSL_E_NOT_SUPPORTED)
        pin("UDP_ECN", KslConst.UDP_ECN, KSL_UDP_ECN)
        pin("UDP_GSO", KslConst.UDP_GSO, KSL_UDP_GSO)
        pin("UDP_GRO", KslConst.UDP_GRO, KSL_UDP_GRO)
        pin("UDP_DF", KslConst.UDP_DF, KSL_UDP_DF)
        pin("UDP_REUSEPORT", KslConst.UDP_REUSEPORT, KSL_UDP_REUSEPORT)
        pin("UDP_PKTINFO", KslConst.UDP_PKTINFO, KSL_UDP_PKTINFO)
        pin("UDP_DF_DO", KslConst.UDP_DF_DO, KSL_UDP_DF_DO)
        pin("UDP_V4_ONLY", KslConst.UDP_V4_ONLY, KSL_UDP_V4_ONLY)
        pin("UDP_SPLIT", KslConst.UDP_SPLIT, KSL_UDP_SPLIT)
        pin("UDP_V6_ONLY", KslConst.UDP_V6_ONLY, KSL_UDP_V6_ONLY)
        pin("UDP_INET", KslConst.UDP_INET, KSL_UDP_INET)
        pin("UDP_ADDR_LEN", KslConst.UDP_ADDR_LEN, KSL_UDP_ADDR_LEN)
        pin("DNS_MESSAGE", KslConst.DNS_MESSAGE, KSL_DNS_MESSAGE)
        pin("DNS_RECORDS", KslConst.DNS_RECORDS, KSL_DNS_RECORDS)
        pin("ADDR_V4", KslConst.ADDR_V4, KSL_ADDR_V4)
        pin("ADDR_V6", KslConst.ADDR_V6, KSL_ADDR_V6)
        pin("RESOLVE_ENTRY_LEN", KslConst.RESOLVE_ENTRY_LEN, KSL_RESOLVE_ENTRY_LEN)
        pin("ADDR_DEPRECATED", KslConst.ADDR_DEPRECATED, KSL_ADDR_DEPRECATED)
        pin("ADDR_TUNNEL", KslConst.ADDR_TUNNEL, KSL_ADDR_TUNNEL)
        pin("LIVE_CTX", KslConst.LIVE_CTX, KSL_LIVE_CTX)
        pin("LIVE_SSL", KslConst.LIVE_SSL, KSL_LIVE_SSL)
        pin("LIVE_KEY", KslConst.LIVE_KEY, KSL_LIVE_KEY)
        pin("LIVE_PKEY", KslConst.LIVE_PKEY, KSL_LIVE_PKEY)
        pin("LIVE_SESSION", KslConst.LIVE_SESSION, KSL_LIVE_SESSION)
        pin("LIVE_UDP", KslConst.LIVE_UDP, KSL_LIVE_UDP)
        pin("LIVE_WAKE", KslConst.LIVE_WAKE, KSL_LIVE_WAKE)
        pin("LIVE_ECH_KEYS", KslConst.LIVE_ECH_KEYS, KSL_LIVE_ECH_KEYS)
        pin("LIVE_COUNT", KslConst.LIVE_COUNT, KSL_LIVE_COUNT)
        pin("UDP_GET_FD", KslConst.UDP_GET_FD, KSL_UDP_GET_FD)
        pin("UDP_GET_CAPS", KslConst.UDP_GET_CAPS, KSL_UDP_GET_CAPS)
        pin("UDP_GET_LOCAL", KslConst.UDP_GET_LOCAL, KSL_UDP_GET_LOCAL)
        pin("UDP_GET_ERROR", KslConst.UDP_GET_ERROR, KSL_UDP_GET_ERROR)
        pin("UDP_GET_STATS", KslConst.UDP_GET_STATS, KSL_UDP_GET_STATS)
        pin("UDP_GET_WAITS", KslConst.UDP_GET_WAITS, KSL_UDP_GET_WAITS)
        pin("UDP_GET_FD2", KslConst.UDP_GET_FD2, KSL_UDP_GET_FD2)
        pin("UDP_GET_LINK_LOCAL", KslConst.UDP_GET_LINK_LOCAL, KSL_UDP_GET_LINK_LOCAL)
        pin("UDP_MAX_BATCH", KslConst.UDP_MAX_BATCH, KSL_UDP_MAX_BATCH)
        pin("UDP_WAIT_MAX", KslConst.UDP_WAIT_MAX, KSL_UDP_WAIT_MAX)
        pin("ICMP_PTB_MAX", KslConst.ICMP_PTB_MAX, KSL_ICMP_PTB_MAX)
        pin("UDP_PTB_QUOTE", KslConst.UDP_PTB_QUOTE, KSL_UDP_PTB_QUOTE)
        pin("UNREACH_PORT", KslConst.UNREACH_PORT, KSL_UNREACH_PORT)
        pin("UNREACH_HOST", KslConst.UNREACH_HOST, KSL_UNREACH_HOST)
        pin("E_TRUNCATED", KslConst.E_TRUNCATED, KSL_E_TRUNCATED)
        pin("E_TOO_LATE", KslConst.E_TOO_LATE, KSL_E_TOO_LATE)
        pin("E_CRYPTO_LEVEL", KslConst.E_CRYPTO_LEVEL, KSL_E_CRYPTO_LEVEL)
        pin("E_BIND", KslConst.E_BIND, KSL_E_BIND)
        pin("E_NO_MEMORY", KslConst.E_NO_MEMORY, KSL_E_NO_MEMORY)
        pin("E_PIN_MISMATCH", KslConst.E_PIN_MISMATCH, KSL_E_PIN_MISMATCH)
        pin("PINS_LEAF", KslConst.PINS_LEAF, KSL_PINS_LEAF)
        pin("PINS_CHAIN", KslConst.PINS_CHAIN, KSL_PINS_CHAIN)
        pin("ABI_VERSION", KSL_ABI_VERSION, io.kuicksilver.native.cinterop.KSL_ABI_VERSION)
        assertTrue(mismatches.isEmpty(), mismatches.joinToString("\n"))
    }

    /** The comparison itself: a planted difference is reported, under its name (a pin that cannot fail pins nothing). */
    @Test fun negative_aPlantedDifferenceIsReported() {
        pin("PLANTED", KslConst.OK + 1, KSL_OK)
        pin("PLANTED_U", KslConst.E_BAD_ARG + 1, KSL_E_BAD_ARG)
        assertEquals(listOf("PLANTED: KslConst 1, ksl.h 0", "PLANTED_U: KslConst ${0xff0006}, ksl.h ${0xff0005}"), mismatches)
    }
}
