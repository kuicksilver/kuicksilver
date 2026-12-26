/* Copyright 2026 The Kuicksilver Authors
 * SPDX-License-Identifier: Apache-2.0 */
/* ksl: the C shim between Kuicksilver and OpenSSL 4.1 (ADR-0003, ADR-0019).
 *
 * Contract:
 *  - stable C ABI, KSL_ABI_VERSION bumps on any incompatible change;
 *  - no upcalls: OpenSSL callbacks only append to the session's event queue;
 *  - input buffers are copied and owned by ksl; a CRYPTO record handed to OpenSSL is never moved before release;
 *  - packet keys never leave native memory: callers get ksl_key handles;
 *  - errors: every call clears the OpenSSL error queue on entry and copies the error into the object,
 *    read it with ksl_ctx_last_error / ksl_ssl_last_error in the same ownership context;
 *  - one owner at a time per ksl_ssl / ksl_key; ksl_ctx is immutable after ksl_ctx_freeze.
 */
#ifndef KSL_H
#define KSL_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

/* 2: ksl_ssl_set replaces ksl_ssl_set_sni/ksl_ssl_set_verify_name; QUIC version selector */
#define KSL_ABI_VERSION 7u
/* 3: endpoint keys ksl_key_random / ksl_key_mac16 (and ksl_udp_*) */
/* 4: client sessions stay native (the session holds resumption secrets) — ksl_ssl_get1_session / ksl_session_free, ksl_ssl_set_session takes a handle,
   KSL_GET_SESSION (serialized session bytes) removed; ksl_ctx_set_session_context (a ticket resumes only under the trust configuration that issued it) */
/* 5: identity private keys stay native — ksl_pkey_new / ksl_pkey_free / ksl_ctx_set_identity_pkey (a parsed key shared by reference
   between contexts, so the caller keeps no DER copy of it) */
/* 6: 0-RTT — KSL_OPT_EARLY_DATA, KSL_SET_EARLY_CONTEXT, KSL_SET_EARLY_DATA, KSL_GET_EARLY_DATA; the 0-RTT secret arrives as KSL_EV_KEY at KSL_LEVEL_EARLY (ADR-0015);
   ksl_ctx_verify_chain (resumption re-verifies the cached chain, ADR-0011; added before 6 was published) */
/*    additive in 6 (ADR-0003): session ticket keys stay native — ksl_ctx_use_default_ticket_keys (generated and rotated in ksl),
   ksl_ticket_keys_register / ksl_ctx_use_ticket_keys (explicit keys copied in once, referred to by id) */
/* 7: ICMP hints for DPLPMTUD (ADR-0006) — ksl_udp_take_ptb (Packet Too Big read from the Linux error queue, IP_RECVERR with DF) and
   ksl_udp_emsgsize (sends the kernel refused as too large); a queued ICMP error no longer fails ksl_udp_recv. The one ABI bump of 0.3.0:
   later 0.3.0 additions go under 7; additive under 7: ksl_ctx_verify_chain_path (the path a re-verification built, for pins
   checked against it); ksl_chain_level and KSL_OPT_LEVEL_AFTER_PAUSE (the level on the
   path the platform built, T.5b); ksl_dns_query (the OS resolver for one record type, HTTPS records); KSL_EKEY_LB,
   ksl_key_lb, ksl_key_lb_dup, ksl_key_lb_derive and ksl_key_ecb16 (QUIC-LB connection IDs); ksl_udp_fd_df_probe and
   ksl_udp_fd_df_mode (DF in probe mode on a socket ksl did not open: the JVM's portable one); ksl_udp_sender (send-only clones
   of one UDP socket, one sender thread each); KSL_GET_RENEGOTIATION (the peer's TLS 1.2 renegotiation attempts, RFC 9113
   section 9.2.1); ksl_resolve, ksl_addr_info and ksl_nat64_synthesize (Happy Eyeballs, RFC 8305 sections 3, 4 and 7);
   certificate revocation (RFC 9325 section 7.5): KSL_OPT_REVOCATION, KSL_SET_OCSP_RESPONSE, KSL_GET_OCSP_STATUS,
   ksl_ocsp_check, ksl_ctx_set_crls; KSL_OPT_ALPN_POLICY (a TLS-over-TCP server's ALPN requirements, RFC 7301 section 3.2);
   ksl_ctx_set_groups and KSL_GET_GROUP (the key-exchange groups, RFC 9846 sections 4.3.7 and 4.3.8);
   KSL_OPT_CERT_COMPRESSION, KSL_GET_CERT_COMPRESSION and KSL_GET_CERT_COMPRESSORS (TLS certificate compression, RFC 8879;
   14 and 18, after the 13 of KSL_GET_GROUP and the 15 to 17 of ECH);
   ksl_icmp_ptb_build, ksl_icmp_open, ksl_icmp_send and ksl_icmp_close (a CONNECT-UDP proxy's ICMP Packet Too Big, RFC 9298
   section 6.1; new functions, no KSL_OPT or KSL_GET number); Encrypted Client Hello (RFC 9849, ADR-0019): KSL_OPT_ECH_GREASE,
   KSL_OPT_ECH_ALPN_PAD (16), KSL_SET_ECH_CONFIG_LIST, KSL_GET_ECH_STATUS, KSL_GET_ECH_RETRY_CONFIGS, KSL_GET_VERIFY_NAME,
   ksl_ech_config_list_check,
   ksl_ech_keys_new, ksl_ech_keys_free, ksl_ctx_set_ech_keys (15 to 17) and KSL_LIVE_ECH_KEYS (7; KSL_LIVE_COUNT is 8);
   ksl_udp_waiter_new, ksl_udp_wait, ksl_udp_waiter_wake and ksl_udp_waiter_free (one thread waits for many UDP sockets);
   KSL_GET_RECORD_LIMIT_NEAR (19); KSL_GET_HANDSHAKE_PLAINTEXT (20: a handshake given up while its caller may still write the
   alerts itself, RFC 9846 section 6.1); ksl_ctx_set_pins with KSL_E_PIN_MISMATCH and ksl_ssl_set_client_ca (pins, and a client
   CA replaced during the handshake, judged with the certificate, so that a refusal is an alert; RFC 9846 section 6.2);
   ksl_udp_refused (the datagrams the system refused, with the latest errno);
   KSL_UDP_GET_LINK_LOCAL (datagrams of peers the address format cannot name) */

/* return codes */
#define KSL_OK 0
#define KSL_WANT_READ 1
#define KSL_WANT_VERIFY 2
#define KSL_WANT_SNI 3
#define KSL_EOF 4
/* ksl_tcp_shutdown and ksl_tcp_write: what the call writes found no room in the pair; drain it, then call again (ABI 7, additive) */
#define KSL_WANT_WRITE 5
/* ksl_tcp_shutdown: a handshake message of the peer has arrived only in part, and OpenSSL sends nothing before its rest; call again
   once more of the peer's ciphertext was fed (ABI 7, additive) */
#define KSL_WANT_PEER 6
#define KSL_ERROR (-1)

/* roles, modes, options */
#define KSL_CLIENT 0
#define KSL_SERVER 1
#define KSL_MODE_QUIC 0
#define KSL_MODE_TCP 1
/* clang-format off */
#define KSL_VERIFY_NONE 0 /* client: no certificate verification (tests); a TLS 1.2 server without EMS is still refused before Finished */
/* clang-format on */
#define KSL_VERIFY_PAUSE 1
#define KSL_VERIFY_OPENSSL 2
#define KSL_CLIENT_CERT_NONE 0
#define KSL_CLIENT_CERT_OPTIONAL 1
#define KSL_CLIENT_CERT_REQUIRED 2
#define KSL_TLS1_2 0x0303
#define KSL_TLS1_3 0x0304

/* ksl_ctx_set_option keys */
#define KSL_OPT_VERIFY_MODE 1 /* KSL_VERIFY_* */
#define KSL_OPT_CLIENT_CERT 2 /* KSL_CLIENT_CERT_* (server only: KSL_E_BAD_ARG on a client context) */
#define KSL_OPT_MIN_VERSION 3 /* KSL_TLS1_2 | KSL_TLS1_3; QUIC contexts are always TLS 1.3 */
#define KSL_OPT_MAX_VERSION 4
/* clang-format off */
#define KSL_OPT_NUM_TICKETS 5 /* TLS 1.3 tickets sent automatically after the handshake (server); 0 also suppresses the in-handshake TLS 1.2 ticket (with ticket keys set) */
/* clang-format on */
#define KSL_OPT_KEYLOG 6          /* 1 = collect RFC 9850 lines, drained with KSL_GET_KEYLOG */
#define KSL_OPT_SNI_PAUSE 7       /* 1 = server pauses at ClientHello with KSL_WANT_SNI */
#define KSL_OPT_GENERIC_ALERTS 8  /* 1 = every verification failure is sent as handshake_failure (40) */
#define KSL_OPT_TICKET_LIFETIME 9 /* seconds a server-issued ticket stays valid */
/* clang-format off */
#define KSL_OPT_EARLY_DATA 10 /* server, 1 = QUIC sessions accept 0-RTT: tickets carry early_data, OpenSSL's cache-based anti-replay is off
                                      (SSL_OP_NO_ANTI_REPLAY; the transport keeps the replay register), and each hello needs KSL_SET_EARLY_DATA
                                      plus a matching KSL_SET_EARLY_CONTEXT; KSL_E_BAD_ARG on a client context */
#define KSL_OPT_LEVEL_AFTER_PAUSE 11 /* client, KSL_VERIFY_PAUSE (ABI 7, additive): 1 = the presented chain is not held to the security level
                                      before KSL_WANT_VERIFY; the caller holds the path its verifier built to it with ksl_chain_level before
                                      it accepts (TrustConfig.Platform: the platform's path, not every certificate the peer sent).
                                      KSL_E_BAD_ARG on a server context */
#define KSL_OPT_REVOCATION 12 /* client (ABI 7, additive): KSL_REVOCATION_*; asks for a stapled OCSP response (status_request, RFC 6066
                                      section 8) and checks it, where ksl's own verifier runs (KSL_VERIFY_OPENSSL) against the issuer that
                                      verifier trusted, on the pause path (KSL_VERIFY_PAUSE, once the caller's verifier said yes) against
                                      the presented certificate whose key signed the leaf (ksl_ocsp_check rules); a failed check ends the handshake with
                                      bad_certificate_status_response (113), the X509 error in ksl_ssl_last_error: CERT_REVOKED,
                                      OCSP_VERIFY_FAILED (does not verify, another certificate, outside its validity interval),
                                      OCSP_VERIFY_NEEDED (none sent) or OCSP_CERT_UNKNOWN ("unknown"); the last two only under
                                      KSL_REVOCATION_REQUIRE_STAPLED or for a leaf with the RFC 7633 status_request feature, on both
                                      paths. A leaf without an issuer to check against (a trust anchor itself, or sent without its issuer on
                                      the pause path) is not checked unless a staple is required (OCSP_VERIFY_NEEDED). KSL_E_BAD_ARG on a
                                      server context */
#define KSL_OPT_ALPN_POLICY 13 /* server (ABI 7, additive): KSL_ALPN_POLICY_*, applied to TCP sessions under this context (the base
                                      one, or the SNI override once applied) at every ClientHello, a second one after HelloRetryRequest
                                      included, and checked again when the handshake completes (no protocol negotiated: KSL_ERROR).
                                      A present ALPN extension is validated first, in both modes (RFC 7301 section 3.1: a non-empty
                                      list of non-empty names, lengths exact), else decode_error (50). KSL_E_BAD_ARG on a client
                                      context */
#define KSL_OPT_CERT_COMPRESSION 14 /* both roles (ABI 7, additive): 1 (the default) = TLS certificate compression (RFC 8879): the
                                      compress_certificate extension offers brotli, then zlib (a client in its ClientHello, a server
                                      in its CertificateRequest), a peer's CompressedCertificate in one of them is accepted, and our
                                      Certificate goes out compressed with the first of the peer's algorithms that is also ours; a
                                      server's chain is compressed once, at ksl_ctx_freeze (a chain no algorithm makes smaller goes out
                                      uncompressed), a client's certificate per handshake. TLS 1.3 only: a TLS 1.2 handshake ignores
                                      the extension. What a peer sends is held to OpenSSL's certificate list bound (100 KiB): an
                                      uncompressed_length above it (before anything is decompressed), an output of another length
                                      than uncompressed_length, or data that does not decompress: bad_certificate (42); brotli's
                                      decoder allocates at most 3 x uncompressed_length + 256 KiB; an algorithm we did not offer:
                                      illegal_parameter (47). brotli compresses at quality 9 at most. 0 = no extension, and a CompressedCertificate from the peer is an unexpected_message (10).
                                      Where brotli only decompresses (the bundled OpenSSL of Android and iOS, ADR-0025; probed once),
                                      a server's chain is compressed with zlib and a client's certificate is sent uncompressed.
                                      KSL_E_BAD_ARG for any other value */
#define KSL_OPT_ECH_GREASE 15 /* client (ABI 7, additive): 1 = a session without an ECH configuration sends a GREASE
                                      encrypted_client_hello extension in its ClientHello (RFC 9849 section 6.2.1: a random config_id,
                                      payload and enc of plausible sizes, a cipher suite drawn per handshake from those ksl offers with
                                      a real configuration), so that offering ECH does not stand out; the server's answer to it is
                                      checked and ignored, its retry_configs never reported (retry_configs that do not parse fail the
                                      handshake: decode_error, section 6.2.1). A session with a configuration
                                      (KSL_SET_ECH_CONFIG_LIST) offers that instead. Default 0. KSL_E_BAD_ARG on a server context */
#define KSL_OPT_ECH_ALPN_PAD 16 /* client (ABI 7, additive): the size in octets, with its 4-octet header, of the longest ALPN
                                       extension across the client's application profiles; the inner ClientHello of ECH (and a
                                       GREASE payload's length) pads its ALPN extension up to it (RFC 9849 section 6.1.3), so the
                                       profile does not show in the payload length. 0 (the default) pads none; 0 to 65541.
                                       Sessions made afterwards take it (the seventh carried patch of ADR-0019). KSL_E_BAD_ARG on a
                                       server context or out of range, KSL_E_NOT_SUPPORTED in a build without ECH */
/* clang-format on */
#define KSL_ALPN_POLICY_OPEN 0     /* the default: a ClientHello without ALPN completes without it */
#define KSL_ALPN_POLICY_REQUIRED 1 /* a ClientHello without the ALPN extension: no_application_protocol (120) */
#define KSL_ALPN_POLICY_REFUSE                                                                                         \
    2                        /* no protocol is served over TCP: every ClientHello gets no_application_protocol (120) */
#define KSL_REVOCATION_OFF 0 /* no status_request */
#define KSL_REVOCATION_STAPLED_IF_PRESENT 1 /* a stapled response must pass; none, or "unknown", passes */
#define KSL_REVOCATION_REQUIRE_STAPLED 2    /* a stapled response saying "good" is required */

/* ksl_ssl_get keys */
#define KSL_GET_ALPN 1    /* negotiated protocol, bytes */
#define KSL_GET_VERSION 2 /* 2 bytes big-endian: 0x0303 / 0x0304 */
/* 3: was KSL_GET_SESSION (serialized session, ABI <= 3); sessions are ksl_session handles now (ksl_ssl_get1_session) */
#define KSL_GET_CHANNEL_BINDING 4 /* RFC 9266 tls-exporter, 32 bytes */
#define KSL_GET_KEYLOG 5          /* drains collected keylog lines (only with KSL_OPT_KEYLOG) */
#define KSL_GET_SESSION_REUSED 6  /* 1 byte: 1 if the handshake resumed a session */
#define KSL_GET_EMS 7             /* 1 byte: 1 if extended master secret was used (TLS 1.2) */
#define KSL_GET_QUIC_VERSION 8    /* 4 bytes big-endian: negotiated (server, RFC 9368) or set (client) QUIC version */
/* clang-format off */
#define KSL_GET_EARLY_DATA 9 /* 1 byte: 0 not attempted, 1 rejected, 2 accepted (final once EncryptedExtensions is sent / received) */
#define KSL_GET_QUIC_PENDING 10 /* 16 bytes: per level 0..3, 4 bytes big-endian, CRYPTO bytes provided and not yet read by TLS */
#define KSL_GET_RENEGOTIATION 11 /* TCP, 1 byte: 1 once the peer attempted a TLS 1.2 renegotiation on the established session (a
                                      server's HelloRequest, a client's ClientHello), which OpenSSL refused with a no_renegotiation
                                      warning; the session goes on. RFC 9113 section 9.2.1 makes it a connection error on HTTP/2.
                                      The ksl_tcp_read that refused it stops there (KSL_OK, nothing read). Additive in ABI 7 */
#define KSL_GET_OCSP_STATUS 12 /* client, 9 bytes: the KSL_OCSP_* of the stapled response the handshake accepted (KSL_OCSP_GOOD or
                                      KSL_OCSP_UNKNOWN), 0xff when none was checked, then 8 bytes big-endian: the epoch second until which
                                      that response is fresh (its nextUpdate plus 5 minutes of clock skew), 0 with none. Additive in ABI 7 */
#define KSL_GET_GROUP 13 /* 2 bytes big-endian: the IANA code point of the key-exchange group the handshake used (RFC 9846 section
                                      4.3.7), once the ServerHello is sent or read; 0 bytes before, and for a handshake without key
                                      exchange: a TLS 1.2 abbreviated (resumed) handshake, a TLS 1.3 psk_ke resumption (which ksl
                                      never allows). Additive in ABI 7 */
#define KSL_GET_CERT_COMPRESSION 14 /* 2 bytes big-endian: the algorithm of the CompressedCertificate (RFC 8879) the peer sent its
                                      certificate in (1 zlib, 2 brotli), 0 when it came as a plain Certificate or has not come (a
                                      server: no client certificate). Additive in ABI 7 */
#define KSL_GET_ECH_STATUS 15 /* 1 byte, KSL_ECH_*: the session's Encrypted Client Hello outcome (RFC 9849); readable after the
                                      handshake failed too. Additive in ABI 7 */
#define KSL_GET_ECH_RETRY_CONFIGS 16 /* client: the ECHConfigList the server sent in retry_configs when it rejected this session's ECH
                                      (KSL_ECH_REJECTED: the outer handshake was authenticated for the public_name, RFC 9849 section
                                      6.1.6), with only the ECHConfigs this OpenSSL can use (ksl_ech_config_list_check); 0 bytes in every
                                      other state, GREASE included (section 6.2.1). Readable after the failure. Additive in ABI 7 */
#define KSL_GET_VERIFY_NAME 17 /* client: the DNS name or IP literal the server certificate is checked against at this moment: the
                                      verify name, or once the server rejected ECH, the ECHConfig's public_name (RFC 9849 section
                                      6.1.7). The paused path (KSL_WANT_VERIFY) checks this name, never the configured one. Additive
                                      in ABI 7 */
#define KSL_GET_CERT_COMPRESSORS 18 /* 1 byte, the same for every session: the algorithms this OpenSSL compresses certificates with,
                                      bit 0 zlib, bit 1 brotli (RFC 8879). A build with either decompresses both; the bundled
                                      OpenSSL of Android and iOS compresses with zlib only (ADR-0025). Additive in ABI 7 */
#define KSL_GET_HANDSHAKE_PLAINTEXT 20 /* 1 byte, TCP: 1 while the handshake runs, no record is half written and what this side writes
                                      is not protected yet (before a TLS 1.3 server's ServerHello, before a TLS 1.3 client has read
                                      it, before a TLS 1.2 side's ChangeCipherSpec), else 0. A caller that gives the handshake up
                                      then writes its alerts itself, as plaintext records behind what ksl_tcp_drain gave: OpenSSL
                                      has no call that sends one (SSL_shutdown refuses during a handshake). Additive in ABI 7 */
#define KSL_GET_RECORD_LIMIT_NEAR 19 /* TCP, 1 byte: 1 once the sending keys have written 7/8 of the records they may protect and no
                                      KeyUpdate can replace them (TLS 1.2): the session will end at the limit (ksl_tcp_write), so the
                                      caller winds the connection down now, while what runs on it can still finish (RFC 9325 section
                                      4.4: "approaching CL"). Additive in ABI 7 */
/* clang-format on */
/* KSL_GET_ECH_STATUS values */
#define KSL_ECH_NONE                                                                                                   \
    0 /* no ECH: none configured and no GREASE (client); a ClientHello without the extension (server) */
#define KSL_ECH_ACCEPTED                                                                                               \
    1 /* the server accepted it: the handshake runs on the inner ClientHello (the real server name) */
#define KSL_ECH_GREASE 2 /* client: GREASE was sent (RFC 9849 section 6.2.1); nothing was hidden */
/* clang-format off */
#define KSL_ECH_REJECTED 3 /* client: the server rejected it; the outer handshake was authenticated for the ECHConfig's public_name and
                              the client ended it with ech_required (121; QUIC CRYPTO_ERROR 0x179), as RFC 9849 section 6.1.6 requires,
                              so nothing of the session reached the application; KSL_GET_ECH_RETRY_CONFIGS has the server's new
                              configurations, or none ("securely disabled", section 6.1.6). Never when the server resumed a session
                              in the outer handshake (section 6.1.2), sent retry_configs that do not parse (section 6.1.6), or sent
                              ECHConfigs of version 0xfe0d none of which is usable (replaced, so not "securely disabled", and nothing
                              to retry with; section 6.1.6): those
                              are KSL_ECH_OFFERED, the handshake failed with that error (illegal_parameter or decode_error, sent by
                              the patched OpenSSL of ADR-0019 before any ech_required). Server: the ClientHello carried an ECH
                              extension this server did not decrypt (another key, or GREASE); it answered with retry_configs */
#define KSL_ECH_OFFERED 4  /* client: offered, and neither accepted nor rejected with an authenticated outer handshake: the ServerHello
                              has not come yet, or the handshake failed first (a certificate not valid for the public_name: then the
                              failure is that certificate's, and no retry configuration is reported), or a rejection RFC 9849 has
                              the client fail instead (KSL_ECH_REJECTED). An accepted ECH whose EncryptedExtensions carry
                              retry_configs is KSL_ECH_ACCEPTED in a session that failed (section 5: unsupported_extension) */
/* clang-format on */

/* ksl_ssl_set keys */
#define KSL_SET_SNI 1         /* data = host name, ASCII */
#define KSL_SET_VERIFY_NAME 2 /* data = DNS-ID or IP literal; required for verifying clients */
/* clang-format off */
#define KSL_SET_QUIC_VERSION 3 /* data = 4-byte big-endian QUIC version (0x00000001 | 0x6b3343cf): labels for Handshake/1-RTT keys (RFC 9369 3.3);
                                      unknown -> KSL_E_BAD_ARG, after Handshake keys exist -> KSL_E_TOO_LATE */
#define KSL_SET_EARLY_CONTEXT 4 /* server, 1..64 bytes before the first drive: written into every ticket this session issues; a resumed ticket
                                      whose stored context differs gets no early data (RFC 9001 section 4.6.3). Every server ticket also
                                      carries the QUIC version of its connection (the negotiated one); a ticket of another version than
                                      the client's original one is not resumed (RFC 9369 section 5) */
#define KSL_SET_EARLY_DATA 5 /* 1 byte before the first drive. Client: 1 = send 0-RTT with the session set by ksl_ssl_set_session
                                      (KSL_E_NOT_SUPPORTED when its ticket does not allow early data). Server: 1 = the transport admits early
                                      data for this hello (replay register), 0 = refuse; KSL_E_NOT_SUPPORTED without KSL_OPT_EARLY_DATA */
#define KSL_SET_OCSP_RESPONSE 6 /* server, before the first drive or during the SNI pause (KSL_WANT_SNI: the response for the
                                      override's identity), empty to clear: a DER OCSPResponse (RFC 6960) to staple when the client sends
                                      status_request; copied; at most 2^24-5 bytes, and over TLS 1.3 only up to 65527 (the
                                      CertificateEntry's extensions; larger: not stapled there). Sent only when it is for the leaf the handshake presents (the issuer: the
                                      certificate of the configured chain that issued it), verifies, and is inside its validity interval
                                      at that moment (ksl_ocsp_check rules); otherwise nothing is stapled. Additive in ABI 7 */
#define KSL_SET_ISSUER_CANDIDATE 7 /* client, before KSL_WANT_VERIFY is resumed (ABI 7, additive): a DER certificate the caller's verifier
                                      put right above the leaf in the path it built (the platform's issuer, perhaps fetched by AIA), the
                                      first candidate for the issuer a stapled OCSP response is checked against on the pause path; it is
                                      used only when it named the leaf's issuer, its key verifies the leaf's signature and that key is not
                                      the leaf's own, as every presented candidate (KSL_OPT_REVOCATION). KSL_E_BAD_ARG on a server or for
                                      anything but one DER certificate */
#define KSL_SET_ECH_CONFIG_LIST 15 /* client, before the handshake starts, once (ABI 7, additive): an ECHConfigList (RFC 9849
                                      section 4, the value of an HTTPS record's ech parameter, RFC 9848) in binary. Only its usable
                                      ECHConfigs are kept (ksl_ech_config_list_check); the ClientHello then carries ECH with one of them:
                                      the outer ClientHello names its public_name, the inner one the SNI of KSL_SET_SNI. KSL_E_BAD_ARG when
                                      the list does not parse, on a server, with an IP literal as the verify name, or on a session that verifies nothing
                                      (KSL_VERIFY_NONE: a rejection needs an authenticated outer handshake, section 6.1.6); KSL_E_NOT_SUPPORTED
                                      when no ECHConfig is usable, when the context allows TLS 1.2 (KSL_OPT_MIN_VERSION KSL_TLS1_2: the
                                      context then has ksl_tcp_abort's ClientHello extension, which OpenSSL 4.1 cannot combine with
                                      ECH; ADR-0019), or in a build without ECH; KSL_E_TOO_LATE once the handshake started or a list was
                                      set. A rejected ECH ends the handshake with ech_required (KSL_GET_ECH_STATUS). Once the handshake started, the
                                      session's KSL_SET_VERIFY_NAME is KSL_E_TOO_LATE (after a rejection the outer handshake is checked
                                      against the public_name) */
/* clang-format on */

/* ksl_ssl_get_peer_chain selector */
#define KSL_CHAIN_PRESENTED 0 /* as sent by the peer: leaf first (available during the pause) */
#define KSL_CHAIN_VALIDATED 1 /* as built by the OpenSSL verifier (KSL_VERIFY_OPENSSL only) */

/* AEADs, hashes, signature algorithms */
#define KSL_AEAD_AES_128_GCM 1
#define KSL_AEAD_AES_256_GCM 2
#define KSL_AEAD_CHACHA20_POLY1305 3
#define KSL_HASH_SHA256 1
#define KSL_HASH_SHA384 2
#define KSL_SIG_ECDSA_P256 1
#define KSL_SIG_ED25519 2
#define KSL_DIR_READ 0
#define KSL_DIR_WRITE 1

/* QUIC encryption levels (OSSL_RECORD_PROTECTION_LEVEL_*) and event types */
#define KSL_LEVEL_INITIAL 0
#define KSL_LEVEL_EARLY 1
#define KSL_LEVEL_HANDSHAKE 2
#define KSL_LEVEL_APPLICATION 3
#define KSL_EV_CRYPTO_SEND 1      /* buf/len: CRYPTO bytes for `level` */
#define KSL_EV_KEY 2              /* key: handle for `level`/`direction`, aead set; ownership moves to the caller */
#define KSL_EV_TRANSPORT_PARAMS 3 /* buf/len: peer transport parameters, once per session */
#define KSL_EV_HANDSHAKE_DONE 4

/* ksl's own error codes: packed = (lib 0xff << 16) | reason */
#define KSL_E_NO_VERIFY_NAME 0xff0001u
#define KSL_E_SERVER_PAUSE_FORBIDDEN 0xff0002u
#define KSL_E_NOT_PAUSED 0xff0003u
#define KSL_E_CTX_FROZEN 0xff0004u
#define KSL_E_BAD_ARG 0xff0005u
#define KSL_E_HOSTNAME_MISMATCH 0xff0006u
#define KSL_E_EMS_REQUIRED 0xff0007u
#define KSL_E_NOT_SUPPORTED 0xff0008u
#define KSL_E_TRUNCATED 0xff0009u
#define KSL_E_TOO_LATE 0xff000au /* the setting cannot change at this stage of the handshake */
/* clang-format off */
#define KSL_E_CRYPTO_LEVEL 0xff000bu /* ksl_quic_provide: a level TLS no longer reads (RFC 9001 4.1.3) or more than
                                         KSL_QUIC_LEVEL_MAX unread bytes at one level */
#define KSL_E_BIND 0xff000cu /* ksl_udp_open: the bind was refused (a port in use, an address not on this host); additive
                                         in ABI 7 */
#define KSL_E_NO_MEMORY 0xff000du /* ksl_udp_open, ksl_udp_sender, ksl_ctx_set_ech_keys: an allocation failed (the object, its scratch, a mutex), or a lock could not be taken; additive in ABI 7
                 (ksl_udp_open answered KSL_E_BAD_ARG for it before) */
#define KSL_E_PIN_MISMATCH 0xff000eu /* ksl_drive: the certificate passed, and no pin of ksl_ctx_set_pins matches its chain
                                         (KSL_CHAIN_VALIDATED holds the chain judged); additive in ABI 7 */
/* clang-format on */

typedef struct ksl_ctx ksl_ctx;
typedef struct ksl_ssl ksl_ssl;
typedef struct ksl_key ksl_key;
typedef struct ksl_pkey
    ksl_pkey; /* a parsed private key (EVP_PKEY, reference counted); the key bytes never leave ksl */
typedef struct ksl_session
    ksl_session; /* a client's resumable TLS session (ticket + resumption secret); never serialized out of ksl */

typedef struct ksl_event {
    int32_t type, level, direction, aead;
    const uint8_t *buf; /* valid until the next ksl_quic_next_event */
    size_t len;
    ksl_key *key; /* KSL_EV_KEY only */
} ksl_event;

typedef struct ksl_client_hello {
    const uint8_t *sni;
    size_t sni_len; /* host name without the type/length prefix, or NULL */
    const uint8_t *alpn;
    size_t alpn_len; /* ALPN protocol list in wire format */
    const uint8_t *sig_algs;
    size_t sig_algs_len; /* signature_algorithms list in wire format */
} ksl_client_hello;

/* --- library --- */
/* ksl_init return codes beyond KSL_OK (system-OpenSSL builds, Linux only) */
#define KSL_INIT_VERSION (-2)        /* OpenSSL < 3.5 or 4.x */
#define KSL_INIT_MISSING_SYMBOL (-3) /* no SSL_set_quic_tls_cbs */
#define KSL_INIT_KEYLOG_ENV (-4)     /* SSLKEYLOGFILE set with a system libssl: refused */
int ksl_init(void);                  /* idempotent */
/* Nanoseconds on a clock that is never stepped (neither NTP nor a user moves it) and goes on while the host sleeps, from an
 * arbitrary origin: CLOCK_BOOTTIME on Linux and Android, mach_continuous_time on Apple, QueryPerformanceCounter on Windows.
 * Needs no ksl_init. -1 when the host has no such clock (a Linux before 2.6.39). */
int64_t ksl_boot_nanos(void);
const char *ksl_version(void); /* "ksl abi 7 / OpenSSL 4.1.1 ..." */
uint32_t ksl_abi_version(void);
/* Live-object counters, process-wide (soak and churn tests; additive in ABI 6, see ADR-0003): objects ksl made and has not
 * freed yet. A handle-reference counter (pkey, session) counts the references ksl handed out and the caller has not dropped;
 * references OpenSSL keeps inside a context or a session are not counted. Relaxed atomics: a snapshot, not a barrier. */
#define KSL_LIVE_CTX 0     /* ksl_ctx */
#define KSL_LIVE_SSL 1     /* ksl_ssl */
#define KSL_LIVE_KEY 2     /* ksl_key: packet keys (KSL_EV_KEY handles included), token and reset keys */
#define KSL_LIVE_PKEY 3    /* ksl_pkey references from ksl_pkey_new not yet dropped with ksl_pkey_free */
#define KSL_LIVE_SESSION 4 /* ksl_session references from ksl_ssl_get1_session not yet dropped with ksl_session_free */
#define KSL_LIVE_UDP 5     /* ksl_udp objects opened and not closed */
/* clang-format off */
#define KSL_LIVE_WAKE 6 /* wake descriptors those ksl_udp objects and the ksl_udp_waiter ones hold: pipe ends (Linux, Apple) or wake sockets (Windows) */
#define KSL_LIVE_ECH_KEYS 7 /* ksl_ech_keys handles from ksl_ech_keys_new not yet dropped with ksl_ech_keys_free (ABI 7, additive;
                               a context's own reference is not counted) */
/* clang-format on */
#define KSL_LIVE_COUNT 8
int ksl_live_objects(int64_t *out,
                     size_t n); /* writes the first min(n, KSL_LIVE_COUNT) counters; returns KSL_LIVE_COUNT */

/* --- context (immutable after freeze) --- */
ksl_ctx *ksl_ctx_new(int role);
void ksl_ctx_free(ksl_ctx *);
int ksl_ctx_set_alpn(ksl_ctx *, const uint8_t *wire, size_t len);
/* chain: concatenation of (uint32 big-endian length || DER), leaf first, each entry exactly one DER certificate (bytes after it
   refuse the chain); key: PKCS#8 DER */
int ksl_ctx_set_identity(ksl_ctx *, const uint8_t *chain, size_t chain_len, const uint8_t *key_der, size_t key_len);
/* the same with a parsed key: the context takes its own reference, so the caller may free its handle right after */
int ksl_ctx_set_identity_pkey(ksl_ctx *, const uint8_t *chain, size_t chain_len, ksl_pkey *key);
ksl_pkey *ksl_pkey_new(const uint8_t *der,
                       size_t len); /* PKCS#8 (or traditional) DER; NULL if it is not one key with nothing after it */
void ksl_pkey_free(ksl_pkey *);     /* drops one reference; the last one frees and cleanses the key */
int ksl_ctx_set_roots(ksl_ctx *, const uint8_t *roots, size_t roots_len); /* same framing; empty = system store */
/* NULL keeps a list. A TLS 1.2 list must name ECDHE suites with RSA or ECDSA and an AEAD of 128 bits or more only (RFC 10015, RFC
   9325 section 4.1), else KSL_E_BAD_ARG; a refused call changes nothing (ABI 7) */
int ksl_ctx_set_ciphers(ksl_ctx *, const char *tls13_suites, const char *tls12_list);
int ksl_ctx_set_ticket_keys(ksl_ctx *, const uint8_t *keys,
                            size_t n); /* n x 80 bytes: name16 | aes32 | hmac32; first encrypts */
/* Session ticket keys that never leave ksl (threat model 3.7). The process-wide generated keys: the context uses the current key
   (encrypts) and the previous one (decrypts); they rotate when the current one is rotate_seconds old (wall clock). The context
   copies no key: it looks them up at every ticket, so they rotate under a context that serves a server for its whole life
   (since 0.3.0, ABI 7; before, the context kept the keys of the moment of this call). A rotation needs fresh randomness: when it
   fails, the ticket being encrypted fails (OpenSSL then fails the NewSessionTicket), where before this call failed. The keys are
   process-wide: contexts with different periods share them, and the shortest period in use sets the pace. */
int ksl_ctx_use_default_ticket_keys(ksl_ctx *, uint32_t rotate_seconds);
/* Explicit keys (n x 80 bytes, 1..64), copied once for the life of the process; the caller wipes its copy. Returns an id > 0 for
   ksl_ctx_use_ticket_keys (the same id for the same keys), KSL_ERROR when invalid or when 1024 distinct sets exist. A key with a
   16-byte block of zeros is invalid, here and in ksl_ctx_set_ticket_keys: the array was wiped, or filled in part. So is a
   set with two keys of one name: a ticket finds its key by name. */
int ksl_ticket_keys_register(const uint8_t *keys, size_t n);
int ksl_ctx_use_ticket_keys(ksl_ctx *, int id);
int ksl_ctx_set_session_context(
    ksl_ctx *, const uint8_t *sid_ctx,
    size_t len); /* server, 1..32 bytes: a session (ticket) resumes only under the same context (default "ksl") */
int ksl_ctx_set_option(ksl_ctx *, int option, int value);
/* The key-exchange groups (additive under ABI 7; RFC 9846 sections 4.3.7 and 4.3.8): `list` names them most preferred first,
   separated by ':', each one of X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, X448, secp256r1, secp384r1 and
   secp521r1 (case does not matter), each at most once. A client sends them in this order in supported_groups, and key shares in
   its first ClientHello for the groups marked '*' (1 to 4 of them; none marked: the first group). A server takes no '*': among the
   groups the client sent a key share for, it takes the first of its list; with none of them, it answers with a HelloRetryRequest
   for the first of its list the client supports (RFC 9846 section 4.2.1); with no group in common, handshake_failure. TLS 1.2
   takes the elliptic curves of the list in the same order, and there the list also names the curves of the peer's ECDSA
   certificates an endpoint accepts (RFC 8422 section 5.1): a client without P-256 refuses a P-256 server certificate with
   handshake_failure, and OpenSSL holds a client certificate to a server's own list the same way (tls12_check_peer_sigalg):
   a server without P-256 refuses a P-256 client certificate with illegal_parameter. KSL_E_BAD_ARG for NULL, an empty list or name, an unknown name, a
   duplicate, any other syntax of OpenSSL's group lists, a '*' on a server or more than 4 of them, and KSL_E_NOT_SUPPORTED for a
   group this OpenSSL does not provide; a refused call changes nothing. The default: X25519MLKEM768, X25519, secp256r1, X448,
   secp384r1, secp521r1, a client sending shares for the first two. */
int ksl_ctx_set_groups(ksl_ctx *, const char *list);
int ksl_ctx_freeze(ksl_ctx *);
/* Verifies a peer chain kept from an earlier handshake (framed as for ksl_ctx_set_roots, leaf first) again, as that handshake did: this
   context's trust store and verify parameters, the purpose of the peer's role, and on a client the reference identifier `name` (DNS-ID
   or IP literal). `at`: seconds since the epoch, 0 for now. KSL_OK, or KSL_ERROR with *x509_err = X509_V_ERR_* (0 when the input was
   unusable); writes nothing into the context, so it is safe on a frozen context from any thread. Resumption re-checks trust with it
   (ADR-0011). */
int ksl_ctx_verify_chain(ksl_ctx *, const uint8_t *chain, size_t chain_len, const char *name, int64_t at,
                         int *x509_err);
/* ksl_ctx_verify_chain that also hands out the path the verifier built (leaf first, its trust anchor last), framed as for
   ksl_ctx_set_roots: on KSL_OK *path_len is the framed length, and the path is written to `path` when `cap` holds it (call again
   with a larger buffer otherwise). Both run OpenSSL's security level of the context on the path (auth level, as a handshake does:
   ssl_cert.c ssl_verify_internal). Safe on a frozen context from any thread (ABI 7, additive). */
int ksl_ctx_verify_chain_path(ksl_ctx *, const uint8_t *chain, size_t chain_len, const char *name, int64_t at,
                              int *x509_err, uint8_t *path, size_t cap, size_t *path_len);
int ksl_ctx_last_error(ksl_ctx *, uint32_t *packed, char *buf, size_t len);
/* OpenSSL's security level (the default, OPENSSL_TLS_SECURITY_LEVEL, 2: 112 bits; a ksl client context never changes it) on a
   chain framed as for ksl_ctx_set_roots, leaf first. built = 1: the path a verifier built, its trust anchor last, checked as
   X509_verify_cert checks its own path (x509_vfy.c check_auth_level): every key, every signature but the anchor's. built = 0:
   the chain as the peer sent it, checked as before KSL_WANT_VERIFY. Returns X509_V_OK (0), the X509_V_ERR_* of the first weak
   key or signature (EE_KEY_TOO_SMALL, CA_KEY_TOO_SMALL, CA_MD_TOO_WEAK, CERT_CHAIN_TOO_LONG), or -1 when the input holds no
   certificate or does not parse. Touches no context: safe from any thread (ABI 7, additive). */
int ksl_chain_level(const uint8_t *chain, size_t chain_len, int built);

/* --- certificate revocation (additive under ABI 7; RFC 9325 section 7.5) --- */
#define KSL_OCSP_GOOD 0
#define KSL_OCSP_REVOKED 1
#define KSL_OCSP_UNKNOWN 2
#define KSL_OCSP_INVALID                                                                                               \
    3 /* not a successful basic response, a bad signature, a signer not authorized for the issuer */
#define KSL_OCSP_MISMATCH 4 /* no single response for this certificate */
#define KSL_OCSP_STALE 5    /* outside its validity interval at `at` */
/* Checks one DER OCSPResponse for the first certificate of `chain` (framed as for ksl_ctx_set_roots) issued by the second, as RFC
   6960 section 3.2 says: the certID (under the response's hash) names that certificate and issuer, the signature verifies, the
   signer is the issuer's key or a delegated responder the issuer signed with id-kp-OCSPSigning, valid at `at`, without an
   unknown critical extension and at OpenSSL's security level (section 4.2.2.2), thisUpdate is at most 5 minutes after `at`, and nextUpdate (thisUpdate + 1 day without one) at most 5 minutes
   before. `at`: epoch seconds, 0 for now. Returns a KSL_OCSP_* (the certificate's status only when the response passes; then
   *valid_until is nextUpdate + 5 minutes, else 0), or KSL_ERROR when the chain holds fewer than two certificates or does not
   parse. Touches no context: safe from any thread. */
int ksl_ocsp_check(const uint8_t *resp, size_t resp_len, const uint8_t *chain, size_t chain_len, int64_t at,
                   int64_t *valid_until);
/* Adds CRLs (framed as for ksl_ctx_set_roots, each one DER CertificateList) to the context's own trust store, before freeze and
   after ksl_ctx_set_roots with certificates (KSL_E_BAD_ARG on the system store). Every certificate on a verified path is then
   checked against the CRL of its issuer (X509_V_FLAG_CRL_CHECK_ALL), in handshakes and in ksl_ctx_verify_chain alike: revoked
   fails (X509_V_ERR_CERT_REVOKED), so does a CRL that is expired, not yet valid or does not verify; a certificate whose issuer
   has no configured CRL is not checked, while one whose issuer has a configured CRL that does not cover it fails (a distribution
   point it does not name: X509_V_ERR_DIFFERENT_CRL_SCOPE; a CRL OpenSSL cannot use for it: X509_V_ERR_UNABLE_TO_GET_CRL). So does a
   certificate whose issuer has a configured CRL that cannot be verified because that issuer is not among the roots or the
   path (AnchoredCa roots = [an intermediate] with the root's CRL configured: the intermediate fails, fail closed). A trust anchor
   that is not self-signed is itself checked against its issuer's configured CRL (ksl does it: OpenSSL 4 checks a partial
   chain only below its anchor; ADR-0019). A list that does not parse, or holds a delta, indirect or
   reason-limited CRL or an issuingDistributionPoint that does not decode, is refused whole (KSL_E_BAD_ARG). On a client the
   CRLs also apply to a delegated OCSP responder (ksl_ocsp_check rules). */
int ksl_ctx_set_crls(ksl_ctx *, const uint8_t *crls, size_t crls_len);
/* The pins of the peer's certificate, before freeze (ABI 7, additive; a second call replaces the first's): len / 32 SHA-256
   digests of a SubjectPublicKeyInfo (ksl_spki_sha256), of which the leaf's (KSL_PINS_LEAF) or any certificate's of the validated
   path (KSL_PINS_CHAIN) must be one. They are judged where OpenSSL verifies the certificate (KSL_VERIFY_OPENSSL, a server's
   client certificates), after trust, name and purpose, so the peer gets bad_certificate (42; handshake_failure with
   KSL_OPT_GENERIC_ALERTS) before this side's handshake completes, and ksl_drive fails with KSL_E_PIN_MISMATCH. A TLS 1.3 client's
   own handshake is complete by then, since the server's Finished precedes the client's certificate. Not judged: under
   KSL_VERIFY_PAUSE (the caller's verdict includes its pins); on a resumption, which carries no certificate (a client checks the
   chain it kept before it offers the session; a server resumes a ticket only under the trust it was issued under, see
   KSL_OPT_NUM_TICKETS); for the certificate of a server that rejected Encrypted Client Hello, which is the public_name's (the
   handshake then ends with ech_required). KSL_E_BAD_ARG for no pin, a length that is no multiple of 32 or another scope. */
#define KSL_PINS_LEAF 1
#define KSL_PINS_CHAIN 2
int ksl_ctx_set_pins(ksl_ctx *, const uint8_t *pins, size_t len, int scope);

/* --- Encrypted Client Hello (additive under ABI 7; RFC 9849, ADR-0019) --- */
/* Checks an ECHConfigList (binary, RFC 9849 section 4: a 2-byte length and the ECHConfigs) as a client would use it: the ECHConfigs this
   OpenSSL can use, in their order, are written to out (as an ECHConfigList). An ECHConfig is ignored, as the RFC requires, when its
   version is not 0xfe0d, its KEM or every cipher suite is unsupported, it has an unsupported mandatory extension (section 4.2), or its
   public_name is not a DNS name or could be read as an IPv4 address (section 6.1.7). KSL_OK: *out_len is the length written, 0 when
   the list parses but holds nothing usable (or the build has no ECH). KSL_ERROR: the list does not parse (*out_len 0: a length that
   does not match, an empty list, an ECHConfig that does not fit, more than 65537 bytes; or out of memory, never reported as
   nothing usable), or out is too small (*out_len the size needed). Touches no
   context: safe from any thread. */
int ksl_ech_config_list_check(const uint8_t *list, size_t len, uint8_t *out, size_t cap, size_t *out_len);
/* A server's ECH keys, parsed once and kept in ksl (the private keys never leave it): framed as (uint32 big-endian length || entry)*,
   1 to 16 entries, each a flags byte (bit 0: this key's ECHConfig goes into retry_configs) and the key's PEM as OpenSSL writes it (a
   PKCS#8 PRIVATE KEY and the ECHCONFIG block of its ECHConfigList; `openssl ech -public_name <name>` makes one), at least one of
   them for retry_configs. NULL when the set does not read (msg says why). Reference counted: ksl_ech_keys_free drops one reference,
   the last one frees the keys. Immutable: safe to share between contexts and threads. */
typedef struct ksl_ech_keys ksl_ech_keys;
ksl_ech_keys *ksl_ech_keys_new(const uint8_t *keys, size_t len, char *msg, size_t msglen);
void ksl_ech_keys_free(ksl_ech_keys *);
/* Server: the keys sessions made from now on decrypt with (shared mode, RFC 9849 section 7.1); the context takes its own reference, NULL
   removes them. Also on a frozen context: the one setting that changes there, for rotation (a session made before keeps the keys it
   was made with; the caller keeps an old key in the set while clients may still hold its ECHConfig). KSL_E_BAD_ARG on a client
   context, KSL_E_NOT_SUPPORTED in a build without ECH. */
int ksl_ctx_set_ech_keys(ksl_ctx *, ksl_ech_keys *keys);

/* --- session (QUIC or TCP) --- */
ksl_ssl *ksl_ssl_new(ksl_ctx *, int mode);
void ksl_ssl_free(ksl_ssl *);
int ksl_ssl_set(ksl_ssl *, int what, const uint8_t *data, size_t len); /* KSL_SET_* */
int ksl_ssl_get(ksl_ssl *, int what, uint8_t *out, size_t cap, size_t *len);
int ksl_ssl_get_peer_chain(
    ksl_ssl *, int which, int idx, uint8_t *out, size_t cap,
    size_t *len); /* idx -1 -> count; on a resumed session both selectors yield the peer leaf stored in the session */
int ksl_ssl_verify_resume(ksl_ssl *, int accept, int alert); /* after KSL_WANT_VERIFY */
int ksl_ssl_client_hello(ksl_ssl *, ksl_client_hello *out);  /* during KSL_WANT_SNI */
int ksl_ssl_sni_resume(
    ksl_ssl *, ksl_ctx *override_or_null,
    int alert); /* after KSL_WANT_SNI; the override is a server context (KSL_E_BAD_ARG otherwise); a nonzero
                                      alert ends the handshake with it (missing_extension, 109, once TLS 1.3 is chosen); on a QUIC
                                      session the override keeps TLS 1.3, no middlebox compatibility mode and the session's 0-RTT
                                      sentinel (0 for an override without KSL_OPT_EARLY_DATA) */
/* Server, during the handshake, between two calls of ksl_drive: the client CA of the session's context (or its SNI override's)
   was replaced, and now is a context with the current one. A client's certificate must then pass under both, roots, CRLs and pins
   (on the path built under now), or it is refused with the alert of now's reason; a ticket is not resumed, so that a full
   handshake runs. now stays the caller's and must outlive the handshake; a later call replaces it, NULL takes it away. It says
   nothing of a certificate verified before the call. KSL_E_BAD_ARG for a client's session or context (ABI 7, additive). */
int ksl_ssl_set_client_ca(ksl_ssl *, ksl_ctx *now_or_null);
int ksl_ssl_export_keying_material(ksl_ssl *, uint8_t *out, size_t out_len, const char *label, size_t label_len,
                                   const uint8_t *context, size_t context_len);
ksl_session *ksl_ssl_get1_session(
    ksl_ssl *); /* client: the resumable session (a new reference) or NULL; the same pointer until the session changes.
                                                                      TCP: every ticket received and not yet handed out comes first, oldest first (ABI 7).
                                                                      A session keeps the verify mode of the ssl that first handed it out, also when a
                                                                      resumption hands the set session out again */
int ksl_ssl_set_session(ksl_ssl *,
                        ksl_session *); /* client, before the handshake; the caller keeps its reference. A session made
                                                                      under KSL_VERIFY_NONE is refused (KSL_E_BAD_ARG) unless this session verifies nothing either */
void ksl_session_free(ksl_session *);   /* drops one reference; the last one cleanses the secrets */
int ksl_ssl_new_session_ticket(ksl_ssl *); /* server: queue one ticket now */
/* TCP mode, TLS 1.3; KSL_E_NOT_SUPPORTED in QUIC mode (RFC 9001 section 6) */
int ksl_ssl_key_update(ksl_ssl *, int request_peer);
/* alert: bits 0-7 alert code, bit 8 set when received from the peer, bits 16-31 the X509_V_ERR_* of a local verification failure */
int ksl_ssl_last_error(ksl_ssl *, uint32_t *packed, int *alert, char *buf, size_t len);
int ksl_drive(
    ksl_ssl
        *); /* handshake / post-handshake processing: KSL_OK | KSL_WANT_READ | KSL_WANT_VERIFY | KSL_WANT_SNI | KSL_EOF (the peer's close_notify) | KSL_ERROR */

/* --- QUIC TLS interface --- */
int ksl_quic_set_transport_params(ksl_ssl *, const uint8_t *tp, size_t len);
int ksl_quic_provide(ksl_ssl *, int level, const uint8_t *data, size_t len);
int ksl_quic_next_event(ksl_ssl *, ksl_event *out); /* 1 = filled, 0 = none */
int ksl_quic_peek_event(ksl_ssl *, ksl_event *out); /* same without consuming */

/* --- TLS over TCP through memory --- */
int ksl_tcp_feed(ksl_ssl *, const uint8_t *ciphertext, size_t len, size_t *consumed);
int ksl_tcp_drain(ksl_ssl *, uint8_t *out, size_t cap, size_t *written);
/* Takes at most one record's worth (16 KiB, or the negotiated max_fragment_length) per call (ABI 7). KSL_WANT_WRITE when the pair has
   no room: drain it and retry. KSL_WANT_READ when a handshake message of the peer has arrived only in part: a retry succeeds only
   once its rest was fed. Either retry has the same bytes and the same length, from this or another buffer */
int ksl_tcp_write(ksl_ssl *, const uint8_t *plaintext, size_t len, size_t *consumed);
/* KSL_EOF after close_notify; KSL_OK with *read 0 when the read must write first and the pair has no room, or when it refused the
   peer's renegotiation attempt (KSL_GET_RENEGOTIATION; ABI 7): drain, then read again (records already fed may wait behind it, not
   for more input) */
int ksl_tcp_read(ksl_ssl *, uint8_t *out, size_t cap, size_t *read);
/* Sends close_notify, after a KeyUpdate or a ticket still queued: KSL_WANT_READ once it is queued in the pair (the peer's still to
   come), KSL_OK when the peer's arrived too, KSL_WANT_WRITE when the pair had no room for it: drain, then call again; KSL_WANT_PEER
   when a handshake message of the peer has arrived only in part: call again once more of it was fed (it is not sent until one of the
   first two). A session that failed sends none (KSL_ERROR), except one that ended here without an alert: ksl_tcp_abort answered
   KSL_ERROR for want of one, or its sending keys reached their record limit */
int ksl_tcp_shutdown(ksl_ssl *);
/* Ends a session whose application failed with a fatal internal_error alert instead of close_notify (RFC 9846 section 6.1), where
   OpenSSL can send one: a TLS 1.3 server, a TLS 1.2 client. KSL_OK: the alert is queued, drain it (ksl_tcp_drain); KSL_ERROR
   with KSL_E_NOT_SUPPORTED: no alert can be sent (a TLS 1.3 client, a TLS 1.2 server, a session not established, a TLS 1.2 client whose
   last received record arrived only in part); the error message names the cause. A session that failed already answers KSL_ERROR and
   keeps the error that ended it.
   A record write left pending (KSL_WANT_WRITE) and a KeyUpdate under way go out ahead of the alert, so drain the pair before the call;
   when it has no room for them, or the peer's own handshake message has arrived only in part (KSL_WANT_READ of a write), no alert
   follows and the error message says so. The session is failed either way: it takes and gives no more data. Where no alert was
   sent, close_notify is owed (RFC 9846 section 6.1) and ksl_tcp_shutdown sends it, but for a record write still pending, without
   which the stream would look whole. Additive in ABI 7. */
int ksl_tcp_abort(ksl_ssl *);
/* ksl_tcp_abort with the error alert `alert` (RFC 9846 section 6.2) instead of internal_error: bad_certificate for a peer whose
   certificate was refused once the handshake had completed. KSL_E_BAD_ARG, and the session goes on, for a code that is no error
   alert (0, 90, above 255). Additive in ABI 7. */
int ksl_tcp_abort_with(ksl_ssl *, int alert);

/* --- packet protection keys --- */
ksl_key *ksl_key_initial(const uint8_t *dcid, size_t len, int is_server, int direction, uint32_t version);
ksl_key *ksl_key_next(ksl_key *); /* key update generation; header protection key is shared */
/* clang-format off */
#define KSL_EKEY_TOKEN 1 /* AES-256-GCM key from 32 random bytes made inside ksl: Retry tokens via ksl_seal/ksl_open, pn = 64-bit token nonce */
#define KSL_EKEY_RESET 2 /* HMAC-SHA256 key from 32 random bytes made inside ksl: stateless reset tokens via ksl_key_mac16 */
/* clang-format on */
ksl_key *ksl_key_random(
    int kind); /* NULL on an unknown kind or RNG failure; the material never leaves ksl; immutable, so ksl_key_mac16 may run concurrently */
int ksl_key_mac16(
    ksl_key *, const uint8_t *in, size_t len,
    uint8_t out[16]); /* KSL_EKEY_RESET only: first 16 bytes of HMAC-SHA256; KSL_ERROR for any other key */
/* clang-format off */
#define KSL_EKEY_LB 3 /* AES-128 block key for QUIC-LB connection IDs (draft-ietf-quic-load-balancers-21 section 5.4): ksl_key_lb, or random
         via ksl_key_random; used only with ksl_key_ecb16. Additive in ABI 7 */
/* clang-format on */
ksl_key *ksl_key_lb(
    const uint8_t key
        [16]); /* copies the 16 key bytes in (the caller wipes its copy); NULL on NULL and on 16 zeros (a wiped array) */
ksl_key *
ksl_key_lb_dup(ksl_key *); /* KSL_EKEY_LB only: an independent copy (its own lifetime); NULL otherwise. Additive in
                                     ABI 7 */
ksl_key *ksl_key_lb_derive(
    ksl_key *, const uint8_t label[16]); /* KSL_EKEY_LB only: a new LB key whose 16 bytes are this key's encryption of
                                            label, never leaving ksl; NULL for any other key. Additive in ABI 7 */
int ksl_key_ecb16(
    ksl_key *, int decrypt, const uint8_t in[16],
    uint8_t out[16]); /* KSL_EKEY_LB only: one AES-128-ECB block (in == out allowed); KSL_ERROR for any other key.
                         The key schedule is expanded once and copied per call: the key is immutable and calls may
                         run concurrently */

/* ---- accelerated UDP (Linux; ADR-0006): batched send/receive with GSO, GRO, ECN, DF probe mode and SO_REUSEPORT.
 *  Elsewhere ksl_udp_open answers NULL with KSL_E_NOT_SUPPORTED. Addresses are KSL_UDP_ADDR_LEN bytes: family (4|6), port BE, 16 address bytes
 *  (IPv4 in the first 4), one pad byte. Errors live in the object (ksl_udp_get KSL_UDP_GET_ERROR); nothing here calls back. ---- */
#define KSL_UDP_ECN 1
#define KSL_UDP_GSO 2
#define KSL_UDP_GRO 4
#define KSL_UDP_DF                                                                                                     \
    8 /* DF on every half: IP_PMTUDISC_PROBE + IPV6_DONTFRAG where the system takes probe mode (quic-go CVE-2024-53259), else DO */
/* clang-format off */
#define KSL_UDP_DF_DO 64 /* granted only, never asked: a half of the socket refused probe mode and has DF in DO mode (Linux IP_PMTUDISC_DO /
                                        IPV6_PMTUDISC_DO, Windows IP_DONTFRAGMENT / IPV6_DONTFRAG alone, Apple's IP_DONTFRAG / IPV6_DONTFRAG, which
                                        have no modes): a forged ICMP message can lower the cached path MTU below 1200 and make the system refuse
                                        sends (ksl_udp_emsgsize counts them; the caller fails the path). Additive in ABI 7 */
/* clang-format on */
#define KSL_UDP_REUSEPORT 16
/* clang-format off */
#define KSL_UDP_V4_ONLY 128 /* granted only, never asked, with KSL_UDP_DF: a wildcard was asked with KSL_UDP_DF, its dual-stack socket got no DF for
                                        a lasting reason and no IPv6-only socket with DF could be had either,
                                        so the socket is AF_INET with DF: it reaches no IPv6 destination (the caller reports IPv6 as the family without
                                        DF). Additive in ABI 7 */
#define KSL_UDP_SPLIT 256 /* asked with a wildcard (0.0.0.0, ::): two sockets on one port, IPV6_V6ONLY on :: and AF_INET on 0.0.0.0, in one ksl_udp;
                                        granted: the socket is so. Granted without being asked when a wildcard was asked with KSL_UDP_DF and its
                                        dual-stack socket got no DF on its IPv4 half for a lasting reason (Linux: IP_MTU_DISCOVER refused on its
                                        v4-mapped half; Apple: IPV6_DONTFRAG not applied to v4-mapped traffic before Darwin 24): both families keep
                                        DF (RFC 9000 section 14). IPv4 traffic goes through the AF_INET socket, IPv6 through the other; a receive
                                        takes from both in turn. KSL_UDP_GET_FD2 is the AF_INET one. Linux, Apple and Windows. Additive in ABI 7 */
#define KSL_UDP_V6_ONLY 512 /* granted only, never asked, with KSL_UDP_DF: as KSL_UDP_SPLIT, but the AF_INET socket got no DF for a lasting reason or
                                        did not open, so the socket is IPV6_V6ONLY alone: it reaches no IPv4 destination (the caller reports IPv4 as
                                        the family without DF). Additive in ABI 7 */
#define KSL_UDP_INET 1024 /* asked with 0.0.0.0: IPv4 alone, one AF_INET socket instead of the dual-stack one (no split and no other family; it
                                        goes before KSL_UDP_SPLIT); granted: the socket is so. For a server's bind, where 0.0.0.0 names every IPv4
                                        address and :: every address of both families. Without meaning, and not granted, for any other address.
                                        Additive in ABI 7 */
/* clang-format on */
/* clang-format off */
#define KSL_UDP_PKTINFO 32 /* a wildcard bind (0.0.0.0, ::) only: each received datagram's destination address (IP_PKTINFO, IPV6_RECVPKTINFO;
                                        IP_RECVPKTINFO on Apple; WSARecvMsg IP_PKTINFO / IPV6_PKTINFO on Windows) comes back from ksl_udp_recv_dst, and
                                        ksl_udp_send_src sends from a named source address (IP_PKTINFO / IPV6_PKTINFO cmsg): a reply leaves from the
                                        address the request arrived on, not the one the route picks (RFC 9000 section 9: a path is a 4-tuple).
                                        Never granted on a specific address, where the socket's address is the source anyway. Additive in ABI 7 */
/* clang-format on */
#define KSL_UDP_ADDR_LEN 20
#define KSL_UDP_GET_FD 1    /* 4 bytes BE */
#define KSL_UDP_GET_CAPS 2  /* 8 bytes: granted flags:4 BE | gso max segments:2 BE | batch:2 BE */
#define KSL_UDP_GET_LOCAL 3 /* KSL_UDP_ADDR_LEN bytes */
#define KSL_UDP_GET_ERROR 4 /* errno:4 BE | message */
#define KSL_UDP_GET_STATS 5 /* 12 bytes: send syscalls:4 BE | recv syscalls:4 BE | gso fallbacks:4 BE */
#define KSL_UDP_GET_WAITS                                                                                              \
    6 /* 4 bytes BE: waits a receive began for a datagram (each poll / WSAPoll, counted before it blocks);
                                the same on every platform. Additive in ABI 7 */
#define KSL_UDP_GET_FD2                                                                                                \
    7 /* 4 bytes BE: the AF_INET descriptor of a KSL_UDP_SPLIT socket, 0xffffffff when it has none. Additive in ABI 7 */
#define KSL_UDP_GET_LINK_LOCAL                                                                                         \
    8 /* 8 bytes BE: datagrams received from an IPv6 link-local source and dropped: the address has no scope id, so none could be
                                answered. Additive in ABI 7 */
#define KSL_UDP_MAX_BATCH 64 /* slots per ksl_udp_send / ksl_udp_recv call */
typedef struct ksl_udp ksl_udp;
ksl_udp *ksl_udp_open(
    const uint8_t addr[KSL_UDP_ADDR_LEN], int flags, uint32_t *err, char *msg,
    size_t msglen); /* loopback GSO/GRO/ECN probe at open; SO_RCVBUF raised to 7 MB; NULL + err/msg on failure */
int ksl_udp_send(ksl_udp *, uint8_t *const *bufs, const uint32_t *lens, const uint8_t *addrs, const uint8_t *ecn,
                 uint32_t n, uint32_t *sent);
/* consecutive slots with equal address, ECN and length (the last may be shorter) leave as one sendmsg + UDP_SEGMENT; EIO on GSO -> GSO off, the
            segments resent one by one; EINVAL on GSO -> the first segment alone decides: GSO goes off only if it then leaves;
            any other error on GSO -> the segments one by one, GSO stays; EINVAL on a marked datagram ->
            resent once without the IP_TOS cmsg, which goes off only if that resend leaves; the first EPERM -> one retry; EMSGSIZE, unreachable and
            destination errors (EINVAL, EAFNOSUPPORT, EADDRNOTAVAIL, EDESTADDRREQ: port 0, a link-local IPv6 peer) on one datagram -> that slot is
            skipped (counted), never an error of the socket; EAGAIN -> KSL_OK with *sent so far. Link-local IPv6 is not supported: the address has no
            scope id, so ksl_udp_recv drops datagrams from fe80::/10 and a send there is a lost slot */
int ksl_udp_recv(ksl_udp *, uint8_t *const *bufs, const uint32_t *caps, uint32_t *lens, uint8_t *addrs, uint8_t *ecn,
                 uint32_t n, uint32_t *received, int timeout_ms);
/* recvmsg + UDP_GRO into a scratch buffer, segments split into consecutive slots (leftovers wait for the next call); MSG_TRUNC and oversized segments drop; KSL_WANT_READ on timeout. timeout_ms is one deadline for the call (dropped datagrams do not restart it); with timeout 0 or a slot already filled, 64 drops in a row end the call */
int ksl_udp_send_src(ksl_udp *, uint8_t *const *bufs, const uint32_t *lens, const uint8_t *addrs, const uint8_t *srcs,
                     const uint8_t *ecn, uint32_t n, uint32_t *sent);
/* ksl_udp_send with a source address per slot: srcs holds n KSL_UDP_ADDR_LEN entries (NULL: none); an entry whose family byte is 0, or of
            another family than its destination, lets the kernel choose; the port is ignored (the socket's). Acted on only with KSL_UDP_PKTINFO granted.
            Slots with different sources never share a GSO run. A source not on this host (any more) loses that slot like a bad destination
            (EADDRNOTAVAIL, EINVAL), never an error of the socket; Darwin checks the source only while the socket has no cached route and may
            send it after that, so a caller names only sources ksl_udp_recv_dst reported. Additive in ABI 7 */
int ksl_udp_recv_dst(ksl_udp *, uint8_t *const *bufs, const uint32_t *caps, uint32_t *lens, uint8_t *addrs,
                     uint8_t *dsts, uint8_t *ecn, uint32_t n, uint32_t *received, int timeout_ms);
/* ksl_udp_recv that also fills dsts (n KSL_UDP_ADDR_LEN entries, NULL: not wanted) with the address each datagram was sent to, the port
            this socket's (IPv4 through a dual-stack socket as family 4); all zero (family 0) when it is not known: KSL_UDP_PKTINFO not granted, or a
            datagram without the control message; also for a multicast, broadcast (limited or subnet-directed) or IPv6 link-local destination, no address to answer from, and on Linux for an IPv4 one without IP_PKTINFO. GRO segments
            share their train's. Additive in ABI 7 */
int ksl_udp_get(ksl_udp *, int what, uint8_t *out, size_t cap, size_t *len);
#define KSL_UDP_PTB_QUOTE 64 /* bytes of the quoted datagram kept per Packet Too Big */
/* Additive under 7 (RFC 9298 section 3.1): 1 and the oldest entry of a ring of 8 when an ICMP port or host unreachable (ICMPv6
   port or address unreachable) for a datagram this socket sent is queued, else 0. dst: that datagram's destination; quote:
   the start of its payload as the message quoted it (at most KSL_UDP_PTB_QUOTE and cap bytes; quote_len 0 when the message
   quoted the headers only), for the RFC 8085 section 5.2 check against what was sent; kind: KSL_UNREACH_PORT or
   KSL_UNREACH_HOST. Linux and Android with KSL_UDP_DF only (the error queue), 0 elsewhere */
#define KSL_UNREACH_PORT 1u
#define KSL_UNREACH_HOST 2u
int ksl_udp_take_unreachable(ksl_udp *, uint8_t dst[KSL_UDP_ADDR_LEN], uint8_t *quote, uint32_t cap,
                             uint32_t *quote_len, uint32_t *kind);
int ksl_udp_take_ptb(ksl_udp *, uint8_t *quote, uint32_t cap, uint32_t *quote_len, uint8_t dst[KSL_UDP_ADDR_LEN],
                     uint32_t *mtu);

/* ---- ICMP Packet Too Big for a CONNECT-UDP proxy (RFC 9298 section 6.1; additive in ABI 7) ----
 * ksl_icmp_ptb_build writes into out (cap bytes) the message for a UDP datagram the proxy received from target (its source)
 * at local (the proxy's address it arrived on), carrying payload_len bytes, which cannot go on within mtu: IPv4, ICMP type 3
 * code 4 with the Next-Hop MTU (RFC 792, RFC 1191 section 4) quoting the datagram's reconstructed IPv4 and UDP headers and
 * payload within a 576-byte IP datagram (RFC 1812 section 4.3.2.3); IPv6, ICMPv6 type 2 with the MTU (RFC 4443 section
 * 3.2) quoting within 1280 bytes (section 2.4 (c)); checksums computed. Returns the length, 0 for bad arguments: addresses
 * of different families, an MTU below 68 (IPv4) or 1280 (IPv6) or not below the datagram's size, a payload above UDP's
 * limit, too little room (KSL_ICMP_PTB_MAX always suffices).
 * ksl_icmp_open: a raw ICMP (family 4) or ICMPv6 (6) socket that only sends (every type filtered on receive); -1 without
 * the privilege (Linux and Android: CAP_NET_RAW; *err = errno, EPERM) and elsewhere (*err = KSL_E_NOT_SUPPORTED).
 * ksl_icmp_send sends msg to target from local (IP_PKTINFO / IPV6_PKTINFO); 1 when the kernel took it whole. */
#define KSL_ICMP_PTB_MAX 1240
uint32_t ksl_icmp_ptb_build(uint8_t *out, uint32_t cap, const uint8_t target[KSL_UDP_ADDR_LEN],
                            const uint8_t local[KSL_UDP_ADDR_LEN], const uint8_t *payload, uint32_t payload_len,
                            uint32_t mtu);
int ksl_icmp_open(int family, int *err);
int ksl_icmp_send(int fd, const uint8_t *msg, uint32_t len, const uint8_t target[KSL_UDP_ADDR_LEN],
                  const uint8_t local[KSL_UDP_ADDR_LEN]);
void ksl_icmp_close(int fd);
/* 1: the oldest queued ICMP Packet Too Big (IPv4 type 3 code 4, ICMPv6 type 2; Linux and Android only, from the error queue IP_RECVERR /
            IPV6_RECVERR fills with DF on), else 0. quote: the start of our datagram the ICMP message quoted (UDP payload, at most
            KSL_UDP_PTB_QUOTE and cap bytes); dst: where that datagram went; mtu: the MTU the message reports (IP packet size). A ring of
            16 inside the socket, newer messages dropped when it is full. ICMP is spoofable: a hint for the caller to validate (RFC 8899
            section 4.6, RFC 9000 section 14.2.1), never acted on here. Apple and Windows give no usable message (no error queue; no
            MTU or quote), so 0 there */
uint64_t ksl_udp_emsgsize(ksl_udp *, uint32_t *last_size);
/* datagrams ksl_udp_send lost to EMSGSIZE (larger than the path MTU the kernel knows, with DF), every platform; *last_size: the
            length of the latest one */
uint64_t ksl_udp_refused(ksl_udp *, uint32_t *last_errno);
/* datagrams ksl_udp_send lost because the system refused them, every platform: those of ksl_udp_emsgsize and the ones a destination,
            a source that left the host, a filter, a missing route or an interface refused (each slot of a refused GSO run that goes one
            by one counts on its own). *sent counts them as sent. A full send buffer (EAGAIN, POSIX ENOBUFS, WSAEWOULDBLOCK) is no
            refusal; WSAENOBUFS is one: on Windows it loses the slot.
            *last_errno: the errno (Winsock code) of the latest one, 0 when that was EMSGSIZE. Additive in ABI 7 */
/* --- A UDP socket ksl did not open (additive under ABI 7): DF on the caller's descriptor (the JVM's portable socket) --- */
#define KSL_FD_DF_V4                                                                                                   \
    1 /* IPv4 half (an AF_INET6 socket: its v4-mapped traffic) in probe mode: IP_MTU_DISCOVER = PROBE */
#define KSL_FD_DF_V6 2    /* IPv6 half in probe mode: IPV6_MTU_DISCOVER = IPV6_PMTUDISC_PROBE (+ IPV6_DONTFRAG) */
#define KSL_FD_DF_INET6 4 /* the socket is AF_INET6: it has both halves */
#define KSL_FD_DF_V4_DO                                                                                                \
    8 /* IPv4 half: probe refused, DF in DO mode (Linux IP_PMTUDISC_DO; Windows IP_DONTFRAGMENT alone) */
#define KSL_FD_DF_V6_DO                                                                                                \
    16 /* IPv6 half: probe refused, DF in DO mode (Linux IPV6_PMTUDISC_DO; Windows IPV6_DONTFRAG alone) */
int ksl_udp_fd_df_probe(int64_t fd);
/* DF on every datagram of fd (a POSIX descriptor; a SOCKET on Windows), as KSL_UDP_DF on ksl_udp_open's sockets: per half, probe
            mode where the system takes it (the kernel neither fragments a datagram nor sizes it from a path MTU an ICMP message could
            forge: quic-go CVE-2024-53259), else DO mode (never fragmented either, but a send above a cached path MTU is refused with
            EMSGSIZE / WSAEMSGSIZE: the caller treats that as a failed path). It replaces a mode set before (the JDK's IP_DONTFRAGMENT is
            DO). Returns the KSL_FD_DF_* bits of the result: KSL_FD_DF_INET6 for an AF_INET6 socket, and per half V4 or V4_DO, V6 or
            V6_DO; a half with neither bit has no DF (the system refused both modes). Apple has no modes: IP_DONTFRAG (AF_INET) or
            IPV6_DONTFRAG (AF_INET6, which covers v4-mapped traffic there from Darwin 24 on, KSL_FD_DF_V4_DO only then), reported as DO; 0 on other platforms; KSL_ERROR when fd is
            no IPv4 or IPv6 socket */
int ksl_udp_fd_df_mode(int64_t fd, int family);
/* IP_MTU_DISCOVER (family 4) or IPV6_MTU_DISCOVER (family 6) of fd (3 = PROBE everywhere; Linux 0 = DONT, 1 = WANT, 2 = DO;
            Windows 0 = NOT_SET, 1 = DO, 2 = DONT); -1 when it cannot be read or on Apple (no PMTUDISC modes). For tests and
            diagnostics; fd must be open */
int ksl_udp_fd_v6only(int64_t fd);
/* IPV6_V6ONLY on the unbound AF_INET6 socket fd (a POSIX descriptor; a SOCKET on Windows), which the JDK cannot set: the IPv6 half
            of two sockets on one port, beside an AF_INET one (KSL_UDP_SPLIT, for the JVM's portable socket). 1 when set, 0 when the
            system refused it, KSL_ERROR when fd is no AF_INET6 socket. Additive in ABI 7 */
/* A send-only clone of a socket ksl_udp_open made (one sender thread per object: each has its own send scratch, so N threads
   send on one port through N clones; the clone of a clone is a clone of its socket). It shares the descriptor and copies the
   granted flags (GSO, ECN, DF, PKTINFO) and the local address as they stand: create clones before the socket sends, or from its
   sender thread. ksl_udp_send / ksl_udp_send_src, ksl_udp_get, ksl_udp_emsgsize and ksl_udp_refused work on it (its own counters and error);
   ksl_udp_recv / ksl_udp_recv_dst answer KSL_ERROR with KSL_E_NOT_SUPPORTED in its error (the socket's receiver alone reads).
   ksl_udp_shutdown and ksl_udp_close of a clone end that clone only; after the socket's shutdown a send on a clone fails
   (KSL_ERROR, EPIPE / WSAESHUTDOWN in its error: what the system gives a send on a socket shut down). The descriptor closes with the last ksl_udp_close of the group, in any order. NULL with KSL_E_BAD_ARG for NULL or
   a socket already shut down, with KSL_E_NO_MEMORY when an allocation fails; never while another thread may close the socket. Each clone counts in KSL_LIVE_UDP and holds no
   wake descriptor. Additive in ABI 7 */
ksl_udp *ksl_udp_sender(ksl_udp *base, uint32_t *err, char *msg, size_t msglen);
void ksl_udp_shutdown(
    ksl_udp
        *); /* wakes a blocked ksl_udp_recv and closes the socket; later send/recv answer KSL_ERROR at once; the object stays until ksl_udp_close */
void ksl_udp_close(
    ksl_udp
        *); /* shutdown (when not done yet), waits for a receiver still inside however long it takes to leave (the shutdown wakes
               it), frees; never while another thread may still call in */
/* ---- Many sockets, one waiting thread (a CONNECT-UDP proxy's tunnels; additive in ABI 7) ----
 * ksl_udp_wait blocks the calling thread at most timeout_ms (0 polls, negative waits without limit) until one of us[0, n) has
 * something for its receiver, a ksl_udp_waiter_wake, or a signal; it reads no datagram. ready[i] is set to 1 for each socket to
 * look at (a ksl_udp_recv with timeout 0 then may still find nothing: a datagram that was dropped, or an ICMP report, which is
 * taken off the Linux error queue here for ksl_udp_take_unreachable and ksl_udp_take_ptb) and to 0 for the others; a NULL entry
 * and a socket shut down are ready at once. Returns how many are ready, 0 for a timeout or a wake, KSL_ERROR for bad arguments,
 * more than KSL_UDP_WAIT_MAX sockets or a failed poll. Segments of a GRO train a receive left for the next one are not seen:
 * wait only after a receive answered KSL_WANT_READ. One thread waits on a waiter at a time; the sockets stay open meanwhile (no
 * ksl_udp_close; a ksl_udp_shutdown ends the wait) and nothing else receives on them.
 * ksl_udp_waiter_wake, from any thread, ends the wait in progress, or the next one when none is. ksl_udp_waiter_free: never
 * while a thread is in one of the two. ksl_udp_waiter_new answers NULL when it is out of descriptors or memory, and where
 * ksl_udp_open does not work. */
typedef struct ksl_udp_waiter ksl_udp_waiter;
#define KSL_UDP_WAIT_MAX 1024
ksl_udp_waiter *ksl_udp_waiter_new(void);
int ksl_udp_wait(ksl_udp_waiter *, ksl_udp *const *us, uint32_t n, uint8_t *ready, int timeout_ms);
void ksl_udp_waiter_wake(ksl_udp_waiter *);
void ksl_udp_waiter_free(ksl_udp_waiter *);
#ifdef _WIN32
int ksl_win_sockets_start(
    int who); /* WSAStartup 2.2 once per process (also run by ksl_init and ksl_udp_open); 1 when Winsock is ready. who: 1 the Kotlin/Native runtime start, 2 ksl_init, 3 ksl_udp_open */
int ksl_win_sockets_started_by(void); /* the `who` that started Winsock first; 0 not started */
#endif
void ksl_key_free(ksl_key *);
int ksl_seal(ksl_key *, uint64_t pn, const uint8_t *hdr, size_t hdr_len, uint8_t *payload, size_t len, size_t cap);
int ksl_open(ksl_key *, uint64_t pn, const uint8_t *hdr, size_t hdr_len, uint8_t *payload, size_t len);
int ksl_header_mask(ksl_key *, const uint8_t sample[16], uint8_t mask[5]);
int ksl_retry_tag(uint32_t version, const uint8_t *odcid, size_t odcid_len, const uint8_t *retry_pseudo, size_t plen,
                  uint8_t tag[16]);

/* --- DNS (additive under ABI 7): one record type of one name from the operating system's resolver --- */
#define KSL_DNS_NOT_FOUND (-2) /* return code: NXDOMAIN, or the name has no record of the type (NODATA) */
/* clang-format off */
#define KSL_DNS_NOT_SUPPORTED (-3) /* return code: this platform cannot ask (Android: Kotlin asks DnsResolver), or not with `server` */
/* clang-format on */
#define KSL_DNS_MESSAGE 1 /* out[0]: the rest is the whole DNS response (Linux, res_nquery) */
/* clang-format off */
#define KSL_DNS_RECORDS 2 /* out[0]: the rest is records, each ttl:4 BE | owner length:1 | owner | rdata length:2 BE | rdata
                                     (Apple DNSServiceQueryRecord, Windows DnsQuery_W: those hand out records, not messages) */
/* clang-format on */
int ksl_dns_query(const char *name, uint16_t type, const uint8_t *server, int timeout_ms, uint8_t *out, size_t cap,
                  size_t *len);
/* class IN. name: 1..253 printable ASCII bytes, labels of 1..63 (else KSL_ERROR before any lookup). server: NULL for the system's
            resolvers, or a KSL_UDP_ADDR_LEN address to ask instead (Linux: IPv4; Windows: IPv4 on port 53; Apple: KSL_DNS_NOT_SUPPORTED);
            for tests. Blocks for about max(timeout_ms, nameservers x 1 s) at most on Linux (every configured nameserver is asked, two tries when the budget allows 2 s per nameserver, one below; a truncated answer is asked again over TCP within the same bound; the per-server wait follows glibc send_dg, see ksl_dns.c) and about timeout_ms on Apple; Windows
            takes no timeout, the caller stops waiting. KSL_ERROR when the answer does not fit in cap: no byte is written past it */

/* --- Addresses (additive under ABI 7): one family of a name, and what the system knows of one of its own addresses --- */
#define KSL_ADDR_V4 4 /* family: IPv4 (getaddrinfo AF_INET) */
#define KSL_ADDR_V6 6 /* family: IPv6 (getaddrinfo AF_INET6) */
/* an entry of ksl_resolve: family:1 (KSL_ADDR_V4 or V6) | address:16 (IPv4: the first 4, then zeros) | scope id:4 BE */
#define KSL_RESOLVE_ENTRY_LEN 21
int ksl_resolve(const char *name, int family, uint8_t *out, size_t cap, size_t *len);
/* getaddrinfo(name, AF_INET or AF_INET6 by family, SOCK_STREAM): the name's addresses of that family in the resolver's order,
            each KSL_RESOLVE_ENTRY_LEN bytes, duplicates left out. KSL_DNS_NOT_FOUND when the name has none of that family or does
            not exist; KSL_ERROR for a failed lookup or a bad argument (name: as ksl_dns_query's; cap below one entry). More
            addresses than cap holds: the first ones. Blocks for as long as the system resolver takes (RFC 8305 section 3) */
int ksl_nat64_synthesize(const uint8_t *v4, uint8_t *out, size_t cap, size_t *len);
/* the IPv6 addresses the platform synthesizes for the IPv4 address v4 (4 bytes) with its own NAT64 prefixes, 16 bytes each
            (Apple: getaddrinfo of the literal with AI_DEFAULT). KSL_DNS_NOT_FOUND when it synthesizes none (no NAT64 here);
            KSL_DNS_NOT_SUPPORTED where the platform has no such call (Kotlin discovers the prefix itself, RFC 7050) */
/* ksl_addr_info flags: a deprecated address (RFC 4862 section 5.5.4); its interface an encapsulating tunnel (RFC 6724 Rule 7) */
#define KSL_ADDR_DEPRECATED 1
#define KSL_ADDR_TUNNEL 2
int ksl_addr_info(const uint8_t *addr, size_t len, uint32_t scope, int *prefix_len, int *flags);
/* the host's own address addr (4 or 16 bytes; scope: the zone of a link-local IPv6 address, 0 for any): its on-link prefix
            length (-1 when unknown) and KSL_ADDR_* flags as far as the platform tells (deprecated: Linux and Android RTM_GETADDR,
            macOS SIOCGIFAFLAG_IN6, Windows DadState; tunnel: Linux sit/ipip/ip6tnl/GRE, Apple gif/stf, Windows IF_TYPE_TUNNEL).
            KSL_DNS_NOT_FOUND when no interface has it; KSL_ERROR for a bad argument or a failed enumeration */

/* --- KslCrypto --- */
int ksl_rand(uint8_t *out, size_t len);
int ksl_sha2(int bits, const uint8_t *in, size_t len, uint8_t *out);
int ksl_hkdf_expand_label(int hash, const uint8_t *secret, size_t slen, const char *label, const uint8_t *ctx,
                          size_t clen, uint8_t *out, size_t olen);
/* key_der, pub_der and cert_der are each exactly one DER object (a PKCS#8 or traditional private key, a SubjectPublicKeyInfo, a
   certificate), as ksl_pkey_new takes a key: bytes after it, an empty input or a length above LONG_MAX are KSL_ERROR */
int ksl_sign(int alg, const uint8_t *key_der, size_t klen, const uint8_t *msg, size_t mlen, uint8_t *sig, size_t *slen);
int ksl_verify(int alg, const uint8_t *pub_der, size_t plen, const uint8_t *msg, size_t mlen, const uint8_t *sig,
               size_t slen);
int ksl_spki_sha256(const uint8_t *cert_der, size_t len, uint8_t out[32]);

#ifdef __cplusplus
}
#endif
#endif
