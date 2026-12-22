/* Copyright 2026 The Kuicksilver Authors
 * SPDX-License-Identifier: Apache-2.0 */
/* KslCrypto helpers: rand, SHA-2, HKDF-Expand-Label (RFC 9846), ECDSA P-256, Ed25519, SPKI SHA-256. */
#include "test_common.h"
#include <limits.h>
#include <stdint.h>
size_t ksl_spki_der_for_test(const uint8_t *cert_der, size_t len, uint8_t *out, size_t cap);
int ksl_hkdf_extract(int hash, const uint8_t *salt, size_t sl, const uint8_t *ikm, size_t il, uint8_t *out,
                     size_t olen);
int ksl_base64_equals_for_test(const uint8_t *bytes, size_t n, const char *b64, size_t b64len);

static const uint8_t SHA256_ABC[32] = {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
                                       0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
                                       0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
static const uint8_t SHA384_ABC[48] = {0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69,
                                       0x9a, 0xc6, 0x50, 0x07, 0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63,
                                       0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed, 0x80, 0x86, 0x07, 0x2b,
                                       0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7};
/* RFC 8448 section 3: client_handshake_traffic_secret -> "key" and "iv" (AES-128-GCM) */
static const uint8_t RFC8448_CHTS[32] = {0xb3, 0xed, 0xdb, 0x12, 0x6e, 0x06, 0x7f, 0x35, 0xa7, 0x80, 0xb3,
                                         0xab, 0xf4, 0x5e, 0x2d, 0x8f, 0x3b, 0x1a, 0x95, 0x07, 0x38, 0xf5,
                                         0x2e, 0x96, 0x00, 0x74, 0x6a, 0x0e, 0x27, 0xa5, 0x5a, 0x21};
static const uint8_t RFC8448_KEY[16] = {0xdb, 0xfa, 0xa6, 0x93, 0xd1, 0x76, 0x2c, 0x5b,
                                        0x66, 0x6a, 0xf5, 0xd9, 0x50, 0x25, 0x8d, 0x01};
static const uint8_t RFC8448_IV[12] = {0x5b, 0xd3, 0xc7, 0x1b, 0x83, 0x6e, 0x0b, 0x76, 0xbb, 0x73, 0x26, 0x5f};

void run_crypto(void) {
    SECTION("crypto_helpers");
    uint8_t a[64], b[64];
    CHECK(ksl_rand(a, 32) == KSL_OK && ksl_rand(b, 32) == KSL_OK && memcmp(a, b, 32) != 0, "rand not repeating");
    uint8_t h[48];
    CHECK(ksl_sha2(256, (const uint8_t *)"abc", 3, h) == KSL_OK && !memcmp(h, SHA256_ABC, 32), "sha256(abc)");
    CHECK(ksl_sha2(384, (const uint8_t *)"abc", 3, h) == KSL_OK && !memcmp(h, SHA384_ABC, 48), "sha384(abc)");
    CHECK(ksl_sha2(512, (const uint8_t *)"abc", 3, h) == KSL_ERROR, "negative: unsupported hash size");
    uint8_t k[16], iv[12];
    CHECK(ksl_hkdf_expand_label(KSL_HASH_SHA256, RFC8448_CHTS, 32, "key", NULL, 0, k, 16) == KSL_OK &&
              !memcmp(k, RFC8448_KEY, 16),
          "RFC 8448 key");
    CHECK(ksl_hkdf_expand_label(KSL_HASH_SHA256, RFC8448_CHTS, 32, "iv", NULL, 0, iv, 12) == KSL_OK &&
              !memcmp(iv, RFC8448_IV, 12),
          "RFC 8448 iv");
    /* ECDSA P-256 with the server test key; verify with its SPKI from the certificate */
    size_t kl;
    uint8_t *key = key_of("server", &kl);
    size_t cl;
    uint8_t *cert = read_file(TESTDATA "server.der", &cl);
    uint8_t sig[128];
    size_t sl = sizeof sig;
    const uint8_t msg[] = "kuicksilver";
    CHECK(ksl_sign(KSL_SIG_ECDSA_P256, key, kl, msg, sizeof msg, sig, &sl) == KSL_OK && sl >= 64, "ecdsa sign");
    uint8_t spki[600];
    size_t spl = ksl_spki_der_for_test(cert, cl, spki, sizeof spki);
    CHECK(spl > 0 && ksl_verify(KSL_SIG_ECDSA_P256, spki, spl, msg, sizeof msg, sig, sl) == 1,
          "ecdsa verify with the certificate's SPKI");
    sig[10] ^= 1;
    CHECK(ksl_verify(KSL_SIG_ECDSA_P256, spki, spl, msg, sizeof msg, sig, sl) == 0, "negative: tampered signature");
    /* KslCrypto.verify promises "a bad signature returns false": a signature that is not a DER ECDSA-Sig-Value is a bad signature,
       not a wrong key (0.2.1 review) */
    {
        const uint8_t junk[8] = {0};
        CHECK(ksl_verify(KSL_SIG_ECDSA_P256, spki, spl, msg, sizeof msg, junk, sizeof junk) == 0,
              "negative: a signature that is not DER is a bad signature (0), not an error");
        CHECK(ksl_verify(KSL_SIG_ECDSA_P256, spki, spl, msg, sizeof msg, sig, 0) == 0,
              "negative: an empty signature is a bad signature (0)");
    }
    /* ecdsa_nonce_hedged: RFC 9325 section 4.2. OpenSSL's default ECDSA nonce, which libssl's handshake signatures use as well
       (they pass no nonce-type parameter, as ksl_sign does), hashes fresh random bytes with the key and the digest ("combining
       both randomness and determinism"), so one message signed twice gives two different signatures, both valid; RFC 6979
       deterministic ECDSA would give the same one twice */
    {
        uint8_t s1[128], s2[128];
        size_t l1 = sizeof s1, l2 = sizeof s2;
        CHECK(ksl_sign(KSL_SIG_ECDSA_P256, key, kl, msg, sizeof msg, s1, &l1) == KSL_OK &&
                  ksl_sign(KSL_SIG_ECDSA_P256, key, kl, msg, sizeof msg, s2, &l2) == KSL_OK &&
                  (l1 != l2 || memcmp(s1, s2, l1) != 0),
              "ecdsa_nonce_hedged: one message signed twice gives two signatures");
        CHECK(ksl_verify(KSL_SIG_ECDSA_P256, spki, spl, msg, sizeof msg, s1, l1) == 1 &&
                  ksl_verify(KSL_SIG_ECDSA_P256, spki, spl, msg, sizeof msg, s2, l2) == 1,
              "ecdsa_nonce_hedged: both signatures verify");
    }
    uint8_t spki_hash[32];
    size_t bl;
    uint8_t *b64 = read_file(TESTDATA "server.spki.sha256.b64", &bl);
    CHECK(ksl_spki_sha256(cert, cl, spki_hash) == KSL_OK &&
              ksl_base64_equals_for_test(spki_hash, 32, (const char *)b64, bl),
          "spki sha256 matches openssl CLI");
    /* negative_der_input_trailing_bytes: a key, an SPKI or a certificate is exactly one DER object, as ksl_pkey_new takes a key;
       a byte after it is KSL_ERROR (RFC 5280 section 4.1; X.690 DER), and so is a length the d2i functions' long cannot hold
       (LONG_MAX + 1: cut to another length where long is 32 bits and size_t 64, Windows) */
    {
        uint8_t *k1 = malloc(kl + 1), *s1 = malloc(spl + 1), *c1 = malloc(cl + 1);
        memcpy(k1, key, kl);
        k1[kl] = 0;
        memcpy(s1, spki, spl);
        s1[spl] = 0;
        memcpy(c1, cert, cl);
        c1[cl] = 0;
        uint8_t sig2[128], h2[32];
        size_t sl2 = sizeof sig2;
        CHECK(ksl_sign(KSL_SIG_ECDSA_P256, key, kl, msg, sizeof msg, sig2, &sl2) == KSL_OK, "der_exact: the key signs");
        sl2 = sizeof sig2;
        CHECK(ksl_sign(KSL_SIG_ECDSA_P256, k1, kl + 1, msg, sizeof msg, sig2, &sl2) == KSL_ERROR,
              "negative_der_input_trailing_bytes: ksl_sign refuses a key with a byte after it");
        sl2 = sizeof sig2;
        CHECK(ksl_sign(KSL_SIG_ECDSA_P256, key, kl, msg, sizeof msg, sig2, &sl2) == KSL_OK &&
                  ksl_verify(KSL_SIG_ECDSA_P256, s1, spl + 1, msg, sizeof msg, sig2, sl2) == KSL_ERROR,
              "negative_der_input_trailing_bytes: ksl_verify refuses an SPKI with a byte after it");
        CHECK(ksl_spki_sha256(c1, cl + 1, h2) == KSL_ERROR,
              "negative_der_input_trailing_bytes: ksl_spki_sha256 refuses a certificate with a byte after it");
        size_t huge = (size_t)LONG_MAX + 1;
        sl2 = sizeof sig2;
        CHECK(ksl_sign(KSL_SIG_ECDSA_P256, key, huge, msg, sizeof msg, sig2, &sl2) == KSL_ERROR,
              "negative_der_input_long_max: ksl_sign");
        CHECK(ksl_verify(KSL_SIG_ECDSA_P256, spki, huge, msg, sizeof msg, sig2, sl2) == KSL_ERROR,
              "negative_der_input_long_max: ksl_verify");
        CHECK(ksl_spki_sha256(cert, huge, h2) == KSL_ERROR, "negative_der_input_long_max: ksl_spki_sha256");
#if SIZE_MAX > ULONG_MAX
        /* LLP64 (Windows): 2^32 + n would reach the parser as n, a length the caller never gave */
        size_t wraps = ((size_t)ULONG_MAX + 1) + cl;
        CHECK(ksl_spki_sha256(cert, wraps, h2) == KSL_ERROR, "negative_der_input_long_max: no length cut to 32 bits");
#endif
        CHECK(ksl_spki_sha256(NULL, 0, h2) == KSL_ERROR && ksl_spki_sha256(cert, 0, h2) == KSL_ERROR,
              "negative: no certificate in nothing");
        free(k1);
        free(s1);
        free(c1);
    }
    /* RFC 9001 section 5.2: the IKM of the Initial secret is the client's Destination Connection ID, "including zero length if the
       server sends a Retry packet with a zero-length Source Connection ID field"; nothing may be given as a null pointer */
    {
        static const uint8_t salt[20] = {0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
                                         0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a};
        uint8_t a[32], b[32], none = 0;
        CHECK(ksl_hkdf_extract(KSL_HASH_SHA256, salt, sizeof salt, &none, 0, a, 32) == KSL_OK &&
                  ksl_hkdf_extract(KSL_HASH_SHA256, salt, sizeof salt, NULL, 0, b, 32) == KSL_OK && !memcmp(a, b, 32),
              "hkdf_of_an_empty_key: HKDF-Extract");
        ksl_key *w = ksl_key_initial(NULL, 0, 0, KSL_DIR_WRITE, 1), *r = ksl_key_initial(&none, 0, 1, KSL_DIR_READ, 1);
        uint8_t hdr[5] = {0xc3, 0, 0, 0, 1}, pl[32] = {7};
        CHECK(w && r, "hkdf_of_an_empty_key: Initial keys of a zero-length connection ID");
        if (w && r)
            CHECK(ksl_seal(w, 2, hdr, sizeof hdr, pl, 8, sizeof pl) == 24 &&
                      ksl_open(r, 2, hdr, sizeof hdr, pl, 24) == 8 && pl[0] == 7,
                  "hkdf_of_an_empty_key: the two pointers give one key");
        ksl_key_free(w);
        ksl_key_free(r);
    }
    free(key);
    free(cert);
    free(b64);
    END();
}
