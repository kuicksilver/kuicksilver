# ADR-0019. OpenSSL 4.x and Encrypted Client Hello

Date: 2026-11-18. Status: accepted (owner decision 2026-11-18); the move to OpenSSL 4.1.0 is implemented, and the pin moved to 4.1.1 on
2026-12-03 (below, Implementation). Supersedes in part
[ADR-0002](0002-openssl-first-backend.md): its pin of the OpenSSL 3.5 LTS branch. The rest of ADR-0002 (OpenSSL as the
first backend, linked statically; the transport behind the `QuicCrypto` interface; BoringSSL as a possible fallback)
stands.

## Context

The owner took TLS Encrypted Client Hello (RFC 9849, with the `ech` parameter of HTTPS records, RFC 9848) into 0.3.0:
the peers that browsers and mobile platforms use ship it (Chrome over BoringSSL, Go's `crypto/tls` and through it
quic-go, Android's platform TLS), and without it the server name of every connection is visible on the path.

- **OpenSSL 3.5 has no ECH.** The pinned 3.5.9 has HPKE but no ECH API (no `ech.h`). ECH arrived in OpenSSL 4.0.0
  (2026-04-14) and is in 4.1.0: `SSL_set1_ech_config_list`, the `OSSL_ECHSTORE_*` functions, `SSL_CTX_set1_echstore`,
  `SSL_ech_get1_status`, `SSL_ech_get1_retry_config`, `SSL_OP_ECH_GREASE`. OpenSSL supports shared mode only, not split
  mode.
- **Support windows** (OpenSSL's release strategy): 3.5 LTS until 2030-04-08; 4.0 until 2027-05-14; 4.1 until
  2027-11-23; the next LTS, 4.2, is planned for April 2027.
- **What a move costs**, from an earlier build of `ksl` against 4.1.0 and the ECH spike of 2026-11-18 (a one-off
  experiment outside the repository, run on a copy of `ksl`):
  - The QUIC TLS interface `ksl` uses (`SSL_set_quic_tls_cbs` and its callbacks) is the same in 4.x, byte for byte in
    the headers.
  - `tools/openssl/build.sh` fails on 4.x: OpenSSL 4 creates `crypto/buildinf.h` read-only (mode 0444), and the script
    rewrites that file. The hosted `openssl-next` job, which builds 4.x weekly beside the pin
    (`gradle/openssl-next.toml`), most likely fails for the same reason.
  - `tools/openssl/configure-flags.txt` names four options 4.x removed (Configure only warns), and must not add
    `no-ech`.
  - `ksl` does not compile against 4.x with `no-deprecated`: `ksl_ocsp.c` uses `X509_STORE_get0_objects` and
    `X509_cmp_time`. Their replacement `X509_STORE_get1_objects` takes the store's lock itself, so the lock `ksl` takes
    around the call has to go, or it deadlocks.
  - The `ksl` C tests: 103 of 105 sections pass on 4.1.0 (all 105 on 3.5.9). Two revocation negatives fail:
    `revocation_stapling negative_client_mismatch` (the client sees no staple and the handshake passes, over QUIC, TLS
    1.3 and TLS 1.2) and `revocation_crls negative_crl_issuer_outside_path` (the handshake passes where
    CRL_SIGNATURE_FAILURE is expected). These are security regressions; their cause is not known yet.
  - Size on macOS arm64 (the JNI library, our flags): +9.6 % from 4.1.0 itself, +0.7 % more with the ECH API linked;
    `libcrypto.a` +7.1 %, `libssl.a` +15.3 %.
- **What the spike showed about ECH through `ksl`'s callbacks**: accepted ECH, key rotation, GREASE and rejection with
  retry configurations all work, apart from two OpenSSL 4.1.0 bugs and one gap in `ksl`:
  - **Bug A.** A client custom extension whose `add_cb` returns 0 ("do not send") makes the ECH ClientHello fail
    (`custom_ext_add: bad extension`, then an internal error). Every client context of `ksl` registers such an
    extension (`KSL_ABORT_EXT_TYPE` in `ksl_ctx.c`, used by `ksl_tcp_abort`), so every ECH handshake of `ksl` fails at
    once today. `ksl` can avoid it: register that extension only where it is needed, or abort another way.
  - **Bug B.** After a HelloRetryRequest, ECH fails with an internal error on the second ClientHello when the client
    sends any custom extension of its own. QUIC always sends one, the transport parameters, so every ECH handshake over
    QUIC that meets a HelloRetryRequest fails, and `ksl` cannot work around it. A patch of about 30 lines in two
    OpenSSL files (`ech-hrr-custom-ext.patch` of the spike) makes all 49 checks of the spike pass, HelloRetryRequest
    included. OpenSSL's own QUIC ECH test has no HelloRetryRequest.
  - **The name on rejection.** When the server rejects ECH, OpenSSL switches the name its verifier checks to the
    `public_name` of the ECH configuration, but `ksl_verify.c` checks the leaf against the inner name again and fails
    the handshake with `bad_certificate` instead of `ech_required`. `ksl_verify.c` must take the name OpenSSL checks on
    an ECH session, and the paused path of the platform verifiers (ADR-0012: Android, Apple, Windows) must hand that
    name to Kotlin, or they check the inner name too.

## Decision

- **Kuicksilver moves from OpenSSL 3.5 LTS to 4.1.x for 0.3.0, and to 4.2 LTS once it is released.** The pin in
  `gradle/openssl.toml` keeps its form: version, tarball SHA-256, signing key fingerprint; every target is built from
  the signature-checked tarball as before.
- **ECH in 0.3.0**: a client that takes the ECH configuration list from the origin's HTTPS record or from the application,
  retries once with the server's retry configurations, and sends GREASE ECH by default where it has none; a server in
  shared mode with key rotation and retry configurations. No split mode.
- **Bug A is worked around in `ksl`**: no client custom extension that declines to be sent on an ECH session; the bug is
  reported to OpenSSL as well.
- **Carried OpenSSL patches, as an exception** (owner decisions 2026-11-18: bug B, then bug C; 2026-11-19: M1,
  the padding of section 6.1.3, then the client checks of sections 5, 6.1.2, 6.1.6 and 6.2.1 and the GREASE length;
  2026-11-20: the client's flight on a rejection, section 6.1.7, then the ALPN padding of section 6.1.3; decided
  2026-11-21 (owner): the SVE probe that crashed on load, carried verbatim from upstream cb5f5d00e4 / PR #33481
  (openssl-4.1 658a1c947b), dropped with 4.1.1; decided 2026-11-25 (owner): the CPU denial of service
  CVE-2026-121482 that a peer's certificate causes on the CRL path, carried verbatim from upstream 54e14955ef / PR #33546
  (openssl-4.1 14a9f9ad6e), and the pin moves to the first 4.1.x release that has 14a9f9ad6e as soon as it ships,
  dropping the patch; 2026-11-26: the TLS 1.2 AES-GCM nonce; 2026-11-25 and 2026-12-03 (owner): the pin moved to 4.1.1).
  Until 0.3.0 the bundled OpenSSL had been the upstream release tarball exactly, checked by its signature and SHA-256 and
  nothing else. On 4.1.0 the build carried twelve minimal patches; since the move to 4.1.1 (2026-12-03, below) it carries
  eight, applied in this order:
  1. `openssl-4.1.1-ech-retry-configs-raw.patch` (M1, Kuicksilver's own code: `SSL_ech_get1_retry_config` checks only
     the framing of the server's `retry_configs` and hands them over as sent. OpenSSL 4.1 decodes them into a store first,
     which drops the whole list for one ECHConfig it cannot use, for a first entry of another version and for a list
     past 1500 bytes, and gives no way to tell a list that does not frame from those. `ksl` checks each ECHConfig itself);
  2. `openssl-4.1.1-ech-sni-padding.patch` (Kuicksilver's own code: the inner server_name padding of RFC 9849 section
     6.1.3 is max(0, M − D); OpenSSL 4.1 compares M with D + 9 and pads 9 bytes less);
  3. `openssl-4.1.1-ech-ee-checks.patch` (Kuicksilver's own code: the client checks the `encrypted_client_hello` of
     EncryptedExtensions at that message: `unsupported_extension` after an acceptance (section 5), `decode_error` for
     `retry_configs` that do not parse or have bytes after the list (sections 6.1.6, 6.2.1), and none handed out after
     GREASE; OpenSSL 4.1 checks only the list's length, so over TCP the client sent `ech_required` or nothing);
  4. `openssl-4.1.1-ech-psk-after-rejection.patch` (Kuicksilver's own code: `illegal_parameter` for a pre_shared_key in
     the ServerHello after a rejection, section 6.1.2; OpenSSL 4.1 resumes with the inner session's key);
  5. `openssl-4.1.1-ech-grease-length.patch` (Kuicksilver's own code: a GREASE payload of L+C, L the padded
     EncodedClientHelloInner a real offer of the same ClientHello would have, section 6.2.1; OpenSSL 4.1 picks 144 to 240
     at random);
  6. `openssl-4.1.1-ech-reject-client-flight.patch` (Kuicksilver's own code, the fix posted with upstream issue #33831: on
     a rejection the client answers a CertificateRequest with an empty Certificate and no CertificateVerify, section
     6.1.7, sends its Finished and then `ech_required` under the application keys, section 6.1.6; OpenSSL 4.1 sends the
     alert while the server's Finished is processed, before any of its flight, and with middlebox compatibility mode in a
     plaintext record);
  7. `openssl-4.1.1-ech-alpn-padding.patch` (Kuicksilver's own code: `SSL_CTX_ech_set_alpn_pad_target` and
     `SSL_ech_set_alpn_pad_target` set the size of the longest ALPN extension across the client's profiles, and the
     inner ALPN extension is padded up to it before the 32-octet rounding, a GREASE payload sized alike, section 6.1.3;
     OpenSSL 4.1 pads the server name only and has no API for anything else; upstream proposal drafted under #33844);
  8. `openssl-4.1.1-tls12-gcm-nonce-sequence.patch` (not ECH; added 2026-11-26 with the Ktor client's TLS 1.2 default,
     ADR-0026: RFC 9325 section 7.2.1 RECOMMENDS the 64-bit record sequence number as the TLS 1.2 AES-GCM
     nonce_explicit, and OpenSSL 4.1's record layer lets the provider start the invocation field with `RAND_bytes`
     (`gcm_tls_iv_set_fixed`). The record layer now passes the whole IV with an invocation field of zero (length -1, which
     the provider already takes), so the explicit nonce is 0, 1, 2 ... under each key. ChaCha20-Poly1305 was already
     sequence-based (RFC 7905 section 2). Kuicksilver's own code, minimal; an upstream issue is drafted for the owner, not
     filed; dropped with the first release that fixes it; C `tcp_tls12_gcm_nonce_is_the_sequence_number`).
  Dropped with the move to 4.1.1 (2026-12-03), each because the 4.1.1 tarball has its fix (the file after the patch on
  4.1.0 equals 4.1.1's in every line the patch touches; below, "The move to 4.1.1"):
  - `openssl-4.1.0-ech-hrr-custom-ext.patch` (was patch 1; bug B: ECH after a HelloRetryRequest with a client's own custom
    extension, which every QUIC client has; upstream openssl/openssl@981f976bb0, pull request #33246, issue #33231);
  - `openssl-4.1.0-ech-hrr-rejection.patch` (was patch 2; bug C: a rejection after a HelloRetryRequest ended with
    `illegal_parameter` instead of the rejection path of RFC 9849 section 6.1.6; the `ssl/statem/statem_clnt.c` hunk of
    pull request #33233, which 4.1.1 has verbatim: the only ECH change in its `statem_clnt.c`, so probably (inferred, not stated) the fix
    that its CHANGES.md lists as CVE-2026-120665, "ECH server name verification bypass after HelloRetryRequest");
  - `openssl-4.1.0-armcap-sve2-without-sve.patch` (was patch 10; not ECH: libcrypto's constructor `OPENSSL_cpuid_setup`
    executed the SVE instruction `cntb` whenever the kernel reported SVE2, and kernels without linux@064737920bdb report
    SVE2 without SVE on a CPU with SME but no SVE, such as an Android emulator on Apple M4, where `libksl` died with
    SIGILL while it loaded; upstream openssl/openssl@cb5f5d00e4, pull request #33481, openssl-4.1 658a1c947b);
  - `openssl-4.1.0-crl-dp-dos.patch` (was patch 11; not ECH: CVE-2026-121482, openssl/srt#560. With CRLs configured
    (`AnchoredCa(roots, crls)`, `X509_V_FLAG_CRL_CHECK_ALL`), `crl_crldp_check` built the full name of every
    nameRelativeToCRLIssuer distribution point of a certificate again for each CRL of its issuer that has an
    issuingDistributionPoint, in `check_revocation`, which runs before any signature on the path is checked: a peer's
    leaf under a configured issuer's name, signed by nobody, with about 4,400 such points in the 100 KiB certificate list
    cost 27 ms of CPU per such CRL and 0.83 s against 32 of them (macos-arm64, `test_revocation.c`
    `revocation_crl_distribution_points`). The fix builds the names once per certificate and fails closed on more than 16
    relative points when such a CRL is scored; `ksl` reports that refusal, `X509_V_ERR_UNSPECIFIED` in OpenSSL
    (internal_error), as `X509_V_ERR_UNABLE_TO_GET_CRL`: unknown_ca, `VerifyReason.UnknownRevocationStatus`. Upstream
    openssl/openssl@54e14955ef, pull request #33546, openssl-4.1 14a9f9ad6e; owner decision 2026-11-25: the pin moves to
    the first 4.1.x release that contains it, which 4.1.1 is).
  The rules for all of them:
  - bugs B and C were known upstream (B: issue #33231; C: pull request #33233) and are fixed in 4.1.1. Patch 2's bug is
    known upstream (issue #32170, pull request #32930 with the same fix); for patch 1, pull request #33405 covers part of
    the bug. The rest of patch 1 and patches 3 to 5 are drafted (2026-11-19) as one upstream report, to be filed (drafts
    E, H, I, J, K). Patch 6's bug is filed (#33831), with the patch as its proposed fix. Patches 1 to 5 are minimal, apply
    to OpenSSL master at 4a5704abc6d2 and 3a3f13563825 too (git apply), and their headers name the bug and the fix. Each
    patch is dropped on its own condition above, or with the first release that fixes its issue;
  - the patches live in the repository and are pinned by their SHA-256 next to the tarball's pin (`patch`,
    `patch_sha256`, then `patch_2`, `patch_2_sha256`, and so on, at most up to `patch_12`); `tools/openssl/build.sh` applies them in
    that order to the verified tarball (`apply-patch.pl`, exactly, all or none) and refuses a patch whose hash differs,
    and a patch without all the ones before it;
  - the patches and their hashes are listed in the build's provenance (`provenance.txt`, the release provenance and the
    SBOM) and are part of the build cache's key and of `configure-target.txt`;
  - the reproducibility checks (the double build, `tools/verify/verify-release.sh`) rebuild with the same patches;
  - no further patch is carried without a new decision;
  - the other gaps of OpenSSL 4.1 are closed in `ksl` without a patch (below, "ECH in `ksl`"): section 7.1, a server
    that accepts an inner ClientHello offering TLS 1.2; a GREASE suite that never changes; keys sharing a config_id.
    `ksl`'s own checks of sections 5, 6.1.2, 6.1.6 and 6.2.1 stay as a second line behind patches 3 and 4.
  - **Bug L (found 2026-11-19).** A store made by `OSSL_ECHSTORE_new_config` builds its HPKE info from other bytes than
    the same key read back from PEM or published in DNS, so a server using such a store directly decrypts no client
    configured from DNS. `ksl` loads keys from PEM only (`ksl_ech_keys_new`, `OSSL_ECHSTORE_read_pem`) and never hands
    over a store made in memory; C test `ech_accept` pins that path. Upstream: covered by OpenSSL pull request #32397
    (open), so it is not filed again.
  - **Keys sharing a config_id (found 2026-11-19).** OpenSSL 4.1's server tries only the first key whose config_id
    matches and does not go on to the next when it does not decrypt (RFC 9849 section 7.1 has it go on). Two keys made
    apart share a config_id in 1 case of 256, and a client of the second would be rejected. `ksl_ech_keys_new` refuses
    such a set (section 4.1: distinct config_ids); the error says to make one of the keys again. Drafted for the upstream
    report (2026-11-19), to be filed.
- **On rejection the certificate is checked against the `public_name`**, in `ksl_verify.c` and on the paused path of the
  platform verifiers alike.
  The implementation comes with the move to 4.1.x, not with this ADR.

## Consequences

- **A non-LTS window.** From 0.3.0 until 4.2 LTS ships, the bundled OpenSSL is a release with a short support window
  (4.1 until 2027-11-23). The move to 4.2 is a planned patch release (since 2026-11-26 a minor release, by the
  [version policy](../roadmap.md#version-policy)); until then the commitments of SECURITY.md for
  OpenSSL advisories apply to 4.1.x unchanged.
- **The move is not a version bump.** Before the pin changes: `build.sh` removes the read-only `crypto/buildinf.h`
  before rewriting it (which also fixes the `openssl-next` job), `configure-flags.txt` drops the removed options,
  `ksl_ocsp.c` moves to the non-deprecated calls without its own store lock, the bug A workaround and the
  `public_name` check land, and the two failing revocation negatives are root-caused and fixed. Until they pass,
  the switch does not happen: they guard revocation checks this project made a security property (threat model 3.6a).
- **Binary size** grows (about 10 % for the JNI library in the measurement above); the size gates of the AAR, the iOS
  framework and the JNI libraries are measured again and their limits changed only by decision.
- **Reproducibility**: a new pin (tarball, signature, SHA-256), a reviewed `configure-flags.txt`, and new baselines for
  the double build and for `tools/verify/verify-release.sh`; releases before 0.3.0 keep verifying against their own pin.
- **Documents and checks that name 3.5** change with the move: SECURITY.md (OpenSSL), docs/stability.md, the README,
  the troubleshooting text of `KslException.Version`, and the system-OpenSSL build mode on Linux, which today refuses
  4.x and will then need 4.x for ECH.
- **A patched OpenSSL until upstream fixes the bug.** A user who verifies a release no longer gets the upstream tarball
  alone: the published OpenSSL is that tarball plus the carried patches, whose hashes are pinned and listed in the provenance, and
  `verify-release.sh` applies them before comparing. The patches are reviewed like our own code, and every OpenSSL update
  checks whether each is still needed.

## Alternatives rejected

- **Two builds, 3.5 by default and 4.1 for ECH.** Every native target built twice, two reproducibility baselines, and a
  feature that silently depends on which artifact a user picked.
- **Backporting ECH to 3.5.** About 4000 lines in `ssl/ech` plus state-machine changes, carried as our own patch for
  years: far beyond the one bug fix of about 30 lines that this ADR allows, temporarily.
- **BoringSSL or AWS-LC.** Mature ECH, but the QUIC glue of `ksl` would be rewritten (`SSL_set_quic_method` instead of
  `SSL_set_quic_tls_cbs`) together with the ticket, 0-RTT and verification-pause code; BoringSSL has no versions. Not for
  0.3.0; ADR-0002's fallback stays a possibility.
- **Waiting for 4.2 LTS.** No non-LTS window, but no ECH in 0.3.0, against the owner's decision.
- **Shipping 4.1.x unpatched and documenting the failure after a HelloRetryRequest.** ECH over QUIC would fail whenever
  a server answers with a HelloRetryRequest (another key exchange group), and retrying without ECH would reveal the
  server name; the owner chose the patch.

## Implementation

### The move to 4.1.0 (2026-11-18)

- **Pin.** `gradle/openssl.toml` names 4.1.0: the tarball's SHA-256 is the one of the release's own `.sha256` file, and its
  signature verifies with the vendored release key (`tools/openssl/openssl-release-key.asc`), made by the signing subkey
  `C46ED3F2CBEFDA1FDAADA44264ED7B1DCCE71CB2` of the pinned primary `B146647E45A7B33947AB226B2A2C87D161692D40`.
- **Build.** `build.sh` removes the read-only `crypto/buildinf.h` before rewriting it; `configure-flags.txt` no longer names
  `no-engine`, `no-atexit`, `no-ssl3` and `no-ssl3-method` (removed in 4.0: engines, `OPENSSL_atexit` and SSLv3 are gone),
  and does not name `no-ech`.
- **`ksl`.** `ksl_ocsp.c` takes the CRLs of the store with `X509_STORE_get1_objects`, which takes the store's lock itself,
  so the lock `ksl` held around the call is gone (holding it would deadlock); a snapshot that cannot be made counts as
  "listed", so the delegated responder in question is refused (fail closed). A responder certificate's validity is read
  with `ASN1_TIME_cmp_time_t`; a time that does not parse refuses the responder (`X509_cmp_time` answered 0 for it, which
  passed).
- **The two revocation negatives.** Both are changes in OpenSSL, not in `ksl`'s client checks:
  - `negative_client_mismatch`: since 3.6 an OpenSSL server staples a response only when one of its single responses
    names the certificate it sends by serial number and issuer name hash (`ssl/statem/statem_srvr.c`,
    `ossl_get_ocsp_response`, the TLS 1.3 multi-stapling support), so the test server, which forced another
    certificate's response, sent none and the client had nothing to refuse. The test now forces a response for the
    leaf's serial and issuer name under another issuer key (`ocsp-other-issuer-key`, from the regenerated revocation
    PKI): the OpenSSL server staples it and the client refuses it, as before, because it compares the whole certID (RFC
    6960 section 3.2, 1). A response for another serial is asserted not to be stapled at all.
  - `negative_crl_issuer_outside_path`: OpenSSL 4 checks the CRLs of a partial chain only below its trust anchor
    (`crypto/x509/x509_vfy.c`, `revocation_check_end`: `num_untrusted - 1` under `X509_V_FLAG_PARTIAL_CHAIN`), where 3.5
    checked the anchor too under `X509_V_FLAG_CRL_CHECK_ALL`. So an `AnchoredCa` whose root is an intermediate was no
    longer checked against its issuer's configured CRL: neither the documented fail-closed case (the CRL's issuer is
    not among the roots) nor an intermediate that the root's CRL revokes (`negative_crl_anchor_revoked`, new). `ksl`
    now checks such an anchor itself (`ksl_ocsp.c`, `anchor_status`): when a configured CRL names the anchor's issuer, the
    anchor is verified on its own as the target of a path without `PARTIAL_CHAIN` against the same store, time and
    security level with `X509_V_FLAG_CRL_CHECK`, and a CRL error of that check fails the handshake; a path that does not
    build leaves the CRL unverifiable (`X509_V_ERR_CRL_SIGNATURE_FAILURE`, decrypt_error, as before).
- **Size** (macOS arm64, the JNI library of the JVM artifact, `-Os`, stripped as released): 2,544,072 bytes on 3.5.9,
  2,809,416 on 4.1.0 (+265,344, +10.4 %); `libcrypto.a` 5,170,512 → 5,539,528 (+7.1 %), `libssl.a` 804,048 → 926,824
  (+15.3 %). The size gates are measured again on the matrix; their limits change only by decision.
- **Android size gate, decided 2026-11-21 (approved by the owner).** The arm64-v8a `libksl.so` of the AAR grew from
  3,136,784 bytes (main, 3.5.9) to 3,487,568 (4.1.0 with ECH, the carried patches and `ksl`'s ECH code) and failed the
  3,200,000 limit; armeabi-v7a 2,452,436 → 2,649,380, x86_64 3,991,440 → 4,219,328. The link maps put most of it on
  OpenSSL 4 itself (generated parameter decoders, the AES-CBC-HMAC-SHA ETM ciphers with their armv8 assembly, which no
  Configure option removes); ECH and HPKE in OpenSSL add about 38,000 bytes, `ksl`'s own C about 11,000; no debug
  information or symbol table is shipped. `configure-flags.txt` turns off the three KDFs 4.x adds that nothing uses
  (`no-ikev2kdf`, `no-snmpkdf`, `no-srtpkdf`), which brings the libraries to 3,473,712 (arm64-v8a), 2,637,372
  (armeabi-v7a) and 4,205,360 (x86_64). `tools/check/size.sh` now fails above 3,550,000 and warns above a target of
  3,500,000 (was 3,200,000 and 2,900,000), in `tools/ci/local-matrix.sh` and the CI android job alike.

### The move to 4.1.1 (2026-12-03)

- **Pin.** `gradle/openssl.toml` and `gradle/openssl-next.toml` name 4.1.1 (released 2026-12-01). The tarball came from
  the GitHub release `openssl-4.1.1` (`gh release download`); its SHA-256
  `cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62` is the one of the release's own `.sha256` file and
  of the downloaded bytes, and `tools/openssl/fetch.sh` verifies its signature with the vendored release key, made by the
  same signing subkey `C46ED3F2CBEFDA1FDAADA44264ED7B1DCCE71CB2` as 4.1.0's.
- **Four patches dropped, each proved against the 4.1.1 source.** For each, the file 4.1.0 has after the patch was
  compared with 4.1.1's file: every line the patch adds or removes is the same in 4.1.1, and the patch applies in reverse
  to 4.1.1 (`patch -R --dry-run`); what else differs in those files is unrelated 4.1.1 work.
  - `ech-hrr-custom-ext` (openssl/openssl@981f976bb0): `ssl/statem/extensions.c` 1190-1199, the custom extensions'
    flags reset for every inner ClientHello (`s->ext.ech.attempted == 0 || s->ext.ech.ch_depth == 1`); the rest of
    that file is the same as after the patch.
  - `ech-hrr-rejection` (pull request #33233; probably CVE-2026-120665 of CHANGES.md, inferred): `ssl/statem/statem_clnt.c` 2049
    (`after_hrr`), 2094 (the disagreeing confirmation is `illegal_parameter`) and 2116 (the `public_name` fallback only
    without a HelloRetryRequest); the other differences in that file are DTLS 1.3 KeyUpdate handling, post-handshake
    authentication after close_notify and the middlebox-compatibility macro.
  - `armcap-sve2-without-sve` (cb5f5d00e4 / 658a1c947b): `crypto/armcap.c` 471, the vector length probed only when both
    `ARMV8_SVE` and `ARMV9_SVE2` are set; the other difference is the Neoverse N3/V3 entries of the SHA3 list.
  - `crl-dp-dos` (54e14955ef / 14a9f9ad6e; CHANGES.md: CVE-2026-121482): `crypto/x509/x509_vfy.c` 38 (`MAX_DP_NAMES`),
    1407 (`get_crldp_full_names`) and 2174 (the names built once per certificate); the other difference is the DANE
    fix of CVE-2026-84786 in `check_dane_pkeys`.
- **Eight patches rebased.** Their hunks are unchanged; `ech-ee-checks`, `ech-psk-after-rejection`, `ech-grease-length`
  and `ech-reject-client-flight` start further down (`extensions_clnt.c` +22 lines, `statem_clnt.c` +80 to +93 lines,
  4.1.1's own changes above them), the others apply at the same lines. The files are renamed `openssl-4.1.1-*` (the
  name says which release a patch applies to exactly) and renumbered `patch` to `patch_8`; their headers record the
  rebase. 4.1.0 with the twelve patches and 4.1.1 with the eight give the same lines in every hunk of the eight.
- **What else 4.1.1 changes for Kuicksilver** (CHANGES.md, and the code diff where noted): the ECH fixes above; an ECH
  client that was rejected checks the server's ALPN against the outer ClientHello's list (`tls_parse_stoc_alpn`), only when an outer ALPN list is
  set, which `ksl` never does, so it has no effect for Kuicksilver (code diff); a server no longer keeps every
  repeated ClientHello for ECH (CVE-2026-123780); the TLS 1.3 binder buffer fix in `tls_construct_ctos_psk`, a client-side memory-safety
  fix on the resumption PSK path (code diff). The QUIC
  fixes are in OpenSSL's own QUIC stack, which Kuicksilver does not use.
- **Size** (macOS arm64, `-Os`): the sections of `libcrypto.a` grow by 1,590 bytes and those of `libssl.a` by 4,134
  (5,724 in all, before the linker drops what is unused); the JNI library grows by 16 bytes (3,355,352 to 3,355,368).
  The Android size gate (`tools/check/size.sh`, 3,550,000 bytes, target 3,500,000) is measured again by CI; the limits
  stay.

### The carried patch for bug B

- **The patch** (dropped with 4.1.1, 2026-12-03). `openssl-4.1.0-ech-hrr-custom-ext.patch`, one hunk in
  `ssl/statem/extensions.c` (`tls_construct_extensions`): the SENT and RECEIVED flags of the custom extensions are reset
  at the start of every inner ClientHello (`ch_depth == 1`), the second one after a HelloRetryRequest included, where
  4.1.0 resets them only without ECH. Since 2026-11-18 it is upstream's hunk of commit openssl/openssl@981f976bb0 verbatim (it replaced
  the bug-B half of the spike's patch, which differed only in its comment; both compile to the same `extensions.o`);
  bug A is not patched (below). Its text starts with a description naming the commit, the bug and the fix.
- **Pinned and applied.** `gradle/openssl.toml` names the file (`patch`) and its SHA-256 (`patch_sha256`).
  `tools/openssl/build.sh` refuses a patch whose hash differs before it looks at anything else, copies the verified
  tree and applies the patch with `tools/openssl/apply-patch.pl` (Perl, which every build image has; no fuzz, no
  offset, every hunk at the line it names, nothing written unless every hunk matches). The hash is part of the build
  cache key, of the target line (`patch-sha256=<first 16 hex digits>` in `configure-target.txt` and `--print-target`)
  and of `provenance.txt`, which `-Pkuicksilver.openssl.prebuilt` compares; the release provenance
  (`tools/release/provenance.py`) lists the file and its hash, the SBOM's OpenSSL component carries the property
  `kuicksilver:openssl:patch`. The double build and `verify-release.sh` run the same `build.sh`, so they apply it too.
  `tools/openssl/apply-patch-test.sh` (CI lint) keeps the applier exact and the hash check in place.
- **Leaving.** Renovate's note for an OpenSSL update says to check the release for the fix: the patch, its two pin
  lines and the file went with 4.1.1 (2026-12-03; the later patches were renumbered). `gradle/openssl-next.toml` carries the same lines while it
  names a release without the fix, so the `openssl-next` job tests what would ship.
- **Upstream.** Bug B is OpenSSL issue #33231, fixed by openssl/openssl@981f976bb0; bug A is issue #33487 with pull request #33532 in
  review. Nothing is filed from here.

### ECH in `ksl` (2026-11-18)

- **API** (additive under ABI 7, numbered from 15 so that the other 0.3.0 additions keep the numbers below):
  `KSL_OPT_ECH_GREASE` (15), `KSL_SET_ECH_CONFIG_LIST` (15), `KSL_GET_ECH_STATUS` (15), `KSL_GET_ECH_RETRY_CONFIGS` (16),
  `KSL_GET_VERIFY_NAME` (17), `ksl_ech_config_list_check` and `ksl_ctx_set_ech_keys` (`kuicksilver-native/src/c/ksl.h`,
  `ksl_ech.c`).
- **Bug A, worked around in `ksl`.** `ksl_tcp_abort`'s ClientHello extension is registered only on a client context that
  allows TLS 1.2 (`KSL_OPT_MIN_VERSION KSL_TLS1_2`), the only one where a renegotiation can happen; such a context takes
  no ECH configuration (`KSL_E_NOT_SUPPORTED`). ECH never needs TLS 1.2, and GREASE ECH is not affected (OpenSSL does not
  build an inner ClientHello for it). Kuicksilver contexts are TLS 1.3 only unless `TlsVersions.Tls12And13` is chosen
  for TCP.
- **The ECHConfigList is checked entry by entry.** OpenSSL refuses a whole list for one ECHConfig it cannot use (another
  version is skipped, but an unsupported KEM, suite or mandatory extension, or a bad `public_name`, fails the list),
  where RFC 9849 ignores that ECHConfig alone; `ksl_ech_config_list_check` hands each entry to OpenSSL as a list of one
  and keeps those it takes. Before that, `list_syntax_ok` checks the syntax OpenSSL leaves out: an ECHConfig of
  version 0xfe0d well formed to its last byte, no extension type twice (section 4.2). It is the one ECH parser of `ksl`
  (fuzz mode `0xfc`), for lists from DNS, configurations and `retry_configs` alike (the first carried patch gives it
  the server's bytes).
- **Outcomes OpenSSL 4.1 does not refuse (2026-11-19).** A rejection is recorded when our `ech_required` goes out
  (`info_cb`). A server that resumed a session after a rejection (section 6.1.2), `retry_configs` that do not parse
  (sections 6.1.6, 6.2.1) and `retry_configs` on an accepted ECH (section 5) are refused by OpenSSL itself with the
  alert the section names, over TCP and QUIC, since patches 3 and 4. `ksl`'s own checks stay as a second line: such an
  outcome is never reported as a rejection (no retry configurations, never "securely disabled"), and a completed
  handshake with them fails before it counts as established.
- **The server's side of section 7.1.** ksl's ClientHello callback sees the decrypted inner ClientHello of an accepted
  ECH and refuses one that offers TLS 1.2 or below with `illegal_parameter`; OpenSSL 4.1 does not check it.
- **GREASE (section 6.2.1).** Each GREASE handshake takes one of the suites a Kuicksilver client uses with a real
  ECHConfig (HKDF-SHA256 with AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305) at random, set when the handshake starts
  (`SSL_ech_set1_grease_suite` marks the session as GREASE, so not at `ksl_ssl_new`, where a configuration may still
  follow).
- **The key lock.** A server context's ECH key lock is made by `ksl_ctx_new`: the first `ksl_ctx_set_ech_keys` making it
  lazily raced other setters and session creation (ThreadSanitizer). `kuicksilver-tls` gives the initial keys when it
  builds the context, not at the first session.
- **The name on rejection.** `ksl_match_leaf` takes the name OpenSSL verifies (`X509_VERIFY_PARAM` host, which OpenSSL
  replaces by the `public_name` on rejection), and `KSL_GET_VERIFY_NAME` hands it to the paused path.
- **Rotation.** The keys are an `OSSL_ECHSTORE` held by the context and replaced whole under a lock, also on a frozen
  context; every session takes its own copy when it is made (`SSL_set1_echstore`), so `SSL_CTX_set1_echstore`, which
  swaps the context's store without a lock, is never used.
- **System OpenSSL.** ECH is compiled only with the bundled OpenSSL 4 (`KSL_HAS_ECH`): the system-OpenSSL build mode keeps
  its range of 3.5 to 3.x, which has no ECH, and a system 4.x would lack the carried patches. Such a build reports ECH
  unavailable.
- **Bug C (found 2026-11-18; the second carried patch until 4.1.1, owner decision 2026-11-18).** After a HelloRetryRequest, OpenSSL
  4.1.0's client takes any `encrypted_client_hello` extension in the HelloRetryRequest for an acceptance
  (`statem_clnt.c`: `hrrsignal_p != NULL`), and a server that rejects ECH may send one with eight random bytes (RFC 9849
  section 7.1; OpenSSL's own server does: `extensions_srvr.c`, `tls_construct_stoc_ech`). The client then ended the
  handshake with `illegal_parameter` at the ServerHello instead of authenticating the `public_name` and sending
  `ech_required` with the retry configurations, so a client whose configuration was out of date could not recover when
  the server also asked for another key share. The same path ran the fallback to the `public_name` twice, the second time
  overwriting (and leaking) the saved inner name. `openssl-4.1.0-ech-hrr-rejection.patch` carries the
  `statem_clnt.c` hunk of OpenSSL pull request #33233 (since 2026-11-18; it replaced our own fix of the same branch):
  after a HelloRetryRequest the client keeps that message's verdict and aborts with `illegal_parameter` whenever the
  ServerHello's confirmation disagrees with it, in either direction (RFC 9849 section 6.1.4: acceptance "is determined
  by the server's initial message"; our fix covered only an accepting HelloRetryRequest followed by a rejecting
  ServerHello), and falls back to the `public_name` only at the first message. `test_ech.c` (`ech_rejected_after_hrr`,
  QUIC and TCP, and the retry) fails without it. OpenSSL 4.1.1 has that hunk (its `tls_process_server_hello`,
  `statem_clnt.c` lines 2049, 2094 and 2116; probably the fix of CVE-2026-120665, inferred), so the patch went with the move to
  4.1.1.

### ECH in the Ktor engines (2026-11-18)

- **Where a client's configuration comes from.** Per connection: `ech.configLists` of the host, else the `ech` of the HTTPS
  record whose endpoint it goes to (RFC 9848), else GREASE (`EchRoutesOfEndpoints.of`). Until 2026-12-26 the record's went
  first. The order was turned round because an unprotected DNS answer can be forged: the forger's key in it would have read
  the name the application protects with a list from a source it trusts (RFC 9849 section 10.2: "any attacker which can
  inject DNS responses [...] can supply clients with fake ECH configurations"). An outdated entry costs a retry, as section
  6.1.6 has it; when the server disables ECH in an authenticated answer the next connection has ECH off, and the record's list
  is not tried in between, and an answer that is not authenticated fails the connection. A record's value is framing-checked by the SVCB codec (a
  malformed one drops the RRset, RFC 9460 section 2.2) and parsed by `EchConfigList` at connect time; one without a usable
  ECHConfig counts as none: GREASE without a `configLists` entry (RFC 9849 section 6.1), and then its
  endpoint is left out when another record of the set has a usable `ech`. A `configLists` key no request's host can equal is refused, and so is an IP address (RFC 6066 section 3: no server name).
- **One retry, per endpoint.** `EchRoute` holds the offer of a request's connections to one endpoint, shared by the QUIC
  and TCP sides of the race: a rejection sets the retry's offer (the retry configurations, or none: "securely disabled"),
  a sibling's rejection with the same offer takes it instead of a second retry (ECH off only when its own rejection
  brought no retry configurations either), and a rejected retry is the failure
  (section 6.1.6). The retry reuses the request's resolution (no new lookup, as the section requires). Retry
  configurations are not stored (section 6.1.8 is a MAY; storing them would be a tracking vector to scope).
- **SVCB-reliant and the wait.** With ECH from the records the resolution is waited for like a protected one (RFC 9848
  section 5.3); when every ServiceMode endpoint has `ech` (section 5.1) neither the origin nor the AliasMode endpoint
  nor an Alt-Svc alternative without its own `ech` is tried.
- **0-RTT.** The early data rides under the inner ClientHello's PSK; OpenSSL copies `early_data` to the outer one and adds
  a GREASE PSK there (section 6.1, rules 6 and 7). A rejected handshake shows after `connectEarly` returned: the request,
  which the server ignored, is sent once more, and the connection's rejection sets the route's retry.
- **Pins and TOFU.** The `public_name`'s certificate is authenticated by the base trust; pins are the origin's (RFC 7469)
  and do not apply to it, since that connection only reports the rejection. TOFU takes no first contact from a rejection.
- **Proxies.** Inside a CONNECT or SOCKS5 tunnel the origin's ECH applies (`configLists` or GREASE; no HTTPS records
  through a proxy, RFC 9460 section 3.2). The hop to the proxy is plain TCP: there is no ClientHello to it, so neither ECH
  nor GREASE arises there; a TLS connection to a proxy, if one is added, gets GREASE like any server without a
  configuration (section 6.2.1) and never the origin's configuration.
- **Server.** `echKeys` on the TLS connector (TCP and HTTP/3) and `kuicksilver.tls.echKeys`; the `sniSelector` sees the
  `public_name` during a rejection and its certificate is the one the client checks.
- **No client certificate on a rejection.** With the sixth patch (the eighth until 4.1.1) the client answers a
  CertificateRequest with an empty Certificate (RFC 9849 section 6.1.7), sends no CertificateVerify, sends its Finished and then `ech_required` (section
  6.1.6), as BoringSSL does; over QUIC that flight leaves in the packets of the CONNECTION_CLOSE. The C test
  `ech_rejection_sends_no_client_certificate` (the server reads the empty Certificate, the Finished and then the alert) and
  `EchRejectionFlightTest` (QUIC transport) pin it. Upstream issue https://github.com/openssl/openssl/issues/33831.

