# ADR-0011. Trust rules: the name can be replaced but not disabled; the pin is always checked

Date: 2026-10-02. Status: accepted (approved by the owner 2026-10-02).

## Context

A typical TLS misconfiguration: "hostname check disabled + system trust" — any publicly valid certificate passes. The real scenarios for replacing the name are TLS proxies and tunnels that present their own certificate rather than the end host's.

## Decision

`TrustConfig`: `Platform` (default) / `AnchoredCa` / `ExpectedName(name, base)` / `Pinned(spki, base)` / `Tofu(store)` / `Custom(verifier)`.
1. The hostname check can be replaced (`ExpectedName`) but not disabled — the API has no mode without a name; `Custom` must check the name by contract.
2. The pin is always checked, even if `base` trusts the chain ("AND", not "OR").
3. The platform verifier is used only for `Platform`; all other modes use the OpenSSL verifier. Every check has a negative control (see threat-model §5).

Cross-check 2026-10-02: the rule "pin always, regardless of the name check" matches OkHttp (`CertificatePinner.check` unconditionally after `HostnameVerifier`) and Android NSC; separating SNI from the verified name matches OpenSSL (`SSL_set_tlsext_host_name` vs `SSL_set1_host`); forbidding the name check from being disabled is stricter than every reference (RFC 9525 §6.6 allows a switch, but "MUST NOT … by default"). The pin is matched against the validated chain (RFC 7469 §2.6), `Custom` is marked `@DelicateKuicksilverApi` after the `danger` module of rustls. Session resumption does not bypass the check: the cache key includes the `TrustConfig` hash and the name.

## Consequences

- One cannot accidentally end up with "trust everything".
- Proxy scenarios are covered without disabling protection.

## Implementation (2026-10-02)

The rules are implemented in `kuicksilver-tls`: the name is checked by the `ksl` matcher on every path (in pause mode — after the platform verdict), `ExpectedName` substitutes the name from the configuration, pins are compared against the validated chain (`X509_STORE_CTX_get1_chain` on the OpenSSL path, the platform verifier's chain otherwise), resumption re-checks trust against the stored chain.

Security review (2026-10-14): on the OpenSSL verifier's path (`AnchoredCa`, `Platform` on Linux, `Pinned`/`ExpectedName` over them) the client used to re-check only the pins on resumption, so a leaf that expired after the full handshake kept resuming (and sending 0-RTT) for the ticket's lifetime. Now a client verifies the cached presented chain again with `ksl_ctx_verify_chain` before it offers the ticket — the context's trust store and verify parameters, the current time, the reference identifier and the purpose, as the handshake did — and runs a full handshake when that fails; the pins are then checked against the cached validated chain. The platform and `Custom` paths re-run the verifier on the cached chain, as before. A server resuming a client session holds only the client's leaf, so it does not re-verify: the verdict travels with the ticket, which is bound to the server's trust configuration (`sid_ctx`) and lives at most `SessionTicketConfig.ticketLifetime`. A missing EKU is accepted (RFC 5280 §4.2.1.12, as in Go and webpki), a wrong one is rejected. The negative tests of threat-model §5 items 1–2 are green on JVM, macOS Native and Android.

When the rules are applied (2026-12-24, RFC 9846 section 6.2): every verdict falls while the peer can still be told. Pins over a trust OpenSSL verifies are judged inside its verify callback (`ksl_ctx_set_pins`), after trust, name and purpose, on the path it validated, so a refusal is `bad_certificate` before this side's handshake completes (a TLS 1.3 client whose certificate a server refuses has completed its own by then, RFC 9846 section 2, and reads the alert afterwards); before, they were compared in Kotlin once the handshake had completed, where a TLS 1.3 client and a TLS 1.2 server can send no alert. The comparison in Kotlin stays as a second check on the same path. A client's trust in a cached session is decided before the ticket is offered on the platform and `Custom` paths too (they ran the verifier again only after the resumed handshake): a refusal drops the ticket and runs a full handshake. A server whose `ReloadableCa` was replaced since the ClientHello holds the certificate to both bundles in the callback (`ksl_ssl_set_client_ca`), and checks once more when the handshake completed. Two verdicts still come later, since nothing earlier can know them: `Tofu` when another connection stored another key for the name meanwhile, and a client CA replaced between the certificate and the end of the handshake.
