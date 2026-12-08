# Architecture Decision Records

One decision per file, numbered. Format: context, decision, consequences, alternatives rejected. Status values: proposed, accepted, superseded.

Documents and identifiers are in English.

| № | Title | Status |
|---|---|---|
| [0001](0001-thin-native-layer.md) | A thin native layer, everything else in Kotlin | accepted |
| [0002](0002-openssl-first-backend.md) | OpenSSL 3.5 is the first TLS backend, BoringSSL the fallback, the transport depends on the `QuicCrypto` interface | accepted; the 3.5 pin superseded by 0019 |
| [0003](0003-ksl-single-c-shim.md) | One narrow C shim `ksl` with a shared header for JNI and cinterop | accepted |
| [0004](0004-sans-io-core.md) | The QUIC core is sans-IO | accepted |
| [0005](0005-layer-dependency-direction.md) | Dependency direction `ktor → http3 → quic → tls → native` | accepted |
| [0006](0006-datagram-io-interface.md) | UDP behind the `DatagramIo` interface: portable and accelerated implementations | accepted |
| [0007](0007-symbol-prefixing.md) | Symbol isolation: a version script for JNI, OpenSSL symbol prefixing for Kotlin/Native | accepted |
| [0008](0008-no-0rtt-in-v1.md) | 0-RTT is disabled in v1 | superseded by 0015 |
| [0009](0009-no-http2-in-v1.md) | No HTTP/2 in v1 | superseded by 0017 |
| [0010](0010-apache-2-license.md) | Apache-2.0 license | accepted |
| [0011](0011-trust-config-rules.md) | Trust rules: the name can be replaced but not disabled; the pin is always checked | accepted |
| [0012](0012-certificate-verify-pause.md) | Certificate verification with a handshake pause (`SSL_set_retry_verify`), without upcalls from C | accepted |
| [0013](0013-0rtt-anti-replay-design.md) | Anti-replay design for 0-RTT: OpenSSL's ticket freshness check, a per-server replay register, idempotency decided by the application | accepted as revised by its 2026-10 review; implemented in 0.2.0 by ADR-0015, which amends the register's scope (one per process) |
| [0014](0014-ktor-engines-via-http3-endpoint.md) | The Ktor engines see the transport only through `Http3Endpoint` | accepted |
| [0015](0015-0rtt-implementation.md) | 0-RTT in 0.2.0: ksl ABI 6 early data, a per-server replay register keyed by ticket, configuration-bound tickets, HTTP/3 gating | accepted |
| [0017](0017-http2.md) | HTTP/2 in 0.3.0: a sans-IO `kuicksilver-http2` module next to `kuicksilver-http3`, no h2c, no server push | accepted; h2c and coalescing superseded by 0018 |
| [0018](0018-h2c-and-coalescing-in-030.md) | h2c (prior knowledge, opt-in) and connection coalescing across origins in 0.3.0 | accepted; h2c and coalescing implemented in 0.3.0 |
| [0019](0019-openssl-4-and-ech.md) | OpenSSL 4.1.x, then 4.2 LTS, for Encrypted Client Hello in 0.3.0 | accepted; the move to 4.1.0 implemented, the pin at 4.1.1 since 2026-12-03 |
| [0020](0020-pluggable-dns.md) | A pluggable name resolver for the Ktor client engine (`dns`), after OkHttp's `Dns`, sorted and raced by the engine | accepted |
| [0021](0021-qlog-http3-events.md) | qlog HTTP/3 events: the qlog 0.3 family (h3-events-04), one trace per connection written by the loop, field values redacted by default | accepted |
| [0022](0022-proxy-protocol.md) | The PROXY protocol on the server's TCP connectors: trusted sources only, the header first, the client in `origin` | accepted; implemented in 0.3.0 (experimental) |
| [0023](0023-https-proxy.md) | HTTPS proxies in the client engine: TLS to the proxy, HTTP/1.1 only, the proxy's own name and trust | accepted; implemented in 0.3.0 (experimental) |
| [0024](0024-connect-udp-over-http3.md) | CONNECT-UDP (RFC 9298) over HTTP/3 only, in `kuicksilver-http3`, with proxied QUIC through `DatagramIo` | accepted; implemented in 0.3.0 (experimental) |
| [0025](0025-zlib-and-brotli-in-libcrypto.md) | zlib and brotli, pinned and verified, compiled into libcrypto for TLS certificate compression | accepted |
| [0026](0026-configuration-in-blocks.md) | Configuration in 0.3.0: blocks, one name per concept, strict configuration-file keys, HTTP/2 on by default on the server | accepted; implemented in 0.3.0 |
