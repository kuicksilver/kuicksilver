# Which module

| Artifact (`io.kuicksilver:`) | What it is | Guide |
|---|---|---|
| `kuicksilver-native` | the `ksl` C shim with OpenSSL inside (version pinned in `gradle/openssl.toml`), its JNI and cinterop bindings, the native loader | [architecture](https://github.com/kuicksilver/kuicksilver/blob/v0.3.0-rc1/docs/architecture.md) |
| `kuicksilver-tls` | TLS configuration, trust (platform, private CA, SPKI pins, TOFU), TLS over any byte channel | [tls.md](tls.md) |
| `kuicksilver-ktor-network` | `Socket.tls()` / `Socket.tlsServer()` for ktor-network sockets | [tls.md](tls.md) |
| `kuicksilver-quic` | QUIC transport: streams, datagrams, migration, coroutine API and sans-IO core | [quic.md](quic.md) |
| `kuicksilver-http3` | HTTP/3 and QPACK over `kuicksilver-quic` | [http3.md](http3.md) |
| `kuicksilver-http2` | HTTP/2 and HPACK: a sans-IO core over any byte stream and its coroutine runtime (experimental, for the engines) | [architecture](https://github.com/kuicksilver/kuicksilver/blob/v0.3.0-rc1/docs/architecture.md) |
| `kuicksilver-ktor-client` | `HttpClient(Kuicksilver)`: HTTP/3, and HTTP/2 or HTTP/1.1 over TLS, Alt-Svc discovery, racing, fallback | [ktor.md](ktor.md) |
| `kuicksilver-ktor-server` | `embeddedServer(Kuicksilver)`: HTTP/1.1 and HTTP/2 over TLS on TCP and HTTP/3 on UDP, same port | [ktor.md](ktor.md) |

Each module depends only on the layer directly below it (ADR-0005). `kuicksilver-testing` (network simulator and
in-memory UDP), `kuicksilver-bench`, `kuicksilver-interop`, `kuicksilver-soak`, `kuicksilver-engine-interop` and the
Dokka plugin `kuicksilver-dokka` live in this repository but are not published.

---

Kuicksilver 0.3.0-rc1 documentation. All pages: [index.md](index.md).
