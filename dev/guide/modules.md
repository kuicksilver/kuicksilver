# Which module

An app that uses Ktor needs `kuicksilver-ktor-client` for its client, `kuicksilver-ktor-server` for its server, or both. A
protocol of your own over QUIC needs `kuicksilver-quic`. The other modules come along: each brings the ones it is built on.

| Artifact (`io.kuicksilver:`) | What it is | Guide |
|---|---|---|
| `kuicksilver-ktor-client` | `HttpClient(Kuicksilver)`: HTTP/3, and HTTP/2 or HTTP/1.1 over TLS, Alt-Svc discovery, racing, fallback | [Ktor client](client.md) |
| `kuicksilver-ktor-server` | `embeddedServer(Kuicksilver)`: HTTP/1.1 and HTTP/2 over TLS on TCP and HTTP/3 on UDP, same port | [Ktor server](server.md) |
| `kuicksilver-quic` | QUIC transport: streams, datagrams, migration, coroutine API and sans-IO core | [QUIC](quic.md) |
| `kuicksilver-http3` | HTTP/3 and QPACK over `kuicksilver-quic`, without Ktor | [HTTP/3](http3.md) |
| `kuicksilver-tls` | TLS configuration, trust (platform, private CA, SPKI pins, TOFU), TLS over any byte channel | [TLS](tls.md) |
| `kuicksilver-ktor-network` | `Socket.tls()` / `Socket.tlsServer()` for ktor-network sockets | [TLS](tls.md) |
| `kuicksilver-http2` | HTTP/2 and HPACK, which the Ktor engines use (experimental) | [architecture](https://github.com/kuicksilver/kuicksilver/blob/6f0667bf6051b897ec0b3e98bbdd43e128c0bd4a/docs/architecture.md) |
| `kuicksilver-native` | OpenSSL and the native code around it, with its JNI and cinterop bindings | [architecture](https://github.com/kuicksilver/kuicksilver/blob/6f0667bf6051b897ec0b3e98bbdd43e128c0bd4a/docs/architecture.md) |

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
