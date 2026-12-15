# Module kuicksilver-ktor-client

The Ktor client engine `HttpClient(Kuicksilver)`: HTTP/3, and HTTP/2 or HTTP/1.1 over TLS, with Alt-Svc and HTTPS
record discovery, racing and fallback. Guide: `docs/guide/ktor.md`.

A first call (the quickstart's client, `docs/guide/quickstart.md`; the module's samples compile this copy, which guide-sync compares):

<!-- guide:module-ktor-client:get -->
```kotlin
val client = HttpClient(Kuicksilver) { // name the engine: HttpClient() alone may pick another one
    engine { tls { trust = TrustConfig.fromPemFile("ca.pem") } }
}
println(client.get("https://localhost:8443/").version) // HTTP/2.0, then HTTP/3.0 once Alt-Svc is learned
client.close()
```

# Package io.kuicksilver.ktor.client

`Kuicksilver` (the engine factory), `KuicksilverEngineConfig` and its HTTP/3, proxy, Alt-Svc and diagnostics options,
the event listener and the protocol diagnostics of a response.
