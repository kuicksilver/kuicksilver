# Module kuicksilver-ktor-server

The Ktor server engine `embeddedServer(Kuicksilver)`: HTTP/2 and HTTP/1.1 over TLS on TCP and HTTP/3 on
UDP on the same port, with Alt-Svc advertising. Guides: `docs/guide/ktor.md`, `docs/guide/deployment.md`.

A first server (the quickstart's, `docs/guide/quickstart.md`; the module's samples compile this copy, which guide-sync compares):

<!-- guide:module-ktor-server:hello -->
```kotlin
embeddedServer(Kuicksilver, configure = {
    tls { pemFiles("fullchain.pem", "privkey.pem") } // the key: unencrypted PKCS#8, "BEGIN PRIVATE KEY"
    tlsConnector { port = 8443 } // TCP 8443: HTTP/2 and HTTP/1.1; UDP 8443: HTTP/3
}) {
    routing {
        get("/") { call.respondText("Hello over ${call.request.httpVersion}\n") }
    }
}.start(wait = true)
```

# Package io.kuicksilver.ktor.server

`Kuicksilver` (the engine factory), `KuicksilverApplicationEngine` and its configuration, the TLS connector, the event
listener, and what a call can read about its connection (peer certificates, early data, priority).
