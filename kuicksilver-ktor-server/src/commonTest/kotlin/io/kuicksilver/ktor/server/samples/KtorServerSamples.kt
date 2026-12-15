// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server.samples

import io.ktor.server.engine.embeddedServer
import io.ktor.server.request.httpVersion
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.kuicksilver.ktor.server.Kuicksilver

// The `@sample` targets of the API reference (Dokka's samples.from, kuicksilver.kmp.gradle.kts) and the code of Module.md
// (guide-sync compares the block under each marker): compiled with the tests on every target, so a sample that no longer
// compiles fails the build.

/** One server on TCP and UDP 8443: HTTP/1.1, HTTP/2 and HTTP/3 with one certificate. */
// guide:module-ktor-server:hello
fun serveHello() {
    embeddedServer(Kuicksilver, configure = {
        tls { pemFiles("fullchain.pem", "privkey.pem") } // the key: unencrypted PKCS#8, "BEGIN PRIVATE KEY"
        tlsConnector { port = 8443 } // TCP 8443: HTTP/2 and HTTP/1.1; UDP 8443: HTTP/3
    }) {
        routing {
            get("/") { call.respondText("Hello over ${call.request.httpVersion}\n") }
        }
    }.start(wait = true)
}
