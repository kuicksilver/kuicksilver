// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.samples

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.kuicksilver.ktor.client.Kuicksilver
import io.kuicksilver.tls.TrustConfig

// The `@sample` targets of the API reference (Dokka's samples.from, kuicksilver.kmp.gradle.kts) and the code of Module.md
// (guide-sync compares the block under each marker): compiled with the tests on every target, so a sample that no longer
// compiles fails the build.

/** A client on the Kuicksilver engine that trusts a private CA: HTTP/2 or HTTP/1.1 first, HTTP/3 once Alt-Svc is learned. */
// guide:module-ktor-client:get
suspend fun getWithKuicksilver() {
    val client =
        HttpClient(Kuicksilver) {
            // name the engine: HttpClient() alone may pick another one
            engine { tls { trust = TrustConfig.fromPemFile("ca.pem") } }
        }
    println(client.get("https://localhost:8443/").version) // HTTP/2.0, then HTTP/3.0 once Alt-Svc is learned
    client.close()
}
