// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.samples

import io.ktor.utils.io.ByteReadChannel
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.http3Request

// The `@sample` targets of the API reference (Dokka's samples.from, kuicksilver.kmp.gradle.kts) and the code of Module.md
// (guide-sync compares the block under each marker): compiled with the tests on every target, so a sample that no longer
// compiles fails the build.

/** A GET on an HTTP/3 connection: the status at once, the body as a channel. */
// guide:module-http3:request
suspend fun requestOverHttp3(connection: Http3Connection): ByteReadChannel {
    val response = connection.request(http3Request("GET", "example.com", "/"))
    println(response.status)
    val body = response.body // a ByteReadChannel; reading it to the end completes response.trailers
    return body
}
