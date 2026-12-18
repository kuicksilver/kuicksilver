// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.sample.compose.android

import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.quicClientConfig
import io.kuicksilver.sample.compose.DEMO_SERVER_NAME
import io.kuicksilver.sample.compose.demoTrust
import io.kuicksilver.tls.TlsRole
import io.kuicksilver.tls.tlsConfig

/**
 * The QUIC client configuration of the demo's HTTP/3 lane, built with the top-level DSL (`tlsConfig`, `quicClientConfig`)
 * as a plain Android application calls it. The app itself goes through the Ktor engine; this function is here so that every
 * build of the app resolves top-level functions from the Kuicksilver AARs: tools/check/consumer-smoke.sh --android builds
 * it from mavenLocal() alone, where an AAR without its Kotlin module index (0.3.0-rc1) leaves both names unresolved.
 */
internal fun demoQuicClientConfig(): QuicClientConfig =
    quicClientConfig(
        tlsConfig(TlsRole.Client) {
            serverName = DEMO_SERVER_NAME
            alpn = listOf("h3")
            trust = demoTrust()
        },
    ) { }
