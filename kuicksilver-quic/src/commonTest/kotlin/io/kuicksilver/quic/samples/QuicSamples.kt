// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.samples

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.LineEnding
import io.ktor.utils.io.readLine
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.quicClientConfig
import io.kuicksilver.tls.TlsConfig

// The `@sample` targets of the API reference (Dokka's samples.from, kuicksilver.kmp.gradle.kts) and the code of Module.md
// (guide-sync compares the block under each marker): compiled with the tests on every target, so a sample that no longer
// compiles fails the build. GuideSamplesTest runs the same code against a server.

/** A client endpoint, one connection, one bidirectional stream: "ping" out, the server's line back. */
// guide:module-quic:echo
suspend fun connectAndEcho(
    serverAddress: InetSocketAddress,
    tlsClientConfig: TlsConfig,
    quic: QuicConfig,
): String? {
    val client = QuicEndpoint.bind(InetSocketAddress("0.0.0.0", 0))
    val connection = client.connect(serverAddress, quicClientConfig(tlsClientConfig) { this.quic = quic })
    val stream = connection.openBidi()
    stream.output.writeStringUtf8("ping\n")
    stream.output.flushAndClose()
    val reply = stream.input.readLine(LineEnding.Lenient)
    connection.close(code = 0, reason = "done")
    client.close()
    return reply
}

/** A server endpoint's loop body: the next connection, its first stream, the line echoed back. */
suspend fun acceptAndEcho(server: QuicEndpoint) {
    val incoming = server.accept()
    val echoed = incoming.acceptStream()
    echoed.output.writeStringUtf8(echoed.input.readLine(LineEnding.Lenient) ?: "")
    echoed.output.flushAndClose()
}
