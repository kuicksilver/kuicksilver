// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.writeFully
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * A TLS failure whose OpenSSL text names the record layer only ("wrong version number", "http request") says what it
 * usually means: the other side does not speak TLS on that port. The OpenSSL text and code stay as they were.
 */
class TlsFailureHintTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** https:// to a plain-HTTP port: the server answers the ClientHello with an HTTP response. */
    @Test fun clientToAPlainHttpPortIsToldSo(): Unit =
        runBlocking {
            val toServer = ByteChannel(autoFlush = true)
            val fromServer = ByteChannel(autoFlush = true)
            launch { fromServer.writeFully("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n".encodeToByteArray()) }
            val e =
                assertFailsWith<TlsException.Protocol> {
                    withTimeout(10.seconds) { TlsConnection.client(fromServer, toServer, TcpFixtures.client()) }
                }
            val message = assertNotNull(e.message)
            assertTrue("wrong version number" in message, message)
            assertTrue("the peer does not speak TLS" in message, message)
            assertNotNull(e.openSslCode)
            fromServer.close()
        }

    /** http:// to a TLS port: the server reads an HTTP request where a ClientHello belongs. */
    @Test fun serverGivenAPlainHttpRequestIsToldSo(): Unit =
        runBlocking {
            val fromClient = ByteChannel(autoFlush = true)
            val toClient = ByteChannel(autoFlush = true)
            launch { fromClient.writeFully("GET / HTTP/1.1\r\nHost: server.test\r\n\r\n".encodeToByteArray()) }
            val e =
                assertFailsWith<TlsException.Protocol> {
                    withTimeout(10.seconds) { TlsConnection.server(fromClient, toClient, TcpFixtures.server()) }
                }
            val message = assertNotNull(e.message)
            assertTrue("a plain HTTP request on a TLS port" in message, message)
            fromClient.close()
        }

    /** The hint is for the record-layer reasons only: a mismatch the handshake found keeps its own text. */
    @Test fun negative_otherFailuresGetNoHint() {
        assertEquals(null, tlsFailureHint(ERR_LIB_SSL shl 16 or 235)) // no_application_protocol
        assertEquals(null, tlsFailureHint(null))
        assertEquals(null, tlsFailureHint(6 shl 16 or 267)) // another library's reason 267
    }
}
