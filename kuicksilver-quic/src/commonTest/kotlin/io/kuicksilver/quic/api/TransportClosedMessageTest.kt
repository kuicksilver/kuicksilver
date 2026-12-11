// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TransportError
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * The message of TransportClosed names the transport error (RFC 9000 section 20.1) and, for CRYPTO_ERROR, the TLS alert
 * (RFC 9001 section 4.8), after the hex code: a peer's close usually has no reason phrase.
 */
class TransportClosedMessageTest {
    private fun message(
        code: Long,
        reason: String = "",
        initiator: Initiator = Initiator.Peer,
    ) = QuicException.ConnectionLost
        .TransportClosed(code, 0, reason, reason.encodeToByteArray(), initiator)
        .message

    @Test fun namesTheTransportError() {
        assertEquals("transport closed by Peer: code 0x2 CONNECTION_REFUSED", message(TransportError.CONNECTION_REFUSED))
        assertEquals("transport closed by Local: code 0xa PROTOCOL_VIOLATION (bad frame)", message(0x0a, "bad frame", Initiator.Local))
        assertEquals("transport closed by Peer: code 0x11 VERSION_NEGOTIATION_ERROR", message(0x11))
    }

    @Test fun namesTheTlsAlertOfACryptoError() {
        assertEquals("transport closed by Peer: code 0x178 CRYPTO_ERROR no_application_protocol", message(0x178))
        assertEquals("transport closed by Peer: code 0x130 CRYPTO_ERROR unknown_ca", message(0x130))
    }

    /** A code without a name (a reserved or unknown one, an alert number without a name) keeps the hex code alone. */
    @Test fun negative_anUnknownCodeKeepsTheHexCode() {
        assertEquals("transport closed by Peer: code 0x12", message(0x12))
        assertEquals("transport closed by Peer: code 0x21", message(0x21)) // a reserved code, 0x1f * N + 0x21
        assertEquals("transport closed by Peer: code 0x1fe CRYPTO_ERROR alert_254", message(0x1fe))
    }
}
