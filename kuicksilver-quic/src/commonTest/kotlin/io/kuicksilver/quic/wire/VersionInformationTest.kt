// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.wire

import io.kuicksilver.quic.VersionProfile
import io.kuicksilver.tls.TlsRole
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class VersionInformationTest {
    private val v1 = 0x00000001
    private val v2 = 0x6b3343cf

    private fun tp(
        chosen: Int,
        vararg available: Int,
    ) = TransportParameters().apply {
        chosenVersion = chosen
        availableVersions = available
    }

    private fun both() = listOf(VersionProfile.V1, VersionProfile.V2)

    private fun expect11(block: () -> Unit) {
        val e = assertFailsWith<QuicWireException>(block = block)
        assertEquals(0x11L, e.code)
    }

    private fun expect08(block: () -> Unit) {
        val e = assertFailsWith<QuicWireException>(block = block)
        assertEquals(0x08L, e.code)
    }

    @Test fun versionInformationRoundTrip() {
        val back = TransportParametersCodec.decode(TransportParametersCodec.encode(tp(v2, v2, v1), TlsRole.Server, 27), TlsRole.Server)
        assertEquals(v2, back.chosenVersion)
        assertEquals(listOf(v2, v1), back.availableVersions!!.toList())
    }

    @Test fun versionInformationLengthNotMultipleOf4Rejected() =
        expect08 {
            TransportParametersCodec.decode(byteArrayOf(0x11, 6, 0, 0, 0, 1, 0, 0), TlsRole.Server)
        }

    @Test fun chosenVersionZeroRejected() =
        expect08 {
            TransportParametersCodec.decode(byteArrayOf(0x11, 8, 0, 0, 0, 0, 0, 0, 0, 1), TlsRole.Server)
        }

    /** RFC 9368 section 4: "any Available Version equal to zero ... MUST treat it as a parsing failure". */
    @Test fun negative_availableVersionZeroRejected() =
        expect08 {
            TransportParametersCodec.decode(byteArrayOf(0x11, 8, 0, 0, 0, 1, 0, 0, 0, 0), TlsRole.Server)
        }

    /** RFC 9368 section 4: a server treats a client Chosen Version missing from its Available Versions as a parsing failure. */
    @Test fun negative_clientChosenVersionNotInAvailableRejected() {
        expect08 { TransportParametersCodec.decode(byteArrayOf(0x11, 8, 0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf.toByte()), TlsRole.Client) }
        expect08 { TransportParametersCodec.decode(byteArrayOf(0x11, 4, 0, 0, 0, 1), TlsRole.Client) }
        // a server's list need not contain its Chosen Version and may be empty (section 3)
        TransportParametersCodec.decode(byteArrayOf(0x11, 4, 0, 0, 0, 1), TlsRole.Server)
    }

    /** RFC 9368 section 4: "if the client reacted to a Version Negotiation packet and the server's Available Versions field is empty". */
    @Test fun negative_emptyAvailableVersionsAfterVnRejected() =
        expect11 {
            VersionNegotiationValidator.clientCheck(v2, v1, v1, tp(v1), intArrayOf(v1), both())
        }

    @Test fun chooseVersionServerPreferenceFirst() {
        assertEquals(v2, chooseVersion(intArrayOf(v2, v1), v1, intArrayOf(v1, v2)))
        assertEquals(v1, chooseVersion(intArrayOf(v1, v2), v1, intArrayOf(v1, v2)))
    }

    @Test fun chooseVersionFallsBackToOriginal() {
        assertEquals(v1, chooseVersion(intArrayOf(v2, v1), v1, intArrayOf(v1)))
        assertEquals(v1, chooseVersion(intArrayOf(v2), v1, null))
    }

    @Test fun negative_serverChosenVersionMismatchesPacketVersion() =
        expect11 {
            VersionNegotiationValidator.clientCheck(v1, v1, v1, tp(v2, v2, v1), null, both())
        }

    @Test fun negative_clientChosenVersionMismatchesInitial() = expect11 { VersionNegotiationValidator.serverCheck(v1, v1, tp(v2, v1, v2)) }

    @Test fun negative_downgradeAfterVersionNegotiation() =
        expect11 {
            VersionNegotiationValidator.clientCheck(v2, v1, v1, tp(v1, v1, v2), intArrayOf(v1), both())
        }

    /**
     * RFC 9368 section 4 compares with the version the client "would have attempted", which a server that then upgrades the
     * connection (compatible negotiation) does not change; and a list with the original version would have been ignored.
     */
    @Test fun negative_theVersionAttemptedAfterVersionNegotiationIsWhatIsChecked() {
        val v2First = listOf(VersionProfile.V2, VersionProfile.V1)
        // started in v2, restarted in v1, upgraded back to v2 by a server whose list has both, v2 alone or v1 alone
        expect11 { VersionNegotiationValidator.clientCheck(v2, v1, v2, tp(v2, v2, v1), intArrayOf(v1), v2First) }
        expect11 { VersionNegotiationValidator.clientCheck(v2, v1, v2, tp(v2, v2), intArrayOf(v1), v2First) }
        expect11 { VersionNegotiationValidator.clientCheck(v2, v1, v2, tp(v2, v1), intArrayOf(v1), v2First) }
        // the same with v1 first and preferred
        expect11 { VersionNegotiationValidator.clientCheck(v1, v2, v1, tp(v1, v1, v2), intArrayOf(v2), both()) }
        // a list without any version of ours beside the negotiated one is no contradiction (section 5, not fully deployed)
        VersionNegotiationValidator.clientCheck(v2, v1, v1, tp(v1, 0x0a0a0a0a), intArrayOf(v1), v2First)
        VersionNegotiationValidator.clientCheck(v2, v1, v1, tp(v1, v1), intArrayOf(v1), v2First)
    }

    /**
     * RFC 9368 section 8: a client "starting a QUIC version 1 connection in response to a received Version Negotiation packet"
     * whose server sent no version_information "SHALL proceed as if the server's transport parameters contained a
     * version_information transport parameter with a Chosen Version set to 0x00000001 and an Available Version list containing
     * exactly one version set to 0x00000001" (ngtcp2 does): a client that started with v2 still reaches a v1-only server.
     */
    @Test fun missingVersionInformationAfterVnToV1IsTakenAsV1Only() {
        VersionNegotiationValidator.clientCheck(v2, v1, v1, TransportParameters(), intArrayOf(v1), both())
    }

    /** The substitution is for version 1 only; after a Version Negotiation to any other version the parameter is required. */
    @Test fun negative_missingVersionInformationAfterVnToV2IsError() =
        expect11 {
            VersionNegotiationValidator.clientCheck(
                v1,
                v2,
                v2,
                TransportParameters(),
                intArrayOf(v2),
                listOf(VersionProfile.V2, VersionProfile.V1),
            )
        }

    /**
     * RFC 9368 section 4: "Clients MUST NOT complete the handshake if they are reacting to a Version Negotiation packet and the
     * Version Information is missing, but MAY do so otherwise." A server that upgraded our version (compatible negotiation) without
     * version_information is refused, as ngtcp2 does: a server that upgrades implements RFC 9368, so it sends the parameter.
     */
    @Test fun negative_compatibleUpgradeWithoutVersionInformation() =
        expect11 {
            VersionNegotiationValidator.clientCheck(v1, v1, v2, TransportParameters(), null, both())
        }

    /** Without an upgrade the MAY stays: a server that never upgrades (RFC 9000 only) may omit version_information. */
    @Test fun missingVersionInformationWithoutUpgradeIsAccepted() {
        VersionNegotiationValidator.clientCheck(v1, v1, v1, TransportParameters(), null, both())
        VersionNegotiationValidator.clientCheck(v2, v2, v2, TransportParameters(), null, both())
    }

    @Test fun validNegotiationPasses() {
        VersionNegotiationValidator.clientCheck(v1, v1, v2, tp(v2, v2, v1), null, both())
        VersionNegotiationValidator.serverCheck(v1, v2, tp(v1, v1, v2))
        VersionNegotiationValidator.clientCheck(v1, v1, v1, TransportParameters(), null, listOf(VersionProfile.V1))
    }
}
