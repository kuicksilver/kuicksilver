// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.http.HttpStatusCode
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame

/** The one table of the final statuses the engine repeats a request after (RFC 9110 sections 10.1.1 and 15.5.20). */
class StatusRepeatTest {
    /** An invalid code (RFC 9110 section 15) keeps its three digits as the description of the 500 it is read as. */
    @Test fun aStatusTheServerSentInvalidIsDescribedByItsDigits() {
        assertEquals(500 to "600", responseStatusOf(500, 600).let { it.value to it.description })
        assertEquals(500 to "042", responseStatusOf(500, 42).let { it.value to it.description })
        assertEquals(HttpStatusCode.InternalServerError.description, responseStatusOf(500, 500).description)
        assertEquals(HttpStatusCode.NotFound.description, responseStatusOf(404, 404).description)
    }

    @Test fun theTable() {
        assertEquals(StatusRepeat.Kind.ExpectationFailed, statusRepeatOf(417, expectsContinue = true, coalesced = false))
        assertEquals(StatusRepeat.Kind.ExpectationFailed, statusRepeatOf(417, expectsContinue = true, coalesced = true))
        assertEquals(StatusRepeat.Kind.Misdirected, statusRepeatOf(421, expectsContinue = false, coalesced = true))
        assertEquals(StatusRepeat.Kind.Misdirected, statusRepeatOf(421, expectsContinue = true, coalesced = true))
    }

    /** A 417 to a request that expected nothing (the repeat, or a request without the expectation) is the answer. */
    @Test fun negative_a417WithoutTheExpectationIsTheAnswer() = assertNull(statusRepeatOf(417, expectsContinue = false, coalesced = true))

    /** A 421 on a connection of the request's own origin (and every 421 over HTTP/1.1) is the answer, never a loop. */
    @Test fun negative_a421OnTheOwnOriginsConnectionIsTheAnswer() =
        assertNull(
            statusRepeatOf(421, expectsContinue = true, coalesced = false),
        )

    /** No other status repeats: neighbours of the two rows, and the statuses other repeats key on elsewhere. */
    @Test fun negative_noOtherStatusRepeats() {
        for (status in listOf(100, 200, 400, 408, 416, 418, 420, 422, 425, 429, 503)) {
            assertNull(statusRepeatOf(status, expectsContinue = true, coalesced = true), "$status")
        }
    }

    /** One event type: the cause a listener sees names its row, and a consumed body keeps the 421 as its cause. */
    @Test fun theCausesNameTheirRow() {
        assertEquals(417, ExpectationFailedRepeat().kind.status)
        val m = MisdirectedRepeat(bodyConsumed = true)
        assertEquals(421, m.kind.status)
        assertIs<StatusRepeat>(m)
        assertSame(m, m.consumed().cause)
    }
}
