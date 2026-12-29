// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testkit

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame
import kotlin.test.assertTrue

class SeedsTest {
    @Test fun negative_aFailureNamesItsSeed() {
        val cause = IllegalStateException("wrong")
        val seen = ArrayList<Long>()
        val e =
            assertFailsWith<AssertionError> {
                forEachSeed(5) {
                    seen += it
                    if (it == 3L || it == givenSeed()) throw cause
                }
            }
        assertEquals(givenSeed()?.let { listOf(it) } ?: listOf(1L, 2L, 3L), seen)
        assertTrue("-Pkuicksilver.test.seed=${seen.last()}): wrong" in e.message!!, e.message)
        assertSame(cause, e.cause)
    }
}
