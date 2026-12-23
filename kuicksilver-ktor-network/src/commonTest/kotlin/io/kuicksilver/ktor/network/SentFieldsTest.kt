// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** The grammar of a header field an application sets (RFC 9110 sections 2.2, 5.1, 5.5 and 8.6) as [checkSentField] has it. */
class SentFieldsTest {
    private fun check(
        name: String,
        value: String,
    ) = checkSentField(name, value, allowNonAscii = true)

    private fun refusal(
        name: String,
        value: String,
        allowNonAscii: Boolean = true,
    ): String = assertFailsWith<IllegalArgumentException>("$name: $value") { checkSentField(name, value, allowNonAscii) }.message!!

    @Test fun negative_onlyTokensAreNames() {
        val tchars = "!#$%&'*+-.^_`|~" + ('0'..'9').joinToString("") + ('a'..'z').joinToString("") + ('A'..'Z').joinToString("")
        for (code in 0..0x250) {
            val c = code.toChar()
            if (c in tchars) check("X$c", "v") else refusal("X$c", "v")
        }
        refusal("", "v")
        assertEquals("the header field name \"X-\\u00e9\\u000a\" is not a token (RFC 9110 section 5.1)", refusal("X-\u00e9\n", "v"))
    }

    @Test fun negative_onlyTokensAreMethods() {
        for (m in listOf("GET", "M-SEARCH", "a!9")) checkSentMethod(m)
        for (m in listOf("", " GET", "G T", "GET\r\n", "G\u00c9T", "GET\u007f")) {
            assertFailsWith<IllegalArgumentException>(m) { checkSentMethod(m) }
        }
    }

    @Test fun negative_onlyFieldContentIsAValue() {
        for (code in 0..0x250) {
            val value = "a${code.toChar()}b"
            if ((code < 0x20 && code != 9) || code == 0x7f) refusal("X", value) else check("X", value)
        }
        for (v in listOf("", " a ", "\t", "\u0416", "\ud83d\ude00", "\ud83d\ude00\ud83d\ude00")) check("X", v)
        for (v in listOf("\ud83d", "\ude00", "\ud83da", "\ude00\ud83d", "\ud83d\ud83d\ude00")) refusal("X", v)
    }

    @Test fun negative_onlyDigitsAreALength() {
        for (v in listOf("0", "5", "005", " 5\t", "99999999999999999999")) check("content-LENGTH", v)
        for (v in listOf("", " ", "+5", "-1", "5,5", "5 5", "abc", "0x5", "\u0665", "5\u00a0")) refusal("Content-Length", v)
    }

    @Test fun negative_theMessageNamesTheFieldAndNotItsValue() {
        for (m in listOf(refusal("X-Token", "secret\u007f"), refusal("X-Token", "secret\ud83d"))) {
            assertTrue("X-Token" in m && "secret" !in m, m)
        }
        assertTrue("secret" !in refusal("Content-Length", "secret"))
    }

    /** `allowNonAsciiFieldValues = false`: only ASCII; the grammar's other rules stay as they are, and so do their messages. */
    @Test fun negative_withoutNonAsciiValuesOnlyAsciiIsAValue() {
        for (code in 0..0x250) {
            val value = "a${code.toChar()}b"
            if ((code < 0x20 && code != 9) || code >= 0x7f) refusal("X", value, false) else checkSentField("X", value, false)
        }
        for (v in listOf("secret \u00e9", "secret \u0416", "secret \ud83d\ude00")) {
            val m = refusal("X-Token", v, false)
            assertEquals("the value of the header field X-Token has a character outside ASCII, and allowNonAsciiFieldValues is off", m)
        }
        assertTrue("control character" in refusal("X", "\u007f\u00e9", false))
    }
}
