// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.message

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame

/** Field values as text and as octets (RFC 9110 section 5.5): UTF-8 out, UTF-8 or ISO-8859-1 in. */
class FieldTextTest {
    /** One char per octet. */
    private fun octets(vararg o: Int) = o.map { it.toChar() }.toCharArray().concatToString()

    @Test fun aValueIsSentAsUtf8AndReadBack() {
        for ((text, sent) in listOf(
            "" to "",
            "plain, ASCII\t" to "plain, ASCII\t",
            "caf\u00e9" to "caf" + octets(0xC3, 0xA9),
            "\u0416" to octets(0xD0, 0x96),
            "\u010a" to octets(0xC4, 0x8A), // never the line feed its low octet would be
            "\u20ac" to octets(0xE2, 0x82, 0xAC),
            "\ud83d\ude00" to octets(0xF0, 0x9F, 0x98, 0x80),
            "\uffff" to octets(0xEF, 0xBF, 0xBF),
            "\ud800\udc00" to octets(0xF0, 0x90, 0x80, 0x80),
            "\udbff\udfff" to octets(0xF4, 0x8F, 0xBF, 0xBF),
            "\u0080" to octets(0xC2, 0x80),
        )) {
            assertEquals(sent, fieldOctets(text))
            assertEquals(text, fieldText(sent))
        }
    }

    /** Octets that are not UTF-8 are kept, each as the character of its number: nothing is lost or replaced. */
    @Test fun octetsThatAreNotUtf8AreReadAsLatin1() {
        for (o in listOf(
            octets(0xE9), // é in ISO-8859-1
            octets(0x80),
            octets(0xC3), // cut short
            octets(0xE2, 0x82),
            octets(0xF0, 0x9F, 0x98),
            octets(0xC3, 0x41),
            octets(0xE2, 0x82, 0x41),
            octets(0xC0, 0x8A), // overlong: never a line feed
            octets(0xC1, 0xBF),
            octets(0xE0, 0x80, 0x8A),
            octets(0xF0, 0x80, 0x80, 0x8A),
            octets(0xED, 0xA0, 0x80), // a surrogate
            octets(0xF4, 0x90, 0x80, 0x80), // above U+10FFFF
            octets(0xF5, 0x80, 0x80, 0x80),
            octets(0xFF),
            octets(0xC3, 0xA9, 0xE9), // UTF-8 at first
        )) {
            assertSame(o, fieldText(o))
        }
    }

    /** Every octet pair: the text never has a control character that its octets had not. */
    @Test fun negative_theTextHasNoAsciiCharacterTheOctetsHadNot() {
        for (a in 0x80..0xFF) {
            for (b in 0..0xFF) {
                val o = octets(a, b)
                assertEquals(o.filter { it.code < 0x80 }, fieldText(o).filter { it.code < 0x80 })
            }
        }
    }

    @Test fun negative_anUnpairedSurrogateHasNoOctets() {
        for (v in listOf("\ud83d", "\ude00", "a\ud83db", "\ude00\ud83d", "\ud83d\ud83d\ude00")) {
            assertFailsWith<IllegalArgumentException> { fieldOctets(v) }
        }
    }

    /** Only regular fields: a pseudo-header field's value stays as it is, and an ASCII section is not copied. */
    @Test fun onlyRegularFieldsAreConverted() {
        val ascii = listOf(":path" to "/a", "x" to "y")
        assertSame(ascii, ascii.withOctetValues())
        assertSame(ascii, ascii.withTextValues())
        val text = listOf(":path" to "/\u00e9", "x" to "\u00e9", "y" to "z")
        val sent = listOf(":path" to "/\u00e9", "x" to octets(0xC3, 0xA9), "y" to "z")
        assertEquals(sent, text.withOctetValues())
        assertEquals(text, sent.withTextValues())
    }
}
