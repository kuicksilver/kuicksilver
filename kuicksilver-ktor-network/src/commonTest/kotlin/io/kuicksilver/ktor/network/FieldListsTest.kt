// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The list rules of RFC 9110 section 5.6.1 as [fieldListElements] and [connectionOptions] apply them. */
class FieldListsTest {
    /** Empty values and values of only commas and OWS are lists without elements, not errors (section 5.6.1.2). */
    @Test fun negative_emptyListsHaveNoElements() {
        for (value in listOf("", " ", "\t", ",", " , ,\t,", ",,,,")) {
            assertEquals(emptyList(), fieldListElements(listOf(value)), "'$value'")
            assertEquals(emptySet(), connectionOptions(listOf(value)), "'$value'")
        }
        assertEquals(emptySet(), connectionOptions(emptyList()))
    }

    /** OWS is SP and HTAB around each element; empty elements anywhere are skipped; lines combine; options lowercase. */
    @Test fun negative_elementsSurviveEmptyElementsOwsAndLineSplits() {
        assertEquals(listOf("foo", "bar", "charlie"), fieldListElements(listOf("foo , ,bar,charlie")))
        assertEquals(listOf("foo", "bar"), fieldListElements(listOf("foo ,bar,")))
        assertEquals(setOf("close", "upgrade"), connectionOptions(listOf("Close,\tUPGRADE")))
        assertEquals(setOf("keep-alive", "upgrade", "x-a"), connectionOptions(listOf("keep-alive", "", " Upgrade ,X-A,")))
    }

    /**
     * The names of `Sec-WebSocket-Extensions` (RFC 6455 section 9.1) lose SP and HTAB around them, never another Unicode
     * space (RFC 9110 section 5.6.3): "\u00a0permessage-deflate" is not the name "permessage-deflate" but no token, so the
     * whole value is malformed.
     */
    @Test fun negative_webSocketExtensionNamesTrimOwsOnly() {
        assertEquals(
            listOf("permessage-deflate", "x-a"),
            webSocketExtensionNames(listOf(" permessage-deflate ;\tclient_max_window_bits,\tX-A ")),
        )
        assertNull(webSocketExtensionNames(listOf("\u00a0permessage-deflate")))
        assertNull(webSocketExtensionNames(listOf("x-a\u2003; p=1")))
    }

    /**
     * The grammar of RFC 6455 section 9.1 with the list and LWS rules of RFC 2616: fields combine into one list, empty list
     * elements are skipped, a quoted value is unescaped, and what is left is what the peer wrote.
     */
    @Test fun webSocketExtensionListsAreReadAsTheirGrammarSays() {
        fun read(vararg values: String) =
            parseWebSocketExtensionList(values.toList())?.map { (listOf(it.name) + it.parameters).joinToString(";") }

        assertEquals(emptyList(), read(), "no field")
        assertEquals(listOf("foo", "bar;baz=2"), read("foo", "bar; baz=2"))
        assertEquals(read("foo", "bar; baz=2"), read("foo, bar; baz=2"), "split fields are the same list (section 9.1)")
        assertEquals(
            listOf("mux;max-channels=4;flow-control", "deflate-stream"),
            read("mux; max-channels=4; flow-control,\t deflate-stream"),
        )
        assertEquals(listOf("x", "y"), read(",, x ,\t,", "", "y,"))
        assertEquals(listOf("x;a=15;b"), read("x ;a\t= \"1\\5\" ; b"))
        assertEquals(listOf("Foo;Bar=Baz"), read("Foo;Bar=Baz"), "the case is kept")
    }

    /** What the grammar has no place for makes the whole value malformed, wherever in the fields it stands. */
    @Test fun negative_aWebSocketExtensionListOutsideTheGrammarIsMalformed() {
        val outside =
            """||,|x;|x;;a|x; ;a|;a|x;a,;|x y|x;a b|x;a=|x;=1|x;a=1=2|x;a="1|x;a=1"|x;a=""|x;a="1,2"|x;a="1;2"|x;a="1 2"|x;a="1"2|""" +
                """x;a="1\|x;a="1\"|x=1|"x"|x;"a"|x/y|""" +
                // a quoted value that does not end, or is no token, is not read on from where it went wrong
                """x; a="(foo|x;a="1 2|x;a=""b|x;a=" b|x; a=",y|x; a="b c, y|x;a="\ b|x;a="b" c|y; b=" 10"""
        for (value in outside.split('|') + listOf(" ", "x\u00a0", "x;\u2003a", "\u00e9", "x\u0000")) {
            assertNull(parseWebSocketExtensionList(listOf(value)), "'$value'")
            if (value.any { it != ',' && it != ' ' }) {
                assertNull(
                    parseWebSocketExtensionList(listOf("ok", value)),
                    "'$value' in a second field",
                )
            }
        }
    }

    /** Every short value of the grammar's own characters is read or refused as the grammar, written as a pattern, says. */
    @Test fun theExtensionReaderAcceptsTheGrammarAndNothingElse() {
        val extension = """x+(?:[ ]*;[ ]*x+(?:[ ]*=[ ]*(?:x+|"(?:\\?x)+"))?)*"""
        val list = Regex("""(?:[ ]*,)*[ ]*$extension(?:[ ]*,[ ]*(?:$extension)?)*[ ]*""")
        var accepted = 0

        fun check(value: String) {
            val read = parseWebSocketExtensionList(listOf(value))
            assertEquals(list.matches(value), read != null, "'$value'")
            if (read != null) accepted++
        }

        fun every(
            prefix: String,
            length: Int,
        ) {
            check(prefix)
            if (length > 0) for (c in "x,;=\"\\ ") every(prefix + c, length - 1)
        }
        every("", 4)
        every("x;x=", 5)
        every("x;x=\"", 5)
        assertTrue(accepted > 300, "$accepted values are in the grammar")
    }

    /** Random lists of tokens with empty elements and OWS mixed in read back as their tokens, whatever the split. */
    @Test fun randomListsReadBackAsTheirTokens() {
        val random = Random(20261115)
        val tokens = listOf("close", "keep-alive", "upgrade", "te", "x-y", "a")
        val glue = listOf(",", ", ", " ,", "\t,\t", ",,", ", ,", " , \t, ")
        repeat(2_000) {
            val picked = List(random.nextInt(0, 6)) { tokens[random.nextInt(tokens.size)] }
            val lines = mutableListOf<String>()
            val sb = StringBuilder(glue[random.nextInt(glue.size)].takeIf { random.nextBoolean() } ?: "")
            for ((i, t) in picked.withIndex()) {
                sb.append(if (random.nextBoolean()) t.uppercase() else t)
                if (i < picked.lastIndex) {
                    if (random.nextInt(4) == 0) {
                        lines += sb.toString()
                        sb.clear()
                    } else {
                        sb.append(glue[random.nextInt(glue.size)])
                    }
                }
            }
            if (random.nextBoolean()) sb.append(glue[random.nextInt(glue.size)])
            lines += sb.toString()
            assertEquals(picked, fieldListElements(lines).map { it.lowercase() }, lines.toString())
            assertEquals(picked.toSet(), connectionOptions(lines), lines.toString())
            assertTrue(fieldListElements(lines).none { it.isEmpty() || it.first() in " \t" || it.last() in " \t" })
        }
    }
}
