// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.native

import io.kuicksilver.annotations.InternalKuicksilverApi
import java.io.File
import java.lang.reflect.Modifier
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * [KslConst] mirrors `ksl.h` by hand, and the JNI library is compiled from that header: every constant of [KslConst] (found by
 * reflection, so a new one is checked without a line here) must equal the header's `#define KSL_<name>`, and the Kotlin/Native
 * test `KslConstNativeTest`, which compares against the cinterop's own macros, must name every one of them.
 */
class KslConstHeaderTest {
    /** In [KslConst] only, with no macro of that name in `ksl.h` (Kotlin's own sizes); each must stay absent from the header. */
    private val kotlinOnly = setOf("EVENT_HEADER_BYTES")

    private val root: File =
        generateSequence(File("").absoluteFile) { it.parentFile }.firstOrNull { File(it, HEADER).isFile }
            ?: error("no $HEADER above ${File("").absolutePath}")

    private fun constants(): Map<String, Int> =
        KslConst::class.java.declaredFields
            .filter { Modifier.isStatic(it.modifiers) && Modifier.isFinal(it.modifiers) && it.type == Int::class.javaPrimitiveType }
            .associate { it.name to it.getInt(null) }

    @Test fun everyConstantEqualsTheHeader() {
        val text = File(root, HEADER).readText()
        val header = headerDefines(text)
        val consts = constants()
        assertEquals(emptyList(), headerUnreadable(text).filter { it in consts }, "a mirrored macro whose value this test cannot read")
        assertTrue(consts.size > 100, "KslConst read by reflection: ${consts.size} constants")
        assertEquals(emptyList(), mismatches(consts - kotlinOnly, header))
        assertEquals(emptyList(), kotlinOnly.filter { it in header }, "a Kotlin-only constant now has a ksl.h macro: pin it")
        assertEquals(KSL_ABI_VERSION, header["ABI_VERSION"], "KSL_ABI_VERSION")
    }

    @Test fun theNativeTestPinsEveryConstant() {
        val native = withoutComments(File(root, NATIVE_TEST).readText())
        val pinned =
            PIN.findAll(native).map { it.groupValues }.toList()
        assertTrue(
            pinned.all {
                it[1] == it[2] && it[2] == it[3]
            },
            "a line pins another name: ${pinned.filter { it[1] != it[2] || it[2] != it[3] }}",
        )
        assertEquals(emptyList(), (constants().keys - kotlinOnly - pinned.map { it[1] }.toSet()).sorted(), "not pinned in $NATIVE_TEST")
    }

    /** The checks themselves, on a planted header: a changed value, a missing macro and the forms the header uses. */
    @Test fun negative_aPlantedDriftIsReported() {
        val planted =
            """
            #define KSL_OK 0
            #define KSL_ERROR (-1)
            #define KSL_E_BAD_ARG 0xff0005u
            #define KSL_ECH_NONE \
                0
            #define KSL_WANT_READ 2 /* planted: KslConst says 1 */
            """.trimIndent()
        val header = headerDefines(planted)
        assertEquals(mapOf("OK" to 0, "ERROR" to -1, "E_BAD_ARG" to 0xff0005, "ECH_NONE" to 0, "WANT_READ" to 2), header)
        val consts =
            mapOf(
                "OK" to KslConst.OK,
                "ERROR" to KslConst.ERROR,
                "E_BAD_ARG" to KslConst.E_BAD_ARG,
                "ECH_NONE" to KslConst.ECH_NONE,
                "WANT_READ" to KslConst.WANT_READ,
                "EOF" to KslConst.EOF,
            )
        assertEquals(listOf("EOF: KslConst 4, ksl.h none", "WANT_READ: KslConst 1, ksl.h 2"), mismatches(consts, header))
    }

    /**
     * The parser on the other forms a macro may take: shifts and ors are evaluated, a valueless macro (also one whose name ends in
     * a digit, which must not read as a shorter name with that digit as its value) defines nothing, a leading 0 is octal as in C
     * (010 is 8), and a value the parser cannot evaluate, or one wider than an Int, is reported as unreadable instead of being
     * read wrong.
     */
    @Test fun negative_headerFormsAreReadOrRefused() {
        val planted =
            """
            #define KSL_H2
            #define KSL_UDP_X (1u << 4)
            #define KSL_UDP_Y 1u << 4 | 2
            #define KSL_FD_Z \
                (-(1 << 2))
            #define KSL_V3 /* valueless, with a comment */
            #define KSL_SIZE sizeof(int)
            #define KSL_MAYBE KSL_UDP_X
            #define KSL_OCTAL 010
            #define KSL_OCTAL_BAD 09
            #define KSL_WIDE 0x100000000u
            #define KSL_WIDE_SHIFT (1u << 32)
            #define KSL_TOP 0x7fffffff
            """.trimIndent()
        assertEquals(mapOf("UDP_X" to 16, "UDP_Y" to 18, "FD_Z" to -4, "OCTAL" to 8, "TOP" to Int.MAX_VALUE), headerDefines(planted))
        assertEquals(listOf("SIZE", "MAYBE", "OCTAL_BAD", "WIDE", "WIDE_SHIFT"), headerUnreadable(planted))
    }

    /** A pin that is commented out pins nothing. */
    @Test fun negative_aCommentedOutPinIsNotCounted() {
        val src =
            """
            pin("OK", KslConst.OK, KSL_OK)
            // pin("EOF", KslConst.EOF, KSL_EOF)
            /* pin("ERROR", KslConst.ERROR, KSL_ERROR) */
            """.trimIndent()
        assertEquals(listOf("OK"), PIN.findAll(withoutComments(src)).map { it.groupValues[1] }.toList())
    }

    private fun mismatches(
        consts: Map<String, Int>,
        header: Map<String, Int>,
    ): List<String> =
        consts.entries.sortedBy { it.key }.mapNotNull { (n, v) ->
            val h = header[n]
            if (h == v) null else "$n: KslConst $v, ksl.h ${h ?: "none"}"
        }

    private companion object {
        const val HEADER = "kuicksilver-native/src/c/ksl.h"
        const val NATIVE_TEST = "kuicksilver-native/src/nativeTest/kotlin/io/kuicksilver/native/KslConstNativeTest.kt"

        val PIN = Regex("""pin\("(\w+)", KslConst\.(\w+), KSL_(\w+)\)""")

        /** [text] with its `/* */` and `//` comments removed. */
        fun withoutComments(text: String): String =
            text.replace(Regex("""/\*.*?\*/""", RegexOption.DOT_MATCHES_ALL), " ").replace(Regex("//[^\n]*"), "")

        /** Each `#define KSL_<name>` of the header with what follows it, continuation lines joined and comments removed. */
        private fun macros(text: String): List<Pair<String, String>> =
            Regex("""(?m)^[ \t]*#[ \t]*define[ \t]+KSL_([A-Z0-9_]+)(?![A-Za-z0-9_(])((?:[^\n]*\\\r?\n)*[^\n]*)""")
                .findAll(withoutComments(text))
                .map { it.groupValues[1] to it.groupValues[2].replace(Regex("""\\\r?\n"""), " ").trim() }
                .toList()

        /** The macros with an integer value: `N`, `0xN`, a `u`/`l` suffix, unary minus, parentheses, `<<`, `>>` and `|`. */
        fun headerDefines(text: String): Map<String, Int> =
            macros(text).mapNotNull { (n, v) -> if (v.isEmpty()) null else int(v)?.let { n to it } }.toMap()

        /** [v] evaluated, when it fits an Int (KslConst's type): a larger value is refused, never cut to 32 bits. */
        private fun int(v: String): Int? = evaluate(v)?.takeIf { it in Int.MIN_VALUE..Int.MAX_VALUE }?.toInt()

        /** The macros with a value [headerDefines] cannot evaluate (a cast, `sizeof`, another macro): refused, not guessed. */
        fun headerUnreadable(text: String): List<String> =
            macros(text).filter { (_, v) -> v.isNotEmpty() && int(v) == null }.map { it.first }

        private fun evaluate(v: String): Long? {
            val tokens = Regex("""0[xX][0-9a-fA-F]+|\d+|<<|>>|[-|()]|\S""").findAll(v).map { it.value }.toList()
            var at = 0

            // C literals: 0x hexadecimal, a leading 0 octal (010 is 8), else decimal
            fun number(t: String): Long? =
                when {
                    t.startsWith("0x") || t.startsWith("0X") -> t.substring(2).toLongOrNull(16)
                    t.length > 1 && t.startsWith("0") -> t.substring(1).toLongOrNull(8)
                    else -> t.toLongOrNull()
                }

            fun suffix() {
                while (at < tokens.size && tokens[at].lowercase() in setOf("u", "l")) at++
            }

            fun or(): Long? {
                fun unary(): Long? {
                    val t = tokens.getOrNull(at++) ?: return null
                    return when {
                        t == "-" -> unary()?.let { -it }
                        t == "(" -> or()?.takeIf { tokens.getOrNull(at++) == ")" }
                        else -> number(t)?.also { suffix() }
                    }
                }

                fun shift(): Long? {
                    var l = unary() ?: return null
                    while (tokens.getOrNull(at) == "<<" || tokens.getOrNull(at) == ">>") {
                        val op = tokens[at++]
                        val r = unary() ?: return null
                        l = if (op == "<<") l shl r.toInt() else l shr r.toInt()
                    }
                    return l
                }
                var l = shift() ?: return null
                while (tokens.getOrNull(at) == "|") {
                    at++
                    l = l or (shift() ?: return null)
                }
                return l
            }
            return or()?.takeIf { at == tokens.size }
        }
    }
}
