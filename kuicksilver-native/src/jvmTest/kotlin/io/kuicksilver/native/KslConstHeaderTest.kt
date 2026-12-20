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
        val header = headerDefines(File(root, HEADER).readText())
        val consts = constants()
        assertTrue(consts.size > 100, "KslConst read by reflection: ${consts.size} constants")
        assertEquals(emptyList(), mismatches(consts - kotlinOnly, header))
        assertEquals(emptyList(), kotlinOnly.filter { it in header }, "a Kotlin-only constant now has a ksl.h macro: pin it")
        assertEquals(KSL_ABI_VERSION, header["ABI_VERSION"], "KSL_ABI_VERSION")
    }

    @Test fun theNativeTestPinsEveryConstant() {
        val native = File(root, NATIVE_TEST).readText()
        val pinned =
            Regex("""pin\("(\w+)", KslConst\.(\w+), KSL_(\w+)\)""").findAll(native).map { it.groupValues }.toList()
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

        /** `#define KSL_<name> <value>` of the header, a value written as `N`, `-N`, `(N)`, `0xN`, with a `u` suffix, or on the next line after `\`. */
        fun headerDefines(text: String): Map<String, Int> =
            Regex("""#define\s+KSL_([A-Z0-9_]+)[ \t]*(?:\\\r?\n\s*)?\(?(-?(?:0x[0-9a-fA-F]+|\d+))u?\)?""")
                .findAll(text)
                .associate { m ->
                    val v = m.groupValues[2]
                    val neg = v.startsWith("-")
                    val digits = v.removePrefix("-")
                    val n = if (digits.startsWith("0x")) digits.substring(2).toLong(16) else digits.toLong()
                    m.groupValues[1] to (if (neg) -n else n).toInt()
                }
    }
}
