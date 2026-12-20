// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.native

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Secrets in the native layer are zeroed in one way: `OPENSSL_cleanse`, which the compiler cannot drop as a dead store. A wipe of
 * its own (a loop through a `volatile` byte pointer, as the JNI glue had until 0.3.0) fails here, in the C core, the JNI glue and
 * the test hooks alike.
 */
class NativeWipeRuleTest {
    private val root: File =
        generateSequence(File("").absoluteFile) { it.parentFile }.firstOrNull { File(it, SOURCES).isDirectory }
            ?: error("no $SOURCES above ${File("").absolutePath}")

    @Test fun nativeSourcesWipeWithOpensslCleanse() {
        val files =
            File(root, SOURCES).walkTopDown().filter { it.isFile && (it.extension == "c" || it.extension == "h") }.toList()
        assertTrue(files.any { it.name == "ksl_jni.c" } && files.any { it.name == "ksl_ctx.c" }, "sources found: ${files.size}")
        val found = files.flatMap { f -> ownWipes(f.readText()).map { "${f.relativeTo(root)}:$it" } }
        assertEquals(emptyList(), found, "zero secrets with OPENSSL_cleanse")
        assertTrue(File(root, "$SOURCES/jni/ksl_jni.c").readText().contains("OPENSSL_cleanse("), "the JNI glue wipes with OPENSSL_cleanse")
    }

    /** The rule itself on planted code: the old JNI loop and its spellings are found, a plain `volatile` counter is not. */
    @Test fun negative_aPlantedWipeLoopIsFound() {
        val planted =
            """
            static void wipe(void *p, size_t n) {
                volatile uint8_t *v = p;
                while (n--)
                    *v++ = 0;
            }
            static void wipe2(void *p, size_t n) { volatile unsigned char * q = p; for (; n; n--) *q++ = 0; }
            static void wipe3(char *p, size_t n) { volatile char *q = p; while (n--) q[n] = 0; }
            static volatile LONG wsa_state = 0;
            """.trimIndent()
        assertEquals(listOf(2, 6, 7), ownWipes(planted))
    }

    private companion object {
        const val SOURCES = "kuicksilver-native/src"

        /** Lines (1-based) that declare a `volatile` pointer to bytes, the shape of a hand-rolled wipe. */
        fun ownWipes(text: String): List<Int> {
            val wipe = Regex("""volatile\s+(?:u?int8_t|(?:unsigned\s+|signed\s+)?char)\s*\*""")
            return text.lines().mapIndexedNotNull { i, line -> if (wipe.containsMatchIn(line)) i + 1 else null }
        }
    }
}
