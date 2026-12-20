// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.native

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Secrets in the native layer are zeroed in one way: `OPENSSL_cleanse`, which the compiler cannot drop as a dead store. In the
 * shipped C sources (the C core, the JNI glue and the test hooks; not the C tests, whose counters and allocation hooks are
 * `volatile` by need) this fails on every other way to zero memory before it goes:
 * - a `volatile`-qualified pointer of any pointee type (`volatile uint8_t *`, `uint8_t volatile *`, `volatile uint32_t *`,
 *   `volatile void *`) or a `volatile` pointer itself (`* volatile`, the volatile-function-pointer-to-memset idiom), the shapes of
 *   a wipe loop of one's own, as the JNI glue had until 0.3.0;
 * - `explicit_bzero`, `bzero`, `memset_s`, `explicit_memset`, `SecureZeroMemory` and `RtlSecureZeroMemory`;
 * - `memset(p, 0, …)` right before `free(p)` or `OPENSSL_free(p)` (a dead store the compiler may drop), except the reviewed
 *   [ALLOWED] sites, which zero no secret.
 * Comments are not read.
 */
class NativeWipeRuleTest {
    private val root: File =
        generateSequence(File("").absoluteFile) { it.parentFile }.firstOrNull { File(it, SOURCES).isDirectory }
            ?: error("no $SOURCES above ${File("").absolutePath}")

    private fun shipped(): List<File> =
        File(root, SOURCES)
            .walkTopDown()
            .filter { it.isFile && (it.extension == "c" || it.extension == "h") }
            .filterNot { it.relativeTo(root).invariantSeparatorsPath.startsWith("$SOURCES/c/test/") }
            .toList()

    @Test fun nativeSourcesWipeWithOpensslCleanse() {
        val files = shipped()
        assertTrue(
            files.any { it.name == "ksl_jni.c" } && files.any { it.name == "ksl_ctx.c" } && files.none { it.name == "test_main.c" },
            "sources found: ${files.size}",
        )
        val found =
            files.flatMap { f ->
                val rel = f.relativeTo(root).invariantSeparatorsPath
                ownWipes(f.readText()).filterNot { (_, line) -> "$rel|$line" in ALLOWED }.map { (n, line) -> "$rel:$n: $line" }
            }
        assertEquals(emptyList(), found, "zero secrets with OPENSSL_cleanse")
        assertTrue(File(root, "$SOURCES/jni/ksl_jni.c").readText().contains("OPENSSL_cleanse("), "the JNI glue wipes with OPENSSL_cleanse")
    }

    /** Every allowed site still exists: a stale entry would let a new wipe of the same text through unreviewed. */
    @Test fun everyAllowedSiteExists() {
        val seen = shipped().flatMap { f -> ownWipes(f.readText()).map { "${f.relativeTo(root).invariantSeparatorsPath}|${it.second}" } }
        assertEquals(emptyList(), ALLOWED.filter { it !in seen })
    }

    /** The rule itself on planted code: each shape is found, a `volatile` counter, an initialising memset and comments are not. */
    @Test fun negative_aPlantedWipeLoopIsFound() {
        val planted =
            """
            static void w1(void *p, size_t n) { volatile uint8_t *v = p; while (n--) *v++ = 0; }
            static void w2(void *p, size_t n) { uint8_t volatile *v = p; while (n--) *v++ = 0; }
            static void w3(void *p, size_t n) { volatile uint32_t *v = p; for (; n >= 4; n -= 4) *v++ = 0; }
            static void w4(void *p, size_t n) { volatile void *v = p; (void)v; (void)n; }
            static void w5(void *p, size_t n) { volatile unsigned char * q = p; for (; n; n--) *q++ = 0; }
            static void *(*const volatile w6)(void *, int, size_t) = memset;
            static void w7(void *p, size_t n) { explicit_bzero(p, n); }
            static void w8(void *p, size_t n) { bzero(p, n); }
            static void w9(void *p, size_t n) { SecureZeroMemory(p, n); }
            static void w10(void *p, size_t n) { memset_s(p, n, 0, n); }
            static void w11(uint8_t *key, size_t n) {
                memset(key, 0, n);
                free(key);
            }
            static void w12(uint8_t *key, size_t n) {
                memset(key, 0, n);

                OPENSSL_free(key);
            }
            static volatile LONG wsa_state = 0; /* a counter: no pointer */
            static void init(struct s *x) { memset(x, 0, sizeof *x); x->n = 1; }
            /* volatile uint8_t *v; explicit_bzero(p, n); in a comment */
            // memset(key, 0, n); free(key);
            """.trimIndent()
        assertEquals(listOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 16), ownWipes(planted).map { it.first })
    }

    private companion object {
        const val SOURCES = "kuicksilver-native/src"

        /** Reviewed sites: `path|line` (trimmed). A freed `ksl_udp` object is zeroed so a use after free reads zeros; it holds no secret. */
        val ALLOWED =
            setOf(
                "kuicksilver-native/src/c/ksl_udp.c|memset(u, 0, sizeof *u);",
                "kuicksilver-native/src/c/ksl_udp_win.c|memset(u, 0, sizeof *u);",
            )

        private val volatilePointer =
            Regex(
                """\bvolatile\s+(?:const\s+)?[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)*\s*\*|""" +
                    """\b[A-Za-z_]\w*\s+(?:const\s+)?volatile\s*\*|\*\s*(?:const\s+)?volatile\b""",
            )
        private val zeroingCall = Regex("""\b(?:explicit_bzero|bzero|memset_s|explicit_memset|SecureZeroMemory|RtlSecureZeroMemory)\s*\(""")
        private val memsetZero = Regex("""\bmemset\s*\(\s*([^,]+?)\s*,\s*0\s*,""")

        /** The text with its comments blanked, line breaks kept (so line numbers hold). */
        fun withoutComments(text: String): String {
            val out = StringBuilder(text.length)
            var i = 0
            while (i < text.length) {
                when {
                    text.startsWith("/*", i) -> {
                        val end = text.indexOf("*/", i + 2).let { if (it < 0) text.length else it + 2 }
                        for (c in text.substring(i, end)) out.append(if (c == '\n') '\n' else ' ')
                        i = end
                    }

                    text.startsWith("//", i) -> {
                        val end = text.indexOf('\n', i).let { if (it < 0) text.length else it }
                        repeat(end - i) { out.append(' ') }
                        i = end
                    }

                    else -> {
                        out.append(text[i++])
                    }
                }
            }
            return out.toString()
        }

        /** Lines (1-based) and their trimmed text where a wipe other than `OPENSSL_cleanse` is written. */
        fun ownWipes(text: String): List<Pair<Int, String>> {
            val lines = withoutComments(text).lines()
            return lines.mapIndexedNotNull { i, line ->
                val hit =
                    volatilePointer.containsMatchIn(line) || zeroingCall.containsMatchIn(line) ||
                        memsetZero.find(line)?.let { m ->
                            val p = Regex.escape(m.groupValues[1])
                            val next = lines.drop(i + 1).firstOrNull { it.isNotBlank() }.orEmpty()
                            Regex("""^\s*(?:OPENSSL_)?free\s*\(\s*$p\s*\)""").containsMatchIn(next)
                        } == true
                if (hit) i + 1 to line.trim() else null
            }
        }
    }
}
