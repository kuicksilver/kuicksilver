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
 * `volatile` by need) this fails on every other way to zero memory that it knows:
 * - a `volatile`-qualified pointer of any pointee type, the qualifier before or after the type (`volatile uint8_t *`,
 *   `uint8_t volatile *`, `volatile uint32_t *`, `volatile void *`, also over line breaks and through a parenthesised
 *   declarator), a `volatile` pointer itself (`* volatile`, the volatile-function-pointer-to-memset idiom) and a `typedef` of a
 *   volatile type: the shapes of a wipe loop of one's own, as the JNI glue had until 0.3.0;
 * - the zeroing calls `explicit_bzero`, `bzero`, `memset_s`, `explicit_memset`, `memset_explicit`, `SecureZeroMemory`,
 *   `RtlSecureZeroMemory`, `ZeroMemory`, `RtlZeroMemory` and `FillMemory`;
 * - `memset(p, z, …)` with a zero `z` (`0`, `00`, `0x00`, `'\0'`, `'\x00'`), the call over any number of lines, whose next
 *   statement frees `p` or the object `p` is a field of (`free`, `OPENSSL_free`, `OPENSSL_secure_free`, `OPENSSL_clear_free`,
 *   `OPENSSL_secure_clear_free`, `CRYPTO_free`, `CRYPTO_clear_free`; also guarded by an `if` and through a cast): a dead store
 *   the compiler may drop.
 * Known blind spot: the pointer is compared as text, so `memset(&u->tx[0], 0, n)` before `free(u->tx)` (an address of an
 * element, or another alias of the freed pointer) is not found; review such wipes by hand.
 * Comments are not read. A reviewed exception is an [ALLOWED] entry for one function of one file with the exact number of its
 * sites, so a new site of the same text elsewhere, or another one there, still fails; a stale entry fails too.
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

    /** Every finding of the shipped sources, keyed `path|function|text`. */
    private fun findings(): Map<String, List<Int>> =
        shipped()
            .flatMap { f ->
                val rel = f.relativeTo(root).invariantSeparatorsPath
                ownWipes(f.readText()).map { "$rel|${it.function}|${it.text}" to it.line }
            }.groupBy({ it.first }, { it.second })

    @Test fun nativeSourcesWipeWithOpensslCleanse() {
        val files = shipped()
        assertTrue(
            files.any { it.name == "ksl_jni.c" } && files.any { it.name == "ksl_ctx.c" } && files.none { it.name == "test_main.c" },
            "sources found: ${files.size}",
        )
        val found = findings().filter { (key, lines) -> ALLOWED[key] != lines.size }
        assertEquals(emptyMap(), found, "zero secrets with OPENSSL_cleanse (path|function|text to lines)")
        assertTrue(File(root, "$SOURCES/jni/ksl_jni.c").readText().contains("OPENSSL_cleanse("), "the JNI glue wipes with OPENSSL_cleanse")
    }

    /** Every allowed site still exists, as often as allowed: a stale entry would let a new wipe of the same text through unreviewed. */
    @Test fun everyAllowedSiteExists() {
        val seen = findings()
        assertEquals(emptyMap(), ALLOWED.filter { (key, n) -> seen[key]?.size != n })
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
            static void w11(void *p, size_t n) { memset_explicit(p, 0, n); }
            static void w12(void *p, size_t n) { ZeroMemory(p, n); }
            static void w13(void *p, size_t n) { RtlZeroMemory(p, n); }
            static void w14(uint8_t *key, size_t n) {
                memset(key, 0, n);
                free(key);
            }
            static void w15(uint8_t *key, size_t n) {
                memset(key, '\0', n);
                OPENSSL_free(key);
            }
            static void w16(uint8_t *key, size_t n) {
                memset(key, 0x00, n);
                if (key) free(key);
            }
            static void w17(uint8_t *key, size_t n) {
                memset(key,
                       0,
                       n);
                free((void *)key);
            }
            static void w18(uint8_t *key, size_t n) {
                memset(key, 0, n);
                OPENSSL_secure_free(key);
            }
            static void w19(uint8_t *key, size_t n) {
                memset(key, 0, n);
                CRYPTO_free(key, __FILE__, __LINE__);
            }
            static void w20(struct s *s) {
                memset(s->key, 0, sizeof s->key);
                free(s);
            }
            static void w21(void *p) {
                volatile
                uint8_t *v = p;
            }
            typedef volatile uint8_t vu8;
            static void w23(void *p) { volatile uint8_t (*v) = p; (void)v; }
            static volatile LONG wsa_state = 0; /* a counter: no pointer */
            static void init(struct s *x) { memset(x, 0, sizeof *x); x->n = 1; }
            static void other(uint8_t *a, uint8_t *b) {
                memset(a, 0, 4);
                free(b);
            }
            /* volatile uint8_t *v; explicit_bzero(p, n); in a comment */
            // memset(key, 0, n); free(key);
            """.trimIndent()
        val lines = ownWipes(planted).map { it.line }
        assertEquals(listOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15, 19, 23, 27, 33, 37, 41, 45, 48, 49), lines)
        assertEquals("w14", ownWipes(planted).first { it.line == 15 }.function)
    }

    private class Wipe(
        val line: Int,
        val function: String,
        val text: String,
    )

    private companion object {
        const val SOURCES = "kuicksilver-native/src"

        /**
         * Reviewed sites: `path|function|text` (the finding's text, whitespace collapsed) to how many there are. Empty: the two
         * `ksl_udp` object memsets before free became `OPENSSL_cleanse` in 0.3.0. An `Interlocked*` cast to `LONG volatile *` on
         * Windows, for one, would be listed here.
         */
        val ALLOWED: Map<String, Int> = emptyMap()

        private val volatilePointer =
            Regex(
                """\bvolatile\s+(?:const\s+)?[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)*\s*\(?\s*\*|""" +
                    """\b[A-Za-z_]\w*\s+(?:const\s+)?volatile\s*\*|\*\s*(?:const\s+)?volatile\b|\btypedef\s+(?:[A-Za-z_]\w*\s+)*volatile\b""",
            )
        private val zeroingCall =
            Regex(
                """\b(?:explicit_bzero|bzero|memset_s|explicit_memset|memset_explicit|SecureZeroMemory|RtlSecureZeroMemory|""" +
                    """ZeroMemory|RtlZeroMemory|FillMemory)\s*\(""",
            )
        private val memsetZero = Regex("""\bmemset\s*\(\s*([^,]+?)\s*,\s*(?:0[xX]0+|0+|'\\0'|'\\x0+')\s*,""")
        private val freeCall =
            Regex(
                """\b(?:free|OPENSSL_free|OPENSSL_secure_free|OPENSSL_clear_free|OPENSSL_secure_clear_free|CRYPTO_free|CRYPTO_clear_free)\s*\(""",
            )
        private val functionHead = Regex("""(?m)^[A-Za-z_][\w \t*]*?\b(\w+)\s*\([^;{]*\)\s*\{""")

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

        /** The index just past the `)` that closes the `(` before [from]. */
        private fun closeParen(
            t: String,
            from: Int,
        ): Int {
            var depth = 1
            var i = from
            while (i < t.length && depth > 0) {
                if (t[i] == '(') {
                    depth++
                } else if (t[i] == ')') {
                    depth--
                }
                i++
            }
            return i
        }

        /** An expression without whitespace, casts and outer parentheses. */
        private fun bare(e: String): String {
            var s = e.filterNot { it.isWhitespace() }
            while (true) {
                val next =
                    s
                        .replace(Regex("""^\((?:const|volatile|unsigned|signed|struct|[A-Za-z_]\w*|\*)+\)"""), "")
                        .let {
                            if (it.startsWith("(") && it.endsWith(")") &&
                                closeParen(it, 1) == it.length
                            ) {
                                it.substring(1, it.length - 1)
                            } else {
                                it
                            }
                        }
                if (next == s) return s
                s = next
            }
        }

        /** Whether the statement after [end] frees [pointer] or the object it is a field of. */
        private fun freedNext(
            t: String,
            end: Int,
            pointer: String,
        ): Boolean {
            val semi = t.indexOf(';', end).takeIf { it >= 0 } ?: return false
            val next = t.indexOf(';', semi + 1).let { if (it < 0) t.length else it }
            val stmt = t.substring(semi + 1, next)
            val p = bare(pointer)
            val owners =
                setOf(p) +
                    Regex("""^(\w+)(?:->|\.)""")
                        .find(p)
                        ?.groupValues
                        ?.get(1)
                        .let { listOfNotNull(it) }
            return freeCall.findAll(stmt).any { m ->
                val argEnd = closeParen(stmt, m.range.last + 1)
                val args = stmt.substring(m.range.last + 1, argEnd - 1)
                bare(args.substringBefore(',')) in owners
            }
        }

        /** The wipes other than `OPENSSL_cleanse` in [text]: their line (1-based), function and text. */
        fun ownWipes(text: String): List<Wipe> {
            val t = withoutComments(text)
            val starts = ArrayList<Pair<Int, Int>>() // offset, end of the match's call or declarator
            volatilePointer.findAll(t).forEach { starts += it.range.first to it.range.last + 1 }
            zeroingCall.findAll(t).forEach { starts += it.range.first to it.range.last + 1 }
            memsetZero.findAll(t).forEach { m ->
                val end = closeParen(t, t.indexOf('(', m.range.first) + 1)
                if (freedNext(t, end, m.groupValues[1])) starts += m.range.first to end
            }
            val heads = functionHead.findAll(t).map { it.range.first to it.groupValues[1] }.toList()
            return starts.sortedBy { it.first }.distinctBy { t.substring(0, it.first).count { c -> c == '\n' } }.map { (at, end) ->
                Wipe(
                    line = t.substring(0, at).count { it == '\n' } + 1,
                    function = heads.lastOrNull { it.first <= at }?.second ?: "",
                    text = t.substring(at, end).replace(Regex("""\s+"""), " ").trim(),
                )
            }
        }
    }
}
