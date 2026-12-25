// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.ktor.network.KtorVersionPolicy
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The startup Ktor version check covers every artifact whose internals the engine uses (docs/ktor-internal-api.md). */
class KtorArtifactsTest {
    /**
     * The artifacts the engine's compiled classes refer to: each is checked, or the engine uses only its public API. A
     * mismatch in any of the first fails at startup, not later with NoSuchMethodError.
     */
    @Test fun everyArtifactTheEngineDependsOnIsChecked() {
        val used = usedKtorClasses().groupBy({ artifactOf(it) }, { it.name })
        val checked = KTOR_ARTIFACTS.map { it.first }.toSet()
        assertEquals(emptySet(), checked - used.keys, "checked, but not used")
        assertEquals(PUBLIC_API_ONLY, used.keys - checked, "used and not checked: ${used.filterKeys { it !in checked }}")
    }

    /** The classes of `io.ktor` named in the constant pools of the engine's own compiled classes. */
    private fun usedKtorClasses(): Set<Class<*>> {
        val main =
            File(
                KuicksilverApplicationEngine::class.java.protectionDomain.codeSource.location
                    .toURI(),
            )
        assertTrue(main.isDirectory, "the engine's classes are not in a directory: $main")
        val names =
            main.walk().filter { it.extension == "class" }.flatMapTo(HashSet()) { file ->
                Regex("io/ktor/[A-Za-z0-9_/$]+").findAll(file.readBytes().toString(Charsets.ISO_8859_1)).map { it.value.replace('/', '.') }
            }
        // a name in a descriptor, a signature or a method reference; what is no class (a package, a string) is left out
        return names.mapNotNullTo(HashSet()) { name ->
            runCatching { Class.forName(name, false, javaClass.classLoader) }.getOrNull()
        }
    }

    private fun artifactOf(c: Class<*>): String =
        c.protectionDomain.codeSource.location
            .toString()
            .substringAfterLast('/')
            .replace(Regex("(-jvm)?-[0-9].*"), "")

    private companion object {
        /** Artifacts of which the engine uses only the public API: their minor version may differ. */
        val PUBLIC_API_ONLY = setOf("ktor-utils", "ktor-events", "ktor-websockets")
    }

    /** Each anchor class is loaded from the jar of the artifact it stands for, so the check reads that artifact's version. */
    @Test fun eachAnchorComesFromItsArtifact() {
        for ((artifact, anchor) in KTOR_ARTIFACTS) {
            val jar =
                anchor.java.protectionDomain.codeSource.location
                    .toString()
                    .substringAfterLast('/')
            assertTrue(jar.startsWith("$artifact-"), "$artifact is anchored by a class from $jar")
        }
    }

    /** The build's own Ktor passes the check. */
    @OptIn(InternalKuicksilverApi::class)
    @Test
    fun buildKtorPasses() = KtorVersionPolicy.check(*KTOR_ARTIFACTS.toTypedArray())
}
