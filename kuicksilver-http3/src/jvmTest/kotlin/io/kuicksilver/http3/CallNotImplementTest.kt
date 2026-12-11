// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3

import kotlin.reflect.KClass
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * The HTTP/3 interfaces the library implements are stable to call and experimental to implement (docs/stability.md):
 * each carries `@SubclassOptInRequired` (binary retention, read from the class file as a dependent module's compiler reads it).
 */
class CallNotImplementTest {
    @Test fun libraryImplementedInterfacesRequireOptInToImplement() {
        val libraryImplemented =
            listOf(Http3Stream::class, Http3Response::class, Http3ServerRequest::class, Http3ResponseWriter::class)
        val missing = libraryImplemented.filterNot { it.hasSubclassOptIn() }.map { it.simpleName }
        assertTrue(missing.isEmpty(), "no @SubclassOptInRequired on $missing")
    }

    @Test fun negative_aPlainInterfaceIsToldApart() {
        assertTrue(!Runnable::class.hasSubclassOptIn())
    }

    private fun KClass<*>.hasSubclassOptIn(): Boolean {
        val name = java.name.replace('.', '/') + ".class"
        val bytes = (java.classLoader ?: ClassLoader.getSystemClassLoader()).getResourceAsStream(name)!!.use { it.readBytes() }
        return String(bytes, Charsets.ISO_8859_1).contains("Lkotlin/SubclassOptInRequired;")
    }
}
