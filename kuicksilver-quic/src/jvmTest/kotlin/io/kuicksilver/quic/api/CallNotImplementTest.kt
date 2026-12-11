// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.kuicksilver.quic.CongestionController
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicPath
import io.kuicksilver.quic.QuicStream
import kotlin.reflect.KClass
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * Interfaces the library implements are stable to call and experimental to implement (docs/stability.md): each carries
 * `@SubclassOptInRequired`, so a class of an application that implements one gets the opt-in warning. The annotation has
 * binary retention: it is read from the class file, as the compiler of a dependent module reads it.
 */
class CallNotImplementTest {
    @Test fun libraryImplementedInterfacesRequireOptInToImplement() {
        val missing = libraryImplemented.filterNot { it.hasSubclassOptIn() }.map { it.simpleName }
        assertTrue(missing.isEmpty(), "no @SubclassOptInRequired on $missing")
    }

    /** The control: an interface for applications to implement, without the annotation, is told apart. */
    @Test fun negative_aPlainInterfaceIsToldApart() {
        assertTrue(!Runnable::class.hasSubclassOptIn())
        assertTrue(CongestionController::class.hasSubclassOptIn())
    }

    private val libraryImplemented = listOf(QuicConnection::class, QuicStream::class, QuicEndpoint::class, QuicPath::class)
}

internal fun KClass<*>.hasSubclassOptIn(): Boolean {
    val name = java.name.replace('.', '/') + ".class"
    val bytes = (java.classLoader ?: ClassLoader.getSystemClassLoader()).getResourceAsStream(name)!!.use { it.readBytes() }
    return String(bytes, Charsets.ISO_8859_1).contains("Lkotlin/SubclassOptInRequired;")
}
