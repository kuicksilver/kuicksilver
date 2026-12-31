// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network

import io.ktor.utils.io.ByteReadChannel
import java.net.URLClassLoader
import java.nio.file.Files
import java.util.concurrent.atomic.AtomicInteger
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest
import kotlin.reflect.KClass
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class KtorVersionPolicyJvmTest {
    /** On the JVM the version is read from the Ktor jar's manifest, not guessed. */
    @Test fun readsTheJarManifest() {
        assertEquals(
            KtorVersionPolicy.SUPPORTED,
            ktorArtifactVersion("ktor-io", ByteReadChannel::class)!!.split('.').take(2).joinToString("."),
        )
    }

    /** A class outside any jar (a test class from a directory) has no version: the check passes rather than guessing. */
    @Test fun noManifestIsUnknown() = assertNull(ktorArtifactVersion("ktor-io", KtorVersionPolicyJvmTest::class))

    /** The failing path end to end: the jar of a Ktor artifact whose version is not 3.6.x. */
    @Test fun otherVersionFailsFastUnlessTurnedOff() =
        withAnchorIn("Implementation-Title" to "ktor-client-core", "Implementation-Version" to "4.0.1") { anchor ->
            val e = assertFailsWith<IllegalStateException> { KtorVersionPolicy.check("ktor-client-core" to anchor) }
            assertContains(e.message!!, "ktor-client-core 4.0.1")
            withProperty("false") { KtorVersionPolicy.check("ktor-client-core" to anchor) }
        }

    /**
     * An application packed into one jar has one manifest, its own: its version says nothing about the Ktor inside, which
     * is then unknown, whatever the numbers are, and whatever title the application gave itself (or none).
     */
    @Test fun theVersionOfTheApplicationsOwnJarIsNotKtors() {
        for (title in listOf("my-server", "ktor-sample", "ktor-client-core-demo", null)) {
            val manifest = listOfNotNull(title?.let { "Implementation-Title" to it }, "Implementation-Version" to "1.4.2")
            withAnchorIn(*manifest.toTypedArray()) { anchor ->
                assertNull(ktorArtifactVersion("ktor-client-core", anchor), "titled $title")
                KtorVersionPolicy.check("ktor-client-core" to anchor)
            }
        }
    }

    /** The jar of another artifact than the one asked for has another's version (a class moved between artifacts). */
    @Test fun anotherArtifactsJarIsUnknown() =
        withAnchorIn("Implementation-Title" to "ktor-io", "Implementation-Version" to "4.0.1") { anchor ->
            assertNull(ktorArtifactVersion("ktor-network", anchor))
            assertEquals("4.0.1", ktorArtifactVersion("ktor-io", anchor))
        }

    /** Every client an application makes asks: the class loader's search is made once per class and artifact. */
    @Test fun aClassIsSearchedForOnce() {
        val name = Anchor::class.java.name
        val searches = AtomicInteger()
        val classes = Anchor::class.java.protectionDomain.codeSource.location
        // no parent: the class is this loader's own
        val loader =
            object : URLClassLoader(arrayOf(classes), null) {
                override fun getResource(name: String) = super.getResource(name).also { searches.incrementAndGet() }
            }
        loader.use {
            val anchor = it.loadClass(name).kotlin
            repeat(3) { assertNull(ktorArtifactVersion("ktor-io", anchor)) }
            assertEquals(1, searches.get())
            assertNull(ktorArtifactVersion("ktor-network", anchor))
            assertEquals(2, searches.get(), "another artifact is another question")
        }
    }

    /** In a jar inside a jar (a Spring Boot archive) the manifest read is that of the inner one, which holds the class. */
    @Test fun theManifestIsThatOfTheJarNextToTheClass() {
        val resource = "io/ktor/utils/io/ByteReadChannel.class"

        fun manifestOf(jar: String) = manifestUrl("$jar$resource", resource)
        assertEquals("jar:file:/lib/ktor-io.jar!/META-INF/MANIFEST.MF", manifestOf("jar:file:/lib/ktor-io.jar!/"))
        assertEquals(
            "jar:file:/app.jar!/BOOT-INF/lib/ktor-io.jar!/META-INF/MANIFEST.MF",
            manifestOf("jar:file:/app.jar!/BOOT-INF/lib/ktor-io.jar!/"),
        )
        assertEquals(
            "jar:nested:/app.jar/!BOOT-INF/lib/ktor-io.jar!/META-INF/MANIFEST.MF",
            manifestOf("jar:nested:/app.jar/!BOOT-INF/lib/ktor-io.jar!/"),
        )
        assertNull(manifestOf("file:/classes/"), "a directory has none")
        assertNull(manifestUrl("jar:file:/lib/ktor-io.jar!/other/Name.class", resource), "not that class")
    }

    /** Runs [block] with a class loaded from a jar of its own, whose manifest holds [attributes]. */
    private fun withAnchorIn(
        vararg attributes: Pair<String, String>,
        block: (KClass<*>) -> Unit,
    ) {
        val name = Anchor::class.java.name
        val resource = name.replace('.', '/') + ".class"
        val manifest = Manifest()
        manifest.mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0"
        for ((k, v) in attributes) manifest.mainAttributes.putValue(k, v)
        val jar = Files.createTempFile("ktor-version", ".jar")
        try {
            JarOutputStream(Files.newOutputStream(jar), manifest).use { out ->
                out.putNextEntry(JarEntry(resource))
                Anchor::class.java.classLoader!!
                    .getResourceAsStream(resource)!!
                    .use { it.copyTo(out) }
                out.closeEntry()
            }
            // no parent: the class comes from this jar, not from the test's own classes
            URLClassLoader(arrayOf(jar.toUri().toURL()), null).use { block(it.loadClass(name).kotlin) }
        } finally {
            Files.deleteIfExists(jar)
        }
    }

    /** What [withAnchorIn] packs. */
    class Anchor

    @Test fun propertyTurnsTheCheckOff() {
        val old = System.getProperty(KtorVersionPolicy.CHECK_PROPERTY)
        try {
            System.setProperty(KtorVersionPolicy.CHECK_PROPERTY, "false")
            assertEquals(true, versionCheckDisabled())
            System.setProperty(KtorVersionPolicy.CHECK_PROPERTY, "true")
            assertEquals(false, versionCheckDisabled())
        } finally {
            if (old ==
                null
            ) {
                System.clearProperty(KtorVersionPolicy.CHECK_PROPERTY)
            } else {
                System.setProperty(KtorVersionPolicy.CHECK_PROPERTY, old)
            }
        }
    }

    private fun withProperty(
        value: String,
        block: () -> Unit,
    ) {
        val old = System.getProperty(KtorVersionPolicy.CHECK_PROPERTY)
        try {
            System.setProperty(KtorVersionPolicy.CHECK_PROPERTY, value)
            block()
        } finally {
            if (old ==
                null
            ) {
                System.clearProperty(KtorVersionPolicy.CHECK_PROPERTY)
            } else {
                System.setProperty(KtorVersionPolicy.CHECK_PROPERTY, old)
            }
        }
    }
}
