// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import com.typesafe.config.ConfigFactory
import io.kuicksilver.native.KslLoader
import java.io.File
import java.net.URLClassLoader
import java.nio.file.Files
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * `EngineMain` with an `application.conf` among the application's resources, which Ktor loads with `ConfigFactory.load`: the
 * JVM's system properties are laid over it, so `-Dkuicksilver.native.workdir` and the other documented properties of the
 * library are among the configuration's keys. They are properties of the process, not misspelt keys.
 */
class EngineMainBundledConfigTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** The library's own system properties (docs/guide/configuration.md, "System properties and environment variables"). */
    private val documented =
        mapOf(
            "kuicksilver.native.workdir" to "/var/lib/ksl/native",
            "kuicksilver.native.path" to "/opt/ksl/libksl.so",
            "kuicksilver.native.system" to "false",
            "kuicksilver.ktor.versionCheck" to "true",
        )

    /** Creates the server from [text] as the `application.conf` of the class path, with the JVM started with [properties]. */
    private fun create(
        text: String,
        properties: Map<String, String> = emptyMap(),
        vararg args: String,
    ): KuicksilverApplicationEngine.Configuration {
        val dir: File = Files.createTempDirectory("kuicksilver-bundled-conf").toFile()
        val name = "bundled-${dir.name}.conf"
        File(dir, name).writeText("ktor.deployment.port = 0\n$text") // Ktor wants the block
        val thread = Thread.currentThread()
        val loader = thread.contextClassLoader
        // the build's own (kuicksilver.test.*) are no properties of the library: they go while the server is made
        val build = System.getProperties().stringPropertyNames().filter { it.startsWith("kuicksilver.") }
        val before = (build + properties.keys).associateWith { System.getProperty(it) }
        try {
            return URLClassLoader(arrayOf(dir.toURI().toURL()), loader).use { resources ->
                thread.contextClassLoader = resources
                build.forEach { System.clearProperty(it) }
                for ((k, v) in properties) System.setProperty(k, v)
                ConfigFactory.invalidateCaches() // it reads the system properties once
                EngineMain
                    .createServer(arrayOf("-config=$name", "-host=127.0.0.1", "-port=0", *args))
                    .engine.configuration
            }
        } finally {
            thread.contextClassLoader = loader
            for ((k, v) in before) if (v == null) System.clearProperty(k) else System.setProperty(k, v)
            ConfigFactory.invalidateCaches()
            dir.deleteRecursively()
        }
    }

    @Test fun everyDocumentedSystemPropertyIsKnown() {
        assertEquals(documented.keys, EngineMain.SYSTEM_PROPERTIES)
        @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
        assertTrue(io.kuicksilver.ktor.network.KtorVersionPolicy.CHECK_PROPERTY in EngineMain.SYSTEM_PROPERTIES)
    }

    @Test fun theLibrarysSystemPropertiesGoWithABundledConfiguration() {
        val conf = "kuicksilver { tcp { maxConnections = 77 } }"
        for ((k, v) in documented) assertEquals(77, create(conf, mapOf(k to v)).tcp.maxConnections, k)
        assertEquals(77, create(conf, documented).tcp.maxConnections, "all of them at once")
        // a property that is a key of the engine is still read as one: that is what ConfigFactory.load is for
        assertEquals(78, create(conf, documented + ("kuicksilver.tcp.maxConnections" to "78")).tcp.maxConnections)
    }

    /** A misspelt property or key is refused as before, also next to the documented ones. */
    @Test fun negative_aMisspeltSystemPropertyIsStillRefused() {
        for (wrong in listOf("kuicksilver.native.workdirs", "kuicksilver.native.path.x", "kuicksilver.ktor.versioncheck")) {
            val properties = documented - "kuicksilver.native.path" + (wrong to "x")
            val e = assertFailsWith<IllegalArgumentException>(wrong) { create("a = 1", properties) }
            assertTrue(e.message!!.startsWith("$wrong is not a Kuicksilver key"), e.message)
        }
        assertEquals(
            "kuicksilver.native.workdirs is not a Kuicksilver key; did you mean kuicksilver.native.workdir?",
            assertFailsWith<IllegalArgumentException> { create("a = 1", mapOf("kuicksilver.native.workdirs" to "x")) }.message,
        )
    }

    /** In the file it would do nothing: refused, saying where it belongs, unless the process has the property too. */
    @Test fun negative_aSystemPropertyInTheFileIsRefused() {
        for (k in documented.keys) {
            val expected = "$k is a system property of the JVM, not a key of the configuration: start the JVM with -D$k=..."
            assertEquals(expected, assertFailsWith<IllegalArgumentException> { create("$k = x") }.message)
            assertEquals(expected, assertFailsWith<IllegalArgumentException> { create("a = 1", emptyMap(), "-P:$k=x") }.message)
        }
        create("kuicksilver.native.workdir = x", mapOf("kuicksilver.native.workdir" to "/tmp"))
    }
}
