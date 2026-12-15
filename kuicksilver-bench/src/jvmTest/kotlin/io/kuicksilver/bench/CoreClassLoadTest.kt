// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.bench

import java.io.File
import java.net.URL
import java.net.URLClassLoader
import java.util.Collections
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * A class the transport first uses in its steady state is loaded there, at a moment only the JIT decides: a compiled method's
 * trap for a class it has not seen loads it (about 18 KB on the thread for `GroupTable`, which the allocation gate,
 * [CoreAllocationTest], counted in one window of three). The classes the steady state can reach are loaded with the connection,
 * so the window loads none. Each run has its own class loader, so classes the other tests of this JVM loaded do not count.
 */
class CoreClassLoadTest {
    /**
     * Defines every class of the test's class path itself (the JDK's come from the platform loader) and records their names; the
     * native bridge's come from the test's loader, as a JVM loads a native library into one class loader only.
     */
    private class RecordingLoader(urls: Array<URL>) : URLClassLoader(urls, ClassLoader.getPlatformClassLoader()) {
        val defined: MutableList<String> = Collections.synchronizedList(ArrayList())

        override fun loadClass(
            name: String,
            resolve: Boolean,
        ): Class<*> =
            if (name.startsWith("io.kuicksilver.native.")) CoreClassLoadTest::class.java.classLoader.loadClass(name) else super.loadClass(name, resolve)

        override fun findClass(name: String): Class<*> = super.findClass(name).also { defined += name }
    }

    private fun loader(): RecordingLoader {
        val urls = System.getProperty("java.class.path").split(File.pathSeparator).filter { it.isNotEmpty() }.map { File(it).toURI().toURL() }
        return RecordingLoader(urls.toTypedArray())
    }

    private fun driver(loader: ClassLoader): Pair<Any, Class<*>> {
        val c = Class.forName(SteadyStateDriver::class.java.name, true, loader)
        return c.getConstructor().newInstance() to c
    }

    /** Calls [name] on the driver; what it throws comes back as text (its classes are the other loader's, which Gradle's report would not resolve). */
    private fun call(
        d: Pair<Any, Class<*>>,
        name: String,
        vararg args: Any,
    ): Any? {
        val m = d.second.methods.single { it.name == name }
        try {
            return m.invoke(d.first, *args)
        } catch (e: java.lang.reflect.InvocationTargetException) {
            throw AssertionError("$name threw: " + e.cause!!.stackTraceToString())
        }
    }

    /** The loss grouping's table (`GroupTable`) is loaded once a connection is made, before any loss needs one. */
    @Test fun aConnectionLoadsTheLossGroupingTable() {
        loader().use { l ->
            val d = driver(l)
            assertTrue(call(d, "handshake") as Boolean, "handshake")
            val loaded = "io.kuicksilver.quic.recovery.GroupTable" in l.defined
            call(d, "close")
            assertTrue(loaded, "GroupTable not loaded with the connection")
        }
    }

    /** After the warm-up of [CoreAllocationTest], its window of 100 000 packets loads no class (default, Cubic's and BBR's). */
    @Test fun theSteadyStateLoadsNoClass() {
        for (cc in listOf("default", "cubic", "bbr")) {
            loader().use { l ->
                val d = driver(l)
                call(d, "setController", cc)
                assertTrue(call(d, "handshake") as Boolean, "handshake ($cc)")
                call(d, "run", 10_000L)
                val before = l.defined.size
                call(d, "run", 100_000L)
                val loaded = l.defined.toList().drop(before)
                call(d, "close")
                assertEquals(emptyList(), loaded, "classes loaded in the steady state ($cc)")
            }
        }
    }
}

/** Drives a [CoreLoopback] for [CoreClassLoadTest] from its own class loader (reflection: the classes differ from the test's). */
class SteadyStateDriver {
    private var quic = io.kuicksilver.quic.QuicConfig.Default
    private var loop: CoreLoopback? = null

    fun setController(name: String) {
        quic =
            when (name) {
                "cubic" -> io.kuicksilver.quic.quicConfig { congestionController = { io.kuicksilver.quic.Cubic() } }
                "bbr" -> io.kuicksilver.quic.quicConfig { congestionController = { io.kuicksilver.quic.Bbr() } }
                else -> io.kuicksilver.quic.QuicConfig.Default
            }
    }

    fun handshake(): Boolean = CoreLoopback(streams = 1, payload = 1200, quic = quic).also { loop = it }.handshake()

    fun run(packets: Long) {
        val l = loop!!
        var n = 0L
        while (n < packets) n += l.step()
    }

    fun close() {
        loop?.close()
    }
}
