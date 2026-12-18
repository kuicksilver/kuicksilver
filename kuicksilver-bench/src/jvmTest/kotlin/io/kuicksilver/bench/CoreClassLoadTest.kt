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
     * native bridge's (`io.kuicksilver.native`: `KslLoader` loads libksl for `KslNative`'s external functions) come from the
     * test's loader, as a JVM loads a native library into one class loader only.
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

    /**
     * The test's class path, as Gradle's test worker puts it in `java.class.path`; a launcher that passes it otherwise (an IDE's
     * argument file or class loader) fails here, with the reason, rather than with a class the copy cannot find.
     */
    private fun loader(): RecordingLoader {
        val urls = System.getProperty("java.class.path").split(File.pathSeparator).filter { it.isNotEmpty() }.map { File(it).toURI().toURL() }
        val own = CoreClassLoadTest::class.java.protectionDomain.codeSource.location
        val core = io.kuicksilver.quic.ConnectionCore::class.java.protectionDomain.codeSource.location
        assertTrue(
            own in urls && core in urls,
            "java.class.path lacks the test's classes ($own) or the transport's ($core): run this test through Gradle's jvmTest, " +
                "whose worker puts the whole test class path there",
        )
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

    /**
     * The classes a compiled steady-state method names before it makes one are loaded once a connection is made: the loss
     * grouping's table (`GroupTable`) and its holder (`LossGrouping`), before any loss needs one, and the queued control frame
     * (`ControlFrame`), before the first MAX_DATA or MAX_STREAMS (a datagram-only connection may make none for long).
     */
    @Test fun aConnectionLoadsItsSteadyStateClassesUpFront() {
        loader().use { l ->
            val d = driver(l)
            assertTrue(call(d, "handshake") as Boolean, "handshake")
            val missing = listOf("recovery.GroupTable", "recovery.LossGrouping", "stream.ControlFrame").filter { "io.kuicksilver.quic.$it" !in l.defined }
            call(d, "close")
            assertEquals(emptyList(), missing, "not loaded with the connection")
        }
    }

    /**
     * After the warm-up of [CoreAllocationTest], each of its windows of 100 000 packets loads no class: the send path (default,
     * Cubic's and BBR's controller), the receive path, DATAGRAM frames and a key update halfway (RFC 9001 section 6).
     */
    @Test fun theSteadyStateLoadsNoClass() {
        for (case in listOf("default", "cubic", "bbr", "receive", "datagrams", "keyUpdate")) {
            loader().use { l ->
                val d = driver(l)
                call(d, "setCase", case)
                assertTrue(call(d, "handshake") as Boolean, "handshake ($case)")
                call(d, "run", CoreAllocationTest.WARM_UP_PACKETS)
                val before = l.defined.size
                call(d, "run", 50_000L)
                if (case == "keyUpdate") assertTrue(call(d, "initiateKeyUpdate") as Boolean, "key update allowed")
                call(d, "run", 50_000L)
                val loaded = l.defined.toList().drop(before)
                call(d, "close")
                assertEquals(emptyList(), loaded, "classes loaded in the steady state ($case)")
            }
        }
    }
}

/** Drives a [CoreLoopback] for [CoreClassLoadTest] from its own class loader (reflection: the classes differ from the test's). */
class SteadyStateDriver {
    private var quic = io.kuicksilver.quic.QuicConfig.Default
    private var reverse = false
    private var datagrams = false
    private var loop: CoreLoopback? = null

    /** One of [CoreAllocationTest]'s windows: "cubic", "bbr", "receive" (server writes), "datagrams"; else the default send path. */
    fun setCase(name: String) {
        quic =
            when (name) {
                "cubic" -> io.kuicksilver.quic.quicConfig { congestionController = { io.kuicksilver.quic.Cubic() } }
                "bbr" -> io.kuicksilver.quic.quicConfig { congestionController = { io.kuicksilver.quic.Bbr() } }
                else -> io.kuicksilver.quic.QuicConfig.Default
            }
        reverse = name == "receive"
        datagrams = name == "datagrams"
    }

    fun handshake(): Boolean =
        CoreLoopback(streams = 1, payload = 1200, reverse = reverse, useDatagrams = datagrams, quic = quic).also { loop = it }.handshake()

    fun initiateKeyUpdate(): Boolean = loop!!.initiateKeyUpdate()

    fun run(packets: Long) {
        val l = loop!!
        var n = 0L
        while (n < packets) n += l.step()
    }

    fun close() {
        loop?.close()
    }
}
