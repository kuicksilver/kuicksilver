// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class)

package io.kuicksilver.native

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import java.io.File
import java.lang.reflect.InvocationTargetException
import java.net.URLClassLoader
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Kuicksilver in several class loaders of one JVM (two applications of a servlet container, two plugins of an IDE, a
 * redeployed one whose old loader still lives): the JVM binds a library file to one class loader, so each gets its own copy.
 */
class KslClassLoadersTest {
    private val libraryName = JvmNativeNames.libraryFileName()
    private val classPath = System.getProperty("java.class.path").split(File.pathSeparator).map { File(it).toURI().toURL() }

    /** A Kuicksilver of its own: every class of it, and nothing from this test's class loader. */
    private inner class Isolated(
        private val workDir: File,
    ) {
        private val classes = URLClassLoader(classPath.toTypedArray(), ClassLoader.getPlatformClassLoader())

        /** `JvmLoader.attempt` there, as `KslLoader` calls it: its [NativeAvailability]'s text. */
        fun attempt(vararg props: Pair<String, String>): String {
            val type = classes.loadClass("io.kuicksilver.native.JvmLoader")
            val attempt =
                type.declaredMethods.single { it.name.startsWith("attempt") && it.parameterCount == 2 }.apply {
                    isAccessible =
                        true
                }
            val instance = type.getField("INSTANCE").get(null)
            return attempt.invoke(instance, mapOf("kuicksilver.native.workdir" to workDir.path) + props, classes).toString()
        }

        /** A call into its library: the bytes of `KslNative.rand`. */
        fun random(n: Int): ByteArray {
            val type = classes.loadClass("io.kuicksilver.native.Ksl")
            return type.getMethod("rand", Int::class.java).let {
                try {
                    it.invoke(type.getField("INSTANCE").get(null), n) as ByteArray
                } catch (e: InvocationTargetException) {
                    throw e.targetException
                }
            }
        }
    }

    private fun workDir(): File =
        JvmLoader
            .privateWorkDir(mapOf("kuicksilver.native.workdir" to Files.createTempDirectory("ksl-loaders").resolve("work").toString()))

    private fun libraries(dir: File): List<String> = dir.list()!!.sorted()

    @Test fun everyClassLoaderGetsALibrary() {
        val dir = workDir()
        val loaders = List(4) { Isolated(dir) }
        for (l in loaders) assertEquals("Available", l.attempt().substringBefore('('))
        assertEquals(4, loaders.map { it.random(16).toList() }.toSet().size, "each one's library answers")
        val stem = libraryName.substringBeforeLast('.')
        val ext = libraryName.substringAfterLast('.')
        assertEquals((listOf(libraryName) + (2..4).map { "$stem-copy$it.$ext" }).sorted(), libraries(dir))
        for (f in dir.listFiles()!!) {
            val manifest = javaClass.classLoader.getResource("META-INF/native/manifest.sha256")!!.readText()
            JvmLoader.verifyAgainstManifest(f, manifest, libraryName)
        }
    }

    /** The copies are the directory's, as the first file is: another process uses those that are there, whatever their number. */
    @Test fun copiesAreVerifiedAndReused() {
        val dir = workDir()
        val stem = libraryName.substringBeforeLast('.')
        val ext = libraryName.substringAfterLast('.')
        val planted = File(dir, "$stem-copy2.$ext").apply { writeText("not the library") }
        val loaders = List(2) { Isolated(dir) }
        for (l in loaders) assertEquals("Available", l.attempt().substringBefore('('))
        assertTrue(planted.length() > 100_000, "a file that is not the library is replaced, never loaded")
        assertEquals(2, libraries(dir).size)
    }

    /** A file the application names is loaded as it is: the second class loader is told what the JVM says, and gets no copy. */
    @Test fun negative_anExplicitPathIsNeverCopied() {
        val dir = workDir()
        Isolated(dir).attempt()
        val path = "kuicksilver.native.path" to File(dir, libraryName).path
        val answer = Isolated(dir).attempt(path)
        assertTrue("LoadFailed" in answer && "already loaded in another" in answer.lowercase(), answer)
        assertEquals(listOf(libraryName), libraries(dir))
    }

    /**
     * The library stays mapped when its class loader is collected: OpenSSL registered destructors with the threads that used
     * it, and one that outlives the loader (a container's worker) runs them when it ends.
     */
    @Test fun aThreadOutlivesTheClassLoaderThatLoadedTheLibrary() {
        val dir = workDir()
        val log = Files.createTempFile("ksl-unload", ".log").toFile().apply { deleteOnExit() }
        val java = File(System.getProperty("java.home"), "bin/java").path
        val p =
            ProcessBuilder(
                java,
                "-Xlog:library=info:file=${log.name}",
                "-Dkuicksilver.native.workdir=$dir",
                "-cp",
                System.getProperty("java.class.path"),
                "io.kuicksilver.native.ChildUnloadMain",
                dir.path,
                log.path,
            ).directory(log.parentFile)
                .redirectErrorStream(true)
                .start()
        val out = p.inputStream.bufferedReader().readText()
        assertEquals(0, p.waitFor(), out)
        assertTrue("thread ended" in out && "still mapped: false" !in out, out)
        assertTrue("unloaded by the JVM: true" in out, "$out\n${log.readText()}")
    }
}
