// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0

package io.kuicksilver.native

import java.io.File
import java.lang.ref.ReferenceQueue
import java.lang.ref.WeakReference
import java.net.URLClassLoader
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicReference

/**
 * Entry point of the child JVM in `KslClassLoadersTest.aThreadOutlivesTheClassLoaderThatLoadedTheLibrary`: loads the library in a
 * class loader of its own from the directory args(0), uses OpenSSL on a thread that does not belong to that loader, lets the
 * loader be collected, waits until the JVM's log args(1) says that it let the library go, and only then ends the thread, whose
 * destructors run in the library.
 */
object ChildUnloadMain {
    @JvmStatic
    fun main(args: Array<String>) {
        val classPath = System.getProperty("java.class.path").split(File.pathSeparator).map { File(it).toURI().toURL() }
        val loader = AtomicReference(URLClassLoader(classPath.toTypedArray(), ClassLoader.getPlatformClassLoader()))
        val queue = ReferenceQueue<ClassLoader>()
        val reference = WeakReference<ClassLoader>(loader.get(), queue)
        val used = CountDownLatch(1)
        val end = CountDownLatch(1)
        val thread =
            Thread {
                use(loader.getAndSet(null))
                used.countDown()
                end.await()
            }.apply { start() }
        used.await()
        val collected =
            (1..200).any {
                System.gc()
                queue.remove(100) === reference
            }
        check(collected) { "the class loader is still reachable" }
        val log = File(args[1])
        for (i in 1..1000) {
            if ("nloaded library" in log.readText()) break
            System.gc()
            Thread.sleep(10)
        }
        println("unloaded by the JVM: " + ("nloaded library" in log.readText()))
        println("still mapped: " + stillMapped(File(args[0])))
        end.countDown()
        thread.join()
        println("thread ended")
    }

    private fun use(classes: ClassLoader) {
        val loader = classes.loadClass("io.kuicksilver.native.KslLoader")
        loader.getMethod("ensureLoaded").invoke(loader.getField("INSTANCE").get(null))
        val ksl = classes.loadClass("io.kuicksilver.native.Ksl")
        check((ksl.getMethod("rand", Int::class.java).invoke(ksl.getField("INSTANCE").get(null), 16) as ByteArray).size == 16)
    }

    /** Linux: from the process's own maps; Windows: a mapped dll cannot be deleted; elsewhere not known here. */
    private fun stillMapped(dir: File): String {
        val library = dir.listFiles()!!.single()
        return when (JvmNativeNames.os) {
            "linux" -> File("/proc/self/maps").readLines().any { library.name in it }.toString()
            "windows" -> (!library.delete()).toString()
            else -> "unknown"
        }
    }
}
