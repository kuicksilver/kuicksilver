// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, InternalKuicksilverApi::class)

package io.kuicksilver.native

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import java.io.File
import java.net.URLClassLoader
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.test.fail

/** The non-throwing availability check: classification of every load failure, caching, and one shared load attempt. */
class KslAvailabilityTest {
    private val resourceDir = File(System.getProperty("ksl.native.resources")!!)

    @Test fun hostLibraryIsAvailable() {
        assertSame(NativeAvailability.Available, KslLoader.availability())
        assertTrue(KslLoader.isAvailable())
        KslLoader.ensureLoaded() // the same cached outcome: no throw
    }

    /** With the library, the JVM's boot clock is the host's own: the JDK has none that counts the time asleep. */
    @Test fun theBootClockIsTheHostsWithTheLibrary() {
        assertTrue(BootClock.countsSleep)
        val from = KslNative.bootNanos()
        val read = BootClock.nanos()
        assertTrue(read in from..KslNative.bootNanos())
    }

    @Test fun missingExplicitPathIsUnavailableWithoutThrowing() {
        val a = JvmLoader.attempt(mapOf("kuicksilver.native.path" to "/nonexistent/libksl.so"), KslLoader::class.java.classLoader)
        assertIs<NativeAvailability.Unavailable>(a)
        assertEquals(NativeUnavailableReason.LoadFailed, a.reason)
        assertIs<KslException.NativeLoad>(a.cause)
        assertTrue(a.detail.contains("does not exist"), a.detail)
    }

    @Test fun noResourceForTheHostIsNoLibraryForPlatform() {
        val empty = object : ClassLoader(null) {}
        val a = JvmLoader.attempt(emptyMap(), empty)
        assertIs<NativeAvailability.Unavailable>(a)
        assertEquals(NativeUnavailableReason.NoLibraryForPlatform, a.reason)
        assertTrue(a.detail.contains("not on the classpath"), a.detail)
    }

    /** musl (Alpine) is told apart before anything is extracted: NoLibraryForPlatform with the reason, no noexec hint. */
    @Test fun muslIsNoLibraryForPlatform() {
        val lib = Files.createTempDirectory("ksl-musl").toFile().apply { deleteOnExit() }
        File(lib, "ld-musl-x86_64.so.1").apply { writeText("") }.deleteOnExit()
        val e = assertFailsWith<KslException.NativeLoad> { JvmLoader.checkLibc("linux", lib, maps("/usr/lib/ld-musl-x86_64.so.1")) }
        assertEquals(NativeUnavailableReason.NoLibraryForPlatform, e.kind)
        assertTrue("musl" in e.message!!, e.message)
        assertTrue("glibc" in e.message!!, e.message)
        assertTrue("noexec" !in e.message!!, e.message)
    }

    /**
     * The loader file alone does not make a system musl's: a glibc distribution with its `musl` package has both. What this
     * process runs on is what it has mapped.
     */
    @Test fun aGlibcProcessPassesWithTheMuslPackageInstalled() {
        val lib = Files.createTempDirectory("ksl-both").toFile().apply { deleteOnExit() }
        for (f in listOf("ld-musl-x86_64.so.1", "ld-linux-x86-64.so.2")) File(lib, f).apply { writeText("") }.deleteOnExit()
        for (glibc in listOf(
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
            "/lib64/libc-2.17.so",
            "/usr/lib/x86_64-linux-gnu/libc.so.6 (deleted)", // glibc upgraded under a running process
            "/usr/lib/ld-linux-aarch64.so.1",
        )) {
            JvmLoader.checkLibc("linux", lib, maps(glibc))
        }
        // no /proc to read: a glibc loader next to musl's decides
        JvmLoader.checkLibc("linux", lib, File(lib, "no-maps"))
    }

    /** A process on musl is refused whatever else is installed: gcompat's glibc loader, Debian's name for the musl libc. */
    @Test fun negative_aMuslProcessIsRefusedWithAGlibcLoaderPresent() {
        val lib = Files.createTempDirectory("ksl-gcompat").toFile().apply { deleteOnExit() }
        for (f in listOf("ld-musl-x86_64.so.1", "ld-linux-x86-64.so.2")) File(lib, f).apply { writeText("") }.deleteOnExit()
        for (mapped in listOf(
            listOf("/lib/ld-musl-x86_64.so.1"),
            listOf("/lib/ld-musl-x86_64.so.1", "/lib/libgcompat.so.0", "/lib/ld-linux-x86-64.so.2"),
            listOf("/usr/lib/x86_64-linux-musl/libc.so"),
            listOf("/opt/app/libc.so.6.jar"),
        )) {
            assertFailsWith<KslException.NativeLoad>("$mapped") { JvmLoader.checkLibc("linux", lib, maps(*mapped.toTypedArray())) }
        }
        val alone = Files.createTempDirectory("ksl-musl-only").toFile().apply { deleteOnExit() }
        File(alone, "ld-musl-aarch64.so.1").apply { writeText("") }.deleteOnExit()
        assertFailsWith<KslException.NativeLoad> { JvmLoader.checkLibc("linux", alone, File(alone, "no-maps")) }
    }

    /** A `/proc/self/maps` of a process with these files mapped, among the anonymous and special mappings every one has. */
    private fun maps(vararg files: String): File =
        Files.createTempFile("ksl-maps", "").toFile().apply {
            deleteOnExit()
            val mapped =
                (files.toList() + "/usr/lib/jvm/lib/server/libjvm.so").joinToString(
                    "",
                ) { "7f12a000-7f12b000 r-xp 00026000 08:01 1234  $it\n" }
            writeText("7f120000-7f121000 rw-p 00000000 00:00 0 \n${mapped}7ffc0000-7ffc2000 r-xp 00000000 00:00 0  [vdso]\n")
        }

    /** A glibc system, and every system that is not Linux, passes the check. */
    @Test fun negative_glibcAndOtherSystemsPassTheLibcCheck() {
        val lib = Files.createTempDirectory("ksl-glibc").toFile().apply { deleteOnExit() }
        File(lib, "ld-linux-x86-64.so.2").apply { writeText("") }.deleteOnExit()
        JvmLoader.checkLibc("linux", lib, maps("/lib/libc.so.6"))
        JvmLoader.checkLibc("linux", File(lib, "missing"), maps("/lib/libc.so.6"))
        val musl = Files.createTempDirectory("ksl-musl-osx").toFile().apply { deleteOnExit() }
        File(musl, "ld-musl-aarch64.so.1").apply { writeText("") }.deleteOnExit()
        JvmLoader.checkLibc("osx", musl, File(musl, "no-maps"))
    }

    /** The noexec hint is for a mapping refusal of the extracted library only, not for every link error. */
    @Test fun noexecHintOnlyForAMappingRefusal() {
        val refused = JvmLoader.linkFailureReason("/tmp/x/libksl.so: failed to map segment from shared object", bundled = true)
        assertTrue("noexec" in refused, refused)
        val missing = JvmLoader.linkFailureReason("libfoo.so.1: cannot open shared object file", bundled = true)
        assertTrue("noexec" !in missing, missing)
        val explicit = JvmLoader.linkFailureReason("/x/libksl.so: failed to map segment from shared object", bundled = false)
        assertTrue("noexec" !in explicit, explicit)
    }

    @Test fun negative_tamperedResourceIsIntegrityMismatchAndNeverLoaded() {
        val root = Files.createTempDirectory("ksl-avail").toFile().apply { deleteOnExit() }
        val native = File(root, "META-INF/native").apply { mkdirs() }
        val lib = File(resourceDir, "META-INF/native/" + JvmNativeNames.libraryFileName())
        val copy = File(native, lib.name)
        copy.writeBytes(lib.readBytes().also { it[it.size / 2] = (it[it.size / 2].toInt() xor 0x5a).toByte() })
        File(resourceDir, "META-INF/native/manifest.sha256").copyTo(File(native, "manifest.sha256"))
        val workDir = Files.createTempDirectory("ksl-avail-work").toFile().apply { deleteOnExit() }
        URLClassLoader(arrayOf(root.toURI().toURL()), null).use { cl ->
            val a = JvmLoader.attempt(mapOf("kuicksilver.native.workdir" to workDir.path), cl)
            assertIs<NativeAvailability.Unavailable>(a)
            assertEquals(NativeUnavailableReason.IntegrityMismatch, a.reason)
            assertTrue(a.detail.contains("sha256"), a.detail)
        }
        assertTrue(workDir.listFiles()!!.none { it.name == lib.name }, "a tampered library is never installed")
    }

    /**
     * Android's loadLibrary names the missing file in one of two texts: the runtime's own (`Runtime.loadLibrary0`, a class loader
     * other than PathClassLoader and DelegateLastClassLoader, or an older Android), or, for the normal class loader, the linker's.
     */
    @Test fun aMissingLibraryOnAndroidIsRecognizedInBothTexts() {
        assertTrue(isMissingAndroidLibrary("dlopen failed: library \"libksl.so\" not found"))
        assertTrue(
            isMissingAndroidLibrary(
                "dalvik.system.PathClassLoader[DexPathList[[zip file \"/data/app/x/base.apk\"],nativeLibraryDirectories=" +
                    "[/data/app/x/lib/x86, /system/lib]]] couldn't find \"libksl.so\"",
            ),
        )
    }

    /** A library that is there and does not load is a broken installation, whatever file its error names. */
    @Test fun negative_otherAndroidLinkErrorsAreNoMissingLibrary() {
        val others =
            listOf(
                null,
                "",
                "dlopen failed: library \"libfoo.so\" not found: needed by /data/app/x/lib/arm64/libksl.so in namespace clns-4",
                "dlopen failed: \"/data/app/x/lib/arm64/libksl.so\" has bad ELF magic: 00000000",
                "dlopen failed: \"/data/app/x/lib/arm64/libksl.so\" is 32-bit instead of 64-bit",
                "dlopen failed: cannot locate symbol \"foo\" referenced by \"/data/app/x/lib/arm64/libksl.so\"...",
                "dlopen failed: library \"/data/local/libksl.so\" needed or dlopened by \"/apex/libnativeloader.so\" is not " +
                    "accessible for the namespace \"clns-4\"",
                "PathClassLoader couldn't find \"libother.so\"",
            )
        for (text in others) assertFalse(isMissingAndroidLibrary(text), text)
    }

    @Test fun failuresAreClassified() {
        assertEquals(NativeUnavailableReason.AbiMismatch, unavailable(KslException.AbiMismatch(3, 4)).reason)
        assertEquals(NativeUnavailableReason.LoadFailed, unavailable(KslException.Version("3.0.2", "3.5+")).reason)
        assertEquals(NativeUnavailableReason.LoadFailed, unavailable(KslException.MissingSymbol("SSL_set_quic_tls_cbs")).reason)
        assertEquals(NativeUnavailableReason.LoadFailed, unavailable(KslException.NativeLoad("osx", "osx-aarch_64", "x")).reason)
        assertEquals(NativeUnavailableReason.LoadFailed, unavailable(UnsatisfiedLinkError("no symbol")).reason)
        val io = java.io.IOException("disk full")
        val u = unavailable(io)
        assertSame(io, u.cause)
        assertTrue(u.detail.contains("disk full"), u.detail)
    }

    @Test fun unavailableIsCachedAndEnsureLoadedThrowsTheSameException() {
        val attempts = AtomicInteger()
        val failure = KslException.NativeLoad("linux", "linux-riscv64", "resource not on the classpath")
        val state =
            KslLoadState {
                attempts.incrementAndGet()
                unavailable(failure)
            }
        val first = state.availability()
        assertIs<NativeAvailability.Unavailable>(first)
        assertSame(first, state.availability())
        val e1 = runCatching { state.ensureLoaded() }.exceptionOrNull() ?: fail("ensureLoaded must throw")
        val e2 = runCatching { state.ensureLoaded() }.exceptionOrNull() ?: fail("ensureLoaded must throw")
        assertSame(failure, e1)
        assertSame(failure, e2)
        assertEquals(1, attempts.get(), "one load attempt for every call")
    }

    @Test fun ensureLoadedFirstSharesItsAttemptWithAvailability() {
        val attempts = AtomicInteger()
        val state = KslLoadState { attempts.incrementAndGet().let { NativeAvailability.Available } }
        state.ensureLoaded()
        state.ensureLoaded()
        assertSame(NativeAvailability.Available, state.availability())
        assertEquals(1, attempts.get())
    }

    @Test fun concurrentFirstCallsMakeOneAttempt() {
        val attempts = AtomicInteger()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        // the first attempt lasts until the seven other calls are known to have found no outcome yet; any other one ends at once
        val state =
            KslLoadState {
                if (attempts.incrementAndGet() == 1) {
                    entered.countDown()
                    check(release.await(60, TimeUnit.SECONDS)) { "the first attempt was never let go" }
                }
                NativeAvailability.Available
            }
        val results = Array<FutureTask<NativeAvailability>>(8) { FutureTask { state.availability() } }
        val threads = results.mapIndexed { i, r -> Thread(r, "first-call-$i").apply { isDaemon = true } }
        try {
            threads[0].start()
            assertTrue(entered.await(30, TimeUnit.SECONDS), "the first call attempts the load")
            threads.drop(1).forEach { it.start() }
            // each of them waits for the attempt (BLOCKED on a monitor, WAITING for another lock), or made one of its own and is done
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
            val settled = setOf(Thread.State.BLOCKED, Thread.State.WAITING, Thread.State.TERMINATED)
            while (threads.drop(1).any { it.state !in settled }) {
                check(System.nanoTime() < deadline) { "calls neither wait nor end: ${threads.map { it.state }}" }
                Thread.onSpinWait()
            }
            assertEquals(1, attempts.get(), "calls made while the first attempt runs wait for it")
        } finally {
            release.countDown()
        }
        results.forEach { assertSame(NativeAvailability.Available, it.get(30, TimeUnit.SECONDS)) }
        assertEquals(1, attempts.get())
    }

    /** End to end in a fresh JVM, where the real [KslLoader] has not loaded anything yet. */
    @Test fun forkedJvmWithMissingExplicitPathFallsBackWithoutThrowing() {
        val java = File(System.getProperty("java.home"), "bin/java").path
        val p =
            ProcessBuilder(
                java,
                "-cp",
                System.getProperty("java.class.path"),
                "-Dkuicksilver.native.path=/nonexistent/libksl.so",
                AvailabilityProbe::class.java.name,
            ).redirectErrorStream(true).start()
        val out = p.inputStream.bufferedReader().readText()
        assertTrue(p.waitFor(60, TimeUnit.SECONDS), out)
        assertEquals(0, p.exitValue(), out)
        assertTrue(out.contains("available=false reason=LoadFailed"), out)
        assertTrue(out.contains("ensureLoaded=NativeLoad same=true"), out)
    }
}

/** Run by [KslAvailabilityTest.forkedJvmWithMissingExplicitPathFallsBackWithoutThrowing] in a separate JVM. */
object AvailabilityProbe {
    @JvmStatic fun main(args: Array<String>) {
        val a = KslLoader.availability()
        println("available=${KslLoader.isAvailable()} reason=${(a as? NativeAvailability.Unavailable)?.reason}")
        val e1 = runCatching { KslLoader.ensureLoaded() }.exceptionOrNull()
        val e2 = runCatching { KslLoader.ensureLoaded() }.exceptionOrNull()
        println(
            "ensureLoaded=${e1?.javaClass?.simpleName} same=${e1 != null && e1 === e2 && e1 === (a as? NativeAvailability.Unavailable)?.cause}",
        )
    }
}
