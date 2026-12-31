// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import java.net.URI
import java.util.WeakHashMap
import java.util.jar.Manifest
import kotlin.reflect.KClass

/**
 * What was read before, by class and artifact, under its own lock. An application that makes a client per call asks each
 * time, and the class loader's search for the class file alone, over every jar of the class path, costs about 19 KB of
 * garbage. Weak: a class loader that is gone keeps nothing here.
 */
private val versions = WeakHashMap<Class<*>, MutableMap<String, String?>>()

/**
 * The manifest of the jar the class was loaded from (not `Package.implementationVersion`, which belongs to whichever jar
 * defined the package first), falling back to the package's version. Either counts only when its `Implementation-Title` is
 * [artifact], as every Ktor jar says: an application packed into one jar has its own title and version there. Null on
 * Android (dex), for classes from a directory, and for a jar without the attributes.
 */
internal actual fun ktorArtifactVersion(
    artifact: String,
    anchor: KClass<*>,
): String? {
    val cls = anchor.java
    synchronized(versions) { versions[cls]?.let { if (artifact in it) return it[artifact] } }
    // read outside the lock: two first callers may both read, and find the same
    val version = readVersion(artifact, cls)
    synchronized(versions) { versions.getOrPut(cls) { HashMap() }[artifact] = version }
    return version
}

private fun readVersion(
    artifact: String,
    cls: Class<*>,
): String? {
    val resource = cls.name.replace('.', '/') + ".class"
    val url = (cls.classLoader ?: ClassLoader.getSystemClassLoader())?.getResource(resource)?.toString() ?: return null
    return runCatching {
        val fromJar =
            manifestUrl(url, resource)?.let { u ->
                val conn = URI(u).toURL().openConnection()
                conn.useCaches = false
                val own = conn.getInputStream().use { Manifest(it).mainAttributes }
                own.getValue("Implementation-Version").takeIf { own.getValue("Implementation-Title") == artifact }
            }
        // Android defines every package of an app with the versions "0.0" (dalvik's ClassLoader.definePackage): not
        // a Ktor version, so on Android only a jar manifest counts, and dex classes have none
        fromJar ?: cls.`package`?.takeIf { !onAndroid && it.implementationTitle == artifact }?.implementationVersion
    }.getOrNull()
}

/**
 * The URL of the manifest of the jar that holds the class file [resource] at [classUrl]: the innermost one for a jar inside
 * a jar; null when the class is not in a jar.
 */
internal fun manifestUrl(
    classUrl: String,
    resource: String,
): String? =
    classUrl
        .takeIf { it.startsWith("jar:") && it.endsWith("!/$resource") }
        ?.let { it.removeSuffix(resource) + "META-INF/MANIFEST.MF" }

@OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
internal actual fun versionCheckDisabled(): Boolean =
    System.getProperty(KtorVersionPolicy.CHECK_PROPERTY).equals("false", ignoreCase = true)

/** ART and Dalvik report `java.vm.name` "Dalvik". */
private val onAndroid: Boolean = System.getProperty("java.vm.name").orEmpty().contains("Dalvik", ignoreCase = true)
