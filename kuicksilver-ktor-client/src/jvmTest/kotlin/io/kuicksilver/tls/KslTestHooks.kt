// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import org.junit.jupiter.api.Assumptions.assumeTrue
import kotlin.test.assertNotNull

/** The native test hooks of kuicksilver-tls's jvmTest (libksl_test_hooks), whose JNI function names this class. */
internal object KslTestHooks {
    private val path: String? = System.getProperty("ksl.testhooks.lib")?.takeIf { java.io.File(it).isFile }

    init {
        path?.let { System.load(it) }
    }

    @JvmStatic external fun setRecordLimit(
        ssl: Long,
        records: Long,
    )

    /** Skips the test on Windows, where the hooks are not built; a missing library fails it everywhere else. */
    fun require() {
        assumeTrue(!System.getProperty("os.name").lowercase().contains("win"), "no native test hooks on Windows hosts")
        assertNotNull(path, "native test hooks missing: ${System.getProperty("ksl.testhooks.lib")} (tools/build-test-hooks.sh)")
    }
}
