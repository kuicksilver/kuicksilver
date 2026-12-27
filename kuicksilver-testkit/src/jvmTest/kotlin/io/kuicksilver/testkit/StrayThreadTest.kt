// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testkit

import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import java.util.concurrent.CountDownLatch
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** On the JVM a coroutine with the test's seams is seen on another dispatcher though it never comes back to the test's. */
class StrayThreadTest {
    @Test fun negative_aCoroutineThatNeverComesBackIsSeen() {
        val e =
            assertFailsWith<AssertionError> {
                virtualTest {
                    val ran = CountDownLatch(1)
                    CoroutineScope(Job() + seams).launch(Dispatchers.IO + CoroutineName("never back")) { ran.countDown() }
                    ran.await()
                }
            }
        assertTrue("never back on Dispatchers.IO" in e.message.orEmpty(), e.message)
    }
}
