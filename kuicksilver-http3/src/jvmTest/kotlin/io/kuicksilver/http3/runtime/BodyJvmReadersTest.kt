// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.jvm.javaio.toInputStream
import io.ktor.utils.io.readAvailable
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.nio.ByteBuffer
import kotlin.test.Test

/** [BodyReadersTest] for the readers of the JVM. */
class BodyJvmReadersTest {
    @Test fun negative_noJvmReaderTakesACutBodyForAWholeOne() =
        readersOfACutBody(
            mapOf(
                "readAvailable(ByteBuffer)" to { b ->
                    var n = 0
                    while (true) {
                        val k = b.readAvailable(ByteBuffer.allocate(16))
                        if (k < 0) break
                        n += k
                    }
                    n
                },
                "toInputStream" to { b -> withContext(Dispatchers.IO) { b.toInputStream().readBytes().size } },
            ),
        )
}
