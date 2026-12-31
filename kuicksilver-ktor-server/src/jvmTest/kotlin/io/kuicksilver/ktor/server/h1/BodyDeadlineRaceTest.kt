// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server.h1

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.writeByte
import io.kuicksilver.ktor.server.asDeadlineFires
import io.kuicksilver.ktor.server.h2.IdleBoundedBody
import io.kuicksilver.testkit.steppedTest
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlin.test.Test
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * Request body bytes that arrived as a body deadline fires (the timeout lands on another thread after the wait for them
 * returned, before the timeout's scope completed) are read: the HTTP/1.1 body deadline (HeadLimitedInput) and the HTTP/2
 * idle deadline (IdleBoundedBody) failed the read with RequestBodyTimeout (408) for bytes that were there.
 */
class BodyDeadlineRaceTest {
    private fun race(read: suspend (deadline: Duration, hold: suspend () -> Unit) -> Boolean) =
        steppedTest {
            val deadline = 10.seconds
            assertTrue(asDeadlineFires(deadline) { hold -> read(deadline, hold) }.getOrThrow(), "the bytes that arrived are read")
        }

    @Test fun negative_anH1BodyByteThatArrivedAsTheDeadlineFiresIsRead() =
        race { deadline, hold ->
            val socket = ByteChannel()
            val input = HeadLimitedInput(socket, 1024, bodyContentForTest = hold)
            input.startBody(deadline, null, Job())
            coroutineScope {
                // the wait for the source starts first (an empty buffer), then the byte arrives
                val read = async(start = CoroutineStart.UNDISPATCHED) { input.awaitContent(1) }
                socket.writeByte(1)
                socket.flush()
                read.await()
            }
        }

    @Test fun negative_anH2BodyByteThatArrivedAsTheIdleDeadlineFiresIsRead() =
        race { deadline, hold -> IdleBoundedBody(ByteReadChannel(byteArrayOf(1)), deadline, hold).awaitContent(1) }
}
