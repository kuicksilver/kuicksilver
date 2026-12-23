// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.h1

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.io.Source

/**
 * The input the response heads of a request with `Expect: 100-continue` are read from while its content waits: for the
 * 100 Continue ([continued]), for a final response, which is the answer and leaves the content [unsent], or for
 * [CONTINUE_TIMEOUT], once, from the start: RFC 9110 section 10.1.1, "such a client SHOULD NOT wait for an indefinite period
 * before sending the content". Another interim response (102, 103), or the beginning of a head, does not extend it.
 *
 * [sendContent] runs in the reader's coroutine, inside its wait for more input ([awaitContent]), which goes on meanwhile and
 * is never cancelled by the timer: no byte of a head is lost. The timer runs in [scope]; [end] stops the timer once the final head was read.
 */
@OptIn(InternalAPI::class)
internal class ContinueWait(
    private val input: ByteReadChannel,
    scope: CoroutineScope,
    private val sendContent: suspend () -> Unit,
) : ByteReadChannel {
    private val timer = scope.launch { delay(CONTINUE_TIMEOUT) }

    /** Whether the content still waits. */
    var unsent: Boolean = true
        private set

    /** The server said 100 Continue, or the wait is over: the content goes, once. */
    suspend fun continued() {
        if (!unsent) return
        unsent = false
        timer.cancel()
        sendContent()
    }

    fun end() = timer.cancel()

    override val closedCause: Throwable? get() = input.closedCause
    override val isClosedForRead: Boolean get() = input.isClosedForRead
    override val readBuffer: Source get() = input.readBuffer

    override suspend fun awaitContent(min: Int): Boolean {
        if (!unsent) return input.awaitContent(min)
        return coroutineScope {
            // what is here already goes first: it may be the answer
            val content = async(start = CoroutineStart.UNDISPATCHED) { input.awaitContent(min) }
            val waited =
                select {
                    content.onAwait { false }
                    timer.onJoin { true }
                }
            if (waited) continued()
            content.await()
        }
    }

    override fun cancel(cause: Throwable?) = input.cancel(cause)
}
