// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.InternalAPI
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.io.keptCause
import kotlinx.io.Sink

/**
 * The application's side of a body a pump reads out of a ktor-io `ByteChannel` and sends ([inner]): the same channel,
 * except that a cancellation it is ended with is kept ([keptCause]). Ktor ends a channel with its job's own cancellation
 * (`ByteWriteChannel.use`, `writer {}`, a call's response pipeline cancelled under its content), a
 * `JobCancellationException`, which ktor-io drops outside the coroutines debug mode (Android, a JVM without assertions): the pump
 * then read a clean end and sent the FIN, and a cut body passed for a complete one (RFC 9114 section 4.1.1 wants it
 * reset). Kept, the pump meets the failure and resets the stream. The engines wrap their HTTP/1.1 and HTTP/2 response
 * channels with it too: the lowest module that sees ktor-io and that they depend on (kuicksilver-native has no ktor-io).
 */
@InternalKuicksilverApi
@OptIn(InternalAPI::class)
public class KeptCauseWriteChannel(
    private val inner: ByteWriteChannel,
    /** Called after each [cancel], for a pump that waits elsewhere than in [inner] and would meet the failure late. */
    private val onCancel: () -> Unit = {},
    /** Called after each [flushAndClose]. */
    private val onClosed: () -> Unit = {},
) : ByteWriteChannel {
    override val autoFlush: Boolean get() = inner.autoFlush
    override val isClosedForWrite: Boolean get() = inner.isClosedForWrite
    override val closedCause: Throwable? get() = inner.closedCause
    override val writeBuffer: Sink get() = inner.writeBuffer

    override suspend fun flush(): Unit = inner.flush()

    override suspend fun flushAndClose() {
        try {
            inner.flushAndClose()
        } finally {
            onClosed()
        }
    }

    override fun cancel(cause: Throwable?) {
        inner.cancel(keptCause(cause))
        onCancel()
    }
}
