// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.runtime

import kotlinx.coroutines.CoroutineDispatcher

/** True where the portable DatagramIo can serve a QUIC server (JVM/Android); Native servers need the accelerated transport. */
internal expect val portableServerSupported: Boolean

/** True where a `poll` of 1 ms waits about 1 ms; false on Windows, whose `WSAPoll` waits whole timer ticks (15.6 ms by default). */
internal expect val millisecondPollWaits: Boolean

/** True where classes load and string templates link on first use (JVM, Android): an endpoint then preloads its close path. */
internal expect val preloadsCloseClasses: Boolean

/**
 * The dispatcher an endpoint's own loop takes its one thread from. The loop waits in the socket on that thread
 * ([BatchReceiver]), and the JVM's scheduler has to know: on a `Dispatchers.Default` worker, whatever the loop had just woken
 * stayed in that worker's own queue while it waited, for up to a millisecond. `Dispatchers.IO` runs on the same threads,
 * and what it wakes for `Dispatchers.Default` goes to the other ones at once (a task for `Dispatchers.IO` itself still waits).
 * Kotlin/Native's workers have no queues of their own.
 */
internal expect val loopThreads: CoroutineDispatcher
