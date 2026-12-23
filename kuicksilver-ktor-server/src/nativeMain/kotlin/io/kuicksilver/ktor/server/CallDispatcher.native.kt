// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO

internal actual val callDispatcher: CoroutineDispatcher = Dispatchers.IO.limitedParallelism(CALL_THREADS, "kuicksilver-calls")

/** As many as plain `Dispatchers.IO` has. */
private const val CALL_THREADS = 64
