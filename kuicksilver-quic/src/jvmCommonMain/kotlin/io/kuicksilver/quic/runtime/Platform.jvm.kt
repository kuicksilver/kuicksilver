// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.runtime

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers

internal actual val portableServerSupported: Boolean = true

internal actual val millisecondPollWaits: Boolean =
    !System
        .getProperty("os.name")
        .orEmpty()
        .lowercase()
        .contains("windows")

internal actual val preloadsCloseClasses: Boolean = true

internal actual val loopThreads: CoroutineDispatcher get() = Dispatchers.IO
