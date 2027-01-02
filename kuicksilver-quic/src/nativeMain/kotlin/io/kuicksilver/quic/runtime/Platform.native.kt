// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.runtime

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlin.experimental.ExperimentalNativeApi

internal actual val portableServerSupported: Boolean = false

@OptIn(ExperimentalNativeApi::class)
internal actual val millisecondPollWaits: Boolean = Platform.osFamily != OsFamily.WINDOWS

internal actual val preloadsCloseClasses: Boolean = false

internal actual val loopThreads: CoroutineDispatcher get() = Dispatchers.Default
