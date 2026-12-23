// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import kotlin.coroutines.CoroutineContext

internal actual fun platformSelector(
    context: CoroutineContext,
    onDeath: ((Throwable) -> Unit)?,
): SelectorManager = PollSelector(context, onDeath)
