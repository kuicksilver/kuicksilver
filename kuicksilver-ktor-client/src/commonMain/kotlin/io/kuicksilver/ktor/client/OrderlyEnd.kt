// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes

/**
 * How long the rest of a request whose call is over may stand still before its stream is reset: as long as a
 * connection is kept without requests, at most five minutes (the default of [PoolConfig.idleTimeout], and the server
 * engine's least bound on a write).
 */
internal fun PoolConfig.drainStall(): Duration = minOf(idleTimeout, 5.minutes)
