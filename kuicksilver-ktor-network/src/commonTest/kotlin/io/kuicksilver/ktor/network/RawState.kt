// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.sockets.Socket

/**
 * Where [s]'s close stands (a TLS socket's flags and teardown, its raw socket's loops and close): what a test that timed out
 * waiting for a connection's end reports, so that a failure in CI names the step that never came.
 */
internal expect fun rawStateForTest(s: Socket): String
