// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.recovery

/**
 * The identity hash of [o]: never its `hashCode`, which an application's controller may base on state that changes between two
 * lookups of one ACK frame (a data class with its window in it), compute slowly or throw ([GroupTable]).
 */
internal expect fun identityHash(o: Any): Int
