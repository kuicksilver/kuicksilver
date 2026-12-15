// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

/**
 * Every Kotlin/Native target (Linux, Apple, Windows) has the accelerated socket a Native QUIC server needs since 0.2.0
 * (ADR-0006, `NativeServerGuardTest.nativeServerBindsWhereTheAcceleratedIoExists`).
 */
internal actual val quicServerExpected: Boolean = true
