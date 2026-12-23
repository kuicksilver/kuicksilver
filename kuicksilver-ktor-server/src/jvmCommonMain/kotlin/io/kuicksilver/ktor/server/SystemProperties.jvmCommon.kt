// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

internal actual fun hasSystemProperty(name: String): Boolean = System.getProperty(name) != null
