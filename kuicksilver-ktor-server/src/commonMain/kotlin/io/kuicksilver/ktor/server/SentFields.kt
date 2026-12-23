// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.http.HttpHeaders
import io.ktor.http.content.OutgoingContent
import io.kuicksilver.ktor.network.checkSentField

/**
 * [checkSentField] for the fields this content brings, before the response is committed: Ktor marks it so and only then adds
 * them, and a field refused there would leave the call without the 500 that a failed one is answered with. A content that
 * wraps another is checked as it is unwrapped.
 */
internal fun OutgoingContent.checkSentFields(allowNonAscii: Boolean) {
    if (this is OutgoingContent.ContentWrapper) return
    headers.forEach { name, values -> values.forEach { checkSentField(name, it, allowNonAscii) } }
    contentType?.let { checkSentField(HttpHeaders.ContentType, it.toString(), allowNonAscii) }
}
