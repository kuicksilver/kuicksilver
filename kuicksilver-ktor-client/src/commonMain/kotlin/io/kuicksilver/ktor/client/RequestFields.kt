// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.engine.mergeHeaders
import io.ktor.http.Headers
import io.ktor.http.HttpHeaders
import io.ktor.http.content.OutgoingContent
import io.ktor.utils.io.InternalAPI

/**
 * The fields of a request and its [body] for the wire, as Ktor's [mergeHeaders] gives them, with Content-Type and
 * Content-Length passed once each, last, under their canonical names.
 *
 * `mergeHeaders` leaves the application's `Content-Type` and `Content-Length` out by their exact spelling and passes its
 * own choice of each at the end (the body's, else the request's). A field name is case-insensitive (RFC 9110 section
 * 5.1), and one spelled otherwise, as in the lower-case fields a gateway copies from an HTTP/2 request, came through as
 * well: a second field line of a field that allows one (RFC 9110 section 5.3: "a sender MUST NOT generate multiple field
 * lines with the same name in a message [...] unless that field's definition allows multiple field line values to be
 * recombined as a comma-separated list"). The last value passed for either name is Ktor's choice; it alone goes on.
 *
 * Every other name reaches [block] as given: its caller compares names without regard to case.
 */
@OptIn(InternalAPI::class)
internal fun mergeRequestFields(
    headers: Headers,
    body: OutgoingContent,
    block: (name: String, value: String) -> Unit,
) {
    var type: String? = null
    var length: String? = null
    mergeHeaders(headers, body) { name, value ->
        when {
            name.equals(HttpHeaders.ContentType, ignoreCase = true) -> type = value
            name.equals(HttpHeaders.ContentLength, ignoreCase = true) -> length = value
            else -> block(name, value)
        }
    }
    type?.let { block(HttpHeaders.ContentType, it) }
    length?.let { block(HttpHeaders.ContentLength, it) }
}

/**
 * A 417 (Expectation Failed) answered a request that went out with `Expect: 100-continue` over HTTP/2 or HTTP/3, and the
 * request can be sent again: the attempt's response was dropped and its stream given back, and the pool sends the request
 * once more without the expectation (RFC 9110 section 10.1.1: "A client that receives a 417 (Expectation Failed) status
 * code in response to a request containing a 100-continue expectation SHOULD repeat that request without a 100-continue
 * expectation, since the 417 response merely indicates that the response chain does not support expectations"). Never
 * thrown at the application.
 */
internal class ExpectationFailedRepeat : Exception("417 Expectation Failed to Expect: 100-continue")
