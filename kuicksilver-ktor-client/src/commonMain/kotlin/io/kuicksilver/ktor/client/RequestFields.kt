// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.engine.mergeHeaders
import io.ktor.client.request.HttpRequestData
import io.ktor.http.Headers
import io.ktor.http.HttpHeaders
import io.ktor.http.Url
import io.ktor.http.content.OutgoingContent
import io.ktor.utils.io.InternalAPI
import io.kuicksilver.ktor.network.checkSentField
import io.kuicksilver.ktor.network.checkSentMethod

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
 * [checkSentMethod] and [checkSentField] for a request as the application gave it, the fields its body brings included,
 * whichever protocol will carry it: before a connection is looked for, so nothing of a refused request goes out.
 */
internal fun checkSentRequest(
    request: HttpRequestData,
    allowNonAscii: Boolean,
) {
    checkSentMethod(request.method.value)
    val body = request.body
    // each as it is set, not as merged: which of two Content-Lengths goes out is the protocol's choice
    for (fields in listOf(request.headers, body.headers)) {
        fields.forEach {
            name,
            values,
            ->
            values.forEach { checkSentField(name, it, allowNonAscii) }
        }
    }
    body.contentType?.let { checkSentField(HttpHeaders.ContentType, it.toString(), allowNonAscii) }
}

/**
 * The Host field the application gave [request] when it names another authority than the request's URL, else null (no
 * such field, or one that names the URL's authority: host names compare without regard to case, and the scheme's
 * default port is the same as none, RFC 9110 section 4.2.3).
 *
 * The engine never sends such a field: a request's authority is its URL's over every protocol, the Host line of
 * HTTP/1.1 (RFC 9112 section 3.2: "a client MUST send a field value for Host that is identical to that authority
 * component") as the `:authority` of HTTP/2 and HTTP/3, so that one call cannot reach one virtual host over HTTP/1.1
 * and another over HTTP/2 or HTTP/3. What this returns is only for telling the application, once.
 */
internal fun hostFieldDiffers(request: HttpRequestData): String? {
    val values = request.headers.getAll(HttpHeaders.Host) ?: return null
    val given = values.joinToString(", ").trim { it == ' ' || it == '\t' }
    val default = ":${request.url.protocol.defaultPort}"
    // the authority that is sent (no zone, brackets for IPv6): a field naming exactly it is no other authority
    return if (given.removeSuffix(default).equals(request.url.wireAuthority(), ignoreCase = true)) null else given
}
