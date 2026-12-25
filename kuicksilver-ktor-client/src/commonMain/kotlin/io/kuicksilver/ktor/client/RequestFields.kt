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
import io.ktor.util.AttributeKey
import io.ktor.utils.io.InternalAPI
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.ktor.client.h3.H3Pool.Companion.unwrap
import io.kuicksilver.ktor.network.checkSentField
import io.kuicksilver.ktor.network.checkSentMethod
import io.kuicksilver.ktor.network.http1.CONTENT_LENGTH_TOO_LARGE
import io.kuicksilver.ktor.network.http1.contentLengthOf

/**
 * The fields of [request] and its content for the wire, as Ktor's [mergeHeaders] gives them, with Content-Type and
 * Content-Length ([declaredContentLength], unless [omitsContentLength]) passed once each, last, under their canonical
 * names, and the cookies joined as cookies.
 *
 * `mergeHeaders` leaves the application's `Content-Type` and `Content-Length` out (before Ktor 3.6.2 by their exact
 * spelling only) and passes its own choice of each at the end (the body's, else the request's). A field name is case-insensitive (RFC 9110 section
 * 5.1), and one spelled otherwise, as in the lower-case fields a gateway copies from an HTTP/2 request, came through as
 * well: a second field line of a field that allows one (RFC 9110 section 5.3: "a sender MUST NOT generate multiple field
 * lines with the same name in a message [...] unless that field's definition allows multiple field line values to be
 * recombined as a comma-separated list"). The last type passed is Ktor's choice; it alone goes on.
 *
 * It also joins the values of a field with a comma, those of Cookie with "; " (before 3.6.2 in that spelling only). The
 * Cookie field "does not use a COMMA (",") as a separator" (RFC 9113 section 8.2.3), and the lines an HTTP/2 or HTTP/3 request carries it in
 * are joined with "; ": so are all of them here, the request's first, whatever the case of the name.
 *
 * Every other name reaches [block] as given: its caller compares names without regard to case.
 */
@OptIn(InternalAPI::class)
internal fun mergeRequestFields(
    request: HttpRequestData,
    block: (name: String, value: String) -> Unit,
) {
    val headers = request.headers
    val body = request.body
    var type: String? = null
    mergeHeaders(headers, body) { name, value ->
        when {
            name.equals(HttpHeaders.ContentType, ignoreCase = true) -> type = value
            name.equals(HttpHeaders.ContentLength, ignoreCase = true) -> Unit
            name.equals(HttpHeaders.Cookie, ignoreCase = true) -> block(name, cookiesOf(headers, body))
            else -> block(name, value)
        }
    }
    type?.let { block(HttpHeaders.ContentType, it) }
    if (!omitsContentLength(request)) declaredContentLength(request)?.let { block(HttpHeaders.ContentLength, it) }
}

/**
 * Whether [request] goes out without a Content-Length because it has no content and its method expects none (RFC 9110
 * section 8.6: "A user agent SHOULD NOT send a Content-Length header field when the request message does not contain
 * content and the method semantics do not anticipate such data"). Ktor gives such a request the length 0.
 */
internal fun omitsContentLength(request: HttpRequestData): Boolean =
    request.body.unwrap() is OutgoingContent.NoContent && request.method.value in METHODS_WITHOUT_CONTENT

/**
 * The methods whose semantics anticipate no content: in a GET, HEAD or DELETE it "has no generally defined semantics" (RFC
 * 9110 sections 9.3.1, 9.3.2, 9.3.5), a CONNECT "does not have content" (9.3.6), a client "MUST NOT send content in a TRACE
 * request" (9.3.8), and for OPTIONS the specification "does not define any use for such content" (9.3.7).
 */
private val METHODS_WITHOUT_CONTENT = setOf("GET", "HEAD", "DELETE", "CONNECT", "OPTIONS", "TRACE")

/**
 * The Content-Length [request] declares, over every protocol, or null when it has content of a length nobody named:
 * `1*DIGIT`, and what the request carries (RFC 9110 section 8.6: "a sender MUST NOT forward a message with a
 * Content-Length header field value that does not match the ABNF above", nor one "that is known to be incorrect").
 *
 * What the engine knows goes before what a field says, which may be another request's, copied without its content: a
 * request without content has 0, one with content the length [sentContent] gives. Only for a content of unknown length
 * does a wrapper or a field state it, the content's own field before the application's (the order of Ktor's
 * [mergeHeaders]), and the content is then held to it. A value that is no length, several that differ, or one above any
 * content fail with [IllegalArgumentException].
 */
internal fun declaredContentLength(request: HttpRequestData): String? {
    val content = request.sentContent()
    if (content is OutgoingContent.NoContent) return "0"
    val body = request.body
    val given =
        (content.contentLength ?: body.contentLength)?.let { listOf(it.toString()) }
            ?: body.headers.getAll(HttpHeaders.ContentLength)
            ?: request.headers.getAll(HttpHeaders.ContentLength)
            ?: return null
    return checkedContentLength(given)
}

/**
 * The content this request sends, without its wrappers. Bytes that do not say their length are made here, once in a call,
 * and measured: "A user agent SHOULD send Content-Length in a request when the method defines a meaning for enclosed
 * content and it is not sending Transfer-Encoding" (RFC 9110 section 8.6). What was measured is what every attempt sends,
 * also when the content would make other bytes the next time.
 */
internal fun HttpRequestData.sentContent(): OutgoingContent {
    val content = body.unwrap()
    if (content !is OutgoingContent.ByteArrayContent || content.contentLength != null) return content
    attributes.getOrNull(MeasuredBytesKey)?.let { if (it.content === content) return it }
    return MeasuredBytes(content).also { attributes.put(MeasuredBytesKey, it) }
}

/** The bytes of [content], which does not say their length, made and measured ([sentContent]). */
internal class MeasuredBytes(
    val content: OutgoingContent.ByteArrayContent,
) : OutgoingContent.ByteArrayContent() {
    private val bytes = content.bytes()

    override val contentType get() = content.contentType
    override val contentLength: Long = bytes.size.toLong()
    override val headers get() = content.headers

    override fun bytes() = bytes
}

/** The call's [MeasuredBytes]; the engine removes the one a redirect or a retry copied from the call before. */
internal val MeasuredBytesKey: AttributeKey<MeasuredBytes> = AttributeKey("kuicksilver.MeasuredBytes")

@OptIn(InternalKuicksilverApi::class)
private fun checkedContentLength(values: List<String>): String {
    val length = contentLengthOf(values)
    require(length != null && length != CONTENT_LENGTH_TOO_LARGE) {
        "the request's Content-Length is not one length (RFC 9110 section 8.6)"
    }
    return length.toString()
}

/** Every Cookie value of the request's [headers] and of its [body]'s, as one (Ktor passes the name once). */
private fun cookiesOf(
    headers: Headers,
    body: OutgoingContent,
): String = (headers.getAll(HttpHeaders.Cookie).orEmpty() + body.headers.getAll(HttpHeaders.Cookie).orEmpty()).joinToString("; ")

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
    // each as it is set, not as merged: the merge picks one of two Content-Lengths ([declaredContentLength])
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
