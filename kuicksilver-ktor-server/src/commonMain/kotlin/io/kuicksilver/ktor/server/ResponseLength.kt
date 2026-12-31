// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.http.HeadersBuilder
import io.ktor.http.HttpHeaders
import io.ktor.http.content.OutgoingContent

/**
 * Whether a response with [status] to a HEAD request ([head]) or another one goes out without the application's content: the
 * response to HEAD (RFC 9110 section 9.3.2), a 1xx, a 204, a 304 (sections 15.2, 15.3.5, 15.4.5) and a 205 (section 15.3.6: "a
 * server MUST NOT generate content in a 205 response"). One rule for HTTP/1.1, HTTP/2 and HTTP/3.
 */
internal fun responseHasNoContent(
    status: Int,
    head: Boolean,
): Boolean = head || status in 100..199 || status == 204 || status == 205 || status == 304

/**
 * Makes the framing fields of a response head say the length of what goes out, on one line at most, before the head is
 * built; the same over HTTP/1.1, HTTP/2 and HTTP/3. Returns the length declared, null for none. Ktor appends its own
 * Content-Length (or `Transfer-Encoding: chunked`) next to whatever the application set. [content] is what Ktor committed the
 * response with, null when the engine answers without any; [chunked] says that the protocol carries a Transfer-Encoding.
 *
 * - A 1xx and a 204 say none (RFC 9110 section 8.6: "A server MUST NOT send a Content-Length header field in any response
 *   with a status code of 1xx (Informational) or 204 (No Content)"). A 205 says 0: its content is dropped, and it is not one
 *   of the responses RFC 9112 section 6.3 ends with their head.
 * - HTTP/1.1 forbids a Content-Length next to the Transfer-Encoding Ktor gives content without a length of its own (RFC
 *   9112 section 6.2), so none goes out there. HTTP/2, HTTP/3 and an HTTP/1.0 client get no Transfer-Encoding: the length
 *   the application said goes out (RFC 9110 section 8.6: "in the absence of Transfer-Encoding, an origin server SHOULD send
 *   a Content-Length header field when the content size is known"), and the content is held to it. Not with a coding applied
 *   to the content after the application said it (a compression, [lengthLostToACoding]): it is the length of something else.
 *   Content without a Transfer-Encoding from Ktor is no such content: its length is known, 0 for empty content whatever its
 *   Content-Encoding, and stays (RFC 9112 section 9.3: "In order to remain persistent, all messages on a connection need to
 *   have a self-defined message length").
 * - A response to HEAD and a 304 say the length the GET (or the 200) would have had, or none (RFC 9110 section 8.6). The
 *   `0` Ktor appends for an empty content of unknown length says neither: it goes. So does the application's length when a
 *   coding was applied to the content after it, and lines that do not say one length.
 * - Any other response says its content's length: lines that agree become one (RFC 9110 section 5.3: "a sender MUST NOT
 *   generate multiple field lines with the same name"), lines that do not say one length fail it with
 *   IllegalStateException, before anything of it goes out.
 */
internal fun HeadersBuilder.settleContentLength(
    status: Int,
    head: Boolean,
    content: OutgoingContent?,
    chunked: Boolean = false,
): Long? {
    if (responseHasNoContent(status, head = false)) remove(HttpHeaders.TransferEncoding)
    val length =
        when {
            status in 100..199 || status == 204 -> null
            status == 205 -> 0L
            contains(HttpHeaders.TransferEncoding) && (chunked || content?.lengthLostToACoding() == true) -> null
            (head || status == 304) && content?.lengthLostToACoding() == true -> null
            head || status == 304 -> oneLength(lengthsOfTheGet(status, content as? OutgoingContent.NoContent))
            else -> oneContentLength()
        }
    if (length == null) remove(HttpHeaders.ContentLength) else this[HttpHeaders.ContentLength] = length.toString()
    return length
}

/**
 * A coding was applied to this content, and its length is not known since: Ktor's Compression leaves the length out of the
 * content it wraps, and AutoHeadResponse keeps that content's fields.
 */
private fun OutgoingContent.lengthLostToACoding(): Boolean =
    contentLength == null && headers.contains(HttpHeaders.ContentEncoding) && !headers.contains(HttpHeaders.ContentLength)

/** The Content-Length lines of a response to HEAD or a 304 without the `0` Ktor appends for [empty] content. */
private fun HeadersBuilder.lengthsOfTheGet(
    status: Int,
    empty: OutgoingContent.NoContent?,
): List<String> {
    val lines = getAll(HttpHeaders.ContentLength).orEmpty()
    val lengthUnknown = empty != null && empty.contentLength == null
    val ktorsZero = lines.lastOrNull()?.trim() == "0" && (lengthUnknown || lines.size > 1 || status == 304)
    return if (ktorsZero) lines.dropLast(1) else lines
}

/**
 * The one length the Content-Length lines say, null without a line; IllegalStateException when they do not say one: two
 * values, or one that is not `1*DIGIT` (RFC 9110 section 8.6).
 */
internal fun HeadersBuilder.oneContentLength(): Long? {
    val lines = getAll(HttpHeaders.ContentLength).orEmpty()
    if (lines.isEmpty()) return null
    return oneLength(lines) ?: throw IllegalStateException("the response's Content-Length lines $lines do not say one length")
}

/** The length all of [lines] say, null when there is none or they do not say one. */
private fun oneLength(lines: List<String>): Long? {
    // Ktor allows OWS around a value; it is SP and HTAB (RFC 9110 section 5.6.3)
    val value = lines.firstOrNull()?.trim(' ', '\t') ?: return null
    // most responses have one line: no list or set is made to compare it with others
    for (i in 1 until lines.size) if (lines[i].trim(' ', '\t') != value) return null
    return if (value.all { it in '0'..'9' }) value.toLongOrNull() else null
}
