// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client.h1

import io.ktor.http.HttpProtocolVersion
import io.ktor.http.cio.ParserException
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ClosedReadChannelException
import io.ktor.utils.io.InternalAPI
import io.kuicksilver.ktor.network.http1.PeerTruncation
import io.kuicksilver.ktor.network.http1.isTcharByte
import kotlinx.io.Buffer
import kotlinx.io.InternalIoApi
import kotlinx.io.indexOf
import kotlinx.io.readByteArray

/** One response head as [readResponseHead] read it. */
internal class ResponseHead(
    /** HTTP/1.0 or HTTP/1.1 (a later minor revision is read as 1.1). */
    val version: HttpProtocolVersion,
    /** 100..599. */
    val status: Int,
    val reason: String,
    /**
     * The fields: a name's values in the order their lines came (RFC 9110 section 5.3), under the first spelling of the
     * name, whatever the case of the others (section 5.1). Every reader of a response field in the engine and the
     * application reads this.
     */
    val fields: Map<String, List<String>>,
    /** The bytes the head took from the connection. */
    val size: Int,
)

/**
 * One response head (status line, field lines, the empty line) read from [input]; null when [input] ends before the head's
 * first byte. A head cut before its empty line is incomplete (RFC 9112 section 8) and fails with
 * [ClosedReadChannelException], as a connection closed before any response does, which keeps the stale-connection retry of
 * an idempotent request. Lines end with LF, a CR before it included (section 2.2). The bytes are taken a line at a time (a
 * scan for LF in what is buffered) up to the head's last LF: what follows (a body, a tunnel's bytes) stays in [input].
 *
 * A head above [maxBytes], or one of more than [MAX_RESPONSE_FIELD_LINES] field lines, fails with [ParserException]. A line
 * has no limit of its own. The work is linear in the head's size.
 *
 * The parser is the engine's and not Ktor's `parseResponse`, which takes a head that ends before its empty line for a
 * complete one, fails a line above 8 KiB, skips Unicode whitespace before a value and puts U+FFFD into one that is not
 * UTF-8.
 *
 * A control character other than HTAB anywhere in a line (NUL, a bare CR, 0x7F...) fails with [ParserException]: NUL,
 * CR and LF in a field value are invalid and dangerous and MUST be rejected or replaced, the other CTLs are invalid too
 * (RFC 9110 section 5.5; a bare CR, RFC 9112 section 2.2). The reason phrase allows the same characters as a field value
 * (RFC 9112 section 4).
 *
 * A field line's name must be a token (RFC 9110 section 5.1: `field-name = token`) followed by its colon, with no
 * whitespace before it (RFC 9112 section 5.1), else [ParserException]. A value is what is between the OWS around it, only
 * SP and HTAB (RFC 9110 section 5.6.3): obs-text that decodes to a Unicode space is content.
 *
 * An obs-fold (a field line that starts with SP or HTAB continues the one before) is replaced with one SP, as a user
 * agent MUST (RFC 9112 section 5.2); such a line right after the status line continues no field and fails with
 * [ParserException] (section 2.2 allows rejecting it). The status line is checked and normalized by [statusLineOf].
 */
@OptIn(InternalAPI::class, InternalIoApi::class)
internal suspend fun readResponseHead(
    input: ByteReadChannel,
    maxBytes: Int = MAX_RESPONSE_HEAD_BYTES,
): ResponseHead? {
    val line = Buffer()
    var taken = 0
    var status: StatusLine? = null
    val fields = ResponseFields()
    while (true) {
        if (input.readBuffer.exhausted() && !input.awaitContent()) {
            if (taken == 0) return null
            throw ClosedReadChannelException(PeerTruncation("The response head ended before its empty line"))
        }
        val from = input.readBuffer.buffer
        while (!from.exhausted()) {
            if (taken == maxBytes) throw responseHeadTooLarge(maxBytes)
            // the buffered bytes up to the line's LF, never past the head's limit, in one move
            val window = minOf(from.size, (maxBytes - taken).toLong())
            val lf = from.indexOf(LF, 0, window)
            if (lf < 0) {
                from.readTo(line, window)
                taken += window.toInt()
                continue
            }
            from.readTo(line, lf)
            from.skip(1)
            taken += lf.toInt() + 1
            var content = line.readByteArray()
            if (content.isNotEmpty() && content.last() == CR) content = content.copyOf(content.size - 1)
            content.firstOrNull { isForbiddenControl(it) }?.let {
                throw ParserException("Control character 0x${(it.toInt() and 0xff).toString(16).padStart(2, '0')} in the response head")
            }
            val first = status
            when {
                first == null -> status = statusLineOf(content)
                content.isEmpty() -> return ResponseHead(first.version, first.status, first.reason, fields.end(), taken)
                else -> fields.line(content)
            }
        }
    }
}

/** The field lines of one head, unfolded and by name. */
private class ResponseFields {
    private val fields = LinkedHashMap<String, MutableList<String>>()

    /** The values of [fields] by their name in lower case. */
    private val byName = HashMap<String, MutableList<String>>()
    private var lines = 0

    /** The field line read last, held back while the next line may continue it (obs-fold): its name and what its value is made of. */
    private var name: String? = null
    private val parts = ArrayList<ByteArray>(1)

    fun line(content: ByteArray) {
        if (++lines > MAX_RESPONSE_FIELD_LINES) {
            throw ParserException("The response head has more than $MAX_RESPONSE_FIELD_LINES field lines")
        }
        var from = 0
        if (isOws(content[0])) {
            if (name == null) throw ParserException("A line that starts with whitespace right after the status line")
        } else {
            val colon = fieldNameLength(content)
            flush()
            name = content.decodeToString(0, colon)
            from = colon + 1
        }
        content.withoutOws(from).let { if (it.isNotEmpty()) parts += it }
    }

    fun end(): Map<String, List<String>> {
        flush()
        return fields
    }

    private fun flush() {
        val name = name ?: return
        val value = if (parts.size == 1) parts[0] else joinedWithSpace(parts)
        parts.clear()
        byName.getOrPut(name.lowercase()) { ArrayList<String>(1).also { fields[name] = it } } += textOf(value, 0, value.size)
    }
}

/** [parts] with one SP between them (none: nothing). */
private fun joinedWithSpace(parts: List<ByteArray>): ByteArray {
    if (parts.isEmpty()) return ByteArray(0)
    val joined = ByteArray(parts.sumOf { it.size } + parts.size - 1) { SP }
    var at = 0
    for (part in parts) {
        part.copyInto(joined, at)
        at += part.size + 1
    }
    return joined
}

private class StatusLine(
    val version: HttpProtocolVersion,
    val status: Int,
    val reason: String,
)

/**
 * [line] as a status line `HTTP-version SP status-code SP [ reason-phrase ]` (RFC 9112 section 4), else [ParserException].
 * The SP before an absent reason phrase may be missing, as Go and OkHttp accept. `HTTP/1.x` with x above 1 is read as
 * `HTTP/1.1`, the highest minor version this client conforms to (RFC 9110 section 6.2 SHOULD); another major version
 * fails. Three digits outside 100..599 are an invalid status code, and "A client that receives a response with an invalid
 * status code SHOULD process the response as if it had a 5xx (Server Error) status code" (RFC 9110 section 15): the
 * status is then 500 and the reason phrase is the code and reason the server sent (`HTTP/1.1 600 Six` gives 500 with
 * `600 Six`), so Ktor's response validation, retries on server errors and the framing all take it for a 5xx, and a 0xx is
 * never taken for an interim response.
 */
private fun statusLineOf(line: ByteArray): StatusLine {
    fun invalid(): Nothing = throw ParserException("Invalid status line: ${line.decodeToString().take(64)}")

    fun digit(i: Int) = line[i] in '0'.code.toByte()..'9'.code.toByte()

    if (line.size < 12 || !HTTP_SLASH.indices.all { line[it] == HTTP_SLASH[it] }) invalid()
    if (!digit(5) || line[6] != '.'.code.toByte() || !digit(7) || line[8] != SP) invalid()
    if (!digit(9) || !digit(10) || !digit(11) || (line.size > 12 && line[12] != SP)) invalid()
    if (line[5] != '1'.code.toByte()) throw ParserException("Unsupported HTTP version: ${line.decodeToString(0, 8)}")
    val version = if (line[7] == '0'.code.toByte()) HttpProtocolVersion.HTTP_1_0 else HttpProtocolVersion.HTTP_1_1
    val code = (line[9] - '0'.code.toByte()) * 100 + (line[10] - '0'.code.toByte()) * 10 + (line[11] - '0'.code.toByte())
    if (code in 100..599) {
        var start = 12
        while (start < line.size && isOws(line[start])) start++
        return StatusLine(version, code, textOf(line, start, line.size))
    }
    var end = line.size
    while (isOws(line[end - 1])) end--
    return StatusLine(version, 500, textOf(line, 9, end))
}

private val HTTP_SLASH = "HTTP/".encodeToByteArray()

/**
 * The bytes `[from, to)` of a head as text: UTF-8, or ISO-8859-1 (one char per byte) when they are not valid UTF-8. RFC 9110
 * section 5.5: a recipient "SHOULD treat other allowed octets in field content (i.e., obs-text) as opaque data", so they
 * reach the application byte for byte, never as U+FFFD. The same as the server engine's.
 */
private fun textOf(
    bytes: ByteArray,
    from: Int,
    to: Int,
): String =
    try {
        bytes.decodeToString(from, to, throwOnInvalidSequence = true)
    } catch (_: CharacterCodingException) {
        CharArray(to - from) { (bytes[from + it].toInt() and 0xFF).toChar() }.concatToString()
    }

private fun isOws(b: Byte) = b == SP || b == HTAB

/** This line from [from] on, without the OWS around it. */
private fun ByteArray.withoutOws(from: Int): ByteArray {
    var start = from
    var end = size
    while (start < end && isOws(this[start])) start++
    while (end > start && isOws(this[end - 1])) end--
    return copyOfRange(start, end)
}

/** The length of the name [line] starts with, a token followed by a colon (RFC 9110 sections 5.1 and 5.6.2), else [ParserException]. */
private fun fieldNameLength(line: ByteArray): Int {
    var i = 0
    while (i < line.size && isTcharByte(line[i])) i++
    if (i == 0 || i == line.size || line[i] != ':'.code.toByte()) {
        throw ParserException("A field line whose name is not a token followed by a colon (RFC 9110 section 5.1)")
    }
    return i
}

/** A CTL other than HTAB (RFC 5234 appendix B.1): 0x00-0x08, 0x0A-0x1F, 0x7F. */
private fun isForbiddenControl(b: Byte): Boolean = (b in 0x00..0x1F && b != HTAB) || b == DEL

/** The failure of a response head above [maxBytes]. */
internal fun responseHeadTooLarge(maxBytes: Int = MAX_RESPONSE_HEAD_BYTES) =
    ParserException("The response head is larger than $maxBytes bytes")

private const val HTAB: Byte = 0x09
private const val SP: Byte = 0x20
private const val CR: Byte = 0x0D
private const val DEL: Byte = 0x7F
private const val LF: Byte = 0x0A
