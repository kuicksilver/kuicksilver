// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.http3.message

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3Request
import io.kuicksilver.quic.StreamPriority

/** A malformed request or response (RFC 9114 section 4.1.2): a stream error H3_MESSAGE_ERROR, never a connection error. */
internal class MalformedMessage(
    val reason: String,
) : Exception(reason)

/** Field name and value rules (RFC 9114 section 4.2, RFC 9110 section 5): critical because engines map HTTP/3 into the HTTP/1.1 model (threat-model 3.17). */
internal object FieldValidator {
    /** Hop-by-hop fields that HTTP/3 forbids (RFC 9114 section 4.2). */
    val CONNECTION_SPECIFIC: Set<String> = setOf("connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade")
    private const val TCHAR_SYMBOLS = "!#$%&'*+-.^_`|~"

    /** RFC 3986 section 3.1: `scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`. */
    fun isScheme(s: String): Boolean =
        s.isNotEmpty() && s[0].isAsciiLetter() && s.all { it.isAsciiLetter() || it in '0'..'9' || it == '+' || it == '-' || it == '.' }

    private fun Char.isAsciiLetter() = this in 'a'..'z' || this in 'A'..'Z'

    /**
     * [s] as a producer writes a scheme: lowercase (RFC 3986 section 3.1, "should only produce lowercase scheme names").
     * Only a valid scheme is lowercased (ASCII only): anything else stays as it is for the request checks to refuse.
     */
    fun canonicalScheme(s: String): String = if (isScheme(s)) s.lowercase() else s

    /** A token (RFC 9110 section 5.6.2), any case: an HTTP method (section 9.1). */
    fun isToken(t: String): Boolean = t.isNotEmpty() && t.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it in TCHAR_SYMBOLS }

    /** null when [n] is a valid lowercase token, else the reason. */
    fun checkName(n: String): String? {
        if (n.isEmpty()) return "empty field name"
        for (c in n) {
            if (c in 'A'..'Z') return "uppercase in field name"
            // also anything above U+00FF: fields are octets
            if (!(c in 'a'..'z' || c in '0'..'9' || c in TCHAR_SYMBOLS)) return "invalid character 0x${c.code.toString(16)} in field name"
        }
        return null
    }

    /**
     * null when [v] has no control character other than HTAB (NUL, CR, LF, 0x01-0x1F, 0x7F) and no leading or trailing
     * whitespace, else the reason: RFC 9114 section 10.3 makes a character outside the RFC 9110 section 5.5 field-value
     * grammar malformed. A character outside ASCII is obs-text there: allowed, and sent as UTF-8 ([fieldOctets]), which an
     * unpaired surrogate has not.
     */
    fun checkValue(v: String): String? {
        for (c in v) {
            if ((c < ' ' && c != '\t') || c == '\u007F') {
                return "control character 0x${c.code.toString(16).padStart(2, '0')} in field value"
            }
        }
        if (v.hasUnpairedSurrogate()) return "an unpaired surrogate in field value"
        if (v.isNotEmpty() &&
            (v.first() == ' ' || v.first() == '\t' || v.last() == ' ' || v.last() == '\t')
        ) {
            return "leading or trailing whitespace in field value"
        }
        return null
    }

    /**
     * null when [v] is a valid value of a pseudo-header field, else the reason: [checkValue], and nothing above U+00FF. The
     * control data is not text the application chose (a path is percent-encoded): no octets are made of a wider character.
     */
    fun checkPseudoValue(v: String): String? =
        checkValue(v) ?: v.firstOrNull { it.code > 0xFF }?.let { "character U+${it.code.toString(16).uppercase()} in field value" }

    private const val SUB_DELIMS = "!$&'()*+,;="

    private fun isHex(c: Char): Boolean = c in '0'..'9' || c in 'a'..'f' || c in 'A'..'F'

    private fun isUnreservedOrSubDelim(c: Char): Boolean = c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c in "-._~" || c in SUB_DELIMS

    /** `*( unreserved / pct-encoded / sub-delims )`, plus ":" when [colon] (RFC 3986 reg-name and userinfo). */
    private fun isRegName(
        s: String,
        colon: Boolean,
    ): Boolean {
        var i = 0
        while (i < s.length) {
            val c = s[i]
            when {
                c == '%' -> {
                    if (i + 2 >= s.length || !isHex(s[i + 1]) || !isHex(s[i + 2])) return false
                    i += 3
                    continue
                }

                isUnreservedOrSubDelim(c) || (colon && c == ':') -> {}

                else -> {
                    return false
                }
            }
            i++
        }
        return true
    }

    /**
     * What is inside the brackets of an IP-literal (RFC 3986 section 3.2.2): IPvFuture (`v` 1*HEXDIG "." 1*(unreserved /
     * sub-delims / ":")), or an IPv6address, without a zone: RFC 9844 obsoletes RFC 6874, which had added one to this
     * syntax, and a zone means nothing on another host (RFC 4007 section 6).
     */
    private fun isIpLiteralBody(s: String): Boolean {
        if (s.startsWith('v') || s.startsWith('V')) {
            val dot = s.indexOf('.')
            if (dot < 2 || !s.substring(1, dot).all(::isHex)) return false
            val rest = s.substring(dot + 1)
            return rest.isNotEmpty() && rest.all { isUnreservedOrSubDelim(it) || it == ':' }
        }
        return UdpHost.parseIpv6(s) != null
    }

    /**
     * null when [a] is an RFC 3986 authority, `[ userinfo "@" ] host [ ":" port ]` (section 3.2), else the reason. This is
     * the syntax `:authority` and `host` carry (RFC 9114 section 4.3.1, RFC 9110 section 7.2): a path, query, fragment,
     * whitespace or quote in them is malformed, and engines that map them to an HTTP/1.1 `Host` see only values HTTP/1.1
     * accepts. The port is `*DIGIT` (RFC 3986 section 3.2.3) up to 65535, leading zeros allowed; [userinfo] says whether the scheme allows userinfo, and
     * [hostRequired] whether the host may be empty (it may not for http and https, RFC 9110 section 4.2.1), and
     * [portRequired] whether a port from 1 to 65535 must follow it (the authority-form of CONNECT, RFC 9110 section 9.3.6).
     */
    fun checkAuthority(
        a: String,
        userinfo: Boolean,
        hostRequired: Boolean,
        portRequired: Boolean = false,
    ): String? {
        val at = a.lastIndexOf('@')
        if (at >= 0) {
            if (!userinfo) return "userinfo"
            if (!isRegName(a.substring(0, at), colon = true)) return "invalid userinfo"
        }
        val hostStart = at + 1
        val hostEnd: Int
        if (a.startsWith("[", hostStart)) {
            val close = a.indexOf(']', hostStart)
            if (close < 0 || !isIpLiteralBody(a.substring(hostStart + 1, close))) return "invalid IP literal"
            hostEnd = close + 1
        } else {
            hostEnd = a.indexOf(':', hostStart).let { if (it < 0) a.length else it }
            if (!isRegName(a.substring(hostStart, hostEnd), colon = false)) return "invalid host"
        }
        if (hostRequired && hostEnd == hostStart) return "empty host"
        if (hostEnd == a.length) return if (portRequired) "no port" else null
        if (a[hostEnd] != ':') return "invalid character after the host"
        val port = a.substring(hostEnd + 1)
        if (!port.all { it in '0'..'9' }) return "invalid port"
        val significant = port.trimStart('0') // `port = *DIGIT` (RFC 3986 section 3.2.3): any number of zeros before it
        if (significant.length > 5 || (significant.length == 5 && significant.toInt() > 65_535)) return "invalid port"
        if (portRequired && significant.isEmpty()) return "no port"
        return null
    }

    /**
     * `content-length` must be `1*DIGIT` and fit a Long (a larger value would read as "no length"); several values are allowed only when identical (RFC 9110 section 8.6, RFC 9114
     * section 4.1.2) and collapse to one field line for the application. Returns the fields with that collapse applied.
     */
    fun checkContentLength(fields: List<Pair<String, String>>): List<Pair<String, String>> {
        var seen: String? = null
        var repeated = false
        for ((n, v) in fields) {
            if (n != "content-length") continue
            if (v.isEmpty() || !v.all { it in '0'..'9' } || v.toLongOrNull() == null) throw MalformedMessage("invalid content-length '$v'")
            if (seen == null) {
                seen = v
            } else if (seen != v) {
                throw MalformedMessage("conflicting content-length values")
            } else {
                repeated = true
            }
        }
        if (!repeated) return fields
        var kept = false
        return fields.filter { (n, _) ->
            if (n != "content-length") {
                true
            } else if (kept) {
                false
            } else {
                kept = true
                true
            }
        }
    }

    /**
     * Validates one regular field of a message; throws [MalformedMessage]. `te` is a request field (RFC 9110 section
     * 10.1.4) and may only say `trailers` (RFC 9114 section 4.2); in a response or in trailers ([request] false) it is malformed.
     */
    fun checkRegular(
        name: String,
        value: String,
        request: Boolean,
    ) {
        checkName(name)?.let { throw MalformedMessage("$it: '$name'") }
        checkValue(value)?.let { throw MalformedMessage("$it in '$name'") }
        if (name in CONNECTION_SPECIFIC) throw MalformedMessage("connection-specific field '$name'")
        if (name == "te") {
            if (!request) throw MalformedMessage("te in a response")
            // "trailers" is a quoted string of RFC 9110 section 10.1.4's ABNF (t-codings = "trailers" / ...), which section 2.1
            // takes from RFC 5234, and "ABNF strings are case insensitive" (RFC 5234 section 2.3); edge whitespace was refused
            // by checkValue
            if (!value.equals("trailers", ignoreCase = true)) throw MalformedMessage("te other than trailers")
        }
    }
}

/** Pseudo-header rules of RFC 9114 sections 4.3.1-4.3.2 and RFC 9220 section 3. */
internal object PseudoHeaders {
    class Request(
        val method: String,
        val scheme: String?,
        val authority: String?,
        val path: String?,
        val protocol: String?,
        val regular: Http3Headers,
    )

    private val REQUEST_PSEUDO = setOf(":method", ":scheme", ":authority", ":path", ":protocol")

    fun parseRequest(
        fields: List<Pair<String, String>>,
        connectProtocolEnabled: Boolean,
    ): Request {
        val pseudo = HashMap<String, String>()
        val regular = ArrayList<Pair<String, String>>()
        for ((n, v) in fields) {
            if (n.startsWith(':')) {
                if (regular.isNotEmpty()) throw MalformedMessage("pseudo-header $n after regular fields")
                if (n !in REQUEST_PSEUDO) throw MalformedMessage("pseudo-header $n not allowed in a request")
                if (n in pseudo) throw MalformedMessage("duplicate $n")
                FieldValidator.checkPseudoValue(v)?.let { throw MalformedMessage("$it in $n") }
                pseudo[n] = v
            } else {
                FieldValidator.checkRegular(n, v, request = true)
                regular += n to v
            }
        }
        val method = pseudo[":method"] ?: throw MalformedMessage(":method missing")
        if (method.isEmpty()) throw MalformedMessage("empty :method")
        if (!FieldValidator.isToken(method)) throw MalformedMessage(":method is not a token")
        val protocol = pseudo[":protocol"]
        val rawScheme = pseudo[":scheme"]
        // RFC 9114 section 4.3.1: the scheme portion of the target URI, so RFC 3986 section 3.1's syntax
        if (!rawScheme.isNullOrEmpty() && !FieldValidator.isScheme(rawScheme)) throw MalformedMessage(":scheme is not a URI scheme")
        // RFC 3986 section 3.1: "schemes are case-insensitive" (RFC 9110 section 4.2.3), normalised to lowercase (section
        // 6.2.2.1; ASCII only, isScheme): `HTTPS` gets every rule of `https` below, and the application sees `https`
        val scheme = rawScheme?.lowercase()
        val path = pseudo[":path"]
        // one host at most, equal to :authority when both are present (RFC 9114 section 4.3.1; quic-go rejects a second one)
        var host: String? = null
        for ((n, v) in regular) {
            if (n != "host") continue
            if (host != null) throw MalformedMessage("more than one host field")
            host = v
        }
        var authority = pseudo[":authority"]
        if (authority != null && host != null && authority != host) throw MalformedMessage(":authority and host differ")
        if (protocol != null) {
            if (!connectProtocolEnabled) throw MalformedMessage(":protocol without SETTINGS_ENABLE_CONNECT_PROTOCOL")
            if (method != "CONNECT") throw MalformedMessage(":protocol with $method")
            // RFC 8441 section 4 (RFC 9220 section 3): "a value from the 'Hypertext Transfer Protocol (HTTP) Upgrade Token
            // Registry'", whose names are tokens (RFC 9110 sections 7.8, 16.7)
            if (!FieldValidator.isToken(protocol)) throw MalformedMessage(":protocol is not a token")
            if (scheme.isNullOrEmpty() || path.isNullOrEmpty() ||
                authority.isNullOrEmpty()
            ) {
                throw MalformedMessage("Extended CONNECT needs :scheme, :path and :authority")
            }
        } else if (method == "CONNECT") {
            if (scheme != null || path != null) throw MalformedMessage("CONNECT with :scheme or :path")
            if (authority.isNullOrEmpty()) throw MalformedMessage("CONNECT without :authority")
            if ('@' in authority) throw MalformedMessage("userinfo in the CONNECT :authority")
        } else {
            if (scheme.isNullOrEmpty()) throw MalformedMessage(":scheme missing")
            if (path.isNullOrEmpty()) throw MalformedMessage(":path missing or empty")
            if (authority == null) authority = host
            if ((scheme == "https" || scheme == "http") &&
                authority.isNullOrEmpty()
            ) {
                throw MalformedMessage("no :authority or host for $scheme")
            }
        }
        if (method != "CONNECT" || protocol != null) {
            // path-absolute ["?" query], or "*" for OPTIONS (RFC 9114 section 4.3.1): never an absolute URI, a relative path or spaces
            val p = path!!
            if (!(p.startsWith('/') || (method == "OPTIONS" && p == "*"))) throw MalformedMessage(":path is not absolute")
            if (p.any { it == ' ' || it == '\t' }) throw MalformedMessage("whitespace in :path")
            if ((scheme == "http" || scheme == "https") && authority != null && '@' in authority) {
                throw MalformedMessage("userinfo in :authority") // deprecated for http and https URIs, RFC 9114 section 4.3.1
            }
        }
        // RFC 3986 syntax for both (RFC 9114 section 4.3.1); userinfo only where the scheme allows it (not http, https or
        // the authority-form of CONNECT, RFC 9110 section 9.3.6), a host for http, https and CONNECT, and a port for a
        // classic CONNECT (its authority-form is `uri-host ":" port`; Extended CONNECT carries a URI authority, RFC 9220)
        val classicConnect = method == "CONNECT" && protocol == null
        val userinfo = !classicConnect && scheme != "http" && scheme != "https"
        val hostRequired = classicConnect || scheme == "http" || scheme == "https"
        for ((what, v) in listOf(":authority" to pseudo[":authority"], "host" to host)) {
            if (v == null) continue
            FieldValidator
                .checkAuthority(
                    v,
                    // the Host field is `uri-host [ ":" port ]` for every scheme (RFC 9110 section 7.2): never userinfo
                    userinfo && what != "host",
                    hostRequired,
                    portRequired = classicConnect,
                )?.let { throw MalformedMessage("$it in $what") }
        }
        return Request(method, scheme, authority ?: host, path, protocol, Http3Headers(FieldValidator.checkContentLength(regular)))
    }

    class Response(
        /** 100..599: the [receivedStatus], or 500 for one outside it. */
        val status: Int,
        /** The three digits as the server sent them. */
        val receivedStatus: Int,
        val headers: Http3Headers,
    )

    /**
     * A response's field section (RFC 9114 section 4.3.2). `:status` is three digits. A code outside 100..599 is invalid,
     * and "A client that receives a response with an invalid status code SHOULD process the response as if it had a 5xx
     * (Server Error) status code" (RFC 9110 section 15): a 500, a 0xx too, which is no interim response. [connect]: the request was a CONNECT, whose 2xx has no content:
     * "A client MUST ignore any Content-Length or Transfer-Encoding header fields received in a successful response to
     * CONNECT" (RFC 9110 section 9.3.6), so its content-length is not checked, and stays among the fields as received (where
     * the Capsule Protocol runs it is a violation whatever it says, [CapsuleRules.violation]). A transfer-encoding is
     * malformed there too: it is a connection-specific field, which HTTP/3 does not carry (section 4.2).
     */
    fun parseResponse(
        fields: List<Pair<String, String>>,
        connect: Boolean = false,
    ): Response {
        var status: String? = null
        val regular = ArrayList<Pair<String, String>>()
        for ((n, v) in fields) {
            if (n.startsWith(':')) {
                if (regular.isNotEmpty()) throw MalformedMessage("pseudo-header $n after regular fields")
                if (n != ":status") throw MalformedMessage("pseudo-header $n not allowed in a response")
                if (status != null) throw MalformedMessage("duplicate :status")
                status = v
            } else {
                FieldValidator.checkRegular(n, v, request = false)
                regular += n to v
            }
        }
        val s = status ?: throw MalformedMessage(":status missing")
        if (s.length != 3 || !s.all { it in '0'..'9' }) throw MalformedMessage("invalid :status '$s'")
        val received = s.toInt()
        val code = if (received in 100..599) received else 500
        val headers = Http3Headers(if (connect && code in 200..299) regular else FieldValidator.checkContentLength(regular))
        return Response(code, received, headers)
    }

    fun parseTrailers(fields: List<Pair<String, String>>): Http3Headers {
        for ((n, v) in fields) {
            if (n.startsWith(':')) throw MalformedMessage("pseudo-header $n in trailers")
            FieldValidator.checkRegular(n, v, request = false)
        }
        return Http3Headers(fields)
    }

    /**
     * Our own request [fields] (from [buildRequest]) must pass the checks the peer applies ([parseRequest]): the caller
     * gets IllegalArgumentException instead of a stream the peer resets with H3_MESSAGE_ERROR (RFC 9114 sections 4.2, 4.3.1).
     * [connectProtocolEnabled]: the peer's SETTINGS_ENABLE_CONNECT_PROTOCOL = 1, without which `:protocol` is not used.
     */
    fun requireValidRequest(
        fields: List<Pair<String, String>>,
        connectProtocolEnabled: Boolean = false,
    ) {
        try {
            parseRequest(fields, connectProtocolEnabled)
        } catch (e: MalformedMessage) {
            throw IllegalArgumentException("invalid request: ${e.reason}")
        }
    }

    /**
     * Our own trailers: no pseudo-headers, no connection-specific fields, no `te` (RFC 9114 section 4.2), and none of
     * [NOT_IN_OWN_TRAILERS]; IllegalArgumentException otherwise.
     */
    fun requireValidTrailers(fields: List<Pair<String, String>>) {
        try {
            parseTrailers(fields)
        } catch (e: MalformedMessage) {
            throw IllegalArgumentException("invalid trailers: ${e.reason}")
        }
        for ((n, _) in fields) require(n !in NOT_IN_OWN_TRAILERS) { "invalid trailers: $n is not a trailer field (RFC 9110 section 6.5.1)" }
    }

    /**
     * The routing and framing fields this stack itself interprets, which a sender MUST NOT generate in trailers (RFC 9110
     * section 6.5.1): `host` (section 7.2) and `content-length` (section 8.6). Other fields' definitions (section 6.5.1)
     * are the application's to know. A peer's trailers that carry them are not malformed: the fields stay among the
     * trailers, never merged into the header section (section 6.5.1).
     */
    private val NOT_IN_OWN_TRAILERS = setOf("host", "content-length")

    fun buildRequest(r: Http3Request): List<Pair<String, String>> {
        val out = ArrayList<Pair<String, String>>(4 + r.headers.size + 1)
        out += ":method" to r.method
        if (r.protocol != null) out += ":protocol" to r.protocol
        if (r.method != "CONNECT" || r.protocol != null) {
            out += ":scheme" to FieldValidator.canonicalScheme(r.scheme)
        }
        r.authority?.let { out += ":authority" to it }
        if (r.method != "CONNECT" || r.protocol != null) r.path?.let { out += ":path" to it }
        val p = r.priority
        if (p == null) {
            out += r.headers.fields
        } else {
            // the explicit priority is the signal: a `priority` header would tell the server something else than we schedule
            for (f in r.headers.fields) if (f.first != "priority") out += f
            // a CONNECT says even RFC 9218's defaults (section 4.2: i=?0): the caller chose them for a tunnel, and a server
            // may give an unsignalled tunnel a default of its own (an incremental one, as h2o does)
            (PriorityField.format(p) ?: if (r.method == "CONNECT") "i=?0" else null)?.let { out += "priority" to it }
        }
        return out
    }

    fun buildResponse(
        status: Int,
        headers: Http3Headers,
    ): List<Pair<String, String>> = listOf(":status" to status.toString()) + headers.fields
}

/**
 * The `Priority` field (RFC 9218 section 4): a Structured Fields dictionary with `u` (urgency, 0..7) and `i`
 * (incremental). The value is parsed strictly as an RFC 8941 Dictionary: a value that is not one is ignored as a whole
 * (RFC 8941 section 4.2), so every parameter counts as absent. In a valid one, unknown keys and member parameters are
 * ignored, and a `u` that is not an Integer in 0..7 or an `i` that is not a Boolean is ignored as well (RFC 9218
 * sections 4.1, 4.2). The same parser reads the Priority Field Value of a PRIORITY_UPDATE frame (section 7). Shared with
 * the Ktor engines, hence public under [InternalKuicksilverApi].
 */
@InternalKuicksilverApi
public object PriorityField {
    /** The priority [value] signals, the defaults (u=3, i=?0) for what it leaves out or does not say validly. */
    public fun parse(value: String?): StreamPriority = merge(StreamPriority.Default, value)

    /**
     * Whether [value] is a priority signal at all: present and a valid Structured Fields dictionary. A value that fails to
     * parse counts as absent (RFC 8941 section 4.2: "treated as if the field were not present in the section").
     */
    public fun isSignal(value: String?): Boolean = value != null && PriorityDictionary.parse(value) != null

    /**
     * [base] with the parameters [value] gives (RFC 9218 section 8: a parameter left out keeps its value, "disinterest to
     * change"); [base] unchanged for null or blank [value], or one that is not a valid Structured Fields dictionary, and
     * per parameter for an invalid `u` or `i`.
     */
    public fun merge(
        base: StreamPriority,
        value: String?,
    ): StreamPriority {
        if (value.isNullOrBlank()) return base
        val d = PriorityDictionary.parse(value) ?: return base
        val u = if (d.urgency >= 0) d.urgency else base.urgency
        val i = if (d.incremental >= 0) d.incremental == 1 else base.incremental
        return StreamPriority(u, i)
    }

    /** The field value for [p]; null for the default (u=3, i=?0): nothing to send. */
    public fun format(p: StreamPriority): String? {
        val parts =
            buildList {
                if (p.urgency != 3) add("u=${p.urgency}")
                if (p.incremental) add("i")
            }
        return if (parts.isEmpty()) null else parts.joinToString(", ")
    }
}
