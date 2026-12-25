// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.pac

import io.kuicksilver.ktor.client.CfProxy
import io.kuicksilver.ktor.client.PAC_TIMEOUT_MILLIS
import io.kuicksilver.ktor.client.PacOutcome
import kotlin.time.Duration.Companion.milliseconds

/** How long a script may run for one lookup; its waits for DNS answers come on top ([PacRunner]). */
internal const val PAC_EVAL_TIMEOUT_MILLIS: Long = 2_000

/**
 * The engine's own PAC engine on Apple platforms: the script of a system setting's PAC entry ([CfProxy.pacUrl], a script
 * given inline, or WPAD's discovery when [CfProxy.wpad]) run on JavaScriptCore by [PacRunner] with the URI [target] and
 * [host], within [timeoutMillis] in all. [PacOutcome.NoWpad] when WPAD found no script; [PacOutcome.NotNow] when
 * the script may not run at this moment ([PacRunner]); [PacOutcome.Failed] when the
 * script could not be had or run, or its answer could not be read.
 *
 * The download and the run each end by themselves within what is left of [timeoutMillis]; no timeout around both cuts a
 * download off before it is remembered as failed ([PacScripts]). What a URL answers counts as its script only when it
 * loads as one: a page (a captive portal's, say) is a failed download, and WPAD goes on with its next candidate ([wpadUrls]).
 */
internal suspend fun evaluatePac(
    entry: CfProxy,
    target: String,
    host: String,
    timeoutMillis: Long = PAC_TIMEOUT_MILLIS,
    wpadUrls: () -> List<String> = { wpadCandidates(dhcpWpadUrl(), dnsSearchDomains()) },
): PacOutcome {
    val deadline = PacRunner.now() + timeoutMillis

    // one reading for the lookup: whose script it is, and whether one may run
    val network = PacRunner.currentNetwork()

    fun left(): Long = deadline - PacRunner.now()

    suspend fun run(
        key: String,
        script: String,
    ): PacOutcome {
        var refused = false
        // keptWithin: an answer had as the bound fires is the answer, not Failed
        val answer =
            io.kuicksilver.ktor.client.keptWithin(left().milliseconds) {
                PacRunner.findProxy(key, script, target, host, PAC_EVAL_TIMEOUT_MILLIS, network) { refused = true }
            } ?: return if (refused) PacOutcome.NotNow else PacOutcome.Failed
        val proxies = parsePacResult(answer)
        return if (proxies.isEmpty()) PacOutcome.Failed else PacOutcome.Answer(proxies)
    }
    val script = entry.pacScript
    val pacUrl = entry.pacUrl
    return when {
        script != null -> {
            try {
                run("script:${script.hashCode()}:${script.length}", script)
            } catch (_: PacNotAScriptException) {
                PacOutcome.Failed
            }
        }

        entry.wpad -> {
            // the first candidate with a script; each gets an equal share of what is left (one that hangs cannot take the
            // others' time), and one without a script is remembered by PacScripts for a minute
            var unusable = false
            val urls = wpadUrls()
            for ((i, url) in urls.withIndex()) {
                val share = left() / (urls.size - i)
                if (share <= 0) break
                val found = PacScripts.script(url, share, discovered = true, network = network) ?: continue
                try {
                    return run(url, found)
                } catch (_: PacNotAScriptException) {
                    PacScripts.notAScript(url, found, network)
                    unusable = true
                }
            }
            if (unusable) PacOutcome.Failed else PacOutcome.NoWpad
        }

        pacUrl != null -> {
            val found = PacScripts.script(pacUrl, left(), network = network) ?: return PacOutcome.Failed
            try {
                run(pacUrl, found)
            } catch (_: PacNotAScriptException) {
                PacScripts.notAScript(pacUrl, found, network)
                PacOutcome.Failed
            }
        }

        else -> {
            PacOutcome.Failed
        }
    }
}

/**
 * A `FindProxyForURL` answer as [CfProxy] entries, in order: `DIRECT`, `PROXY`/`HTTP host:port` (an HTTP proxy), `HTTPS
 * host:port` (TLS to the proxy, port 443 by default: Chromium's extension of the grammar, [CfProxy.Type.TlsHttp]), `SOCKS`
 * and `SOCKS5 host:port` (SOCKS5, as CFNetwork reads `SOCKS`). `SOCKS4`, which the engine does not speak, is
 * [CfProxy.Type.Unsupported] (it fails closed, `pickCfProxyWithPac`). An entry that breaks the
 * grammar is skipped, as Chromium's `ProxyList` skips it: an unknown type, `DIRECT` with anything after it, a host that is
 * no DNS name (letters, digits, `-`, `_`, `.`; at most 253 characters) nor an IP address, a port that is not 1..65535.
 * An answer with no entry left fails the run ([evaluatePac]), so the next setting counts.
 */
internal fun parsePacResult(answer: String): List<CfProxy> =
    answer.split(';').mapNotNull { raw ->
        val parts = raw.trim().split(Regex("\\s+"), limit = 2)
        val kind = parts[0].uppercase()
        val hostPort = parts.getOrNull(1)?.trim()
        if (kind == "DIRECT") return@mapNotNull if (hostPort == null) CfProxy(CfProxy.Type.None, null, null) else null
        val (h, p) = splitPacHostPort(hostPort ?: return@mapNotNull null) ?: return@mapNotNull null
        when (kind) {
            "PROXY", "HTTP" -> CfProxy(CfProxy.Type.Http, h, p ?: 80)
            "SOCKS", "SOCKS5" -> CfProxy(CfProxy.Type.Socks, h, p ?: 1080)
            "HTTPS" -> CfProxy(CfProxy.Type.TlsHttp, h, p ?: 443)
            "SOCKS4" -> CfProxy(CfProxy.Type.Unsupported, h, p ?: 1080)
            else -> null
        }
    }

/** `host:port`, `[v6]:port`, `host` or a bare IPv6 address; null when the host or the port is not valid. */
private fun splitPacHostPort(s: String): Pair<String, Int?>? {
    val (host, port) =
        if (s.startsWith('[')) {
            val end = s.indexOf(']')
            if (end < 0) return null
            val rest = s.substring(end + 1)
            if (rest.isNotEmpty() && !rest.startsWith(':')) return null
            s.substring(1, end) to rest.takeIf { it.isNotEmpty() }?.substring(1)
        } else if (s.count { it == ':' } == 1) {
            s.substringBefore(':') to s.substringAfter(':')
        } else {
            s to null
        }
    if (!validPacHost(host)) return null
    val p = port?.let { it.toIntOrNull()?.takeIf { n -> n in 1..65535 } ?: return null }
    return host to p
}

/** A DNS name (letters, digits, `-`, `_`, `.`), an IPv4 address or an IPv6 one (hex digits, `:`, `.`). */
private fun validPacHost(host: String): Boolean {
    if (host.isEmpty() || host.length > 253) return false
    val colons = host.count { it == ':' }
    if (colons > 0) return colons >= 2 && host.all { it.isHexDigit() || it == ':' || it == '.' }
    return host.all { it.isAsciiLetterOrDigit() || it == '-' || it == '_' || it == '.' }
}

private fun Char.isAsciiLetterOrDigit(): Boolean = this in 'a'..'z' || this in 'A'..'Z' || this in '0'..'9'

private fun Char.isHexDigit(): Boolean = this in '0'..'9' || this in 'a'..'f' || this in 'A'..'F'
