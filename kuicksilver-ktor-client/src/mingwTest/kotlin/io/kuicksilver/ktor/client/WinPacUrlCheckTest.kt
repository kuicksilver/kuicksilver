// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package io.kuicksilver.ktor.client

import io.ktor.http.Url
import kotlinx.cinterop.toKString
import platform.posix.getenv
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * Manual check (not part of the gate): what URL WinHTTP's PAC engine hands the script for a WebSocket (RFC 6455 section
 * 4.1) when the engine passes it whole (`pacFullWebSocketUrl`, the settings' PAC URL). Runs only with `KSL_WIN_PAC_URL`
 * set to the URL of the echo script `tools/check/win-pac-echo.pac`, and says so when it is skipped; prints what the script
 * saw for each target, and fails when it was not fetched or did not run for one. Steps: tools/check/win-pac-check.md.
 */
class WinPacUrlCheckTest {
    @Test fun printWhatTheScriptSees() {
        val pacUrl = getenv("KSL_WIN_PAC_URL")?.toKString() ?: return skipTest("KSL_WIN_PAC_URL is not set (a manual check)")
        val settings = IeProxySettings(autoDetect = false, autoConfigUrl = pacUrl, proxy = null, bypass = null)
        val unanswered = ArrayList<String>()
        for (target in listOf("wss://h.test:8443/chat?room=1", "ws://h.test:8080/chat?room=1", "https://h.test/a/b?c=1")) {
            val answer = winHttpPac(settings, Url(target), WpadFailures(), fullWebSocketUrl = true)
            val seen = (answer as? WinPacAnswer.Proxies)?.proxy
            println("WINPAC $target -> ${seen ?: answer}")
            // the echo script's answer ends with the host it was given
            if (seen?.endsWith(".h.test:1") != true) unanswered += "$target -> ${seen ?: answer}"
        }
        assertEquals(emptyList(), unanswered, "the echo script at $pacUrl was not fetched or did not run")
    }
}
