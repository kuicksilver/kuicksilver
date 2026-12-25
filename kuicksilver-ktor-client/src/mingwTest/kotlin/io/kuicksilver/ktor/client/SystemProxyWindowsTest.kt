// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class, io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.http.Url
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.UShortVar
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.set
import kotlinx.cinterop.toKString
import platform.windows.ERROR_FILE_NOT_FOUND
import platform.windows.GMEM_FIXED
import platform.windows.GetLastError
import platform.windows.GlobalAlloc
import platform.windows.GlobalFree
import platform.winhttp.WINHTTP_CURRENT_USER_IE_PROXY_CONFIG
import platform.winhttp.WinHttpGetIEProxyConfigForCurrentUser
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The WinHTTP structure as the Windows `System` resolver reads it, built here, and the current user's own. */
class SystemProxyWindowsTest {
    /** A wide string in GlobalAlloc memory, as WinHTTP hands them out. */
    private fun global(s: String) =
        GlobalAlloc(GMEM_FIXED.toUInt(), ((s.length + 1) * 2).toULong())!!.reinterpret<UShortVar>().also { p ->
            s.forEachIndexed { i, c -> p[i] = c.code.toUShort() }
            p[s.length] = 0u
        }

    @Test fun readsIeProxyConfig() =
        memScoped {
            val config = alloc<WINHTTP_CURRENT_USER_IE_PROXY_CONFIG>()
            config.fAutoDetect = 1
            config.lpszProxy = global("http=a:1;https=b:2")
            config.lpszProxyBypass = global("<local>")
            val s = ieProxySettingsFrom(config)
            assertTrue(s.autoDetect)
            assertNull(s.autoConfigUrl)
            assertEquals(ResolvedProxy.http("b", 2), parseWinInetProxy(s.proxy, s.bypass, Url("https://x.test/")))
            assertNull(parseWinInetProxy(s.proxy, s.bypass, Url("https://intranet/")))
        }

    /** The engine reads what WinHTTP says when asked here, whatever this host has set; null only for an account without settings. */
    @Test fun currentUserSettingsRead() =
        memScoped {
            val config = alloc<WINHTTP_CURRENT_USER_IE_PROXY_CONFIG>()
            val read = WinHttpGetIEProxyConfigForCurrentUser(config.ptr) != 0
            val error = GetLastError()
            val s = ieProxySettings()
            if (!read) {
                assertEquals(ERROR_FILE_NOT_FOUND.toUInt(), error, "WinHTTP cannot read the user's proxy settings")
                assertNull(s)
                return@memScoped
            }
            assertNotNull(s, "WinHTTP read the settings for the test, and the engine got none")
            assertEquals(config.fAutoDetect != 0, s.autoDetect)
            assertEquals(taken(config.lpszAutoConfigUrl), s.autoConfigUrl)
            assertEquals(taken(config.lpszProxy), s.proxy)
            assertEquals(taken(config.lpszProxyBypass), s.bypass)
        }

    /** The text WinHTTP allocated at [p], freed; null for none or an empty one. */
    private fun taken(p: CPointer<UShortVar>?): String? {
        val text = p?.toKString()
        p?.let { GlobalFree(it) }
        return text?.takeIf { it.isNotEmpty() }
    }
}
