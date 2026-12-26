// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.ktor.network.bindTcp
import io.kuicksilver.ktor.network.closeAndJoin
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertTrue

/** An engine stopped before its start (a signal while the modules load, a module that failed) never opens a port. */
class ServerStopBeforeStartTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun negative_anEngineStoppedBeforeItsStartOpensNoPort() =
        serverTest {
            val selector = SelectorManager(Dispatchers.IO)
            try {
                val held = bindTcp(selector, "127.0.0.1", 0)
                val at = held.localAddress as InetSocketAddress
                held.closeAndJoin()
                val opened = ArrayList<SelectorManager>()
                val log = CapturedLog()
                val server =
                    kuicksilverServer(log, configure = {
                        tcpSelectorForTest = { it.also { s -> opened += s } }
                        tlsConnector {
                            tls { identity = ServerFixtures.identity() }
                            host = "127.0.0.1"
                            port = at.port
                        }
                    }) {}
                server.engine.stopSuspend(5_000, 5_000)
                assertEquals(0, opened.size, "connectors opened by the stop")
                // the start that comes too late returns, and serves nothing
                server.startSuspend(wait = true)
                assertEquals(0, opened.size, "connectors opened by the start")
                assertFails { connectTcp(selector, at).close() }
                assertTrue(log.lines.any { "stopped before its start" in it.message }, "${log.lines}")
                server.stopSuspend(0, 5_000)
            } finally {
                selector.close()
            }
        }
}
