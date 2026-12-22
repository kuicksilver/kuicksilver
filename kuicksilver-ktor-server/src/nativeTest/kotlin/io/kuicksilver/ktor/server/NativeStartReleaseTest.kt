// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.network.selector.Selectable
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.ServerSocket
import io.ktor.network.sockets.port
import io.ktor.server.engine.connector
import io.kuicksilver.ktor.network.bindTcp
import io.kuicksilver.ktor.network.closeAndJoin
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.yield
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertTrue

/**
 * On Kotlin/Native the selector's thread closes a listener's descriptor, some time after the engine closed the listener. A
 * start that fails and a stop return once that is done, so the port binds again at once. The selectors here are slow at it:
 * each close goes through a good many turns of the test's own thread first.
 */
class NativeStartReleaseTest {
    private val released = MutableStateFlow(emptyList<Int>())

    private fun slowSelector(
        real: SelectorManager,
        scope: kotlinx.coroutines.CoroutineScope,
    ): SelectorManager =
        object : SelectorManager by real {
            override fun notifyClosed(selectable: Selectable) {
                if (selectable !is ServerSocket) return real.notifyClosed(selectable)
                scope.launch {
                    repeat(1_000) { yield() }
                    released.update { it + selectable.port }
                    real.notifyClosed(selectable)
                }
            }
        }

    @Test fun negative_aFailedStartHasReleasedEveryListenerWhenItThrows() =
        serverTest {
            coroutineScope {
                val selector = SelectorManager(Dispatchers.IO)
                val held = bindTcp(selector, "127.0.0.1", 0)
                val free = bindTcp(selector, "127.0.0.1", 0).also { it.closeAndJoin() }.port
                try {
                    val scope = this
                    val log = CapturedLog()
                    val server =
                        kuicksilverServer(log, configure = {
                            tcpSelectorForTest = { slowSelector(it, scope) }
                            for (p in listOf(free, (held.localAddress as InetSocketAddress).port)) {
                                connector {
                                    host = "127.0.0.1"
                                    port = p
                                }
                            }
                        }) {}
                    assertFails { server.startSuspend(false) }
                    assertEquals(listOf(free), released.value, "the listeners released when the start threw")
                    bindTcp(selector, "127.0.0.1", free).closeAndJoin()
                    assertTrue(log.lines.none { "was not released" in it.message }, "${log.lines}")
                } finally {
                    held.close()
                    selector.close()
                }
            }
        }

    @Test fun negative_aStopHasReleasedTheListenerWhenItReturns() =
        serverTest {
            coroutineScope {
                val selector = SelectorManager(Dispatchers.IO)
                try {
                    val scope = this
                    val server =
                        kuicksilverServer(null, configure = {
                            tcpSelectorForTest = { slowSelector(it, scope) }
                            connector {
                                host = "127.0.0.1"
                                port = 0
                            }
                        }) {}
                    server.startSuspend(false)
                    val port =
                        server.engine
                            .resolvedConnectors()
                            .single()
                            .port
                    server.stopSuspend(0, 20_000)
                    assertEquals(listOf(port), released.value, "the listeners released when the stop returned")
                    bindTcp(selector, "127.0.0.1", port).closeAndJoin()
                } finally {
                    selector.close()
                }
            }
        }
}
