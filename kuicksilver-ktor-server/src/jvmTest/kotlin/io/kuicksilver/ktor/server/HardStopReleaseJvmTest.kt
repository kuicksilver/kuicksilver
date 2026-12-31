// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.network.selector.SelectInterest
import io.ktor.network.selector.Selectable
import io.ktor.network.selector.SelectorManager
import io.ktor.server.engine.connector
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import java.util.Collections
import kotlin.test.Test
import kotlin.test.assertTrue

/** A stop without grace closes the TCP selector while the listener's release still waits for a selection of it. */
class HardStopReleaseJvmTest {
    /**
     * The closing selector never answers the first selection that the accept job's release of the listener asks for (ktor's
     * loop can end past a wait that is just being queued). The server ends all the same, as the same waker is asked for
     * again; before, the engine's job, and whoever waited for the server's end, hung on for the 5 s bound of that
     * selection. The stop and the end of the server job release the listener too, at the same time and on wakers of their
     * own: their selections are answered, so it is always the accept job, which the server's end waits for, that loses one.
     */
    @Test fun negative_aSelectionLostInTheStopDoesNotHoldTheServersEnd() =
        serverTest {
            val accepting = CompletableDeferred<Unit>()
            val asked = Collections.synchronizedList(mutableListOf<Selectable>()) // by the accept job
            val log = CapturedLog()
            val server =
                kuicksilverServer(log, configure = {
                    tcpSelectorForTest = { real ->
                        object : SelectorManager by real {
                            override suspend fun select(
                                selectable: Selectable,
                                interest: SelectInterest,
                            ) {
                                if (interest == SelectInterest.ACCEPT) accepting.complete(Unit)
                                val byAcceptJob = currentCoroutineContext()[CoroutineName]?.name.orEmpty().startsWith("accept-")
                                if (interest == SelectInterest.WRITE && byAcceptJob) {
                                    asked += selectable
                                    if (asked.size == 1) awaitCancellation()
                                }
                                real.select(selectable, interest)
                            }
                        }
                    }
                    connector {
                        host = "127.0.0.1"
                        port = 0
                    }
                }) {}
            coroutineScope {
                launch { server.startSuspend(true) } // returns once the server job has ended
                accepting.await()
                server.stopSuspend(0, 0)
            }
            // the accept job asks one after the other, so the first is the lost one
            val lost = asked.first()
            assertTrue(asked.count { it === lost } > 1, "the lost selection was not asked for again")
            assertTrue(log.lines.none { "not released" in it.message || "not all closed" in it.message }, "${log.lines}")
        }
}
