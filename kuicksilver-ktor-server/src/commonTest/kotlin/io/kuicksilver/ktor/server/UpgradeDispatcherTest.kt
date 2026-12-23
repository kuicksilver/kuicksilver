// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.Job
import kotlinx.coroutines.Runnable
import kotlin.coroutines.CoroutineContext
import kotlin.test.Test
import kotlin.test.assertEquals

/** Which threads the coroutines of an upgraded session go to, told by their names and the order they start in. */
class UpgradeDispatcherTest {
    private val went = mutableListOf<String>()

    private inner class Recorder(
        private val name: String,
    ) : CoroutineDispatcher() {
        override fun dispatch(
            context: CoroutineContext,
            block: Runnable,
        ) {
            went += name
        }
    }

    private val dispatcher = UpgradeDispatcher(Recorder("engine"), Recorder("calls"))

    private fun dispatched(
        name: String?,
        job: Job = Job(),
    ): String {
        dispatcher.dispatch(if (name == null) job else job + CoroutineName(name), Runnable {})
        return went.removeAt(went.lastIndex)
    }

    @Test fun frameLoopsGoToTheEngine() {
        for (name in listOf("ws-writer", "ws-reader", "ws-ponger", "ws-pinger")) assertEquals("engine", dispatched(name), name)
    }

    @Test fun onlyTheSessionsOwnRelayGoesToTheEngineByOrder() {
        val relay = Job()
        assertEquals("engine", dispatched("raw-ws", relay))
        assertEquals("calls", dispatched("raw-ws"), "a second one is not the relay")
        assertEquals("calls", dispatched("raw-ws-handler"))
        assertEquals("engine", dispatched("raw-ws", relay), "resumed later")
        assertEquals("calls", dispatched("raw-ws"), "the application's, started in its raw session")
    }

    /** Where a session has no relay (Kotlin/Native), the first coroutine with its name is the application's. */
    @Test fun withoutARelayTheApplicationsCoroutinesStayOnTheCalls() {
        assertEquals("calls", dispatched("raw-ws-handler"))
        assertEquals("calls", dispatched("raw-ws"))
    }

    @Test fun whateverElseThereIsGoesToTheCalls() {
        for (name in listOf(null, "ws-default", "the-application's")) assertEquals("calls", dispatched(name), name)
    }
}
