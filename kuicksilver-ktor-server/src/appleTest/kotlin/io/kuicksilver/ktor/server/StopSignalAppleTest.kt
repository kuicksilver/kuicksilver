// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class, ExperimentalCoroutinesApi::class, DelicateCoroutinesApi::class)

package io.kuicksilver.ktor.server

import io.kuicksilver.native.KslLoader
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.newSingleThreadContext
import kotlinx.coroutines.runBlocking
import platform.posix.SIGTERM
import platform.posix.SIG_UNBLOCK
import platform.posix.pthread_kill
import platform.posix.pthread_self
import platform.posix.pthread_sigmask
import platform.posix.sigaddset
import platform.posix.sigemptyset
import platform.posix.sigset_tVar
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals

class StopSignalAppleTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * Ktor's signal handler, which a started server has on every Kotlin/Native platform, runs `EmbeddedServer.stop` on the
     * thread that takes the signal. Here that is a thread of the test's own, inside its call of `pthread_kill`: a signal to the
     * process goes to the main thread, wherever that is just then (Kotlin/Native's other threads block signals).
     */
    @Test fun sigtermStopsTheServerWhileEveryHandlerBlocks() =
        ServerBlockedHandlersTest().stopsWhileEveryHandlerBlocks {
            newSingleThreadContext("signalled").use { own ->
                runBlocking(own) {
                    memScoped {
                        val term = alloc<sigset_tVar>()
                        sigemptyset(term.ptr)
                        sigaddset(term.ptr, SIGTERM)
                        assertEquals(0, pthread_sigmask(SIG_UNBLOCK, term.ptr, null))
                    }
                    assertEquals(0, pthread_kill(pthread_self(), SIGTERM))
                }
            }
        }
}
