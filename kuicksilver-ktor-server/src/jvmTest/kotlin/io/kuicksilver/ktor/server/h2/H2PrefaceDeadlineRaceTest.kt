// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server.h2

import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.kuicksilver.ktor.server.RawFrame
import io.kuicksilver.ktor.server.RawH2Client
import io.kuicksilver.ktor.server.Server
import io.kuicksilver.ktor.server.asDeadlineFires
import io.kuicksilver.ktor.server.tlsServer
import io.kuicksilver.native.KslLoader
import io.kuicksilver.testkit.steppedTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * An HTTP/2 client preface read as its deadline (the request-head timeout) fires is the preface: the timeout lands on
 * another thread after the wait for the preface returned, before the timeout's scope completed, and the connection must
 * not be ended with GOAWAY for a client that sent its preface in time.
 */
class H2PrefaceDeadlineRaceTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun negative_aPrefaceReadAsItsDeadlineFiresIsThePreface() =
        steppedTest {
            val deadline = 7.seconds // no other deadline of the connection is as long
            var server: Server? = null
            try {
                val frames =
                    asDeadlineFires(deadline) { hold ->
                        val (started, port) =
                            tlsServer(configure = {
                                http3 { enabled = false }
                                seamsForTest = seams
                                requestHeaderTimeout = deadline
                                h2PrefaceForTest = hold
                            }) { routing { get("/") { call.respondText("ok") } } }
                        server = started
                        RawH2Client.connect(port).use { raw ->
                            raw.preface()
                            raw.headers(1, RawH2Client.get())
                            // the frames up to the answer on stream 1, or to the server's GOAWAY or close
                            buildList {
                                while (true) {
                                    val f = raw.readFrame() ?: break
                                    add(f)
                                    if ((f.type == RawFrame.HEADERS && f.stream == 1) || f.type == RawFrame.GOAWAY) break
                                }
                            }
                        }
                    }.getOrThrow()
                // before: GOAWAY with last stream 0 and the close, for a preface that had arrived
                assertTrue(frames.any { it.type == RawFrame.HEADERS && it.stream == 1 }, "the request was answered: $frames")
            } finally {
                pollsPass { server?.stopSuspend(0, 0) }
            }
        }
}
