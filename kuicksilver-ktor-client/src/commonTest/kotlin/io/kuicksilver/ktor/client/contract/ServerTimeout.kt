// Copyright 2014-2024 JetBrains s.r.o and contributors. Use of this source code is governed by the Apache 2.0 license.
// Modifications Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
// Vendored from Ktor 3.6.0 ktor-test-server/src/main/kotlin/test/server/tests/Timeout.kt, adapted to the Kuicksilver engine.
package io.kuicksilver.ktor.client.contract

import io.ktor.http.*
import io.ktor.http.content.*
import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.ktor.utils.io.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlin.concurrent.Volatile
import kotlin.time.Duration.Companion.milliseconds

/** Kuicksilver: told of each request the routes below hold, once it is there (a stream: once its first byte left). */
@Volatile internal var timeoutRequests: Channel<Unit>? = null

internal fun Application.timeoutTest() {
    routing {
        route("/timeout") {
            head("/with-delay") {
                val delay = call.parameters["delay"]!!.toLong()
                timeoutRequests?.trySend(Unit)
                delay(delay.milliseconds)
                call.respond(HttpStatusCode.OK)
            }

            get("/with-delay") {
                val delay = call.parameters["delay"]!!.toLong()
                timeoutRequests?.trySend(Unit)
                delay(delay.milliseconds)
                call.respondText { "Text" }
            }

            get("/with-stream") {
                val delay = call.parameters["delay"]!!.toLong()
                val response = "TextTextText".encodeToByteArray()
                call.respond(
                    object : OutgoingContent.WriteChannelContent() {
                        override val contentType = ContentType.Application.OctetStream

                        override suspend fun writeTo(channel: ByteWriteChannel) {
                            for (offset in response.indices) {
                                channel.writeFully(response, offset, offset + 1)
                                channel.flush()
                                if (offset == 0) timeoutRequests?.trySend(Unit)
                                delay(delay.milliseconds)
                            }
                        }
                    },
                )
            }

            get("/with-redirect") {
                val delay = call.parameters["delay"]!!.toLong()
                val count = call.parameters["count"]!!.toInt()
                val url =
                    if (count == 0) {
                        "/timeout/with-delay?delay=$delay"
                    } else {
                        "/timeout/with-redirect?delay=$delay&count=${count - 1}"
                    }
                timeoutRequests?.trySend(Unit)
                delay(delay.milliseconds)
                call.respondRedirect(url)
            }

            post("/slow-read") {
                timeoutRequests?.trySend(Unit)
                val buffer = ByteArray(1024 * 1024)
                val input = call.request.receiveChannel()
                var count = 0
                while (true) {
                    val read = input.readAvailable(buffer)
                    if (read == -1) break
                    count += read
                    if (count >= 1024 * 1024) {
                        count = 0
                        delay(2000.milliseconds)
                    }
                }

                call.respond(HttpStatusCode.OK)
            }
        }
    }
}
