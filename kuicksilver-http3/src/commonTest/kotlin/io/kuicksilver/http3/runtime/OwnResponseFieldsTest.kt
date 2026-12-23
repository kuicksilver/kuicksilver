// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.http3.runtime

import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.CapsuleProtocol
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3Role
import io.kuicksilver.http3.Http3ServerHost
import io.kuicksilver.http3.Http3Settings
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.useScoped
import io.kuicksilver.http3.webtransport.readHeaders
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * The fields a server engine adds to every final response of its connections ([Http3ServerHost.ownResponseFields]), the
 * answers this layer makes itself included: RFC 9110 section 6.6.1, "An origin server with a clock (as defined in Section
 * 5.6.7) MUST generate a Date header field in all 2xx (Successful), 3xx (Redirection), and 4xx (Client Error) responses".
 */
class OwnResponseFieldsTest {
    private var asked = 0
    private val host = Http3ServerHost(ownResponseFields = { listOf("date" to "now ${++asked}") })

    private suspend fun serve(
        settings: Http3Settings = Http3Settings.Default,
        host: Http3ServerHost? = this.host,
        block: suspend CoroutineScope.(Http3Connection, io.kuicksilver.quic.QuicConnection) -> Unit,
    ) = QuicPair.open().useScoped { pair ->
        val (c, s) = pair.connect()
        block(Http3Connection.start(s, Http3Role.Server, settings, host = host), c)
    }

    private fun Http3Headers.dates() = getAll("date")

    /** The 431 for a field section above our limit, which no application sees. */
    @Test fun negative_a431OfThisLayerCarriesThem() =
        h3Test {
            serve(http3Settings { maxFieldSectionSize = 500 }) { _, c ->
                val raw = RawPeer(c)
                raw.openControl()
                val st = c.openBidi()
                peerMayHaveClosed { st.output.writeFully(raw.headers(st.id, GET + ("x-large" to "v".repeat(1000)))) }
                val head = readHeaders(st)
                assertEquals("431", head[":status"])
                assertEquals("now 1", head["date"])
            }
        }

    /** The 400 for a CONNECT that breaks the Capsule Protocol's rules (RFC 9297 section 3.2), answered in acceptConnect. */
    @Test fun negative_a400OfThisLayerCarriesThem() =
        h3Test {
            serve(http3Settings { enableConnectProtocol = true }) { server, c ->
                val raw = RawPeer(c)
                raw.openControl()
                launch { assertFailsWith<Http3Exception.MessageError> { server.acceptRequest().acceptConnect() } }
                val st = c.openBidi()
                val connect =
                    listOf(
                        ":method" to "CONNECT",
                        ":protocol" to "test-capsules",
                        ":scheme" to "https",
                        ":authority" to "server.test",
                        ":path" to "/",
                        CapsuleProtocol.Enabled,
                        "content-type" to "text/plain",
                    )
                st.output.writeFully(raw.headers(st.id, connect))
                val head = readHeaders(st)
                assertEquals("400", head[":status"])
                assertEquals("now 1", head["date"])
            }
        }

    /** The application's responses: each asked for anew, its own field kept and never doubled, an interim one left alone. */
    @Test fun negative_theApplicationsFieldIsNotDoubled() =
        h3Test {
            serve { server, c ->
                val client = Http3Connection.client(c)
                launch {
                    server.acceptRequest().let {
                        it.sendInformational(103, Http3Headers.of("link" to "</a.css>"))
                        it.respond(200).finish()
                    }
                    server.acceptRequest().respond(200, Http3Headers.of("date" to "its own")).finish()
                    server.acceptRequest().respond(404, Http3Headers.of("x-a" to "b")).finish()
                }
                val interim = ArrayList<Http3Headers>()
                val first = client.request(http3Request("GET", "server.test", "/") { onInformational = { _, h -> interim += h } })
                assertEquals(listOf("now 1"), first.headers.dates())
                assertEquals(listOf(emptyList()), interim.map { it.dates() })
                assertEquals(listOf("its own"), client.request(http3Request("GET", "server.test", "/")).headers.dates())
                val third = client.request(http3Request("GET", "server.test", "/")).headers
                assertEquals(listOf("x-a" to "b", "date" to "now $asked"), third.fields)
            }
        }

    /** The raw API without an engine adds nothing. */
    @Test fun withoutAHostNothingIsAdded() =
        h3Test {
            serve(host = null) { server, c ->
                val client = Http3Connection.client(c)
                launch { server.acceptRequest().respond(200).finish() }
                assertEquals(emptyList(), client.request(http3Request("GET", "server.test", "/")).headers.dates())
            }
        }
}
