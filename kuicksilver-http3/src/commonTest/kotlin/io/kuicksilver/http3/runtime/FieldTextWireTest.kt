// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.seconds

/**
 * Field values outside ASCII over HTTP/3 (RFC 9110 section 5.5: obs-text is allowed on the wire and opaque): sent as UTF-8,
 * read as UTF-8 or, where the octets are not that, as ISO-8859-1, in heads and trailers, both ways.
 */
class FieldTextWireTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val values = listOf("caf\u00e9", "\u0416", "\ud83d\ude00", "a\u010aset-cookie: b=c", "\u20ac \u0416")
    private val fields = values.mapIndexed { i, v -> "x-$i" to v }

    /** One char per octet, as QPACK carries a value. */
    private fun octets(text: String) =
        text
            .encodeToByteArray()
            .map { (it.toInt() and 0xff).toChar() }
            .toCharArray()
            .concatToString()

    @Test fun valuesOutsideAsciiPassBothWaysInHeadsAndTrailers() =
        h3Test {
            H3Pair.open().useScoped { p ->
                launch {
                    repeat(3) {
                        val r = p.server.acceptRequest()
                        assertEquals(fields, r.headers.fields)
                        r.sendInformational(103, Http3Headers(fields))
                        r.respond(200, Http3Headers(fields).withNeverIndexed("x-1")).finish(Http3Headers(fields))
                    }
                }
                repeat(3) {
                    // later from the dynamic table
                    val interim = ArrayList<Http3Headers>()
                    val r =
                        p.client.request(
                            http3Request("GET", "server.test", "/") {
                                headers = Http3Headers(this@FieldTextWireTest.fields)
                                onInformational = { _, h -> interim += h }
                            },
                        )
                    assertEquals(fields, r.headers.fields)
                    assertEquals(listOf(fields[1]), r.headers.neverIndexed)
                    assertEquals(fields, interim.single().fields)
                    r.body.readAllBytes()
                    assertEquals(fields, r.trailers.await()?.fields)
                }
            }
        }

    /** Octets that are not UTF-8 reach the application one character for each, in a request and in a response. */
    @Test fun octetsThatAreNotUtf8AreReadAsLatin1() =
        h3Test {
            val wire = listOf("x-a" to "caf\u00e9", "x-b" to octets("caf\u00e9"))
            val text = listOf("x-a" to "caf\u00e9", "x-b" to "caf\u00e9")
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val client = Http3Connection.client(c)
                val raw = RawPeer(s)
                raw.openControl()
                val call = async { client.request(http3Request("GET", "server.test", "/")) }
                val st = withTimeout(5.seconds) { s.acceptBidi() }
                st.output.writeFully(raw.headers(st.id, listOf(":status" to "200") + wire))
                st.output.flushAndClose()
                assertEquals(text, withTimeout(5.seconds) { call.await() }.headers.fields)
            }
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                val st = c.openBidi()
                val get = listOf(":method" to "GET", ":scheme" to "https", ":authority" to "a.example", ":path" to "/")
                st.output.writeFully(raw.headers(st.id, get + wire))
                st.output.flushAndClose()
                assertEquals(text, withTimeout(5.seconds) { server.acceptRequest() }.headers.fields)
            }
        }

    /** A field section is measured as it is sent, in octets (RFC 9114 section 4.2.2): a character may take four. */
    @Test fun negative_aSectionIsMeasuredInOctets() =
        h3Test {
            H3Pair.open(serverSettings = http3Settings { maxFieldSectionSize = 4_096 }).useScoped { p ->
                p.client.peerSettings.first { it != null }
                launch {
                    p.server
                        .acceptRequest()
                        .respond(200)
                        .finish()
                }

                fun get(value: String) = http3Request("GET", "server.test", "/") { headers = Http3Headers.of("x" to value) }
                assertEquals(200, p.client.request(get("\u0416".repeat(1_900))).status) // 3800 octets
                assertFailsWith<Http3Exception.FieldSectionTooLarge> { p.client.request(get("\u20ac".repeat(1_900))) }
            }
        }

    /** So are the interim responses of a request, together at most the client's limit: the text would count for less. */
    @Test fun negative_interimResponsesAreMeasuredInOctets() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val client = Http3Connection.client(c, http3Settings { maxFieldSectionSize = 4_096 })
                val raw = RawPeer(s)
                raw.openControl()
                val call = async { runCatching { client.request(http3Request("GET", "server.test", "/")) } }
                val st = withTimeout(5.seconds) { s.acceptBidi() }
                // twice 3000 octets, 750 characters in 1500 of UTF-16
                val interim = listOf(":status" to "103", "x" to octets("\ud83d\ude00".repeat(750)))
                runCatching {
                    st.output.writeFully(
                        raw.headers(st.id, interim) + raw.headers(st.id, interim) + raw.headers(st.id, listOf(":status" to "200")),
                    )
                    st.output.flushAndClose()
                }
                assertFailsWith<Http3Exception.Protocol> { withTimeout(5.seconds) { call.await() }.getOrThrow() }
            }
        }
}
