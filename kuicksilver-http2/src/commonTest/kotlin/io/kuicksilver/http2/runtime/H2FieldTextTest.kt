// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalCoroutinesApi::class, InternalAPI::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.readBuffer
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.frame.Frame
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.H2
import io.kuicksilver.http2.hpack.HpackDecoder
import io.kuicksilver.http2.http2Settings
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Field values outside ASCII over HTTP/2 (RFC 9110 section 5.5: obs-text is allowed on the wire and opaque): sent as UTF-8,
 * read as UTF-8 or, where the octets are not that, as ISO-8859-1, in heads and trailers, both ways.
 */
class H2FieldTextTest {
    private val values = listOf("caf\u00e9", "\u0416", "\ud83d\ude00", "a\u010aset-cookie: b=c", "\u20ac \u0416")

    /** One char per octet, as HPACK carries a value. */
    private fun octets(text: String) =
        text
            .encodeToByteArray()
            .map { (it.toInt() and 0xff).toChar() }
            .toCharArray()
            .concatToString()

    @Test fun valuesOutsideAsciiPassBothWaysInHeadsAndTrailers() =
        runTest {
            val (client, server) = h2Pair()
            val sent = values.mapIndexed { i, v -> "x-$i" to v }
            repeat(2) {
                // the second time from the dynamic table
                val s = client.request(fields = sent)
                val r = server.requests.receive()
                assertEquals(sent, r.fields)
                r.respond(200, sent, neverIndexed = setOf("x-1"))
                r.trailers(sent, neverIndexed = setOf("x-2"))
                val head = s.response()
                assertEquals(sent, head.fields)
                assertEquals(listOf(sent[1]), head.neverIndexed)
                s.body.readBuffer()
                assertEquals(sent, s.trailers)
                s.release()
                r.release()
            }
        }

    @Test fun theOctetsOnTheWireAreUtf8() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer()
            val s = client.request(fields = values.mapIndexed { i, v -> "x-$i" to v })
            runCurrent()
            val head =
                peer.frames
                    .map { it.second }
                    .filterIsInstance<Frame.Headers>()
                    .single { it.streamId == s.id }
            val got = ArrayList<Pair<String, String>>()
            HpackDecoder().decode(head.fragment) { n, v -> got += n to v }
            assertEquals(values.map(::octets), got.filter { it.first.startsWith("x-") }.map { it.second })
            s.release()
        }

    /** Octets that are not UTF-8 reach the application one character for each, in a request and in a response. */
    @Test fun octetsThatAreNotUtf8AreReadAsLatin1() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer()
            val s = client.request()
            runCurrent()
            peer.write(peer.head(s.id, listOf(":status" to "200", "x-a" to "caf\u00e9", "x-b" to octets("caf\u00e9")), endStream = true))
            assertEquals(listOf("x-a" to "caf\u00e9", "x-b" to "caf\u00e9"), s.response().fields)
            s.release()

            val w = MemoryWire()
            val server = H2ServerConnection.start(w.toServer, w.toClient, Http2Settings.Default, backgroundScope, { w.close() }, nanos())
            val from = HandWrittenPeer(w.toClient, w.toServer, clientPreface = false, nanos())
            from.readIn(this)
            val get = listOf(":method" to "GET", ":scheme" to "https", ":authority" to "example.com", ":path" to "/")
            from.write(
                H2.PREFACE,
                FrameEncoder.settings(IntArray(0), LongArray(0)),
                from.head(1, get + ("x-a" to "\u00e9") + ("x-b" to "\u00c3\u00a9"), endStream = true),
            )
            assertEquals(listOf("x-a" to "\u00e9", "x-b" to "\u00e9"), server.requests.receive().fields)
        }

    /** A field section is measured as it is sent, in octets (RFC 9113 section 10.5.1): a character may take four. */
    @Test fun negative_aSectionIsMeasuredInOctets() =
        runTest {
            val (client, server) = h2Pair(http2Settings { maxFieldSectionSize = 4_096 })
            val ok = client.request(fields = listOf("x" to "\u0416".repeat(1_900))) // 3800 octets
            server.requests.receive()
            assertTrue(client.isUsable)
            assertTrue(client.tryReserve())
            assertFailsWith<Throwable> {
                client.open("GET", "https", "example.com", "/", listOf("x" to "\u20ac".repeat(1_900)), endStream = true)
            }
            assertTrue(client.isUsable)
            ok.release()
        }
}
