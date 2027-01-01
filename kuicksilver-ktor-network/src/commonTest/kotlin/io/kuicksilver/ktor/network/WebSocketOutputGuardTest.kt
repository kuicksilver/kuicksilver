// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.writeFully
import io.ktor.websocket.CloseReason
import io.ktor.websocket.Frame
import io.ktor.websocket.RawWebSocket
import io.ktor.websocket.WebSocketChannelsConfig
import io.ktor.websocket.close
import io.kuicksilver.ktor.network.WsTestFrames.Wire
import io.kuicksilver.ktor.network.WsTestFrames.bytes
import io.kuicksilver.ktor.network.WsTestFrames.close
import io.kuicksilver.ktor.network.WsTestFrames.frame
import io.kuicksilver.ktor.network.WsTestFrames.frames
import io.kuicksilver.ktor.network.websocket.MessageDeflater
import io.kuicksilver.ktor.network.websocket.MessageInflater
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The engines' check of the frames they send (RFC 6455 sections 5.1, 5.3, 5.4 and 7.4): every client frame masked with a
 * fresh key from OpenSSL's CSPRNG, no server frame masked, the non-first fragments of a message sent as continuations,
 * and no Close frame with a code an endpoint must not send.
 */
class WebSocketOutputGuardTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** What [write] wrote through the guard, as frames on the wire. */
    private suspend fun CoroutineScope.sent(
        masking: Boolean,
        checkText: Boolean = true,
        compression: SentCompression = SentCompression.Checked,
        write: suspend (io.ktor.utils.io.ByteWriteChannel) -> Unit,
    ): List<Wire> {
        val wire = ByteChannel()
        val guarded = guardWebSocketOutput(wire, masking, checkText, compression)
        launch {
            write(guarded)
            guarded.flushAndClose()
        }
        return frames(wire as ByteReadChannel)
    }

    /** RFC 6455 section 5.3: the client masks every frame, each with its own key; Ktor's own key (or none) is replaced. */
    @Test fun negative_clientFramesGetFreshMaskingKeys() =
        runTest {
            val ktorKey = bytes(1, 2, 3, 4)
            val out =
                sent(masking = true) { w ->
                    repeat(64) { w.writeFully(frame(0x82, bytes(it, 0x55), ktorKey)) }
                    w.writeFully(frame(0x81, "unmasked by Ktor".encodeToByteArray()))
                    w.flush()
                }
            assertEquals(65, out.size)
            assertTrue(out.all { it.mask != null }, "every frame masked")
            assertEquals(65, out.map { it.mask!!.toList() }.toSet().size, "a new key for every frame")
            assertTrue(out.none { it.mask!!.contentEquals(ktorKey) }, "never Ktor's key")
            out.take(64).forEachIndexed { i, f -> assertContentEquals(bytes(i, 0x55), f.payload) }
            assertEquals("unmasked by Ktor", out.last().payload.decodeToString())
        }

    /** RFC 6455 section 5.1: a server never masks, whatever Ktor's `masking` says. */
    @Test fun negative_serverFramesAreNeverMasked() =
        runTest {
            val out = sent(masking = false) { w -> w.writeFully(frame(0x81, "hi".encodeToByteArray(), bytes(9, 8, 7, 6))) }
            assertNull(out.single().mask)
            assertEquals("hi", out.single().payload.decodeToString())
        }

    /**
     * RFC 6455 section 5.4: the frames after the first of a fragmented message have opcode 0. Ktor's common (Kotlin/Native)
     * writer gives every fragment the message's opcode; a Ping between fragments keeps its own.
     */
    @Test fun negative_laterFragmentsAreSentAsContinuations() =
        runTest {
            val out =
                sent(masking = true) { w ->
                    w.writeFully(frame(0x01, bytes(0x61)))
                    w.writeFully(frame(0x89, bytes(1)))
                    w.writeFully(frame(0x01, bytes(0x62)))
                    w.writeFully(frame(0x81, bytes(0x63)))
                    w.writeFully(frame(0x82, bytes(0x64)))
                }
            assertEquals(listOf(0x01, 0x89, 0x00, 0x80, 0x82), out.map { it.b0 })
        }

    /** The same through Ktor's own raw session, whatever its platform's writer does with fragments and masking. */
    @Test fun ktorRawSessionThroughTheGuard() =
        runTest {
            val wire = ByteChannel()
            val job = Job()
            val ws =
                RawWebSocket(
                    ByteChannel(),
                    guardWebSocketOutput(wire, masking = true),
                    masking = false,
                    coroutineContext =
                        coroutineContext + job,
                )
            ws.outgoing.send(Frame.Text(false, "ab".encodeToByteArray()))
            ws.outgoing.send(Frame.Text(true, "cd".encodeToByteArray()))
            ws.close(CloseReason(CloseReason.Codes.NORMAL, "done"))
            val out = frames(wire)
            job.cancel()
            assertEquals(listOf(0x01, 0x80, 0x88), out.map { it.b0 })
            assertTrue(out.all { it.mask != null })
            assertEquals("abcd", (out[0].payload + out[1].payload).decodeToString())
            assertEquals(1000, out[2].closeCode)
        }

    /**
     * RFC 6455 section 7.4.1: 1005, 1006 and 1015 MUST NOT be set as a status code in a Close frame; nor is a code of no
     * use (0-999, section 7.4.2) or one the peer would refuse. Such a Close goes out without a body ("no status code").
     */
    @Test fun negative_closeWithAForbiddenCodeGoesOutWithoutABody() =
        runTest {
            for (code in listOf(1005, 1006, 1015, 999, 1004, 5000)) {
                val out = sent(masking = false) { w -> w.writeFully(close(code, "x".encodeToByteArray())) }
                assertTrue(out.single().payload.isEmpty(), "code $code")
            }
            val ok = sent(masking = true) { w -> w.writeFully(close(4000, "app".encodeToByteArray(), bytes(5, 5, 5, 5))) }
            assertEquals(4000, ok.single().closeCode)
            assertEquals("app", ok.single().closeReason.decodeToString())
            assertNotNull(ok.single().mask)
        }

    /**
     * RFC 6455 section 5.5.1: "After sending a Close frame, the application MUST NOT send any more data frames". Data frames
     * written after this side's Close are discarded, whatever their size and however they are split across flushes, and
     * the write does not fail; a Ping still passes. The guard's onClose runs once, at the first Close.
     */
    @Test fun negative_dataFramesAfterTheOwnCloseAreDiscarded() =
        runTest {
            for (masking in listOf(false, true)) {
                var closes = 0
                val wire = ByteChannel()
                val guarded = guardWebSocketOutput(wire, masking, onClose = { closes++ })
                launch {
                    guarded.writeFully(frame(0x81, "before".encodeToByteArray()))
                    guarded.writeFully(close(1000))
                    guarded.flush()
                    guarded.writeFully(frame(0x82, ByteArray(300_000) { 7 }))
                    guarded.flush()
                    val split = frame(0x01, "after".encodeToByteArray())
                    guarded.writeFully(split, 0, 3)
                    guarded.flush()
                    guarded.writeFully(split, 3, split.size - 3)
                    guarded.writeFully(frame(0x80, "!".encodeToByteArray()))
                    guarded.writeFully(frame(0x89, "ping".encodeToByteArray()))
                    guarded.writeFully(frame(0x82, ByteArray(0)))
                    guarded.flushAndClose()
                }
                val out = frames(wire as ByteReadChannel)
                assertEquals(listOf(0x81, 0x88, 0x89), out.map { it.b0 }, "masking $masking")
                assertEquals("before", out[0].payload.decodeToString())
                assertEquals("ping", out[2].payload.decodeToString())
                assertEquals(1, closes)
            }
        }

    /** RFC 6455 section 5.5.1: a reason is UTF-8; a Close whose reason is not keeps its code and loses the reason. */
    @Test fun negative_closeReasonNotUtf8IsDropped() =
        runTest {
            val out = sent(masking = false) { w -> w.writeFully(close(1000, bytes(0xC0, 0xAF))) }
            assertEquals(1000, out.single().closeCode)
            assertTrue(out.single().closeReason.isEmpty())
        }

    /**
     * RFC 6455 section 5.6: a text message MUST be UTF-8 as a whole. One that is not (here split across fragments) is not
     * sent whole: the write fails and the connection is cancelled; a valid text and a binary with the same bytes pass.
     */
    @Test fun negative_textThatIsNotUtf8IsNotSent() =
        runTest {
            val wire = ByteChannel()
            val guarded = guardWebSocketOutput(wire, masking = true)
            guarded.writeFully(frame(0x01, bytes(0x61, 0xE2)) + frame(0x80, bytes(0x41)))
            val e = assertFails { guarded.flush() }
            assertTrue(e is io.ktor.websocket.ProtocolViolationException, e.toString())
            assertNotNull(wire.closedCause, "the connection is cancelled")
            guarded.flushAndClose() // what Ktor's writer does after a failure: nothing more

            val ok = sent(masking = true) { w -> w.writeFully(frame(0x81, "€".encodeToByteArray()) + frame(0x82, bytes(0xC0, 0xAF))) }
            assertEquals(listOf(0x81, 0x82), ok.map { it.b0 })
        }

    /** A frame written in pieces across flushes (Ktor's JVM writer flushes when its buffer is full) is handed on whole. */
    @Test fun frameSplitAcrossFlushes() =
        runTest {
            val bytes = frame(0x82, ByteArray(70_000) { it.toByte() })
            val out =
                sent(masking = true) { w ->
                    var at = 0
                    for (piece in listOf(1, 1, 3, 5, 1000, 69_000, bytes.size)) {
                        val end = minOf(piece + at, bytes.size)
                        w.writeFully(bytes, at, end)
                        w.flush()
                        at = end
                    }
                }
            assertContentEquals(ByteArray(70_000) { it.toByte() }, out.single().payload)
        }

    /**
     * An application's own extension (no RSV bit, `checkText` false from the handshake) may carry any payload in a text
     * frame: the guard does not check it, as the input guard does not.
     */
    @Test fun textOfAnApplicationExtensionIsNotChecked() =
        runTest {
            val out = sent(masking = true, checkText = false) { w -> w.writeFully(frame(0x81, bytes(0xC0, 0xAF))) }
            assertContentEquals(bytes(0xC0, 0xAF), out.single().payload)
        }

    /**
     * RFC 7692 section 6 with an extension that does not check what it compresses (Ktor's `WebSocketDeflateExtension`,
     * which sets RSV1 on every frame it compresses): each compressed frame is inflated on the side, the window kept
     * across messages, and a message that is not UTF-8 is not sent whole.
     */
    @Test fun negative_compressedTextOfAnotherExtensionIsChecked() =
        runTest {
            // a stored block, then the 0x00 a sync flush leaves once its 0x00 0x00 0xff 0xff is removed (RFC 7692 section 7.2.1)
            val stored = { data: ByteArray -> bytes(0x00, data.size, 0, data.size.inv() and 0xff, 0xff) + data + bytes(0x00) }
            val ok =
                sent(masking = true, compression = SentCompression.PerMessage) { w ->
                    w.writeFully(frame(0xC1, stored("caf".encodeToByteArray())))
                    w.writeFully(frame(0xC1, stored(bytes(0xC3, 0xA9))))
                }
            assertEquals(2, ok.size, "valid compressed text passes")
            val wire = ByteChannel()
            val guarded = guardWebSocketOutput(wire, masking = true, compression = SentCompression.PerFrame)
            guarded.writeFully(frame(0xC1, stored(bytes(0xC0, 0xAF))))
            assertFails { guarded.flush() }
            assertNotNull(wire.closedCause)
            guarded.flushAndClose()
        }

    /** Frames written one byte per flush (headers, keys and payloads split anywhere) come out as written whole. */
    @Test fun outputWrittenByteByByte() =
        runTest {
            val input =
                frame(0x01, bytes(0x61, 0xE2), bytes(1, 2, 3, 4)) + frame(0x89, bytes(9)) + frame(0x81, bytes(0x82, 0xAC)) +
                    frame(0x82, ByteArray(300) { it.toByte() }) + close(1000, "ok".encodeToByteArray())
            val out =
                sent(masking = true) { w ->
                    for (b in input) {
                        w.writeFully(byteArrayOf(b))
                        w.flush()
                    }
                }
            assertEquals(listOf(0x01, 0x89, 0x80, 0x82, 0x88), out.map { it.b0 })
            assertEquals("a\u20ac", (out[0].payload + out[2].payload).decodeToString())
            assertContentEquals(ByteArray(300) { it.toByte() }, out[3].payload)
            assertEquals(1000, out[4].closeCode)
        }

    /** Data compressed as Ktor's `WebSocketDeflateExtension` does: each part on its own, sync-flushed, tail removed. */
    private fun ktorStyle(parts: List<ByteArray>): List<ByteArray> {
        val d = MessageDeflater(6, 15, noContextTakeover = false)
        return parts.map { d.compress(it, fin = true) }.also { d.close() }
    }

    /** What [payload] (a whole message's compressed data, its tail removed) inflates to. */
    private fun inflate(payload: ByteArray): ByteArray {
        val i = MessageInflater(noContextTakeover = false, maxMessageSize = 1L shl 20)
        val o = ByteArray(1 shl 16)
        var out = ByteArray(0)
        i.input(payload, 0, payload.size)
        while (true) {
            val n = i.read(o, 0, o.size)
            if (n == 0) break
            out += o.copyOf(n)
        }
        i.endOfMessage()
        while (true) {
            val n = i.read(o, 0, o.size)
            if (n == 0) break
            out += o.copyOf(n)
        }
        i.close()
        return out
    }

    /**
     * RFC 7692 section 6.1 with Ktor's extension, which sets RSV1 on every fragment and compresses each on its own: the
     * message goes out as an RFC 7692 one, RSV1 on the first frame only, the non-final frames with their 0x00 0x00 0xff
     * 0xff back, and the payloads together inflate to the message.
     */
    @Test fun negative_ktorStyleFragmentedMessageIsMadeRfc7692() =
        runTest {
            val parts = listOf("caf".encodeToByteArray(), byteArrayOf(0xC3.toByte()), byteArrayOf(0xA9.toByte(), 0x21))
            val data = ktorStyle(parts)
            val out =
                sent(masking = true, compression = SentCompression.PerFrame) { w ->
                    w.writeFully(frame(0x41, data[0]))
                    w.writeFully(frame(0x89, bytes(1)))
                    w.writeFully(frame(0x40, data[1]))
                    w.writeFully(frame(0xC0, data[2]))
                }
            assertEquals(listOf(0x41, 0x89, 0x00, 0x80), out.map { it.b0 })
            val message = out.filter { it.opcode != 9 }.fold(ByteArray(0)) { a, f -> a + f.payload }
            assertEquals("caf\u00e9!", inflate(message).decodeToString())
        }

    /**
     * The frames [input] makes through a guard that refuses them at a frame boundary: the write fails, and the
     * connection is failed as RFC 6455 section 7.1.7 asks, a Close with 1011 and the end of the output (no reset), and
     * nothing after the Close (section 5.5.1).
     */
    private suspend fun refusedAtABoundary(
        input: ByteArray,
        masking: Boolean,
        compression: SentCompression,
    ): List<Wire> {
        val wire = ByteChannel()
        val guarded = guardWebSocketOutput(wire, masking, compression = compression)
        guarded.writeFully(input)
        val e = assertFails { guarded.flush() }
        assertTrue(e is io.ktor.websocket.ProtocolViolationException, e.toString())
        assertFails { guarded.writeFully(frame(0x81, bytes(0x61))).also { guarded.flush() } }
        guarded.flushAndClose()
        val out = frames(wire)
        assertNull(wire.closedCause, "the output ends with a FIN, not a reset")
        assertEquals(0x88, out.last().b0)
        assertEquals(1011, out.last().closeCode)
        assertEquals(masking, out.last().mask != null, "masked on the client only")
        return out
    }

    /** A fragment Ktor's extension left uncompressed inside a compressed message cannot be sent as RFC 7692 wants. */
    @Test fun negative_uncompressedFragmentInsideAKtorStyleMessageIsRefused() =
        runTest {
            val data = ktorStyle(listOf("ab".encodeToByteArray()))
            val out = refusedAtABoundary(frame(0x41, data[0]) + frame(0x80, "cd".encodeToByteArray()), true, SentCompression.PerFrame)
            assertEquals(listOf(0x41, 0x88), out.map { it.b0 }, "the refused fragment never goes out")
        }

    /** RFC 7692 section 6.1: an RFC 7692 sender's RSV1 on a continuation is refused before that frame goes out. */
    @Test fun negative_rsv1OnAContinuationIsRefused() =
        runTest {
            val out = refusedAtABoundary(frame(0x42, bytes(0x00)) + frame(0xC0, bytes(0x00)), false, SentCompression.PerMessage)
            assertEquals(listOf(0x42, 0x88), out.map { it.b0 })
        }

    /**
     * RFC 6455 section 5.6: "the whole message MUST contain valid UTF-8". A text message whose last frame ends inside a
     * character is caught before that frame's last bytes leave: the peer never receives the message whole (the frame
     * is cut and the connection reset, its header being out).
     */
    @Test fun negative_textEndingInsideACharacterNeverArrivesWhole() =
        runTest {
            val wire = RecordingOutput()
            val guarded = guardWebSocketOutput(wire, masking = true)
            guarded.writeFully(frame(0x01, bytes(0x61)) + frame(0x80, bytes(0x62, 0xE2)))
            assertFails { guarded.flush() }
            assertNotNull(wire.closedCause, "reset inside the frame")
            val first = 2 + 4 + 1 // the header, the key, the payload
            assertEquals(0x01, wire.byteAt(0), "the first frame went out")
            assertCutFrame(wire, at = first, b0 = 0x80, length = 2, masked = true)
        }

    /** The same for a compressed text message: its decompression ends before its last compressed piece leaves. */
    @Test fun negative_compressedTextEndingInsideACharacterNeverArrivesWhole() =
        runTest {
            val d = MessageDeflater(6, 15, noContextTakeover = false)
            val data = d.compress(bytes(0x61, 0xE2), fin = true)
            d.close()
            val wire = RecordingOutput()
            val guarded = guardWebSocketOutput(wire, masking = false, compression = SentCompression.PerMessage)
            guarded.writeFully(frame(0xC1, data))
            assertFails { guarded.flush() }
            assertNotNull(wire.closedCause, "reset inside the frame")
            assertCutFrame(wire, at = 0, b0 = 0xC1, length = data.size, masked = false)
        }

    /** The last frame on [wire] starts [at] with [b0] and announces [length] payload bytes, of which not all went out. */
    private fun assertCutFrame(
        wire: RecordingOutput,
        at: Int,
        b0: Int,
        length: Int,
        masked: Boolean,
    ) {
        assertEquals(b0, wire.byteAt(at))
        assertEquals((if (masked) 0x80 else 0) or length, wire.byteAt(at + 1), "the length the frame announces")
        val payload = wire.handedOn - at - 2 - (if (masked) 4 else 0)
        assertTrue(payload in 0 until length, "$payload of $length payload bytes went out: the message never arrives whole")
    }

    /** An empty last frame of a text message that ends inside a character is refused before its header: Close 1011. */
    @Test fun negative_emptyLastFrameOfInvalidTextClosesWith1011() =
        runTest {
            val out = refusedAtABoundary(frame(0x01, bytes(0x61, 0xE2)) + frame(0x80, ByteArray(0)), true, SentCompression.Checked)
            assertEquals(listOf(0x01, 0x88), out.map { it.b0 }, "the message is never completed")
        }

    /**
     * An RFC 7692 sender's fragmented message (RSV1 on the first frame, one stream): its compressed continuations are
     * inflated with the message, not read as plain text; a character split across fragments passes, invalid text not.
     */
    @Test fun rfc7692FragmentedMessageIsInflatedAsOneStream() =
        runTest {
            val d = MessageDeflater(6, 15, noContextTakeover = false)
            val first = d.compress("caf".encodeToByteArray() + byteArrayOf(0xC3.toByte()), fin = false)
            val last = d.compress(byteArrayOf(0xA9.toByte()), fin = true)
            val bad = d.compress(byteArrayOf(0xC0.toByte(), 0xAF.toByte()), fin = true)
            d.close()
            val out =
                sent(masking = false, compression = SentCompression.PerMessage) { w ->
                    w.writeFully(frame(0x41, first) + frame(0x80, last))
                }
            assertEquals(listOf(0x41, 0x80), out.map { it.b0 }, "passes unchanged")
            assertEquals("caf\u00e9", inflate(out[0].payload + out[1].payload).decodeToString())
            val wire = ByteChannel()
            val guarded = guardWebSocketOutput(wire, masking = false, compression = SentCompression.PerMessage)
            guarded.writeFully(frame(0x41, first) + frame(0x80, last) + frame(0xC1, bad))
            assertFails { guarded.flush() }
        }

    /** The two ways another permessage-deflate implementation frames what it compresses: Ktor's extension, and an RFC 7692 one. */
    private val otherCompression = listOf(SentCompression.PerFrame, SentCompression.PerMessage)

    /**
     * RFC 7692 section 7.2.2: a message is decompressed with "the LZ77 sliding window used to process the last compressed
     * message", whatever its type. One compressor for text and binary messages (Ktor's extension, its default context
     * takeover): a text that refers back into a binary message, and the texts after it, pass as they are.
     */
    @Test fun compressedTextMayReferBackIntoABinaryMessage() =
        runTest {
            fun json(
                x: Int,
                y: Int,
            ) = "{\"type\":\"position\",\"x\":$x,\"y\":$y}".encodeToByteArray()
            // unrelated bytes, which move the texts' own back references further away
            val noise = ByteArray(1000) { (it * it * 31 + it / 7).toByte() }
            val orders =
                listOf(
                    listOf(0xC2 to json(10, 20), 0xC1 to json(11, 25), 0xC1 to json(12, 30)),
                    listOf(0xC1 to json(10, 20), 0xC2 to noise, 0xC1 to json(11, 25), 0xC1 to json(12, 30)),
                )
            for (compression in otherCompression) {
                for (messages in orders) {
                    val data = ktorStyle(messages.map { it.second })
                    val out =
                        sent(masking = true, compression = compression) { w ->
                            messages.forEachIndexed { i, m -> w.writeFully(frame(m.first, data[i])) }
                        }
                    assertEquals(messages.map { it.first }, out.map { it.b0 }, "$compression")
                    out.forEachIndexed { i, f -> assertContentEquals(data[i], f.payload, "$compression, message $i") }
                }
            }
        }

    /**
     * The side check reads the bytes the peer will read: a back reference over a binary message, read in a window without
     * it, gave other text, whose cut characters made a valid message look like no UTF-8.
     */
    @Test fun validCompressedTextAfterABinaryMessageIsNotRefused() =
        runTest {
            for (compression in otherCompression) {
                for (pad in 0..8) {
                    val texts = "\u041f\u0440\u0438\u0432\u0435\u0442, \u043c\u0438\u0440! ".repeat(3) + "x".repeat(pad)
                    val messages =
                        listOf(
                            0xC1 to texts.encodeToByteArray(),
                            0xC2 to "{\"type\":\"position\",\"x\":10}".encodeToByteArray(),
                            0xC1 to "{\"type\":\"position\",\"x\":11}".encodeToByteArray(),
                        )
                    val data = ktorStyle(messages.map { it.second })
                    val out =
                        sent(masking = false, compression = compression) { w ->
                            messages.forEachIndexed { i, m -> w.writeFully(frame(m.first, data[i])) }
                        }
                    assertEquals(messages.map { it.first }, out.map { it.b0 }, "$compression, pad $pad")
                }
            }
        }

    /**
     * A compressed binary message in fragments, one with another extension's RSV2, and one whose last fragment is empty
     * keep the window too; a text after them that is not UTF-8 is still refused.
     */
    @Test fun negative_compressedTextAfterBinaryMessagesIsStillChecked() =
        runTest {
            for (compression in otherCompression) {
                val rsv1 = if (compression == SentCompression.PerFrame) WS_RSV1 else 0
                val d = MessageDeflater(6, 15, noContextTakeover = false)
                val perFrame = compression == SentCompression.PerFrame
                val word = "abcdefghijklmnop".encodeToByteArray()
                val first = d.compress(word + word, fin = perFrame)
                val last = d.compress(word + bytes(1), fin = true)
                val marked = d.compress(word + bytes(2), fin = true)
                val good = d.compress(word + "\u20ac".encodeToByteArray(), fin = true)
                val bad = d.compress(word + bytes(0xC0, 0xAF), fin = true)
                d.close()
                val before =
                    frame(0x42, first) + frame(0x89, bytes(9)) + frame(0x80 or rsv1, last) + frame(0xE2, marked) + frame(0xC1, good)
                val out = sent(masking = true, compression = compression) { w -> w.writeFully(before) }
                assertEquals(listOf(0x42, 0x89, 0x80, 0xE2, 0xC1), out.map { it.b0 }, "$compression")
                val wire = ByteChannel()
                val guarded = guardWebSocketOutput(wire, masking = true, compression = compression)
                guarded.writeFully(before + frame(0xC1, bad))
                val e = assertFails { guarded.flush() }
                assertTrue(e is io.ktor.websocket.ProtocolViolationException, "$compression: $e")
                assertNotNull(wire.closedCause, "$compression: reset inside the frame")
            }
        }

    /**
     * Data that does not inflate is the extension's matter and passes; its window is unknown from then on, so nothing the
     * extension compresses later is judged by it, and no later message fails on what the inflater was left with.
     */
    @Test fun messagesAfterOneThatDoesNotInflatePass() =
        runTest {
            val afterTheFinalBlock = bytes(0x01, 1, 0, 0xfe, 0xff, 0x61, 0x62, 0x63) // a final stored block "a", then 2 bytes more
            for (compression in otherCompression) {
                for (broken in listOf(bytes(0xff, 0xff, 0xff, 0xff, 0xff), afterTheFinalBlock, ByteArray(0))) {
                    for (opcode in listOf(0xC1, 0xC2)) {
                        val good = ktorStyle(List(3) { "text $it".encodeToByteArray() })
                        val out =
                            sent(masking = true, compression = compression) { w ->
                                w.writeFully(frame(0xC1, good[0]) + frame(opcode, broken) + frame(0xC1, good[1]) + frame(0xC1, good[2]))
                            }
                        assertEquals(listOf(0xC1, opcode, 0xC1, 0xC1), out.map { it.b0 }, "$compression, $opcode, ${broken.toList()}")
                    }
                }
            }
        }

    /** Uncompressed text is checked as before once a compressed message did not inflate. */
    @Test fun negative_plainTextIsCheckedAfterACompressedMessageThatDoesNotInflate() =
        runTest {
            val wire = ByteChannel()
            val guarded = guardWebSocketOutput(wire, masking = false, compression = SentCompression.PerFrame)
            guarded.writeFully(frame(0xC2, bytes(0xff, 0xff, 0xff)) + frame(0x81, bytes(0xC0, 0xAF)))
            assertFails { guarded.flush() }
            assertNotNull(wire.closedCause)
        }

    /** This library's PerMessageDeflate checks before it compresses: its compressed continuations pass untouched. */
    @Test fun ownDeflateMessagesPassAsTheyAre() =
        runTest {
            val first = bytes(0x12, 0x34)
            val out = sent(masking = false) { w -> w.writeFully(frame(0x41, first) + frame(0x80, bytes(0xC0, 0xAF))) }
            assertEquals(listOf(0x41, 0x80), out.map { it.b0 })
            assertContentEquals(bytes(0xC0, 0xAF), out[1].payload)
        }

    /**
     * A writer cancelled while the Close's header waits for room (a peer that does not read): the header is queued, its
     * body is not, so the guard is inside a frame. Before, the header went to the output before the guard counted the
     * frame as started, the guard read as at a frame boundary, and an engine closed the stream cleanly after a cut Close.
     */
    @Test fun negative_aCloseCutInsideItsHeaderIsNotAtAFrameBoundary() =
        runTest {
            val stalled = kotlinx.coroutines.CompletableDeferred<Unit>()
            val wire = StallingOutput(stalled)
            val guarded = guardWebSocketOutput(wire, masking = true)
            val writer =
                launch {
                    guarded.writeFully(close(4000, "bye".encodeToByteArray()))
                    guarded.flushAndClose()
                }
            stalled.await()
            writer.cancel()
            writer.join()
            assertTrue(wire.queued > 0, "the Close's header was handed on")
            assertEquals(false, guarded.isAtWebSocketFrameBoundary(), "a cut Close is not at a frame boundary")
        }

    /**
     * Ktor's `WebSocketWriter` ends its channel with `flushAndClose()` in a `finally`, also when it was cancelled inside a
     * frame: the guard then resets the output (cancels it) instead of closing it, client and server, so the peer never
     * reads the cut frame followed by a clean end (a FIN, END_STREAM). Before, the close went through and the transport
     * ended in order after part of a frame. A writer that ends between frames still closes the output in order.
     */
    @Test fun negative_aWriterThatEndsInsideAFrameResetsTheOutput() =
        runTest {
            for (masking in listOf(true, false)) {
                val wire = ByteChannel()
                val guarded = guardWebSocketOutput(wire, masking)
                val whole = frame(0x82, ByteArray(100))
                guarded.writeFully(whole.copyOf(2 + 10)) // the header and 10 of the 100 payload bytes
                guarded.flushAndClose()
                val cause = wire.closedCause
                assertNotNull(cause, "masking $masking: the output is reset, not closed")
                assertTrue(cause !is kotlinx.coroutines.CancellationException, "masking $masking: a failure, not a cancellation: $cause")
            }
            val wire = ByteChannel()
            val guarded = guardWebSocketOutput(wire, masking = false)
            launch {
                guarded.writeFully(frame(0x82, ByteArray(100)))
                guarded.flushAndClose()
            }
            assertEquals(listOf(0x82), frames(wire as ByteReadChannel).map { it.b0 })
            assertNull(wire.closedCause, "a writer that ends between frames closes the output in order")
        }

    /**
     * A writer cancelled while the 0x00 0x00 0xff 0xff tail of a compressed non-final frame (permessage-deflate per frame,
     * RFC 7692 section 7.2.1) waits for room: the header and the payload are queued, the tail is not all, so the frame is
     * cut. Before, the payload's end counted as the frame's end before the tail was handed on, and the guard read as at a
     * frame boundary.
     */
    @Test fun negative_aFrameCutInsideItsTailIsNotAtAFrameBoundary() =
        runTest {
            val stalled = kotlinx.coroutines.CompletableDeferred<Unit>()
            val payload = bytes(1, 2, 3)
            // a 2-byte header (unmasked, length 3 + 4), the payload, then the tail: the flush after the tail stalls
            val wire = StallingOutput(stalled, stallAt = 2L + payload.size + 4)
            val guarded = guardWebSocketOutput(wire, masking = false, checkText = false, compression = SentCompression.PerFrame)
            val writer =
                launch {
                    guarded.writeFully(frame(0x42, payload)) // binary, RSV1, not the last frame: its tail goes back on
                    guarded.flush()
                }
            stalled.await()
            writer.cancel()
            writer.join()
            assertEquals(2L + payload.size + 4, wire.queued, "the header, the payload and the tail were handed on")
            assertEquals(false, guarded.isAtWebSocketFrameBoundary(), "a frame cut inside its tail is not at a frame boundary")
        }

    /**
     * An output that keeps every byte handed to it, also once it is cancelled: ktor's `ByteChannel` throws the cause from
     * then on instead of what it holds, so it cannot show what went out before a reset.
     */
    @OptIn(io.ktor.utils.io.InternalAPI::class)
    private class RecordingOutput : io.ktor.utils.io.ByteWriteChannel {
        private val buffer = kotlinx.io.Buffer()
        val handedOn: Int get() = buffer.size.toInt()

        /** The byte at [i], or -1 when no more than [i] bytes were handed on. */
        fun byteAt(i: Int): Int = if (i < buffer.size) buffer[i.toLong()].toInt() and 0xff else -1

        override var closedCause: Throwable? = null
            private set
        override val autoFlush: Boolean get() = true
        override val isClosedForWrite: Boolean get() = closedCause != null
        override val writeBuffer: kotlinx.io.Sink get() = buffer

        override suspend fun flush() {}

        override suspend fun flushAndClose() {}

        override fun cancel(cause: Throwable?) {
            closedCause = cause ?: kotlinx.io.IOException("cancelled without a cause")
        }
    }

    /**
     * An output that takes writes into its buffer; a flush once it holds [stallAt] bytes or more completes [stalled] and
     * waits for good, an earlier one returns.
     */
    @OptIn(io.ktor.utils.io.InternalAPI::class)
    private class StallingOutput(
        private val stalled: kotlinx.coroutines.CompletableDeferred<Unit>,
        private val stallAt: Long = 0,
    ) : io.ktor.utils.io.ByteWriteChannel {
        private val buffer = kotlinx.io.Buffer()
        val queued: Long get() = buffer.size
        override val autoFlush: Boolean get() = true
        override val isClosedForWrite: Boolean get() = false
        override val closedCause: Throwable? get() = null
        override val writeBuffer: kotlinx.io.Sink get() = buffer

        override suspend fun flush() {
            if (buffer.size < stallAt) return
            stalled.complete(Unit)
            kotlinx.coroutines.awaitCancellation()
        }

        override suspend fun flushAndClose() {
            flush()
        }

        override fun cancel(cause: Throwable?) {}
    }

    /** How the output of [negative_aFlushEndsWhenTheOutputFails] ends under the writer. */
    private enum class Loss { InsideAFrame, BetweenFrames, WithoutACause, Refused }

    /**
     * A session's `flush()` ends when its frames cannot go out, and what the peer sent before is still read, its Close
     * among it. Ktor's JVM writer has taken the request off its queue by then and drops it with the failed write, so the
     * caller waited for ever, and so did the end of the session. (On Kotlin/Native Ktor completes the request itself: there
     * this shows only that nothing received is lost.)
     */
    @Test fun negative_aFlushEndsWhenTheOutputFails() =
        runTest {
            for ((loss, failsItsEnd) in Loss.entries.flatMap { listOf(it to true, it to false) }) {
                val wire = OutputFailingInAFlush(failsItsEnd)
                val failures = mutableListOf<Throwable>()
                val job = Job()
                val fromPeer = ByteChannel()
                val context = coroutineContext.minusKey(Job) + job + CoroutineExceptionHandler { _, e -> failures += e }
                val pongs = WebSocketPongs()
                val session =
                    RawWebSocket(
                        guardWebSocketInput(fromPeer, 0, untilClose = true, peerMasks = false, context = context, pongs = pongs),
                        guardWebSocketOutput(wire, masking = true, pongs = pongs, onFailure = { failures += it }),
                        coroutineContext = context,
                    )
                // the request is queued before the writer starts, so it takes the request with the frame; a frame larger than
                // the writer hands on between two flushes of its own then holds it inside that frame
                when (loss) {
                    Loss.InsideAFrame, Loss.WithoutACause -> session.send(Frame.Binary(true, ByteArray(4 * 1024 * 1024)))
                    Loss.BetweenFrames -> session.send(Frame.Binary(true, ByteArray(100)))
                    Loss.Refused -> session.send(Frame.Text(true, bytes(0xC3, 0x28)))
                }
                val flush = launch(start = CoroutineStart.UNDISPATCHED) { session.flush() }
                testScheduler.advanceUntilIdle()
                if (loss != Loss.Refused) assertTrue(flush.isActive, "$loss, failsItsEnd $failsItsEnd: the flush waits for the output")
                wire.lost.complete(if (loss == Loss.WithoutACause) null else kotlinx.io.IOException("the connection was lost"))
                testScheduler.runCurrent()
                val flushed = flush.isCompleted
                // what was on its way when the output failed
                fromPeer.writeFully(frame(0x82, bytes(1)) + frame(0x82, bytes(2)) + close(1011))
                fromPeer.flushAndClose()
                val received = session.incoming.toList().map { it.data.toList() }
                testScheduler.advanceUntilIdle()
                // the session given to the engines is over by itself: nothing it waits for is left
                val left = job.children.count { !it.isCompleted }
                job.cancel()
                assertTrue(flushed, "$loss, failsItsEnd $failsItsEnd: the flush waits for a session whose output is gone")
                assertEquals(
                    listOf<List<Byte>>(listOf(1), listOf(2), listOf(3, 0xF3.toByte())),
                    received,
                    "$loss, failsItsEnd $failsItsEnd: received",
                )
                assertEquals(0, left, "$loss, failsItsEnd $failsItsEnd: the session never ends")
                // once; the writer's end does not fail for what was known before it: a cut frame, a refusal
                if (loss == Loss.BetweenFrames && failsItsEnd) assertEquals(1, failures.size, "$loss: $failures")
                assertTrue(failures.size <= 1, "$loss, failsItsEnd $failsItsEnd: $failures")
            }
        }

    /**
     * An output that fails beside an input that goes on (a peer that stopped reading, RFC 9114 section 4.1) ends the session
     * with the failure once the close wait passed: nothing else would.
     */
    @Test fun negative_aDeadOutputBesideALiveInputEndsTheSession() =
        runTest {
            val wire = OutputFailingInAFlush(failsItsEnd = true)
            val failures = mutableListOf<Throwable>()
            val reported = mutableListOf<Throwable>()
            val job = Job()
            val context = coroutineContext.minusKey(Job) + job + CoroutineExceptionHandler { _, e -> failures += e }
            val pongs = WebSocketPongs()
            val session =
                RawWebSocket(
                    guardWebSocketInput(ByteChannel(), 0, untilClose = true, peerMasks = false, context = context, pongs = pongs),
                    guardWebSocketOutput(wire, masking = true, pongs = pongs, onFailure = { reported += it }),
                    coroutineContext = context,
                )
            session.send(Frame.Binary(true, ByteArray(100)))
            wire.lost.complete(kotlinx.io.IOException("the peer stopped reading"))
            testScheduler.advanceTimeBy(WebSocketPongs.DEFAULT_CLOSE_WAIT)
            assertTrue(job.isActive, "the input has the close wait")
            testScheduler.advanceUntilIdle()
            assertTrue(job.isCancelled, "the session goes on without an output")
            assertEquals(1, failures.size)
            assertEquals(0, reported.size, "reported by the session's own failure, once")
        }

    /**
     * An application that reads late, its bounded queue full, gets the messages and the peer's Close that the input guard had
     * read, however long it takes: after a lost output just as after an orderly end, and until it reads, closes or cancels,
     * the session stays. (A backlog the guard could not read to its end within the close wait, because the queue held it up,
     * goes with a lost output.)
     */
    @OptIn(io.ktor.utils.io.InternalAPI::class) // WebSocketChannelsConfig's constructor
    @Test
    fun aLateReaderOfABoundedQueueGetsAllThatCame() =
        runTest {
            for (loses in listOf(false, true)) {
                val wire = OutputFailingInAFlush(failsItsEnd = true)
                val failures = mutableListOf<Throwable>()
                val job = Job()
                val fromPeer = ByteChannel()
                val context = coroutineContext.minusKey(Job) + job + CoroutineExceptionHandler { _, e -> failures += e }
                val pongs = WebSocketPongs()
                val session =
                    RawWebSocket(
                        guardWebSocketInput(fromPeer, 0, untilClose = true, peerMasks = false, context = context, pongs = pongs),
                        guardWebSocketOutput(wire, masking = true, pongs = pongs, onFailure = { failures += it }),
                        coroutineContext = context,
                        channelsConfig = WebSocketChannelsConfig().apply { incoming = bounded(1) },
                    )
                if (loses) {
                    session.send(Frame.Binary(true, ByteArray(100)))
                    wire.lost.complete(kotlinx.io.IOException("the connection was lost"))
                }
                fromPeer.writeFully(frame(0x82, bytes(1)) + frame(0x82, bytes(2)) + frame(0x82, bytes(3)) + close(1011))
                fromPeer.flushAndClose()
                testScheduler.advanceTimeBy(WebSocketPongs.DEFAULT_CLOSE_WAIT * 10)
                assertTrue(job.children.any { !it.isCompleted } && !job.isCancelled, "lost $loses: the session waits for its reader")
                val received = session.incoming.toList().map { it.data.toList() }
                job.cancel()
                testScheduler.advanceUntilIdle()
                assertEquals(
                    listOf<List<Byte>>(listOf(1), listOf(2), listOf(3), listOf(3, 0xF3.toByte())),
                    received,
                    "lost $loses: received",
                )
                assertEquals(if (loses) 1 else 0, failures.size, "lost $loses: $failures")
            }
        }

    /** A loss is reported also when the session is cancelled while its input still has the close wait. */
    @Test fun negative_aLossIsReportedWhenTheSessionIsCancelledMeanwhile() =
        runTest {
            val wire = OutputFailingInAFlush(failsItsEnd = true)
            val reported = mutableListOf<Throwable>()
            val job = Job()
            val context = coroutineContext.minusKey(Job) + job + CoroutineExceptionHandler { _, e -> reported += e }
            val pongs = WebSocketPongs()
            val session =
                RawWebSocket(
                    guardWebSocketInput(ByteChannel(), 0, untilClose = true, peerMasks = false, context = context, pongs = pongs),
                    guardWebSocketOutput(wire, masking = true, pongs = pongs, onFailure = { reported += it }),
                    coroutineContext = context,
                )
            session.send(Frame.Binary(true, ByteArray(100)))
            wire.lost.complete(kotlinx.io.IOException("the connection was lost"))
            testScheduler.runCurrent()
            assertEquals(0, reported.size, "the input still has the close wait")
            job.cancel()
            testScheduler.advanceUntilIdle()
            assertEquals(listOf("the connection was lost"), reported.map { it.message })
        }

    /**
     * An output that takes what it is given and whose flush waits until the connection is [lost], then fails: an HTTP/2
     * stream's. Its end fails too with [failsItsEnd], else it swallows the failure, as ktor-io's `ByteChannel` does.
     */
    @OptIn(io.ktor.utils.io.InternalAPI::class)
    private class OutputFailingInAFlush(
        private val failsItsEnd: Boolean,
    ) : io.ktor.utils.io.ByteWriteChannel {
        /** Completed with the failure, null for a channel cancelled without a cause. */
        val lost = CompletableDeferred<Throwable?>()

        override val writeBuffer = kotlinx.io.Buffer()
        override var closedCause: Throwable? = null
            private set
        override var isClosedForWrite: Boolean = false
            private set

        override suspend fun flush() {
            val cause = lost.await()
            isClosedForWrite = true
            closedCause = cause
            throw cause ?: kotlinx.io.IOException("the channel was cancelled")
        }

        override suspend fun flushAndClose() {
            isClosedForWrite = true
            if (failsItsEnd) closedCause?.let { throw it }
        }

        override fun cancel(cause: Throwable?) {
            isClosedForWrite = true
            if (closedCause == null) closedCause = cause
        }
    }
}
