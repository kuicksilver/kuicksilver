// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalCoroutinesApi::class, InternalAPI::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.frame.Frame
import io.kuicksilver.http2.frame.FrameDecoder
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.H2
import io.kuicksilver.http2.frame.SettingId
import io.kuicksilver.http2.hpack.HpackEncoder
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlin.test.assertTrue
import kotlin.time.Duration

/** The two directions of one connection's bytes, in memory. */
internal class MemoryWire {
    val toServer = ByteChannel()
    val toClient = ByteChannel()

    fun close() {
        toServer.close()
        toClient.close()
    }
}

/** The virtual clock of the test, in nanoseconds. */
internal fun TestScope.nanos(): () -> Long = { testScheduler.currentTime * 1_000_000 }

/** Our client runtime against our server runtime. */
internal suspend fun TestScope.h2Pair(serverSettings: Http2Settings = Http2Settings.Default): Pair<H2ClientConnection, H2ServerConnection> {
    val w = MemoryWire()
    val server = H2ServerConnection.start(w.toServer, w.toClient, serverSettings, backgroundScope, { w.close() }, nanos())
    return h2Client(w) to server
}

internal suspend fun TestScope.h2Client(
    w: MemoryWire,
    onChange: () -> Unit = {},
): H2ClientConnection =
    H2ClientConnection.start(
        w.toClient,
        w.toServer,
        Http2Settings.Default,
        backgroundScope,
        Duration.INFINITE,
        { w.close() },
        onChange = onChange,
        clock = nanos(),
    )

internal fun H2ClientConnection.request(
    endStream: Boolean = true,
    urgency: Int = 3,
    fields: List<Pair<String, String>> = emptyList(),
): H2ClientStream {
    assertTrue(tryReserve())
    return open(if (endStream) "GET" else "POST", "https", "example.com", "/", fields, endStream = endStream, urgency = urgency)
}

/** A peer that writes frames by hand on [out] and decodes, in [frames], what our side wrote on [from]. */
internal class HandWrittenPeer(
    private val from: ByteChannel,
    private val out: ByteChannel,
    /** Our side is a client: its preface comes first. */
    clientPreface: Boolean,
    private val clock: () -> Long,
) {
    val hpack = HpackEncoder()
    private val dec = FrameDecoder(H2.MAX_MAX_FRAME_SIZE)
    private var prefaceLeft = if (clientPreface) H2.PREFACE.size else 0

    /** Every frame of our side so far, with the time (milliseconds) it was read. */
    val frames = ArrayList<Pair<Long, Frame>>()

    suspend fun write(vararg parts: ByteArray) {
        var all = ByteArray(0)
        for (p in parts) all += p // one write: our side reads the frames in one go
        out.writeFully(all)
        out.flush()
    }

    fun head(
        id: Int,
        fields: List<Pair<String, String>>,
        endStream: Boolean = false,
    ): ByteArray = FrameEncoder.headers(id, hpack.encode(fields), endStream, true, -1)

    fun data(
        id: Int,
        content: String,
        endStream: Boolean = false,
    ): ByteArray = content.encodeToByteArray().let { FrameEncoder.data(id, it, 0, it.size, endStream) }

    /** Reads all our side writes, for the rest of the test. */
    fun readIn(scope: TestScope) {
        scope.backgroundScope.launch {
            val buf = ByteArray(65_536)
            while (true) {
                val n = from.readAvailable(buf, 0, buf.size)
                if (n < 0) return@launch
                var p = minOf(prefaceLeft, n)
                prefaceLeft -= p
                while (p < n) {
                    p += dec.feed(buf, p, n - p)
                    while (true) frames += clock() / 1_000_000 to (dec.next() ?: break)
                }
            }
        }
    }

    fun content(id: Int): Int = dataOf(id).sumOf { it.second }

    /** The DATA of stream [id]: when it was read, its size, its END_STREAM. */
    fun dataOf(id: Int): List<Triple<Long, Int, Boolean>> =
        frames.mapNotNull { (at, f) -> (f as? Frame.Data)?.takeIf { it.streamId == id }?.let { Triple(at, it.data.size, it.endStream) } }

    fun ended(id: Int): Boolean = dataOf(id).any { it.third }

    fun resets(id: Int): List<Http2ErrorCode?> =
        frames.map { it.second }.filterIsInstance<Frame.RstStream>().filter { it.streamId == id }.map { r ->
            Http2ErrorCode.entries.firstOrNull { it.code == r.errorCode }
        }
}

/**
 * A client of a [HandWrittenPeer] whose SETTINGS give every stream [window] and allow [maxStreams] at once, and whose
 * connection window is as good as none.
 */
internal suspend fun TestScope.clientOfHandWrittenPeer(
    window: Long = 65_535,
    maxStreams: Long = 100,
    onChange: () -> Unit = {},
): Pair<HandWrittenPeer, H2ClientConnection> {
    val w = MemoryWire()
    val peer = HandWrittenPeer(w.toServer, w.toClient, clientPreface = true, nanos())
    val client = h2Client(w, onChange)
    peer.readIn(this)
    peer.write(
        FrameEncoder.settings(
            intArrayOf(SettingId.INITIAL_WINDOW_SIZE, SettingId.MAX_CONCURRENT_STREAMS),
            longArrayOf(window, maxStreams),
        ),
        FrameEncoder.settingsAck(),
        FrameEncoder.windowUpdate(0, 1 shl 30),
    )
    client.rt.prefaceReceived.await()
    runCurrent()
    return peer to client
}
