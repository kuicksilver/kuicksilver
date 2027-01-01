// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, InternalAPI::class)

package io.kuicksilver.ktor.network

import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.writeFully
import io.ktor.websocket.ProtocolViolationException
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.io.keptCause
import io.kuicksilver.ktor.network.websocket.DeflateDataException
import io.kuicksilver.ktor.network.websocket.INFLATE_CHUNK
import io.kuicksilver.ktor.network.websocket.MessageInflater
import io.kuicksilver.ktor.network.websocket.TAIL
import io.kuicksilver.tls.KslCrypto
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.sync.withLock
import kotlinx.io.Buffer
import kotlinx.io.Sink
import kotlinx.io.readTo

/**
 * The channel Ktor's WebSocket session writes its frames to, which hands them on to [output] as RFC 6455 wants them on
 * the wire, whatever Ktor's writer did:
 *
 * - with [masking] (a client), every frame is masked with a new key from OpenSSL's CSPRNG (section 5.3: "the masking key
 *   MUST be derived from a strong source of entropy"; Ktor draws it from `kotlin.random.Random`); without (a server),
 *   none is (section 5.1: "A server MUST NOT mask any frames that it sends to the client", whatever Ktor's server
 *   `masking` setting says). Give Ktor's session `masking = false`: a key it sets is removed here anyway.
 * - the frames after the first of a fragmented message go out with opcode 0 (section 5.4); Ktor's common (Kotlin/Native)
 *   writer gives every fragment the message's opcode.
 * - a Close frame whose code an endpoint may not send ([isValidCloseCode]: 1005, 1006 and 1015 "MUST NOT be set as a
 *   status code in a Close control frame", section 7.4.1) goes out without a body, which means no status code; a reason
 *   that is not UTF-8 (section 5.5.1) is dropped and the code kept.
 * - compressed messages (RFC 7692) go out as RFC 7692 messages: RSV1 on the first frame only, one DEFLATE stream per
 *   message. How the sending extension frames them is [compression]: see [SentCompression]. A continuation with RSV1
 *   that cannot be made right is refused (section 6.1: an endpoint "MUST NOT set the "Per-Message Compressed" bit of
 *   control frames and non-first fragments of a data message").
 * - with [checkText] (`webSocketTextCheckable`: no extension but permessage-deflate), a text message must be UTF-8 as a
 *   whole (section 5.6: "the whole message MUST contain valid UTF-8"): Ktor's `Frame.Text(String)` always is, but
 *   `Frame.Text(fin, ByteArray)` carries the application's bytes. An uncompressed message is checked as it passes; a
 *   compressed one is inflated on the side and its text checked (RFC 7692 section 6: after decompression the payload is
 *   "subject to the constraints for the original data type again"), unless this library's `PerMessageDeflate`
 *   compressed it, which checks before it compresses. Compressed binary messages are inflated there too: the next text
 *   may refer back into them (section 7.2.2). Once a message does not inflate, no later compressed text is checked: the
 *   window is unknown from there (and the peer cannot read that message either).
 * - a message that breaks these rules is refused and nothing more is sent; the write fails with Ktor's
 *   `ProtocolViolationException`, and the peer never receives the message whole: the last piece of a checked text
 *   message (the last bytes of an uncompressed one, the last compressed piece of a compressed one) is held back until
 *   the whole message, its decompression ended, is known to be UTF-8. A refusal before a frame's header (a continuation
 *   that cannot be sent as RFC 7692 wants, an empty last frame of a text message that is not UTF-8) fails the
 *   connection as RFC 6455 section 7.1.7 asks: a Close with 1011, then the end of [output]. One inside a frame whose
 *   header is already out leaves no frame boundary to put a Close at: [output] is cancelled (the connection is reset;
 *   over TLS it ends with an alert or close_notify, as every cut output does).
 *
 * The frames are rewritten as they pass, in the writer's own coroutine: what Ktor's writer flushed is on [output] when
 * its flush returns, so closing or resetting [output] after the session ended loses nothing. Only a frame header (at
 * most 14 bytes) and a Close frame (at most 139) wait for their last byte here. The side inflater's zlib state is freed
 * when the writer closes the channel ([ByteWriteChannel.flushAndClose], which Ktor's writers always call last). Ktor's
 * `WebSocketWriter` calls it in a `finally`, also when it was cancelled inside a frame: a close that comes with a frame
 * cut on [output] (its header handed on, its payload not all) cancels [output] with [WebSocketFrameCutException] instead
 * of closing it (the connection is reset, an HTTP/2 or HTTP/3 stream reset), so the peer never takes a cut frame for the
 * end of a whole stream. An HTTP/1.1 connection over TLS ends with an alert or close_notify behind the cut frame instead
 * (RFC 9846 section 6.1): what shows the cut there is the frame, short of its length.
 * [onClose] runs once this side's own Close frame was written to [output] (before the flush that sends it): the session
 * is closing, so an engine that holds its writer behind the peer's window can stop holding it.
 *
 * With [pongs] (the same instance as the input guard's), the engine answers the peer's Pings itself, as soon as they are
 * read ([WebSocketPongs]): their Pongs go out at the next frame boundary of [output], between the frames of the session,
 * and the session's own Pong for each of them is dropped here. Pongs keep going out after this side's Close, until the
 * peer's (RFC 6455 section 5.5.2; section 5.5.1 forbids only data frames after a Close): when the writer ends this channel
 * after its Close (Ktor's does so right after it) and the peer's Close has not been read, [output] is not ended yet but
 * held open for Pongs until the peer's Close is read, the input ends or the close wait passes (section 5.5.1: the
 * transport is closed "after both sending and receiving a Close message"), and ended then; an engine that ends the
 * transport itself after the session waits for that first ([awaitWebSocketOutputEnd]).
 *
 * After that Close, data frames are discarded (RFC 6455 section 5.5.1: "After sending a Close frame, the application
 * MUST NOT send any more data frames"): nothing of them reaches [output] and the write does not fail, so a session that
 * ends in order still does. Ktor's sessions send nothing after their Close; the rule bounds what any other upgrade (an
 * application's own `ProtocolUpgrade`) can write once its engine stopped holding it at the peer's window. Control frames
 * still pass. Once [peerClosed] says the peer's Close arrived, the message being sent may finish (its continuation frames
 * up to its FIN: RFC 6455 section 1.4, an endpoint "may delay sending a Close frame until its current message is sent",
 * and section 7.1.2) but a data frame that starts a new message is discarded, with its continuations: what is written
 * between the peer's Close and this side's own is bounded by one message.
 *
 * [onFailure] gets the failure of the writer's end (the output failed under it) when the input ended too: Ktor's session
 * then ends with its input, and what the peer sent before is read.
 */
@InternalKuicksilverApi
public fun guardWebSocketOutput(
    output: ByteWriteChannel,
    masking: Boolean,
    checkText: Boolean = true,
    compression: SentCompression = SentCompression.Checked,
    onClose: () -> Unit = {},
    peerClosed: () -> Boolean = { false },
    pongs: WebSocketPongs? = null,
    onFailure: (Throwable) -> Unit = {},
): ByteWriteChannel = OutputGuard(output, masking, checkText, compression, onClose, peerClosed, pongs, onFailure).also { pongs?.attach(it) }

/**
 * Whether this channel, made by [guardWebSocketOutput], has handed on only whole frames: nothing of a frame is staged or
 * cut part-way (a header, a payload or a Close still being collected). False for any other channel. Read once its writer
 * has ended (an engine deciding how to close the transport of a session that ended): a writer cancelled at a frame
 * boundary leaves a stream the peer can read to its end, one cancelled inside a frame does not.
 */
@InternalKuicksilverApi
public fun ByteWriteChannel.isAtWebSocketFrameBoundary(): Boolean = (this as? OutputGuard)?.atFrameBoundary == true

/**
 * The cause a channel made by [guardWebSocketOutput] cancels its output with when its writer ends the channel in order
 * inside a frame (Ktor's `WebSocketWriter` does so when it is cancelled): the stream is cut, and the transport is reset
 * or, over TLS and HTTP/1.1, ended with an alert or close_notify. An engine that ends the transport itself (a client deciding
 * after the session) can tell it apart.
 */
@InternalKuicksilverApi
public class WebSocketFrameCutException :
    kotlinx.io.IOException("the WebSocket writer ended inside a frame; its stream is cut, not closed in order")

/**
 * Whether this channel, made by [guardWebSocketOutput], has part of a frame on its output and not the rest: its writer
 * ended inside a frame (the guard reset the output with [WebSocketFrameCutException]) or stopped there. Unlike
 * [isAtWebSocketFrameBoundary], a header or a Close still being collected does not count: nothing of it is on the
 * output, whose stream is whole. A server engine reads it once the session ended, to reset rather than end its stream
 * cleanly after a cut frame. False for any other channel.
 */
@InternalKuicksilverApi
public fun ByteWriteChannel.isWebSocketFrameCut(): Boolean =
    closedCause is WebSocketFrameCutException || (this as? OutputGuard)?.frameCutOnOutput == true

/**
 * Waits until this channel, made by [guardWebSocketOutput], has ended the transport end it held for the engine's Pongs
 * after this side's Close ([WebSocketPongs]): at once when it holds none, as for any other channel. An engine calls it
 * before it stops the input guard and ends the transport itself after the session, so that a Pong the peer is owed
 * before its Close still goes out and none is written while the engine ends the transport: the coroutine that writes them
 * beside the session is over when this returns, also when nothing was held. The wait ends with the peer's
 * Close or the end of its input, or after the close wait of the [WebSocketPongs] (twice that at most, when the end itself
 * must wait for the output); the held end is marked ended however its coroutine ends. A cancelled caller returns without
 * waiting (the engine then resets the transport anyway).
 */
@InternalKuicksilverApi
public suspend fun ByteWriteChannel.awaitWebSocketOutputEnd() {
    val guard = this as? OutputGuard ?: return
    try {
        guard.awaitHeldEnd()
        guard.endPongs()
    } catch (_: kotlinx.coroutines.CancellationException) {
        // the caller was cancelled: it resets the transport, or ends the hold (whose end still sends the waiting Pongs)
    }
}

/**
 * Whether this channel, made by [guardWebSocketOutput], holds the transport end for the engine's Pongs after this side's
 * Close and has not ended it yet ([awaitWebSocketOutputEnd] would wait). False for any other channel.
 */
@InternalKuicksilverApi
public val ByteWriteChannel.holdsWebSocketOutputEnd: Boolean get() = (this as? OutputGuard)?.holdsEnd == true

/**
 * Waits until the writer of this channel, made by [guardWebSocketOutput], ended it (or the channel was cancelled): true
 * when the transport end is then held for Pongs ([holdsWebSocketOutputEnd]), false when it is not; false at once for any
 * other channel. For an engine that lets a hold go as soon as it starts (a stopping server).
 */
@InternalKuicksilverApi
public suspend fun ByteWriteChannel.awaitWebSocketOutputHold(): Boolean = (this as? OutputGuard)?.awaitHoldDecided() ?: false

/**
 * Ends the transport end this channel, made by [guardWebSocketOutput], holds for Pongs now, as when its close wait
 * passes: the waiting Pongs go out and the transport is ended in order. For an engine whose own bound on the wait after
 * this side's Close ran out first (a closed client, a stopping server). Nothing when no end is held.
 */
@InternalKuicksilverApi
public fun ByteWriteChannel.endWebSocketOutputHold() {
    (this as? OutputGuard)?.releaseHold()
}

/**
 * Gives up the transport end this channel, made by [guardWebSocketOutput], holds for Pongs, when even its in-order end
 * ([endWebSocketOutputHold]) did not finish within the engine's bound (a transport that takes nothing more): the held end
 * counts as over, no Pong goes out any more, and the engine ends or resets the transport itself. Nothing when no end is
 * held.
 */
@InternalKuicksilverApi
public fun ByteWriteChannel.abandonWebSocketOutputHold() {
    (this as? OutputGuard)?.abandonHold()
}

/**
 * Sends a Close with 1001 (RFC 6455 section 7.4.1: "an endpoint is "going away", such as a server going down") on this
 * channel, made by [guardWebSocketOutput] with the engine's Pongs ([WebSocketPongs]), at its next frame boundary: at once when
 * it is idle, never inside a frame. It is this side's Close: the session's data frames are discarded after it, and so is
 * the Close the session writes later. For an engine that is about to end a session its application still runs (a stopping
 * server). Returns at once; nothing once this side's Close went out, nor for a channel whose writer ended or failed.
 */
@InternalKuicksilverApi
public fun ByteWriteChannel.closeWebSocketGoingAway() {
    (this as? OutputGuard)?.goAway()
}

/**
 * A transport channel under [guardWebSocketOutput] that wants to know when the writer has ended its frames, its Close
 * written, while the guard keeps the transport end for Pongs ([WebSocketPongs]): the end itself comes later, with
 * `flushAndClose`.
 */
@InternalKuicksilverApi
public interface WebSocketHeldOutput {
    /**
     * The writer ended its channel after its Close and the end is held: everything it wrote was flushed. Called outside
     * the Pongs' lock. A transport that waits for what it took to be delivered waits here, once: a `flushAndClose` of the
     * held end that comes while this wait is on waits for it to end, under the Pongs' lock (bounded by the hold's close
     * wait; a transport that takes nothing more takes no Pong either), one after it returned does not wait again.
     */
    public suspend fun writerDoneHeld()
}

/** How the extension that compresses what this side sends (permessage-deflate) frames a compressed message. */
@InternalKuicksilverApi
public enum class SentCompression {
    /**
     * Nothing is compressed, or this library's `PerMessageDeflate` compresses: its messages are RFC 7692 messages and it
     * checks text before it compresses, so compressed messages pass as they are.
     */
    Checked,

    /**
     * An RFC 7692 sender (an application's own extension): RSV1 on the first frame, one DEFLATE stream for the whole
     * message, the trailing 0x00 0x00 0xff 0xff removed at its end. Its text is inflated on the side and checked; RSV1 on
     * a continuation is refused.
     */
    PerMessage,

    /**
     * Ktor's `WebSocketDeflateExtension`: each frame compressed with a sync flush of its own, its 0x00 0x00 0xff 0xff
     * removed, and RSV1 on every frame. A fragmented message is made an RFC 7692 one here: a non-final frame gets its
     * 0x00 0x00 0xff 0xff back (the blocks of the next frame continue the same stream), and the continuations lose RSV1. A
     * fragment Ktor left uncompressed inside a compressed message (its `compressCondition` said no to that frame), or a
     * compressed fragment after an uncompressed first one, cannot be made right without compressing again: such a
     * message is refused. This follows Ktor 3.6.x's extension (the engines check the Ktor version they run with);
     * `ClientDeflateKtorTest` is the canary for a change in it.
     */
    PerFrame,
}

private class OutputGuard(
    private val output: ByteWriteChannel,
    private val masking: Boolean,
    private val checkText: Boolean,
    private val compression: SentCompression,
    private val onClose: () -> Unit,
    private val peerClosed: () -> Boolean,
    private val pongs: WebSocketPongs?,
    private val onFailure: (Throwable) -> Unit,
) : ByteWriteChannel,
    OutputPongs {
    private val staged = Buffer()
    private val pongBuffer = ByteArray(MAX_CONTROL_PAYLOAD.toInt())
    private var pongSize = -1 // -1: no Pong of the session being collected
    private var pongLength = 0
    private val chunk = ByteArray(CHUNK)
    private val header = ByteArray(MAX_HEADER)
    private val wireHeader = ByteArray(MAX_HEADER)
    private var headerLength = 0
    private val closeBuffer = ByteArray(MAX_CONTROL_PAYLOAD.toInt())
    private var closeSize = -1 // -1: no Close being collected
    private var closeLength = 0
    private var closeWritten = false // this side's Close went to the output: data frames are discarded
    private var discardLeft = -1L // -1: no frame being discarded
    private var discardingMessage = false // a message started after the peer's Close: its continuations are dropped too

    // the frame being handed on
    private var payloadLeft = -1L // -1: reading a header
    private var position = 0L
    private val ktorMask = ByteArray(4)
    private var ktorMasked = false
    private val wireMask = ByteArray(4)
    private var dataFrame = false
    private var fin = false
    private var inflating = false // this frame is compressed and inflated on the side, whether or not it is text to check
    private var appendTail = false // this frame gets its 0x00 0x00 0xff 0xff back (SentCompression.PerFrame)
    private var messageCompressed = false

    // the message being handed on
    private var inMessage = false
    private val text = Utf8Validator()
    private var checkingText = false

    // side inflation of what another implementation compressed: a window kept across messages reads a sender that keeps it
    // or not, as long as every compressed message goes through it, a binary one too (RFC 7692 section 7.2.2: "the LZ77
    // sliding window used to process the last compressed message"). Null when no text is to be checked, and from the first
    // message that did not inflate on ([guardSide])
    private var sideInflater: MessageInflater? =
        if (checkText && compression != SentCompression.Checked) MessageInflater(noContextTakeover = false, Long.MAX_VALUE) else null
    private var inflated: ByteArray? = null

    private var failure: Throwable? = null
    private var keys = ByteArray(0)
    private var keyAt = 0

    override val isClosedForWrite: Boolean get() = output.isClosedForWrite

    /** Nothing staged, and no frame handed on part-way ([isAtWebSocketFrameBoundary]). */
    val atFrameBoundary: Boolean
        get() =
            staged.exhausted() && headerLength == 0 && payloadLeft < 0 && closeSize < 0 && pongSize < 0 && discardLeft < 0 &&
                !tailPending && !controlInFlight

    /** The 0x00 0x00 0xff 0xff of a compressed non-final frame is being handed on: the frame is not whole yet. */
    private var tailPending = false

    /**
     * Part of a frame is on [output] and the rest is not: its header went out and its payload (or tail) did not all. A
     * header or a Close still being collected here is not on [output] yet, nor is a frame being discarded.
     */
    val frameCutOnOutput: Boolean get() = payloadLeft >= 0 || tailPending || controlInFlight

    /** A control frame of the engine's own (a Pong, a Close) is being written to [output]: cut if that write does not finish. */
    private var controlInFlight = false

    /** The writer ended this channel ([flushAndClose]): nothing more is written, the engine's Pongs included. */
    private var closed = false

    override val closedCause: Throwable? get() = output.closedCause

    override val writeBuffer: Sink get() = staged

    /** [block] under the lock of [pongs], when there is one: the Pongs the engine sends share [output]. */
    private suspend inline fun <T> locked(block: () -> T): T = if (pongs == null) block() else pongs.lock.withLock { block() }

    override suspend fun flush() {
        failure?.let { throw it }
        locked {
            process()
            output.flush()
        }
    }

    /**
     * Takes the lock of [pongs] for the end of the channel, also in a cancelled writer (Ktor's calls [flushAndClose] in a
     * `finally`), whose wait for a taken lock throws: the end is decided whatever the writer's job is. The lock's holder is
     * then the coroutine that writes Pongs: that one is ended, its write under way finished or, if it waits for room, cut.
     * False when the lock is still taken after that (not by this writer: a channel has one).
     */
    private suspend fun lockForEnd(pongs: WebSocketPongs): Boolean {
        try {
            pongs.lock.lock()
            return true
        } catch (_: kotlinx.coroutines.CancellationException) {
            pongs.stopIdleWriter()
            return pongs.lock.tryLock()
        }
    }

    override suspend fun flushAndClose() {
        // what the writer wrote did not go out: its output failed, or a frame was refused ([fail])
        var lost = failure != null || output.isClosedForWrite
        try {
            end()
            lost = lost || failure != null || output.closedCause != null
        } catch (e: kotlinx.coroutines.CancellationException) {
            lost = true
            throw e
        } catch (e: Throwable) {
            endLostFlushes()
            val inputEnded =
                try {
                    inputEnds()
                } catch (c: kotlinx.coroutines.CancellationException) {
                    onFailure(e) // the session was cancelled meanwhile: nothing else would tell of the loss
                    throw c
                }
            if (!inputEnded) throw e
            onFailure(e)
        } finally {
            if (lost) endLostFlushes()
        }
    }

    /**
     * Whether the peer's Close was read, or the input ended or stopped, within the close wait. The failure of the writer's
     * end then stays here ([onFailure]): thrown, it fails Ktor's session, which cancels its reader with the frames the peer
     * sent before the loss, its Close among them (on Kotlin/Native also those read already), and the session ends with its
     * input anyway. An input that goes on beside a dead output does not keep the session: the failure is thrown then. False
     * at once outside Ktor's writer and without [pongs], which know the input's end.
     */
    private suspend fun inputEnds(): Boolean {
        if (pongs == null || currentCoroutineContext()[CoroutineName]?.name != KTOR_WRITER) return false
        return pongs.awaitPeerFinished()
    }

    /**
     * Ends the `flush()` calls of Ktor's session that its writer lost. Its JVM writer takes a flush request off its queue with
     * the frames before it and completes it once they went out; when that write fails it completes only the requests still
     * queued, so the caller of the lost one waits for ever, and the session's job, whose child the request is, never ends.
     * The writer calls [flushAndClose] right after, with its queue closed: from here the request is a job without children
     * beside the writer's. Ktor puts no other such job there; one that an application put under a raw session's job, without
     * children of its own, completes too. Nothing outside Ktor's writer.
     */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class) // Job.parent
    private suspend fun endLostFlushes() {
        val context = currentCoroutineContext()
        if (context[CoroutineName]?.name != KTOR_WRITER) return
        val session = context[Job]?.parent ?: return
        for (request in session.children) if (request is CompletableJob && request.children.none()) request.complete()
    }

    private suspend fun end() {
        val held =
            when {
                pongs == null -> {
                    closeLocked()
                }

                lockForEnd(pongs) -> {
                    try {
                        closeLocked()
                    } finally {
                        pongs.lock.unlock()
                    }
                }

                else -> {
                    giveUp()
                    false
                }
            }
        if (!held) return
        // the writer is done (its Close written) and the end is held: a transport that counts on its end learns it now, not
        // when the held end goes. Outside the lock, so the Pongs are not held behind a transport that takes its time to
        // deliver (HTTP/2: until the stream took the Close); only a held end that ends while this wait is on waits for it
        // under the lock ([WebSocketHeldOutput.writerDoneHeld])
        try {
            (output as? WebSocketHeldOutput)?.writerDoneHeld()
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Throwable) {
            // the transport failed under the writer: the engine sees it on the output
        }
    }

    /**
     * The end of the channel without the lock: whoever holds it may be inside a write, so [output] is reset, which touches
     * no buffer, and no Pong goes out any more. Nothing when the end is held: it goes its own way.
     */
    private fun giveUp() {
        if (holding) return
        abandoned = true
        output.cancel(WebSocketFrameCutException())
        heldEnded.complete(Unit)
        holdDecided.complete(false)
    }

    /** No Pong is written once this returns, but by the session's own writer: the engine ends the transport ([awaitWebSocketOutputEnd]). */
    suspend fun endPongs() {
        pongs?.stopIdleWriter()
    }

    /** Ends the writer's channel; true when the transport end is now held for Pongs ([holding]). */
    private suspend fun closeLocked(): Boolean {
        try {
            if (failure != null) return false // the output was cancelled
            if (holding || closed) return false // ended already: the held end goes its own way
            if (!controlInFlight) process() // a Pong cut in its write ([lockForEnd]): nothing may follow it
            if (frameCutOnOutput) {
                // the writer ended its channel in order inside a frame (Ktor's does so when it is cancelled): a clean end
                // after a cut frame would present a truncated stream as whole (RFC 6455 section 7.1.1), so it is reset
                closed = true
                pongs?.dropWaiting()
                val e = WebSocketFrameCutException()
                failure = e
                output.cancel(e)
                return false
            }
            // after this side's Close and before the peer's, the transport stays open for Pongs (RFC 6455 section 5.5.2)
            // until the peer's Close, the input's end or the close wait ([WebSocketPongs.holdEnd]); then it is ended
            if (pongs != null && closeWritten && !pongs.peerFinished && !output.isClosedForWrite) {
                output.flush()
                if (pongs.holdEnd(this)) {
                    holding = true
                    if (pongs.idleWriterStopped) pongs.restartIdleWriter() // by [lockForEnd]
                    return true
                }
            }
            closed = true
            pongs?.dropWaiting()
            output.flushAndClose()
            return false
        } finally {
            sideInflater?.close()
            if (!holding) {
                // also when the end failed or was cancelled part-way (an output that takes nothing more, in a cancelled
                // writer): the writer is over, so no Pong goes out any more. Nothing held: a wait for the held end is over
                closed = true
                pongs?.dropWaiting()
                heldEnded.complete(Unit)
            }
            holdDecided.complete(holding)
        }
    }

    /** The writer's end of the transport is held for Pongs ([WebSocketPongs.holdEnd]) and not ended yet. */
    @kotlin.concurrent.Volatile private var holding = false

    /** The held end was ended ([endHeld]). */
    private val heldEnded = kotlinx.coroutines.CompletableDeferred<Unit>()

    override suspend fun endHeld(
        pongs: WebSocketPongs,
        close: Boolean,
    ) {
        if (closed) {
            heldEnded.complete(Unit)
            return
        }
        cutWhileEnding = false
        try {
            if (close && failure == null && !output.isClosedForWrite) {
                sendWaiting(pongs, flush = false)
                if (frameCutOnOutput) {
                    output.cancel(WebSocketFrameCutException().also { failure = it })
                } else {
                    output.flushAndClose()
                }
            }
        } catch (e: kotlinx.coroutines.CancellationException) {
            // cut while the end waited for the transport (HTTP/2: until the stream took the Close): not ended, so the
            // held end's cancelled path ends it again, in order when it may, within its bound ([WebSocketPongs.holdEnd]);
            // the end is marked over only after that
            cutWhileEnding = true
            throw e
        } catch (_: Throwable) {
            // the transport failed under the held end: the engine sees it on the output
        } finally {
            if (!cutWhileEnding) {
                closed = true
                pongs.dropWaiting()
                heldEnded.complete(Unit)
            }
        }
    }

    /** [endHeld] was cancelled before it ended the transport; the next [endHeld] (the cancelled path's) tries again. */
    private var cutWhileEnding = false

    override fun markEnded() {
        abandoned = true
        heldEnded.complete(Unit)
    }

    /** The held end is over ([markEnded]) without [endHeld] having run: no Pong goes out any more. */
    @kotlin.concurrent.Volatile private var abandoned = false

    /** A held end ([holding]) not ended yet. */
    val holdsEnd: Boolean get() = holding && !heldEnded.isCompleted

    /** Ends the held end now, in order ([WebSocketPongs.release]). */
    fun releaseHold() {
        if (holding) pongs?.release()
    }

    /** Gives a held end up: it counts as over, no Pong goes out any more, and the engine ends the transport itself. */
    fun abandonHold() {
        if (holding) markEnded()
    }

    /** Waits for a held end ([holding]) to be ended; at once when none is held. */
    suspend fun awaitHeldEnd() {
        if (holding) heldEnded.await()
    }

    override fun cancel(cause: Throwable?) {
        holdDecided.complete(false)
        output.cancel(keptCause(cause))
    }

    /** Completed once the writer ended its channel: true when the end is then held for Pongs, false otherwise. */
    private val holdDecided = kotlinx.coroutines.CompletableDeferred<Boolean>()

    /** Waits until the writer ended its channel; true when the transport end is held for Pongs from then. */
    suspend fun awaitHoldDecided(): Boolean = holdDecided.await()

    private suspend fun process() {
        try {
            sendWaitingHere()
            while (!staged.exhausted()) {
                when {
                    discardLeft >= 0 -> discard()
                    closeSize >= 0 -> closeBody()
                    pongSize >= 0 -> pongBody()
                    payloadLeft < 0 -> headerByte()
                    else -> payload()
                }
                sendWaitingHere()
            }
        } catch (r: Refusal) {
            throw fail(r)
        }
    }

    /** The Pongs the engine owes, at a frame boundary of [output] (under the lock). */
    private suspend fun sendWaitingHere() {
        if (pongs != null) sendWaiting(pongs, flush = false)
    }

    override suspend fun sendWaiting(
        pongs: WebSocketPongs,
        flush: Boolean,
    ) {
        pongs.takeRequests()
        // after this side's Close too (RFC 6455 section 5.5.2): only a failure, a closed output or the writer's end stop them
        if (failure != null || closed || abandoned || output.isClosedForWrite) {
            pongs.dropWaiting()
            return
        }
        if (frameCutOnOutput) return // inside a frame on the wire: after it
        var sent = false
        // not once the session's own Close is being collected: that one goes
        if (goingAway && !closeWritten && closeSize < 0) {
            writeControl(controlFrame(OPCODE_CLOSE, GOING_AWAY, GOING_AWAY.size))
            closedByEngine = true
            closeWentOut()
            sent = true
        }
        while (true) {
            val data = pongs.nextWaiting() ?: break
            writeControl(controlFrame(OPCODE_PONG, data, data.size))
            sent = true
        }
        if (sent && flush) output.flush()
    }

    /** The engine asked for a Close of its own ([closeWebSocketGoingAway]). */
    @kotlin.concurrent.Volatile private var goingAway = false

    /** This side's Close was the engine's: the session's later one is dropped (it is no second Close of the connection). */
    private var closedByEngine = false

    fun goAway() {
        goingAway = true
        pongs?.wakeOutput()
    }

    /** This side's Close is on [output]. */
    private fun closeWentOut() {
        closeWritten = true
        pongs?.ownCloseWritten = true
        onClose()
    }

    /** One whole control frame of the engine's own: a cut frame if the write fails or is cancelled part-way. */
    private suspend fun writeControl(frame: ByteArray) {
        controlInFlight = true
        output.writeFully(frame)
        controlInFlight = false
    }

    /** A whole control frame of ours with [size] bytes of [data], masked with a new key on the client. */
    private fun controlFrame(
        opcode: Int,
        data: ByteArray,
        size: Int,
    ): ByteArray {
        val body = data.copyOf(size)
        if (!masking) return byteArrayOf((0x80 or opcode).toByte(), size.toByte()) + body
        val key = ByteArray(4)
        nextKey(key)
        unmask(body, size, key, 0)
        return byteArrayOf((0x80 or opcode).toByte(), (0x80 or size).toByte()) + key + body
    }

    /** Collects a Pong of the session; once whole, it goes out unless it answers a Ping the engine answered. */
    private suspend fun pongBody() {
        val n = minOf((pongSize - pongLength).toLong(), staged.size).toInt()
        staged.readTo(pongBuffer, pongLength, pongLength + n)
        pongLength += n
        if (pongLength < pongSize) return
        val size = pongSize
        pongSize = -1
        if (ktorMasked) unmask(pongBuffer, size, ktorMask, 0)
        pongs!!.takeRequests()
        if (pongs.owedTo(pongBuffer, size)) return
        writeControl(controlFrame(OPCODE_PONG, pongBuffer, size))
    }

    /** The next byte of a header; once the header is whole, it goes out rewritten (or a Close is collected). */
    private suspend fun headerByte() {
        header[headerLength++] = staged.readByte()
        if (headerLength < 2) return
        val b1 = header[1].toInt() and 0xff
        val lengthBytes =
            when (b1 and 0x7f) {
                126 -> 2
                127 -> 8
                else -> 0
            }
        val maskBytes = if (b1 and 0x80 != 0) 4 else 0
        if (headerLength < 2 + lengthBytes + maskBytes) return
        var length = (b1 and 0x7f).toLong()
        if (lengthBytes > 0) {
            length = 0
            for (i in 2 until 2 + lengthBytes) length = (length shl 8) or (header[i].toLong() and 0xff)
        }
        ktorMasked = maskBytes > 0
        if (ktorMasked) header.copyInto(ktorMask, 0, 2 + lengthBytes, 2 + lengthBytes + 4)
        headerLength = 0
        val b0 = header[0].toInt() and 0xff
        val opcode = b0 and 0x0f
        if (opcode == OPCODE_PONG && pongs != null && length <= MAX_CONTROL_PAYLOAD) {
            pongSize = length.toInt()
            pongLength = 0
            if (length == 0L) pongBody()
            return
        }
        if (opcode == OPCODE_CLOSE && length <= MAX_CONTROL_PAYLOAD) { // Ktor's Frame.Close holds at most 125 bytes
            closeSize = length.toInt()
            closeLength = 0
            if (length == 0L) closeBody()
            return
        }
        // RFC 6455 section 5.5.1: no data frame after this side's Close; after the peer's, the message in progress may
        // finish (sections 1.4 and 7.1.2), but no new one starts
        if (opcode < OPCODE_CLOSE && (closeWritten || discardingMessage || (!inMessage && peerClosed()))) {
            discardingMessage = !closeWritten && b0 and 0x80 == 0
            if (length > 0) discardLeft = length
            return
        }
        var first = b0
        if (opcode < OPCODE_CLOSE) {
            val rsv1 = b0 and WS_RSV1 != 0
            val perFrame = compression == SentCompression.PerFrame
            if (inMessage) {
                // RFC 6455 section 5.4: inside a fragmented message every frame after the first is a continuation
                first = first and 0x0f.inv()
                // RFC 7692 section 6.1: no RSV1 on a continuation
                if (rsv1) {
                    if (!(perFrame && messageCompressed)) throw Refusal("RSV1 on a continuation frame (RFC 7692 section 6.1)")
                    first = first and WS_RSV1.inv()
                } else if (perFrame && messageCompressed) {
                    throw Refusal("an uncompressed fragment inside a compressed message (RFC 7692 section 6.1)")
                }
            } else {
                messageCompressed = rsv1
                // an RSV bit other than permessage-deflate's: an extension's payload, not text to check
                checkingText = checkText && opcode == OPCODE_TEXT && b0 and (WS_RSV2 or WS_RSV3) == 0 &&
                    (!rsv1 || sideInflater != null)
                text.reset()
            }
            inMessage = b0 and 0x80 == 0
            fin = !inMessage
            dataFrame = true
            inflating = messageCompressed && sideInflater != null
            appendTail = perFrame && messageCompressed && !fin
        } else {
            dataFrame = false
            inflating = false
            appendTail = false
        }
        // an empty last frame of a checked text message: the message is checked before its header goes out (a refusal here
        // comes at a frame boundary, and the message never arrives whole)
        if (length == 0L && dataFrame && fin && (checkingText || inflating)) endOfMessage()
        start(first, length + if (appendTail) TAIL.size else 0, length)
        if (payloadLeft < 0) endOfPayload()
    }

    /**
     * Sends the header of a frame of [length] payload bytes on the wire whose first byte is [b0], with a fresh key when
     * masking; [payload] of them follow from Ktor's writer.
     */
    private suspend fun start(
        b0: Int,
        length: Long,
        payload: Long = length,
    ) {
        val h = wireHeader
        var n = 0
        h[n++] = b0.toByte()
        val m = if (masking) 0x80 else 0
        when {
            length < 126 -> {
                h[n++] = (m or length.toInt()).toByte()
            }

            length <= 0xffff -> {
                h[n++] = (m or 126).toByte()
                h[n++] = (length shr 8).toByte()
                h[n++] = length.toByte()
            }

            else -> {
                h[n++] = (m or 127).toByte()
                for (shift in 56 downTo 0 step 8) h[n++] = (length shr shift).toByte()
            }
        }
        if (masking) {
            nextKey(wireMask)
            wireMask.copyInto(h, n)
            n += 4
        }
        // inside the frame before its header is handed on: a write that is cancelled while it waits for room (a peer that
        // does not read) may leave the header queued, and a frame boundary then would end the stream cleanly after it
        payloadLeft = payload
        position = 0
        output.writeFully(h, 0, n)
        if (payload == 0L) payloadLeft = -1
    }

    /** Payload bytes of the current frame: Ktor's mask removed, the text checked, ours applied. */
    private suspend fun payload() {
        val n = minOf(payloadLeft, staged.size, chunk.size.toLong()).toInt()
        staged.readTo(chunk, 0, n)
        if (ktorMasked) unmask(chunk, n, ktorMask, position)
        if (dataFrame && (checkingText || inflating)) {
            try {
                if (inflating) {
                    inflateSide(chunk, n)
                } else if (!text.feed(chunk, 0, n)) {
                    throw notUtf8()
                }
                // the last piece of a checked text message is held back until the message is known to be UTF-8 as a
                // whole (RFC 6455 section 5.6): a message that is not never arrives whole
                if (fin && n.toLong() == payloadLeft) endOfMessage()
            } catch (r: Refusal) {
                throw Refusal(r.what, atBoundary = false) // the frame's header is out: only a reset ends it
            }
        }
        if (masking) unmask(chunk, n, wireMask, position)
        output.writeFully(chunk, 0, n)
        position += n
        payloadLeft -= n
        if (payloadLeft == 0L) {
            payloadLeft = -1
            endOfPayload()
        }
    }

    /**
     * The end of a frame's payload: the side inflation ends the piece (each frame with [SentCompression.PerFrame], the
     * message otherwise), a non-final frame gets its 0x00 0x00 0xff 0xff back, a text message must end between
     * characters.
     */
    private suspend fun endOfPayload() {
        // the frame is whole on the wire first: a refusal below comes at a frame boundary (the last frame of a checked text
        // message was checked before its last bytes went out: endOfMessage)
        if (appendTail) {
            val tail = TAIL.copyOf()
            if (masking) unmask(tail, tail.size, wireMask, position)
            // still inside the frame until the tail is handed on (as the header in start)
            tailPending = true
            output.writeFully(tail)
            tailPending = false
        }
        if (messageChecked) {
            messageChecked = false
            return
        }
        // a non-final frame Ktor's extension compressed on its own ends its piece of the side inflation here
        if (inflating && !fin && compression == SentCompression.PerFrame) endSideInflation()
    }

    /** The end of a whole message: its side inflation ended, a text's UTF-8 whole, done once per message. */
    private fun endOfMessage() {
        messageChecked = true
        if (inflating) endSideInflation()
        if (checkingText && !text.complete) throw notUtf8()
    }

    // the last frame's end-of-message checks ran before its last bytes went out
    private var messageChecked = false

    private fun endSideInflation() {
        guardSide { i ->
            i.endOfMessage()
            drainSide(i)
            i.messageDone()
        }
    }

    /** [length] compressed bytes of the frame: inflated on the side, a text's bytes checked; only the window is kept. */
    private fun inflateSide(
        bytes: ByteArray,
        length: Int,
    ) {
        guardSide { i ->
            i.input(bytes, 0, length)
            drainSide(i)
        }
    }

    private fun drainSide(i: MessageInflater) {
        val o = inflated ?: ByteArray(INFLATE_CHUNK).also { inflated = it }
        while (true) {
            val n = i.read(o, 0, o.size)
            if (n == 0) return
            if (checkingText && !text.feed(o, 0, n)) throw notUtf8()
        }
    }

    /**
     * Data the extension compressed that does not inflate is the extension's matter: such a message is not checked. The
     * inflater stopped inside it with the window unknown, so it is given up for good: a later compressed message read with
     * it would be judged by bytes the peer does not see.
     */
    private inline fun guardSide(block: (MessageInflater) -> Unit) {
        val i = sideInflater ?: return
        try {
            block(i)
        } catch (_: DeflateDataException) {
            i.close()
            sideInflater = null
            checkingText = false
            inflating = false
        }
    }

    private fun notUtf8(): Refusal = Refusal("a text message that is not UTF-8 (RFC 6455 section 5.6)")

    /**
     * Nothing more is sent, and the write fails with Ktor's `ProtocolViolationException`. At a frame boundary the
     * connection is failed as RFC 6455 section 7.1.7 asks: a Close with 1011 (masked on the client), then the end of the
     * output (FIN), and nothing after it (section 5.5.1). Inside a frame whose header is out, a Close cannot follow: the
     * output is cancelled (a reset).
     */
    private suspend fun fail(r: Refusal): Throwable {
        val e = ProtocolViolationException("${r.what} was not sent")
        failure = e
        staged.clear()
        if (r.atBoundary) {
            try {
                output.writeFully(closeFrame())
                output.flushAndClose()
            } catch (c: Throwable) {
                output.cancel(e)
                if (c is kotlinx.coroutines.CancellationException) throw c
            }
        } else {
            output.cancel(e)
        }
        return e
    }

    /** A Close frame with 1011 (RFC 6455 section 7.4.1: an unexpected condition), masked with a new key on the client. */
    private fun closeFrame(): ByteArray {
        val body = byteArrayOf(0x03, 0xF3.toByte())
        if (!masking) return byteArrayOf(0x88.toByte(), 0x02) + body
        nextKey(wireMask)
        unmask(body, body.size, wireMask, 0)
        return byteArrayOf(0x88.toByte(), 0x82.toByte()) + wireMask + body
    }

    /** Why the message cannot go out; [atBoundary] when no frame is half sent. */
    private class Refusal(
        val what: String,
        val atBoundary: Boolean = true,
    ) : Exception(what)

    /** Collects a Close frame's body; once whole, sends the Close with what of it an endpoint may send. */
    private suspend fun closeBody() {
        val body = closeBuffer
        val n = minOf((closeSize - closeLength).toLong(), staged.size).toInt()
        staged.readTo(body, closeLength, closeLength + n)
        closeLength += n
        if (closeLength < closeSize) return
        val size = closeSize
        closeSize = -1
        if (closedByEngine) return
        if (ktorMasked) unmask(body, size, ktorMask, 0)
        val sent =
            when {
                size < 2 -> 0
                !isValidCloseCode(((body[0].toInt() and 0xff) shl 8) or (body[1].toInt() and 0xff)) -> 0
                !isUtf8(body, 2, size) -> 2
                else -> size
            }
        start(0x80 or OPCODE_CLOSE, sent.toLong())
        if (masking) unmask(body, sent, wireMask, 0)
        if (sent > 0) output.writeFully(body, 0, sent)
        payloadLeft = -1
        if (!closeWritten) closeWentOut()
    }

    /** The payload of a data frame written after this side's Close: dropped. */
    private fun discard() {
        val n = minOf(discardLeft, staged.size)
        staged.skip(n)
        discardLeft -= n
        if (discardLeft == 0L) discardLeft = -1
    }

    /** Four bytes of OpenSSL's CSPRNG (`RAND_bytes`), drawn [KEY_BATCH] keys at a time. */
    private fun nextKey(into: ByteArray) {
        if (keyAt == keys.size) {
            keys = KslCrypto.randomBytes(4 * KEY_BATCH)
            keyAt = 0
        }
        keys.copyInto(into, 0, keyAt, keyAt + 4)
        keys.fill(0, keyAt, keyAt + 4)
        keyAt += 4
    }

    private companion object {
        const val CHUNK = 8 * 1024
        const val KEY_BATCH = 64

        /** The name of the coroutine that writes a Ktor session's frames, on every platform. */
        const val KTOR_WRITER = "ws-writer"

        /** 1001, the code of [closeWebSocketGoingAway]. */
        val GOING_AWAY = byteArrayOf(0x03, 0xE9.toByte())
    }
}
